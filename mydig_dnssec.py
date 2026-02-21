#!/usr/bin/env python3
import sys
import time
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime

import dns.message
import dns.name
import dns.query
import dns.rdatatype
import dns.flags
import dns._features

# Some dnspython builds gate DNSSEC behind cryptography>=45.
# If cryptography is installed, force-enable DNSSEC support.
try:
    import cryptography  # noqa: F401
    dns._features.force("dnssec", True)
except Exception:
    pass

import dns.dnssec


ROOT_SERVERS_V4 = [
    "198.41.0.4",
    "170.247.170.2",
    "192.33.4.12",
    "199.7.91.13",
    "192.203.230.10",
    "192.5.5.241",
    "192.112.36.4",
    "198.97.190.53",
    "192.36.148.17",
    "192.58.128.30",
    "193.0.14.129",
    "199.7.83.42",
    "202.12.27.33",
]

TIMEOUT_PER_QUERY = 2.0
MAX_STEPS = 60
MAX_CNAME_HOPS = 10

# Fallback trust anchor DS (root KSK-2017). Prefer live IANA XML when reachable.
FALLBACK_ROOT_TRUST_DS = [
    (20326, 8, 2, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
]


class DNSSECNotSupported(Exception):
    pass


class DNSSECVerificationFailed(Exception):
    pass


def _now_str():
    return datetime.now().strftime("%a %b %d %H:%M:%S %Y")


def _ensure_fqdn_text(s: str) -> str:
    s = s.strip()
    if not s:
        return s
    if not s.endswith("."):
        s += "."
    return s


def _send_udp_then_tcp(q: dns.message.Message, server: str, timeout: float) -> dns.message.Message:
    r = dns.query.udp(q, server, timeout=timeout)
    if r.flags & dns.flags.TC:
        r = dns.query.tcp(q, server, timeout=timeout)
    return r


def _make_query(qname: dns.name.Name, rdtype: int, want_dnssec: bool) -> dns.message.Message:
    q = dns.message.make_query(qname, rdtype)

    q.flags &= ~dns.flags.RD
    if want_dnssec:

        q.want_dnssec(True)
    return q


def _query_any(servers, qname, rdtype, want_dnssec=False):
    last_err = None
    for ip in servers:
        try:
            q = _make_query(qname, rdtype, want_dnssec)
            r = _send_udp_then_tcp(q, ip, TIMEOUT_PER_QUERY)
            return r, ip
        except Exception as e:
            last_err = e
            continue
    raise TimeoutError(f"All servers timed out / failed. Last error: {last_err}")


def _find_rrset(section, name: dns.name.Name, rdtype: int):
    for rrset in section:
        if rrset.name == name and rrset.rdtype == rdtype:
            return rrset
    return None


def _find_rrsig(section, name: dns.name.Name, covers: int):
    for rrset in section:
        if rrset.name == name and rrset.rdtype == dns.rdatatype.RRSIG:

            if getattr(rrset, "covers", None) == covers:
                return rrset
    return None


def _find_rrsig_anywhere(resp: dns.message.Message, name: dns.name.Name, covers: int):
    for sec in (resp.answer, resp.authority, resp.additional):
        rr = _find_rrsig(sec, name, covers)
        if rr is not None:
            return rr
    return None


def _validate_rrset_with_keys(rrset, resp, dnskey_rrset):
    rrsig = _find_rrsig_anywhere(resp, rrset.name, rrset.rdtype)
    if rrsig is None:
        raise DNSSECNotSupported(f"Missing RRSIG for {rrset.name} {dns.rdatatype.to_text(rrset.rdtype)}")

    keys = {dnskey_rrset.name: dnskey_rrset}
    try:
        dns.dnssec.validate(rrset, rrsig, keys)
    except Exception as e:
        raise DNSSECVerificationFailed(str(e))


def _has_valid_negative_proof(resp: dns.message.Message, dnskey_rrset) -> bool:
    """
    Detect and validate DNSSEC denial-of-existence proof using NSEC/NSEC3.
    """
    nsec_rrsets = [
        rrset
        for rrset in resp.authority
        if rrset.rdtype in (dns.rdatatype.NSEC, dns.rdatatype.NSEC3)
    ]
    if not nsec_rrsets:
        return False

    for rrset in nsec_rrsets:
        _validate_rrset_with_keys(rrset, resp, dnskey_rrset)

    soa_rrset = None
    for rrset in resp.authority:
        if rrset.rdtype == dns.rdatatype.SOA:
            soa_rrset = rrset
            break
    if soa_rrset is not None:
        _validate_rrset_with_keys(soa_rrset, resp, dnskey_rrset)

    return True


def _fetch_root_trust_anchor_ds():
    url = "https://data.iana.org/root-anchors/root-anchors.xml"
    try:
        with urllib.request.urlopen(url, timeout=10) as f:
            xml_bytes = f.read()
    except Exception:
        return FALLBACK_ROOT_TRUST_DS

    root = ET.fromstring(xml_bytes)

    ds_list = []

    for kd in root.iter():
        if kd.tag.lower().endswith("keydigest"):
            key_tag = None
            alg = None
            digest_type = None
            digest_hex = None
            for child in kd:
                tag = child.tag.lower()
                text = (child.text or "").strip()
                if tag.endswith("keytag"):
                    key_tag = int(text)
                elif tag.endswith("algorithm"):
                    alg = int(text)
                elif tag.endswith("digesttype"):
                    digest_type = int(text)
                elif tag.endswith("digest"):
                    digest_hex = text.replace(" ", "").upper()
            if all(v is not None for v in (key_tag, alg, digest_type, digest_hex)):
                ds_list.append((key_tag, alg, digest_type, digest_hex))

    if not ds_list:
        return FALLBACK_ROOT_TRUST_DS

    return ds_list


def _ds_hash_name(digest_type: int) -> str:
    if digest_type == 1:
        return "SHA1"
    if digest_type == 2:
        return "SHA256"

    if digest_type == 4:
        return "SHA384"
    raise DNSSECVerificationFailed(f"Unsupported DS digest type: {digest_type}")


def _dnskey_matches_any_ds(zone: dns.name.Name, dnskey_rrset, ds_params_list):
    for dnskey in dnskey_rrset:
        for (kt, alg, dt, dig_hex) in ds_params_list:
            try:
                hname = _ds_hash_name(dt)
                computed = dns.dnssec.make_ds(zone, dnskey, hname)
                if (
                    computed.key_tag == kt
                    and computed.algorithm == alg
                    and computed.digest_type == dt
                    and computed.digest.hex().upper() == dig_hex.upper()
                ):
                    return True
            except Exception:
                continue
    return False


def _prime_root_dnskey():
    trust_ds = _fetch_root_trust_anchor_ds()

    qname = dns.name.from_text(".")
    resp, _ = _query_any(ROOT_SERVERS_V4, qname, dns.rdatatype.DNSKEY, want_dnssec=True)

    dnskey_rrset = _find_rrset(resp.answer, qname, dns.rdatatype.DNSKEY)
    if dnskey_rrset is None:
        raise DNSSECVerificationFailed("Root did not return DNSKEY RRset")

    if not _dnskey_matches_any_ds(qname, dnskey_rrset, trust_ds):
        raise DNSSECVerificationFailed("Root DNSKEY set does not match IANA trust anchor DS")


    rrsig = _find_rrsig_anywhere(resp, qname, dns.rdatatype.DNSKEY)
    if rrsig is None:
        raise DNSSECNotSupported("Missing RRSIG(DNSKEY) at root (unexpected)")

    try:
        dns.dnssec.validate(dnskey_rrset, rrsig, {dnskey_rrset.name: dnskey_rrset})
    except Exception as e:
        raise DNSSECVerificationFailed(f"Root DNSKEY RRSIG validation failed: {e}")

    return dnskey_rrset


def _best_referral_ns(resp: dns.message.Message, qname: dns.name.Name):
    candidates = []
    for rrset in resp.authority:
        if rrset.rdtype == dns.rdatatype.NS:
            candidates.append(rrset)

    if not candidates:
        return None

    best = None
    best_len = -1
    for ns_rrset in candidates:
        owner = ns_rrset.name

        try:
            if qname.is_subdomain(owner):
                l = len(owner.labels)
                if l > best_len:
                    best_len = l
                    best = ns_rrset
        except Exception:
            continue

    return best or candidates[0]


def _glue_ips_from_additional(resp: dns.message.Message, ns_rrset):
    ips = []
    ns_names = [r.target for r in ns_rrset]
    for add_rrset in resp.additional:
        if add_rrset.rdtype == dns.rdatatype.A and add_rrset.name in ns_names:
            for rdata in add_rrset:
                ips.append(rdata.address)

    return list(dict.fromkeys(ips))


def _insecure_iterative_a(name: dns.name.Name):
    servers = ROOT_SERVERS_V4[:]
    q = name
    for _ in range(MAX_STEPS):
        resp, _ = _query_any(servers, q, dns.rdatatype.A, want_dnssec=False)

        if resp.rcode() == dns.rcode.NXDOMAIN:
            return []

        ans_a = _find_rrset(resp.answer, q, dns.rdatatype.A)
        if ans_a is not None:
            return [r.address for r in ans_a]

        ans_cname = _find_rrset(resp.answer, q, dns.rdatatype.CNAME)
        if ans_cname is not None:
            q = ans_cname[0].target
            servers = ROOT_SERVERS_V4[:]
            continue

        ns_rrset = _best_referral_ns(resp, q)
        if ns_rrset is None:
            return []

        glue = _glue_ips_from_additional(resp, ns_rrset)
        if glue:
            servers = glue
            continue


        ns_host = ns_rrset[0].target
        ns_ips = _insecure_iterative_a(ns_host)
        if not ns_ips:
            return []
        servers = ns_ips

    return []


def _get_child_dnskey(child_zone: dns.name.Name, child_ns_ips):
    resp, _ = _query_any(child_ns_ips, child_zone, dns.rdatatype.DNSKEY, want_dnssec=True)
    dnskey_rrset = _find_rrset(resp.answer, child_zone, dns.rdatatype.DNSKEY)
    if dnskey_rrset is None:
        raise DNSSECNotSupported(f"Child zone {child_zone} did not return DNSKEY")

    rrsig = _find_rrsig_anywhere(resp, child_zone, dns.rdatatype.DNSKEY)
    if rrsig is None:
        raise DNSSECNotSupported(f"Missing RRSIG(DNSKEY) for child zone {child_zone}")


    try:
        dns.dnssec.validate(dnskey_rrset, rrsig, {dnskey_rrset.name: dnskey_rrset})
    except Exception as e:
        raise DNSSECVerificationFailed(f"Child DNSKEY RRSIG validation failed: {e}")

    return dnskey_rrset


def resolve_dnssec_a(domain_text: str):
    start = time.time()
    msg_size = 0
    answer_lines = []

    try:

        root_dnskey = _prime_root_dnskey()

        qname = dns.name.from_text(_ensure_fqdn_text(domain_text))
        current_servers = ROOT_SERVERS_V4[:]
        current_keys = root_dnskey

        for _hop in range(MAX_CNAME_HOPS + 1):

            for _ in range(MAX_STEPS):
                resp, _ = _query_any(current_servers, qname, dns.rdatatype.A, want_dnssec=True)
                msg_size = len(resp.to_wire())

                if resp.rcode() == dns.rcode.NXDOMAIN:
                    raise RuntimeError("Non-existent domain (NXDOMAIN)")


                cname_rrset = _find_rrset(resp.answer, qname, dns.rdatatype.CNAME)
                if cname_rrset is not None:
                    _validate_rrset_with_keys(cname_rrset, resp, current_keys)
                    cname_target = cname_rrset[0].target
                    answer_lines.append(f"{cname_rrset.name.to_text()} IN CNAME {cname_target.to_text()}")


                    a_for_target = _find_rrset(resp.answer, cname_target, dns.rdatatype.A)
                    if a_for_target is not None:
                        _validate_rrset_with_keys(a_for_target, resp, current_keys)
                        for r in a_for_target:
                            answer_lines.append(f"{a_for_target.name.to_text()} IN A {r.address}")
                        elapsed = int((time.time() - start) * 1000)
                        return "OK", answer_lines, msg_size, elapsed


                    qname = cname_target
                    current_servers = ROOT_SERVERS_V4[:]
                    current_keys = root_dnskey
                    break


                a_rrset = _find_rrset(resp.answer, qname, dns.rdatatype.A)
                if a_rrset is not None:
                    _validate_rrset_with_keys(a_rrset, resp, current_keys)
                    for r in a_rrset:
                        answer_lines.append(f"{a_rrset.name.to_text()} IN A {r.address}")
                    elapsed = int((time.time() - start) * 1000)
                    return "OK", answer_lines, msg_size, elapsed


                ns_rrset = _best_referral_ns(resp, qname)
                if ns_rrset is None:
                    if _has_valid_negative_proof(resp, current_keys):
                        raise RuntimeError("Domain does not exist")
                    raise RuntimeError("No answer and no NS referral; cannot continue")

                child_zone = ns_rrset.name


                ds_rrset = _find_rrset(resp.authority, child_zone, dns.rdatatype.DS)
                if ds_rrset is None:
                    raise DNSSECNotSupported("DNSSEC not supported")


                _validate_rrset_with_keys(ds_rrset, resp, current_keys)


                child_ns_ips = _glue_ips_from_additional(resp, ns_rrset)
                if not child_ns_ips:

                    resolved = []
                    for ns_rdata in ns_rrset:
                        resolved = _insecure_iterative_a(ns_rdata.target)
                        if resolved:
                            break
                    if not resolved:
                        raise RuntimeError("glue missing and could not resolve NS to IPs")
                    child_ns_ips = resolved


                child_dnskey = _get_child_dnskey(child_zone, child_ns_ips)


                ds_params = [(d.key_tag, d.algorithm, d.digest_type, d.digest.hex().upper()) for d in ds_rrset]
                if not _dnskey_matches_any_ds(child_zone, child_dnskey, ds_params):
                    raise DNSSECVerificationFailed("DS does not match any child DNSKEY")


                current_servers = child_ns_ips
                current_keys = child_dnskey

            else:
                raise RuntimeError("Too many iterative steps (possible loop)")

        raise RuntimeError("Too many CNAME hops")

    except DNSSECNotSupported:
        elapsed = int((time.time() - start) * 1000)
        return "DNSSEC_NOT_SUPPORTED", ["DNSSEC not supported"], msg_size, elapsed
    except DNSSECVerificationFailed:
        elapsed = int((time.time() - start) * 1000)
        return "DNSSEC_VERIFICATION_FAILED", ["DNSSec verification failed"], msg_size, elapsed
    except Exception as e:
        elapsed = int((time.time() - start) * 1000)
        return "ERROR", [f"ERROR: {e}"], msg_size, elapsed


def main():

    if not getattr(dns.dnssec, "_have_pyca", False):

        domain = sys.argv[1] if len(sys.argv) > 1 else ""
        print(f"QUESTION SECTION: {_ensure_fqdn_text(domain)} IN A\n")
        print("ANSWER SECTION:")
        print("ERROR: DNSSEC validation requires dnspython DNSSEC support (install/upgrade cryptography)\n")
        print("Query time: 0 msec")
        print(f"WHEN: {_now_str()}")
        print("MSG SIZE rcvd: 0")
        sys.exit(1)

    if len(sys.argv) != 2:
        print("Usage: python3 mydig_dnssec.py <domain>")
        sys.exit(2)

    domain = sys.argv[1].strip()
    q = _ensure_fqdn_text(domain)

    _, lines, msg_size, elapsed_ms = resolve_dnssec_a(domain)

    print(f"QUESTION SECTION: {q} IN A\n")
    print("ANSWER SECTION:")
    for line in lines:
        print(line)
    print()
    print(f"Query time: {elapsed_ms} msec")
    print(f"WHEN: {_now_str()}")
    print(f"MSG SIZE rcvd: {msg_size}")


if __name__ == "__main__":
    main()
