#!/usr/bin/env python3

import sys
import time
import random
from typing import List, Optional, Tuple, Set

import dns.name
import dns.message
import dns.query
import dns.flags
import dns.rdatatype
import dns.rcode
import dns.exception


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


def to_fqdn(name_text: str) -> dns.name.Name:
    n = dns.name.from_text(name_text)
    if not n.is_absolute():
        n = n.concatenate(dns.name.root)
    return n


def make_query(qname: dns.name.Name, qtype: dns.rdatatype.RdataType) -> dns.message.Message:
    msg = dns.message.make_query(qname, qtype)
    msg.flags &= ~dns.flags.RD
    msg.use_edns(edns=0, payload=1232)
    return msg


def send_query(server_ip: str, qname: dns.name.Name, qtype: dns.rdatatype.RdataType, timeout_s: float) -> Optional[dns.message.Message]:
    req = make_query(qname, qtype)
    try:
        resp = dns.query.udp(req, server_ip, timeout=timeout_s)
        if resp.flags & dns.flags.TC:
            resp = dns.query.tcp(req, server_ip, timeout=timeout_s)
        return resp
    except (dns.exception.Timeout, OSError, dns.exception.DNSException):
        return None


def extract_referral_ns(resp: dns.message.Message) -> List[dns.name.Name]:
    ns_list: List[dns.name.Name] = []
    for rrset in resp.authority:
        if rrset.rdtype == dns.rdatatype.NS:
            for rdata in rrset:
                ns_list.append(rdata.target)
    return ns_list


def extract_glue_ips(resp: dns.message.Message, ns_names: List[dns.name.Name]) -> List[str]:
    wanted = set(ns_names)
    ips: List[str] = []
    for rrset in resp.additional:
        if rrset.name in wanted and rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            for rdata in rrset:

                ips.append(rdata.address)
    return ips


def is_nodata(resp: dns.message.Message) -> bool:
    if resp.rcode() != dns.rcode.NOERROR:
        return False
    if resp.answer:
        return False
    for rrset in resp.authority:
        if rrset.rdtype == dns.rdatatype.SOA:
            return True
    return False


def answer_lines_from_response(resp: dns.message.Message, qname: dns.name.Name, qtype: dns.rdatatype.RdataType) -> Tuple[List[str], Optional[dns.name.Name]]:
    lines: List[str] = []
    cname_target: Optional[dns.name.Name] = None


    for rrset in resp.answer:
        if rrset.name == qname and rrset.rdtype == dns.rdatatype.CNAME:
            for rdata in rrset:
                cname_target = rdata.target
                lines.append(f"{qname.to_text()} IN CNAME {cname_target.to_text()}")


    for rrset in resp.answer:
        if rrset.name == qname and rrset.rdtype == qtype:
            for rdata in rrset:
                lines.append(f"{qname.to_text()} IN {dns.rdatatype.to_text(qtype)} {rdata}")

    return lines, cname_target


def parse_ip_from_line(line: str) -> Optional[str]:
    parts = line.split()
    if len(parts) >= 4 and parts[1] == "IN" and parts[2] in ("A", "AAAA"):
        return parts[3]
    return None


def iterative_resolve(
    qname: dns.name.Name,
    qtype: dns.rdatatype.RdataType,
    timeout_s: float = 2.0,
    max_steps: int = 70
) -> Tuple[Optional[dns.message.Message], List[str], Optional[str]]:
    servers = ROOT_SERVERS_V4[:]
    random.shuffle(servers)

    current_name = qname
    collected_lines: List[str] = []
    seen: Set[Tuple[str, str]] = set()

    for _ in range(max_steps):
        state = (current_name.to_text(), ",".join(servers[:3]))
        if state in seen:
            return None, collected_lines, "ERROR: loop detected during resolution"
        seen.add(state)

        resp: Optional[dns.message.Message] = None


        for ip in servers:
            r = send_query(ip, current_name, qtype, timeout_s)
            if r is not None:
                resp = r
                break

        if resp is None:
            return None, collected_lines, "ERROR: DNS query timed out"


        if resp.rcode() == dns.rcode.NXDOMAIN:
            return resp, collected_lines, "ERROR: NXDOMAIN (domain does not exist)"
        if resp.rcode() != dns.rcode.NOERROR:
            return resp, collected_lines, f"ERROR: {dns.rcode.to_text(resp.rcode())}"


        hop_lines, cname_target = answer_lines_from_response(resp, current_name, qtype)
        if hop_lines:
            collected_lines.extend(hop_lines)


        if any(f" IN {dns.rdatatype.to_text(qtype)} " in ln for ln in hop_lines):
            return resp, collected_lines, None


        if cname_target is not None:
            current_name = cname_target
            servers = ROOT_SERVERS_V4[:]
            random.shuffle(servers)
            continue


        if is_nodata(resp):
            return resp, collected_lines, "ERROR: NODATA (no records of requested type)"


        ns_names = extract_referral_ns(resp)
        if not ns_names:
            return resp, collected_lines, "ERROR: no referral found (unexpected DNS response)"


        glue_ips = extract_glue_ips(resp, ns_names)
        if glue_ips:
            servers = glue_ips
            random.shuffle(servers)
            continue


        next_servers: List[str] = []
        for ns in ns_names:

            _, ns_a_lines, ns_a_err = iterative_resolve(ns, dns.rdatatype.A, timeout_s=timeout_s, max_steps=30)
            if ns_a_err is None:
                for ln in ns_a_lines:
                    ip = parse_ip_from_line(ln)
                    if ip:
                        next_servers.append(ip)


            if not next_servers:
                _, ns_aaaa_lines, ns_aaaa_err = iterative_resolve(ns, dns.rdatatype.AAAA, timeout_s=timeout_s, max_steps=30)
                if ns_aaaa_err is None:
                    for ln in ns_aaaa_lines:
                        ip = parse_ip_from_line(ln)
                        if ip:
                            next_servers.append(ip)

        if not next_servers:
            return resp, collected_lines, "ERROR: glue missing and could not resolve NS to IPs"

        servers = next_servers
        random.shuffle(servers)

    return None, collected_lines, "ERROR: exceeded max steps (possible delegation loop)"


def msg_size(resp: Optional[dns.message.Message]) -> int:
    if resp is None:
        return 0
    try:
        return len(resp.to_wire())
    except Exception:
        return 0


def print_output(qname: dns.name.Name, qtype_text: str, resp: Optional[dns.message.Message],
                 answers: List[str], elapsed_ms: int, err: Optional[str]) -> None:
    print(f"QUESTION SECTION: {qname.to_text()} IN {qtype_text}")
    print("\nANSWER SECTION:")
    if answers:
        for line in answers:
            print(line)
    else:
        print(err if err else "ERROR: no answer")

    print(f"\nQuery time: {elapsed_ms} msec")
    print("WHEN:", time.strftime("%a %b %d %H:%M:%S %Y", time.localtime()))
    print(f"MSG SIZE rcvd: {msg_size(resp)}")


def main() -> None:
    if len(sys.argv) != 3:
        print("Usage: python3 mydig.py <name> <type>")
        print("Type must be one of: A, NS, MX")
        sys.exit(2)

    name_text = sys.argv[1].strip()
    qtype_text = sys.argv[2].strip().upper()

    if qtype_text not in ("A", "NS", "MX"):
        print("ERROR: type must be A, NS, or MX")
        sys.exit(2)

    qname = to_fqdn(name_text)
    qtype = dns.rdatatype.from_text(qtype_text)

    start = time.time()
    resp, answers, err = iterative_resolve(qname, qtype)
    elapsed_ms = int(round((time.time() - start) * 1000))

    print_output(qname, qtype_text, resp, answers, elapsed_ms, err)


if __name__ == "__main__":
    main()
