#!/usr/bin/env python3
import argparse
import csv
import re
import statistics
import subprocess
import time
from datetime import datetime
from pathlib import Path


RE_QTIME = re.compile(r"Query time:\s*(\d+)\s*msec", re.IGNORECASE)
RE_MSGSZ = re.compile(r"MSG SIZE rcvd:\s*(\d+)", re.IGNORECASE)
RE_NS = re.compile(r"nameserver\[\d+\]\s*:\s*([0-9a-fA-F\.:]+)")

def run_cmd(cmd, timeout_s=8):
    t0 = time.perf_counter()
    p = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    wall_ms = (time.perf_counter() - t0) * 1000.0
    return p.stdout, wall_ms

def parse_query_time_ms(output_text):
    m = RE_QTIME.search(output_text)
    return int(m.group(1)) if m else None

def parse_msg_size(output_text):
    m = RE_MSGSZ.search(output_text)
    return int(m.group(1)) if m else None

def detect_system_nameserver():

    try:
        out, _ = run_cmd(["scutil", "--dns"], timeout_s=4)
        m = RE_NS.search(out)
        if m:
            return m.group(1)
    except Exception:
        pass


    try:
        txt = Path("/etc/resolv.conf").read_text()
        for line in txt.splitlines():
            line = line.strip()
            if line.startswith("nameserver"):
                parts = line.split()
                if len(parts) >= 2:
                    return parts[1]
    except Exception:
        pass

    return "unknown"


def bench_mydig(python_bin, mydig_path, domain, runs, timeout_s):
    times = []
    msg_sizes = []
    failures = 0

    for _ in range(runs):
        out, wall = run_cmd([python_bin, mydig_path, domain, "A"], timeout_s=timeout_s)
        qt = parse_query_time_ms(out)
        ms = parse_msg_size(out)
        if qt is None:

            qt = int(round(wall))
        if ms is not None:
            msg_sizes.append(ms)


        if "ERROR" in out.upper() or "NXDOMAIN" in out.upper() or "TIMED OUT" in out.upper():
            failures += 1
        times.append(qt)

    return times, msg_sizes, failures

def bench_dig(domain, runs, timeout_s, server=None):
    times = []
    failures = 0
    msg_sizes = []

    base = ["dig", "+tries=1", f"+time={max(1, int(timeout_s))}", domain, "A"]
    if server:
        base.insert(1, f"@{server}")

    for _ in range(runs):
        out, wall = run_cmd(base, timeout_s=timeout_s + 2)
        qt = parse_query_time_ms(out)
        ms = parse_msg_size(out)
        if qt is None:
            qt = int(round(wall))
        if ms is not None:
            msg_sizes.append(ms)

        if "status: NXDOMAIN" in out or "connection timed out" in out.lower():
            failures += 1
        times.append(qt)

    return times, msg_sizes, failures

def avg(xs):
    return statistics.mean(xs) if xs else float("nan")

def main():
    ap = argparse.ArgumentParser(description="CSE 534 HW1 Part C benchmark runner")
    ap.add_argument("--runs", type=int, default=10, help="Runs per website (default: 10)")
    ap.add_argument("--timeout", type=int, default=5, help="Timeout seconds per query (default: 5)")
    ap.add_argument("--python", default="python3", help="Python binary (default: python3)")
    ap.add_argument("--mydig", default="mydig.py", help="Path to Part A resolver (default: mydig.py)")
    ap.add_argument("--google", default="8.8.8.8", help="Google Public DNS IP (default: 8.8.8.8)")
    ap.add_argument(
        "--sites",
        nargs="*",
        default=["google.com", "youtube.com", "facebook.com", "instagram.com", "wikipedia.org"],
        help="Websites to test (default: top 5 listed in script)",
    )
    args = ap.parse_args()

    runs = args.runs
    timeout_s = args.timeout
    sites = args.sites

    system_ns = detect_system_nameserver()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    results = []

    print(f"Sites: {', '.join(sites)}")
    print(f"Runs/site: {runs}")
    print(f"Experiment 2 resolver: system-configured nameserver = {system_ns}")
    print(f"Experiment 3 resolver: Google Public DNS = {args.google}")
    print()

    for domain in sites:
        print(f"[{domain}] running Experiment 1 (mydig)...")
        t1, ms1, f1 = bench_mydig(args.python, args.mydig, domain, runs, timeout_s)

        print(f"[{domain}] running Experiment 2 (system dig)...")
        t2, ms2, f2 = bench_dig(domain, runs, timeout_s, server=None)

        print(f"[{domain}] running Experiment 3 (dig @Google DNS)...")
        t3, ms3, f3 = bench_dig(domain, runs, timeout_s, server=args.google)

        row = {
            "domain": domain,
            "exp1_mydig_avg_ms": round(avg(t1), 2),
            "exp2_system_avg_ms": round(avg(t2), 2),
            "exp3_google_avg_ms": round(avg(t3), 2),
            "exp1_failures": f1,
            "exp2_failures": f2,
            "exp3_failures": f3,
            "exp1_msg_size_avg": round(avg(ms1), 2) if ms1 else "",
            "exp2_msg_size_avg": round(avg(ms2), 2) if ms2 else "",
            "exp3_msg_size_avg": round(avg(ms3), 2) if ms3 else "",
        }
        results.append(row)


    csv_path = Path("part_c_results.csv")
    with csv_path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        w.writeheader()
        w.writerows(results)


    try:
        import matplotlib.pyplot as plt

        labels = [r["domain"] for r in results]
        x = list(range(len(labels)))

        y1 = [r["exp1_mydig_avg_ms"] for r in results]
        y2 = [r["exp2_system_avg_ms"] for r in results]
        y3 = [r["exp3_google_avg_ms"] for r in results]

        width = 0.25
        plt.figure(figsize=(11, 5))
        plt.bar([i - width for i in x], y1, width=width, label="Experiment 1: mydig (iterative)")
        plt.bar(x, y2, width=width, label="Experiment 2: system resolver")
        plt.bar([i + width for i in x], y3, width=width, label=f"Experiment 3: Google DNS ({args.google})")

        plt.xticks(x, labels, rotation=15, ha="right")
        plt.ylabel("Average DNS resolution time (ms)")
        plt.xlabel("Website (domain)")
        plt.title("DNS Resolution Time Comparison (averaged over 10 runs)")
        plt.legend()
        plt.tight_layout()

        plot_path = Path("part_c_plot.png")
        plt.savefig(plot_path, dpi=200)
    except Exception as e:
        plot_path = None
        print(f"WARNING: plot not generated (matplotlib missing?). Error: {e}")


    report = []
    report.append("CSE 534 – HW1 – Part C: DNS Resolver Performance\n")
    report.append(f"Run timestamp: {now}\n")
    report.append(f"Websites tested (from Top-20 list): {', '.join(sites)}\n")
    report.append(f"Trials per website: {runs}\n")
    report.append(f"Experiment 1: mydig iterative resolver (root → TLD → authoritative)\n")
    report.append(f"Experiment 2: system-configured recursive resolver (nameserver: {system_ns})\n")
    report.append(f"Experiment 3: Google Public DNS recursive resolver (server: {args.google})\n\n")

    report.append("Results (average over 10 runs; milliseconds):\n")
    for r in results:
        report.append(
            f"- {r['domain']}: mydig={r['exp1_mydig_avg_ms']} ms, "
            f"system={r['exp2_system_avg_ms']} ms, google={r['exp3_google_avg_ms']} ms\n"
        )
    report.append("\nObservations and explanation:\n")
    report.append(
        "1) mydig is typically slower because it performs multiple network round-trips "
        "(root, then TLD, then authoritative), and it does not benefit as much from large shared caches.\n"
    )
    report.append(
        "2) The system resolver is usually faster because it queries a recursive resolver that caches "
        "NS referrals and final A records across clients on the network.\n"
    )
    report.append(
        "3) Google Public DNS is often competitive (sometimes fastest) due to anycast routing, "
        "large global cache footprint, and strong peering—so the query often reaches a nearby POP quickly.\n"
    )
    report.append(
        "4) You may see the first run for a domain slower than the next runs because recursive resolvers cache "
        "responses; later runs benefit from warm cache and shorter code paths.\n"
    )
    report.append(
        "5) Differences across websites can be explained by TTLs, number of delegations, DNSSEC overhead "
        "(if enabled), and CDN configurations that return multiple A records.\n"
    )

    report_path = Path("part_c_report.txt")
    report_path.write_text("".join(report))

    print("\nDONE ✅")
    print(f"- Wrote: {csv_path}")
    if plot_path:
        print(f"- Wrote: {plot_path}")
    print(f"- Wrote: {report_path}")

if __name__ == "__main__":
    main()
