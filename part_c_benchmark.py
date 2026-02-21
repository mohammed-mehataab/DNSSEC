#!/usr/bin/env python3
import csv
import re
import subprocess
import statistics
from pathlib import Path

import matplotlib.pyplot as plt

RUNS = 10
DIG_TIMEOUT_SEC = 3
MYDIG_TIMEOUT_SEC = 6

DOMAINS = [
    "google.com",
    "youtube.com",
    "facebook.com",
    "instagram.com",
    "wikipedia.org",
]

RE_QTIME = re.compile(r"Query time:\s*(\d+)\s*msec", re.IGNORECASE)
RE_MSGSZ = re.compile(r"MSG SIZE rcvd:\s*(\d+)", re.IGNORECASE)

def run_cmd(cmd, timeout):
    try:
        p = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
            check=False,
        )
        out = p.stdout or ""
        return p.returncode, out
    except subprocess.TimeoutExpired:
        return 124, ""

def parse_stats(output: str):
    t = None
    m = None
    mt = RE_QTIME.search(output)
    if mt:
        t = int(mt.group(1))
    mm = RE_MSGSZ.search(output)
    if mm:
        m = int(mm.group(1))
    return t, m

def avg_or_blank(vals):
    return round(statistics.mean(vals), 1) if vals else ""

def bench_mydig(domain: str):
    times, sizes = [], []
    failures = 0
    for _ in range(RUNS):
        rc, out = run_cmd(["python3", "mydig.py", domain, "A"], timeout=MYDIG_TIMEOUT_SEC)
        t, m = parse_stats(out)
        if t is None or rc != 0:
            failures += 1
        else:
            times.append(t)
        if m is not None:
            sizes.append(m)
    return avg_or_blank(times), failures, avg_or_blank(sizes)

def bench_system_dig(domain: str):
    times, sizes = [], []
    failures = 0
    for _ in range(RUNS):
        rc, out = run_cmd(
            ["dig", "+tries=1", f"+time={DIG_TIMEOUT_SEC}", "+stats", domain, "A"],
            timeout=DIG_TIMEOUT_SEC + 2,
        )
        t, m = parse_stats(out)
        if t is None or rc != 0:
            failures += 1
        else:
            times.append(t)
        if m is not None:
            sizes.append(m)
    return avg_or_blank(times), failures, avg_or_blank(sizes)

def bench_google_dig(domain: str):
    times, sizes = [], []
    failures = 0
    for _ in range(RUNS):
        rc, out = run_cmd(
            ["dig", "@8.8.8.8", "+tries=1", f"+time={DIG_TIMEOUT_SEC}", "+stats", domain, "A"],
            timeout=DIG_TIMEOUT_SEC + 2,
        )
        t, m = parse_stats(out)
        if t is None or rc != 0:
            failures += 1
        else:
            times.append(t)
        if m is not None:
            sizes.append(m)
    return avg_or_blank(times), failures, avg_or_blank(sizes)

def plot_results(rows, out_png: Path, out_pdf: Path):
    labels = [r["domain"] for r in rows]
    exp1 = [float(r["exp1_mydig_avg_ms"]) for r in rows]
    exp2 = [float(r["exp2_system_avg_ms"]) for r in rows]
    exp3 = [float(r["exp3_google_avg_ms"]) for r in rows]

    x = list(range(len(labels)))
    w = 0.25

    plt.figure()
    plt.bar([i - w for i in x], exp1, width=w, label="Experiment 1: mydig (iterative)")
    plt.bar(x, exp2, width=w, label="Experiment 2: system resolver")
    plt.bar([i + w for i in x], exp3, width=w, label="Experiment 3: Google DNS (8.8.8.8)")

    plt.xticks(x, labels, rotation=25, ha="right")
    plt.ylabel("Average DNS resolution time (ms)")
    plt.xlabel("Website domain")
    plt.title("DNS Resolution Time Comparison (Average of 10 runs)")
    plt.legend()
    plt.tight_layout()

    plt.savefig(out_png)
    plt.savefig(out_pdf)
    plt.close()

def main():
    out_csv = Path("part_c_results.csv")
    out_png = Path("part_c_dns_performance.png")
    out_pdf = Path("part_c_dns_performance.pdf")

    rows = []
    for d in DOMAINS:
        e1_avg, e1_fail, e1_sz = bench_mydig(d)
        e2_avg, e2_fail, e2_sz = bench_system_dig(d)
        e3_avg, e3_fail, e3_sz = bench_google_dig(d)


        row = {
            "domain": d,
            "exp1_mydig_avg_ms": e1_avg,
            "exp2_system_avg_ms": e2_avg,
            "exp3_google_avg_ms": e3_avg,
            "exp1_failures": e1_fail,
            "exp2_failures": e2_fail,
            "exp3_failures": e3_fail,
            "exp1_msg_size_avg": e1_sz,
            "exp2_msg_size_avg": e2_sz,
            "exp3_msg_size_avg": e3_sz,
        }
        rows.append(row)

    with out_csv.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


    plot_rows = []
    for r in rows:
        if r["exp1_mydig_avg_ms"] != "" and r["exp2_system_avg_ms"] != "" and r["exp3_google_avg_ms"] != "":
            plot_rows.append({
                "domain": r["domain"],
                "exp1_mydig_avg_ms": r["exp1_mydig_avg_ms"],
                "exp2_system_avg_ms": r["exp2_system_avg_ms"],
                "exp3_google_avg_ms": r["exp3_google_avg_ms"],
            })
    plot_results(plot_rows, out_png, out_pdf)

    print(f"Wrote CSV: {out_csv}")
    print(f"Wrote graph: {out_png}")
    print(f"Wrote graph: {out_pdf}")

if __name__ == "__main__":
    main()
