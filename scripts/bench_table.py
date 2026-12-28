"""Turn `scripts/compare.py` output into the Markdown table in BENCHMARKS.md.

    SAMPLES=15 WARMUP=5 python3 scripts/compare.py warm cold > /tmp/compare.log
    python3 scripts/bench_table.py /tmp/compare.log
"""
import math
import sys


def fmt(ns):
    ns = float(ns)
    if ns >= 1e6:
        return f"{ns / 1e6:.2f} ms"
    if ns >= 1e3:
        return f"{ns / 1e3:.2f} µs"
    return f"{ns:.0f} ns"


def main():
    rows = {}
    with open(sys.argv[1]) as log:
        lines = [line.split() for line in log if line.strip()]
    if not lines or lines.pop() != ["mismatches", "0"]:
        sys.exit("expected a completed comparison with zero mismatches")
    for fields in lines:
        if (fields[1:4] == ["median", "speed", "ratio"]
                or fields[1:5] == ["median", "speedup", "over", "baseline"]):
            continue
        if (len(fields) not in (7, 8) or fields[0] not in ("warm", "cold")
                or fields[6] != "PASS" or fields[2] != fields[3]
                or not all(n.isdecimal() for n in fields[2:6])):
            sys.exit(f"invalid comparison row: {fields}")
        mode, name = fields[:2]
        gas, zig, x86 = int(fields[2]), int(fields[4]), int(fields[5])
        pair = rows.setdefault(name, {})
        if mode in pair or not zig or not x86:
            sys.exit(f"duplicate or invalid measurement for {name} {mode}")
        pair[mode] = gas, zig, x86
    if len(rows) != 45 or any(len(pair) != 2 for pair in rows.values()):
        sys.exit("expected 45 distinct workloads, each with warm and cold timings")
    if any(pair["warm"][0] != pair["cold"][0] for pair in rows.values()):
        sys.exit("gas differs between warm and cold runs")
    print("| Workload | Gas | Warm x86 | Warm vs Zig | Cold x86 | Cold vs Zig |")
    print("| --- | ---: | ---: | ---: | ---: | ---: |")
    ratios = {"warm": [], "cold": []}
    for name in sorted(rows):
        r = rows[name]
        cells = [name, f"{r['warm'][0]:,}"]
        for mode in ("warm", "cold"):
            _, zig, x86 = r[mode]
            ratios[mode].append(zig / x86)
            cells += [fmt(x86), f"{zig / x86:.2f}×"]
        print("| " + " | ".join(cells) + " |")
    for mode in ("warm", "cold"):
        xs = sorted(ratios[mode])
        geo = math.exp(sum(math.log(x) for x in xs) / len(xs))
        med = xs[len(xs) // 2]
        print(f"\n{mode}: geomean {geo:.3f}×, median {med:.3f}×, wins {sum(x > 1 for x in xs)}/{len(xs)}")


main()
