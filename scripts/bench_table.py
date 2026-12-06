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
    for line in open(sys.argv[1]):
        f = line.split()
        if len(f) >= 7 and f[0] in ("warm", "cold") and f[6] == "PASS":
            rows.setdefault(f[1], {})[f[0]] = (int(f[2]), float(f[4]), float(f[5]))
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
