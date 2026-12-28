"""Summarize an evm-hillclimb JSON report for guillotine-x86.

Prints, per mode, the geometric-mean speed against Zig Guillotine and against
each peer engine in the report, then the workloads where x86 is slowest
relative to the best other engine.
"""
import json
import math
import sys


def geomean(xs):
    return math.exp(sum(math.log(x) for x in xs) / len(xs)) if xs else 0.0


def main():
    report = json.load(open(sys.argv[1]))
    worst = int(sys.argv[2]) if len(sys.argv) > 2 else 25
    me = "guillotine-x86"
    for mode, data in report["modes"].items():
        rows = data["workloads"]
        others = [e for e in report["engines"] if e != me]
        print(f"\n== {mode}: {len(rows)} workloads ==")
        for other in others:
            ratios = [r[other]["median_ns"] / r[me]["median_ns"]
                      for r in rows.values() if other in r and me in r]
            wins = sum(x > 1 for x in ratios)
            print(f"x86 vs {other:16s} geomean {geomean(ratios):.3f}x  wins {wins}/{len(ratios)}")
        table = []
        for name, r in rows.items():
            if me not in r:
                continue
            # A failed engine has no row, so a workload may have no peer or no Zig time.
            peers = [(r[o]["median_ns"], o) for o in others if o in r]
            if not peers:
                continue
            best = min(peers)
            zig = f"{r['guillotine']['median_ns'] / r[me]['median_ns']:6.3f}x" if "guillotine" in r else "   n/a"
            table.append((best[0] / r[me]["median_ns"], name, r[me]["median_ns"], best[1], zig))
        table.sort()
        print(f"slowest {worst} relative to the best other engine (ratio, workload, x86 ns, best, vs zig):")
        for ratio, name, ns, who, zig in table[:worst]:
            print(f"  {ratio:6.3f}x  {name:44s} {ns:12.0f}  {who:15s} zig {zig}")


main()
