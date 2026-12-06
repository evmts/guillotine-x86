"""Side-by-side --trace-profile summary for guillotine-x86 and a peer engine.

Usage inside cf_run.sh (NEED_HILLCLIMB=1 PEER_BINS=guillotine-cpp):
    python3 scripts/profile_compare.py [--mode warm] [--peer guillotine-cpp] NAME...
"""
import json
import subprocess
import sys

X86 = "/work/zig-out/bin/guillotine-x86-bench"
import os
SUITE = os.getenv("SUITE", "/tmp/hillclimb/workloads/dev")


def profile(binary, engine, path, mode):
    out = subprocess.run([binary, "--workload", path, "--engine", engine, "--mode", mode,
                          "--trace-profile", "-"], capture_output=True, text=True)
    if out.returncode != 0 or not out.stdout.strip():
        return None
    return json.loads(out.stdout.strip().splitlines()[-1])


def best_wall(binary, engine, path, mode, runs=5):
    walls = []
    for _ in range(runs):
        p = profile(binary, engine, path, mode)
        if p:
            walls.append(p["wall_ns"])
    return min(walls) if walls else 0


def main():
    args = sys.argv[1:]
    mode, peer = "warm", "guillotine-cpp"
    while args and args[0].startswith("--"):
        if args[0] == "--mode":
            mode = args[1]
        elif args[0] == "--peer":
            peer = args[1]
        args = args[2:]
    peer_bin = f"/tmp/bins/{peer}-bench"
    for name in args:
        path = f"{SUITE}/{name}.json"
        a = profile(X86, "guillotine-x86", path, mode)
        b = profile(peer_bin, peer, path, mode)
        if not a:
            print(name, "x86 profile failed")
            continue
        aw = best_wall(X86, "guillotine-x86", path, mode)
        bw = best_wall(peer_bin, peer, path, mode) if b else 0
        ops = max(1, a["total_evm_ops"])
        print(f"\n{name} [{mode}] ops={a['total_evm_ops']} gas={a['gas_used']}")
        print(f"  x86: wall={aw} ns/op={aw/ops:.2f} disp={a['total_dispatches']} t0={a['tier0_ops']} "
              f"promo={a['tier_promotions']} blocks={a['blocks_compiled']} proofs={a['jumpdest_proofs']} compile_ns={a['compile_ns']}")
        if b:
            print(f"  {peer[11:]}: wall={bw} ns/op={bw/ops:.2f} disp={b['total_dispatches']} t0={b['tier0_ops']} "
                  f"promo={b['tier_promotions']} blocks={b['blocks_compiled']}  ratio x86/peer={aw/max(1,bw):.2f}")
            print("  peer fusions:", " ".join(f"{n}:{c}" for n, c in b["top_fusions"][:8]))
        print("  x86 fusions: ", " ".join(f"{n}:{c}" for n, c in a["top_fusions"][:8]))
        print("  opcodes:", " ".join(f"{n}:{c}" for n, c in a["top_opcodes"][:10]))
        print("  trigrams:", " ".join(f"{n}:{c}" for n, c in a["top_trigrams"][:6]))


main()
