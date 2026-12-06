# `guillotine-x86`

> **Note:** This EVM is built to pass 100% of the official Ethereum state tests (66,652 / 66,652 EEST `tests@v21.0.3`, Frontier through Osaka), but its primary purpose is as an experimental cross-language testbed to benchmark, cross-pollinate optimizations, and help improve the official Zig implementation ([`evmts/guillotine`](https://github.com/evmts/guillotine)). That said, it is MIT-licensed — feel free to fork and build on it!

Open-source **Raw x86-64 Assembly (hosted in Zig 0.17.1)** implementation of the **Guillotine EVM** interpreter.

## Status

| Check (Cloudflare Containers, `-Dcpu=x86_64_v3`) | Result |
|---|---|
| Unit tests (`guillotine-x86-tests`): Keccak differential, tier switching, GMP-differential 256-bit arithmetic through every handler form | pass (1,251,082 checks) |
| Precompile tests (`guillotine-x86-pre-tests`) | pass |
| EEST `tests@v21.0.3`, adaptive tiers | 66,652 / 66,652 |
| EEST `tests@v21.0.3`, Tier 0 only (`--tier 0`) | 66,652 / 66,652 |
| EEST `tests@v21.0.3`, Tier 1 only (`--tier 1`) | 66,652 / 66,652 |

## Layout

| Path | Contents |
|---|---|
| `src/asm/vm.inc` | Frame entry, Tier 0 loop, block headers, stack, control flow, memory, storage memo probe, fusions, AVX2 JUMPDEST proof, handler table |
| `src/asm/arith.inc` | 256-bit ADD/SUB/MUL (`mulx`), DIV/MOD (`divq`, Knuth D), ADDMOD/MULMOD (512-bit `mulx`/`adcx`/`adox`), EXP, shifts, comparisons |
| `src/asm/keccak.inc` | Keccak-f[1600] and Keccak-256 |
| `src/*.zig` | Host glue only: CLI, JSON, state, MPT/RLP, Tier 1 analyzer, cold host callbacks, precompile wrappers |

## Build and test (Cloudflare only)

```sh
./scripts/cf_run.sh 'zig build -Dcpu=x86_64_v3 && ./zig-out/bin/guillotine-x86-tests && ./zig-out/bin/guillotine-x86-pre-tests'
NEED_EEST=1 ./scripts/cf_run.sh 'zig build -Dcpu=x86_64_v3 && ./zig-out/bin/guillotine-x86-eest --dir $EEST_DIR --threads 4'
```
