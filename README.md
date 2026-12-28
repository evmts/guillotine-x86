# `guillotine-x86`

> **Note:** This EVM passes 100% of the official Ethereum state tests (66,652 / 66,652 EEST `tests@v21.0.3`, Frontier through Osaka). It is written in raw x86-64 assembly hosted by Zig 0.17.1. Its primary purpose is as an experimental speed-of-light testbed to benchmark, cross-pollinate optimizations, and help improve the official Zig implementation ([`evmts/guillotine`](https://github.com/evmts/guillotine)). It is MIT-licensed: anyone is welcome to fork it and build on it.

`guillotine-x86` is the Guillotine EVM interpreter with every hot component hand-written in x86-64 assembly. Zig 0.17.1 supplies only the host glue: CLI, JSON, state, trie, the Tier 1 analyzer, cold host callbacks and precompile wrappers.

## Status

All results are from Cloudflare Containers (AMD EPYC, 4 vCPU), built with `-Dcpu=x86_64_v3`. See [BENCHMARKS.md](BENCHMARKS.md) for method and per-workload numbers.

| Check | Result |
|---|---|
| EEST `tests@v21.0.3`, adaptive tiers | 66,652 / 66,652 |
| EEST `tests@v21.0.3`, Tier 0 only (`--tier 0`) | 66,652 / 66,652 |
| EEST `tests@v21.0.3`, Tier 1 only (`--tier 1`) | 66,652 / 66,652 |
| Parity with Zig `guillotine-compare`, 45 workloads, warm and cold | 90 / 90 exact (success, gas, output) |
| Unit tests: Keccak differential, tier switching, GMP-differential 256-bit arithmetic through every handler form | pass |
| Precompile tests with known answers and library cross-checks | pass |
| Canonical `--trace` and `--trace-profile` checks (`tests/trace.py`) | pass |
| 214-workload fleet composite vs Zig Guillotine | **2.272× warm, 2.151× cold** (C++ port in the same run: 1.521×, 1.464×) |
| 45-workload suite vs Zig Guillotine, geomean | 1.828× warm, 1.609× cold |

## Design

```
                       one frame of EVM execution
  ┌────────────────────────────────────────────────────────────────────┐
  │  r8  r9  r10 r11   top-of-stack word, limb 0 .. limb 3             │
  │  rbx               EVM stack pointer (home slot of the top word)   │
  │  r12               schedule ip: 8-byte items, handler address first│
  │  r13               gas remaining                                   │
  │  r14               FrameCtx*                                       │
  │  r15               EVM memory base                                 │
  │  rax rcx rdx rsi rdi rbp   scratch (rbp is the pc in Tier 0)       │
  └────────────────────────────────────────────────────────────────────┘

   bytecode ──▶ Tier 0 (cold)                  Tier 1 (hot regions)
                decode, check, run one op      ┌──────────────────────┐
                per loop; AVX2 JUMPDEST proof  │ BEGIN  gas+stack once│
                      │                        │ handler ─▶ handler ─▶│
                      │ 3rd visit to a target  │   add r12, 8         │
                      └───────────────────────▶│   jmp [r12]          │
                        analyzer emits the     └──────────────────────┘
                        handler-address stream   no prologue, no epilogue
```

- **Tier 1** is direct-threaded. The analyzer (`src/analysis.zig`) compiles one region at a time into a flat stream of handler addresses with inline operands. Each basic block starts with one `BEGIN` item that validates the stack with a single compare and charges the block's static gas with a single subtract. A handler ends with `add r12, 8; jmp [r12]`.
- **Tier 0** runs cold code instruction by instruction with no analysis. A jump target is proved to start an instruction by a local backstep: one AVX2 compare per 32 bytes, never a scan from offset zero. A frame switches tiers at jumps, in both directions.
- **Static jumps** resolve through a map once, then the schedule item rewrites itself to a direct twin, so a taken jump costs one load.
- **256-bit arithmetic**: `add/adc/sbb` chains; `mulx` 4x4 multiply with 64-bit fast shapes; `divq` per limb and Knuth D; ADDMOD by conditional subtraction; MULMOD by Barrett reduction with a cached reciprocal and `mulx/adcx/adox` products held in registers; `shlx/shrx` shifts; `lzcnt` CLZ; EXP by squaring in registers.
- **Superinstructions**: PUSH+OP, DUPn+OP, SWAPn+OP and PUSH+SWAP1+OP for 19 binary operations (any PUSH width), compare+JUMPI, DUP+DUP+compare+JUMPI, loop countdown, MLOAD+PUSH+SAR, DUP+ADD+MLOAD, DUP1+SWAP2+MUL/ADD, PUSH+SWAP1+DIV, PUSH+MLOAD/MSTORE, AND with a 160-bit mask, SWAPn+POP, POP runs, PUSH+PUSH.
- **Keccak-f[1600]** in scalar BMI1/BMI2 assembly, with fixed 32- and 64-byte paths, the empty-input constant, and an exact-match per-thread memo for 32- and 64-byte inputs.
- **Memory and storage**: `movbe` MLOAD/MSTORE; SLOAD/TLOAD/TSTORE probe a slot memo inline and fall back to the host on a miss.
- **No AVX-512.** The binary needs x86-64-v3 (AVX2, BMI1, BMI2, MOVBE, LZCNT) plus ADX.

## Layout

| Path | Contents |
|---|---|
| `src/asm/defs.inc` | Register ABI, FrameCtx offsets, dispatch macros |
| `src/asm/vm.inc` | Frame entry, Tier 0 loop, block headers, stack, control flow, memory, storage memo probe, KECCAK256 memo, fusions, AVX2 JUMPDEST proof, handler table |
| `src/asm/arith.inc` | 256-bit arithmetic, comparison, bitwise and shift handlers in every fused form |
| `src/asm/keccak.inc` | Keccak-f[1600] and Keccak-256 |
| `src/asm/pre.inc` | BLAKE2b F kernel |
| `src/analysis.zig` | Tier 1 analyzer: regions, fusion, block gas and stack facts |
| `src/host.zig` | Frame setup and cold host callbacks (CALL, CREATE, LOG, SSTORE, copies) |
| `src/evm.zig`, `src/trie.zig`, `src/tx.zig`, `src/json.zig` | State, journal, MPT/RLP, transaction validation, JSON |
| `src/pre.zig` | Precompile wrappers over libsecp256k1, mcl, blst, GMP and OpenSSL |
| `src/eest.zig`, `src/bench.zig`, `src/trace.zig` | State-test runner, benchmark CLI, tracing |
| `src/tests.zig`, `src/pre_test.zig`, `tests/trace.py` | Tests |

## Build and test

Everything builds and runs in Cloudflare Containers through `scripts/cf_run.sh`. Nothing is built locally.

```sh
# Unit and precompile tests
./scripts/cf_run.sh 'zig build -Dcpu=x86_64_v3 && ./zig-out/bin/guillotine-x86-tests && ./zig-out/bin/guillotine-x86-pre-tests'

# All 66,652 EEST cases, in each tier mode
NEED_EEST=1 ./scripts/cf_run.sh 'zig build -Dcpu=x86_64_v3 && for t in adaptive 0 1; do ./zig-out/bin/guillotine-x86-eest --dir $EEST_DIR --threads 4 --tier $t; done'

# Trace checks and 90/90 parity against Zig Guillotine
NEED_BENCH=1 ./scripts/cf_run.sh 'zig build -Dcpu=x86_64_v3 && python3 tests/trace.py && python3 scripts/compare.py warm cold'

# 214-workload fleet benchmark against Zig Guillotine and the C++ port
NEED_HILLCLIMB=1 PEER_BINS=guillotine-cpp ./scripts/cf_run.sh 'zig build -Dcpu=x86_64_v3 && ./scripts/fleet.sh'
```

## Benchmark CLI

```sh
guillotine-x86-bench --workload w.json --engine guillotine-x86 --mode warm|cold \
    [--warmup N] [--min-samples N] [--max-samples N] [--target-ms N] [--tier 0|1|adaptive]
```

It prints one JSON line:

```json
{"status":"ok","engine":"guillotine-x86","mode":"warm","workload":"...","success":true,"gas_used":12345,"output_hex":"0x...","median_ns":1.0,"mean_ns":1.0,"p95_ns":1,"samples":15}
```

Warm samples keep schedules and the per-thread caches, like a long-lived EVM. Cold samples start with no schedules and reset the KECCAK memo and the MULMOD reciprocal first, like a freshly constructed one.

### Tracing

- `--trace <path|->` runs the workload once in Tier 0 and writes one EIP-3155 NDJSON line per opcode, then a summary record.
- `--trace-profile <path|->` times the normal interpreter, then replays with profile schedules that carry a counting item before every handler, and writes one JSON object with dispatch, tier, fusion, opcode and trigram counters.

Neither mode adds a branch to the timed path: tracing swaps the Tier 0 loop address held in the frame context, and profiling uses separately compiled schedules.

## Limits

- A `World` holds the state for one transaction on one thread. The state-test runner and the benchmark build a fresh world per transaction; there is no block or multi-transaction driver.
- Memory offsets and lengths above 2^32 bytes fail as out of gas without computing the expansion cost. Such an access needs more than 10^13 gas.
- The binary needs x86-64-v3 plus ADX on Linux. There is no fallback for older CPUs and no other operating system target.

## License

MIT. See [LICENSE](LICENSE).

## Checking documented behavior

The [execution tests](src/tests.zig) compare plain and fused arithmetic against reference results. Run the [precompile tests](src/pre_test.zig) in the same container. If either toolchain archive returns HTTP 404, the wrapper builds the native dependencies or installs Zig 0.17.1 from pinned sources. Other download errors stop the build.

Run the selected checks in a Cloudflare Container from the repository root.

```sh
./scripts/cf_run.sh 'zig build -Dcpu=x86_64_v3 && ./zig-out/bin/guillotine-x86-tests && ./zig-out/bin/guillotine-x86-pre-tests'
```

Update this page in the same change as a [linked test](.smithers/doc-tests.json). The [Smithers check](https://github.com/smithersai/action/blob/201f5da6e2334d60b13ad220f33c391a5403cbab/docs/impact.md) on GitHub checks that dependency. Compilation and test execution stay in Cloudflare.
