# Benchmarks

`guillotine-x86` measured **2.272× Zig Guillotine warm and 2.151× cold** on the 214-workload fleet benchmark, 2.229× overall. The C++ port, the previous fleet leader, measured 1.521× and 1.464× in the same container and the same run.

All numbers come from Cloudflare Containers. Nothing is built or timed locally. Speed is always relative to Zig Guillotine (`guillotine-compare`): above 1.00× is faster than Zig.

## 214-workload fleet

Cloudflare job `04664699d037f894374e2428` ran four engines on four AMD EPYC vCPUs, pinned to one core. The `evm-hillclimb` runner rotated engine order per workload and used three warmups, 7 to 25 samples and a 45 ms target per workload and mode. All 214 workloads agreed on success, gas used and output across the engines; the runner exits nonzero on any mismatch.

| Mode | Engine | Fleet composite | Micro | Combo | Realistic | Flat geomean | Wins vs Zig |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Warm | **guillotine-x86** | **2.272×** | 2.027× | 2.047× | 2.784× | 2.134× | 190/214 |
| Warm | guillotine-cpp | 1.521× | 1.579× | 1.749× | 1.300× | 1.509× | 151/214 |
| Warm | guillotine-c | 1.422× | 1.499× | 1.654× | 1.184× | 1.422× | 143/214 |
| Cold | **guillotine-x86** | **2.151×** | 2.037× | 2.014× | 2.403× | 2.207× | 189/214 |
| Cold | guillotine-cpp | 1.464× | 1.609× | 1.663× | 1.193× | 1.583× | 150/214 |
| Cold | guillotine-c | 1.472× | 1.549× | 1.703× | 1.234× | 1.548× | 153/214 |

The fleet composite is `micro^0.35 × combo^0.30 × realistic^0.35` with per-workload ratios clipped to [0.25, 4]. The overall score is `warm^0.65 × cold^0.35`. Head to head, x86 against C++ is a 1.415× geomean warm (177/214 wins) and 1.394× cold (177/214).

Composites move by about ±5% between containers. Ratios inside one run are the reliable figures. Earlier runs of this same code in other containers measured 1.93× to 2.08× warm and 2.03× to 2.11× cold.

### Confirmation through the fleet script

The bench binary is published to the fleet cache (`cache/guillotine-x86-bin.tzst`, via `PUBLISH_BIN=1 ./scripts/cf_run.sh`). The shared `evm-hillclimb/scripts/cf_hillclimb.sh` then ran it in Cloudflare job `98ff917301d3902c4109b223` with no build step of ours involved:

| Mode | Parity across 4 engines | x86 | C++ | C |
| --- | --- | ---: | ---: | ---: |
| Warm | 100% exact, 214 workloads | 2.205× | 1.623× | 1.453× |
| Cold | 100% exact, 214 workloads | 2.182× | 1.517× | 1.528× |

Overall score for x86 in that job: 2.197×.

### By category (x86 vs Zig, geomean)

| Category | Warm | Cold | | Category | Warm | Cold |
| --- | ---: | ---: | --- | --- | ---: | ---: |
| control | 1.287× | 1.408× | | env | 2.508× | 2.290× |
| arithmetic | 1.349× | 1.419× | | create | 2.513× | 2.533× |
| bitwise | 1.445× | 1.438× | | transient | 2.651× | 2.527× |
| comparison | 1.476× | 1.368× | | storage | 2.931× | 3.323× |
| calldata | 1.492× | 1.497× | | realistic | 3.001× | 2.555× |
| stack | 1.692× | 1.748× | | keccak | 4.059× | 1.355× |
| memory | 1.830× | 3.845× | | eip | 4.853× | 4.760× |
| precompile | 1.970× | 2.633× | | calls | 5.103× | 6.282× |
| combo | 2.149× | 2.075× | | logs | 6.535× | 9.186× |
| bytecode | 2.382× | 2.024× | | | | |

## Warm and cold

- **Warm** samples keep compiled schedules and the per-thread caches (KECCAK256 memo, MULMOD reciprocals) across samples, like a long-lived EVM. The warm KECCAK category is 4.06× because repeated 32- and 64-byte preimages hit the memo.
- **Cold** samples start with no schedules, and the bench CLI calls `gx_cache_reset` before each one, so the memo and the reciprocal cache start empty, like a freshly constructed EVM. The cold KECCAK category is 1.36×: a miss runs the scalar permutation, and x86 loses to Zig on 9 of 12 of those workloads.

Both modes time execution, result capture and rollback. Workload decoding, state setup and result comparison are outside the timed region.

## Where the time went

Fleet composite against Zig, each step measured in its own container run, so compare neighbors, not exact values:

| Step | Warm | Cold |
| --- | ---: | ---: |
| First correct build (generic fused handlers through memory) | 1.357× | 1.470× |
| Fused handlers keep the top word in registers; self-patching static jumps | 1.548× | 1.575× |
| Barrett MULMOD with cached reciprocal; Tier 0 pc in a register; `shlx`/`shrx` shifts | 1.651× | 1.779× |
| Exact-match KECCAK256 memo for 32- and 64-byte inputs | 1.890× | 1.929× |
| Wide PUSH fused with every binary operation; SWAPn+POP; narrow MUL shapes | 1.997× | 2.065× |
| Precompile wrappers (SHA-256 API, BLAKE2b AVX2, Pippenger MSM, KZG, MODEXP paths) | 2.043× | 2.098× |
| Replicated Tier 0 dispatch; loop-aware adoption; per-thread host buffers and slot memo | 2.272× | 2.151× |

## 45-workload cross-EVM suite

Same job. Each workload ran 5 warmups and 15 samples per mode for both engines, pinned to one core. All 90 workload and mode pairs matched Zig on success, gas used and output. Times are medians.

**Warm: 1.828× geomean, 1.599× median, 39/45 wins. Cold: 1.609× geomean, 1.420× median, 37/45 wins.**

| Workload | Gas | Warm x86 | Warm vs Zig | Cold x86 | Cold vs Zig |
| --- | ---: | ---: | ---: | ---: | ---: |
| aggregation_router_v6 | 321,324 | 131.51 µs | 1.17× | 203.76 µs | 1.20× |
| airdrop | 23,435 | 340 ns | 2.35× | 730 ns | 1.34× |
| balancer_vault | 77,348 | 23.76 µs | 1.60× | 57.74 µs | 1.07× |
| bswap64 | 21,986 | 460 ns | 1.46× | 550 ns | 1.82× |
| bswap64_opt | 21,836 | 280 ns | 2.25× | 520 ns | 2.00× |
| burntpix | 92,399,448 | 14.57 ms | 1.39× | 14.09 ms | 1.55× |
| cold_large_contract | 21,036 | 90 ns | 6.22× | 100 ns | 4.60× |
| counter | 43,363 | 260 ns | 2.50× | 240 ns | 3.62× |
| curve_3pool | 55,057 | 5.81 µs | 1.81× | 19.88 µs | 0.62× |
| curve_stableswap | 157,780 | 20.47 µs | 1.27× | 34.88 µs | 1.07× |
| curve_tricrypto2 | 100,307 | 20.46 µs | 0.99× | 51.29 µs | 1.30× |
| deep_call_revert | 745,513 | 3.95 µs | 2.89× | 4.77 µs | 22.48× |
| entry_point_v0_7 | 251,245 | 171.82 µs | 0.90× | 194.07 µs | 0.99× |
| erc20_transfer | 13,529,850 | 879.10 µs | 6.12× | 732.89 µs | 8.20× |
| factorial | 87,203 | 6.09 µs | 1.44× | 6.66 µs | 1.41× |
| fiat_token | 23,445 | 280 ns | 1.75× | 440 ns | 1.82× |
| fibonacci | 84,203 | 6.58 µs | 1.56× | 6.81 µs | 1.86× |
| hash_10k | 2,572,907 | 1.79 ms | 1.54× | 4.03 ms | 0.79× |
| loop_arithmetic | 154,141 | 45.49 µs | 1.14× | 45.85 µs | 1.15× |
| loop_create2_deploy | 1,103,743 | 25.69 µs | 2.04× | 22.71 µs | 2.38× |
| loop_keccak_unique | 199,200 | 41.56 µs | 12.82× | 605.55 µs | 0.86× |
| loop_memory | 143,910 | 23.70 µs | 1.38× | 23.47 µs | 1.42× |
| loop_staticcall | 68,576 | 13.67 µs | 2.00× | 14.38 µs | 1.35× |
| loop_storage | 427,409 | 13.95 µs | 1.42× | 14.28 µs | 1.46× |
| loop_transient_storage | 540,116 | 21.81 µs | 2.95× | 21.87 µs | 2.98× |
| onchain_lm_v2 | 456,640,284 | 108.89 ms | 1.20× | 104.58 ms | 1.27× |
| precompile_bls12_381 | 29,320 | 4.69 µs | 0.75× | 3.54 µs | 0.84× |
| precompile_bn254_pairing | 140,120 | 824.63 µs | 0.79× | 470.80 µs | 1.02× |
| precompile_ecrecover | 25,676 | 57.46 µs | 0.66× | 30.59 µs | 0.75× |
| precompile_kzg | 73,988 | 847.42 µs | 1.20× | 750.87 µs | 1.02× |
| precompile_modexp | 3,699,628 | 1.03 ms | 1.10× | 1.02 ms | 1.08× |
| precompile_p256verify | 30,460 | 47.18 µs | 0.85× | 47.37 µs | 1.09× |
| precompile_sha256 | 61,900 | 700 ns | 1.46× | 670 ns | 1.58× |
| push0_proxy | 23,652 | 130 ns | 3.00× | 190 ns | 2.68× |
| seaport | 24,051 | 180 ns | 6.33× | 650 ns | 2.48× |
| snailtracer | 205,087,902 | 21.53 ms | 1.47× | 22.08 ms | 1.67× |
| succinct_staking | 49,735 | 2.29 µs | 2.17× | 6.00 µs | 3.60× |
| uniswap_v2_pair | 23,568 | 230 ns | 2.91× | 631 ns | 2.22× |
| uniswap_v3_pool | 79,765 | 5.32 µs | 1.30× | 14.32 µs | 0.73× |
| uniswap_v4_pool_manager | 100,521 | 3.73 µs | 1.99× | 10.60 µs | 0.84× |
| univ2_router | 22,601 | 340 ns | 1.91× | 970 ns | 2.11× |
| universal_router | 116,932 | 25.34 µs | 1.60× | 53.39 µs | 1.51× |
| usdc_proxy | 25,644 | 330 ns | 1.70× | 589 ns | 1.73× |
| usdt | 41,285 | 830 ns | 4.51× | 2.59 µs | 1.32× |
| weth | 51,318 | 550 ns | 3.25× | 1.31 µs | 1.73× |

## Known gaps

- **Keccak-f[1600].** The scalar assembly permutation runs a 32-byte hash in 317 ns, the same as the compiler's x86-64-v3 code. The Zig Guillotine binary is built with AVX-512 (`objdump` shows 72,349 `zmm` instructions) and the C++ port is built with `-march=native` on AVX-512 hardware; both hash about 25% faster in the unique-input workloads. This project forbids AVX-512, so cold KECCAK-heavy workloads (`keccak_32b_unique_chain`, `hash_10k`, `loop_keccak_unique`) trail Zig at 0.7× to 0.9×.
- **Curve precompiles.** ECRECOVER (0.7× Zig), BN254 add/mul and pairing, and P256VERIFY call libsecp256k1, mcl and OpenSSL. Zig links faster libraries for these. The gap is in the libraries, not the wrappers.
- **Tier 0.** One-shot execution of straight-line code is at parity with the C++ port's baseline tier and ahead of Zig on most cold workloads, but `stack_basic_block_mega_block` and `bc_cold_push32_fake_jumpdest_wall` cold are still 0.7× of the best engine.
- **Cold calls into large contracts.** `curve_3pool` (0.62×) and `uniswap_v3_pool` cold trail Zig: a single transaction through about 20 KB of code, where neither tier amortizes its setup.
- **`sto_big_prestate_4k`** is 0.5× Zig: 256 cold SLOADs over a 4,096-slot account, dominated by cache misses in the slot table.

## Reproduce

```sh
# Fleet benchmark: Zig reference, the C++ and C ports, and x86 in one container
NEED_HILLCLIMB=1 PEER_BINS=guillotine-cpp,guillotine-c ./scripts/cf_run.sh \
  'zig build -Dcpu=x86_64_v3 && ./scripts/fleet.sh'

# 45-workload suite with parity check, as a Markdown table
NEED_BENCH=1 ./scripts/cf_run.sh \
  'zig build -Dcpu=x86_64_v3 && SAMPLES=15 WARMUP=5 taskset -c 0 python3 scripts/compare.py warm cold > /tmp/c.log; python3 scripts/bench_table.py /tmp/c.log'

# Counters for one workload, x86 beside a peer engine
NEED_HILLCLIMB=1 PEER_BINS=guillotine-cpp ./scripts/cf_run.sh \
  'zig build -Dcpu=x86_64_v3 && python3 scripts/profile_compare.py real_clob_matching_engine_osaka'
```
