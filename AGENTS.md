# `evmts/guillotine-x86` — Agent Instructions

Open-source **RAW x86-64 ASSEMBLY ONLY (hosted in Zig 0.17.1)** implementation of the **Guillotine EVM interpreter** — targeting the absolute x86-64 hardware speed-of-light ceiling!

## Hard Rules
1. **ENTIRE EVM INTERPRETER IN RAW x86-64 ASSEMBLY INSIDE ZIG:**
   - Hosted in a clean **Zig 0.17.1** project (`build.zig` + `zig build`), where **EVERY hot EVM interpreter component is written directly in hand-crafted x86-64 assembly** (`.s` / `.S` assembly files compiled by `exe.addAssemblyFile(...)` AND/OR Zig `comptime { asm (...) }` / `asm volatile`!).
   - Specifically, ALL of the following MUST be hand-written raw x86-64 assembly:
     - **Direct-threaded Tier 1 dispatch engine** with ZERO function prologue/epilogue overhead: pin ALL hot state permanently in dedicated x86-64 general-purpose registers across the entire execution frame!
       - Example pinned register ABI (customize for max speed!):
         - `r8, r9, r10, r11` = Top-of-Stack (TOS) 256-bit word (4×64-bit limbs permanently in hardware registers!)
         - `rbx` = EVM stack pointer (`sp`, growing cleanly on a contiguous per-thread stack slab)
         - `r12` = dispatch schedule instruction pointer (`ip`, advancing by 8 bytes per item; next-op dispatch is literally `mov rax, [r12]; add r12, 8; jmp rax` or direct `jmp [r12]`!)
         - `r13` = remaining `gas` (64-bit signed/unsigned register; basic-block `BEGIN` does `sub r13, imm; jb oog` in 2 cycles!)
         - `r14` = `FrameCtx*` pointer (memory base/len, calldata, code, slot table, journal)
         - `r15` = scratch / memory base pointer (keeps `MLOAD`/`MSTORE` single-cycle indexed!)
         - `rax, rcx, rdx, rsi, rdi, rbp` = 6 free scratch/mul/div/shift registers (note: `rdx` for BMI2 `mulx`!)
     - **Tier 0 cold baseline interpreter** in raw x86-64 assembly (with AVX2 `vpcmpeqb` / `vpmovmskb` 32-byte local JUMPDEST backstep proof in raw asm!).
     - **ALL 256-bit arithmetic & bitwise opcodes in raw x86-64 assembly**:
       - `ADD`/`SUB` with `add`/`adc`/`sbb` carry chain (zero branches!)
       - `MUL` with BMI2/ADX `mulx`/`adcx`/`adox` dual-carry-chain column-wise 4×4 multiply! (Use `x86-64-v3` baseline: AVX2 + BMI1 + BMI2 + LZCNT/TZCNT — NO AVX-512 so binary runs on ALL Cloudflare AMD EPYC & Intel CPUs without `SIGILL`!)
       - `DIV`/`MOD`/`SDIV`/`SMOD` with single-limb `divq` + reciprocal multiply + Knuth D in raw asm!
       - `ADDMOD`/`MULMOD` native 512-bit reduction in raw asm (ZERO GMP calls!)
       - `SHL`/`SHR`/`SAR`/`CLZ` (`lzcnt`!)/`SIGNEXTEND`/`BYTE`/`LT`/`GT`/`SLT`/`SGT`/`EQ`/`ISZERO` in raw asm!
     - **Superinstruction fusion handlers in raw x86-64 assembly**: `MLOAD+PUSH+SAR`, `DUP+ADD+MLOAD`, `DUP1+SWAP2+MUL`, `DUP+DUP+LT+static-JUMPI`, `PUSH+SWAP1+DIV` (precomputed reciprocal!), `PUSH+ADD/SUB/MUL/AND/SHL/SHR/MSTORE/MLOAD`, `ISZERO+PUSH+JUMPI`, `AND_MASK160`, `SWAP1+POP`, `POP` runs!
     - **Keccak-f[1600] in raw x86-64 assembly** (unrolled 24-round scalar/BMI1 `andn` + fixed-width 32B/64B + empty-input constant!)
     - **Hot `MLOAD`/`MSTORE` (`movbe`!) + inline `SLOAD`/`TLOAD`/`TSTORE` slot-memo probe in raw x86-64 assembly!**
   - Zig (`src/*.zig`) provides ONLY the thin surrounding host glue: CLI flags, JSON parsing, state DB/MPT/RLP, bytecode Tier 1 analyzer (emitting the raw x86-64 handler address stream!), cold host slow-path callbacks (`CALL`/`CREATE`/`LOG`/storage miss/memory grow/precompile dispatch linking `/opt/evm-deps` + `libgmp` + `libcrypto`).
   - **Target ISA:** `-Dcpu=x86_64_v3` (AVX2 + BMI1 + BMI2 + MOVBE + LZCNT — portable across 100% of Cloudflare containers, ZERO AVX-512 SIGILL!).
2. **Cloudflare Containers ONLY (`./scripts/cf_run.sh`):** NEVER build locally or download EEST fixtures onto the Mac!
3. **Use `jj` ONLY (never raw `git`):** Commit and push directly to `main` via `jj` after every verified milestone.
4. **README Notice (REQUIRED):** Near the top of `README.md`, clearly state that `guillotine-x86` passes all official Ethereum state tests (66,652/66,652 EEST `tests@v21.0.3`, Frontier–Osaka), is written in raw x86-64 assembly hosted by Zig 0.17.1, is primarily used as an experimental speed-of-light testbed to help improve the official Zig Guillotine EVM (`https://github.com/evmts/guillotine`), and anyone is welcome to fork it.
5. **Cross-Fleet Knowledge & Canonical Tracing:** Read `/tmp/guillotine-cf/FLEET_BOARD.md` completely! Implement BOTH `--trace <path|->` (EIP-3155 NDJSON) and `--trace-profile <path|->` (structured performance/fusion JSON) in `guillotine-x86-bench` with ZERO overhead when disabled.

## Milestones
1. Complete raw x86-64 assembly Guillotine EVM hosted in Zig 0.17.1 + unit tests (incl. GMP-differential 256-bit asm tests!) passing on Cloudflare.
2. Parallel `guillotine-x86-eest` runner passing **66,652 / 66,652** EEST `tests@v21.0.3` Frontier–Osaka cases on Cloudflare (adaptive + Tier 0 + Tier 1).
3. `guillotine-x86-bench` CLI with exact JSON contract + `--trace` + `--trace-profile`, verified at **90 / 90 exact parity** vs Zig `/tmp/bins/guillotine-compare`.
4. Ruthless x86-64 microarchitectural optimization (register-pinned direct-threaded dispatch, zero-stall scalar stack ops, `mulx`/`movbe`/`lzcnt`/AVX2 JUMPDEST, per-region lazy compilation, unified 1-probe slot memo, direct RLP logs, pushing PAST `guillotine-cpp` `1.58x` toward **2.0x+ vs Zig!**) + `BENCHMARKS.md` + `README.md` pushed to `main` via `jj`.
