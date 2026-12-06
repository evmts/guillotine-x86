// BLAKE2b F rounds (EIP-152) in raw x86-64 AVX2.
//
// The 16-word working vector lives in four ymm rows: a = v0..v3 (ymm0),
// b = v4..v7 (ymm1), c = v8..v11 (ymm2), d = v12..v15 (ymm3). One round runs
// the four column G functions in parallel, rotates rows a, c and d so the
// diagonals line up as columns, runs four more G functions, and rotates back.
// Row b stays put: it is the last value each G step produces, so keeping
// the lane-crossing vpermq off it keeps the permute latency off the
// critical path. Diagonal lane j then holds G(v[(j+3)%4], v[4+j], ...),
// which is diagonal G number (j+3)%4.
// The host resolves the sigma permutation into a table of ten 128-byte rows:
// for round r the message words are row r at +0 (column x), +32 (column y),
// +64 (diagonal x) and +96 (diagonal y), so each round loads four vectors.

// Half of a G step across four lanes: x and y are offsets into the row.
.macro BLAKE_G x, y
    vpaddq ymm0, ymm0, [rcx + \x]
    vpaddq ymm0, ymm0, ymm1
    vpxor ymm3, ymm3, ymm0
    vpshufd ymm3, ymm3, 0xb1            // ror 32
    vpaddq ymm2, ymm2, ymm3
    vpxor ymm1, ymm1, ymm2
    vpshufb ymm1, ymm1, ymm14           // ror 24
    vpaddq ymm0, ymm0, [rcx + \y]
    vpaddq ymm0, ymm0, ymm1
    vpxor ymm3, ymm3, ymm0
    vpshufb ymm3, ymm3, ymm15           // ror 16
    vpaddq ymm2, ymm2, ymm3
    vpxor ymm1, ymm1, ymm2
    vpsrlq ymm4, ymm1, 63               // ror 63 = rol 1
    vpaddq ymm1, ymm1, ymm1
    vpor ymm1, ymm1, ymm4
.endm

// void gx_blake2b_rounds(u64 v[16] /*rdi*/, const u64 *rows /*rsi*/, u32 rounds /*edx*/)
// C ABI. Runs `rounds` rounds on v in place. rows holds min(rounds, 10)
// message rows; round r reads row r mod 10.
    .globl gx_blake2b_rounds
    .type gx_blake2b_rounds, @function
    .p2align 5
gx_blake2b_rounds:
    test edx, edx
    jz 2f
    vmovdqu ymm0, [rdi]
    vmovdqu ymm1, [rdi+32]
    vmovdqu ymm2, [rdi+64]
    vmovdqu ymm3, [rdi+96]
    vmovdqu ymm14, [rip + blake_ror24]
    vmovdqu ymm15, [rip + blake_ror16]
    mov rcx, rsi
    lea r8, [rsi + 1280]
    .p2align 5
1:
    BLAKE_G 0, 32
    vpermq ymm0, ymm0, 0x93             // a = v3 v0 v1 v2
    vpermq ymm3, ymm3, 0x4e             // d = v14 v15 v12 v13
    vpermq ymm2, ymm2, 0x39             // c = v9 v10 v11 v8
    BLAKE_G 64, 96
    vpermq ymm0, ymm0, 0x39
    vpermq ymm3, ymm3, 0x4e
    vpermq ymm2, ymm2, 0x93
    add rcx, 128
    cmp rcx, r8
    cmovae rcx, rsi
    dec edx
    jnz 1b
    vmovdqu [rdi], ymm0
    vmovdqu [rdi+32], ymm1
    vmovdqu [rdi+64], ymm2
    vmovdqu [rdi+96], ymm3
    vzeroupper
2:
    ret
    .size gx_blake2b_rounds, . - gx_blake2b_rounds

    .section .rodata
    .p2align 5
blake_ror24:
    .byte 3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10
    .byte 3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10
blake_ror16:
    .byte 2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9
    .byte 2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9
    .text
