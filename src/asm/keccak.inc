// Keccak-f[1600] and Keccak-256 in raw x86-64 (BMI1 andn, BMI2 rorx).
//
// Each round reads the state through rsi and writes the next state through
// rdi, forming one chi row at a time and accumulating the next round's theta
// column parities in r8..r12 as the row is produced. The five theta D words
// sit on the stack, so applying theta is one load-xor per lane.

// One lane of a row: reg = rol(in[i] ^ D[d], k).
.macro KLANE reg, i, d, k
    mov \reg, [rsi + 8*\i]
    xor \reg, [rsp + 8*\d]
    rol \reg, \k
.endm
// Store one chi output and fold it into its column parity.
.macro KOUT y, x, t, acc
    mov [rdi + 8*(5*\y + \x)], \t
  .if \y == 0
    mov \acc, \t
  .else
    xor \acc, \t
  .endif
.endm
.macro KROW y, i0, d0, k0, i1, d1, k1, i2, d2, k2, i3, d3, k3, i4, d4, k4
    KLANE rax, \i0, \d0, \k0
    KLANE rbx, \i1, \d1, \k1
    KLANE rcx, \i2, \d2, \k2
    KLANE rdx, \i3, \d3, \k3
    KLANE rbp, \i4, \d4, \k4
    andn r13, rbx, rcx
    xor r13, rax
  .if \y == 0
    xor r13, [r15]
  .endif
    andn r14, rcx, rdx
    xor r14, rbx
    KOUT \y, 0, r13, r8
    KOUT \y, 1, r14, r9
    andn r13, rdx, rbp
    xor r13, rcx
    andn r14, rbp, rax
    xor r14, rdx
    KOUT \y, 2, r13, r10
    KOUT \y, 3, r14, r11
    andn r13, rax, rbx
    xor r13, rbp
    KOUT \y, 4, r13, r12
.endm
.macro KROUND
    // D[i] = C[i-1] ^ rol(C[i+1], 1), from the parities in r8..r12.
    rorx rax, r9, 63
    xor rax, r12
    mov [rsp], rax
    rorx rax, r10, 63
    xor rax, r8
    mov [rsp+8], rax
    rorx rax, r11, 63
    xor rax, r9
    mov [rsp+16], rax
    rorx rax, r12, 63
    xor rax, r10
    mov [rsp+24], rax
    rorx rax, r8, 63
    xor rax, r11
    mov [rsp+32], rax
    KROW 0,  0,0,0,   6,1,44,  12,2,43,  18,3,21,  24,4,14
    KROW 1,  3,3,28,  9,4,20,  10,0,3,   16,1,45,  22,2,61
    KROW 2,  1,1,1,   7,2,6,   13,3,25,  19,4,8,   20,0,18
    KROW 3,  4,4,27,  5,0,36,  11,1,10,  17,2,15,  23,3,56
    KROW 4,  2,2,62,  8,3,55,  14,4,39,  15,0,41,  21,1,2
.endm

// Permute the 25-lane state at rdi. Clobbers every register but rsp.
    .p2align 5
keccak_f:
    sub rsp, 240
    mov rsi, rdi
    lea rdi, [rsp+40]
    mov r8, [rsi]
    xor r8, [rsi+40]
    xor r8, [rsi+80]
    xor r8, [rsi+120]
    xor r8, [rsi+160]
    mov r9, [rsi+8]
    xor r9, [rsi+48]
    xor r9, [rsi+88]
    xor r9, [rsi+128]
    xor r9, [rsi+168]
    mov r10, [rsi+16]
    xor r10, [rsi+56]
    xor r10, [rsi+96]
    xor r10, [rsi+136]
    xor r10, [rsi+176]
    mov r11, [rsi+24]
    xor r11, [rsi+64]
    xor r11, [rsi+104]
    xor r11, [rsi+144]
    xor r11, [rsi+184]
    mov r12, [rsi+32]
    xor r12, [rsi+72]
    xor r12, [rsi+112]
    xor r12, [rsi+152]
    xor r12, [rsi+192]
    lea r15, [rip + keccak_rc]
1:
    KROUND
    xchg rsi, rdi
    add r15, 8
    KROUND
    xchg rsi, rdi
    add r15, 8
    lea r13, [rip + keccak_rc_end]
    cmp r15, r13
    jne 1b
    add rsp, 240
    ret

// void gx_keccak256(const u8 *data /*rdi*/, size_t len /*rsi*/, u8 out[32] /*rdx*/)
// C ABI. Fast paths: the empty input is a constant, and 32- and 64-byte
// inputs are placed and padded directly.
    .globl gx_keccak256
    .type gx_keccak256, @function
    .p2align 5
gx_keccak256:
    test rsi, rsi
    jnz 1f
    vmovdqu ymm0, [rip + keccak_empty]
    vmovdqu [rdx], ymm0
    vzeroupper
    ret
1:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    // state [rsp, rsp+200), data rsp+200, len rsp+208, out rsp+216
    sub rsp, 232
    mov [rsp+216], rdx
    vpxor xmm0, xmm0, xmm0
    vmovdqu [rsp], ymm0
    vmovdqu [rsp+32], ymm0
    vmovdqu [rsp+64], ymm0
    vmovdqu [rsp+96], ymm0
    vmovdqu [rsp+128], ymm0
    vmovdqu [rsp+160], ymm0
    mov qword ptr [rsp+192], 0
    cmp rsi, 32
    je .Lk32
    cmp rsi, 64
    je .Lk64
    cmp rsi, 136
    jb .Lktail
.Lkblock:
    vmovdqu ymm0, [rdi]
    vpxor ymm0, ymm0, [rsp]
    vmovdqu [rsp], ymm0
    vmovdqu ymm0, [rdi+32]
    vpxor ymm0, ymm0, [rsp+32]
    vmovdqu [rsp+32], ymm0
    vmovdqu ymm0, [rdi+64]
    vpxor ymm0, ymm0, [rsp+64]
    vmovdqu [rsp+64], ymm0
    vmovdqu ymm0, [rdi+96]
    vpxor ymm0, ymm0, [rsp+96]
    vmovdqu [rsp+96], ymm0
    mov rax, [rdi+128]
    xor [rsp+128], rax
    add rdi, 136
    sub rsi, 136
    mov [rsp+200], rdi
    mov [rsp+208], rsi
    vzeroupper
    mov rdi, rsp
    call keccak_f
    mov rdi, [rsp+200]
    mov rsi, [rsp+208]
    cmp rsi, 136
    jae .Lkblock
.Lktail:
    xor ecx, ecx
2:
    lea rax, [rcx+8]
    cmp rax, rsi
    ja 3f
    mov rax, [rdi+rcx]
    xor [rsp+rcx], rax
    add rcx, 8
    jmp 2b
3:
    cmp rcx, rsi
    jae 4f
    movzx eax, byte ptr [rdi+rcx]
    xor [rsp+rcx], al
    inc rcx
    jmp 3b
4:
    xor byte ptr [rsp+rsi], 1
    xor byte ptr [rsp+135], 0x80
.Lkfinal:
    vzeroupper
    mov rdi, rsp
    call keccak_f
    mov rdx, [rsp+216]
    vmovdqu ymm0, [rsp]
    vmovdqu [rdx], ymm0
    vzeroupper
    add rsp, 232
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.Lk32:
    vmovdqu ymm0, [rdi]
    vmovdqu [rsp], ymm0
    mov qword ptr [rsp+32], 1
    mov rax, 0x8000000000000000
    mov [rsp+128], rax
    jmp .Lkfinal
.Lk64:
    vmovdqu ymm0, [rdi]
    vmovdqu ymm1, [rdi+32]
    vmovdqu [rsp], ymm0
    vmovdqu [rsp+32], ymm1
    mov qword ptr [rsp+64], 1
    mov rax, 0x8000000000000000
    mov [rsp+128], rax
    jmp .Lkfinal
    .size gx_keccak256, . - gx_keccak256

    .section .rodata
    .p2align 6
keccak_rc:
    .quad 0x0000000000000001, 0x0000000000008082, 0x800000000000808a
    .quad 0x8000000080008000, 0x000000000000808b, 0x0000000080000001
    .quad 0x8000000080008081, 0x8000000000008009, 0x000000000000008a
    .quad 0x0000000000000088, 0x0000000080008009, 0x000000008000000a
    .quad 0x000000008000808b, 0x800000000000008b, 0x8000000000008089
    .quad 0x8000000000008003, 0x8000000000008002, 0x8000000000000080
    .quad 0x000000000000800a, 0x800000008000000a, 0x8000000080008081
    .quad 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
keccak_rc_end:
keccak_empty:
    .byte 0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c
    .byte 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0
    .byte 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b
    .byte 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70
    .text
