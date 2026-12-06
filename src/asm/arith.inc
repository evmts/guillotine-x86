// 256-bit arithmetic, comparison, bitwise and shift handlers.
//
// Every binary operation has one core that takes operand `a` in the top-word
// registers r8..r11 and operand `b` as four limbs at [rsi], leaves the result
// in r8..r11 and dispatches the next item. `a` is the operand nearer the top
// of the EVM stack. Five entry points feed each core:
//   op_X    plain opcode
//   imm_X   PUSH k, X            a = k,            b = top
//   dup_X   DUPn, X              a = n-th word,    b = top
//   swap_X  SWAPn, X             a = n-th below,   b = word below top
//   rimm_X  PUSH k, SWAP1, X     a = top,          b = k

.macro PLAIN name
HANDLER op_\name
    lea rsi, [rbx-32]
    sub rbx, 32
    jmp core_\name
.endm

// Generic fused entries. The operand word of DUPn+OP holds (1-n)*32 and of
// SWAPn+OP holds -32n, so the n-th word is one lea away. `rcore_X` is the
// core with the operands reversed: `a` at [rsi], `b` in the top registers.
// Routing PUSH+OP and DUPn+OP through it keeps the top word in registers
// instead of bouncing it through its home slot.
.macro GEN_IMM name
HANDLER imm_\name
    mov eax, [r12+8]
    mov [r14+S_B], rax
    mov qword ptr [r14+S_B+8], 0
    mov qword ptr [r14+S_B+16], 0
    mov qword ptr [r14+S_B+24], 0
    lea rsi, [r14+S_B]
    add r12, 8
    jmp rcore_\name
.endm
.macro GEN_DUP name
HANDLER dup_\name
    movsxd rax, dword ptr [r12+8]
    lea rsi, [rbx+rax]
    add r12, 8
    test eax, eax
    jnz rcore_\name
    // DUP1: both operands are the top word.
    HOME
    jmp rcore_\name
.endm
.macro GEN_SWAP name
HANDLER swap_\name
    movsxd rax, dword ptr [r12+8]
    add r12, 8
    cmp eax, -32
    je 1f
    lea rsi, [rbx+rax]
    mov rax, [rsi]
    mov rcx, [rsi+8]
    mov rdx, [rsi+16]
    mov rdi, [rsi+24]
    mov [rsi], r8
    mov [rsi+8], r9
    mov [rsi+16], r10
    mov [rsi+24], r11
    mov r8, rax
    mov r9, rcx
    mov r10, rdx
    mov r11, rdi
    lea rsi, [rbx-32]
    sub rbx, 32
    jmp core_\name
1:
    // SWAP1: the swapped slot dies with the pop, so only the operand
    // order changes.
    lea rsi, [rbx-32]
    sub rbx, 32
    jmp rcore_\name
.endm
.macro GEN_RIMM name
HANDLER rimm_\name
    mov eax, [r12+8]
    mov [r14+S_B], rax
    mov qword ptr [r14+S_B+8], 0
    mov qword ptr [r14+S_B+16], 0
    mov qword ptr [r14+S_B+24], 0
    lea rsi, [r14+S_B]
    add r12, 8
    jmp core_\name
.endm
// Reverse core for operations with no cheap reversed form: move `a` into
// the registers and `b` into scratch, then run the forward core.
.macro RCORE_SWAP name
HANDLER rcore_\name
    mov rax, [rsi]
    mov rcx, [rsi+8]
    mov rdx, [rsi+16]
    mov rdi, [rsi+24]
    mov [r14+S_B], r8
    mov [r14+S_B+8], r9
    mov [r14+S_B+16], r10
    mov [r14+S_B+24], r11
    mov r8, rax
    mov r9, rcx
    mov r10, rdx
    mov r11, rdi
    lea rsi, [r14+S_B]
    jmp core_\name
.endm

.macro NEG256 a0, a1, a2, a3
    not \a0
    not \a1
    not \a2
    not \a3
    add \a0, 1
    adc \a1, 0
    adc \a2, 0
    adc \a3, 0
.endm
.macro SETBOOL cc
    set\cc al
    movzx r8d, al
    ZERO_HI
.endm

// ---- ADD / SUB: one carry chain, no branches ----
HANDLER op_ADD
    add r8, [rbx-32]
    adc r9, [rbx-24]
    adc r10, [rbx-16]
    adc r11, [rbx-8]
    lea rbx, [rbx-32]
    NEXT
HANDLER core_ADD
    add r8, [rsi]
    adc r9, [rsi+8]
    adc r10, [rsi+16]
    adc r11, [rsi+24]
    NEXT
HANDLER op_SUB
    sub r8, [rbx-32]
    sbb r9, [rbx-24]
    sbb r10, [rbx-16]
    sbb r11, [rbx-8]
    lea rbx, [rbx-32]
    NEXT
HANDLER core_SUB
    sub r8, [rsi]
    sbb r9, [rsi+8]
    sbb r10, [rsi+16]
    sbb r11, [rsi+24]
    NEXT
// [rsi] - top
HANDLER rcore_SUB
    mov rax, [rsi]
    sub rax, r8
    mov r8, rax
    mov rax, [rsi+8]
    sbb rax, r9
    mov r9, rax
    mov rax, [rsi+16]
    sbb rax, r10
    mov r10, rax
    mov rax, [rsi+24]
    sbb rax, r11
    mov r11, rax
    NEXT
    .set rcore_ADD, core_ADD
HANDLER imm_ADD
    mov eax, [r12+8]
    add r8, rax
    adc r9, 0
    adc r10, 0
    adc r11, 0
    NEXT2
    .set rimm_ADD, imm_ADD
HANDLER dup_ADD
    movsxd rax, dword ptr [r12+8]
    test eax, eax
    jz 1f
    add r8, [rbx+rax]
    adc r9, [rbx+rax+8]
    adc r10, [rbx+rax+16]
    adc r11, [rbx+rax+24]
    NEXT2
1:
    add r8, r8
    adc r9, r9
    adc r10, r10
    adc r11, r11
    NEXT2
// k - top
HANDLER imm_SUB
    mov eax, [r12+8]
    sub rax, r8
    mov r8, rax
    mov eax, 0
    sbb rax, r9
    mov r9, rax
    mov eax, 0
    sbb rax, r10
    mov r10, rax
    mov eax, 0
    sbb rax, r11
    mov r11, rax
    NEXT2
// top - k
HANDLER rimm_SUB
    mov eax, [r12+8]
    sub r8, rax
    sbb r9, 0
    sbb r10, 0
    sbb r11, 0
    NEXT2
// n-th word - top
HANDLER dup_SUB
    movsxd rax, dword ptr [r12+8]
    test eax, eax
    jz 1f
    mov rcx, [rbx+rax]
    sub rcx, r8
    mov r8, rcx
    mov rcx, [rbx+rax+8]
    sbb rcx, r9
    mov r9, rcx
    mov rcx, [rbx+rax+16]
    sbb rcx, r10
    mov r10, rcx
    mov rcx, [rbx+rax+24]
    sbb rcx, r11
    mov r11, rcx
    NEXT2
1:
    xor r8d, r8d
    ZERO_HI
    NEXT2

// ---- MUL ----
// r8..r11 = low 256 bits of r8..r11 * b, where b0..b3 are memory or
// register operands. BMI2 mulx keeps the flags free for the carry chain; the
// four terms that only reach limb 3 use imul. Clobbers rax rcx rdx rdi rbp.
.macro MUL4 b0, b1, b2, b3
    mov rdx, r8
    mulx rax, rcx, \b0
    imul r11, \b0
    mulx rdi, rbp, \b1
    add rax, rbp
    adc rdi, 0
    mulx rbp, r8, \b2
    add rdi, r8
    adc rbp, 0
    add r11, rbp
    imul rdx, \b3
    add r11, rdx
    mov rdx, r9
    mulx rbp, r8, \b0
    add rax, r8
    adc rdi, rbp
    adc r11, 0
    mulx rbp, r8, \b1
    add rdi, r8
    adc r11, rbp
    imul rdx, \b2
    add r11, rdx
    mov rdx, r10
    mulx rbp, r8, \b0
    add rdi, r8
    adc r11, rbp
    imul rdx, \b1
    add r11, rdx
    mov r8, rcx
    mov r9, rax
    mov r10, rdi
.endm
// top *= [rsi], choosing the cheapest of three shapes: a 64-bit [rsi], a
// 64-bit top, or the general 4x4 product. Clobbers rax rcx rdx rdi.
.macro MUL_ANY
    mov rax, [rsi+8]
    or rax, [rsi+16]
    or rax, [rsi+24]
    jnz 2f
    mov rdx, [rsi]
    mulx rax, r8, r8
    mulx rcx, r9, r9
    imul r11, rdx
    add r9, rax
    mulx rax, r10, r10
    adc r10, rcx
    adc r11, rax
    jmp 9f
2:
    mov rax, r9
    or rax, r10
    or rax, r11
    jnz 3f
    mov rdx, r8
    mulx rax, r8, [rsi]
    mulx rcx, r9, [rsi+8]
    mov r11, rdx
    imul r11, [rsi+24]
    add r9, rax
    mulx rax, r10, [rsi+16]
    adc r10, rcx
    adc r11, rax
    jmp 9f
3:
    push rbp
    MUL4 [rsi], [rsi+8], [rsi+16], [rsi+24]
    pop rbp
9:
.endm
    .p2align 4
mul_mem:
    MUL_ANY
    ret

HANDLER op_MUL
    lea rsi, [rbx-32]
    sub rbx, 32
HANDLER core_MUL
    MUL_ANY
    NEXT
    .set rcore_MUL, core_MUL
// k * top: one mulx chain.
HANDLER imm_MUL
    mov edx, [r12+8]
    mulx rax, r8, r8
    mulx rcx, r9, r9
    imul r11, rdx
    add r9, rax
    mulx rax, r10, r10
    adc r10, rcx
    adc r11, rax
    NEXT2
    .set rimm_MUL, imm_MUL

// One row of the full 4x4 product: U[i..i+4] += r8..r11 * b[i], with the two
// carry chains of mulx/adcx/adox.
.macro MULROW i
    xor eax, eax
    mov rdx, [rsi + 8*\i]
    mulx rcx, rax, r8
    adox rax, [r14 + S_U + 8*\i]
    mov [r14 + S_U + 8*\i], rax
    mulx rdi, rax, r9
    adcx rax, rcx
    adox rax, [r14 + S_U + 8*\i + 8]
    mov [r14 + S_U + 8*\i + 8], rax
    mulx rcx, rax, r10
    adcx rax, rdi
    adox rax, [r14 + S_U + 8*\i + 16]
    mov [r14 + S_U + 8*\i + 16], rax
    mulx rdi, rax, r11
    adcx rax, rcx
    adox rax, [r14 + S_U + 8*\i + 24]
    mov [r14 + S_U + 8*\i + 24], rax
    mov eax, 0
    adcx rdi, rax
    adox rdi, rax
    mov [r14 + S_U + 8*\i + 32], rdi
.endm
// U[0..8) = r8..r11 * [rsi]. Clobbers rax rcx rdx rdi.
    .p2align 4
mul512:
    xor eax, eax
    mov [r14+S_U], rax
    mov [r14+S_U+8], rax
    mov [r14+S_U+16], rax
    mov [r14+S_U+24], rax
    MULROW 0
    MULROW 1
    MULROW 2
    MULROW 3
    ret

// ---- Division ----
// Knuth algorithm D on the context scratch. U holds m limbs (U[m] is written
// here), V holds n limbs with 2 <= n <= m, V[n-1] != 0. edx = m, ecx = n.
// Writes quotient digits Q[0..m-n] and the remainder, zero-extended to four
// limbs, to R. Clobbers rax rcx rdx rsi rdi r8-r11.
    .p2align 4
knuth:
    push rbx
    push rbp
    push r12
    push r13
    push r15
    lea rsi, [r14+S_U]
    lea rdi, [r14+S_V]
    mov r8d, ecx
    mov r9d, edx
    // Normalize so the top divisor limb has its high bit set.
    lzcnt rcx, [rdi+r8*8-8]
    mov r15, rcx
    lea rax, [r8-1]
1:
    mov rdx, [rdi+rax*8]
    mov rbx, [rdi+rax*8-8]
    shld rdx, rbx, cl
    mov [rdi+rax*8], rdx
    dec rax
    jnz 1b
    shl qword ptr [rdi], cl
    xor edx, edx
    mov rbx, [rsi+r9*8-8]
    shld rdx, rbx, cl
    mov [rsi+r9*8], rdx
    lea rax, [r9-1]
2:
    mov rdx, [rsi+rax*8]
    mov rbx, [rsi+rax*8-8]
    shld rdx, rbx, cl
    mov [rsi+rax*8], rdx
    dec rax
    jnz 2b
    shl qword ptr [rsi], cl
    mov r12, [rdi+r8*8-8]
    mov r13, [rdi+r8*8-16]
    sub r9, r8
.Lkn_digit:
    lea rbp, [rsi+r9*8]
    mov rdx, [rbp+r8*8]
    mov rax, [rbp+r8*8-8]
    cmp rdx, r12
    jae .Lkn_big
    div r12
    mov r10, rax
    mov r11, rdx
    jmp .Lkn_correct
.Lkn_big:
    // The top dividend limb equals the top divisor limb: start from the
    // largest digit. A residue past 64 bits needs no correction.
    mov r10, -1
    mov r11, rax
    add r11, r12
    jc .Lkn_mulsub
.Lkn_correct:
    mov rax, r10
    mul r13
    cmp rdx, r11
    jb .Lkn_mulsub
    ja .Lkn_dec
    cmp rax, [rbp+r8*8-16]
    jbe .Lkn_mulsub
.Lkn_dec:
    dec r10
    add r11, r12
    jnc .Lkn_correct
.Lkn_mulsub:
    xor ebx, ebx
    xor ecx, ecx
3:
    mov rax, [rdi+rcx*8]
    mul r10
    add rax, rbx
    adc rdx, 0
    sub [rbp+rcx*8], rax
    adc rdx, 0
    mov rbx, rdx
    inc rcx
    cmp rcx, r8
    jb 3b
    cmp [rbp+r8*8], rbx
    jae .Lkn_store
    // The estimate was one too large: add the divisor back.
    dec r10
    xor ecx, ecx
    mov rbx, r8
    clc
4:
    mov rax, [rdi+rcx*8]
    adc [rbp+rcx*8], rax
    inc rcx
    dec rbx
    jnz 4b
.Lkn_store:
    mov [r14+S_Q+r9*8], r10
    sub r9, 1
    jnc .Lkn_digit
    // Denormalize the remainder.
    mov rcx, r15
    xor eax, eax
    mov [r14+S_R], rax
    mov [r14+S_R+8], rax
    mov [r14+S_R+16], rax
    mov [r14+S_R+24], rax
    lea rbx, [r8-1]
5:
    cmp rax, rbx
    jae 6f
    mov rdx, [rsi+rax*8]
    mov rbp, [rsi+rax*8+8]
    shrd rdx, rbp, cl
    mov [r14+S_R+rax*8], rdx
    inc rax
    jmp 5b
6:
    mov rdx, [rsi+rbx*8]
    shr rdx, cl
    mov [r14+S_R+rbx*8], rdx
    pop r15
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

// Quotient r8..r11 and remainder R of r8..r11 by the 64-bit divisor rcx != 0,
// one divq per limb from the top. Clobbers rax rdx.
    .p2align 4
div_limb:
    xor edx, edx
    test r11, r11
    jnz 3f
    test r10, r10
    jnz 2f
    test r9, r9
    jnz 1f
    jmp 0f
3:
    mov rax, r11
    div rcx
    mov r11, rax
2:
    mov rax, r10
    div rcx
    mov r10, rax
1:
    mov rax, r9
    div rcx
    mov r9, rax
0:
    mov rax, r8
    div rcx
    mov r8, rax
    mov [r14+S_R], rdx
    xor eax, eax
    mov [r14+S_R+8], rax
    mov [r14+S_R+16], rax
    mov [r14+S_R+24], rax
    ret

// x = r8..r11, y at [rsi]. Leaves the quotient in r8..r11 and the remainder
// in R. Division by zero gives zero for both.
// Clobbers rax rcx rdx rsi rdi.
    .p2align 4
udivrem:
    mov rax, [rsi+8]
    or rax, [rsi+16]
    or rax, [rsi+24]
    jnz .Lud_wide
    mov rcx, [rsi]
    test rcx, rcx
    jnz div_limb
    xor eax, eax
    mov [r14+S_R], rax
    mov [r14+S_R+8], rax
    mov [r14+S_R+16], rax
    mov [r14+S_R+24], rax
    xor r8d, r8d
    ZERO_HI
    ret
.Lud_wide:
    mov rax, r8
    sub rax, [rsi]
    mov rax, r9
    sbb rax, [rsi+8]
    mov rax, r10
    sbb rax, [rsi+16]
    mov rax, r11
    sbb rax, [rsi+24]
    jb .Lud_less
    // y <= x < 2y: the quotient is one. This is the common shape of a
    // near-equal division and needs no digit loop.
    mov rax, r8
    sub rax, [rsi]
    mov rcx, r9
    sbb rcx, [rsi+8]
    mov rdx, r10
    sbb rdx, [rsi+16]
    mov rdi, r11
    sbb rdi, [rsi+24]
    mov [r14+S_R], rax
    mov [r14+S_R+8], rcx
    mov [r14+S_R+16], rdx
    mov [r14+S_R+24], rdi
    sub rax, [rsi]
    sbb rcx, [rsi+8]
    sbb rdx, [rsi+16]
    sbb rdi, [rsi+24]
    jb .Lud_one
    mov [r14+S_U], r8
    mov [r14+S_U+8], r9
    mov [r14+S_U+16], r10
    mov [r14+S_U+24], r11
    mov rax, [rsi]
    mov [r14+S_V], rax
    mov rax, [rsi+8]
    mov [r14+S_V+8], rax
    mov rax, [rsi+16]
    mov [r14+S_V+16], rax
    mov rax, [rsi+24]
    mov [r14+S_V+24], rax
    xor eax, eax
    mov [r14+S_Q], rax
    mov [r14+S_Q+8], rax
    mov [r14+S_Q+16], rax
    mov [r14+S_Q+24], rax
    mov edx, 4
    test r11, r11
    jnz 1f
    dec edx
    test r10, r10
    jnz 1f
    dec edx
1:
    mov ecx, 4
    cmp qword ptr [r14+S_V+24], 0
    jne 2f
    dec ecx
    cmp qword ptr [r14+S_V+16], 0
    jne 2f
    dec ecx
2:
    call knuth
    LOADTOP r14, S_Q
    ret
.Lud_one:
    mov r8d, 1
    ZERO_HI
    ret
.Lud_less:
    mov [r14+S_R], r8
    mov [r14+S_R+8], r9
    mov [r14+S_R+16], r10
    mov [r14+S_R+24], r11
    xor r8d, r8d
    ZERO_HI
    ret

// R = U mod V, where U holds edx limbs (zero-padded to at least four) and V
// is a nonzero modulus. Native 512-bit reduction, no library calls.
    .p2align 4
reduce:
    mov ecx, 4
    cmp qword ptr [r14+S_V+24], 0
    jne 1f
    dec ecx
    cmp qword ptr [r14+S_V+16], 0
    jne 1f
    dec ecx
    cmp qword ptr [r14+S_V+8], 0
    jne 1f
    dec ecx
1:
    cmp edx, ecx
    jb .Lrd_small
    cmp ecx, 1
    jne knuth
    mov rcx, [r14+S_V]
    mov esi, edx
    xor edx, edx
2:
    mov rax, [r14+S_U+rsi*8-8]
    div rcx
    dec esi
    jnz 2b
    mov [r14+S_R], rdx
    xor eax, eax
    mov [r14+S_R+8], rax
    mov [r14+S_R+16], rax
    mov [r14+S_R+24], rax
    ret
.Lrd_small:
    mov rax, [r14+S_U]
    mov [r14+S_R], rax
    mov rax, [r14+S_U+8]
    mov [r14+S_R+8], rax
    mov rax, [r14+S_U+16]
    mov [r14+S_R+16], rax
    mov rax, [r14+S_U+24]
    mov [r14+S_R+24], rax
    ret

PLAIN DIV
HANDLER core_DIV
    call udivrem
    NEXT
PLAIN MOD
HANDLER core_MOD
    call udivrem
    LOADTOP r14, S_R
    NEXT

// |b| into the E scratch, |a| in place. The caller pushed the sign word.
.macro ABS_OPERANDS
    mov rax, [rsi]
    mov rcx, [rsi+8]
    mov rdx, [rsi+16]
    mov rdi, [rsi+24]
    test rdi, rdi
    jns 1f
    NEG256 rax, rcx, rdx, rdi
1:
    mov [r14+S_E], rax
    mov [r14+S_E+8], rcx
    mov [r14+S_E+16], rdx
    mov [r14+S_E+24], rdi
    lea rsi, [r14+S_E]
    test r11, r11
    jns 2f
    NEG256 r8, r9, r10, r11
2:
.endm
PLAIN SDIV
HANDLER core_SDIV
    mov rax, r11
    xor rax, [rsi+24]
    push rax
    ABS_OPERANDS
    call udivrem
    pop rax
    test rax, rax
    jns 3f
    NEG256 r8, r9, r10, r11
3:
    NEXT
PLAIN SMOD
HANDLER core_SMOD
    push r11
    ABS_OPERANDS
    call udivrem
    LOADTOP r14, S_R
    pop rax
    test rax, rax
    jns 3f
    NEG256 r8, r9, r10, r11
3:
    NEXT

// ---- ADDMOD / MULMOD ----
.macro COPY_MODULUS
    mov rax, [rbx-64]
    mov [r14+S_V], rax
    mov rax, [rbx-56]
    mov [r14+S_V+8], rax
    mov rax, [rbx-48]
    mov [r14+S_V+16], rax
    mov rax, [rbx-40]
    mov [r14+S_V+24], rax
.endm
HANDLER op_addmod
    mov rax, [rbx-64]
    or rax, [rbx-56]
    or rax, [rbx-48]
    mov rcx, [rbx-40]
    or rax, rcx
    jz .Lmod_zero
    // With the top bit of m set, a + b < 4m: at most three subtractions.
    test rcx, rcx
    js .Laddmod_sub
    // Otherwise the same loop is exact and short when a < m and b < m.
    mov rax, r8
    sub rax, [rbx-64]
    mov rax, r9
    sbb rax, [rbx-56]
    mov rax, r10
    sbb rax, [rbx-48]
    mov rax, r11
    sbb rax, rcx
    jae .Laddmod_wide
    mov rax, [rbx-32]
    sub rax, [rbx-64]
    mov rax, [rbx-24]
    sbb rax, [rbx-56]
    mov rax, [rbx-16]
    sbb rax, [rbx-48]
    mov rax, [rbx-8]
    sbb rax, rcx
    jae .Laddmod_wide
.Laddmod_sub:
    add r8, [rbx-32]
    adc r9, [rbx-24]
    adc r10, [rbx-16]
    adc r11, [rbx-8]
    setc cl
    movzx ecx, cl
1:
    // (ecx:top) - m. A negative result means the value is already reduced.
    mov rax, r8
    sub rax, [rbx-64]
    mov rdx, r9
    sbb rdx, [rbx-56]
    mov rsi, r10
    sbb rsi, [rbx-48]
    mov rdi, r11
    sbb rdi, [rbx-40]
    sbb ecx, 0
    js 2f
    mov r8, rax
    mov r9, rdx
    mov r10, rsi
    mov r11, rdi
    jmp 1b
2:
    sub rbx, 64
    NEXT
.Laddmod_wide:
    add r8, [rbx-32]
    adc r9, [rbx-24]
    adc r10, [rbx-16]
    adc r11, [rbx-8]
    setc al
    movzx eax, al
    mov [r14+S_U], r8
    mov [r14+S_U+8], r9
    mov [r14+S_U+16], r10
    mov [r14+S_U+24], r11
    mov [r14+S_U+32], rax
    mov edx, 5
    test eax, eax
    jnz 1f
    dec edx
    test r11, r11
    jnz 1f
    dec edx
    test r10, r10
    jnz 1f
    dec edx
    test r9, r9
    jnz 1f
    dec edx
    test r8, r8
    jnz 1f
    dec edx
1:
    COPY_MODULUS
    call reduce
    LOADTOP r14, S_R
    sub rbx, 64
    NEXT
.Lmod_zero:
    xor r8d, r8d
    ZERO_HI
    sub rbx, 64
    NEXT
// (a0..a3) += rdx * (b0..b3) with the two carry chains of mulx/adcx/adox.
// The new top limb is left in `t`. a0 is then final. Clobbers rax rcx.
.macro MACC4 a0, a1, a2, a3, t, b0, b1, b2, b3
    xor eax, eax
    mulx rcx, rax, \b0
    adcx \a0, rax
    adox \a1, rcx
    mulx rcx, rax, \b1
    adcx \a1, rax
    adox \a2, rcx
    mulx rcx, rax, \b2
    adcx \a2, rax
    adox \a3, rcx
    mulx \t, rax, \b3
    adcx \a3, rax
    mov eax, 0
    adox \t, rax
    adcx \t, rax
.endm
// (a0..a4) += rdx * five limbs at [base+off], new top limb in `t`.
.macro MACC5 a0, a1, a2, a3, a4, t, base, off
    xor eax, eax
    mulx rcx, rax, [\base + \off]
    adcx \a0, rax
    adox \a1, rcx
    mulx rcx, rax, [\base + \off + 8]
    adcx \a1, rax
    adox \a2, rcx
    mulx rcx, rax, [\base + \off + 16]
    adcx \a2, rax
    adox \a3, rcx
    mulx rcx, rax, [\base + \off + 24]
    adcx \a3, rax
    adox \a4, rcx
    mulx \t, rax, [\base + \off + 32]
    adcx \a4, rax
    mov eax, 0
    adox \t, rax
    adcx \t, rax
.endm

// MULMOD. For a modulus with a top limb of at least 2 (every cryptographic
// field prime), reduce the 512-bit product by Barrett's method: two more
// multiplications by a reciprocal mu = floor(2^512 / m) replace the digit by
// digit division. mu is cached per thread, keyed by the modulus, so a loop
// over one field pays the division once. Other moduli use Knuth D.
//   q3 = ((x >> 192) * mu) >> 320,  r = (x - q3*m) mod 2^320,  r < 3m.
// All three products accumulate in registers, so no row waits on a store
// from the row before it.
// Reciprocal cache: eight 128-byte slots per thread, chosen by a hash of the
// modulus. A slot holds one established modulus with its reciprocal and one
// candidate modulus. A modulus earns its reciprocal (one long division) the
// second time in a row it shows up in its slot, so a modulus that changes on
// every call costs nothing extra and cannot evict an established one.
#define MC_M     0
#define MC_MU    32
#define MC_CAND  72
.macro MC_SAME off, miss
    mov rax, [rbx-64]
    cmp rax, [rsi+\off]
    jne \miss
    mov rax, [rbx-56]
    cmp rax, [rsi+\off+8]
    jne \miss
    mov rax, [rbx-48]
    cmp rax, [rsi+\off+16]
    jne \miss
    cmp rcx, [rsi+\off+24]
    jne \miss
.endm
HANDLER op_mulmod
    mov rax, [rbx-64]
    or rax, [rbx-56]
    or rax, [rbx-48]
    mov rcx, [rbx-40]
    or rax, rcx
    jz .Lmod_zero
    cmp rcx, 2
    jb .Lmulmod_knuth
    mov rax, [rbx-64]
    xor rax, rcx
    mov rdx, 0x9e3779b97f4a7c15
    imul rax, rdx
    shr rax, 61
    shl eax, 7
    mov rsi, qword ptr fs:[0]
    lea rsi, [rsi + rax + mulmod_cache@TPOFF]
    MC_SAME MC_M, .Lmulmod_miss
.Lmulmod_barrett:
    push rbp
    push r12
    push r13
    push r15
    // x = a * b. Limbs 0..3 go to U as each becomes final; 4..7 end in
    // r15 rdi rbp r12.
    mov rdx, [rbx-32]
    mulx rbp, rdi, r8
    mulx r12, rax, r9
    add rbp, rax
    mulx r13, rax, r10
    adc r12, rax
    mulx r15, rax, r11
    adc r13, rax
    adc r15, 0
    mov [r14+S_U], rdi
    mov rdx, [rbx-24]
    MACC4 rbp, r12, r13, r15, rdi, r8, r9, r10, r11
    mov [r14+S_U+8], rbp
    mov rdx, [rbx-16]
    MACC4 r12, r13, r15, rdi, rbp, r8, r9, r10, r11
    mov [r14+S_U+16], r12
    mov rdx, [rbx-8]
    MACC4 r13, r15, rdi, rbp, r12, r8, r9, r10, r11
    mov [r14+S_U+24], r13
    mov [r14+S_U+32], r15
    mov [r14+S_U+40], rdi
    mov [r14+S_U+48], rbp
    // q2 = x[3..8) * mu. Only limbs 5..9 (q3) are kept; they end in
    // rbp r8 r9 r10 r11.
    mov rdx, r13
    mulx r9, r8, [rsi+MC_MU]
    mulx r10, rax, [rsi+MC_MU+8]
    add r9, rax
    mulx r11, rax, [rsi+MC_MU+16]
    adc r10, rax
    mulx rdi, rax, [rsi+MC_MU+24]
    adc r11, rax
    mulx rbp, rax, [rsi+MC_MU+32]
    adc rdi, rax
    adc rbp, 0
    mov rdx, r15
    MACC5 r9, r10, r11, rdi, rbp, r8, rsi, MC_MU
    mov rdx, [r14+S_U+40]
    MACC5 r10, r11, rdi, rbp, r8, r9, rsi, MC_MU
    mov rdx, [r14+S_U+48]
    MACC5 r11, rdi, rbp, r8, r9, r10, rsi, MC_MU
    mov rdx, r12
    MACC5 rdi, rbp, r8, r9, r10, r11, rsi, MC_MU
    // r2 = q3 * m, low five limbs only, in rdi rsi r12 r13 r15.
    mov rdx, rbp
    mulx rsi, rdi, [rbx-64]
    mulx r12, rax, [rbx-56]
    add rsi, rax
    mulx r13, rax, [rbx-48]
    adc r12, rax
    mulx r15, rax, [rbx-40]
    adc r13, rax
    adc r15, 0
    mov rdx, r8
    imul r8, [rbx-40]
    xor eax, eax
    mulx rcx, rax, [rbx-64]
    adcx rsi, rax
    adox r12, rcx
    mulx rcx, rax, [rbx-56]
    adcx r12, rax
    adox r13, rcx
    mulx rcx, rax, [rbx-48]
    adcx r13, rax
    adox r15, rcx
    adcx r15, r8
    mov rdx, r9
    imul r9, [rbx-48]
    xor eax, eax
    mulx rcx, rax, [rbx-64]
    adcx r12, rax
    adox r13, rcx
    mulx rcx, rax, [rbx-56]
    adcx r13, rax
    adox r15, rcx
    adcx r15, r9
    mov rdx, r10
    imul r10, [rbx-56]
    mulx rcx, rax, [rbx-64]
    add r13, rax
    adc r15, rcx
    add r15, r10
    imul r11, [rbx-64]
    add r15, r11
    // r = x - r2 over five limbs
    mov r8, [r14+S_U]
    sub r8, rdi
    mov r9, [r14+S_U+8]
    sbb r9, rsi
    mov r10, [r14+S_U+16]
    sbb r10, r12
    mov r11, [r14+S_U+24]
    sbb r11, r13
    mov rcx, [r14+S_U+32]
    sbb rcx, r15
    pop r15
    pop r13
    pop r12
    pop rbp
1:
    // (rcx:top) - m. A negative result means the value is already reduced.
    mov rax, r8
    sub rax, [rbx-64]
    mov rdx, r9
    sbb rdx, [rbx-56]
    mov rsi, r10
    sbb rsi, [rbx-48]
    mov rdi, r11
    sbb rdi, [rbx-40]
    sbb rcx, 0
    js 2f
    mov r8, rax
    mov r9, rdx
    mov r10, rsi
    mov r11, rdi
    jmp 1b
2:
    sub rbx, 64
    NEXT
.Lmulmod_miss:
    // First sighting: remember the modulus as the slot's candidate and
    // divide the long way this once.
    MC_SAME MC_CAND, 8f
    // Second sighting in a row: mu = floor(2^512 / m) by one long division.
    mov [r14+S_B], r8
    mov [r14+S_B+8], r9
    mov [r14+S_B+16], r10
    mov [r14+S_B+24], r11
    mov [r14+S_E], rsi
    xor eax, eax
    mov [r14+S_U], rax
    mov [r14+S_U+8], rax
    mov [r14+S_U+16], rax
    mov [r14+S_U+24], rax
    mov [r14+S_U+32], rax
    mov [r14+S_U+40], rax
    mov [r14+S_U+48], rax
    mov [r14+S_U+56], rax
    mov qword ptr [r14+S_U+64], 1
    COPY_MODULUS
    mov edx, 9
    mov ecx, 4
    call knuth
    mov rsi, [r14+S_E]
  .irp i, 0, 1, 2, 3
    mov rax, [rbx - 64 + 8*\i]
    mov [rsi + MC_M + 8*\i], rax
  .endr
  .irp i, 0, 1, 2, 3, 4
    mov rax, [r14 + S_Q + 8*\i]
    mov [rsi + MC_MU + 8*\i], rax
  .endr
    LOADTOP r14, S_B
    jmp .Lmulmod_barrett
8:
  .irp i, 0, 1, 2, 3
    mov rax, [rbx - 64 + 8*\i]
    mov [rsi + MC_CAND + 8*\i], rax
  .endr
.Lmulmod_knuth:
    lea rsi, [rbx-32]
    call mul512
    mov edx, 8
1:
    cmp qword ptr [r14+S_U+rdx*8-8], 0
    jne 2f
    dec edx
    jnz 1b
2:
    COPY_MODULUS
    call reduce
    LOADTOP r14, S_R
    sub rbx, 64
    NEXT
    .section .tbss, "awT", @nobits
    .p2align 6
mulmod_cache:
    .zero 8 * 128
    .text

// ---- EXP ----
// Bases 0, 1 and powers of two are answered directly. Otherwise square and
// multiply: the base is squared entirely in registers (rsi r12 r13 r15 hold
// the second copy of its limbs), and the result is only brought in from
// scratch for the multiplies the exponent's set bits ask for.
HANDLER op_exp
    mov rax, [rbx-8]
    test rax, rax
    jz 1f
    lzcnt rax, rax
    mov ecx, 256
    sub ecx, eax
    jmp 4f
1:
    mov rax, [rbx-16]
    test rax, rax
    jz 2f
    lzcnt rax, rax
    mov ecx, 192
    sub ecx, eax
    jmp 4f
2:
    mov rax, [rbx-24]
    test rax, rax
    jz 3f
    lzcnt rax, rax
    mov ecx, 128
    sub ecx, eax
    jmp 4f
3:
    lzcnt rax, [rbx-32]
    mov ecx, 64
    sub ecx, eax
4:
    add ecx, 7
    shr ecx, 3
    imul rcx, [r14+C_EXPGAS]
    sub r13, rcx
    jb h_fail
    mov rax, [rbx-32]
    mov [r14+S_E], rax
    mov rcx, [rbx-24]
    mov [r14+S_E+8], rcx
    mov rdx, [rbx-16]
    mov [r14+S_E+16], rdx
    mov rsi, [rbx-8]
    mov [r14+S_E+24], rsi
    sub rbx, 32
    // rdi = nonzero when the exponent is nonzero
    mov rdi, rax
    or rdi, rcx
    or rdi, rdx
    or rdi, rsi
    jz .Lexp_one
    mov rax, r8
    or rax, r9
    or rax, r10
    or rax, r11
    jz .Lexp_done
    popcnt rax, r8
    popcnt rcx, r9
    add eax, ecx
    popcnt rcx, r10
    add eax, ecx
    popcnt rcx, r11
    add eax, ecx
    cmp eax, 1
    je .Lexp_pow2
    push rbp
    push r12
    push r13
    push r15
    mov qword ptr [r14+S_R], 1
    mov qword ptr [r14+S_R+8], 0
    mov qword ptr [r14+S_R+16], 0
    mov qword ptr [r14+S_R+24], 0
5:
    test byte ptr [r14+S_E], 1
    jz 6f
    // result *= base
    mov [r14+S_B], r8
    mov [r14+S_B+8], r9
    mov [r14+S_B+16], r10
    mov [r14+S_B+24], r11
    LOADTOP r14, S_R
    MUL4 [r14+S_B], [r14+S_B+8], [r14+S_B+16], [r14+S_B+24]
    mov [r14+S_R], r8
    mov [r14+S_R+8], r9
    mov [r14+S_R+16], r10
    mov [r14+S_R+24], r11
    LOADTOP r14, S_B
6:
    shr qword ptr [r14+S_E+24], 1
    rcr qword ptr [r14+S_E+16], 1
    rcr qword ptr [r14+S_E+8], 1
    rcr qword ptr [r14+S_E], 1
    mov rax, [r14+S_E]
    or rax, [r14+S_E+8]
    or rax, [r14+S_E+16]
    or rax, [r14+S_E+24]
    jz 7f
    // base *= base
    mov rsi, r8
    mov r12, r9
    mov r13, r10
    mov r15, r11
    MUL4 rsi, r12, r13, r15
    jmp 5b
7:
    LOADTOP r14, S_R
    pop r15
    pop r13
    pop r12
    pop rbp
    NEXT
.Lexp_pow2:
    // base = 2^k, so the result is 2^(k*e) when that fits, else zero.
    test r8, r8
    jz 1f
    tzcnt rax, r8
    jmp 4f
1:
    test r9, r9
    jz 2f
    tzcnt rax, r9
    add eax, 64
    jmp 4f
2:
    test r10, r10
    jz 3f
    tzcnt rax, r10
    add eax, 128
    jmp 4f
3:
    tzcnt rax, r11
    add eax, 192
4:
    test eax, eax
    jz .Lexp_one
    mov rcx, [r14+S_E+8]
    or rcx, [r14+S_E+16]
    or rcx, [r14+S_E+24]
    jnz .Lexp_zero
    mov rcx, [r14+S_E]
    cmp rcx, 256
    jae .Lexp_zero
    imul rcx, rax
    cmp rcx, 256
    jae .Lexp_zero
    xor eax, eax
    mov [r14+S_R], rax
    mov [r14+S_R+8], rax
    mov [r14+S_R+16], rax
    mov [r14+S_R+24], rax
    mov eax, 1
    shlx rax, rax, rcx
    shr ecx, 6
    mov [r14+S_R+rcx*8], rax
    LOADTOP r14, S_R
    NEXT
.Lexp_one:
    mov r8d, 1
    ZERO_HI
    NEXT
.Lexp_zero:
    xor r8d, r8d
    ZERO_HI
.Lexp_done:
    NEXT

// ---- Comparisons ----
HANDLER op_LT
    cmp r8, [rbx-32]
    sbb r9, [rbx-24]
    sbb r10, [rbx-16]
    sbb r11, [rbx-8]
    lea rbx, [rbx-32]
    SETBOOL b
    NEXT
HANDLER core_LT
    cmp r8, [rsi]
    sbb r9, [rsi+8]
    sbb r10, [rsi+16]
    sbb r11, [rsi+24]
    SETBOOL b
    NEXT
// k < top
HANDLER imm_LT
    mov eax, [r12+8]
    cmp rax, r8
    setb al
    or r9, r10
    or r9, r11
    setnz cl
    or al, cl
    movzx r8d, al
    ZERO_HI
    NEXT2
// top < k
HANDLER rimm_LT
    mov eax, [r12+8]
    cmp r8, rax
    setb al
    or r9, r10
    or r9, r11
    setz cl
    and al, cl
    movzx r8d, al
    ZERO_HI
    NEXT2
// k > top
HANDLER imm_GT
    mov eax, [r12+8]
    cmp rax, r8
    seta al
    or r9, r10
    or r9, r11
    setz cl
    and al, cl
    movzx r8d, al
    ZERO_HI
    NEXT2
// top > k
HANDLER rimm_GT
    mov eax, [r12+8]
    cmp r8, rax
    seta al
    or r9, r10
    or r9, r11
    setnz cl
    or al, cl
    movzx r8d, al
    ZERO_HI
    NEXT2
HANDLER imm_EQ
    mov eax, [r12+8]
    xor r8, rax
    or r8, r9
    or r10, r11
    or r8, r10
    SETBOOL z
    NEXT2
    .set rimm_EQ, imm_EQ
PLAIN GT
HANDLER core_GT
    mov rax, [rsi]
    cmp rax, r8
    mov rax, [rsi+8]
    sbb rax, r9
    mov rax, [rsi+16]
    sbb rax, r10
    mov rax, [rsi+24]
    sbb rax, r11
    SETBOOL b
    NEXT
PLAIN SLT
HANDLER core_SLT
    cmp r8, [rsi]
    sbb r9, [rsi+8]
    sbb r10, [rsi+16]
    sbb r11, [rsi+24]
    SETBOOL l
    NEXT
PLAIN SGT
HANDLER core_SGT
    mov rax, [rsi]
    cmp rax, r8
    mov rax, [rsi+8]
    sbb rax, r9
    mov rax, [rsi+16]
    sbb rax, r10
    mov rax, [rsi+24]
    sbb rax, r11
    SETBOOL l
    NEXT
PLAIN EQ
HANDLER core_EQ
    xor r8, [rsi]
    xor r9, [rsi+8]
    xor r10, [rsi+16]
    xor r11, [rsi+24]
    or r8, r9
    or r10, r11
    or r8, r10
    SETBOOL z
    NEXT
HANDLER op_iszero
    or r8, r9
    or r10, r11
    or r8, r10
    SETBOOL z
    NEXT

// ---- Bitwise ----
.macro BITWISE name, insn
HANDLER op_\name
    \insn r8, [rbx-32]
    \insn r9, [rbx-24]
    \insn r10, [rbx-16]
    \insn r11, [rbx-8]
    sub rbx, 32
    NEXT
HANDLER core_\name
    \insn r8, [rsi]
    \insn r9, [rsi+8]
    \insn r10, [rsi+16]
    \insn r11, [rsi+24]
    NEXT
    .set rcore_\name, core_\name
.endm
BITWISE AND, and
BITWISE OR, or
BITWISE XOR, xor
HANDLER imm_AND
    mov eax, [r12+8]
    and r8, rax
    ZERO_HI
    NEXT2
HANDLER imm_OR
    mov eax, [r12+8]
    or r8, rax
    NEXT2
HANDLER imm_XOR
    mov eax, [r12+8]
    xor r8, rax
    NEXT2
    .set rimm_AND, imm_AND
    .set rimm_OR, imm_OR
    .set rimm_XOR, imm_XOR
HANDLER dup_AND
    movsxd rax, dword ptr [r12+8]
    test eax, eax
    jz 1f
    and r8, [rbx+rax]
    and r9, [rbx+rax+8]
    and r10, [rbx+rax+16]
    and r11, [rbx+rax+24]
1:
    NEXT2
HANDLER dup_OR
    movsxd rax, dword ptr [r12+8]
    test eax, eax
    jz 1f
    or r8, [rbx+rax]
    or r9, [rbx+rax+8]
    or r10, [rbx+rax+16]
    or r11, [rbx+rax+24]
1:
    NEXT2
HANDLER dup_XOR
    movsxd rax, dword ptr [r12+8]
    test eax, eax
    jz 1f
    xor r8, [rbx+rax]
    xor r9, [rbx+rax+8]
    xor r10, [rbx+rax+16]
    xor r11, [rbx+rax+24]
    NEXT2
1:
    xor r8d, r8d
    ZERO_HI
    NEXT2
HANDLER op_not
    not r8
    not r9
    not r10
    not r11
    NEXT
HANDLER op_clz
    test r11, r11
    jnz 3f
    test r10, r10
    jnz 2f
    test r9, r9
    jnz 1f
    lzcnt r8, r8
    add r8, 192
    jmp 9f
1:
    lzcnt r8, r9
    add r8, 128
    jmp 9f
2:
    lzcnt r8, r10
    add r8, 64
    jmp 9f
3:
    lzcnt r8, r11
9:
    ZERO_HI
    NEXT
// PUSH k, BYTE: pick the limb with conditional moves.
HANDLER imm_BYTE
    mov eax, [r12+8]
    cmp eax, 32
    jae 1f
    mov ecx, eax
    shr eax, 3
    and ecx, 7
    shl ecx, 3
    neg ecx
    add ecx, 56
    mov rdx, r11
    cmp eax, 1
    cmove rdx, r10
    cmp eax, 2
    cmove rdx, r9
    cmp eax, 3
    cmove rdx, r8
    shrx r8, rdx, rcx
    movzx r8d, r8b
    ZERO_HI
    NEXT2
1:
    xor r8d, r8d
    ZERO_HI
    NEXT2
PLAIN BYTE
HANDLER core_BYTE
    mov rax, r9
    or rax, r10
    or rax, r11
    jnz 1f
    cmp r8, 32
    jae 1f
    mov ecx, r8d
    and ecx, 7
    shl ecx, 3
    neg ecx
    add ecx, 56
    mov eax, r8d
    shr eax, 3
    neg rax
    mov rdx, [rsi+rax*8+24]
    shrx r8, rdx, rcx
    movzx r8d, r8b
    ZERO_HI
    NEXT
1:
    xor r8d, r8d
    ZERO_HI
    NEXT

// ---- Shifts ----
// Shift r8..r11 by ecx bits, 0 <= ecx < 256. Whole limbs move first, then
// shlx/shrx/or does the rest: double-precision shld/shrd are microcoded and
// slow on AMD cores. Clobber rax rcx rdx.
    .p2align 4
shl256:
    cmp ecx, 64
    jb 2f
1:
    mov r11, r10
    mov r10, r9
    mov r9, r8
    xor r8d, r8d
    sub ecx, 64
    cmp ecx, 64
    jae 1b
2:
    test ecx, ecx
    jz 3f
    mov eax, 64
    sub eax, ecx
    shlx r11, r11, rcx
    shrx rdx, r10, rax
    or r11, rdx
    shlx r10, r10, rcx
    shrx rdx, r9, rax
    or r10, rdx
    shlx r9, r9, rcx
    shrx rdx, r8, rax
    or r9, rdx
    shlx r8, r8, rcx
3:
    ret
.macro SHR_BITS last
    test ecx, ecx
    jz 3f
    mov eax, 64
    sub eax, ecx
    shrx r8, r8, rcx
    shlx rdx, r9, rax
    or r8, rdx
    shrx r9, r9, rcx
    shlx rdx, r10, rax
    or r9, rdx
    shrx r10, r10, rcx
    shlx rdx, r11, rax
    or r10, rdx
    \last r11, r11, rcx
3:
    ret
.endm
    .p2align 4
shr256:
    cmp ecx, 64
    jb 2f
1:
    mov r8, r9
    mov r9, r10
    mov r10, r11
    xor r11d, r11d
    sub ecx, 64
    cmp ecx, 64
    jae 1b
2:
    SHR_BITS shrx
    .p2align 4
sar256:
    cmp ecx, 64
    jb 2f
1:
    mov r8, r9
    mov r9, r10
    mov r10, r11
    sar r11, 63
    sub ecx, 64
    cmp ecx, 64
    jae 1b
2:
    SHR_BITS sarx

// The shift amount is `a`; the value is `b`.
.macro SHIFT name, routine
PLAIN \name
HANDLER core_\name
    mov rax, r9
    or rax, r10
    or rax, r11
    jnz 1f
    cmp r8, 256
    jae 1f
    mov ecx, r8d
    LOADTOP rsi
    call \routine
    NEXT
1:
    xor r8d, r8d
    ZERO_HI
    NEXT
// amount at [rsi], value in the top registers
HANDLER rcore_\name
    mov rax, [rsi+8]
    or rax, [rsi+16]
    or rax, [rsi+24]
    jnz 1f
    mov rcx, [rsi]
    cmp rcx, 256
    jae 1f
    call \routine
    NEXT
1:
    xor r8d, r8d
    ZERO_HI
    NEXT
// PUSH k, shift: the value never leaves the registers.
HANDLER imm_\name
    mov ecx, [r12+8]
    cmp ecx, 256
    jae 1f
    call \routine
    NEXT2
1:
    xor r8d, r8d
    ZERO_HI
    NEXT2
.endm
SHIFT SHL, shl256
SHIFT SHR, shr256
PLAIN SAR
HANDLER core_SAR
    mov ecx, 255
    mov rax, r9
    or rax, r10
    or rax, r11
    jnz 1f
    cmp r8, 256
    jae 1f
    mov ecx, r8d
1:
    LOADTOP rsi
    call sar256
    NEXT
HANDLER rcore_SAR
    mov ecx, 255
    mov rax, [rsi+8]
    or rax, [rsi+16]
    or rax, [rsi+24]
    jnz 1f
    mov rax, [rsi]
    cmp rax, 256
    jae 1f
    mov ecx, eax
1:
    call sar256
    NEXT
HANDLER imm_SAR
    mov ecx, [r12+8]
    mov eax, 255
    cmp ecx, 256
    cmovae ecx, eax
    call sar256
    NEXT2

HANDLER op_signextend
    mov rax, r9
    or rax, r10
    or rax, r11
    jnz 1f
    cmp r8, 31
    jae 1f
    mov ecx, r8d
    shl ecx, 3
    neg ecx
    add ecx, 248
    mov esi, ecx
    LOADTOP rbx, -32
    call shl256
    mov ecx, esi
    call sar256
    sub rbx, 32
    NEXT
1:
    DROP 1
    NEXT

// PUSH of a value wider than 32 bits, fused with any binary operation. The
// four limbs sit in the schedule right after the handler address and are used
// in place as the memory operand.
.macro GEN_WIDE name
// PUSH w, OP: a = w, b = top
HANDLER wimm_\name
    lea rsi, [r12+8]
    add r12, 32
    jmp rcore_\name
// PUSH w, SWAP1, OP: a = top, b = w
HANDLER wrimm_\name
    lea rsi, [r12+8]
    add r12, 32
    jmp core_\name
.endm
  .irp name, ADD, MUL, SUB, DIV, SDIV, MOD, SMOD, LT, GT, SLT, SGT, EQ, AND, OR, XOR, BYTE, SHL, SHR, SAR
GEN_WIDE \name
  .endr

RCORE_SWAP DIV
RCORE_SWAP SDIV
RCORE_SWAP MOD
RCORE_SWAP SMOD
RCORE_SWAP BYTE

// Forms without a hand-written handler above.
GEN_SWAP ADD
GEN_DUP MUL
GEN_SWAP MUL
GEN_SWAP SUB
  .irp name, DIV, SDIV, MOD, SMOD, SLT, SGT
GEN_IMM \name
GEN_DUP \name
GEN_SWAP \name
GEN_RIMM \name
  .endr
GEN_DUP BYTE
GEN_SWAP BYTE
GEN_RIMM BYTE
  .irp name, LT, GT
GEN_DUP \name
GEN_SWAP \name
  .endr
GEN_DUP EQ
GEN_SWAP EQ
  .irp name, AND, OR, XOR
GEN_SWAP \name
  .endr
  .irp name, SHL, SHR, SAR
GEN_DUP \name
GEN_SWAP \name
GEN_RIMM \name
  .endr

// Reverse cores that are another forward core with the operands exchanged.
    .set rcore_LT, core_GT
    .set rcore_GT, core_LT
    .set rcore_SLT, core_SGT
    .set rcore_SGT, core_SLT
    .set rcore_EQ, core_EQ
