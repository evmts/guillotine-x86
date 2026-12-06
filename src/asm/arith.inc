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

.macro FUSED name
HANDLER imm_\name
    HOME
    mov rsi, rbx
    mov r8d, [r12+8]
    ZERO_HI
    add r12, 8
    jmp core_\name
HANDLER dup_\name
    HOME
    mov rsi, rbx
    movzx eax, word ptr [r12+12]
    shl eax, 5
    neg rax
    LOADTOP rbx+rax, 32
    add r12, 8
    jmp core_\name
HANDLER swap_\name
    movzx eax, word ptr [r12+12]
    shl eax, 5
    mov rsi, rbx
    sub rsi, rax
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
    add r12, 8
    jmp core_\name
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

// ---- MUL ----
// r8..r11 = low 256 bits of r8..r11 * [rsi]. BMI2 mulx keeps the flags free
// for the carry chain; the four terms that only reach limb 3 use imul.
// Clobbers rax rcx rdx rdi rbp.
    .p2align 4
mul_mem:
    mov rdx, r8
    mulx rax, rcx, [rsi]
    imul r11, [rsi]
    mulx rdi, rbp, [rsi+8]
    add rax, rbp
    adc rdi, 0
    mulx rbp, r8, [rsi+16]
    add rdi, r8
    adc rbp, 0
    add r11, rbp
    imul rdx, [rsi+24]
    add r11, rdx
    mov rdx, r9
    mulx rbp, r8, [rsi]
    add rax, r8
    adc rdi, rbp
    adc r11, 0
    mulx rbp, r8, [rsi+8]
    add rdi, r8
    adc r11, rbp
    imul rdx, [rsi+16]
    add r11, rdx
    mov rdx, r10
    mulx rbp, r8, [rsi]
    add rdi, r8
    adc r11, rbp
    imul rdx, [rsi+8]
    add r11, rdx
    mov r8, rcx
    mov r9, rax
    mov r10, rdi
    ret

HANDLER op_MUL
    lea rsi, [rbx-32]
    sub rbx, 32
HANDLER core_MUL
    mov rax, r9
    or rax, r10
    or rax, r11
    or rax, [rsi+8]
    or rax, [rsi+16]
    or rax, [rsi+24]
    jnz 1f
    mov rax, r8
    mul qword ptr [rsi]
    mov r8, rax
    mov r9, rdx
    NEXT
1:
    call mul_mem
    NEXT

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
// limbs, to R. Clobbers rax rcx rdx rsi rdi rbp r8-r11.
    .p2align 4
knuth:
    push rbx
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
// Clobbers rax rcx rdx rsi rdi rbp.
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
    or rax, [rbx-40]
    jz .Lmod_zero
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
HANDLER op_mulmod
    mov rax, [rbx-64]
    or rax, [rbx-56]
    or rax, [rbx-48]
    or rax, [rbx-40]
    jz .Lmod_zero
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

// ---- EXP: square and multiply ----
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
    mov rax, [rbx-24]
    mov [r14+S_E+8], rax
    mov rax, [rbx-16]
    mov [r14+S_E+16], rax
    mov rax, [rbx-8]
    mov [r14+S_E+24], rax
    mov [r14+S_B], r8
    mov [r14+S_B+8], r9
    mov [r14+S_B+16], r10
    mov [r14+S_B+24], r11
    sub rbx, 32
    mov r8d, 1
    ZERO_HI
    mov rax, [r14+S_E]
    or rax, [r14+S_E+8]
    or rax, [r14+S_E+16]
    or rax, [r14+S_E+24]
    jz 9f
5:
    test byte ptr [r14+S_E], 1
    jz 6f
    lea rsi, [r14+S_B]
    call mul_mem
6:
    shr qword ptr [r14+S_E+24], 1
    rcr qword ptr [r14+S_E+16], 1
    rcr qword ptr [r14+S_E+8], 1
    rcr qword ptr [r14+S_E], 1
    mov rax, [r14+S_E]
    or rax, [r14+S_E+8]
    or rax, [r14+S_E+16]
    or rax, [r14+S_E+24]
    jz 9f
    mov [r14+S_R], r8
    mov [r14+S_R+8], r9
    mov [r14+S_R+16], r10
    mov [r14+S_R+24], r11
    LOADTOP r14, S_B
    lea rsi, [r14+S_B]
    call mul_mem
    mov [r14+S_B], r8
    mov [r14+S_B+8], r9
    mov [r14+S_B+16], r10
    mov [r14+S_B+24], r11
    LOADTOP r14, S_R
    jmp 5b
9:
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
.endm
BITWISE AND, and
BITWISE OR, or
BITWISE XOR, xor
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
// Shift r8..r11 by ecx bits, 0 <= ecx < 256. Clobber rcx only.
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
    shld r11, r10, cl
    shld r10, r9, cl
    shld r9, r8, cl
    shl r8, cl
    ret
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
    shrd r8, r9, cl
    shrd r9, r10, cl
    shrd r10, r11, cl
    shr r11, cl
    ret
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
    shrd r8, r9, cl
    shrd r9, r10, cl
    shrd r10, r11, cl
    sar r11, cl
    ret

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
    mov ebp, ecx
    LOADTOP rbx, -32
    call shl256
    mov ecx, ebp
    call sar256
    sub rbx, 32
    NEXT
1:
    DROP 1
    NEXT

FUSED ADD
FUSED MUL
FUSED SUB
FUSED DIV
FUSED SDIV
FUSED MOD
FUSED SMOD
FUSED LT
FUSED GT
FUSED SLT
FUSED SGT
FUSED EQ
FUSED AND
FUSED OR
FUSED XOR
FUSED BYTE
FUSED SHL
FUSED SHR
FUSED SAR
