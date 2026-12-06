// Frame entry and exit, Tier 0, block headers, stack, control flow, memory,
// storage, environment and host-call handlers.

// i64 gx_run(FrameCtx *ctx /*rdi*/, u64 *ip /*rsi, or null for Tier 0*/)
// Runs one frame to completion. The result is left in the context.
    .globl gx_run
    .type gx_run, @function
    .p2align 4
gx_run:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r14, rdi
    mov [r14+C_RSP], rsp
    mov r13, [r14+C_GAS]
    mov r15, [r14+C_MEM]
    mov rbx, [r14+C_BIAS]
    xor r8d, r8d
    ZERO_HI
    test rsi, rsi
    jz 1f
    mov r12, rsi
    jmp qword ptr [r12]
1:
    xor ebp, ebp
    jmp qword ptr [r14+C_T0]
    .size gx_run, . - gx_run

HANDLER h_stop
    mov qword ptr [r14+C_STATUS], 1
    mov [r14+C_GAS], r13
    mov qword ptr [r14+C_OUTLEN], 0
    jmp gx_exit
HANDLER h_fail
    mov qword ptr [r14+C_STATUS], 0
    mov qword ptr [r14+C_GAS], 0
    mov qword ptr [r14+C_OUTLEN], 0
// Leave the frame from any depth of internal calls.
gx_exit:
    mov rsp, [r14+C_RSP]
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

// Grow memory to cover the end offset in rax and charge the expansion.
// Preserves the top word and rbp.
    .p2align 4
mem_expand:
    add rax, 31
    shr rax, 5
    mov rcx, [r14+C_MEMSIZE]
    shr rcx, 5
    mov rdx, rax
    imul rdx, rdx
    shr rdx, 9
    mov rsi, rcx
    imul rsi, rsi
    shr rsi, 9
    sub rdx, rsi
    mov rsi, rax
    sub rsi, rcx
    lea rsi, [rsi+rsi*2]
    add rdx, rsi
    cmp rdx, r13
    ja h_fail
    sub r13, rdx
    shl rax, 5
    push r8
    push r9
    push r10
    push r11
    sub rsp, 8
    mov rdi, r14
    mov rsi, rax
    call gx_grow
    add rsp, 8
    pop r11
    pop r10
    pop r9
    pop r8
    mov r15, [r14+C_MEM]
    ret

// Run a cold opcode in the Zig host. edx holds the opcode. The whole stack
// is in memory for the call, with the top word at [rsi]. The host returns
// the new stack pointer, or null after ending the frame.
    .p2align 4
host_call:
    HOME
    mov [r14+C_GAS], r13
    mov rdi, r14
    mov rsi, rbx
    call gx_host_op
    test rax, rax
    jz gx_exit
    mov rbx, rax
    LOADTOP rbx
    mov r13, [r14+C_GAS]
    mov r15, [r14+C_MEM]
    NEXT
.macro HOSTOP code
HANDLER op_host_\code
    mov edx, 0x\code
    jmp host_call
.endm
  .irp code, 31, 37, 39, 3b, 3c, 3e, 3f, 40, 49, 55, 5e, a0, a1, a2, a3, a4, f0, f1, f2, f3, f4, f5, fa, fd, ff
    HOSTOP \code
  .endr

// ---- Tier 1 block header ----
// Operand: gas (32 bits), need*32 (16 bits), span*32 (16 bits). One compare
// validates both stack underflow and overflow for the whole block, one
// subtract charges its static gas.
HANDLER h_begin
    mov rax, rbx
    sub rax, [r14+C_BIAS]
    movzx ecx, word ptr [r12+12]
    sub rax, rcx
    movzx ecx, word ptr [r12+14]
    cmp rax, rcx
    ja h_fail
    mov eax, [r12+8]
    sub r13, rax
    jb h_fail
    NEXT2

// ---- Tier 0: decode, check and run one instruction at a time ----
// The program counter lives in rbp while Tier 0 runs. Every opcode handler
// preserves rbp, so the loop carries it in a register instead of reloading
// it from the context. Code that enters Tier 0 sets rbp first.
//
// Dispatch is replicated: there is one copy of the decode-and-check sequence
// per opcode, and a handler returns to the copy that belongs to the opcode it
// just ran (r12 points at that opcode's slot in t0_ret, and the handler's
// usual `add r12, 8; jmp [r12]` lands there). Each copy has its own indirect
// jump, so the branch predictor sees "the opcode after X" instead of one
// shared jump for every opcode in the program.
.macro T0_BODY traced
    cmp rbp, [r14+C_CODELEN]
    jae h_stop
    mov rsi, [r14+C_CODE]
    movzx ecx, byte ptr [rsi+rbp]
    shl ecx, 4
  .if \traced
    lea r12, [r14+C_TMP]
  .else
    lea r12, [rip + t0_ret]
    add r12, rcx
  .endif
    add rcx, [r14+C_TAB]
    mov rdx, rbx
    sub rdx, [r14+C_BIAS]
    movzx edi, word ptr [rcx]
    sub rdx, rdi
    movzx edi, word ptr [rcx+2]
    cmp rdx, rdi
    ja h_fail
    movzx edi, word ptr [rcx+4]
    sub r13, rdi
    jb h_fail
    inc rbp
    jmp qword ptr [rcx+8]
.endm
// Entry from outside the loop (frame start, a jump out of Tier 1).
    .globl gx_t0_loop
HANDLER gx_t0_loop
    T0_BODY 0
// One copy per opcode, each padded to 128 bytes (a copy is about 85).
    .p2align 7
t0_stubs:
  .rept 256
    T0_BODY 0
    .p2align 7
  .endr
    .section .rodata
    .p2align 6
// Return slots: [unused, address of the opcode's dispatch copy].
t0_ret:
    .set t0_i, 0
  .rept 256
    .quad 0, t0_stubs + 128 * t0_i
    .set t0_i, t0_i + 1
  .endr
    .text

// Tier 0 handlers for the opcodes that need the program counter. They are
// entered from a dispatch copy with rsi = code and rbp = pc + 1, and they
// continue through the return slot in r12 like any other handler.
HANDLER t0_pc
    SPILL
    lea r8, [rbp-1]
    ZERO_HI
    jmp qword ptr [r12+8]
HANDLER t0_push1
    SPILL
    xor r8d, r8d
    cmp rbp, [r14+C_CODELEN]
    jae 1f
    movzx r8d, byte ptr [rsi+rbp]
1:
    ZERO_HI
    inc rbp
    jmp qword ptr [r12+8]
HANDLER t0_push2
    SPILL
    lea rdx, [rbp+2]
    cmp rdx, [r14+C_CODELEN]
    ja 1f
    movbe r8w, [rsi+rbp]
    movzx r8d, r8w
    ZERO_HI
    mov rbp, rdx
    jmp qword ptr [r12+8]
1:
    mov ecx, 2
    mov rdx, rbp
    add rbp, 2
    jmp .Lt0_push_slow
HANDLER t0_push
    movzx ecx, byte ptr [rsi+rbp-1]
    sub ecx, 0x5f
    SPILL
    mov rdx, rbp
    add rbp, rcx
    cmp ecx, 8
    ja 1f
    lea rdi, [rdx+8]
    cmp rdi, [r14+C_CODELEN]
    ja .Lt0_push_slow
    movbe r8, [rsi+rdx]
    neg ecx
    lea ecx, [rcx*8+64]
    shrx r8, r8, rcx
    ZERO_HI
    jmp qword ptr [r12+8]
1:
    // 9 to 32 bytes: load the 32 bytes that end where the immediate ends,
    // then clear the bytes above it. bzhi keeps a limb whole for an index
    // of 64 or more and clears it for an index of zero.
    cmp rbp, 32
    jb .Lt0_push_slow
    cmp rbp, [r14+C_CODELEN]
    ja .Lt0_push_slow
    movbe r8, [rsi+rbp-8]
    movbe r9, [rsi+rbp-16]
    movbe r10, [rsi+rbp-24]
    movbe r11, [rsi+rbp-32]
    shl ecx, 3
    xor eax, eax
    sub ecx, 64
    bzhi r9, r9, rcx
    sub ecx, 64
    cmovs ecx, eax
    bzhi r10, r10, rcx
    sub ecx, 64
    cmovs ecx, eax
    bzhi r11, r11, rcx
    jmp qword ptr [r12+8]
.Lt0_push_slow:
    // The immediate starts in the first bytes of the code or runs past its
    // end: copy what exists into a zeroed word. rdx = first immediate byte,
    // rcx = its length.
    xor eax, eax
    mov [r14+S_U], rax
    mov [r14+S_U+8], rax
    mov [r14+S_U+16], rax
    mov [r14+S_U+24], rax
    mov rax, [r14+C_CODELEN]
    sub rax, rdx
    jbe 2f
    cmp rax, rcx
    cmova rax, rcx
    lea rdi, [r14+S_U+32]
    sub rdi, rcx
    add rsi, rdx
    mov rcx, rax
    rep movsb
2:
    movbe r11, [r14+S_U]
    movbe r10, [r14+S_U+8]
    movbe r9, [r14+S_U+16]
    movbe r8, [r14+S_U+24]
    jmp qword ptr [r12+8]

HANDLER t0_jumpdest
    mov rdx, [r14+C_MAP]
    test rdx, rdx
    jz 2f
    mov ecx, [rdx+rbp*4-4]
    cmp ecx, SEEN
    jae 1f
    // Fell through into a compiled block. Its header charges the JUMPDEST.
    inc r13
    mov r12, [r14+C_ITEMS]
    lea r12, [r12+rcx*8]
    jmp qword ptr [r12]
1:
    jmp qword ptr [r12+8]
2:
    // No schedule yet: skip a whole run of JUMPDESTs with one AVX2 compare
    // per 32 bytes, charging one gas each. The traced loop steps singly.
    lea rdx, [rip + gx_t0_loop]
    cmp [r14+C_T0], rdx
    jne 1b
    mov rdi, [r14+C_CODELEN]
3:
    lea rdx, [rbp+32]
    cmp rdx, rdi
    ja 5f
    vmovdqu ymm0, [rsi+rbp]
    vpcmpeqb ymm0, ymm0, [rip + jd_5b]
    vpmovmskb edx, ymm0
    vzeroupper
    not edx
    tzcnt edx, edx
    sub r13, rdx
    jb h_fail
    add rbp, rdx
    cmp edx, 32
    je 3b
    jmp qword ptr [r12+8]
5:
    cmp rbp, rdi
    jae 6f
    cmp byte ptr [rsi+rbp], 0x5b
    jne 6f
    sub r13, 1
    jb h_fail
    inc rbp
    jmp 5b
6:
    jmp qword ptr [r12+8]

HANDLER t0_jumpi
    mov rax, [rbx-32]
    or rax, [rbx-24]
    or rax, [rbx-16]
    or rax, [rbx-8]
    jnz 1f
    DROP 2
    jmp qword ptr [r12+8]
1:
    mov rax, r9
    or rax, r10
    or rax, r11
    jnz h_fail
    mov rax, r8
    DROP 2
    jmp .Lt0_take
HANDLER t0_jump
    mov rax, r9
    or rax, r10
    or rax, r11
    jnz h_fail
    mov rax, r8
    DROP 1
// A taken Tier 0 jump to rax. Without a schedule the target is proved
// locally and the jump adds heat. With one, the map decides the tier.
.Lt0_take:
    cmp rax, [r14+C_CODELEN]
    jae h_fail
    mov rsi, [r14+C_CODE]
    cmp byte ptr [rsi+rax], 0x5b
    jne h_fail
    cmp qword ptr [r14+C_MAP], 0
    jne .Lt0_land
    mov ecx, eax
    and ecx, 15
    lea edx, [rax+1]
    cmp [r14+C_PROVEN+rcx*4], edx
    je 1f
    mov [r14+C_PC], rax
    mov rdi, rsi
    mov rdx, rax
    call gx_jumpdest
    test eax, eax
    jz h_fail
    mov rax, [r14+C_PC]
    mov ecx, eax
    and ecx, 15
    lea edx, [rax+1]
    mov [r14+C_PROVEN+rcx*4], edx
1:
    // Heat: one unit for a taken jump, sixteen for a loop back-edge, which
    // is a backward jump whose target was pushed right before it (PUSH1 or
    // PUSH2). Subroutine returns also go backward, but through a computed
    // target, and say nothing about how often this code will run again.
    mov rcx, [r14+C_HEAT]
    mov edx, [rcx]
    mov edi, 1
    cmp rax, rbp
    jae 3f
    cmp rbp, 4
    jb 3f
    mov rsi, [r14+C_CODE]
    cmp byte ptr [rsi+rbp-4], 0x61
    je 4f
    cmp byte ptr [rsi+rbp-3], 0x60
    jne 3f
4:
    mov edi, 16
3:
    add edx, edi
    mov [rcx], edx
    cmp edx, [r14+C_THRESH]
    jb 2f
    cmp qword ptr [r14+C_CODELEN], MAX_SCHEDULED
    ja 2f
    HOME
    push rax
    push rax
    mov rdi, r14
    call gx_adopt
    pop rax
    pop rax
    LOADTOP rbx
    cmp qword ptr [r14+C_MAP], 0
    jne .Lt0_land
2:
    mov rbp, rax
    jmp qword ptr [r12+8]
.Lt0_land:
    xor edx, edx
    LAND

// Tier 0 with a host hook before every instruction (--trace, profiles).
    .globl gx_t0_traced
HANDLER gx_t0_traced
    mov [r14+C_PC], rbp
    HOME
    mov [r14+C_GAS], r13
    mov rdi, r14
    mov rsi, rbx
    call gx_trace_step
    LOADTOP rbx
    T0_BODY 1

// Counts one scheduled dispatch. Only profile schedules contain this item.
HANDLER h_prof
    mov eax, [r12+8]
    lea rcx, [rip + gx_prof]
    inc qword ptr [rcx+rax*8+16]
    inc qword ptr [rcx]
    cmp qword ptr [r14+C_INT1], 0
    jne 1f
    mov qword ptr [r14+C_INT1], 1
    inc qword ptr [rcx+8]
1:
    NEXT2

// The map had no compiled block for the target in rax.
    .p2align 4
land_slow:
    cmp rax, [r14+C_CODELEN]
    jae h_fail
    HOME
    push rax
    push rax
    mov rdi, r14
    mov rsi, rax
    call gx_visit
    pop rsi
    pop rsi
    LOADTOP rbx
    cmp eax, BAD
    je h_fail
    cmp eax, COLD
    je 1f
    mov r12, [r14+C_ITEMS]
    lea r12, [r12+rax*8]
    jmp qword ptr [r12]
1:
    mov rbp, rsi
    jmp qword ptr [r14+C_T0]

// bool gx_jumpdest(const u8 *code /*rdi*/, size_t len /*rsi, unused*/, size_t t /*rdx*/)
// Decide whether code[t], a 0x5b byte, starts an instruction. A byte starts
// one when none of the 32 bytes before it is a PUSH long enough to cover it.
// Step back to the nearest covering candidate (one AVX2 compare per step)
// until that holds, then decode forward. Never scans from offset zero.
// Clobbers only rax rcx rdx rsi rdi and ymm0-ymm1.
    .globl gx_jumpdest
    .type gx_jumpdest, @function
    .p2align 4
gx_jumpdest:
    push r8
    xor r8d, r8d
    mov rsi, rdx
1:
    test rsi, rsi
    jz 6f
    cmp rsi, 32
    jb 3f
    // Byte j of the window sits 32 - j before the cursor. It covers the
    // cursor when it lies in [0x7f - j, 0x7f]: a subtract and a compare.
    vmovdqu ymm0, [rdi+rsi-32]
    vpsubb ymm0, ymm0, [rip + jd_first]
    vpminub ymm1, ymm0, [rip + jd_span]
    vpcmpeqb ymm1, ymm1, ymm0
    vpmovmskb eax, ymm1
    test eax, eax
    jz 6f
    lzcnt eax, eax
    inc eax
2:
    cmp r8d, 64
    jae 5f
    inc r8d
    sub rsi, rax
    jmp 1b
3:
    mov eax, 1
4:
    cmp rax, rsi
    ja 6f
    mov rcx, rsi
    sub rcx, rax
    movzx ecx, byte ptr [rdi+rcx]
    cmp ecx, 0x7f
    ja 41f
    sub ecx, 0x5f
    cmp ecx, eax
    jge 2b
41:
    inc eax
    jmp 4b
5:
    xor esi, esi
6:
    vzeroupper
7:
    cmp rsi, rdx
    jae 9f
    movzx eax, byte ptr [rdi+rsi]
    lea ecx, [rax-0x60]
    cmp ecx, 0x1f
    ja 8f
    lea rsi, [rsi+rax-0x5e]
    jmp 7b
8:
    inc rsi
    jmp 7b
9:
    sete al
    movzx eax, al
    pop r8
    ret
    .size gx_jumpdest, . - gx_jumpdest
    .section .rodata
    .p2align 5
jd_first:
    .byte 0x7f, 0x7e, 0x7d, 0x7c, 0x7b, 0x7a, 0x79, 0x78, 0x77, 0x76, 0x75, 0x74, 0x73, 0x72, 0x71, 0x70
    .byte 0x6f, 0x6e, 0x6d, 0x6c, 0x6b, 0x6a, 0x69, 0x68, 0x67, 0x66, 0x65, 0x64, 0x63, 0x62, 0x61, 0x60
jd_span:
    .byte 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    .byte 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
jd_5b:
  .rept 32
    .byte 0x5b
  .endr
    .text

// ---- Stack ----
HANDLER h_push
    SPILL
    mov r8d, [r12+8]
    ZERO_HI
    NEXT2
HANDLER h_push64
    SPILL
    mov r8, [r12+8]
    ZERO_HI
    NEXT2
HANDLER h_push256
    SPILL
    LOADTOP r12, 8
    NEXTN 40
// Two small PUSHes in one dispatch. Operand: first value, second value.
HANDLER h_push_push
    HOME
    mov eax, [r12+8]
    mov [rbx+32], rax
    mov qword ptr [rbx+40], 0
    mov qword ptr [rbx+48], 0
    mov qword ptr [rbx+56], 0
    add rbx, 64
    mov r8d, [r12+12]
    ZERO_HI
    NEXT2
HANDLER op_push0
    SPILL
    xor r8d, r8d
    ZERO_HI
    NEXT
HANDLER op_pop
    DROP 1
    NEXT
HANDLER h_popn
    movzx eax, word ptr [r12+12]
    shl eax, 5
    sub rbx, rax
    LOADTOP rbx
    NEXT2
HANDLER h_swap1_pop
    sub rbx, 32
    NEXT
// SWAPn, POP for n >= 2: the top word lands in slot n and the word below
// the top becomes the top. Operand: -32n.
HANDLER h_swap_pop
    movsxd rax, dword ptr [r12+8]
    mov [rbx+rax], r8
    mov [rbx+rax+8], r9
    mov [rbx+rax+16], r10
    mov [rbx+rax+24], r11
    DROP 1
    NEXT2
HANDLER op_dup1
    SPILL
    NEXT
  .irp n, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
HANDLER op_dup\n
    SPILL
    LOADTOP rbx, -32*\n
    NEXT
  .endr
  .irp n, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
HANDLER op_swap\n
    mov rax, [rbx - 32*\n]
    mov rcx, [rbx - 32*\n + 8]
    mov rdx, [rbx - 32*\n + 16]
    mov rsi, [rbx - 32*\n + 24]
    mov [rbx - 32*\n], r8
    mov [rbx - 32*\n + 8], r9
    mov [rbx - 32*\n + 16], r10
    mov [rbx - 32*\n + 24], r11
    mov r8, rax
    mov r9, rcx
    mov r10, rdx
    mov r11, rsi
    NEXT
  .endr
HANDLER h_mask160
    mov r10d, r10d
    xor r11d, r11d
    NEXT

// ---- Control flow ----
.macro DEST_CHECK
    mov rax, r9
    or rax, r10
    or rax, r11
    jnz h_fail
    cmp r8, [r14+C_CODELEN]
    jae h_fail
    mov rax, [r14+C_CODE]
    cmp byte ptr [rax+r8], 0x5b
    jne h_fail
    mov rax, r8
.endm
HANDLER op_jump
    DEST_CHECK
    DROP 1
    xor edx, edx
    LAND
HANDLER op_jumpi
    mov rax, [rbx-32]
    or rax, [rbx-24]
    or rax, [rbx-16]
    or rax, [rbx-8]
    jnz 1f
    DROP 2
    NEXT
1:
    DEST_CHECK
    DROP 2
    xor edx, edx
    LAND
// A static jump first resolves its target through the map. Once the target
// has a compiled block, the item rewrites itself: its operand becomes the
// block's item index and its handler becomes the `_d` twin below, which loads
// the next ip without touching the map.
.macro TAKE_MAP base
    mov eax, [r12+8]
    mov rcx, [r14+C_MAP]
    mov ecx, [rcx+rax*4]
    cmp ecx, SEEN
    jae 9f
    mov [r12+8], ecx
    lea rdx, [rip + \base\()_d]
    mov [r12], rdx
    mov r12, [r14+C_ITEMS]
    lea r12, [r12+rcx*8]
    jmp qword ptr [r12]
9:
    xor edx, edx
    jmp land_slow
.endm
.macro TAKE_DIRECT base
    mov eax, [r12+8]
    mov r12, [r14+C_ITEMS]
    lea r12, [r12+rax*8]
    jmp qword ptr [r12]
.endm
// DUPa, DUPb, compare, PUSH target, JUMPI. The stack is left unchanged.
// rsi points at the first duplicate, rdi at the second.
.macro PAIR_SETUP
    HOME
    movzx eax, word ptr [r12+12]
    mov ecx, eax
    and eax, 15
    shl eax, 5
    mov rsi, rbx
    sub rsi, rax
    shr ecx, 4
    mov eax, ecx
    shl eax, 5
    lea rdi, [rbx+32]
    sub rdi, rax
    test ecx, ecx
    cmovz rdi, rsi
.endm
// CF = [p] < [q]
.macro CMP_MEM p, q
    mov rax, [\p]
    cmp rax, [\q]
    mov rax, [\p+8]
    sbb rax, [\q+8]
    mov rax, [\p+16]
    sbb rax, [\q+16]
    mov rax, [\p+24]
    sbb rax, [\q+24]
.endm
.macro JUMPERS sfx, take
HANDLER h_jump_s\sfx
    \take h_jump_s
HANDLER h_jumpi_s\sfx
    mov rax, r8
    or rax, r9
    or rax, r10
    or rax, r11
    DROP 1
    jnz 1f
    NEXT2
1:
    \take h_jumpi_s
HANDLER h_iszero_jumpi\sfx
    mov rax, r8
    or rax, r9
    or rax, r10
    or rax, r11
    DROP 1
    jz 1f
    NEXT2
1:
    \take h_iszero_jumpi
HANDLER h_lt_jumpi\sfx
    cmp r8, [rbx-32]
    sbb r9, [rbx-24]
    sbb r10, [rbx-16]
    sbb r11, [rbx-8]
    DROP 2
    jb 1f
    NEXT2
1:
    \take h_lt_jumpi
HANDLER h_gt_jumpi\sfx
    mov rax, [rbx-32]
    cmp rax, r8
    mov rax, [rbx-24]
    sbb rax, r9
    mov rax, [rbx-16]
    sbb rax, r10
    mov rax, [rbx-8]
    sbb rax, r11
    DROP 2
    jb 1f
    NEXT2
1:
    \take h_gt_jumpi
HANDLER h_eq_jumpi\sfx
    xor r8, [rbx-32]
    xor r9, [rbx-24]
    xor r10, [rbx-16]
    xor r11, [rbx-8]
    or r8, r9
    or r10, r11
    or r8, r10
    DROP 2
    jz 1f
    NEXT2
1:
    \take h_eq_jumpi
HANDLER h_dup_dup_lt_jumpi\sfx
    PAIR_SETUP
    CMP_MEM rdi, rsi
    jb 1f
    NEXT2
1:
    \take h_dup_dup_lt_jumpi
HANDLER h_dup_dup_gt_jumpi\sfx
    PAIR_SETUP
    CMP_MEM rsi, rdi
    jb 1f
    NEXT2
1:
    \take h_dup_dup_gt_jumpi
HANDLER h_dup_dup_eq_jumpi\sfx
    PAIR_SETUP
    mov rax, [rsi]
    xor rax, [rdi]
    mov rcx, [rsi+8]
    xor rcx, [rdi+8]
    or rax, rcx
    mov rcx, [rsi+16]
    xor rcx, [rdi+16]
    or rax, rcx
    mov rcx, [rsi+24]
    xor rcx, [rdi+24]
    or rax, rcx
    jz 1f
    NEXT2
1:
    \take h_dup_dup_eq_jumpi
HANDLER h_dup_iszero_jumpi\sfx
    movzx eax, word ptr [r12+12]
    test eax, eax
    jz 2f
    shl eax, 5
    mov rsi, rbx
    sub rsi, rax
    mov rax, [rsi]
    or rax, [rsi+8]
    or rax, [rsi+16]
    or rax, [rsi+24]
    jz 1f
    NEXT2
2:
    // DUP1: test the top word in its registers.
    mov rax, r8
    or rax, r9
    or rax, r10
    or rax, r11
    jz 1f
    NEXT2
1:
    \take h_dup_iszero_jumpi
// SWAPn, PUSH1 k, SWAP1, SUB, DUP1, SWAPn+1, SWAP1, PUSH target, JUMPI:
// subtract k from the counter in slot n and loop while it is nonzero.
HANDLER h_countdown\sfx
    movzx eax, word ptr [r12+12]
    movzx ecx, al
    shr eax, 8
    shl ecx, 5
    mov rsi, rbx
    sub rsi, rcx
    mov rdx, [rsi]
    sub rdx, rax
    mov [rsi], rdx
    mov rcx, [rsi+8]
    sbb rcx, 0
    mov [rsi+8], rcx
    mov rax, [rsi+16]
    sbb rax, 0
    mov [rsi+16], rax
    mov rdi, [rsi+24]
    sbb rdi, 0
    mov [rsi+24], rdi
    or rdx, rcx
    or rdx, rax
    or rdx, rdi
    jnz 1f
    NEXT2
1:
    \take h_countdown
.endm
JUMPERS _m, TAKE_MAP
JUMPERS _d, TAKE_DIRECT
HANDLER h_fall
    mov eax, [r12+8]
    mov edx, 1
    LAND

// ---- Memory ----
HANDLER op_mload
    TOP_U32
    lea rax, [r8+32]
    MEM_ENSURE
    movbe r11, [r15+r8]
    movbe r10, [r15+r8+8]
    movbe r9, [r15+r8+16]
    movbe r8, [r15+r8+24]
    NEXT
.macro STORE_WORD_FROM base, off
    mov rax, [rbx-32]
    movbe [\base+\off+24], rax
    mov rax, [rbx-24]
    movbe [\base+\off+16], rax
    mov rax, [rbx-16]
    movbe [\base+\off+8], rax
    mov rax, [rbx-8]
    movbe [\base+\off], rax
.endm
HANDLER op_mstore
    TOP_U32
    lea rax, [r8+32]
    MEM_ENSURE
    STORE_WORD_FROM r15, r8
    DROP 2
    NEXT
HANDLER op_mstore8
    TOP_U32
    lea rax, [r8+1]
    MEM_ENSURE
    mov al, [rbx-32]
    mov [r15+r8], al
    DROP 2
    NEXT
HANDLER op_msize
    SPILL
    mov r8, [r14+C_MEMSIZE]
    ZERO_HI
    NEXT
// DUP2, MSTORE: store the top word at the offset below it and pop it.
HANDLER h_dup2_mstore
    mov rbp, [rbx-32]
    mov rax, rbp
    shr rax, 32
    or rax, [rbx-24]
    or rax, [rbx-16]
    or rax, [rbx-8]
    jnz h_fail
    lea rax, [rbp+32]
    MEM_ENSURE
    movbe [r15+rbp+24], r8
    movbe [r15+rbp+16], r9
    movbe [r15+rbp+8], r10
    movbe [r15+rbp], r11
    DROP 1
    NEXT
HANDLER h_push_mload
    mov ebp, [r12+8]
    lea rax, [rbp+32]
    MEM_ENSURE
    SPILL
    movbe r11, [r15+rbp]
    movbe r10, [r15+rbp+8]
    movbe r9, [r15+rbp+16]
    movbe r8, [r15+rbp+24]
    NEXT2
HANDLER h_push_mstore
    mov ebp, [r12+8]
    lea rax, [rbp+32]
    MEM_ENSURE
    movbe [r15+rbp+24], r8
    movbe [r15+rbp+16], r9
    movbe [r15+rbp+8], r10
    movbe [r15+rbp], r11
    DROP 1
    NEXT2
// MLOAD, PUSH k, SAR with k >= 192: only the high limb survives, but the
// full 32-byte load is still charged.
HANDLER h_mload_push_sar
    TOP_U32
    lea rax, [r8+32]
    MEM_ENSURE
    movbe r8, [r15+r8]
    movzx ecx, word ptr [r12+12]
    sarx r8, r8, rcx
    mov r9, r8
    sar r9, 63
    mov r10, r9
    mov r11, r9
    NEXT2
// DUPn, ADD, MLOAD: load from top + n-th word.
HANDLER h_dup_add_mload
    HOME
    movzx eax, word ptr [r12+12]
    shl eax, 5
    mov rsi, rbx
    sub rsi, rax
    add r8, [rsi]
    adc r9, [rsi+8]
    adc r10, [rsi+16]
    adc r11, [rsi+24]
    TOP_U32
    lea rax, [r8+32]
    MEM_ENSURE
    movbe r11, [r15+r8]
    movbe r10, [r15+r8+8]
    movbe r9, [r15+r8+16]
    movbe r8, [r15+r8+24]
    NEXT2

// ---- KECCAK256 ----
// Hashes of 32- and 64-byte inputs (mapping and array slots) are remembered
// in a per-thread, two-way set-associative memo keyed by the exact input
// bytes: 8192 sets of two 128-byte entries.
//   entry: key bytes [0,64)  hash limbs [64,96)  tag [96,104)
// The tag is the memo epoch shifted left 8, plus the input length, so a hit
// needs the same length, the same bytes and the current epoch. A zeroed entry
// never matches. gx_cache_reset starts a new epoch, which empties the memo.
#define KC_SETS_LOG2 13
#define KC_HASH  64
#define KC_TAG   96
// Hit: load the hash from entry rdi. Compare `bytes` bytes of the key.
.macro KC_PROBE bytes, miss
    cmp [rdi+KC_TAG], rdx
    jne \miss
    vmovdqu ymm0, [rsi]
    vpcmpeqb ymm0, ymm0, [rdi]
  .if \bytes == 64
    vmovdqu ymm1, [rsi+32]
    vpcmpeqb ymm1, ymm1, [rdi+32]
    vpand ymm0, ymm0, ymm1
  .endif
    vpmovmskb eax, ymm0
    cmp eax, -1
    jne \miss
.endm
.macro KC_LOOKUP bytes
    // rsi = input. Mix its limbs into a set index.
    mov rax, [rsi]
    rorx rcx, [rsi+8], 51
    xor rax, rcx
    rorx rcx, [rsi+16], 35
    xor rax, rcx
    rorx rcx, [rsi+24], 23
    xor rax, rcx
  .if \bytes == 64
    rorx rcx, [rsi+32], 7
    xor rax, rcx
    rorx rcx, [rsi+40], 43
    xor rax, rcx
    rorx rcx, [rsi+48], 17
    xor rax, rcx
    rorx rcx, [rsi+56], 59
    xor rax, rcx
  .endif
    mov rcx, 0x9e3779b97f4a7c15
    imul rax, rcx
    shr rax, 64 - KC_SETS_LOG2
    shl rax, 8
    mov rdi, qword ptr fs:[0]
    mov rdx, [rdi + keccak_epoch@TPOFF]
    lea rdi, [rdi + rax + keccak_memo@TPOFF]
    or rdx, \bytes
    KC_PROBE \bytes, 3f
    jmp 5f
3:
    add rdi, 128
    KC_PROBE \bytes, 4f
    jmp 5f
4:
    // Miss: hash, then insert as the first way, moving the old first way
    // to the second.
    vzeroupper
    sub rdi, 128
    push rdi
    push rdx
    push rsi
    mov rdi, rsi
    mov esi, \bytes
    lea rdx, [r14+S_U]
    call gx_keccak256
    pop rsi
    pop rdx
    pop rdi
    movbe r11, [r14+S_U]
    movbe r10, [r14+S_U+8]
    movbe r9, [r14+S_U+16]
    movbe r8, [r14+S_U+24]
    vmovdqu ymm0, [rdi]
    vmovdqu ymm1, [rdi+32]
    vmovdqu ymm2, [rdi+64]
    vmovdqu ymm3, [rdi+96]
    vmovdqu [rdi+128], ymm0
    vmovdqu [rdi+160], ymm1
    vmovdqu [rdi+192], ymm2
    vmovdqu [rdi+224], ymm3
    vmovdqu ymm0, [rsi]
    vmovdqu [rdi], ymm0
  .if \bytes == 64
    vmovdqu ymm1, [rsi+32]
    vmovdqu [rdi+32], ymm1
  .endif
    vzeroupper
    mov [rdi+KC_HASH], r8
    mov [rdi+KC_HASH+8], r9
    mov [rdi+KC_HASH+16], r10
    mov [rdi+KC_HASH+24], r11
    mov [rdi+KC_TAG], rdx
    sub rbx, 32
    NEXT
5:
    vzeroupper
    LOADTOP rdi, KC_HASH
    sub rbx, 32
    NEXT
.endm
HANDLER op_keccak
    mov rax, [rbx-24]
    or rax, [rbx-16]
    or rax, [rbx-8]
    jnz h_fail
    mov rsi, [rbx-32]
    test rsi, rsi
    jz 1f
    mov rax, rsi
    or rax, r8
    shr rax, 32
    or rax, r9
    or rax, r10
    or rax, r11
    jnz h_fail
    // The offset fits 32 bits, so r9 is free to carry the length.
    mov r9, rsi
    lea rax, [r8+r9]
    MEM_ENSURE
    lea rax, [r9+31]
    shr rax, 5
    lea rax, [rax+rax*2]
    add rax, rax
    sub r13, rax
    jb h_fail
    lea rsi, [r15+r8]
    cmp r9, 64
    je .Lkeccak_64
    cmp r9, 32
    je .Lkeccak_32
    mov rdi, rsi
    mov rsi, r9
    lea rdx, [r14+S_U]
    call gx_keccak256
    movbe r11, [r14+S_U]
    movbe r10, [r14+S_U+8]
    movbe r9, [r14+S_U+16]
    movbe r8, [r14+S_U+24]
    sub rbx, 32
    NEXT
1:
    mov r11, 0xc5d2460186f7233c
    mov r10, 0x927e7db2dcc703c0
    mov r9, 0xe500b653ca82273b
    mov r8, 0x7bfad8045d85a470
    sub rbx, 32
    NEXT
.Lkeccak_32:
    KC_LOOKUP 32
.Lkeccak_64:
    KC_LOOKUP 64

// void gx_cache_reset(void): forget this thread's KECCAK memo and MULMOD
// reciprocal, as a freshly constructed EVM would start.
    .globl gx_cache_reset
    .type gx_cache_reset, @function
    .p2align 4
gx_cache_reset:
    mov rax, qword ptr fs:[0]
    add qword ptr [rax + keccak_epoch@TPOFF], 256
    lea rdi, [rax + mulmod_cache@TPOFF]
    mov ecx, 8 * 128 / 8
    xor eax, eax
    rep stosq
    ret
    .size gx_cache_reset, . - gx_cache_reset
    .section .tbss, "awT", @nobits
    .p2align 6
keccak_memo:
    .zero 128 * 2 * (1 << KC_SETS_LOG2)
keccak_epoch:
    .zero 8
    .text

// ---- Environment ----
.macro PUSH_W base, off
    SPILL
    LOADTOP \base, \off
    NEXT
.endm
.macro PUSH_Q src
    SPILL
    mov r8, \src
    ZERO_HI
    NEXT
.endm
HANDLER op_address
    mov rax, [r14+C_SELF]
    PUSH_W rax, A_ADDR
HANDLER op_selfbalance
    mov rax, [r14+C_SELF]
    PUSH_W rax, A_BALANCE
HANDLER op_caller
    PUSH_W r14, C_CALLER
HANDLER op_callvalue
    PUSH_W r14, C_VALUE
.macro WORLD_WORD name, off
HANDLER op_\name
    mov rax, [r14+C_WORLD]
    PUSH_W rax, \off
.endm
WORLD_WORD origin, W_ORIGIN
WORLD_WORD gasprice, W_PRICE
WORLD_WORD coinbase, W_COINBASE
WORLD_WORD timestamp, W_TIME
WORLD_WORD number, W_NUMBER
WORLD_WORD random, W_RANDOM
WORLD_WORD gaslimit, W_LIMIT
WORLD_WORD chainid, W_CHAIN
WORLD_WORD basefee, W_BASE
WORLD_WORD blobbasefee, W_BLOBBASE
HANDLER op_calldatasize
    PUSH_Q [r14+C_INPUTLEN]
HANDLER op_codesize
    PUSH_Q [r14+C_CODELEN]
HANDLER op_returndatasize
    PUSH_Q [r14+C_RETLEN]
HANDLER op_gas
    PUSH_Q r13
HANDLER op_pc
    SPILL
    mov r8d, [r12+8]
    ZERO_HI
    NEXT2
HANDLER op_calldataload
    mov rax, r9
    or rax, r10
    or rax, r11
    jnz 2f
    mov rcx, [r14+C_INPUTLEN]
    cmp r8, rcx
    jae 2f
    sub rcx, r8
    mov rsi, [r14+C_INPUT]
    add rsi, r8
    cmp rcx, 32
    jb 1f
    movbe r11, [rsi]
    movbe r10, [rsi+8]
    movbe r9, [rsi+16]
    movbe r8, [rsi+24]
    NEXT
1:
    xor eax, eax
    mov [r14+S_U], rax
    mov [r14+S_U+8], rax
    mov [r14+S_U+16], rax
    mov [r14+S_U+24], rax
    lea rdi, [r14+S_U]
    rep movsb
    movbe r11, [r14+S_U]
    movbe r10, [r14+S_U+8]
    movbe r9, [r14+S_U+16]
    movbe r8, [r14+S_U+24]
    NEXT
2:
    xor r8d, r8d
    ZERO_HI
    NEXT

// ---- Storage: inline probe of the thread's slot memo ----
// Leaves the slot in rdi on a hit, or jumps to `miss`. The line is
// (mix(key) ^ tag) * K >> 54, and a line matches when its tag equals the
// frame's tag (memo epoch of the world << 48 | Account*). The mix must match
// memoLine() in src/evm.zig. Clobbers rax rcx rsi rdi.
.macro MEMO_PROBE miss
    rorx rax, r9, 47
    xor rax, r8
    rorx rcx, r10, 33
    xor rax, rcx
    rorx rcx, r11, 17
    xor rax, rcx
    mov rsi, [r14+C_MTAG]
    xor rax, rsi
    mov rcx, 0x9e3779b97f4a7c15
    imul rax, rcx
    shr rax, 54
    shl eax, 4
    add rax, [r14+C_MEMO]
    cmp [rax], rsi
    jne \miss
    mov rdi, [rax+8]
    cmp [rdi], r8
    jne \miss
    cmp [rdi+8], r9
    jne \miss
    cmp [rdi+16], r10
    jne \miss
    cmp [rdi+24], r11
    jne \miss
.endm
HANDLER op_sload
    test byte ptr [r14+C_FLAGS], 1
    jz 1f
    MEMO_PROBE 1f
    cmp byte ptr [rdi+SL_WARM], 0
    je 1f
    sub r13, 100
    jb h_fail
    LOADTOP rdi, SL_V
    NEXT
1:
    mov edx, 0x54
    jmp host_call
HANDLER op_tload
    MEMO_PROBE 1f
    LOADTOP rdi, SL_T
    NEXT
1:
    mov edx, 0x5c
    jmp host_call
HANDLER op_tstore
    cmp dword ptr [r14+C_READONLY], 0
    jne h_fail
    MEMO_PROBE 1f
    // Journal the old transient value, then overwrite it.
    mov rsi, [r14+C_WORLD]
    mov rax, [rsi+W_UNDO]
    cmp rax, [rsi+W_JCAP]
    je 1f
    lea rcx, [rax+rax*2]
    shl rcx, 4
    add rcx, [rsi+W_JOURNAL]
    inc rax
    mov [rsi+W_UNDO], rax
    lea rdx, [rdi+SL_T]
    mov [rcx], rdx
    mov rax, [rdi+SL_T]
    mov [rcx+8], rax
    mov rax, [rdi+SL_T+8]
    mov [rcx+16], rax
    mov rax, [rdi+SL_T+16]
    mov [rcx+24], rax
    mov rax, [rdi+SL_T+24]
    mov [rcx+32], rax
    mov byte ptr [rcx+40], 32
    mov rax, [rbx-32]
    mov [rdi+SL_T], rax
    mov rax, [rbx-24]
    mov [rdi+SL_T+8], rax
    mov rax, [rbx-16]
    mov [rdi+SL_T+16], rax
    mov rax, [rbx-8]
    mov [rdi+SL_T+24], rax
    DROP 2
    NEXT
1:
    mov edx, 0x5d
    jmp host_call

// ---- Remaining fusions ----
HANDLER h_mul_add
    lea rsi, [rbx-32]
    call mul_mem
    add r8, [rbx-64]
    adc r9, [rbx-56]
    adc r10, [rbx-48]
    adc r11, [rbx-40]
    sub rbx, 64
    NEXT
// DUP1, SWAP2, MUL: the word below the top becomes the old top, and the top
// becomes their product.
HANDLER h_dup1_swap2_mul
    mov rax, [rbx-32]
    mov [r14+S_B], rax
    mov rax, [rbx-24]
    mov [r14+S_B+8], rax
    mov rax, [rbx-16]
    mov [r14+S_B+16], rax
    mov rax, [rbx-8]
    mov [r14+S_B+24], rax
    mov [rbx-32], r8
    mov [rbx-24], r9
    mov [rbx-16], r10
    mov [rbx-8], r11
    lea rsi, [r14+S_B]
    call mul_mem
    NEXT
HANDLER h_dup1_swap2_add
    mov rax, [rbx-32]
    mov rcx, [rbx-24]
    mov rdx, [rbx-16]
    mov rsi, [rbx-8]
    mov [rbx-32], r8
    mov [rbx-24], r9
    mov [rbx-16], r10
    mov [rbx-8], r11
    add r8, rax
    adc r9, rcx
    adc r10, rdx
    adc r11, rsi
    NEXT
// PUSH d, SWAP1, DIV with a nonzero 64-bit d. Operands: shift, the
// normalized divisor and its reciprocal, computed once by the analyzer.
HANDLER h_push_swap1_div
    movzx ecx, word ptr [r12+12]
    mov rax, [r12+16]
    shrx rcx, rax, rcx
    call div_limb
    NEXTN 32
.macro WIDE name, lo, hi
HANDLER h_wide_\name
    \lo r8, [r12+8]
    \hi r9, [r12+16]
    \hi r10, [r12+24]
    \hi r11, [r12+32]
    NEXTN 40
.endm
WIDE add, add, adc
WIDE and, and, and
WIDE or, or, or
WIDE xor, xor, xor
// DUP1, PUSH1 k, SHL or SHR, XOR: x ^ (x << k) or x ^ (x >> k).
// For 0 < k < 64 everything stays in registers; each limb only needs its
// neighbor's original value, so the limbs are updated in dependency order.
HANDLER h_dup_shift_xor
    mov ecx, [r12+8]
    lea eax, [rcx-1]
    cmp eax, 62
    ja 3f
    mov edx, 64
    sub edx, ecx
    cmp word ptr [r12+12], 0x1b
    je 1f
    shrx rax, r8, rcx
    shlx rsi, r9, rdx
    or rax, rsi
    xor r8, rax
    shrx rax, r9, rcx
    shlx rsi, r10, rdx
    or rax, rsi
    xor r9, rax
    shrx rax, r10, rcx
    shlx rsi, r11, rdx
    or rax, rsi
    xor r10, rax
    shrx rax, r11, rcx
    xor r11, rax
    NEXT2
1:
    shlx rax, r11, rcx
    shrx rsi, r10, rdx
    or rax, rsi
    xor r11, rax
    shlx rax, r10, rcx
    shrx rsi, r9, rdx
    or rax, rsi
    xor r10, rax
    shlx rax, r9, rcx
    shrx rsi, r8, rdx
    or rax, rsi
    xor r9, rax
    shlx rax, r8, rcx
    xor r8, rax
    NEXT2
3:
    // k = 0 or k >= 64: shift a copy through the general routine.
    mov [r14+S_B], r8
    mov [r14+S_B+8], r9
    mov [r14+S_B+16], r10
    mov [r14+S_B+24], r11
    cmp word ptr [r12+12], 0x1b
    jne 1f
    call shl256
    jmp 2f
1:
    call shr256
2:
    xor r8, [r14+S_B]
    xor r9, [r14+S_B+8]
    xor r10, [r14+S_B+16]
    xor r11, [r14+S_B+24]
    NEXT2

// ---- Handler table, indexed by handler id (see src/analysis.zig) ----
    .section .rodata
    .globl gx_handlers
    .p2align 6
gx_handlers:
    // 0x00
    .quad h_stop, op_ADD, op_MUL, op_SUB, op_DIV, op_SDIV, op_MOD, op_SMOD
    .quad op_addmod, op_mulmod, op_exp, op_signextend, h_fail, h_fail, h_fail, h_fail
    // 0x10
    .quad op_LT, op_GT, op_SLT, op_SGT, op_EQ, op_iszero, op_AND, op_OR
    .quad op_XOR, op_not, op_BYTE, op_SHL, op_SHR, op_SAR, op_clz, h_fail
    // 0x20
    .quad op_keccak
  .rept 15
    .quad h_fail
  .endr
    // 0x30
    .quad op_address, op_host_31, op_origin, op_caller, op_callvalue, op_calldataload, op_calldatasize, op_host_37
    .quad op_codesize, op_host_39, op_gasprice, op_host_3b, op_host_3c, op_returndatasize, op_host_3e, op_host_3f
    // 0x40
    .quad op_host_40, op_coinbase, op_timestamp, op_number, op_random, op_gaslimit, op_chainid, op_selfbalance
    .quad op_basefee, op_host_49, op_blobbasefee, h_fail, h_fail, h_fail, h_fail, h_fail
    // 0x50
    .quad op_pop, op_mload, op_mstore, op_mstore8, op_sload, op_host_55, op_jump, op_jumpi
    .quad op_pc, op_msize, op_gas, h_fail, op_tload, op_tstore, op_host_5e, op_push0
    // 0x60 .. 0x7f
  .rept 32
    .quad h_fail
  .endr
    // 0x80
    .quad op_dup1, op_dup2, op_dup3, op_dup4, op_dup5, op_dup6, op_dup7, op_dup8
    .quad op_dup9, op_dup10, op_dup11, op_dup12, op_dup13, op_dup14, op_dup15, op_dup16
    // 0x90
    .quad op_swap1, op_swap2, op_swap3, op_swap4, op_swap5, op_swap6, op_swap7, op_swap8
    .quad op_swap9, op_swap10, op_swap11, op_swap12, op_swap13, op_swap14, op_swap15, op_swap16
    // 0xa0
    .quad op_host_a0, op_host_a1, op_host_a2, op_host_a3, op_host_a4
  .rept 11
    .quad h_fail
  .endr
    // 0xb0 .. 0xef
  .rept 64
    .quad h_fail
  .endr
    // 0xf0
    .quad op_host_f0, op_host_f1, op_host_f2, op_host_f3, op_host_f4, op_host_f5, h_fail, h_fail
    .quad h_fail, h_fail, op_host_fa, h_fail, h_fail, op_host_fd, h_fail, op_host_ff
    // 256
    .quad h_begin, h_fail, h_push, h_push64, h_push256, h_popn
    .quad h_jump_s_m, h_jumpi_s_m, h_iszero_jumpi_m, h_lt_jumpi_m, h_gt_jumpi_m, h_eq_jumpi_m
    .quad h_mask160, h_dup2_mstore, h_push_mload, h_push_mstore, h_fall
    .quad h_mload_push_sar, h_dup_add_mload, h_dup1_swap2_mul, h_dup1_swap2_add
    .quad h_dup_dup_lt_jumpi_m, h_dup_dup_gt_jumpi_m, h_dup_dup_eq_jumpi_m
    .quad h_push_swap1_div, h_mul_add, h_swap1_pop, h_countdown_m
    .quad h_wide_add, h_wide_and, h_wide_or, h_wide_xor
    .quad h_dup_shift_xor, h_dup_iszero_jumpi_m, h_push_push, h_swap_pop
  .irp name, ADD, MUL, SUB, DIV, SDIV, MOD, SMOD, LT, GT, SLT, SGT, EQ, AND, OR, XOR, BYTE, SHL, SHR, SAR
    .quad imm_\name, dup_\name, swap_\name, rimm_\name
  .endr
  .irp name, ADD, MUL, SUB, DIV, SDIV, MOD, SMOD, LT, GT, SLT, SGT, EQ, AND, OR, XOR, BYTE, SHL, SHR, SAR
    .quad wimm_\name, wrimm_\name
  .endr
    .quad h_prof
gx_handlers_end:
// Tier 0 handlers for PUSH1, PUSH2, PUSH3..32, JUMP, JUMPI, JUMPDEST, PC.
    .globl gx_t0_special
gx_t0_special:
    .quad t0_push1, t0_push2, t0_push, t0_jump, t0_jumpi, t0_jumpdest, t0_pc
    .globl gx_handler_count
    .p2align 3
gx_handler_count:
    .quad (gx_handlers_end - gx_handlers) / 8
    .text
