// Shared definitions for the raw x86-64 interpreter.
//
// Pinned register ABI, live across every handler of a frame:
//   r8, r9, r10, r11  top-of-stack word, limb 0 (least significant) .. limb 3
//   rbx               EVM stack pointer: the home slot of the top word. The
//                     word below the top lives at [rbx-32]. A push stores the
//                     top to [rbx] and adds 32.
//   r12               schedule ip: points at the current 8-byte item, which
//                     holds this handler's address. Operands follow it.
//   r13               gas remaining
//   r14               FrameCtx*
//   r15               EVM memory base
//   rax rcx rdx rsi rdi rbp   scratch
//
// Handlers never build a frame. They end by loading the next handler address
// from the schedule and jumping to it.

// ---- FrameCtx offsets (mirrored in src/host.zig, asserted at comptime) ----
#define C_GAS       0x000
#define C_MEM       0x008
#define C_MEMSIZE   0x010
#define C_CODE      0x018
#define C_CODELEN   0x020
#define C_BIAS      0x028
#define C_ITEMS     0x030
#define C_MAP       0x038
#define C_TAB       0x040
#define C_PC        0x048
#define C_TMP       0x050
#define C_T0        0x058
#define C_WORLD     0x060
#define C_SELF      0x068
#define C_INPUT     0x070
#define C_INPUTLEN  0x078
#define C_RET       0x080
#define C_RETLEN    0x088
#define C_STATUS    0x090
#define C_OUT       0x098
#define C_OUTLEN    0x0a0
#define C_RSP       0x0a8
#define C_HEAT      0x0b0
#define C_THRESH    0x0b8
#define C_FORK      0x0c0
#define C_READONLY  0x0c4
#define C_EXPGAS    0x0c8
#define C_FLAGS     0x0d0
#define C_INT1      0x0d8
#define C_PROVEN    0x0e0
#define C_CALLER    0x120
#define C_VALUE     0x140
#define C_SCR       0x160
#define C_MEMO      0x280
#define C_MTAG      0x288
// Scratch regions inside the context.
#define S_U         (C_SCR+0x00)
#define S_V         (C_SCR+0x50)
#define S_Q         (C_SCR+0x70)
#define S_R         (C_SCR+0xb0)
#define S_E         (C_SCR+0xd0)
#define S_B         (C_SCR+0xf0)

// ---- World offsets ----
#define W_ORIGIN    0x000
#define W_PRICE     0x020
#define W_COINBASE  0x040
#define W_TIME      0x060
#define W_NUMBER    0x080
#define W_RANDOM    0x0a0
#define W_LIMIT     0x0c0
#define W_CHAIN     0x0e0
#define W_BASE      0x100
#define W_BLOBBASE  0x120
#define W_MEMO      0x140
#define W_JOURNAL   0x540
#define W_UNDO      0x548
#define W_JCAP      0x550

// ---- Account and Slot offsets ----
#define A_ADDR      0x00
#define A_BALANCE   0x20
#define SL_K        0x00
#define SL_V        0x20
#define SL_T        0x60
#define SL_WARM     0x80

// Map values at or above SEEN are visit counters, not item indexes.
#define SEEN        0xffffff00
#define COLD        0xfffffffe
#define BAD         0xffffffff
#define MAX_SCHEDULED 49152

.macro HANDLER name
    .p2align 4
\name:
.endm

// Dispatch the item after an 8-byte one.
.macro NEXT
    add r12, 8
    jmp qword ptr [r12]
.endm
// Dispatch the item after a handler word plus one operand word.
.macro NEXT2
    add r12, 16
    jmp qword ptr [r12]
.endm
.macro NEXTN n
    add r12, \n
    jmp qword ptr [r12]
.endm

// Write the top word to its home slot without moving the stack pointer.
.macro HOME
    mov [rbx], r8
    mov [rbx+8], r9
    mov [rbx+16], r10
    mov [rbx+24], r11
.endm
// Make room for a new top word.
.macro SPILL
    HOME
    add rbx, 32
.endm
// Load the top word from four scalar limbs (never a 32-byte vector load,
// which would stall on store forwarding).
.macro LOADTOP base, disp=0
    mov r8, [\base + \disp]
    mov r9, [\base + \disp + 8]
    mov r10, [\base + \disp + 16]
    mov r11, [\base + \disp + 24]
.endm
// Drop k words. Flags are preserved.
.macro DROP k
    LOADTOP rbx, -32*\k
    lea rbx, [rbx - 32*\k]
.endm
.macro ZERO_HI
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
.endm
// Fail unless the top word fits in 32 bits. Clobbers rax.
.macro TOP_U32
    mov rax, r8
    shr rax, 32
    or rax, r9
    or rax, r10
    or rax, r11
    jnz h_fail
.endm
// Make memory below rax (an end offset of at most 2^33) addressable.
// Clobbers rax rcx rdx rsi rdi. Preserves the top word and rbp.
.macro MEM_ENSURE
    cmp rax, [r14 + C_MEMSIZE]
    jbe 7f
    call mem_expand
7:
.endm
// Continue at code offset eax. edx is nonzero when the offset was reached by
// falling through, which needs no JUMPDEST proof.
.macro LAND
    mov rcx, [r14 + C_MAP]
    mov ecx, [rcx + rax*4]
    cmp ecx, SEEN
    jae land_slow
    mov r12, [r14 + C_ITEMS]
    lea r12, [r12 + rcx*8]
    jmp qword ptr [r12]
.endm
