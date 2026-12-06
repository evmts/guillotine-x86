//! Tier 1 analyzer. Turns bytecode regions into a schedule: a flat stream of
//! 8-byte items, each the address of a raw x86-64 handler, optionally followed
//! by operand words. Every block starts with a BEGIN item that checks the
//! stack and charges the static gas of the whole block.
//!
//! A schedule fills in one region at a time. The map holds, for each region
//! entry (offset zero, a JUMPDEST, or the fall-through of a region that hit its
//! size cap), either the item index of its compiled block or a count of visits
//! so far. An entry becomes hot on its third visit, and the region from there
//! to the next unconditional exit or the size cap is compiled. Cold entries
//! keep running in Tier 0, so code that runs once is never compiled.
const std = @import("std");
const evm = @import("evm.zig");
const c = evm.c;
const U = evm.U;
const Schedule = evm.Schedule;
const Fork = evm.Fork;

/// Handler ids. Ids below 256 are opcodes. The order must match the
/// `gx_handlers` table in src/asm/vm.inc.
pub const H = struct {
    pub const BEGIN = 256;
    pub const T0NEXT = 257;
    pub const PUSH = 258;
    pub const PUSH64 = 259;
    pub const PUSH256 = 260;
    pub const POPN = 261;
    pub const JUMP_S = 262;
    pub const JUMPI_S = 263;
    pub const ISZERO_JUMPI = 264;
    pub const LT_JUMPI = 265;
    pub const GT_JUMPI = 266;
    pub const EQ_JUMPI = 267;
    pub const MASK160 = 268;
    pub const DUP2_MSTORE = 269;
    pub const PUSH_MLOAD = 270;
    pub const PUSH_MSTORE = 271;
    pub const FALL = 272;
    pub const MLOAD_PUSH_SAR = 273;
    pub const DUP_ADD_MLOAD = 274;
    pub const DUP1_SWAP2_MUL = 275;
    pub const DUP1_SWAP2_ADD = 276;
    pub const DUP_DUP_LT_JUMPI = 277;
    pub const DUP_DUP_GT_JUMPI = 278;
    pub const DUP_DUP_EQ_JUMPI = 279;
    pub const PUSH_SWAP1_DIV = 280;
    pub const MUL_ADD = 281;
    pub const SWAP1_POP = 282;
    pub const COUNTDOWN = 283;
    pub const WIDE_ADD = 284;
    pub const WIDE_AND = 285;
    pub const WIDE_OR = 286;
    pub const WIDE_XOR = 287;
    pub const DUP_SHIFT_XOR = 288;
    pub const DUP_ISZERO_JUMPI = 289;
    pub const PUSH_PUSH = 290;
    pub const SWAP_POP = 291;
    /// Four fused forms per binary operation: PUSH+OP, DUPn+OP, SWAPn+OP,
    /// PUSH+SWAP1+OP.
    pub const BIN = 292;
    /// Two more per binary operation for a PUSH wider than 32 bits:
    /// PUSH+OP and PUSH+SWAP1+OP.
    pub const WBIN = BIN + 4 * BINOPS.len;
    pub const PROF = WBIN + 2 * BINOPS.len;
    pub const COUNT = PROF + 1;
};
pub const BINOPS = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16, 0x17, 0x18, 0x1a, 0x1b, 0x1c, 0x1d };
pub const BINOP_NAMES = [_][]const u8{ "ADD", "MUL", "SUB", "DIV", "SDIV", "MOD", "SMOD", "LT", "GT", "SLT", "SGT", "EQ", "AND", "OR", "XOR", "BYTE", "SHL", "SHR", "SAR" };
const fused: [256]u16 = blk: {
    var t = @as([256]u16, @splat(0));
    for (BINOPS, 0..) |op, i| t[op] = H.BIN + 4 * i;
    break :blk t;
};

pub extern const gx_handlers: [H.COUNT]u64;
pub extern const gx_handler_count: u64;
pub extern const gx_t0_special: [7]u64;
pub extern fn gx_jumpdest(code: [*]const u8, len: usize, t: usize) callconv(.c) u32;

/// Whether a handler's item carries one operand word after its address.
inline fn hasOperand(h: u32) bool {
    return switch (h) {
        0x58 => true,
        0...0x57, 0x59...255 => false,
        H.MASK160, H.DUP2_MSTORE, H.MUL_ADD, H.SWAP1_POP, H.DUP1_SWAP2_MUL, H.DUP1_SWAP2_ADD => false,
        else => true,
    };
}

// Tier 0 heat is two per call, one per taken jump and sixteen per loop
// back-edge (see .Lt0_take in src/asm/vm.inc). Code gets a schedule, and with
// it per-target visit counts, once its heat reaches one unit per 32 bytes. Below that, creating the map and compiling regions costs more than
// it saves: measured on one-shot calls into large deployed contracts, Tier 0
// alone beat a lower threshold by 20 to 30 percent.
pub const CALL_HEAT = 2;
pub const HEAT_SHIFT = 5;
pub const MAX_SCHEDULED = 49152;
/// A region stops at the first conditional jump this many bytes past its
/// entry, so a hot loop header does not drag a long cold tail into the schedule.
const REGION_BYTES = 128;
// Map values from SEEN up count visits downward from UNSEEN. COLD and BAD are
// answers from visit(), never stored.
pub const UNSEEN: u32 = 0xffffffff;
pub const BAD: u32 = 0xffffffff;
pub const COLD: u32 = 0xfffffffe;
pub const SEEN: u32 = 0xffffff00;
pub const HOT_VISITS: u32 = 3;

fn cost(op: u8) u16 {
    if (op >= 0x60 and op <= 0x9f) return 3;
    return switch (op) {
        1, 3, 0x10...0x1d, 0x35, 0x37, 0x39, 0x3e, 0x51...0x53, 0x5e, 0x49 => 3,
        2, 4...7, 11, 0x1e, 0x47 => 5,
        8, 9, 0x56 => 8,
        10, 0x57 => 10,
        0x20 => 30,
        0x30, 0x32...0x34, 0x36, 0x38, 0x3a, 0x3d, 0x41...0x46, 0x48, 0x4a, 0x50, 0x58...0x5a, 0x5f => 2,
        0x40 => 20,
        0x5b => 1,
        0x5c, 0x5d => 100,
        0xf0, 0xf5 => 32000,
        else => 0,
    };
}

const Io = struct { in: u16, out: u16, since: Fork = .Frontier };
/// Words popped and pushed by an opcode, or null when it is never defined.
fn shape(op: u8) ?Io {
    return switch (op) {
        0x00, 0x5b => .{ .in = 0, .out = 0 },
        0x01...0x07, 0x0a, 0x0b, 0x10...0x14, 0x16...0x18, 0x1a, 0x20 => .{ .in = 2, .out = 1 },
        0x1b...0x1d => .{ .in = 2, .out = 1, .since = .Constantinople },
        0x08, 0x09 => .{ .in = 3, .out = 1 },
        0x15, 0x19, 0x31, 0x35, 0x3b, 0x40, 0x51, 0x54 => .{ .in = 1, .out = 1 },
        0x1e => .{ .in = 1, .out = 1, .since = .Osaka },
        0x30, 0x32...0x34, 0x36, 0x38, 0x3a, 0x41...0x45, 0x58...0x5a, 0x60...0x7f => .{ .in = 0, .out = 1 },
        0x37, 0x39 => .{ .in = 3, .out = 0 },
        0x3c => .{ .in = 4, .out = 0 },
        0x3d => .{ .in = 0, .out = 1, .since = .Byzantium },
        0x3e => .{ .in = 3, .out = 0, .since = .Byzantium },
        0x3f => .{ .in = 1, .out = 1, .since = .Constantinople },
        0x46, 0x47 => .{ .in = 0, .out = 1, .since = .Istanbul },
        0x48 => .{ .in = 0, .out = 1, .since = .London },
        0x49, 0x5c => .{ .in = 1, .out = 1, .since = .Cancun },
        0x4a => .{ .in = 0, .out = 1, .since = .Cancun },
        0x50, 0x56, 0xff => .{ .in = 1, .out = 0 },
        0x52, 0x53, 0x55, 0x57, 0xf3 => .{ .in = 2, .out = 0 },
        0x5d => .{ .in = 2, .out = 0, .since = .Cancun },
        0x5e => .{ .in = 3, .out = 0, .since = .Cancun },
        0x5f => .{ .in = 0, .out = 1, .since = .Shanghai },
        0x80...0x8f => .{ .in = op - 0x7f, .out = op - 0x7f + 1 },
        0x90...0x9f => .{ .in = op - 0x8e, .out = op - 0x8e },
        0xa0...0xa4 => .{ .in = op - 0xa0 + 2, .out = 0 },
        0xf0 => .{ .in = 3, .out = 1 },
        0xf1, 0xf2 => .{ .in = 7, .out = 1 },
        0xf4 => .{ .in = 6, .out = 1, .since = .Homestead },
        0xf5 => .{ .in = 4, .out = 1, .since = .Constantinople },
        0xfa => .{ .in = 6, .out = 1, .since = .Byzantium },
        0xfd => .{ .in = 2, .out = 0, .since = .Byzantium },
        else => null,
    };
}

const INVALID: u16 = 0xffff;
/// Per-fork stack and gas facts for the analyzer.
const OpShape = struct { need: u16, cost: u16, delta: i16 };
/// Tier 0 table entry read by the assembly. An opcode is legal at stack depth
/// n when (n - need) * 32 <= span as unsigned values.
pub const OpInfo = extern struct { need: u16, span: u16, cost: u16, kind: u16, handler: u64 };
var shapes: [evm.FORKS][256]OpShape = undefined;
pub var t0tab: [evm.FORKS][256]OpInfo = undefined;
var ready = false;

/// Build the per-fork tables. Call once before any thread executes code.
pub fn init() void {
    if (ready) return;
    if (gx_handler_count != H.COUNT) {
        _ = c.fprintf(c.stderr, "handler table mismatch: asm %llu, zig %d\n", gx_handler_count, @as(c_int, H.COUNT));
        c.abort();
    }
    for (0..evm.FORKS) |h| {
        for (0..256) |i| {
            const op: u8 = @intCast(i);
            const io = shape(op);
            if (io == null or h < @intFromEnum(io.?.since)) {
                shapes[h][i] = .{ .need = INVALID, .cost = 0, .delta = 0 };
                t0tab[h][i] = .{ .need = INVALID, .span = 0, .cost = 0, .kind = 0, .handler = gx_handlers[0xfe] };
                continue;
            }
            const in: i32 = io.?.in;
            const out: i32 = io.?.out;
            const limit: i32 = 1024 - @max(out - in, 0);
            shapes[h][i] = .{ .need = @intCast(in), .cost = cost(op), .delta = @intCast(out - in) };
            // Opcodes that need the program counter have Tier 0 handlers
            // of their own.
            const handler: u64 = switch (op) {
                0x60 => gx_t0_special[0],
                0x61 => gx_t0_special[1],
                0x62...0x7f => gx_t0_special[2],
                0x56 => gx_t0_special[3],
                0x57 => gx_t0_special[4],
                0x5b => gx_t0_special[5],
                0x58 => gx_t0_special[6],
                else => gx_handlers[i],
            };
            t0tab[h][i] = .{
                .need = @intCast(in * 32),
                .span = @intCast((limit - in) * 32),
                .cost = cost(op),
                .kind = 0,
                .handler = handler,
            };
        }
    }
    ready = true;
}

/// These opcodes read the gas counter or leave the frame, so each one is the
/// last item of its block and runs after the block's whole static charge.
fn endsBlock(op: u8) bool {
    return op == 0x00 or op == 0x55 or op == 0x56 or op == 0x57 or op == 0x5a or op >= 0xf0;
}

/// Read a PUSH immediate, zero-filling bytes past the end of the code.
fn immediate(code: []const u8, at: usize, len: usize) U {
    if (at + len <= code.len) return evm.load(code[at .. at + len]);
    var wide = @as([32]u8, @splat(0));
    if (at < code.len) @memcpy(wide[0 .. code.len - at], code[at..]);
    return evm.load(wide[0..len]);
}

pub const Divisor = struct { d: u64, inverse: u64, shift: u32 };
pub fn divisor(d0: u64) Divisor {
    const shift: u32 = @clz(d0);
    const d = d0 << @intCast(shift);
    const num: u128 = (@as(u128, ~d) << 64) | 0xffffffffffffffff;
    return .{ .d = d, .inverse = @truncate(num / d), .shift = shift };
}

/// Counters the profiler reads. Only written when `profiling` is set.
pub var profiling = false;
pub var stat_blocks: u64 = 0;
pub var stat_compile_ns: u64 = 0;
pub var stat_proofs: u64 = 0;

/// Create an empty schedule. Item space for the worst case is reserved but
/// stays untouched until a region is compiled into it.
pub fn compileCode(ar: *evm.Arena, code: []const u8, fork: u32) ?*Schedule {
    if (code.len > MAX_SCHEDULED) return null;
    const n = code.len;
    const s = evm.create(ar, Schedule);
    const cap = (if (profiling) @as(usize, 12) else 6) * n + 64;
    s.items = evm.allocSlice(ar, u64, cap).ptr;
    s.cap = cap;
    const map = evm.allocSlice(ar, u32, n + 1);
    @memset(map, UNSEEN);
    s.map = map.ptr;
    s.count = 0;
    s.fork = fork;
    s.profile = profiling;
    return s;
}

const Builder = struct {
    s: *Schedule,
    tab: *const [256]OpShape,
    out: usize,
    block: ?usize = null,
    first_of_block: usize = 0,
    need: i32 = 0,
    peak: i32 = 0,
    delta: i32 = 0,
    gas: u32 = 0,

    inline fn raw(b: *Builder, x: u64) void {
        b.s.items[b.out] = x;
        b.out += 1;
    }
    fn emit(b: *Builder, h: u32, a: u32, v: u32) void {
        if (b.s.profile) {
            b.raw(gx_handlers[H.PROF]);
            b.raw(h);
        }
        b.raw(gx_handlers[h]);
        if (hasOperand(h)) b.raw(@as(u64, a) << 32 | v);
    }
    fn open(b: *Builder) void {
        if (b.block != null) return;
        b.first_of_block = b.out;
        if (b.s.profile) {
            b.raw(gx_handlers[H.PROF]);
            b.raw(H.BEGIN);
            stat_blocks += 1;
        }
        b.block = b.out;
        b.raw(gx_handlers[H.BEGIN]);
        b.raw(0);
        b.need = 0;
        b.peak = 0;
        b.delta = 0;
        b.gas = 0;
    }
    fn close(b: *Builder) void {
        const at = b.block orelse return;
        // Saturate above 1,024: such a block can never run.
        var need32: u64 = 0xffff;
        var span32: u64 = 0;
        if (b.need <= 1024 and b.peak <= 1024 and b.need + b.peak <= 1024) {
            need32 = @intCast(b.need * 32);
            span32 = @intCast((1024 - b.peak - b.need) * 32);
        }
        b.s.items[at + 1] = @as(u64, b.gas) | need32 << 32 | span32 << 48;
        b.block = null;
    }
    inline fn use(b: *Builder, op: u8) void {
        const q = b.tab[op];
        const need: i32 = q.need;
        if (need - b.delta > b.need) b.need = need - b.delta;
        b.delta += q.delta;
        if (b.delta > b.peak) b.peak = b.delta;
        b.gas += q.cost;
    }
    inline fn fusable(b: *const Builder, op: u8) bool {
        return fused[op] != 0 and b.tab[op].need != INVALID;
    }
    /// Whether a PUSH of a value that fits 32 bits fuses with the opcodes
    /// after it. Mirrors the PUSH cases in `region`.
    fn pushFuses(b: *const Builder, imm: U, nb: u8, after: u8) bool {
        if (nb == 0x56 or nb == 0x57 or nb == 0x51 or nb == 0x52) return true;
        if (b.fusable(nb)) return true;
        if (imm == 0 and nb == 0x50) return true;
        return nb == 0x90 and (b.fusable(after) or (after == 4 and imm != 0));
    }
};

/// Compile from `start`, which must begin an instruction, to the next
/// unconditional exit, already compiled JUMPDEST, or conditional jump past the
/// size cap. Returns the index of the region's first item. Every instruction
/// is compiled at most once.
fn region(s: *Schedule, code: []const u8, fork: u32, start: usize) u32 {
    const started: u64 = if (s.profile) c.now() else 0;
    const n = code.len;
    const cd = code.ptr;
    var pc = start;
    var b = Builder{ .s = s, .tab = &shapes[fork], .out = s.count };
    const first: u32 = s.count;
    var done = false;
    // Static targets stay code offsets. Offset n never maps to an item, and a
    // target that is not a 0x5b byte is replaced by it.
    const dest = struct {
        inline fn f(code_: []const u8, x: U) u32 {
            return if (x < code_.len and code_[@intCast(x)] == 0x5b) @intCast(x) else @intCast(code_.len);
        }
    }.f;
    main: while (pc < n) {
        const op = cd[pc];
        if (op == 0x5b) {
            b.close();
            if (s.map[pc] < SEEN) {
                // Join the region that already owns this JUMPDEST. The item
                // sits outside any block, so it charges nothing.
                b.emit(H.FALL, 0, @intCast(pc));
                done = true;
                break :main;
            }
            b.open();
            s.map[pc] = @intCast(b.first_of_block);
            pc += 1;
            b.gas = 1;
            continue;
        }
        // The gas field of a block header holds 32 bits; stay far below.
        if (b.gas > 900000) b.close();
        b.open();
        if (b.tab[op].need == INVALID) {
            b.emit(0xfe, 0, 0);
            done = true;
            break :main;
        }
        var nb: u8 = if (pc + 1 < n) cd[pc + 1] else 0;
        // After a conditional jump: end the region once it is long enough.
        var cap = false;
        if (op == 0x51 and nb >= 0x60 and nb <= 0x7f and pc + nb - 0x5d < n and
            cd[pc + nb - 0x5d] == 0x1d and b.fusable(0x1d))
        {
            const shift = immediate(code, pc + 2, nb - 0x5f);
            if (shift >= 192) {
                b.use(op);
                b.use(nb);
                b.use(0x1d);
                b.emit(H.MLOAD_PUSH_SAR, if (shift >= 256) @as(u32, 63) else @intCast(shift - 192), 0);
                pc += nb - 0x5c;
                continue;
            }
        }
        if (op == 2 and nb == 1) {
            b.use(op);
            b.use(nb);
            b.emit(H.MUL_ADD, 0, 0);
            pc += 2;
        } else if (op >= 0x5f and op <= 0x7f) {
            const len: usize = op - 0x5f;
            const next = pc + 1 + len;
            const imm: U = if (len != 0) immediate(code, pc + 1, len) else 0;
            nb = if (next < n) cd[next] else 0;
            const after: u8 = if (next + 1 < n) cd[next + 1] else 0;
            b.use(op);
            pc = next + 1;
            if (imm == 0 and (nb == 1 or nb == 0x17 or nb == 0x18 or nb == 0x50 or
                ((nb == 0x1b or nb == 0x1c or nb == 0x1d) and b.fusable(nb))))
            {
                // Identity operations consume gas and require the intermediate
                // stack height even though there is nothing left to dispatch.
                b.use(nb);
            } else if (nb == 0x56) {
                b.use(nb);
                b.emit(H.JUMP_S, 0, dest(code, imm));
                done = true;
                break :main;
            } else if (nb == 0x57) {
                b.use(nb);
                b.emit(H.JUMPI_S, 0, dest(code, imm));
                cap = true;
            } else if (imm <= 0xffffffff and b.fusable(nb)) {
                b.use(nb);
                b.emit(fused[nb], 0, @intCast(imm));
            } else if (imm != 0 and imm <= 0xffffffffffffffff and nb == 0x90 and after == 4) {
                const v = divisor(@intCast(imm));
                b.use(nb);
                b.use(after);
                b.emit(H.PUSH_SWAP1_DIV, v.shift, 0);
                b.raw(v.d);
                b.raw(v.inverse);
                pc += 1;
            } else if (imm <= 0xffffffff and nb == 0x90 and b.fusable(after)) {
                b.use(nb);
                b.use(after);
                b.emit(fused[after] + 3, 0, @intCast(imm));
                pc += 1;
            } else if (imm <= 0xffffffff and (nb == 0x51 or nb == 0x52) and
                !(nb == 0x51 and after >= 0x60 and after <= 0x7f and
                    next + after - 0x5d < n and cd[next + after - 0x5d] == 0x1d))
            {
                b.use(nb);
                b.emit(if (nb == 0x51) @as(u32, H.PUSH_MLOAD) else H.PUSH_MSTORE, 0, @intCast(imm));
            } else if (nb == 0x16 and imm == evm.MASK160) {
                b.use(nb);
                b.emit(H.MASK160, 0, 0);
            } else if (imm > 0xffffffff and (nb == 1 or nb == 0x16 or nb == 0x17 or nb == 0x18)) {
                b.use(nb);
                b.emit(switch (nb) {
                    1 => @as(u32, H.WIDE_ADD),
                    0x16 => H.WIDE_AND,
                    0x17 => H.WIDE_OR,
                    else => H.WIDE_XOR,
                }, 0, 0);
                // The handler reads the four limbs right after its address.
                b.out -= 1;
                const l: [4]u64 = @bitCast(imm);
                for (l) |x| b.raw(x);
            } else if (imm > 0xffffffff and b.fusable(nb)) {
                b.use(nb);
                b.emit(@intCast(H.WBIN + (fused[nb] - H.BIN) / 2), 0, 0);
                b.out -= 1;
                const l: [4]u64 = @bitCast(imm);
                for (l) |x| b.raw(x);
            } else if (imm > 0xffffffff and nb == 0x90 and b.fusable(after)) {
                b.use(nb);
                b.use(after);
                b.emit(@intCast(H.WBIN + (fused[after] - H.BIN) / 2 + 1), 0, 0);
                b.out -= 1;
                const l: [4]u64 = @bitCast(imm);
                for (l) |x| b.raw(x);
                pc += 1;
            } else {
                pc = next;
                if (imm <= 0xffffffff) {
                    // Two small PUSHes share one dispatch, unless the second
                    // one has a better fusion with what follows it.
                    const op2: u8 = if (next < n) cd[next] else 0;
                    if (op2 >= 0x5f and op2 <= 0x7f and b.tab[op2].need != INVALID) {
                        const len2: usize = op2 - 0x5f;
                        const next2 = next + 1 + len2;
                        const imm2: U = if (len2 != 0) immediate(code, next + 1, len2) else 0;
                        const nb2: u8 = if (next2 < n) cd[next2] else 0;
                        const after2: u8 = if (next2 + 1 < n) cd[next2 + 1] else 0;
                        if (imm2 <= 0xffffffff and !b.pushFuses(imm2, nb2, after2)) {
                            b.use(op2);
                            b.emit(H.PUSH_PUSH, 0, 0);
                            b.s.items[b.out - 1] = @as(u64, @intCast(imm)) | @as(u64, @intCast(imm2)) << 32;
                            pc = next2;
                            continue;
                        }
                    }
                    b.emit(H.PUSH, 0, @intCast(imm));
                } else if (imm <= 0xffffffffffffffff) {
                    b.emit(H.PUSH64, 0, 0);
                    b.s.items[b.out - 1] = @intCast(imm);
                } else {
                    b.emit(H.PUSH256, 0, 0);
                    b.out -= 1;
                    const l: [4]u64 = @bitCast(imm);
                    for (l) |x| b.raw(x);
                }
            }
        } else if ((op == 0x10 or op == 0x11 or op == 0x14 or op == 0x15) and
            nb >= 0x60 and nb <= 0x7f and pc + nb - 0x5d < n and cd[pc + nb - 0x5d] == 0x57)
        {
            const len: usize = nb - 0x5f;
            const d = evm.load(code[pc + 2 .. pc + 2 + len]);
            b.use(op);
            b.use(nb);
            b.use(0x57);
            b.emit(switch (op) {
                0x15 => @as(u32, H.ISZERO_JUMPI),
                0x10 => H.LT_JUMPI,
                0x11 => H.GT_JUMPI,
                else => H.EQ_JUMPI,
            }, 0, dest(code, d));
            pc += len + 3;
            cap = true;
        } else if (op >= 0x80 and op <= 0x9f) {
            const dup = op < 0x90;
            b.use(op);
            pc += 1;
            const third: u8 = if (pc + 1 < n) cd[pc + 1] else 0;
            const pushop: u8 = if (pc + 2 < n) cd[pc + 2] else 0;
            // SWAPn, PUSH1 k, SWAP1, SUB, DUP1, SWAP(n+1), SWAP1,
            // PUSH target, JUMPI. Only slot n changes, even on fallthrough.
            if (!dup and op < 0x9f and nb == 0x60 and pushop == 0x90 and pc + 7 < n and
                cd[pc + 3] == 3 and cd[pc + 4] == 0x80 and cd[pc + 5] == op + 1 and
                cd[pc + 6] == 0x90 and cd[pc + 7] >= 0x60 and cd[pc + 7] <= 0x7f and
                pc + 8 + (cd[pc + 7] - 0x5f) < n and cd[pc + 8 + (cd[pc + 7] - 0x5f)] == 0x57)
            {
                const len: usize = cd[pc + 7] - 0x5f;
                const d = immediate(code, pc + 8, len);
                b.use(nb);
                b.use(0x90);
                b.use(3);
                b.use(0x80);
                b.use(op + 1);
                b.use(0x90);
                b.use(cd[pc + 7]);
                b.use(0x57);
                b.emit(H.COUNTDOWN, (@as(u32, third) << 8) | (op - 0x8f), dest(code, d));
                pc += 9 + len;
                cap = true;
            } else if (op == 0x80 and nb == 0x60 and (pushop == 0x1b or pushop == 0x1c) and
                b.fusable(pushop) and pc + 3 < n and cd[pc + 3] == 0x18)
            {
                b.use(nb);
                b.use(pushop);
                b.use(0x18);
                b.emit(H.DUP_SHIFT_XOR, pushop, third);
                pc += 4;
            } else if (dup and nb >= 0x80 and nb <= 0x8f and
                (third == 0x10 or third == 0x11 or third == 0x14) and
                pushop >= 0x60 and pushop <= 0x7f and pc + 3 + (pushop - 0x5f) < n and
                cd[pc + 3 + (pushop - 0x5f)] == 0x57)
            {
                const len: usize = pushop - 0x5f;
                const d = immediate(code, pc + 3, len);
                b.use(nb);
                b.use(third);
                b.use(pushop);
                b.use(0x57);
                b.emit(switch (third) {
                    0x10 => @as(u32, H.DUP_DUP_LT_JUMPI),
                    0x11 => H.DUP_DUP_GT_JUMPI,
                    else => H.DUP_DUP_EQ_JUMPI,
                }, @as(u32, op - 0x80) | (@as(u32, nb - 0x80) << 4), dest(code, d));
                pc += 4 + len;
                cap = true;
            } else if (dup and nb == 0x15 and third >= 0x60 and third <= 0x7f and
                pc + 2 + (third - 0x5f) < n and cd[pc + 2 + (third - 0x5f)] == 0x57)
            {
                const len: usize = third - 0x5f;
                const d = immediate(code, pc + 2, len);
                b.use(nb);
                b.use(third);
                b.use(0x57);
                b.emit(H.DUP_ISZERO_JUMPI, op - 0x80, dest(code, d));
                pc += 3 + len;
                cap = true;
            } else if (op == 0x90 and nb == 0x50) {
                b.use(nb);
                b.emit(H.SWAP1_POP, 0, 0);
                pc += 1;
            } else if (!dup and nb == 0x50) {
                const nth: i32 = op - 0x8f;
                b.use(nb);
                b.emit(H.SWAP_POP, @intCast(nth), @bitCast(-32 * nth));
                pc += 1;
            } else if (dup and nb == 1 and third == 0x51) {
                b.use(nb);
                b.use(third);
                b.emit(H.DUP_ADD_MLOAD, op - 0x80, 0);
                pc += 2;
            } else if (op == 0x80 and nb == 0x91 and (third == 1 or third == 2)) {
                b.use(nb);
                b.use(third);
                b.emit(if (third == 1) @as(u32, H.DUP1_SWAP2_ADD) else H.DUP1_SWAP2_MUL, 0, 0);
                pc += 2;
            } else if (b.fusable(nb)) {
                b.use(nb);
                // The operand locates the n-th word from the stack pointer:
                // (1-n)*32 for DUPn, -32n for SWAPn.
                const nth: i32 = if (dup) op - 0x7f else op - 0x8f;
                const disp: i32 = if (dup) (1 - nth) * 32 else -32 * nth;
                b.emit(fused[nb] + @as(u32, if (dup) 1 else 2), @intCast(nth), @bitCast(disp));
                pc += 1;
            } else if (op == 0x81 and nb == 0x52) {
                b.use(nb);
                b.emit(H.DUP2_MSTORE, 0, 0);
                pc += 1;
            } else b.emit(op, 0, 0);
        } else if (op == 0x50) {
            var k: u32 = 0;
            while (pc < n and cd[pc] == 0x50 and k < 1000) {
                b.use(0x50);
                pc += 1;
                k += 1;
            }
            if (k == 1) b.emit(0x50, 0, 0) else b.emit(H.POPN, k, 0);
        } else {
            b.use(op);
            b.emit(op, 0, @intCast(pc));
            pc += 1;
            if (op == 0x00 or op == 0x56 or op == 0xf3 or op == 0xfd or op == 0xff) {
                done = true;
                break :main;
            }
            if (op == 0x57) {
                cap = true;
            } else if (endsBlock(op)) b.close();
        }
        if (cap) {
            b.close();
            if (pc - start >= REGION_BYTES and pc < n) {
                b.emit(H.FALL, 0, @intCast(pc));
                done = true;
                break :main;
            }
        }
    }
    // Running off the end of the code is STOP.
    if (!done) b.emit(0x00, 0, 0);
    b.close();
    if (b.out > s.cap) c.abort();
    s.count = @intCast(b.out);
    if (cd[start] != 0x5b) s.map[start] = first;
    if (s.profile) stat_compile_ns += c.now() - started;
    return first;
}

/// Decide whether code[t], a 0x5b byte, starts an instruction, with the local
/// AVX2 backstep proof in assembly.
pub fn jumpdest(code: []const u8, t: usize) bool {
    if (profiling) stat_proofs += 1;
    return gx_jumpdest(code.ptr, code.len, t) != 0;
}

/// Record an arrival at code offset t. Returns the item index of its block
/// once the entry is hot, COLD while it should keep running in Tier 0, or BAD
/// when a jump lands on a 0x5b byte inside PUSH data. `known` marks offsets
/// reached by falling through, which start an instruction by construction.
pub fn visit(s: *Schedule, code: []const u8, fork: u32, t: usize, known: bool, hot: u32) u32 {
    const v = s.map[t];
    if (v == UNSEEN and !known and !jumpdest(code, t)) return BAD;
    if (UNSEEN - v + 1 >= hot) return region(s, code, fork, t);
    s.map[t] = v - 1;
    return COLD;
}
