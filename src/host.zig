//! Frame setup and the cold host callbacks the assembly interpreter calls:
//! CALL/CREATE, LOG, storage writes and misses, copies, account queries,
//! memory growth, and the tier-switch slow paths.
const std = @import("std");
const evm = @import("evm.zig");
const analysis = @import("analysis.zig");
const pre = @import("pre.zig");
const trie = @import("trie.zig");
const c = evm.c;
const U = evm.U;
const W = evm.W;
const Gas = evm.Gas;
const World = evm.World;
const Account = evm.Account;
const Frame = evm.Frame;
const Result = evm.Result;
const at = evm.at;
const save = evm.save;

/// The frame context pinned in r14. Offsets are mirrored in src/asm/defs.inc.
pub const Ctx = extern struct {
    gas: i64, // 0x000
    mem: ?[*]u8, // 0x008
    mem_size: u64, // 0x010
    code: [*]const u8, // 0x018
    code_len: u64, // 0x020
    bias: usize, // 0x028  address of the slot below stack word 0
    items: ?[*]u64, // 0x030
    map: ?[*]u32, // 0x038
    tab: [*]const analysis.OpInfo, // 0x040
    pc: u64, // 0x048
    tmp: [2]u64, // 0x050  tmp[1] is the Tier 0 loop address
    world: *World, // 0x060
    self: *Account, // 0x068
    input: [*]const u8, // 0x070
    input_len: u64, // 0x078
    ret: [*]const u8, // 0x080
    ret_len: u64, // 0x088
    status: i64, // 0x090
    out: [*]const u8, // 0x098
    out_len: u64, // 0x0a0
    rsp: u64, // 0x0a8
    heat: *u32, // 0x0b0
    threshold: u32, // 0x0b8
    local_heat: u32, // 0x0bc
    fork: u32, // 0x0c0
    readonly: u32, // 0x0c4
    exp_gas: u64, // 0x0c8
    flags: u64, // 0x0d0  bit 0: Berlin access lists
    in_tier1: u64, // 0x0d8
    proven: [16]u32, // 0x0e0  jump targets already proved, as target + 1
    caller: W, // 0x120
    value: W, // 0x140
    scr: [36]u64, // 0x160
    memo: [*]evm.Memo, // 0x280  the thread's slot memo
    mtag: u64, // 0x288  memo tag of `self` (see evm.memoTag)
    // Host-only fields.
    depth: i32,
    owner: ?*Account,
    sched: ?*evm.Schedule,
    scratch: *evm.Scratch,
};
comptime {
    std.debug.assert(@offsetOf(Ctx, "tmp") == 0x50);
    std.debug.assert(@offsetOf(Ctx, "world") == 0x60);
    std.debug.assert(@offsetOf(Ctx, "status") == 0x90);
    std.debug.assert(@offsetOf(Ctx, "rsp") == 0xa8);
    std.debug.assert(@offsetOf(Ctx, "heat") == 0xb0);
    std.debug.assert(@offsetOf(Ctx, "threshold") == 0xb8);
    std.debug.assert(@offsetOf(Ctx, "fork") == 0xc0);
    std.debug.assert(@offsetOf(Ctx, "readonly") == 0xc4);
    std.debug.assert(@offsetOf(Ctx, "exp_gas") == 0xc8);
    std.debug.assert(@offsetOf(Ctx, "flags") == 0xd0);
    std.debug.assert(@offsetOf(Ctx, "in_tier1") == 0xd8);
    std.debug.assert(@offsetOf(Ctx, "proven") == 0xe0);
    std.debug.assert(@offsetOf(Ctx, "caller") == 0x120);
    std.debug.assert(@offsetOf(Ctx, "value") == 0x140);
    std.debug.assert(@offsetOf(Ctx, "scr") == 0x160);
    std.debug.assert(@offsetOf(Ctx, "memo") == 0x280);
    std.debug.assert(@offsetOf(Ctx, "mtag") == 0x288);
}

extern fn gx_run(ctx: *Ctx, ip: ?[*]u64) callconv(.c) void;
extern fn gx_t0_loop() callconv(.c) void;
extern fn gx_t0_traced() callconv(.c) void;

/// Which tier runs code. `adaptive` promotes by heat.
pub const Tier = enum { adaptive, t0, t1 };
pub var tier: Tier = .adaptive;

/// Instrumentation. `none` is the only mode the timed paths ever see: the
/// other modes swap in a different Tier 0 loop address and profile schedules,
/// so the normal handlers contain no tracing branch at all.
pub const Mode = enum { none, steps, raw, dispatch };
pub var mode: Mode = .none;
pub var step_hook: ?*const fn (*Ctx, [*]W) void = null;
pub var pre_hook: ?*const fn (u32) void = null;

/// Dispatch counters the profile handler increments.
pub const Prof = extern struct {
    dispatches: u64 = 0,
    promotions: u64 = 0,
    counts: [analysis.H.COUNT]u64 = @as([analysis.H.COUNT]u64, @splat(0)),
};
pub export var gx_prof: Prof = .{};

inline fn warm(w: *World, p: *bool) bool {
    if (p.*) return true;
    save(w, p);
    p.* = true;
    return false;
}
fn delegated(w: *World, a: *Account) bool {
    return at(w, .Prague) and a.code.n == 23 and a.code.p[0] == 0xef and a.code.p[1] == 1 and a.code.p[2] == 0;
}
fn touch(w: *World, a: *Account) void {
    if (!a.touched) {
        save(w, &a.touched);
        a.touched = true;
    }
    if (!a.exists) {
        save(w, &a.exists);
        a.exists = true;
    }
}

/// Out of line: the precompiles' large locals would otherwise bloat the
/// stack frame of every nested call.
noinline fn precompile(w: *World, id: u32, input: []const u8, gas: Gas) Result {
    if (pre_hook) |h| h(id);
    return pre.precompile(w, id, input, gas);
}

/// Run a message call or creation. A depth-0 call is a transaction: it
/// binds the thread's journal and log buffers to `w` (see evm.beginTx).
pub fn invoke(w: *World, f: Frame, target: U, op: u32) Result {
    if (f.depth != 0) return call(w, f, target, op);
    evm.beginTx(w);
    const r = call(w, f, target, op);
    trimScratch();
    return r;
}

/// `invoke`, inlined into the CALL and CREATE handlers so the frame
/// description flows straight into the new context without being copied.
inline fn call(w: *World, f: Frame, target: U, op: u32) Result {
    const create = op == 240 or op == 245;
    const a = f.self;
    var from: ?*Account = null;
    if (f.depth > 1024) return .{ .status = 0, .gas = f.gas };
    if (f.value != 0 and op != 244) {
        from = f.from orelse evm.account(w, f.caller);
        if (from.?.balance.get() < f.value) return .{ .status = 0, .gas = f.gas };
    }
    const mark = w.undo;
    const refund = w.refund;
    const log_mark = w.logs_n;
    if (create) {
        if (a.nonce != 0 or a.code.n != 0) return .{};
        for (0..a.cap) |i| {
            if (evm.slotAt(a, i)) |s| {
                if (s.v.get() != 0) return .{};
            }
        }
        save(w, &a.created);
        a.created = true;
        save(w, &a.nonce);
        a.nonce = if (at(w, .Spurious)) 1 else 0;
    }
    if (op != 244 and op != 242) {
        if (f.value != 0) {
            save(w, &from.?.balance);
            save(w, &a.balance);
            from.?.balance.set(from.?.balance.get() - f.value);
            a.balance.set(a.balance.get() +% f.value);
        }
        if (create or a.exists or f.value != 0 or !at(w, .Spurious)) touch(w, a);
    }
    var r: Result = undefined;
    const id: u32 = if (create) 0 else pre.preId(w.fork, target);
    if (id != 0) {
        r = precompile(w, id, f.input, f.gas);
    } else {
        var code = f.code;
        var owner: ?*Account = null;
        if (!create) {
            var t = f.owner orelse evm.account(w, target);
            if (delegated(w, t)) t = evm.account(w, evm.load(t.code.p[3..23]));
            code = t.code.slice();
            owner = t;
        }
        r = execute(w, f, code, owner);
    }
    if (create and r.status == 1) {
        if ((at(w, .Spurious) and r.output.len > 24576) or
            (at(w, .London) and r.output.len != 0 and r.output[0] == 239))
        {
            r = .{};
        } else if (r.output.len > @as(usize, @intCast(r.gas)) / 200) {
            if (at(w, .Homestead)) r = .{};
        } else {
            r.gas -= @intCast(200 * r.output.len);
            save(w, &a.code);
            a.code = evm.Bytes.of(r.output);
            save(w, &a.schedule);
            a.schedule = null;
            a.heat = 0;
        }
    }
    if (r.status != 1) {
        evm.revert(w, mark);
        w.logs_n = log_mark;
        w.refund = refund;
    }
    return r;
}

// One region per thread holds the EVM stacks of every nested frame. A child
// frame starts one word above its parent's stack pointer. Pages are committed
// on first touch and stay hot for later transactions.
const STACK_WORDS = 1025 * 1025 + 64;
threadlocal var stacks: ?[*]W = null;
fn stackRegion() [*]W {
    if (stacks == null) {
        const p = c.mmap(null, STACK_WORDS * 32, c.PROT_READ | c.PROT_WRITE, c.MAP_PRIVATE | c.MAP_ANONYMOUS | c.MAP_NORESERVE, -1, 0);
        if (p == null or @intFromPtr(p) == std.math.maxInt(usize)) c.abort();
        stacks = @ptrCast(@alignCast(p));
    }
    return stacks.?;
}

// EVM memory buffers. Each running frame owns one Scratch; a finished frame
// returns it to this thread's free list, so later frames, worlds and
// transactions reuse buffers that are already allocated and cache-warm.
// A frame only ever reads [0, mem_size), and growth zeroes the newly exposed
// range, so stale bytes from earlier owners are never observable.
// Lifetimes: a child's call input points into its parent's buffer, which the
// suspended parent keeps. A nested CALL frame's output points into the
// child's released buffer; it stays intact until the parent's next call or
// create replaces its return data (see 0xf3). Top-level and creation outputs
// are copied to the world arena.
threadlocal var spare: ?*evm.Scratch = null;
/// Bytes of free buffers kept after a transaction.
const RETAIN: usize = 64 << 20;

fn takeScratch() *evm.Scratch {
    if (spare) |s| {
        spare = s.next;
        return s;
    }
    const s: *evm.Scratch = @ptrCast(@alignCast(c.malloc(@sizeOf(evm.Scratch)) orelse c.abort()));
    s.* = .{ .next = null, .memory = null, .capacity = 0 };
    return s;
}

/// Release buffers beyond the retention cap once the transaction is over.
fn trimScratch() void {
    var kept: usize = 0;
    var it = spare;
    while (it) |s| : (it = s.next) {
        kept += s.capacity;
        if (kept > RETAIN) {
            kept -= s.capacity;
            c.free(s.memory);
            s.memory = null;
            s.capacity = 0;
        }
    }
}

fn grow(cx: *Ctx, bytes: usize) void {
    const s = cx.scratch;
    if (bytes > s.capacity) {
        const cap: usize = @max(4096, bytes, 2 * s.capacity);
        // 64-byte alignment keeps aligned EVM words inside one cache line.
        const p: [*]u8 = @ptrCast(c.aligned_alloc(64, (cap + 63) & ~@as(usize, 63)) orelse c.abort());
        if (cx.mem_size != 0) @memcpy(p[0..cx.mem_size], cx.mem.?[0..cx.mem_size]);
        c.free(s.memory);
        s.memory = p;
        cx.mem = p;
        s.capacity = cap;
    }
    // Sizes are whole words. Small growth (the common MSTORE step) zeroes
    // inline instead of calling memset.
    if (bytes - cx.mem_size <= 256) {
        var p = cx.mem.? + cx.mem_size;
        const end = cx.mem.? + bytes;
        while (p != end) : (p += 32) p[0..32].* = @splat(0);
    } else @memset(cx.mem.?[cx.mem_size..bytes], 0);
    cx.mem_size = bytes;
}
export fn gx_grow(cx: *Ctx, bytes: usize) callconv(.c) void {
    grow(cx, bytes);
}

fn adopt(cx: *Ctx) void {
    const code = cx.code[0..cx.code_len];
    var s: ?*evm.Schedule = null;
    if (cx.owner) |o| s = o.schedule;
    // A cached schedule is only valid for the fork and profiling mode it was
    // compiled for.
    if (s) |cached| {
        if (cached.fork != cx.fork or cached.profile != analysis.profiling) s = null;
    }
    if (s == null) {
        s = analysis.compileCode(&cx.world.arena, code, cx.fork);
        if (cx.owner) |o| o.schedule = s;
    }
    cx.sched = s;
    cx.items = s.?.items;
    cx.map = s.?.map;
}
export fn gx_adopt(cx: *Ctx) callconv(.c) void {
    adopt(cx);
}
inline fn hot() u32 {
    return if (tier == .t1) 1 else analysis.HOT_VISITS;
}
export fn gx_visit(cx: *Ctx, t: usize, known: u32) callconv(.c) u32 {
    return analysis.visit(cx.sched.?, cx.code[0..cx.code_len], cx.fork, t, known != 0, hot());
}
export fn gx_trace_step(cx: *Ctx, sp: [*]W) callconv(.c) void {
    if (step_hook) |h| h(cx, sp);
}

/// Run one frame. Cold code starts in Tier 0. Code with a schedule starts in
/// Tier 1 once offset zero is hot. A frame moves between the tiers at jumps:
/// into Tier 1 when the target has a compiled block, back to Tier 0 when it
/// does not.
/// `code` runs on behalf of `owner` (null for initcode), overriding f.code
/// and f.owner.
inline fn execute(w: *World, f: Frame, code: []const u8, owner: ?*Account) Result {
    if (code.len == 0) return .{ .status = 1, .gas = f.gas };
    const scratch = takeScratch();
    var cx: Ctx = undefined;
    @memset(std.mem.asBytes(&cx)[0..@offsetOf(Ctx, "scr")], 0);
    const base: [*]W = f.stack orelse stackRegion() + 1;
    cx.gas = f.gas;
    cx.mem = scratch.memory;
    cx.code = code.ptr;
    cx.code_len = code.len;
    cx.bias = @intFromPtr(base) - 32;
    cx.tab = &analysis.t0tab[w.fork];
    cx.tmp[1] = @intFromPtr(if (mode == .none) &gx_t0_loop else &gx_t0_traced);
    cx.world = w;
    cx.self = f.self;
    cx.input = f.input.ptr;
    cx.input_len = f.input.len;
    cx.ret = f.input.ptr;
    cx.out = f.input.ptr;
    cx.fork = w.fork;
    cx.readonly = @intFromBool(f.readonly);
    cx.exp_gas = if (at(w, .Spurious)) 50 else 10;
    cx.flags = @intFromBool(at(w, .Berlin));
    cx.caller = W.of(f.caller);
    cx.value = W.of(f.value);
    cx.depth = f.depth;
    cx.owner = owner;
    cx.sched = null;
    cx.scratch = scratch;
    cx.memo = evm.memoBase();
    cx.mtag = evm.memoTag(w, f.self);
    cx.heat = if (owner) |o| &o.heat else &cx.local_heat;
    cx.threshold = switch (tier) {
        .t1 => 0,
        .t0 => std.math.maxInt(u32),
        .adaptive => @intCast(code.len >> analysis.HEAT_SHIFT),
    };
    if (mode == .steps or mode == .raw) cx.threshold = std.math.maxInt(u32);
    if (code.len <= analysis.MAX_SCHEDULED) {
        if ((owner != null and owner.?.schedule != null and cx.threshold != std.math.maxInt(u32)) or
            cx.heat.* >= cx.threshold)
        {
            adopt(&cx);
        } else cx.heat.* +%= analysis.CALL_HEAT;
    }
    var ip: ?[*]u64 = null;
    if (cx.sched) |s| {
        // Offset zero counts calls the way other entries count jumps.
        var i = s.map[0];
        if (i >= analysis.SEEN) i = analysis.visit(s, code, w.fork, 0, true, hot());
        if (i != analysis.COLD) ip = s.items + i;
    }
    gx_run(&cx, ip);
    scratch.next = spare;
    spare = scratch;
    return .{
        .status = @intCast(cx.status),
        .gas = cx.gas,
        .output = if (cx.out_len == 0) &[_]u8{} else cx.out[0..cx.out_len],
    };
}

// ---- Cold opcodes --------------------------------------------------------
inline fn peek(sp: [*]W, i: usize) U {
    return (sp - i)[0].get();
}
inline fn charge(cx: *Ctx, fee: i64) bool {
    if (fee > cx.gas) return false;
    cx.gas -= fee;
    return true;
}
/// Make memory [o, o + n) addressable and charge for new words.
inline fn mem(cx: *Ctx, o: U, n: U) bool {
    const nl: [4]u64 = @bitCast(n);
    if ((nl[0] | nl[1] | nl[2] | nl[3]) == 0) return true;
    const ol: [4]u64 = @bitCast(o);
    if (((ol[0] | nl[0]) >> 32 | ol[1] | ol[2] | ol[3] | nl[1] | nl[2] | nl[3]) != 0) return false;
    const end = ol[0] + nl[0];
    return end <= cx.mem_size or expand(cx, end);
}
/// Charge for and grow memory to cover `end` (beyond the current size).
noinline fn expand(cx: *Ctx, end: usize) bool {
    const nw = (end + 31) / 32;
    const old = cx.mem_size / 32;
    const fee: i64 = @intCast(3 * (nw - old) + nw * nw / 512 - old * old / 512);
    if (fee > cx.gas) return false;
    cx.gas -= fee;
    grow(cx, nw * 32);
    return true;
}
inline fn ptr(cx: *Ctx, o: U, n: U) []u8 {
    if (n == 0) return &[_]u8{};
    const off: usize = @intCast(o);
    return cx.mem.?[off .. off + @as(usize, @intCast(n))];
}
inline fn words(n: U) i64 {
    return @intCast((@as(usize, @intCast(n)) + 31) / 32);
}
fn copy(dst: []u8, src: []const u8, off: U) void {
    const z: usize = if (off >= src.len) 0 else @min(dst.len, src.len - @as(usize, @intCast(off)));
    if (z != 0) {
        const o: usize = @intCast(off);
        @memcpy(dst[0..z], src[o .. o + z]);
    }
    if (dst.len > z) @memset(dst[z..], 0);
}
fn fail(cx: *Ctx) ?[*]W {
    cx.status = 0;
    cx.gas = 0;
    cx.out_len = 0;
    return null;
}
fn stop(cx: *Ctx) ?[*]W {
    cx.status = 1;
    cx.out_len = 0;
    return null;
}

// BLOCKHASH in EEST mode is keccak of the decimal block number, a pure
// function of the number, so a small direct-mapped per-thread cache is exact.
const HashLine = struct { n: u64 = std.math.maxInt(u64), h: U = 0 };
threadlocal var hash_cache: [256]HashLine = @as([256]HashLine, @splat(.{}));
fn syntheticHash(n: u64) U {
    const line = &hash_cache[n & 255];
    if (line.n != n) {
        var buf: [24]u8 = undefined;
        var i: usize = buf.len;
        var x = n;
        while (true) {
            i -= 1;
            buf[i] = '0' + @as(u8, @intCast(x % 10));
            x /= 10;
            if (x == 0) break;
        }
        line.h = evm.keccak(buf[i..]);
        line.n = n;
    }
    return line.h;
}

fn rlpHead(p: [*]u8, n: usize, base: u8) usize {
    if (n < 56) {
        p[0] = base + @as(u8, @intCast(n));
        return 1;
    }
    var k: usize = 0;
    var x = n;
    while (x != 0) : (x >>= 8) k += 1;
    p[0] = base + 55 + @as(u8, @intCast(k));
    for (0..k) |i| p[k - i] = @truncate(n >> @intCast(8 * i));
    return 1 + k;
}
/// Append RLP([address, [topics...], data]) straight into the transaction's
/// flat log buffer, with no intermediate allocation.
fn emitLog(w: *World, addr: U, sp: [*]W, n: usize, data: []const u8) void {
    var dh = @as([9]u8, @splat(0));
    var th = @as([9]u8, @splat(0));
    var oh = @as([9]u8, @splat(0));
    const len = data.len;
    const dn: usize = if (len == 1 and data[0] < 128) 0 else rlpHead(&dh, len, 128);
    const tn = rlpHead(&th, 33 * n, 192);
    const body = 21 + tn + 33 * n + dn + len;
    const on = rlpHead(&oh, body, 192);
    // 32 bytes of slack let the headers and the address go out as fixed-size
    // copies that may run past their logical end.
    evm.logReserve(w, on + body + 32);
    var p = w.logs_p.? + w.logs_n;
    var word: [32]u8 = undefined;
    p[0..9].* = oh;
    p += on;
    evm.store(&word, addr);
    p[0] = 148;
    p[1..21].* = word[12..32].*;
    p += 21;
    p[0..9].* = th;
    p += tn;
    for (0..n) |i| {
        p[0] = 160;
        evm.storeW(p[1..33], &(sp - i)[0]);
        p += 33;
    }
    p[0..9].* = dh;
    p += dn;
    if (len != 0) @memcpy(p[0..len], data);
    w.logs_n += on + body;
}

const F = struct {
    inline fn ge(fk: u32, comptime f: evm.Fork) bool {
        return fk >= @intFromEnum(f);
    }
};

/// Run one cold opcode. The whole stack is in memory with the top word at
/// sp[0]. Returns the new stack pointer, or null after ending the frame.
/// Each opcode family is its own function, entered by a tail call, so a
/// cheap opcode never pays the stack frame of an expensive one.
const HostOp = *const fn (*Ctx, [*]W, u32) callconv(.c) ?[*]W;
fn opFail(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    _ = sp;
    _ = op;
    return fail(cx);
}
/// Opcode to handler. An indirect jump keeps each handler out of line.
const host_ops: [256]HostOp = blk: {
    var t = @as([256]HostOp, @splat(&opFail));
    for ([_]u8{ 0x31, 0x3b, 0x3c, 0x3f }) |o| t[o] = &opAccountQuery;
    for ([_]u8{ 0x37, 0x39, 0x3e }) |o| t[o] = &opCopy;
    t[0x40] = &opBlockhash;
    t[0x49] = &opBlobhash;
    t[0x54] = &opSload;
    t[0x55] = &opSstore;
    t[0x5c] = &opTload;
    t[0x5d] = &opTstore;
    t[0x5e] = &opMcopy;
    for (0xa0..0xa5) |o| t[o] = &opLog;
    for ([_]u8{ 0xf0, 0xf5 }) |o| t[o] = &opCreate;
    for ([_]u8{ 0xf1, 0xf2, 0xf4, 0xfa }) |o| t[o] = &opCall;
    for ([_]u8{ 0xf3, 0xfd }) |o| t[o] = &opReturn;
    t[0xff] = &opSelfdestruct;
    break :blk t;
};
export fn gx_host_op(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    return @call(.always_tail, host_ops[op & 0xff], .{ cx, sp, op });
}

fn opAccountQuery(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const w = cx.world;
    const h = cx.fork;
    const t = evm.account(w, peek(sp, 0));
    const fee: i64 = if (F.ge(h, .Berlin)) (if (warm(w, &t.warm)) 100 else 2600) else if (F.ge(h, .Istanbul)) 700 else if (op == 0x3f) 400 else if (!F.ge(h, .Tangerine)) 20 else if (op == 0x31) 400 else 700;
    if (!charge(cx, fee)) return fail(cx);
    if (op == 0x31) {
        sp[0] = t.balance;
    } else if (op == 0x3b) {
        sp[0].set(t.code.n);
    } else if (op == 0x3f) {
        sp[0].set(if (!t.exists or evm.isEmpty(t)) 0 else evm.codeHash(t));
    } else {
        const a = peek(sp, 1);
        const b = peek(sp, 2);
        const n = peek(sp, 3);
        if (!mem(cx, a, n)) return fail(cx);
        if (n > 0xffffffff or !charge(cx, 3 * words(n))) return fail(cx);
        copy(ptr(cx, a, n), t.code.slice(), b);
        return sp - 4;
    }
    return sp;
}

fn opCopy(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const a = peek(sp, 0);
    const b = peek(sp, 1);
    const n = peek(sp, 2);
    const ret = cx.ret[0..cx.ret_len];
    if (op == 0x3e and (b > ret.len or n > ret.len - @as(usize, @intCast(b)))) return fail(cx);
    if (!mem(cx, a, n)) return fail(cx);
    if (n > 0xffffffff or !charge(cx, 3 * words(n))) return fail(cx);
    const src: []const u8 = if (op == 0x37) cx.input[0..cx.input_len] else if (op == 0x39) cx.code[0..cx.code_len] else ret;
    copy(ptr(cx, a, n), src, b);
    return sp - 3;
}

fn opBlockhash(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const w = cx.world;
    _ = op;
    const a = peek(sp, 0);
    const number = w.number.get();
    var v: U = 0;
    if (a < number and number - a <= 256 and w.block_hash_mode == 1) v = syntheticHash(@intCast(a));
    sp[0].set(v);
    return sp;
}

fn opBlobhash(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const w = cx.world;
    _ = op;
    const a = peek(sp, 0);
    sp[0] = if (a < w.nhashes) w.hashes.?[@intCast(a)] else W.of(0);
    return sp;
}

fn opSload(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const w = cx.world;
    const self = cx.self;
    const h = cx.fork;
    _ = op;
    const l = evm.slotTagged(w, self, cx.mtag, peek(sp, 0));
    const fee: i64 = if (F.ge(h, .Berlin)) (if (warm(w, &l.warm)) 100 else 2100) else if (F.ge(h, .Istanbul)) 800 else if (F.ge(h, .Tangerine)) 200 else 50;
    if (!charge(cx, fee)) return fail(cx);
    sp[0] = l.v;
    return sp;
}

fn opSstore(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const w = cx.world;
    const self = cx.self;
    const h = cx.fork;
    _ = op;
    if (cx.readonly != 0 or (F.ge(h, .Istanbul) and cx.gas <= 2300)) return fail(cx);
    const l = evm.slotTagged(w, self, cx.mtag, peek(sp, 0));
    const v = peek(sp, 1);
    const cur = l.v.get();
    const orig = l.original.get();
    const read: i64 = if (F.ge(h, .Berlin)) 100 else if (F.ge(h, .Istanbul)) 800 else if (F.ge(h, .Tangerine)) 200 else 50;
    const reset: i64 = if (F.ge(h, .Berlin)) 2900 else 5000;
    const refund: i64 = if (F.ge(h, .London)) 4800 else 15000;
    if (F.ge(h, .Berlin) and !warm(w, &l.warm)) {
        if (!charge(cx, 2100)) return fail(cx);
    }
    if (!F.ge(h, .Istanbul) and h != @intFromEnum(evm.Fork.Constantinople)) {
        if (!charge(cx, if (cur == 0 and v != 0) 20000 else 5000)) return fail(cx);
        if (cur != 0 and v == 0) w.refund += refund;
    } else if (v == cur) {
        if (!charge(cx, read)) return fail(cx);
    } else if (orig == cur) {
        if (!charge(cx, if (cur != 0) reset else 20000)) return fail(cx);
        if (cur != 0 and v == 0) w.refund += refund;
    } else {
        if (!charge(cx, read)) return fail(cx);
        if (orig != 0) {
            if (cur == 0) w.refund -= refund;
            if (v == 0) w.refund += refund;
        }
        if (v == orig) w.refund += (if (v != 0) reset else 20000) - read;
    }
    // Rewriting the current value changes nothing: skip the journal entry.
    if (v != cur) {
        save(w, &l.v);
        l.v.set(v);
    }
    return sp - 2;
}

fn opTload(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const self = cx.self;
    _ = op;
    // An absent key reads zero and creates no slot.
    const l = evm.slotPeekTagged(self, cx.mtag, peek(sp, 0));
    sp[0] = if (l) |x| x.transient else W.of(0);
    return sp;
}

fn opTstore(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const w = cx.world;
    const self = cx.self;
    _ = op;
    if (cx.readonly != 0) return fail(cx);
    const l = evm.slotTagged(w, self, cx.mtag, peek(sp, 0));
    save(w, &l.transient);
    l.transient.set(peek(sp, 1));
    return sp - 2;
}

fn opMcopy(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    _ = op;
    const a = peek(sp, 0);
    const b = peek(sp, 1);
    const n = peek(sp, 2);
    if (!mem(cx, a, n) or !mem(cx, b, n)) return fail(cx);
    if (n > 0xffffffff or !charge(cx, 3 * words(n))) return fail(cx);
    if (n != 0) {
        const len: usize = @intCast(n);
        const d: usize = @intCast(a);
        const s: usize = @intCast(b);
        _ = c.memmove(cx.mem.? + d, cx.mem.? + s, len);
    }
    return sp - 3;
}

fn opLog(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const w = cx.world;
    const self = cx.self;
    if (cx.readonly != 0) return fail(cx);
    const n: usize = op - 0xa0;
    const a = peek(sp, 0);
    const b = peek(sp, 1);
    if (!mem(cx, a, b)) return fail(cx);
    if (b > 0xffffffff) return fail(cx);
    if (!charge(cx, 375 * @as(i64, @intCast(1 + n)) + 8 * @as(i64, @intCast(b)))) return fail(cx);
    emitLog(w, self.addr.get(), sp - 2, n, ptr(cx, a, b));
    return sp - (2 + n);
}

fn opCreate(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const w = cx.world;
    const self = cx.self;
    const h = cx.fork;
    if (cx.readonly != 0) return fail(cx);
    const v = peek(sp, 0);
    const a = peek(sp, 1);
    const b = peek(sp, 2);
    const salt: U = if (op == 0xf5) peek(sp, 3) else 0;
    // The result replaces the deepest argument and becomes the top word.
    const nsp = sp - @as(usize, if (op == 0xf5) 3 else 2);
    if (F.ge(h, .Shanghai) and b > 49152) return fail(cx);
    if (!mem(cx, a, b)) return fail(cx);
    if (b > 0xffffffff) return fail(cx);
    const per: i64 = @as(i64, if (F.ge(h, .Shanghai)) 2 else 0) + @as(i64, if (op == 0xf5) 6 else 0);
    if (!charge(cx, words(b) * per)) return fail(cx);
    cx.ret_len = 0;
    if (self.balance.get() < v or cx.depth >= 1024 or self.nonce >= std.math.maxInt(u64)) {
        nsp[0].set(0);
        return nsp;
    }
    const init = ptr(cx, a, b);
    var addr: U = undefined;
    if (op == 0xf0) {
        addr = trie.createAddress(self.addr.get(), self.nonce);
    } else {
        var data: [97]u8 = undefined;
        evm.store(data[0..32], self.addr.get());
        data[11] = 255;
        evm.store(data[32..64], salt);
        evm.store(data[64..96], evm.keccak(init));
        addr = evm.keccak(data[11..96]) & evm.MASK160;
    }
    save(w, &self.nonce);
    self.nonce += 1;
    const t = evm.account(w, addr);
    if (F.ge(h, .Berlin)) _ = warm(w, &t.warm);
    const give: i64 = if (F.ge(h, .Tangerine)) cx.gas - @divTrunc(cx.gas, 64) else cx.gas;
    cx.gas -= give;
    const z = call(w, .{
        .self = t,
        .caller = self.addr.get(),
        .value = v,
        .code = init,
        .gas = give,
        .depth = cx.depth + 1,
        .from = self,
        .stack = nsp + 1,
    }, addr, op);
    cx.gas += z.gas;
    if (z.status == -1) {
        cx.ret = z.output.ptr;
        cx.ret_len = z.output.len;
    }
    nsp[0].set(if (z.status == 1) addr else 0);
    return nsp;
}

fn opCall(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const w = cx.world;
    const self = cx.self;
    const h = cx.fork;
    const k3: usize = if (op <= 0xf2) 3 else 2;
    const request = peek(sp, 0);
    const addr = peek(sp, 1) & evm.MASK160;
    const v: U = if (k3 == 3) peek(sp, 2) else 0;
    if (cx.readonly != 0 and op == 0xf1 and v != 0) return fail(cx);
    const a = peek(sp, k3);
    const b = peek(sp, k3 + 1);
    const out = peek(sp, k3 + 2);
    const k = peek(sp, k3 + 3);
    // The result replaces the deepest argument and becomes the top word.
    const nsp = sp - (k3 + 3);
    if (!mem(cx, a, b) or !mem(cx, out, k)) return fail(cx);
    const t = evm.account(w, addr);
    const access: i64 = if (F.ge(h, .Berlin)) (if (warm(w, &t.warm)) 100 else 2600) else if (F.ge(h, .Tangerine)) 700 else 40;
    if (!charge(cx, access)) return fail(cx);
    if (delegated(w, t)) {
        const target = evm.account(w, evm.load(t.code.p[3..23]));
        if (!charge(cx, if (warm(w, &target.warm)) 100 else 2600)) return fail(cx);
    }
    if (op == 0xf1 and (if (F.ge(h, .Spurious)) (v != 0 and evm.isEmpty(t)) else !t.exists)) {
        if (!charge(cx, 25000)) return fail(cx);
    }
    if (v != 0) {
        if (!charge(cx, 9000)) return fail(cx);
    }
    if (!F.ge(h, .Tangerine) and request > @as(U, @intCast(cx.gas))) return fail(cx);
    const cap: i64 = if (F.ge(h, .Tangerine)) cx.gas - @divTrunc(cx.gas, 64) else cx.gas;
    const give: i64 = if (request < @as(U, @intCast(cap))) @intCast(request) else cap;
    if (v != 0 and op != 0xf4 and self.balance.get() < v) {
        // Insufficient balance: the call fails at once and returns
        // all gas it was given, the stipend included (as invoke would).
        cx.gas += 2300;
        cx.ret_len = 0;
        nsp[0].set(0);
        return nsp;
    }
    cx.gas -= give;
    const z = call(w, .{
        .self = if (op == 0xf2 or op == 0xf4) self else t,
        .caller = if (op == 0xf4) cx.caller.get() else self.addr.get(),
        .value = if (op == 0xf4) cx.value.get() else v,
        .input = ptr(cx, a, b),
        .gas = give + @as(i64, if (v != 0) 2300 else 0),
        .depth = cx.depth + 1,
        .readonly = cx.readonly != 0 or op == 0xfa,
        .owner = t,
        .from = self,
        .stack = nsp + 1,
    }, addr, op);
    cx.gas += z.gas;
    cx.ret = z.output.ptr;
    cx.ret_len = z.output.len;
    if (z.output.len != 0 and k != 0) {
        const m = @min(z.output.len, @as(usize, @intCast(k)));
        const o: usize = @intCast(out);
        @memcpy(cx.mem.?[o .. o + m], z.output[0..m]);
    }
    nsp[0].set(@intFromBool(z.status == 1));
    return nsp;
}

fn opReturn(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const w = cx.world;
    const a = peek(sp, 0);
    const b = peek(sp, 1);
    if (!mem(cx, a, b)) return fail(cx);
    // A nested CALL frame returns a view of its own memory (see the
    // Scratch lifetimes above grow). Top-level and creation frames
    // copy: their output outlives every buffer.
    const view = ptr(cx, a, b);
    const out = if (cx.depth == 0 or cx.owner == null) evm.dupe(&w.arena, view) else view;
    cx.status = if (op == 0xf3) 1 else -1;
    cx.out = out.ptr;
    cx.out_len = out.len;
    return null;
}

fn opSelfdestruct(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const w = cx.world;
    const self = cx.self;
    const h = cx.fork;
    _ = op;
    if (cx.readonly != 0) return fail(cx);
    const t = evm.account(w, peek(sp, 0));
    if (F.ge(h, .Berlin) and !warm(w, &t.warm)) {
        if (!charge(cx, 2600)) return fail(cx);
    }
    if (F.ge(h, .Tangerine)) {
        if (!charge(cx, 5000)) return fail(cx);
        if (if (F.ge(h, .Spurious)) (evm.isEmpty(t) and self.balance.get() != 0) else !t.exists) {
            if (!charge(cx, 25000)) return fail(cx);
        }
    }
    if (self.balance.get() != 0 or !F.ge(h, .Spurious) or t.exists) touch(w, t);
    save(w, &t.balance);
    save(w, &self.balance);
    const v = self.balance.get();
    self.balance.set(0);
    t.balance.set(t.balance.get() +% v);
    if (!F.ge(h, .Cancun) or self.created) {
        if (!F.ge(h, .London) and !self.destroyed) w.refund += 24000;
        save(w, &self.destroyed);
        self.destroyed = true;
        self.balance.set(0);
    }
    return stop(cx);
}
