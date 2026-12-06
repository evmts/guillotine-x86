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

pub fn invoke(w: *World, f0: Frame, target: U, op: u32) Result {
    var f = f0;
    const create = op == 240 or op == 245;
    const a = f.self;
    var from: ?*Account = null;
    if (f.depth > 1024) return .{ .status = 0, .gas = f.gas };
    if (f.value != 0 and op != 244) {
        from = evm.account(w, f.caller);
        if (from.?.balance.get() < f.value) return .{ .status = 0, .gas = f.gas };
    }
    const mark = w.undo;
    const refund = w.refund;
    const log_mark = w.logs_n;
    if (create) {
        if (a.nonce != 0 or a.code.n != 0) return .{};
        for (0..a.cap) |i| {
            if (a.table.?[i]) |s| {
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
        if (pre_hook) |h| h(id);
        r = pre.precompile(w, id, f.input, f.gas);
    } else {
        if (create) {
            f.owner = null;
        } else {
            var t = f.owner orelse evm.account(w, target);
            if (delegated(w, t)) t = evm.account(w, evm.load(t.code.p[3..23]));
            f.code = t.code.slice();
            f.owner = t;
        }
        r = execute(w, f);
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

fn grow(cx: *Ctx, bytes: usize) void {
    const s = cx.scratch;
    if (bytes > s.capacity) {
        const cap: usize = if (bytes < 2048) 4096 else 2 * bytes;
        const p = evm.alloc(&cx.world.arena, cap);
        if (cx.mem_size != 0) @memcpy(p[0..cx.mem_size], cx.mem.?[0..cx.mem_size]);
        s.memory = p;
        cx.mem = p;
        s.capacity = cap;
    }
    @memset(cx.mem.?[cx.mem_size..bytes], 0);
    cx.mem_size = bytes;
}
export fn gx_grow(cx: *Ctx, bytes: usize) callconv(.c) void {
    grow(cx, bytes);
}

fn adopt(cx: *Ctx) void {
    const code = cx.code[0..cx.code_len];
    var s: ?*evm.Schedule = null;
    if (cx.owner) |o| s = o.schedule;
    if (s == null) {
        s = analysis.compileCode(&cx.world.arena, code);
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
pub fn execute(w: *World, f: Frame) Result {
    if (f.code.len == 0) return .{ .status = 1, .gas = f.gas };
    var scratch: *evm.Scratch = undefined;
    if (w.spare) |s| {
        scratch = s;
        w.spare = s.next;
    } else {
        scratch = evm.create(&w.arena, evm.Scratch);
        scratch.memory = null;
        scratch.capacity = 0;
    }
    var cx: Ctx = undefined;
    @memset(std.mem.asBytes(&cx)[0..@offsetOf(Ctx, "scr")], 0);
    const base: [*]W = f.stack orelse stackRegion() + 1;
    cx.gas = f.gas;
    cx.mem = scratch.memory;
    cx.code = f.code.ptr;
    cx.code_len = f.code.len;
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
    cx.owner = f.owner;
    cx.sched = null;
    cx.scratch = scratch;
    cx.heat = if (f.owner) |o| &o.heat else &cx.local_heat;
    cx.threshold = switch (tier) {
        .t1 => 0,
        .t0 => std.math.maxInt(u32),
        .adaptive => @intCast(f.code.len >> analysis.HEAT_SHIFT),
    };
    if (mode == .steps or mode == .raw) cx.threshold = std.math.maxInt(u32);
    if (f.code.len <= analysis.MAX_SCHEDULED) {
        if ((f.owner != null and f.owner.?.schedule != null and cx.threshold != std.math.maxInt(u32)) or
            cx.heat.* >= cx.threshold)
        {
            adopt(&cx);
        } else cx.heat.* +%= analysis.CALL_HEAT;
    }
    var ip: ?[*]u64 = null;
    if (cx.sched) |s| {
        // Offset zero counts calls the way other entries count jumps.
        var i = s.map[0];
        if (i >= analysis.SEEN) i = analysis.visit(s, f.code, w.fork, 0, true, hot());
        if (i != analysis.COLD) ip = s.items + i;
    }
    gx_run(&cx, ip);
    scratch.next = w.spare;
    w.spare = scratch;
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
fn mem(cx: *Ctx, o: U, n: U) bool {
    if (n == 0) return true;
    if ((o | n) > 0xffffffff) return false;
    const end: usize = @intCast(o + n);
    if (end > cx.mem_size) {
        const nw = (end + 31) / 32;
        const old = cx.mem_size / 32;
        const fee: i64 = @intCast(3 * (nw - old) + nw * nw / 512 - old * old / 512);
        if (fee > cx.gas) return false;
        cx.gas -= fee;
        grow(cx, nw * 32);
    }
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
    var dh: [9]u8 = undefined;
    var th: [9]u8 = undefined;
    var oh: [9]u8 = undefined;
    const len = data.len;
    const dn: usize = if (len == 1 and data[0] < 128) 0 else rlpHead(&dh, len, 128);
    const tn = rlpHead(&th, 33 * n, 192);
    const body = 21 + tn + 33 * n + dn + len;
    const on = rlpHead(&oh, body, 192);
    if (w.logs_n + on + body > w.log_capacity) {
        w.log_capacity = 2 * (w.logs_n + on + body);
        const next = evm.alloc(&w.arena, w.log_capacity);
        if (w.logs_n != 0) @memcpy(next[0..w.logs_n], w.logs_p.?[0..w.logs_n]);
        w.logs_p = next;
    }
    var p = w.logs_p.? + w.logs_n;
    var word: [32]u8 = undefined;
    @memcpy(p[0..on], oh[0..on]);
    p += on;
    evm.store(&word, addr);
    p[0] = 148;
    p += 1;
    @memcpy(p[0..20], word[12..32]);
    p += 20;
    @memcpy(p[0..tn], th[0..tn]);
    p += tn;
    for (0..n) |i| {
        p[0] = 160;
        evm.store(p[1..33], (sp - i)[0].get());
        p += 33;
    }
    @memcpy(p[0..dn], dh[0..dn]);
    p += dn;
    if (len != 0) @memcpy(p[0..len], data);
    w.logs_n += on + body;
}

/// Run one cold opcode. The whole stack is in memory with the top word at
/// sp[0]. Returns the new stack pointer, or null after ending the frame.
export fn gx_host_op(cx: *Ctx, sp: [*]W, op: u32) callconv(.c) ?[*]W {
    const w = cx.world;
    const self = cx.self;
    const h = cx.fork;
    const F = struct {
        inline fn ge(fk: u32, comptime f: evm.Fork) bool {
            return fk >= @intFromEnum(f);
        }
    };
    switch (op) {
        0x31, 0x3b, 0x3c, 0x3f => {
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
        },
        0x37, 0x39, 0x3e => {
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
        },
        0x40 => {
            const a = peek(sp, 0);
            const number = w.number.get();
            var v: U = 0;
            if (a < number and number - a <= 256 and w.block_hash_mode == 1) {
                // EEST defines synthetic ancestors by hashing the decimal block number.
                var buf: [32]u8 = undefined;
                const len = c.snprintf(&buf, buf.len, "%llu", @as(c_ulonglong, @intCast(a)));
                v = evm.keccak(buf[0..@intCast(len)]);
            }
            sp[0].set(v);
            return sp;
        },
        0x49 => {
            const a = peek(sp, 0);
            sp[0] = if (a < w.nhashes) w.hashes.?[@intCast(a)] else W.of(0);
            return sp;
        },
        0x54 => {
            const l = evm.slot(w, self, peek(sp, 0));
            const fee: i64 = if (F.ge(h, .Berlin)) (if (warm(w, &l.warm)) 100 else 2100) else if (F.ge(h, .Istanbul)) 800 else if (F.ge(h, .Tangerine)) 200 else 50;
            if (!charge(cx, fee)) return fail(cx);
            sp[0] = l.v;
            return sp;
        },
        0x55 => {
            if (cx.readonly != 0 or (F.ge(h, .Istanbul) and cx.gas <= 2300)) return fail(cx);
            const l = evm.slot(w, self, peek(sp, 0));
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
            save(w, &l.v);
            l.v.set(v);
            return sp - 2;
        },
        0x5c => {
            sp[0] = evm.slot(w, self, peek(sp, 0)).transient;
            return sp;
        },
        0x5d => {
            if (cx.readonly != 0) return fail(cx);
            const l = evm.slot(w, self, peek(sp, 0));
            save(w, &l.transient);
            l.transient.set(peek(sp, 1));
            return sp - 2;
        },
        0x5e => {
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
        },
        0xa0...0xa4 => {
            if (cx.readonly != 0) return fail(cx);
            const n: usize = op - 0xa0;
            const a = peek(sp, 0);
            const b = peek(sp, 1);
            if (!mem(cx, a, b)) return fail(cx);
            if (b > 0xffffffff) return fail(cx);
            if (!charge(cx, 375 * @as(i64, @intCast(1 + n)) + 8 * @as(i64, @intCast(b)))) return fail(cx);
            emitLog(w, self.addr.get(), sp - 2, n, ptr(cx, a, b));
            return sp - (2 + n);
        },
        0xf0, 0xf5 => {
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
            const z = invoke(w, .{
                .self = t,
                .caller = self.addr.get(),
                .value = v,
                .code = init,
                .gas = give,
                .depth = cx.depth + 1,
                .stack = nsp + 1,
            }, addr, op);
            cx.gas += z.gas;
            if (z.status == -1) {
                cx.ret = z.output.ptr;
                cx.ret_len = z.output.len;
            }
            nsp[0].set(if (z.status == 1) addr else 0);
            return nsp;
        },
        0xf1, 0xf2, 0xf4, 0xfa => {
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
            cx.gas -= give;
            const z = invoke(w, .{
                .self = if (op == 0xf2 or op == 0xf4) self else t,
                .caller = if (op == 0xf4) cx.caller.get() else self.addr.get(),
                .value = if (op == 0xf4) cx.value.get() else v,
                .input = ptr(cx, a, b),
                .gas = give + @as(i64, if (v != 0) 2300 else 0),
                .depth = cx.depth + 1,
                .readonly = cx.readonly != 0 or op == 0xfa,
                .owner = t,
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
        },
        0xf3, 0xfd => {
            const a = peek(sp, 0);
            const b = peek(sp, 1);
            if (!mem(cx, a, b)) return fail(cx);
            const out = evm.dupe(&w.arena, ptr(cx, a, b));
            cx.status = if (op == 0xf3) 1 else -1;
            cx.out = out.ptr;
            cx.out_len = out.len;
            return null;
        },
        0xff => {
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
        },
        else => return fail(cx),
    }
}
