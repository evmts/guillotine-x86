//! Unit tests: Keccak vectors, GMP-differential 256-bit arithmetic through
//! every handler form in both tiers, tier switching, and state journaling.
const std = @import("std");
const evm = @import("evm.zig");
const host = @import("host.zig");
const analysis = @import("analysis.zig");
const pre = @import("pre.zig");
const trie = @import("trie.zig");
const c = evm.c;
const U = evm.U;

extern fn gx_cache_reset() callconv(.c) void;
extern fn __gmpn_tdiv_qr(q: [*]u64, r: [*]u64, qxn: c_long, n: [*]const u64, nn: c_long, d: [*]const u64, dn: c_long) void;
extern fn __gmpn_mul_n(r: [*]u64, a: [*]const u64, b: [*]const u64, n: c_long) void;
extern fn __gmpn_add_n(r: [*]u64, a: [*]const u64, b: [*]const u64, n: c_long) u64;

var checks: usize = 0;
fn expect(ok: bool, what: [*:0]const u8) void {
    checks += 1;
    if (!ok) {
        _ = c.fprintf(c.stderr, "FAILED: %s\n", what);
        c.exit(1);
    }
}

var seed: u64 = 0x71623aefd631859d;
fn limb() u64 {
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return seed;
}
fn word() U {
    const l = [4]u64{ limb(), limb(), limb(), limb() };
    return @bitCast(l);
}
/// A word with a random number of significant bits, with some edge values.
fn operand(i: usize) U {
    const x = word();
    return switch (limb() % 16) {
        0 => 0,
        1 => 1,
        2 => ~@as(U, 0),
        3 => @as(U, 1) << 255,
        4 => x >> 192,
        5 => x >> 128,
        6 => x >> 64,
        7 => limb() % 300,
        8 => x | (@as(U, 1) << 255),
        else => x >> @intCast(i % 256),
    };
}

fn sig(x: U) c_long {
    return @intCast(4 - @clz(x) / 64);
}
fn gmpDiv(a: U, b: U, rem: bool) U {
    if (b == 0) return 0;
    const al: [4]u64 = @bitCast(a);
    const bl: [4]u64 = @bitCast(b);
    var q = @as([4]u64, @splat(0));
    var r = @as([4]u64, @splat(0));
    __gmpn_tdiv_qr(&q, &r, 0, &al, 4, &bl, sig(b));
    return if (rem) @bitCast(r) else @bitCast(q);
}
fn gmpMul(a: U, b: U) U {
    const al: [4]u64 = @bitCast(a);
    const bl: [4]u64 = @bitCast(b);
    var t: [8]u64 = undefined;
    __gmpn_mul_n(&t, &al, &bl, 4);
    return @bitCast(t[0..4].*);
}
fn gmpMod(a: U, b: U, m: U, mul: bool) U {
    if (m == 0) return 0;
    const al: [4]u64 = @bitCast(a);
    const bl: [4]u64 = @bitCast(b);
    const ml: [4]u64 = @bitCast(m);
    var t = @as([8]u64, @splat(0));
    var q: [8]u64 = undefined;
    var r = @as([4]u64, @splat(0));
    if (mul) {
        __gmpn_mul_n(&t, &al, &bl, 4);
        __gmpn_tdiv_qr(&q, &r, 0, &t, 8, &ml, sig(m));
    } else {
        t[4] = __gmpn_add_n(&t, &al, &bl, 4);
        __gmpn_tdiv_qr(&q, &r, 0, &t, 5, &ml, sig(m));
    }
    return @bitCast(r);
}
fn neg(x: U) U {
    return 0 -% x;
}
fn sdiv(a: U, b: U, rem: bool) U {
    const na = (a >> 255) != 0;
    const nb = (b >> 255) != 0;
    const x = gmpDiv(if (na) neg(a) else a, if (nb) neg(b) else b, rem);
    return if (na != (!rem and nb)) neg(x) else x;
}
/// Reference result for a binary opcode: `a` is the operand nearer the top.
fn reference(op: u8, a: U, b: U) U {
    const ia: i256 = @bitCast(a);
    const ib: i256 = @bitCast(b);
    return switch (op) {
        0x01 => a +% b,
        0x02 => gmpMul(a, b),
        0x03 => a -% b,
        0x04 => gmpDiv(a, b, false),
        0x05 => sdiv(a, b, false),
        0x06 => gmpDiv(a, b, true),
        0x07 => sdiv(a, b, true),
        0x10 => @intFromBool(a < b),
        0x11 => @intFromBool(a > b),
        0x12 => @intFromBool(ia < ib),
        0x13 => @intFromBool(ia > ib),
        0x14 => @intFromBool(a == b),
        0x16 => a & b,
        0x17 => a | b,
        0x18 => a ^ b,
        0x1a => if (a >= 32) 0 else (b >> @intCast(248 - 8 * @as(u32, @intCast(a)))) & 0xff,
        0x1b => if (a >= 256) 0 else b << @intCast(a),
        0x1c => if (a >= 256) 0 else b >> @intCast(a),
        0x1d => @bitCast(ib >> @intCast(if (a >= 256) 255 else a)),
        else => unreachable,
    };
}
fn signextend(k: U, x: U) U {
    if (k >= 31) return x;
    const shift: u8 = @intCast(248 - 8 * @as(u32, @intCast(k)));
    const y: i256 = @bitCast(x << shift);
    return @bitCast(y >> shift);
}
fn expRef(a0: U, e0: U) U {
    var a = a0;
    var e = e0;
    var r: U = 1;
    while (e != 0) : (e >>= 1) {
        if (e & 1 != 0) r *%= a;
        a *%= a;
    }
    return r;
}

/// A tiny assembler for test programs.
const Prog = struct {
    buf: [24576]u8 = undefined,
    n: usize = 0,
    slots: usize = 0,
    fn room(p: *Prog, bytes: usize) void {
        if (p.n + bytes > p.buf.len) {
            _ = c.fprintf(c.stderr, "test program too long\n");
            c.exit(1);
        }
    }
    fn op(p: *Prog, b: u8) void {
        p.room(1);
        p.buf[p.n] = b;
        p.n += 1;
    }
    fn push(p: *Prog, v: U) void {
        p.op(0x7f);
        p.room(32);
        evm.store(p.buf[p.n..][0..32], v);
        p.n += 32;
    }
    fn push4(p: *Prog, v: u32) void {
        p.op(0x63);
        p.room(4);
        std.mem.writeInt(u32, p.buf[p.n..][0..4], v, .big);
        p.n += 4;
    }
    /// Store the top word in the next result slot.
    fn keep(p: *Prog) void {
        p.op(0x61);
        p.op(@intCast(p.slots * 32 >> 8));
        p.op(@intCast(p.slots * 32 & 0xff));
        p.op(0x52);
        p.slots += 1;
    }
    fn finish(p: *Prog) void {
        p.op(0x61);
        p.op(@intCast(p.slots * 32 >> 8));
        p.op(@intCast(p.slots * 32 & 0xff));
        p.op(0x5f);
        p.op(0xf3);
    }
};

var world: evm.World = undefined;
fn run(code: []const u8, tier: host.Tier, gas: evm.Gas) evm.Result {
    host.tier = tier;
    const a = evm.account(&world, 0x1000);
    a.exists = true;
    evm.setCode(a, code);
    return host.invoke(&world, .{ .self = a, .gas = gas }, 0x1000, 241);
}
fn check(p: *Prog, want: []const U, what: [*:0]const u8) void {
    p.finish();
    for ([_]host.Tier{ .t0, .t1, .adaptive }) |tier| {
        const r = run(p.buf[0..p.n], tier, 10_000_000);
        expect(r.status == 1 and r.output.len == 32 * want.len, what);
        for (want, 0..) |w, i| {
            const got = evm.load(r.output[32 * i ..][0..32]);
            if (got != w) {
                const gl: [4]u64 = @bitCast(got);
                const wl: [4]u64 = @bitCast(w);
                _ = c.fprintf(c.stderr, "%s: slot %d tier %d\n got  %016llx%016llx%016llx%016llx\n want %016llx%016llx%016llx%016llx\n", what, @as(c_int, @intCast(i)), @as(c_int, @intFromEnum(tier)), gl[3], gl[2], gl[1], gl[0], wl[3], wl[2], wl[1], wl[0]);
                c.exit(1);
            }
            checks += 1;
        }
    }
}

fn arithmetic() void {
    var want: [128]U = undefined;
    for (0..4000) |i| {
        const a = operand(i);
        const b = operand(i * 7);
        const m = operand(i * 13);
        const x = operand(i * 3);
        const k: u32 = @truncate(limb() >> @intCast(limb() % 33 + 31));
        // Plain forms.
        var p = Prog{};
        var n: usize = 0;
        for (analysis.BINOPS) |op| {
            p.push(b);
            p.push(a);
            p.op(op);
            p.keep();
            want[n] = reference(op, a, b);
            n += 1;
        }
        // ADDMOD, MULMOD, EXP, SIGNEXTEND, ISZERO, NOT, CLZ.
        p.push(m);
        p.push(b);
        p.push(a);
        p.op(0x08);
        p.keep();
        want[n] = gmpMod(a, b, m, false);
        n += 1;
        p.push(m);
        p.push(b);
        p.push(a);
        p.op(0x09);
        p.keep();
        want[n] = gmpMod(a, b, m, true);
        n += 1;
        const e = if (i % 4 == 0) b else b >> 240;
        p.push(e);
        p.push(a);
        p.op(0x0a);
        p.keep();
        want[n] = expRef(a, e);
        n += 1;
        p.push(b);
        p.push(a % 40);
        p.op(0x0b);
        p.keep();
        want[n] = signextend(a % 40, b);
        n += 1;
        p.push(a);
        p.op(0x15);
        p.keep();
        want[n] = @intFromBool(a == 0);
        n += 1;
        p.push(a);
        p.op(0x19);
        p.keep();
        want[n] = ~a;
        n += 1;
        p.push(a);
        p.op(0x1e);
        p.keep();
        want[n] = @clz(a);
        n += 1;
        check(&p, want[0..n], "plain arithmetic");

        // Fused forms: PUSH+OP, DUP2+OP, SWAP2+OP, PUSH+SWAP1+OP.
        p = Prog{};
        n = 0;
        for (analysis.BINOPS) |op| {
            p.push(b);
            p.push4(k);
            p.op(op);
            p.keep();
            want[n] = reference(op, k, b);
            n += 1;
            p.push(b);
            p.push(a);
            p.op(0x81);
            p.op(op);
            p.keep();
            p.op(0x50);
            want[n] = reference(op, b, a);
            n += 1;
            p.push(a);
            p.push(b);
            p.push(x);
            p.op(0x91);
            p.op(op);
            p.keep();
            p.op(0x50);
            want[n] = reference(op, a, b);
            n += 1;
            p.push(a);
            p.push4(k);
            p.op(0x90);
            p.op(op);
            p.keep();
            want[n] = reference(op, a, k);
            n += 1;
        }
        check(&p, want[0..n], "fused arithmetic");

        // DUP1+OP, SWAP1+OP, and deeper DUPn/SWAPn forms.
        p = Prog{};
        n = 0;
        for (analysis.BINOPS) |op| {
            p.push(a);
            p.op(0x80);
            p.op(op);
            p.keep();
            want[n] = reference(op, a, a);
            n += 1;
            p.push(a);
            p.push(b);
            p.op(0x90);
            p.op(op);
            p.keep();
            want[n] = reference(op, a, b);
            n += 1;
            p.push(x);
            p.push(m);
            p.push(b);
            p.push(a);
            p.op(0x83);
            p.op(op);
            p.keep();
            p.op(0x50);
            p.op(0x50);
            p.op(0x50);
            want[n] = reference(op, x, a);
            n += 1;
            p.push(a);
            p.push(m);
            p.push(b);
            p.push(x);
            p.op(0x92);
            p.op(op);
            p.keep();
            p.op(0x50);
            p.op(0x50);
            want[n] = reference(op, a, b);
            n += 1;
        }
        // EXP with power-of-two and tiny bases.
        const pow2 = @as(U, 1) << @intCast(limb() % 256);
        const small = limb() % 300;
        for ([_]U{ pow2, 0, 1, 2 }) |base| {
            for ([_]U{ small, 0, 1, b }) |power| {
                p.push(power);
                p.push(base);
                p.op(0x0a);
                p.keep();
                want[n] = expRef(base, power);
                n += 1;
            }
        }
        check(&p, want[0..n], "fused arithmetic, deep forms");

        // Wide PUSH fused with every operation, SWAPn+POP, and the MUL shapes.
        p = Prog{};
        n = 0;
        for (analysis.BINOPS) |op| {
            p.push(b);
            p.push(a | (@as(U, 1) << 40));
            p.op(op);
            p.keep();
            want[n] = reference(op, a | (@as(U, 1) << 40), b);
            n += 1;
            p.push(a);
            p.push(b | (@as(U, 1) << 40));
            p.op(0x90);
            p.op(op);
            p.keep();
            want[n] = reference(op, a, b | (@as(U, 1) << 40));
            n += 1;
        }
        p.push(a);
        p.push(b);
        p.push(m);
        p.push(x);
        p.op(0x92);
        p.op(0x50);
        p.keep();
        p.keep();
        p.keep();
        want[n] = m;
        want[n + 1] = b;
        want[n + 2] = x;
        n += 3;
        for ([_][2]U{ .{ a >> 192, b }, .{ a, b >> 192 }, .{ a >> 200, b >> 210 } }) |pair| {
            p.push(pair[1]);
            p.push(pair[0]);
            p.op(0x02);
            p.keep();
            want[n] = gmpMul(pair[0], pair[1]);
            n += 1;
        }
        // DUP1, PUSH1 k, SHL or SHR, XOR.
        for ([_]u8{ 0, 1, 7, 63, 64, 100, 255 }) |shift| {
            for ([_]u8{ 0x1b, 0x1c }) |op| {
                p.push(a);
                p.op(0x80);
                p.op(0x60);
                p.op(shift);
                p.op(op);
                p.op(0x18);
                p.keep();
                want[n] = a ^ reference(op, shift, a);
                n += 1;
            }
        }
        check(&p, want[0..n], "wide fusions");

        // MULMOD over one wide modulus (the cached Barrett path), with edge
        // moduli and operands at and above the modulus.
        p = Prog{};
        n = 0;
        const wide = switch (i % 5) {
            0 => m | (@as(U, 2) << 192),
            1 => @as(U, 1) << 255,
            2 => ~@as(U, 0),
            3 => 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001,
            else => (@as(U, 2) << 192) | (m >> 70),
        };
        for ([_][2]U{ .{ a, b }, .{ x, a }, .{ wide - 1, wide - 1 }, .{ ~@as(U, 0), ~@as(U, 0) }, .{ wide, b }, .{ b, 1 }, .{ 0, a } }) |pair| {
            p.push(wide);
            p.push(pair[1]);
            p.push(pair[0]);
            p.op(0x09);
            p.keep();
            want[n] = gmpMod(pair[0], pair[1], wide, true);
            n += 1;
        }
        // Two wide moduli in turn: one fixed, one that changes.
        for (0..4) |turn| {
            const other = wide ^ (@as(U, turn + 1) << 100) | (@as(U, 2) << 192);
            for ([_]U{ wide, other }) |modulus| {
                p.push(modulus);
                p.push(b +% turn);
                p.push(a);
                p.op(0x09);
                p.keep();
                want[n] = gmpMod(a, b +% turn, modulus, true);
                n += 1;
            }
        }
        check(&p, want[0..n], "mulmod barrett");
    }
}

fn keccaks() void {
    expect(evm.keccak("") == evm.EMPTY_HASH, "keccak empty");
    expect(evm.keccak("abc") == 0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45, "keccak abc");
    var buf: [1024]u8 = undefined;
    for (&buf, 0..) |*x, i| x.* = @truncate(i *% 131 +% 7);
    for (0..1024) |len| {
        var out: [32]u8 = undefined;
        std.crypto.hash.sha3.Keccak256.hash(buf[0..len], &out, .{});
        expect(evm.keccak(buf[0..len]) == evm.load(&out), "keccak differential");
    }
    // KECCAK256 through the interpreter, including the empty input.
    var p = Prog{};
    p.push(0x1122334455);
    p.op(0x5f);
    p.op(0x52);
    p.op(0x60);
    p.op(32);
    p.op(0x5f);
    p.op(0x20);
    p.op(0x61);
    p.op(1);
    p.op(0);
    p.op(0x52);
    p.op(0x5f);
    p.op(0x5f);
    p.op(0x20);
    p.op(0x61);
    p.op(1);
    p.op(0x20);
    p.op(0x52);
    p.op(0x61);
    p.op(0);
    p.op(0x40);
    p.op(0x61);
    p.op(1);
    p.op(0);
    p.op(0xf3);
    // The 32- and 64-byte memo: repeated and distinct inputs, both ways of
    // a set, and a reset.
    for (0..3) |round| {
        var q = Prog{};
        var want: [64]U = undefined;
        var n: usize = 0;
        for (0..40) |i| {
            const key: U = @as(U, i % 13) *% 0x9e3779b97f4a7c15f39cc0605cedc835 +% round / 2;
            var image: [64]u8 = undefined;
            evm.store(image[0..32], key);
            evm.store(image[32..64], key ^ 7);
            q.push(key);
            q.op(0x5f);
            q.op(0x52);
            q.push(key ^ 7);
            q.op(0x60);
            q.op(32);
            q.op(0x52);
            q.op(0x60);
            q.op(if (i % 2 == 0) 32 else 64);
            q.op(0x5f);
            q.op(0x20);
            q.op(0x61);
            q.op(@intCast((0x100 + n * 32) >> 8));
            q.op(@intCast((0x100 + n * 32) & 0xff));
            q.op(0x52);
            want[n] = evm.keccak(if (i % 2 == 0) image[0..32] else image[0..64]);
            n += 1;
        }
        q.op(0x61);
        q.op(@intCast((n * 32) >> 8));
        q.op(@intCast((n * 32) & 0xff));
        q.op(0x61);
        q.op(1);
        q.op(0);
        q.op(0xf3);
        for ([_]host.Tier{ .t0, .t1 }) |tier| {
            const r = run(q.buf[0..q.n], tier, 10_000_000);
            expect(r.status == 1 and r.output.len == 32 * n, "keccak memo ran");
            for (want[0..n], 0..) |w, i| expect(evm.load(r.output[32 * i ..][0..32]) == w, "keccak memo value");
        }
        if (round == 1) gx_cache_reset();
    }
    var w32: [32]u8 = undefined;
    evm.store(&w32, 0x1122334455);
    for ([_]host.Tier{ .t0, .t1 }) |tier| {
        const r = run(p.buf[0..p.n], tier, 100000);
        expect(r.status == 1 and r.output.len == 64, "keccak opcode ran");
        expect(evm.load(r.output[0..32]) == evm.keccak(&w32), "keccak opcode 32B");
        expect(evm.load(r.output[32..64]) == evm.EMPTY_HASH, "keccak opcode empty");
    }
}

fn hexcode(s: []const u8) []u8 {
    return evm.decode(&world.arena, s);
}
fn tiers() void {
    host.tier = .adaptive;
    const a = evm.account(&world, 300);
    a.exists = true;
    evm.setCode(a, hexcode("60026003016008565b5f5260205ff3"));
    for (0..3) |_| {
        const r = host.invoke(&world, .{ .self = a, .gas = 100 }, 300, 241);
        expect(r.status == 1 and r.output.len == 32 and evm.load(r.output) == 5 and r.gas == 66, "small program");
    }
    // Code under 32 bytes gets a schedule on its first call.
    expect(a.schedule != null, "small code is scheduled");
    // Zero padding to 1,024 bytes makes code start in Tier 0: it needs 32
    // units of heat, two per call and one per taken jump.
    var padded: [2048]u8 = undefined;
    @memset(&padded, '0');
    // A 0x5b byte inside PUSH data is not a jump target in either tier.
    const bad = evm.account(&world, 303);
    bad.exists = true;
    @memcpy(padded[0..10], "600456605b");
    evm.setCode(bad, hexcode(&padded));
    for (0..20) |i| {
        expect(host.invoke(&world, .{ .self = bad, .gas = 100 }, 303, 241).status == 0, "jump into push data fails");
        expect((bad.schedule == null) == (i < 16), "schedule appears with heat");
    }
    // Count to 100. The small copy runs in Tier 1. The padded copy starts in
    // Tier 0 and moves to Tier 1 at a later jump. Both must agree.
    const counter = "60005b600101806064116002575f5260205ff3";
    const loop = evm.account(&world, 301);
    const cold = evm.account(&world, 304);
    loop.exists = true;
    cold.exists = true;
    evm.setCode(loop, hexcode(counter));
    @memset(&padded, '0');
    @memcpy(padded[0..counter.len], counter);
    evm.setCode(cold, hexcode(&padded));
    const first = host.invoke(&world, .{ .self = loop, .gas = 100000 }, 301, 241);
    expect(first.status == 1 and evm.load(first.output) == 100, "counter result");
    // PUSH1 costs 3, each of 100 loop passes 29, and the return sequence 13.
    expect(100000 - first.gas == 3 + 100 * 29 + 13, "counter gas");
    expect(cold.schedule == null, "padded code starts cold");
    const second = host.invoke(&world, .{ .self = cold, .gas = 100000 }, 304, 241);
    expect(second.status == 1 and second.gas == first.gas and evm.load(second.output) == 100, "tier switch agrees");
    expect(cold.schedule != null, "padded code warmed up");
    // Out of gas fails in Tier 1, in Tier 0, and after the tier switch.
    expect(host.invoke(&world, .{ .self = loop, .gas = 1000 }, 301, 241).status == 0, "oog tier 1");
    cold.schedule = null;
    cold.heat = 0;
    expect(host.invoke(&world, .{ .self = cold, .gas = 20 }, 304, 241).status == 0, "oog tier 0");
    expect(cold.schedule == null, "still cold");
    expect(host.invoke(&world, .{ .self = cold, .gas = 1000 }, 304, 241).status == 0, "oog after switch");
    expect(cold.schedule != null, "switched before oog");
    // A truncated PUSH reads zero bytes past the end of the code.
    const tail = evm.account(&world, 302);
    tail.exists = true;
    evm.setCode(tail, hexcode("61ff"));
    expect(host.invoke(&world, .{ .self = tail, .gas = 3 }, 302, 241).status == 1, "truncated push");
    // Journal: evict memo lines and resize tables while it holds pointers.
    expect(trie.createAddress(0, 0) == 0xbd770416a3345f91e4b34576cb804a576fa48eb1, "create address");
    const root = trie.stateRoot(&world);
    const s = evm.slot(&world, a, 17);
    var mark = world.undo;
    evm.save(&world, &s.v);
    s.v.set(3);
    expect(root != trie.stateRoot(&world), "state root sees the write");
    evm.revert(&world, mark);
    expect(root == trie.stateRoot(&world), "revert restores the root");
    mark = world.undo;
    evm.save(&world, &s.transient);
    s.transient.set(42);
    for (0..1000) |k| {
        evm.slot(&world, a, k).v.set(k);
        evm.slot(&world, bad, k).v.set(1000 - k);
    }
    var k: usize = 1000;
    while (k > 0) {
        k -= 1;
        expect(evm.slot(&world, a, k).v.get() == k, "slot a");
        expect(evm.slot(&world, bad, k).v.get() == 1000 - k, "slot b");
    }
    expect(evm.slot(&world, a, 17) == s and s.transient.get() == 42, "slot identity");
    evm.revert(&world, mark);
    expect(evm.slot(&world, a, 17).transient.get() == 0, "revert transient");
    for (1..18) |id| {
        const r = pre.precompile(&world, @intCast(id), &[_]u8{}, 100000);
        expect((r.status == 1) == (id <= 8), "precompile empty input");
    }
    expect(pre.precompile(&world, 256, &[_]u8{}, 6900).status == 1, "p256 empty input");
}

/// Nanoseconds per hash for the assembly Keccak and the compiler's, as a
/// quick check that the hand-written permutation is not the slower one.
fn keccakSpeed() void {
    var buf: [4096]u8 = undefined;
    for (&buf, 0..) |*x, i| x.* = @truncate(i *% 31 +% 5);
    for ([_]usize{ 32, 64, 85, 136, 4096 }) |len| {
        const rounds: usize = if (len > 1000) 20000 else 400000;
        var out: [32]u8 = undefined;
        var best_asm: u64 = std.math.maxInt(u64);
        var best_std: u64 = std.math.maxInt(u64);
        for (0..5) |_| {
            var t = c.now();
            for (0..rounds) |_| {
                evm.gx_keccak256(&buf, len, &out);
                buf[0] = out[0];
            }
            best_asm = @min(best_asm, c.now() - t);
            t = c.now();
            for (0..rounds) |_| {
                std.crypto.hash.sha3.Keccak256.hash(buf[0..len], &out, .{});
                buf[0] = out[0];
            }
            best_std = @min(best_std, c.now() - t);
        }
        _ = c.printf("keccak %4zu bytes: asm %6.1f ns, std %6.1f ns\n", len, @as(f64, @floatFromInt(best_asm)) / @as(f64, @floatFromInt(rounds)), @as(f64, @floatFromInt(best_std)) / @as(f64, @floatFromInt(rounds)));
    }
}

fn all(_: ?*anyopaque) callconv(.c) ?*anyopaque {
    analysis.init();
    world = evm.World.init(.Osaka);
    keccaks();
    _ = c.puts("keccak ok");
    tiers();
    _ = c.puts("tiers ok");
    arithmetic();
    _ = c.puts("arithmetic ok");
    evm.clear(&world.arena);
    _ = c.printf("unit tests passed (%zu checks)\n", checks);
    if (speed) keccakSpeed();
    return null;
}

var speed = false;
pub export fn main(argc: c_int, argv: [*][*:0]u8) c_int {
    speed = argc > 1 and c.strcmp(argv[1], "--speed") == 0;
    var attr: c.pthread_attr_t = undefined;
    var t: c.pthread_t = undefined;
    if (c.pthread_attr_init(&attr) != 0 or c.pthread_attr_setstacksize(&attr, 256 << 20) != 0) return 2;
    if (c.pthread_create(&t, &attr, all, null) != 0) return 2;
    _ = c.pthread_join(t, null);
    return 0;
}
