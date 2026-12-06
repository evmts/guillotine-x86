//! RLP encoding, CREATE addresses, and the secure Merkle-Patricia state root.
//! Port of guillotine-c/src/trie.c.
const std = @import("std");
const evm = @import("evm.zig");
const c = evm.c;
const U = evm.U;
const Arena = evm.Arena;

pub fn concat(a: *Arena, v: []const []const u8) []u8 {
    var n: usize = 0;
    for (v) |x| n += x.len;
    const p = evm.alloc(a, n);
    var off: usize = 0;
    for (v) |x| {
        if (x.len != 0) @memcpy(p[off..][0..x.len], x);
        off += x.len;
    }
    return p[0..n];
}

pub fn rlp(a: *Arena, d: []const u8, is_list: bool) []u8 {
    if (!is_list and d.len == 1 and d[0] < 128) return evm.dupe(a, d);
    const base: usize = if (is_list) 192 else 128;
    var k: usize = 0;
    if (d.len >= 56) {
        var n = d.len;
        while (n != 0) : (n >>= 8) k += 1;
    }
    const p = evm.alloc(a, 1 + k + d.len);
    p[0] = @truncate(base + (if (k != 0) 55 + k else d.len));
    for (0..k) |i| p[k - i] = @truncate(d.len >> @intCast(8 * i));
    if (d.len != 0) @memcpy(p[1 + k ..][0..d.len], d);
    return p[0 .. 1 + k + d.len];
}

pub fn integer(a: *Arena, v: U) []u8 {
    var p: [32]u8 = undefined;
    evm.store(&p, v);
    const i = evm.clz(v) / 8;
    return rlp(a, p[i..], false);
}

pub fn list(a: *Arena, v: []const []const u8) []u8 {
    return rlp(a, concat(a, v), true);
}

pub fn createAddress(from: U, nonce: U) U {
    var a = Arena{};
    var b: [32]u8 = undefined;
    evm.store(&b, from);
    const v = [_][]const u8{ rlp(&a, b[12..32], false), integer(&a, nonce) };
    const r = list(&a, &v);
    const x = evm.keccak(r) & evm.MASK160;
    evm.clear(&a);
    return x;
}

const Pair = extern struct {
    key: [32]u8,
    val: evm.Bytes,
};

fn cmp(x: ?*const anyopaque, y: ?*const anyopaque) callconv(.c) c_int {
    return c.memcmp(x, y, 32);
}

inline fn nib(p: *const Pair, i: usize) u8 {
    return (p.key[i / 2] >> @intCast(if (i % 2 != 0) @as(u3, 0) else 4)) & 15;
}

fn hashstr(a: *Arena, v: U) []u8 {
    var b: [32]u8 = undefined;
    evm.store(&b, v);
    return rlp(a, &b, false);
}

fn node(a: *Arena, p: [*]Pair, n: usize, depth: usize) []u8 {
    var end = depth;
    while (end < 64 and nib(&p[0], end) == nib(&p[n - 1], end)) end += 1;
    var v: [17][]const u8 = undefined;
    var out: []u8 = undefined;
    if (n == 1 or end > depth) {
        var key: [33]u8 = @splat(0);
        const len = end - depth;
        key[0] = @as(u8, if (n == 1) 32 else 0) + @as(u8, if (len % 2 != 0) 16 else 0);
        for (0..len) |i| {
            const k = i + 2 - len % 2;
            key[k / 2] |= nib(&p[0], depth + i) << @intCast(if (k % 2 != 0) @as(u3, 0) else 4);
        }
        v[0] = rlp(a, key[0 .. 1 + len / 2], false);
        v[1] = if (n == 1) rlp(a, p[0].val.slice(), false) else node(a, p, n, end);
        out = list(a, v[0..2]);
    } else {
        var i: usize = 0;
        const empty = integer(a, 0);
        for (0..16) |j| {
            const start = i;
            while (i < n and nib(&p[i], depth) == j) i += 1;
            v[j] = if (i > start) node(a, p + start, i - start, depth + 1) else empty;
        }
        v[16] = empty;
        out = list(a, v[0..17]);
    }
    if (depth != 0 and out.len >= 32) return hashstr(a, evm.keccak(out));
    return out;
}

fn root(a: *Arena, p: [*]Pair, n: usize) U {
    if (n == 0) return evm.keccak("\x80");
    c.qsort(p, n, @sizeOf(Pair), cmp);
    return evm.keccak(node(a, p, n, 0));
}

pub fn stateRoot(w: *evm.World) U {
    var tmp = Arena{};
    const a = &tmp;
    var count: usize = 0;
    for (w.accounts) |head| {
        var it = head;
        while (it) |x| : (it = x.next) count += @intFromBool(x.exists);
    }
    const p: [*]Pair = @ptrCast(@alignCast(evm.alloc(a, count * @sizeOf(Pair))));
    var n: usize = 0;
    for (w.accounts) |head| {
        var it = head;
        while (it) |x| : (it = x.next) {
            if (!x.exists or x.destroyed or
                (evm.at(w, .Spurious) and x.touched and x.nonce == 0 and x.balance.get() == 0 and x.code.n == 0))
                continue;
            const s: [*]Pair = @ptrCast(@alignCast(evm.alloc(a, x.count * @sizeOf(Pair))));
            var m: usize = 0;
            var b: [32]u8 = undefined;
            for (0..x.cap) |j| {
                const t = evm.slotAt(x, j) orelse continue;
                if (t.v.get() == 0) continue;
                evm.store(&b, t.k.get());
                evm.store(&s[m].key, evm.keccak(&b));
                s[m].val = evm.Bytes.of(integer(a, t.v.get()));
                m += 1;
            }
            const v = [_][]const u8{
                integer(a, x.nonce),
                integer(a, x.balance.get()),
                hashstr(a, root(a, s, m)),
                hashstr(a, evm.codeHash(x)),
            };
            evm.store(&b, x.addr.get());
            evm.store(&p[n].key, evm.keccak(b[12..32]));
            p[n].val = evm.Bytes.of(list(a, &v));
            n += 1;
        }
    }
    const h = root(a, p, n);
    evm.clear(a);
    return h;
}
