//! Fixture-driven transaction processing shared by the EEST runner and the
//! bench CLI. Port of guillotine-c/src/json.h and the transaction half of
//! guillotine-c/src/eest.c.
const std = @import("std");
const evm = @import("evm.zig");
const json = @import("json.zig");
const trie = @import("trie.zig");
const host = @import("host.zig");
const pre = @import("pre.zig");
const c = evm.c;
const U = evm.U;
const Gas = evm.Gas;
const World = evm.World;
const Value = json.Value;
const num = json.num;
const field = json.field;
const get = json.get;

const DELEGATION = "\xef\x01\x00";
const SECP256K1_HALF_N: U = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

/// u256 division with a zero divisor giving 0, like `divide(a, b, false)`.
inline fn div(a: U, b: U) U {
    return if (b == 0) 0 else a / b;
}
/// A JSON index as usize; out-of-range values make `at` return null.
inline fn index(v: U) usize {
    return if (v > std.math.maxInt(usize)) std.math.maxInt(usize) else @intCast(v);
}
/// C's `(U)gas` for a signed 64-bit gas value.
inline fn wide(g: Gas) U {
    return @bitCast(@as(i256, g));
}
/// `decode(&w->arena, str(v))`, where a missing string decodes to nothing.
fn data(w: *World, v: ?*const Value) []const u8 {
    const s = json.str(v) orelse return &[_]u8{};
    return evm.decode(&w.arena, s);
}
inline fn delegated(code: []const u8) bool {
    return code.len == 23 and std.mem.eql(u8, code[0..3], DELEGATION);
}

pub fn initAccount(w: *World, addr: U, obj: ?*const Value) void {
    const a = evm.account(w, addr);
    a.exists = true;
    a.nonce = @truncate(field(obj, "nonce"));
    a.balance.set(field(obj, "balance"));
    evm.setCode(a, data(w, get(obj, "code")));
    const storage = get(obj, "storage");
    if (json.isObj(storage)) {
        var it = json.pairs(storage);
        while (it.next()) |kv| {
            const s = evm.slot(w, a, num(kv.k));
            const v = num(kv.v);
            s.v.set(v);
            s.original.set(v);
        }
    } else {
        for (json.items(storage)) |*e| {
            const s = evm.slot(w, a, num(e.at(0)));
            const v = num(e.at(1));
            s.v.set(v);
            s.original.set(v);
        }
    }
}

pub fn prepare(w: *World, to: U, input: []const u8, access: ?*const Value, create: bool) Gas {
    const h = w.fork;
    var cost: Gas = 21000 + @as(Gas, if (create and evm.at(w, .Homestead)) 32000 else 0);
    if (evm.at(w, .Berlin)) {
        evm.account(w, w.origin.get()).warm = true;
        evm.account(w, to).warm = true;
        var i: U = 1;
        while (i <= 17) : (i += 1) {
            if (pre.preId(h, i) != 0) evm.account(w, i).warm = true;
        }
        if (evm.at(w, .Osaka)) evm.account(w, 256).warm = true;
        if (evm.at(w, .Shanghai)) evm.account(w, w.coinbase.get()).warm = true;
    }
    const istanbul = evm.at(w, .Istanbul);
    const zeros = evm.zeroBytes(input);
    cost += @intCast(4 * zeros + (input.len - zeros) * @as(usize, if (istanbul) 16 else 68));
    if (create and evm.at(w, .Shanghai)) cost += @intCast(2 * ((input.len + 31) / 32));
    for (json.items(access)) |*v| {
        const a = evm.account(w, field(v, "address"));
        a.warm = true;
        cost += 2400;
        const keys = v.get("storageKeys") orelse v.get("storage_keys");
        for (json.items(keys)) |*k| {
            evm.slot(w, a, num(k)).warm = true;
            cost += 1900;
        }
    }
    return cost;
}

pub fn blobfee(h: u32, excess: U) U {
    const d: U = if (h >= @intFromEnum(evm.Fork.Prague)) 5007716 else 3338477;
    var total: U = 0;
    var term = d;
    var i: U = 1;
    while (term != 0) : (i += 1) {
        if (excess != 0 and term > div(~@as(U, 0), excess)) return ~@as(U, 0);
        total +%= term;
        term = div(term *% excess, d *% i);
    }
    return div(total, d);
}

pub fn authorize(w: *World, auth: ?*const Value) void {
    const a = &w.arena;
    for (json.items(auth)) |*v| {
        const chain = field(v, "chainId");
        const nonce = field(v, "nonce");
        const addr = field(v, "address");
        const s = field(v, "s");
        const y = field(v, "v");
        if ((chain != 0 and chain != w.chain.get()) or nonce >= std.math.maxInt(u64) or y > 1 or s > SECP256K1_HALF_N)
            continue;
        var b: [32]u8 = undefined;
        evm.store(&b, addr);
        const fields = [_][]const u8{ trie.integer(a, chain), trie.rlp(a, b[12..32], false), trie.integer(a, nonce) };
        const parts = [_][]const u8{ "\x05", trie.rlp(a, trie.concat(a, &fields), true) };
        const msg = trie.concat(a, &parts);
        evm.store(&b, evm.keccak(msg));
        const signer = pre.recover(&b, @intCast(y), field(v, "r"), s);
        if (signer == 0) continue;
        const t = evm.account(w, signer);
        t.warm = true;
        const code = t.code.slice();
        if (t.nonce != nonce or (code.len != 0 and !delegated(code))) continue;
        if (t.exists) w.refund += 12500;
        t.exists = true;
        t.nonce += 1;
        evm.store(&b, addr);
        @memcpy(b[9..12], DELEGATION);
        evm.setCode(t, evm.dupe(a, b[9 .. 9 + @as(usize, if (addr != 0) 23 else 0)]));
    }
}

/// Decode one canonical RLP item and advance the input cursor.
pub fn item(src: *[]const u8, out: *[]const u8, is_list: bool) bool {
    if (src.len == 0) return false;
    const tag = src.*[0];
    if ((tag >= 192) != is_list) return false;
    var skip: usize = if (tag < 128) 0 else 1;
    var n: usize = if (tag < 128) 1 else tag - @as(usize, if (is_list) 192 else 128);
    if (n >= 56) {
        const k = n - 55;
        if (k > 8 or src.len <= k or src.*[1] == 0) return false;
        n = @intCast(evm.load(src.*[1 .. 1 + k]));
        if (n < 56) return false;
        skip += k;
    }
    if (n > src.len - skip) return false;
    out.* = src.*[skip .. skip + n];
    src.* = src.*[skip + n ..];
    return true;
}

pub fn signedBy(w: *World, post: ?*const Value, kind: u8, sender: U) bool {
    var raw: []const u8 = data(w, get(post, "txbytes"));
    var fields: []const u8 = undefined;
    if (kind != 0) {
        if (raw.len == 0 or raw[0] != kind) return false;
        raw = raw[1..];
    }
    if (!item(&raw, &fields, true) or raw.len != 0) return false;
    const start = fields.ptr;
    const n: usize = switch (kind) {
        0 => 6,
        1 => 8,
        2 => 9,
        3 => 11,
        else => 10,
    };
    for (0..n) |_| {
        var tmp: []const u8 = undefined;
        if (fields.len == 0 or !item(&fields, &tmp, fields[0] >= 192)) return false;
    }
    var signing: []const u8 = start[0 .. @intFromPtr(fields.ptr) - @intFromPtr(start)];
    var vrs: [3]U = undefined;
    for (&vrs) |*x| {
        var s: []const u8 = undefined;
        if (!item(&fields, &s, false) or s.len > 32 or (s.len != 0 and s[0] == 0)) return false;
        x.* = evm.load(s);
    }
    if (fields.len != 0) return false;
    var v = vrs[0];
    const a = &w.arena;
    if (kind == 0) {
        if (v == 27 or v == 28) {
            v -= 27;
        } else if (v >= 35 and evm.at(w, .Spurious)) {
            v -= 35;
            if ((v >> 1) != w.chain.get()) return false;
            v &= 1;
            const suffix = [_][]const u8{ signing, trie.integer(a, w.chain.get()), trie.integer(a, 0), trie.integer(a, 0) };
            signing = trie.concat(a, &suffix);
        } else return false;
    }
    if (v > 1 or (evm.at(w, .Homestead) and vrs[2] > SECP256K1_HALF_N)) return false;
    signing = trie.rlp(a, signing, true);
    if (kind != 0) {
        const tag = [1]u8{kind};
        const parts = [_][]const u8{ &tag, signing };
        signing = trie.concat(a, &parts);
    }
    var hash: [32]u8 = undefined;
    evm.store(&hash, evm.keccak(signing));
    return sender != 0 and sender == pre.recover(&hash, @intCast(v), vrs[1], vrs[2]);
}

inline fn reject(comptime x: []const u8) ?[*:0]const u8 {
    return std.fmt.comptimePrint("TransactionException.{s}", .{x});
}

/// Validate and execute one fixture transaction. Returns null when valid,
/// else the EEST exception name, exactly as guillotine-c's REJECT produces.
pub fn transaction(w: *World, tx: ?*const Value, post: ?*const Value) ?[*:0]const u8 {
    const idx = get(post, "indexes");
    const i = index(field(idx, "data"));
    const input = data(w, json.at(get(tx, "data"), i));
    const value = num(json.at(get(tx, "value"), index(field(idx, "value"))));
    const limit = num(json.at(get(tx, "gasLimit"), index(field(idx, "gas"))));
    const access = json.at(get(tx, "accessLists"), i);
    const auth = get(tx, "authorizationList");
    const blobs = get(tx, "blobVersionedHashes");
    const kind: u8 = if (auth != null) 4 else if (blobs != null) 3 else if (get(tx, "maxFeePerGas") != null) 2 else if (json.isArr(access)) 1 else 0;
    if (kind == 4 and !evm.at(w, .Prague)) return reject("TYPE_4_TX_PRE_FORK");
    if (kind == 3 and !evm.at(w, .Cancun)) return reject("TYPE_3_TX_PRE_FORK");
    if (kind == 2 and !evm.at(w, .London)) return reject("TYPE_2_TX_PRE_FORK");
    if (kind == 1 and !evm.at(w, .Berlin)) return reject("TYPE_1_TX_PRE_FORK");
    if (get(tx, "chainId") != null and field(tx, "chainId") != w.chain.get()) return reject("INVALID_CHAINID");
    w.origin.set(field(tx, "sender"));
    const origin = w.origin.get();
    if (!signedBy(w, post, kind, origin)) return reject("INVALID_SIGNATURE_VRS");
    const sender = evm.account(w, origin);
    var to = field(tx, "to");
    const to_str = json.str(get(tx, "to"));
    const create = to_str == null or to_str.?.len < 3;
    if (create) to = trie.createAddress(origin, sender.nonce);
    if (auth != null and create) return reject("TYPE_4_TX_CONTRACT_CREATION");
    if (auth != null and json.len(auth) == 0) return reject("TYPE_4_EMPTY_AUTHORIZATION_LIST");
    if (blobs != null and create) return reject("TYPE_3_TX_CONTRACT_CREATION");
    if (evm.at(w, .Osaka) and limit > 16777216) return reject("GAS_LIMIT_EXCEEDS_MAXIMUM");
    if (limit > w.limit.get()) return reject("GAS_ALLOWANCE_EXCEEDED");
    const scode = sender.code.slice();
    if (evm.at(w, .London) and scode.len != 0 and !(evm.at(w, .Prague) and delegated(scode)))
        return reject("SENDER_NOT_EOA");
    const tx_nonce = field(tx, "nonce");
    if (sender.nonce < tx_nonce) return reject("NONCE_MISMATCH_TOO_HIGH");
    if (sender.nonce > tx_nonce) return reject("NONCE_MISMATCH_TOO_LOW");
    if (sender.nonce >= std.math.maxInt(u64)) return reject("NONCE_IS_MAX");
    if (create and evm.at(w, .Shanghai) and input.len > 49152) return reject("INITCODE_SIZE_EXCEEDED");
    const max = if (kind >= 2) field(tx, "maxFeePerGas") else field(tx, "gasPrice");
    const tip = if (kind >= 2) field(tx, "maxPriorityFeePerGas") else max;
    if (tip > max) return reject("PRIORITY_GREATER_THAN_MAX_FEE_PER_GAS");
    const base = w.base.get();
    if (max < base) return reject("INSUFFICIENT_MAX_FEE_PER_GAS");
    w.price.set(base + @min(tip, max - base));
    const price = w.price.get();
    const blobmax = field(tx, "maxFeePerBlobGas");
    w.nhashes = json.len(blobs);
    const bg: U = @as(U, w.nhashes) * 131072;
    if (blobs) |list| {
        if (w.nhashes == 0) return reject("TYPE_3_TX_ZERO_BLOBS");
        const most: usize = if (evm.at(w, .Osaka)) 6 else if (evm.at(w, .Prague)) 9 else 6;
        if (w.nhashes > most) return reject("TYPE_3_TX_BLOB_COUNT_EXCEEDED");
        if (blobmax < w.blobbase.get()) return reject("INSUFFICIENT_MAX_FEE_PER_BLOB_GAS");
        const hashes = evm.allocSlice(&w.arena, evm.W, w.nhashes);
        w.hashes = hashes.ptr;
        for (list.items(), 0..) |*x, j| {
            hashes[j].set(num(x));
            if ((hashes[j].get() >> 248) != 1) return reject("TYPE_3_TX_INVALID_BLOB_VERSIONED_HASH");
        }
    }
    const intrinsic: Gas = prepare(w, to, input, access, create) + 25000 * @as(Gas, @intCast(json.len(auth)));
    var floor: Gas = 0;
    if (limit < wide(intrinsic)) return reject("INTRINSIC_GAS_TOO_LOW");
    if (evm.at(w, .Prague)) {
        floor = evm.floorGas(input);
        if (limit < wide(floor)) return reject("INTRINSIC_GAS_BELOW_FLOOR_GAS_COST");
    }
    const balance = sender.balance.get();
    if (balance < value or max > div(balance - value, limit) or
        (bg != 0 and blobmax > div(balance -% value -% max *% limit, bg)))
        return reject("INSUFFICIENT_ACCOUNT_FUNDS");
    sender.balance.set(balance -% (price *% limit +% bg *% w.blobbase.get()));
    sender.nonce += 1;
    sender.exists = true;
    if (auth != null) authorize(w, auth);
    const t = evm.account(w, to);
    if (!create and evm.at(w, .Prague) and delegated(t.code.slice()))
        evm.account(w, evm.load(t.code.slice()[3..23])).warm = true;
    const glimit: Gas = @bitCast(@as(u64, @truncate(limit)));
    var f = evm.Frame{ .self = t, .caller = origin, .value = value, .gas = glimit - intrinsic };
    if (create) f.code = input else f.input = input;
    const r = host.invoke(w, f, to, if (create) 240 else 241);
    var used: Gas = glimit - r.gas;
    used -= @min(w.refund, @divTrunc(used, @as(Gas, if (evm.at(w, .London)) 5 else 2)));
    if (used < floor) used = floor;
    sender.balance.set(sender.balance.get() +% (limit -% wide(used)) *% price);
    const miner = evm.account(w, w.coinbase.get());
    miner.balance.set(miner.balance.get() +% (price -% base) *% wide(used));
    miner.exists = true;
    miner.touched = true;
    return null;
}
