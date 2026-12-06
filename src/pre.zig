//! Precompiles 0x01..0x11 and 0x100 (P256VERIFY). A port of guillotine-c's
//! consensus-verified src/pre.c. C libraries are bound by hand below:
//! libsecp256k1, OpenSSL libcrypto, GMP, mcl (BN254), blst and c-kzg.
const std = @import("std");
const evm = @import("evm.zig");
const c = evm.c;
const U = evm.U;
const Gas = evm.Gas;
const Result = evm.Result;
const World = evm.World;

inline fn fk(f: evm.Fork) u32 {
    return @intFromEnum(f);
}

// ---- One-time init (pthread_once; glibc pthread_once_t is int) -----------
extern "c" fn pthread_once(once: *c_int, f: *const fn () callconv(.c) void) c_int;

// ---- libsecp256k1 ----------------------------------------------------------
const Secp = opaque {};
const RecSig = extern struct { data: [65]u8 };
const Pubkey = extern struct { data: [64]u8 };
extern const secp256k1_context_static: *const Secp;
extern fn secp256k1_ecdsa_recoverable_signature_parse_compact(ctx: *const Secp, sig: *RecSig, in64: [*]const u8, recid: c_int) c_int;
extern fn secp256k1_ecdsa_recover(ctx: *const Secp, pk: *Pubkey, sig: *const RecSig, msg32: [*]const u8) c_int;
extern fn secp256k1_ec_pubkey_serialize(ctx: *const Secp, out: [*]u8, outlen: *usize, pk: *const Pubkey, flags: c_uint) c_int;
const SECP256K1_EC_UNCOMPRESSED: c_uint = 2;

// ---- OpenSSL libcrypto ----------------------------------------------------
const EC_KEY = opaque {};
const EC_GROUP = opaque {};
const EC_POINT = opaque {};
const BIGNUM = opaque {};
const BN_CTX = opaque {};
const ECDSA_SIG = opaque {};
const NID_X9_62_prime256v1: c_int = 415;
extern fn SHA256(d: [*]const u8, n: usize, md: [*]u8) ?[*]u8;
extern fn RIPEMD160(d: [*]const u8, n: usize, md: [*]u8) ?[*]u8;
extern fn EC_KEY_new_by_curve_name(nid: c_int) ?*EC_KEY;
extern fn EC_KEY_get0_group(k: *const EC_KEY) *const EC_GROUP;
extern fn EC_POINT_new(g: *const EC_GROUP) ?*EC_POINT;
extern fn EC_POINT_set_affine_coordinates(g: *const EC_GROUP, p: *EC_POINT, x: *const BIGNUM, y: *const BIGNUM, ctx: ?*BN_CTX) c_int;
extern fn EC_KEY_set_public_key(k: *EC_KEY, p: *const EC_POINT) c_int;
extern fn ECDSA_SIG_new() ?*ECDSA_SIG;
extern fn ECDSA_SIG_set0(s: *ECDSA_SIG, r: ?*BIGNUM, ss: ?*BIGNUM) c_int;
extern fn ECDSA_SIG_free(s: ?*ECDSA_SIG) void;
extern fn ECDSA_do_verify(d: [*]const u8, n: c_int, s: *const ECDSA_SIG, k: *EC_KEY) c_int;
extern fn BN_bin2bn(s: [*]const u8, n: c_int, ret: ?*BIGNUM) ?*BIGNUM;
extern fn BN_free(b: ?*BIGNUM) void;

// ---- GMP (mpz_* are macros for __gmpz_*) -----------------------------------
const Mpz = extern struct { alloc: c_int, size: c_int, d: ?*anyopaque };
extern fn __gmpz_init(x: *Mpz) void;
extern fn __gmpz_clear(x: *Mpz) void;
extern fn __gmpz_import(rop: *Mpz, count: usize, order: c_int, size: usize, endian: c_int, nails: usize, op: ?*const anyopaque) void;
extern fn __gmpz_export(rop: ?*anyopaque, countp: ?*usize, order: c_int, size: usize, endian: c_int, nails: usize, op: *const Mpz) ?*anyopaque;
extern fn __gmpz_mul_2exp(rop: *Mpz, op: *const Mpz, bits: c_ulong) void;
extern fn __gmpz_powm(rop: *Mpz, base: *const Mpz, exp: *const Mpz, mod: *const Mpz) void;
extern fn __gmpz_sizeinbase(op: *const Mpz, base: c_int) usize;

// ---- mcl (bn_c384_256.h: MCL_FP_BIT 384, MCL_FR_BIT 256) ------------------
const MCLBN_FP_UNIT_SIZE = 6;
const MCLBN_FR_UNIT_SIZE = 4;
const MCLBN_COMPILED_TIME_VAR: c_int = MCLBN_FR_UNIT_SIZE * 10 + MCLBN_FP_UNIT_SIZE;
const MCL_BN_SNARK1: c_int = 4;
const BnFp = extern struct { d: [MCLBN_FP_UNIT_SIZE]u64 };
const BnFp2 = extern struct { d: [2]BnFp };
const BnFr = extern struct { d: [MCLBN_FR_UNIT_SIZE]u64 };
const BnG1 = extern struct { x: BnFp, y: BnFp, z: BnFp };
const BnG2 = extern struct { x: BnFp2, y: BnFp2, z: BnFp2 };
const BnGT = extern struct { d: [12]BnFp };
extern fn mclBn_init(curve: c_int, compiled_time_var: c_int) c_int;
extern fn mclBn_verifyOrderG2(do_verify: c_int) void;
extern fn mclBnFp_setBigEndianMod(x: *BnFp, buf: *const anyopaque, n: usize) c_int;
extern fn mclBnFp_setInt(y: *BnFp, x: i64) void;
extern fn mclBnFp_serialize(buf: *anyopaque, max: usize, x: *const BnFp) usize;
extern fn mclBnFp2_clear(x: *BnFp2) void;
extern fn mclBnFr_setBigEndianMod(x: *BnFr, buf: *const anyopaque, n: usize) c_int;
extern fn mclBnG1_clear(x: *BnG1) void;
extern fn mclBnG1_isValid(x: *const BnG1) c_int;
extern fn mclBnG1_isZero(x: *const BnG1) c_int;
extern fn mclBnG1_normalize(y: *BnG1, x: *const BnG1) void;
extern fn mclBnG1_add(z: *BnG1, x: *const BnG1, y: *const BnG1) void;
extern fn mclBnG1_mul(z: *BnG1, x: *const BnG1, y: *const BnFr) void;
extern fn mclBnG2_clear(x: *BnG2) void;
extern fn mclBnG2_isValid(x: *const BnG2) c_int;
extern fn mclBnG2_isZero(x: *const BnG2) c_int;
extern fn mclBnG2_isValidOrder(x: *const BnG2) c_int;
extern fn mclBnGT_setInt(y: *BnGT, x: i64) void;
extern fn mclBnGT_isOne(x: *const BnGT) c_int;
extern fn mclBn_millerLoopVec(z: *BnGT, x: [*]const BnG1, y: [*]const BnG2, n: usize) void;
extern fn mclBn_finalExp(y: *BnGT, x: *const BnGT) void;

// ---- blst ------------------------------------------------------------------
const Fp = extern struct { l: [6]u64 };
const Fp2 = extern struct { fp: [2]Fp };
const Fp6 = extern struct { fp2: [3]Fp2 };
const Fp12 = extern struct { fp6: [2]Fp6 };
const P1 = extern struct { x: Fp, y: Fp, z: Fp };
const P1A = extern struct { x: Fp, y: Fp };
const P2 = extern struct { x: Fp2, y: Fp2, z: Fp2 };
const P2A = extern struct { x: Fp2, y: Fp2 };
const Scalar = extern struct { b: [32]u8 };
extern fn blst_fp_from_bendian(ret: *Fp, a: *const [48]u8) void;
extern fn blst_bendian_from_fp(ret: *[48]u8, a: *const Fp) void;
extern fn blst_scalar_from_bendian(ret: *Scalar, a: *const [32]u8) void;
extern fn blst_p1_from_affine(out: *P1, in: *const P1A) void;
extern fn blst_p1_to_affine(out: *P1A, in: *const P1) void;
extern fn blst_p1_on_curve(p: *const P1) bool;
extern fn blst_p1_in_g1(p: *const P1) bool;
extern fn blst_p1_is_inf(p: *const P1) bool;
extern fn blst_p1_add_or_double(out: *P1, a: *const P1, b: *const P1) void;
extern fn blst_p1_mult(out: *P1, p: *const P1, scalar: [*]const u8, nbits: usize) void;
extern fn blst_p2_from_affine(out: *P2, in: *const P2A) void;
extern fn blst_p2_to_affine(out: *P2A, in: *const P2) void;
extern fn blst_p2_on_curve(p: *const P2) bool;
extern fn blst_p2_in_g2(p: *const P2) bool;
extern fn blst_p2_is_inf(p: *const P2) bool;
extern fn blst_p2_add_or_double(out: *P2, a: *const P2, b: *const P2) void;
extern fn blst_p2_mult(out: *P2, p: *const P2, scalar: [*]const u8, nbits: usize) void;
extern fn blst_fp12_one() *const Fp12;
extern fn blst_fp12_mul(ret: *Fp12, a: *const Fp12, b: *const Fp12) void;
extern fn blst_fp12_is_one(a: *const Fp12) bool;
extern fn blst_miller_loop(ret: *Fp12, q: *const P2A, p: *const P1A) void;
extern fn blst_final_exp(ret: *Fp12, f: *const Fp12) void;
extern fn blst_map_to_g1(out: *P1, u: *const Fp, v: ?*const Fp) void;
extern fn blst_map_to_g2(out: *P2, u: *const Fp2, v: ?*const Fp2) void;

// ---- c-kzg -----------------------------------------------------------------
// The packaged c-kzg archive omits the setup and eip4844 headers. Keep the
// settings opaque and aligned for the library's process lifetime.
var kzg_settings: [65536]u8 align(64) = @splat(0);
extern fn load_trusted_setup_file(s: *anyopaque, f: *c.FILE, precompute: u64) c_int;
extern fn verify_kzg_proof(ok: *bool, commitment: *const anyopaque, z: *const anyopaque, y: *const anyopaque, proof: *const anyopaque, s: *const anyopaque) c_int;

// ---- Addressing and ecrecover -------------------------------------------
pub fn preId(fork: u32, addr: U) u32 {
    if (addr == 256 and fork >= fk(.Osaka)) return 256;
    const top: U = if (fork >= fk(.Prague)) 17 else if (fork >= fk(.Cancun)) 10 else if (fork >= fk(.Istanbul)) 9 else if (fork >= fk(.Byzantium)) 8 else 4;
    return if (addr <= top) @intCast(addr) else 0;
}

pub fn recover(hash: *const [32]u8, parity: i32, r: U, s: U) U {
    var buf: [65]u8 = undefined;
    evm.store(buf[0..32], r);
    evm.store(buf[32..64], s);
    var sig: RecSig = undefined;
    var pk: Pubkey = undefined;
    var n: usize = 65;
    const ctx = secp256k1_context_static;
    if (parity < 0 or parity > 1 or
        secp256k1_ecdsa_recoverable_signature_parse_compact(ctx, &sig, &buf, parity) == 0 or
        secp256k1_ecdsa_recover(ctx, &pk, &sig, hash) == 0 or
        secp256k1_ec_pubkey_serialize(ctx, &buf, &n, &pk, SECP256K1_EC_UNCOMPRESSED) == 0)
        return 0;
    return evm.keccak(buf[1..65]) & evm.MASK160;
}

// P-256 has cofactor one, so a point with coordinates below the field prime
// that satisfies the curve equation is a valid public key. That skips the
// order multiplication EC_KEY_check_key performs. The key object is reused.
threadlocal var p256_key: ?*EC_KEY = null;
threadlocal var p256_point: ?*EC_POINT = null;
fn p256(p: []const u8) bool {
    if (p256_key == null) {
        p256_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
        if (p256_key == null) c.abort();
        p256_point = EC_POINT_new(EC_KEY_get0_group(p256_key.?));
        if (p256_point == null) c.abort();
    }
    const k = p256_key.?;
    const q = p256_point.?;
    const prime: U = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
    if (evm.load(p[96..128]) >= prime or evm.load(p[128..160]) >= prime) return false;
    const s = ECDSA_SIG_new();
    const x = BN_bin2bn(p.ptr + 96, 32, null);
    const y = BN_bin2bn(p.ptr + 128, 32, null);
    if (s == null or x == null or y == null or
        ECDSA_SIG_set0(s.?, BN_bin2bn(p.ptr + 32, 32, null), BN_bin2bn(p.ptr + 64, 32, null)) == 0)
        c.abort();
    const good = EC_POINT_set_affine_coordinates(EC_KEY_get0_group(k), q, x.?, y.?, null) != 0 and
        EC_KEY_set_public_key(k, q) != 0 and ECDSA_do_verify(p.ptr, 32, s.?, k) == 1;
    BN_free(x);
    BN_free(y);
    ECDSA_SIG_free(s);
    return good;
}

// ---- Gas and results -------------------------------------------------------
const BAD: Result = .{};

/// Charge `x`, as C's PAY: compare against the gas word as unsigned.
inline fn pay(gas: *Gas, x: U) bool {
    if (x > @as(U, @bitCast(@as(i256, gas.*)))) return false;
    gas.* -%= @bitCast(@as(u64, @truncate(x)));
    return true;
}

inline fn ok(w: *World, gas: Gas, b: []const u8) Result {
    return .{ .status = 1, .gas = gas, .output = evm.dupe(&w.arena, b) };
}

fn zero(p: []const u8) bool {
    for (p) |b| if (b != 0) return false;
    return true;
}

// ---- MODEXP ----------------------------------------------------------------
fn modexp(w: *World, in: []const u8, gas0: Gas, buf: *const [128]u8) Result {
    var gas = gas0;
    const b = evm.load(buf[0..32]);
    const e = evm.load(buf[32..64]);
    const m = evm.load(buf[64..96]);
    const h = w.fork;
    const osaka = h >= fk(.Osaka);
    if (osaka and (b > 1024 or e > 1024 or m > 1024)) return BAD;
    if (!osaka and b == 0 and m == 0) {
        if (!pay(&gas, if (h >= fk(.Berlin)) 200 else 0)) return BAD;
        return ok(w, gas, &.{});
    }
    if ((b | e | m) > std.math.maxInt(u32)) return BAD;
    const bs: usize = @intCast(b);
    const es: usize = @intCast(e);
    const ms: usize = @intCast(m);
    var head: U = 0;
    for (0..@min(es, 32)) |i| {
        const j = 96 + bs + i;
        head = head << 8 | @as(U, if (j < in.len) in[j] else 0);
    }
    var it: U = (if (e > 32) (e - 32) * @as(U, if (osaka) 16 else 8) else 0) +
        (if (head != 0) 255 - @as(U, @clz(head)) else 0);
    if (it == 0) it = 1;
    const n = @max(b, m);
    const z = (n + 7) >> 3;
    var fee: U = undefined;
    if (osaka) {
        fee = (if (n <= 32) 16 else 2 * z * z) * it;
        if (fee < 500) fee = 500;
    } else if (h >= fk(.Berlin)) {
        fee = z * z * it / 3;
        if (fee < 200) fee = 200;
    } else {
        const cx: U = if (n <= 64) n * n else if (n <= 1024) (n * n >> 2) + 96 * n - 3072 else (n * n >> 4) + 480 * n - 199680;
        fee = cx * it / 20;
    }
    if (!pay(&gas, fee)) return BAD;
    if (ms == 0) return ok(w, gas, &.{});
    const out = evm.alloc(&w.arena, ms)[0..ms];
    @memset(out, 0);
    if (96 + bs + es < in.len) {
        var t: [3]Mpz = undefined;
        var pos: usize = 96;
        const lens = [3]usize{ bs, es, ms };
        for (0..3) |i| {
            const len = lens[i];
            const have = @min(len, in.len - pos);
            __gmpz_init(&t[i]);
            __gmpz_import(&t[i], have, 1, 1, 1, 0, in.ptr + pos);
            __gmpz_mul_2exp(&t[i], &t[i], @intCast(8 * (len - have)));
            pos += len;
        }
        if (t[2].size != 0) {
            __gmpz_powm(&t[0], &t[0], &t[1], &t[2]);
            const bytes = (__gmpz_sizeinbase(&t[0], 2) + 7) / 8;
            _ = __gmpz_export(out.ptr + ms - bytes, null, 1, 1, 1, 0, &t[0]);
        }
        for (0..3) |i| __gmpz_clear(&t[i]);
    }
    return .{ .status = 1, .gas = gas, .output = out };
}

// ---- BLAKE2F ---------------------------------------------------------------
const blake_iv = [8]u64{
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
};
const sigma = [10][16]u8{
    .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    .{ 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    .{ 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    .{ 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    .{ 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    .{ 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    .{ 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    .{ 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    .{ 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    .{ 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
};
fn le64(p: []const u8, i: usize) u64 {
    return std.mem.readInt(u64, p[i..][0..8], .little);
}
fn blake(out: *[64]u8, p: []const u8, rounds: u32) void {
    var h: [8]u64 = undefined;
    var v: [16]u64 = undefined;
    var m: [16]u64 = undefined;
    for (0..8) |i| h[i] = le64(p, 4 + 8 * i);
    for (0..16) |i| m[i] = le64(p, 68 + 8 * i);
    const t0 = le64(p, 196);
    const t1 = le64(p, 204);
    v[0..8].* = h;
    v[8..16].* = blake_iv;
    v[12] ^= t0;
    v[13] ^= t1;
    if (p[212] != 0) v[14] = ~v[14];
    const rotr = std.math.rotr;
    var i: u32 = 0;
    while (i < rounds) : (i += 1) {
        const s = &sigma[i % 10];
        inline for (0..8) |j| {
            const a = j % 4;
            const hi: usize = if (j >= 4) 1 else 0;
            const b = 4 + (a + hi) % 4;
            const cc = 8 + (a + 2 * hi) % 4;
            const d = 12 + (a + 3 * hi) % 4;
            v[a] +%= v[b] +% m[s[j * 2]];
            v[d] = rotr(u64, v[d] ^ v[a], 32);
            v[cc] +%= v[d];
            v[b] = rotr(u64, v[b] ^ v[cc], 24);
            v[a] +%= v[b] +% m[s[j * 2 + 1]];
            v[d] = rotr(u64, v[d] ^ v[a], 16);
            v[cc] +%= v[d];
            v[b] = rotr(u64, v[b] ^ v[cc], 63);
        }
    }
    for (0..8) |k| {
        h[k] ^= v[k] ^ v[k + 8];
        std.mem.writeInt(u64, out[8 * k ..][0..8], h[k], .little);
    }
}

// ---- BN254 (mcl) -----------------------------------------------------------
var bn_once: c_int = 0;
fn initBn() callconv(.c) void {
    if (mclBn_init(MCL_BN_SNARK1, MCLBN_COMPILED_TIME_VAR) != 0) c.abort();
    // g2() checks the subgroup once, explicitly.
    mclBn_verifyOrderG2(0);
}
fn bnFp(x: *BnFp, p: []const u8) bool {
    return evm.load(p[0..32]) < 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47 and
        mclBnFp_setBigEndianMod(x, p.ptr, 32) == 0;
}
fn g1(q: *BnG1, p: []const u8) bool {
    if (zero(p[0..64])) {
        mclBnG1_clear(q);
        return true;
    }
    mclBnFp_setInt(&q.z, 1);
    return bnFp(&q.x, p[0..32]) and bnFp(&q.y, p[32..64]) and mclBnG1_isValid(q) != 0;
}
fn g2(q: *BnG2, p: []const u8) bool {
    if (zero(p[0..128])) {
        mclBnG2_clear(q);
        return true;
    }
    mclBnFp2_clear(&q.z);
    mclBnFp_setInt(&q.z.d[0], 1);
    return bnFp(&q.x.d[1], p[0..32]) and bnFp(&q.x.d[0], p[32..64]) and
        bnFp(&q.y.d[1], p[64..96]) and bnFp(&q.y.d[0], p[96..128]) and
        mclBnG2_isValid(q) != 0 and mclBnG2_isValidOrder(q) != 0;
}
fn bn(w: *World, id: u32, in: []const u8, gas0: Gas, buf: *const [128]u8) Result {
    var gas = gas0;
    _ = pthread_once(&bn_once, initBn);
    const cheap = w.fork >= fk(.Istanbul);
    var out: [64]u8 = @splat(0);
    var a: BnG1 = undefined;
    var b: BnG1 = undefined;
    if (id == 8) {
        if (in.len % 192 != 0) return BAD;
        if (!pay(&gas, @as(U, if (cheap) 45000 else 100000) + @as(U, if (cheap) 34000 else 80000) * (in.len / 192))) return BAD;
        // One shared Miller loop over every pair with two finite points.
        var pairs: usize = 0;
        const ps = evm.allocSlice(&w.arena, BnG1, in.len / 192 + 1);
        const qs = evm.allocSlice(&w.arena, BnG2, in.len / 192 + 1);
        var i: usize = 0;
        while (i < in.len) : (i += 192) {
            if (!g1(&ps[pairs], in[i .. i + 64]) or !g2(&qs[pairs], in[i + 64 .. i + 192])) return BAD;
            if (mclBnG1_isZero(&ps[pairs]) == 0 and mclBnG2_isZero(&qs[pairs]) == 0) pairs += 1;
        }
        var acc: BnGT = undefined;
        mclBnGT_setInt(&acc, 1);
        if (pairs != 0) {
            mclBn_millerLoopVec(&acc, ps.ptr, qs.ptr, pairs);
            mclBn_finalExp(&acc, &acc);
        }
        out[31] = @intFromBool(mclBnGT_isOne(&acc) != 0);
        return ok(w, gas, out[0..32]);
    }
    if (!pay(&gas, if (id == 6) @as(U, if (cheap) 150 else 500) else @as(U, if (cheap) 6000 else 40000))) return BAD;
    if (!g1(&a, buf[0..64])) return BAD;
    if (id == 6) {
        if (!g1(&b, buf[64..128])) return BAD;
        mclBnG1_add(&a, &a, &b);
    } else {
        var scalar: BnFr = undefined;
        if (mclBnFr_setBigEndianMod(&scalar, buf[64..96].ptr, 32) != 0) return BAD;
        mclBnG1_mul(&a, &a, &scalar);
    }
    if (mclBnG1_isZero(&a) == 0) {
        mclBnG1_normalize(&a, &a);
        var le: [64]u8 = undefined;
        if (mclBnFp_serialize(&le, 32, &a.x) != 32 or mclBnFp_serialize(le[32..].ptr, 32, &a.y) != 32) c.abort();
        for (0..64) |i| out[i] = le[i ^ 31];
    }
    return ok(w, gas, &out);
}

// ---- KZG point evaluation --------------------------------------------------
var kzg_once: c_int = 0;
fn initKzg() callconv(.c) void {
    const f = c.fopen("/opt/evm-deps/trusted_setup.txt", "r") orelse c.abort();
    if (load_trusted_setup_file(&kzg_settings, f, 0) != 0 or c.fclose(f) != 0) c.abort();
}

// ---- BLS12-381 (blst) ------------------------------------------------------
fn field(x: *Fp, p: []const u8) bool {
    var b: [48]u8 = undefined;
    blst_fp_from_bendian(x, p[16..64]);
    blst_bendian_from_fp(&b, x);
    return zero(p[0..16]) and std.mem.eql(u8, &b, p[16..64]);
}
fn point1(q: *P1, p: []const u8, sub: bool) bool {
    var t: P1A = undefined;
    if (!field(&t.x, p[0..64]) or !field(&t.y, p[64..128])) return false;
    blst_p1_from_affine(q, &t);
    return blst_p1_on_curve(q) and (!sub or blst_p1_in_g1(q));
}
fn field2(x: *Fp2, p: []const u8) bool {
    return field(&x.fp[0], p[0..64]) and field(&x.fp[1], p[64..128]);
}
fn point2(q: *P2, p: []const u8, sub: bool) bool {
    var t: P2A = undefined;
    if (!field2(&t.x, p[0..128]) or !field2(&t.y, p[128..256])) return false;
    blst_p2_from_affine(q, &t);
    return blst_p2_on_curve(q) and (!sub or blst_p2_in_g2(q));
}
const G1_DISCOUNT_TABLE = [128]u16{
    1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682,
    677,  673, 669, 665, 661, 658, 654, 651, 648, 645, 642, 640, 637, 635, 632,
    630,  627, 625, 623, 621, 619, 617, 615, 613, 611, 609, 608, 606, 604, 603,
    601,  599, 598, 596, 595, 593, 592, 591, 589, 588, 586, 585, 584, 582, 581,
    580,  579, 577, 576, 575, 574, 573, 572, 570, 569, 568, 567, 566, 565, 564,
    563,  562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 551, 550, 549,
    548,  547, 547, 546, 545, 544, 543, 542, 541, 540, 540, 539, 538, 537, 536,
    536,  535, 534, 533, 532, 532, 531, 530, 529, 528, 528, 527, 526, 525, 525,
    524,  523, 522, 522, 521, 520, 520, 519,
};
const G2_DISCOUNT_TABLE = [128]u16{
    1000, 1000, 923, 884, 855, 832, 812, 796, 782, 770, 759, 749, 740, 732, 724,
    717,  711,  704, 699, 693, 688, 683, 679, 674, 670, 666, 663, 659, 655, 652,
    649,  646,  643, 640, 637, 634, 632, 629, 627, 624, 622, 620, 618, 615, 613,
    611,  609,  607, 606, 604, 602, 600, 598, 597, 595, 593, 592, 590, 589, 587,
    586,  584,  583, 582, 580, 579, 578, 576, 575, 574, 573, 571, 570, 569, 568,
    567,  566,  565, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552,
    552,  551,  550, 549, 548, 547, 546, 545, 545, 544, 543, 542, 541, 541, 540,
    539,  538,  537, 537, 536, 535, 535, 534, 533, 532, 532, 531, 530, 530, 529,
    528,  528,  527, 526, 526, 525, 524, 524,
};
fn bls(w: *World, id: u32, p: []const u8, gas0: Gas) Result {
    var gas = gas0;
    var out: [256]u8 = @splat(0);
    const n = p.len;
    var a = std.mem.zeroes(P1);
    var b: P1 = undefined;
    var cc = std.mem.zeroes(P2);
    var d: P2 = undefined;
    if (n == 0) return BAD;
    if (id == 11) {
        if (!pay(&gas, 375)) return BAD;
        if (n != 256 or !point1(&a, p[0..128], false) or !point1(&b, p[128..256], false)) return BAD;
        blst_p1_add_or_double(&a, &a, &b);
    }
    if (id == 13) {
        if (!pay(&gas, 600)) return BAD;
        if (n != 512 or !point2(&cc, p[0..256], false) or !point2(&d, p[256..512], false)) return BAD;
        blst_p2_add_or_double(&cc, &cc, &d);
    }
    if (id == 12 or id == 14) {
        const step: usize = if (id == 12) 160 else 288;
        const k = n / step;
        if (n % step != 0) return BAD;
        const table = if (id == 12) &G1_DISCOUNT_TABLE else &G2_DISCOUNT_TABLE;
        const per: usize = if (id == 12) 12000 else 22500;
        if (!pay(&gas, @as(U, k) * per * table[@min(k, 128) - 1] / 1000)) return BAD;
        var i: usize = 0;
        while (i < n) : (i += step) {
            var s: Scalar = undefined;
            blst_scalar_from_bendian(&s, p[i + step - 32 ..][0..32]);
            if (id == 12) {
                if (!point1(&b, p[i .. i + 128], true)) return BAD;
                blst_p1_mult(&b, &b, &s.b, 256);
                blst_p1_add_or_double(&a, &a, &b);
            } else {
                if (!point2(&d, p[i .. i + 256], true)) return BAD;
                blst_p2_mult(&d, &d, &s.b, 256);
                blst_p2_add_or_double(&cc, &cc, &d);
            }
        }
    }
    if (id == 15) {
        if (n % 384 != 0) return BAD;
        if (!pay(&gas, 37700 + 32600 * @as(U, n / 384))) return BAD;
        var acc = blst_fp12_one().*;
        var t: Fp12 = undefined;
        var i: usize = 0;
        while (i < n) : (i += 384) {
            if (!point1(&b, p[i .. i + 128], true) or !point2(&d, p[i + 128 .. i + 384], true)) return BAD;
            if (blst_p1_is_inf(&b) or blst_p2_is_inf(&d)) continue;
            var x: P1A = undefined;
            var y: P2A = undefined;
            blst_p1_to_affine(&x, &b);
            blst_p2_to_affine(&y, &d);
            blst_miller_loop(&t, &y, &x);
            blst_fp12_mul(&acc, &acc, &t);
        }
        blst_final_exp(&acc, &acc);
        out[31] = @intFromBool(blst_fp12_is_one(&acc));
        return ok(w, gas, out[0..32]);
    }
    if (id == 16) {
        if (!pay(&gas, 5500)) return BAD;
        var x: Fp = undefined;
        if (n != 64 or !field(&x, p[0..64])) return BAD;
        blst_map_to_g1(&a, &x, null);
    }
    if (id == 17) {
        if (!pay(&gas, 23800)) return BAD;
        var x: Fp2 = undefined;
        if (n != 128 or !field2(&x, p[0..128])) return BAD;
        blst_map_to_g2(&cc, &x, null);
    }
    if (id == 11 or id == 12 or id == 16) {
        var x: P1A = undefined;
        blst_p1_to_affine(&x, &a);
        blst_bendian_from_fp(out[16..64], &x.x);
        blst_bendian_from_fp(out[80..128], &x.y);
        return ok(w, gas, out[0..128]);
    }
    var y: P2A = undefined;
    blst_p2_to_affine(&y, &cc);
    for (0..2) |i| {
        blst_bendian_from_fp(out[16 + 64 * i ..][0..48], &y.x.fp[i]);
        blst_bendian_from_fp(out[144 + 64 * i ..][0..48], &y.y.fp[i]);
    }
    return ok(w, gas, &out);
}

// ---- Dispatch --------------------------------------------------------------
/// Run precompile `id` (from preId). status 1 ok, 0 failure; output lives in
/// w.arena.
pub fn precompile(w: *World, id: u32, in: []const u8, gas0: Gas) Result {
    var gas = gas0;
    var buf: [128]u8 = @splat(0);
    var out: [64]u8 = @splat(0);
    const p = in;
    const n = in.len;
    const z = (n + 31) / 32;
    if (n != 0) @memcpy(buf[0..@min(n, 128)], p[0..@min(n, 128)]);
    switch (id) {
        1 => {
            if (!pay(&gas, 3000)) return BAD;
            const v = evm.load(buf[32..64]);
            if (v != 27 and v != 28) return ok(w, gas, &.{});
            const addr = recover(buf[0..32], @intCast(v - 27), evm.load(buf[64..96]), evm.load(buf[96..128]));
            evm.store(out[0..32], addr);
            return ok(w, gas, out[0..if (addr != 0) 32 else 0]);
        },
        2 => {
            if (!pay(&gas, 60 + 12 * @as(U, z))) return BAD;
            _ = SHA256(p.ptr, n, &out);
            return ok(w, gas, out[0..32]);
        },
        3 => {
            if (!pay(&gas, 600 + 120 * @as(U, z))) return BAD;
            _ = RIPEMD160(p.ptr, n, out[12..].ptr);
            return ok(w, gas, out[0..32]);
        },
        4 => {
            if (!pay(&gas, 15 + 3 * @as(U, z))) return BAD;
            return ok(w, gas, p);
        },
        5 => return modexp(w, in, gas, &buf),
        6...8 => return bn(w, id, in, gas, &buf),
        9 => {
            if (n != 213 or p[212] > 1) return BAD;
            const rounds: u32 = @intCast(evm.load(p[0..4]));
            if (!pay(&gas, rounds)) return BAD;
            blake(&out, p, rounds);
            return ok(w, gas, &out);
        },
        10 => {
            if (!pay(&gas, 50000)) return BAD;
            if (n != 192) return BAD;
            _ = SHA256(p.ptr + 96, 48, &out);
            out[0] = 1;
            if (!std.mem.eql(u8, out[0..32], p[0..32])) return BAD;
            _ = pthread_once(&kzg_once, initKzg);
            var good = false;
            if (verify_kzg_proof(&good, p.ptr + 96, p.ptr + 32, p.ptr + 64, p.ptr + 144, &kzg_settings) != 0 or !good) return BAD;
            evm.store(out[0..32], 4096);
            evm.store(out[32..64], 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001);
            return ok(w, gas, &out);
        },
        11...17 => return bls(w, id, in, gas),
        256 => {
            if (!pay(&gas, 6900)) return BAD;
            out[31] = 1;
            return ok(w, gas, out[0..if (n == 160 and p256(p)) 32 else 0]);
        },
        else => c.abort(),
    }
}
