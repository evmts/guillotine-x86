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
// OpenSSL 3's one-shot SHA256() fetches an EVP provider on every call. The
// low-level SHA256_Init/Update/Final API (deprecated, present in every 3.x)
// skips the fetch and still uses SHA-NI. SHA256_CTX is 112 bytes.
const Sha256Ctx = extern struct { b: [112]u8 align(16) };
extern fn SHA256_Init(ctx: *Sha256Ctx) c_int;
extern fn SHA256_Update(ctx: *Sha256Ctx, d: [*]const u8, n: usize) c_int;
extern fn SHA256_Final(md: [*]u8, ctx: *Sha256Ctx) c_int;
pub fn sha256(d: []const u8, md: *[32]u8) void {
    var ctx: Sha256Ctx = undefined;
    _ = SHA256_Init(&ctx);
    _ = SHA256_Update(&ctx, d.ptr, d.len);
    _ = SHA256_Final(md, &ctx);
}
extern fn RIPEMD160(d: [*]const u8, n: usize, md: [*]u8) ?[*]u8;
extern fn EC_KEY_new_by_curve_name(nid: c_int) ?*EC_KEY;
extern fn EC_KEY_get0_group(k: *const EC_KEY) *const EC_GROUP;
extern fn EC_POINT_new(g: *const EC_GROUP) ?*EC_POINT;
extern fn EC_POINT_set_affine_coordinates(g: *const EC_GROUP, p: *EC_POINT, x: *const BIGNUM, y: *const BIGNUM, ctx: ?*BN_CTX) c_int;
extern fn EC_KEY_set_public_key(k: *EC_KEY, p: *const EC_POINT) c_int;
extern fn ECDSA_SIG_new() ?*ECDSA_SIG;
extern fn ECDSA_SIG_get0(s: *const ECDSA_SIG, r: *?*const BIGNUM, ss: *?*const BIGNUM) void;
extern fn BN_new() ?*BIGNUM;
extern fn ERR_clear_error() void;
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
extern fn mclBnFp_neg(y: *BnFp, x: *const BnFp) void;
extern fn mclBnFp2_mul(z: *BnFp2, x: *const BnFp2, y: *const BnFp2) void;
extern fn mclBnFp2_sqr(y: *BnFp2, x: *const BnFp2) void;
extern fn mclBnFp2_inv(y: *BnFp2, x: *const BnFp2) void;
extern fn mclBnFp2_squareRoot(y: *BnFp2, x: *const BnFp2) c_int;
extern fn mclBnG2_dbl(y: *BnG2, x: *const BnG2) void;
extern fn mclBnG2_add(z: *BnG2, x: *const BnG2, y: *const BnG2) void;
extern fn mclBnG2_isEqual(x: *const BnG2, y: *const BnG2) c_int;
extern fn mclBnG2_mul(z: *BnG2, x: *const BnG2, y: *const BnFr) void;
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
extern fn blst_p1_is_inf(p: *const P1) bool;
extern fn blst_p1_add_or_double(out: *P1, a: *const P1, b: *const P1) void;
extern fn blst_p1_affine_on_curve(p: *const P1A) bool;
extern fn blst_p1_affine_in_g1(p: *const P1A) bool;
extern fn blst_p1s_mult_pippenger_scratch_sizeof(n: usize) usize;
extern fn blst_p1s_mult_pippenger(out: *P1, pts: [*]const *const P1A, n: usize, scalars: [*]const [*]const u8, nbits: usize, scratch: [*]u64) void;
extern fn blst_p1_mult(out: *P1, p: *const P1, scalar: [*]const u8, nbits: usize) void;
extern fn blst_p2_from_affine(out: *P2, in: *const P2A) void;
extern fn blst_p2_to_affine(out: *P2A, in: *const P2) void;
extern fn blst_p2_on_curve(p: *const P2) bool;
extern fn blst_p2_is_inf(p: *const P2) bool;
extern fn blst_p2_add_or_double(out: *P2, a: *const P2, b: *const P2) void;
extern fn blst_p2_affine_on_curve(p: *const P2A) bool;
extern fn blst_p2_affine_in_g2(p: *const P2A) bool;
extern fn blst_p2s_mult_pippenger_scratch_sizeof(n: usize) usize;
extern fn blst_p2s_mult_pippenger(out: *P2, pts: [*]const *const P2A, n: usize, scalars: [*]const [*]const u8, nbits: usize, scratch: [*]u64) void;
extern fn blst_p2_mult(out: *P2, p: *const P2, scalar: [*]const u8, nbits: usize) void;
extern fn blst_fp12_mul(ret: *Fp12, a: *const Fp12, b: *const Fp12) void;
extern fn blst_fp12_is_one(a: *const Fp12) bool;
extern fn blst_miller_loop_n(ret: *Fp12, qs: [*]const *const P2A, ps: [*]const *const P1A, n: usize) void;
extern fn blst_final_exp(ret: *Fp12, f: *const Fp12) void;
extern fn blst_map_to_g1(out: *P1, u: *const Fp, v: ?*const Fp) void;
extern fn blst_map_to_g2(out: *P2, u: *const Fp2, v: ?*const Fp2) void;

const Lines = [68]Fp6;
extern fn blst_p1_uncompress(out: *P1A, in: *const [48]u8) c_int;
extern fn blst_p2_uncompress(out: *P2A, in: *const [96]u8) c_int;
extern fn blst_p1_affine_generator() *const P1A;
extern fn blst_p2_affine_generator() *const P2A;
extern fn blst_p1_affine_is_inf(p: *const P1A) bool;
extern fn blst_p1_cneg(p: *P1, cbit: bool) void;
extern fn blst_p2_cneg(p: *P2, cbit: bool) void;
extern fn blst_p1_double(out: *P1, a: *const P1) void;
extern fn blst_p1_add_or_double_affine(out: *P1, a: *const P1, b: *const P1A) void;
extern fn blst_scalar_fr_check(a: *const Scalar) bool;
extern fn blst_precompute_lines(lines: *Lines, q: *const P2A) void;
extern fn blst_fp_add(ret: *Fp, a: *const Fp, b: *const Fp) void;
extern fn blst_fp_mul(ret: *Fp, a: *const Fp, b: *const Fp) void;
extern fn blst_fp_cneg(ret: *Fp, a: *const Fp, flag: bool) void;
extern fn blst_fp12_sqr(ret: *Fp12, a: *const Fp12) void;
extern fn blst_fp12_mul_by_xy00z0(ret: *Fp12, a: *const Fp12, b: *const Fp6) void;
extern fn blst_fp12_conjugate(a: *Fp12) void;
extern fn blst_p1s_mult_wbits_precompute_sizeof(wbits: usize, n: usize) usize;
extern fn blst_p1s_mult_wbits_precompute(table: [*]P1A, wbits: usize, pts: [*]const *const P1A, n: usize) void;
extern fn blst_p1s_mult_wbits_scratch_sizeof(n: usize) usize;
extern fn blst_p1s_mult_wbits(out: *P1, table: [*]const P1A, wbits: usize, n: usize, scalars: [*]const [*]const u8, nbits: usize, scratch: [*]u64) void;

// ---- c-kzg (test oracle only) ---------------------------------------------
// The packaged c-kzg archive omits the setup and eip4844 headers. Keep the
// settings opaque and aligned for the library's process lifetime.
var kzg_settings: [65536]u8 align(64) = @splat(0);
extern fn load_trusted_setup_file(s: *anyopaque, f: *c.FILE, precompute: u64) c_int;
extern fn verify_kzg_proof(ok: *bool, commitment: *const anyopaque, z: *const anyopaque, y: *const anyopaque, proof: *const anyopaque, s: *const anyopaque) c_int;
var ckzg_once: c_int = 0;
fn initCkzg() callconv(.c) void {
    const f = c.fopen("/opt/evm-deps/trusted_setup.txt", "r") orelse c.abort();
    if (load_trusted_setup_file(&kzg_settings, f, 0) != 0 or c.fclose(f) != 0) c.abort();
}
/// c-kzg's loaded settings, for tests that build proofs with c-kzg.
pub fn ckzgSettings() *const anyopaque {
    _ = pthread_once(&ckzg_once, initCkzg);
    return &kzg_settings;
}
/// c-kzg's verify_kzg_proof on a 192-byte point-evaluation input: the
/// oracle kzgVerify is tested against.
pub fn kzgVerifyRef(p: *const [192]u8) bool {
    var good = false;
    return verify_kzg_proof(&good, p[96..].ptr, p[32..].ptr, p[64..].ptr, p[144..].ptr, ckzgSettings()) == 0 and good;
}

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
// order multiplication EC_KEY_check_key performs. The key, point, signature
// and coordinate bignums are allocated once per thread and reused. r and s
// outside [1, n) and the all-zero point are rejected before OpenSSL, which
// would reject them too; a failed verify clears OpenSSL's error queue.
threadlocal var p256_key: ?*EC_KEY = null;
threadlocal var p256_point: ?*EC_POINT = null;
threadlocal var p256_sig: ?*ECDSA_SIG = null;
threadlocal var p256_x: ?*BIGNUM = null;
threadlocal var p256_y: ?*BIGNUM = null;
fn p256(p: []const u8) bool {
    if (p256_key == null) {
        p256_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1) orelse c.abort();
        p256_point = EC_POINT_new(EC_KEY_get0_group(p256_key.?)) orelse c.abort();
        p256_sig = ECDSA_SIG_new() orelse c.abort();
        if (ECDSA_SIG_set0(p256_sig.?, BN_new() orelse c.abort(), BN_new() orelse c.abort()) == 0) c.abort();
        p256_x = BN_new() orelse c.abort();
        p256_y = BN_new() orelse c.abort();
    }
    const prime: U = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
    const order: U = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    const r = evm.load(p[32..64]);
    const s = evm.load(p[64..96]);
    const qx = evm.load(p[96..128]);
    const qy = evm.load(p[128..160]);
    if (r == 0 or r >= order or s == 0 or s >= order) return false;
    if (qx >= prime or qy >= prime or (qx == 0 and qy == 0)) return false;
    const k = p256_key.?;
    var sr: ?*const BIGNUM = null;
    var ss: ?*const BIGNUM = null;
    ECDSA_SIG_get0(p256_sig.?, &sr, &ss);
    // The signature owns r and s; overwrite them in place.
    if (BN_bin2bn(p.ptr + 32, 32, @constCast(sr)) == null or BN_bin2bn(p.ptr + 64, 32, @constCast(ss)) == null or
        BN_bin2bn(p.ptr + 96, 32, p256_x) == null or BN_bin2bn(p.ptr + 128, 32, p256_y) == null)
        c.abort();
    const good = EC_POINT_set_affine_coordinates(EC_KEY_get0_group(k), p256_point.?, p256_x.?, p256_y.?, null) != 0 and
        EC_KEY_set_public_key(k, p256_point.?) != 0 and ECDSA_do_verify(p.ptr, 32, p256_sig.?, k) == 1;
    if (!good) ERR_clear_error();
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
    return .{ .status = 1, .gas = gas, .output = if (b.len == 0) &.{} else evm.dupe(&w.arena, b) };
}

fn zero(p: []const u8) bool {
    for (p) |b| if (b != 0) return false;
    return true;
}

// ---- MODEXP ----------------------------------------------------------------
/// The 32-byte big-endian length word at off, zero past the input,
/// saturated to maxInt(u64).
inline fn lenWord(in: []const u8, off: usize) u64 {
    var wd: [32]u8 = undefined;
    var p: *const [32]u8 = undefined;
    if (in.len >= off + 32) {
        p = in[off..][0..32];
    } else {
        wd = @splat(0);
        if (in.len > off) @memcpy(wd[0 .. in.len - off], in[off..]);
        p = &wd;
    }
    const rd = std.mem.readInt;
    if (rd(u64, p[0..8], .big) | rd(u64, p[8..16], .big) | rd(u64, p[16..24], .big) != 0) return std.math.maxInt(u64);
    return rd(u64, p[24..32], .big);
}

fn modexp(w: *World, in: []const u8, gas0: Gas) Result {
    var gas = gas0;
    const b = lenWord(in, 0);
    const e = lenWord(in, 32);
    const m = lenWord(in, 64);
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
    // Bit length of the first min(es, 32) exponent bytes (zero past the input).
    const hl = @min(es, 32);
    var top: u128 = 0;
    var i: usize = 0;
    while (i < hl and 96 + bs + i < in.len) : (i += 1) {
        const v = in[96 + bs + i];
        if (v != 0) {
            top = (hl - 1 - i) * 8 + (8 - @as(u128, @clz(v)));
            break;
        }
    }
    // Lengths are below 2^32 here, so every product fits 128 bits:
    // it < 2^37, z*z < 2^58 and the pre-Berlin complexity < 2^65.
    const E: u128 = es;
    var it: u128 = (if (E > 32) (E - 32) * @as(u128, if (osaka) 16 else 8) else 0) +
        (if (top != 0) top - 1 else 0);
    if (it == 0) it = 1;
    const n: u128 = @max(bs, ms);
    const z = (n + 7) >> 3;
    var fee: u128 = undefined;
    if (osaka) {
        fee = (if (n <= 32) 16 else 2 * z * z) * it;
        if (fee < 500) fee = 500;
    } else if (h >= fk(.Berlin)) {
        fee = z * z * it / 3;
        if (fee < 200) fee = 200;
    } else {
        const cx: u128 = if (n <= 64) n * n else if (n <= 1024) (n * n >> 2) + 96 * n - 3072 else (n * n >> 4) + 480 * n - 199680;
        fee = cx * it / 20;
    }
    if (!pay(&gas, fee)) return BAD;
    if (ms == 0) return ok(w, gas, &.{});
    const out = evm.alloc(&w.arena, ms)[0..ms];
    @memset(out, 0);
    // A modulus with no byte present is zero: the output stays zero. If any
    // modulus byte is present, base and exponent are wholly present.
    const at = 96 + bs + es;
    if (at < in.len) {
        const have = @min(ms, in.len - at);
        modexpCompute(out, in[96 .. 96 + bs], in[96 + bs .. at], in[at .. at + have], ms - have, false);
    }
    return .{ .status = 1, .gas = gas, .output = out };
}

fn stripZeros(s: []const u8) []const u8 {
    var i: usize = 0;
    while (i < s.len and s[i] == 0) i += 1;
    return s[i..];
}

/// out (zeroed, len = mod.len + pad) = base^exp mod (mod * 256^pad). The
/// operands are big-endian. Trivial cases return before any arithmetic; a
/// modulus of at most 64 bits runs natively; the rest goes to GMP on
/// per-thread mpz values. gmp_only skips the native path (tests).
pub fn modexpCompute(out: []u8, base: []const u8, exp: []const u8, mod: []const u8, pad: usize, gmp_only: bool) void {
    const m = stripZeros(mod);
    if (m.len == 0) return; // x mod 0 = 0
    if (pad == 0 and m.len == 1 and m[0] == 1) return; // x mod 1 = 0
    const e = stripZeros(exp);
    if (e.len == 0) { // x^0 = 1, including 0^0, and the modulus exceeds 1
        out[out.len - 1] = 1;
        return;
    }
    const b = stripZeros(base);
    if (b.len == 0) return; // 0^e = 0 for e > 0
    if (!gmp_only and m.len + pad <= 8) {
        const r = powmod64(b, e, beU64(m) << @intCast(8 * pad));
        var be: [8]u8 = undefined;
        std.mem.writeInt(u64, &be, r, .big);
        const k = @min(out.len, 8);
        @memcpy(out[out.len - k ..], be[8 - k ..]);
        return;
    }
    if (!mpz_ready) {
        for (&mpz) |*z| __gmpz_init(z);
        mpz_ready = true;
    }
    const t = &mpz;
    __gmpz_import(&t[0], b.len, 1, 1, 1, 0, b.ptr);
    __gmpz_import(&t[1], e.len, 1, 1, 1, 0, e.ptr);
    __gmpz_import(&t[2], m.len, 1, 1, 1, 0, m.ptr);
    if (pad != 0) __gmpz_mul_2exp(&t[2], &t[2], @intCast(8 * pad));
    __gmpz_powm(&t[3], &t[0], &t[1], &t[2]);
    if (t[3].size != 0) {
        const bytes = (__gmpz_sizeinbase(&t[3], 2) + 7) / 8;
        _ = __gmpz_export(out.ptr + out.len - bytes, null, 1, 1, 1, 0, &t[3]);
    }
}
threadlocal var mpz: [4]Mpz = undefined;
threadlocal var mpz_ready = false;

fn beU64(s: []const u8) u64 {
    var v: u64 = 0;
    for (s) |x| v = v << 8 | x;
    return v;
}
/// (hi * 2^64 + lo) mod m, for hi < m.
inline fn divRem(hi: u64, lo: u64, m: u64) u64 {
    var q: u64 = undefined;
    var r: u64 = undefined;
    asm ("divq %[m]"
        : [q] "={rax}" (q),
          [r] "={rdx}" (r),
        : [lo] "{rax}" (lo),
          [hi] "{rdx}" (hi),
          [m] "r" (m),
        : .{ .cc = true });
    return r;
}
inline fn mulMod(a: u64, b: u64, m: u64) u64 {
    const p = @as(u128, a) * b;
    return divRem(@truncate(p >> 64), @truncate(p), m);
}
/// b^e mod m for big-endian b and e (e nonzero) and m > 1.
fn powmod64(b: []const u8, e: []const u8, m: u64) u64 {
    // Reduce the base 8 bytes at a time from the most significant end.
    const head = b.len % 8;
    var x: u64 = beU64(b[0..head]) % m;
    var i = head;
    while (i < b.len) : (i += 8) x = divRem(x, std.mem.readInt(u64, b[i..][0..8], .big), m);
    // Left-to-right binary exponentiation from the top set bit.
    var acc: u64 = x;
    var bit: u3 = @intCast(7 - @clz(e[0]));
    var j: usize = 0;
    while (true) {
        if (bit == 0) {
            j += 1;
            if (j == e.len) break;
            bit = 7;
        } else bit -= 1;
        acc = mulMod(acc, acc, m);
        if ((e[j] >> bit) & 1 != 0) acc = mulMod(acc, x, m);
    }
    return acc;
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
extern fn gx_blake2b_rounds(v: *[16]u64, rows: *const [160]u64, rounds: u32) callconv(.c) void;
/// Which kernel blake() runs: 0 = AVX2 assembly, 1 = scalar, 2 = not yet
/// chosen. Tests set it to run both.
pub var blake_kernel: u32 = 2;

/// The AVX2 kernel is latency bound. Zen 5 (AMD family 0x1A) has two-cycle
/// SIMD integer latency and six scalar ALUs, so the scalar rounds win there
/// (8.5 vs 14.5 ns per round); on Zen 3 and Zen 4 the AVX2 kernel wins
/// (10.2 vs 13.9 ns). Measured with guillotine-x86-pre-tests --bench.
fn blakeKernel() u32 {
    var k = @atomicLoad(u32, &blake_kernel, .monotonic);
    if (k == 2) {
        const v0 = cpuid(0);
        const v1 = cpuid(1);
        const base = (v1[0] >> 8) & 0xf;
        const family = base + if (base == 0xf) (v1[0] >> 20) & 0xff else 0;
        const amd = v0[1] == 0x68747541 and v0[3] == 0x69746e65 and v0[2] == 0x444d4163; // AuthenticAMD
        k = @intFromBool(amd and family >= 0x1a);
        @atomicStore(u32, &blake_kernel, k, .monotonic);
    }
    return k;
}
fn cpuid(leaf: u32) [4]u32 {
    var a: u32 = undefined;
    var b: u32 = undefined;
    var cx: u32 = undefined;
    var d: u32 = undefined;
    asm volatile ("cpuid"
        : [a] "={eax}" (a),
          [b] "={ebx}" (b),
          [cx] "={ecx}" (cx),
          [d] "={edx}" (d),
        : [leaf] "{eax}" (leaf),
          [sub] "{ecx}" (@as(u32, 0)),
    );
    return .{ a, b, cx, d };
}

/// BLAKE2b F over the 213-byte EIP-152 input. The rounds run in the AVX2
/// kernel of src/asm/pre.inc, which reads sigma resolved into message rows,
/// or in blakeScalar.
pub fn blake(out: *[64]u8, p: []const u8, rounds: u32) void {
    var v: [16]u64 align(32) = undefined;
    var m: [16]u64 = undefined;
    for (0..8) |i| v[i] = le64(p, 4 + 8 * i);
    for (0..16) |i| m[i] = le64(p, 68 + 8 * i);
    v[8..16].* = blake_iv;
    v[12] ^= le64(p, 196);
    v[13] ^= le64(p, 204);
    if (p[212] != 0) v[14] = ~v[14];
    if (blakeKernel() == 1) {
        blakeScalar(&v, &m, rounds);
        for (0..8) |k| std.mem.writeInt(u64, out[8 * k ..][0..8], le64(p, 4 + 8 * k) ^ v[k] ^ v[k + 8], .little);
        return;
    }
    var rows: [160]u64 align(32) = undefined;
    for (0..@min(rounds, 10)) |r| {
        const s = &sigma[r];
        for (0..4) |k| {
            rows[16 * r + k] = m[s[2 * k]];
            rows[16 * r + 4 + k] = m[s[2 * k + 1]];
            // Diagonal lane k runs diagonal G number (k + 3) % 4.
            const g = (k + 3) % 4;
            rows[16 * r + 8 + k] = m[s[8 + 2 * g]];
            rows[16 * r + 12 + k] = m[s[9 + 2 * g]];
        }
    }
    gx_blake2b_rounds(&v, &rows, rounds);
    for (0..8) |k| std.mem.writeInt(u64, out[8 * k ..][0..8], le64(p, 4 + 8 * k) ^ v[k] ^ v[k + 8], .little);
}

inline fn bg(a: *u64, b: *u64, cc: *u64, d: *u64, x: u64, y: u64) void {
    const rotr = std.math.rotr;
    a.* +%= b.* +% x;
    d.* = rotr(u64, d.* ^ a.*, 32);
    cc.* +%= d.*;
    b.* = rotr(u64, b.* ^ cc.*, 24);
    a.* +%= b.* +% y;
    d.* = rotr(u64, d.* ^ a.*, 16);
    cc.* +%= d.*;
    b.* = rotr(u64, b.* ^ cc.*, 63);
}
/// Scalar rounds, sigma resolved at compile time over a 10-round body. The
/// empty asm pins each word to a general register once per round, which
/// keeps LLVM from vectorizing the four independent G functions.
fn blakeScalar(vv: *[16]u64, m: *const [16]u64, rounds: u32) void {
    var v = vv.*;
    var r = rounds;
    outer: while (true) {
        inline for (0..10) |ri| {
            if (r == 0) break :outer;
            r -= 1;
            const s = comptime sigma[ri];
            bg(&v[0], &v[4], &v[8], &v[12], m[s[0]], m[s[1]]);
            bg(&v[1], &v[5], &v[9], &v[13], m[s[2]], m[s[3]]);
            bg(&v[2], &v[6], &v[10], &v[14], m[s[4]], m[s[5]]);
            bg(&v[3], &v[7], &v[11], &v[15], m[s[6]], m[s[7]]);
            bg(&v[0], &v[5], &v[10], &v[15], m[s[8]], m[s[9]]);
            bg(&v[1], &v[6], &v[11], &v[12], m[s[10]], m[s[11]]);
            bg(&v[2], &v[7], &v[8], &v[13], m[s[12]], m[s[13]]);
            bg(&v[3], &v[4], &v[9], &v[14], m[s[14]], m[s[15]]);
            inline for (0..16) |k| {
                v[k] = asm volatile (""
                    : [ret] "=r" (-> u64),
                    : [x] "0" (v[k]),
                );
            }
        }
    }
    vv.* = v;
}

/// Portable scalar BLAKE2b F, the oracle for the assembly kernel in tests.
pub fn blakeRef(out: *[64]u8, p: []const u8, rounds: u32) void {
    var h: [8]u64 = undefined;
    var v: [16]u64 = undefined;
    var m: [16]u64 = undefined;
    for (0..8) |i| h[i] = le64(p, 4 + 8 * i);
    for (0..16) |i| m[i] = le64(p, 68 + 8 * i);
    v[0..8].* = h;
    v[8..16].* = blake_iv;
    v[12] ^= le64(p, 196);
    v[13] ^= le64(p, 204);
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
    initPsi();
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
        mclBnG2_isValid(q) != 0 and g2InGroup(q);
}

// BN254 G2 subgroup check. mcl has a fast order check only for BLS12; for
// BN it multiplies by r (254 doublings). This uses the endomorphism test of
// El Housni, Guillevic and Piellard (ePrint 2022/348, sec. 3 and 5.1), the
// one gnark-crypto uses: for Q on the twist, Q is in G2 iff
// [x+1]Q + psi([x]Q) + psi^2([x]Q) == psi^3([2x]Q), x the BN seed. That is
// 63 doublings. psi(X, Y, Z) = (conj(X) gx, conj(Y) gy, conj(Z)), with
// gx = xi^((p-1)/3) and gy = xi^((p-1)/2), xi = 9 + i; conj commutes with
// the division by Z, so the map holds for any projective representation.
const BN_SEED: u64 = 4965661367192848881;
var psi_gx: BnFp2 = undefined;
var psi_gy: BnFp2 = undefined;
fn fp2Pow(out: *BnFp2, base: *const BnFp2, e: U) void {
    var acc = base.*;
    var bit: u9 = 255 - @as(u9, @clz(e));
    while (bit > 0) {
        bit -= 1;
        mclBnFp2_sqr(&acc, &acc);
        if ((e >> @intCast(bit)) & 1 != 0) mclBnFp2_mul(&acc, &acc, base);
    }
    out.* = acc;
}
fn initPsi() void {
    const p: U = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47;
    var xi: BnFp2 = undefined;
    mclBnFp_setInt(&xi.d[0], 9);
    mclBnFp_setInt(&xi.d[1], 1);
    fp2Pow(&psi_gx, &xi, (p - 1) / 3);
    fp2Pow(&psi_gy, &xi, (p - 1) / 2);
}
fn conj(y: *BnFp2, x: *const BnFp2) void {
    y.d[0] = x.d[0];
    mclBnFp_neg(&y.d[1], &x.d[1]);
}
fn psi(out: *BnG2, q: *const BnG2) void {
    var t: BnFp2 = undefined;
    conj(&t, &q.x);
    mclBnFp2_mul(&out.x, &t, &psi_gx);
    conj(&t, &q.y);
    mclBnFp2_mul(&out.y, &t, &psi_gy);
    conj(&out.z, &q.z);
}
/// Q (on the twist) is in the order-r subgroup.
pub fn g2InGroup(q: *const BnG2) bool {
    var a = q.*; // [x]Q, from the top bit of x
    var bit: u6 = 63 - @as(u6, @clz(BN_SEED));
    while (bit > 0) {
        bit -= 1;
        mclBnG2_dbl(&a, &a);
        if ((BN_SEED >> bit) & 1 != 0) mclBnG2_add(&a, &a, q);
    }
    var l: BnG2 = undefined;
    var t: BnG2 = undefined;
    mclBnG2_add(&l, &a, q); // [x+1]Q
    psi(&t, &a);
    mclBnG2_add(&l, &l, &t); // + psi([x]Q)
    psi(&t, &t);
    mclBnG2_add(&l, &l, &t); // + psi^2([x]Q)
    var r: BnG2 = undefined;
    mclBnG2_dbl(&r, &a);
    psi(&r, &r);
    psi(&r, &r);
    psi(&r, &r); // psi^3([2x]Q)
    return mclBnG2_isEqual(&l, &r) != 0;
}

/// Tests: on random points of the twist (almost none in G2), count
/// disagreements of g2InGroup with mcl's mclBnG2_isValidOrder ([r]Q == 0).
/// Returns {points checked, disagreements, points off the subgroup}.
pub fn g2InGroupCrossCheck(rng: *u64, n: usize) [3]u32 {
    _ = pthread_once(&bn_once, initBn);
    // The twist is y^2 = x^3 + b' with b' = 3 / xi.
    var b: BnFp2 = undefined;
    mclBnFp_setInt(&b.d[0], 9);
    mclBnFp_setInt(&b.d[1], 1);
    mclBnFp2_inv(&b, &b);
    var three: BnFp2 = undefined;
    mclBnFp_setInt(&three.d[0], 3);
    mclBnFp_setInt(&three.d[1], 0);
    mclBnFp2_mul(&b, &b, &three);
    var made: u32 = 0;
    var bad: u32 = 0;
    var off: u32 = 0;
    for (0..4 * n) |_| {
        if (made == n) break;
        var q: BnG2 = undefined;
        for (0..2) |k| {
            var buf: [32]u8 = undefined;
            for (&buf) |*x| {
                rng.* ^= rng.* << 13;
                rng.* ^= rng.* >> 7;
                rng.* ^= rng.* << 17;
                x.* = @truncate(rng.*);
            }
            _ = mclBnFp_setBigEndianMod(&q.x.d[k], &buf, 32);
        }
        var rhs: BnFp2 = undefined;
        mclBnFp2_sqr(&rhs, &q.x);
        mclBnFp2_mul(&rhs, &rhs, &q.x);
        mclBnFp_add(&rhs.d[0], &rhs.d[0], &b.d[0]);
        mclBnFp_add(&rhs.d[1], &rhs.d[1], &b.d[1]);
        if (mclBnFp2_squareRoot(&q.y, &rhs) != 0) continue;
        mclBnFp2_clear(&q.z);
        mclBnFp_setInt(&q.z.d[0], 1);
        if (mclBnG2_isValid(&q) == 0) continue;
        made += 1;
        const want = mclBnG2_isValidOrder(&q) != 0;
        if (!want) off += 1;
        if (g2InGroup(&q) != want) bad += 1;
    }
    return .{ made, bad, off };
}
extern fn mclBnFp_add(z: *BnFp, x: *const BnFp, y: *const BnFp) void;
/// Tests: [k]Q for a 32-byte big-endian k, through mcl.
pub fn g2InGroupOfMultiple(g2bytes: []const u8, k: *const [32]u8) [2]bool {
    _ = pthread_once(&bn_once, initBn);
    var q: BnG2 = undefined;
    if (!g2(&q, g2bytes)) return .{ false, false };
    var s: BnFr = undefined;
    _ = mclBnFr_setBigEndianMod(&s, k, 32);
    mclBnG2_mul(&q, &q, &s);
    return .{ g2InGroup(&q), mclBnG2_isValidOrder(&q) != 0 };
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
// c-kzg's verify_kzg_proof checks e(C - [y]G1, G2) == e(pi, [tau]G2 - [z]G2).
// By bilinearity that is e(C - [y]G1 + [z]pi, -G2) * e(pi, [tau]G2) == 1,
// which trades the G2 multiplication for a G1 one and pairs only with two
// fixed G2 points, whose Miller-loop lines are precomputed. [y]G1 uses a
// fixed-base table: G1 * 2^(32i) for i < 8, six-bit windows. Nothing needs
// the 4096-point trusted setup, so it is never loaded.

/// [tau]G2 of the Ethereum KZG ceremony: G2 point 1 of trusted_setup.txt.
pub const KZG_TAU_G2 = [96]u8{
    0xb5, 0xbf, 0xd7, 0xdd, 0x8c, 0xde, 0xb1, 0x28, 0x84, 0x3b, 0xc2, 0x87, 0x23, 0x0a, 0xf3, 0x89,
    0x26, 0x18, 0x70, 0x75, 0xcb, 0xfb, 0xef, 0xa8, 0x10, 0x09, 0xa2, 0xce, 0x61, 0x5a, 0xc5, 0x3d,
    0x29, 0x14, 0xe5, 0x87, 0x0c, 0xb4, 0x52, 0xd2, 0xaf, 0xaa, 0xab, 0x24, 0xf3, 0x49, 0x9f, 0x72,
    0x18, 0x5c, 0xbf, 0xee, 0x53, 0x49, 0x27, 0x14, 0x73, 0x44, 0x29, 0xb7, 0xb3, 0x86, 0x08, 0xe2,
    0x39, 0x26, 0xc9, 0x11, 0xcc, 0xec, 0xea, 0xc9, 0xa3, 0x68, 0x51, 0x47, 0x7b, 0xa4, 0xc6, 0x0b,
    0x08, 0x70, 0x41, 0xde, 0x62, 0x10, 0x00, 0xed, 0xc9, 0x8e, 0xda, 0xda, 0x20, 0xc1, 0xde, 0xf2,
};
const KZG_CHUNKS = 8;
const KZG_WBITS = 6;
var kzg_lines: [2]Lines = undefined; // -G2, [tau]G2
var kzg_table: [KZG_CHUNKS << (KZG_WBITS - 1)]P1A = undefined;
var kzg_once: c_int = 0;
fn initKzg() callconv(.c) void {
    var tau: P2A = undefined;
    if (blst_p2_uncompress(&tau, &KZG_TAU_G2) != 0) c.abort();
    var g: P2 = undefined;
    blst_p2_from_affine(&g, blst_p2_affine_generator());
    blst_p2_cneg(&g, true);
    var neg: P2A = undefined;
    blst_p2_to_affine(&neg, &g);
    blst_precompute_lines(&kzg_lines[0], &neg);
    blst_precompute_lines(&kzg_lines[1], &tau);
    if (blst_p1s_mult_wbits_precompute_sizeof(KZG_WBITS, KZG_CHUNKS) != @sizeOf(@TypeOf(kzg_table)) or
        blst_p1s_mult_wbits_scratch_sizeof(KZG_CHUNKS) > @sizeOf(KzgScratch))
        c.abort();
    var pts: [KZG_CHUNKS]P1A = undefined;
    var ptrs: [KZG_CHUNKS]*const P1A = undefined;
    var p: P1 = undefined;
    blst_p1_from_affine(&p, blst_p1_affine_generator());
    for (0..KZG_CHUNKS) |i| {
        blst_p1_to_affine(&pts[i], &p);
        ptrs[i] = &pts[i];
        for (0..256 / KZG_CHUNKS) |_| blst_p1_double(&p, &p);
    }
    blst_p1s_mult_wbits_precompute(&kzg_table, KZG_WBITS, &ptrs, KZG_CHUNKS);
}
const KzgScratch = [2 * KZG_CHUNKS * @sizeOf(P1) / 8]u64;

/// A compressed G1 point as c-kzg validates it: it decompresses onto the
/// curve, and is infinity or in the subgroup.
fn kzgG1(out: *P1A, b: *const [48]u8) bool {
    return blst_p1_uncompress(out, b) == 0 and (blst_p1_affine_is_inf(out) or blst_p1_affine_in_g1(out));
}
/// A canonical (< r) big-endian field element.
fn kzgFr(s: *Scalar, b: *const [32]u8) bool {
    blst_scalar_from_bendian(s, b);
    return blst_scalar_fr_check(s);
}

/// verify_kzg_proof over the 192-byte input (hash, z, y, commitment, proof),
/// without the versioned-hash check.
pub fn kzgVerify(p: *const [192]u8) bool {
    _ = pthread_once(&kzg_once, initKzg);
    var cm: P1A = undefined;
    var pf: P1A = undefined;
    var z: Scalar = undefined;
    var y: Scalar = undefined;
    if (!kzgG1(&cm, p[96..144]) or !kzgFr(&z, p[32..64]) or !kzgFr(&y, p[64..96]) or !kzgG1(&pf, p[144..192])) return false;
    // acc = C - [y]G1 + [z]pi
    var acc: P1 = undefined;
    var chunks: [KZG_CHUNKS][*]const u8 = undefined;
    for (0..KZG_CHUNKS) |i| chunks[i] = y.b[4 * i ..].ptr; // little-endian 32-bit chunks
    var scratch: KzgScratch = undefined;
    blst_p1s_mult_wbits(&acc, &kzg_table, KZG_WBITS, KZG_CHUNKS, &chunks, 256 / KZG_CHUNKS, &scratch);
    blst_p1_cneg(&acc, true);
    if (!blst_p1_affine_is_inf(&cm)) blst_p1_add_or_double_affine(&acc, &acc, &cm);
    const pf_inf = blst_p1_affine_is_inf(&pf);
    if (!pf_inf) {
        var q: P1 = undefined;
        blst_p1_from_affine(&q, &pf);
        blst_p1_mult(&q, &q, &z.b, 255);
        blst_p1_add_or_double(&acc, &acc, &q);
    }
    // A pair with infinity contributes one.
    var terms: [2]Term = undefined;
    var n: usize = 0;
    if (!blst_p1_is_inf(&acc)) {
        var lhs: P1A = undefined;
        blst_p1_to_affine(&lhs, &acc);
        terms[n] = Term.of(&lhs, &kzg_lines[0]);
        n += 1;
    }
    if (!pf_inf) {
        terms[n] = Term.of(&pf, &kzg_lines[1]);
        n += 1;
    }
    if (n == 0) return true;
    var f = millerLines(terms[0..n]);
    blst_final_exp(&f, &f);
    return blst_fp12_is_one(&f);
}

/// One pairing term for millerLines: P as (-2 P.x, 2 P.y) and Q's lines.
const Term = struct {
    x: Fp,
    y: Fp,
    lines: *const Lines,
    fn of(p: *const P1A, lines: *const Lines) Term {
        var t: Term = .{ .x = undefined, .y = undefined, .lines = lines };
        blst_fp_add(&t.x, &p.x, &p.x);
        blst_fp_cneg(&t.x, &t.x, true);
        blst_fp_add(&t.y, &p.y, &p.y);
        return t;
    }
    // blst's post_line_by_Px2: scale line i by the point.
    fn line(t: *const Term, i: usize) Fp6 {
        const l = &t.lines[i];
        var o: Fp6 = undefined;
        o.fp2[0] = l.fp2[0];
        blst_fp_mul(&o.fp2[1].fp[0], &l.fp2[1].fp[0], &t.x);
        blst_fp_mul(&o.fp2[1].fp[1], &l.fp2[1].fp[1], &t.x);
        blst_fp_mul(&o.fp2[2].fp[0], &l.fp2[2].fp[0], &t.y);
        blst_fp_mul(&o.fp2[2].fp[1], &l.fp2[2].fp[1], &t.y);
        return o;
    }
};

/// The product of the Miller loops of every term, sharing the squarings:
/// blst's miller_loop_lines run over several precomputed-line sets at
/// once. Lines 1, 4, 8, 18 and 51 are addition steps; every other line
/// after the first follows a squaring. The result is conjugated because
/// the BLS12-381 parameter is negative.
fn millerLines(terms: []const Term) Fp12 {
    var f = std.mem.zeroes(Fp12);
    const l0 = terms[0].line(0);
    f.fp6[0].fp2[0] = l0.fp2[0];
    f.fp6[0].fp2[1] = l0.fp2[1];
    f.fp6[1].fp2[1] = l0.fp2[2];
    for (terms[1..]) |*t| {
        const l = t.line(0);
        blst_fp12_mul_by_xy00z0(&f, &f, &l);
    }
    for (1..68) |i| {
        if (i != 1 and i != 4 and i != 8 and i != 18 and i != 51) blst_fp12_sqr(&f, &f);
        for (terms) |*t| {
            const l = t.line(i);
            blst_fp12_mul_by_xy00z0(&f, &f, &l);
        }
    }
    blst_fp12_conjugate(&f);
    return f;
}

// ---- BLS12-381 (blst) ------------------------------------------------------
fn field(x: *Fp, p: []const u8) bool {
    var b: [48]u8 = undefined;
    blst_fp_from_bendian(x, p[16..64]);
    blst_bendian_from_fp(&b, x);
    return zero(p[0..16]) and std.mem.eql(u8, &b, p[16..64]);
}
/// A point on the curve (no subgroup check), for G1ADD and G2ADD.
fn point1(q: *P1, p: []const u8) bool {
    var t: P1A = undefined;
    if (!field(&t.x, p[0..64]) or !field(&t.y, p[64..128])) return false;
    blst_p1_from_affine(q, &t);
    return blst_p1_on_curve(q);
}
fn field2(x: *Fp2, p: []const u8) bool {
    return field(&x.fp[0], p[0..64]) and field(&x.fp[1], p[64..128]);
}
fn point2(q: *P2, p: []const u8) bool {
    var t: P2A = undefined;
    if (!field2(&t.x, p[0..128]) or !field2(&t.y, p[128..256])) return false;
    blst_p2_from_affine(q, &t);
    return blst_p2_on_curve(q);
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
/// Tests set this to cross-check Pippenger against one multiplication per pair.
pub var msm_naive = false;

const Msm1 = struct {
    const len = 128;
    const A = P1A;
    const P = P1;
    fn read(a: *A, p: []const u8) bool {
        return field(&a.x, p[0..64]) and field(&a.y, p[64..128]);
    }
    const valid = blst_p1_affine_on_curve;
    const inGroup = blst_p1_affine_in_g1;
    const fromAffine = blst_p1_from_affine;
    const mult = blst_p1_mult;
    const add = blst_p1_add_or_double;
    const scratchSize = blst_p1s_mult_pippenger_scratch_sizeof;
    const pippenger = blst_p1s_mult_pippenger;
};
const Msm2 = struct {
    const len = 256;
    const A = P2A;
    const P = P2;
    fn read(a: *A, p: []const u8) bool {
        return field2(&a.x, p[0..128]) and field2(&a.y, p[128..256]);
    }
    const valid = blst_p2_affine_on_curve;
    const inGroup = blst_p2_affine_in_g2;
    const fromAffine = blst_p2_from_affine;
    const mult = blst_p2_mult;
    const add = blst_p2_add_or_double;
    const scratchSize = blst_p2s_mult_pippenger_scratch_sizeof;
    const pippenger = blst_p2s_mult_pippenger;
};

/// Reads an EIP-2537 point and checks canonical coordinates, the curve and
/// the subgroup. null: invalid; true: the point at infinity (all zeros).
fn readPoint(comptime G: type, a: *G.A, p: []const u8) ?bool {
    if (!G.read(a, p)) return null;
    if (zero(p)) return true;
    if (!G.valid(a) or !G.inGroup(a)) return null;
    return false;
}

/// EIP-2537 MSM into acc (infinity on entry). Every point is checked for
/// canonical coordinates, the curve and the subgroup, whatever its scalar.
/// Pairs with an infinity point or a zero scalar add nothing and are
/// dropped; two or more remaining pairs go through blst's Pippenger.
fn msm(comptime G: type, w: *World, p: []const u8, acc: *G.P, naive: bool) bool {
    const step = G.len + 32;
    const k = p.len / step;
    const pts = evm.allocSlice(&w.arena, G.A, k);
    const scs = evm.allocSlice(&w.arena, [32]u8, k);
    var kept: usize = 0;
    var i: usize = 0;
    while (i < p.len) : (i += step) {
        const inf = readPoint(G, &pts[kept], p[i .. i + G.len]) orelse return false;
        const sc = p[i + G.len .. i + step];
        if (inf or zero(sc)) continue;
        for (0..32) |j| scs[kept][j] = sc[31 - j]; // blst scalars are little-endian
        kept += 1;
    }
    if (kept == 0) return true;
    if (kept == 1 or naive) {
        for (0..kept) |j| {
            var q: G.P = undefined;
            G.fromAffine(&q, &pts[j]);
            G.mult(&q, &q, &scs[j], 256);
            if (j == 0) acc.* = q else G.add(acc, acc, &q);
        }
        return true;
    }
    const pp = evm.allocSlice(&w.arena, *const G.A, kept);
    const sp = evm.allocSlice(&w.arena, [*]const u8, kept);
    for (0..kept) |j| {
        pp[j] = &pts[j];
        sp[j] = &scs[j];
    }
    const words = G.scratchSize(kept) / 8 + 1;
    const scratch = evm.allocSlice(&w.arena, u64, words);
    G.pippenger(acc, pp.ptr, kept, sp.ptr, 256, scratch.ptr);
    return true;
}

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
        if (n != 256 or !point1(&a, p[0..128]) or !point1(&b, p[128..256])) return BAD;
        blst_p1_add_or_double(&a, &a, &b);
    }
    if (id == 13) {
        if (!pay(&gas, 600)) return BAD;
        if (n != 512 or !point2(&cc, p[0..256]) or !point2(&d, p[256..512])) return BAD;
        blst_p2_add_or_double(&cc, &cc, &d);
    }
    if (id == 12 or id == 14) {
        const step: usize = if (id == 12) 160 else 288;
        const k = n / step;
        if (n % step != 0) return BAD;
        const table = if (id == 12) &G1_DISCOUNT_TABLE else &G2_DISCOUNT_TABLE;
        const per: usize = if (id == 12) 12000 else 22500;
        if (!pay(&gas, @as(U, k) * per * table[@min(k, 128) - 1] / 1000)) return BAD;
        const good = if (id == 12) msm(Msm1, w, p, &a, msm_naive) else msm(Msm2, w, p, &cc, msm_naive);
        if (!good) return BAD;
    }
    if (id == 15) {
        if (n % 384 != 0) return BAD;
        if (!pay(&gas, 37700 + 32600 * @as(U, n / 384))) return BAD;
        // Pairs with an infinity point contribute one. The rest go through
        // blst's multi-pair Miller loop, which shares the squarings, eight
        // pairs at a time.
        var ps: [8]P1A = undefined;
        var qs: [8]P2A = undefined;
        var pp: [8]*const P1A = undefined;
        var qp: [8]*const P2A = undefined;
        for (0..8) |j| {
            pp[j] = &ps[j];
            qp[j] = &qs[j];
        }
        var acc: Fp12 = undefined;
        var started = false;
        var held: usize = 0;
        var i: usize = 0;
        while (i < n) : (i += 384) {
            const inf1 = readPoint(Msm1, &ps[held], p[i .. i + 128]) orelse return BAD;
            const inf2 = readPoint(Msm2, &qs[held], p[i + 128 .. i + 384]) orelse return BAD;
            if (!inf1 and !inf2) held += 1;
            if (held == 8 or (held != 0 and i + 384 == n)) {
                var t: Fp12 = undefined;
                blst_miller_loop_n(&t, &qp, &pp, held);
                if (started) blst_fp12_mul(&acc, &acc, &t) else acc = t;
                started = true;
                held = 0;
            }
        }
        if (started) blst_final_exp(&acc, &acc);
        out[31] = @intFromBool(!started or blst_fp12_is_one(&acc));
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
    var out: [64]u8 = undefined;
    const p = in;
    const n = in.len;
    const z = (n + 31) / 32;
    switch (id) {
        1 => {
            if (!pay(&gas, 3000)) return BAD;
            const buf = padded(in);
            const v = evm.load(buf[32..64]);
            if (v != 27 and v != 28) return ok(w, gas, &.{});
            const addr = recover(buf[0..32], @intCast(v - 27), evm.load(buf[64..96]), evm.load(buf[96..128]));
            if (addr == 0) return ok(w, gas, &.{});
            evm.store(out[0..32], addr);
            return ok(w, gas, out[0..32]);
        },
        2 => {
            if (!pay(&gas, 60 + 12 * @as(U, z))) return BAD;
            sha256(p, out[0..32]);
            return ok(w, gas, out[0..32]);
        },
        3 => {
            if (!pay(&gas, 600 + 120 * @as(U, z))) return BAD;
            @memset(out[0..12], 0);
            _ = RIPEMD160(p.ptr, n, out[12..].ptr);
            return ok(w, gas, out[0..32]);
        },
        4 => {
            if (!pay(&gas, 15 + 3 * @as(U, z))) return BAD;
            return ok(w, gas, p);
        },
        5 => return modexp(w, in, gas),
        6...8 => {
            const buf = padded(in);
            return bn(w, id, in, gas, &buf);
        },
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
            sha256(p[96..144], out[0..32]);
            out[0] = 1;
            if (!std.mem.eql(u8, out[0..32], p[0..32])) return BAD;
            if (!kzgVerify(p[0..192])) return BAD;
            evm.store(out[0..32], 4096);
            evm.store(out[32..64], 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001);
            return ok(w, gas, &out);
        },
        11...17 => return bls(w, id, in, gas),
        256 => {
            if (!pay(&gas, 6900)) return BAD;
            @memset(out[0..31], 0);
            out[31] = 1;
            return ok(w, gas, out[0..if (n == 160 and p256(p)) 32 else 0]);
        },
        else => c.abort(),
    }
}

/// The first 128 input bytes, zero-padded.
inline fn padded(in: []const u8) [128]u8 {
    var buf: [128]u8 = @splat(0);
    const k = @min(in.len, 128);
    @memcpy(buf[0..k], in[0..k]);
    return buf;
}
