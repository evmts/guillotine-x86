//! Known-answer tests for src/pre.zig. Prints "pre tests passed".
const std = @import("std");
const evm = @import("evm.zig");
const pre = @import("pre.zig");

// The assembly object references the host callbacks.
comptime {
    _ = @import("host.zig");
}
const c = evm.c;
const U = evm.U;


var failures: c_int = 0;

fn check(cond: bool, name: [*:0]const u8) void {
    if (!cond) {
        _ = c.fprintf(c.stderr, "FAIL: %s\n", name);
        failures += 1;
    }
}

fn hx(w: *evm.World, s: []const u8) []u8 {
    return evm.decode(&w.arena, s);
}

fn eqHex(w: *evm.World, got: []const u8, s: []const u8) bool {
    return std.mem.eql(u8, got, hx(w, s));
}

fn word(v: U) [32]u8 {
    var b: [32]u8 = undefined;
    evm.store(&b, v);
    return b;
}

fn cat(w: *evm.World, parts: []const []const u8) []u8 {
    var n: usize = 0;
    for (parts) |p| n += p.len;
    const out = evm.alloc(&w.arena, n)[0..n];
    var i: usize = 0;
    for (parts) |p| {
        @memcpy(out[i .. i + p.len], p);
        i += p.len;
    }
    return out;
}

extern fn blob_to_kzg_commitment(out: *[48]u8, blob: *const [131072]u8, s: *const anyopaque) c_int;
extern fn compute_kzg_proof(proof: *[48]u8, y: *[32]u8, blob: *const [131072]u8, z: *const [32]u8, s: *const anyopaque) c_int;

fn xs(s: *u64) u64 {
    s.* ^= s.* << 13;
    s.* ^= s.* >> 7;
    s.* ^= s.* << 17;
    return s.*;
}

fn run(w: *evm.World, id: u32, in: []const u8, gas: evm.Gas) evm.Result {
    return pre.precompile(w, id, in, gas);
}

// ---- Shared vectors ----------------------------------------------------------
const bn_g1 = "0000000000000000000000000000000000000000000000000000000000000001" ++
    "0000000000000000000000000000000000000000000000000000000000000002";
const bn_neg_g1 = "0000000000000000000000000000000000000000000000000000000000000001" ++
    "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45";
const bn_g2 = "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2" ++
    "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed" ++
    "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b" ++
    "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa";
const bn_2g = "030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3" ++
    "15ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4";
const one32 = "0000000000000000000000000000000000000000000000000000000000000001";
const zero32 = "0000000000000000000000000000000000000000000000000000000000000000";

fn kzgInput(w: *evm.World) []u8 {
    var commitment: [48]u8 = @splat(0);
    commitment[0] = 0xc0;
    var vh: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&commitment, &vh, .{});
    vh[0] = 1;
    const z: [32]u8 = @splat(0);
    return cat(w, &.{ &vh, &z, &z, &commitment, &commitment });
}

// Concurrent first use of the pthread_once-guarded BN254 and KZG setups.
fn worker(_: ?*anyopaque) callconv(.c) ?*anyopaque {
    var w = evm.World.init(.Osaka);
    const pairing = hx(&w, bn_g1 ++ bn_g2 ++ bn_neg_g1 ++ bn_g2);
    var ok = true;
    for (0..4) |_| {
        const r = run(&w, 8, pairing, 1000000);
        ok = ok and r.status == 1 and r.output.len == 32 and r.output[31] == 1;
        const k = run(&w, 10, kzgInput(&w), 100000);
        ok = ok and k.status == 1 and k.output.len == 64;
    }
    evm.clear(&w.arena);
    return if (ok) @ptrFromInt(1) else null;
}

fn timeIt(w: *evm.World, name: [*:0]const u8, id: u32, in: []const u8, iters: u32) void {
    var best: u64 = std.math.maxInt(u64);
    for (0..5) |_| {
        const t0 = c.now();
        for (0..iters) |_| {
            const r = run(w, id, in, 100000000);
            std.mem.doNotOptimizeAway(r.status);
        }
        best = @min(best, (c.now() - t0) / iters);
        evm.clear(&w.arena);
    }
    _ = c.fprintf(c.stderr, "%-28s %10llu ns/call\n", name, @as(c_ulonglong, best));
}

/// In-process precompile timings: guillotine-x86-pre-tests --bench
fn bench() void {
    // Inputs live in `w`; the timed calls run in `wr`, whose arena is cleared.
    var w = evm.World.init(.Osaka);
    var wr = evm.World.init(.Osaka);
    const ec = hx(&w, "38d18acb67d25c8bb9942764b62f18e17054f66a817bd4295423adf9ed98873e" ++
        "000000000000000000000000000000000000000000000000000000000000001b" ++
        "38d18acb67d25c8bb9942764b62f18e17054f66a817bd4295423adf9ed98873e" ++
        "789d1dd423d25f0772d2748d60f7e4b81bb14d086eba8e8e8efb6dcff8a4ae02");
    const pair4 = evm.dupe(&w.arena, hx(&w, bn_g1 ++ bn_g2 ++ bn_neg_g1 ++ bn_g2 ++ bn_g1 ++ bn_g2 ++ bn_neg_g1 ++ bn_g2));
    const inf4 = evm.dupe(&w.arena, pair4);
    for (0..4) |i| @memset(inf4[i * 192 ..][0..64], 0);
    const mul = evm.dupe(&w.arena, hx(&w, bn_g1 ++ "ad71665a54ce5106f2e9f4347ac432c1d7fa6e7571f192fd60fddbbdaffe16c8"));
    const add = evm.dupe(&w.arena, hx(&w, bn_g1 ++ bn_2g));
    const oog = evm.dupe(&w.arena, hx(&w, "0000000000000000000000000000000000000000000000000000000000000100" ++
        "0000000000000000000000000000000000000000000000000000000000000020" ++
        "0000000000000000000000000000000000000000000000000000000000000100"));
    const tiny = evm.dupe(&w.arena, hx(&w, one32 ++ one32 ++ one32 ++ "110d61"));
    var bl: [213]u8 = @splat(7);
    std.mem.writeInt(u32, bl[0..4], 1000, .big);
    bl[212] = 1;
    const sha: [64]u8 = @splat(3);
    // A valid KZG proof from c-kzg.
    const blob = evm.alloc(&w.arena, 131072)[0..131072];
    for (blob, 0..) |*b, j| b.* = if (j % 32 == 0) 0 else @truncate(j *% 7);
    var kin: [192]u8 = @splat(0);
    var z: [32]u8 = @splat(5);
    _ = blob_to_kzg_commitment(kin[96..144], blob, pre.ckzgSettings());
    _ = compute_kzg_proof(kin[144..192], kin[64..96], blob, &z, pre.ckzgSettings());
    kin[32..64].* = z;
    std.crypto.hash.sha2.Sha256.hash(kin[96..144], kin[0..32], .{});
    kin[0] = 1;
    _ = c.fprintf(c.stderr, "kzg own %d ref %d\n", @as(c_int, @intFromBool(pre.kzgVerify(&kin))), @as(c_int, @intFromBool(pre.kzgVerifyRef(&kin))));
    timeIt(&wr, "ecrecover", 1, ec, 2000);
    timeIt(&wr, "sha256 64B", 2, &sha, 100000);
    timeIt(&wr, "modexp oog 256b", 5, oog, 100000);
    timeIt(&wr, "modexp tiny", 5, tiny, 100000);
    timeIt(&wr, "bn add", 6, add, 20000);
    timeIt(&wr, "bn mul", 7, mul, 2000);
    timeIt(&wr, "bn pairing 4", 8, pair4, 100);
    timeIt(&wr, "bn pairing 4 g1=inf", 8, inf4, 100);
    for (0..2) |kern| {
        pre.blake_kernel = @intCast(kern);
        timeIt(&wr, if (kern == 0) "blake2f 1000 ymm" else "blake2f 1000 scalar", 9, &bl, 2000);
    }
    pre.blake_kernel = 2;
    timeIt(&wr, "blake2f 1000 auto", 9, &bl, 2000);
    _ = c.fprintf(c.stderr, "blake kernel chosen: %u\n", pre.blake_kernel);
    timeIt(&wr, "kzg", 10, &kin, 200);
    {
        var best: u64 = std.math.maxInt(u64);
        for (0..5) |_| {
            const t0 = c.now();
            for (0..200) |_| std.mem.doNotOptimizeAway(pre.kzgVerifyRef(&kin));
            best = @min(best, (c.now() - t0) / 200);
        }
        _ = c.fprintf(c.stderr, "%-28s %10llu ns/call\n", "kzg c-kzg", @as(c_ulonglong, best));
    }
}

pub export fn main(argc: c_int, argv: [*][*:0]u8) c_int {
    if (argc > 1 and c.strcmp(argv[1], "--bench") == 0) {
        bench();
        return 0;
    }

    // Threads first, so they race on one-time init.
    _ = c.fprintf(c.stderr, "== threads\n");
    var threads: [4]c.pthread_t = undefined;
    for (&threads) |*t| {
        if (c.pthread_create(t, null, worker, null) != 0) c.abort();
    }
    for (threads) |t| {
        var ret: ?*anyopaque = null;
        _ = c.pthread_join(t, &ret);
        check(ret != null, "threaded bn pairing + kzg");
    }

    var w = evm.World.init(.Osaka);

    // ---- preId ----
    _ = c.fprintf(c.stderr, "== preId\n");
    const O = @intFromEnum(evm.Fork.Osaka);
    check(pre.preId(O, 256) == 256, "preId osaka 0x100");
    check(pre.preId(@intFromEnum(evm.Fork.Prague), 256) == 0, "preId prague 0x100");
    check(pre.preId(@intFromEnum(evm.Fork.Prague), 17) == 17, "preId prague 17");
    check(pre.preId(@intFromEnum(evm.Fork.Cancun), 10) == 10, "preId cancun 10");
    check(pre.preId(@intFromEnum(evm.Fork.Cancun), 11) == 0, "preId cancun 11");
    check(pre.preId(@intFromEnum(evm.Fork.Istanbul), 9) == 9, "preId istanbul 9");
    check(pre.preId(@intFromEnum(evm.Fork.Byzantium), 8) == 8, "preId byzantium 8");
    check(pre.preId(@intFromEnum(evm.Fork.Byzantium), 9) == 0, "preId byzantium 9");
    check(pre.preId(@intFromEnum(evm.Fork.Frontier), 4) == 4, "preId frontier 4");
    check(pre.preId(@intFromEnum(evm.Fork.Frontier), 5) == 0, "preId frontier 5");
    check(pre.preId(O, 0) == 0, "preId 0");

    // ---- 0x01 ecrecover (geth ecRecover.json ValidKey) ----
    _ = c.fprintf(c.stderr, "== 0x01 ecrecover (geth ecRecover.json ValidKey)\n");
    {
        const in = hx(&w, "38d18acb67d25c8bb9942764b62f18e17054f66a817bd4295423adf9ed98873e" ++
            "000000000000000000000000000000000000000000000000000000000000001b" ++
            "38d18acb67d25c8bb9942764b62f18e17054f66a817bd4295423adf9ed98873e" ++
            "789d1dd423d25f0772d2748d60f7e4b81bb14d086eba8e8e8efb6dcff8a4ae02");
        const r = run(&w, 1, in, 5000);
        check(r.status == 1 and r.gas == 2000, "ecrecover status/gas");
        check(eqHex(&w, r.output, "000000000000000000000000ceaccac640adf55b2028469bd36ba501f28b699d"), "ecrecover address");
        const bad = cat(&w, &.{ in[0..32], &word(29), in[64..128] });
        const rb = run(&w, 1, bad, 5000);
        check(rb.status == 1 and rb.output.len == 0, "ecrecover v=29 empty");
        const rz = run(&w, 1, cat(&w, &.{ in[0..64], &word(0), in[96..128] }), 5000);
        check(rz.status == 1 and rz.output.len == 0, "ecrecover r=0 empty");
        check(run(&w, 1, in, 2999).status == 0, "ecrecover oog");
        check(pre.recover(in[0..32], 2, evm.load(in[64..96]), evm.load(in[96..128])) == 0, "recover parity 2");
        check(pre.recover(in[0..32], 0, evm.load(in[64..96]), evm.load(in[96..128])) ==
            0xceaccac640adf55b2028469bd36ba501f28b699d, "recover direct");
    }

    // ---- 0x02 sha256, 0x03 ripemd160, 0x04 identity ----
    _ = c.fprintf(c.stderr, "== 0x02 sha256, 0x03 ripemd160, 0x04 identity\n");
    {
        const r0 = run(&w, 2, "", 100);
        check(r0.status == 1 and r0.gas == 40 and eqHex(&w, r0.output, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "sha256 empty");
        const r1 = run(&w, 2, "abc", 100);
        check(r1.status == 1 and r1.gas == 28 and eqHex(&w, r1.output, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256 abc");
        const r2 = run(&w, 3, "abc", 1000);
        check(r2.status == 1 and r2.gas == 280 and eqHex(&w, r2.output, "0000000000000000000000008eb208f7e05d987a9b044a8e98c6b087f15a0bfc"), "ripemd160 abc");
        const r3 = run(&w, 4, "hello", 100);
        check(r3.status == 1 and r3.gas == 82 and std.mem.eql(u8, r3.output, "hello"), "identity");
        check(run(&w, 4, "hello", 17).status == 0, "identity oog");
    }

    // ---- 0x05 modexp ----
    _ = c.fprintf(c.stderr, "== 0x05 modexp\n");
    {
        const eip198 = hx(&w, "0000000000000000000000000000000000000000000000000000000000000001" ++
            "0000000000000000000000000000000000000000000000000000000000000020" ++
            "0000000000000000000000000000000000000000000000000000000000000020" ++
            "03" ++
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e" ++
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
        var wb = evm.World.init(.Berlin);
        const rb = run(&wb, 5, eip198, 100000);
        check(rb.status == 1 and eqHex(&w, rb.output, one32), "modexp eip198 result");
        check(rb.gas == 100000 - 1360, "modexp eip2565 gas 1360");
        const ro = run(&w, 5, eip198, 100000);
        check(ro.status == 1 and eqHex(&w, ro.output, one32), "modexp eip198 osaka");
        // 2^3 mod 5 = 3, and modulus 0 -> one zero byte.
        const small = "0000000000000000000000000000000000000000000000000000000000000001" ++
            "0000000000000000000000000000000000000000000000000000000000000001" ++
            "0000000000000000000000000000000000000000000000000000000000000001";
        const r5 = run(&w, 5, hx(&w, small ++ "020305"), 100000);
        check(r5.status == 1 and eqHex(&w, r5.output, "03"), "modexp 2^3 mod 5");
        const rz = run(&w, 5, hx(&w, small ++ "020300"), 100000);
        check(rz.status == 1 and eqHex(&w, rz.output, "00"), "modexp zero modulus");
        // Zero-length modulus: empty output.
        const r0m = run(&w, 5, hx(&w, "0000000000000000000000000000000000000000000000000000000000000001" ++
            "0000000000000000000000000000000000000000000000000000000000000001" ++
            zero32 ++ "0203"), 100000);
        check(r0m.status == 1 and r0m.output.len == 0 and r0m.gas == 100000 - 500, "modexp empty modulus");
        // Berlin all-zero header: 200 gas, empty output.
        const rbz = run(&wb, 5, "", 1000);
        check(rbz.status == 1 and rbz.gas == 800 and rbz.output.len == 0, "modexp berlin empty");
        // Osaka rejects lengths above 1024.
        const big = hx(&w, "0000000000000000000000000000000000000000000000000000000000000401" ++
            zero32 ++ one32);
        check(run(&w, 5, big, 10000000).status == 0, "modexp osaka >1024 rejected");
        var wp = evm.World.init(.Prague);
        check(run(&wp, 5, big, 10000000).status == 1, "modexp prague 1025 accepted");
        evm.clear(&wb.arena);
        evm.clear(&wp.arena);
    }

    // ---- 0x06/0x07/0x08 bn254 ----
    _ = c.fprintf(c.stderr, "== 0x06/0x07/0x08 bn254\n");
    {
        const ra = run(&w, 6, hx(&w, bn_g1 ++ bn_g1), 1000);
        check(ra.status == 1 and ra.gas == 850 and eqHex(&w, ra.output, bn_2g), "bn add G+G");
        const rm = run(&w, 7, hx(&w, bn_g1 ++ "0000000000000000000000000000000000000000000000000000000000000002"), 10000);
        check(rm.status == 1 and rm.gas == 4000 and std.mem.eql(u8, rm.output, ra.output), "bn mul 2G");
        const rinf = run(&w, 6, "", 1000);
        check(rinf.status == 1 and rinf.output.len == 64 and std.mem.allEqual(u8, rinf.output, 0), "bn add empty -> inf");
        const roff = run(&w, 6, hx(&w, bn_g1 ++ "0000000000000000000000000000000000000000000000000000000000000001" ++ "0000000000000000000000000000000000000000000000000000000000000003"), 1000);
        check(roff.status == 0, "bn add off-curve fails");
        const re = run(&w, 8, "", 100000);
        check(re.status == 1 and re.gas == 55000 and eqHex(&w, re.output, one32), "bn pairing empty -> 1");
        const rp = run(&w, 8, hx(&w, bn_g1 ++ bn_g2 ++ bn_neg_g1 ++ bn_g2), 200000);
        check(rp.status == 1 and rp.gas == 200000 - 113000 and eqHex(&w, rp.output, one32), "bn e(P,Q)e(-P,Q)=1");
        const r1 = run(&w, 8, hx(&w, bn_g1 ++ bn_g2), 200000);
        check(r1.status == 1 and eqHex(&w, r1.output, zero32), "bn e(P,Q)!=1");
        check(run(&w, 8, hx(&w, bn_g1), 200000).status == 0, "bn pairing bad length");
        var wb = evm.World.init(.Byzantium);
        check(run(&wb, 6, hx(&w, bn_g1 ++ bn_g1), 1000).gas == 500, "bn add byzantium gas");
        evm.clear(&wb.arena);
    }

    // ---- 0x09 blake2f (EIP-152 vector 5) ----
    _ = c.fprintf(c.stderr, "== 0x09 blake2f (EIP-152 vector 5)\n");
    {
        var m: [128]u8 = @splat(0);
        m[0..3].* = "abc".*;
        const in = cat(&w, &.{
            hx(&w, "0000000c"),
            hx(&w, "48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5" ++
                "d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b"),
            &m,
            hx(&w, "03000000000000000000000000000000"),
            hx(&w, "01"),
        });
        check(in.len == 213, "blake2f input length");
        const r = run(&w, 9, in, 100);
        check(r.status == 1 and r.gas == 88, "blake2f status/gas");
        check(eqHex(&w, r.output, "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"), "blake2f vector 5");
        var oracle: [64]u8 = undefined;
        std.crypto.hash.blake2.Blake2b512.hash("abc", &oracle, .{});
        check(std.mem.eql(u8, r.output, &oracle), "blake2f == std Blake2b512(abc)");
        const bad = cat(&w, &.{ in[0..212], &[_]u8{2} });
        check(run(&w, 9, bad, 100).status == 0, "blake2f bad final flag");
        check(run(&w, 9, in[0..212], 100).status == 0, "blake2f bad length");
    }

    // ---- 0x0a KZG point evaluation ----
    _ = c.fprintf(c.stderr, "== 0x0a KZG point evaluation\n");
    {
        const in = kzgInput(&w);
        const r = run(&w, 10, in, 60000);
        check(r.status == 1 and r.gas == 10000, "kzg valid proof");
        check(r.output.len == 64 and evm.load(r.output[0..32]) == 4096 and
            evm.load(r.output[32..64]) == 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001, "kzg output");
        in[5] ^= 1;
        check(run(&w, 10, in, 60000).status == 0, "kzg bad versioned hash");
        in[5] ^= 1;
        in[95] = 1; // y = 1 no longer matches the zero polynomial
        check(run(&w, 10, in, 60000).status == 0, "kzg wrong y");
    }

    // ---- 0x0b..0x11 BLS12-381 ----
    _ = c.fprintf(c.stderr, "== 0x0b..0x11 BLS12-381\n");
    {
        const g1 = "00000000000000000000000000000000" ++
            "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb" ++
            "00000000000000000000000000000000" ++
            "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1";
        const g1x2 = "00000000000000000000000000000000" ++
            "0572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e" ++
            "00000000000000000000000000000000" ++
            "166a9d8cabc673a322fda673779d8e3822ba3ecb8670e461f73bb9021d5fd76a4c56d9d4cd16bd1bba86881979749d28";
        const ra = run(&w, 11, hx(&w, g1 ++ g1), 1000);
        check(ra.status == 1 and ra.gas == 625 and ra.output.len == 128, "g1add status");
        const rm = run(&w, 12, hx(&w, g1 ++ "0000000000000000000000000000000000000000000000000000000000000002"), 20000);
        check(rm.status == 1 and rm.gas == 8000 and std.mem.eql(u8, ra.output, rm.output), "g1add == g1msm(G,2)");
        check(eqHex(&w, ra.output, g1x2), "g1add known 2G");
        const rmap = run(&w, 16, hx(&w, "00000000000000000000000000000000" ++ "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001"), 6000);
        check(rmap.status == 1 and rmap.gas == 500 and rmap.output.len == 128, "map_fp_to_g1 runs");
        const rmap2 = run(&w, 17, &@as([128]u8, @splat(0)), 30000);
        check(rmap2.status == 1 and rmap2.output.len == 256, "map_fp2_to_g2 runs");
        const rg2 = run(&w, 13, &@as([512]u8, @splat(0)), 1000);
        check(rg2.status == 1 and rg2.output.len == 256 and std.mem.allEqual(u8, rg2.output, 0), "g2add inf+inf");
        check(run(&w, 15, "", 1000000).status == 0, "bls pairing empty fails");
        const rpi = run(&w, 15, &@as([384]u8, @splat(0)), 1000000);
        check(rpi.status == 1 and rpi.gas == 1000000 - 70300 and eqHex(&w, rpi.output, one32), "bls pairing inf -> 1");
        check(run(&w, 15, &@as([384]u8, @splat(0xff)), 1000000).status == 0, "bls pairing invalid fails");
        check(run(&w, 11, hx(&w, g1), 1000).status == 0, "g1add bad length");
    }

    // ---- 0x100 P256VERIFY (RIP-7212 / EIP-7951 vector) ----
    _ = c.fprintf(c.stderr, "== 0x100 P256VERIFY (RIP-7212 / EIP-7951 vector)\n");
    {
        const in = hx(&w, "4cee90eb86eaa050036147a12d49004b6b9c72bd725d39d4785011fe190f0b4d" ++
            "a73bd4903f0ce3b639bbbf6e8e80d16931ff4bcf5993d58468e8fb19086e8cac" ++
            "36dbcd03009df8c59286b162af3bd7fcc0450c9aa81be5d10d312af6c66b1d60" ++
            "4aebd3099c618202fcfe16ae7770b0c49ab5eadf74b754204a3bb6060e44eff3" ++
            "7618b065f9832de4ca6ca971a7a1adc826d0f7c00181a5fb2ddf79ae00b4e10e");
        const r = run(&w, 256, in, 7000);
        check(r.status == 1 and r.gas == 100 and eqHex(&w, r.output, one32), "p256 valid");
        in[0] ^= 1;
        const rb = run(&w, 256, in, 7000);
        check(rb.status == 1 and rb.output.len == 0, "p256 wrong hash empty");
        const rg = run(&w, 256, &@as([160]u8, @splat(0x01)), 7000);
        check(rg.status == 1 and rg.output.len == 0, "p256 garbage empty");
        check(run(&w, 256, in[0..159], 7000).output.len == 0, "p256 short empty");
        check(run(&w, 256, in, 6899).status == 0, "p256 oog");
    }

    // ---- Fast paths cross-checked against reference paths ----
    _ = c.fprintf(c.stderr, "== fast paths vs reference paths\n");
    {
        var rng: u64 = 0x9e3779b97f4a7c15;
        // SHA-256 (low-level OpenSSL) vs std across padding boundaries.
        var data: [1100]u8 = undefined;
        for (&data) |*b| b.* = @truncate(xs(&rng));
        for ([_]usize{ 0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 1024, 1100 }) |len| {
            var want: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(data[0..len], &want, .{});
            const r = run(&w, 2, data[0..len], 100000);
            check(r.status == 1 and std.mem.eql(u8, r.output, &want), "sha256 == std");
        }

        // BLAKE2b F: AVX2 kernel vs scalar oracle.
        for ([_]u32{ 0, 1, 2, 3, 9, 10, 11, 12, 19, 20, 21, 57, 1000 }) |rounds| {
            for (0..4) |t| {
                var in: [213]u8 = undefined;
                for (&in) |*b| b.* = @truncate(xs(&rng));
                std.mem.writeInt(u32, in[0..4], rounds, .big);
                in[212] = @intCast(t & 1);
                var b: [64]u8 = undefined;
                pre.blakeRef(&b, &in, rounds);
                const saved = pre.blake_kernel;
                for (0..2) |kern| {
                    var a: [64]u8 = undefined;
                    pre.blake_kernel = @intCast(kern);
                    pre.blake(&a, &in, rounds);
                    check(std.mem.eql(u8, &a, &b), "blake2f asm == scalar");
                }
                pre.blake_kernel = saved;
            }
        }

        // MODEXP: known answers for the trivial and native paths.
        const Kat = struct { b: []const u8, e: []const u8, m: []const u8, pad: usize, want: []const u8 };
        const kats = [_]Kat{
            .{ .b = "\x00", .e = "\x00", .m = "\x05", .pad = 0, .want = "\x01" }, // 0^0 mod 5
            .{ .b = "\x00\x00", .e = "\x03", .m = "\x05", .pad = 0, .want = "\x00" }, // 0^3
            .{ .b = "\x07", .e = "\x05", .m = "\x00\x01", .pad = 0, .want = "\x00\x00" }, // mod 1
            .{ .b = "\x07", .e = "", .m = "\x00\x01", .pad = 0, .want = "\x00\x00" }, // x^0 mod 1
            .{ .b = "\x07", .e = "", .m = "\x02", .pad = 0, .want = "\x01" }, // x^0 mod 2
            .{ .b = "\x03", .e = "\x02", .m = "\x01", .pad = 1, .want = "\x00\x09" }, // mod 256
            .{ .b = "\x02", .e = "\x03", .m = "\x05", .pad = 0, .want = "\x03" },
            .{ .b = "\x07", .e = "\x02", .m = "", .pad = 2, .want = "\x00\x00" }, // mod 0
            .{ .b = "\xff\xff\xff\xff\xff\xff\xff\xff\xff", .e = "\x01", .m = "\xff\xff\xff\xff\xff\xff\xff\xff", .pad = 0, .want = "\x00\x00\x00\x00\x00\x00\x00\xff" },
        };
        for (kats) |k| {
            for ([_]bool{ false, true }) |gmp| {
                var out: [16]u8 = @splat(0);
                const o = out[0 .. k.m.len + k.pad];
                pre.modexpCompute(o, k.b, k.e, k.m, k.pad, gmp);
                check(std.mem.eql(u8, o, k.want), "modexp known answer");
            }
        }
        // MODEXP: native and trivial paths vs GMP on random mixed sizes.
        var mismatches: u32 = 0;
        for (0..20000) |_| {
            var b: [48]u8 = undefined;
            var e: [40]u8 = undefined;
            var m: [12]u8 = undefined;
            for (&b) |*x| x.* = @truncate(xs(&rng));
            for (&e) |*x| x.* = @truncate(xs(&rng));
            for (&m) |*x| x.* = @truncate(xs(&rng));
            const bl = xs(&rng) % 49;
            const el = xs(&rng) % 41;
            const ml = xs(&rng) % 10;
            const pad = xs(&rng) % 4;
            // Leading zeros, zero operands and tiny moduli now and then.
            const shape = xs(&rng) % 8;
            if (shape == 0) @memset(b[0..@min(bl, 6)], 0);
            if (shape == 1) @memset(e[0..@min(el, 3)], 0);
            if (shape == 2 and ml != 0) @memset(m[0 .. ml - 1], 0);
            if (shape == 3) @memset(b[0..bl], 0);
            if (shape == 4) @memset(e[0..el], 0);
            if (shape == 5 and ml != 0) {
                @memset(m[0..ml], 0);
                m[ml - 1] = @truncate(xs(&rng) % 3);
            }
            var o1: [16]u8 = @splat(0);
            var o2: [16]u8 = @splat(0);
            const n = ml + pad;
            if (n == 0) continue;
            pre.modexpCompute(o1[0..n], b[0..bl], e[0..el], m[0..ml], pad, false);
            pre.modexpCompute(o2[0..n], b[0..bl], e[0..el], m[0..ml], pad, true);
            if (!std.mem.eql(u8, o1[0..n], o2[0..n])) mismatches += 1;
        }
        check(mismatches == 0, "modexp native == gmp (20000 random)");
        // MODEXP end to end: a truncated modulus is zero-padded.
        const trunc = hx(&w, one32 ++ one32 ++ "0000000000000000000000000000000000000000000000000000000000000002" ++ "0302" ++ "01");
        const rt = run(&w, 5, trunc, 100000);
        check(rt.status == 1 and eqHex(&w, rt.output, "0009"), "modexp truncated modulus 3^2 mod 256");

        // BLS MSM: Pippenger vs one multiplication per pair.
        const fp1 = "00000000000000000000000000000000" ++
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007";
        const p1 = run(&w, 16, hx(&w, fp1), 6000);
        const p2 = run(&w, 17, hx(&w, fp1 ++ fp1), 30000);
        check(p1.status == 1 and p2.status == 1, "msm base points");
        inline for (.{ .{ 12, 128 }, .{ 14, 256 } }) |g| {
            const id = g[0];
            const len = g[1];
            const base = if (id == 12) p1.output else p2.output;
            for ([_]usize{ 2, 3, 4, 5, 8, 16, 33 }) |k| {
                // Points s_i * base from the single-pair path, then random scalars.
                const in = evm.alloc(&w.arena, k * (len + 32))[0 .. k * (len + 32)];
                for (0..k) |i| {
                    var one: [len + 32]u8 = undefined;
                    @memcpy(one[0..len], base);
                    for (one[len..]) |*x| x.* = @truncate(xs(&rng));
                    const pt = run(&w, id, &one, 10000000);
                    check(pt.status == 1, "msm point");
                    const pair = in[i * (len + 32) ..][0 .. len + 32];
                    @memcpy(pair[0..len], pt.output);
                    for (pair[len..]) |*x| x.* = @truncate(xs(&rng));
                }
                // Edge pairs: infinity, zero scalar, a duplicate, an all-ones scalar.
                @memset(in[0..len], 0);
                @memset(in[2 * len + 32 .. 2 * len + 64], 0);
                if (k >= 4) @memcpy(in[3 * (len + 32) ..][0..len], in[2 * (len + 32) ..][0..len]);
                if (k >= 5) @memset(in[4 * (len + 32) + len ..][0..32], 0xff);
                pre.msm_naive = true;
                const a = run(&w, id, in, 100000000);
                pre.msm_naive = false;
                const b = run(&w, id, in, 100000000);
                check(a.status == 1 and b.status == 1 and a.gas == b.gas and std.mem.eql(u8, a.output, b.output), "msm pippenger == naive");
                // A point off the subgroup or curve still fails with a zero scalar.
                const bad = evm.dupe(&w.arena, in);
                bad[(k - 1) * (len + 32) + len - 1] ^= 1;
                @memset(bad[(k - 1) * (len + 32) + len ..][0..32], 0);
                check(run(&w, id, bad, 100000000).status == 0, "msm invalid point fails");
            }
            // All pairs dropped -> infinity.
            const inf = evm.alloc(&w.arena, 2 * (len + 32))[0 .. 2 * (len + 32)];
            @memset(inf, 0);
            @memcpy(inf[0..len], base);
            const ri = run(&w, id, inf, 100000000);
            check(ri.status == 1 and std.mem.allEqual(u8, ri.output, 0), "msm all dropped -> infinity");
        }

        // BLS pairing: shared Miller loops across the eight-pair chunk edge.
        {
            const P = p1.output;
            const Q = p2.output;
            const bls_p: u384 = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;
            const negP = evm.dupe(&w.arena, P);
            const y = std.mem.readInt(u384, P[80..128], .big);
            std.mem.writeInt(u384, negP[80..128], bls_p - y, .big);
            const zero128: [128]u8 = @splat(0);
            var parts: [12][]const u8 = undefined;
            // (P,Q)(-P,Q) x4 + (0,Q): 9 pairs, product one.
            for (0..4) |j| {
                parts[2 * j] = cat(&w, &.{ P, Q });
                parts[2 * j + 1] = cat(&w, &.{ negP, Q });
            }
            parts[8] = cat(&w, &.{ &zero128, Q });
            const one9 = cat(&w, parts[0..9]);
            const r1 = run(&w, 15, one9, 10000000);
            check(r1.status == 1 and eqHex(&w, r1.output, one32), "bls pairing 9 pairs == 1");
            // One more (P,Q): product e(P,Q) != 1.
            parts[9] = cat(&w, &.{ P, Q });
            const r2 = run(&w, 15, cat(&w, parts[0..10]), 10000000);
            check(r2.status == 1 and eqHex(&w, r2.output, zero32), "bls pairing 10 pairs != 1");
            // e(2P, Q) e(-P, Q)^2 == 1 with 2P from G1ADD.
            const twoP = run(&w, 11, cat(&w, &.{ P, P }), 1000).output;
            const r3 = run(&w, 15, cat(&w, &.{ twoP, Q, negP, Q, negP, Q }), 10000000);
            check(r3.status == 1 and eqHex(&w, r3.output, one32), "bls pairing e(2P,Q)e(-P,Q)^2 == 1");
            // An off-curve G2 point paired with infinity still fails.
            const badQ = evm.dupe(&w.arena, Q);
            badQ[255] ^= 1;
            check(run(&w, 15, cat(&w, &.{ one9, &zero128, badQ }), 10000000).status == 0, "bls pairing invalid G2 with infinity G1 fails");
        }

        // P256VERIFY: range rejections before OpenSSL, then a valid verify.
        const good = hx(&w, "4cee90eb86eaa050036147a12d49004b6b9c72bd725d39d4785011fe190f0b4d" ++
            "a73bd4903f0ce3b639bbbf6e8e80d16931ff4bcf5993d58468e8fb19086e8cac" ++
            "36dbcd03009df8c59286b162af3bd7fcc0450c9aa81be5d10d312af6c66b1d60" ++
            "4aebd3099c618202fcfe16ae7770b0c49ab5eadf74b754204a3bb6060e44eff3" ++
            "7618b065f9832de4ca6ca971a7a1adc826d0f7c00181a5fb2ddf79ae00b4e10e");
        const n_be = word(0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551);
        const p_be = word(0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff);
        const cases = [_][]u8{
            cat(&w, &.{ good[0..32], &word(0), good[64..160] }),
            cat(&w, &.{ good[0..32], &n_be, good[64..160] }),
            cat(&w, &.{ good[0..64], &n_be, good[96..160] }),
            cat(&w, &.{ good[0..64], &word(0), good[96..160] }),
            cat(&w, &.{ good[0..96], &word(0), &word(0) }),
            cat(&w, &.{ good[0..96], &p_be, good[128..160] }),
            cat(&w, &.{ good[0..128], &p_be }),
            cat(&w, &.{ good[0..128], &word(5) }), // off the curve
        };
        for (cases) |in| {
            const r = run(&w, 256, in, 7000);
            check(r.status == 1 and r.output.len == 0, "p256 rejection empty");
        }
        for (0..3) |_| {
            const r = run(&w, 256, good, 7000);
            check(r.status == 1 and eqHex(&w, r.output, one32), "p256 valid after rejections");
        }
    }

    // ---- BN254 G2 subgroup: endomorphism test vs [r]Q == 0 ----
    _ = c.fprintf(c.stderr, "== BN254 G2 subgroup check vs mcl\n");
    {
        var rng: u64 = 0xabcdef12345;
        const r = pre.g2InGroupCrossCheck(&rng, 300);
        check(r[0] == 300 and r[1] == 0, "g2InGroup == mclBnG2_isValidOrder on random twist points");
        check(r[2] == 300, "random twist points are off the subgroup");
        const g2b = hx(&w, bn_g2);
        for (0..64) |_| {
            var k: [32]u8 = undefined;
            for (&k) |*x| x.* = @truncate(xs(&rng));
            const m = pre.g2InGroupOfMultiple(g2b, &k);
            check(m[0] and m[1], "g2InGroup on multiples of the generator");
        }
        // A twist point off the subgroup fails the pairing precompile, and
        // the subgroup generator passes.
        check(run(&w, 8, hx(&w, bn_g1 ++ bn_g2), 200000).status == 1, "pairing accepts G2 generator");
    }

    // ---- KZG: own pairing check vs c-kzg verify_kzg_proof ----
    _ = c.fprintf(c.stderr, "== KZG vs c-kzg\n");
    {
        // The embedded [tau]G2 is G2 point 1 of the trusted setup file.
        const f = c.fopen("/opt/evm-deps/trusted_setup.txt", "r") orelse c.abort();
        const text = evm.alloc(&w.arena, 1 << 21)[0 .. 1 << 21];
        const len = c.fread(text.ptr, 1, text.len, f);
        _ = c.fclose(f);
        var line: usize = 0;
        var i: usize = 0;
        while (i < len and line < 2 + 4096 + 1) : (i += 1) {
            if (text[i] == '\n') line += 1;
        }
        const tau = hx(&w, text[i .. i + 192]);
        check(std.mem.eql(u8, tau, &pre.KZG_TAU_G2), "kzg [tau]G2 matches trusted_setup.txt");

        var rng: u64 = 0x1234567;
        const blob = evm.alloc(&w.arena, 131072)[0..131072];
        var agree: u32 = 0;
        var total: u32 = 0;
        var valid: u32 = 0;
        for (0..3) |_| {
            for (blob, 0..) |*b, j| b.* = if (j % 32 == 0) 0 else @truncate(xs(&rng));
            var cm: [48]u8 = undefined;
            check(blob_to_kzg_commitment(&cm, blob[0..131072], pre.ckzgSettings()) == 0, "kzg commitment");
            for (0..4) |_| {
                var z: [32]u8 = undefined;
                for (&z) |*b| b.* = @truncate(xs(&rng));
                z[0] &= 0x3f;
                var y: [32]u8 = undefined;
                var pf: [48]u8 = undefined;
                check(compute_kzg_proof(&pf, &y, blob[0..131072], &z, pre.ckzgSettings()) == 0, "kzg proof");
                var in: [192]u8 = undefined;
                @memset(in[0..32], 0);
                @memcpy(in[32..64], &z);
                @memcpy(in[64..96], &y);
                @memcpy(in[96..144], &cm);
                @memcpy(in[144..192], &pf);
                // Mutations: none, y+1, z+1, swapped points, y = r, infinity
                // proof, infinity commitment, a flipped proof byte, garbage.
                for (0..10) |mut| {
                    var t = in;
                    switch (mut) {
                        0 => {},
                        1 => t[95] +%= 1,
                        2 => t[63] +%= 1,
                        3 => {
                            @memcpy(t[96..144], &pf);
                            @memcpy(t[144..192], &cm);
                        },
                        4 => t[64..96].* = word(0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001),
                        5 => {
                            @memset(t[144..192], 0);
                            t[144] = 0xc0;
                        },
                        6 => {
                            @memset(t[96..144], 0);
                            t[96] = 0xc0;
                        },
                        7 => t[150] ^= 0x10,
                        8 => for (t[32..192]) |*b| {
                            b.* = @truncate(xs(&rng));
                        },
                        else => {
                            // Infinity commitment and proof with y = 0: valid.
                            @memset(t[96..192], 0);
                            t[96] = 0xc0;
                            t[144] = 0xc0;
                            @memset(t[64..96], 0);
                        },
                    }
                    const a = pre.kzgVerify(&t);
                    const b = pre.kzgVerifyRef(&t);
                    total += 1;
                    if (a == b) agree += 1;
                    if (a) valid += 1;
                }
            }
        }
        check(agree == total, "kzg verify == c-kzg on valid and mutated proofs");
        check(valid >= 24, "kzg valid proofs accepted");
    }

    // ---- Mirror guillotine-c tests/test.c ----
    _ = c.fprintf(c.stderr, "== Mirror guillotine-c tests/test.c\n");
    {
        var id: u32 = 1;
        while (id <= 17) : (id += 1) {
            const r = run(&w, id, "", 100000);
            if (r.status != @intFromBool(id <= 8)) {
                _ = c.fprintf(c.stderr, "FAIL: empty-input id %u status %d\n", id, r.status);
                failures += 1;
            }
        }
        check(run(&w, 256, "", 6900).status == 1, "p256 empty 6900");
    }

    evm.clear(&w.arena);
    if (failures != 0) {
        _ = c.fprintf(c.stderr, "%d failures\n", failures);
        c.abort();
    }
    _ = c.puts("pre tests passed");
    return 0;
}
