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

pub export fn main(argc: c_int, argv: [*][*:0]u8) c_int {
    _ = argc;
    _ = argv;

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
