//! guillotine-x86-eest: parallel EEST state-test runner. Verifies the exact
//! post-state root, logs hash and expected exception of every case, in the
//! adaptive tier (default), Tier 0 only, or Tier 1 only.
const std = @import("std");
const evm = @import("evm.zig");
const json = @import("json.zig");
const trie = @import("trie.zig");
const tx = @import("tx.zig");
const host = @import("host.zig");
const analysis = @import("analysis.zig");
const c = evm.c;
const U = evm.U;
const Value = json.Value;
const field = json.field;
const get = json.get;

const forks = [_][*:0]const u8{
    "Frontier",       "Homestead",         "TangerineWhistle", "SpuriousDragon",
    "Byzantium",      "Constantinople",    "ConstantinopleFix", "Istanbul",
    "Berlin",         "London",            "Paris",            "Shanghai",
    "Cancun",         "Prague",            "Osaka",
};
comptime {
    std.debug.assert(forks.len == evm.FORKS);
}

var paths: ?[*][*:0]u8 = null;
var files: usize = 0;
var filter: [*:0]const u8 = "";
var cursor = std.atomic.Value(usize).init(0);
var passed = std.atomic.Value(usize).init(0);
var failed = std.atomic.Value(usize).init(0);
var errors = std.atomic.Value(usize).init(0);

fn visit(path: [*:0]const u8, st: ?*const anyopaque, kind: c_int) callconv(.c) c_int {
    _ = st;
    const n = c.strlen(path);
    if (kind == c.FTW_F and n > 5 and c.strcmp(path + n - 5, ".json") == 0) {
        if (files % 1024 == 0) {
            paths = @ptrCast(@alignCast(c.realloc(@ptrCast(paths), (files + 1024) * @sizeOf([*:0]u8)) orelse c.abort()));
        }
        paths.?[files] = c.strdup(path) orelse c.abort();
        files += 1;
    }
    return 0;
}

/// `want` is a `|`-separated list of accepted exceptions; null means valid.
fn matches(want: ?[]const u8, ex: ?[*:0]const u8) bool {
    const w = want orelse return ex == null;
    const e = std.mem.span(ex orelse return false);
    var it = std.mem.splitScalar(u8, w, '|');
    while (it.next()) |alt| {
        if (std.mem.eql(u8, alt, e)) return true;
    }
    return false;
}

fn run(t: *const Value, p: *const Value, h: u32, name: [*:0]const u8, index: usize) void {
    const want = json.str(get(p, "expectException"));
    var world = evm.World.init(@enumFromInt(h));
    const w = &world;
    w.chain.set(1);
    w.block_hash_mode = 1;
    const env = get(t, "env");
    w.coinbase.set(field(env, "currentCoinbase"));
    w.time.set(field(env, "currentTimestamp"));
    w.number.set(field(env, "currentNumber"));
    w.limit.set(field(env, "currentGasLimit"));
    w.random.set(field(env, if (evm.at(w, .Paris)) "currentRandom" else "currentDifficulty"));
    w.base.set(if (evm.at(w, .London)) field(env, "currentBaseFee") else 0);
    if (evm.at(w, .Cancun)) w.blobbase.set(tx.blobfee(h, field(env, "currentExcessBlobGas")));
    var it = json.pairs(get(t, "pre"));
    while (it.next()) |kv| tx.initAccount(w, json.num(kv.k), kv.v);
    const ex = tx.transaction(w, get(t, "transaction"), p);
    const logs = trie.rlp(&w.arena, w.logs(), true);
    const state = trie.stateRoot(w) == field(p, "hash");
    const log = evm.keccak(logs) == field(p, "logs");
    const exception = matches(want, ex);
    if (state and log and exception) {
        _ = passed.fetchAdd(1, .monotonic);
    } else {
        _ = failed.fetchAdd(1, .monotonic);
        _ = c.fprintf(c.stderr, "FAIL %s %s #%zu state=%d logs=%d got=%s expected=%s\n", forks[h], name, index, @as(c_int, @intFromBool(state)), @as(c_int, @intFromBool(log)), ex orelse "valid", json.cstr(get(p, "expectException")) orelse "valid");
    }
    evm.clear(&w.arena);
}

fn worker(arg: ?*anyopaque) callconv(.c) ?*anyopaque {
    _ = arg;
    while (true) {
        const x = cursor.fetchAdd(1, .monotonic);
        if (x >= files) break;
        const path = paths.?[x];
        var err: [*:0]const u8 = "";
        var doc = json.parseFile(path, &err) orelse {
            _ = c.fprintf(c.stderr, "%s: %s\n", path, err);
            _ = errors.fetchAdd(1, .monotonic);
            continue;
        };
        var tests = doc.root.pairs();
        while (tests.next()) |test_| {
            const name = test_.ckey();
            if (c.strstr(name, filter) == null and c.strstr(path, filter) == null) continue;
            var posts = json.pairs(test_.v.get("post"));
            while (posts.next()) |fk| {
                const fork = fk.key();
                if (std.mem.eql(u8, fork, "Amsterdam")) continue;
                var h: u32 = 0;
                while (h < evm.FORKS and c.strcmp(fk.ckey(), forks[h]) != 0) h += 1;
                if (h == evm.FORKS) {
                    _ = errors.fetchAdd(1, .monotonic);
                    _ = c.fprintf(c.stderr, "unknown fork %s\n", fk.ckey());
                    continue;
                }
                for (fk.v.items(), 0..) |*p, l| run(test_.v, p, h, name, l);
            }
        }
        doc.deinit();
    }
    return null;
}

pub export fn main(argc: c_int, argv: [*][*:0]u8) c_int {
    var dir: ?[*:0]const u8 = null;
    var n: c_int = 4;
    var i: usize = 1;
    const count: usize = @intCast(argc);
    while (i < count) : (i += 2) {
        if (i + 1 >= count) return 2;
        const a = argv[i];
        if (c.strcmp(a, "--dir") == 0) {
            dir = argv[i + 1];
        } else if (c.strcmp(a, "--threads") == 0) {
            n = c.atoi(argv[i + 1]);
        } else if (c.strcmp(a, "--filter") == 0) {
            filter = argv[i + 1];
        } else if (c.strcmp(a, "--tier") == 0) {
            const v = argv[i + 1];
            if (c.strcmp(v, "0") == 0) {
                host.tier = .t0;
            } else if (c.strcmp(v, "1") == 0) {
                host.tier = .t1;
            } else if (c.strcmp(v, "adaptive") == 0) {
                host.tier = .adaptive;
            } else return 2;
        } else return 2;
    }
    analysis.init();
    if (dir == null or n < 1 or n > 256 or c.ftw(dir.?, visit, 32) != 0) return 2;
    var attr: c.pthread_attr_t = undefined;
    // The interpreter recurses natively up to EVM call depth 1024.
    if (c.pthread_attr_init(&attr) != 0 or c.pthread_attr_setstacksize(&attr, 1 << 30) != 0) return 2;
    var ids: [256]c.pthread_t = undefined;
    const threads: usize = @intCast(n);
    for (0..threads) |k| {
        if (c.pthread_create(&ids[k], &attr, worker, null) != 0) return 2;
    }
    for (0..threads) |k| {
        if (c.pthread_join(ids[k], null) != 0) return 2;
    }
    _ = c.pthread_attr_destroy(&attr);
    for (0..files) |k| c.free(paths.?[k]);
    c.free(@ptrCast(paths));
    const ok = passed.load(.monotonic);
    const bad = failed.load(.monotonic);
    _ = c.printf("EEST SUMMARY: passed=%zu failed=%zu total=%zu\n", ok, bad, ok + bad);
    return @intFromBool(errors.load(.monotonic) != 0 or bad != 0 or ok == 0);
}
