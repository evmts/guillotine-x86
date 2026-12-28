//! guillotine-x86-bench: cross-EVM benchmark CLI compatible with
//! `guillotine-compare` and `evm-hillclimb`, plus the canonical `--trace`
//! (EIP-3155 NDJSON) and `--trace-profile` (JSON) modes.
const std = @import("std");
const evm = @import("evm.zig");
const json = @import("json.zig");
const tx = @import("tx.zig");
const host = @import("host.zig");
const analysis = @import("analysis.zig");
const trace = @import("trace.zig");
const c = evm.c;
const U = evm.U;
const Gas = evm.Gas;
const World = evm.World;
const Frame = evm.Frame;
const Result = evm.Result;
const Value = json.Value;
const get = json.get;
const field = json.field;

/// Empties the per-thread KECCAK memo and MULMOD reciprocal cache. Cold
/// samples call it so that each one starts like a freshly constructed EVM;
/// warm samples keep the caches, like a long-lived one.
extern fn gx_cache_reset() callconv(.c) void;

fn eq(a: [*:0]const u8, b: [*:0]const u8) bool {
    return c.strcmp(a, b) == 0;
}

fn setup(w: *World, root: *const Value, cache: ?*World) Frame {
    const t = get(root, "tx");
    const b = get(root, "block");
    const fork = json.cstr(get(root, "hardfork")).?;
    w.* = World.init(if (eq(fork, "CANCUN")) .Cancun else if (eq(fork, "PRAGUE")) .Prague else .Osaka);
    w.origin.set(field(t, "caller"));
    w.price.set(field(t, "gas_price"));
    w.chain.set(field(b, "chain_id"));
    w.time.set(field(b, "timestamp"));
    w.number.set(field(b, "number"));
    w.limit.set(field(b, "gas_limit"));
    w.coinbase.set(field(b, "coinbase"));
    w.base.set(field(b, "basefee"));
    w.random.set(field(b, "prevrandao"));
    w.blobbase.set(1);
    for (json.items(get(root, "accounts"))) |*v| {
        const addr = field(v, "address");
        tx.initAccount(w, addr, v);
        const dst = evm.account(w, addr);
        // A state database stores each account's code hash. Derive it here,
        // outside the timed region.
        _ = evm.codeHash(dst);
        if (cache) |cw| {
            const src = evm.account(cw, addr);
            dst.schedule = src.schedule;
            dst.heat = src.heat;
        }
    }
    const to = field(t, "to");
    const data = evm.decode(&w.arena, json.str(get(t, "input")) orelse "");
    var gas: Gas = @intCast(field(t, "gas_limit"));
    gas -= tx.prepare(w, to, data, get(t, "access_list"), false);
    return .{ .self = evm.account(w, to), .caller = w.origin.get(), .input = data, .value = field(t, "value"), .gas = gas };
}

fn settle(w: *World, f: Frame, limit: Gas, r0: Result) Result {
    var r = r0;
    var used = limit - r.gas;
    used -= @min(w.refund, @divTrunc(used, 5));
    if (evm.at(w, .Prague)) {
        const floor = evm.floorGas(f.input);
        if (floor > used) used = floor;
    }
    r.gas = limit - used;
    return r;
}
fn call(w: *World, f: Frame, limit: Gas) Result {
    if (f.gas < 0) return .{};
    return settle(w, f, limit, host.invoke(w, f, f.self.addr.get(), 241));
}

/// The timed region of one sample. Kept out of line so profilers can
/// attribute exactly the measured work to it.
noinline fn timedCall(w: *World, f: Frame, limit: Gas) Result {
    return call(w, f, limit);
}

fn prime(cache: *World, root: *const Value, limit: Gas, cold: bool) Result {
    const f = setup(cache, root, null);
    const ref = call(cache, f, limit);
    // Warm runs keep schedules across samples. Give every contract the
    // transaction ran a schedule, then repeat the transaction untimed until
    // each region it executes has reached the compile threshold.
    for (cache.accounts) |head| {
        var it = head;
        while (it) |a| : (it = a.next) {
            if (a.heat != 0 and a.schedule == null) a.schedule = analysis.compileCode(&cache.arena, a.code.slice(), cache.fork);
        }
    }
    if (!cold) {
        for (0..analysis.HOT_VISITS) |_| {
            var world: World = undefined;
            const frame = setup(&world, root, cache);
            _ = call(&world, frame, limit);
            evm.clear(&world.arena);
        }
    }
    return ref;
}

fn same(a: Result, b: Result) bool {
    return a.status == b.status and a.gas == b.gas and std.mem.eql(u8, a.output, b.output);
}

fn runTrace(out: *c.FILE, root: *const Value, mode: [*:0]const u8, cold: bool, profile: bool, limit: Gas) c_int {
    var cache: World = World.init(.Osaka);
    var world: World = World.init(.Osaka);
    var instrumented: World = World.init(.Osaka);
    var replay: World = undefined;
    var rawworld: World = World.init(.Osaka);
    var wall: u64 = 0;
    var timed: Result = .{};
    if (profile) {
        // The timed pass runs the normal, uninstrumented interpreter.
        _ = prime(&cache, root, limit, cold);
        const f = setup(&world, root, if (cold) null else &cache);
        if (cold) gx_cache_reset();
        const started = c.now();
        timed = call(&world, f, limit);
        wall = c.now() - started;
    }
    // Replay with independent, instrumented schedules at the same heat.
    if (profile and !cold) {
        trace.start(null);
        _ = prime(&instrumented, root, limit, false);
    }
    const f = setup(&replay, root, if (profile and !cold) &instrumented else null);
    trace.start(if (profile) null else out);
    const r = call(&replay, f, limit);
    var rc: c_int = 0;
    if (profile) {
        trace.raw();
        const plain = setup(&rawworld, root, null);
        const logical = call(&rawworld, plain, limit);
        if (!same(logical, r) or !same(timed, r)) {
            _ = c.fprintf(c.stderr, "inconsistent profile execution\n");
            rc = 1;
        }
    }
    const name = json.write(get(root, "name")) orelse c.abort();
    trace.finish(out, name, mode, r, limit, wall);
    c.free(name);
    evm.clear(&rawworld.arena);
    evm.clear(&replay.arena);
    evm.clear(&instrumented.arena);
    evm.clear(&world.arena);
    evm.clear(&cache.arena);
    return rc;
}

fn cmpU64(a: ?*const anyopaque, b: ?*const anyopaque) callconv(.c) c_int {
    const x = @as(*const u64, @ptrCast(@alignCast(a))).*;
    const y = @as(*const u64, @ptrCast(@alignCast(b))).*;
    return @as(c_int, @intFromBool(x > y)) - @as(c_int, @intFromBool(x < y));
}

const Args = struct { argc: usize, argv: [*][*:0]u8, rc: c_int = 2 };

fn workloadError(path: [*:0]const u8, reason: [*:0]const u8) c_int {
    _ = c.fprintf(c.stderr, "Cannot load workload %s (%s)\n", path, reason);
    return 2;
}

fn run(args: *Args) c_int {
    var destination: ?[*:0]const u8 = null;
    var profile = false;
    var path: ?[*:0]const u8 = null;
    var mode: [*:0]const u8 = "warm";
    var min: c_long = 15;
    var max: c_long = 200;
    var warm: c_long = 20;
    var target: c_long = 1500;
    var i: usize = 1;
    while (i < args.argc) : (i += 2) {
        if (i + 1 >= args.argc) return 2;
        const k = args.argv[i];
        const v = args.argv[i + 1];
        if (eq(k, "--workload")) {
            path = v;
        } else if (eq(k, "--trace") or eq(k, "--trace-profile")) {
            if (destination != null) return 2;
            destination = v;
            profile = eq(k, "--trace-profile");
        } else if (eq(k, "--engine")) {
            if (!eq(v, trace.ENGINE)) return 2;
        } else if (eq(k, "--mode")) {
            mode = v;
        } else if (eq(k, "--tier")) {
            if (eq(v, "0")) {
                host.tier = .t0;
            } else if (eq(v, "1")) {
                host.tier = .t1;
            } else if (!eq(v, "adaptive")) return 2;
        } else {
            var end: [*:0]const u8 = v;
            const x = c.strtol(v, &end, 10);
            if (end[0] != 0 or end == v or x < 0 or x > 10000000) return 2;
            if (eq(k, "--warmup")) {
                warm = x;
            } else if (eq(k, "--min-samples")) {
                min = x;
            } else if (eq(k, "--max-samples")) {
                max = x;
            } else if (eq(k, "--target-ms")) {
                target = x;
            } else return 2;
        }
    }
    const cold = eq(mode, "cold");
    if (path == null or (!cold and !eq(mode, "warm")) or min < 1 or max < min) return 2;
    var err: [*:0]const u8 = "";
    var doc = json.parseFile(path.?, &err) orelse return workloadError(path.?, err);
    defer doc.deinit();
    const root = doc.root;
    const fork = json.str(get(root, "hardfork")) orelse return workloadError(path.?, "expected a hardfork string");
    if (!std.mem.eql(u8, fork, "CANCUN") and !std.mem.eql(u8, fork, "PRAGUE") and !std.mem.eql(u8, fork, "OSAKA")) {
        const fork_json = json.write(get(root, "hardfork")) orelse c.abort();
        defer c.free(fork_json);
        _ = c.fprintf(c.stderr, "Workload %s uses unsupported hardfork %s. Choose CANCUN, PRAGUE or OSAKA\n", path.?, fork_json);
        return 2;
    }
    if (json.str(get(root, "name")) == null) return workloadError(path.?, "expected a name string");
    if (get(root, "tx") == null) return workloadError(path.?, "missing tx");
    if (get(root, "accounts") == null) return workloadError(path.?, "missing accounts");
    const limit: Gas = @intCast(field(get(root, "tx"), "gas_limit"));
    analysis.init();
    if (destination) |d| {
        const out = if (eq(d, "-")) c.stdout else c.fopen(d, "w") orelse {
            c.perror(d);
            return 1;
        };
        var rc = runTrace(out, root, mode, cold, profile, limit);
        if (c.ferror(out) != 0) rc = 1;
        if (c.fclose(out) != 0) rc = 1;
        return rc;
    }
    var cache: World = undefined;
    const ref = prime(&cache, root, limit, cold);
    const samples: [*]u64 = @ptrCast(@alignCast(c.calloc(@intCast(max), 8) orelse c.abort()));
    var n: usize = 0;
    var total: u64 = 0;
    var k: c_long = -warm;
    while (k < max) : (k += 1) {
        var world: World = undefined;
        const frame = setup(&world, root, if (cold) null else &cache);
        if (cold) gx_cache_reset();
        const started = c.now();
        const r = timedCall(&world, frame, limit);
        const dt = c.now() - started;
        if (!same(r, ref)) {
            _ = c.fprintf(c.stderr, "inconsistent execution\n");
            return 1;
        }
        evm.clear(&world.arena);
        if (k >= 0) {
            samples[n] = dt;
            n += 1;
            total += dt;
            if (n >= @as(usize, @intCast(min)) and total >= @as(u64, @intCast(target)) * 1000000) break;
        }
    }
    c.qsort(samples, n, 8, cmpU64);
    const name = json.write(get(root, "name")) orelse c.abort();
    _ = c.printf("{\"status\":\"ok\",\"engine\":\"" ++ trace.ENGINE ++ "\",\"mode\":\"%s\",\"workload\":%s,\"success\":%s,\"gas_used\":%lld,\"output_hex\":\"0x", mode, name, @as([*:0]const u8, if (ref.status == 1) "true" else "false"), limit - ref.gas);
    for (ref.output) |b| _ = c.printf("%02x", @as(c_uint, b));
    const median = @as(f64, @floatFromInt(samples[n / 2] + samples[(n - 1) / 2])) / 2.0;
    const mean = @as(f64, @floatFromInt(total)) / @as(f64, @floatFromInt(n));
    _ = c.printf("\",\"median_ns\":%.1f,\"mean_ns\":%.2f,\"p95_ns\":%llu,\"samples\":%ld}\n", median, mean, samples[(95 * n - 1) / 100], @as(c_long, @intCast(n)));
    c.free(name);
    c.free(samples);
    evm.clear(&cache.arena);
    return 0;
}

fn thread(arg: ?*anyopaque) callconv(.c) ?*anyopaque {
    const args: *Args = @ptrCast(@alignCast(arg));
    args.rc = run(args);
    return null;
}

pub export fn main(argc: c_int, argv: [*][*:0]u8) c_int {
    // The interpreter recurses natively up to EVM call depth 1024.
    var args = Args{ .argc = @intCast(argc), .argv = argv };
    var attr: c.pthread_attr_t = undefined;
    var t: c.pthread_t = undefined;
    if (c.pthread_attr_init(&attr) != 0 or c.pthread_attr_setstacksize(&attr, 1 << 30) != 0) return 2;
    if (c.pthread_create(&t, &attr, thread, &args) != 0) return 2;
    if (c.pthread_join(t, null) != 0) return 2;
    _ = c.fflush(null);
    return args.rc;
}
