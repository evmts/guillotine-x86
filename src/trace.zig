//! Canonical cross-EVM tracing: `--trace` (EIP-3155 NDJSON, one line per
//! opcode) and `--trace-profile` (dispatch, tier and fusion counters).
//!
//! Nothing here runs unless the bench CLI asks for it. Tracing swaps the
//! Tier 0 loop address in the frame context for the hooked loop and compiles
//! profile schedules with a counting item before every handler, so the normal
//! handlers and the timed loop contain no tracing branch.
const std = @import("std");
const evm = @import("evm.zig");
const host = @import("host.zig");
const analysis = @import("analysis.zig");
const c = evm.c;
const H = analysis.H;
const W = evm.W;

pub const ENGINE = "guillotine-x86";

var steps: ?*c.FILE = null;
var total: u64 = 0;
var tier0: u64 = 0;
var recent: u32 = 0;
var ops: [256]u64 = @splat(0);
var pre: [257]u64 = @splat(0);
var triples: ?[*]u64 = null;
var keys: ?[*]u32 = null;
var used: usize = 0;
var capacity: usize = 0;

const digits = [_][]const u8{ "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32" };
const opnames: [256][*:0]const u8 = blk: {
    var t: [256][*:0]const u8 = @splat("INVALID");
    const named = [_]struct { u8, [*:0]const u8 }{
        .{ 0x00, "STOP" },         .{ 0x01, "ADD" },            .{ 0x02, "MUL" },            .{ 0x03, "SUB" },
        .{ 0x04, "DIV" },          .{ 0x05, "SDIV" },           .{ 0x06, "MOD" },            .{ 0x07, "SMOD" },
        .{ 0x08, "ADDMOD" },       .{ 0x09, "MULMOD" },         .{ 0x0a, "EXP" },            .{ 0x0b, "SIGNEXTEND" },
        .{ 0x10, "LT" },           .{ 0x11, "GT" },             .{ 0x12, "SLT" },            .{ 0x13, "SGT" },
        .{ 0x14, "EQ" },           .{ 0x15, "ISZERO" },         .{ 0x16, "AND" },            .{ 0x17, "OR" },
        .{ 0x18, "XOR" },          .{ 0x19, "NOT" },            .{ 0x1a, "BYTE" },           .{ 0x1b, "SHL" },
        .{ 0x1c, "SHR" },          .{ 0x1d, "SAR" },            .{ 0x1e, "CLZ" },            .{ 0x20, "KECCAK256" },
        .{ 0x30, "ADDRESS" },      .{ 0x31, "BALANCE" },        .{ 0x32, "ORIGIN" },         .{ 0x33, "CALLER" },
        .{ 0x34, "CALLVALUE" },    .{ 0x35, "CALLDATALOAD" },   .{ 0x36, "CALLDATASIZE" },   .{ 0x37, "CALLDATACOPY" },
        .{ 0x38, "CODESIZE" },     .{ 0x39, "CODECOPY" },       .{ 0x3a, "GASPRICE" },       .{ 0x3b, "EXTCODESIZE" },
        .{ 0x3c, "EXTCODECOPY" },  .{ 0x3d, "RETURNDATASIZE" }, .{ 0x3e, "RETURNDATACOPY" }, .{ 0x3f, "EXTCODEHASH" },
        .{ 0x40, "BLOCKHASH" },    .{ 0x41, "COINBASE" },       .{ 0x42, "TIMESTAMP" },      .{ 0x43, "NUMBER" },
        .{ 0x44, "PREVRANDAO" },   .{ 0x45, "GASLIMIT" },       .{ 0x46, "CHAINID" },        .{ 0x47, "SELFBALANCE" },
        .{ 0x48, "BASEFEE" },      .{ 0x49, "BLOBHASH" },       .{ 0x4a, "BLOBBASEFEE" },    .{ 0x50, "POP" },
        .{ 0x51, "MLOAD" },        .{ 0x52, "MSTORE" },         .{ 0x53, "MSTORE8" },        .{ 0x54, "SLOAD" },
        .{ 0x55, "SSTORE" },       .{ 0x56, "JUMP" },           .{ 0x57, "JUMPI" },          .{ 0x58, "PC" },
        .{ 0x59, "MSIZE" },        .{ 0x5a, "GAS" },            .{ 0x5b, "JUMPDEST" },       .{ 0x5c, "TLOAD" },
        .{ 0x5d, "TSTORE" },       .{ 0x5e, "MCOPY" },          .{ 0x5f, "PUSH0" },          .{ 0xf0, "CREATE" },
        .{ 0xf1, "CALL" },         .{ 0xf2, "CALLCODE" },       .{ 0xf3, "RETURN" },         .{ 0xf4, "DELEGATECALL" },
        .{ 0xf5, "CREATE2" },      .{ 0xfa, "STATICCALL" },     .{ 0xfd, "REVERT" },         .{ 0xfe, "INVALID" },
        .{ 0xff, "SELFDESTRUCT" },
    };
    for (named) |n| t[n[0]] = n[1];
    for (1..33) |i| t[0x5f + i] = "PUSH" ++ digits[i];
    for (1..17) |i| {
        t[0x7f + i] = "DUP" ++ digits[i];
        t[0x8f + i] = "SWAP" ++ digits[i];
    }
    for (0..5) |i| t[0xa0 + i] = "LOG" ++ digits[i];
    break :blk t;
};
const fusion: [H.COUNT]?[*:0]const u8 = blk: {
    var t: [H.COUNT]?[*:0]const u8 = @splat(null);
    for (analysis.BINOP_NAMES, 0..) |n, i| {
        t[H.BIN + 4 * i] = "PUSH_" ++ n;
        t[H.BIN + 4 * i + 1] = "DUP_" ++ n;
        t[H.BIN + 4 * i + 2] = "SWAP_" ++ n;
        t[H.BIN + 4 * i + 3] = "PUSH_SWAP1_" ++ n;
    }
    t[H.POPN] = "POP_RUN";
    t[H.JUMP_S] = "PUSH_JUMP";
    t[H.JUMPI_S] = "PUSH_JUMPI";
    t[H.ISZERO_JUMPI] = "ISZERO_PUSH_JUMPI";
    t[H.LT_JUMPI] = "LT_PUSH_JUMPI";
    t[H.GT_JUMPI] = "GT_PUSH_JUMPI";
    t[H.EQ_JUMPI] = "EQ_PUSH_JUMPI";
    t[H.MASK160] = "AND_MASK160";
    t[H.DUP2_MSTORE] = "DUP2_MSTORE";
    t[H.PUSH_MLOAD] = "PUSH_MLOAD";
    t[H.PUSH_MSTORE] = "PUSH_MSTORE";
    t[H.MLOAD_PUSH_SAR] = "MLOAD_PUSH_SAR";
    t[H.DUP_ADD_MLOAD] = "DUP_ADD_MLOAD";
    t[H.DUP1_SWAP2_MUL] = "DUP1_SWAP2_MUL";
    t[H.DUP1_SWAP2_ADD] = "DUP1_SWAP2_ADD";
    t[H.DUP_DUP_LT_JUMPI] = "DUP_DUP_LT_PUSH_JUMPI";
    t[H.DUP_DUP_GT_JUMPI] = "DUP_DUP_GT_PUSH_JUMPI";
    t[H.DUP_DUP_EQ_JUMPI] = "DUP_DUP_EQ_PUSH_JUMPI";
    t[H.PUSH_SWAP1_DIV] = "PUSH_SWAP1_DIV";
    t[H.SWAP1_POP] = "SWAP1_POP";
    t[H.COUNTDOWN] = "SWAP_PUSH_SWAP1_SUB_DUP1_SWAP_SWAP1_PUSH_JUMPI";
    t[H.DUP_SHIFT_XOR] = "DUP1_PUSH_SHIFT_XOR";
    t[H.WIDE_ADD] = "PUSH_WIDE_ADD";
    t[H.WIDE_AND] = "PUSH_WIDE_AND";
    t[H.WIDE_OR] = "PUSH_WIDE_OR";
    t[H.WIDE_XOR] = "PUSH_WIDE_XOR";
    t[H.DUP_ISZERO_JUMPI] = "DUP_ISZERO_PUSH_JUMPI";
    t[H.MUL_ADD] = "MUL_ADD";
    t[H.PUSH_PUSH] = "PUSH_PUSH";
    t[H.SWAP_POP] = "SWAP_POP";
    for (analysis.BINOP_NAMES, 0..) |n, i| {
        t[H.WBIN + 2 * i] = "PUSH_WIDE_" ++ n;
        t[H.WBIN + 2 * i + 1] = "PUSH_WIDE_SWAP1_" ++ n;
    }
    break :blk t;
};

fn recordOp(op: u8) void {
    ops[op] += 1;
    recent = ((recent << 8) | op) & 0xffffff;
    total += 1;
    // Only visit the populated counters at output time. The sparse calloc
    // need never fault in pages for trigrams absent from this transaction.
    if (total > 2) {
        const t = triples.?;
        t[recent] += 1;
        if (t[recent] == 1) {
            if (used == capacity) {
                capacity = if (capacity != 0) capacity * 2 else 256;
                keys = @ptrCast(@alignCast(c.realloc(keys, capacity * 4) orelse c.abort()));
            }
            keys.?[used] = recent;
            used += 1;
        }
    }
}

fn hook(cx: *host.Ctx, sp: [*]W) void {
    const pc = cx.pc;
    if (pc >= cx.code_len) return;
    const op = cx.code[pc];
    switch (host.mode) {
        .steps => {
            const f = steps.?;
            const base: [*]W = @ptrFromInt(cx.bias + 32);
            const n = (@intFromPtr(sp) - cx.bias) / 32;
            _ = c.fprintf(f, "{\"step\":%llu,\"pc\":%llu,\"op\":%u,\"opName\":\"%s\",\"gas\":%lld,\"gasCost\":%u,\"depth\":%d,\"stack\":[", total, pc, @as(c_uint, op), opnames[op], cx.gas, @as(c_uint, analysis.t0tab[cx.fork][op].cost), @as(c_int, cx.depth + 1));
            total += 1;
            for (0..n) |i| {
                const v = base[i].l;
                var j: usize = 3;
                while (j != 0 and v[j] == 0) j -= 1;
                _ = c.fprintf(f, if (i != 0) ",\"0x%llx" else "\"0x%llx", v[j]);
                while (j != 0) {
                    j -= 1;
                    _ = c.fprintf(f, "%016llx", v[j]);
                }
                _ = c.fputc('"', f);
            }
            _ = c.fprintf(f, "],\"memSize\":%llu,\"refund\":%lld,\"tier\":0}\n", cx.mem_size, cx.world.refund);
        },
        .raw => recordOp(op),
        .dispatch => {
            // A JUMPDEST that falls into a compiled block is charged and
            // counted by that block's header instead.
            if (op == 0x5b and cx.map != null and cx.map.?[pc] < analysis.SEEN and cx.gas >= 1) return;
            cx.in_tier1 = 0;
            host.gx_prof.dispatches += 1;
            tier0 += 1;
        },
        .none => {},
    }
}
fn preHook(id: u32) void {
    if (host.mode == .dispatch) pre[id] += 1;
}

/// Begin a traced run: step lines to `out`, or dispatch counting when null.
pub fn start(out: ?*c.FILE) void {
    steps = out;
    total = 0;
    tier0 = 0;
    recent = 0;
    ops = @splat(0);
    pre = @splat(0);
    host.gx_prof = .{};
    analysis.stat_blocks = 0;
    analysis.stat_compile_ns = 0;
    analysis.stat_proofs = 0;
    host.step_hook = hook;
    host.pre_hook = preHook;
    if (out != null) {
        host.mode = .steps;
        analysis.profiling = false;
    } else {
        host.mode = .dispatch;
        analysis.profiling = true;
        if (triples == null) triples = @ptrCast(@alignCast(c.calloc(1 << 24, 8) orelse c.abort()));
    }
}
/// A separate raw pass counts every logical opcode, even if a scheduled
/// block fails its up-front gas or stack check before reaching that opcode.
pub fn raw() void {
    host.mode = .raw;
    analysis.profiling = false;
}
pub fn stop() void {
    host.mode = .none;
    analysis.profiling = false;
}

fn ranking(f: *c.FILE, counts: [*]const u64, n: usize, kind: enum { opcode, fusion, trigram }) void {
    const LIMIT = 20;
    var top: [LIMIT]usize = undefined;
    var have: usize = 0;
    const size = if (kind == .trigram) used else n;
    for (0..size) |k| {
        const i: usize = if (kind == .trigram) keys.?[k] else k;
        if (counts[i] == 0) continue;
        if (kind == .fusion and fusion[i] == null) continue;
        var j = have;
        while (j != 0 and counts[top[j - 1]] < counts[i]) {
            if (j < LIMIT) top[j] = top[j - 1];
            j -= 1;
        }
        if (j < LIMIT) top[j] = i;
        if (have < LIMIT) have += 1;
    }
    _ = c.fputc('[', f);
    for (0..have) |j| {
        const i = top[j];
        _ = c.fputs(if (j != 0) ",[\"" else "[\"", f);
        switch (kind) {
            .opcode => _ = c.fputs(opnames[i], f),
            .fusion => _ = c.fputs(fusion[i].?, f),
            .trigram => _ = c.fprintf(f, "%s,%s,%s", opnames[i >> 16], opnames[(i >> 8) & 255], opnames[i & 255]),
        }
        _ = c.fprintf(f, "\",%llu]", counts[i]);
    }
    _ = c.fputc(']', f);
}

fn field(f: *c.FILE, comptime name: [*:0]const u8, v: u64) void {
    _ = c.fprintf(f, ",\"%s\":%llu", name, v);
}

/// Write the summary record (step trace) or the profile object.
pub fn finish(f: *c.FILE, name: [*:0]const u8, mode: [*:0]const u8, r: evm.Result, limit: evm.Gas, wall: u64) void {
    const stepping = steps != null;
    if (stepping) {
        _ = c.fputs("{\"summary\":true,", f);
    } else {
        _ = c.fprintf(f, "{\"schema_version\":1,\"mode\":\"%s\",", mode);
    }
    _ = c.fprintf(f, "\"engine\":\"" ++ ENGINE ++ "\",\"workload\":%s,\"success\":%s,\"gas_used\":%lld,\"output_hex\":\"0x", name, @as([*:0]const u8, if (r.status == 1) "true" else "false"), limit - r.gas);
    for (r.output) |b| _ = c.fprintf(f, "%02x", @as(c_uint, b));
    _ = c.fputc('"', f);
    if (stepping) {
        field(f, "steps", total);
    } else {
        field(f, "wall_ns", wall);
        field(f, "total_evm_ops", total);
        field(f, "total_dispatches", host.gx_prof.dispatches);
        field(f, "tier0_ops", tier0);
        field(f, "tier1_ops", total -| tier0);
        field(f, "tier_promotions", host.gx_prof.promotions);
        field(f, "blocks_compiled", analysis.stat_blocks);
        field(f, "compile_ns", analysis.stat_compile_ns);
        field(f, "jumpdest_proofs", analysis.stat_proofs);
        field(f, "sload_count", ops[0x54]);
        field(f, "sstore_count", ops[0x55]);
        field(f, "tload_count", ops[0x5c]);
        field(f, "tstore_count", ops[0x5d]);
        field(f, "keccak_count", ops[0x20]);
        field(f, "call_count", ops[0xf1] + ops[0xf2] + ops[0xf4] + ops[0xfa]);
        field(f, "create_count", ops[0xf0] + ops[0xf5]);
        field(f, "log_count", ops[0xa0] + ops[0xa1] + ops[0xa2] + ops[0xa3] + ops[0xa4]);
        _ = c.fputs(",\"precompile_calls\":{", f);
        for (1..257) |i| {
            if (i <= 17 or i == 256) _ = c.fprintf(f, if (i == 1) "\"0x%02x\":%llu" else ",\"0x%02x\":%llu", @as(c_uint, @intCast(i)), pre[i]);
        }
        _ = c.fputs("},\"top_opcodes\":", f);
        ranking(f, &ops, 256, .opcode);
        _ = c.fputs(",\"top_fusions\":", f);
        ranking(f, &host.gx_prof.counts, H.COUNT, .fusion);
        _ = c.fputs(",\"top_trigrams\":", f);
        ranking(f, triples.?, 1 << 24, .trigram);
    }
    _ = c.fputs("}\n", f);
    stop();
}
