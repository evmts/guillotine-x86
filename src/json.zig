//! Minimal JSON DOM for EEST fixtures and bench workloads.
//!
//! A document is parsed from a mutable, NUL-terminated buffer. Strings are
//! unescaped in place and NUL-terminated, so `cstr` works for libc calls.
//! Containers store their children contiguously in an `evm.Arena`; objects
//! store alternating key/value entries. Every accessor accepts a null value,
//! mirroring yyjson, so `num(get(get(v, "a"), "b"))` never needs guards.
//! Reentrant: the only shared state is a thread-local scratch stack.
const std = @import("std");
const evm = @import("evm.zig");
const c = evm.c;

pub const Tag = enum(u8) { null, false, true, uint, real, str, arr, obj };

pub const Value = extern struct {
    tag: Tag,
    /// str: byte length. arr: element count. obj: pair count.
    n: u32 = 0,
    /// str: bytes. arr/obj: children. uint: the value.
    p: usize = 0,

    pub inline fn isObj(v: *const Value) bool {
        return v.tag == .obj;
    }
    pub inline fn isArr(v: *const Value) bool {
        return v.tag == .arr;
    }
    pub inline fn isStr(v: *const Value) bool {
        return v.tag == .str;
    }
    pub inline fn isUint(v: *const Value) bool {
        return v.tag == .uint;
    }
    fn kids(v: *const Value) []const Value {
        const n: usize = if (v.tag == .obj) 2 * @as(usize, v.n) else v.n;
        if (n == 0) return &[_]Value{};
        return @as([*]const Value, @ptrFromInt(v.p))[0..n];
    }
    pub fn str(v: *const Value) ?[]const u8 {
        if (v.tag != .str) return null;
        return @as([*]const u8, @ptrFromInt(v.p))[0..v.n];
    }
    pub fn cstr(v: *const Value) ?[*:0]const u8 {
        if (v.tag != .str) return null;
        return @ptrFromInt(v.p);
    }
    pub fn uint(v: *const Value) u64 {
        return if (v.tag == .uint) v.p else 0;
    }
    pub fn len(v: *const Value) usize {
        return if (v.tag == .arr or v.tag == .obj) v.n else 0;
    }
    /// Array element, or null when out of range or not an array.
    pub fn at(v: *const Value, i: usize) ?*const Value {
        if (v.tag != .arr or i >= v.n) return null;
        return &v.kids()[i];
    }
    /// First value under `key`, or null.
    pub fn get(v: *const Value, key: []const u8) ?*const Value {
        if (v.tag != .obj) return null;
        const k = v.kids();
        var i: usize = 0;
        while (i < k.len) : (i += 2) {
            const s = k[i].str().?;
            if (s.len == key.len and std.mem.eql(u8, s, key)) return &k[i + 1];
        }
        return null;
    }
    /// Array elements; empty for non-arrays.
    pub fn items(v: *const Value) []const Value {
        return if (v.tag == .arr) v.kids() else &[_]Value{};
    }
    /// Object entries in document order; empty for non-objects.
    pub fn pairs(v: *const Value) Pairs {
        return .{ .k = if (v.tag == .obj) v.kids() else &[_]Value{} };
    }
};

pub const Pair = struct {
    /// The key as a value (a string), for `num(pair.k)` on hex keys.
    k: *const Value,
    v: *const Value,
    pub fn key(p: Pair) []const u8 {
        return p.k.str().?;
    }
    pub fn ckey(p: Pair) [*:0]const u8 {
        return p.k.cstr().?;
    }
};

pub const Pairs = struct {
    k: []const Value,
    i: usize = 0,
    pub fn next(it: *Pairs) ?Pair {
        if (it.i >= it.k.len) return null;
        defer it.i += 2;
        return .{ .k = &it.k[it.i], .v = &it.k[it.i + 1] };
    }
};

// ---- Null-tolerant free functions (yyjson style) -------------------------
pub inline fn get(v: ?*const Value, key: []const u8) ?*const Value {
    return if (v) |x| x.get(key) else null;
}
pub inline fn at(v: ?*const Value, i: usize) ?*const Value {
    return if (v) |x| x.at(i) else null;
}
pub inline fn len(v: ?*const Value) usize {
    return if (v) |x| x.len() else 0;
}
pub inline fn str(v: ?*const Value) ?[]const u8 {
    return if (v) |x| x.str() else null;
}
pub inline fn cstr(v: ?*const Value) ?[*:0]const u8 {
    return if (v) |x| x.cstr() else null;
}
pub inline fn isObj(v: ?*const Value) bool {
    return if (v) |x| x.tag == .obj else false;
}
pub inline fn isArr(v: ?*const Value) bool {
    return if (v) |x| x.tag == .arr else false;
}
pub inline fn items(v: ?*const Value) []const Value {
    return if (v) |x| x.items() else &[_]Value{};
}
pub inline fn pairs(v: ?*const Value) Pairs {
    return if (v) |x| x.pairs() else .{ .k = &[_]Value{} };
}
/// An unsigned integer as-is, a string as hex, anything else as 0. This is
/// `num` from guillotine-c's json.h, where `hex(NULL)` is 0.
pub fn num(v: ?*const Value) evm.U {
    const x = v orelse return 0;
    return switch (x.tag) {
        .uint => x.p,
        .str => evm.hex(x.str().?),
        else => 0,
    };
}
/// `num(get(v, key))`.
pub inline fn field(v: ?*const Value, key: []const u8) evm.U {
    return num(get(v, key));
}

// ---- Parser ----------------------------------------------------------------
threadlocal var stack: ?[*]Value = null;
threadlocal var stack_cap: usize = 0;

const Parser = struct {
    s: [*]u8,
    end: [*]u8,
    arena: *evm.Arena,
    top: usize = 0,
    err: [*:0]const u8 = "",

    fn fail(p: *Parser, msg: [*:0]const u8) error{Syntax} {
        p.err = msg;
        return error.Syntax;
    }
    inline fn ws(p: *Parser) void {
        while (true) switch (p.s[0]) {
            ' ', '\t', '\n', '\r' => p.s += 1,
            else => return,
        };
    }
    fn push(p: *Parser, v: Value) void {
        if (p.top == stack_cap) {
            stack_cap = if (stack_cap != 0) 2 * stack_cap else 4096;
            stack = @ptrCast(@alignCast(c.realloc(stack, stack_cap * @sizeOf(Value)) orelse c.abort()));
        }
        stack.?[p.top] = v;
        p.top += 1;
    }
    fn close(p: *Parser, base: usize, tag: Tag, count: usize) Value {
        const n = p.top - base;
        var ptr: usize = 0;
        if (n != 0) {
            const dst = evm.allocSlice(p.arena, Value, n);
            @memcpy(dst, stack.?[base..p.top]);
            ptr = @intFromPtr(dst.ptr);
        }
        p.top = base;
        return .{ .tag = tag, .n = @intCast(count), .p = ptr };
    }

    fn hex4(p: *Parser, q: [*]const u8) !u32 {
        var v: u32 = 0;
        for (0..4) |i| {
            const ch = q[i];
            const d: u32 = switch (ch) {
                '0'...'9' => ch - '0',
                'a'...'f' => ch - 'a' + 10,
                'A'...'F' => ch - 'A' + 10,
                else => return p.fail("bad \\u escape"),
            };
            v = v << 4 | d;
        }
        return v;
    }

    // Cursor is just past the opening quote.
    fn string(p: *Parser) !Value {
        const start = p.s;
        var r = p.s;
        // Fast scan: most strings have no escapes.
        while (r[0] != '"' and r[0] != '\\' and r[0] != 0) r += 1;
        var w = r;
        while (true) {
            const ch = r[0];
            if (ch == '"') break;
            if (ch == 0 and @intFromPtr(r) >= @intFromPtr(p.end)) return p.fail("unterminated string");
            if (ch != '\\') {
                w[0] = ch;
                w += 1;
                r += 1;
                continue;
            }
            const e = r[1];
            r += 2;
            const out: u8 = switch (e) {
                '"' => '"',
                '\\' => '\\',
                '/' => '/',
                'b' => 8,
                'f' => 12,
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => {
                    var cp = try p.hex4(r);
                    r += 4;
                    if (cp >= 0xd800 and cp < 0xdc00 and r[0] == '\\' and r[1] == 'u') {
                        const lo = try p.hex4(r + 2);
                        if (lo >= 0xdc00 and lo < 0xe000) {
                            cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                            r += 6;
                        }
                    }
                    // Unpaired surrogates encode as-is (WTF-8), like lenient readers.
                    if (cp < 0x80) {
                        w[0] = @intCast(cp);
                        w += 1;
                    } else if (cp < 0x800) {
                        w[0] = @intCast(0xc0 | cp >> 6);
                        w[1] = @intCast(0x80 | (cp & 63));
                        w += 2;
                    } else if (cp < 0x10000) {
                        w[0] = @intCast(0xe0 | cp >> 12);
                        w[1] = @intCast(0x80 | (cp >> 6 & 63));
                        w[2] = @intCast(0x80 | (cp & 63));
                        w += 3;
                    } else {
                        w[0] = @intCast(0xf0 | cp >> 18);
                        w[1] = @intCast(0x80 | (cp >> 12 & 63));
                        w[2] = @intCast(0x80 | (cp >> 6 & 63));
                        w[3] = @intCast(0x80 | (cp & 63));
                        w += 4;
                    }
                    continue;
                },
                else => return p.fail("bad escape"),
            };
            w[0] = out;
            w += 1;
        }
        // w <= r, so this may overwrite the closing quote we just read.
        w[0] = 0;
        p.s = r + 1;
        const n = @intFromPtr(w) - @intFromPtr(start);
        if (n > std.math.maxInt(u32)) return p.fail("string too long");
        return .{ .tag = .str, .n = @intCast(n), .p = @intFromPtr(start) };
    }

    fn number(p: *Parser) !Value {
        var r = p.s;
        var v: u64 = 0;
        var real = false;
        if (r[0] == '-') {
            real = true;
            r += 1;
        }
        if (r[0] < '0' or r[0] > '9') return p.fail("bad number");
        while (r[0] >= '0' and r[0] <= '9') : (r += 1) {
            const m = @mulWithOverflow(v, 10);
            const a = @addWithOverflow(m[0], r[0] - '0');
            if (m[1] != 0 or a[1] != 0) real = true;
            v = a[0];
        }
        if (r[0] == '.') {
            real = true;
            r += 1;
            while (r[0] >= '0' and r[0] <= '9') r += 1;
        }
        if (r[0] == 'e' or r[0] == 'E') {
            real = true;
            r += 1;
            if (r[0] == '+' or r[0] == '-') r += 1;
            while (r[0] >= '0' and r[0] <= '9') r += 1;
        }
        p.s = r;
        // Like yyjson: negatives, fractions and u64 overflow are not uints,
        // so `num` reads them as 0.
        return if (real) .{ .tag = .real } else .{ .tag = .uint, .p = v };
    }

    fn lit(p: *Parser, word: []const u8, v: Value) !Value {
        if (@intFromPtr(p.end) - @intFromPtr(p.s) < word.len or !std.mem.eql(u8, p.s[0..word.len], word))
            return p.fail("bad literal");
        p.s += word.len;
        return v;
    }

    fn value(p: *Parser) error{Syntax}!Value {
        p.ws();
        const ch = p.s[0];
        switch (ch) {
            '{' => {
                p.s += 1;
                const base = p.top;
                var count: usize = 0;
                p.ws();
                if (p.s[0] == '}') {
                    p.s += 1;
                    return p.close(base, .obj, 0);
                }
                while (true) {
                    p.ws();
                    if (p.s[0] != '"') return p.fail("expected key");
                    p.s += 1;
                    p.push(try p.string());
                    p.ws();
                    if (p.s[0] != ':') return p.fail("expected ':'");
                    p.s += 1;
                    p.push(try p.value());
                    count += 1;
                    p.ws();
                    if (p.s[0] == ',') {
                        p.s += 1;
                        continue;
                    }
                    if (p.s[0] == '}') {
                        p.s += 1;
                        break;
                    }
                    return p.fail("expected ',' or '}'");
                }
                if (count > std.math.maxInt(u32)) return p.fail("object too large");
                return p.close(base, .obj, count);
            },
            '[' => {
                p.s += 1;
                const base = p.top;
                p.ws();
                if (p.s[0] == ']') {
                    p.s += 1;
                    return p.close(base, .arr, 0);
                }
                while (true) {
                    p.push(try p.value());
                    p.ws();
                    if (p.s[0] == ',') {
                        p.s += 1;
                        continue;
                    }
                    if (p.s[0] == ']') {
                        p.s += 1;
                        break;
                    }
                    return p.fail("expected ',' or ']'");
                }
                if (p.top - base > std.math.maxInt(u32)) return p.fail("array too large");
                return p.close(base, .arr, p.top - base);
            },
            '"' => {
                p.s += 1;
                return p.string();
            },
            't' => return p.lit("true", .{ .tag = .true }),
            'f' => return p.lit("false", .{ .tag = .false }),
            'n' => return p.lit("null", .{ .tag = .null }),
            '-', '0'...'9' => return p.number(),
            else => return p.fail("unexpected character"),
        }
    }
};

pub const Doc = struct {
    arena: evm.Arena = .{},
    /// The malloc'd source buffer when the document owns it.
    buf: ?[*]u8 = null,
    root: *const Value,

    pub fn deinit(d: *Doc) void {
        evm.clear(&d.arena);
        if (d.buf) |b| c.free(b);
        d.buf = null;
    }
};

/// Parse `buf` in place. The byte at `buf.len` must be 0 and stay alive as
/// long as the document. On failure returns null and sets `err`.
pub fn parse(buf: [:0]u8, err: *[*:0]const u8) ?Doc {
    var doc = Doc{ .root = undefined };
    var p = Parser{ .s = buf.ptr, .end = buf.ptr + buf.len, .arena = &doc.arena };
    const v = p.value() catch {
        err.* = p.err;
        evm.clear(&doc.arena);
        return null;
    };
    p.ws();
    if (@intFromPtr(p.s) != @intFromPtr(p.end)) {
        err.* = "trailing characters";
        evm.clear(&doc.arena);
        return null;
    }
    const root = evm.create(&doc.arena, Value);
    root.* = v;
    doc.root = root;
    return doc;
}

/// Read and parse a whole file. The document owns the buffer.
pub fn parseFile(path: [*:0]const u8, err: *[*:0]const u8) ?Doc {
    const f = c.fopen(path, "rb") orelse {
        err.* = "cannot open file";
        return null;
    };
    defer _ = c.fclose(f);
    if (c.fseek(f, 0, 2) != 0) {
        err.* = "cannot seek";
        return null;
    }
    const size = c.ftell(f);
    if (size < 0 or c.fseek(f, 0, 0) != 0) {
        err.* = "cannot seek";
        return null;
    }
    const n: usize = @intCast(size);
    const buf: [*]u8 = @ptrCast(c.malloc(n + 1) orelse c.abort());
    if (n != 0 and c.fread(buf, 1, n, f) != n) {
        c.free(buf);
        err.* = "short read";
        return null;
    }
    buf[n] = 0;
    var doc = parse(buf[0..n :0], err) orelse {
        c.free(buf);
        return null;
    };
    doc.buf = buf;
    return doc;
}

// ---- Writer ------------------------------------------------------------------
const Out = struct {
    p: [*]u8,
    n: usize = 0,
    cap: usize,
    fn put(o: *Out, b: []const u8) void {
        if (o.n + b.len + 1 > o.cap) {
            while (o.n + b.len + 1 > o.cap) o.cap *= 2;
            o.p = @ptrCast(c.realloc(o.p, o.cap) orelse c.abort());
        }
        @memcpy(o.p[o.n..][0..b.len], b);
        o.n += b.len;
    }
};

fn writeString(o: *Out, s: []const u8) void {
    o.put("\"");
    var start: usize = 0;
    for (s, 0..) |ch, i| {
        var esc: [6]u8 = undefined;
        const rep: []const u8 = switch (ch) {
            '"' => "\\\"",
            '\\' => "\\\\",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            8 => "\\b",
            12 => "\\f",
            0...7, 11, 14...31 => blk: {
                const digits = "0123456789abcdef";
                esc = .{ '\\', 'u', '0', '0', digits[ch >> 4], digits[ch & 15] };
                break :blk &esc;
            },
            else => continue,
        };
        o.put(s[start..i]);
        o.put(rep);
        start = i + 1;
    }
    o.put(s[start..]);
    o.put("\"");
}

fn writeValue(o: *Out, v: *const Value) void {
    switch (v.tag) {
        .null, .real => o.put("null"),
        .true => o.put("true"),
        .false => o.put("false"),
        .uint => {
            var b: [24]u8 = undefined;
            const n = c.snprintf(&b, b.len, "%llu", @as(c_ulonglong, v.p));
            o.put(b[0..@intCast(n)]);
        },
        .str => writeString(o, v.str().?),
        .arr => {
            o.put("[");
            for (v.items(), 0..) |*x, i| {
                if (i != 0) o.put(",");
                writeValue(o, x);
            }
            o.put("]");
        },
        .obj => {
            o.put("{");
            var it = v.pairs();
            var first = true;
            while (it.next()) |kv| {
                if (!first) o.put(",");
                first = false;
                writeString(o, kv.key());
                o.put(":");
                writeValue(o, kv.v);
            }
            o.put("}");
        },
    }
}

/// Serialize a value as minified JSON into a malloc'd NUL-terminated string,
/// like `yyjson_val_write`. Returns null for a null input. Caller frees.
/// Reals are not retained by the parser and serialize as `null`.
pub fn write(v: ?*const Value) ?[*:0]u8 {
    const x = v orelse return null;
    var o = Out{ .p = @ptrCast(c.malloc(64) orelse c.abort()), .cap = 64 };
    writeValue(&o, x);
    o.p[o.n] = 0;
    return o.p[0..o.n :0];
}
