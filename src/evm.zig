//! Shared host types. Every struct the assembly touches is `extern` with
//! offsets asserted below and mirrored in src/asm/defs.inc.
const std = @import("std");
pub const c = @import("c.zig");

pub const U = u256;
pub const Gas = i64;
pub const MASK160: U = (@as(U, 1) << 160) - 1;

/// A 256-bit word as four little-endian limbs, the layout the assembly uses.
pub const W = extern struct {
    l: [4]u64 = .{ 0, 0, 0, 0 },
    pub inline fn get(self: *const W) U {
        return @bitCast(self.l);
    }
    pub inline fn set(self: *W, v: U) void {
        self.l = @bitCast(v);
    }
    pub inline fn of(v: U) W {
        return .{ .l = @bitCast(v) };
    }
};

pub const Fork = enum(u32) {
    Frontier,
    Homestead,
    Tangerine,
    Spurious,
    Byzantium,
    Constantinople,
    Petersburg,
    Istanbul,
    Berlin,
    London,
    Paris,
    Shanghai,
    Cancun,
    Prague,
    Osaka,
};
pub const FORKS = 15;
pub inline fn at(w: *const World, f: Fork) bool {
    return w.fork >= @intFromEnum(f);
}

// ---- Arena ---------------------------------------------------------------
// Freed chunks stay mapped in a per-thread pool, one list per power-of-two
// size class, so a new world reuses pages the last one already faulted in.
const Chunk = extern struct {
    next: ?*Chunk,
    used: usize,
    size: usize,
    pad: [5]usize,
    fn data(self: *Chunk) [*]u8 {
        return @as([*]u8, @ptrCast(self)) + 64;
    }
};
pub const Arena = extern struct { head: ?*Chunk = null };
const CHUNK: usize = 65536;
const CLASSES = 12;
const POOL_LIMIT: usize = 64 << 20;
threadlocal var pool: [CLASSES]?*Chunk = @as([CLASSES]?*Chunk, @splat(null));
threadlocal var pooled: usize = 0;

fn chunk(n: usize) *Chunk {
    var size: usize = CHUNK;
    var k: usize = 0;
    while (size < n) {
        size <<= 1;
        k += 1;
    }
    var ch: *Chunk = undefined;
    if (k < CLASSES and pool[k] != null) {
        ch = pool[k].?;
        pool[k] = ch.next;
        pooled -= size;
    } else {
        ch = @ptrCast(@alignCast(c.aligned_alloc(64, 64 + size) orelse c.abort()));
    }
    ch.used = 0;
    ch.size = size;
    return ch;
}

pub fn alloc(a: *Arena, bytes: usize) [*]align(64) u8 {
    if (bytes > std.math.maxInt(usize) / 4) c.abort();
    const n = (bytes + 63) & ~@as(usize, 63);
    var ch = a.head;
    if (ch == null or n > ch.?.size - ch.?.used) {
        const fresh = chunk(n);
        if (ch != null and n >= CHUNK / 4) {
            // A large block gets its own chunk behind the head, which keeps
            // serving small requests.
            fresh.next = ch.?.next;
            ch.?.next = fresh;
        } else {
            fresh.next = ch;
            a.head = fresh;
        }
        ch = fresh;
    }
    const p = ch.?.data() + ch.?.used;
    ch.?.used += n;
    return @alignCast(p);
}

pub fn create(a: *Arena, comptime T: type) *T {
    return @ptrCast(@alignCast(alloc(a, @sizeOf(T))));
}

pub fn allocSlice(a: *Arena, comptime T: type, n: usize) []T {
    const p: [*]T = @ptrCast(@alignCast(alloc(a, n * @sizeOf(T))));
    return p[0..n];
}

pub fn clear(a: *Arena) void {
    while (a.head) |ch| {
        a.head = ch.next;
        const k: usize = @ctz(ch.size / CHUNK);
        if (k < CLASSES and pooled + ch.size <= POOL_LIMIT) {
            ch.next = pool[k];
            pool[k] = ch;
            pooled += ch.size;
        } else c.free(ch);
    }
}

pub fn dupe(a: *Arena, b: []const u8) []u8 {
    const p = alloc(a, b.len);
    if (b.len != 0) @memcpy(p[0..b.len], b);
    return p[0..b.len];
}

// ---- Words and bytes -----------------------------------------------------
/// Read a big-endian integer of up to 32 bytes.
pub fn load(p: []const u8) U {
    if (p.len > 32) c.abort();
    var wide = @as([32]u8, @splat(0));
    @memcpy(wide[32 - p.len ..], p);
    return std.mem.readInt(U, &wide, .big);
}
pub fn store(p: *[32]u8, x: U) void {
    std.mem.writeInt(U, p, x, .big);
}
pub fn clz(x: U) u32 {
    return @clz(x);
}

fn digit(ch: u8) u8 {
    if (ch >= '0' and ch <= '9') return ch - '0';
    const l = ch | 32;
    if (l >= 'a' and l <= 'f') return l - 'a' + 10;
    _ = c.fprintf(c.stderr, "bad hex digit %d\n", @as(c_int, ch));
    c.exit(2);
}
fn strip(s: []const u8) []const u8 {
    if (s.len >= 2 and s[0] == '0' and (s[1] | 32) == 'x') return s[2..];
    return s;
}
/// Parse a hex string, with or without 0x, into a word.
pub fn hex(s0: []const u8) U {
    var v: U = 0;
    for (strip(s0)) |ch| v = v << 4 | digit(ch);
    return v;
}
/// Decode a hex string into arena bytes.
pub fn decode(a: *Arena, s0: []const u8) []u8 {
    const s = strip(s0);
    const out = alloc(a, (s.len + 1) / 2);
    var i: usize = 0;
    var j: usize = 0;
    if (s.len % 2 == 1) {
        out[0] = digit(s[0]);
        i = 1;
        j = 1;
    }
    while (j < s.len) : (j += 2) {
        out[i] = digit(s[j]) * 16 + digit(s[j + 1]);
        i += 1;
    }
    return out[0..i];
}

// ---- Keccak (raw assembly) -----------------------------------------------
pub extern fn gx_keccak256(data: [*]const u8, len: usize, out: *[32]u8) callconv(.c) void;
pub fn keccak(b: []const u8) U {
    var out: [32]u8 = undefined;
    gx_keccak256(b.ptr, b.len, &out);
    return std.mem.readInt(U, &out, .big);
}
pub const EMPTY_HASH: U = 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470;

// ---- State ---------------------------------------------------------------
pub const Slot = extern struct {
    k: W, // 0x00
    v: W, // 0x20
    original: W, // 0x40
    transient: W, // 0x60
    warm: bool, // 0x80
};

pub const Schedule = extern struct {
    items: [*]u64,
    cap: usize,
    map: [*]u32,
    count: u32,
    profile: bool,
};

pub const Bytes = extern struct {
    p: [*]const u8 = undefined,
    n: usize = 0,
    pub inline fn slice(self: Bytes) []const u8 {
        return if (self.n == 0) &[_]u8{} else self.p[0..self.n];
    }
    pub inline fn of(b: []const u8) Bytes {
        return .{ .p = b.ptr, .n = b.len };
    }
};

pub const Account = extern struct {
    addr: W, // 0x00
    balance: W, // 0x20
    nonce: u64, // 0x40
    code: Bytes, // 0x48
    table: ?[*]?*Slot,
    cap: usize,
    count: usize,
    exists: bool,
    warm: bool,
    created: bool,
    destroyed: bool,
    touched: bool,
    // Heat counts calls and backward jumps until the code earns a schedule.
    heat: u32,
    schedule: ?*Schedule,
    // The cached hash is valid while hashed_code still equals code.p.
    hashed_code: ?[*]const u8,
    code_hash: W,
    next: ?*Account,
};

/// Index checkpoints survive growth of the contiguous journal.
pub const Undo = extern struct {
    p: [*]u8, // 0x00
    bytes: [32]u8, // 0x08
    n: u8, // 0x28
};

pub const Memo = extern struct { owner: ?*Account, entry: ?*Slot };

pub const Scratch = extern struct { next: ?*Scratch, memory: ?[*]u8, capacity: usize };

pub const World = extern struct {
    origin: W, // 0x000
    price: W, // 0x020
    coinbase: W, // 0x040
    time: W, // 0x060
    number: W, // 0x080
    random: W, // 0x0a0
    limit: W, // 0x0c0
    chain: W, // 0x0e0
    base: W, // 0x100
    blobbase: W, // 0x120
    memo: [64]Memo, // 0x140
    journal: [*]Undo, // 0x540
    undo: usize, // 0x548
    journal_capacity: usize, // 0x550
    refund: i64, // 0x558
    arena: Arena,
    accounts: [1024]?*Account,
    spare: ?*Scratch,
    fork: u32,
    /// 0: BLOCKHASH is zero. 1: EEST synthetic ancestors.
    block_hash_mode: u32,
    hashes: ?[*]W,
    nhashes: usize,
    logs_p: ?[*]u8,
    logs_n: usize,
    log_capacity: usize,

    pub fn init(fork: Fork) World {
        var w = std.mem.zeroes(World);
        w.fork = @intFromEnum(fork);
        return w;
    }
    pub fn logs(w: *const World) []const u8 {
        return if (w.logs_n == 0) &[_]u8{} else w.logs_p.?[0..w.logs_n];
    }
};

comptime {
    std.debug.assert(@offsetOf(Slot, "warm") == 0x80);
    std.debug.assert(@offsetOf(Account, "balance") == 0x20);
    std.debug.assert(@offsetOf(Account, "nonce") == 0x40);
    std.debug.assert(@offsetOf(Account, "code") == 0x48);
    std.debug.assert(@sizeOf(Undo) == 48);
    std.debug.assert(@offsetOf(Undo, "n") == 0x28);
    std.debug.assert(@offsetOf(World, "memo") == 0x140);
    std.debug.assert(@offsetOf(World, "journal") == 0x540);
    std.debug.assert(@offsetOf(World, "undo") == 0x548);
    std.debug.assert(@offsetOf(World, "journal_capacity") == 0x550);
    std.debug.assert(@offsetOf(World, "refund") == 0x558);
}

fn hashWord(k: U) usize {
    const v: [4]u64 = @bitCast(k);
    var h = v[0] ^ v[1] ^ v[2] ^ v[3];
    h = (h ^ (h >> 32)) *% 0xd6e8feb86659fd93;
    return h ^ (h >> 32);
}

pub fn account(w: *World, addr0: U) *Account {
    const addr = addr0 & MASK160;
    const p = &w.accounts[hashWord(addr) & 1023];
    var it = p.*;
    while (it) |a| : (it = a.next) {
        if (a.addr.get() == addr) return a;
    }
    const a = create(&w.arena, Account);
    a.* = std.mem.zeroes(Account);
    a.addr.set(addr);
    a.next = p.*;
    p.* = a;
    return a;
}

// Rehash pointers only. Journal and memo entries keep stable slot addresses.
fn insert(a: *Account, s0: *Slot) void {
    var s = s0;
    const mask = a.cap - 1;
    var i = hashWord(s.k.get()) & mask;
    var distance: usize = 0;
    const table = a.table.?;
    while (table[i]) |other| {
        const theirs = (i -% hashWord(other.k.get())) & mask;
        if (theirs < distance) {
            table[i] = s;
            s = other;
            distance = theirs;
        }
        i = (i + 1) & mask;
        distance += 1;
    }
    table[i] = s;
}

pub fn slotLookup(w: *World, a: *Account, k: U) *Slot {
    var i: usize = 0;
    if (a.cap != 0) {
        const mask = a.cap - 1;
        i = hashWord(k) & mask;
        while (a.table.?[i]) |s| {
            if (s.k.get() == k) return s;
            i = (i + 1) & mask;
        }
    }
    if (a.count * 4 >= a.cap * 3) {
        const old = a.table;
        const n = a.cap;
        a.cap = if (n != 0) 2 * n else 8;
        const table = allocSlice(&w.arena, ?*Slot, a.cap);
        @memset(table, null);
        a.table = table.ptr;
        for (0..n) |j| {
            if (old.?[j]) |s| insert(a, s);
        }
        i = hashWord(k) & (a.cap - 1);
        while (a.table.?[i] != null) i = (i + 1) & (a.cap - 1);
    }
    const s = create(&w.arena, Slot);
    s.* = std.mem.zeroes(Slot);
    s.k.set(k);
    a.table.?[i] = s;
    a.count += 1;
    return s;
}

/// Find or create a storage slot through the 64-line memo the assembly
/// probes inline. The mix must match `MEMO_PROBE` in src/asm/vm.S.
pub fn slot(w: *World, a: *Account, key: U) *Slot {
    const k: [4]u64 = @bitCast(key);
    const mix = k[0] ^ std.math.rotl(u64, k[1], 17) ^ std.math.rotl(u64, k[2], 31) ^
        std.math.rotl(u64, k[3], 47) ^ a.addr.l[0];
    const line: usize = @intCast((mix *% 0x9e3779b97f4a7c15) >> 58);
    const m = &w.memo[line];
    if (m.owner == a) {
        if (m.entry.?.k.get() == key) return m.entry.?;
    }
    const s = slotLookup(w, a, key);
    m.owner = a;
    m.entry = s;
    return s;
}

pub fn journalGrow(w: *World) void {
    w.journal_capacity = if (w.undo != 0) 2 * w.undo else 256;
    const next = allocSlice(&w.arena, Undo, w.journal_capacity);
    if (w.undo != 0) @memcpy(next[0..w.undo], w.journal[0..w.undo]);
    w.journal = next.ptr;
}

/// Journal the current bytes behind `p` (at most 32) before overwriting them.
pub inline fn save(w: *World, p: anytype) void {
    const n = @sizeOf(@TypeOf(p.*));
    comptime std.debug.assert(n <= 32);
    if (w.undo == w.journal_capacity) journalGrow(w);
    const u = &w.journal[w.undo];
    w.undo += 1;
    u.p = @ptrCast(p);
    u.n = n;
    @memcpy(u.bytes[0..n], @as([*]const u8, @ptrCast(p))[0..n]);
}

pub fn revert(w: *World, mark: usize) void {
    while (w.undo > mark) {
        w.undo -= 1;
        const u = &w.journal[w.undo];
        @memcpy(u.p[0..u.n], u.bytes[0..u.n]);
    }
}

pub fn codeHash(a: *Account) U {
    if (a.code.n == 0) return EMPTY_HASH;
    if (a.hashed_code != a.code.p) {
        a.code_hash.set(keccak(a.code.slice()));
        a.hashed_code = a.code.p;
    }
    return a.code_hash.get();
}

pub fn isEmpty(a: *const Account) bool {
    return a.nonce == 0 and a.balance.get() == 0 and a.code.n == 0;
}

pub fn setCode(a: *Account, code: []const u8) void {
    a.code = Bytes.of(code);
    a.schedule = null;
    a.heat = 0;
}

// ---- Frames --------------------------------------------------------------
pub const Frame = struct {
    self: *Account,
    caller: U = 0,
    value: U = 0,
    code: []const u8 = &[_]u8{},
    input: []const u8 = &[_]u8{},
    gas: Gas = 0,
    depth: i32 = 0,
    readonly: bool = false,
    /// The account whose code runs, when the caller already resolved it.
    owner: ?*Account = null,
    /// First free word of the thread's EVM stack. Null starts at the base.
    stack: ?[*]W = null,
};

/// status: 1 success, 0 failure, -1 revert.
pub const Result = struct {
    status: i32 = 0,
    gas: Gas = 0,
    output: []const u8 = &[_]u8{},
};
