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
    return @alignCast(allocAligned(a, bytes, 64));
}

/// Bump-allocate `bytes` at alignment `al` (16 or 64). Sizes round up to 16
/// bytes, so small records (accounts, JSON values) do not pad to 64.
fn allocAligned(a: *Arena, bytes: usize, comptime al: usize) [*]u8 {
    if (bytes > std.math.maxInt(usize) / 4) c.abort();
    const n = (bytes + 15) & ~@as(usize, 15);
    var ch = a.head;
    if (ch != null and al > 16) ch.?.used = (ch.?.used + al - 1) & ~(al - 1);
    if (ch == null or n > ch.?.size -| ch.?.used) {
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
    return p;
}

/// One record at 16-byte alignment.
pub fn create(a: *Arena, comptime T: type) *T {
    comptime std.debug.assert(@alignOf(T) <= 16);
    return @ptrCast(@alignCast(allocAligned(a, @sizeOf(T), 16)));
}

/// A new zeroed slot. Slots stay 64-byte aligned (192 bytes apart): the key
/// and value then share one cache line and the transient word another, which
/// measurably beats packing them 144 bytes apart.
fn newSlot(a: *Arena) *Slot {
    const s: *Slot = @ptrCast(@alignCast(allocAligned(a, @sizeOf(Slot), 64)));
    if (@intFromPtr(s) >> 48 != 0) c.abort();
    s.* = std.mem.zeroes(Slot);
    return s;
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
    return loadWord(&wide);
}
/// Read 32 big-endian bytes, one 64-bit byte swap per limb.
pub inline fn loadWord(p: *const [32]u8) U {
    var l: [4]u64 = undefined;
    inline for (0..4) |i| l[3 - i] = std.mem.readInt(u64, p[8 * i ..][0..8], .big);
    return @bitCast(l);
}
pub inline fn store(p: *[32]u8, x: U) void {
    storeW(p, &W.of(x));
}
/// Write a word as 32 big-endian bytes, one 64-bit byte swap per limb.
pub inline fn storeW(p: *[32]u8, x: *const W) void {
    inline for (0..4) |i| std.mem.writeInt(u64, p[8 * i ..][0..8], x.l[3 - i], .big);
}
/// The number of zero bytes in `b`, 32 bytes per step. Calldata gas and the
/// EIP-7623 floor are linear in it.
pub fn zeroBytes(b: []const u8) usize {
    const V = @Vector(32, u8);
    var n: usize = 0;
    var i: usize = 0;
    while (i + 32 <= b.len) : (i += 32) {
        const v: V = b[i..][0..32].*;
        n += @popCount(@as(u32, @bitCast(v == @as(V, @splat(0)))));
    }
    for (b[i..]) |x| n += @intFromBool(x == 0);
    return n;
}
/// EIP-7623 floor gas of a transaction with calldata `b`.
pub fn floorGas(b: []const u8) i64 {
    const z = zeroBytes(b);
    return @intCast(21000 + 10 * z + 40 * (b.len - z));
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
    return loadWord(&out);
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

/// A Tier 1 schedule for one piece of code. It is compiled for one hardfork
/// (opcode validity and gas differ between forks) and is only reused when the
/// fork and the profiling mode match. Schedule items patch themselves as
/// static jumps resolve, so a schedule belongs to one thread.
pub const Schedule = extern struct {
    items: [*]u64,
    cap: usize,
    map: [*]u32,
    count: u32,
    fork: u32,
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
    table: ?[*]u64, // tagged slot pointers, see slotLookup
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

/// One line of the thread's slot memo: the tag of the (world, account) pair
/// that wrote it, and the slot it caches.
pub const Memo = extern struct { tag: u64, entry: ?*Slot };

/// One EVM memory buffer. Buffers are malloc'd, live on a per-thread free
/// list and are reused by later frames, worlds and transactions.
pub const Scratch = extern struct { next: ?*Scratch, memory: ?[*]u8, capacity: usize };

/// The state one transaction executes against.
///
/// Invariants the rest of the code relies on:
/// - One transaction per world. Warmth, transient storage, storage originals
///   and the refund counter are transaction state and are never reset, so the
///   state-test runner and the benchmark build a fresh world per transaction.
/// - One thread per world. The journal, the log buffer, EVM memory buffers,
///   the slot memo and compiled schedules live in thread-local storage or are
///   patched in place without synchronization. A world must be created, used
///   and cleared on the same thread.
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
    // Unused: the slot memo moved to thread-local storage (see `slot`). The
    // gap keeps the journal offsets the assembly uses.
    reserved: [1024]u8, // 0x140
    /// The journal and the log buffer are the thread's persistent buffers,
    /// bound by `beginTx`. They stay valid until another world starts a
    /// transaction on the same thread.
    journal: [*]Undo, // 0x540
    undo: usize, // 0x548
    journal_capacity: usize, // 0x550
    refund: i64, // 0x558
    arena: Arena,
    accounts: [1024]?*Account,
    /// Memo epoch of this world (bits 48..63 of every memo tag), valid while
    /// memo_period equals the thread's period. Zero forces a fresh epoch.
    memo_epoch: u64,
    memo_period: u64,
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
    /// The RLP log list body of the last transaction. Valid until another
    /// world starts a transaction on this thread.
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
    std.debug.assert(@offsetOf(World, "reserved") == 0x140);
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
    // Memo tags keep the account address in the low 48 bits.
    if (@intFromPtr(a) >> 48 != 0) c.abort();
    a.* = std.mem.zeroes(Account);
    a.addr.set(addr);
    a.next = p.*;
    p.* = a;
    return a;
}

// ---- Storage tables ------------------------------------------------------
// Each account maps keys to slots with a linear-probing table of tagged
// pointers: the slot address in the low 48 bits and the low 16 bits of the
// key's hash above it. A probe that meets another key compares the tags and
// almost never dereferences that key's slot, and a rehash recomputes home
// positions from the tags alone while the table has at most 2^16 cells.
// Zero is an empty cell. Tables stay at most half full. Slots never move, so
// journal and memo pointers stay valid.
const PTR_MASK: u64 = (1 << 48) - 1;
inline fn tagOf(h: usize) u64 {
    return @as(u64, h & 0xffff) << 48;
}
pub inline fn slotOf(e: u64) *Slot {
    return @ptrFromInt(e & PTR_MASK);
}

/// The slot at table index i, if any.
pub inline fn slotAt(a: *const Account, i: usize) ?*Slot {
    const e = a.table.?[i];
    return if (e == 0) null else slotOf(e);
}

/// Re-insert entry e into a grown table (all keys distinct).
fn insert(a: *Account, e: u64) void {
    const mask = a.cap - 1;
    var i: usize = if (mask <= 0xffff) @intCast((e >> 48) & mask) else hashWord(slotOf(e).k.get()) & mask;
    const table = a.table.?;
    while (table[i] != 0) i = (i + 1) & mask;
    table[i] = e;
}

/// The table index holding key k, or the empty index where it would go.
inline fn probe(a: *const Account, k: U, h: usize) usize {
    const mask = a.cap - 1;
    const tag = tagOf(h);
    var i = h & mask;
    const table = a.table.?;
    while (table[i] != 0) : (i = (i + 1) & mask) {
        const e = table[i];
        if (e & ~PTR_MASK == tag and slotOf(e).k.get() == k) break;
    }
    return i;
}

pub fn slotLookup(w: *World, a: *Account, k: U) *Slot {
    const h = hashWord(k);
    var i: usize = 0;
    if (a.cap != 0) {
        i = probe(a, k, h);
        if (a.table.?[i] != 0) return slotOf(a.table.?[i]);
    }
    if (a.count * 2 >= a.cap) {
        const old = a.table;
        const n = a.cap;
        a.cap = if (n != 0) 2 * n else 16;
        const table = allocSlice(&w.arena, u64, a.cap);
        @memset(table, 0);
        a.table = table.ptr;
        for (0..n) |j| {
            if (old.?[j] != 0) insert(a, old.?[j]);
        }
        i = h & (a.cap - 1);
        while (a.table.?[i] != 0) i = (i + 1) & (a.cap - 1);
    }
    const s = newSlot(&w.arena);
    s.k.set(k);
    a.table.?[i] = tagOf(h) | @intFromPtr(s);
    a.count += 1;
    return s;
}

/// Find an existing slot without creating one.
pub fn slotFind(a: *Account, k: U) ?*Slot {
    if (a.cap == 0) return null;
    const e = a.table.?[probe(a, k, hashWord(k))];
    return if (e == 0) null else slotOf(e);
}

// ---- Slot memo -------------------------------------------------------------
// A direct-mapped cache of recently used slots, shared by every world on the
// thread and probed inline by the assembly (`MEMO_PROBE`). It is never
// cleared per world. Instead each line carries a tag
//     tag = epoch << 48 | address of the Account
// where `epoch` is handed to exactly one world per memo period. When the
// 16-bit epoch counter runs out, the whole memo is cleared and a new period
// starts; worlds from an older period draw a fresh epoch on their next use.
// So every line in the memo was written in the current period by the one
// live world owning its epoch, about an account of that world (accounts are
// never freed while their world lives), and a probe can never match a line
// written by another world or for another account. Exact, not probabilistic.
pub const MEMO_LINES = 1024;
pub const MEMO_SHIFT = 64 - 10;
threadlocal var memo: [MEMO_LINES]Memo = std.mem.zeroes([MEMO_LINES]Memo);
threadlocal var memo_next: u64 = 0;
threadlocal var memo_period: u64 = 1;

pub fn memoBase() [*]Memo {
    return &memo;
}

/// The memo tag of `a` in `w`.
pub inline fn memoTag(w: *World, a: *Account) u64 {
    if (w.memo_period != memo_period) newEpoch(w);
    return w.memo_epoch << 48 | @intFromPtr(a);
}
fn newEpoch(w: *World) void {
    if (memo_next == 0xffff) {
        @memset(&memo, std.mem.zeroes(Memo));
        memo_period += 1;
        memo_next = 0;
    }
    memo_next += 1;
    w.memo_epoch = memo_next;
    w.memo_period = memo_period;
}

/// The memo line for `key` under `tag`. The mix must match `MEMO_PROBE` in
/// src/asm/vm.inc.
pub inline fn memoLine(tag: u64, key: U) *Memo {
    const k: [4]u64 = @bitCast(key);
    const mix = k[0] ^ std.math.rotl(u64, k[1], 17) ^ std.math.rotl(u64, k[2], 31) ^
        std.math.rotl(u64, k[3], 47) ^ tag;
    return &memo[@intCast((mix *% 0x9e3779b97f4a7c15) >> MEMO_SHIFT)];
}

/// Find or create a storage slot through the memo.
pub fn slot(w: *World, a: *Account, key: U) *Slot {
    return slotTagged(w, a, memoTag(w, a), key);
}

/// `slot` with the memo tag of `a` already known (a frame's Ctx.mtag).
pub inline fn slotTagged(w: *World, a: *Account, tag: u64, key: U) *Slot {
    const m = memoLine(tag, key);
    if (m.tag == tag) {
        if (m.entry.?.k.get() == key) return m.entry.?;
    }
    const s = slotLookup(w, a, key);
    m.tag = tag;
    m.entry = s;
    return s;
}

/// Find a slot through the memo without creating one.
pub fn slotPeek(w: *World, a: *Account, key: U) ?*Slot {
    return slotPeekTagged(a, memoTag(w, a), key);
}
pub inline fn slotPeekTagged(a: *Account, tag: u64, key: U) ?*Slot {
    const m = memoLine(tag, key);
    if (m.tag == tag) {
        if (m.entry.?.k.get() == key) return m.entry.?;
    }
    const s = slotFind(a, key) orelse return null;
    m.tag = tag;
    m.entry = s;
    return s;
}

// ---- Per-thread transaction buffers ----------------------------------------
// The journal and the flat log buffer grow once per thread and are reused by
// every later transaction, instead of doubling through each world's arena.
threadlocal var tx_journal: ?[*]Undo = null;
threadlocal var tx_journal_cap: usize = 0;
threadlocal var tx_logs: ?[*]u8 = null;
threadlocal var tx_logs_cap: usize = 0;

/// Start a top-level transaction on `w`: bind the thread's journal and log
/// buffers, empty. Nothing journaled before a transaction is ever reverted,
/// and a world's logs are those of its last transaction.
pub fn beginTx(w: *World) void {
    w.undo = 0;
    w.journal_capacity = 0;
    if (tx_journal) |j| {
        w.journal = j;
        w.journal_capacity = tx_journal_cap;
    }
    w.logs_n = 0;
    w.logs_p = tx_logs;
    w.log_capacity = tx_logs_cap;
}

fn growBuffer(old: ?*anyopaque, bytes: usize) *anyopaque {
    return c.realloc(old, bytes) orelse c.abort();
}

/// Make room for at least one more journal entry.
pub fn journalGrow(w: *World) void {
    if (w.undo == 0 and tx_journal != null and tx_journal_cap != 0) {
        w.journal = tx_journal.?;
        w.journal_capacity = tx_journal_cap;
        return;
    }
    // A journal with entries is the thread's buffer (see beginTx).
    if (w.undo != 0 and w.journal != tx_journal.?) c.abort();
    const cap: usize = if (w.undo != 0) 2 * w.undo else 1024;
    const j: [*]Undo = @ptrCast(@alignCast(growBuffer(tx_journal, cap * @sizeOf(Undo))));
    tx_journal = j;
    tx_journal_cap = cap;
    w.journal = j;
    w.journal_capacity = cap;
}

/// Make room for `extra` more log bytes.
pub fn logReserve(w: *World, extra: usize) void {
    if (w.logs_n + extra <= w.log_capacity) return;
    if (w.logs_n != 0 and w.logs_p != tx_logs) c.abort();
    if (w.logs_n + extra > tx_logs_cap) {
        tx_logs_cap = @max(4096, 2 * (w.logs_n + extra));
        tx_logs = @ptrCast(growBuffer(tx_logs, tx_logs_cap));
    }
    w.logs_p = tx_logs;
    w.log_capacity = tx_logs_cap;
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
    /// The caller's account, when the caller already resolved it.
    from: ?*Account = null,
    /// First free word of the thread's EVM stack. Null starts at the base.
    stack: ?[*]W = null,
};

/// status: 1 success, 0 failure, -1 revert.
pub const Result = struct {
    status: i32 = 0,
    gas: Gas = 0,
    output: []const u8 = &[_]u8{},
};
