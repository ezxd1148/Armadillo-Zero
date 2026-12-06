const std = @import("std");
const record = @import("record");

const Allocator = std.mem.Allocator;

pub const OutBuf = struct {
    pub const flush_bytes = 4096;
    pub const flush_ms = 50;
    pub const cap = 1 << 20;
    /// Upper bound for one encoded out record: 4096 B -> 5464 B base64 plus header.
    const max_record = 6000;

    gpa: Allocator,
    pending: std.ArrayList(u8) = .empty,
    pending_since: u64 = 0,
    out: std.ArrayList(u8) = .empty,
    seq: u64 = 1,

    pub fn init(gpa: Allocator) OutBuf {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *OutBuf) void {
        self.pending.deinit(self.gpa);
        self.out.deinit(self.gpa);
    }

    pub fn addStart(self: *OutBuf, s: record.Start) !void {
        var a = std.Io.Writer.Allocating.init(self.gpa);
        defer a.deinit();
        try record.writeStart(&a.writer, s);
        try self.out.appendSlice(self.gpa, a.written());
    }

    /// At most `flush_bytes` per call, so one `hasRoom()` check bounds the queue at `cap`.
    pub fn addOutput(self: *OutBuf, data: []const u8, now_ms: u64) !void {
        if (data.len > flush_bytes) return error.ChunkTooLarge;
        if (data.len == 0) return;
        if (self.pending.items.len == 0) self.pending_since = now_ms;
        try self.pending.appendSlice(self.gpa, data);
        if (self.pending.items.len >= flush_bytes) {
            try self.emitOut(flush_bytes);
            self.pending_since = now_ms;
        }
    }

    pub fn tick(self: *OutBuf, now_ms: u64) !void {
        if (self.nextDeadlineMs()) |d| if (now_ms >= d) try self.emitOut(self.pending.items.len);
    }

    pub fn addResize(self: *OutBuf, cols: u16, rows: u16, now_ms: u64) !void {
        try self.emitOut(self.pending.items.len);
        var a = std.Io.Writer.Allocating.init(self.gpa);
        defer a.deinit();
        try record.writeResize(&a.writer, self.seq, now_ms, cols, rows);
        try self.out.appendSlice(self.gpa, a.written());
        self.seq += 1;
    }

    pub fn addEnd(self: *OutBuf, exit: ?u8, signal: ?u8, now_ms: u64) !void {
        try self.emitOut(self.pending.items.len);
        var a = std.Io.Writer.Allocating.init(self.gpa);
        defer a.deinit();
        try record.writeEnd(&a.writer, self.seq, now_ms, exit, signal);
        try self.out.appendSlice(self.gpa, a.written());
        self.seq += 1;
    }

    pub fn hasRoom(self: *const OutBuf) bool {
        return self.out.items.len + max_record <= cap;
    }

    pub fn nextDeadlineMs(self: *const OutBuf) ?u64 {
        return if (self.pending.items.len == 0) null else self.pending_since + flush_ms;
    }

    pub fn queued(self: *const OutBuf) []const u8 {
        return self.out.items;
    }

    pub fn consume(self: *OutBuf, n: usize) void {
        self.out.replaceRangeAssumeCapacity(0, n, &.{});
    }

    /// Encode the first `n` pending bytes as one out record (no-op when n == 0).
    fn emitOut(self: *OutBuf, n: usize) !void {
        if (n == 0) return;
        var a = std.Io.Writer.Allocating.init(self.gpa);
        defer a.deinit();
        try record.writeOut(&a.writer, self.seq, self.pending_since, self.pending.items[0..n]);
        try self.out.appendSlice(self.gpa, a.written());
        self.seq += 1;
        self.pending.replaceRangeAssumeCapacity(0, n, &.{});
    }
};

fn expectOut(gpa: Allocator, seq: u64, t: u64, data: []const u8) ![]u8 {
    var a = std.Io.Writer.Allocating.init(gpa);
    errdefer a.deinit();
    try record.writeOut(&a.writer, seq, t, data);
    return a.toOwnedSlice();
}

test "outbuf: coalesces_small_writes" {
    const gpa = std.testing.allocator;
    var b = OutBuf.init(gpa);
    defer b.deinit();
    const ten = "0123456789";
    try b.addOutput(ten, 0);
    try b.addOutput(ten, 10);
    try b.addOutput(ten, 20);
    try std.testing.expectEqual(0, b.queued().len);
    try b.tick(49);
    try std.testing.expectEqual(0, b.queued().len);
    try b.tick(50);
    const want = try expectOut(gpa, 1, 0, ten ++ ten ++ ten);
    defer gpa.free(want);
    try std.testing.expectEqualStrings(want, b.queued());
}

test "outbuf: splits_at_4096" {
    const gpa = std.testing.allocator;
    var b = OutBuf.init(gpa);
    defer b.deinit();
    var data: [10000]u8 = undefined;
    for (&data, 0..) |*c, i| c.* = @intCast(i % 251);
    var off: usize = 0;
    while (off < data.len) : (off += 4096) try b.addOutput(data[off..@min(off + 4096, data.len)], 5);
    const w1 = try expectOut(gpa, 1, 5, data[0..4096]);
    defer gpa.free(w1);
    const w2 = try expectOut(gpa, 2, 5, data[4096..8192]);
    defer gpa.free(w2);
    const want = try std.mem.concat(gpa, u8, &.{ w1, w2 });
    defer gpa.free(want);
    try std.testing.expectEqualStrings(want, b.queued());
    try std.testing.expectEqualSlices(u8, data[8192..], b.pending.items);
}

test "outbuf: rejects_chunk_over_flush_bytes" {
    var b = OutBuf.init(std.testing.allocator);
    defer b.deinit();
    const data = @as([4097]u8, @splat(1));
    try std.testing.expectError(error.ChunkTooLarge, b.addOutput(&data, 0));
    try std.testing.expectEqual(0, b.queued().len);
    try std.testing.expectEqual(0, b.pending.items.len);
}

test "outbuf: bound_holds_near_cap" {
    var b = OutBuf.init(std.testing.allocator);
    defer b.deinit();
    const data = @as([4096]u8, @splat(0xff));
    while (b.hasRoom()) try b.addOutput(&data, 0);
    try std.testing.expect(b.queued().len <= OutBuf.cap);
    try std.testing.expect(b.queued().len > OutBuf.cap - OutBuf.max_record);
}

test "outbuf: resize_flushes_pending_first" {
    const gpa = std.testing.allocator;
    var b = OutBuf.init(gpa);
    defer b.deinit();
    try b.addOutput("hi", 3);
    try b.addResize(100, 30, 9);
    const o = try expectOut(gpa, 1, 3, "hi");
    defer gpa.free(o);
    const want = try std.mem.concat(gpa, u8, &.{ o, "{\"v\":1,\"type\":\"resize\",\"seq\":2,\"t\":9,\"cols\":100,\"rows\":30}\n" });
    defer gpa.free(want);
    try std.testing.expectEqualStrings(want, b.queued());
}

test "outbuf: end_flushes_pending_first" {
    var b = OutBuf.init(std.testing.allocator);
    defer b.deinit();
    try b.addStart(.{ .wall = "w", .user = "u", .tty = false, .cmd = null, .src = null, .cols = 1, .rows = 1 });
    try b.addOutput("hi", 3);
    try b.addEnd(0, null, 9);
    try std.testing.expect(std.mem.endsWith(u8, b.queued(), "{\"v\":1,\"type\":\"end\",\"seq\":2,\"t\":9,\"exit\":0,\"signal\":null}\n"));
    try std.testing.expect(std.mem.indexOf(u8, b.queued(), "\"seq\":1,\"t\":3,\"data\"") != null);
}

test "outbuf: has_room_tracks_cap" {
    var b = OutBuf.init(std.testing.allocator);
    defer b.deinit();
    const data = @as([4096]u8, @splat(0xff));
    try std.testing.expect(b.hasRoom());
    while (b.hasRoom()) try b.addOutput(&data, 0);
    try std.testing.expect(b.queued().len >= OutBuf.cap - 6000);
    b.consume(b.queued().len);
    try std.testing.expect(b.hasRoom());
}

test "outbuf: deadline" {
    var b = OutBuf.init(std.testing.allocator);
    defer b.deinit();
    try std.testing.expectEqual(null, b.nextDeadlineMs());
    try b.addOutput("a", 7);
    try std.testing.expectEqual(57, b.nextDeadlineMs());
}
