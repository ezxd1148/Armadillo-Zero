const std = @import("std");

const testing = std.testing;

pub const Reason = enum { disconnect, invalid, agent_restart };
pub const max_line = 64 * 1024;

const Writer = std.Io.Writer;
const json = std.json.Stringify;

/// The subset of an observer record line the validator checks.
const Rec = struct {
    v: u64,
    type: []const u8,
    seq: u64,
    data: ?[]const u8 = null,
};

/// Validates one connection's record stream and wraps each record in the
/// spool envelope. Feeds may split or batch lines arbitrarily.
pub const Session = struct {
    gpa: std.mem.Allocator,
    sid: [32]u8,
    uid: u32,
    pid: i32,
    ended: bool,
    started: bool,
    next_seq: u64,
    pending: std.ArrayList(u8),
    reject_reason: []const u8 = "",

    pub fn init(gpa: std.mem.Allocator, sid: [32]u8, uid: u32, pid: i32) Session {
        return .{
            .gpa = gpa,
            .sid = sid,
            .uid = uid,
            .pid = pid,
            .ended = false,
            .started = false,
            .next_seq = 0,
            .pending = .empty,
        };
    }

    pub fn deinit(self: *Session) void {
        self.pending.deinit(self.gpa);
    }

    /// Buffers partial lines. Each complete line: validate, then write one envelope to `out`.
    /// On the first invalid line writes an `error` envelope and returns error.Invalid.
    pub fn feed(self: *Session, bytes: []const u8, out: *Writer, recv: []const u8) (error{Invalid} || Writer.Error || std.mem.Allocator.Error)!void {
        if (self.ended) return self.failWith(out, recv, "record after end");
        const old_len = self.pending.items.len;
        try self.pending.appendSlice(self.gpa, bytes);
        var start: usize = 0;
        var search = old_len; // everything before was already scanned for '\n'
        while (std.mem.indexOfScalarPos(u8, self.pending.items, search, '\n')) |nl| {
            const line = self.pending.items[start..nl];
            start = nl + 1;
            search = nl + 1;
            self.processLine(line, out, recv) catch |err| switch (err) {
                error.Invalid => return self.failWith(out, recv, self.reject_reason),
                else => |e| return e,
            };
        }
        // A line that exceeds max_line without a newline yet fails immediately.
        if (self.pending.items.len - start > max_line) return self.failWith(out, recv, "oversize line");
        const remaining = self.pending.items[start..];
        std.mem.copyForwards(u8, self.pending.items[0..remaining.len], remaining);
        self.pending.shrinkRetainingCapacity(remaining.len);
    }

    /// Writes `abnormal_end` with `reason` unless an `end` record was seen.
    pub fn close(self: *Session, out: *Writer, recv: []const u8, reason: Reason) Writer.Error!void {
        if (self.ended) return;
        try writeAgentEvent(out, &self.sid, self.uid, self.pid, recv, "abnormal_end", .{ "reason", @tagName(reason) });
    }

    fn reject(self: *Session, reason: []const u8) error{Invalid} {
        self.reject_reason = reason;
        return error.Invalid;
    }

    fn failWith(self: *Session, out: *Writer, recv: []const u8, detail: []const u8) (error{Invalid} || Writer.Error)!void {
        try writeAgentEvent(out, &self.sid, self.uid, self.pid, recv, "error", .{ "detail", detail });
        return error.Invalid;
    }

    fn processLine(self: *Session, line: []const u8, out: *Writer, recv: []const u8) (error{Invalid} || Writer.Error || std.mem.Allocator.Error)!void {
        if (line.len > max_line) return self.reject("oversize line");
        const parsed = std.json.parseFromSlice(Rec, self.gpa, line, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return self.reject("invalid json"),
        };
        defer parsed.deinit();
        const rec = parsed.value;
        if (rec.v != 1) return self.reject("bad v");
        if (!std.mem.eql(u8, rec.type, "start") and !std.mem.eql(u8, rec.type, "out") and
            !std.mem.eql(u8, rec.type, "resize") and !std.mem.eql(u8, rec.type, "end"))
        {
            return self.reject("unknown type");
        }
        if (!self.started) {
            if (!std.mem.eql(u8, rec.type, "start")) return self.reject("record before start");
            if (rec.seq != 0) return self.reject("first record seq != 0");
            self.started = true;
        } else if (rec.seq != self.next_seq) {
            return self.reject("seq gap");
        }
        if (std.mem.eql(u8, rec.type, "out")) {
            const data = rec.data orelse return self.reject("out missing data");
            if (!try validBase64(self.gpa, data)) return self.reject("bad base64");
        }
        if (std.mem.eql(u8, rec.type, "end")) self.ended = true;
        if (rec.seq == std.math.maxInt(u64)) return self.reject("seq overflow");
        self.next_seq = rec.seq + 1;
        try self.writeEnvelope(out, recv, line);
    }

    fn writeEnvelope(self: *Session, out: *Writer, recv: []const u8, line: []const u8) Writer.Error!void {
        try out.writeAll("{\"sid\":");
        try json.encodeJsonString(&self.sid, .{}, out);
        try out.print(",\"uid\":{d},\"pid\":{d},\"recv\":", .{ self.uid, self.pid });
        try json.encodeJsonString(recv, .{}, out);
        try out.writeAll(",\"rec\":");
        try out.writeAll(line);
        try out.writeAll("\n");
    }
};

/// Writes one spool-file agent event, e.g. `"error"` with a `detail` field or
/// `"abnormal_end"` with a `reason` field.
pub fn writeAgentEvent(out: *Writer, sid: []const u8, uid: u32, pid: i32, recv: []const u8, kind: []const u8, field: ?struct { []const u8, []const u8 }) Writer.Error!void {
    try out.writeAll("{\"sid\":");
    try json.encodeJsonString(sid, .{}, out);
    try out.print(",\"uid\":{d},\"pid\":{d},\"recv\":", .{ uid, pid });
    try json.encodeJsonString(recv, .{}, out);
    try out.writeAll(",\"agent\":{\"type\":");
    try json.encodeJsonString(kind, .{}, out);
    if (field) |f| {
        const name, const value = f;
        try out.writeAll(",\"");
        try out.writeAll(name);
        try out.writeAll("\":");
        try json.encodeJsonString(value, .{}, out);
    }
    try out.writeAll("}}\n");
}

fn validBase64(gpa: std.mem.Allocator, s: []const u8) std.mem.Allocator.Error!bool {
    const dec = std.base64.standard.Decoder;
    const n = dec.calcSizeForSlice(s) catch return false;
    const buf = try gpa.alloc(u8, n);
    defer gpa.free(buf);
    dec.decode(buf, s) catch return false;
    return true;
}

const sid_hex = "0123456789abcdef0123456789abcdef";
const recv_at = "2026-12-06T02:14:07.123Z";

const start_line = "{\"v\":1,\"type\":\"start\",\"seq\":0,\"t\":0,\"wall\":\"2026-12-06T02:14:07Z\",\"user\":\"clinic\",\"tty\":true,\"cmd\":null,\"src\":\"10.0.2.2:51544\",\"cols\":120,\"rows\":32}\n";
const out_line = "{\"v\":1,\"type\":\"out\",\"seq\":1,\"t\":412,\"data\":\"Y2xpbmljQGhvc3Q6fiQg\"}\n";
const end_line = "{\"v\":1,\"type\":\"end\",\"seq\":2,\"t\":93120,\"exit\":0,\"signal\":null}\n";
const three_records = start_line ++ out_line ++ end_line;

const env_prefix = "{\"sid\":\"" ++ sid_hex ++ "\",\"uid\":1000,\"pid\":42,\"recv\":\"" ++ recv_at ++ "\",\"rec\":";
const err_prefix = "{\"sid\":\"" ++ sid_hex ++ "\",\"uid\":1000,\"pid\":42,\"recv\":\"" ++ recv_at ++ "\",\"agent\":{\"type\":\"error\",\"detail\":\"";
const err_suffix = "\"}}\n";

/// Feeds each chunk to a fresh session and returns the spool output
/// (caller frees with `testing.allocator`).
fn runFeed(chunks: []const []const u8) ![]u8 {
    var aw = std.Io.Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    var session = Session.init(testing.allocator, sid_hex.*, 1000, 42);
    defer session.deinit();
    for (chunks) |chunk| try session.feed(chunk, &aw.writer, recv_at);
    return aw.toOwnedSlice();
}

test "session: envelope_wraps_record_verbatim" {
    const expected = env_prefix ++ start_line;
    const written = try runFeed(&.{start_line});
    defer testing.allocator.free(written);
    try testing.expectEqualStrings(expected, written);
}

test "session: feed_handles_split_and_batched_lines" {
    const expected = env_prefix ++ start_line ++ env_prefix ++ out_line ++ env_prefix ++ end_line;

    // (a) one buffer
    const a = try runFeed(&.{three_records});
    defer testing.allocator.free(a);
    try testing.expectEqualStrings(expected, a);

    // (b) byte by byte
    var single: [three_records.len][]const u8 = undefined;
    for (0..three_records.len) |i| single[i] = three_records[i .. i + 1];
    const b = try runFeed(&single);
    defer testing.allocator.free(b);
    try testing.expectEqualStrings(expected, b);

    // (c) split mid-line in two chunks
    const mid = start_line.len + 10;
    const c = try runFeed(&.{ three_records[0..mid], three_records[mid..] });
    defer testing.allocator.free(c);
    try testing.expectEqualStrings(expected, c);
}

test "session: rejects_seq_gap" {
    var aw = std.Io.Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    var session = Session.init(testing.allocator, sid_hex.*, 1000, 42);
    defer session.deinit();
    const bad = "{\"v\":1,\"type\":\"out\",\"seq\":2,\"t\":1,\"data\":\"\"}\n";
    try session.feed(start_line, &aw.writer, recv_at);
    try testing.expectError(error.Invalid, session.feed(bad, &aw.writer, recv_at));
    try testing.expectEqualStrings(env_prefix ++ start_line ++ err_prefix ++ "seq gap" ++ err_suffix, aw.written());
}

test "session: rejects_unknown_type" {
    var aw = std.Io.Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    var session = Session.init(testing.allocator, sid_hex.*, 1000, 42);
    defer session.deinit();
    const bad = "{\"v\":1,\"type\":\"foo\",\"seq\":0,\"t\":0}\n";
    try testing.expectError(error.Invalid, session.feed(bad, &aw.writer, recv_at));
    try testing.expectEqualStrings(err_prefix ++ "unknown type" ++ err_suffix, aw.written());
}

test "session: rejects_record_before_start" {
    var aw = std.Io.Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    var session = Session.init(testing.allocator, sid_hex.*, 1000, 42);
    defer session.deinit();
    const bad = "{\"v\":1,\"type\":\"out\",\"seq\":0,\"t\":0,\"data\":\"\"}\n";
    try testing.expectError(error.Invalid, session.feed(bad, &aw.writer, recv_at));
    try testing.expectEqualStrings(err_prefix ++ "record before start" ++ err_suffix, aw.written());
}

test "session: rejects_after_end" {
    var aw = std.Io.Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    var session = Session.init(testing.allocator, sid_hex.*, 1000, 42);
    defer session.deinit();
    try session.feed(three_records, &aw.writer, recv_at);
    try testing.expectError(error.Invalid, session.feed(out_line, &aw.writer, recv_at));
    try testing.expectEqualStrings(env_prefix ++ start_line ++ env_prefix ++ out_line ++ env_prefix ++ end_line ++ err_prefix ++ "record after end" ++ err_suffix, aw.written());
}

test "session: rejects_oversize_line" {
    var aw = std.Io.Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    var session = Session.init(testing.allocator, sid_hex.*, 1000, 42);
    defer session.deinit();
    const over = try testing.allocator.alloc(u8, max_line + 1);
    defer testing.allocator.free(over);
    @memset(over, 'x');
    try testing.expectError(error.Invalid, session.feed(over, &aw.writer, recv_at));
    try testing.expectEqualStrings(err_prefix ++ "oversize line" ++ err_suffix, aw.written());
}

test "session: rejects_oversize_line_byte_by_byte" {
    var aw = std.Io.Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    var session = Session.init(testing.allocator, sid_hex.*, 1000, 42);
    defer session.deinit();
    const one = try testing.allocator.alloc(u8, 1);
    defer testing.allocator.free(one);
    var i: usize = 0;
    while (i <= max_line) : (i += 1) {
        one[0] = 'x';
        if (i == max_line) {
            try testing.expectError(error.Invalid, session.feed(one, &aw.writer, recv_at));
            break;
        }
        try session.feed(one, &aw.writer, recv_at);
    }
    try testing.expectEqualStrings(err_prefix ++ "oversize line" ++ err_suffix, aw.written());
}

test "session: rejects_bad_base64" {
    var aw = std.Io.Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    var session = Session.init(testing.allocator, sid_hex.*, 1000, 42);
    defer session.deinit();
    const bad = "{\"v\":1,\"type\":\"out\",\"seq\":1,\"t\":1,\"data\":\"!!!\"}\n";
    try session.feed(start_line, &aw.writer, recv_at);
    try testing.expectError(error.Invalid, session.feed(bad, &aw.writer, recv_at));
    try testing.expectEqualStrings(env_prefix ++ start_line ++ err_prefix ++ "bad base64" ++ err_suffix, aw.written());
}

test "session: rejects_bad_json" {
    var aw = std.Io.Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    var session = Session.init(testing.allocator, sid_hex.*, 1000, 42);
    defer session.deinit();
    try testing.expectError(error.Invalid, session.feed("not json\n", &aw.writer, recv_at));
    try testing.expectEqualStrings(err_prefix ++ "invalid json" ++ err_suffix, aw.written());
}

test "session: close_writes_abnormal_end_unless_ended" {
    var aw = std.Io.Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    var session = Session.init(testing.allocator, sid_hex.*, 1000, 42);
    defer session.deinit();
    try session.feed(start_line, &aw.writer, recv_at);
    try session.close(&aw.writer, recv_at, .disconnect);
    try testing.expectEqualStrings(env_prefix ++ start_line ++
        "{\"sid\":\"" ++ sid_hex ++ "\",\"uid\":1000,\"pid\":42,\"recv\":\"" ++ recv_at ++ "\",\"agent\":{\"type\":\"abnormal_end\",\"reason\":\"disconnect\"}}\n", aw.written());

    var aw2 = std.Io.Writer.Allocating.init(testing.allocator);
    defer aw2.deinit();
    var ended = Session.init(testing.allocator, sid_hex.*, 1000, 42);
    defer ended.deinit();
    try ended.feed(three_records, &aw2.writer, recv_at);
    try ended.close(&aw2.writer, recv_at, .agent_restart);
    try testing.expectEqualStrings(env_prefix ++ start_line ++ env_prefix ++ out_line ++ env_prefix ++ end_line, aw2.written());
}

test "session: writeAgentEvent_without_field" {
    var aw = std.Io.Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    try writeAgentEvent(&aw.writer, sid_hex, 1000, 42, recv_at, "error", null);
    try testing.expectEqualStrings("{\"sid\":\"" ++ sid_hex ++ "\",\"uid\":1000,\"pid\":42,\"recv\":\"" ++ recv_at ++ "\",\"agent\":{\"type\":\"error\"}}\n", aw.written());
}
