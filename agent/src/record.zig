const std = @import("std");
const Writer = std.Io.Writer;
const Error = Writer.Error;
const json = std.json.Stringify;

pub const Start = struct { wall: []const u8, user: []const u8, tty: bool, cmd: ?[]const u8, src: ?[]const u8, cols: u16, rows: u16 };

fn head(w: *Writer, kind: []const u8, seq: u64, t: u64) Error!void {
    try w.print("{{\"v\":1,\"type\":\"{s}\",\"seq\":{d},\"t\":{d}", .{ kind, seq, t });
}

fn str(w: *Writer, s: []const u8) Error!void {
    try json.encodeJsonString(s, .{}, w);
}

fn optStr(w: *Writer, s: ?[]const u8) Error!void {
    if (s) |v| try str(w, v) else try w.writeAll("null");
}

fn optInt(w: *Writer, n: ?u8) Error!void {
    if (n) |v| try w.print("{d}", .{v}) else try w.writeAll("null");
}

pub fn writeStart(w: *Writer, s: Start) Error!void {
    try head(w, "start", 0, 0);
    try w.writeAll(",\"wall\":");
    try str(w, s.wall);
    try w.writeAll(",\"user\":");
    try str(w, s.user);
    try w.print(",\"tty\":{},\"cmd\":", .{s.tty});
    try optStr(w, s.cmd);
    try w.writeAll(",\"src\":");
    try optStr(w, s.src);
    try w.print(",\"cols\":{d},\"rows\":{d}}}\n", .{ s.cols, s.rows });
}

pub fn writeOut(w: *Writer, seq: u64, t: u64, data: []const u8) Error!void {
    try head(w, "out", seq, t);
    try w.writeAll(",\"data\":\"");
    try std.base64.standard.Encoder.encodeWriter(w, data);
    try w.writeAll("\"}\n");
}

pub fn writeResize(w: *Writer, seq: u64, t: u64, cols: u16, rows: u16) Error!void {
    try head(w, "resize", seq, t);
    try w.print(",\"cols\":{d},\"rows\":{d}}}\n", .{ cols, rows });
}

pub fn writeEnd(w: *Writer, seq: u64, t: u64, exit: ?u8, signal: ?u8) Error!void {
    try head(w, "end", seq, t);
    try w.writeAll(",\"exit\":");
    try optInt(w, exit);
    try w.writeAll(",\"signal\":");
    try optInt(w, signal);
    try w.writeAll("}\n");
}

/// UTC `YYYY-MM-DDTHH:MM:SS[.mmm]Z`; times before 1970 clamp to the epoch.
pub fn isoWall(buf: *[24]u8, unix_ms: i64, with_ms: bool) []const u8 {
    const ms: u64 = @intCast(@max(unix_ms, 0));
    const es = std.time.epoch.EpochSeconds{ .secs = ms / 1000 };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    const base = std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}", .{
        yd.year, md.month.numeric(), md.day_index + 1, ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(),
    }) catch unreachable;
    const tail = if (with_ms) std.fmt.bufPrint(buf[base.len..], ".{d:0>3}Z", .{ms % 1000}) catch unreachable else blk: {
        buf[base.len] = 'Z';
        break :blk buf[base.len..][0..1];
    };
    return buf[0 .. base.len + tail.len];
}

test "start_matches_spec_example" {
    var buf: [256]u8 = undefined;
    var w = Writer.fixed(&buf);
    try writeStart(&w, .{ .wall = "2026-12-06T02:14:07Z", .user = "clinic", .tty = true, .cmd = null, .src = "10.0.2.2:51544", .cols = 120, .rows = 32 });
    try std.testing.expectEqualStrings(
        "{\"v\":1,\"type\":\"start\",\"seq\":0,\"t\":0,\"wall\":\"2026-12-06T02:14:07Z\",\"user\":\"clinic\",\"tty\":true,\"cmd\":null,\"src\":\"10.0.2.2:51544\",\"cols\":120,\"rows\":32}\n",
        w.buffered(),
    );
}

test "out_is_base64" {
    var buf: [256]u8 = undefined;
    var w = Writer.fixed(&buf);
    try writeOut(&w, 1, 412, "clinic@host:~$ ");
    try std.testing.expectEqualStrings("{\"v\":1,\"type\":\"out\",\"seq\":1,\"t\":412,\"data\":\"Y2xpbmljQGhvc3Q6fiQg\"}\n", w.buffered());
}

test "resize_and_end_exact" {
    var buf: [256]u8 = undefined;
    var w = Writer.fixed(&buf);
    try writeResize(&w, 2, 1830, 100, 30);
    try writeEnd(&w, 57, 93120, 0, null);
    try writeEnd(&w, 3, 9, null, 9);
    try std.testing.expectEqualStrings(
        "{\"v\":1,\"type\":\"resize\",\"seq\":2,\"t\":1830,\"cols\":100,\"rows\":30}\n" ++
            "{\"v\":1,\"type\":\"end\",\"seq\":57,\"t\":93120,\"exit\":0,\"signal\":null}\n" ++
            "{\"v\":1,\"type\":\"end\",\"seq\":3,\"t\":9,\"exit\":null,\"signal\":9}\n",
        w.buffered(),
    );
}

test "strings_are_json_escaped" {
    var buf: [512]u8 = undefined;
    var w = Writer.fixed(&buf);
    try writeStart(&w, .{ .wall = "w", .user = "a\"b\\c", .tty = false, .cmd = "x\ny", .src = null, .cols = 1, .rows = 1 });
    const V = struct { user: []const u8, cmd: []const u8 };
    const p = try std.json.parseFromSlice(V, std.testing.allocator, w.buffered(), .{ .ignore_unknown_fields = true });
    defer p.deinit();
    try std.testing.expectEqualStrings("a\"b\\c", p.value.user);
    try std.testing.expectEqualStrings("x\ny", p.value.cmd);
}

test "iso_wall" {
    var b: [24]u8 = undefined;
    try std.testing.expectEqualStrings("2026-12-06T02:14:07Z", isoWall(&b, 1796523247123, false));
    try std.testing.expectEqualStrings("2026-12-06T02:14:07.123Z", isoWall(&b, 1796523247123, true));
}
