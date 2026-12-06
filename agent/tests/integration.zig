const std = @import("std");
const harness = @import("harness.zig");

const testing = std.testing;
const c = std.c;

test {
    _ = harness;
}

fn readOk(fd: std.posix.fd_t) !void {
    var buf: [3]u8 = undefined;
    var got: usize = 0;
    while (got < 3) {
        const n = c.read(fd, buf[got..].ptr, 3 - got);
        if (n <= 0) return error.NoOk;
        got += @intCast(n);
    }
    try testing.expectEqualStrings("ok\n", &buf);
}

fn sendAll(fd: std.posix.fd_t, s: []const u8) !void {
    if (c.write(fd, s.ptr, s.len) != s.len) return error.ShortWrite;
}

const start_line = "{\"v\":1,\"type\":\"start\",\"seq\":0,\"t\":0,\"wall\":\"2026-12-06T02:14:07Z\",\"user\":\"u\",\"tty\":true,\"cmd\":null,\"src\":null,\"cols\":80,\"rows\":24}\n";

fn mode(path: []const u8) !u32 {
    const st = try std.Io.Dir.cwd().statFile(testing.io, path, .{});
    return @backingInt(st.permissions) & 0o7777;
}

test "agent_stamps_peer_uid_and_assigns_sid" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "stamp", &.{});
    defer ag.stop();

    const fd = try harness.connectRaw(ag.socketPath());
    try readOk(fd);
    try sendAll(fd, start_line);
    _ = c.close(fd);

    const lines = try ag.waitLines(a, 2);
    try testing.expectEqual(@as(usize, 2), lines.len);
    const first = lines[0].object;
    try testing.expectEqual(@as(i64, c.getuid()), first.get("uid").?.integer);
    try testing.expectEqual(@as(i64, c.getpid()), first.get("pid").?.integer);
    const sid = first.get("sid").?.string;
    try testing.expectEqual(@as(usize, 32), sid.len);
    for (sid) |ch| try testing.expect(std.ascii.isDigit(ch) or (ch >= 'a' and ch <= 'f'));
    const end = lines[1].object.get("agent").?.object;
    try testing.expectEqualStrings("abnormal_end", end.get("type").?.string);
    try testing.expectEqualStrings("disconnect", end.get("reason").?.string);

    // the file is named after the sid
    const name = try std.fmt.allocPrint(a, "{s}/{s}.ndjson", .{ ag.spool, sid });
    _ = try mode(name);
}

test "agent_drops_invalid_connection" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "invalid", &.{});
    defer ag.stop();

    const fd = try harness.connectRaw(ag.socketPath());
    try readOk(fd);
    try sendAll(fd, "{\"v\":1,\"type\":\"out\",\"seq\":5,\"t\":1,\"data\":\"AA==\"}\n");
    const lines = try ag.waitLines(a, 2);
    try testing.expectEqual(@as(usize, 2), lines.len);
    try testing.expectEqualStrings("error", lines[0].object.get("agent").?.object.get("type").?.string);
    const end = lines[1].object.get("agent").?.object;
    try testing.expectEqualStrings("invalid", end.get("reason").?.string);
    // dropped: the agent closed its side
    var b: [1]u8 = undefined;
    try testing.expectEqual(@as(isize, 0), c.read(fd, &b, 1));
    _ = c.close(fd);

    // still serving
    const fd2 = try harness.connectRaw(ag.socketPath());
    defer _ = c.close(fd2);
    try readOk(fd2);
}

test "spool_permissions" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "perms", &.{});
    defer ag.stop();

    const fd = try harness.connectRaw(ag.socketPath());
    try readOk(fd);
    try sendAll(fd, start_line);
    _ = c.close(fd);
    const lines = try ag.waitLines(a, 2);
    const sid = lines[0].object.get("sid").?.string;

    try testing.expectEqual(@as(u32, 0o700), try mode(ag.spool));
    try testing.expectEqual(@as(u32, 0o600), try mode(try std.fmt.allocPrint(a, "{s}/{s}.ndjson", .{ ag.spool, sid })));
    try testing.expectEqual(@as(u32, 0o666), try mode(ag.socketPath()));
}
