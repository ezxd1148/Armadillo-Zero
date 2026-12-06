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

fn spawnAgent(a: std.mem.Allocator, sock: []const u8, spool: []const u8) !std.process.Child {
    const p = try harness.itPaths(a);
    return std.process.spawn(testing.io, .{ .argv = &.{ p.agent, "--socket", sock, "--spool", spool }, .stderr = .ignore });
}

fn expectRefused(child: *std.process.Child) !void {
    const term = try child.wait(testing.io);
    try testing.expect(term != .exited or term.exited != 0);
}

test "agent_refuses_second_instance_on_live_socket" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "twice", &.{});
    defer ag.stop();
    const spool_b = try std.fmt.allocPrint(a, "{s}-b", .{ag.spool});
    defer std.Io.Dir.cwd().deleteTree(testing.io, spool_b) catch {};

    // sequential, then three more launched back-to-back
    var kids: [4]std.process.Child = undefined;
    for (&kids) |*k| k.* = try spawnAgent(a, ag.socketPath(), spool_b);
    for (&kids) |*k| try expectRefused(k);

    const fd = try harness.connectRaw(ag.socketPath());
    try readOk(fd);
    _ = c.close(fd);
    // only the one real connection produced a spool file
    try testing.expectEqual(@as(usize, 1), (try ag.waitLines(a, 1)).len);
}

test "agent_simultaneous_starts_leave_exactly_one" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try harness.itPaths(a);
    const io = testing.io;
    try std.Io.Dir.cwd().createDirPath(io, p.dir);
    const sock = try std.fmt.allocPrint(a, "{s}/race.sock", .{p.dir});
    const spool = try std.fmt.allocPrint(a, "{s}/race-spool", .{p.dir});
    defer std.Io.Dir.cwd().deleteTree(io, spool) catch {};
    defer std.Io.Dir.deleteFileAbsolute(io, sock) catch {};
    defer std.Io.Dir.deleteFileAbsolute(io, std.fmt.allocPrint(a, "{s}.lock", .{sock}) catch sock) catch {};
    var kids: [4]std.process.Child = undefined;
    for (&kids) |*k| k.* = .{ .id = null, .thread_handle = {}, .stdin = null, .stdout = null, .stderr = null, .request_resource_usage_statistics = false };
    defer for (&kids) |*k| if (k.id) |pid| {
        _ = c.kill(pid, @fromBackingInt(@intCast(15)));
        _ = c.waitpid(pid, null, 0);
    };
    for (&kids) |*k| k.* = try spawnAgent(a, sock, spool);
    // losers exit quickly; wait until exactly one is left running
    var alive: usize = 0;
    var tries: usize = 0;
    while (tries < 200) : (tries += 1) {
        alive = 0;
        for (&kids) |*k| if (k.id) |pid| {
            var st: c_int = 0;
            const r = c.waitpid(pid, &st, 1); // WNOHANG
            if (r == 0) alive += 1 else k.id = null;
        };
        if (alive == 1) break;
        io.sleep(.fromMilliseconds(10), .awake) catch {};
    }
    try testing.expectEqual(@as(usize, 1), alive);
    for (&kids) |*k| if (k.id) |pid| {
        _ = c.kill(pid, @fromBackingInt(@intCast(15)));
        _ = c.waitpid(pid, null, 0);
        k.id = null;
    };
}

test "agent_refuses_permissive_spool_dir" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try harness.itPaths(a);
    const spool = try std.fmt.allocPrint(a, "{s}/loose-spool", .{p.dir});
    const sock = try std.fmt.allocPrint(a, "{s}/loose.sock", .{p.dir});
    const io = testing.io;
    try std.Io.Dir.cwd().createDirPath(io, p.dir);
    std.Io.Dir.cwd().deleteTree(io, spool) catch {};
    try std.Io.Dir.createDirAbsolute(io, spool, @fromBackingInt(@intCast(0o755)));
    defer std.Io.Dir.cwd().deleteTree(io, spool) catch {};
    try std.Io.Dir.cwd().setFilePermissions(io, spool, @fromBackingInt(@intCast(0o755)), .{});
    var child = try spawnAgent(a, sock, spool);
    const term = try child.wait(io);
    try testing.expect(term != .exited or term.exited != 0);
    try testing.expectError(error.FileNotFound, std.Io.Dir.accessAbsolute(io, sock, .{}));
}

test "agent_survives_per_connection_failure" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    var ag = try harness.Agent.start(testing.allocator, "survive", &.{});
    defer ag.stop();
    const cwd = std.Io.Dir.cwd();

    // Spool path temporarily a regular file: opening `<spool>/<sid>.ndjson` fails with ENOTDIR
    // even for root/CAP_DAC_OVERRIDE (a chmod would be bypassed), so the connection gets no `ok`.
    const moved = try std.fmt.allocPrint(a, "{s}.moved", .{ag.spool});
    try std.Io.Dir.renameAbsolute(ag.spool, moved, io);
    {
        defer {
            std.Io.Dir.deleteFileAbsolute(io, ag.spool) catch {};
            std.Io.Dir.renameAbsolute(moved, ag.spool, io) catch {};
        }
        try cwd.writeFile(io, .{ .sub_path = ag.spool, .data = "" });
        const bad = try harness.connectRaw(ag.socketPath());
        defer _ = c.close(bad);
        var b: [3]u8 = undefined;
        try testing.expect(c.read(bad, &b, 3) <= 0);
        var waited: usize = 0;
        while (waited < 300) : (waited += 1) {
            const txt = try ag.stderrText(a);
            if (std.mem.indexOf(u8, txt, "SpoolOpenFailed") != null) break;
            io.sleep(.fromMilliseconds(10), .awake) catch {};
        } else return error.ErrorNotLogged;
    }

    // Fixed: the same agent serves and records a new connection.
    const fd = try harness.connectRaw(ag.socketPath());
    try readOk(fd);
    try sendAll(fd, start_line);
    _ = c.close(fd);
    const lines = try ag.waitLines(a, 2);
    try testing.expectEqual(@as(usize, 2), lines.len);
}
