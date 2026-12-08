const std = @import("std");
const harness = @import("harness.zig");

const testing = std.testing;
const c = std.c;

test {
    _ = harness;
}

/// Kernel TCGETS: Zig's posix.termios is too small for libc tcgetattr (see observer/pty.zig).
fn pty_attr(fd: std.posix.fd_t) !std.posix.termios {
    var t: std.posix.termios = undefined;
    if (std.os.linux.errno(std.os.linux.tcgetattr(fd, &t)) != .SUCCESS) return error.TcgetattrFailed;
    return t;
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

// ---- observer: PTY relay ----

const ws80x24: std.posix.winsize = .{ .row = 24, .col = 80, .xpixel = 0, .ypixel = 0 };

/// Agent `name` + observer login session running /bin/bash with an empty HOME.
fn openSession(a: std.mem.Allocator, ag: *harness.Agent) !harness.Observer {
    try harness.writeConfig(ag.socketPath(), "/bin/bash");
    return harness.Observer.start(testing.allocator, &.{}, try sessionEnv(a, &.{}), ws80x24);
}

fn sessionEnv(a: std.mem.Allocator, extra: []const [2][]const u8) ![]const [2][]const u8 {
    const p = try harness.itPaths(a);
    const home = try std.fmt.allocPrint(a, "{s}/home", .{p.dir});
    std.Io.Dir.cwd().deleteTree(testing.io, home) catch {};
    try std.Io.Dir.cwd().createDirPath(testing.io, home);
    const base = [_][2][]const u8{ .{ "PS1", "az$ " }, .{ "HOME", home }, .{ "TERM", "xterm" }, .{ "PATH", "/usr/local/bin:/usr/bin:/bin" } };
    return std.mem.concat(a, [2][]const u8, &.{ &base, extra });
}

fn rec(line: std.json.Value) ?std.json.ObjectMap {
    return if (line.object.get("rec")) |r| r.object else null;
}

fn lastRec(lines: []const std.json.Value) !std.json.ObjectMap {
    if (lines.len == 0) return error.NoLines;
    return rec(lines[lines.len - 1]) orelse error.LastNotRecord;
}

/// The inner shell's pid, from `echo pid-$$`.
fn shellPid(ob: *harness.Observer) !std.posix.pid_t {
    try ob.send("echo p'id'-$$\r");
    try ob.expect("pid-", 5000);
    const at = ob.pos;
    try ob.expect("\r\n", 5000);
    return std.fmt.parseInt(std.posix.pid_t, ob.transcript.items[at .. ob.pos - 2], 10);
}

/// The session ended because the shell was hung up (R5: killed by SIGHUP, or exit 129).
fn expectHupEnd(lines: []const std.json.Value) !void {
    const end = try lastRec(lines);
    try testing.expectEqualStrings("end", end.get("type").?.string);
    const sig = end.get("signal").?;
    const exit = end.get("exit").?;
    try testing.expect((sig == .integer and sig.integer == 1) or (exit == .integer and exit.integer == 129));
}

test "observer_echoed_command_recorded" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-echo", &.{});
    defer ag.stop();
    var ob = try openSession(a, &ag);
    defer ob.deinit();

    // Quote splits keep each needle out of the command's own echo.
    try ob.send("echo hello-'az'\r");
    try ob.expect("hello-az", 5000);
    try ob.send("exit 0\r");
    try testing.expectEqual(@as(u8, 0), try ob.wait(5000));

    const lines = try ag.waitEnd(a);
    const start = rec(lines[0]).?;
    try testing.expectEqualStrings("start", start.get("type").?.string);
    try testing.expect(start.get("tty").?.bool);
    try testing.expect(start.get("cmd").? == .null);
    try testing.expectEqual(@as(i64, 80), start.get("cols").?.integer);
    try testing.expectEqual(@as(i64, 24), start.get("rows").?.integer);
    const out = try harness.decodedOutput(a, lines);
    try testing.expect(std.mem.indexOf(u8, out, "echo hello-'az'") != null);
    try testing.expect(std.mem.indexOf(u8, out, "hello-az") != null);
    const end = try lastRec(lines);
    try testing.expectEqualStrings("end", end.get("type").?.string);
    try testing.expectEqual(@as(i64, 0), end.get("exit").?.integer);
    try testing.expect(end.get("signal").? == .null);
}

test "observer_outer_tty_locked_during_session" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-excl", &.{});
    defer ag.stop();
    var ob = try openSession(a, &ag);
    defer ob.deinit();
    const outer = try ob.outerTtyPath(a); // what $SSH_TTY names

    try ob.expect("az$ ", 5000);
    try ob.send(try std.fmt.allocPrint(a, "echo x >{s} && echo OPEN'ED' || echo BLOCK'ED'\r", .{outer}));
    try ob.expect("BLOCKED", 5000);
    try ob.send("exit 0\r");
    try testing.expectEqual(@as(u8, 0), try ob.wait(5000));
    try testing.expect(std.mem.indexOf(u8, ob.transcript.items, "OPENED") == null);

    // Unlocked again once the session is over.
    const fd = c.open(outer, .{ .ACCMODE = .RDWR, .NOCTTY = true });
    try testing.expect(fd >= 0);
    _ = c.close(fd);
    try testing.expect(std.mem.indexOf(u8, try harness.decodedOutput(a, try ag.waitEnd(a)), "BLOCKED") != null);
}

test "observer_password_canary_never_recorded" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-canary", &.{});
    defer ag.stop();
    var ob = try openSession(a, &ag);
    defer ob.deinit();

    try ob.send("read -s -p p'w: ' x; echo got-${#x}\r");
    try ob.expect("pw: ", 5000);
    // `read -s` turns echo off around its prompt; give it a moment before typing.
    testing.io.sleep(.fromMilliseconds(200), .awake) catch {};
    try ob.send("s3cr3t-canary\r");
    try ob.expect("got-13", 5000);
    try ob.send("exit\r");
    try testing.expectEqual(@as(u8, 0), try ob.wait(5000));

    const lines = try ag.waitEnd(a);
    try testing.expectEqualStrings("end", (try lastRec(lines)).get("type").?.string);
    try testing.expect(std.mem.indexOf(u8, try ag.spoolBytes(a), "s3cr3t-canary") == null);
    try testing.expect(std.mem.indexOf(u8, try harness.decodedOutput(a, lines), "s3cr3t-canary") == null);
}

test "observer_exit_code_passthrough" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-exit", &.{});
    defer ag.stop();
    var ob = try openSession(a, &ag);
    defer ob.deinit();

    try ob.send("exit 7\r");
    try testing.expectEqual(@as(u8, 7), try ob.wait(5000));
    const end = try lastRec(try ag.waitEnd(a));
    try testing.expectEqualStrings("end", end.get("type").?.string);
    try testing.expectEqual(@as(i64, 7), end.get("exit").?.integer);
}

test "observer_ctrl_c_reaches_foreground_program" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-intr", &.{});
    defer ag.stop();
    var ob = try openSession(a, &ag);
    defer ob.deinit();

    const shell = try shellPid(&ob);
    try ob.send("sleep 100\r");
    try harness.waitForegroundChild(shell, "sleep", 2000);
    try ob.send("\x03");
    try ob.send("echo after-'int'\r");
    try ob.expect("after-int", 5000);
    try ob.send("exit\r");
    try testing.expectEqual(@as(u8, 0), try ob.wait(5000));
}

test "observer_binary_output_round_trips" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-bin", &.{});
    defer ag.stop();
    var ob = try openSession(a, &ag);
    defer ob.deinit();

    try ob.send("printf '\\xff\\xfe\\x01AZ\\x80'\r");
    try ob.send("exit\r");
    try testing.expectEqual(@as(u8, 0), try ob.wait(5000));
    const out = try harness.decodedOutput(a, try ag.waitEnd(a));
    try testing.expect(std.mem.indexOf(u8, out, "\xff\xfe\x01AZ\x80") != null);
}

test "observer_large_output_not_lost" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-large", &.{});
    defer ag.stop();
    var ob = try openSession(a, &ag);
    defer ob.deinit();

    try ob.send("seq 1 200000\r");
    try ob.expect("199999\r\n200000\r\n", 30000);
    try ob.send("exit\r");
    try testing.expectEqual(@as(u8, 0), try ob.wait(10000));

    const lines = try ag.waitEnd(a);
    try testing.expectEqualStrings("end", (try lastRec(lines)).get("type").?.string);
    const out = try harness.decodedOutput(a, lines);
    try testing.expect(std.mem.indexOf(u8, out, "\r\n199999\r\n200000\r\n") != null);
    try testing.expect(std.mem.count(u8, out, "\r\n") >= 200000);
    for (lines, 0..) |l, i| {
        const r = rec(l) orelse return error.AgentEvent;
        try testing.expectEqual(@as(i64, @intCast(i)), r.get("seq").?.integer);
        if (std.mem.eql(u8, r.get("type").?.string, "out")) {
            const n = try std.base64.standard.Decoder.calcSizeForSlice(r.get("data").?.string);
            try testing.expect(n <= 4096);
        }
    }
}

test "observer_resize_recorded_and_seen_by_child" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-resize", &.{});
    defer ag.stop();
    var ob = try openSession(a, &ag);
    defer ob.deinit();

    try ob.send("echo ready-'az'\r");
    try ob.expect("ready-az", 5000);
    try ob.resize(100, 30);
    testing.io.sleep(.fromMilliseconds(100), .awake) catch {};
    try ob.send("stty size\r");
    try ob.expect("30 100\r\n", 5000);
    try ob.send("exit\r");
    try testing.expectEqual(@as(u8, 0), try ob.wait(5000));

    const lines = try ag.waitEnd(a);
    for (lines) |l| {
        const r = rec(l) orelse continue;
        if (!std.mem.eql(u8, r.get("type").?.string, "resize")) continue;
        try testing.expectEqual(@as(i64, 100), r.get("cols").?.integer);
        try testing.expectEqual(@as(i64, 30), r.get("rows").?.integer);
        break;
    } else return error.NoResizeRecord;
}

test "observer_refuses_when_raw_mode_fails" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-raw", &.{});
    defer ag.stop();
    try harness.writeConfig(ag.socketPath(), "/bin/bash");
    var ob = try harness.Observer.startOrphaned(testing.allocator, try sessionEnv(a, &.{}), ws80x24);
    defer ob.deinit();

    try ob.expect("cannot set terminal raw mode; login refused", 5000);
    // Connected (spool file exists) but closed without `start`/`end`: abnormal_end only.
    const lines = try ag.waitEnd(a);
    try testing.expectEqual(@as(usize, 1), lines.len);
    try testing.expectEqualStrings("abnormal_end", lines[0].object.get("agent").?.object.get("type").?.string);
    // No shell was spawned.
    _ = try ob.pump(300);
    try testing.expect(std.mem.indexOf(u8, ob.transcript.items, "az$") == null);
}

test "observer_connect_bounded_when_backlog_full" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    const p = try harness.itPaths(a);
    try std.Io.Dir.cwd().createDirPath(io, p.dir);
    const sock = try std.fmt.allocPrint(a, "{s}/full.sock", .{p.dir});
    std.Io.Dir.deleteFileAbsolute(io, sock) catch {};
    defer std.Io.Dir.deleteFileAbsolute(io, sock) catch {};

    // A listener that never accepts, its backlog filled by nonblocking connects.
    var addr: std.os.linux.sockaddr.un = .{ .path = @splat(0) };
    @memcpy(addr.path[0..sock.len], sock);
    const lfd = c.socket(c.AF.UNIX, c.SOCK.STREAM | c.SOCK.CLOEXEC, 0);
    try testing.expect(lfd >= 0);
    defer _ = c.close(lfd);
    try testing.expectEqual(@as(c_int, 0), c.bind(lfd, @ptrCast(&addr), @sizeOf(std.os.linux.sockaddr.un)));
    try testing.expectEqual(@as(c_int, 0), c.listen(lfd, 0));
    var fills: [8]c_int = undefined;
    var filled: usize = 0;
    defer for (fills[0..filled]) |f| {
        _ = c.close(f);
    };
    while (filled < fills.len) {
        const f = c.socket(c.AF.UNIX, c.SOCK.STREAM | c.SOCK.CLOEXEC | c.SOCK.NONBLOCK, 0);
        if (c.connect(f, @ptrCast(&addr), @sizeOf(std.os.linux.sockaddr.un)) != 0) {
            _ = c.close(f);
            break;
        }
        fills[filled] = f;
        filled += 1;
    }
    try testing.expect(filled < fills.len); // the backlog really is full

    try harness.writeConfig(sock, "/bin/bash");
    const t0 = harness.nowMs();
    var ob = try harness.Observer.start(testing.allocator, &.{}, try sessionEnv(a, &.{.{ "SSH_CONNECTION", "10.0.2.2 51544 10.0.2.15 22" }}), ws80x24);
    defer ob.deinit();
    try ob.expect("Armadillo Zero recorder unavailable; login refused", 3500);
    try testing.expectEqual(@as(u8, 1), try ob.wait(1000));
    try testing.expect(harness.nowMs() - t0 < 3000);
}

test "observer_refuses_ssh_login_when_agent_down" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try harness.itPaths(a);
    try std.Io.Dir.cwd().createDirPath(testing.io, p.dir);
    const sock = try std.fmt.allocPrint(a, "{s}/nobody.sock", .{p.dir});
    std.Io.Dir.deleteFileAbsolute(testing.io, sock) catch {};
    try harness.writeConfig(sock, "/bin/bash");
    var ob = try harness.Observer.start(testing.allocator, &.{}, try sessionEnv(a, &.{.{ "SSH_CONNECTION", "10.0.2.2 51544 10.0.2.15 22" }}), ws80x24);
    defer ob.deinit();
    try ob.expect("Armadillo Zero recorder unavailable; login refused\r\n", 3000);
    try testing.expectEqual(@as(u8, 1), try ob.wait(1000));
    try testing.expect(std.mem.indexOf(u8, ob.transcript.items, "az$") == null);
}

test "observer_console_login_allowed_when_agent_down" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try harness.itPaths(a);
    try std.Io.Dir.cwd().createDirPath(testing.io, p.dir);
    const sock = try std.fmt.allocPrint(a, "{s}/console-down.sock", .{p.dir});
    std.Io.Dir.deleteFileAbsolute(testing.io, sock) catch {};
    try harness.writeConfig(sock, "/bin/bash");
    // Same dead socket as the refusal test, but SSH_CONNECTION unset: local console.
    var ob = try harness.Observer.start(testing.allocator, &.{}, try sessionEnv(a, &.{}), ws80x24);
    defer ob.deinit();
    try ob.expect("WARNING: Armadillo Zero recorder unavailable; this session is NOT recorded\r\n", 3000);
    try ob.send("echo console-'ok'; exit 4\r");
    try ob.expect("console-ok", 3000);
    try testing.expectEqual(@as(u8, 4), try ob.wait(2000));
}

test "observer_console_command_allowed_when_agent_down" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try harness.itPaths(a);
    try std.Io.Dir.cwd().createDirPath(testing.io, p.dir);
    const sock = try std.fmt.allocPrint(a, "{s}/console-cmd-down.sock", .{p.dir});
    std.Io.Dir.deleteFileAbsolute(testing.io, sock) catch {};
    try harness.writeConfig(sock, "/bin/bash");
    // Non-TTY `-c` command, no SSH_CONNECTION, dead socket: the command itself must run
    // (fail-open), not a login shell hanging on stdin.
    const r = try harness.runPiped(a, &.{ "armadillo-observer", "-c", "printf hi; exit 7" }, try sessionEnv(a, &.{}), "");
    try testing.expectEqual(@as(u8, 7), r.code);
    try testing.expectEqualStrings("hi", r.stdout);
    try testing.expect(std.mem.indexOf(u8, r.stderr, "WARNING: Armadillo Zero recorder unavailable; this session is NOT recorded") != null);
}

test "observer_hangup_ends_session_cleanly" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-hup", &.{});
    defer ag.stop();
    var ob = try openSession(a, &ag);
    defer ob.deinit();

    const shell = try shellPid(&ob);
    ob.hangup();
    const t0 = harness.nowMs();
    while (c.kill(shell, @fromBackingInt(@intCast(0))) == 0) {
        if (harness.nowMs() - t0 > 2000) return error.ShellStillAlive;
        testing.io.sleep(.fromMilliseconds(10), .awake) catch {};
    }
    try testing.expectEqual(@as(u8, 129), try ob.wait(3000));
    try expectHupEnd(try ag.waitEnd(a));
}

test "observer_sigterm_ends_session_and_restores_terminal" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-term", &.{});
    defer ag.stop();
    var ob = try openSession(a, &ag);
    defer ob.deinit();

    const shell = try shellPid(&ob);
    ob.kill(15);
    try testing.expectEqual(@as(u8, 129), try ob.wait(3000));
    try testing.expect(c.kill(shell, @fromBackingInt(@intCast(0))) != 0);
    try expectHupEnd(try ag.waitEnd(a));
    // The master reports the slave's termios: raw mode was undone before exit.
    try testing.expect((try pty_attr(ob.master)).lflag.ECHO);
}

test "observer_killed_observer_leaves_abnormal_end" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-kill", &.{});
    defer ag.stop();
    var ob = try openSession(a, &ag);
    defer ob.deinit();

    try ob.send("echo ready-'az'\r");
    try ob.expect("ready-az", 5000);
    ob.kill(9);
    try testing.expectEqual(@as(u8, 137), try ob.wait(3000));
    const lines = try ag.waitEnd(a);
    const ev = (lines[lines.len - 1].object.get("agent") orelse return error.NotAgentEvent).object;
    try testing.expectEqualStrings("abnormal_end", ev.get("type").?.string);
    try testing.expectEqualStrings("disconnect", ev.get("reason").?.string);
}

test "observer_rc_file_exec_still_recorded" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-rc", &.{});
    defer ag.stop();
    try harness.writeConfig(ag.socketPath(), "/bin/bash");
    const env = try sessionEnv(a, &.{});
    const p = try harness.itPaths(a);
    const profile = try std.fmt.allocPrint(a, "{s}/home/.bash_profile", .{p.dir});
    try std.Io.Dir.cwd().writeFile(testing.io, .{ .sub_path = profile, .data = "exec /bin/sh\n" });
    var ob = try harness.Observer.start(testing.allocator, &.{}, env, ws80x24);
    defer ob.deinit();

    // $0 is "/bin/sh" only in the exec'd shell; the login bash has "-bash".
    try ob.send("echo inside-'sh' \"$0\"\r");
    try ob.expect("inside-sh /bin/sh", 5000);
    try ob.send("exit\r");
    try testing.expectEqual(@as(u8, 0), try ob.wait(5000));
    const lines = try ag.waitEnd(a);
    try testing.expectEqualStrings("end", (try lastRec(lines)).get("type").?.string);
    try testing.expect(std.mem.indexOf(u8, try harness.decodedOutput(a, lines), "inside-sh /bin/sh") != null);
}

test "observer_src_recorded_from_ssh_connection" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-src", &.{});
    defer ag.stop();
    try harness.writeConfig(ag.socketPath(), "/bin/bash");
    var ob = try harness.Observer.start(testing.allocator, &.{}, try sessionEnv(a, &.{.{ "SSH_CONNECTION", "10.0.2.2 51544 10.0.2.15 22" }}), ws80x24);
    defer ob.deinit();

    try ob.send("exit\r");
    try testing.expectEqual(@as(u8, 0), try ob.wait(5000));
    const start = rec((try ag.waitEnd(a))[0]).?;
    try testing.expectEqualStrings("start", start.get("type").?.string);
    try testing.expectEqualStrings("10.0.2.2:51544", start.get("src").?.string);
}

test "observer_hangup_escalates_to_sigkill" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-hupkill", &.{});
    defer ag.stop();
    var ob = try openSession(a, &ag);
    defer ob.deinit();

    try ob.send("trap '' HUP\r");
    const shell = try shellPid(&ob);
    ob.hangup();
    try testing.expectEqual(@as(u8, 137), try ob.wait(4000));
    try testing.expect(c.kill(shell, @fromBackingInt(@intCast(0))) != 0);
    const end = try lastRec(try ag.waitEnd(a));
    try testing.expectEqualStrings("end", end.get("type").?.string);
    try testing.expectEqual(@as(i64, 9), end.get("signal").?.integer);
}

test "observer_hangup_trap_output_recorded" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-huptrap", &.{});
    defer ag.stop();
    var ob = try openSession(a, &ag);
    defer ob.deinit();

    // The shell writes after a delay longer than the drain's quiet period, then exits.
    try ob.send("trap 'sleep 0.5; echo bye-'\"'\"'trap'\"'\"'; exit' HUP\r");
    _ = try shellPid(&ob);
    ob.hangup();
    _ = try ob.wait(4000);
    const lines = try ag.waitEnd(a);
    try testing.expectEqualStrings("end", (try lastRec(lines)).get("type").?.string);
    try testing.expect(std.mem.indexOf(u8, try harness.decodedOutput(a, lines), "bye-trap") != null);
}

test "observer_command_without_tty_recorded" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-cmd-pipe", &.{});
    defer ag.stop();
    try harness.writeConfig(ag.socketPath(), "/bin/bash");

    const cmd = "printf hi; printf err >&2; exit 3";
    const r = try harness.runPiped(a, &.{ "armadillo-observer", "-c", cmd }, try sessionEnv(a, &.{}), "");
    try testing.expectEqual(@as(u8, 3), r.code);
    try testing.expectEqualStrings("hi", r.stdout);
    try testing.expectEqualStrings("err", r.stderr);

    const lines = try ag.waitEnd(a);
    const start = rec(lines[0]).?;
    try testing.expectEqualStrings("start", start.get("type").?.string);
    try testing.expect(!start.get("tty").?.bool);
    try testing.expectEqualStrings(cmd, start.get("cmd").?.string);
    const out = try harness.decodedOutput(a, lines);
    try testing.expect(std.mem.indexOf(u8, out, "hi") != null);
    try testing.expect(std.mem.indexOf(u8, out, "err") != null);
    const end = try lastRec(lines);
    try testing.expectEqualStrings("end", end.get("type").?.string);
    try testing.expectEqual(@as(i64, 3), end.get("exit").?.integer);
}

test "observer_login_argv0_with_command_runs_command" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-su-c", &.{});
    defer ag.stop();
    try harness.writeConfig(ag.socketPath(), "/bin/bash");

    // What `su - u -c cmd` / `runuser -l u -c cmd` exec: a dashed argv[0] plus -c.
    const cmd = "echo CMD-RAN-$0";
    const r = try harness.runPiped(a, &.{ "-armadillo-observer", "-c", cmd }, try sessionEnv(a, &.{}), "echo STDIN-SHELL-RAN\n");
    try testing.expectEqual(@as(u8, 0), r.code);
    try testing.expect(std.mem.indexOf(u8, r.stdout, "CMD-RAN--bash") != null); // login semantics kept
    try testing.expect(std.mem.indexOf(u8, r.stdout, "STDIN-SHELL-RAN") == null);
    const lines = try ag.waitEnd(a);
    try testing.expectEqualStrings(cmd, rec(lines[0]).?.get("cmd").?.string);
    try testing.expect(std.mem.indexOf(u8, try harness.decodedOutput(a, lines), "CMD-RAN--bash") != null);
}

test "observer_command_with_tty_recorded" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-cmd-tty", &.{});
    defer ag.stop();
    try harness.writeConfig(ag.socketPath(), "/bin/bash");
    var ob = try harness.Observer.start(testing.allocator, &.{ "x", "-c", "echo tty-cmd" }, try sessionEnv(a, &.{}), ws80x24);
    defer ob.deinit();

    try ob.expect("tty-cmd", 5000);
    try testing.expectEqual(@as(u8, 0), try ob.wait(5000));
    const lines = try ag.waitEnd(a);
    const start = rec(lines[0]).?;
    try testing.expect(start.get("tty").?.bool);
    try testing.expectEqualStrings("echo tty-cmd", start.get("cmd").?.string);
    try testing.expect(std.mem.indexOf(u8, try harness.decodedOutput(a, lines), "tty-cmd") != null);
    const end = try lastRec(lines);
    try testing.expectEqualStrings("end", end.get("type").?.string);
    try testing.expectEqual(@as(i64, 0), end.get("exit").?.integer);
    try testing.expect(end.get("signal").? == .null);
}

test "observer_file_transfer_not_recorded" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-sftp", &.{});
    defer ag.stop();
    // Exec'd directly: "$0 $#" shows no shell ran it (a `sh -c` would not pass two args).
    const server = try writeScript(a, "bin/sftp-server", "#!/bin/sh\nprintf SECRETFILE-%s \"$#\"\n");
    try harness.writeConfigSftp(ag.socketPath(), "/bin/bash", server);

    const r = try harness.runPiped(a, &.{ "x", "-c", try std.fmt.allocPrint(a, "{s} -e  -l", .{server}) }, try sessionEnv(a, &.{}), "");
    try testing.expectEqual(@as(u8, 0), r.code);
    try testing.expectEqualStrings("SECRETFILE-2", r.stdout);

    const lines = try ag.waitEnd(a);
    try testing.expectEqual(@as(usize, 2), lines.len);
    try testing.expectEqualStrings("start", rec(lines[0]).?.get("type").?.string);
    try testing.expectEqualStrings("end", rec(lines[1]).?.get("type").?.string);
    const raw = try ag.spoolBytes(a);
    var b64: [std.base64.standard.Encoder.calcSize("SECRETFILE".len)]u8 = undefined;
    try testing.expect(std.mem.indexOf(u8, raw, "SECRETFILE") == null);
    try testing.expect(std.mem.indexOf(u8, raw, std.base64.standard.Encoder.encode(&b64, "SECRETFILE")) == null);
}

test "observer_fake_sftp_server_recorded" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-fake-sftp", &.{});
    defer ag.stop();
    const real = try writeScript(a, "bin/sftp-server", "#!/bin/sh\nexit 0\n");
    try harness.writeConfigSftp(ag.socketPath(), "/bin/bash", real);
    const env = try sessionEnv(a, &.{});
    // A user-owned `sftp-server` that is really a shell.
    const fake = try std.fmt.allocPrint(a, "{s}/home/bin/sftp-server", .{(try harness.itPaths(a)).dir});
    try std.Io.Dir.cwd().createDirPath(testing.io, std.fs.path.dirname(fake).?);
    try std.Io.Dir.cwd().symLink(testing.io, "/bin/bash", fake, .{});

    const r = try harness.runPiped(a, &.{ "x", "-c", fake }, env, "echo LEAK-$((3*3))\n");
    try testing.expectEqualStrings("LEAK-9\n", r.stdout);
    const lines = try ag.waitEnd(a);
    try testing.expect(std.mem.indexOf(u8, try harness.decodedOutput(a, lines), "LEAK-9") != null);
}

test "observer_scp_with_shell_tail_recorded" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-scp-tail", &.{});
    defer ag.stop();
    try harness.writeConfig(ag.socketPath(), "/bin/bash");

    const r = try harness.runPiped(a, &.{ "x", "-c", "scp -f /dev/null </dev/null; bash" }, try sessionEnv(a, &.{}), "echo LEAK2-$((5*5))\n");
    try testing.expect(std.mem.indexOf(u8, r.stdout, "LEAK2-25") != null);
    const lines = try ag.waitEnd(a);
    try testing.expect(std.mem.indexOf(u8, try harness.decodedOutput(a, lines), "LEAK2-25") != null);
}

test "observer_scp_source_mode_passes_through" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    std.Io.Dir.accessAbsolute(testing.io, "/usr/bin/scp", .{ .execute = true }) catch return error.SkipZigTest;
    var ag = try harness.Agent.start(testing.allocator, "obs-scp-src", &.{});
    defer ag.stop();
    try harness.writeConfig(ag.socketPath(), "/bin/bash");
    const file = try writeScript(a, "scp-src/payload", "SCPSECRET");

    // Three acks: start, after the header, after the data.
    const r = try harness.runPiped(a, &.{ "x", "-c", try std.fmt.allocPrint(a, "scp -f {s}", .{file}) }, try sessionEnv(a, &.{}), "\x00\x00\x00");
    try testing.expectEqual(@as(u8, 0), r.code);
    try testing.expect(std.mem.indexOf(u8, r.stdout, "SCPSECRET") != null);
    const lines = try ag.waitEnd(a);
    try testing.expectEqual(@as(usize, 2), lines.len);
    try testing.expect(std.mem.indexOf(u8, try ag.spoolBytes(a), "U0NQU0VDUkVU") == null); // base64("SCPSECRET")
}

/// Writes an executable `<it_dir>/<rel>`; returns its absolute path.
fn writeScript(a: std.mem.Allocator, rel: []const u8, body: []const u8) ![]const u8 {
    const p = try harness.itPaths(a);
    const path = try std.fmt.allocPrint(a, "{s}/{s}", .{ p.dir, rel });
    try std.Io.Dir.cwd().createDirPath(testing.io, std.fs.path.dirname(path).?);
    try std.Io.Dir.cwd().writeFile(testing.io, .{ .sub_path = path, .data = body, .flags = .{ .permissions = .fromMode(0o755) } });
    return path;
}

/// Accepts one connection, shuts down its read side (every later send by the observer fails
/// with EPIPE), then sends `ok\n`: the handshake succeeds but no record can be delivered.
fn acceptDeaf(lfd: c_int, conn: *c_int) void {
    conn.* = c.accept(lfd, null, null);
    if (conn.* < 0) return;
    _ = c.shutdown(conn.*, c.SHUT.RD);
    _ = c.write(conn.*, "ok\n", 3);
}

test "observer_refuses_transfer_when_start_undeliverable" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    const p = try harness.itPaths(a);
    try std.Io.Dir.cwd().createDirPath(io, p.dir);
    const sock = try std.fmt.allocPrint(a, "{s}/deaf.sock", .{p.dir});
    std.Io.Dir.deleteFileAbsolute(io, sock) catch {};
    defer std.Io.Dir.deleteFileAbsolute(io, sock) catch {};
    const marker = try std.fmt.allocPrint(a, "{s}/deaf-ran", .{p.dir});
    std.Io.Dir.deleteFileAbsolute(io, marker) catch {};
    const server = try writeScript(a, "deaf/sftp-server", try std.fmt.allocPrint(a, "#!/bin/sh\ntouch {s}\nprintf SECRETFILE\n", .{marker}));

    var addr: std.os.linux.sockaddr.un = .{ .path = @splat(0) };
    @memcpy(addr.path[0..sock.len], sock);
    const lfd = c.socket(c.AF.UNIX, c.SOCK.STREAM | c.SOCK.CLOEXEC, 0);
    try testing.expect(lfd >= 0);
    defer _ = c.close(lfd);
    try testing.expectEqual(@as(c_int, 0), c.bind(lfd, @ptrCast(&addr), @sizeOf(std.os.linux.sockaddr.un)));
    try testing.expectEqual(@as(c_int, 0), c.listen(lfd, 1));
    var conn: c_int = -1;
    const th = try std.Thread.spawn(.{}, acceptDeaf, .{ lfd, &conn });
    defer if (conn >= 0) {
        _ = c.close(conn);
    };

    try harness.writeConfigSftp(sock, "/bin/bash", server);
    const r = harness.runPiped(a, &.{ "x", "-c", server }, try sessionEnv(a, &.{}), "");
    th.join();
    const res = try r;
    try testing.expectEqual(@as(u8, 1), res.code);
    try testing.expect(std.mem.indexOf(u8, res.stderr, "Armadillo Zero recorder unavailable; login refused") != null);
    try testing.expectEqualStrings("", res.stdout);
    try testing.expectError(error.FileNotFound, std.Io.Dir.accessAbsolute(io, marker, .{}));
}

test "observer_non_tty_login_recorded" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "obs-login-pipe", &.{});
    defer ag.stop();
    try harness.writeConfig(ag.socketPath(), "/bin/bash");

    const r = try harness.runPiped(a, &.{"-armadillo-observer"}, try sessionEnv(a, &.{}), "echo piped\n");
    try testing.expectEqual(@as(u8, 0), r.code);
    // A login shell sources /etc/profile, which may print escape codes of its own.
    try testing.expect(std.mem.indexOf(u8, r.stdout, "piped\n") != null);

    const lines = try ag.waitEnd(a);
    const start = rec(lines[0]).?;
    try testing.expect(!start.get("tty").?.bool);
    try testing.expect(start.get("cmd").? == .null);
    const out = try harness.decodedOutput(a, lines);
    try testing.expect(std.mem.indexOf(u8, out, "piped\n") != null);
    try testing.expect(std.mem.indexOf(u8, out, "echo piped") == null); // stdin is never recorded
    try testing.expectEqualStrings("end", (try lastRec(lines)).get("type").?.string);
}

/// `<it_dir>/<name>.sock`, for a FakeAgent.
fn fakeSock(a: std.mem.Allocator, name: []const u8) ![]const u8 {
    const p = try harness.itPaths(a);
    try std.Io.Dir.cwd().createDirPath(testing.io, p.dir);
    return std.fmt.allocPrint(a, "{s}/{s}.sock", .{ p.dir, name });
}

/// Waits up to 2 s until no process has `AZ_IT_MARK=<mark>` in its environment.
fn waitNoProcWith(mark: []const u8) !void {
    const io = testing.io;
    var want_buf: [64]u8 = undefined;
    const want = try std.fmt.bufPrint(&want_buf, "AZ_IT_MARK={s}\x00", .{mark});
    const deadline = harness.nowMs() + 2000;
    while (true) {
        var found: ?[]const u8 = null;
        var proc = try std.Io.Dir.openDirAbsolute(io, "/proc", .{ .iterate = true });
        defer proc.close(io);
        var it = proc.iterate();
        var path: [64]u8 = undefined;
        var env: [65536]u8 = undefined;
        var name: [16]u8 = undefined;
        while (try it.next(io)) |ent| {
            _ = std.fmt.parseInt(u32, ent.name, 10) catch continue;
            const text = proc.readFile(io, try std.fmt.bufPrint(&path, "{s}/environ", .{ent.name}), &env) catch continue;
            if (std.mem.indexOf(u8, text, want) != null) {
                const n = @min(ent.name.len, name.len);
                @memcpy(name[0..n], ent.name[0..n]);
                found = name[0..n];
                break;
            }
        }
        const pid = found orelse return;
        if (harness.nowMs() >= deadline) {
            std.debug.print("process {s} still has AZ_IT_MARK={s}\n", .{ pid, mark });
            return error.LeftoverProcess;
        }
        _ = c.poll(undefined, 0, 20);
    }
}

const disconnected = "Armadillo Zero recorder disconnected; ending session";

test "observer_slow_agent_pauses_not_kills" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sock = try fakeSock(a, "fa-slow");
    var fa = try harness.FakeAgent.start(testing.allocator, sock, .slow);
    defer fa.stop();
    try harness.writeConfig(sock, "/bin/bash");
    var ob = try harness.Observer.start(testing.allocator, &.{}, try sessionEnv(a, &.{}), ws80x24);
    defer ob.deinit();

    try ob.send("head -c 3000000 /dev/zero | base64 -w 76; echo done-'az'\r");
    const deadline = harness.nowMs() + 30000;
    var scanned: usize = 0;
    while (std.mem.indexOfPos(u8, ob.transcript.items, scanned, "done-az") == null) {
        scanned = ob.transcript.items.len -| ("done-az".len - 1);
        if (harness.nowMs() >= deadline or !try ob.pump(100)) return error.Timeout;
        // Records carry the output base64-encoded (>= 4/3 of its size). Unless the observer stops
        // reading at the 1 MiB queue cap, the terminal runs far ahead of the slow agent; the
        // second MiB is slack for the socket buffer.
        try testing.expect(ob.transcript.items.len * 4 / 3 <= fa.bytesReceived() + (1 << 20) + (512 << 10));
    }
    try ob.send("exit\r");
    try testing.expectEqual(@as(u8, 0), try ob.wait(10000));

    const bytes = fa.received();
    try testing.expectEqual(bytes.len, fa.bytesReceived());
    try testing.expect(std.mem.endsWith(u8, bytes, "\n"));
    var seq: i64 = 0;
    var last: []const u8 = "";
    var decoded: usize = 0;
    var it = std.mem.splitScalar(u8, bytes[0 .. bytes.len - 1], '\n');
    while (it.next()) |l| : (seq += 1) {
        const r = (try std.json.parseFromSliceLeaky(std.json.Value, a, l, .{})).object;
        try testing.expectEqual(seq, r.get("seq").?.integer);
        last = r.get("type").?.string;
        if (std.mem.eql(u8, last, "out")) decoded += try std.base64.standard.Decoder.calcSizeForSlice(r.get("data").?.string);
    }
    try testing.expectEqualStrings("end", last);
    try testing.expect(decoded >= 4_000_000);
}

test "observer_agent_disconnect_ends_session" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sock = try fakeSock(a, "fa-cut");
    var fa = try harness.FakeAgent.start(testing.allocator, sock, .close_after_first_line);
    defer fa.stop();
    try harness.writeConfig(sock, "/bin/bash");
    var ob = try harness.Observer.start(testing.allocator, &.{}, try sessionEnv(a, &.{.{ "AZ_IT_MARK", "cut-pty" }}), ws80x24);
    defer ob.deinit();

    // The cut lands right after `start`, maybe before the shell runs anything: the /proc scan,
    // not a command's timing, proves the shell is gone.
    // The prompt (`az$ `) may be on screen without a newline: the message must start a line.
    try ob.expect("\r\n" ++ disconnected ++ "\r\n", 5000);
    try testing.expectEqual(@as(u8, 1), try ob.wait(5000));
    try waitNoProcWith("cut-pty");
}

test "observer_agent_disconnect_ends_file_transfer" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sock = try fakeSock(a, "fa-cut-sftp");
    var fa = try harness.FakeAgent.start(testing.allocator, sock, .close_after_first_line);
    defer fa.stop();
    const server = try writeScript(a, "cut/sftp-server", "#!/bin/sh\nsleep 15; printf finished\n");
    try harness.writeConfigSftp(sock, "/bin/bash", server);

    const r = try harness.runPiped(a, &.{ "x", "-c", server }, try sessionEnv(a, &.{.{ "AZ_IT_MARK", "cut-sftp" }}), "");
    try testing.expectEqual(@as(u8, 1), r.code);
    try testing.expect(std.mem.indexOf(u8, r.stderr, disconnected ++ "\n") != null);
    try testing.expect(std.mem.indexOf(u8, r.stdout, "finished") == null);
    try waitNoProcWith("cut-sftp");
}

test "observer_agent_disconnect_after_child_exit_fails" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sock = try fakeSock(a, "fa-cut-late");
    var fa = try harness.FakeAgent.start(testing.allocator, sock, .stall_then_close);
    defer fa.stop();
    try harness.writeConfig(sock, "/bin/bash");

    // 600 kB fits the observer's 1 MiB queue, so the child exits at once, long before the agent
    // hangs up 500 ms later. The records past the socket buffer, `end` among them, are still
    // queued then: the final flush fails and the child's exit 3 must not be reported.
    const r = try harness.runPiped(a, &.{ "x", "-c", "head -c 600000 /dev/zero; exit 3" }, try sessionEnv(a, &.{}), "");
    try testing.expectEqual(@as(u8, 1), r.code);
    try testing.expectEqual(@as(usize, 600000), r.stdout.len);
    try testing.expect(std.mem.indexOf(u8, r.stderr, disconnected ++ "\n") != null);
    try testing.expect(std.mem.indexOf(u8, fa.received(), "\"type\":\"end\"") == null);
}

// ---- agent restart marking, durability, limits ----

fn lastEnvelopeIsAbnormal(lines: []const std.json.Value, reason: []const u8) bool {
    const ev = lines[lines.len - 1].object.get("agent") orelse return false;
    return std.mem.eql(u8, ev.object.get("type").?.string, "abnormal_end") and std.mem.eql(u8, ev.object.get("reason").?.string, reason);
}

test "agent_restart_marks_open_sessions" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "agent-restart", &.{});
    // First session ends normally, so its file must stay untouched by the restart.
    {
        var done = try openSession(a, &ag);
        defer done.deinit();
        try done.send("exit 0\r");
        try testing.expectEqual(@as(u8, 0), try done.wait(5000));
    }
    _ = try ag.waitEnd(a);
    const before = try a.dupe(u8, try ag.spoolBytes(a));

    var ob = try openSession(a, &ag);
    defer ob.deinit();
    try ob.send("echo hello-'az'\r");
    try ob.expect("hello-az", 5000);
    ag.kill(9);
    _ = ag.child.wait(testing.io) catch {};
    try ob.expect("\r\n" ++ disconnected ++ "\r\n", 5000);
    try testing.expectEqual(@as(u8, 1), try ob.wait(5000));

    // Restart on the same spool; the dead agent's paths are reused, so free its copies only.
    testing.allocator.free(ag.sock);
    testing.allocator.free(ag.spool);
    testing.allocator.free(ag.err_path);
    ag = try harness.Agent.start(testing.allocator, "agent-restart", &.{});
    defer ag.stop();
    const lines = try ag.spoolLines(a);
    var open: usize = 0;
    var marked: usize = 0;
    var sids: std.StringHashMap(void) = .init(a);
    for (lines) |l| try sids.put(l.object.get("sid").?.string, {});
    var it = sids.keyIterator();
    while (it.next()) |sid| {
        var last: ?std.json.Value = null;
        for (lines) |l| if (std.mem.eql(u8, l.object.get("sid").?.string, sid.*)) {
            last = l;
        };
        if (rec(last.?)) |r| {
            try testing.expectEqualStrings("end", r.get("type").?.string);
        } else {
            open += 1;
            if (lastEnvelopeIsAbnormal(&.{last.?}, "agent_restart")) marked += 1;
        }
    }
    try testing.expectEqual(@as(usize, 1), open);
    try testing.expectEqual(@as(usize, 1), marked);
    // The ended file's bytes are all still present, unchanged.
    try testing.expect(std.mem.indexOf(u8, try ag.spoolBytes(a), before) != null);
}

test "agent_connection_cap" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "agent-cap", &.{ "--max-conns", "2" });
    defer ag.stop();
    var fds: [3]std.posix.fd_t = undefined;
    for (&fds) |*fd| fd.* = try harness.connectRaw(ag.socketPath());
    defer for (fds) |fd| {
        _ = c.close(fd);
    };
    try readOk(fds[0]);
    try readOk(fds[1]);
    for (fds[0..2]) |fd| try sendAll(fd, start_line);
    var b: [1]u8 = undefined;
    try testing.expectEqual(@as(isize, 0), c.read(fds[2], &b, 1));
    _ = try ag.waitLines(a, 2);
    try testing.expectEqual(@as(usize, 2), (try ag.spoolLines(a)).len);
    try testing.expect(std.mem.indexOf(u8, try ag.stderrText(a), "connection limit") != null);
}

test "agent_per_uid_cap" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // max(4, 16/8) = 4 concurrent sessions per uid, well under the global cap.
    var ag = try harness.Agent.start(testing.allocator, "agent-uid-cap", &.{ "--max-conns", "16" });
    defer ag.stop();
    var fds: [5]std.posix.fd_t = undefined;
    for (&fds) |*fd| fd.* = try harness.connectRaw(ag.socketPath());
    defer for (fds) |fd| {
        _ = c.close(fd);
    };
    for (fds[0..4]) |fd| try readOk(fd);
    var b: [1]u8 = undefined;
    try testing.expectEqual(@as(isize, 0), c.read(fds[4], &b, 1));
    try testing.expect(std.mem.indexOf(u8, try ag.stderrText(a), "per-uid limit") != null);
}

test "agent_drops_connection_without_start" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "agent-no-start", &.{});
    defer ag.stop();
    const fd = try harness.connectRaw(ag.socketPath());
    defer _ = c.close(fd);
    try readOk(fd);
    try sendAll(fd, "{\"v\":1,"); // a partial line is not a start
    var pfd = [1]c.pollfd{.{ .fd = fd, .events = c.POLL.IN, .revents = 0 }};
    const t0 = harness.nowMs();
    try testing.expectEqual(@as(c_int, 1), c.poll(&pfd, 1, 8000));
    try testing.expect(harness.nowMs() - t0 >= 4500);
    var b: [1]u8 = undefined;
    try testing.expectEqual(@as(isize, 0), c.read(fd, &b, 1)); // dropped
    const lines = try ag.waitLines(a, 2);
    try testing.expectEqual(@as(usize, 2), lines.len);
    const err = lines[0].object.get("agent").?.object;
    try testing.expectEqualStrings("error", err.get("type").?.string);
    try testing.expectEqualStrings("no start within 5s", err.get("detail").?.string);
    try testing.expect(lastEnvelopeIsAbnormal(lines, "invalid"));
}

test "agent_disk_threshold_refuses" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "agent-disk", &.{ "--min-free", "18446744073709551615" });
    defer ag.stop();
    try harness.writeConfig(ag.socketPath(), "/bin/bash");
    var ob = try harness.Observer.start(testing.allocator, &.{}, try sessionEnv(a, &.{.{ "SSH_CONNECTION", "10.0.2.2 51544 10.0.2.15 22" }}), ws80x24);
    defer ob.deinit();
    try ob.expect("Armadillo Zero recorder unavailable; login refused\r\n", 3000);
    try testing.expectEqual(@as(u8, 1), try ob.wait(1000));
    try testing.expectEqual(@as(usize, 0), (try ag.spoolLines(a)).len);
    try testing.expect(std.mem.indexOf(u8, try ag.stderrText(a), "free space") != null);
}

fn spoolPathFor(a: std.mem.Allocator, name: []const u8) ![]const u8 {
    const p = try harness.itPaths(a);
    try std.Io.Dir.cwd().createDirPath(testing.io, p.dir);
    return std.fmt.allocPrint(a, "{s}/{s}-spool", .{ p.dir, name });
}

const open_env = "{\"sid\":\"0123456789abcdef0123456789abcdef\",\"uid\":1000,\"pid\":42,\"recv\":\"2026-12-06T02:14:07.123Z\",\"rec\":{\"v\":1,\"type\":\"start\",\"seq\":0}}\n";

test "agent_second_start_does_not_mark_live_sessions" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ag = try harness.Agent.start(testing.allocator, "agent-second", &.{});
    defer ag.stop();
    const fd = try harness.connectRaw(ag.socketPath());
    defer _ = c.close(fd);
    try readOk(fd);
    try sendAll(fd, start_line);
    _ = try ag.waitLines(a, 1);
    var other = try spawnAgent(a, ag.socketPath(), ag.spool);
    try expectRefused(&other);
    const lines = try ag.spoolLines(a);
    try testing.expectEqual(@as(usize, 1), lines.len);
    try testing.expect(lines[0].object.get("rec") != null);
    const fd2 = try harness.connectRaw(ag.socketPath());
    defer _ = c.close(fd2);
    try readOk(fd2);
}

test "agent_restart_drops_torn_fragment_and_leaves_empty_files" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    const spool = try spoolPathFor(a, "agent-torn");
    std.Io.Dir.cwd().deleteTree(io, spool) catch {};
    try std.Io.Dir.createDirAbsolute(io, spool, @fromBackingInt(@intCast(0o700)));
    try std.Io.Dir.cwd().setFilePermissions(io, spool, @fromBackingInt(@intCast(0o700)), .{});
    const torn = try std.fmt.allocPrint(a, "{s}/0123456789abcdef0123456789abcdef.ndjson", .{spool});
    const empty = try std.fmt.allocPrint(a, "{s}/empty.ndjson", .{spool});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = torn, .data = open_env ++ "{\"sid\":\"0123456789abcdef0123456789abcdef\",\"ui" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = empty, .data = "" });
    var ag = try harness.Agent.start(testing.allocator, "agent-torn", &.{});
    defer ag.stop();
    const lines = try ag.spoolLines(a);
    try testing.expectEqual(@as(usize, 2), lines.len);
    try testing.expect(lines[0].object.get("rec") != null);
    try testing.expect(lastEnvelopeIsAbnormal(lines, "agent_restart"));
    try testing.expectEqual(@as(i64, 42), lines[1].object.get("pid").?.integer);
    try testing.expectEqual(@as(u64, 0), (try std.Io.Dir.cwd().statFile(io, empty, .{})).size);
    const err = try ag.stderrText(a);
    try testing.expect(std.mem.indexOf(u8, err, "dropped torn fragment of 45 bytes") != null);
    try testing.expect(std.mem.indexOf(u8, err, "empty session file empty.ndjson left as-is") != null);
}

test "agent_fails_closed_when_spool_file_unrecoverable" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    const spool = try spoolPathFor(a, "agent-badfile");
    const sock = try std.fmt.allocPrint(a, "{s}.sock", .{spool[0 .. spool.len - "-spool".len]});
    std.Io.Dir.cwd().deleteTree(io, spool) catch {};
    try std.Io.Dir.createDirAbsolute(io, spool, @fromBackingInt(@intCast(0o700)));
    try std.Io.Dir.cwd().setFilePermissions(io, spool, @fromBackingInt(@intCast(0o700)), .{});
    defer std.Io.Dir.cwd().deleteTree(io, spool) catch {};
    defer std.Io.Dir.deleteFileAbsolute(io, std.fmt.allocPrint(a, "{s}.lock", .{sock}) catch sock) catch {};
    // A directory named like a session file cannot be opened for appending (also true as root).
    try std.Io.Dir.createDirAbsolute(io, try std.fmt.allocPrint(a, "{s}/x.ndjson", .{spool}), @fromBackingInt(@intCast(0o700)));
    std.Io.Dir.deleteFileAbsolute(io, sock) catch {};
    var child = try spawnAgent(a, sock, spool);
    try expectRefused(&child);
    try testing.expectError(error.FileNotFound, std.Io.Dir.accessAbsolute(io, sock, .{}));
}

extern "c" fn mkfifo(path: [*:0]const u8, mode: c_uint) c_int;

test "agent_fails_closed_on_non_regular_session_file" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    const spool = try spoolPathFor(a, "agent-fifo");
    const sock = try std.fmt.allocPrint(a, "{s}.sock", .{spool[0 .. spool.len - "-spool".len]});
    std.Io.Dir.cwd().deleteTree(io, spool) catch {};
    try std.Io.Dir.createDirAbsolute(io, spool, @fromBackingInt(@intCast(0o700)));
    try std.Io.Dir.cwd().setFilePermissions(io, spool, @fromBackingInt(@intCast(0o700)), .{});
    defer std.Io.Dir.cwd().deleteTree(io, spool) catch {};
    defer std.Io.Dir.deleteFileAbsolute(io, std.fmt.allocPrint(a, "{s}.lock", .{sock}) catch sock) catch {};
    const fifo = try std.fmt.allocPrintSentinel(a, "{s}/x.ndjson", .{spool}, 0);
    try testing.expectEqual(@as(c_int, 0), mkfifo(fifo.ptr, 0o600));
    std.Io.Dir.deleteFileAbsolute(io, sock) catch {};
    var child = try spawnAgent(a, sock, spool);
    try expectRefused(&child);
    try testing.expectError(error.FileNotFound, std.Io.Dir.accessAbsolute(io, sock, .{}));
}
