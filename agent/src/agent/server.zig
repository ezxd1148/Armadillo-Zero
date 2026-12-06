const std = @import("std");
const record = @import("record");
const session = @import("session.zig");

const c = std.c;
const linux = std.os.linux;

pub const Options = struct {
    socket_path: []const u8,
    spool_dir: []const u8,
    max_conns: u16 = 64,
    /// Accepted for the CLI; low-disk handling is not implemented yet.
    min_free_bytes: u64 = 64 * 1024 * 1024,
};

const Conn = struct {
    fd: c_int,
    file: c_int,
    sess: session.Session,
};

/// Tests point this at a buffer to observe log lines; null means stderr.
var log_sink: ?*std.Io.Writer = null;

fn log(comptime fmt: []const u8, args: anytype) void {
    const line = "armadillo-agent: " ++ fmt ++ "\n";
    if (log_sink) |w| w.print(line, args) catch {} else std.debug.print(line, args);
}

fn cstr(buf: *[std.fs.max_path_bytes:0]u8, s: []const u8) ![:0]const u8 {
    return std.fmt.bufPrintSentinel(buf, "{s}", .{s}, 0) catch error.NameTooLong;
}

fn writeAll(fd: c_int, bytes: []const u8) !void {
    var rest = bytes;
    while (rest.len > 0) {
        const n = c.write(fd, rest.ptr, rest.len);
        if (n < 0) {
            switch (std.posix.errno(n)) {
                .INTR => continue,
                .PIPE => return error.BrokenPipe,
                else => return error.WriteFailed,
            }
        }
        rest = rest[@intCast(n)..];
    }
}

/// Takes an exclusive lock on `<path>.lock`, held (fd left open) for the process lifetime.
/// Only the holder may unlink/bind/publish the socket, so two agents can never race on it.
fn lockSocketPath(path: []const u8) !void {
    var lb: [std.fs.max_path_bytes:0]u8 = undefined;
    const lock = std.fmt.bufPrintSentinel(&lb, "{s}.lock", .{path}, 0) catch return error.NameTooLong;
    const fd = c.open(lock.ptr, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true }, @as(c.mode_t, 0o600));
    if (fd < 0) return error.LockFailed;
    if (c.flock(fd, c.LOCK.EX | c.LOCK.NB) != 0) {
        log("another agent owns {s}", .{path});
        _ = c.close(fd);
        return error.AlreadyRunning;
    }
}

fn listenSocket(path: []const u8) !c_int {
    try lockSocketPath(path);
    var pb: [std.fs.max_path_bytes:0]u8 = undefined;
    var tb: [std.fs.max_path_bytes:0]u8 = undefined;
    const final = try cstr(&pb, path);
    const tmp = std.fmt.bufPrintSentinel(&tb, "{s}.tmp", .{path}, 0) catch return error.NameTooLong;
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    if (tmp.len >= addr.path.len) return error.NameTooLong;
    @memcpy(addr.path[0..tmp.len], tmp);
    _ = c.unlink(tmp.ptr);
    const fd = c.socket(c.AF.UNIX, c.SOCK.STREAM | c.SOCK.CLOEXEC | c.SOCK.NONBLOCK, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer _ = c.close(fd);
    if (c.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un)) != 0) return error.BindFailed;
    if (c.chmod(tmp.ptr, 0o666) != 0) return error.ChmodFailed;
    if (c.listen(fd, 64) != 0) return error.ListenFailed;
    // Publishing by rename means a visible socket is already chmod'ed and listening, and
    // replaces any stale one.
    if (c.rename(tmp.ptr, final.ptr) != 0) return error.RenameFailed;
    return fd;
}

fn recvNow(buf: *[24]u8) []const u8 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(.REALTIME, &ts);
    return record.isoWall(buf, @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000), true);
}

fn accept(gpa: std.mem.Allocator, listen_fd: c_int, spool_fd_dir: []const u8, conns: *std.ArrayList(Conn), opts: Options) !void {
    const fd = c.accept4(listen_fd, null, null, c.SOCK.CLOEXEC | c.SOCK.NONBLOCK);
    if (fd < 0) return;
    errdefer _ = c.close(fd);
    if (conns.items.len >= opts.max_conns) return error.TooManyConnections;

    var cred: extern struct { pid: i32, uid: u32, gid: u32 } = undefined;
    var len: c.socklen_t = @sizeOf(@TypeOf(cred));
    if (c.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PEERCRED, &cred, &len) != 0) return error.PeerCredFailed;

    var raw: [16]u8 = undefined;
    if (c.getrandom(&raw, raw.len, 0) != raw.len) return error.RandomFailed;
    const sid: [32]u8 = std.fmt.bytesToHex(raw, .lower);

    var pb: [std.fs.max_path_bytes:0]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pb, "{s}/{s}.ndjson", .{ spool_fd_dir, sid }, 0) catch return error.NameTooLong;
    const file = c.open(path.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .APPEND = true, .CLOEXEC = true }, @as(c.mode_t, 0o600));
    if (file < 0) return error.SpoolOpenFailed;
    errdefer _ = c.close(file);
    try conns.append(gpa, .{ .fd = fd, .file = file, .sess = .init(gpa, sid, cred.uid, cred.pid) });
    // From here conns owns both descriptors; the errdefers above no longer apply (nothing below returns an error).
    writeAll(fd, "ok\n") catch |e| {
        closeConn(&conns.items[conns.items.len - 1]);
        _ = conns.pop();
        if (e != error.BrokenPipe) log("accept: {s}", .{@errorName(e)});
    };
}

fn closeConn(conn: *Conn) void {
    conn.sess.deinit();
    _ = c.close(conn.file);
    _ = c.close(conn.fd);
}

fn closeEnvelope(sess: *session.Session, out: *std.Io.Writer, tsb: *[24]u8, reason: session.Reason) !void {
    try sess.close(out, recvNow(tsb), reason);
}

/// Writes the closing envelope; a failure is logged, never propagated.
fn closeWith(sess: *session.Session, out: *std.Io.Writer, tsb: *[24]u8, reason: session.Reason) void {
    closeEnvelope(sess, out, tsb, reason) catch |e| log("session {s}: close: {s}", .{ sess.sid, @errorName(e) });
}

/// Reads and feeds one connection; returns true when it must be dropped.
fn serve(gpa: std.mem.Allocator, conn: *Conn) bool {
    var buf: [16 * 1024]u8 = undefined;
    var tsb: [24]u8 = undefined;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const n = c.read(conn.fd, &buf, buf.len);
    var drop = false;
    if (n < 0) {
        const e = std.posix.errno(n);
        if (e == .AGAIN or e == .INTR) return false;
        log("session {s}: read: {s}", .{ conn.sess.sid, @tagName(e) });
        drop = true;
        closeWith(&conn.sess, &out.writer, &tsb, .disconnect);
    } else if (n == 0) {
        drop = true;
        closeWith(&conn.sess, &out.writer, &tsb, .disconnect);
    } else {
        conn.sess.feed(buf[0..@intCast(n)], &out.writer, recvNow(&tsb)) catch |err| {
            drop = true;
            switch (err) {
                // Invalid already wrote its `error` envelope; stop feeding and mark the end.
                error.Invalid => closeWith(&conn.sess, &out.writer, &tsb, .invalid),
                else => log("session {s}: feed: {s}", .{ conn.sess.sid, @errorName(err) }),
            }
        };
    }
    // Envelopes produced before an error in the same feed are already in `out`; keep them.
    writeAll(conn.file, out.written()) catch |e| {
        log("session {s}: spool write: {s}", .{ conn.sess.sid, @errorName(e) });
        drop = true;
    };
    return drop;
}

pub fn run(gpa: std.mem.Allocator, opts: Options) !noreturn {
    var db: [std.fs.max_path_bytes:0]u8 = undefined;
    const dir = try cstr(&db, opts.spool_dir);
    const rc = c.mkdir(dir.ptr, 0o700);
    if (rc != 0 and std.posix.errno(rc) != .EXIST) return error.SpoolDirFailed;
    var stx: linux.Statx = undefined;
    if (linux.errno(linux.statx(linux.AT.FDCWD, dir.ptr, 0, .{ .TYPE = true, .MODE = true, .UID = true }, &stx)) != .SUCCESS) return error.SpoolDirFailed;
    if (stx.mode & linux.S.IFMT != linux.S.IFDIR or stx.uid != c.geteuid() or stx.mode & 0o077 != 0) {
        log("spool dir {s} must be a directory owned by uid {d} with mode 0700", .{ opts.spool_dir, c.geteuid() });
        return error.SpoolDirInsecure;
    }
    const listen_fd = try listenSocket(opts.socket_path);
    var conns: std.ArrayList(Conn) = .empty;
    var pfds: std.ArrayList(c.pollfd) = .empty;
    while (true) {
        pfds.clearRetainingCapacity();
        try pfds.append(gpa, .{ .fd = listen_fd, .events = c.POLL.IN, .revents = 0 });
        for (conns.items) |cn| try pfds.append(gpa, .{ .fd = cn.fd, .events = c.POLL.IN, .revents = 0 });
        if (c.poll(pfds.items.ptr, @intCast(pfds.items.len), -1) < 0) continue;
        // Conns first (backwards, so swapRemove is safe); new accepts get appended afterwards.
        var i = conns.items.len;
        while (i > 0) {
            i -= 1;
            if (pfds.items[i + 1].revents == 0) continue;
            if (serve(gpa, &conns.items[i])) {
                closeConn(&conns.items[i]);
                _ = conns.swapRemove(i);
            }
        }
        if (pfds.items[0].revents != 0) accept(gpa, listen_fd, opts.spool_dir, &conns, opts) catch |e| log("accept: {s}", .{@errorName(e)});
    }
}

test "options_defaults" {
    const o: Options = .{ .socket_path = "s", .spool_dir = "d" };
    try std.testing.expectEqual(@as(u16, 64), o.max_conns);
}

test "close_failure_is_reported_and_next_close_works" {
    var sess: session.Session = .init(std.testing.allocator, "0123456789abcdef0123456789abcdef".*, 1, 2);
    defer sess.deinit();
    var tiny: [8]u8 = undefined;
    var small: std.Io.Writer = .fixed(&tiny);
    var ts: [24]u8 = undefined;
    try std.testing.expectError(error.WriteFailed, closeEnvelope(&sess, &small, &ts, .disconnect));
    var big: [512]u8 = undefined;
    var ok: std.Io.Writer = .fixed(&big);
    try closeEnvelope(&sess, &ok, &ts, .disconnect);
    try std.testing.expect(std.mem.indexOf(u8, ok.buffered(), "abnormal_end") != null);
}

test "closeWith_logs_failure_and_keeps_serving" {
    var sess: session.Session = .init(std.testing.allocator, "0123456789abcdef0123456789abcdef".*, 1, 2);
    defer sess.deinit();
    var logbuf: [256]u8 = undefined;
    var logw: std.Io.Writer = .fixed(&logbuf);
    log_sink = &logw;
    defer log_sink = null;
    var ts: [24]u8 = undefined;
    var bad = std.Io.Writer.failing;
    closeWith(&sess, &bad, &ts, .disconnect); // must return, not propagate
    try std.testing.expectEqualStrings("armadillo-agent: session 0123456789abcdef0123456789abcdef: close: WriteFailed\n", logw.buffered());
    var big: [512]u8 = undefined;
    var ok: std.Io.Writer = .fixed(&big);
    closeWith(&sess, &ok, &ts, .disconnect);
    try std.testing.expect(std.mem.indexOf(u8, ok.buffered(), "abnormal_end") != null);
    try std.testing.expectEqualStrings("armadillo-agent: session 0123456789abcdef0123456789abcdef: close: WriteFailed\n", logw.buffered()); // no new log line
}
