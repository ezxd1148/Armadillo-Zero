const std = @import("std");
const record = @import("record");
const session = @import("session.zig");

const c = std.c;
const linux = std.os.linux;

pub const Options = struct {
    socket_path: []const u8,
    spool_dir: []const u8,
    max_conns: u16 = 64,
    /// New connections are refused while the spool filesystem has less free space.
    min_free_bytes: u64 = 64 * 1024 * 1024,
};

const Conn = struct {
    fd: c_int,
    file: c_int,
    sess: session.Session,
    dirty: bool = false,
    last_sync: i64 = 0,
    /// After a failed fsync, no retry before this time (avoids a retry storm under sustained data).
    next_retry: i64 = 0,
    /// Monotonic accept time; a connection without a valid `start` by `start_timeout_ms` is dropped.
    accepted: i64 = 0,
};

const start_timeout_ms = 5000;

/// A closed session whose final fsync failed; its file stays open until a retry succeeds.
const Pending = struct { file: c_int, sid: [32]u8, next_retry: i64, uid: u32 };

fn nowMs() i64 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

/// Tests replace this to inject fsync failures.
var sync_fn: *const fn (c_int) callconv(.c) c_int = c.fsync;

/// A failed fsync leaves the file dirty and defers the retry by 1 s. Returns whether the file is durable.
/// `force` (the end/close path) makes one attempt even inside the backoff.
fn syncConn(conn: *Conn, now: i64, force: bool) bool {
    if (!force and now < conn.next_retry) return false;
    if (sync_fn(conn.file) != 0) {
        log("session {s}: fsync failed; will retry", .{conn.sess.sid});
        conn.next_retry = now + 1000;
        return false;
    }
    conn.dirty = false;
    conn.last_sync = now;
    return true;
}

/// Retries due pending syncs; a durable file is closed and dropped.
fn retryPending(list: *std.ArrayList(Pending), now: i64) void {
    var i = list.items.len;
    while (i > 0) {
        i -= 1;
        const p = &list.items[i];
        if (now < p.next_retry) continue;
        if (sync_fn(p.file) != 0) {
            log("session {s}: fsync failed after close; will retry", .{p.sid});
            p.next_retry = now + 1000;
            continue;
        }
        _ = c.close(p.file);
        _ = list.swapRemove(i);
    }
}

const Statvfs = extern struct { bsize: u64, frsize: u64, blocks: u64, bfree: u64, bavail: u64, rest: [16]u64 };
extern "c" fn statvfs(path: [*:0]const u8, buf: *Statvfs) c_int;
extern "c" fn readdir(dir: *c.DIR) ?*c.dirent;

extern "c" fn fstatvfs(fd: c_int, buf: *Statvfs) c_int;

/// Free bytes on the filesystem holding `fd`; null if fstatvfs fails. Tests replace it.
var free_fn: *const fn (c_int) ?u64 = fdFreeBytes;

fn fdFreeBytes(fd: c_int) ?u64 {
    var sv: Statvfs = undefined;
    if (fstatvfs(fd, &sv) != 0) return null;
    return std.math.mul(u64, sv.bavail, sv.frsize) catch std.math.maxInt(u64);
}

/// Free bytes available to unprivileged writers; null if statvfs fails.
fn freeBytes(dir: [:0]const u8) ?u64 {
    var sv: Statvfs = undefined;
    if (statvfs(dir.ptr, &sv) != 0) return null;
    return std.math.mul(u64, sv.bavail, sv.frsize) catch std.math.maxInt(u64);
}

const Last = struct {
    sid: []const u8,
    uid: u32,
    pid: i32,
    rec: ?struct { type: []const u8 } = null,
    agent: ?struct { type: []const u8 } = null,
};

/// Appends `abnormal_end` (agent_restart) to one spool file unless its last envelope already closed it.
/// shortcut: only the last 128 KiB is inspected and an empty file (no envelope to copy ids from)
/// is left alone; upgrade if envelopes can exceed that or empty files must be marked.
fn markIfOpen(gpa: std.mem.Allocator, dir: []const u8, name: []const u8) !void {
    var pb: [std.fs.max_path_bytes:0]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pb, "{s}/{s}", .{ dir, name }, 0) catch return error.NameTooLong;
    // NONBLOCK so a FIFO cannot hang the open; anything but a regular file then fails closed.
    const fd = c.open(path.ptr, .{ .ACCMODE = .RDWR, .APPEND = true, .CLOEXEC = true, .NONBLOCK = true });
    if (fd < 0) return error.SpoolOpenFailed;
    defer _ = c.close(fd);
    var stx: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &stx)) != .SUCCESS) return error.StatFailed;
    if (stx.mode & linux.S.IFMT != linux.S.IFREG) return error.NotRegularFile;
    var tail: [128 * 1024]u8 = undefined;
    const end = c.lseek(fd, 0, c.SEEK.END);
    if (end < 0) return error.SeekFailed;
    if (end == 0) return log("empty session file {s} left as-is", .{name});
    const start: i64 = @max(0, end - tail.len);
    const n = c.pread(fd, &tail, tail.len, start);
    if (n <= 0) return error.ReadFailed;
    var data: []const u8 = tail[0..@intCast(n)];
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    // A torn final write (crash mid-line) is cut back to the last newline before the event is appended.
    if (data[data.len - 1] != '\n') {
        const nl = std.mem.lastIndexOfScalar(u8, data, '\n') orelse return error.NoCompleteLine;
        const keep: usize = nl + 1;
        if (c.ftruncate(fd, @intCast(@as(usize, @intCast(start)) + keep)) != 0) return error.TruncateFailed;
        log("session file {s}: dropped torn fragment of {d} bytes", .{ name, data.len - keep });
        data = data[0..keep];
    }
    data = std.mem.trimEnd(u8, data, "\n");
    const line = data[if (std.mem.lastIndexOfScalar(u8, data, '\n')) |i| i + 1 else 0..];
    const parsed = try std.json.parseFromSlice(Last, gpa, line, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const l = parsed.value;
    if (l.rec) |r| if (std.mem.eql(u8, r.type, "end")) return;
    if (l.agent) |a| if (std.mem.eql(u8, a.type, "abnormal_end")) return;
    var tsb: [24]u8 = undefined;
    try session.writeAgentEvent(&out.writer, l.sid, l.uid, l.pid, recvNow(&tsb), "abnormal_end", .{ "reason", @tagName(session.Reason.agent_restart) });
    try writeAll(fd, out.written());
    if (c.fsync(fd) != 0) return error.FsyncFailed;
}

/// Fails closed: a file that cannot be recovered aborts startup rather than being left unmarked.
fn markInterrupted(gpa: std.mem.Allocator, dir: [:0]const u8) !void {
    const d = c.opendir(dir.ptr) orelse {
        log("cannot scan {s}", .{dir});
        return error.SpoolScanFailed;
    };
    defer _ = c.closedir(d);
    while (true) {
        c._errno().* = 0;
        const ent = readdir(d) orelse {
            if (c._errno().* != 0) {
                log("cannot read {s}: errno {d}", .{ dir, c._errno().* });
                return error.SpoolScanFailed;
            }
            break;
        };
        const name = std.mem.sliceTo(&ent.name, 0);
        if (!std.mem.endsWith(u8, name, ".ndjson")) continue;
        markIfOpen(gpa, dir, name) catch |e| {
            log("restart mark {s}: {s}", .{ name, @errorName(e) });
            return error.SpoolRecoveryFailed;
        };
    }
}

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

fn refuse(fd: c_int, comptime fmt: []const u8, args: anytype) void {
    log(fmt, args); // before close, so the reason is logged once the client sees EOF
    _ = c.close(fd);
}

fn atCapacity(active: usize, pending: usize, max: u16) bool {
    return active + pending >= max;
}

/// One uid (any local account can connect) may hold at most this many sessions, so it
/// cannot exhaust the global cap and lock observed users out.
fn perUidCap(max: u16) usize {
    return @max(4, max / 8);
}

fn uidAtCapacity(conns: []const Conn, pending: []const Pending, uid: u32, max: u16) bool {
    var n: usize = 0;
    for (conns) |cn| n += @intFromBool(cn.sess.uid == uid);
    for (pending) |p| n += @intFromBool(p.uid == uid);
    return n >= perUidCap(max);
}

fn accept(gpa: std.mem.Allocator, listen_fd: c_int, spool_fd_dir: []const u8, dir_fd: c_int, conns: *std.ArrayList(Conn), pending: *std.ArrayList(Pending), opts: Options) !void {
    const fd = c.accept4(listen_fd, null, null, c.SOCK.CLOEXEC | c.SOCK.NONBLOCK);
    if (fd < 0) return;
    errdefer _ = c.close(fd);
    // Refused connections are closed without `ok`.
    if (atCapacity(conns.items.len, pending.items.len, opts.max_conns)) return refuse(fd, "connection limit {d} reached; refusing", .{opts.max_conns});
    var db: [std.fs.max_path_bytes:0]u8 = undefined;
    const free = freeBytes(try cstr(&db, spool_fd_dir));
    if (free == null or free.? < opts.min_free_bytes) return refuse(fd, "low free space on {s}; refusing", .{spool_fd_dir});

    var cred: extern struct { pid: i32, uid: u32, gid: u32 } = undefined;
    var len: c.socklen_t = @sizeOf(@TypeOf(cred));
    if (c.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PEERCRED, &cred, &len) != 0) return error.PeerCredFailed;
    if (uidAtCapacity(conns.items, pending.items, cred.uid, opts.max_conns)) return refuse(fd, "per-uid limit {d} reached for uid {d}; refusing", .{ perUidCap(opts.max_conns), cred.uid });

    var raw: [16]u8 = undefined;
    if (c.getrandom(&raw, raw.len, 0) != raw.len) return error.RandomFailed;
    const sid: [32]u8 = std.fmt.bytesToHex(raw, .lower);

    var pb: [std.fs.max_path_bytes:0]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pb, "{s}/{s}.ndjson", .{ spool_fd_dir, sid }, 0) catch return error.NameTooLong;
    const file = c.open(path.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .APPEND = true, .CLOEXEC = true }, @as(c.mode_t, 0o600));
    if (file < 0) return error.SpoolOpenFailed;
    errdefer _ = c.close(file);
    // The new name must survive a power loss along with the records later fsynced into it.
    if (c.fsync(dir_fd) != 0) return error.SpoolDirSyncFailed;
    // Room for every open session to be parked in `pending` later, so closing can never fail for memory.
    try pending.ensureTotalCapacity(gpa, pending.items.len + conns.items.len + 1);
    try conns.append(gpa, .{ .fd = fd, .file = file, .sess = .init(gpa, sid, cred.uid, cred.pid), .accepted = nowMs() });
    // From here conns owns both descriptors; the errdefers above no longer apply (nothing below returns an error).
    writeAll(fd, "ok\n") catch |e| {
        closeConn(&conns.items[conns.items.len - 1]);
        _ = conns.pop();
        if (e != error.BrokenPipe) log("accept: {s}", .{@errorName(e)});
    };
}

fn closeConn(conn: *Conn) void {
    _ = c.close(conn.file);
    closeSocket(conn);
}

/// Releases everything but the spool file.
fn closeSocket(conn: *Conn) void {
    conn.sess.deinit();
    _ = c.close(conn.fd);
}

/// Closes a dropped connection; if its final fsync failed the file moves to `pending` for retries.
/// Fails closed (the service exits; restart marking covers the session) if it cannot be retained.
fn finishConn(conn: *Conn, pending: *std.ArrayList(Pending), now: i64) !void {
    if (syncConn(conn, now, true)) return closeConn(conn);
    if (pending.items.len >= pending.capacity) {
        log("session {s}: cannot retain unsynced file; exiting", .{conn.sess.sid});
        return error.CannotRetainSession;
    }
    pending.appendAssumeCapacity(.{ .file = conn.file, .sid = conn.sess.sid, .next_retry = conn.next_retry, .uid = conn.sess.uid });
    closeSocket(conn);
}

fn closeEnvelope(sess: *session.Session, out: *std.Io.Writer, tsb: *[24]u8, reason: session.Reason) !void {
    try sess.close(out, recvNow(tsb), reason);
}

/// Writes the closing envelope; a failure is logged, never propagated.
fn closeWith(sess: *session.Session, out: *std.Io.Writer, tsb: *[24]u8, reason: session.Reason) void {
    closeEnvelope(sess, out, tsb, reason) catch |e| log("session {s}: close: {s}", .{ sess.sid, @errorName(e) });
}

/// Ends a session the agent gives up on: an `error` with `detail`, then `abnormal_end` with
/// `reason`. The caller drops the connection.
fn abandon(gpa: std.mem.Allocator, conn: *Conn, reason: session.Reason, detail: []const u8) void {
    var tsb: [24]u8 = undefined;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    log("session {s}: {s}; dropping", .{ conn.sess.sid, detail });
    session.writeAgentEvent(&out.writer, &conn.sess.sid, conn.sess.uid, conn.sess.pid, recvNow(&tsb), "error", .{ "detail", detail }) catch {};
    closeWith(&conn.sess, &out.writer, &tsb, reason);
    writeAll(conn.file, out.written()) catch |e| log("session {s}: spool write: {s}", .{ conn.sess.sid, @errorName(e) });
}

/// Reads and feeds one connection; returns true when it must be dropped.
fn serve(gpa: std.mem.Allocator, conn: *Conn, min_free: u64) bool {
    // Stop appending before the spool filesystem fills (it is shared with /var).
    const free = free_fn(conn.file);
    if (free == null or free.? < min_free) {
        abandon(gpa, conn, .disk_full, "spool free space below minimum");
        return true;
    }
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
    const dir_fd = c.open(dir.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true });
    if (dir_fd < 0) return error.SpoolDirFailed;
    // Own the socket path first (another live agent may be recording), then mark, then publish.
    try lockSocketPath(opts.socket_path);
    try markInterrupted(gpa, dir);
    const listen_fd = try listenSocket(opts.socket_path);
    var conns: std.ArrayList(Conn) = .empty;
    var pfds: std.ArrayList(c.pollfd) = .empty;
    var pending: std.ArrayList(Pending) = .empty;
    while (true) {
        pfds.clearRetainingCapacity();
        try pfds.append(gpa, .{ .fd = listen_fd, .events = c.POLL.IN, .revents = 0 });
        for (conns.items) |cn| try pfds.append(gpa, .{ .fd = cn.fd, .events = c.POLL.IN, .revents = 0 });
        var any_dirty = false;
        for (conns.items) |cn| any_dirty = any_dirty or cn.dirty;
        // Wake within a second while data awaits its periodic fsync.
        var timeout: i64 = if (any_dirty or pending.items.len > 0) 1000 else -1;
        const before = nowMs();
        for (conns.items) |cn| if (!cn.sess.started) {
            const left = @max(0, cn.accepted + start_timeout_ms - before);
            timeout = if (timeout < 0) left else @min(timeout, left);
        };
        if (c.poll(pfds.items.ptr, @intCast(pfds.items.len), @intCast(timeout)) < 0) {
            if (std.posix.errno(-1) == .INTR) continue;
            log("poll: errno {d}; exiting", .{c._errno().*});
            return error.PollFailed;
        }
        const now = nowMs();
        retryPending(&pending, now);
        for (conns.items) |*cn| if (cn.dirty and now - cn.last_sync >= 1000) {
            _ = syncConn(cn, now, false);
        };
        // Conns first (backwards, so swapRemove is safe); new accepts get appended afterwards.
        var i = conns.items.len;
        while (i > 0) {
            i -= 1;
            const cn = &conns.items[i];
            const ready = pfds.items[i + 1].revents != 0;
            const late = !cn.sess.started and now - cn.accepted >= start_timeout_ms;
            if (!ready and !late) continue;
            var drop = if (ready) serve(gpa, cn, opts.min_free_bytes) else false;
            if (!drop and !cn.sess.started and now - cn.accepted >= start_timeout_ms) {
                abandon(gpa, cn, .invalid, "no start within 5s");
                drop = true;
            }
            cn.dirty = true;
            // The end/abnormal_end that closes a session is made durable at once.
            if (!drop and (cn.sess.ended or now - cn.last_sync >= 1000)) {
                _ = syncConn(cn, now, cn.sess.ended);
            }
            if (drop) {
                try finishConn(cn, &pending, now);
                _ = conns.swapRemove(i);
            }
        }
        if (pfds.items[0].revents != 0) accept(gpa, listen_fd, opts.spool_dir, dir_fd, &conns, &pending, opts) catch |e| log("accept: {s}", .{@errorName(e)});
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

test "failed_fsync_keeps_file_dirty_and_retries" {
    const T = struct {
        var fail = true;
        fn sync(_: c_int) callconv(.c) c_int {
            return if (fail) -1 else 0;
        }
    };
    const prev = sync_fn;
    sync_fn = T.sync;
    defer sync_fn = prev;
    var logbuf: [256]u8 = undefined;
    var logw: std.Io.Writer = .fixed(&logbuf);
    log_sink = &logw;
    defer log_sink = null;
    var conn: Conn = .{ .fd = -1, .file = -1, .sess = .init(std.testing.allocator, "0123456789abcdef0123456789abcdef".*, 1, 2), .dirty = true, .last_sync = 5 };
    defer conn.sess.deinit();
    try std.testing.expect(!syncConn(&conn, 2000, false));
    try std.testing.expect(conn.dirty);
    try std.testing.expect(!syncConn(&conn, 2500, false)); // inside the retry backoff: not attempted
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, logw.buffered(), "fsync failed"));
    try std.testing.expect(!syncConn(&conn, 2600, true)); // a close forces exactly one attempt
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, logw.buffered(), "fsync failed"));
    try std.testing.expectEqual(@as(i64, 5), conn.last_sync);
    try std.testing.expect(std.mem.indexOf(u8, logw.buffered(), "0123456789abcdef0123456789abcdef: fsync failed; will retry") != null);
    T.fail = false;
    try std.testing.expect(syncConn(&conn, 3700, false));
    try std.testing.expect(!conn.dirty);
    try std.testing.expectEqual(@as(i64, 3700), conn.last_sync);
}

test "failed_sync_on_close_is_retried_then_file_closed" {
    const T = struct {
        var fail = true;
        fn sync(_: c_int) callconv(.c) c_int {
            return if (fail) -1 else 0;
        }
    };
    const prev = sync_fn;
    sync_fn = T.sync;
    defer sync_fn = prev;
    var logbuf: [1024]u8 = undefined;
    var logw: std.Io.Writer = .fixed(&logbuf);
    log_sink = &logw;
    defer log_sink = null;
    const gpa = std.testing.allocator;
    const sid = "0123456789abcdef0123456789abcdef";
    var conn: Conn = .{ .fd = -1, .file = -1, .sess = .init(gpa, sid.*, 1, 2), .dirty = true };
    var pending: std.ArrayList(Pending) = .empty;
    defer pending.deinit(gpa);
    try std.testing.expectError(error.CannotRetainSession, finishConn(&conn, &pending, 1000)); // no reserved room
    try pending.ensureTotalCapacity(gpa, 1);
    try finishConn(&conn, &pending, 1000);
    try std.testing.expectEqual(@as(usize, 1), pending.items.len);
    // Pending work counts toward the connection cap: 1 active + 1 pending fills max_conns=2.
    try std.testing.expect(atCapacity(1, pending.items.len, 2));
    try std.testing.expect(!atCapacity(1, 0, 2));
    retryPending(&pending, 1500); // backoff not over
    try std.testing.expectEqual(@as(usize, 1), pending.items.len);
    retryPending(&pending, 2100); // fails again
    try std.testing.expectEqual(@as(usize, 1), pending.items.len);
    try std.testing.expect(std.mem.indexOf(u8, logw.buffered(), sid ++ ": fsync failed after close") != null);
    T.fail = false;
    retryPending(&pending, 3200);
    try std.testing.expectEqual(@as(usize, 0), pending.items.len);
}

test "per_uid_cap_counts_active_and_pending" {
    try std.testing.expectEqual(@as(usize, 4), perUidCap(2));
    try std.testing.expectEqual(@as(usize, 4), perUidCap(64 / 2));
    try std.testing.expectEqual(@as(usize, 8), perUidCap(64));
    const gpa = std.testing.allocator;
    var conns: [3]Conn = undefined;
    for (&conns, [_]u32{ 7, 7, 8 }) |*cn, uid| cn.* = .{ .fd = -1, .file = -1, .sess = .init(gpa, "0123456789abcdef0123456789abcdef".*, uid, 1) };
    defer for (&conns) |*cn| cn.sess.deinit();
    const pend = [_]Pending{ .{ .file = -1, .sid = "0123456789abcdef0123456789abcdef".*, .next_retry = 0, .uid = 7 }, .{ .file = -1, .sid = "0123456789abcdef0123456789abcdef".*, .next_retry = 0, .uid = 7 } };
    try std.testing.expect(uidAtCapacity(&conns, &pend, 7, 16)); // 2 active + 2 pending = 4
    try std.testing.expect(!uidAtCapacity(&conns, pend[0..1], 7, 16));
    try std.testing.expect(!uidAtCapacity(&conns, &pend, 8, 16));
}

test "low_free_space_mid_session_ends_with_disk_full" {
    const T = struct {
        fn none(_: c_int) ?u64 {
            return 0;
        }
    };
    const prev = free_fn;
    free_fn = T.none;
    defer free_fn = prev;
    var logbuf: [512]u8 = undefined;
    var logw: std.Io.Writer = .fixed(&logbuf);
    log_sink = &logw;
    defer log_sink = null;
    var sp: [2]c_int = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF.UNIX, c.SOCK.STREAM | c.SOCK.CLOEXEC, 0, &sp));
    defer _ = c.close(sp[1]);
    var pipe: [2]c_int = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.pipe2(&pipe, .{ .CLOEXEC = true }));
    defer _ = c.close(pipe[0]);
    const out_line = "{\"v\":1,\"type\":\"out\",\"seq\":1,\"t\":1,\"data\":\"TEVBSw==\"}\n";
    try writeAll(sp[1], out_line);
    var conn: Conn = .{ .fd = sp[0], .file = pipe[1], .sess = .init(std.testing.allocator, "0123456789abcdef0123456789abcdef".*, 1, 2) };
    conn.sess.started = true;
    conn.sess.next_seq = 1;
    try std.testing.expect(serve(std.testing.allocator, &conn, 1));
    closeConn(&conn);
    var buf: [1024]u8 = undefined;
    const n = c.read(pipe[0], &buf, buf.len);
    try std.testing.expect(n > 0);
    const got = buf[0..@intCast(n)];
    try std.testing.expect(std.mem.indexOf(u8, got, "\"rec\"") == null); // the out record was not appended
    try std.testing.expect(std.mem.indexOf(u8, got, "\"type\":\"error\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, got, "\"reason\":\"disk_full\"") != null);
}
