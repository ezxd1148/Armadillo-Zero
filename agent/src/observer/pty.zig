const std = @import("std");
const posix = std.posix;
const c = std.c;

extern "c" fn forkpty(amaster: *c_int, name: ?[*]u8, termp: ?*const posix.termios, winp: ?*const posix.winsize) posix.pid_t;
extern "c" fn ioctl(fd: c_int, req: c_ulong, ...) c_int;
extern "c" fn cfmakeraw(t: *posix.termios) void;

/// Forks `path` on a new PTY; the child gets an empty signal mask. The master is non-blocking.
pub fn spawn(path: [*:0]const u8, argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8, ws: ?posix.winsize) !struct { pid: posix.pid_t, master: posix.fd_t } {
    var master: c_int = -1;
    const pid = forkpty(&master, null, null, if (ws) |*w| w else null);
    if (pid < 0) return error.ForkptyFailed;
    if (pid == 0) {
        const empty = posix.sigemptyset();
        posix.sigprocmask(c.SIG.SETMASK, &empty, null);
        _ = c.execve(path, argv, envp);
        const msg = "armadillo-observer: cannot exec shell\n";
        _ = c.write(2, msg, msg.len);
        c._exit(127);
    }
    const fl = c.fcntl(master, c.F.GETFL);
    if (fl < 0 or c.fcntl(master, c.F.SETFL, fl | @as(c_int, @bitCast(@as(u32, @bitCast(c.O{ .NONBLOCK = true }))))) < 0) {
        _ = c.close(master);
        _ = c.kill(pid, .KILL);
        _ = c.waitpid(pid, null, 0);
        return error.MasterNonblockFailed;
    }
    return .{ .pid = pid, .master = master };
}

pub fn getWinsize(fd: posix.fd_t) ?posix.winsize {
    var ws: posix.winsize = undefined;
    if (ioctl(fd, c.T.IOCGWINSZ, &ws) != 0 or ws.col == 0 or ws.row == 0) return null;
    return ws;
}

pub fn setWinsize(fd: posix.fd_t, ws: posix.winsize) void {
    _ = ioctl(fd, c.T.IOCSWINSZ, &ws);
}

/// Puts `fd` in raw mode; returns the previous settings for `restore`. On error the
/// terminal is left as it was.
pub fn makeRaw(fd: posix.fd_t) !posix.termios {
    return makeRawWith(fd, posix.tcgetattr);
}

/// `readback` is only swapped out by tests, to fail the verify step on a real PTY.
fn makeRawWith(fd: posix.fd_t, comptime readback: fn (posix.fd_t) posix.TermiosGetError!posix.termios) !posix.termios {
    const old = try posix.tcgetattr(fd);
    var raw = old;
    cfmakeraw(&raw);
    // TCSANOW keeps typeahead (TCSAFLUSH would discard it).
    try posix.tcsetattr(fd, .NOW, raw);
    errdefer restore(fd, old);
    // tcsetattr succeeds if any change applied; confirm echo, line editing and signals are off.
    const now = try readback(fd);
    if (now.lflag.ECHO or now.lflag.ICANON or now.lflag.ISIG) return error.RawModeIncomplete;
    return old;
}

pub fn restore(fd: posix.fd_t, t: posix.termios) void {
    posix.tcsetattr(fd, .NOW, t) catch {};
}

/// Exclusive mode on every tty among fds 0-2: while set, open() of that tty fails with EBUSY
/// (without CAP_SYS_ADMIN), so the shell cannot reach the outer terminal behind the relay.
pub fn lockOuter() !void {
    for ([_]posix.fd_t{ 0, 1, 2 }) |fd| {
        if (c.isatty(fd) == 1 and ioctl(fd, c.T.IOCEXCL) != 0) return error.TtyLockFailed;
    }
}

pub fn unlockOuter() void {
    for ([_]posix.fd_t{ 0, 1, 2 }) |fd| {
        if (c.isatty(fd) == 1) _ = ioctl(fd, c.T.IOCNXCL);
    }
}

extern "c" fn openpty(amaster: *c_int, aslave: *c_int, name: ?[*]u8, termp: ?*const posix.termios, winp: ?*const posix.winsize) c_int;

fn testPty() ![2]c_int {
    var m: c_int = -1;
    var s: c_int = -1;
    if (openpty(&m, &s, null, null, null) != 0) return error.OpenptyFailed;
    return .{ m, s };
}

fn failingReadback(_: posix.fd_t) posix.TermiosGetError!posix.termios {
    return error.Unexpected;
}

fn cookedReadback(fd: posix.fd_t) posix.TermiosGetError!posix.termios {
    var t = try posix.tcgetattr(fd);
    t.lflag.ECHO = true;
    return t;
}

test "pty: makeRaw sets raw mode" {
    const p = try testPty();
    defer for (p) |fd| {
        _ = c.close(fd);
    };
    const old = try makeRaw(p[1]);
    try std.testing.expect(old.lflag.ECHO);
    const now = try posix.tcgetattr(p[1]);
    try std.testing.expect(!now.lflag.ECHO and !now.lflag.ICANON and !now.lflag.ISIG);
}

test "pty: makeRaw restores when readback fails or shows cooked mode" {
    const p = try testPty();
    defer for (p) |fd| {
        _ = c.close(fd);
    };
    const before = try posix.tcgetattr(p[1]);
    try std.testing.expect(before.lflag.ECHO and before.lflag.ICANON and before.lflag.ISIG);
    try std.testing.expectError(error.Unexpected, makeRawWith(p[1], failingReadback));
    try std.testing.expectEqual(before, try posix.tcgetattr(p[1]));
    try std.testing.expectError(error.RawModeIncomplete, makeRawWith(p[1], cookedReadback));
    try std.testing.expectEqual(before, try posix.tcgetattr(p[1]));
}

test "pty: TIOCEXCL blocks reopen until TIOCNXCL" {
    const p = try testPty();
    defer for (p) |fd| {
        _ = c.close(fd);
    };
    var n: c_uint = 0;
    try std.testing.expectEqual(@as(c_int, 0), ioctl(p[0], c.T.IOCGPTN, &n));
    var buf: [32]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&buf, "/dev/pts/{d}", .{n}, 0);
    try std.testing.expectEqual(@as(c_int, 0), ioctl(p[1], c.T.IOCEXCL));
    try std.testing.expect(c.open(path, .{ .ACCMODE = .RDWR, .NOCTTY = true }) < 0);
    try std.testing.expectEqual(@as(c_int, 0), ioctl(p[1], c.T.IOCNXCL));
    const fd = c.open(path, .{ .ACCMODE = .RDWR, .NOCTTY = true });
    try std.testing.expect(fd >= 0);
    _ = c.close(fd);
}
