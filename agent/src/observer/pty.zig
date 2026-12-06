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

/// Puts `fd` in raw mode; returns the previous settings for `restore`.
pub fn makeRaw(fd: posix.fd_t) !posix.termios {
    const old = try posix.tcgetattr(fd);
    var raw = old;
    cfmakeraw(&raw);
    // TCSANOW keeps typeahead (TCSAFLUSH would discard it).
    try posix.tcsetattr(fd, .NOW, raw);
    // tcsetattr succeeds if any change applied; confirm echo, line editing and signals are off.
    const now = try posix.tcgetattr(fd);
    if (now.lflag.ECHO or now.lflag.ICANON or now.lflag.ISIG) {
        restore(fd, old);
        return error.RawModeIncomplete;
    }
    return old;
}

pub fn restore(fd: posix.fd_t, t: posix.termios) void {
    posix.tcsetattr(fd, .NOW, t) catch {};
}
