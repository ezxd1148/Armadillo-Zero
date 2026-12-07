const std = @import("std");
const build_options = @import("build_options");
const record = @import("record");
const config = @import("config.zig");
const meta = @import("meta.zig");
const OutBuf = @import("outbuf.zig").OutBuf;
const pty = @import("pty.zig");
const relay = @import("relay.zig");

const posix = std.posix;
const c = std.c;
const linux = std.os.linux;

const refused = "Armadillo Zero recorder unavailable; login refused\n";
const disconnected = "Armadillo Zero recorder disconnected; ending session\n";
const raw_failed = "armadillo-observer: cannot set terminal raw mode; login refused\n";
const lock_failed = "armadillo-observer: cannot lock terminal; login refused\n";

pub fn main(init: std.process.Init) u8 {
    // Printed here, after run()'s defers restored the terminal, so `\n` starts a new line.
    return run(init) catch |err| {
        switch (err) {
            error.RecorderUnavailable => _ = c.write(2, refused, refused.len),
            error.RecorderDisconnected => {
                // A prompt may be on screen without a newline: start the message on a line of its own.
                if (c.isatty(2) == 1) _ = c.write(2, "\r\n", 2);
                _ = c.write(2, disconnected, disconnected.len);
            },
            else => std.debug.print("armadillo-observer: {s}\n", .{@errorName(err)}),
        }
        return 1;
    };
}

fn run(init: std.process.Init) !u8 {
    // Basis of the ptrace and /proc/<pid>/fd protection (and so of the outer-tty lock): fail closed.
    if (c.prctl(@backingInt(linux.PR.SET_DUMPABLE), @as(c_ulong, 0)) != 0) return error.SetNotDumpableFailed;
    const arena = init.arena.allocator();
    const cfg = try config.load(arena, init.io, build_options.config_path);

    const raw_args = try init.minimal.args.toSlice(arena);
    const args = try arena.alloc([]const u8, raw_args.len);
    for (raw_args, args) |s, *d| d.* = s;
    const cmd: ?[]const u8 = switch (try meta.parseArgs(args)) {
        .login => null,
        .command => |s| s,
    };

    // Blocked from here on so a SIGHUP/SIGTERM can never leave the terminal raw; the relay
    // reads them from its signalfd.
    const mask = relay.signalMask();
    posix.sigprocmask(c.SIG.BLOCK, &mask, null);

    const sock = connectAgent(cfg.socket) catch {
        // Console fail-open: a local console login (SSH_CONNECTION unset) still gets a
        // working, unrecorded shell. SSH logins are refused (they would be unattributable).
        if (init.environ_map.get("SSH_CONNECTION") == null) try consoleFailOpen(init, &cfg, cmd, dashed(args));
        return error.RecorderUnavailable;
    };
    defer _ = c.close(sock);

    // Raw mode is a precondition: a cooked outer terminal would echo hidden input and eat Ctrl-C.
    // Closing the socket without `end` makes the agent record abnormal_end.
    const tty = c.isatty(0) == 1;
    const saved: ?posix.termios = if (tty) pty.makeRaw(0) catch {
        _ = c.write(2, raw_failed, raw_failed.len);
        return 1;
    } else null;
    defer if (saved) |t| pty.restore(0, t);
    // The shell runs as the tty's owner and could write or read it directly ($SSH_TTY), unseen.
    if (tty) pty.lockOuter() catch {
        pty.unlockOuter();
        _ = c.write(2, lock_failed, lock_failed.len);
        return 1;
    };
    defer if (tty) pty.unlockOuter();

    const t0 = relay.monoMs();
    const ws: ?posix.winsize = if (tty) pty.getWinsize(0) else null;
    var ubuf: [16]u8 = undefined;
    const user: []const u8 = if (c.getpwuid(c.getuid())) |pw| std.mem.span(pw.name.?) else try std.fmt.bufPrint(&ubuf, "{d}", .{c.getuid()});
    var wbuf: [24]u8 = undefined;
    var sbuf: [80]u8 = undefined;
    var out = OutBuf.init(init.gpa);
    defer out.deinit();
    try out.addStart(.{
        .wall = record.isoWall(&wbuf, realMs(), false),
        .user = user,
        .tty = tty,
        .cmd = cmd,
        .src = meta.srcFromSshConnection(&sbuf, init.environ_map.get("SSH_CONNECTION")),
        .cols = if (ws) |w| w.col else 80,
        .rows = if (ws) |w| w.row else 24,
    });
    // Nothing runs unless the recorder has its `start`.
    if (!relay.flush(sock, &out)) return error.RecorderUnavailable;

    try init.environ_map.put("SHELL", cfg.shell);
    const envp = try init.environ_map.createPosixBlock(arena, .{});
    const path = try arena.dupeSentinel(u8, cfg.shell, 0);
    const login_argv = [_:null]?[*:0]const u8{try std.fmt.allocPrintSentinel(arena, "-{s}", .{std.fs.path.basename(cfg.shell)}, 0)};
    // A dashed argv[0] with -c (su -, runuser -l) keeps login semantics: `-bash -c cmd`.
    const cmd_argv = [_:null]?[*:0]const u8{ if (dashed(args)) login_argv[0].? else path, "-c", try arena.dupeSentinel(u8, cmd orelse "", 0) };
    const argv: [*:null]const ?[*:0]const u8 = if (cmd != null) &cmd_argv else &login_argv;

    if (tty) {
        const child = try pty.spawn(path, argv, envp.slice.ptr, ws);
        const status = relay.run(child.master, child.pid, sock, &out, t0) catch |err| {
            relay.hangupAndReap(child.pid);
            return err;
        };
        return status.code();
    }

    // File transfers are exec'd directly (no shell) and passed through unrecorded: only
    // `start` and `end` are sent.
    const transfer: ?meta.Transfer = if (cmd) |s| try meta.fileTransfer(arena, s, cfg.sftp_server) else null;
    var exec_path = path;
    var exec_argv = argv;
    if (transfer) |t| {
        exec_path = try arena.dupeSentinel(u8, t.path, 0);
        const xs = try arena.allocSentinel(?[*:0]const u8, t.argv.len, null);
        for (t.argv, xs) |w, *d| d.* = try arena.dupeSentinel(u8, w, 0);
        exec_argv = xs;
    }
    const child = try spawnPiped(exec_path, exec_argv, envp.slice.ptr);
    const status = relay.runPiped(child.pid, child.stdin, child.stdout, child.stderr, sock, if (transfer != null) null else &out, t0) catch |err| {
        relay.hangupAndReap(child.pid);
        return err;
    };
    if (transfer != null) {
        try out.addEnd(status.exit, status.signal, relay.monoMs() -| t0);
        if (!relay.flush(sock, &out)) return error.RecorderDisconnected;
    }
    return status.code();
}

/// Forks `path` with pipes for stdin/stdout/stderr, in a new session (so `-pid` reaches it)
/// with an empty signal mask. Our ends are non-blocking and CLOEXEC.
fn spawnPiped(path: [*:0]const u8, argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8) !struct { pid: posix.pid_t, stdin: posix.fd_t, stdout: posix.fd_t, stderr: posix.fd_t } {
    var p: [3][2]c_int = undefined;
    for (&p) |*q| if (c.pipe2(q, .{ .CLOEXEC = true }) != 0) return error.PipeFailed; // the observer exits on error, closing any made
    const pid = c.fork();
    if (pid < 0) return error.ForkFailed;
    if (pid == 0) {
        // Hangup and cleanup signal `-pid`; without our own process group they could miss us.
        if (c.setsid() < 0) c._exit(127);
        const empty = posix.sigemptyset();
        posix.sigprocmask(c.SIG.SETMASK, &empty, null);
        if (c.dup2(p[0][0], 0) < 0 or c.dup2(p[1][1], 1) < 0 or c.dup2(p[2][1], 2) < 0) c._exit(127);
        _ = c.execve(path, argv, envp);
        const msg = "armadillo-observer: cannot exec shell\n";
        _ = c.write(2, msg, msg.len);
        c._exit(127);
    }
    for ([_]c_int{ p[0][0], p[1][1], p[2][1] }) |fd| _ = c.close(fd);
    const ours = [_]c_int{ p[0][1], p[1][0], p[2][0] };
    for (ours) |fd| {
        const fl = c.fcntl(fd, c.F.GETFL);
        if (fl < 0 or c.fcntl(fd, c.F.SETFL, fl | @as(c_int, @bitCast(@as(u32, @bitCast(c.O{ .NONBLOCK = true }))))) < 0) {
            _ = c.kill(pid, .KILL);
            _ = c.waitpid(pid, null, 0);
            return error.PipeNonblockFailed;
        }
    }
    return .{ .pid = pid, .stdin = ours[0], .stdout = ours[1], .stderr = ours[2] };
}

/// Console fail-open (agent unreachable, SSH_CONNECTION unset): print the exact banner
/// to stderr, hand the exec'd shell a clean, unblocked signal mask with default
/// dispositions, and exec the real shell directly — no relay, no raw mode (the terminal
/// was never touched). A `-c` command keeps its command (`shell -c <cmd>`, argv[0] is the
/// shell's basename, dashed when ours was); otherwise the login form (`-basename`) is exec'd. This replaces the
/// current process.
fn consoleFailOpen(init: std.process.Init, cfg: *const config.Config, cmd: ?[]const u8, login: bool) !noreturn {
    const banner = "WARNING: Armadillo Zero recorder unavailable; this session is NOT recorded\n";
    _ = c.write(2, banner, banner.len);
    // The signal mask was blocked just before connect; the exec'd shell must get the
    // default, unblocked mask back. Dispositions were never changed.
    const empty = posix.sigemptyset();
    posix.sigprocmask(c.SIG.SETMASK, &empty, null);
    try init.environ_map.put("SHELL", cfg.shell);
    const arena = init.arena.allocator();
    const envp = try init.environ_map.createPosixBlock(arena, .{});
    const path = try arena.dupeSentinel(u8, cfg.shell, 0);
    const login_argv = [_:null]?[*:0]const u8{try std.fmt.allocPrintSentinel(arena, "-{s}", .{std.fs.path.basename(cfg.shell)}, 0)};
    const base: [*:0]const u8 = if (login) login_argv[0].? else login_argv[0].? + 1;
    const cmd_argv = [_:null]?[*:0]const u8{ base, "-c", try arena.dupeSentinel(u8, cmd orelse "", 0) };
    const argv: [*:null]const ?[*:0]const u8 = if (cmd != null) &cmd_argv else &login_argv;
    _ = c.execve(path, argv, envp.slice.ptr);
    const msg = "armadillo-observer: cannot exec shell\n";
    _ = c.write(2, msg, msg.len);
    c._exit(127);
}

fn dashed(args: []const []const u8) bool {
    return args.len > 0 and std.mem.startsWith(u8, args[0], "-");
}

fn realMs() i64 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(.REALTIME, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

/// Connects (nonblocking, CLOEXEC) and waits for the agent's `ok\n`; one 2 s deadline covers both.
fn connectAgent(path: []const u8) !posix.fd_t {
    const deadline = relay.monoMs() + 2000;
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    if (path.len >= addr.path.len) return error.NameTooLong;
    @memcpy(addr.path[0..path.len], path);
    const fd = c.socket(c.AF.UNIX, c.SOCK.STREAM | c.SOCK.CLOEXEC | c.SOCK.NONBLOCK, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer _ = c.close(fd);
    // A nonblocking AF_UNIX connect fails with EAGAIN (not EINPROGRESS) while the backlog is full.
    while (c.connect(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un)) != 0) {
        if (posix.errno(-1) != .AGAIN or relay.monoMs() >= deadline) return error.ConnectFailed;
        _ = c.poll(undefined, 0, 10);
    }
    var got: [3]u8 = undefined;
    var n: usize = 0;
    while (n < got.len) {
        const now = relay.monoMs();
        if (now >= deadline) return error.NoHandshake;
        var pfd = [1]c.pollfd{.{ .fd = fd, .events = c.POLL.IN, .revents = 0 }};
        if (c.poll(&pfd, 1, @intCast(deadline - now)) <= 0) continue;
        const r = c.read(fd, got[n..].ptr, got.len - n);
        if (r < 0 and posix.errno(r) == .AGAIN) continue;
        if (r <= 0) return error.NoHandshake;
        n += @intCast(r);
    }
    if (!std.mem.eql(u8, &got, "ok\n")) return error.NoHandshake;
    return fd;
}

test {
    _ = @import("config.zig");
    _ = @import("meta.zig");
    _ = @import("outbuf.zig");
    _ = @import("pty.zig");
    _ = @import("relay.zig");
}
