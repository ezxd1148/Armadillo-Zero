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

pub fn main(init: std.process.Init) u8 {
    return run(init) catch |err| {
        std.debug.print("armadillo-observer: {s}\n", .{@errorName(err)});
        return 1;
    };
}

fn run(init: std.process.Init) !u8 {
    _ = c.prctl(@backingInt(linux.PR.SET_DUMPABLE), @as(c_ulong, 0));
    const arena = init.arena.allocator();
    const cfg = try config.load(arena, init.io, build_options.config_path);

    const raw_args = try init.minimal.args.toSlice(arena);
    const args = try arena.alloc([]const u8, raw_args.len);
    for (raw_args, args) |s, *d| d.* = s;
    switch (try meta.parseArgs(args)) {
        .login => {},
        .command => return error.CommandModeUnsupported, // shortcut: `-c` lands in a later task
    }

    const sock = connectAgent(cfg.socket) catch {
        _ = c.write(2, refused, refused.len);
        return 1;
    };
    defer _ = c.close(sock);

    const t0 = relay.monoMs();
    const tty = c.isatty(0) == 1;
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
        .cmd = null,
        .src = meta.srcFromSshConnection(&sbuf, init.environ_map.get("SSH_CONNECTION")),
        .cols = if (ws) |w| w.col else 80,
        .rows = if (ws) |w| w.row else 24,
    });

    try init.environ_map.put("SHELL", cfg.shell);
    const envp = try init.environ_map.createPosixBlock(arena, .{});
    const path = try arena.dupeSentinel(u8, cfg.shell, 0);
    const argv0 = try std.fmt.allocPrintSentinel(arena, "-{s}", .{std.fs.path.basename(cfg.shell)}, 0);
    const argv = [_:null]?[*:0]const u8{argv0};

    const mask = relay.signalMask();
    posix.sigprocmask(c.SIG.BLOCK, &mask, null);
    const child = try pty.spawn(path, &argv, envp.slice.ptr, ws);

    const saved: ?posix.termios = if (tty) pty.makeRaw(0) catch null else null;
    defer if (saved) |t| pty.restore(0, t);

    const status = relay.run(child.master, child.pid, sock, &out, t0) catch |err| {
        _ = c.kill(child.pid, .HUP);
        _ = c.waitpid(child.pid, null, 0);
        return err;
    };
    return status.code();
}

fn realMs() i64 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(.REALTIME, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

/// Connects (CLOEXEC) and waits up to 2 s for the agent's `ok\n`.
fn connectAgent(path: []const u8) !posix.fd_t {
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    if (path.len >= addr.path.len) return error.NameTooLong;
    @memcpy(addr.path[0..path.len], path);
    const fd = c.socket(c.AF.UNIX, c.SOCK.STREAM | c.SOCK.CLOEXEC, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer _ = c.close(fd);
    if (c.connect(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un)) != 0) return error.ConnectFailed;
    var got: [3]u8 = undefined;
    var n: usize = 0;
    const deadline = relay.monoMs() + 2000;
    while (n < got.len) {
        const now = relay.monoMs();
        if (now >= deadline) return error.NoHandshake;
        var pfd = [1]c.pollfd{.{ .fd = fd, .events = c.POLL.IN, .revents = 0 }};
        if (c.poll(&pfd, 1, @intCast(deadline - now)) <= 0) continue;
        const r = c.read(fd, got[n..].ptr, got.len - n);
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
