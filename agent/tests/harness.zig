const std = @import("std");
const opts = @import("build_options");
const linux = std.os.linux;
const Allocator = std.mem.Allocator;

pub const ItPaths = struct { observer: []const u8, agent: []const u8, dir: []const u8 };

/// Absolute paths for the integration binaries and scratch dir. it_dir is absolute; relative
/// install paths are resolved against it_base (the absolute `zig build` cwd), never the process cwd.
pub fn itPaths(gpa: Allocator) !ItPaths {
    const root = opts.it_base;
    const observer = try std.fs.path.resolve(gpa, &.{ root, opts.it_observer });
    errdefer gpa.free(observer);
    const agent = try std.fs.path.resolve(gpa, &.{ root, opts.it_agent });
    errdefer gpa.free(agent);
    return .{ .observer = observer, .agent = agent, .dir = try gpa.dupe(u8, opts.it_dir) };
}

test "it_paths_are_absolute_and_executable" {
    const gpa = std.testing.allocator;
    const p = try itPaths(gpa);
    defer for ([_][]const u8{ p.observer, p.agent, p.dir }) |s| gpa.free(s);
    for ([_][]const u8{ p.observer, p.agent, p.dir }) |s| try std.testing.expect(std.fs.path.isAbsolute(s));
    try std.Io.Dir.accessAbsolute(std.testing.io, p.observer, .{ .execute = true });
    try std.Io.Dir.accessAbsolute(std.testing.io, p.agent, .{ .execute = true });
    try std.testing.expect(std.mem.endsWith(u8, p.dir, "/.it"));
}

fn sleepMs(ms: i64) void {
    std.testing.io.sleep(.fromMilliseconds(ms), .awake) catch {};
}

/// A running armadillo-agent on `<it_dir>/<name>.sock` with spool `<it_dir>/<name>-spool`.
pub const Agent = struct {
    gpa: Allocator,
    child: std.process.Child,
    sock: []u8,
    spool: []u8,
    err_path: []u8,

    /// Never deletes an existing spool dir (a restarted agent reuses it); only `stop` cleans up.
    pub fn start(gpa: Allocator, name: []const u8, extra_args: []const []const u8) !Agent {
        const p = try itPaths(gpa);
        defer for ([_][]const u8{ p.observer, p.agent, p.dir }) |s| gpa.free(s);
        const io = std.testing.io;
        try std.Io.Dir.cwd().createDirPath(io, p.dir);
        const sock = try std.fmt.allocPrint(gpa, "{s}/{s}.sock", .{ p.dir, name });
        errdefer gpa.free(sock);
        const spool = try std.fmt.allocPrint(gpa, "{s}/{s}-spool", .{ p.dir, name });
        errdefer gpa.free(spool);
        const err_path = try std.fmt.allocPrint(gpa, "{s}/{s}.stderr", .{ p.dir, name });
        errdefer gpa.free(err_path);
        const err_file = try std.Io.Dir.createFileAbsolute(io, err_path, .{});
        defer err_file.close(io);
        std.Io.Dir.deleteFileAbsolute(io, sock) catch {}; // stale socket from a crashed run
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(gpa);
        try argv.appendSlice(gpa, &.{ p.agent, "--socket", sock, "--spool", spool });
        try argv.appendSlice(gpa, extra_args);
        var child = try std.process.spawn(io, .{ .argv = argv.items, .stderr = .{ .file = err_file } });
        errdefer child.kill(io);
        var waited: i64 = 0;
        while (true) {
            std.Io.Dir.accessAbsolute(io, sock, .{}) catch {
                if (waited >= 2000) return error.AgentSocketTimeout;
                sleepMs(10);
                waited += 10;
                continue;
            };
            break;
        }
        return .{ .gpa = gpa, .child = child, .sock = sock, .spool = spool, .err_path = err_path };
    }

    pub fn socketPath(self: *const Agent) []const u8 {
        return self.sock;
    }

    /// Sends `sig` to the agent process (no wait).
    pub fn kill(self: *Agent, sig: u8) void {
        if (self.child.id) |pid| _ = std.c.kill(pid, @fromBackingInt(@intCast(sig)));
    }

    /// SIGTERM, wait, remove socket and spool, free paths.
    pub fn stop(self: *Agent) void {
        const io = std.testing.io;
        if (self.child.id != null) {
            self.kill(15);
            _ = self.child.wait(io) catch {};
        }
        std.Io.Dir.deleteFileAbsolute(io, self.sock) catch {};
        if (std.fmt.allocPrint(self.gpa, "{s}.lock", .{self.sock})) |lock| {
            std.Io.Dir.deleteFileAbsolute(io, lock) catch {};
            self.gpa.free(lock);
        } else |_| {}
        std.Io.Dir.cwd().deleteTree(io, self.spool) catch {};
        std.Io.Dir.deleteFileAbsolute(io, self.err_path) catch {};
        self.gpa.free(self.sock);
        self.gpa.free(self.spool);
        self.gpa.free(self.err_path);
    }

    /// Everything the agent has written to stderr so far; caller frees.
    pub fn stderrText(self: *Agent, gpa: Allocator) ![]u8 {
        return std.Io.Dir.cwd().readFileAlloc(std.testing.io, self.err_path, gpa, .limited(1 << 20));
    }

    /// Every envelope of every spool file, files ordered by mtime (then name). Allocates only
    /// from `gpa` and never frees: pass an arena.
    pub fn spoolLines(self: *Agent, gpa: Allocator) ![]std.json.Value {
        const io = std.testing.io;
        var dir = std.Io.Dir.openDirAbsolute(io, self.spool, .{ .iterate = true }) catch |e| switch (e) {
            error.FileNotFound => return &.{},
            else => return e,
        };
        defer dir.close(io);
        const F = struct { name: []const u8, mtime: i128 };
        var files: std.ArrayList(F) = .empty;
        var it = dir.iterate();
        while (try it.next(io)) |ent| {
            if (!std.mem.endsWith(u8, ent.name, ".ndjson")) continue;
            const st = try dir.statFile(io, ent.name, .{});
            try files.append(gpa, .{ .name = try gpa.dupe(u8, ent.name), .mtime = st.mtime.nanoseconds });
        }
        std.mem.sort(F, files.items, {}, struct {
            fn lt(_: void, a: F, b: F) bool {
                if (a.mtime != b.mtime) return a.mtime < b.mtime;
                return std.mem.lessThan(u8, a.name, b.name);
            }
        }.lt);
        var out: std.ArrayList(std.json.Value) = .empty;
        for (files.items) |f| {
            const bytes = try dir.readFileAlloc(io, f.name, gpa, .limited(64 * 1024 * 1024));
            var lines = std.mem.splitScalar(u8, bytes, '\n');
            while (lines.next()) |l| {
                // The segment after the last newline is still being written by the agent.
                if (lines.peek() == null) break;
                if (l.len == 0) continue;
                try out.append(gpa, try std.json.parseFromSliceLeaky(std.json.Value, gpa, l, .{}));
            }
        }
        return out.items;
    }

    /// `spoolLines`, retried for up to 3 s until the last envelope closes the session
    /// (an `end` record or an `abnormal_end` agent event). Pass an arena.
    pub fn waitEnd(self: *Agent, gpa: Allocator) ![]std.json.Value {
        var waited: i64 = 0;
        while (true) {
            const lines = try self.spoolLines(gpa);
            if (lines.len > 0) {
                const last = lines[lines.len - 1].object;
                if (last.get("rec")) |r| if (std.mem.eql(u8, r.object.get("type").?.string, "end")) return lines;
                if (last.get("agent")) |ev| if (std.mem.eql(u8, ev.object.get("type").?.string, "abnormal_end")) return lines;
            }
            if (waited >= 3000) return lines;
            sleepMs(10);
            waited += 10;
        }
    }

    /// Raw bytes of every spool file, concatenated. Pass an arena.
    pub fn spoolBytes(self: *Agent, gpa: Allocator) ![]u8 {
        const io = std.testing.io;
        var dir = try std.Io.Dir.openDirAbsolute(io, self.spool, .{ .iterate = true });
        defer dir.close(io);
        var out: std.ArrayList(u8) = .empty;
        var it = dir.iterate();
        while (try it.next(io)) |ent| try out.appendSlice(gpa, try dir.readFileAlloc(io, ent.name, gpa, .limited(64 * 1024 * 1024)));
        return out.items;
    }

    /// `spoolLines`, retried for up to 3 s until at least `n` envelopes exist. Pass an arena.
    pub fn waitLines(self: *Agent, gpa: Allocator, n: usize) ![]std.json.Value {
        var waited: i64 = 0;
        while (true) {
            const lines = try self.spoolLines(gpa);
            if (lines.len >= n or waited >= 3000) return lines;
            sleepMs(10);
            waited += 10;
        }
    }
};

/// Blocking AF_UNIX stream client socket (CLOEXEC); caller closes with std.c.close.
pub fn connectRaw(path: []const u8) !std.posix.fd_t {
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    if (path.len >= addr.path.len) return error.NameTooLong;
    @memcpy(addr.path[0..path.len], path);
    const fd = std.c.socket(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.CLOEXEC, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer _ = std.c.close(fd);
    if (std.c.connect(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un)) != 0) return error.ConnectFailed;
    return fd;
}

/// Concatenation of base64-decoded `rec.data` of every `out` record, in order.
pub fn decodedOutput(gpa: Allocator, lines: []const std.json.Value) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    for (lines) |l| {
        const rec = (l.object.get("rec") orelse continue).object;
        const t = rec.get("type").?.string;
        if (!std.mem.eql(u8, t, "out")) continue;
        const b64 = rec.get("data").?.string;
        const n = try std.base64.standard.Decoder.calcSizeForSlice(b64);
        const dst = try out.addManyAsSlice(gpa, n);
        try std.base64.standard.Decoder.decode(dst, b64);
    }
    return out.toOwnedSlice(gpa);
}

extern "c" fn forkpty(amaster: *c_int, name: ?[*]u8, termp: ?*const std.posix.termios, winp: ?*const std.posix.winsize) std.posix.pid_t;
extern "c" fn ioctl(fd: c_int, req: c_ulong, ...) c_int;

pub fn nowMs() i64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

/// Polls up to `timeout_ms` until a child of `parent` named `name` leads its terminal's
/// foreground process group (`/proc/<pid>/stat`: pgrp == tpgid).
pub fn waitForegroundChild(parent: std.posix.pid_t, name: []const u8, timeout_ms: u32) !void {
    const io = std.testing.io;
    const cwd = std.Io.Dir.cwd();
    const deadline = nowMs() + timeout_ms;
    var path: [64]u8 = undefined;
    var kids_buf: [4096]u8 = undefined;
    var stat_buf: [1024]u8 = undefined;
    while (nowMs() < deadline) : (sleepMs(10)) {
        const kids = cwd.readFile(io, try std.fmt.bufPrint(&path, "/proc/{d}/task/{d}/children", .{ parent, parent }), &kids_buf) catch continue;
        var it = std.mem.tokenizeScalar(u8, kids, ' ');
        while (it.next()) |kid| {
            const stat = cwd.readFile(io, try std.fmt.bufPrint(&path, "/proc/{s}/stat", .{kid}), &stat_buf) catch continue;
            const open = std.mem.indexOfScalar(u8, stat, '(') orelse continue;
            const close = std.mem.lastIndexOfScalar(u8, stat, ')') orelse continue;
            if (!std.mem.eql(u8, stat[open + 1 .. close], name)) continue;
            // after "(comm) ": state ppid pgrp session tty_nr tpgid
            var f = std.mem.tokenizeScalar(u8, stat[close + 1 ..], ' ');
            var fields: [6][]const u8 = undefined;
            for (&fields) |*x| x.* = f.next() orelse "";
            if (fields[2].len > 0 and std.mem.eql(u8, fields[2], fields[5])) return;
        }
    }
    return error.Timeout;
}

/// Writes `<it_dir>/observer.conf`, the config `observer-it` reads.
pub fn writeConfig(socket_path: []const u8, shell: []const u8) !void {
    return writeConfigSftp(socket_path, shell, "/usr/libexec/openssh/sftp-server");
}

/// `writeConfig` with an `sftp_server` path (the one first word passed through unrecorded).
pub fn writeConfigSftp(socket_path: []const u8, shell: []const u8, sftp_server: []const u8) !void {
    const io = std.testing.io;
    try std.Io.Dir.cwd().createDirPath(io, opts.it_dir);
    var buf: [4096]u8 = undefined;
    const text = try std.fmt.bufPrint(&buf, "socket = {s}\nshell = {s}\nsftp_server = {s}\n", .{ socket_path, shell, sftp_server });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = opts.it_dir ++ "/observer.conf", .data = text });
}

const ExecArgs = struct { path: [*:0]const u8, argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8 };

/// execve arguments for `path`; empty `args` means `{"-armadillo-observer"}` (a login).
fn execArgs(a: Allocator, path: []const u8, args: []const []const u8, env: []const [2][]const u8) !ExecArgs {
    const argv_src: []const []const u8 = if (args.len == 0) &.{"-armadillo-observer"} else args;
    const argv = try a.allocSentinel(?[*:0]const u8, argv_src.len, null);
    for (argv_src, argv) |s, *d| d.* = try a.dupeSentinel(u8, s, 0);
    const envp = try a.allocSentinel(?[*:0]const u8, env.len, null);
    for (env, envp) |kv, *d| d.* = try std.fmt.allocPrintSentinel(a, "{s}={s}", .{ kv[0], kv[1] }, 0);
    return .{ .path = try a.dupeSentinel(u8, path, 0), .argv = argv, .envp = envp };
}

/// Runs `observer-it` on pipes (no PTY): writes `stdin_bytes` then closes its stdin, collects
/// stdout and stderr until both close (≤ 10 s, else SIGKILL and error.Timeout), and reaps it.
/// `code` is the exit code, or 128+signal. The output slices are owned by the caller.
pub fn runPiped(gpa: Allocator, args: []const []const u8, env: []const [2][]const u8, stdin_bytes: []const u8) !struct { code: u8, stdout: []u8, stderr: []u8 } {
    const p = try itPaths(gpa);
    defer for ([_][]const u8{ p.observer, p.agent, p.dir }) |s| gpa.free(s);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const x = try execArgs(arena.allocator(), p.observer, args, env);

    var pipes: [3][2]c_int = .{ .{ -1, -1 }, .{ -1, -1 }, .{ -1, -1 } };
    defer for (pipes) |pp| for (pp) |fd| if (fd >= 0) {
        _ = std.c.close(fd);
    };
    for (&pipes) |*pp| if (std.c.pipe2(pp, .{ .CLOEXEC = true }) != 0) return error.PipeFailed;
    const pid = std.c.fork();
    if (pid < 0) return error.ForkFailed;
    if (pid == 0) {
        _ = std.c.dup2(pipes[0][0], 0);
        _ = std.c.dup2(pipes[1][1], 1);
        _ = std.c.dup2(pipes[2][1], 2);
        _ = std.c.execve(x.path, x.argv, x.envp);
        std.c._exit(127);
    }
    for ([_]*c_int{ &pipes[0][0], &pipes[1][1], &pipes[2][1] }) |fd| {
        _ = std.c.close(fd.*);
        fd.* = -1;
    }

    var outs: [2]std.ArrayList(u8) = .{ .empty, .empty };
    errdefer for (&outs) |*o| o.deinit(gpa);
    var off: usize = 0;
    const deadline = nowMs() + 10_000;
    while (pipes[1][0] >= 0 or pipes[2][0] >= 0) {
        if (off == stdin_bytes.len and pipes[0][1] >= 0) {
            _ = std.c.close(pipes[0][1]);
            pipes[0][1] = -1;
        }
        const left = deadline - nowMs();
        if (left <= 0) {
            _ = std.c.kill(pid, .KILL);
            _ = std.c.waitpid(pid, null, 0);
            return error.Timeout;
        }
        var pfd = [3]std.c.pollfd{
            .{ .fd = pipes[0][1], .events = std.c.POLL.OUT, .revents = 0 },
            .{ .fd = pipes[1][0], .events = std.c.POLL.IN, .revents = 0 },
            .{ .fd = pipes[2][0], .events = std.c.POLL.IN, .revents = 0 },
        };
        if (std.c.poll(&pfd, pfd.len, @intCast(left)) <= 0) continue;
        if (pfd[0].revents != 0) {
            // POLLOUT on a pipe guarantees room for PIPE_BUF bytes, so this write never blocks.
            const n = std.c.write(pipes[0][1], stdin_bytes[off..].ptr, @min(stdin_bytes.len - off, 4096));
            off = if (n > 0) off + @as(usize, @intCast(n)) else stdin_bytes.len; // EPIPE: give up on stdin
        }
        for (0..2) |i| if (pfd[1 + i].revents != 0) {
            const fd = &pipes[1 + i][0];
            var buf: [65536]u8 = undefined;
            const n = std.c.read(fd.*, &buf, buf.len);
            if (n > 0) {
                try outs[i].appendSlice(gpa, buf[0..@intCast(n)]);
            } else {
                _ = std.c.close(fd.*);
                fd.* = -1;
            }
        };
    }
    while (true) {
        var st: c_int = 0;
        const r = std.c.waitpid(pid, &st, std.c.W.NOHANG);
        if (r == pid) {
            const s: u32 = @bitCast(st);
            const code: u8 = if (std.c.W.IFEXITED(s)) std.c.W.EXITSTATUS(s) else 128 + @as(u8, @intCast(@backingInt(std.c.W.TERMSIG(s))));
            const stdout = try outs[0].toOwnedSlice(gpa);
            return .{ .code = code, .stdout = stdout, .stderr = try outs[1].toOwnedSlice(gpa) };
        }
        if (r < 0) return error.WaitFailed;
        if (nowMs() >= deadline) {
            _ = std.c.kill(pid, .KILL);
            _ = std.c.waitpid(pid, null, 0);
            return error.Timeout;
        }
        sleepMs(5);
    }
}

/// `observer-it` running on a fresh PTY; the test drives the master side like a terminal.
pub const Observer = struct {
    gpa: Allocator,
    pid: std.posix.pid_t, // 0 once reaped
    master: std.posix.fd_t, // -1 after hangup
    transcript: std.ArrayList(u8) = .empty,
    pos: usize = 0, // `expect` searches from here: each match consumes the transcript up to its end

    /// `args` is the full argv; empty means `{"-armadillo-observer"}` (a login). `env` is the
    /// complete environment.
    pub fn start(gpa: Allocator, args: []const []const u8, env: []const [2][]const u8, ws: std.posix.winsize) !Observer {
        return spawnOn(gpa, args, env, ws, false);
    }

    /// Like `start` (login), but the observer runs in an orphaned background process group of
    /// its controlling PTY, where tcsetattr fails with EIO. `pid` is then the session leader (a
    /// `sleep`), not the observer: use `expect` and the spool, not `wait`.
    pub fn startOrphaned(gpa: Allocator, env: []const [2][]const u8, ws: std.posix.winsize) !Observer {
        return spawnOn(gpa, &.{}, env, ws, true);
    }

    fn spawnOn(gpa: Allocator, args: []const []const u8, env: []const [2][]const u8, ws: std.posix.winsize, orphan: bool) !Observer {
        const p = try itPaths(gpa);
        defer for ([_][]const u8{ p.observer, p.agent, p.dir }) |s| gpa.free(s);
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const x = try execArgs(arena.allocator(), p.observer, args, env);
        var w = ws;
        var m: c_int = -1;
        const pid = forkpty(&m, null, null, &w);
        if (pid < 0) return error.ForkptyFailed;
        if (pid == 0) {
            if (orphan) orphanThenExec(x.path, x.argv, x.envp);
            _ = std.c.execve(x.path, x.argv, x.envp);
            std.c._exit(127);
        }
        return .{ .gpa = gpa, .pid = pid, .master = m };
    }

    /// Runs in the forkpty child (session leader). The observer becomes a grandchild in its own
    /// process group whose parent has exited (orphaned, in the background of this PTY); the
    /// leader stays alive as `sleep` so the PTY keeps its session.
    fn orphanThenExec(path: [*:0]const u8, argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8) noreturn {
        const mid = std.c.fork();
        if (mid == 0) {
            const parent = std.c.getpid();
            if (std.c.fork() == 0) {
                _ = std.c.setpgid(0, 0);
                const ts: std.c.timespec = .{ .sec = 0, .nsec = 1_000_000 };
                while (std.c.getppid() == parent) _ = std.c.nanosleep(&ts, null);
                _ = std.c.execve(path, argv, envp);
            }
            std.c._exit(0);
        }
        _ = std.c.waitpid(mid, null, 0);
        const sleep_argv = [_:null]?[*:0]const u8{ "sleep", "60" };
        _ = std.c.execve("/bin/sleep", &sleep_argv, envp);
        std.c._exit(127);
    }

    /// SIGKILL if still running, reap, close the master.
    pub fn deinit(self: *Observer) void {
        if (self.pid > 0) {
            _ = std.c.kill(self.pid, .KILL);
            _ = std.c.waitpid(self.pid, null, 0);
        }
        if (self.master >= 0) _ = std.c.close(self.master);
        self.transcript.deinit(self.gpa);
    }

    pub fn send(self: *Observer, bytes: []const u8) !void {
        var off: usize = 0;
        while (off < bytes.len) {
            const n = std.c.write(self.master, bytes[off..].ptr, bytes.len - off);
            if (n <= 0) return error.WriteFailed;
            off += @intCast(n);
        }
    }

    /// Appends whatever the master yields within `timeout_ms`; false on EOF/EIO.
    pub fn pump(self: *Observer, timeout_ms: i32) !bool {
        if (self.master < 0) return false;
        var pfd = [1]std.c.pollfd{.{ .fd = self.master, .events = std.c.POLL.IN, .revents = 0 }};
        if (std.c.poll(&pfd, 1, timeout_ms) <= 0) return true;
        var buf: [65536]u8 = undefined;
        const n = std.c.read(self.master, &buf, buf.len);
        if (n <= 0) return false;
        try self.transcript.appendSlice(self.gpa, buf[0..@intCast(n)]);
        return true;
    }

    /// Reads the master until `needle` appears after the previous match; else error.Timeout
    /// with the transcript tail on stderr.
    pub fn expect(self: *Observer, needle: []const u8, timeout_ms: u32) !void {
        const deadline = nowMs() + timeout_ms;
        var scanned = self.pos;
        while (true) {
            if (std.mem.indexOfPos(u8, self.transcript.items, scanned, needle)) |i| {
                self.pos = i + needle.len;
                return;
            }
            scanned = @max(self.pos, self.transcript.items.len -| (needle.len -| 1));
            const left = deadline - nowMs();
            if (left <= 0 or !try self.pump(@intCast(@min(left, 100)))) break;
        }
        const t = self.transcript.items;
        std.debug.print("expect {f} timed out; transcript tail:\n{f}\n", .{ std.zig.fmtString(needle), std.zig.fmtString(t[t.len -| 4000..]) });
        return error.Timeout;
    }

    /// `/dev/pts/<n>` of the observer's (outer) terminal, like `$SSH_TTY`; caller frees.
    pub fn outerTtyPath(self: *Observer, gpa: Allocator) ![:0]u8 {
        var n: c_uint = 0;
        if (ioctl(self.master, std.c.T.IOCGPTN, &n) != 0) return error.PtsNumberFailed;
        return std.fmt.allocPrintSentinel(gpa, "/dev/pts/{d}", .{n}, 0);
    }

    /// TIOCSWINSZ on the master; the kernel sends SIGWINCH to the observer.
    pub fn resize(self: *Observer, cols: u16, rows: u16) !void {
        var ws: std.posix.winsize = .{ .row = rows, .col = cols, .xpixel = 0, .ypixel = 0 };
        if (ioctl(self.master, std.c.T.IOCSWINSZ, &ws) != 0) return error.ResizeFailed;
    }

    /// Exit code (128+sig for signals), draining the master meanwhile so the observer never blocks.
    pub fn wait(self: *Observer, timeout_ms: u32) !u8 {
        if (self.pid <= 0) return error.NotRunning;
        const deadline = nowMs() + timeout_ms;
        while (true) {
            var st: c_int = 0;
            const r = std.c.waitpid(self.pid, &st, std.c.W.NOHANG);
            if (r < 0) return error.WaitFailed;
            if (r == self.pid) {
                self.pid = 0;
                const s: u32 = @bitCast(st);
                if (std.c.W.IFEXITED(s)) return std.c.W.EXITSTATUS(s);
                return 128 + @as(u8, @intCast(@backingInt(std.c.W.TERMSIG(s))));
            }
            if (nowMs() >= deadline) return error.Timeout;
            if (!try self.pump(10)) sleepMs(5);
        }
    }

    pub fn kill(self: *Observer, sig: u8) void {
        if (self.pid > 0) _ = std.c.kill(self.pid, @fromBackingInt(@intCast(sig)));
    }

    /// Closes the master: the observer's terminal hangs up.
    pub fn hangup(self: *Observer) void {
        if (self.master >= 0) _ = std.c.close(self.master);
        self.master = -1;
    }
};

/// A stand-in agent on `path`: accepts one connection, sends `ok\n`, and stores every byte it
/// reads, on a thread of its own. `slow` sleeps 20 ms after each read of at most 64 KiB;
/// `close_after_first_line` closes the connection once the first line (`start`) has arrived;
/// `stall_then_close` stops reading after the first line, waits 500 ms and closes, leaving
/// what arrived meanwhile unread (the observer's later sends then fail).
pub const FakeAgent = struct {
    pub const Mode = enum { slow, close_after_first_line, stall_then_close };

    st: *State,

    const State = struct {
        gpa: Allocator,
        path: []u8,
        lfd: c_int,
        mode: Mode,
        thread: ?std.Thread = null,
        stopping: std.atomic.Value(bool) = .init(false),
        count: std.atomic.Value(usize) = .init(0),
        data: std.ArrayList(u8) = .empty,
    };

    pub fn start(gpa: Allocator, path: []const u8, mode: Mode) !FakeAgent {
        var addr: linux.sockaddr.un = .{ .path = @splat(0) };
        if (path.len >= addr.path.len) return error.NameTooLong;
        @memcpy(addr.path[0..path.len], path);
        std.Io.Dir.deleteFileAbsolute(std.testing.io, path) catch {};
        const lfd = std.c.socket(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.CLOEXEC, 0);
        if (lfd < 0) return error.SocketFailed;
        errdefer _ = std.c.close(lfd);
        if (std.c.bind(lfd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un)) != 0) return error.BindFailed;
        if (std.c.listen(lfd, 1) != 0) return error.ListenFailed;
        const st = try gpa.create(State);
        errdefer gpa.destroy(st);
        st.* = .{ .gpa = gpa, .path = try gpa.dupe(u8, path), .lfd = lfd, .mode = mode };
        errdefer gpa.free(st.path);
        st.thread = try std.Thread.spawn(.{}, serve, .{st});
        return .{ .st = st };
    }

    fn serve(st: *State) void {
        var conn: c_int = -1;
        while (conn < 0) {
            if (st.stopping.load(.acquire)) return;
            var pfd = [1]std.c.pollfd{.{ .fd = st.lfd, .events = std.c.POLL.IN, .revents = 0 }};
            if (std.c.poll(&pfd, 1, 100) > 0) conn = std.c.accept4(st.lfd, null, null, std.c.SOCK.CLOEXEC);
        }
        defer _ = std.c.close(conn);
        _ = std.c.write(conn, "ok\n", 3);
        var buf: [64 * 1024]u8 = undefined;
        while (!st.stopping.load(.acquire)) {
            var pfd = [1]std.c.pollfd{.{ .fd = conn, .events = std.c.POLL.IN, .revents = 0 }};
            if (std.c.poll(&pfd, 1, 100) <= 0) continue;
            const n = std.c.read(conn, &buf, buf.len);
            if (n <= 0) return;
            const got = buf[0..@intCast(n)];
            st.data.appendSlice(st.gpa, got) catch return;
            _ = st.count.fetchAdd(got.len, .release);
            switch (st.mode) {
                .slow => {
                    const ts: std.c.timespec = .{ .sec = 0, .nsec = 20_000_000 };
                    _ = std.c.nanosleep(&ts, null);
                },
                .close_after_first_line => if (std.mem.indexOfScalar(u8, got, '\n') != null) return,
                .stall_then_close => if (std.mem.indexOfScalar(u8, got, '\n') != null) {
                    const ts: std.c.timespec = .{ .sec = 0, .nsec = 500_000_000 };
                    _ = std.c.nanosleep(&ts, null);
                    return;
                },
            }
        }
    }

    pub fn bytesReceived(self: FakeAgent) usize {
        return self.st.count.load(.acquire);
    }

    /// Waits for the connection to end (the observer must have exited) and returns every byte
    /// received; valid until `stop`.
    pub fn received(self: FakeAgent) []const u8 {
        if (self.st.thread) |t| t.join();
        self.st.thread = null;
        return self.st.data.items;
    }

    /// Stops and joins the thread, removes the socket and frees everything.
    pub fn stop(self: FakeAgent) void {
        const st = self.st;
        st.stopping.store(true, .release);
        if (st.thread) |t| t.join();
        _ = std.c.close(st.lfd);
        std.Io.Dir.deleteFileAbsolute(std.testing.io, st.path) catch {};
        st.data.deinit(st.gpa);
        st.gpa.free(st.path);
        st.gpa.destroy(st);
    }
};
