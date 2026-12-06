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
