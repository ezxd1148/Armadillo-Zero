const std = @import("std");

const testing = std.testing;

/// Observer configuration; paths are stored in `arena`.
pub const Config = struct {
    socket: []const u8 = "/run/armadillo/observer.sock",
    shell: []const u8 = "/bin/bash",
    /// The only first word passed through as an sftp transfer (exec'd directly, unrecorded).
    sftp_server: []const u8 = "/usr/libexec/openssh/sftp-server",
};

/// Parses `key = value` lines. Blank lines and `#` comments are ignored;
/// keys are `socket`, `shell` and `sftp_server`; values must be absolute paths.
pub fn parse(arena: std.mem.Allocator, text: []const u8) error{ UnknownKey, BadLine, ShellNotAbsolute, SocketNotAbsolute, SftpServerNotAbsolute, OutOfMemory }!Config {
    var config: Config = .{};
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.BadLine;
        const key = std.mem.trim(u8, line[0..eq], " \t");
        const value = std.mem.trim(u8, line[eq + 1 ..], " \t");
        if (std.mem.eql(u8, key, "socket")) {
            if (!std.fs.path.isAbsolute(value)) return error.SocketNotAbsolute;
            config.socket = try arena.dupe(u8, value);
        } else if (std.mem.eql(u8, key, "shell")) {
            if (!std.fs.path.isAbsolute(value)) return error.ShellNotAbsolute;
            config.shell = try arena.dupe(u8, value);
        } else if (std.mem.eql(u8, key, "sftp_server")) {
            if (!std.fs.path.isAbsolute(value)) return error.SftpServerNotAbsolute;
            config.sftp_server = try arena.dupe(u8, value);
        } else {
            return error.UnknownKey;
        }
    }
    return config;
}

/// Loads the config from `path`; a missing file yields the defaults. Note: this
/// needs an `io: std.Io` parameter (after the allocator) for file I/O on Zig 0.17.
pub fn load(arena: std.mem.Allocator, io: std.Io, path: []const u8) !Config {
    const text = std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(1 << 20)) catch |err| switch (err) {
        error.FileNotFound => return .{},
        else => return err,
    };
    return parse(arena, text);
}

test "config: defaults on empty text" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const config = try parse(arena.allocator(), "");
    try testing.expectEqualStrings("/run/armadillo/observer.sock", config.socket);
    try testing.expectEqualStrings("/bin/bash", config.shell);
    try testing.expectEqualStrings("/usr/libexec/openssh/sftp-server", config.sftp_server);
}

test "config: sftp_server override and validation" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const config = try parse(arena.allocator(), "sftp_server = /usr/lib/openssh/sftp-server\n");
    try testing.expectEqualStrings("/usr/lib/openssh/sftp-server", config.sftp_server);
    try testing.expectError(error.SftpServerNotAbsolute, parse(arena.allocator(), "sftp_server = sftp-server\n"));
}

test "config: shell override" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const config = try parse(arena.allocator(), "shell=/bin/zsh\n");
    try testing.expectEqualStrings("/bin/zsh", config.shell);
    try testing.expectEqualStrings("/run/armadillo/observer.sock", config.socket);
}

test "config: socket override" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const config = try parse(arena.allocator(), "socket = /tmp/observer.sock\n");
    try testing.expectEqualStrings("/tmp/observer.sock", config.socket);
}

test "config: unknown key" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.UnknownKey, parse(arena.allocator(), "foo=1\n"));
}

test "config: shell not absolute" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.ShellNotAbsolute, parse(arena.allocator(), "shell=bash\n"));
}

test "config: socket not absolute" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.SocketNotAbsolute, parse(arena.allocator(), "socket=observer.sock\n"));
}

test "config: comments and blank lines ignored" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const text =
        \\# Armadillo Zero observer config
        \\
        \\shell = /bin/zsh
        \\  # indented comment
        \\socket=/tmp/observer.sock
        \\
    ;
    const config = try parse(arena.allocator(), text);
    try testing.expectEqualStrings("/bin/zsh", config.shell);
    try testing.expectEqualStrings("/tmp/observer.sock", config.socket);
}

test "config: bad line" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.BadLine, parse(arena.allocator(), "shell /bin/zsh\n"));
}

test "config: load missing file returns defaults" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const config = try load(arena.allocator(), testing.io, "/nonexistent/armadillo/observer.conf");
    try testing.expectEqualStrings("/run/armadillo/observer.sock", config.socket);
    try testing.expectEqualStrings("/bin/bash", config.shell);
}

test "config: load parses file" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "observer.conf", .data = "# comment\nshell = /bin/zsh\n" });
    const path = try tmp.dir.realPathFileAlloc(testing.io, "observer.conf", arena.allocator());
    const config = try load(arena.allocator(), testing.io, path);
    try testing.expectEqualStrings("/bin/zsh", config.shell);
}
