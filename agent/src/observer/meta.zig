const std = @import("std");

const testing = std.testing;

/// How the observer was invoked: as a command (`<argv0> -c <cmd>`, even with a dashed argv0)
/// or as a login shell (`argv[0]` starts with `-`, or no arguments).
pub const Invocation = union(enum) {
    login,
    command: []const u8,
};

pub fn parseArgs(args: []const []const u8) error{BadArgs}!Invocation {
    if (args.len == 0) return error.BadArgs;
    // `su - u -c cmd` execs a dashed argv[0] with -c: the command must still run.
    if (args.len == 3 and std.mem.eql(u8, args[1], "-c")) return .{ .command = args[2] };
    if (std.mem.startsWith(u8, args[0], "-")) return .login;
    if (args.len == 1) return .login;
    return error.BadArgs;
}

/// Formats `SSH_CONNECTION` ("client_ip client_port server_ip server_port")
/// into `buf` as `ip:port` (IPv4) or `[ip]:port` (IPv6); returns null when
/// the environment value is missing or malformed.
pub fn srcFromSshConnection(buf: []u8, env: ?[]const u8) ?[]const u8 {
    const value = env orelse return null;
    var it = std.mem.tokenizeScalar(u8, value, ' ');
    const ip = it.next() orelse return null;
    const port = it.next() orelse return null;
    if (it.next() == null or it.next() == null) return null;
    for (port) |c| if (!std.ascii.isDigit(c)) return null;
    if (std.mem.indexOfScalar(u8, ip, ':') != null) {
        return std.fmt.bufPrint(buf, "[{s}]:{s}", .{ ip, port }) catch null;
    }
    return std.fmt.bufPrint(buf, "{s}:{s}", .{ ip, port }) catch null;
}

/// A file transfer to exec directly (no shell): `path` is the binary, `argv` the split words.
pub const Transfer = struct { path: []const u8, argv: []const []const u8 };

/// Characters that make a shell do more than run one program with plain words.
const shell_meta = ";&|<>$`()\n*?[]{}~!'\"\\";

/// Classifies `cmd` as a file transfer only when it has no shell metacharacters and either
/// its first word is exactly `sftp_server`, or it is `scp` in server mode (`-t` or `-f`)
/// with only scp server flags and paths. Everything else is recorded. `argv` is from `arena`.
pub fn fileTransfer(arena: std.mem.Allocator, cmd: []const u8, sftp_server: []const u8) error{OutOfMemory}!?Transfer {
    if (std.mem.indexOfAny(u8, cmd, shell_meta) != null) return null;
    var words: std.ArrayList([]const u8) = .empty;
    var it = std.mem.tokenizeAny(u8, cmd, " \t");
    while (it.next()) |w| try words.append(arena, w);
    if (words.items.len == 0) return null;
    const argv = words.items;
    if (std.mem.eql(u8, argv[0], sftp_server)) return .{ .path = sftp_server, .argv = argv };
    if (!std.mem.eql(u8, argv[0], "scp")) return null;
    var server_mode = false;
    var dashdash = false;
    for (argv[1..]) |w| {
        // glibc getopt permutes: a dash word is a flag anywhere before `--`.
        if (dashdash or !std.mem.startsWith(u8, w, "-")) continue; // a path
        if (std.mem.eql(u8, w, "--")) {
            dashdash = true;
        } else if (std.mem.eql(u8, w, "-t") or std.mem.eql(u8, w, "-f")) {
            server_mode = true;
        } else if (!(std.mem.eql(u8, w, "-d") or std.mem.eql(u8, w, "-r") or std.mem.eql(u8, w, "-p") or std.mem.eql(u8, w, "-v"))) {
            return null;
        }
    }
    if (!server_mode) return null;
    return .{ .path = "/usr/bin/scp", .argv = argv };
}

test "meta: parseArgs login shell argv0" {
    const inv = try parseArgs(&.{"-armadillo-observer"});
    try testing.expect(inv == .login);
}

test "meta: parseArgs -c wins over a login argv0" {
    try testing.expectEqual(Invocation{ .command = "id" }, try parseArgs(&.{ "-x", "-c", "id" }));
    try testing.expect(try parseArgs(&.{ "-x", "-c" }) == .login);
}

test "meta: parseArgs plain argv0" {
    const inv = try parseArgs(&.{"armadillo-observer"});
    try testing.expect(inv == .login);
}

test "meta: parseArgs command" {
    const inv = try parseArgs(&.{ "x", "-c", "ls -l" });
    try testing.expectEqual(Invocation{ .command = "ls -l" }, inv);
}

test "meta: parseArgs bad flag" {
    try testing.expectError(error.BadArgs, parseArgs(&.{ "x", "-x" }));
}

test "meta: parseArgs too many args" {
    try testing.expectError(error.BadArgs, parseArgs(&.{ "x", "-c", "ls", "-l" }));
}

test "meta: parseArgs missing -c arg" {
    try testing.expectError(error.BadArgs, parseArgs(&.{ "x", "-c" }));
}

test "meta: parseArgs no args" {
    try testing.expectError(error.BadArgs, parseArgs(&.{}));
}

test "meta: srcFromSshConnection ipv4" {
    var buf: [64]u8 = undefined;
    const src = srcFromSshConnection(&buf, "10.0.2.2 51544 10.0.2.15 22").?;
    try testing.expectEqualStrings("10.0.2.2:51544", src);
}

test "meta: srcFromSshConnection ipv6" {
    var buf: [64]u8 = undefined;
    const src = srcFromSshConnection(&buf, "fe80::1 51544 fe80::2 22").?;
    try testing.expectEqualStrings("[fe80::1]:51544", src);
}

test "meta: srcFromSshConnection null env" {
    var buf: [64]u8 = undefined;
    try testing.expect(srcFromSshConnection(&buf, null) == null);
}

test "meta: srcFromSshConnection empty env" {
    var buf: [64]u8 = undefined;
    try testing.expect(srcFromSshConnection(&buf, "") == null);
}

test "meta: srcFromSshConnection missing port" {
    var buf: [64]u8 = undefined;
    try testing.expect(srcFromSshConnection(&buf, "10.0.2.2") == null);
    try testing.expect(srcFromSshConnection(&buf, "10.0.2.2 51544") == null);
}

test "meta: srcFromSshConnection non-numeric port" {
    var buf: [64]u8 = undefined;
    try testing.expect(srcFromSshConnection(&buf, "10.0.2.2 abc 10.0.2.15 22") == null);
}

fn expectTransfer(cmd: []const u8, path: []const u8, argv: []const []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const t = (try fileTransfer(arena.allocator(), cmd, sftp)) orelse return error.NotTransfer;
    try testing.expectEqualStrings(path, t.path);
    try testing.expectEqual(argv.len, t.argv.len);
    for (argv, t.argv) |want, got| try testing.expectEqualStrings(want, got);
}

fn expectRecorded(cmd: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    try testing.expect((try fileTransfer(arena.allocator(), cmd, sftp)) == null);
}

const sftp = "/usr/libexec/openssh/sftp-server";

test "meta: fileTransfer configured sftp-server, split argv" {
    try expectTransfer(sftp, sftp, &.{sftp});
    try expectTransfer(sftp ++ "\t-e -l INFO", sftp, &.{ sftp, "-e", "-l", "INFO" });
}

test "meta: fileTransfer scp server mode" {
    try expectTransfer("scp -t /tmp", "/usr/bin/scp", &.{ "scp", "-t", "/tmp" });
    try expectTransfer("scp -v -r -p -d -f -- /tmp/a b", "/usr/bin/scp", &.{ "scp", "-v", "-r", "-p", "-d", "-f", "--", "/tmp/a", "b" });
    try expectTransfer("scp\t-t /tmp", "/usr/bin/scp", &.{ "scp", "-t", "/tmp" });
}

test "meta: fileTransfer rejects look-alikes and shell syntax" {
    try expectRecorded("sftp-server"); // not the configured path
    try expectRecorded("/home/u/bin/sftp-server");
    try expectRecorded("/usr/libexec/openssh/sftp-server2");
    try expectRecorded("/usr/bin/scp -t /tmp"); // only the bare word `scp`
    try expectRecorded("scp foo"); // client mode
    try expectRecorded("scp");
    try expectRecorded("scp -o ProxyCommand=sh -t /tmp");
    try expectRecorded("scp -t /tmp -S sh"); // a flag after a path
    try expectRecorded("ssh -t host");
    try expectRecorded("ls");
    try expectRecorded("");
    for ([_][]const u8{ ";", "&", "|", "<", ">", "$", "`", "(", ")", "\n", "*", "?", "[", "]", "{", "}", "~", "!", "'", "\"", "\\" }) |m| {
        var buf: [64]u8 = undefined;
        try expectRecorded(try std.fmt.bufPrint(&buf, "scp -f /dev/null{s}", .{m}));
        try expectRecorded(try std.fmt.bufPrint(&buf, sftp ++ " {s}", .{m}));
    }
    try expectRecorded("scp -f /dev/null </dev/null; bash");
}
