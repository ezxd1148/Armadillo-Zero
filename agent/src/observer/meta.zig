const std = @import("std");

const testing = std.testing;

/// How the observer was invoked: as a login shell (`argv[0]` starts with `-`)
/// or as a command (`armadillo-observer -c <cmd>`).
pub const Invocation = union(enum) {
    login,
    command: []const u8,
};

pub fn parseArgs(args: []const []const u8) error{BadArgs}!Invocation {
    if (args.len == 0) return error.BadArgs;
    if (std.mem.startsWith(u8, args[0], "-")) return .login;
    if (args.len == 1) return .login;
    if (args.len == 3 and std.mem.eql(u8, args[1], "-c")) return .{ .command = args[2] };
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

/// True for commands that transfer files: `sftp-server`, or `scp` with `-t`
/// (to) or `-f` (from). Matches on the first word's basename and whole flag words.
pub fn isFileTransfer(cmd: []const u8) bool {
    var it = std.mem.tokenizeAny(u8, cmd, " \t\n");
    const first = it.next() orelse return false;
    const base = std.fs.path.basename(first);
    if (std.mem.eql(u8, base, "sftp-server")) return true;
    if (std.mem.eql(u8, base, "scp")) {
        while (it.next()) |arg| {
            if (std.mem.eql(u8, arg, "-t") or std.mem.eql(u8, arg, "-f")) return true;
        }
    }
    return false;
}

test "meta: parseArgs login shell argv0" {
    const inv = try parseArgs(&.{"-armadillo-observer"});
    try testing.expect(inv == .login);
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

test "meta: isFileTransfer sftp-server" {
    try testing.expect(isFileTransfer("/usr/libexec/openssh/sftp-server"));
    try testing.expect(isFileTransfer("sftp-server"));
}

test "meta: isFileTransfer scp with -t or -f" {
    try testing.expect(isFileTransfer("scp -t /tmp"));
    try testing.expect(isFileTransfer("scp -f /tmp"));
    try testing.expect(isFileTransfer("/usr/bin/scp -t /tmp"));
}

test "meta: isFileTransfer other commands" {
    try testing.expect(!isFileTransfer("scp foo"));
    try testing.expect(!isFileTransfer("ls"));
    try testing.expect(!isFileTransfer("scp"));
    try testing.expect(!isFileTransfer("ssh -t host"));
}

test "meta: is_file_transfer_tab_separated" {
    try testing.expect(isFileTransfer("scp\t-t /tmp"));
    try testing.expect(isFileTransfer("/usr/libexec/openssh/sftp-server\t-e"));
    try testing.expect(!isFileTransfer("scp\tfoo"));
}
