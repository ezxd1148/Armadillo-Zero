const std = @import("std");
const server = @import("server.zig");

const usage = "usage: armadillo-agent [--socket PATH] [--spool DIR] [--min-free BYTES] [--max-conns N]\n";

pub fn main(init: std.process.Init) !void {
    var opts: server.Options = .{
        .socket_path = "/run/armadillo/observer.sock",
        .spool_dir = "/var/lib/armadillo/sessions",
    };
    var it = init.minimal.args.iterate();
    _ = it.next();
    while (it.next()) |arg| {
        const val = it.next() orelse return fail(arg);
        if (std.mem.eql(u8, arg, "--socket")) {
            opts.socket_path = val;
        } else if (std.mem.eql(u8, arg, "--spool")) {
            opts.spool_dir = val;
        } else if (std.mem.eql(u8, arg, "--min-free")) {
            opts.min_free_bytes = std.fmt.parseInt(u64, val, 10) catch return fail(arg);
        } else if (std.mem.eql(u8, arg, "--max-conns")) {
            opts.max_conns = std.fmt.parseInt(u16, val, 10) catch return fail(arg);
        } else return fail(arg);
    }
    try server.run(init.gpa, opts);
}

fn fail(arg: []const u8) error{Usage} {
    std.debug.print("armadillo-agent: bad argument: {s}\n{s}", .{ arg, usage });
    return error.Usage;
}

test {
    _ = @import("session.zig");
    _ = @import("server.zig");
}
