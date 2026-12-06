const std = @import("std");
const opts = @import("build_options");

pub const ItPaths = struct { observer: []const u8, agent: []const u8, dir: []const u8 };

/// Absolute paths for the integration binaries and scratch dir. it_dir is absolute; relative
/// install paths are resolved against it_base (the absolute `zig build` cwd), never the process cwd.
pub fn itPaths(gpa: std.mem.Allocator) !ItPaths {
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
