const std = @import("std");
const opts = @import("build_options");

pub const ItPaths = struct { observer: []const u8, agent: []const u8, dir: []const u8 };

// realPathFileAlloc returns a sentinel slice whose free size differs; copy to a plain slice.
fn realPath(gpa: std.mem.Allocator, dir: std.Io.Dir, sub: []const u8) ![]u8 {
    const z = try dir.realPathFileAlloc(std.testing.io, sub, gpa);
    defer gpa.free(z);
    return gpa.dupe(u8, z);
}

/// Absolute paths for the integration binaries and scratch dir. The build options may be
/// relative (to the build root, the test cwd); resolve once here so children can use any cwd.
pub fn itPaths(gpa: std.mem.Allocator) !ItPaths {
    const cwd = std.Io.Dir.cwd();
    const observer = try realPath(gpa, cwd, opts.it_observer);
    errdefer gpa.free(observer);
    const agent = try realPath(gpa, cwd, opts.it_agent);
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
