const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const filters = b.option([]const []const u8, "test-filter", "Only run tests matching this string") orelse &.{};
    const config_path = b.option([]const u8, "config_path", "Observer config path") orelse "/etc/armadillo/observer.conf";

    const record = b.createModule(.{
        .root_source_file = b.path("src/record.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    const observer = addExe(b, "armadillo-observer", "src/observer/main.zig", target, optimize, record, .{ .path = config_path });
    const agent = addExe(b, "armadillo-agent", "src/agent/main.zig", target, optimize, record, .{ .path = config_path });
    b.installArtifact(observer);
    b.installArtifact(agent);

    const root = b.root.joinString(b.allocator, "") catch @panic("OOM");
    const build_cwd = std.process.currentPathAlloc(b.graph.io, b.allocator) catch @panic("cwd");
    const abs_root = std.fs.path.resolve(b.allocator, &.{ build_cwd, root }) catch @panic("OOM");
    const it_dir = b.pathJoin(&.{ abs_root, ".it" });
    // Integration observer reads its config from <agent dir>/.it/observer.conf.
    const observer_it = addExe(b, "observer-it", "src/observer/main.zig", target, optimize, record, .{ .path = b.pathJoin(&.{ it_dir, "observer.conf" }) });
    const install_it = b.addInstallArtifact(observer_it, .{});

    const test_step = b.step("test", "Run unit and integration tests");
    for ([_][2][]const u8{ .{ "record", "src/record.zig" }, .{ "observer", "src/observer/main.zig" }, .{ "agent", "src/agent/main.zig" } }) |unit| {
        const src = unit[1];
        const t = b.addTest(.{
            .name = unit[0],
            .filters = filters,
            .root_module = b.createModule(.{
                .root_source_file = b.path(src),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
                .imports = &.{.{ .name = "record", .module = record }},
            }),
        });
        t.root_module.addOptions("build_options", configOptions(b, .{ .path = config_path }));
        test_step.dependOn(&b.addRunArtifact(t).step);
    }

    const it_opts = b.addOptions();
    // Relative install paths (default prefix) are relative to the `zig build` cwd, not the build root;
    // it_base records that cwd so itPaths resolves them without reading the test's cwd.
    it_opts.addOption([]const u8, "it_base", build_cwd);
    it_opts.addOptionPathUntracked("it_observer", b.graph.path(.install_bin, "observer-it"));
    it_opts.addOptionPathUntracked("it_agent", b.graph.path(.install_bin, "armadillo-agent"));
    it_opts.addOption([]const u8, "it_dir", it_dir);
    const it = b.addTest(.{
        .name = "integration",
        .filters = filters,
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/integration.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    it.root_module.addOptions("build_options", it_opts);
    const run_it = b.addRunArtifact(it);
    // The binaries reach the test as untracked paths; make them cache inputs so a source change re-runs it.
    run_it.addFileInput(observer_it.getEmittedBin());
    run_it.addFileInput(agent.getEmittedBin());
    run_it.step.dependOn(&install_it.step);
    run_it.step.dependOn(b.getInstallStep());
    test_step.dependOn(&run_it.step);
}

const Config = struct { path: []const u8 };

fn configOptions(b: *std.Build, c: Config) *std.Build.Step.Options {
    const o = b.addOptions();
    o.addOption([]const u8, "config_path", c.path);
    return o;
}

fn addExe(
    b: *std.Build,
    name: []const u8,
    root: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    record: *std.Build.Module,
    config: Config,
) *std.Build.Step.Compile {
    const exe = b.addExecutable(.{
        .name = name,
        .root_module = b.createModule(.{
            .root_source_file = b.path(root),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "record", .module = record }},
        }),
    });
    exe.root_module.addOptions("build_options", configOptions(b, config));
    return exe;
}
