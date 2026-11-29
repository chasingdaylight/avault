const std = @import("std");

pub const zon = @import("../build.zig.zon");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const strip = b.option(bool, "strip", "Leave out debug information, as the releases do");

    const options = b.addOptions();
    options.addOption([]const u8, "version", zon.version);

    // the library, for other Zig packages: b.dependency("avault", .{}).module("vault")
    const vault = b.addModule("vault", .{
        .root_source_file = b.path("src/vault/__root__.zig"),
        .target = target,
        .optimize = optimize,
    });

    const mod = b.createModule(.{
        .root_source_file = b.path("src/__root__.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
    });
    mod.addOptions("build_options", options);
    mod.addImport("vault", vault);

    const exe = b.addExecutable(.{
        .name = "avault",
        .root_module = mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    b.step("run", "Run avault").dependOn(&run_cmd.step);

    const test_step = b.step("test", "Run avault's unit tests");
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = vault })).step);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = mod })).step);
}
