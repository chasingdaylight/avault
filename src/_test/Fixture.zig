//! A temporary directory and a quiet Context for tests that touch files

const std = @import("std");
const Context = @import("../Context.zig");

const testing = std.testing;

tmp: testing.TmpDir,
arena: std.heap.ArenaAllocator,
environ: std.process.Environ.Map,
/// The temporary directory's absolute path
root: []const u8,

const Fixture = @This();

pub fn init(self: *Fixture) !void {
    self.tmp = testing.tmpDir(.{});
    self.arena = .init(testing.allocator);
    self.environ = .init(testing.allocator);
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try self.tmp.dir.realPath(testing.io, &buf);
    self.root = try self.arena.allocator().dupe(u8, buf[0..n]);
}

pub fn deinit(self: *Fixture) void {
    self.environ.deinit();
    self.arena.deinit();
    self.tmp.cleanup();
}

pub fn ctx(self: *Fixture) Context {
    return .{
        .io = testing.io,
        .arena = self.arena.allocator(),
        .gpa = testing.allocator,
        .environ = &self.environ,
        .quiet = true,
    };
}

/// The absolute path of `rel` in the temporary directory
pub fn path(self: *Fixture, rel: []const u8) ![]const u8 {
    return std.Io.Dir.path.join(self.arena.allocator(), &.{ self.root, rel });
}

pub fn write(self: *Fixture, rel: []const u8, data: []const u8) !void {
    if (std.Io.Dir.path.dirname(rel)) |dir| try self.tmp.dir.createDirPath(testing.io, dir);
    try self.tmp.dir.writeFile(testing.io, .{ .sub_path = rel, .data = data });
}

/// The contents of `rel`, or null when it does not exist; lives as long as the fixture
pub fn read(self: *Fixture, rel: []const u8) !?[]const u8 {
    return self.tmp.dir.readFileAlloc(testing.io, rel, self.arena.allocator(), .limited(1 << 20)) catch |err| switch (err) {
        error.FileNotFound => null,
        else => err,
    };
}
