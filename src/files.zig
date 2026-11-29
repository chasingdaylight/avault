//! Reading and writing whole files, with errors explained as the Go avault did

const std = @import("std");
const sysinfo = @import("builtin");
const Context = @import("Context.zig");

const Dir = std.Io.Dir;

/// Larger files are refused; a vault is not a backup archive
pub const max_size = 1 << 30;

/// The caller owns the result, allocated with `ctx.gpa`
pub fn read(ctx: Context, path: []const u8) Context.Reported![]u8 {
    return Dir.cwd().readFileAlloc(ctx.io, path, ctx.gpa, .limited(max_size)) catch |err|
        return ctx.fail("open {s}: {s}", .{ path, describe(err) });
}

/// The contents, or null when there is no such file
pub fn readIfExists(ctx: Context, path: []const u8) Context.Reported!?[]u8 {
    return Dir.cwd().readFileAlloc(ctx.io, path, ctx.gpa, .limited(max_size)) catch |err| switch (err) {
        error.FileNotFound => null,
        else => ctx.fail("open {s}: {s}", .{ path, describe(err) }),
    };
}

pub const Mode = enum {
    /// The default permissions, less the umask
    default,
    /// Readable by the owner only, for plaintext secrets (not on Windows)
    private,
};

/// Creates or truncates `path` and writes `data`. An existing file keeps its permissions.
pub fn write(ctx: Context, path: []const u8, data: []const u8, mode: Mode) Context.Reported!void {
    const permissions: std.Io.File.Permissions = if (mode == .private and sysinfo.target.os.tag != .windows)
        @fromBackingInt(0o600)
    else
        .default_file;
    const file = Dir.cwd().createFile(ctx.io, path, .{ .permissions = permissions }) catch |err|
        return ctx.fail("open {s}: {s}", .{ path, describe(err) });
    defer file.close(ctx.io);
    file.writeStreamingAll(ctx.io, data) catch |err|
        return ctx.fail("write {s}: {s}", .{ path, describe(err) });
}

/// Creates `path`'s directory and those above it
pub fn makeParent(ctx: Context, path: []const u8) Context.Reported!void {
    const parent = std.Io.Dir.path.dirname(path) orelse return;
    Dir.cwd().createDirPath(ctx.io, parent) catch |err|
        return ctx.fail("mkdir {s}: {s}", .{ parent, describe(err) });
}

pub fn describe(err: anyerror) []const u8 {
    return switch (err) {
        error.FileNotFound => "no such file or directory",
        error.AccessDenied, error.PermissionDenied => "permission denied",
        error.IsDir => "is a directory",
        error.NotDir => "not a directory",
        error.StreamTooLong, error.FileTooBig => "file too large",
        error.NoSpaceLeft => "no space left on device",
        else => @errorName(err),
    };
}
