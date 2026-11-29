//! What every command needs: the Io, an allocator, the environment, and where
//! messages go. Messages go to stderr; only a command's output goes to stdout.

const std = @import("std");
const stdio = @import("stdio.zig");

io: std.Io,
/// Lives as long as the process
arena: std.mem.Allocator,
/// For buffers freed as each file is done
gpa: std.mem.Allocator,
environ: *const std.process.Environ.Map,
verbose: bool = false,
/// Nothing is written to stderr: for tests
quiet: bool = false,

const Context = @This();

/// A failure already explained on stderr
pub const Reported = error{Reported};

pub fn info(self: Context, comptime fmt: []const u8, args: anytype) void {
    self.write(fmt ++ "\n", args);
}

/// Shown with --verbose only
pub fn debug(self: Context, comptime fmt: []const u8, args: anytype) void {
    if (self.verbose) self.write("debug: " ++ fmt ++ "\n", args);
}

pub fn warn(self: Context, comptime fmt: []const u8, args: anytype) void {
    self.write("avault: warning: " ++ fmt ++ "\n", args);
}

/// Explains the failure on stderr; returns the error to propagate
pub fn fail(self: Context, comptime fmt: []const u8, args: anytype) Reported {
    self.write("avault: " ++ fmt ++ "\n", args);
    return error.Reported;
}

/// Writes `bytes` to stderr as they are, for prompts
pub fn raw(self: Context, bytes: []const u8) void {
    if (self.quiet) return;
    stdio.stderr().writeStreamingAll(self.io, bytes) catch {};
}

pub fn stdout(self: Context, bytes: []const u8) !void {
    try stdio.stdout().writeStreamingAll(self.io, bytes);
}

fn write(self: Context, comptime fmt: []const u8, args: anytype) void {
    if (self.quiet) return;
    var buf: [1024]u8 = undefined;
    var w = stdio.stderr().writerStreaming(self.io, &buf);
    w.interface.print(fmt, args) catch return;
    w.interface.flush() catch return;
}
