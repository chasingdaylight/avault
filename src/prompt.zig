//! Asking for a password on the terminal without showing it. When stdin is
//! not a console (a pipe, or mintty, which gives programs a pipe) the line is
//! read as it comes, so a password can be piped in.

const std = @import("std");
const sysinfo = @import("builtin");
const Context = @import("Context.zig");
const stdio = @import("stdio.zig");

const windows = std.os.windows;
const is_windows = sysinfo.target.os.tag == .windows;

const ENABLE_ECHO_INPUT: windows.DWORD = 0x0004;
extern "kernel32" fn GetConsoleMode(console: windows.HANDLE, mode: *windows.DWORD) callconv(.winapi) windows.BOOL;
extern "kernel32" fn SetConsoleMode(console: windows.HANDLE, mode: windows.DWORD) callconv(.winapi) windows.BOOL;

/// Shows `label` on stderr and reads a line from stdin; the caller owns the result
pub fn readPassword(ctx: Context, label: []const u8) Context.Reported![]u8 {
    ctx.raw(label);
    const in = stdio.stdin();
    const restore = hideInput(ctx, in);
    defer if (restore) |r| r.apply(in);

    var buf: [4096]u8 = undefined;
    var reader = in.readerStreaming(ctx.io, &buf);
    const line = reader.interface.takeDelimiter('\n') catch |err| {
        ctx.raw("\n");
        return ctx.fail("reading the password: {t}", .{err});
    } orelse "";
    // the newline typed was not echoed, or nothing was typed
    ctx.raw("\n");
    return ctx.gpa.dupe(u8, std.mem.trimEnd(u8, line, "\r")) catch ctx.fail("out of memory", .{});
}

/// Shows `label` on stderr and reads a line from stdin as typed; the caller owns the result
pub fn readLine(ctx: Context, label: []const u8) Context.Reported![]u8 {
    ctx.raw(label);
    var buf: [4096]u8 = undefined;
    var reader = stdio.stdin().readerStreaming(ctx.io, &buf);
    const maybe_line = reader.interface.takeDelimiter('\n') catch |err|
        return ctx.fail("reading the answer: {t}", .{err});
    const line = maybe_line orelse "";
    return ctx.gpa.dupe(u8, std.mem.trimEnd(u8, line, "\r")) catch ctx.fail("out of memory", .{});
}

const Restore = struct {
    mode: if (is_windows) windows.DWORD else std.posix.termios,

    fn apply(self: Restore, in: std.Io.File) void {
        if (is_windows) {
            _ = SetConsoleMode(in.handle, self.mode);
        } else {
            std.posix.tcsetattr(in.handle, .NOW, self.mode) catch {};
        }
    }
};

/// Turns echo off when stdin is a terminal; returns how to turn it back on
fn hideInput(ctx: Context, in: std.Io.File) ?Restore {
    if (is_windows) {
        var mode: windows.DWORD = 0;
        if (GetConsoleMode(in.handle, &mode) == .FALSE) {
            ctx.debug("stdin is not a console: the password is read as typed", .{});
            return null;
        }
        if (SetConsoleMode(in.handle, mode & ~ENABLE_ECHO_INPUT) == .FALSE) return null;
        return .{ .mode = mode };
    }
    const old = std.posix.tcgetattr(in.handle) catch {
        ctx.debug("stdin is not a terminal: the password is read as typed", .{});
        return null;
    };
    var quiet = old;
    quiet.lflag.ECHO = false;
    std.posix.tcsetattr(in.handle, .NOW, quiet) catch return null;
    return .{ .mode = old };
}
