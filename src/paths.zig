//! Paths from the command line and from vault-id lists: `~` expansion, and on
//! Windows the MSYS2 form (`/c/Users/...`) converted with cygpath.

const std = @import("std");
const sysinfo = @import("builtin");
const Context = @import("Context.zig");

const is_windows = sysinfo.target.os.tag == .windows;
const path = std.Io.Dir.path;

/// `p` with a leading `~` replaced by the home directory: HOME, or on Windows USERPROFILE
pub fn expandTilde(ctx: Context, p: []const u8) std.mem.Allocator.Error![]const u8 {
    if (p.len == 0 or p[0] != '~') return p;
    if (p.len > 1 and !path.isSep(p[1])) return p;
    const home = ctx.environ.get("HOME") orelse (if (is_windows) ctx.environ.get("USERPROFILE") else null) orelse return p;
    if (p.len <= 2) return home;
    return path.join(ctx.arena, &.{ home, p[2..] });
}

/// `p` as the operating system takes it: on Windows a path starting with `/`
/// is an MSYS2 path, converted by cygpath when it is found
pub fn native(ctx: Context, p: []const u8) std.mem.Allocator.Error![]const u8 {
    if (!is_windows or p.len == 0 or p[0] != '/') return p;
    return (try cygpath(ctx, "-w", p)) orelse p;
}

/// `expandTilde`, then `native`
pub fn resolve(ctx: Context, p: []const u8) std.mem.Allocator.Error![]const u8 {
    return native(ctx, try expandTilde(ctx, p));
}

/// `p` made absolute against the current directory, `.` and `..` resolved
pub fn absolute(ctx: Context, p: []const u8) ![]const u8 {
    if (path.isAbsolute(p)) return path.resolveAlloc(ctx.arena, &.{p});
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try std.process.currentPath(ctx.io, &buf);
    return path.resolveAlloc(ctx.arena, &.{ buf[0..n], p });
}

/// An absolute Windows path in the form MSYS2 and Git Bash mount it: `C:\a\b`
/// is `/c/a/b`, `\\host\share` is `//host/share`. Computed here rather than
/// with cygpath, which costs a process per path at every shell start.
pub fn msysForm(gpa: std.mem.Allocator, abs: []const u8) std.mem.Allocator.Error![]u8 {
    const drive = abs.len >= 2 and abs[1] == ':' and std.ascii.isAlphabetic(abs[0]);
    const out = if (drive)
        try std.mem.concat(gpa, u8, &.{ "/", &.{std.ascii.toLower(abs[0])}, abs[2..] })
    else
        try gpa.dupe(u8, abs);
    std.mem.replaceScalar(u8, out, '\\', '/');
    return out;
}

/// cygpath's conversion of `p`, or null when it cannot be run
pub fn cygpath(ctx: Context, flag: []const u8, p: []const u8) std.mem.Allocator.Error!?[]const u8 {
    const result = std.process.run(ctx.arena, ctx.io, .{
        .argv = &.{ "cygpath", flag, p },
        .stdout_limit = .limited(64 * 1024),
        .stderr_limit = .limited(64 * 1024),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            ctx.debug("cygpath {s}: {t}", .{ p, err });
            return null;
        },
    };
    if (!result.term.success()) return null;
    const out = std.mem.trim(u8, result.stdout, &std.ascii.whitespace);
    if (out.len == 0) return null;
    return out;
}
