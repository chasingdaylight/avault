//! The plaintext tree and the vault tree that mirrors it, file for file:
//! PLAINTEXT/REL is encrypted to CIPHERTEXT/REL.

const std = @import("std");
const sysinfo = @import("builtin");
const Context = @import("../Context.zig");
const paths = @import("../paths.zig");
const options = @import("../cli/options.zig");
const files = @import("../files.zig");

const path = std.Io.Dir.path;
const is_windows = sysinfo.target.os.tag == .windows;

pub const Side = enum { plaintext, ciphertext };

/// Absolute, normalized
plaintext: []const u8,
ciphertext: []const u8,
/// ROOT/vault-ids.txt
id_list: []const u8,

const Trees = @This();

pub fn init(ctx: Context, o: options.Mirror) Context.Reported!Trees {
    const root = try abs(ctx, o.root);
    const plaintext = if (o.plaintext) |p| try abs(ctx, p) else try join(ctx, &.{ root, "plaintext" });
    const ciphertext = if (o.ciphertext) |p| try abs(ctx, p) else try join(ctx, &.{ root, "ciphertext" });
    return .{ .plaintext = plaintext, .ciphertext = ciphertext, .id_list = try join(ctx, &.{ root, "vault-ids.txt" }) };
}

pub fn dir(self: Trees, side: Side) []const u8 {
    return switch (side) {
        .plaintext => self.plaintext,
        .ciphertext => self.ciphertext,
    };
}

/// The file REL in the tree on `side`
pub fn file(self: Trees, ctx: Context, side: Side, rel: []const u8) Context.Reported![]const u8 {
    const full = try join(ctx, &.{ self.dir(side), rel });
    // REL has `/` between its parts; on Windows the path shown is then all backslashes
    if (is_windows) std.mem.replaceScalar(u8, full, '/', '\\');
    return full;
}

pub const Located = struct {
    side: Side,
    /// Relative to the tree; empty for the tree itself
    rel: []const u8,
};

/// Which tree `p` is in, and where in it; null when in neither
pub fn locate(self: Trees, ctx: Context, p: []const u8) Context.Reported!?Located {
    const full = try abs(ctx, p);
    inline for (.{ Side.plaintext, Side.ciphertext }) |side| {
        if (within(self.dir(side), full)) |rel| return .{ .side = side, .rel = rel };
    }
    return null;
}

fn within(tree: []const u8, full: []const u8) ?[]const u8 {
    if (full.len < tree.len or !samePath(full[0..tree.len], tree)) return null;
    if (full.len == tree.len) return "";
    if (!path.isSep(full[tree.len])) return null;
    return full[tree.len + 1 ..];
}

fn samePath(a: []const u8, b: []const u8) bool {
    return if (is_windows) std.ascii.eqlIgnoreCase(a, b) else std.mem.eql(u8, a, b);
}

fn abs(ctx: Context, p: []const u8) Context.Reported![]const u8 {
    const native = paths.resolve(ctx, p) catch return ctx.fail("out of memory", .{});
    return paths.absolute(ctx, native) catch |err| ctx.fail("{s}: {s}", .{ p, files.describe(err) });
}

fn join(ctx: Context, parts: []const []const u8) Context.Reported![]u8 {
    return path.join(ctx.arena, parts) catch ctx.fail("out of memory", .{});
}
