//! The files of a tree, as `find -L DIR -type f | sort` lists them: symbolic
//! links followed, paths relative to the tree with `/` between their parts.

const std = @import("std");
const Context = @import("../Context.zig");
const files = @import("../files.zig");

const Dir = std.Io.Dir;

/// Never part of a mirror: they keep directories in git
pub fn skipped(name: []const u8) bool {
    return std.mem.eql(u8, name, ".gitignore") or std.mem.eql(u8, name, ".gitkeep");
}

/// Appends the files under `tree`/`start` (`start` empty for the whole tree, or
/// one file) to `out`, sorted; a missing `start` is an error
pub fn collect(ctx: Context, out: *std.ArrayList([]const u8), tree: []const u8, start_given: []const u8) Context.Reported!void {
    const first = out.items.len;
    const start = try slashes(ctx, start_given);
    const full = if (start.len == 0) tree else Dir.path.join(ctx.arena, &.{ tree, start }) catch return oom(ctx);
    const st = Dir.cwd().statFile(ctx.io, full, .{}) catch |err|
        return ctx.fail("{s}: {s}", .{ full, files.describe(err) });
    if (st.kind == .directory) {
        try descend(ctx, out, full, start);
    } else if (!skipped(Dir.path.basename(start))) {
        out.append(ctx.arena, start) catch return oom(ctx);
    }
    std.mem.sort([]const u8, out.items[first..], {}, lessThan);
}

fn descend(ctx: Context, out: *std.ArrayList([]const u8), full: []const u8, rel: []const u8) Context.Reported!void {
    var dir = Dir.cwd().openDir(ctx.io, full, .{ .iterate = true }) catch |err|
        return ctx.fail("{s}: {s}", .{ full, files.describe(err) });
    defer dir.close(ctx.io);
    var it = dir.iterate();
    while (it.next(ctx.io) catch |err| return ctx.fail("{s}: {s}", .{ full, files.describe(err) })) |entry| {
        const child_rel = if (rel.len == 0)
            ctx.arena.dupe(u8, entry.name) catch return oom(ctx)
        else
            ctx.arena.print("{s}/{s}", .{ rel, entry.name }) catch return oom(ctx);
        var kind = entry.kind;
        if (kind == .sym_link) {
            const st = dir.statFile(ctx.io, entry.name, .{}) catch |err| {
                ctx.warn("{s}: {s}, skipped", .{ child_rel, files.describe(err) });
                continue;
            };
            kind = st.kind;
        }
        switch (kind) {
            .directory => {
                const child_full = Dir.path.join(ctx.arena, &.{ full, entry.name }) catch return oom(ctx);
                try descend(ctx, out, child_full, child_rel);
            },
            .file => if (!skipped(entry.name)) out.append(ctx.arena, child_rel) catch return oom(ctx),
            else => {},
        }
    }
}

fn slashes(ctx: Context, rel: []const u8) Context.Reported![]const u8 {
    const copy = ctx.arena.dupe(u8, rel) catch return oom(ctx);
    std.mem.replaceScalar(u8, copy, '\\', '/');
    return copy;
}

fn lessThan(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn oom(ctx: Context) Context.Reported {
    return ctx.fail("out of memory", .{});
}
