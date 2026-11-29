//! `avault mirror rm`: for each path, deletes its counterpart in the other
//! tree, or with --both the path's files too

const std = @import("std");
const Context = @import("../Context.zig");
const Trees = @import("Trees.zig");
const walk = @import("walk.zig");
const options = @import("../cli/options.zig");
const delete = @import("prune.zig").delete;

pub fn run(ctx: Context, trees: Trees, o: options.Mirror) Context.Reported!void {
    for (o.paths) |p| {
        const where = try trees.locate(ctx, p) orelse
            return ctx.fail("{s} is in neither {s} nor {s}", .{ p, trees.plaintext, trees.ciphertext });
        const other: Trees.Side = if (where.side == .plaintext) .ciphertext else .plaintext;
        var rels: std.ArrayList([]const u8) = .empty;
        try walk.collect(ctx, &rels, trees.dir(where.side), where.rel);
        for (rels.items) |rel| {
            try remove(ctx, o, try trees.file(ctx, other, rel));
            if (o.both) try remove(ctx, o, try trees.file(ctx, where.side, rel));
        }
    }
}

fn remove(ctx: Context, o: options.Mirror, p: []const u8) Context.Reported!void {
    if (!o.dry) return delete(ctx, p);
    std.Io.Dir.cwd().access(ctx.io, p, .{}) catch return;
    ctx.info("would remove '{s}'", .{p});
}
