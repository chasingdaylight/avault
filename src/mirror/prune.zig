//! `avault mirror prune`: deletes the vaults whose plaintext file is gone, or
//! with --pull the plaintext files whose vault is gone

const std = @import("std");
const Context = @import("../Context.zig");
const Trees = @import("Trees.zig");
const walk = @import("walk.zig");
const files = @import("../files.zig");
const prompt = @import("../prompt.zig");
const options = @import("../cli/options.zig");

pub fn run(ctx: Context, trees: Trees, o: options.Mirror) Context.Reported!void {
    // pulling deletes plaintext whose vault is gone; otherwise the reverse
    const from: Trees.Side = if (o.pull) .plaintext else .ciphertext;
    const other: Trees.Side = if (o.pull) .ciphertext else .plaintext;
    const noun = if (o.pull) "plaintext file" else "vault";

    var all: std.ArrayList([]const u8) = .empty;
    try walk.collect(ctx, &all, trees.dir(from), "");

    var orphans: std.ArrayList([]const u8) = .empty;
    for (all.items) |rel| {
        const counterpart = try trees.file(ctx, other, rel);
        std.Io.Dir.cwd().access(ctx.io, counterpart, .{}) catch {
            orphans.append(ctx.arena, rel) catch return ctx.fail("out of memory", .{});
        };
    }
    if (orphans.items.len == 0) return ctx.info("Nothing to prune: every {s} has a counterpart", .{noun});
    // an empty other tree (a fresh clone, or nothing pulled yet) would lose everything
    if (orphans.items.len == all.items.len) {
        if (o.pull) return ctx.fail("no plaintext file has a vault. Refusing to prune everything.", .{});
        return ctx.fail("no vault has a plaintext file; decrypt first. Refusing to prune everything.", .{});
    }

    ctx.info("{s} with no {s}:", .{ if (o.pull) "Plaintext files" else "Vaults", if (o.pull) "vault" else "plaintext file" });
    for (orphans.items) |rel| ctx.info("  {s}", .{rel});
    if (o.dry) return;

    if (!o.yes) {
        const question = ctx.arena.print("Delete these {d} {s}s? (y/n) ", .{ orphans.items.len, noun }) catch
            return ctx.fail("out of memory", .{});
        const answer = try prompt.readLine(ctx, question);
        defer ctx.gpa.free(answer);
        if (answer.len == 0 or (answer[0] != 'y' and answer[0] != 'Y')) return ctx.info("Nothing deleted", .{});
    }
    for (orphans.items) |rel| try delete(ctx, try trees.file(ctx, from, rel));
}

/// Deletes `p`, saying so; a file already gone is not an error
pub fn delete(ctx: Context, p: []const u8) Context.Reported!void {
    std.Io.Dir.cwd().deleteFile(ctx.io, p) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return ctx.fail("delete {s}: {s}", .{ p, files.describe(err) }),
    };
    ctx.info("removed '{s}'", .{p});
}
