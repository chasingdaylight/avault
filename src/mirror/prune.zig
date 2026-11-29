//! `avault mirror prune`: deletes the vaults whose plaintext file is gone

const std = @import("std");
const Context = @import("../Context.zig");
const Trees = @import("Trees.zig");
const walk = @import("walk.zig");
const files = @import("../files.zig");
const prompt = @import("../prompt.zig");
const options = @import("../cli/options.zig");

pub fn run(ctx: Context, trees: Trees, o: options.Mirror) Context.Reported!void {
    var all: std.ArrayList([]const u8) = .empty;
    try walk.collect(ctx, &all, trees.ciphertext, "");

    var orphans: std.ArrayList([]const u8) = .empty;
    for (all.items) |rel| {
        const plain = try trees.file(ctx, .plaintext, rel);
        std.Io.Dir.cwd().access(ctx.io, plain, .{}) catch {
            orphans.append(ctx.arena, rel) catch return ctx.fail("out of memory", .{});
        };
    }
    if (orphans.items.len == 0) return ctx.info("Nothing to prune: every vault has a plaintext file", .{});
    // a fresh clone, before anything is decrypted, would lose every vault
    if (orphans.items.len == all.items.len)
        return ctx.fail("no vault has a plaintext file; decrypt first. Refusing to prune everything.", .{});

    ctx.info("Vaults with no plaintext file:", .{});
    for (orphans.items) |rel| ctx.info("  {s}", .{rel});
    if (o.dry) return;

    if (!o.yes) {
        const question = ctx.arena.print("Delete these {d} vaults? (y/n) ", .{orphans.items.len}) catch
            return ctx.fail("out of memory", .{});
        const answer = try prompt.readLine(ctx, question);
        defer ctx.gpa.free(answer);
        if (answer.len == 0 or (answer[0] != 'y' and answer[0] != 'Y')) return ctx.info("Nothing deleted", .{});
    }
    for (orphans.items) |rel| try delete(ctx, try trees.file(ctx, .ciphertext, rel));
}

/// Deletes `p`, saying so; a file already gone is not an error
pub fn delete(ctx: Context, p: []const u8) Context.Reported!void {
    std.Io.Dir.cwd().deleteFile(ctx.io, p) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return ctx.fail("delete {s}: {s}", .{ p, files.describe(err) }),
    };
    ctx.info("removed '{s}'", .{p});
}
