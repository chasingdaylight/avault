//! `avault mirror decrypt`: each vault into its plaintext file

const std = @import("std");
const Context = @import("../Context.zig");
const Secrets = @import("../Secrets.zig");
const Trees = @import("Trees.zig");
const files = @import("../files.zig");
const options = @import("../cli/options.zig");
const decrypt_file = @import("../commands/decrypt.zig");
const vault = @import("vault");

const Tally = @import("__root__.zig").Tally;

pub fn run(ctx: Context, trees: Trees, secrets: Secrets, o: options.Mirror, rels: []const []const u8) Context.Reported!void {
    var tally: Tally = .{};
    for (rels) |rel| {
        one(ctx, trees, secrets, o, rel, &tally) catch {
            tally.failed += 1;
        };
    }
    return tally.report(ctx, "decrypted", o.dry);
}

fn one(ctx: Context, trees: Trees, secrets: Secrets, o: options.Mirror, rel: []const u8, tally: *Tally) Context.Reported!void {
    const source = try trees.file(ctx, .ciphertext, rel);
    const target = try trees.file(ctx, .plaintext, rel);
    const content = try files.read(ctx, source);
    defer ctx.gpa.free(content);
    ctx.info("{s} :: {s}", .{ rel, vault.readLabel(content) catch "" });

    // a password file decrypted earlier in this run (plaintext/passwd/...) may be one this file needs
    try secrets.reloadMissing(ctx);
    const plaintext = try decrypt_file.open(ctx, secrets, content);
    defer ctx.gpa.free(plaintext);

    if (try files.readIfExists(ctx, target)) |existing| {
        defer ctx.gpa.free(existing);
        if (std.mem.eql(u8, existing, plaintext)) {
            tally.unchanged += 1;
            ctx.debug("  up to date", .{});
            return;
        }
    }
    tally.changed += 1;
    if (o.dry) return ctx.info("  would decrypt", .{});
    try files.makeParent(ctx, target);
    try files.write(ctx, target, plaintext, .private);
    ctx.info("  decrypted", .{});
}
