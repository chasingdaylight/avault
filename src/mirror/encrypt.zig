//! `avault mirror encrypt`: each plaintext file into its vault. An existing
//! vault keeps its vault ID; a new one gets --default-vault-id.

const std = @import("std");
const Context = @import("../Context.zig");
const Secrets = @import("../Secrets.zig");
const Trees = @import("Trees.zig");
const files = @import("../files.zig");
const options = @import("../cli/options.zig");
const encrypt_file = @import("../commands/encrypt.zig");
const vault = @import("vault");

const Tally = @import("__root__.zig").Tally;

pub fn run(ctx: Context, trees: Trees, secrets: Secrets, o: options.Mirror, rels: []const []const u8) Context.Reported!void {
    var tally: Tally = .{};
    for (rels) |rel| {
        one(ctx, trees, secrets, o, rel, &tally) catch {
            tally.failed += 1;
        };
    }
    return tally.report(ctx, "encrypted", o.dry);
}

fn one(ctx: Context, trees: Trees, secrets: Secrets, o: options.Mirror, rel: []const u8, tally: *Tally) Context.Reported!void {
    const source = try trees.file(ctx, .plaintext, rel);
    const target = try trees.file(ctx, .ciphertext, rel);
    const label = try existingLabel(ctx, target) orelse o.default_vault_id;
    ctx.info("{s} :: {s}", .{ rel, label });

    const plaintext = try files.read(ctx, source);
    defer ctx.gpa.free(plaintext);
    const choice = try secrets.forEncrypt(ctx, label);
    if (o.dry) {
        // the up-to-date check alone, writing nothing
        const outcome = try encrypt_file.write(ctx, secrets, choice, plaintext, target, .{ .dry = true, .force = o.force });
        count(ctx, tally, outcome, "would encrypt");
        return;
    }
    try files.makeParent(ctx, target);
    const outcome = try encrypt_file.write(ctx, secrets, choice, plaintext, target, .{ .force = o.force });
    count(ctx, tally, outcome, "encrypted");
}

fn count(ctx: Context, tally: *Tally, outcome: encrypt_file.Outcome, verb: []const u8) void {
    switch (outcome) {
        .written => {
            tally.changed += 1;
            ctx.info("  {s}", .{verb});
        },
        .unchanged => {
            tally.unchanged += 1;
            ctx.debug("  up to date", .{});
        },
    }
}

/// The vault ID of the vault at `target`; null when there is none, or it has no label
fn existingLabel(ctx: Context, target: []const u8) Context.Reported!?[]const u8 {
    const existing = try files.readIfExists(ctx, target) orelse return null;
    defer ctx.gpa.free(existing);
    const label = vault.readLabel(existing) catch return null;
    if (label.len == 0) return null;
    return ctx.arena.dupe(u8, label) catch ctx.fail("out of memory", .{});
}
