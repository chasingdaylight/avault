//! `avault mirror`: keeps CIPHERTEXT/ the encrypted mirror of PLAINTEXT/.
//! Replaces the secrets repository's encrypt.sh, decrypt.sh and rmcrypt.sh
//! loops, which ran avault once per file.

const std = @import("std");
const Context = @import("../Context.zig");
const Secrets = @import("../Secrets.zig");
const Trees = @import("Trees.zig");
const walk = @import("walk.zig");
const options = @import("../cli/options.zig");

pub const encrypt = @import("encrypt.zig");
pub const decrypt = @import("decrypt.zig");
pub const prune = @import("prune.zig");
pub const rm = @import("rm.zig");

pub fn run(ctx: Context, global: options.Global, o: options.Mirror) Context.Reported!void {
    const trees = try Trees.init(ctx, o);
    switch (o.action) {
        .encrypt, .decrypt => {
            const side: Trees.Side = if (o.action == .encrypt) .plaintext else .ciphertext;
            const rels = try sources(ctx, trees, side, o.paths);
            const secrets = try Secrets.load(ctx, global, .{ .default_list = trees.id_list });
            if (o.action == .encrypt) return encrypt.run(ctx, trees, secrets, o, rels);
            return decrypt.run(ctx, trees, secrets, o, rels);
        },
        .prune => return prune.run(ctx, trees, o),
        .rm => return rm.run(ctx, trees, o),
    }
}

/// The files, relative to the tree on `side`, that `given` names; all of them when it is empty
pub fn sources(ctx: Context, trees: Trees, side: Trees.Side, given: []const []const u8) Context.Reported![]const []const u8 {
    var rels: std.ArrayList([]const u8) = .empty;
    if (given.len == 0) {
        try walk.collect(ctx, &rels, trees.dir(side), "");
        return rels.items;
    }
    for (given) |p| {
        const where = try trees.locate(ctx, p) orelse
            return ctx.fail("{s} is not under {s}", .{ p, trees.dir(side) });
        if (where.side != side) return ctx.fail("{s} is not under {s}", .{ p, trees.dir(side) });
        try walk.collect(ctx, &rels, trees.dir(side), where.rel);
    }
    return rels.items;
}

/// Counts, for the line that ends a run
pub const Tally = struct {
    changed: usize = 0,
    unchanged: usize = 0,
    failed: usize = 0,

    pub fn report(self: Tally, ctx: Context, verb: []const u8, dry: bool) Context.Reported!void {
        ctx.info("\n{d} {s}{s}, {d} unchanged, {d} failed", .{ self.changed, if (dry) "to be " else "", verb, self.unchanged, self.failed });
        if (self.failed > 0) return error.Reported;
    }
};

test {
    _ = @import("_test/mirror.zig");
}
