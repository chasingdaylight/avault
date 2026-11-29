//! `avault encrypt`

const std = @import("std");
const Context = @import("../Context.zig");
const Secrets = @import("../Secrets.zig");
const files = @import("../files.zig");
const options = @import("../cli/options.zig");
const vault = @import("vault");

pub fn run(ctx: Context, secrets: Secrets, o: options.Encrypt) Context.Reported!void {
    const data = try files.read(ctx, o.file);
    defer ctx.gpa.free(data);
    const choice = try secrets.forEncrypt(ctx, o.encrypt_vault_id);
    const out = o.output orelse o.file;
    switch (try write(ctx, secrets, choice, data, out, .{ .salt = o.salt, .force = o.force })) {
        .written => ctx.info("Encryption successful", .{}),
        .unchanged => ctx.info("output already encrypted with matching content, skipping", .{}),
    }
}

pub const Outcome = enum { written, unchanged };

pub const WriteOptions = struct {
    salt: ?[]const u8 = null,
    /// Write even when `out` already holds this content under this vault ID
    force: bool = false,
    /// Only work out whether it would be written
    dry: bool = false,
};

/// Encrypts `plaintext` into `out`, unless `out` is already a vault of it with the same vault ID
pub fn write(
    ctx: Context,
    secrets: Secrets,
    choice: Secrets.Choice,
    plaintext: []const u8,
    out: []const u8,
    how: WriteOptions,
) Context.Reported!Outcome {
    if (!how.force and try upToDate(ctx, secrets, choice, plaintext, out)) return .unchanged;
    if (how.dry) return .written;
    const cipher = vault.encrypt(ctx.gpa, ctx.io, plaintext, choice.password, .{
        .label = choice.label,
        .salt = if (how.salt) |s| (if (s.len > 0) s else null) else null,
    }) catch |err| return ctx.fail("{s}", .{vault.message(err)});
    defer ctx.gpa.free(cipher);
    try files.write(ctx, out, cipher, .default);
    return .written;
}

/// Whether `out` is a vault, with `choice`'s vault ID, of exactly `plaintext`
fn upToDate(ctx: Context, secrets: Secrets, choice: Secrets.Choice, plaintext: []const u8, out: []const u8) Context.Reported!bool {
    const existing = try files.readIfExists(ctx, out) orelse return false;
    defer ctx.gpa.free(existing);
    const label = vault.readLabel(existing) catch return false;
    if (!std.mem.eql(u8, label, choice.label)) return false;
    // a vault this run cannot open is rewritten; that is not an error here
    const password = if (secrets.find(label)) |id| id.password else choice.password;
    const old = vault.decrypt(ctx.gpa, existing, password) catch return false;
    defer ctx.gpa.free(old);
    return std.mem.eql(u8, old, plaintext);
}
