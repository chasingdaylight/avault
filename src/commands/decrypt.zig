//! `avault decrypt`

const std = @import("std");
const Context = @import("../Context.zig");
const Secrets = @import("../Secrets.zig");
const files = @import("../files.zig");
const options = @import("../cli/options.zig");
const vault = @import("vault");

pub fn run(ctx: Context, secrets: Secrets, o: options.Decrypt) Context.Reported!void {
    const content = try files.read(ctx, o.file);
    defer ctx.gpa.free(content);
    const plaintext = try open(ctx, secrets, content);
    defer ctx.gpa.free(plaintext);
    try files.write(ctx, o.output orelse o.file, plaintext, .private);
    ctx.info("Decryption successful", .{});
}

/// The plaintext of `content`, decrypted with the password its vault ID calls for; the caller owns it
pub fn open(ctx: Context, secrets: Secrets, content: []const u8) Context.Reported![]u8 {
    const password = try secrets.forDecrypt(ctx, content);
    if (password.len == 0) return ctx.fail("no password provided for decryption", .{});
    return vault.decrypt(ctx.gpa, content, password) catch |err| ctx.fail("{s}", .{vault.message(err)});
}
