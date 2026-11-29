//! `avault random_text_encrypt`: random alphanumeric text, encrypted, on stdout

const std = @import("std");
const Context = @import("../Context.zig");
const Secrets = @import("../Secrets.zig");
const options = @import("../cli/options.zig");
const vault = @import("vault");

const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub fn run(ctx: Context, secrets: Secrets, o: options.RandomText) Context.Reported!void {
    const text = ctx.arena.alloc(u8, o.length) catch return ctx.fail("out of memory", .{});
    randomText(ctx.io, text) catch |err| return ctx.fail("reading random bytes: {t}", .{err});
    ctx.debug("generated random string value={s}", .{text});

    // unlabeled (format 1.1), as the Go avault wrote it
    const cipher = vault.encrypt(ctx.gpa, ctx.io, text, secrets.password, .{}) catch |err|
        return ctx.fail("{s}", .{vault.message(err)});
    defer ctx.gpa.free(cipher);
    const line = ctx.arena.print("{s}\n", .{cipher}) catch return ctx.fail("out of memory", .{});
    ctx.stdout(line) catch |err| return ctx.fail("writing the output: {t}", .{err});
}

/// Fills `out` from the charset, without the bias of taking each byte modulo 62
fn randomText(io: std.Io, out: []u8) std.Io.RandomSecureError!void {
    // the largest multiple of 62 below 256; bytes from it up are drawn again
    const limit = 256 - 256 % charset.len;
    var pool: [64]u8 = undefined;
    var used: usize = pool.len;
    for (out) |*c| {
        while (true) {
            if (used == pool.len) {
                try io.randomSecure(&pool);
                used = 0;
            }
            const byte = pool[used];
            used += 1;
            if (byte < limit) {
                c.* = charset[byte % charset.len];
                break;
            }
        }
    }
}
