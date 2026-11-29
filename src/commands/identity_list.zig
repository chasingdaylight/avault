//! `avault identity-list`: the identities as Ansible's ANSIBLE_VAULT_IDENTITY_LIST
//! takes them. Replaces the secrets repository's bin/gen-ansible-env.py.

const std = @import("std");
const sysinfo = @import("builtin");
const Context = @import("../Context.zig");
const Secrets = @import("../Secrets.zig");
const paths = @import("../paths.zig");
const options = @import("../cli/options.zig");

pub fn run(ctx: Context, secrets: Secrets, o: options.IdentityList) Context.Reported!void {
    var out: std.Io.Writer.Allocating = .init(ctx.arena);
    for (secrets.identities, 0..) |id, i| {
        if (i > 0) out.writer.writeAll(o.separator) catch return oom(ctx);
        const where = if (id.source) |s| try forAnsible(ctx, s) else "prompt";
        out.writer.print("{s}@{s}", .{ id.label, where }) catch return oom(ctx);
    }
    out.writer.writeByte('\n') catch return oom(ctx);
    ctx.stdout(out.written()) catch |err| return ctx.fail("writing the output: {t}", .{err});
}

/// The absolute path, with forward slashes; on Windows the MSYS2 form when cygpath is found
fn forAnsible(ctx: Context, source: []const u8) Context.Reported![]const u8 {
    const abs = paths.absolute(ctx, source) catch |err| return ctx.fail("{s}: {t}", .{ source, err });
    if (sysinfo.target.os.tag != .windows) return abs;
    if (paths.cygpath(ctx, "-u", abs) catch return oom(ctx)) |msys| return msys;
    const copy = ctx.arena.dupe(u8, abs) catch return oom(ctx);
    std.mem.replaceScalar(u8, copy, '\\', '/');
    return copy;
}

fn oom(ctx: Context) Context.Reported {
    return ctx.fail("out of memory", .{});
}
