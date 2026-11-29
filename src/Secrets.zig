//! The passwords a run has: the vault identities (`--vault-id-list`, then
//! `--vault-id`) and the unlabeled password (`--password`,
//! `--vault-password-file`, a prompt, or else the first identity's).

const std = @import("std");
const Context = @import("Context.zig");
const files = @import("files.zig");
const paths = @import("paths.zig");
const prompt = @import("prompt.zig");
const options = @import("cli/options.zig");
const vault = @import("vault");

const path = std.Io.Dir.path;

pub const Identity = struct {
    label: []const u8,
    password: []const u8,
    /// The password file, or null for one asked for at the prompt
    source: ?[]const u8,
};

identities: []Identity,
/// The unlabeled password; empty when there is none
password: []const u8,

const Secrets = @This();

pub const Load = struct {
    /// Read when no --vault-id-list or --vault-id is given and it exists (mirror's ROOT/vault-ids.txt)
    default_list: ?[]const u8 = null,
    /// Ask for a password when nothing else gives one
    prompt: bool = true,
};

pub fn load(run_ctx: Context, global: options.Global, how: Load) Context.Reported!Secrets {
    const ctx = forever(run_ctx);
    var list = global.vault_id_list;
    if (list == null and global.vault_ids.len == 0) {
        if (how.default_list) |d| {
            if (try exists(ctx, d)) list = d;
        }
    }
    var ids: std.ArrayList(Identity) = .empty;
    if (list) |l| try loadList(ctx, &ids, l);
    for (global.vault_ids) |spec| {
        const id = try fromSpec(ctx, spec, null);
        try upsert(ctx, &ids, id);
    }

    if (global.password != null and global.password_file != null)
        return ctx.fail("--vault-password-file and --password are mutually exclusive", .{});
    var password: []const u8 = "";
    if (global.password) |p| {
        password = p;
    } else if (global.password_file) |f| {
        const data = try files.read(ctx, paths.resolve(ctx, f) catch return oom(ctx));
        password = std.mem.trimEnd(u8, data, "\r\n");
    } else if (ids.items.len == 0 and how.prompt) {
        password = try prompt.readPassword(ctx, "Vault password: ");
    }
    // with only vault IDs, the first one stands in where an unlabeled password is needed
    if (password.len == 0 and ids.items.len > 0) password = ids.items[0].password;

    ctx.debug("vault configuration ready: {d} identities", .{ids.items.len});
    return .{ .identities = ids.items, .password = password };
}

pub fn find(self: Secrets, label: []const u8) ?*Identity {
    for (self.identities) |*id| {
        if (std.mem.eql(u8, id.label, label)) return id;
    }
    return null;
}

pub const Choice = struct {
    label: []const u8,
    password: []const u8,
};

/// The identity to encrypt with: `wanted`, else the first identity, else the unlabeled password
pub fn forEncrypt(self: Secrets, ctx: Context, wanted: ?[]const u8) Context.Reported!Choice {
    if (wanted) |label| {
        const id = self.find(label) orelse
            return ctx.fail("no vault-id matching --encrypt-vault-id \"{s}\"", .{label});
        return .{ .label = id.label, .password = id.password };
    }
    if (self.identities.len > 0) return .{ .label = self.identities[0].label, .password = self.identities[0].password };
    return .{ .label = "", .password = self.password };
}

/// The password for `content`: its label's identity, or for an unlabeled vault the unlabeled password
pub fn forDecrypt(self: Secrets, ctx: Context, content: []const u8) Context.Reported![]const u8 {
    if (self.identities.len == 0) return self.password;
    const label = vault.readLabel(content) catch |err| return ctx.fail("{s}", .{vault.message(err)});
    if (self.find(label)) |id| return id.password;
    if (label.len == 0) return self.password;
    return ctx.fail("no vault-id matching content's vault ID \"{s}\"", .{label});
}

/// Reads the password files again, for identities whose file did not exist
/// before: a mirror decrypt may have just written them
pub fn reloadMissing(self: Secrets, run_ctx: Context) Context.Reported!void {
    const ctx = forever(run_ctx);
    for (self.identities) |*id| {
        if (id.password.len > 0) continue;
        const source = id.source orelse continue;
        if (try files.readIfExists(ctx, source)) |data| {
            id.password = std.mem.trimEnd(u8, data, "\r\n");
            ctx.debug("vault-id {s}: password file now present", .{id.label});
        }
    }
}

/// `label@source`; a relative source is relative to `base` when given.
/// A password file that does not exist gives an empty password, as in the Go avault.
fn fromSpec(ctx: Context, spec: []const u8, base: ?[]const u8) Context.Reported!Identity {
    const at = std.mem.findScalar(u8, spec, '@') orelse return badSpec(ctx, spec);
    const label = spec[0..at];
    var source = spec[at + 1 ..];
    if (label.len == 0 or source.len == 0) return badSpec(ctx, spec);

    if (std.mem.eql(u8, source, "prompt")) {
        const label_prompt = ctx.arena.print("Vault password ({s}): ", .{label}) catch return oom(ctx);
        return .{ .label = label, .password = try prompt.readPassword(ctx, label_prompt), .source = null };
    }
    source = paths.expandTilde(ctx, source) catch return oom(ctx);
    if (base) |dir| {
        if (!path.isAbsolute(source)) source = path.join(ctx.arena, &.{ dir, source }) catch return oom(ctx);
    }
    source = paths.native(ctx, source) catch return oom(ctx);
    const data = try files.readIfExists(ctx, source) orelse {
        ctx.debug("vault-id {s}: no password file {s}", .{ label, source });
        return .{ .label = label, .password = "", .source = source };
    };
    return .{ .label = label, .password = std.mem.trimEnd(u8, data, "\r\n"), .source = source };
}

fn loadList(ctx: Context, ids: *std.ArrayList(Identity), list_path: []const u8) Context.Reported!void {
    const resolved = paths.resolve(ctx, list_path) catch return oom(ctx);
    const content = files.read(ctx, resolved) catch
        return ctx.fail("reading vault-id-list \"{s}\" failed", .{resolved});
    const dir = path.dirname(resolved) orelse ".";
    var count: usize = 0;
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, &std.ascii.whitespace);
        if (line.len == 0 or line[0] == '#') continue;
        // lines not in label@source form are skipped, as in the Go avault
        const at = std.mem.findScalar(u8, line, '@') orelse continue;
        if (at == 0 or at == line.len - 1) continue;
        const id = try fromSpec(ctx, line, dir);
        ids.append(ctx.arena, id) catch return oom(ctx);
        count += 1;
    }
    if (count == 0) return ctx.fail("vault-id-list \"{s}\" contains no valid label@source entries", .{resolved});
}

/// A --vault-id replaces the list's identity of the same label, or is added after them
fn upsert(ctx: Context, ids: *std.ArrayList(Identity), id: Identity) Context.Reported!void {
    for (ids.items) |*existing| {
        if (std.mem.eql(u8, existing.label, id.label)) {
            existing.* = id;
            return;
        }
    }
    ids.append(ctx.arena, id) catch return oom(ctx);
}

/// What is read here lives as long as the run, so it is allocated from the arena
fn forever(ctx: Context) Context {
    var c = ctx;
    c.gpa = ctx.arena;
    return c;
}

fn exists(ctx: Context, p: []const u8) Context.Reported!bool {
    std.Io.Dir.cwd().access(ctx.io, p, .{}) catch return false;
    return true;
}

fn badSpec(ctx: Context, spec: []const u8) Context.Reported {
    return ctx.fail("--vault-id \"{s}\" must be in label@source format (source is a file path or 'prompt')", .{spec});
}

fn oom(ctx: Context) Context.Reported {
    return ctx.fail("out of memory", .{});
}

test {
    _ = @import("_test/secrets.zig");
}
