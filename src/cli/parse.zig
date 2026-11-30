//! Parses the command line as Go's pflag did: `--name value`, `--name=value`,
//! `-x value`, `-xvalue`, bundled short flags (`-vp secret`), `--` ending the
//! flags, and flags and arguments in any order. Global flags may come before
//! or after the command; a command's own flags only after it.

const std = @import("std");
const options = @import("options.zig");

const Allocator = std.mem.Allocator;

pub const Result = union(enum) {
    ok: options.Parsed,
    /// What was wrong, for the error message
    misuse: []const u8,
};

const CommandName = enum { encrypt, decrypt, random_text_encrypt, mirror, @"identity-list", help };

const Flag = enum {
    help,
    version,
    verbose,
    password,
    vault_password_file,
    vault_id,
    vault_id_list,
    output,
    encrypt_vault_id,
    salt,
    force,
    length,
    root,
    plaintext,
    ciphertext,
    default_vault_id,
    dry,
    yes,
    both,
    pull,
    separator,
};

const Spec = struct {
    flag: Flag,
    long: []const u8,
    short: ?u8 = null,
    takes_value: bool,
    /// The commands that accept it; empty means every command, and none
    commands: []const CommandName = &.{},
};

const specs = [_]Spec{
    .{ .flag = .help, .long = "help", .short = 'h', .takes_value = false },
    .{ .flag = .version, .long = "version", .takes_value = false },
    .{ .flag = .verbose, .long = "verbose", .short = 'v', .takes_value = false },
    .{ .flag = .password, .long = "password", .short = 'p', .takes_value = true },
    .{ .flag = .vault_password_file, .long = "vault-password-file", .takes_value = true },
    .{ .flag = .vault_id, .long = "vault-id", .takes_value = true },
    .{ .flag = .vault_id_list, .long = "vault-id-list", .takes_value = true },
    .{ .flag = .output, .long = "output", .short = 'o', .takes_value = true, .commands = &.{ .encrypt, .decrypt } },
    .{ .flag = .encrypt_vault_id, .long = "encrypt-vault-id", .takes_value = true, .commands = &.{.encrypt} },
    .{ .flag = .salt, .long = "salt", .takes_value = true, .commands = &.{.encrypt} },
    .{ .flag = .force, .long = "force", .takes_value = false, .commands = &.{ .encrypt, .mirror } },
    .{ .flag = .length, .long = "length", .short = 'l', .takes_value = true, .commands = &.{.random_text_encrypt} },
    .{ .flag = .root, .long = "root", .takes_value = true, .commands = &.{.mirror} },
    .{ .flag = .plaintext, .long = "plaintext", .takes_value = true, .commands = &.{.mirror} },
    .{ .flag = .ciphertext, .long = "ciphertext", .takes_value = true, .commands = &.{.mirror} },
    .{ .flag = .default_vault_id, .long = "default-vault-id", .takes_value = true, .commands = &.{.mirror} },
    .{ .flag = .dry, .long = "dry", .takes_value = false, .commands = &.{.mirror} },
    .{ .flag = .yes, .long = "yes", .short = 'y', .takes_value = false, .commands = &.{.mirror} },
    .{ .flag = .both, .long = "both", .takes_value = false, .commands = &.{.mirror} },
    .{ .flag = .pull, .long = "pull", .takes_value = false, .commands = &.{.mirror} },
    .{ .flag = .separator, .long = "separator", .takes_value = true, .commands = &.{.@"identity-list"} },
};

const State = struct {
    global: options.Global = .{},
    vault_ids: std.ArrayList([]const u8) = .empty,
    command: ?CommandName = null,
    /// The first argument before any command that names none
    unknown: ?[]const u8 = null,
    positional: std.ArrayList([]const u8) = .empty,
    help: bool = false,
    version: bool = false,
    output: ?[]const u8 = null,
    encrypt_vault_id: ?[]const u8 = null,
    salt: ?[]const u8 = null,
    force: bool = false,
    length: usize = 32,
    mirror: options.Mirror = .{ .action = .encrypt },
    separator: []const u8 = ",",
};

/// Parses `args` (without the program name); the results live in `arena`
pub fn parse(arena: Allocator, args: []const []const u8) Allocator.Error!Result {
    var state: State = .{};
    var i: usize = 0;
    var flags_done = false;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (flags_done or arg.len < 2 or arg[0] != '-') {
            try positional(arena, &state, arg);
            continue;
        }
        if (std.mem.eql(u8, arg, "--")) {
            flags_done = true;
            continue;
        }
        if (arg[1] == '-') {
            const body = arg[2..];
            const eq = std.mem.findScalar(u8, body, '=');
            const name = if (eq) |e| body[0..e] else body;
            const spec = findLong(name) orelse return misuse(arena, "unknown flag: --{s}", .{name});
            if (!allowed(spec, state.command)) return misuse(arena, "unknown flag: --{s}", .{name});
            var value: ?[]const u8 = if (eq) |e| body[e + 1 ..] else null;
            if (spec.takes_value and value == null) {
                i += 1;
                if (i >= args.len) return misuse(arena, "flag needs an argument: --{s}", .{name});
                value = args[i];
            }
            if (try apply(arena, &state, spec, value)) |problem| return .{ .misuse = problem };
            continue;
        }
        // a bundle of short flags; one that takes a value takes the rest of the bundle, or the next argument
        var j: usize = 1;
        while (j < arg.len) : (j += 1) {
            const spec = findShort(arg[j]) orelse return misuse(arena, "unknown shorthand flag: '{c}' in {s}", .{ arg[j], arg });
            if (!allowed(spec, state.command)) return misuse(arena, "unknown shorthand flag: '{c}' in {s}", .{ arg[j], arg });
            var value: ?[]const u8 = null;
            if (spec.takes_value) {
                if (j + 1 < arg.len) {
                    const rest = arg[j + 1 ..];
                    value = if (rest[0] == '=') rest[1..] else rest;
                } else {
                    i += 1;
                    if (i >= args.len) return misuse(arena, "flag needs an argument: '{c}' in -{c}", .{ arg[j], arg[j] });
                    value = args[i];
                }
                j = arg.len;
            }
            if (try apply(arena, &state, spec, value)) |problem| return .{ .misuse = problem };
        }
    }
    return finish(arena, &state);
}

fn positional(arena: Allocator, state: *State, arg: []const u8) Allocator.Error!void {
    if (state.command == null) {
        if (std.meta.stringToEnum(CommandName, arg)) |name| {
            state.command = name;
            return;
        }
        if (state.unknown == null) state.unknown = arg;
        return;
    }
    try state.positional.append(arena, arg);
}

fn findLong(name: []const u8) ?Spec {
    for (specs) |spec| if (std.mem.eql(u8, spec.long, name)) return spec;
    return null;
}

fn findShort(c: u8) ?Spec {
    for (specs) |spec| if (spec.short == c) return spec;
    return null;
}

fn allowed(spec: Spec, command: ?CommandName) bool {
    if (spec.commands.len == 0) return true;
    const name = command orelse return false;
    for (spec.commands) |c| if (c == name) return true;
    return false;
}

/// Records a flag; returns the problem when its value is not valid
fn apply(arena: Allocator, state: *State, spec: Spec, value: ?[]const u8) Allocator.Error!?[]const u8 {
    if (!spec.takes_value) {
        const on = if (value) |v| parseBool(v) orelse
            return try arena.print("invalid argument \"{s}\" for --{s}: not a boolean", .{ v, spec.long }) else true;
        switch (spec.flag) {
            .help => state.help = on,
            .version => state.version = on,
            .verbose => state.global.verbose = on,
            .force => {
                state.force = on;
                state.mirror.force = on;
            },
            .dry => state.mirror.dry = on,
            .yes => state.mirror.yes = on,
            .both => state.mirror.both = on,
            .pull => state.mirror.pull = on,
            else => unreachable,
        }
        return null;
    }
    const v = value.?;
    switch (spec.flag) {
        .password => state.global.password = v,
        .vault_password_file => state.global.password_file = v,
        .vault_id => try state.vault_ids.append(arena, v),
        .vault_id_list => state.global.vault_id_list = v,
        .output => state.output = v,
        .encrypt_vault_id => state.encrypt_vault_id = v,
        .salt => state.salt = v,
        .length => state.length = std.fmt.parseUnsigned(usize, v, 10) catch
            return try arena.print("invalid argument \"{s}\" for --length: not a whole number", .{v}),
        .root => state.mirror.root = v,
        .plaintext => state.mirror.plaintext = v,
        .ciphertext => state.mirror.ciphertext = v,
        .default_vault_id => state.mirror.default_vault_id = v,
        .separator => state.separator = v,
        else => unreachable,
    }
    return null;
}

/// pflag's boolean spellings
fn parseBool(v: []const u8) ?bool {
    const yes = [_][]const u8{ "1", "t", "T", "true", "TRUE", "True" };
    const no = [_][]const u8{ "0", "f", "F", "false", "FALSE", "False" };
    for (yes) |s| if (std.mem.eql(u8, v, s)) return true;
    for (no) |s| if (std.mem.eql(u8, v, s)) return false;
    return null;
}

fn finish(arena: Allocator, state: *State) Allocator.Error!Result {
    state.global.vault_ids = state.vault_ids.items;
    const args = state.positional.items;
    if (state.unknown) |arg| return misuse(arena, "unknown command \"{s}\" for \"avault\"", .{arg});
    const name = state.command orelse {
        if (state.version) return ok(state, .version);
        return ok(state, .{ .help = null });
    };
    if (name == .help) return ok(state, .{ .help = if (args.len > 0) args[0] else null });
    if (state.help) return ok(state, .{ .help = @tagName(name) });
    if (state.version) return ok(state, .version);

    switch (name) {
        .encrypt, .decrypt => {
            if (args.len != 1) return misuse(arena, "{s} takes exactly 1 file, got {d}", .{ @tagName(name), args.len });
            if (name == .decrypt) return ok(state, .{ .decrypt = .{ .file = args[0], .output = state.output } });
            return ok(state, .{ .encrypt = .{
                .file = args[0],
                .output = state.output,
                .encrypt_vault_id = state.encrypt_vault_id,
                .salt = state.salt,
                .force = state.force,
            } });
        },
        .random_text_encrypt => {
            if (args.len != 0) return misuse(arena, "random_text_encrypt takes no arguments, got {d}", .{args.len});
            return ok(state, .{ .random_text_encrypt = .{ .length = state.length } });
        },
        .mirror => {
            if (args.len == 0) return misuse(arena, "mirror needs an action: encrypt, decrypt, prune or rm", .{});
            const action = std.meta.stringToEnum(options.Mirror.Action, args[0]) orelse
                return misuse(arena, "unknown mirror action \"{s}\": encrypt, decrypt, prune or rm", .{args[0]});
            var m = state.mirror;
            m.action = action;
            m.paths = args[1..];
            if (action == .prune and m.paths.len > 0) return misuse(arena, "mirror prune takes no paths", .{});
            if (m.pull and action != .prune) return misuse(arena, "--pull is for mirror prune only", .{});
            if (action == .rm and m.paths.len == 0) return misuse(arena, "mirror rm needs at least one path", .{});
            return ok(state, .{ .mirror = m });
        },
        .@"identity-list" => {
            if (args.len != 0) return misuse(arena, "identity-list takes no arguments, got {d}", .{args.len});
            return ok(state, .{ .identity_list = .{ .separator = state.separator } });
        },
        .help => unreachable,
    }
}

fn ok(state: *const State, command: options.Command) Result {
    return .{ .ok = .{ .global = state.global, .command = command } };
}

fn misuse(arena: Allocator, comptime fmt: []const u8, args: anytype) Allocator.Error!Result {
    return .{ .misuse = try arena.print(fmt, args) };
}

test {
    _ = @import("_test/parse.zig");
}
