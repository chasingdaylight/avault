//! The command line forms the Go avault (cobra and pflag) accepted, and the scripts use

const std = @import("std");
const parse = @import("../parse.zig").parse;

const testing = std.testing;

fn run(arena: std.mem.Allocator, args: []const []const u8) !@import("../options.zig").Parsed {
    return switch (try parse(arena, args)) {
        .ok => |p| p,
        .misuse => |m| {
            std.debug.print("misuse: {s}\n", .{m});
            return error.TestUnexpectedResult;
        },
    };
}

fn expectMisuse(arena: std.mem.Allocator, args: []const []const u8) !void {
    try testing.expect((try parse(arena, args)) == .misuse);
}

test "the secrets scripts' encrypt and decrypt" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const arena = a.allocator();

    const e = try run(arena, &.{ "encrypt", "--vault-id-list", "ids.txt", "--encrypt-vault-id", "master", "--output", "out", "in" });
    try testing.expectEqualStrings("ids.txt", e.global.vault_id_list.?);
    try testing.expectEqualStrings("master", e.command.encrypt.encrypt_vault_id.?);
    try testing.expectEqualStrings("out", e.command.encrypt.output.?);
    try testing.expectEqualStrings("in", e.command.encrypt.file);

    const d = try run(arena, &.{ "decrypt", "--vault-id-list", "ids.txt", "--output", "out", "in" });
    try testing.expectEqualStrings("in", d.command.decrypt.file);
    try testing.expectEqualStrings("out", d.command.decrypt.output.?);
}

test "flag forms" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const arena = a.allocator();

    const p = try run(arena, &.{ "--vault-id=a@x", "-vpsecret", "decrypt", "--vault-id", "b@y", "-o=out", "f" });
    try testing.expect(p.global.verbose);
    try testing.expectEqualStrings("secret", p.global.password.?);
    try testing.expectEqual(2, p.global.vault_ids.len);
    try testing.expectEqualStrings("b@y", p.global.vault_ids[1]);
    try testing.expectEqualStrings("out", p.command.decrypt.output.?);

    const r = try run(arena, &.{ "random_text_encrypt", "-p", "pw", "-l", "40" });
    try testing.expectEqual(40, r.command.random_text_encrypt.length);
    try testing.expectEqual(7, (try run(arena, &.{ "random_text_encrypt", "-l7" })).command.random_text_encrypt.length);

    try testing.expect(!(try run(arena, &.{ "encrypt", "--force=false", "f" })).command.encrypt.force);
    // after --, a file named like a flag
    try testing.expectEqualStrings("-f", (try run(arena, &.{ "decrypt", "--", "-f" })).command.decrypt.file);
}

test "help and version" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const arena = a.allocator();

    try testing.expect((try run(arena, &.{})).command.help == null);
    try testing.expectEqualStrings("encrypt", (try run(arena, &.{ "encrypt", "-h" })).command.help.?);
    try testing.expectEqualStrings("mirror", (try run(arena, &.{ "help", "mirror" })).command.help.?);
    try testing.expect((try run(arena, &.{"--version"})).command == .version);
}

test "mirror" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const arena = a.allocator();

    const m = try run(arena, &.{ "mirror", "encrypt", "--root", "secrets", "--default-vault-id", "become", "secrets/plaintext/x" });
    try testing.expectEqual(.encrypt, m.command.mirror.action);
    try testing.expectEqualStrings("secrets", m.command.mirror.root);
    try testing.expectEqualStrings("become", m.command.mirror.default_vault_id);
    try testing.expectEqual(1, m.command.mirror.paths.len);
    try testing.expect((try run(arena, &.{ "mirror", "prune", "--dry", "-y" })).command.mirror.yes);
    try testing.expect((try run(arena, &.{ "mirror", "prune", "--pull" })).command.mirror.pull);
    try expectMisuse(arena, &.{ "mirror", "encrypt", "--pull" });
}

test "misuse" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const arena = a.allocator();

    try expectMisuse(arena, &.{ "encrypt", "a", "b" });
    try expectMisuse(arena, &.{"decrypt"});
    try expectMisuse(arena, &.{ "nonsense", "decrypt" });
    try expectMisuse(arena, &.{ "decrypt", "--nope", "f" });
    try expectMisuse(arena, &.{ "--output", "x", "decrypt", "f" });
    try expectMisuse(arena, &.{ "decrypt", "--salt", "x", "f" });
    try expectMisuse(arena, &.{ "random_text_encrypt", "-l", "many" });
    try expectMisuse(arena, &.{ "decrypt", "f", "--output" });
    try expectMisuse(arena, &.{ "mirror", "sideways" });
    try expectMisuse(arena, &.{ "mirror", "rm" });
}
