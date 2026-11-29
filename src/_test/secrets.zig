//! Ported from the Go avault's cmd/cmd_root_test.go, with the cases it did not cover

const std = @import("std");
const Secrets = @import("../Secrets.zig");
const Fixture = @import("Fixture.zig");
const decrypt = @import("../commands/decrypt.zig");
const vault = @import("vault");

const testing = std.testing;

test "--vault-id replaces the list's identity of its label and adds new ones" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.write("master.key", "master-from-list\n");
    try f.write("become.key", "become-from-list\n");
    try f.write("override-master.key", "master-from-arg\n");
    try f.write("ci.key", "ci-from-arg\r\n");
    try f.write("vault-ids.txt", "master@master.key\nbecome@become.key\n");

    const ids = [_][]const u8{
        try std.mem.concat(f.arena.allocator(), u8, &.{ "master@", try f.path("override-master.key") }),
        try std.mem.concat(f.arena.allocator(), u8, &.{ "ci@", try f.path("ci.key") }),
    };
    const s = try Secrets.load(f.ctx(), .{ .vault_id_list = try f.path("vault-ids.txt"), .vault_ids = &ids }, .{});
    try testing.expectEqual(3, s.identities.len);
    try testing.expectEqualStrings("master", s.identities[0].label);
    try testing.expectEqualStrings("master-from-arg", s.identities[0].password);
    try testing.expectEqualStrings("become", s.identities[1].label);
    try testing.expectEqualStrings("become-from-list", s.identities[1].password);
    try testing.expectEqualStrings("ci", s.identities[2].label);
    try testing.expectEqualStrings("ci-from-arg", s.identities[2].password);
    // with only vault IDs, the first stands in for the unlabeled password
    try testing.expectEqualStrings("master-from-arg", s.password);
}

test "a list's relative sources are relative to the list, comments and bad lines skipped" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.write("keys/master.key", "master-secret\n");
    try f.write("keys/become.key", "become-secret\n");
    try f.write("config/vault-ids.txt", "# ids\n\nmaster@../keys/master.key\nnot a spec\n@nolabel\nbecome@../keys/become.key\n");

    const s = try Secrets.load(f.ctx(), .{ .vault_id_list = try f.path("config/vault-ids.txt") }, .{});
    try testing.expectEqual(2, s.identities.len);
    try testing.expectEqualStrings("master-secret", s.identities[0].password);
    try testing.expectEqualStrings("become-secret", s.identities[1].password);
}

test "a source file is a password, never a list" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.write("password.txt", "not-a-list@all\n");
    const ids = [_][]const u8{try std.mem.concat(f.arena.allocator(), u8, &.{ "master@", try f.path("password.txt") })};
    const s = try Secrets.load(f.ctx(), .{ .vault_ids = &ids }, .{});
    try testing.expectEqual(1, s.identities.len);
    try testing.expectEqualStrings("not-a-list@all", s.identities[0].password);
}

test "a missing password file gives an empty password, filled in by reloadMissing" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.write("vault-ids.txt", "master@later.key\n");
    const s = try Secrets.load(f.ctx(), .{ .vault_id_list = try f.path("vault-ids.txt") }, .{});
    try testing.expectEqualStrings("", s.identities[0].password);
    try f.write("later.key", "now\n");
    try s.reloadMissing(f.ctx());
    try testing.expectEqualStrings("now", s.identities[0].password);
}

test "bad specs and conflicting passwords" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.write("empty.txt", "# nothing\n");
    try testing.expectError(error.Reported, Secrets.load(f.ctx(), .{ .vault_ids = &.{"nolabel"} }, .{}));
    try testing.expectError(error.Reported, Secrets.load(f.ctx(), .{ .vault_ids = &.{"label@"} }, .{}));
    try testing.expectError(error.Reported, Secrets.load(f.ctx(), .{ .vault_id_list = try f.path("empty.txt") }, .{}));
    try testing.expectError(error.Reported, Secrets.load(f.ctx(), .{ .password = "a", .password_file = "b" }, .{}));
}

test "decrypt picks the identity of the vault's label" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    try f.write("wrong.key", "wrong-password\n");
    try f.write("right.key", "override-password\n");
    try f.write("vault-ids.txt", "master@wrong.key\n");

    const labeled = try vault.encrypt(gpa, testing.io, "super secret\n", "override-password", .{ .label = "master" });
    defer gpa.free(labeled);
    const ids = [_][]const u8{try std.mem.concat(f.arena.allocator(), u8, &.{ "master@", try f.path("right.key") })};
    const s = try Secrets.load(f.ctx(), .{ .vault_id_list = try f.path("vault-ids.txt"), .vault_ids = &ids }, .{});
    try testing.expectEqual(1, s.identities.len);
    const plain = try decrypt.open(f.ctx(), s, labeled);
    defer gpa.free(plain);
    try testing.expectEqualStrings("super secret\n", plain);

    // an unlabeled vault falls back to the unlabeled password, here the first identity's
    const unlabeled = try vault.encrypt(gpa, testing.io, "old\n", "override-password", .{});
    defer gpa.free(unlabeled);
    const old = try decrypt.open(f.ctx(), s, unlabeled);
    defer gpa.free(old);
    try testing.expectEqualStrings("old\n", old);

    // a label with no identity is an error
    const other = try vault.encrypt(gpa, testing.io, "x", "pw", .{ .label = "become" });
    defer gpa.free(other);
    try testing.expectError(error.Reported, decrypt.open(f.ctx(), s, other));
}

test "encrypt's identity" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.write("m.key", "m\n");
    try f.write("b.key", "b\n");
    try f.write("vault-ids.txt", "master@m.key\nbecome@b.key\n");
    const s = try Secrets.load(f.ctx(), .{ .vault_id_list = try f.path("vault-ids.txt") }, .{});
    try testing.expectEqualStrings("become", (try s.forEncrypt(f.ctx(), "become")).label);
    try testing.expectEqualStrings("master", (try s.forEncrypt(f.ctx(), null)).label);
    try testing.expectError(error.Reported, s.forEncrypt(f.ctx(), "nope"));

    const plain = try Secrets.load(f.ctx(), .{ .password = "pw" }, .{});
    const choice = try plain.forEncrypt(f.ctx(), null);
    try testing.expectEqualStrings("", choice.label);
    try testing.expectEqualStrings("pw", choice.password);
}
