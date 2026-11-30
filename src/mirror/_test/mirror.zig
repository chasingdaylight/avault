//! The mirror commands, on a temporary root as the secrets repository lays it out

const std = @import("std");
const mirror = @import("../__root__.zig");
const Fixture = @import("../../_test/Fixture.zig");
const vault = @import("vault");

const testing = std.testing;

fn setup(f: *Fixture) !void {
    try f.init();
    try f.write("passwd/master", "master-pw\n");
    try f.write("passwd/become", "become-pw\n");
    try f.write("vault-ids.txt", "master@passwd/master\nbecome@passwd/become\n");
    try f.write("plaintext/.gitignore", "*\n");
    try f.write("plaintext/a.txt", "alpha\n");
    try f.write("plaintext/sub/b.txt", "beta\n");
}

fn run(f: *Fixture, action: anytype, extra: anytype) !void {
    var o: @import("../../cli/options.zig").Mirror = .{ .action = action, .root = f.root };
    inline for (@typeInfo(@TypeOf(extra)).@"struct".field_names) |name| @field(o, name) = @field(extra, name);
    try mirror.run(f.ctx(), .{}, o);
}

test "encrypt the tree, keep vault IDs, skip what is up to date" {
    var f: Fixture = undefined;
    try setup(&f);
    defer f.deinit();

    // b already has a vault under another ID, which must be kept
    const old = try vault.encrypt(testing.allocator, testing.io, "beta, older\n", "become-pw", .{ .label = "become" });
    defer testing.allocator.free(old);
    try f.write("ciphertext/sub/b.txt", old);

    try run(&f, .encrypt, .{});
    const a = (try f.read("ciphertext/a.txt")).?;
    const b = (try f.read("ciphertext/sub/b.txt")).?;
    try testing.expectEqualStrings("master", try vault.readLabel(a));
    try testing.expectEqualStrings("become", try vault.readLabel(b));
    try testing.expect(try f.read("ciphertext/.gitignore") == null);

    // nothing changed: the vaults are left byte for byte
    try run(&f, .encrypt, .{});
    try testing.expectEqualStrings(a, (try f.read("ciphertext/a.txt")).?);
    try testing.expectEqualStrings(b, (try f.read("ciphertext/sub/b.txt")).?);
}

test "decrypt into a fresh plaintext tree" {
    var f: Fixture = undefined;
    try setup(&f);
    defer f.deinit();
    try run(&f, .encrypt, .{});
    try run(&f, .decrypt, .{ .plaintext = try f.path("fresh") });
    try testing.expectEqualStrings("alpha\n", (try f.read("fresh/a.txt")).?);
    try testing.expectEqualStrings("beta\n", (try f.read("fresh/sub/b.txt")).?);
}

test "dry runs change nothing" {
    var f: Fixture = undefined;
    try setup(&f);
    defer f.deinit();
    try run(&f, .encrypt, .{ .dry = true });
    try testing.expect(try f.read("ciphertext/a.txt") == null);
}

test "only the paths given" {
    var f: Fixture = undefined;
    try setup(&f);
    defer f.deinit();
    try run(&f, .encrypt, .{ .paths = &[_][]const u8{try f.path("plaintext/sub")} });
    try testing.expect(try f.read("ciphertext/a.txt") == null);
    try testing.expect(try f.read("ciphertext/sub/b.txt") != null);
    // a path outside the plaintext tree is refused
    try testing.expectError(error.Reported, run(&f, .encrypt, .{ .paths = &[_][]const u8{try f.path("ciphertext")} }));
}

test "prune deletes the vaults without plaintext, and refuses to delete all" {
    var f: Fixture = undefined;
    try setup(&f);
    defer f.deinit();
    try run(&f, .encrypt, .{});
    try f.tmp.dir.deleteFile(testing.io, "plaintext/a.txt");
    try run(&f, .prune, .{ .yes = true });
    try testing.expect(try f.read("ciphertext/a.txt") == null);
    try testing.expect(try f.read("ciphertext/sub/b.txt") != null);

    try testing.expectError(error.Reported, run(&f, .prune, .{ .yes = true, .plaintext = try f.path("nothing-decrypted") }));
    try testing.expect(try f.read("ciphertext/sub/b.txt") != null);
}

test "prune --pull deletes the plaintext without vaults, and refuses to delete all" {
    var f: Fixture = undefined;
    try setup(&f);
    defer f.deinit();
    try run(&f, .encrypt, .{});
    try f.tmp.dir.deleteFile(testing.io, "ciphertext/a.txt");
    try run(&f, .prune, .{ .yes = true, .pull = true });
    try testing.expect(try f.read("plaintext/a.txt") == null);
    try testing.expect(try f.read("plaintext/sub/b.txt") != null);

    try testing.expectError(error.Reported, run(&f, .prune, .{ .yes = true, .pull = true, .ciphertext = try f.path("nothing-encrypted") }));
    try testing.expect(try f.read("plaintext/sub/b.txt") != null);
}

test "rm deletes the counterpart, or both" {
    var f: Fixture = undefined;
    try setup(&f);
    defer f.deinit();
    try run(&f, .encrypt, .{});
    try run(&f, .rm, .{ .paths = &[_][]const u8{try f.path("plaintext/a.txt")} });
    try testing.expect(try f.read("ciphertext/a.txt") == null);
    try testing.expect(try f.read("plaintext/a.txt") != null);

    try run(&f, .rm, .{ .both = true, .paths = &[_][]const u8{try f.path("ciphertext/sub")} });
    try testing.expect(try f.read("ciphertext/sub/b.txt") == null);
    try testing.expect(try f.read("plaintext/sub/b.txt") == null);
}
