//! Ported from the Go avault's vault/vault_test.go and key_test.go; the
//! vaults below were written by Ansible.

const std = @import("std");
const vault = @import("../__root__.zig");

const testing = std.testing;
const gpa = testing.allocator;

const sample =
    \\$ANSIBLE_VAULT;1.1;AES256
    \\66636665376466363035323339653038313631366530366139353930363639396263336538656638
    \\3232656465323265663737633039363037323039393039620a303065353563633261633964623139
    \\32363666633230313364356230623830383134383432633932333630626462316434333137373131
    \\6362373633313532650a313362613134656433663238333163323865666237366161366164383266
    \\3936
;

const empty =
    \\$ANSIBLE_VAULT;1.1;AES256
    \\62613733343936633739383863623438363535336535643539623734313533663838643661313230
    \\6231343261616531393039313562663037303566356437370a643965616335653166653032656566
    \\37646235336630613233633233396136636434303338373563366237383939616361313638376434
    \\6464623462326236650a663235666338633036633336303632343834633164323537333030363061
    \\3163
;

const with_label =
    \\$ANSIBLE_VAULT;1.2;AES256;label
    \\35633765393062323638373039656130623264373762396530396566643534643365306363373638
    \\3762303835636430373062303365323238653562303164610a623031643664613431653763383130
    \\35373830386463303833383435346431613635343663383638393232363137303931656634386133
    \\3839613335366336640a653739336236653534393031616132363330643066393466356665323461
    \\6333
;

fn expectDecrypt(content: []const u8, password: []const u8, expected: []const u8) !void {
    const plain = try vault.decrypt(gpa, content, password);
    defer gpa.free(plain);
    try testing.expectEqualStrings(expected, plain);
}

test "decrypts what Ansible wrote" {
    try expectDecrypt(sample, "password", "test\n");
    try expectDecrypt(empty, "password", "");
    try expectDecrypt(with_label, "password", "Hello World!\n");
}

test "decrypts with Windows line endings" {
    const crlf = try std.mem.replaceOwned(u8, gpa, sample, "\n", "\r\n");
    defer gpa.free(crlf);
    try expectDecrypt(crlf, "password", "test\n");
}

test "decrypt errors" {
    try testing.expectError(error.WrongPassword, vault.decrypt(gpa, sample, "invalid pass"));
    try testing.expectError(error.InvalidFormat, vault.decrypt(gpa, "invalid data", "password"));
    try testing.expectError(error.InvalidFormat, vault.decrypt(gpa, "$ANSIBLE_VAULT;2.0;AES256\n636235663265383266346139", "password"));
    try testing.expectError(error.InvalidSecret, vault.decrypt(gpa, "$ANSIBLE_VAULT;1.1;AES256\n636235663265383266346139", "password"));
    try testing.expectError(error.InvalidHex, vault.decrypt(gpa, "$ANSIBLE_VAULT;1.1;AES256\nzz", "password"));
    try testing.expectError(error.EmptyPassword, vault.decrypt(gpa, empty, ""));
}

test "encrypt writes 1.1 without a label and 1.2 with one" {
    const plain = try vault.encrypt(gpa, testing.io, "test", "password", .{});
    defer gpa.free(plain);
    try testing.expect(std.mem.startsWith(u8, plain, "$ANSIBLE_VAULT;1.1;AES256\n"));

    const labeled = try vault.encrypt(gpa, testing.io, "test", "password", .{ .label = "master" });
    defer gpa.free(labeled);
    try testing.expect(std.mem.startsWith(u8, labeled, "$ANSIBLE_VAULT;1.2;AES256;master\n"));

    try testing.expectError(error.EmptyPassword, vault.encrypt(gpa, testing.io, "test", "", .{ .label = "master" }));
}

test "round trip, random and fixed salt" {
    const long = try gpa.alloc(u8, 1000);
    defer gpa.free(long);
    for (long, 0..) |*c, i| c.* = "my secret value\n"[i % 16];
    const inputs = [_][]const u8{ "", "test\n", "exactly 16 bytes", long };
    for (inputs) |input| {
        const random = try vault.encrypt(gpa, testing.io, input, "vaultpassword", .{ .label = "master" });
        defer gpa.free(random);
        try expectDecrypt(random, "vaultpassword", input);

        const fixed = try vault.encrypt(gpa, testing.io, input, "vaultpassword", .{ .salt = "mysalt" });
        defer gpa.free(fixed);
        const again = try vault.encrypt(gpa, testing.io, input, "vaultpassword", .{ .salt = "mysalt" });
        defer gpa.free(again);
        try testing.expectEqualStrings(fixed, again);
        try expectDecrypt(fixed, "vaultpassword", input);
    }
}

test "output lines are 80 columns and there is no trailing newline" {
    var input: [300]u8 = @splat('x');
    const out = try vault.encrypt(gpa, testing.io, &input, "password", .{});
    defer gpa.free(out);
    try testing.expect(out[out.len - 1] != '\n');
    var lines = std.mem.splitScalar(u8, out, '\n');
    _ = lines.first();
    while (lines.next()) |line| {
        if (lines.index != null) try testing.expectEqual(80, line.len);
        try testing.expect(line.len <= 80);
    }
}

test "readLabel and isEncrypted" {
    try testing.expectEqualStrings("", try vault.readLabel("$ANSIBLE_VAULT;1.1;AES256\naabbcc"));
    try testing.expectEqualStrings("master", try vault.readLabel("$ANSIBLE_VAULT;1.2;AES256;master\naabbcc"));
    try testing.expectEqualStrings("", try vault.readLabel("$ANSIBLE_VAULT;1.2;AES256\naabbcc"));
    try testing.expectError(error.InvalidFormat, vault.readLabel("not a vault file"));
    try testing.expect(vault.isEncrypted(sample));
    try testing.expect(!vault.isEncrypted("plain text\n"));
}

test "key lengths" {
    const key = vault.Key.derive("password", "salt");
    try testing.expectEqual(32, key.cipher.len);
    try testing.expectEqual(32, key.hmac.len);
    try testing.expectEqual(16, key.iv.len);
}
