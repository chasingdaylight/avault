//! Ported from the Go avault's vault/header_test.go

const std = @import("std");
const Header = @import("../header.zig");

const testing = std.testing;

test "invalid headers" {
    const bad = [_][]const u8{
        "",
        "some text",
        "FOO;BAR;some;data",
        "$ANSIBLE_VAULT;;",
        "$ANSIBLE_VAULT;1.1",
        "$ANSIBLE_VAULT;1.0;AES256",
        "$ANSIBLE_VAULT;1.1;AES",
    };
    for (bad) |line| try testing.expectError(error.InvalidFormat, Header.parse(line));
}

test "valid headers" {
    const cases = [_]struct { line: []const u8, version: []const u8, label: []const u8 }{
        .{ .line = "$ANSIBLE_VAULT;1.1;AES256\n", .version = "1.1", .label = "" },
        .{ .line = "$ANSIBLE_VAULT;1.1;AES256;label\n", .version = "1.1", .label = "label" },
        .{ .line = "$ANSIBLE_VAULT;1.2;AES256;label\r\n", .version = "1.2", .label = "label" },
        .{ .line = "$ANSIBLE_VAULT;1.2;AES256;a;b", .version = "1.2", .label = "a;b" },
    };
    for (cases) |case| {
        const header = try Header.parse(case.line);
        try testing.expectEqualStrings(case.version, header.version);
        try testing.expectEqualStrings("AES256", header.cipher);
        try testing.expectEqualStrings(case.label, header.label);
    }
}

test "format" {
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("$ANSIBLE_VAULT;1.1;AES256", try std.mem.print(&buf, "{f}", .{Header.forLabel("")}));
    try testing.expectEqualStrings("$ANSIBLE_VAULT;1.2;AES256;label", try std.mem.print(&buf, "{f}", .{Header.forLabel("label")}));
}
