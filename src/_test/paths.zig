//! Paths converted for MSYS2 without cygpath

const std = @import("std");
const paths = @import("../paths.zig");

const testing = std.testing;

fn expectMsys(input: []const u8, expected: []const u8) !void {
    const out = try paths.msysForm(testing.allocator, input);
    defer testing.allocator.free(out);
    try testing.expectEqualStrings(expected, out);
}

test "msysForm" {
    try expectMsys("C:\\msys64\\home\\me\\secrets\\passwd\\a@b", "/c/msys64/home/me/secrets/passwd/a@b");
    try expectMsys("d:/Work/x", "/d/Work/x");
    try expectMsys("\\\\host\\share\\x", "//host/share/x");
    try expectMsys("/already/posix", "/already/posix");
}
