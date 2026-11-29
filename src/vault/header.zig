//! The first line of a vault: `$ANSIBLE_VAULT;VERSION;CIPHER[;LABEL]`.
//! See https://docs.ansible.com/ansible/latest/vault_guide/vault_using_encrypted_content.html

const std = @import("std");

pub const magic = "$ANSIBLE_VAULT";
pub const separator = ';';

/// The versions read; 1.0 (AES, not AES256) is not supported
pub const versions = [_][]const u8{ "1.1", "1.2" };
pub const ciphers = [_][]const u8{"AES256"};

pub const Error = error{InvalidFormat};

version: []const u8,
cipher: []const u8,
/// The vault ID; empty when there is none
label: []const u8 = "",

const Header = @This();

/// The header written: 1.1 without a vault ID, 1.2 with one
pub fn forLabel(label: []const u8) Header {
    return .{
        .version = if (label.len == 0) "1.1" else "1.2",
        .cipher = "AES256",
        .label = label,
    };
}

/// Parses a header line; surrounding whitespace is ignored. The returned slices point into `line`.
pub fn parse(line: []const u8) Error!Header {
    const trimmed = std.mem.trim(u8, line, &std.ascii.whitespace);
    var parts = std.mem.splitScalar(u8, trimmed, separator);
    if (!std.mem.eql(u8, parts.first(), magic)) return error.InvalidFormat;
    const version = parts.next() orelse return error.InvalidFormat;
    const cipher = parts.next() orelse return error.InvalidFormat;
    // the label is the rest of the line, separators and all
    const label = parts.rest();
    if (!oneOf(version, &versions) or !oneOf(cipher, &ciphers)) return error.InvalidFormat;
    return .{ .version = version, .cipher = cipher, .label = label };
}

/// Parses the first line of `content`
pub fn parseFirstLine(content: []const u8) Error!Header {
    const end = std.mem.findScalar(u8, content, '\n') orelse content.len;
    return parse(content[0..end]);
}

pub fn format(self: Header, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    try writer.print("{s};{s};{s}", .{ magic, self.version, self.cipher });
    if (self.label.len > 0) try writer.print(";{s}", .{self.label});
}

fn oneOf(value: []const u8, comptime set: []const []const u8) bool {
    inline for (set) |item| {
        if (std.mem.eql(u8, value, item)) return true;
    }
    return false;
}
