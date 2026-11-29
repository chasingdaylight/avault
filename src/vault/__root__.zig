//! Ansible Vault encryption and decryption, formats 1.1 and 1.2.
//!
//! A vault is a header line followed by the hex of three hex lines (salt, HMAC,
//! ciphertext), wrapped at 80 columns. The keys come from PBKDF2-HMAC-SHA256
//! (10000 rounds); the cipher is AES-256 in counter mode, authenticated by
//! HMAC-SHA256 of the ciphertext.

const std = @import("std");
const crypt = @import("crypt.zig");
pub const Header = @import("header.zig");
pub const Key = @import("Key.zig");

const Allocator = std.mem.Allocator;

pub const Error = error{
    /// The password is empty
    EmptyPassword,
    /// The header line is not a supported vault header
    InvalidFormat,
    /// The payload does not have the salt, HMAC and ciphertext lines
    InvalidSecret,
    /// The payload is not valid hex
    InvalidHex,
    /// The HMAC does not match: the password is wrong or the vault was changed
    WrongPassword,
    InvalidPadding,
};

/// The message the Go avault printed for each error, which scripts may match
pub fn message(err: anyerror) []const u8 {
    return switch (err) {
        error.EmptyPassword => "password is blank",
        error.InvalidFormat => "invalid secret format",
        error.InvalidSecret => "invalid secret",
        error.InvalidHex => "invalid hex in vault payload",
        error.WrongPassword => "invalid password",
        error.InvalidPadding => "invalid padding",
        else => @errorName(err),
    };
}

pub const EncryptOptions = struct {
    /// The vault ID: empty writes format 1.1, otherwise 1.2 with it in the header
    label: []const u8 = "",
    /// A fixed salt makes the output deterministic; null draws 32 random bytes
    salt: ?[]const u8 = null,
};

/// Encrypts `plaintext`; the caller owns the result, which has no trailing newline
pub fn encrypt(
    gpa: Allocator,
    io: std.Io,
    plaintext: []const u8,
    password: []const u8,
    options: EncryptOptions,
) (Error || Allocator.Error || std.Io.RandomSecureError)![]u8 {
    if (password.len == 0) return error.EmptyPassword;
    var random_salt: [Key.salt_length]u8 = undefined;
    const salt = options.salt orelse blk: {
        try io.randomSecure(&random_salt);
        break :blk &random_salt;
    };
    return encode(gpa, plaintext, password, salt, options.label);
}

/// `encrypt` with the salt given, for tests and fixed-salt output
pub fn encode(gpa: Allocator, plaintext: []const u8, password: []const u8, salt: []const u8, label: []const u8) (Error || Allocator.Error)![]u8 {
    if (password.len == 0) return error.EmptyPassword;
    const key = Key.derive(password, salt);
    const data = try crypt.encrypt(gpa, plaintext, key);
    defer gpa.free(data);
    const digest = key.mac(data);

    var inner: std.Io.Writer.Allocating = .init(gpa);
    defer inner.deinit();
    const w = &inner.writer;
    writeHex(w, salt) catch return error.OutOfMemory;
    w.writeByte('\n') catch return error.OutOfMemory;
    writeHex(w, &digest) catch return error.OutOfMemory;
    w.writeByte('\n') catch return error.OutOfMemory;
    writeHex(w, data) catch return error.OutOfMemory;

    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    const o = &out.writer;
    o.print("{f}\n", .{Header.forLabel(label)}) catch return error.OutOfMemory;
    // the hex of the inner text, 80 columns to a line
    for (inner.written(), 0..) |byte, i| {
        if (i > 0 and i % 40 == 0) o.writeByte('\n') catch return error.OutOfMemory;
        writeHex(o, &.{byte}) catch return error.OutOfMemory;
    }
    return out.toOwnedSlice();
}

/// Decrypts a vault of either format; the caller owns the result
pub fn decrypt(gpa: Allocator, content: []const u8, password: []const u8) (Error || Allocator.Error)![]u8 {
    if (password.len == 0) return error.EmptyPassword;
    const newline = std.mem.findScalar(u8, content, '\n') orelse return error.InvalidFormat;
    _ = try Header.parse(content[0..newline]);

    const inner = try hexDecodeLines(gpa, content[newline + 1 ..]);
    defer gpa.free(inner);

    var lines = std.mem.splitScalar(u8, inner, '\n');
    const salt_hex = lines.first();
    const mac_hex = lines.next() orelse return error.InvalidSecret;
    const data_hex = lines.rest();
    if (lines.index == null) return error.InvalidSecret;

    const salt = try hexDecode(gpa, salt_hex);
    defer gpa.free(salt);
    const stored_mac = try hexDecode(gpa, mac_hex);
    defer gpa.free(stored_mac);
    const data = try hexDecode(gpa, data_hex);
    defer gpa.free(data);

    const key = Key.derive(password, salt);
    const digest = key.mac(data);
    if (stored_mac.len != digest.len or !std.crypto.timing_safe.eql([32]u8, digest, stored_mac[0..32].*))
        return error.WrongPassword;
    return crypt.decrypt(gpa, data, key);
}

/// The vault ID in the header: empty for format 1.1. Points into `content`.
pub fn readLabel(content: []const u8) Header.Error![]const u8 {
    return (try Header.parseFirstLine(content)).label;
}

/// Whether `content` starts with a supported vault header
pub fn isEncrypted(content: []const u8) bool {
    _ = Header.parseFirstLine(content) catch return false;
    return true;
}

fn writeHex(w: *std.Io.Writer, bytes: []const u8) std.Io.Writer.Error!void {
    const digits = "0123456789abcdef";
    for (bytes) |byte| {
        try w.writeByte(digits[byte >> 4]);
        try w.writeByte(digits[byte & 0xf]);
    }
}

fn hexDecode(gpa: Allocator, text: []const u8) (Error || Allocator.Error)![]u8 {
    if (text.len % 2 != 0) return error.InvalidHex;
    const out = try gpa.alloc(u8, text.len / 2);
    errdefer gpa.free(out);
    _ = std.fmt.hexToBytes(out, text) catch return error.InvalidHex;
    return out;
}

/// Decodes hex split over lines, ignoring surrounding whitespace and line breaks
fn hexDecodeLines(gpa: Allocator, text: []const u8) (Error || Allocator.Error)![]u8 {
    const trimmed = std.mem.trim(u8, text, &std.ascii.whitespace);
    var digits: std.ArrayList(u8) = .empty;
    defer digits.deinit(gpa);
    try digits.ensureTotalCapacity(gpa, trimmed.len);
    for (trimmed) |c| {
        if (c != '\n' and c != '\r') digits.appendAssumeCapacity(c);
    }
    return hexDecode(gpa, digits.items);
}

test {
    _ = @import("_test/vault.zig");
    _ = @import("_test/header.zig");
}
