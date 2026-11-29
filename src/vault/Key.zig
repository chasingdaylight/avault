//! The keys derived from a password and salt: PBKDF2-HMAC-SHA256, 10000 rounds,
//! split into the AES key, the HMAC key and the CTR initial counter.

const std = @import("std");

pub const key_length = 32;
pub const salt_length = 32;
pub const iv_length = 16;
pub const rounds = 10000;

cipher: [key_length]u8,
hmac: [key_length]u8,
iv: [iv_length]u8,

const Key = @This();

pub fn derive(password: []const u8, salt: []const u8) Key {
    var derived: [2 * key_length + iv_length]u8 = undefined;
    // both errors are for parameters fixed here: zero rounds, or an output too long
    std.crypto.pwhash.pbkdf2(&derived, password, salt, rounds, std.crypto.auth.hmac.sha2.HmacSha256) catch unreachable;
    return .{
        .cipher = derived[0..key_length].*,
        .hmac = derived[key_length .. 2 * key_length].*,
        .iv = derived[2 * key_length ..].*,
    };
}

/// HMAC-SHA256 of `data` under the HMAC key
pub fn mac(self: Key, data: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&out, data, &self.hmac);
    return out;
}
