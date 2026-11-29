//! AES-256 in counter mode, with PKCS#7 padding as Ansible applies it
//! (CTR needs no padding, but the format has it).

const std = @import("std");
const Key = @import("Key.zig");

const Aes256 = std.crypto.core.aes.Aes256;
pub const block_length = 16;

pub const Error = error{InvalidPadding};

/// Pads and encrypts `plaintext`; the caller owns the result
pub fn encrypt(gpa: std.mem.Allocator, plaintext: []const u8, key: Key) std.mem.Allocator.Error![]u8 {
    const pad_length = block_length - plaintext.len % block_length;
    const padded = try gpa.alloc(u8, plaintext.len + pad_length);
    defer gpa.free(padded);
    @memcpy(padded[0..plaintext.len], plaintext);
    @memset(padded[plaintext.len..], @intCast(pad_length));

    const out = try gpa.alloc(u8, padded.len);
    xorKeyStream(out, padded, key);
    return out;
}

/// Decrypts and unpads `ciphertext`; the caller owns the result
pub fn decrypt(gpa: std.mem.Allocator, ciphertext: []const u8, key: Key) (Error || std.mem.Allocator.Error)![]u8 {
    const out = try gpa.alloc(u8, ciphertext.len);
    errdefer gpa.free(out);
    xorKeyStream(out, ciphertext, key);
    if (out.len == 0) return error.InvalidPadding;
    const pad_length = out[out.len - 1];
    if (pad_length > out.len) return error.InvalidPadding;
    return gpa.realloc(out, out.len - pad_length);
}

fn xorKeyStream(dst: []u8, src: []const u8, key: Key) void {
    const ctx = Aes256.initEnc(key.cipher);
    // the whole block is the counter, big-endian, as in Python's and Go's CTR
    std.crypto.core.modes.ctr(@TypeOf(ctx), ctx, dst, src, key.iv, .big);
}
