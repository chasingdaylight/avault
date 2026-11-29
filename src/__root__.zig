//! avault: Ansible Vault encryption and decryption, and keeping a tree of
//! vaults as the encrypted mirror of a tree of plaintext files.

pub const main = @import("__main__.zig").main;

test {
    _ = @import("__main__.zig");
}
