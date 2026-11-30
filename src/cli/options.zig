//! What each command takes. The flags and their meaning follow the Go avault,
//! which followed `ansible-vault`; `mirror` and `identity-list` are avault's own.

/// The flags every command accepts, before or after the command name
pub const Global = struct {
    verbose: bool = false,
    password: ?[]const u8 = null,
    password_file: ?[]const u8 = null,
    /// `label@source`, in the order given; a later one replaces an earlier one with its label
    vault_ids: []const []const u8 = &.{},
    vault_id_list: ?[]const u8 = null,
};

pub const Encrypt = struct {
    file: []const u8,
    output: ?[]const u8 = null,
    encrypt_vault_id: ?[]const u8 = null,
    salt: ?[]const u8 = null,
    force: bool = false,
};

pub const Decrypt = struct {
    file: []const u8,
    output: ?[]const u8 = null,
};

pub const RandomText = struct {
    length: usize = 32,
};

pub const Mirror = struct {
    pub const Action = enum { encrypt, decrypt, prune, rm };

    action: Action,
    /// The directory holding `plaintext/`, `ciphertext/` and `vault-ids.txt`
    root: []const u8 = ".",
    plaintext: ?[]const u8 = null,
    ciphertext: ?[]const u8 = null,
    /// The vault ID of a file that has no vault yet (encrypt)
    default_vault_id: []const u8 = "master",
    dry: bool = false,
    /// Answers yes to the confirmation (prune)
    yes: bool = false,
    /// Prunes plaintext files that have no vault, instead of the reverse (prune)
    pull: bool = false,
    /// Deletes both counterparts (rm)
    both: bool = false,
    /// Rewrites vaults whose content has not changed (encrypt)
    force: bool = false,
    /// Files or directories under `plaintext/` or `ciphertext/`; none means all
    paths: []const []const u8 = &.{},
};

pub const IdentityList = struct {
    /// Separator between `label@path` entries; Ansible's ANSIBLE_VAULT_IDENTITY_LIST uses a comma
    separator: []const u8 = ",",
};

pub const Command = union(enum) {
    /// Help for the command named, or the overview
    help: ?[]const u8,
    version,
    encrypt: Encrypt,
    decrypt: Decrypt,
    random_text_encrypt: RandomText,
    mirror: Mirror,
    identity_list: IdentityList,
};

pub const Parsed = struct {
    global: Global,
    command: Command,
};
