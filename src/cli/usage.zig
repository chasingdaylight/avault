//! The help texts

const std = @import("std");

const global_flags =
    \\Global flags (before or after the command):
    \\      --vault-id label@source    vault identity; source is a password file or 'prompt'; may be repeated
    \\      --vault-id-list path       file of label@source lines; relative sources are relative to it
    \\      --vault-password-file path read an unlabeled vault password from a file
    \\  -p, --password value           unlabeled vault password
    \\  -v, --verbose                  verbose output (may print sensitive information)
    \\  -h, --help                     help for avault or a command
    \\      --version                  print the version
    \\
;

pub const overview =
    \\avault: Ansible Vault encryption and decryption
    \\
    \\Usage:
    \\  avault [flags] command [flags] [arguments]
    \\
    \\Commands:
    \\  encrypt               encrypt a file
    \\  decrypt               decrypt a file
    \\  random_text_encrypt   encrypt random text and print it
    \\  mirror                keep ciphertext/ the encrypted mirror of plaintext/
    \\  identity-list         print the vault identities for ANSIBLE_VAULT_IDENTITY_LIST
    \\  help                  help for a command
    \\
++ global_flags ++
    \\
    \\Use "avault help command" for more about a command.
    \\
;

const encrypt =
    \\Encrypt a file, in place unless --output is given.
    \\
    \\Usage:
    \\  avault encrypt [flags] file
    \\
    \\The identity used is --encrypt-vault-id's, or the first vault ID given; with
    \\no vault ID the password is unlabeled (format 1.1). When the output is
    \\already a vault of the same content and identity it is left alone.
    \\
    \\Flags:
    \\      --encrypt-vault-id label   the vault ID to encrypt with
    \\  -o, --output path              write here instead of over the input
    \\      --salt value               fixed salt: the same input always gives the same output
    \\      --force                    encrypt even when the output is up to date
    \\
++ global_flags;

const decrypt =
    \\Decrypt a file, in place unless --output is given.
    \\
    \\Usage:
    \\  avault decrypt [flags] file
    \\
    \\A labeled vault (format 1.2) needs the vault ID of its label; an unlabeled
    \\one (1.1) uses --password, --vault-password-file or the first vault ID.
    \\
    \\Flags:
    \\  -o, --output path              write here instead of over the input
    \\
++ global_flags;

const random_text_encrypt =
    \\Generate random alphanumeric text, encrypt it and print the vault.
    \\
    \\Usage:
    \\  avault random_text_encrypt [flags]
    \\
    \\Flags:
    \\  -l, --length n                 length of the text (default 32)
    \\
++ global_flags;

const mirror =
    \\Keep a tree of vaults as the encrypted mirror of a tree of plaintext files.
    \\
    \\Usage:
    \\  avault mirror encrypt [flags] [path...]
    \\  avault mirror decrypt [flags] [path...]
    \\  avault mirror prune [flags]
    \\  avault mirror rm [flags] path...
    \\
    \\The root holds plaintext/ and ciphertext/, and vault-ids.txt, read when
    \\no --vault-id-list or --vault-id is given. Each plaintext/REL has its vault
    \\at ciphertext/REL. Paths name files or directories under either tree; none
    \\means the whole tree. Files named .gitignore and .gitkeep are skipped.
    \\
    \\  encrypt   encrypt each plaintext file into ciphertext/, keeping the vault
    \\            ID of its existing vault, or --default-vault-id for a new one;
    \\            vaults already up to date are left alone
    \\  decrypt   decrypt each vault into plaintext/; files already up to date are
    \\            left alone
    \\  prune     delete the vaults that have no plaintext file, after confirming;
    \\            refused when no vault has one (a fresh clone, not decrypted yet);
    \\            with --pull, delete the plaintext files that have no vault instead
    \\            (deletes pulled in from upstream)
    \\  rm        delete the counterpart of each path in the other tree, or both
    \\            with --both
    \\
    \\Flags:
    \\      --root dir                 the directory holding both trees (default .)
    \\      --plaintext dir            the plaintext tree (default ROOT/plaintext)
    \\      --ciphertext dir           the vault tree (default ROOT/ciphertext)
    \\      --default-vault-id label   vault ID of a new vault (default master)
    \\      --dry                      print what would be done, change nothing
    \\  -y, --yes                      do not ask before pruning
    \\      --both                     rm: delete both counterparts
    \\      --pull                     prune: delete plaintext files with no vault
    \\      --force                    encrypt: rewrite vaults that are up to date
    \\
++ global_flags;

const identity_list =
    \\Print the vault identities as label@absolute-path, separated by commas, as
    \\Ansible's ANSIBLE_VAULT_IDENTITY_LIST takes them:
    \\
    \\  export ANSIBLE_VAULT_IDENTITY_LIST=$(avault identity-list --vault-id-list vault-ids.txt)
    \\
    \\On Windows the paths are in MSYS2's form (/c/Users/...), for an Ansible
    \\running in MSYS2.
    \\
    \\Usage:
    \\  avault identity-list [flags]
    \\
    \\Flags:
    \\      --separator text           between entries (default ",")
    \\
++ global_flags;

/// The help for `command`, or null when there is no such command
pub fn forCommand(command: []const u8) ?[]const u8 {
    const texts = .{
        .{ "encrypt", encrypt },
        .{ "decrypt", decrypt },
        .{ "random_text_encrypt", random_text_encrypt },
        .{ "mirror", mirror },
        .{ "identity-list", identity_list },
        .{ "help", overview },
    };
    inline for (texts) |t| {
        if (std.mem.eql(u8, command, t[0])) return t[1];
    }
    return null;
}
