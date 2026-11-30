# avault

Ansible Vault encryption and decryption as a single static program (`avault`) and a Zig library, for machines where Ansible is not installed.

It reads and writes Ansible Vault formats **1.1** and **1.2**, including vault IDs (named identities, each with its own password file), and its commands and flags follow `ansible-vault`'s, so it can stand in for it in scripts. It also keeps a tree of vaults as the encrypted mirror of a tree of plaintext files (`avault mirror`), which is how a dotfiles secrets repository uses it.

Until v0.3.5 avault was written in Go, forked from [sosedoff/ansible-vault-go](https://github.com/sosedoff/ansible-vault-go). Since v0.4.0 it is Zig, with no dependencies beyond Zig's standard library; [Changes from the Go versions](#changes-from-the-go-versions) lists where it behaves differently.

## Installation

### Binary

Download a binary from the [releases page](https://github.com/chasingdaylight/avault/releases). The names have the version in them (`avault-v0.4.0-linux-amd64`), so that scripts can pick one by version, OS and architecture.

| Platform | File |
| --- | --- |
| Linux x86-64 (static) | `avault-vVERSION-linux-amd64` |
| Linux arm64 (static) | `avault-vVERSION-linux-arm64` |
| macOS x86-64 | `avault-vVERSION-darwin-amd64` |
| macOS Apple Silicon | `avault-vVERSION-darwin-arm64` |
| Windows x86-64 | `avault-vVERSION-windows-amd64.exe` |
| Windows arm64 | `avault-vVERSION-windows-arm64.exe` |

The Windows programs are Authenticode-signed, and the macOS ones are signed with a Developer ID and notarized. Each release also has `SHA256SUMS`, its GPG signature `SHA256SUMS.asc` (the key is [SIGNING-KEY.asc](SIGNING-KEY.asc)) and build attestations:

```sh
gpg --import SIGNING-KEY.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify avault-v0.4.0-linux-amd64 --repo chasingdaylight/avault
```

### From source

With [Zig 0.17.1](https://ziglang.org/download/):

```sh
zig build -Doptimize=safe       # zig-out/bin/avault
zig build test                  # the unit tests
bash .github/workflows/targets.sh build out   # every release platform, as CI builds them
```

---

## Command-line usage

```text
avault [flags] command [flags] [arguments]
```

`avault help COMMAND` and `avault COMMAND --help` describe each command. A command exits with 0 on success, 1 on failure and 2 when the command line is wrong. Messages go to stderr; only output a command produces (`random_text_encrypt`, `identity-list`, help) goes to stdout.

### Global flags

These flags are accepted by every command, before or after the command's name.

| Flag | Short | Description |
| --- | --- | --- |
| `--vault-id label@source` | | Vault identity: `source` is a password file path or `prompt`. May be repeated. |
| `--vault-id-list path` | | Read vault identities from a list file of `label@source` lines. |
| `--vault-password-file path` | | Read an unlabeled password from a file. |
| `--password value` | `-p` | The unlabeled password, on the command line. |
| `--verbose` | `-v` | Debug messages. May print sensitive values. |
| `--help` | `-h` | Help for avault or the command. |
| `--version` | | Print the version. |

Flags take their value as `--flag value` or `--flag=value`, and short ones as `-p value` or `-pvalue`; short flags can be bundled (`-vp secret`), and `--` ends the flags. `--password` and `--vault-password-file` cannot both be given. A password read from a file has its trailing line breaks removed.

When neither a password nor a vault ID is given, avault asks for a password on the terminal without showing it. When stdin is not a terminal (a pipe, or mintty on Windows, which hands programs a pipe) it reads a line from it instead, so a password can be piped in.

---

### Vault IDs

Format 1.2 has a label, the vault ID, in its header line:

```text
$ANSIBLE_VAULT;1.2;AES256;master
```

which lets each identity have its own password file (`master`, `become`), and lets avault pick the right one when decrypting.

`--vault-id` takes `label@source`, as `ansible-vault` does:

```sh
# source is a file path
--vault-id master@~/.vault/master.key

# source is an interactive prompt
--vault-id master@prompt
```

A password file that does not exist gives the identity an empty password rather than an error, so that one list file can serve machines that have only some of the passwords; using that identity then fails with "password is blank" or "no password provided for decryption".

#### Vault ID list files

`--vault-id-list` reads identities from a file of `label@source` lines. Blank lines, lines starting with `#` and lines not in that form are skipped. A relative source is relative to the directory holding the list file. A sample list file is at [examples/vault-id-list.txt](examples/vault-id-list.txt).

```text
# Master password
master@master.key

# Privilege escalation
become@./become.key
```

The source of a `--vault-id` is never read as a list file: it is a password file or `prompt`.

`--vault-id-list` and `--vault-id` can be used together. A `--vault-id` with a label the list has replaces the list's entry; one with a new label is added after the list's.

```sh
avault --vault-id-list ~/.vault/ids.txt decrypt secrets.yml

# Override one entry from the list and add another
avault decrypt \
  --vault-id-list ~/.vault/ids.txt \
  --vault-id master@~/.vault/override-master.key \
  --vault-id ci@~/.vault/ci.key \
  secrets.yml
```

#### Paths

A leading `~` in a source, in a list file's entries and in `--vault-password-file` is the home directory (`HOME`, or on Windows `USERPROFILE` when `HOME` is not set). On Windows a path starting with `/` is taken as an MSYS2 path (`/c/Users/...`) and converted with `cygpath` when it is found. (MSYS2 already converts such paths when they are given as arguments to a Windows program; this covers the ones inside list files.)

---

### `encrypt`

Encrypts a file, in place unless `--output` is given.

```sh
# Interactive password prompt: format 1.1
avault encrypt secrets.yml

# Explicit password file: format 1.1
avault encrypt --vault-password-file ~/.vault/password secrets.yml

# Vault ID: format 1.2, with the label in the header
avault encrypt --vault-id master@~/.vault/master.key secrets.yml

# Choose the identity from a list
avault encrypt --vault-id-list ~/.vault/ids.txt --encrypt-vault-id master secrets.yml

# Write the vault to another file
avault encrypt --vault-id master@~/.vault/master.key -o secrets.yml.enc secrets.yml

# Fixed salt: the same plaintext, password and salt always give the same vault
avault encrypt --vault-password-file ~/.vault/password --salt mysaltstring secrets.yml

# Encrypt even if the output is already up to date
avault encrypt --vault-password-file ~/.vault/password --force secrets.yml
```

The identity used is the one `--encrypt-vault-id` names (an error when there is no such identity), else the first vault ID given; with no vault ID the vault is unlabeled (format 1.1) and uses the unlabeled password.

#### Idempotency

Before encrypting, `encrypt` reads the output file. When it is a vault with the same vault ID, of exactly the same plaintext, it is left alone and the command succeeds ("output already encrypted with matching content, skipping"). This keeps repeated runs from rewriting unchanged files with a new random salt. `--force` encrypts anyway; `--salt` makes the output deterministic instead.

| Flag | Description |
| --- | --- |
| `--encrypt-vault-id label` | The vault ID to encrypt with. |
| `--output path`, `-o` | Write here instead of over the input. |
| `--salt value` | Fixed salt (its bytes as given) for deterministic output. Omit it for a random 32-byte salt (the default, and more secure). |
| `--force` | Encrypt even when the output is up-to-date. |

---

### `decrypt`

Decrypts a file, in place unless `--output` is given. On Linux and macOS a file it creates is readable by its owner only.

```sh
avault decrypt secrets.yml
avault decrypt --vault-password-file ~/.vault/password secrets.yml
avault decrypt --vault-id master@~/.vault/master.key secrets.yml

# Several identities: the label in the vault's header picks one
avault decrypt \
  --vault-id master@~/.vault/master.key \
  --vault-id become@~/.vault/become.key \
  secrets.yml

avault decrypt --vault-id-list ~/.vault/ids.txt -o secrets.plain secrets.yml
```

A labeled vault (1.2) needs the identity of its label; when there is none, decryption fails. An unlabeled vault (1.1) uses the unlabeled password: `--password` or `--vault-password-file`, or else the first vault ID's.

| Flag | Description |
| --- | --- |
| `--output path`, `-o` | Write here instead of over the input. |

---

### `random_text_encrypt`

Generates random alphanumeric text, encrypts it with the unlabeled password (format 1.1) and prints the vault.

```sh
avault random_text_encrypt              # length 32, password prompt
avault random_text_encrypt -p mypassword -l 40 > /tmp/mysecret
avault decrypt -p mypassword /tmp/mysecret
```

| Flag | Short | Description |
| --- | --- | --- |
| `--length n` | `-l` | Length of the text (default 32). |

---

### `mirror`

Keeps a tree of vaults as the encrypted mirror of a tree of plaintext files: `PLAINTEXT/REL` is encrypted to `CIPHERTEXT/REL`. The plaintext tree is not committed; the vault tree is.

```text
ROOT/
├── plaintext/      decrypted files (ignored by git)
├── ciphertext/     their vaults (committed)
└── vault-ids.txt   read when no --vault-id-list or --vault-id is given
```

```sh
avault mirror encrypt --root secrets               # every plaintext file
avault mirror encrypt --root secrets secrets/plaintext/ssh   # one file or directory
avault mirror decrypt --root secrets
avault mirror decrypt --root secrets secrets/ciphertext/passwd
avault mirror prune --root secrets --dry
avault mirror rm --root secrets --both secrets/plaintext/old.key
```

| Action | What it does |
| --- | --- |
| `encrypt` | Encrypts each plaintext file to its vault, creating directories as needed. An existing vault keeps its vault ID; a new one gets `--default-vault-id` (`master`). Vaults already up to date are left alone, as with `encrypt`. |
| `decrypt` | Decrypts each vault to its plaintext file. A plaintext file already up to date is left alone. Password files that did not exist when the run began are read again before each file, so a run can decrypt the passwords (`ciphertext/passwd/`) that later files need. |
| `prune` | Lists the vaults that have no plaintext file, asks once, and deletes them, so the vault tree stays a mirror of the plaintext tree. It refuses when no vault has a plaintext file, as in a fresh clone before anything is decrypted. |
| `rm` | Deletes the counterpart, in the other tree, of each file under each path; with `--both` the path's files too. |

Paths name files or directories under either tree; none means the whole tree. Symbolic links are followed. Files named `.gitignore` and `.gitkeep` are skipped. Each file is reported as `REL :: VAULT-ID`, and a run ends with a count; a run in which a file failed carries on with the others and exits with 1.

| Flag | Description |
| --- | --- |
| `--root dir` | The directory holding both trees (default `.`). |
| `--plaintext dir` | The plaintext tree (default `ROOT/plaintext`). |
| `--ciphertext dir` | The vault tree (default `ROOT/ciphertext`). |
| `--default-vault-id label` | The vault ID of a new vault (default `master`). |
| `--dry` | Print what would be done and change nothing. |
| `--yes`, `-y` | Do not ask before pruning. |
| `--both` | `rm`: delete both counterparts. |
| `--pull` | `prune`: delete the plaintext files that have no vault, to take in deletes pulled from upstream. Refused when no plaintext file has a vault. |
| `--force` | `encrypt`: rewrite vaults that are up-to-date. |

---

### `identity-list`

Prints the vault identities as `label@absolute-path`, separated by commas, the form Ansible's `ANSIBLE_VAULT_IDENTITY_LIST` takes:

```sh
export ANSIBLE_VAULT_IDENTITY_LIST=$(avault identity-list --vault-id-list vault-ids.txt)
```

On Windows the paths are in MSYS2's form (`/c/Users/...`, which Git Bash shares), for an Ansible running in MSYS2; avault converts them itself, without running `cygpath`. `--separator` changes the comma.

---

## Library usage

The `vault` module is the format, with no command line, files or prompts:

```sh
zig fetch --save git+https://github.com/chasingdaylight/avault
```

```zig
// build.zig
exe.root_module.addImport("vault", b.dependency("avault", .{}).module("vault"));
```

```zig
const vault = @import("vault");

// format 1.1; the caller owns the result, which has no trailing newline
const text = try vault.encrypt(gpa, io, "my secret", "password", .{});

// format 1.2, with a vault ID, and a fixed salt for deterministic output
const labeled = try vault.encrypt(gpa, io, "my secret", "password", .{ .label = "master", .salt = "mysalt" });

// either format
const plaintext = try vault.decrypt(gpa, labeled, "password");

const label = try vault.readLabel(labeled); // "master"; "" for format 1.1
const ok = vault.isEncrypted(labeled);
```

Errors are `vault.Error`: `EmptyPassword`, `InvalidFormat` (not a supported header), `InvalidSecret` (the payload lacks its three parts), `InvalidHex`, `WrongPassword` (the HMAC does not match) and `InvalidPadding`; `vault.message(err)` gives the text the command line prints.

---

## Vault format reference

| Version | Header | Notes |
| --- | --- | --- |
| 1.1 | `$ANSIBLE_VAULT;1.1;AES256` | No vault ID. |
| 1.2 | `$ANSIBLE_VAULT;1.2;AES256;label` | With a vault ID. |

After the header, the vault is the hex of three lines (the hex of the salt, of the HMAC and of the ciphertext), wrapped at 80 columns. The keys come from PBKDF2-HMAC-SHA256 with 10000 rounds, giving the AES-256 key, the HMAC-SHA256 key and the counter's initial value; the plaintext is padded as PKCS#7 and encrypted with AES-256 in counter mode, as in Ansible's own implementation. avault writes no newline after the last line, as the Go versions did, so vaults they wrote are rewritten byte for byte from the same salt.

See also: [Ansible Vault documentation](https://docs.ansible.com/ansible/latest/vault_guide/vault_encrypting_content.html)

---

## Changes from the Go versions

v0.4.0 reads and writes the same files as v0.3.5, byte for byte with the same salt, and takes the same command lines. Where it behaves differently:

- It exits with 1 when a command fails and 2 when the command line is wrong; v0.3.5 printed the error and exited with 0.
- Messages are plain lines on stderr (`avault: invalid password`), not Go's structured log lines (`time=... level=ERROR msg=...`); their text is the same.
- `--encrypt-vault-id` naming an identity that does not exist is an error; v0.3.5 encrypted with the first identity instead, under that identity's label.
- With vault IDs given, an unlabeled (1.1) vault decrypts with the unlabeled password, or the first vault ID's, as the v0.3.5 readme said; v0.3.5 failed with `no vault-id matching content's vault ID ""`.
- The up-to-date check of `encrypt` also requires the vault ID to match, so changing a file's vault ID rewrites it; v0.3.5 kept the old vault ID when the content was the same.
- On Linux and macOS, a file `decrypt` creates is readable by its owner only.
- `-o` works for `--output`, as the v0.3.5 readme showed; v0.3.5 rejected it.
- `~` is expanded in vault ID sources and in list files, and MSYS2 paths inside list files are converted on Windows; the conversion in v0.3.5 never ran.
- The password prompt works without a console, reading a piped line; v0.3.5 failed there.
- `random_text_encrypt` draws each character uniformly; v0.3.5's were slightly biased toward the first characters of the alphabet.
- `mirror`, `identity-list` and the Windows arm64 build are new.
- The version is in `build.zig.zon` (the `VERSION` file is gone), and `--version` no longer shows a build time.

---

## License

MIT
