# Notes for coding agents

What a coding agent working on avault needs to know besides the code and the [readme](README.md). Notes about one machine (paths, hosts, caches) go in `CLAUDE.local.md`, which is not committed.

The repository's setup follows skein (chasingdaylight/skein) and zfls (cesiumlang/zfls): when something here is missing, do it as they do.

## What avault is

Ansible Vault encryption and decryption (formats 1.1 and 1.2) as one static program and a Zig module (`vault`), and `avault mirror`, which keeps a tree of vaults the encrypted mirror of a tree of plaintext files. Its main user is emanspeaks's dotfiles secrets repository, whose scripts pick the release binary by name (`avault-vVERSION-OS-ARCH`): never change those names.

## Rules

- Compatibility comes first. A vault avault writes must open in `ansible-vault`, and one Ansible or an earlier avault wrote must open in avault; the same salt must give the same bytes as before (no trailing newline). The commands and flags follow `ansible-vault`'s, then the Go avault's (v0.3.5): a change to an existing flag's meaning goes in the readme's "Changes from the Go versions".
- No dependencies: Zig's standard library only, built with the pinned official release (0.17.1). Scripts are bash.
- Never run a command that downloads or installs software without asking first.
- Never print, copy or commit a real password or a real vault's plaintext, even in a test; tests make their own.

## Layout

- `src/vault/`: the format, the `vault` module other packages import. No files, prompts or command line here.
- `src/cli/`: the command line (`parse.zig`, pflag's forms), what each command takes (`options.zig`) and the help (`usage.zig`).
- `src/Secrets.zig`: vault identities and the unlabeled password, as the Go avault resolved them.
- `src/commands/`: `encrypt`, `decrypt`, `random_text_encrypt`, `identity-list`. `src/mirror/`: `avault mirror`.
- `src/stdio.zig` is zfls's, by way of skein: use it, not `std.Io.File`'s, for the standard streams.
- Tests are in `_test/` folders; `src/_test/Fixture.zig` gives a temporary directory and a quiet `Context`.

## Git

- `main` and `dev`. Work goes on a branch from `dev` and reaches `dev` through a pull request; nothing blocks `dev` (its ruleset only forbids deleting it and force-pushing), and CI does not run for it. `main` only takes releases, through the standing pull request from `dev` to `main`, which emanspeaks merges; `main`'s ruleset requires the `CI` check.
- CI (`.github/workflows/ci.yml`) runs for that pull request (each merge into `dev` restarts it), for pushes to `main`, and by hand on any branch (`gh workflow run CI --ref BRANCH`). The checks run locally are what stands between a change and `dev`: say in the pull request which were run.
- A push to `main` whose `build.zig.zon` version has no tag yet, and which changes something a release ships (`changes.sh`; not the files of `no-ci.txt`, `docs-only.txt` or `ci-only.txt`), is released: CI tags it, publishes the binaries `targets.sh` builds, merges `main` into `dev` with the next patch version begun (`version.sh set`), and opens the next standing pull request. Never tag or publish by hand.
- On GitHub, agents act as the GitHub App Chasing Daylight Agent, never as emanspeaks: `GH_TOKEN="$(bash /c/scratch/github-apps/app-token.sh chasingdaylight)"` for `gh`, and `bash /c/scratch/github-apps/app-git.sh chasingdaylight <git arguments>` for git. Never print, copy or commit anything in `/c/scratch/github-apps/chasingdaylight/`. What the app cannot do stays with emanspeaks, merging `dev` into `main` among it.
- Signing is skein's (see the top of `ci.yml`): only a release and a run started by hand with `sign=true` sign, never a pull request, since signings are limited per month. The `SIGN_*` and `APPLE_*` configuration and the release GPG key are set on the repository; the signing identity trusts `main` only (and a test branch while a signing change is tried, removed after). The `sign-ci-setup` skill has the details.
- GitHub's macOS arm64 runners are sometimes not handed out for hours. The repository variables `MACOS_ARM64_RUNNER` (`macos-arm64`) and `MACOS_X64_RUNNER` (`macos-x64`) send the `Test macos-15` and `Test macos-15-intel` jobs to the self-hosted runners on emanspeaks's Mac minis (the chasingdaylight runner group `self-hosted-mac`), as zfls does; `false` or unset is off. Signing runs on GitHub's Intel runner (`macos-15-intel`) only: `codesign` fails on the self-hosted runners (`errSecInternalComponent`, a LaunchDaemon's user having no login session, even with `SessionCreate`), so it has no failover.
- Commit messages are one short line (about 50 characters), with no body.
- Before a commit, check `git diff --cached` and `git status` so that a commit takes only your own changes.

## Zig 0.17: what not to use

The standard library marks many older declarations deprecated in doc comments, and the compiler does not warn about them. Skein's and zfls's `CLAUDE.md` have the tables; the ones met here: `std.fs.path` is `std.Io.Dir.path`, `path.resolve` is `resolveAlloc`, `std.mem.indexOf*` is `std.mem.find*`, `std.fmt.allocPrint(a, ...)` is `a.print(...)`, `std.builtin` is `std.lang`, and the `**` array repetition is gone (`@splat`, or a loop).

## Style

- `.editorconfig` is authoritative. Zig: four spaces, as `zig fmt` writes them; everything else two.
- `const sysinfo = @import("builtin");`, never `builtin`. Every `@import` is a `const` near the top of the file.
- Files ideally under 500 lines, never over 1000, one per logical unit.
- Panics only for unrecoverable states; bad input is an error. A command reports a failure once, with `Context.fail`, and returns `error.Reported`.
- Comments sparse and terse, no em dashes, American English.
- Markdown: one line per paragraph or list item, no hard wraps; no markdownlint warnings.

## Checks before a pull request

`zig build test`, `zig fmt --check build build.zig build.zig.zon src`, and `bash .github/workflows/targets.sh build out` (every release platform compiles). CI runs the tests on Linux, macOS and Windows.
