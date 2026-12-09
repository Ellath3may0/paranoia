# Contributing

Notes for working on paranoia. Read [docs/architecture.md](docs/architecture.md) first for how the pieces fit.

## Setup

Rust toolchain with the musl target:

```bash
rustup target add x86_64-unknown-linux-musl
cargo check          # .cargo/config.toml selects the musl target
cargo doc --no-deps --document-private-items --open
```

The tool only runs on Linux, but `cargo check` and `cargo doc` work from other systems as long as the musl
target is installed. On Windows, make sure `cargo` and `rustc` come from the same rustup toolchain. A
standalone Rust install earlier on `PATH` will not see the rustup targets and fails with
`can't find crate for core`.

Do not run the tool on your own machine. It changes networking, passwords, the firewall, schedulers, mounts
and packages. Use a throwaway VM and take a snapshot first:

```bash
sudo ./paranoia --no-apt --no-passwords     # first run: no package or password changes
```

## Branches and commits

- Branch names use a type prefix: `feat/…`, `fix/…`, `perf/…`, `refactor/…`, `docs/…`, `chore/…`.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/): `type(scope): summary`.
  - Types: `feat`, `fix`, `perf`, `refactor`, `docs`, `test`, `build`, `ci`, `chore`.
  - Scope is the module that changed, such as `runner`, `sched`, `bootloader`, `cmd`, `apt`.
  - Use the body to say *why*, especially for anything that changes what the tool does to a machine.
- Keep commits focused. A behaviour change and a refactor belong in separate commits.

### Workflow: branch, commits, merge, delete

Every change goes through its own short-lived branch. Nothing is committed to `main` directly.

1. Start from an up-to-date `main` and create one branch per fix or feature:
   `git switch main && git pull --ff-only && git switch -c fix/<what>`.
2. Commit the work to that branch, following the commit rules above.
3. Run the checks in [Before you commit](#before-you-commit) on the branch. Every CI job must pass.
4. Merge into `main` with a merge commit, so the history keeps one `Merge branch '…'` commit per change:
   `git switch main && git merge --no-ff fix/<what>`.
5. Delete the branch as soon as it is merged: `git branch -d fix/<what>`, and
   `git push origin --delete fix/<what>` if it was pushed.

Do not leave stale branches behind. A branch whose work is merged or abandoned is deleted, so the branch list
only ever shows work in progress.

## Code layout rules

- Respect the layers in `src/lib.rs`. `steps` may use `system`, `infra`, `ctx` and `config`. `infra` must not
  use `steps`, `engine` or `cli`.
- Steps are plain functions: `fn(&Ctx) -> Result<(), String>`.
- Never call a program with `std::process::Command` directly. Use `infra::cmd` so you get the absolute path,
  the cleared environment, the timeout and the logging. The one exception is `process::elevate`, which
  `exec`s sudo or pkexec in place of the current process. There is no child to time out or log, and layer 0
  cannot use `infra`.
- Never trust `PATH`, the environment, or a file just because root can read it.
- Anything that can wait on a daemon, a lock or the network needs an explicit timeout (`cmd::run_t`).
- Write files that matter with `infra::util::write_file`, which clears immutable flags and renames atomically.
- A helper thread inside a step calls `vlog::begin(<step>)`, ends with `vlog::end_helper()`, and the step folds
  its log in with `vlog::merge`.
- Only Ubuntu 22.04 is supported. Behaviour that depends on the kernel must work on both 22.04 kernel lines
  (5.15 and the 6.8 HWE kernel); mark sysctl keys that only one of them has as optional (`-` prefix).
- Constants that describe a site (addresses, ports, package lists, paths) belong in `src/config.rs`.

## Adding a step

1. Create `src/steps/<name>.rs` with a `pub fn run(c: &Ctx) -> Result<(), String>` and a `//!` header saying
   what it does, what it touches and whether it needs apt.
2. Declare it in `src/steps/mod.rs` (and add it to the table in that file's docs).
3. Register it in `src/engine/registry.rs` with its `after` list. Set `apt` to `true` only if the step calls
   apt for most of its run. The apt lock is taken per call anyway.
4. Map it to a phase in `src/engine/phases.rs` (`of`) and give it a description and time estimate in
   `engine::runner::meta`.
5. Honour `--no-apt`: when `c.no_pkg` is set, call `c.report_only(...)` instead of changing packages.
6. Use `c.warn(...)` for findings, `Err(...)` only when the step could not do its job.
7. Update the graph in `docs/architecture.md` if the dependencies changed.

## Documentation

- `src/lib.rs` has `#![warn(missing_docs)]`. Every public item needs a `///` comment, and every module a `//!`
  header. Document private items too when their behaviour is not obvious, including the security reason for a
  check.
- Describe side effects: files written, commands run, services touched, global state.
- Check the docs build cleanly before you commit:

  ```bash
  RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items
  ```
- Prose docs live in `README.md` (user view), `docs/` (design) and `ROADMAP.md` (plans and decisions).

## Tests

The crate uses Unix-only APIs, so tests only run on Linux. On Windows or macOS, run them in Docker (see
[Running the checks in Docker](#running-the-checks-in-docker)). The repository's `.cargo/config.toml` selects
the musl target and static linking, so override both when you run tests with the host toolchain:

```bash
RUSTFLAGS='-C debuginfo=0' cargo test --target x86_64-unknown-linux-gnu
```

`engine::registry` has tests that validate the real step graph, so a step with a misspelled prerequisite or a
cycle fails `cargo test` instead of hanging a run. Add a test next to any pure logic you write. Logic that
reads files or the clock is easier to test if the decision is split into a pure function (see
`system::boot::choose_copy` and `stamp_signs`).

Beyond unit tests, CI runs the release build end to end (`ci/smoke-run.sh`): `--no-apt --no-passwords` in a
throwaway, unprivileged Ubuntu 22.04 container. It fails on a non-zero exit, a phase that never ran, a missing
report or log, a panic, or a release warning. Never run that script outside a container; it refuses to.

## Before you commit

```bash
cargo clippy --all-targets -- -D warnings
cargo test --target x86_64-unknown-linux-gnu    # on Linux, see above
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items
```

These are the same checks CI runs (`.github/workflows/ci.yml`): clippy and rustdoc on the musl target, unit tests
on the host target, a static musl release build with a `--version` smoke test, and a full
`--no-apt --no-passwords` run of that build in a throwaway Ubuntu 22.04 container
([`ci/smoke-run.sh`](ci/smoke-run.sh)). The full run checks only that every phase runs and the run ends cleanly:
a container has no systemd, kernel modules or writable sysctls, so many steps report failures there by design.
A pull request needs every job green.

### Running the checks in Docker

`./ci-docker.sh` runs the CI jobs in Linux containers, the full runs included. It works the same on Linux, macOS and Windows
(Git Bash, with Docker Desktop running), and it is the way to run the tests off Linux:

```bash
./ci-docker.sh       # prints ok or FAILED per check, exits non-zero if any check failed
```

- It checks the working tree as it is, uncommitted changes included. The tree is copied into the container,
  so the script never writes to your checkout or its `target/`.
- The image (`paranoia-ci`) is `rust:1-bookworm` with the musl target and clippy added, close to the
  `ubuntu-latest` + stable toolchain that CI uses. The script rebuilds it on each run, which is quick once
  cached.
- Builds are cached in the Docker volumes `paranoia-cargo-registry`, `paranoia-target` and
  `paranoia-target-test`. To start clean, run `docker volume rm` on those three volumes.
- Run the script on the branch before you merge it, as step 3 of the workflow above asks.

`cargo fmt` is deliberately not enforced. The code uses a dense one-statement-per-line style that rustfmt
would rewrite wholesale, so match the surrounding code instead.

## Releases

Releases are published by `.github/workflows/release.yml`. On the release branch:

1. Bump `version` in `Cargo.toml` (this also updates `Cargo.lock`).
2. Move the entries under `## [Unreleased]` in `CHANGELOG.md` to a new `## [X.Y.Z] - YYYY-MM-DD` heading. That
   section becomes the release notes, and the release fails if it is missing or empty.
3. Merge to `main` and push. When a push changes the version, the workflow runs every CI job, builds with
   `./build.sh`, tags the commit `vX.Y.Z` and publishes a GitHub release with the binary, the tarball, the
   `.deb` and `SHA256SUMS`. Do not tag by hand: an existing tag means the version is skipped.

A `Cargo.toml` change that keeps the version releases nothing. To release the current version if it was never
tagged, run the workflow by hand (Actions, Release, Run workflow). `ci/release-info.sh` makes the decision and
can be run locally: `sh ci/release-info.sh <commit before the change> notes.md`.

Then run the changed behaviour on a VM and look at `verbose.log` in `/run/paranoia`. The `slow:` lines show
where time went.
