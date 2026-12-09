#!/bin/sh
# Run the three CI jobs (.github/workflows/ci.yml) in a Docker container, on any system with Docker.
# Usage: ./ci-docker.sh
# Checks the working tree as it is, uncommitted changes included. The tree is copied into the container, so
# nothing here is written to (target/ stays untouched). Builds are cached in the volumes paranoia-cargo-registry,
# paranoia-target and paranoia-target-test; remove those with `docker volume rm` to start clean.
set -eu
cd "$(dirname "$0")"
here=$(pwd -W 2>/dev/null || pwd) # Git Bash on Windows: Docker needs C:/... rather than /c/...
export MSYS_NO_PATHCONV=1         # and Git Bash must not rewrite the container paths below

docker build -q -t paranoia-ci - >/dev/null <<'EOF'
FROM rust:1-bookworm
RUN rustup target add x86_64-unknown-linux-musl && rustup component add clippy
EOF

fail=0
tmp=$(mktemp)
docker run --rm -v "$here:/repo:ro" -e CARGO_TARGET_DIR=/target \
  -v paranoia-cargo-registry:/usr/local/cargo/registry -v paranoia-target:/target -v paranoia-target-test:/target-test \
  paranoia-ci bash -c '
set -u
mkdir -p /src && tar -C /repo --exclude=./target --exclude=./dist --exclude=./.git -cf - . | tar -C /src -xf - && cd /src
fail=0
step() { echo "== $1"; shift; if "$@"; then echo "   ok"; else echo "   FAILED"; fail=1; fi; }
step "Clippy (musl)" cargo clippy -q --all-targets -- -D warnings
step "Rustdoc (musl)" env RUSTDOCFLAGS="-D warnings" cargo doc -q --no-deps --document-private-items
step "Unit tests (host target)" env RUSTFLAGS="-C debuginfo=0" CARGO_TARGET_DIR=/target-test cargo test -q --target x86_64-unknown-linux-gnu
step "Release build (musl, static)" cargo build -q --release
bin=/target/x86_64-unknown-linux-musl/release/paranoia
step "Binary is static" sh -c "! ldd $bin 2>&1 | grep -q \"=>\""
step "Smoke test" sh -c "$bin --version && $bin --list-phases >/dev/null"
exit $fail
' || fail=1

# a full --no-apt --no-passwords run on each supported release, in its own throwaway container
for v in 22.04 24.04; do
  echo "== Full run (Ubuntu $v, --no-apt --no-passwords)"
  if docker run --rm -v "$here:/repo:ro" -v paranoia-target:/t:ro "ubuntu:$v" \
       sh /repo/ci/smoke-run.sh /t/x86_64-unknown-linux-musl/release/paranoia >/dev/null 2>"$tmp" ; then echo "   ok"
  else echo "   FAILED"; cat "$tmp"; fail=1; fi
done
rm -f "$tmp"
if [ $fail -eq 0 ]; then echo "All CI checks passed."; else echo "Some CI checks FAILED."; fi
exit $fail
