#!/bin/sh
# Build static musl binary, tarball (keeps +x), .deb and SHA256SUMS in dist/. Usage: ./build.sh
set -eu
cd "$(dirname "$0")"
rustup target add x86_64-unknown-linux-musl
cargo build --release
BIN=target/x86_64-unknown-linux-musl/release/paranoia
mkdir -p dist
cp "$BIN" dist/paranoia && chmod 755 dist/paranoia
tar -C dist -czf dist/paranoia.tar.gz paranoia      # tar keeps mode bits: tar xzf && sudo ./paranoia
command -v cargo-deb >/dev/null || cargo install cargo-deb
deb=$(cargo deb --no-build --target x86_64-unknown-linux-musl --output dist/ | tail -1)
(cd dist && sha256sum paranoia paranoia.tar.gz "$(basename "$deb")" > SHA256SUMS) # after the .deb, so it is covered
echo "Artifacts in dist/."
