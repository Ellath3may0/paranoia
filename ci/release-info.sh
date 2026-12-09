#!/bin/sh
# Decides whether a push releases, and writes the release notes. Used by .github/workflows/release.yml.
# Usage: ci/release-info.sh <commit before the push, or empty> <notes file to write>
# Prints version=X.Y.Z and release=true|false (GitHub output format). release is true when the package
# version differs from the one at <before> (or <before> is empty, for a manual run) and tag vX.Y.Z does not
# exist. Fails if a release is due but CHANGELOG.md has no "## [X.Y.Z]" section.
set -eu
pkg_version() { sed -n '/^\[package\]/,/^\[/s/^version *= *"\([^"]*\)".*/\1/p' | head -1; }
before=${1:-}
notes=$2
version=$(pkg_version < Cargo.toml)
[ -n "$version" ] || { echo "no version in Cargo.toml's [package] section" >&2; exit 1; }
echo "version=$version"
release=true
if [ -n "$before" ] && ! printf '%s' "$before" | grep -qx '0*'; then
  old=$(git show "$before:Cargo.toml" 2>/dev/null | pkg_version || true)
  if [ "$old" = "$version" ]; then echo "version unchanged ($version)" >&2; release=false; fi
fi
if git rev-parse -q --verify "refs/tags/v$version" >/dev/null; then echo "tag v$version already exists" >&2; release=false; fi
echo "release=$release"
[ "$release" = true ] || exit 0
# the CHANGELOG section for this version, without its heading, up to the next version heading
awk -v h="## [$version]" 'index($0, h) == 1 { on = 1; next } on && /^## \[/ { exit } on' CHANGELOG.md > "$notes"
if ! grep -q '[^[:space:]]' "$notes"; then
  echo "CHANGELOG.md has no entries under '## [$version]': move them out of [Unreleased] first (see CONTRIBUTING.md, Releases)" >&2
  exit 1
fi
