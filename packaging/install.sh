#!/bin/sh
# Usage: sudo sh packaging/install.sh [-- paranoia flags]
# Runs the paranoia binary that sits next to this script, or $PARANOIA_BIN, or /usr/sbin/paranoia.
# No download, no checksum: you supply the binary.
set -eu
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${PARANOIA_BIN:-}
if [ -z "$BIN" ]; then
  for c in "$HERE/paranoia" "$HERE/../paranoia" "$HERE/../dist/paranoia" /usr/sbin/paranoia; do
    if [ -f "$c" ]; then BIN=$c; break; fi
  done
fi
if [ -z "$BIN" ] || [ ! -f "$BIN" ]; then echo "paranoia binary not found, set PARANOIA_BIN=/path/to/paranoia" >&2; exit 1; fi
T=$(mktemp -d /run/pa.XXXXXX); trap 'rm -rf "$T"' EXIT
cp "$BIN" "$T/paranoia"; chmod 755 "$T/paranoia"
if [ "${1:-}" = -- ]; then shift; fi
if [ -r /dev/tty ] && (: </dev/tty) 2>/dev/null; then
  "$T/paranoia" "$@" </dev/tty
else
  echo "no tty, running with --no-passwords" >&2
  "$T/paranoia" --no-passwords "$@"
fi
