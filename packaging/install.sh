#!/bin/sh
# Usage: sudo sh packaging/install.sh [-- paranoia flags]
#        sudo PARANOIA_BIN=/path/to/paranoia sh packaging/install.sh [-- paranoia flags]
# Runs $PARANOIA_BIN, or the paranoia binary that sits next to this script, or /usr/sbin/paranoia.
# PARANOIA_BIN must be given on the sudo command line as above: sudo resets the environment, so a variable
# exported in your shell beforehand never reaches this script.
# No download, no checksum: you supply the binary.
set -eu
[ "$(id -u)" -eq 0 ] || { echo "run with sudo: sudo sh $0 (or sudo PARANOIA_BIN=/path/to/paranoia sh $0)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${PARANOIA_BIN:-}
if [ -z "$BIN" ]; then
  for c in "$HERE/paranoia" "$HERE/../paranoia" "$HERE/../dist/paranoia" /usr/sbin/paranoia; do
    if [ -f "$c" ]; then BIN=$c; break; fi
  done
fi
if [ -z "$BIN" ] || [ ! -f "$BIN" ]; then echo "paranoia binary not found. Pass its path on the sudo command line: sudo PARANOIA_BIN=/path/to/paranoia sh $0" >&2; exit 1; fi
T=$(mktemp -d /run/pa.XXXXXX); trap 'rm -rf "$T"' EXIT
cp "$BIN" "$T/paranoia"; chmod 755 "$T/paranoia"
if [ "${1:-}" = -- ]; then shift; fi
if [ -r /dev/tty ] && (: </dev/tty) 2>/dev/null; then
  "$T/paranoia" "$@" </dev/tty
else
  echo "no tty, running with --no-passwords" >&2
  "$T/paranoia" --no-passwords "$@"
fi
