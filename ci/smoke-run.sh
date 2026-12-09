#!/bin/sh
# Full run of `paranoia --no-apt --no-passwords` inside a throwaway, unprivileged Ubuntu container.
# Usage (from the repo root): docker run --rm -v "$PWD:/repo:ro" -v <dir with the binary>:/bin-in:ro \
#   ubuntu:22.04 sh /repo/ci/smoke-run.sh /bin-in/paranoia
# Never run it on a real machine: it changes the system it runs on. It checks only that every phase runs and
# the run ends cleanly, not what the steps did: a container has no systemd, no kernel modules and read-only
# sysctls, so many steps report failures there by design. The container's bind-mounted /etc/hosts always
# raises a preflight finding, so the "Enter passwords anyway?" prompt is answered through a pseudo-terminal.
set -u
[ -f /.dockerenv ] || { echo "smoke-run.sh: refusing to run outside a container"; exit 2; }
cp "$1" /usr/local/bin/paranoia && chmod 755 /usr/local/bin/paranoia && cd /root || exit 2  # artifacts lose the x bit
d=/root/smoke  # not /tmp: the run cleans it
mkdir -p $d
# One "y", then keep the terminal's input open without writing more: a flood (yes y) fills the pty's input
# buffer, script blocks on it, stops draining the output, and paranoia blocks writing its progress bar.
mkfifo $d/in
(printf 'y\n'; exec sleep 1000) > $d/in &
feeder=$!
timeout 900 script -qec "paranoia --no-apt --no-passwords --verbose" /dev/null < $d/in > $d/out.txt 2>&1
rc=$?
kill $feeder 2>/dev/null
fail=0
check() { if eval "$2"; then echo "   ok: $1"; else echo "   FAILED: $1" >&2; fail=1; fi; }
. /etc/os-release
echo "-- smoke run on Ubuntu $VERSION_ID (exit $rc)"
check "exit status 0" '[ $rc -eq 0 ]'
check "every phase ran" 'grep -q "Phase 9/9 finish" $d/out.txt'
check "no release warning" '! grep -q "RELEASE:" /run/paranoia/final_report.txt'
check "final report written" '[ -s /run/paranoia/final_report.txt ]'
check "logs written" '[ -s $d/out.txt ] && [ -s /run/paranoia/main.log ] && [ -s /run/paranoia/verbose.log ]'
check "no panic" '! cat $d/out.txt /run/paranoia/main.log /run/paranoia/verbose.log 2>/dev/null | grep -qi panicked'
if [ $fail -ne 0 ]; then { echo "-- last 40 lines of output:"; tr -d "\r" < $d/out.txt | tail -40; } >&2; fi
exit $fail
