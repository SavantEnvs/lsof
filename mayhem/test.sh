#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Upstream's own suite (`make check`): tests/case-*.bash, lib/dialects/linux/tests/case-*.bash and
# the tests/LT* programs. Each runs the ./lsof that mayhem/build.sh built with normal flags against
# helper processes it starts and asserts what lsof reports (pids, fds, pipe/pty endpoints, field and
# JSON output, exit statuses). Tests that need something a container lacks (IPv6, NFS, ...) SKIP.
B="$SRC/mayhem/build-test"
if [ ! -x "$B/lsof" ] || [ ! -f "$B/Makefile" ]; then
  echo "mayhem/test.sh: $B/lsof missing — run mayhem/build.sh first" >&2
  emit_ctrf "automake-check" 0 1 0
  exit 1
fi
rm -f "$B/test-suite.log"
# check-TESTS only RUNS the suite; build.sh already built lsof and every check program.
make -C "$B" -k check-TESTS >/dev/null 2>&1
log="$B/test-suite.log"
if [ ! -f "$log" ]; then
  echo "mayhem/test.sh: no $log produced" >&2
  emit_ctrf "automake-check" 0 1 0
  exit 1
fi
cnt() { sed -n "s/^# $1: *\([0-9]*\)$/\1/p" "$log" | head -1; }
pass=$(cnt PASS); fail=$(cnt FAIL); skip=$(cnt SKIP); xfail=$(cnt XFAIL); xpass=$(cnt XPASS); err=$(cnt ERROR)
pass=${pass:-0}; fail=${fail:-0}; skip=${skip:-0}; xfail=${xfail:-0}; xpass=${xpass:-0}; err=${err:-0}
sed -n '1,/^# ERROR/p' "$log"
grep -E '^(FAIL|ERROR|XPASS)' "$log" || true
# An empty run is a broken suite, not a pass.
[ "$pass" -gt 0 ] || err=$(( err + 1 ))
emit_ctrf "automake-check" $(( pass + xfail )) $(( fail + xpass + err )) "$skip"
