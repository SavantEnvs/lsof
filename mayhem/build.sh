#!/usr/bin/env bash
#
# mayhem/build.sh — build lsof's fuzz targets and its functional test suite.
#
# Runs in the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem; re-runnable and offline
# (autotools only, no fetches). Three independent out-of-tree builds of the same source, each in a
# gitignored directory under mayhem/ (mayhem/.gitignore):
#   mayhem/build-test     project's NORMAL flags: ./lsof + the check programs that mayhem/test.sh runs
#   mayhem/build-libfuzz  liblsof.a with $SANITIZER_FLAGS for the libFuzzer target fuzz_liblsof
#   mayhem/build-cli      the lsof CLI with $SANITIZER_FLAGS, main() renamed to lsof_main and linked
#                         with mayhem/harnesses/lsof_cli_main.c -> /mayhem/lsof-cli (a raw file-input
#                         target: Mayhem measures its coverage itself, no AFL forkserver)
# and, from the build-cli tree's liblsof.a, /mayhem/lsof-procfs (mayhem/harnesses/lsof_procfs_main.c,
# a raw file-input target that serves lsof's /proc text files from the input).
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
M="$SRC/mayhem"

# Generate the autotools build system (configure, Makefile.in, ...; all gitignored upstream).
[ -x configure ] && [ -f Makefile.in ] || autoreconf -fi

# configure_in <dir> <configure args...>: configure once; a re-run reuses the configured tree.
configure_in() {
  local dir="$1"; shift
  mkdir -p "$dir"
  if [ ! -f "$dir/Makefile" ]; then
    (cd "$dir" && "$SRC/configure" --disable-shared --disable-manpages "$@")
  fi
}

# 1) Test suite, project's normal flags (oracle build, independent of the sanitized ones).
configure_in "$M/build-test" CC="$CC" CFLAGS="-O2 -g $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS"
make -C "$M/build-test" -j"$MAYHEM_JOBS"
make -C "$M/build-test" -j"$MAYHEM_JOBS" check TESTS=   # builds check_PROGRAMS, runs nothing

# LeakSanitizer off at build time (SPEC §6.2 item 15).
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$M/lsan_off.cc" -o "$M/build-lsan_off.o"

# 2) liblsof (sanitized + coverage-instrumented) and the libFuzzer harness on its public API.
configure_in "$M/build-libfuzz" CC="$CC" CFLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
make -C "$M/build-libfuzz" -j"$MAYHEM_JOBS" liblsof.la
$CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE -I"$SRC/include" \
  "$M/harnesses/fuzz_liblsof.c" "$M/build-libfuzz/.libs/liblsof.a" "$M/build-lsan_off.o" \
  -o "$SRC/fuzz_liblsof"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -I"$SRC/include" "$STANDALONE_FUZZ_MAIN" \
  "$M/harnesses/fuzz_liblsof.c" "$M/build-libfuzz/.libs/liblsof.a" "$M/build-lsan_off.o" \
  -o "$SRC/fuzz_liblsof-standalone"

# 3) The lsof CLI, sanitized, fed its argv from a file (one run per process: lsof exit()s).
configure_in "$M/build-cli" CC="$CC" CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$M/harnesses/lsof_cli_main.c" -o "$M/build-cli/lsof_cli_main.o"
cli_libs="$(sed -n 's/^LIBS = //p' "$M/build-cli/Makefile")"
make -C "$M/build-cli" -j"$MAYHEM_JOBS" lsof CPPFLAGS="-Dmain=lsof_main" \
  LIBS="$M/build-cli/lsof_cli_main.o $M/build-lsan_off.o $cli_libs"
cp -f "$M/build-cli/lsof" "$SRC/lsof-cli"

# 4) liblsof's /proc text parsers fed from the input (mayhem/harnesses/lsof_procfs_main.c): the same
#    sanitized tree as the CLI, its liblsof.a linked into a file-input program -> /mayhem/lsof-procfs.
make -C "$M/build-cli" -j"$MAYHEM_JOBS" liblsof.la
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -I"$SRC/include" "$M/harnesses/lsof_procfs_main.c" \
  "$M/build-cli/.libs/liblsof.a" "$M/build-lsan_off.o" -ldl -o "$SRC/lsof-procfs"

ls -l "$SRC/fuzz_liblsof" "$SRC/fuzz_liblsof-standalone" "$SRC/lsof-cli" "$SRC/lsof-procfs" "$M/build-test/lsof"
