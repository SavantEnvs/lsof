/*
 * lsof_cli_main.c - file-input wrapper that runs lsof's real main() on an
 * argument vector read from a file (one input per process: lsof keeps its
 * state in globals and leaves through exit()).
 *
 * src/main.c is compiled with -Dmain=lsof_main (mayhem/build.sh); this file
 * supplies the program's main().
 *
 * Input: the file is split on NUL and newline bytes into at most 64
 * arguments. They follow a fixed prefix that keeps one run bounded and
 * offline:  lsof -n -P -w -b -O -a -p <own pid> <arguments...>
 *   -n -P   no host/port name lookups (no DNS)
 *   -b      never call stat/lstat/readlink (on mount points at startup and
 *           on file paths): those go through a forked helper with a 15 s
 *           alarm, so one blocking mount in the fuzzing sandbox made every
 *           input exceed the per-exec timeout (Mayhem: "target did not
 *           terminate", 0 edges).
 *   -O      never fork: even with -b, lsof readlink()s every mount point
 *           at startup through doinchild() (lib/misc.c), which forks a
 *           helper process guarded by a 15 s alarm. With -O doinchild()
 *           calls the function in-process. Without it Mayhem still
 *           reported "target did not terminate" on every input (0 edges).
 *   -a -p   AND the selections with this process, so /proc of one process
 *           is listed rather than every process on the host
 * -p alone does not stop lsof from reading every /proc/<pid>/stat on the
 * host (lib/dialects/linux/dproc.c walks readdir("/proc") and filters
 * afterwards). On a busy fuzzing host that walk made every input exceed the
 * per-exec timeout (Mayhem sanity: "Your target timed out", 0 edges), and
 * it made each run depend on other processes. So this file interposes
 * opendir(): opendir("/proc") opens /proc/self/task instead, whose entries
 * are this process's thread ids -- for this single-threaded program just
 * its own pid. lsof then reads /proc/<own pid>/... as usual and sees no
 * other process. All other opendir() calls go to libc. This mocks the
 * environment (which processes exist); no lsof code is replaced.
 * closefrom() and syscall() are interposed the same way. At startup lsof
 * closes every inherited descriptor above 2: src/main.c closefrom_shim(ctx, 3)
 * -> lib/misc.c closefrom(3) (HAS_CLOSEFROM), else
 * syscall(SYS_close_range, 3, MaxFd - 1, 0), else each entry of
 * /proc/self/fd. A fuzzer
 * that runs the target out of process can hand it descriptors of its own;
 * closing them cut Mayhem off from this target, which never reported back on
 * any run ("Your target did not terminate", 0 edges), while the in-process
 * fuzz_liblsof, which never closes descriptors, ran fine. Locally an input
 * finishes in ~20 ms. So closefrom(3) and close_range() from descriptor 3
 * return without closing anything (the inherited descriptors stay open and lsof
 * simply lists them among this process's files); every other syscall() goes
 * to libc unchanged.
 * Repeat mode (-r/+r, also inside clusters such as -nr5) would never end on
 * its own: lsof gathers, prints, then sleep()s and starts over, until it is
 * killed. sleep() is called nowhere else in lsof (src/main.c, the end of the
 * repeat loop), so this file interposes it: the first call -- the first
 * pass has been gathered and printed -- flushes stdout and ends the process
 * with exit(0), the way a user ends repeat mode. The repeat options are
 * therefore passed to lsof unchanged, and so are clusters that merely
 * contain an 'r' inside an option argument (-uroot, -dcwd,rtd, -Fpcr, ...).
 * Two '+' option families are still removed: an argument starting with '+'
 * that contains 'd' or 'D' (+d/+D recursive directory walk) or 'O' (+O
 * re-enables forking, see -O). lsof's own GetOpt only treats arguments that
 * start with '-' or '+' as options, so this filter sees exactly what it does.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <stdarg.h>
#include <sys/syscall.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int lsof_main(int argc, char *argv[]);

DIR *opendir(const char *name) {
    static DIR *(*real_opendir)(const char *);
    if (!real_opendir)
        real_opendir = (DIR * (*)(const char *)) dlsym(RTLD_NEXT, "opendir");
    if (name && strcmp(name, "/proc") == 0)
        return real_opendir("/proc/self/task");
    return real_opendir(name);
}

void closefrom(int lowfd) {
    static void (*real_closefrom)(int);
    if (lowfd == 3)
        return;
    if (!real_closefrom)
        real_closefrom = (void (*)(int))dlsym(RTLD_NEXT, "closefrom");
    real_closefrom(lowfd);
}

long syscall(long number, ...) {
    static long (*real_syscall)(long, ...);
    va_list ap;
    long a[6];
    va_start(ap, number);
    for (int i = 0; i < 6; i++)
        a[i] = va_arg(ap, long);
    va_end(ap);
#ifdef SYS_close_range
    if (number == SYS_close_range && a[0] == 3)
        return 0;
#endif
    if (!real_syscall)
        real_syscall = (long (*)(long, ...))dlsym(RTLD_NEXT, "syscall");
    return real_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
}

#define MAX_ARGS 64
#define MAX_INPUT (64 * 1024)

static int dropped(const char *a) {
    return a[0] == '+' && strpbrk(a + 1, "dDO") != NULL;
}

unsigned int sleep(unsigned int seconds) {
    (void)seconds;
    fflush(stdout);
    exit(0);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <argv-file>\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        perror(argv[1]);
        return 2;
    }
    char *buf = malloc(MAX_INPUT + 1);
    if (!buf)
        return 2;
    size_t n = fread(buf, 1, MAX_INPUT, f);
    fclose(f);
    buf[n] = '\0';

    static char pidbuf[32];
    snprintf(pidbuf, sizeof(pidbuf), "%d", (int)getpid());
    char *prefix[] = {"lsof", "-n", "-P", "-w", "-b", "-O", "-a", "-p", pidbuf};
    int np = (int)(sizeof(prefix) / sizeof(prefix[0]));

    char **av = calloc(np + MAX_ARGS + 1, sizeof(char *));
    if (!av)
        return 2;
    int ac = 0;
    for (int i = 0; i < np; i++)
        av[ac++] = prefix[i];

    size_t start = 0;
    int nargs = 0;
    for (size_t i = 0; i <= n && nargs < MAX_ARGS; i++) {
        if (i == n || buf[i] == '\0' || buf[i] == '\n') {
            buf[i] = '\0';
            char *a = buf + start;
            start = i + 1;
            if (i == n && *a == '\0')
                break; /* no trailing empty argument */
            nargs++;
            if (!dropped(a))
                av[ac++] = a;
        }
    }
    av[ac] = NULL;
    return lsof_main(ac, av);
}
