/*
 * lsof_procfs_main.c - file-input target for liblsof's /proc text parsers.
 *
 * lsof learns everything about processes and sockets by parsing text files
 * under /proc, several fields of which unprivileged users control (unix
 * socket paths in net/unix, command names in <pid>/stat, file paths in
 * <pid>/maps, ...). This target feeds those files from the input: it runs
 * the public liblsof API (lsof_new, lsof_select_pid on its own pid,
 * lsof_freeze, lsof_gather) once, and every stream lsof fopen()s for reading
 * under /proc is served from the input instead of the kernel:
 *   lib/dialects/linux/dproc.c  <pid>/stat (read_id_stat), <pid>/maps
 *                               (process_proc_map), <pid>/fdinfo/<fd>
 *                               (get_fdinfo)
 *   lib/dialects/linux/dsock.c  net/{tcp,tcp6,udp,udp6,udplite,udplite6,raw,
 *                               raw6,unix,netlink,packet,icmp,ipx,ax25,
 *                               sockstat,sockstat6,sctp/...} (get_* readers)
 *   lib/dialects/linux/dmnt.c   mounts (readmnt)
 *   lib/dialects/linux/dnode.c  locks (get_locks)
 *
 * Input: a sequence of sections. A section starts with a header line
 * "%%<name>" at the start of the input or of a line; its content is every
 * byte up to the next header. <name> is the path below /proc, with this
 * process's pid written as "PID": "%%PID/stat", "%%PID/maps",
 * "%%PID/fdinfo/100", "%%net/unix", "%%net/tcp", "%%mounts", "%%locks".
 * In a content, "$0".."$5" stand for the inode numbers of the harness's own
 * sockets (0 unix, 1 tcp, 2 udp, 3 tcp6, 4 udp6, 5 netlink, dup2()ed to
 * descriptors 100..105), and "$P" for this process's pid, so an input can
 * describe the process and sockets lsof finds in /proc and reach the
 * matching code (read_id_stat() requires <pid>/stat to start with the pid). A /proc file the input does
 * not name reads as empty, so the result depends only on the input and on
 * this process's own descriptor table (/proc/<pid>/fd links, stat(): live).
 *
 * Environment mocks, no lsof code is replaced:
 *   fopen()/fopen64() of a "/proc/..." path for reading -> fmemopen() of the
 *     input's section (or an empty stream); every other fopen() -> libc.
 *   opendir("/proc") -> opendir("/proc/self/task"), as in lsof_cli_main.c:
 *     lsof walks only this process instead of every process on the host.
 * One input per process (Mayhem runs the binary per input): liblsof keeps
 * static state across contexts (dsock.c process_proc_sock's `prp`), so a
 * second gather in the same process would read a freed buffer.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <linux/netlink.h>
#include <unistd.h>

#include "lsof.h"

#define MAX_INPUT (256 * 1024)
#define MAX_SECTIONS 64
#define NSOCK 6
#define SOCK_FD0 100

struct section {
    const char *name;
    char *data;
    size_t len;
};

static struct section sections[MAX_SECTIONS];
static int nsections;
static char mypid[32];

typedef FILE *(*fopen_fn)(const char *, const char *);

static FILE *real_fopen_call(const char *sym, const char *p, const char *m) {
    fopen_fn fn = (fopen_fn)dlsym(RTLD_NEXT, sym);
    return fn ? fn(p, m) : NULL;
}

/* "/proc/<mypid>/fd/3" -> "PID/fd/3"; "/proc/self/x" -> "PID/x". */
static void proc_key(const char *p, char *out, size_t outl) {
    const char *s = p + strlen("/proc/");
    size_t o = 0;
    while (*s && o + 1 < outl) {
        const char *e = strchr(s, '/');
        size_t cl = e ? (size_t)(e - s) : strlen(s);
        const char *comp = s;
        size_t compl = cl;
        if ((cl == strlen(mypid) && !strncmp(s, mypid, cl)) ||
            (cl == 4 && !strncmp(s, "self", 4))) {
            comp = "PID";
            compl = 3;
        }
        if (o + compl + 2 >= outl)
            break;
        memcpy(out + o, comp, compl);
        o += compl;
        s += cl;
        if (*s == '/') {
            out[o++] = '/';
            s++;
        }
    }
    out[o] = '\0';
}

static FILE *proc_stream(const char *p, const char *m, const char *sym) {
    if (!p || strncmp(p, "/proc/", 6) || !m || m[0] != 'r' || strchr(m, '+'))
        return real_fopen_call(sym, p, m);
    char key[4096];
    proc_key(p, key, sizeof(key));
    for (int i = nsections - 1; i >= 0; i--) {
        if (strcmp(sections[i].name, key) == 0 && sections[i].len)
            return fmemopen(sections[i].data, sections[i].len, "r");
    }
    return real_fopen_call(sym, "/dev/null", "r");
}

FILE *fopen(const char *p, const char *m) { return proc_stream(p, m, "fopen"); }
FILE *fopen64(const char *p, const char *m) { return proc_stream(p, m, "fopen64"); }

DIR *opendir(const char *name) {
    static DIR *(*real_opendir)(const char *);
    if (!real_opendir)
        real_opendir = (DIR * (*)(const char *)) dlsym(RTLD_NEXT, "opendir");
    if (name && strcmp(name, "/proc") == 0)
        return real_opendir("/proc/self/task");
    return real_opendir(name);
}

/* Open the harness's sockets at fixed descriptors; return their inodes. */
static void open_sockets(unsigned long ino[NSOCK]) {
    int fds[NSOCK];
    int sp[2];
    fds[0] = socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0 ? sp[0] : -1;
    fds[1] = socket(AF_INET, SOCK_STREAM, 0);
    fds[2] = socket(AF_INET, SOCK_DGRAM, 0);
    fds[3] = socket(AF_INET6, SOCK_STREAM, 0);
    fds[4] = socket(AF_INET6, SOCK_DGRAM, 0);
    fds[5] = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    for (int i = 0; i < NSOCK; i++) {
        struct stat sb;
        ino[i] = 0;
        if (fds[i] < 0)
            continue;
        if (dup2(fds[i], SOCK_FD0 + i) == SOCK_FD0 + i && fds[i] != SOCK_FD0 + i)
            close(fds[i]);
        if (fstat(SOCK_FD0 + i, &sb) == 0)
            ino[i] = (unsigned long)sb.st_ino;
    }
}

/* Copy a section's content, expanding "$0".."$5" to socket inodes, "$P" to the pid. */
static char *expand(const char *s, size_t n, const unsigned long ino[NSOCK], size_t *outl) {
    char *out = malloc(n * 20 / 2 + n + 1);
    size_t o = 0;
    if (!out)
        exit(2);
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '$' && i + 1 < n && s[i + 1] >= '0' && s[i + 1] < '0' + NSOCK) {
            o += (size_t)sprintf(out + o, "%lu", ino[s[i + 1] - '0']);
            i++;
        } else if (s[i] == '$' && i + 1 < n && s[i + 1] == 'P') {
            o += (size_t)sprintf(out + o, "%s", mypid);
            i++;
        } else {
            out[o++] = s[i];
        }
    }
    out[o] = '\0';
    *outl = o;
    return out;
}

static void parse_sections(char *buf, size_t n, const unsigned long ino[NSOCK]) {
    size_t i = 0;
    while (i + 1 < n && nsections < MAX_SECTIONS) {
        /* Find a header at i (start of input or after a newline). */
        if (!(buf[i] == '%' && buf[i + 1] == '%' && (i == 0 || buf[i - 1] == '\n'))) {
            i++;
            continue;
        }
        size_t ns = i + 2;
        size_t ne = ns;
        while (ne < n && buf[ne] != '\n')
            ne++;
        size_t cs = ne < n ? ne + 1 : n;
        size_t ce = cs;
        while (ce < n && !(ce + 1 < n && buf[ce] == '%' && buf[ce + 1] == '%' &&
                           buf[ce - 1] == '\n'))
            ce++;
        struct section *sec = &sections[nsections++];
        sec->name = strndup(buf + ns, ne - ns);
        sec->data = expand(buf + cs, ce - cs, ino, &sec->len);
        if (!sec->name)
            exit(2);
        i = ce;
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <input-file>\n", argv[0]);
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

    snprintf(mypid, sizeof(mypid), "%d", (int)getpid());
    unsigned long ino[NSOCK];
    open_sockets(ino);
    parse_sections(buf, n, ino);

    FILE *sink = fopen("/dev/null", "w");
    struct lsof_context *ctx = lsof_new();
    if (!ctx)
        return 2;
    lsof_set_output_stream(ctx, sink, "lsof-procfs", 1);
    lsof_avoid_forking(ctx, 1);
    lsof_logic_and(ctx);
    lsof_select_pid(ctx, (uint32_t)getpid(), 0);

    struct lsof_result *result = NULL;
    if (lsof_freeze(ctx) == LSOF_SUCCESS && lsof_gather(ctx, &result) == LSOF_SUCCESS)
        lsof_free_result(result);
    lsof_destroy(ctx);
    return 0;
}
