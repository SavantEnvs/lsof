/*
 * fuzz_liblsof.c - libFuzzer harness for the public liblsof selection API
 * (include/lsof.h): lsof_select_process / lsof_select_process_regex /
 * lsof_select_login / lsof_select_uid / lsof_select_pid / lsof_select_pgid,
 * then lsof_freeze + lsof_gather + lsof_free_result + lsof_destroy.
 *
 * Input: a sequence of records `<op byte><string>\0`. The low 3 bits of the
 * op byte pick the API call, bit 3 is the `exclude` flag. Every input runs
 * on a fresh lsof_context, so nothing is kept between inputs except the
 * /dev/null warning sink opened once in LLVMFuzzerInitialize (write-only).
 *
 * The harness always selects its own pid and ANDs the selections, so gather
 * reads this process's /proc entries instead of every process on the host.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "lsof.h"

static FILE *sink;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    sink = fopen("/dev/null", "w");
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *buf = malloc(size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    struct lsof_context *ctx = lsof_new();
    if (!ctx) {
        free(buf);
        return 0;
    }
    lsof_set_output_stream(ctx, sink, "fuzz_liblsof", 1);
    lsof_avoid_forking(ctx, 1);
    lsof_logic_and(ctx);
    lsof_select_pid(ctx, (uint32_t)getpid(), 0);

    size_t i = 0;
    int nops = 0;
    while (i < size && nops < 64) {
        uint8_t op = (uint8_t)buf[i++];
        char *s = buf + i;
        size_t len = strlen(s);
        i += len + 1;
        int excl = (op >> 3) & 1;
        nops++;
        switch (op & 7) {
        case 0:
        case 6:
            lsof_select_process(ctx, s, excl);
            break;
        case 1:
        case 7:
            lsof_select_process_regex(ctx, s);
            break;
        case 2:
            lsof_select_login(ctx, s, excl);
            break;
        case 3:
            lsof_select_uid(ctx, (uint32_t)strtoul(s, NULL, 0), excl);
            break;
        case 4:
            lsof_select_pid(ctx, (uint32_t)strtoul(s, NULL, 0), excl);
            break;
        case 5:
            lsof_select_pgid(ctx, (uint32_t)strtoul(s, NULL, 0), excl);
            break;
        }
    }

    struct lsof_result *result = NULL;
    if (lsof_freeze(ctx) == LSOF_SUCCESS && lsof_gather(ctx, &result) == LSOF_SUCCESS)
        lsof_free_result(result);
    lsof_destroy(ctx);
    free(buf);
    return 0;
}
