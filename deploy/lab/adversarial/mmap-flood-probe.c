/*
 * Lab probe for tamper-check C128 (lot 2.8e, the second re-check of #685,
 * R1): many idle threads, each of which made one shared writable mapping
 * call of a memfd opened for writing that the kernel fails after the LSM's
 * first check (a zero length: EINVAL), then waits. The freeze records each
 * such call's intent for its second check; before lot 2.8e's second
 * re-check that record was an entry of a table of 65,536 threads, held
 * until the thread exited, and a full table refused every shared writable
 * mapping on the host. The record is now the thread's own storage: the
 * flood holds nothing anyone else needs. Its third re-check (NEW-1): that
 * storage was charged to the agent's memory cgroup until the thread
 * exited (20-27 MiB per 70,000 idle threads); an intent now lives only
 * while its call does (deleted at the call's end, success or failure), so
 * the idle threads hold nothing there either. "idle" makes the same
 * threads without the call: the control whose memory the suite subtracts.
 *
 *   mmap-flood-probe <threads> <status file> <seconds> [idle]
 *
 * The threads' stacks are carved from one reserved region (one mapping:
 * a stack each would pass vm.max_map_count). Threads are made in batches;
 * the first that cannot be made ends the making. The status file is
 * written once, when every thread made has made its call:
 *   "made <n> einval <n> eperm <n> other <n> idle <n>"
 * (eperm: calls the LSM refused — none is expected outside a window). The
 * probe then waits for <seconds>, or a SIGTERM, and exits (its threads
 * with it). It reads no input.
 *
 * build: cc -O2 -pthread -o nn-mmap-flood-probe mmap-flood-probe.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define STACK (32 * 1024)
#define BATCH 1000

static int fd = -1;
static int no_call;
static atomic_long done, einval, eperm, other, idled;

static void *idle(void *arg)
{
    (void)arg;
    if (no_call) {
        atomic_fetch_add(&idled, 1);
        atomic_fetch_add(&done, 1);
        for (;;)
            pause();
    }
    void *p = mmap(NULL, 0, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p != MAP_FAILED) {
        atomic_fetch_add(&other, 1);
    } else if (errno == EINVAL) {
        atomic_fetch_add(&einval, 1);
    } else if (errno == EPERM || errno == EACCES) {
        atomic_fetch_add(&eperm, 1);
    } else {
        atomic_fetch_add(&other, 1);
    }
    atomic_fetch_add(&done, 1);
    for (;;)
        pause();
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc != 4 && !(argc == 5 && strcmp(argv[4], "idle") == 0)) {
        fprintf(stderr, "usage: %s <threads> <status file> <seconds> [idle]\n", argv[0]);
        return 2;
    }
    no_call = argc == 5;
    long want = atol(argv[1]);
    long secs = atol(argv[3]);
    if (want <= 0 || want > 1000000 || secs <= 0) {
        fprintf(stderr, "bad arguments\n");
        return 2;
    }
    fd = memfd_create("nn-lab-flood", MFD_CLOEXEC);
    if (fd < 0 || ftruncate(fd, 4096) != 0) {
        printf("setup: memfd: %s\n", strerror(errno));
        return 1;
    }
    char *region = mmap(NULL, (size_t)want * STACK, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (region == MAP_FAILED) {
        printf("setup: stacks: %s\n", strerror(errno));
        return 1;
    }
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    long made = 0;
    int stop_err = 0;
    while (made < want && !stop_err) {
        for (long b = 0; b < BATCH && made < want; b++) {
            pthread_t t;
            pthread_attr_setstack(&attr, region + made * STACK, STACK);
            int e = pthread_create(&t, &attr, idle, NULL);
            if (e != 0) {
                stop_err = e;
                break;
            }
            made++;
        }
        struct timespec ts = {0, 50 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    /* every thread made has made its call (bounded: 120 s) */
    for (int i = 0; i < 1200 && atomic_load(&done) < made; i++) {
        struct timespec ts = {0, 100 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    char line[256];
    snprintf(line, sizeof line, "made %ld einval %ld eperm %ld other %ld idle %ld%s%s\n", made,
             atomic_load(&einval), atomic_load(&eperm), atomic_load(&other), atomic_load(&idled),
             stop_err ? " stopped: " : "", stop_err ? strerror(stop_err) : "");
    FILE *f = fopen(argv[2], "w");
    if (f) {
        fputs(line, f);
        fclose(f);
    }
    fputs(line, stdout);
    fflush(stdout);
    sleep((unsigned)secs);
    return 0;
}
