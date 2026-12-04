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
 * Its fourth re-check (NEW-B): a call's intent is recorded only for a file
 * on a device of the frozen code (a memfd never is): with <file> (a file of
 * the root file system, opened for reading and writing) the calls are that
 * file's. Two more kinds of call there, each failed by the kernel after
 * the hook and before the mapping is placed (P3-4, the other ends):
 *   remap    remap_file_pages of a one-page shared writable mapping of
 *            <file> over two pages (a hole after it: EINVAL);
 *   remap32  the same through the ia32 entry (int $0x80, 257), the mapping
 *            below 4 GiB (x86_64 only; "ia32 no" where the kernel has no
 *            32-bit calls).
 *
 *   mmap-flood-probe <threads> <status file> <seconds> [idle|mmap|remap|remap32] [file]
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
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define STACK (32 * 1024)
#define BATCH 1000
#define PAGE 4096
#define NR32_REMAP_FILE_PAGES 257

static int fd = -1;
static int no_call;
static int kind; /* 0 mmap, 1 remap, 2 remap32 */
static char *one_page; /* remap: the shared writable page, a hole after it */
static atomic_long done, einval, eperm, other, idled;

#if defined(__x86_64__)
/* one ia32 system call through int $0x80 (as mmap32-probe.c): eax, ebx,
 * ecx, edx, esi, edi, ebp (rbp kept in r12) */
static unsigned int int80(unsigned int nr, unsigned int a, unsigned int b, unsigned int c,
                          unsigned int d, unsigned int e, unsigned int f)
{
    unsigned long ret;
    unsigned long sixth = f;
    __asm__ volatile("mov %%rbp, %%r12\n\t"
                     "mov %[f], %%rbp\n\t"
                     "int $0x80\n\t"
                     "mov %%r12, %%rbp\n\t"
                     : "=a"(ret)
                     : "a"((unsigned long)nr), "b"((unsigned long)a), "c"((unsigned long)b),
                       "d"((unsigned long)c), "S"((unsigned long)d), "D"((unsigned long)e),
                       [f] "r"(sixth)
                     : "r8", "r9", "r10", "r11", "r12", "memory", "cc");
    return (unsigned int)ret;
}
#endif

/* the call: -1 with errno set when the kernel failed it */
static long one_call(void)
{
    if (kind == 1)
        return syscall(SYS_remap_file_pages, one_page, 2 * PAGE, 0, 0, 0);
#if defined(__x86_64__)
    if (kind == 2) {
        unsigned int r = int80(NR32_REMAP_FILE_PAGES, (unsigned int)(uintptr_t)one_page,
                               2 * PAGE, 0, 0, 0, 0);
        if (r > 0xfffff000u) {
            errno = (int)-(int)r;
            return -1;
        }
        return 0;
    }
#endif
    void *p = mmap(NULL, 0, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    return p == MAP_FAILED ? -1 : 0;
}

static void *idle(void *arg)
{
    (void)arg;
    if (no_call) {
        atomic_fetch_add(&idled, 1);
        atomic_fetch_add(&done, 1);
        for (;;)
            pause();
    }
    long r = one_call();
    if (r == 0) {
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
    const char *how = argc >= 5 ? argv[4] : "mmap";
    if (argc < 4 || argc > 6 || (strcmp(how, "idle") != 0 && strcmp(how, "mmap") != 0 &&
                                 strcmp(how, "remap") != 0 && strcmp(how, "remap32") != 0)) {
        fprintf(stderr, "usage: %s <threads> <status file> <seconds> [idle|mmap|remap|remap32] [file]\n",
                argv[0]);
        return 2;
    }
    no_call = strcmp(how, "idle") == 0;
    kind = strcmp(how, "remap") == 0 ? 1 : strcmp(how, "remap32") == 0 ? 2 : 0;
    long want = atol(argv[1]);
    long secs = atol(argv[3]);
    if (want <= 0 || want > 1000000 || secs <= 0) {
        fprintf(stderr, "bad arguments\n");
        return 2;
    }
    if (argc == 6) {
        fd = open(argv[5], O_RDWR | O_CLOEXEC);
        if (fd < 0 || ftruncate(fd, 2 * PAGE) != 0) {
            printf("setup: %s: %s\n", argv[5], strerror(errno));
            return 1;
        }
    } else {
        fd = memfd_create("nn-lab-flood", MFD_CLOEXEC);
        if (fd < 0 || ftruncate(fd, 4096) != 0) {
            printf("setup: memfd: %s\n", strerror(errno));
            return 1;
        }
    }
    if (kind != 0) {
#if !defined(__x86_64__)
        if (kind == 2) {
            printf("setup: remap32 is x86_64 only\n");
            return 1;
        }
#endif
        /* two pages shared and writable (below 4 GiB for the ia32 call),
         * the second given back: a hole after the first */
        one_page = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE,
                        MAP_SHARED | (kind == 2 ? MAP_32BIT : 0), fd, 0);
        if (one_page == MAP_FAILED || munmap(one_page + PAGE, PAGE) != 0) {
            printf("setup: the shared page: %s\n", strerror(errno));
            return 1;
        }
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
