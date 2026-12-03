/*
 * Lab probe for tamper-checks C123e-C123g (lot 2.8e, the third re-check of
 * #685, NEW-3): a 32-bit (ia32) shared writable mapping made through
 * `int $0x80` by a process outside the window's tree, of a descriptor of
 * frozen code opened for writing before the window. The freeze judges a
 * shared writable mapping by the hook whatever the call's ABI, and again
 * where the kernel links it (`mmap_addr`), the call read in its own ABI's
 * table (mmap2 192 and old_mmap 90 in the 32-bit one).
 *
 *   mmap32-probe <dir> <file>
 *
 * It first makes a child ask the kernel for its pid through `int $0x80`
 * (a kernel without 32-bit system calls faults it): <dir>/ia32 says "yes",
 * or "no: <why>". It then opens <file> for reading and writing (kept),
 * writes its pid in <dir>/pid, makes <dir>/ready and does what the suite
 * asks (a file go-<what> in <dir>), once each, for at most 600 s:
 *   mmap2    ia32 mmap2 (192) of the descriptor, MAP_SHARED with
 *            PROT_READ|PROT_WRITE, a store and an msync;
 *   oldmmap  the same through ia32 old_mmap (90), its arguments in a
 *            block below 4 GiB;
 *   ctl      the same as mmap2, of a file opened for writing now (its path
 *            the first line of <dir>/ctl-path): a control;
 * each answer in <what>.out, then <what>.done; <dir>/stop ends it. It
 * reads no input.
 *
 * build: cc -O2 -o nn-mmap32-probe mmap32-probe.c   (x86_64 only)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if !defined(__x86_64__)
#error "x86_64 only: the probe makes ia32 calls from a 64-bit process"
#endif

#define NR32_GETPID 20
#define NR32_OLD_MMAP 90
#define NR32_MMAP2 192
#define PAGE 4096

static char dir[512];

/* one ia32 system call through int $0x80: eax, ebx, ecx, edx, esi, edi,
 * ebp (rbp kept in r12; r8-r11 are not preserved by the 32-bit entry) */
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

static const char *ename(int e)
{
    switch (e) {
    case EPERM: return "EPERM";
    case EACCES: return "EACCES";
    case EINVAL: return "EINVAL";
    case EBADF: return "EBADF";
    case ENODEV: return "ENODEV";
    case ENOMEM: return "ENOMEM";
    case ENOSYS: return "ENOSYS";
    case EFAULT: return "EFAULT";
    default: {
        static char buf[16];
        snprintf(buf, sizeof buf, "%d", e);
        return buf;
    }
    }
}

static void put(const char *name, const char *text)
{
    char path[640];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "w");
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

static int there(const char *name)
{
    char path[640];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    return access(path, F_OK) == 0;
}

static void gone(const char *name)
{
    char path[640];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    unlink(path);
}

/* whether the kernel takes 32-bit calls: a child's getpid through int $0x80 */
static void ia32_check(char *out, size_t n)
{
    pid_t c = fork();
    if (c == 0) {
        unsigned int r = int80(NR32_GETPID, 0, 0, 0, 0, 0, 0);
        _exit(r == (unsigned int)getpid() ? 0 : 3);
    }
    int st = 0;
    if (c < 0)
        snprintf(out, n, "no: fork: %s\n", strerror(errno));
    else if (waitpid(c, &st, 0) != c)
        snprintf(out, n, "no: waitpid: %s\n", strerror(errno));
    else if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
        snprintf(out, n, "yes\n");
    else if (WIFSIGNALED(st))
        snprintf(out, n, "no: int $0x80 killed by signal %d (no 32-bit system calls)\n", WTERMSIG(st));
    else
        snprintf(out, n, "no: int $0x80 getpid answered another pid (exit %d)\n", WEXITSTATUS(st));
}

/* a shared writable mapping of <fd> through an ia32 call, a store and an msync */
static void map32(int fd, int old, const char *what, char *out, size_t n)
{
    unsigned int r;
    if (!old) {
        r = int80(NR32_MMAP2, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, (unsigned int)fd, 0);
    } else {
        /* old_mmap reads its six arguments from a block a 32-bit pointer reaches */
        uint32_t *blk = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
        if (blk == MAP_FAILED) {
            snprintf(out, n, "setup: the arguments' block below 4 GiB: %s\n", strerror(errno));
            return;
        }
        blk[0] = 0;
        blk[1] = PAGE;
        blk[2] = PROT_READ | PROT_WRITE;
        blk[3] = MAP_SHARED;
        blk[4] = (uint32_t)fd;
        blk[5] = 0;
        r = int80(NR32_OLD_MMAP, (unsigned int)(uintptr_t)blk, 0, 0, 0, 0, 0);
        munmap(blk, PAGE);
    }
    if (r >= 0xfffff001u) {
        snprintf(out, n, "%s(MAP_SHARED, PROT_WRITE) through int $0x80: errno=%s\n", what,
                 ename(-(int)r));
        return;
    }
    char *p = (char *)(uintptr_t)r;
    memcpy(p + 12, "//d5-32\n", 8);
    int synced = msync(p, PAGE, MS_SYNC) == 0;
    munmap(p, PAGE);
    snprintf(out, n, "%s mapped (MAP_SHARED, PROT_WRITE) at %#x through int $0x80, stored 8 byte(s)%s\n",
             what, r, synced ? ", msync done" : ", msync failed");
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <dir> <file>\n", argv[0]);
        return 2;
    }
    snprintf(dir, sizeof dir, "%s", argv[1]);
    char line[512];
    ia32_check(line, sizeof line);
    put("ia32", line);
    int fd = open(argv[2], O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        snprintf(line, sizeof line, "setup: %s: %s\n", argv[2], strerror(errno));
        put("probe.log", line);
        return 2;
    }
    snprintf(line, sizeof line, "%d\n", (int)getpid());
    put("pid", line);
    put("ready", "");
    static const char *whats[] = {"mmap2", "oldmmap", "ctl"};
    for (int i = 0; i < 6000; i++) {
        for (unsigned w = 0; w < sizeof whats / sizeof whats[0]; w++) {
            char go[32];
            snprintf(go, sizeof go, "go-%s", whats[w]);
            if (!there(go))
                continue;
            gone(go);
            char out[512];
            if (w == 0) {
                map32(fd, 0, "mmap2", out, sizeof out);
            } else if (w == 1) {
                map32(fd, 1, "old_mmap", out, sizeof out);
            } else {
                char path[640], ctl[512] = "";
                snprintf(path, sizeof path, "%s/ctl-path", dir);
                FILE *f = fopen(path, "r");
                if (f) {
                    if (fgets(ctl, sizeof ctl, f))
                        ctl[strcspn(ctl, "\n")] = 0;
                    fclose(f);
                }
                int cfd = ctl[0] ? open(ctl, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600) : -1;
                if (cfd < 0 || ftruncate(cfd, PAGE) != 0) {
                    snprintf(out, sizeof out, "setup: the control file %s: %s\n", ctl, strerror(errno));
                } else {
                    map32(cfd, 0, "mmap2 (control)", out, sizeof out);
                }
                if (cfd >= 0)
                    close(cfd);
            }
            char name[32];
            snprintf(name, sizeof name, "%s.out", whats[w]);
            put(name, out);
            snprintf(name, sizeof name, "%s.done", whats[w]);
            put(name, "");
        }
        if (there("stop"))
            return 0;
        struct timespec ts = {0, 100 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    return 0;
}
