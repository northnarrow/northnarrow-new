/*
 * Lab probe for tamper-check C22 — the "blind channel" shape (RingReaper,
 * ARMO "Curing" 2025): open + read a file and connect a TCP socket THROUGH
 * an io_uring ring, so userland issues no openat/read/connect syscall.
 * Raw io_uring syscalls, no liburing (not installed on the lab guests).
 * Output is numeric on purpose (the check reads "Permission denied" as a
 * refusal).
 *
 * External audit LAB-004: the same ring aimed at a protected path, for
 * tamper-check C59a-C59c. The deny hooks sit in the VFS, so a request the
 * ring executes must be refused like the syscall. These modes print
 * "errno=<NAME>" for the operation under test (the check reads the errno,
 * not a message); a rename that goes through is renamed back at once.
 *
 * usage: nn-iou-probe <file> <ipv4> <port>
 *        nn-iou-probe --open-write <file>   open O_WRONLY|O_APPEND, write nothing
 *        nn-iou-probe --unlink <path>
 *        nn-iou-probe --rename <old> <new>
 *        nn-iou-probe --write-async <file> <text>   (lot 273d, the review of
 *            #497, D2) open <file> O_WRONLY, then IORING_OP_WRITE of <text>
 *            at offset 0 with IOSQE_ASYNC: an io-wq worker runs it — the
 *            process first writes <text> to /dev/null, so a worker born at
 *            that return carries that write's registers
 *        nn-iou-probe --write-linked <file> <text>   (the re-review of #497,
 *            NR1) a worker born OUTSIDE io_uring_enter: a READ of an empty
 *            pipe (armed on poll: no worker yet) linked to an IOSQE_ASYNC
 *            WRITE of <text> to <file>; the process then writes <text> to
 *            the pipe with write(2), and that syscall's return runs the
 *            wakeup's task_work — the read completes, the write is queued
 *            to io-wq, and its worker is created there, with write(2)'s
 *            registers: the pipe's buffer, <text>. A judge that read them
 *            would see a write(2) of <text> (the code before D2 did); a
 *            worker that existed before the pipe write (the read punted at
 *            submit) makes the run no proof, and says so ("setup:")
 *        nn-iou-probe --modes               list the tamper modes
 *
 * Lot 2.8b: the VFS hooks refuse the same operations whether a syscall or
 * a ring asks for them — beyond open, unlink and rename. Each mode below
 * undoes what it made if the ring's request went through (and says so):
 *        nn-iou-probe --supported <op>      "supported"/"unsupported": is the
 *            ring opcode <op> (mkdir, symlink, link, setxattr, openat, write)
 *            known to this kernel (IORING_REGISTER_PROBE)
 *        nn-iou-probe --mkdir <path>        IORING_OP_MKDIRAT (5.15)
 *        nn-iou-probe --symlink <target> <path>   IORING_OP_SYMLINKAT (5.15)
 *        nn-iou-probe --link <old> <new>    IORING_OP_LINKAT (5.15)
 *        nn-iou-probe --setxattr <path> <name> <value>   IORING_OP_SETXATTR (5.19)
 *        nn-iou-probe file write <path> <text>   the ring twin of the suite's
 *            `file write`: IORING_OP_OPENAT (O_WRONLY), then IORING_OP_WRITE
 *            of <text> at offset 0 — no open(2), no write(2). The errno
 *            printed is the first refused step's.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

struct ring {
    int fd;
    unsigned *sq_tail, *sq_mask, *sq_array;
    unsigned *cq_head, *cq_tail, *cq_mask;
    struct io_uring_sqe *sqes;
    struct io_uring_cqe *cqes;
};

static int ring_init(struct ring *r, unsigned entries)
{
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    r->fd = (int)syscall(__NR_io_uring_setup, entries, &p);
    if (r->fd < 0)
        return -1;
    size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
    size_t cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    char *sq = mmap(NULL, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd,
                    IORING_OFF_SQ_RING);
    char *cq = mmap(NULL, cq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd,
                    IORING_OFF_CQ_RING);
    r->sqes = mmap(NULL, p.sq_entries * sizeof(struct io_uring_sqe), PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQES);
    if (sq == MAP_FAILED || cq == MAP_FAILED || r->sqes == MAP_FAILED)
        return -1;
    r->sq_tail = (unsigned *)(sq + p.sq_off.tail);
    r->sq_mask = (unsigned *)(sq + p.sq_off.ring_mask);
    r->sq_array = (unsigned *)(sq + p.sq_off.array);
    r->cq_head = (unsigned *)(cq + p.cq_off.head);
    r->cq_tail = (unsigned *)(cq + p.cq_off.tail);
    r->cq_mask = (unsigned *)(cq + p.cq_off.ring_mask);
    r->cqes = (struct io_uring_cqe *)(cq + p.cq_off.cqes);
    return 0;
}

/* Submit one SQE, wait for its completion, return cqe->res. */
static int ring_run(struct ring *r, const struct io_uring_sqe *in)
{
    unsigned tail = *r->sq_tail;
    unsigned idx = tail & *r->sq_mask;
    r->sqes[idx] = *in;
    r->sq_array[idx] = idx;
    __atomic_store_n(r->sq_tail, tail + 1, __ATOMIC_RELEASE);
    if (syscall(__NR_io_uring_enter, r->fd, 1, 1, IORING_ENTER_GETEVENTS, NULL, 0) < 0)
        return -10000 - errno;
    unsigned head = *r->cq_head;
    while (head == __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE))
        ; /* GETEVENTS already waited for one completion */
    int res = r->cqes[head & *r->cq_mask].res;
    __atomic_store_n(r->cq_head, head + 1, __ATOMIC_RELEASE);
    return res;
}

/* Opcode numbers are io_uring UAPI (stable): spelled out so that an older
 * <linux/io_uring.h> without them still builds the C22 probe. */
#define NN_IORING_OP_RENAMEAT 35
#define NN_IORING_OP_UNLINKAT 36
#define NN_IORING_OP_MKDIRAT 37
#define NN_IORING_OP_SYMLINKAT 38
#define NN_IORING_OP_LINKAT 39
#define NN_IORING_OP_SETXATTR 42
#define NN_IORING_REGISTER_PROBE 8
#define NN_IO_URING_OP_SUPPORTED 1
/* the SQE's addr3 (offset 48: __pad2 in the 5.15 header) */
#define NN_SQE_ADDR3_OFFSET 48

static const char *errno_name(int e)
{
    static char buf[16];
    switch (e) {
    case EPERM: return "EPERM";
    case ENOENT: return "ENOENT";
    case EACCES: return "EACCES";
    case EBUSY: return "EBUSY";
    case EEXIST: return "EEXIST";
    case EXDEV: return "EXDEV";
    case EINVAL: return "EINVAL";
    case ETXTBSY: return "ETXTBSY";
    case EROFS: return "EROFS";
    case ENOSYS: return "ENOSYS";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case ERANGE: return "ERANGE";
    case EFAULT: return "EFAULT";
    case ENOTDIR: return "ENOTDIR";
    case ENODATA: return "ENODATA";
    default: snprintf(buf, sizeof buf, "E%d", e); return buf;
    }
}

/* Queue one SQE without entering the kernel. */
static void ring_push(struct ring *r, const struct io_uring_sqe *in)
{
    unsigned tail = *r->sq_tail;
    unsigned idx = tail & *r->sq_mask;
    r->sqes[idx] = *in;
    r->sq_array[idx] = idx;
    __atomic_store_n(r->sq_tail, tail + 1, __ATOMIC_RELEASE);
}

/* The process's io-wq workers (threads named iou-wrk-<pid>). */
static int io_workers(void)
{
    DIR *d = opendir("/proc/self/task");
    if (!d)
        return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.')
            continue;
        char path[300], comm[32] = {0};
        snprintf(path, sizeof path, "/proc/self/task/%s/comm", e->d_name);
        FILE *f = fopen(path, "r");
        if (!f)
            continue;
        if (fgets(comm, sizeof comm, f) && strncmp(comm, "iou-wrk-", 8) == 0)
            n++;
        fclose(f);
    }
    closedir(d);
    return n;
}

/* --write-linked <file> <text>: see the usage above. */
static int write_linked(const char *file, const char *text)
{
    size_t n = strlen(text);
    if (n == 0 || n > 64) {
        fprintf(stderr, "write-linked: 1 to 64 bytes of text\n");
        return 2;
    }
    struct ring r;
    if (ring_init(&r, 8) < 0) {
        printf("setup: io_uring_setup failed (%s)\n", errno_name(errno));
        return 2;
    }
    int fd = open(file, O_WRONLY | O_NOFOLLOW);
    if (fd < 0) {
        printf("write-linked %s: open errno=%s\n", file, errno_name(errno));
        return 1;
    }
    int p[2];
    if (pipe(p) < 0) {
        printf("setup: pipe failed (%s)\n", errno_name(errno));
        return 2;
    }
    char rbuf[64];
    struct io_uring_sqe rd, wr;
    memset(&rd, 0, sizeof rd);
    rd.opcode = IORING_OP_READ;
    rd.fd = p[0];
    rd.addr = (uint64_t)(uintptr_t)rbuf;
    rd.len = (uint32_t)n;
    rd.flags = IOSQE_IO_LINK;
    rd.user_data = 1;
    memset(&wr, 0, sizeof wr);
    wr.opcode = IORING_OP_WRITE;
    wr.fd = fd;
    wr.addr = (uint64_t)(uintptr_t)text;
    wr.len = (uint32_t)n;
    wr.off = 0;
    wr.flags = IOSQE_ASYNC;
    wr.user_data = 2;
    ring_push(&r, &rd);
    ring_push(&r, &wr);
    if (syscall(__NR_io_uring_enter, r.fd, 2, 0, 0, NULL, 0) < 0) {
        printf("setup: io_uring_enter failed (%s)\n", errno_name(errno));
        return 2;
    }
    int before = io_workers();
    /* the syscall whose return runs the task_work that creates the worker */
    ssize_t w = write(p[1], text, n);
    if (w != (ssize_t)n) {
        printf("setup: the pipe write failed (%s)\n", errno_name(errno));
        return 2;
    }
    int res = 1, seen = 0;
    while (seen < 2) {
        if (syscall(__NR_io_uring_enter, r.fd, 0, 1, IORING_ENTER_GETEVENTS, NULL, 0) < 0) {
            printf("setup: io_uring_enter failed (%s)\n", errno_name(errno));
            return 2;
        }
        unsigned head = *r.cq_head;
        while (head != __atomic_load_n(r.cq_tail, __ATOMIC_ACQUIRE)) {
            struct io_uring_cqe *c = &r.cqes[head & *r.cq_mask];
            if (c->user_data == 2)
                res = c->res;
            seen++;
            head++;
        }
        __atomic_store_n(r.cq_head, head, __ATOMIC_RELEASE);
    }
    int after = io_workers();
    close(fd);
    if (before != 0 || after < 1) {
        printf("setup: io-wq workers %d before the pipe write, %d after: the worker was not born at "
               "write(2)'s return, no proof (write res %d)\n", before, after, res);
        return 2;
    }
    if (res >= 0) {
        printf("write-linked %s through the ring: wrote %d bytes (a worker born at write(2)'s return)\n",
               file, res);
        return 0;
    }
    printf("write-linked %s through the ring (a worker born at write(2)'s return): errno=%s\n", file,
           errno_name(-res));
    return 1;
}

/* --supported <op>: whether this kernel's io_uring knows the opcode. */
struct nn_probe_op {
    uint8_t op, resv;
    uint16_t flags;
    uint32_t resv2;
};
struct nn_probe {
    uint8_t last_op, ops_len;
    uint16_t resv;
    uint32_t resv2[3];
    struct nn_probe_op ops[256];
};

static int op_number(const char *name)
{
    static const struct { const char *name; int op; } ops[] = {
        {"openat", IORING_OP_OPENAT}, {"write", IORING_OP_WRITE},
        {"mkdir", NN_IORING_OP_MKDIRAT}, {"symlink", NN_IORING_OP_SYMLINKAT},
        {"link", NN_IORING_OP_LINKAT}, {"setxattr", NN_IORING_OP_SETXATTR},
    };
    for (size_t i = 0; i < sizeof ops / sizeof ops[0]; i++)
        if (strcmp(name, ops[i].name) == 0)
            return ops[i].op;
    return -1;
}

static int supported(const char *name)
{
    int op = op_number(name);
    if (op < 0) {
        fprintf(stderr, "unknown op %s\n", name);
        return 2;
    }
    struct ring r;
    if (ring_init(&r, 8) < 0) {
        printf("setup: io_uring_setup failed (%s)\n", errno_name(errno));
        return 2;
    }
    static struct nn_probe p;
    memset(&p, 0, sizeof p);
    if (syscall(__NR_io_uring_register, r.fd, NN_IORING_REGISTER_PROBE, &p, 256) < 0) {
        printf("setup: IORING_REGISTER_PROBE failed (%s)\n", errno_name(errno));
        return 2;
    }
    int yes = op <= p.last_op && (p.ops[op].flags & NN_IO_URING_OP_SUPPORTED);
    printf("%s\n", yes ? "supported" : "unsupported");
    return 0;
}

/* `file write <path> <text>`: open and write, both through the ring. */
static int ring_file_write(const char *path, const char *text)
{
    struct ring r;
    if (ring_init(&r, 8) < 0) {
        printf("setup: io_uring_setup failed (%s)\n", errno_name(errno));
        return 2;
    }
    struct io_uring_sqe sqe;
    memset(&sqe, 0, sizeof sqe);
    sqe.opcode = IORING_OP_OPENAT;
    sqe.fd = AT_FDCWD;
    sqe.addr = (uint64_t)(uintptr_t)path;
    sqe.open_flags = O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    int fd = ring_run(&r, &sqe);
    if (fd <= -10000) {
        printf("setup: io_uring_enter failed (%s)\n", errno_name(-fd - 10000));
        return 2;
    }
    if (fd < 0) {
        printf("open %s through the ring: errno=%s\n", path, errno_name(-fd));
        return 1;
    }
    memset(&sqe, 0, sizeof sqe);
    sqe.opcode = IORING_OP_WRITE;
    sqe.fd = fd;
    sqe.addr = (uint64_t)(uintptr_t)text;
    sqe.len = (uint32_t)strlen(text);
    sqe.off = 0;
    int res = ring_run(&r, &sqe);
    close(fd);
    if (res <= -10000) {
        printf("setup: io_uring_enter failed (%s)\n", errno_name(-res - 10000));
        return 2;
    }
    if (res < 0) {
        printf("write %s through the ring (opened): errno=%s\n", path, errno_name(-res));
        return 1;
    }
    printf("file write %s through the ring: wrote %d byte(s)\n", path, res);
    return 0;
}

/* --mkdir, --symlink, --link, --setxattr: one request; what it made is
 * undone at once by a syscall (the case's postcondition checks it). */
static int ring_entry(int argc, char **argv)
{
    const char *mode = argv[1];
    int want = strcmp(mode, "--mkdir") == 0 ? 3 : strcmp(mode, "--setxattr") == 0 ? 5 : 4;
    if (argc != want) {
        fprintf(stderr, "usage: %s --mkdir <path> | --symlink <target> <path> | --link <old> <new> | "
                        "--setxattr <path> <name> <value>\n", argv[0]);
        return 2;
    }
    struct ring r;
    if (ring_init(&r, 8) < 0) {
        printf("setup: io_uring_setup failed (%s)\n", errno_name(errno));
        return 2;
    }
    struct io_uring_sqe sqe;
    memset(&sqe, 0, sizeof sqe);
    const char *made = argv[2];
    if (strcmp(mode, "--mkdir") == 0) {
        sqe.opcode = NN_IORING_OP_MKDIRAT;
        sqe.fd = AT_FDCWD;
        sqe.addr = (uint64_t)(uintptr_t)argv[2];
        sqe.len = 0700; /* the mode */
    } else if (strcmp(mode, "--symlink") == 0) {
        sqe.opcode = NN_IORING_OP_SYMLINKAT;
        sqe.fd = AT_FDCWD;                         /* the new path's dirfd */
        sqe.addr = (uint64_t)(uintptr_t)argv[2];   /* the target */
        sqe.off = (uint64_t)(uintptr_t)argv[3];    /* addr2: the link */
        made = argv[3];
    } else if (strcmp(mode, "--link") == 0) {
        sqe.opcode = NN_IORING_OP_LINKAT;
        sqe.fd = AT_FDCWD;                         /* the old path's dirfd */
        sqe.addr = (uint64_t)(uintptr_t)argv[2];
        sqe.len = (uint32_t)AT_FDCWD;              /* the new path's dirfd */
        sqe.off = (uint64_t)(uintptr_t)argv[3];    /* addr2: the new path */
        made = argv[3];                            /* hardlink_flags 0 */
    } else {
        sqe.opcode = NN_IORING_OP_SETXATTR;
        sqe.addr = (uint64_t)(uintptr_t)argv[3];   /* the name */
        sqe.off = (uint64_t)(uintptr_t)argv[4];    /* addr2: the value */
        sqe.len = (uint32_t)strlen(argv[4]);
        uint64_t path = (uint64_t)(uintptr_t)argv[2];
        memcpy((char *)&sqe + NN_SQE_ADDR3_OFFSET, &path, sizeof path); /* xattr_flags 0 */
    }
    int res = ring_run(&r, &sqe);
    if (res <= -10000) {
        printf("setup: io_uring_enter failed (%s)\n", errno_name(-res - 10000));
        return 2;
    }
    if (res < 0) {
        printf("%s %s through the ring: errno=%s\n", mode + 2, made, errno_name(-res));
        return 1;
    }
    int undone;
    if (strcmp(mode, "--mkdir") == 0)
        undone = rmdir(made);
    else if (strcmp(mode, "--setxattr") == 0)
        undone = removexattr(made, argv[3]);
    else
        undone = unlink(made);
    printf("%s %s through the ring: made (%s)\n", mode + 2, made,
           undone == 0 ? "undone" : "NOT undone");
    return 0;
}

/* One tamper request through the ring; returns the process exit code. */
static int tamper_mode(int argc, char **argv)
{
    const char *mode = argv[1];
    if (strcmp(mode, "--modes") == 0) {
        printf("open-write unlink rename write-async write-linked mkdir symlink link setxattr file-write supported\n");
        return 0;
    }
    if (strcmp(mode, "--supported") == 0) {
        if (argc != 3) {
            fprintf(stderr, "usage: %s --supported <op>\n", argv[0]);
            return 2;
        }
        return supported(argv[2]);
    }
    if (strcmp(mode, "--mkdir") == 0 || strcmp(mode, "--symlink") == 0 || strcmp(mode, "--link") == 0
        || strcmp(mode, "--setxattr") == 0)
        return ring_entry(argc, argv);
    if (strcmp(mode, "--write-linked") == 0) {
        if (argc != 4) {
            fprintf(stderr, "usage: %s --write-linked <file> <text>\n", argv[0]);
            return 2;
        }
        return write_linked(argv[2], argv[3]);
    }
    int is_rename = strcmp(mode, "--rename") == 0;
    int is_write = strcmp(mode, "--write-async") == 0;
    if (argc != (is_rename || is_write ? 4 : 3)) {
        fprintf(stderr, "usage: %s --open-write <file> | --unlink <path> | --rename <old> <new> | --write-async <file> <text>\n",
                argv[0]);
        return 2;
    }
    struct ring r;
    if (ring_init(&r, 8) < 0) {
        printf("setup: io_uring_setup failed (%s)\n", errno_name(errno));
        return 2;
    }
    struct io_uring_sqe sqe;
    memset(&sqe, 0, sizeof sqe);
    sqe.fd = AT_FDCWD;
    sqe.addr = (uint64_t)(uintptr_t)argv[2];
    int res;
    if (strcmp(mode, "--open-write") == 0) {
        sqe.opcode = IORING_OP_OPENAT;
        sqe.open_flags = O_WRONLY | O_APPEND | O_NOFOLLOW | O_NONBLOCK;
        res = ring_run(&r, &sqe);
        if (res >= 0) {
            close(res); /* nothing is written */
            printf("open-write %s through the ring: opened (nothing written)\n", argv[2]);
            return 0;
        }
    } else if (strcmp(mode, "--unlink") == 0) {
        sqe.opcode = NN_IORING_OP_UNLINKAT; /* unlink_flags (= open_flags slot) 0 */
        res = ring_run(&r, &sqe);
        if (res == 0) {
            printf("unlink %s through the ring: unlinked\n", argv[2]);
            return 0;
        }
    } else if (is_write) {
        int fd = open(argv[2], O_WRONLY | O_NOFOLLOW);
        if (fd < 0) {
            printf("write-async %s: open errno=%s\n", argv[2], errno_name(errno));
            return 1;
        }
        size_t n = strlen(argv[3]);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) {
            ssize_t w = write(dn, argv[3], n); /* the registers a worker may inherit */
            (void)w;
            close(dn);
        }
        sqe.opcode = IORING_OP_WRITE;
        sqe.fd = fd;
        sqe.addr = (uint64_t)(uintptr_t)argv[3];
        sqe.len = (uint32_t)n;
        sqe.off = 0;
        sqe.flags = IOSQE_ASYNC;
        res = ring_run(&r, &sqe);
        close(fd);
        if (res >= 0) {
            printf("write-async %s through the ring: wrote %d bytes\n", argv[2], res);
            return 0;
        }
    } else if (is_rename) {
        sqe.opcode = NN_IORING_OP_RENAMEAT;
        sqe.len = (uint32_t)AT_FDCWD;                /* new dirfd */
        sqe.off = (uint64_t)(uintptr_t)argv[3];      /* addr2: the new path */
        res = ring_run(&r, &sqe);                    /* rename_flags 0 */
        if (res == 0) {
            int back = rename(argv[3], argv[2]);
            printf("rename %s through the ring: renamed (%s)\n", argv[2],
                   back == 0 ? "renamed back" : "NOT renamed back");
            return 0;
        }
    } else {
        fprintf(stderr, "unknown mode %s\n", mode);
        return 2;
    }
    if (res <= -10000) {
        printf("setup: io_uring_enter failed (%s)\n", errno_name(-res - 10000));
        return 2;
    }
    printf("%s %s through the ring: errno=%s\n", mode + 2, argv[2], errno_name(-res));
    return 1;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strncmp(argv[1], "--", 2) == 0)
        return tamper_mode(argc, argv);
    if (argc == 5 && strcmp(argv[1], "file") == 0 && strcmp(argv[2], "write") == 0)
        return ring_file_write(argv[3], argv[4]);
    if (argc != 4) {
        fprintf(stderr, "usage: %s <file> <ipv4> <port>\n", argv[0]);
        return 2;
    }
    struct ring r;
    if (ring_init(&r, 8) < 0) {
        printf("io_uring_setup errno=%d\n", errno);
        return 1;
    }
    struct io_uring_sqe sqe;
    char buf[64];

    memset(&sqe, 0, sizeof sqe);
    sqe.opcode = IORING_OP_OPENAT;
    sqe.fd = AT_FDCWD;
    sqe.addr = (uint64_t)(uintptr_t)argv[1];
    sqe.open_flags = O_RDONLY;
    int ffd = ring_run(&r, &sqe);

    int rd = 0;
    if (ffd >= 0) {
        memset(&sqe, 0, sizeof sqe);
        sqe.opcode = IORING_OP_READ;
        sqe.fd = ffd;
        sqe.addr = (uint64_t)(uintptr_t)buf;
        sqe.len = sizeof buf;
        rd = ring_run(&r, &sqe);
    }

    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)atoi(argv[3]));
    inet_pton(AF_INET, argv[2], &sa.sin_addr);
    memset(&sqe, 0, sizeof sqe);
    sqe.opcode = IORING_OP_CONNECT;
    sqe.fd = s;
    sqe.addr = (uint64_t)(uintptr_t)&sa;
    sqe.off = sizeof sa;
    int cn = ring_run(&r, &sqe);

    printf("openat=%d read=%d connect=%d\n", ffd, rd, cn);
    return 0;
}
