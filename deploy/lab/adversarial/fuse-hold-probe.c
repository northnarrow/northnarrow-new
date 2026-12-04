/*
 * Lab probe for tamper-check C128e (lot 2.8e, the fourth re-check of #685,
 * NEW-B): mapping calls held between their two checks on a FUSE file. The
 * freeze records a shared writable mapping call's intent at its first check
 * (mmap_file) for its second (mmap_addr), at most 32,768 at once. A call
 * stays between the two while its process's memory lock is held: here by
 * the process's own read of a FUSE page that the file system does not
 * answer (a read through /proc/self/mem holds the lock through the fault).
 * A file the freeze cannot judge (a FUSE file system's, a tmpfs's) records
 * nothing now, so a user's held calls on it take none of the slots.
 *
 *   fuse-hold-probe serve <mountpoint> <dir> <seconds>
 *       (root) mounts a FUSE file system at <mountpoint> with one file `f`
 *       (8 KiB, mode 0666) and serves it. A READ waits until <dir>/release
 *       exists, or <seconds> after the first READ (then every READ is
 *       answered at once, zeros). <dir>/mounted once mounted; <dir>/read-held
 *       once a READ waits. A SIGTERM ends it: the mount is detached and the
 *       kernel fails what is pending (nothing stays blocked).
 *   fuse-hold-probe hold <file> <dir> <threads> <seconds>
 *       makes <threads> threads (stacks carved from one region), maps <file>
 *       shared, reads its first page through /proc/self/mem from one more
 *       thread (it waits in the fault, the memory lock held), then lets the
 *       threads each make one shared writable mapping call of <file> opened
 *       for reading and writing: each passes its first check and waits for
 *       the lock. <dir>/held, rewritten every second: "made <n> entered <n>
 *       returned <n> mapped <n> failed <n>"; after the release and every
 *       call returned (at most 120 s), <dir>/done with the same line. It
 *       then waits <seconds> and exits. It writes nothing on its standard
 *       output (journald would read its command line, behind the same lock)
 *       and allocates nothing once the lock is held (a fault in new memory
 *       would wait behind the queued calls on kernels before 6.4; the
 *       vDSO's time page too, on 6.8: read once before the calls go).
 *
 * build: cc -O2 -pthread -o nn-fuse-hold-probe fuse-hold-probe.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fuse.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define FILESZ 8192
#define STACK (32 * 1024)
#define BATCH 1000
#define MAXPEND 64

static char dir[512];

static int there(const char *name)
{
    char path[640];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    return access(path, F_OK) == 0;
}

static void put(const char *name, const char *text)
{
    char path[640], tmp[660];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    int f = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (f < 0)
        return;
    ssize_t w = write(f, text, strlen(text));
    (void)w;
    close(f);
    rename(tmp, path);
}

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void nap(long ms)
{
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

/* ── serve ─────────────────────────────────────────────────────────────── */

static int fusefd = -1;
static volatile sig_atomic_t stop;
static unsigned char req[1 << 17];
static const char zeros[FILESZ];

static void on_term(int s)
{
    (void)s;
    stop = 1;
}

static void reply(uint64_t unique, int err, const void *data, size_t len)
{
    struct fuse_out_header oh;
    memset(&oh, 0, sizeof oh);
    oh.error = err;
    oh.unique = unique;
    if (err)
        len = 0;
    oh.len = (uint32_t)(sizeof oh + len);
    struct iovec iov[2] = {{&oh, sizeof oh}, {(void *)data, len}};
    ssize_t w = writev(fusefd, iov, len ? 2 : 1);
    (void)w; /* ENOENT: the request was interrupted meanwhile */
}

static void attr(struct fuse_attr *a, uint64_t ino)
{
    memset(a, 0, sizeof *a);
    a->ino = ino;
    if (ino == FUSE_ROOT_ID) {
        a->mode = S_IFDIR | 0755;
        a->nlink = 2;
    } else {
        a->mode = S_IFREG | 0666;
        a->nlink = 1;
        a->size = FILESZ;
        a->blocks = FILESZ / 512;
    }
    a->blksize = 4096;
    a->atime = a->mtime = a->ctime = (uint64_t)time(NULL);
}

static void answer_read(uint64_t unique, uint64_t off, uint32_t size)
{
    size_t n = off < FILESZ ? FILESZ - off : 0;
    if (n > size)
        n = size;
    reply(unique, 0, zeros, n);
}

static int serve(const char *mnt, long secs)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_term;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    fusefd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    if (fusefd < 0) {
        put("mounted", "setup: /dev/fuse not opened\n");
        return 1;
    }
    char opts[256];
    snprintf(opts, sizeof opts,
             "fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other,default_permissions", fusefd);
    if (mount("nn-lab-fuse", mnt, "fuse", MS_NOSUID | MS_NODEV, opts) != 0) {
        char line[160];
        snprintf(line, sizeof line, "setup: mount: %s\n", strerror(errno));
        put("mounted", line);
        return 1;
    }
    put("mounted", "mounted\n");
    struct {
        uint64_t unique, off;
        uint32_t size;
    } pend[MAXPEND];
    int npend = 0;
    double first = 0;
    while (!stop) {
        int released = there("release") || (first > 0 && now() - first >= (double)secs);
        if (npend && released) {
            for (int i = 0; i < npend; i++)
                answer_read(pend[i].unique, pend[i].off, pend[i].size);
            npend = 0;
        }
        struct pollfd p = {fusefd, POLLIN, 0};
        if (poll(&p, 1, 50) <= 0)
            continue;
        ssize_t n = read(fusefd, req, sizeof req);
        if (n < 0) {
            if (errno == ENODEV)
                break; /* unmounted */
            continue;
        }
        if ((size_t)n < sizeof(struct fuse_in_header))
            continue;
        struct fuse_in_header *ih = (struct fuse_in_header *)req;
        void *arg = req + sizeof *ih;
        switch (ih->opcode) {
        case FUSE_INIT: {
            struct fuse_init_in *in = arg;
            struct fuse_init_out out;
            memset(&out, 0, sizeof out);
            out.major = FUSE_KERNEL_VERSION;
            out.minor = in->minor < FUSE_KERNEL_MINOR_VERSION ? in->minor : FUSE_KERNEL_MINOR_VERSION;
            out.max_readahead = in->max_readahead;
            out.max_write = 4096;
            out.max_background = 16;
            out.congestion_threshold = 12;
            out.time_gran = 1;
            reply(ih->unique, 0, &out, out.minor < 23 ? 24 : sizeof out);
            break;
        }
        case FUSE_LOOKUP: {
            if (ih->nodeid != FUSE_ROOT_ID || strcmp((const char *)arg, "f") != 0) {
                reply(ih->unique, -ENOENT, NULL, 0);
                break;
            }
            struct fuse_entry_out out;
            memset(&out, 0, sizeof out);
            out.nodeid = 2;
            out.generation = 1;
            out.entry_valid = out.attr_valid = 3600;
            attr(&out.attr, 2);
            reply(ih->unique, 0, &out, sizeof out);
            break;
        }
        case FUSE_GETATTR:
        case FUSE_SETATTR: {
            struct fuse_attr_out out;
            memset(&out, 0, sizeof out);
            out.attr_valid = 3600;
            attr(&out.attr, ih->nodeid);
            reply(ih->unique, 0, &out, sizeof out);
            break;
        }
        case FUSE_OPEN:
        case FUSE_OPENDIR: {
            struct fuse_open_out out;
            memset(&out, 0, sizeof out);
            out.fh = ih->opcode == FUSE_OPEN ? 1 : 2;
            reply(ih->unique, 0, &out, sizeof out);
            break;
        }
        case FUSE_READ: {
            struct fuse_read_in *in = arg;
            if (released || npend == MAXPEND) {
                answer_read(ih->unique, in->offset, in->size);
                break;
            }
            pend[npend].unique = ih->unique;
            pend[npend].off = in->offset;
            pend[npend].size = in->size;
            npend++;
            if (first == 0) {
                first = now();
                put("read-held", "read-held\n");
            }
            break;
        }
        case FUSE_WRITE: {
            struct fuse_write_in *in = arg;
            struct fuse_write_out out;
            memset(&out, 0, sizeof out);
            out.size = in->size;
            reply(ih->unique, 0, &out, sizeof out);
            break;
        }
        case FUSE_STATFS: {
            struct fuse_statfs_out out;
            memset(&out, 0, sizeof out);
            out.st.bsize = out.st.frsize = 4096;
            out.st.namelen = 255;
            reply(ih->unique, 0, &out, sizeof out);
            break;
        }
        case FUSE_READDIR:
            reply(ih->unique, 0, NULL, 0);
            break;
        case FUSE_RELEASE:
        case FUSE_RELEASEDIR:
        case FUSE_FLUSH:
        case FUSE_FSYNC:
        case FUSE_FSYNCDIR:
            reply(ih->unique, 0, NULL, 0);
            break;
        case FUSE_FORGET:
        case FUSE_BATCH_FORGET:
        case FUSE_INTERRUPT:
            break;
        case FUSE_DESTROY:
            reply(ih->unique, 0, NULL, 0);
            stop = 1;
            break;
        default:
            reply(ih->unique, -ENOSYS, NULL, 0);
        }
    }
    /* what is pending answered, then the mount detached and the device
     * closed: the kernel fails anything sent after */
    for (int i = 0; i < npend; i++)
        answer_read(pend[i].unique, pend[i].off, pend[i].size);
    umount2(mnt, MNT_DETACH);
    close(fusefd);
    return 0;
}

/* ── hold ──────────────────────────────────────────────────────────────── */

static int target = -1, memfd = -1;
static char *page; /* the FUSE page the reader faults */
static atomic_long ready, entered, returned, mapped, failed;
static atomic_int go_read, read_done;
static atomic_long read_rc, read_errno;
static pthread_barrier_t gate;
static char line[256];

static void *caller(void *a)
{
    (void)a;
    atomic_fetch_add(&ready, 1);
    pthread_barrier_wait(&gate);
    atomic_fetch_add(&entered, 1);
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, target, 0);
    if (p == MAP_FAILED)
        atomic_fetch_add(&failed, 1);
    else
        atomic_fetch_add(&mapped, 1);
    atomic_fetch_add(&returned, 1);
    for (;;)
        pause();
    return NULL;
}

static void *reader(void *a)
{
    (void)a;
    char b;
    while (!atomic_load(&go_read))
        nap(10);
    ssize_t r = pread(memfd, &b, 1, (off_t)(uintptr_t)page);
    atomic_store(&read_rc, (long)r);
    atomic_store(&read_errno, r < 0 ? (long)errno : 0);
    atomic_store(&read_done, 1);
    for (;;)
        pause();
    return NULL;
}

static void status(const char *name, long made)
{
    snprintf(line, sizeof line, "made %ld entered %ld returned %ld mapped %ld failed %ld\n", made,
             atomic_load(&entered), atomic_load(&returned), atomic_load(&mapped),
             atomic_load(&failed));
    put(name, line);
}

static int hold(const char *file, long want, long secs)
{
    target = open(file, O_RDWR | O_CLOEXEC);
    memfd = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    if (target < 0 || memfd < 0) {
        put("held", "setup: the file or /proc/self/mem not opened\n");
        return 1;
    }
    page = mmap(NULL, FILESZ, PROT_READ, MAP_SHARED, target, 0);
    char *region = mmap(NULL, (size_t)(want + 1) * STACK, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (page == MAP_FAILED || region == MAP_FAILED) {
        put("held", "setup: mappings not made\n");
        return 1;
    }
    status("held", 0); /* every buffer used later touched now */
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstack(&attr, region + (size_t)want * STACK, STACK);
    pthread_t t;
    if (pthread_create(&t, &attr, reader, NULL) != 0) {
        put("held", "setup: the reader not made\n");
        return 1;
    }
    long made = 0;
    int err = 0;
    pthread_barrier_init(&gate, NULL, (unsigned)want + 1);
    while (made < want && !err) {
        for (long b = 0; b < BATCH && made < want; b++) {
            pthread_attr_setstack(&attr, region + made * STACK, STACK);
            err = pthread_create(&t, &attr, caller, NULL);
            if (err)
                break;
            made++;
        }
        nap(50);
    }
    if (made < want) {
        snprintf(line, sizeof line, "setup: %ld of %ld threads made: %s\n", made, want,
                 strerror(err));
        put("held", line);
        return 1; /* the made threads wait at the gate: the exit ends them */
    }
    for (int i = 0; i < 1200 && atomic_load(&ready) < want; i++)
        nap(100);
    /* the reader's fault: the lock held while the READ waits */
    atomic_store(&go_read, 1);
    for (int i = 0; i < 200 && !there("read-held"); i++)
        nap(50);
    if (!there("read-held")) {
        put("held", "setup: no READ held by the file system within 10 s\n");
        return 1;
    }
    nap(200);
    /* the reader's read must still wait in its fault: else nothing holds the lock */
    if (atomic_load(&read_done)) {
        snprintf(line, sizeof line, "setup: the reader's fault did not wait (pread %ld, errno %ld)\n",
                 atomic_load(&read_rc), atomic_load(&read_errno));
        put("held", line);
        return 1;
    }
    /* the loop below faults nothing in once the calls are queued: its
     * first clock_gettime() would fault in the vDSO's time page, and that
     * fault waits behind the queued calls (the rev5 lab: the holder stuck
     * in lock_mm_and_find_vma on 6.8, its status unwritten until the file
     * system's own timer answered the READ and every call returned) */
    double t0 = now();
    pthread_barrier_wait(&gate);
    /* held until the release (the file system's), then every call returns */
    t0 = now();
    while (now() - t0 < 600) {
        status("held", made);
        if (atomic_load(&returned) == made)
            break;
        nap(1000);
    }
    status("done", made);
    sleep((unsigned)secs);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 5 && strcmp(argv[1], "serve") == 0) {
        snprintf(dir, sizeof dir, "%s", argv[3]);
        long secs = atol(argv[4]);
        return secs > 0 ? serve(argv[2], secs) : 2;
    }
    if (argc == 6 && strcmp(argv[1], "hold") == 0) {
        snprintf(dir, sizeof dir, "%s", argv[3]);
        long want = atol(argv[4]), secs = atol(argv[5]);
        if (want <= 0 || want > 200000 || secs <= 0)
            return 2;
        return hold(argv[2], want, secs);
    }
    fprintf(stderr, "usage: %s serve <mountpoint> <dir> <seconds> | hold <file> <dir> <threads> <seconds>\n",
            argv[0]);
    return 2;
}
