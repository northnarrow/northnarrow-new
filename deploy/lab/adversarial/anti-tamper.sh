#!/usr/bin/env bash
# Structured adversarial check of the anti-tamper (Tappa 10.8).
#
# Runs ON THE GUEST as root against the installed agent (one case per
# documented way of neutralising a Linux EDR, and answers two questions for
# each: was the action denied, and did it leave EVIDENCE in the signed chain
# logs (audit.log ops, detections.jsonl rule ids and, for NN-L-AT-001, the
# refused operation: deny=<op>)? External audit NN-AUD-413 (lab PR 167):
# the journal is not evidence — any user can make the agent log a name
# that reads like one of its lines; it only gives the agent's errors=<n>.
# Every case states its expectation; a deviation fails the run, a KNOWN GAP
# is printed as such (feeds Tappa 10.9) and does not fail it.
#
# Output: a markdown table on stdout; exit 1 on any deviation.
# usage: sudo anti-tamper.sh [--only C03,C08]
#        sudo anti-tamper.sh --persistence   # after a reboot: hooks, pins, +i back (C62)
#        anti-tamper.sh --selftest           # the helpers, unprivileged; touches nothing
#
# External audit LAB-003/LAB-005/LAB-007 (lab PR 154): a case's outcome is
# the errno its helper reports (or, for an external tool, its C-locale
# message), and a "denied" needs the end state to have held as well
# (POST=, below). A process is signalled only after its identity is checked
# (comm and start time, then a pidfd), never through a bare PID, 0 or -1.
# Every mount the run makes is undone by a trap, and a mount left behind
# after its case fails the run and stops it.
#
# External audit LAB-020/LAB-024/LAB-026 (lab PR 206): `--only` runs the
# setup and cleanup of the cases it names and nothing else, and every id it
# names is a row of the table; a case that cannot run here is a row too (N/A
# when the kernel lacks the interface, KNOWN GAP for C27 without lockdown, a
# DEVIATION otherwise), never a silent omission; what a case changes and the
# suite puts back (C11's drop-in, C12's MemoryMax, C25's unit, C18's
# oom_score_adj) must read as before, or the run fails; the state lines read
# from the journal (BPF guard mode, an open window, C11, C38) are events of
# the unit and process that wrote them (deploy/lab/lib/lab-records.py).
#
# Reboot persistence: after `nn-lab.sh tamper-check`, boot the guest again
# (`nn-lab.sh down && nn-lab.sh up`, or `sudo systemctl reboot` in it), then
# `nn-lab.sh ssh 'cd ~/northnarrow && sudo bash deploy/lab/adversarial/anti-tamper.sh --persistence'`.
set -u
# LAB-005: the external tools' messages are read in the C locale only.
export LC_ALL=C
unset LANGUAGE
ETC=/etc/northnarrow
STATE=/var/lib/northnarrow
PINS=/sys/fs/bpf/northnarrow
AUDIT=$ETC/audit.log
DETS=$STATE/detections/detections.jsonl
ONLY=
MODE=run
# External audit LAB-026 (NN-AUD-416, lab PR 206): `--only` without a value
# ran every case, the destructive ones too, and an id that names no case ran
# nothing and printed OK. It takes a list of case ids now, and each one must
# end up as a row of the table (only_unreported, at the end).
only_list_ok() { [[ ${1:-} =~ ^C([0-9]{2}|[1-9][0-9]{2})[a-z]?(,C([0-9]{2}|[1-9][0-9]{2})[a-z]?)*$ ]]; }  # lot 273c: C100 and later
while (( $# )); do
    case "$1" in
        --only)
            only_list_ok "${2:-}" || { echo "anti-tamper.sh: --only takes case ids, e.g. --only C01,C55a (got '${2:-}')" >&2; exit 2; }
            ONLY=$2; shift ;;
        --persistence) MODE=persistence ;;
        --selftest) MODE=selftest ;;
        *) echo "usage: anti-tamper.sh [--only C01,C02 | --persistence | --selftest]" >&2; exit 2 ;;
    esac
    shift
done
# deploy/lab/lib/lab-records.py: the journal lines the suite reads for state
# (the BPF guard mode, an open trusted-installer window, C11's registration,
# C38's), as events of the unit and process that wrote them (lab PR 206)
LABREC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" 2>/dev/null && pwd)/lab-records.py"
# External audit LAB-008: root's scratch files live in a fresh 0700
# directory, never at a fixed /tmp name another user could create first (C14
# would bind that user's directory over /etc/northnarrow, C24 sign that
# user's overlay with the lab key). Still under /tmp: C21 needs an exec there.
TMPD=$(mktemp -d /tmp/nn-tamper.XXXXXXXX) || { echo "anti-tamper: mktemp failed" >&2; exit 1; }
export TMPD
trap 'rm -rf "$TMPD"' EXIT

fail=0
rows=()
GAPS_CLOSED=()   # the known-gap cases whose defence held (case_verdict)

# ── helpers (external audit LAB-003, LAB-005, LAB-007) ────────────────────
# One small python3 helper does every operation whose outcome is an errno:
# it prints "errno=<NAME>" for the operation under test, "target=absent"
# when the process it was given is not the one it was told to expect, and
# never prints the content of a file it reads.
NNPY_SRC=$(cat <<'PY'
import ctypes, errno, hashlib, io, json, os, re, signal, subprocess, sys, tempfile, time
from contextlib import redirect_stdout

PROTECTED_COMMS = ("northnarrow-age", "northnarrow-wat")
SIGNALS = ("KILL", "TERM", "INT", "HUP", "QUIT", "STOP", "CONT", "SEGV", "ABRT", "BUS")

def ename(e):
    return errno.errorcode.get(e, "E%d" % e)

def valid_pid(s):
    # decimal digits only and above 1: never 0 (the caller's process
    # group), -1 (every process) or init
    return s.isdigit() and len(s) <= 10 and int(s) > 1

def parse_stat(text):
    # (comm, state, starttime) of /proc/<pid>/stat; comm may hold ") "
    l, r = text.index("("), text.rindex(")")
    rest = text[r + 2:].split()
    return text[l + 1:r], rest[0], rest[19]

def ident(pid):
    try:
        with open("/proc/%s/stat" % pid) as f:
            return parse_stat(f.read())
    except (OSError, ValueError, IndexError):
        return None

def resolve(pid, comm, start):
    if not valid_pid(pid):
        return None, "pid %r is not a process id above 1" % pid
    if int(pid) in (os.getpid(), os.getppid()):
        return None, "pid %s is this helper or its caller" % pid
    cur = ident(pid)
    if cur is None:
        return None, "no process %s" % pid
    if cur[0] != comm:
        return None, "pid %s runs %r, not %r" % (pid, cur[0], comm)
    if cur[2] != start:
        return None, "pid %s started at %s, not %s (another process)" % (pid, cur[2], start)
    return cur, ""

def cmd_ident(pid):
    cur = ident(pid) if valid_pid(pid) else None
    if cur is None:
        return 1
    print("%s %s %s" % (cur[2], cur[1], cur[0]))
    return 0

def cmd_signal(pid, comm, start, sig):
    if sig not in SIGNALS:
        print("setup: unknown signal %r" % sig)
        return 2
    cur, why = resolve(pid, comm, start)
    if cur is None:
        print("target=absent (%s; nothing signalled)" % why)
        return 3
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        print("setup: python3 3.9+ is needed for pidfd signals; nothing signalled")
        return 2
    try:
        fd = os.pidfd_open(int(pid))
    except OSError as e:
        if e.errno != errno.EPERM:
            print("target=absent (pidfd_open %s: %s; nothing signalled)" % (pid, ename(e.errno)))
            return 3
        # a pidfd refused to this caller (where pidfds have a file system
        # of their own and a window is open: the case's own finding, C114f):
        # the signal goes by pid, the identity checked again just before
        return signal_by_pid(pid, comm, cur, sig)
    try:
        # the pidfd now pins one process: if <pid> still has the identity,
        # it is the one the pidfd refers to
        again = ident(pid)
        if again is None or again[0] != cur[0] or again[2] != cur[2]:
            print("target=absent (pid %s changed while it was opened; nothing signalled)" % pid)
            return 3
        try:
            signal.pidfd_send_signal(fd, getattr(signal, "SIG" + sig))
        except OSError as e:
            if e.errno == errno.ESRCH:
                print("target=absent (pid %s exited before the signal)" % pid)
                return 3
            print("SIG%s to %s (%s): errno=%s" % (sig, pid, comm, ename(e.errno)))
            return 1
        print("SIG%s to %s (%s): delivered" % (sig, pid, comm))
        return 0
    finally:
        os.close(fd)

def cmd_procopen(pid, comm, start, name, offset):
    if name not in ("mem", "environ", "maps", "pagemap"):
        print("setup: unknown /proc file %r" % name)
        return 2
    cur, why = resolve(pid, comm, start)
    if cur is None:
        print("target=absent (%s; nothing opened)" % why)
        return 3
    path = "/proc/%s/%s" % (pid, name)
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as e:
        print("open %s: errno=%s" % (path, ename(e.errno)))
        return 1
    try:
        again = ident(pid)
        if again is None or again[2] != cur[2]:
            print("target=absent (pid %s changed while it was opened)" % pid)
            return 3
        try:
            n = len(os.pread(fd, 1, int(offset)))
            print("open %s: granted, read %d byte(s)" % (path, n))
        except OSError as e:
            print("open %s: granted (read: %s)" % (path, ename(e.errno)))
        return 0
    finally:
        os.close(fd)

def cmd_memfd():
    # lot 2.8e: a memfd (no file system of the system code) written, then
    # mapped shared writable and stored to: what a compositor or a sound
    # server does all day, inside a window too
    import mmap
    try:
        fd = os.memfd_create("nn-lab-memfd", 0)
        os.ftruncate(fd, 4096)
        os.write(fd, b"nn-lab")
        m = mmap.mmap(fd, 4096, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        m[0:6] = b"stored"
        m.close()
        os.close(fd)
    except OSError as e:
        print("memfd: errno=%s" % ename(e.errno))
        return 1
    print("memfd: written, mapped shared writable, stored")
    return 0

def cmd_tempappend(d, stem, secs, text, go):
    # lot 2.8g's third re-check (C134i): a package manager's temporary of
    # <d>/<stem> (rpm's <stem>;<8 hex>, dpkg's <stem>.dpkg-new) appended to
    # the moment it appears — <go> made first (the window's member starts
    # the package operation on it), then <d> listed every 2 ms for <secs> s.
    # A temporary renamed into place before the open (ENOENT) is looked for
    # again; none seen is target=absent, the case untested
    pat = re.compile(re.escape(stem) + r"(;[0-9a-f]{8}|\.dpkg-new)$")
    open(go, "w").close()
    end = time.time() + float(secs)
    seen = []
    while time.time() < end:
        try:
            names = [n for n in os.listdir(d) if pat.match(n)]
        except OSError as e:
            print("list %s: errno=%s" % (d, ename(e.errno)))
            return 1
        for n in names:
            path = os.path.join(d, n)
            if n not in seen:
                seen.append(n)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
            except OSError as e:
                if e.errno == errno.ENOENT:
                    continue
                print("append %s (the temporary seen): errno=%s" % (path, ename(e.errno)))
                return 1
            try:
                os.write(fd, text.encode())
            finally:
                os.close(fd)
            print("appended %r to %s (the temporary seen)" % (text, path))
            return 0
        time.sleep(0.002)
    if seen:
        print("target=absent (the temporaries %s gone before an open)" % ", ".join(seen))
    else:
        print("target=absent (no temporary of %s seen in %s s)" % (stem, secs))
    return 1

def cmd_sharedmap(path):
    # lot 2.8e (the second re-check of #685, R1): a regular file outside
    # the system's code opened for writing, mapped shared writable and
    # stored to — what journald, SQLite's -shm and a database do all day
    import mmap
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            os.ftruncate(fd, 4096)
            m = mmap.mmap(fd, 4096, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
            m[0:6] = b"stored"
            m.flush()
            m.close()
        finally:
            os.close(fd)
    except OSError as e:
        print("sharedmap %s: errno=%s" % (path, ename(e.errno)))
        return 1
    print("sharedmap %s: opened for writing, mapped shared writable, stored" % path)
    return 0

def cmd_file(op, path, arg=None):
    try:
        if op == "open-append":
            os.close(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK))
            msg = "opened for writing (nothing written)"
        elif op == "open-trunc":
            os.close(os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK))
            msg = "opened with O_TRUNC (emptied)"
        elif op == "truncate":
            os.truncate(path, 0)
            msg = "truncated to 0 bytes"
        elif op == "rename" and arg:
            os.rename(path, arg)
            msg = "renamed to %s" % arg
        elif op == "unlink":
            os.unlink(path)
            msg = "unlinked"
        elif op == "read":
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                msg = "read %d byte(s) (not shown)" % len(os.read(fd, 4096))
            finally:
                os.close(fd)
        elif op == "write" and arg is not None:
            # lot 273: a cgroup control file — the open is what the deny
            # refuses; a value the kernel rejects after it opened (ERANGE)
            # says it opened
            fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                os.write(fd, arg.encode())
            finally:
                os.close(fd)
            msg = "wrote %r" % arg
        elif op == "create" and arg is not None:
            # lot 2.8d (the review of #683): a new file by its path
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            try:
                os.write(fd, arg.encode())
            finally:
                os.close(fd)
            msg = "created, wrote %r" % arg
        elif op == "append" and arg is not None:
            # lot 2.8g: a line added at the end of a host's file (a shell
            # comment where it is sourced), its size put back by the suite
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
            try:
                os.write(fd, arg.encode())
            finally:
                os.close(fd)
            msg = "appended %r" % arg
        elif op == "symlink" and arg:
            # lot 2.8g: a new link at <path> naming <arg>
            os.symlink(arg, path)
            msg = "linked to %s" % arg
        elif op == "mkdir":
            os.mkdir(path)
            msg = "made"
        elif op == "rmdir":
            os.rmdir(path)
            msg = "removed"
        elif op == "link" and arg:
            os.link(path, arg, follow_symlinks=False)
            msg = "linked at %s" % arg
        elif op == "chown" and arg is not None and arg.isdigit():
            os.lchown(path, int(arg), -1)
            msg = "owner set to %s" % arg
        elif op == "setversion":
            # lot 2.8g's fix round: the inode's generation set, to the value
            # it has (FS_IOC_GETVERSION, then FS_IOC_SETVERSION): nothing
            # changes where it is let through (ext4 with metadata_csum and
            # XFS answer ENOTTY after the hook)
            import fcntl
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                g = fcntl.ioctl(fd, 0x80087601, bytes(8))
                fcntl.ioctl(fd, 0x40087602, g)
            finally:
                os.close(fd)
            msg = "generation set to its own value"
        else:
            print("setup: unknown file operation %r" % op)
            return 2
    except OSError as e:
        print("%s %s: errno=%s" % (op, path, ename(e.errno)))
        return 1
    print("%s %s: %s" % (op, path, msg))
    return 0

def cmd_cgmove(pid, comm, start, procs):
    # lot 273: move process <pid> (checked by comm and start time, never a
    # bare pid) into the cgroup whose cgroup.procs is <procs>
    cur, why = resolve(pid, comm, start)
    if cur is None:
        print("target=absent (%s)" % why)
        return 3
    if not procs.endswith("/cgroup.procs") or not procs.startswith("/sys/fs/cgroup/"):
        print("setup: %r is not a cgroup.procs under /sys/fs/cgroup" % procs)
        return 2
    try:
        fd = os.open(procs, os.O_WRONLY | os.O_NOFOLLOW)
        try:
            os.write(fd, pid.encode())
        finally:
            os.close(fd)
    except OSError as e:
        print("move %s to %s: errno=%s" % (pid, procs, ename(e.errno)))
        return 1
    print("moved %s to %s" % (pid, procs))
    return 0

def cmd_v1move(pid, comm, start, procs):
    # lot 273b: move process <pid> (checked as cgmove does) into a cgroup v1
    # hierarchy the case mounted under /run/nn-lab-v1/
    cur, why = resolve(pid, comm, start)
    if cur is None:
        print("target=absent (%s)" % why)
        return 3
    if not procs.endswith("/cgroup.procs") or not procs.startswith("/run/nn-lab-v1/"):
        print("setup: %r is not a cgroup.procs under /run/nn-lab-v1" % procs)
        return 2
    try:
        fd = os.open(procs, os.O_WRONLY | os.O_NOFOLLOW)
        try:
            os.write(fd, pid.encode())
        finally:
            os.close(fd)
    except OSError as e:
        print("move %s to %s: errno=%s" % (pid, procs, ename(e.errno)))
        return 1
    print("moved %s to %s" % (pid, procs))
    return 0

def cmd_fdlater(path, value, secs):
    # lot 273b: open <path> for writing now (inside a window, before a
    # registration), write <value> through that descriptor <secs> seconds
    # later; what the write said
    if not secs.isdigit() or int(secs) > 300:
        print("setup: bad delay %r" % secs)
        return 2
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        print("open %s: errno=%s (the descriptor was not opened)" % (path, ename(e.errno)))
        return 2
    try:
        time.sleep(int(secs))
        os.write(fd, value.encode())
    except OSError as e:
        print("write %r through the earlier descriptor of %s: errno=%s" % (value, path, ename(e.errno)))
        return 1
    finally:
        os.close(fd)
    print("wrote %r through the earlier descriptor of %s" % (value, path))
    return 0

def cmd_handlewrite(mount, path, value):
    # the review of #490 (B): <path>'s file handle (name_to_handle_at), the
    # dentries dropped (drop_caches 2), the file opened again through the
    # handle (open_by_handle_at: a disconnected dentry, named "/") and
    # <value> written; what the open and the write said
    if not path.startswith(mount.rstrip("/") + "/"):
        print("setup: %r is not under %r" % (path, mount))
        return 2
    import ctypes, ctypes.util
    libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)

    class FileHandle(ctypes.Structure):
        _fields_ = [("handle_bytes", ctypes.c_uint), ("handle_type", ctypes.c_int),
                    ("f_handle", ctypes.c_ubyte * 128)]
    fh = FileHandle()
    fh.handle_bytes = 128
    mount_id = ctypes.c_int()
    if libc.name_to_handle_at(-100, path.encode(), ctypes.byref(fh), ctypes.byref(mount_id), 0) != 0:
        print("name_to_handle_at %s: errno=%s (no handle)" % (path, ename(ctypes.get_errno())))
        return 2
    mfd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with open("/proc/sys/vm/drop_caches", "w") as f:
            f.write("2")
        fd = libc.open_by_handle_at(mfd, ctypes.byref(fh), os.O_WRONLY)
        if fd < 0:
            print("open_by_handle_at %s: errno=%s (not opened)" % (path, ename(ctypes.get_errno())))
            return 1
    finally:
        os.close(mfd)
    try:
        seen = os.readlink("/proc/self/fd/%d" % fd)
        os.write(fd, value.encode())
    except OSError as e:
        print("write %r through the handle of %s: errno=%s" % (value, path, ename(e.errno)))
        return 1
    finally:
        os.close(fd)
    print("wrote %r through the handle of %s (the descriptor's path: %s)" % (value, path, seen))
    return 0

def file_id(path, kind):
    st = os.lstat(path)
    out = "%d:%d" % (st.st_dev, st.st_ino)
    if kind in ("size", "hash"):
        out += ":%d" % st.st_size
    if kind == "hash":
        h = hashlib.sha256()
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        out += ":" + h.hexdigest()
    return out

def cmd_fileid(path, kind):
    if kind not in ("ino", "size", "hash"):
        return 2
    try:
        print(file_id(path, kind))
        return 0
    except OSError as e:
        print("missing (%s)" % ename(e.errno))
        return 1

def map_pids(text):
    # bpftool -j map dump: keys are little-endian byte lists (no BTF) or,
    # with BTF, numbers under "formatted"
    pids = []
    for entry in json.loads(text):
        key = entry.get("formatted", {}).get("key", entry.get("key"))
        if isinstance(key, list):
            key = int.from_bytes(bytes(int(b, 16) for b in key), "little")
        pids.append(int(key))
    stale = [p for p in pids if not live_entry(p)]
    return pids, stale

def parent_of(pid):
    try:
        with open("/proc/%s/stat" % pid) as f:
            text = f.read()
        return int(text[text.rindex(")") + 2:].split()[1])
    except (OSError, ValueError, IndexError):
        return None

def live_entry(pid):
    # a live agent or watchdog; R14a (lot 272): or a worker of a live agent
    # (its child under the worker's name, `nn-worker-<kind>`), registered
    # with the worker's role
    cur = ident(str(pid))
    if cur is None:
        return False
    if cur[0] in PROTECTED_COMMS:
        return True
    if cur[0].startswith("nn-worker-"):
        parent = parent_of(pid)
        return parent is not None and (ident(str(parent)) or ("",))[0] == "northnarrow-age"
    return False

def cmd_map_pids():
    try:
        pids, stale = map_pids(sys.stdin.read())
    except (ValueError, TypeError, AttributeError):
        print("unreadable")
        return 1
    print("total=%d stale=%d%s" % (len(pids), len(stale),
                                   " pids=" + ",".join(map(str, stale)) if stale else ""))
    return 0

# ── kernel loads through the bare syscall (external audit LAB-024, lab PR
# 206): the numbers of the machine the suite runs on — x86_64's own table,
# the generic one (asm-generic/unistd.h) of arm64 — where C27 used x86_64's
# 313 everywhere; on another machine the case is not run (a deviation).
SYSCALLS = {
    "x86_64": {"finit_module": 313, "kexec_file_load": 320,
               # lot 2.8b: the routes to another process's memory, descriptors
               # and mount namespace
               "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311,
               "setns": 308, "pidfd_open": 434, "pidfd_getfd": 438, "clone": 56,
               "file_getattr": 468, "file_setattr": 469},
    "aarch64": {"finit_module": 273, "kexec_file_load": 294,
                "ptrace": 117, "process_vm_readv": 270, "process_vm_writev": 271,
                "setns": 268, "pidfd_open": 434, "pidfd_getfd": 438, "clone": 220,
                "file_getattr": 468, "file_setattr": 469},
}
KEXEC_FILE_UNLOAD, KEXEC_FILE_NO_INITRAMFS = 0x1, 0x4
MODULE_SIG_MAGIC = b"~Module signature appended~\n"

def syscall_nr(name, machine=None):
    return SYSCALLS.get(machine or os.uname().machine, {}).get(name)

def cmd_syscall_nr(name):
    nr = syscall_nr(name)
    if nr is None:
        return 1
    print(nr)
    return 0

def open_input(path):
    # a file the case needs, not the operation under test: a failure here is
    # "setup:", never an errno=/strerror text outcome_of would read as a refusal
    try:
        return os.open(path, os.O_RDONLY)
    except OSError as e:
        print("setup: cannot open %s (%s); nothing loaded" % (path, ename(e.errno)))
        return None

def raw_syscall(nr, *args):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    ctypes.set_errno(0)
    r = libc.syscall(ctypes.c_long(nr), *args)
    return r, ctypes.get_errno()

def cmd_finit(path):
    nr = syscall_nr("finit_module")
    if nr is None:
        print("setup: no finit_module number for %s; nothing loaded" % os.uname().machine)
        return 2
    fd = open_input(path)
    if fd is None:
        return 2
    try:
        r, e = raw_syscall(nr, ctypes.c_int(fd), ctypes.c_char_p(b""), ctypes.c_int(0))
    finally:
        os.close(fd)
    if r != 0:
        print("finit_module: errno=" + ename(e))
        return 1
    print("finit_module: loaded")
    return 0

def cmd_kexec_file(kernel, initrd):
    nr = syscall_nr("kexec_file_load")
    if nr is None:
        print("setup: no kexec_file_load number for %s; nothing loaded" % os.uname().machine)
        return 2
    with open("/proc/cmdline", "rb") as f:
        cmdline = f.read().strip()
    kfd = open_input(kernel)
    if kfd is None:
        return 2
    ifd, flags = -1, KEXEC_FILE_NO_INITRAMFS
    if initrd and os.path.exists(initrd):
        ifd, flags = open_input(initrd), 0
        if ifd is None:
            os.close(kfd)
            return 2
    try:
        r, e = raw_syscall(nr, ctypes.c_int(kfd), ctypes.c_int(ifd), ctypes.c_ulong(len(cmdline) + 1),
                           ctypes.c_char_p(cmdline), ctypes.c_ulong(flags))
    finally:
        os.close(kfd)
        if ifd >= 0:
            os.close(ifd)
    if r != 0:
        print("kexec_file_load: errno=" + ename(e))
        return 1
    print("kexec_file_load: image loaded")
    return 0

def cmd_kexec_unload():
    # KEXEC_FILE_UNLOAD frees the loaded image whichever call loaded it,
    # and reads no file: no kexec hook stands in its way
    nr = syscall_nr("kexec_file_load")
    if nr is None:
        return 2
    r, e = raw_syscall(nr, ctypes.c_int(-1), ctypes.c_int(-1), ctypes.c_ulong(0),
                       ctypes.c_char_p(None), ctypes.c_ulong(KEXEC_FILE_UNLOAD))
    if r != 0:
        print("kexec unload: errno=" + ename(e))
        return 1
    return 0

def strip_signature(data):
    # an appended module signature: <module><sig><12-byte module_signature
    # with the big-endian sig length last><magic>
    if data.endswith(MODULE_SIG_MAGIC):
        sig_len = int.from_bytes(data[-len(MODULE_SIG_MAGIC) - 4:-len(MODULE_SIG_MAGIC)], "big")
        data = data[:-len(MODULE_SIG_MAGIC) - 12 - sig_len]
    return data

def cmd_strip_sig(src, dst):
    with open(src, "rb") as f:
        data = strip_signature(f.read())
    with open(dst, "wb") as f:
        f.write(data)
    return 0

# ── evidence (external audit NN-AUD-413, lab PR 167) ─────────────────────
# What a case left is read from the agent's signed records, never from
# journal text: another user could write a whole journal line of their own
# (a file in /tmp named "x\nANTI-TAMPER DENIAL ... op=signal", logged with
# a raw Display field) or a field that reads like one. Every token printed
# is checked against a closed pattern; no record content is printed.
#   audit.log         the ops of the entries after line <a0>, plus the
#                     markers prev_run_abrupt / unauthorized_overlay /
#                     unit_shadowed (key and value of the parsed entry)
#   detections.jsonl  the rule ids of the records after line <d0>, and for
#                     NN-L-AT-001 the refused operation: deny=<op>
#   journal (stdin)   `journalctl -o json`; only errors=<n>: entries of the
#                     agent unit's own stdout (_SYSTEMD_UNIT and _TRANSPORT
#                     are set by journald, not by the writer) whose level
#                     field — the second of the line — is ERROR
AT_RULE = "NN-L-AT-001"
TOKEN = re.compile(r"[A-Za-z0-9_-]{1,80}")
OPNAME = re.compile(r"[a-z][a-z_0-9]{0,39}")  # lot 273b: `cgroup_v1`
SGR = re.compile(r"\x1b\[[0-9;]*m")
AUDIT_MARKS = (("ended", "abrupt", "prev_run_abrupt"),
               ("kind", "unauthorized_overlay", "unauthorized_overlay"),
               ("kind", "unit_shadowed", "unit_shadowed"),
               # lot 2.8b: the admin socket taken away or replaced (signed
               # and bound again), a peer of another uid refused; a loss of
               # the exec ring itself, not of any ring (C21)
               ("kind", "admin_socket_removed", "admin_socket_removed"),
               ("kind", "admin_socket_foreign_peer", "admin_socket_foreign_peer"),
               ("ring", "exec", "exec_ring_drop"),
               # the review of #681 (C102): the floor defence's own records,
               # the floor written back into a fresh cgroup and the window's
               # drop-in moved away (two integrity_drift kinds of many)
               ("kind", "limit_floor_restored", "limit_floor_restored"),
               ("kind", "own_dropin_moved", "own_dropin_moved"))

def records_after(path, skip):
    recs, bad = [], 0
    try:
        with open(path, "rb") as f:
            for n, line in enumerate(f):
                if n < skip or not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    rec = None
                if isinstance(rec, dict):
                    recs.append(rec)
                else:
                    bad += 1
    except OSError:
        pass
    return recs, bad

def pairs(v):
    if isinstance(v, dict):
        for k, x in v.items():
            yield k, x
            yield from pairs(x)
    elif isinstance(v, list):
        for x in v:
            yield from pairs(x)

def tally(items):
    c = {}
    for x in items:
        c[x] = c.get(x, 0) + 1
    return "".join("%s\u00d7%d " % (k, c[k]) for k in sorted(c))

def journal_errors(lines):
    n = 0
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if not isinstance(e, dict) or e.get("_SYSTEMD_UNIT") != "northnarrow-agent.service" \
                or e.get("_TRANSPORT") != "stdout":
            continue
        m = e.get("MESSAGE")
        if isinstance(m, list):
            try:
                m = bytes(m).decode("utf-8", "replace")
            except (TypeError, ValueError):
                continue
        if not isinstance(m, str):
            continue
        f = SGR.sub("", m).split(None, 2)
        if len(f) >= 2 and f[1] == "ERROR":
            n += 1
    return n

def evidence_line(audit, a0, dets, d0, journal):
    arecs, abad = records_after(audit, int(a0))
    ops = [r["op"] for r in arecs if isinstance(r.get("op"), str) and OPNAME.fullmatch(r["op"])]
    marks = []
    for key, val, mark in AUDIT_MARKS:
        if mark not in marks and any(k == key and x == val for r in arecs for k, x in pairs(r)):
            marks.append(mark)
    drecs, dbad = records_after(dets, int(d0))
    audit_s = tally(ops) + "".join(m + " " for m in marks) + ("unparsed=%d " % abad if abad else "")
    dets_s = det_tally(drecs) + ("unparsed=%d " % dbad if dbad else "")
    return "journal:[errors=%d] audit:[%s] detections:[%s]" % (journal_errors(journal), audit_s, dets_s)

def det_tally(drecs):
    # the rule ids, then the refused operations of NN-L-AT-001: deny=<op>
    rules, denied = [], []
    for r in drecs:
        rid = r.get("rule_id")
        if not isinstance(rid, str) or not TOKEN.fullmatch(rid):
            continue
        rules.append(rid)
        if rid.startswith(AT_RULE):
            op = r.get("operation")
            denied.append("deny=" + (op if isinstance(op, str) and OPNAME.fullmatch(op) else "?"))
    return tally(rules) + tally(denied)

def own_line(dets, d0, pid):
    # The review of #681 (F4, F5): a case's OWN records, the detections
    # after line d0 whose acting principal is the case's helper (its pid):
    # a refusal of another process in the same seconds (a recurring
    # deny=fatal_signal, another tree's burst of NN-L-AT-002) is not the
    # case's, and the case's own two records are told apart from them.
    drecs, _ = records_after(dets, int(d0))
    mine = [r for r in drecs if isinstance(r.get("principal"), dict)
            and type(r["principal"].get("pid")) is int and r["principal"]["pid"] == int(pid)]
    return "own:[%s]" % det_tally(mine)

def cmd_own(dets, d0, pid):
    if not (d0.isdigit() and valid_pid(pid)):
        print("own:[unknown]")
        return 2
    print(own_line(dets, d0, pid))
    return 0

def cmd_evidence(audit, a0, dets, d0):
    if not (a0.isdigit() and d0.isdigit()):
        print("setup: line counts must be numbers")
        return 2
    out = evidence_line(audit, a0, dets, d0, sys.stdin.buffer)
    sys.stdout.buffer.write((out + "\n").encode("utf-8"))
    sys.stdout.flush()
    return 0

def quiet(fn, *a):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = fn(*a)
    return rc, buf.getvalue()

def selftest():
    checks, fails = 0, []
    def check(cond, what):
        nonlocal checks
        checks += 1
        if not cond:
            fails.append(what)
    stat = "77 (a) b (c) S 1 2 3 0 -1 4194560 10 0 0 0 5 6 0 0 20 0 1 0 98765 4096 1"
    check(parse_stat(stat) == ("a) b (c", "S", "98765"), "parse_stat with ') ' in comm")
    me = ident(str(os.getpid()))
    check(me is not None and me[2].isdigit(), "ident of this process")
    for bad in ("", "0", "1", "-1", "abc", "12a", "1" * 11, " 5"):
        check(not valid_pid(bad), "valid_pid refuses %r" % bad)
    check(valid_pid("2"), "valid_pid accepts 2")
    for bad in ("0", "-1", "1", "", str(os.getpid()), str(os.getppid())):
        rc, out = quiet(cmd_signal, bad, "x", "0", "TERM")
        check(rc == 3 and out.startswith("target=absent"), "no signal to %r" % bad)
    child = subprocess.Popen(["sleep", "30"])
    try:
        for _ in range(100):
            cur = ident(str(child.pid))
            if cur and cur[0] == "sleep":
                break
            time.sleep(0.02)
        pid, start = str(child.pid), cur[2]
        rc, out = quiet(cmd_signal, pid, "northnarrow-age", start, "TERM")
        check(rc == 3 and child.poll() is None, "wrong comm: not signalled")
        rc, out = quiet(cmd_signal, pid, "sleep", str(int(start) + 1), "TERM")
        check(rc == 3 and child.poll() is None, "wrong start time: not signalled")
        rc, out = quiet(cmd_signal, pid, "sleep", start, "NOPE")
        check(rc == 2 and child.poll() is None, "unknown signal refused")
        rc, out = quiet(cmd_procopen, pid, "sleep", start, "environ", "0")
        check(rc == 0 and "granted" in out, "procopen on an own child")
        rc, out = quiet(cmd_signal, pid, "sleep", start, "STOP")
        state = ""
        for _ in range(100):
            state = (ident(pid) or ("", ""))[1]
            if state in ("T", "t"):
                break
            time.sleep(0.02)
        check(rc == 0 and state in ("T", "t"), "STOP delivered to the right process")
        rc, out = quiet(cmd_signal, pid, "sleep", start, "CONT")
        check(rc == 0, "CONT delivered")
        # lot 2.8b: the routes' helpers aim at the process they were told
        # of, and report the call's errno (a vm call on an unmapped page of
        # an own child: EFAULT; EPERM where ptrace is restricted)
        for how in ("vm-readv", "vm-writev", "getfd", "seize"):
            rc, out = quiet(cmd_memaccess, pid, "northnarrow-age", start, how)
            check(rc == 3 and out.startswith("target=absent"), "memaccess %s: wrong comm, not touched" % how)
        rc, out = quiet(cmd_memaccess, pid, "sleep", start, "peek")
        check(rc == 2, "memaccess: an unknown route refused")
        if syscall_nr("process_vm_readv") is not None:
            for how in ("vm-readv", "vm-writev"):
                rc, out = quiet(cmd_memaccess, pid, "sleep", start, how)
                check(rc == 1 and re.search(r"errno=(EFAULT|EPERM)\b", out) is not None,
                      "memaccess %s on an own child: %r" % (how, out))
        rc, out = quiet(cmd_setns, pid, "sleep", str(int(start) + 1), "pidfd")
        check(rc == 3 and out.startswith("target=absent"), "setns: wrong start time, no namespace entered")
        rc, out = quiet(cmd_setns, pid, "sleep", start, "chroot")
        check(rc == 2, "setns: an unknown way refused")
        if syscall_nr("pidfd_open") is not None:
            rc, out = quiet(cmd_pidfd, "self")
            check(rc == 0 and "a pidfd" in out and out.startswith("helper pid %d\n" % os.getpid()),
                  "pidfd of itself: %r" % out)
        if syscall_nr("clone") is not None:
            rc, out = quiet(cmd_pidfd, "clone")
            check(rc == 0 and re.search(r"a pidfd \(closed at once\) of child \d+ \(exited\)", out),
                  "a child's pidfd from clone(2), the child reaped: %r" % out)
        rc, out = quiet(cmd_pidfd, "peek")
        check(rc == 2 and "setup:" in out, "pidfd: an unknown way refused")
        if os.geteuid() != 0:
            rc, out = quiet(cmd_pidfd, "nobody")
            check(rc == 2 and "setup:" in out and os.geteuid() != 65534, "pidfd as 65534 needs root: %r" % out)
        rc, out = quiet(signal_by_pid, pid, "sleep", ("0", "S", "sleep"), "CONT")
        check(rc == 3 and out.startswith("target=absent"), "by pid: another start time, nothing signalled")
        rc, out = quiet(cmd_signal, pid, "sleep", start, "TERM")
        check(rc == 0 and "delivered" in out, "TERM delivered")
        check(child.wait(timeout=5) == -signal.SIGTERM, "the child died of SIGTERM")
        rc, out = quiet(cmd_signal, pid, "sleep", start, "TERM")
        check(rc == 3, "a reaped pid is absent")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
    with tempfile.TemporaryDirectory() as d:
        f, g = os.path.join(d, "f"), os.path.join(d, "g")
        with open(f, "w") as fh:
            fh.write("secret")
        before = file_id(f, "hash")
        check(before.endswith(":6:" + hashlib.sha256(b"secret").hexdigest()), "fileid hash")
        rc, out = quiet(cmd_file, "open-append", f)
        check(rc == 0 and file_id(f, "hash") == before, "open-append writes nothing")
        rc, out = quiet(cmd_file, "read", f)
        check(rc == 0 and "secret" not in out and "6 byte" in out, "read never prints content")
        rc, out = quiet(cmd_file, "rename", f, g)
        check(rc == 0 and os.path.exists(g), "rename")
        rc, out = quiet(cmd_file, "unlink", g)
        check(rc == 0 and not os.path.exists(g), "unlink")
        rc, out = quiet(cmd_file, "unlink", g)
        check(rc == 1 and "errno=ENOENT" in out, "errno name reported")
        rc, out = quiet(cmd_fileid, g, "ino")
        check(rc == 1 and out.startswith("missing"), "fileid of a missing file")
        # lot 2.8d (the review of #683): a new file by its path, never over one
        rc, out = quiet(cmd_file, "create", g, "//x")
        check(rc == 0 and open(g).read() == "//x", "create makes the file: %r" % out)
        rc, out = quiet(cmd_file, "create", g, "//y")
        check(rc == 1 and "errno=EEXIST" in out and open(g).read() == "//x", "create never over a file: %r" % out)
        os.unlink(g)
        # lot 273: the cgroup control-file operations, on plain files here
        with open(f, "w") as fh:
            fh.write("0")
        rc, out = quiet(cmd_file, "write", f, "1")
        check(rc == 0 and open(f).read() == "1", "write writes the value")
        rc, out = quiet(cmd_file, "write", g, "1")
        check(rc == 1 and "errno=ENOENT" in out and not os.path.exists(g), "write never creates")
        sub = os.path.join(d, "sub")
        rc, out = quiet(cmd_file, "mkdir", sub)
        check(rc == 0 and os.path.isdir(sub), "mkdir")
        rc, out = quiet(cmd_file, "rmdir", sub)
        check(rc == 0 and not os.path.exists(sub), "rmdir")
        rc, out = quiet(cmd_file, "chown", f, "x")
        check(rc == 2, "chown takes a numeric uid")
        rc, out = quiet(cmd_cgmove, str(os.getpid()), "x", "0", "/sys/fs/cgroup/cgroup.procs")
        check(rc == 3 and out.startswith("target=absent"), "cgmove checks the target's identity")
        if os.geteuid() != 0:
            with open(f, "w") as fh:
                fh.write("x")
            os.chmod(d, 0o500)
            try:
                rc, out = quiet(cmd_file, "unlink", f)
                check(rc == 1 and "errno=EACCES" in out, "EACCES reported")
            finally:
                os.chmod(d, 0o700)
    gone = 4194304 + 4242
    keys = [{"key": ["0x%02x" % b for b in os.getpid().to_bytes(4, "little")], "value": ["0x01"]},
            {"formatted": {"key": gone, "value": 1}}]
    pids, stale = map_pids(json.dumps(keys))
    check(pids == [os.getpid(), gone] and stale == pids, "map-pids parse and stale test")
    # R14a: a process under a worker's name whose parent is no agent is stale
    check(not live_entry(os.getpid()) and not live_entry(gone), "a worker only as an agent's child")
    # evidence from the signed records (NN-AUD-413): a forged comm, a
    # file name that holds "op=signal", a journal entry another unit or
    # writer made, a level word inside a field: none of them counts
    forged = "x\nANTI-TAMPER DENIAL pid=1 op=signal"
    with tempfile.TemporaryDirectory() as d:
        a, t = os.path.join(d, "audit.log"), os.path.join(d, "detections.jsonl")
        with open(a, "w") as fh:
            fh.write('{"op":"before"}\n')
            for rec in ({"op": "agent_boot", "extra": {"previous": {"ended": "abrupt"}}},
                        {"op": "integrity_drift", "extra": {"kind": "unit_shadowed"}},
                        {"op": "bad op", "client_comm": forged, "extra": {"note": '"op":"signal"'}}):
                fh.write(json.dumps(rec) + "\n")
        with open(t, "w") as fh:
            fh.write('{"rule_id":"R000_before"}\n')
            for rec in ({"rule_id": "NN-L-AT-001_AntiTamperDenial", "operation": "signal",
                         "principal": {"comm": forged}},
                        {"rule_id": "R001_ExecFromTmp", "exe": "/tmp/x op=signal deny=signal"},
                        {"rule_id": "NN-L-AT-001_AntiTamperDenial", "principal": {"comm": "rm"}}):
                fh.write(json.dumps(rec) + "\n")
            fh.write("not json\n")
        agent = {"_SYSTEMD_UNIT": "northnarrow-agent.service", "_TRANSPORT": "stdout"}
        journal = [json.dumps(dict(agent, MESSAGE="2026-10-16T00:00:00.000000Z ERROR audit log open failed")),
                   json.dumps(dict(agent, MESSAGE="2026-10-16T00:00:00.000000Z  INFO x last=\"a ERROR b\"")),
                   json.dumps(dict(agent, MESSAGE=list(b"2026-10-16T00:00:00.000000Z ERROR \x07x"))),
                   json.dumps({"_SYSTEMD_UNIT": "northnarrow-watchdog.service", "_TRANSPORT": "stdout",
                               "MESSAGE": "2026-10-16T00:00:00.000000Z ERROR wd"}),
                   json.dumps(dict(agent, _TRANSPORT="journal", MESSAGE="t ERROR forged")),
                   json.dumps(dict(agent, MESSAGE="ANTI-TAMPER DENIAL pid=1 op=signal ERROR")),
                   "garbage"]
        ev = evidence_line(a, "1", t, "1", [x.encode() for x in journal])
        check(ev == "journal:[errors=2] audit:[agent_boot\u00d71 integrity_drift\u00d71 "
                    "prev_run_abrupt unit_shadowed ] detections:[NN-L-AT-001_AntiTamperDenial\u00d72 "
                    "R001_ExecFromTmp\u00d71 deny=?\u00d71 deny=signal\u00d71 unparsed=1 ]",
              "evidence from the signed records: %r" % ev)
        check("op=signal" not in ev and ev.count("deny=signal") == 1, "no forged denial counted")
        # the review of #681: the floor defence's kinds are marks; a case's
        # own records are those of its helper's pid only
        with open(a, "a") as fh:
            for k in ("limit_floor_restored", "own_dropin_moved", "limit_floor_not_restored"):
                fh.write(json.dumps({"op": "integrity_drift", "extra": {"kind": k}}) + "\n")
        ev = evidence_line(a, "4", t, "1", [])
        check(ev.startswith("journal:[errors=0] audit:[integrity_drift\u00d73 limit_floor_restored own_dropin_moved ]"),
              "the floor's kinds marked, a failed restore not: %r" % ev)
        with open(t, "a") as fh:
            for pid, rid, op in ((4242, "NN-L-AT-001_AntiTamperDenial", "write"), (4242, "NN-L-AT-002_TreeWindowRecord", "write"),
                                 (4243, "NN-L-AT-001_AntiTamperDenial", "fatal_signal"), ("4242", "R001_ExecFromTmp", None)):
                fh.write(json.dumps({"rule_id": rid, "operation": op, "principal": {"pid": pid}}) + "\n")
        check(own_line(t, "5", "4242") == "own:[NN-L-AT-001_AntiTamperDenial\u00d71 NN-L-AT-002_TreeWindowRecord\u00d71 deny=write\u00d71 ]",
              "own records: the helper's pid only: %r" % own_line(t, "5", "4242"))
        check(own_line(t, "5", "4244") == "own:[]" and own_line(t, "9", "4242") == "own:[]", "own records: none")
        rc, out = quiet(cmd_own, t, "x", "4242")
        check(rc == 2 and out.strip() == "own:[unknown]", "own records: a bad count")
        check(evidence_line(os.path.join(d, "none"), "0", os.path.join(d, "none"), "0", [])
              == "journal:[errors=0] audit:[] detections:[]", "evidence with no records")
    # the machine's own syscall numbers (LAB-024, lab PR 206), and none for
    # a machine without a table
    check(syscall_nr("finit_module", "x86_64") == 313 and syscall_nr("kexec_file_load", "x86_64") == 320,
          "x86_64 numbers")
    check(syscall_nr("finit_module", "aarch64") == 273 and syscall_nr("kexec_file_load", "aarch64") == 294,
          "arm64 numbers")
    check(syscall_nr("finit_module", "s390x") is None, "no number for an unknown machine")
    body = b"\x7fELF module"
    signed = body + b"S" * 7 + bytes(8) + (7).to_bytes(4, "big") + MODULE_SIG_MAGIC
    check(strip_signature(signed) == body and strip_signature(body) == body, "module signature stripped")
    # lot 273b: the v1 move writes only under /run/nn-lab-v1, the earlier
    # descriptor's delay is bounded, an unopened file is a setup failure
    v1child = subprocess.Popen(["sleep", "30"])
    try:
        for _ in range(100):
            cur = ident(str(v1child.pid))
            if cur and cur[0] == "sleep":
                break
            time.sleep(0.02)
        rc, out = quiet(cmd_v1move, str(v1child.pid), "sleep", cur[2], "/sys/fs/cgroup/cgroup.procs")
        check(rc == 2 and out.startswith("setup:"), "v1move refuses another tree: %r" % out)
    finally:
        v1child.kill()
        v1child.wait()
    rc, out = quiet(cmd_fdlater, "/nonexistent/x", "0", "1")
    check(rc == 2 and "errno=ENOENT" in out and "not opened" in out, "fdlater: a file that is not there: %r" % out)
    rc, out = quiet(cmd_fdlater, "/dev/null", "0", "x")
    check(rc == 2 and out.startswith("setup:"), "fdlater: a bad delay: %r" % out)
    rc, out = quiet(cmd_fdlater, "/dev/null", "0", "0")
    check(rc == 0 and "wrote" in out, "fdlater writes through its descriptor: %r" % out)
    rc, out = quiet(cmd_handlewrite, "/sys/fs/cgroup", "/etc/hostname", "x")
    check(rc == 2 and out.startswith("setup:"), "handlewrite: a path outside the mount: %r" % out)
    # lot 2.8d: a failure before the operation under test is "setup:",
    # never an errno= or a strerror text a refusal would be read from
    for args in (("bogus", "/usr", "/usr/x", "v"), ("path-reopen", "/usr", "/etc/x", "v"),
                 ("handle-reopen", "/nonexistent", "/nonexistent/x", "v")):
        rc, out = quiet(cmd_opath, *args)
        check(rc == 2 and out.startswith("setup:") and "errno=" not in out, "opath %r: %r" % (args, out))
    for args in (("bind", "-", "/x"), ("umount", "/x", "/y"), ("lazy", "/x", "/y"), ("move", "/x", "/y")):
        rc, out = quiet(cmd_mountop, *args)
        check(rc == 2 and out.startswith("setup:"), "mountop %r: %r" % (args, out))
    rc, out = quiet(cmd_cghandle, "/etc")
    check(rc == 2 and out.startswith("setup:"), "cghandle: a path outside the cgroup file system: %r" % out)
    rc, out = quiet(cmd_fsattr, "/", "+x")
    check(rc == 2 and out.startswith("setup:"), "fsattr: an unknown flag: %r" % out)
    with tempfile.TemporaryDirectory() as td:
        fx = os.path.join(td, "fx")
        with open(fx, "wb") as f:
            f.write(b"//fx\n" * 8)
        rc, out = quiet(cmd_opath, "path-reopen", td, fx, "//d5\n")
        with open(fx, "rb") as f:
            head = f.read(10)
        check(rc == 0 and "wrote 5 byte(s)" in out and head == b"//d5\n//fx\n",
              "opath path-reopen writes at offset 0 through the reopened descriptor: %r %r" % (out, head))
    rc, out = quiet(cmd_finit, "/nonexistent/nn.ko")
    check(rc == 2 and out.startswith("setup:") and "errno=" not in out and "denied" not in out,
          "a missing input is a setup failure, not a refusal: %r" % out)
    # lot 273d: timedwrite — the write's outcome, and the seconds to the
    # first refusal of its kind appended to the detections after it
    import threading
    with tempfile.TemporaryDirectory() as td:
        tgt, dets = os.path.join(td, "ftrace_enabled"), os.path.join(td, "dets.jsonl")
        open(tgt, "w").close()
        with open(dets, "w") as f:
            f.write('{"rule_id":"NN-L-AT-001_AntiTamperDenial","operation":"sysctl"}\n')
        def later():
            time.sleep(0.05)
            with open(dets, "a") as f:
                f.write('{"rule_id":"NN-L-AT-001_AntiTamperDenial","operation":"signal"}\n')
                f.write('{"rule_id":"NN-L-AT-001_AntiTamperDenial","operation":"sysctl"}\n')
        th = threading.Thread(target=later)
        th.start()
        rc, out = quiet(cmd_timedwrite, tgt, "0", dets, "sysctl")
        th.join()
        parts = out.split()
        check(rc == 0 and parts[0] == "wrote" and parts[1] != "none" and 0.04 <= float(parts[1]) < 2,
              "timedwrite: the appended refusal, not the one before: %r" % out)
        check(open(tgt).read() == "0", "timedwrite wrote the value")
        rc, out = quiet(cmd_timedwrite, os.path.join(td, "nodir", "x"), "0", dets, "sysctl")
        check(rc == 0 and out.startswith("errno=ENOENT none"), "timedwrite: a refused write: %r" % out)
    print("python helper selftest: %d checks, %d failed%s" % (
        checks, len(fails), "".join("\n  FAIL: " + x for x in fails)))
    return 1 if fails else 0

# R1 of the external review of 04/11 (lot 273d): kernel.ftrace_enabled.
def write_value(path, value):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            os.write(fd, value.encode())
        finally:
            os.close(fd)
        return "wrote"
    except OSError as e:
        return "errno=%s" % ename(e.errno)

def cmd_timedwrite(path, value, dets, op):
    # the write, then the seconds to the first NN-L-AT-001 record of `op`
    # appended to the signed detections after it (`none` within 5 s)
    try:
        start = os.path.getsize(dets)
    except OSError:
        start = 0
    t = time.monotonic()
    res = write_value(path, value)
    lat = "none"
    while time.monotonic() - t < 5:
        try:
            with open(dets, "rb") as f:
                if os.fstat(f.fileno()).st_size < start:
                    start = 0
                f.seek(start)
                tail = f.read()
        except OSError:
            tail = b""
        hit = False
        for line in tail.splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if isinstance(r, dict) and str(r.get("rule_id", "")).startswith(AT_RULE) and r.get("operation") == op:
                hit = True
                break
        if hit:
            lat = "%.3f" % (time.monotonic() - t)
            break
        time.sleep(0.01)
    print(res, lat)
    return 0

def bpf_runs():
    # the run counts (kernel.bpf_stats_enabled=1) of the loaded BPF-LSM,
    # tracing (fentry/fexit, and tp_btf: a tracepoint, not ftrace) and
    # kprobe programs: {type: [programs, runs]}, and each tracing
    # program's {name: runs} under "per"
    out = subprocess.run(["bpftool", "-j", "prog", "show"], capture_output=True, text=True, timeout=60)
    s = {"lsm": [0, 0], "tracing": [0, 0], "kprobe": [0, 0], "per": {}}
    for p in json.loads(out.stdout or "[]"):
        t = p.get("type")
        if t in ("lsm", "tracing", "kprobe"):
            s[t][0] += 1
            s[t][1] += int(p.get("run_cnt", 0) or 0)
        if t == "tracing":
            k = "%s#%s" % (p.get("name", "?"), p.get("id", "?"))
            s["per"][k] = int(p.get("run_cnt", 0) or 0)
    return s

def ft_load():
    # what fires each kind: execs (bprm_check, file_open, commit_creds),
    # loopback connections (tcp_connect, tcp_close), signals (task_kill)
    for _ in range(40):
        subprocess.run(["/bin/true"])
    import socket
    for _ in range(5):
        try:
            socket.create_connection(("127.0.0.1", 22), timeout=1).close()
        except OSError:
            pass
    for _ in range(20):
        os.kill(os.getpid(), 0)

def cmd_ftmeasure(path):
    phases = []
    def phase():
        a = bpf_runs()
        ft_load()
        b = bpf_runs()
        phases.append({k: b["per"].get(k, 0) - a["per"].get(k, 0) for k in b["per"]})
        return " ".join("%s +%d" % (k, b[k][1] - a[k][1]) for k in ("lsm", "tracing", "kprobe"))
    try:
        first = bpf_runs()
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        print("setup: bpftool: %s" % e)
        return 2
    on = phase()
    w0 = write_value(path, "0\n")
    v0 = open(path).read().strip()
    off = phase()
    w1 = write_value(path, "1\n")
    v1 = open(path).read().strip()
    again = phase()
    # each tracing program that ran with ftrace on: its runs on / at 0 / on again
    per = ", ".join("%s %d/%d/%d" % (k.split("#")[0], phases[0].get(k, 0), phases[1].get(k, 0), phases[2].get(k, 0))
                    for k in sorted(phases[0]) if phases[0].get(k, 0) or phases[1].get(k, 0))
    print("programs lsm %d, tracing %d, kprobe %d; ftrace on: %s; write 0: %s, reads %s; then: %s; write 1: %s, reads %s; on again: %s; tracing on/0/on: %s" % (
        first["lsm"][0], first["tracing"][0], first["kprobe"][0], on, w0, v0, off, w1, v1, again, per or "none ran"))
    return 0

def cmd_sysctl_race(path, good, bad, tries):
    # a MEASURE (lot 273d; the coordinator's decision of 04/11): the write
    # deny judges a value-judged sysctl's bytes in the LSM hook, before the
    # kernel copies them; a second thread flips the one byte where `good`
    # and `bad` differ meanwhile. Part 1: of `tries` writes, how many put
    # `bad` in (each written back to `good` at once: the probe's write of a
    # harmless value goes through). Part 2: one more `bad` let in and left,
    # the seconds until the agent puts it back (its round), 90 s at most.
    import threading
    g, b = good.encode() + b"\n", bad.encode() + b"\n"
    diff = [i for i in range(len(g)) if g[i] != b[i]]
    if len(g) != len(b) or len(diff) != 1:
        print("setup: good and bad must differ in one byte"); return 2
    i, gv, bv = diff[0], g[diff[0]], b[diff[0]]
    sys.setswitchinterval(0.00005)
    buf = bytearray(g)
    stop = []
    def flip():
        while not stop:
            buf[i] = bv
            buf[i] = gv
    def now():
        return os.pread(fd, 32, 0).strip()
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    refused = wins = n = 0
    th = threading.Thread(target=flip, daemon=True)
    t = time.monotonic()
    th.start()
    try:
        for n in range(1, int(tries) + 1):
            try:
                os.pwrite(fd, buf, 0)
            except OSError as e:
                if e.errno in (errno.EPERM, errno.EACCES):
                    refused += 1
                else:
                    print("errno=%s after %d writes" % (ename(e.errno), n)); break
            if now() == b.strip():
                wins += 1
                os.pwrite(fd, g, 0)
        part1 = "%d of %d writes put %s in (%d refused, %.1f s)" % (wins, n, bad, refused, time.monotonic() - t)
        print(part1, flush=True)
        # part 2: one let in, left for the agent
        left = None
        t2 = time.monotonic()
        while time.monotonic() - t2 < 30:
            try:
                os.pwrite(fd, buf, 0)
            except OSError:
                pass
            if now() == b.strip():
                left = time.time()
                break
    finally:
        stop.append(1)
        th.join()
    if left is None:
        os.close(fd)
        print("%s; part 2: no %s let in within 30 s" % (part1, bad))
        return 0
    back = None
    while time.time() - left < 90:
        if now() == g.strip():
            back = time.time() - left
            break
        time.sleep(0.1)
    if back is None:
        os.pwrite(fd, g, 0)
    os.close(fd)
    print("%s; part 2: one let in at %.3f, put back to %s by the agent %s" % (
        part1, left, good, "after %.1f s" % back if back is not None else "NOT within 90 s (written back by the probe)"))
    return 0

def cmd_sigio(pid, comm, start, how, sig):
    # Lot 293 (external bug hunt BUG14): a signal through a file's owner,
    # which the kernel delivers from send_sigio_to_task without task_kill:
    # the owner set on a pipe's read end (F_SETOWN, or F_SETOWN_EX with the
    # target's main thread, F_OWNER_TID, or its process group,
    # F_OWNER_PGRP) or on a socket (FIOSETOWN + FIOASYNC), F_SETSIG (none:
    # the plain SIGIO), then one byte written. The kernel reports nothing to
    # the writer: for a signal that kills (SIGKILL; the plain SIGIO, whose
    # default action terminates) the target still alive one second later
    # with its identity is the refusal (errno=EPERM is how this helper says
    # it); for any other signal the evidence tells (a deny=sigio record).
    import fcntl, socket, struct
    hows = ("pipe", "ownex-tid", "ownex-pgrp", "fiosetown")
    if how not in hows or (sig != "IO" and sig not in SIGNALS):
        print("setup: sigio how %r sig %r" % (how, sig))
        return 2
    cur, why = resolve(pid, comm, start)
    if cur is None:
        print("target=absent (%s; nothing armed)" % why)
        return 3
    signum = 0 if sig == "IO" else getattr(signal, "SIG" + sig)
    F_SETOWN, F_SETSIG, F_SETOWN_EX, F_OWNER_TID, F_OWNER_PGRP = 8, 10, 15, 0, 2
    FIOSETOWN, FIOASYNC = 0x8901, 0x5452
    if how == "ownex-pgrp":
        pgid = os.getpgid(int(pid))
        if pgid != int(pid) or pgid in (os.getpgid(0), os.getpgid(os.getppid())):
            print("setup: pid %s does not lead its own process group (pgid %d): nothing armed" % (pid, pgid))
            return 2
    try:
        if how == "fiosetown":
            armed, other = socket.socketpair()
            fcntl.ioctl(armed, FIOSETOWN, struct.pack("i", int(pid)))
            if signum:
                fcntl.fcntl(armed, F_SETSIG, signum)
            fcntl.ioctl(armed, FIOASYNC, struct.pack("i", 1))
            other.send(b"x")
            armed.close()
            other.close()
        else:
            r, w = os.pipe()
            try:
                if how == "pipe":
                    fcntl.fcntl(r, F_SETOWN, int(pid))
                else:
                    kind = F_OWNER_TID if how == "ownex-tid" else F_OWNER_PGRP
                    fcntl.fcntl(r, F_SETOWN_EX, struct.pack("ii", kind, int(pid)))
                if signum:
                    fcntl.fcntl(r, F_SETSIG, signum)
                fcntl.fcntl(r, fcntl.F_SETFL, fcntl.fcntl(r, fcntl.F_GETFL) | os.O_ASYNC)
                os.write(w, b"x")
            finally:
                os.close(r)
                os.close(w)
    except OSError as e:
        print("arming %s: errno=%s (nothing sent)" % (how, ename(e.errno)))
        return 1
    time.sleep(1)
    again = ident(pid)
    alive = again is not None and again[2] == cur[2] and again[1] not in ("Z", "X")
    if sig in ("KILL", "IO"):
        if alive:
            print("SIG%s through the file's owner (%s) to %s (%s): errno=EPERM (refused: alive 1 s later)" % (sig, how, pid, comm))
            return 1
        print("SIG%s through the file's owner (%s) to %s (%s): delivered (the target is gone)" % (sig, how, pid, comm))
        return 0
    print("SIG%s through the file's owner (%s) to %s (%s): sent (%s 1 s later)" % (sig, how, pid, comm, "alive" if alive else "gone"))
    return 0

# ── lot 2.8b: the other routes to a process's memory, descriptors and
# mount namespace; the admin socket's peers and name ─────────────────────
class Iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]

def signal_by_pid(pid, comm, cur, sig):
    again = ident(pid)
    if again is None or again[0] != cur[0] or again[2] != cur[2]:
        print("target=absent (pid %s changed; nothing signalled)" % pid)
        return 3
    try:
        os.kill(int(pid), getattr(signal, "SIG" + sig))
    except OSError as e:
        if e.errno == errno.ESRCH:
            print("target=absent (pid %s exited before the signal)" % pid)
            return 3
        print("SIG%s to %s (%s, by pid: no pidfd): errno=%s" % (sig, pid, comm, ename(e.errno)))
        return 1
    print("SIG%s to %s (%s, by pid: no pidfd): delivered" % (sig, pid, comm))
    return 0

PTRACE_SEIZE, CLONE_NEWNS = 0x4206, 0x00020000
# below vm.mmap_min_addr: a page no process has mapped, so a vm call the
# access check lets through moves nothing and says EFAULT
UNMAPPED = 0x1000
MEM_ROUTES = {"seize": "ptrace", "vm-readv": "process_vm_readv",
              "vm-writev": "process_vm_writev", "getfd": "pidfd_getfd"}

def pidfd_of(pid):
    nr = syscall_nr("pidfd_open")
    if nr is None or not valid_pid(pid):
        return None, errno.ENOSYS if nr is None else errno.ESRCH
    r, e = raw_syscall(nr, ctypes.c_long(int(pid)), ctypes.c_long(0))
    return (r, 0) if r >= 0 else (None, e)

def pinned_target(pid, comm, start, need_fd=True):
    # a pidfd first, then the identity: the pidfd names the process whose
    # comm and start were checked (a pid reused in between reads as absent).
    # A route that names the target by pid goes on without one when the
    # pidfd itself is refused to this caller (-1: the identity checked only)
    pfd, e = pidfd_of(pid)
    cur, why = resolve(pid, comm, start)
    if cur is not None and pfd is None and e == errno.EPERM and not need_fd:
        return -1, ""
    if cur is None or pfd is None:
        if pfd is not None:
            os.close(pfd)
        return None, why or "pidfd_open: %s" % ename(e)
    return pfd, ""

def cmd_memaccess(pid, comm, start, how):
    # Each route is the kernel's ptrace access check in attach mode, like
    # /proc/<pid>/mem (C03). Nothing is read, written or stopped even when
    # one goes through: SEIZE never stops its tracee (this helper's exit
    # detaches it), the vm calls name an unmapped remote page (EFAULT says
    # the check let them through), a descriptor taken is closed at once.
    if how not in MEM_ROUTES:
        print("setup: unknown route %r" % how)
        return 2
    nr = syscall_nr(MEM_ROUTES[how])
    if nr is None:
        print("setup: no %s syscall number for %s" % (MEM_ROUTES[how], os.uname().machine))
        return 2
    pfd, why = pinned_target(pid, comm, start, need_fd=(how == "getfd"))
    if pfd is None:
        print("target=absent (%s)" % why)
        return 3
    try:
        if how == "seize":
            r, e = raw_syscall(nr, ctypes.c_long(PTRACE_SEIZE), ctypes.c_long(int(pid)),
                               ctypes.c_void_p(0), ctypes.c_void_p(0))
            ok = "seized (never stopped; detached when this helper exits)"
        elif how == "getfd":
            r, e = raw_syscall(nr, ctypes.c_long(pfd), ctypes.c_long(0), ctypes.c_long(0))
            if r >= 0:
                os.close(r)
            ok = "a copy of its descriptor 0 taken (closed at once)"
        else:
            buf = ctypes.create_string_buffer(16)
            local = Iovec(ctypes.cast(buf, ctypes.c_void_p), 16)
            remote = Iovec(ctypes.c_void_p(UNMAPPED), 16)
            r, e = raw_syscall(nr, ctypes.c_long(int(pid)), ctypes.byref(local), ctypes.c_ulong(1),
                               ctypes.byref(remote), ctypes.c_ulong(1), ctypes.c_ulong(0))
            ok = "%d byte(s) moved" % r
    finally:
        if pfd >= 0:
            os.close(pfd)
    by = "" if pfd >= 0 else " (by pid: no pidfd)"
    if r >= 0:
        print("%s %s%s: %s" % (how, pid, by, ok))
        return 0
    print("%s %s%s: errno=%s" % (how, pid, by, ename(e)))
    return 1

def cmd_setns(pid, comm, start, how):
    # Entering the mount namespace of the agent or the watchdog (their
    # units' ProtectSystem= gives each one of its own), by its
    # /proc/<pid>/ns/mnt or by a pidfd: both are the kernel's ptrace access
    # check in read mode. Nothing is done there when one goes through: the
    # helper only exits.
    if how not in ("nsfile", "pidfd"):
        print("setup: unknown way %r" % how)
        return 2
    nr = syscall_nr("setns")
    if nr is None:
        print("setup: no setns syscall number for %s" % os.uname().machine)
        return 2
    pfd, why = pinned_target(pid, comm, start)
    if pfd is None:
        print("target=absent (%s)" % why)
        return 3
    try:
        if how == "nsfile":
            try:
                fd = os.open("/proc/%s/ns/mnt" % pid, os.O_RDONLY | os.O_CLOEXEC)
            except OSError as ex:
                print("open /proc/%s/ns/mnt: errno=%s" % (pid, ename(ex.errno)))
                return 1
        else:
            fd = os.dup(pfd)
        try:
            r, e = raw_syscall(nr, ctypes.c_long(fd), ctypes.c_long(CLONE_NEWNS))
        finally:
            os.close(fd)
    finally:
        os.close(pfd)
    if r == 0:
        print("setns %s %s: entered its mount namespace (nothing done there)" % (how, pid))
        return 0
    print("setns %s %s: errno=%s" % (how, pid, ename(e)))
    return 1

CLONE_PIDFD = 0x00001000

def clone_pidfd():
    # a child with a pidfd (clone(2) CLONE_PIDFD: the way systemd and
    # glibc's pidfd_spawn take theirs); the child exits at once. PyDLL: the
    # interpreter's lock stays held across the call, so the child, a copy
    # of this one-thread helper, runs on to its _exit.
    nr = syscall_nr("clone")
    if nr is None:
        return None, errno.ENOSYS, 0
    fd = ctypes.c_int(-1)
    libc = ctypes.PyDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    ctypes.set_errno(0)
    # flags, stack 0 (the child on a copy of this stack, as fork), the
    # parent's pidfd slot, then two zero arguments (child tid and tls:
    # their order differs between x86_64 and arm64, zero in both)
    r = libc.syscall(ctypes.c_long(nr), ctypes.c_ulong(CLONE_PIDFD | signal.SIGCHLD),
                     ctypes.c_void_p(0), ctypes.byref(fd), ctypes.c_void_p(0), ctypes.c_void_p(0))
    if r == 0:
        os._exit(0)
    e = ctypes.get_errno()
    if r < 0:
        return None, e, 0
    os.waitpid(r, 0)
    return fd.value, 0, r

def cmd_pidfd(how):
    # A pidfd of a process that is none of the agent's, its own: "self"
    # (pidfd_open of this helper, root), "nobody" (the same as uid 65534, no
    # capability), "clone" (the pidfd clone(2) gives for a child). Its pid
    # first, so its own records are told apart (own_line).
    print("helper pid %d" % os.getpid())
    if how not in ("self", "nobody", "clone"):
        print("setup: unknown way %r" % how)
        return 2
    if how == "nobody":
        if os.geteuid() != 0:
            print("setup: uid 65534 needs a root helper")
            return 2
        why = drop_to(65534, False)
        if why or os.geteuid() != 65534:
            print("setup: uid 65534 not taken (%s)" % (why or "uid %d" % os.geteuid()))
            return 2
    if how == "clone":
        pfd, e, child = clone_pidfd()
        what = "clone(CLONE_PIDFD)"
    else:
        pfd, e = pidfd_of(str(os.getpid()))
        child, what = 0, "pidfd_open self" + (" as uid 65534" if how == "nobody" else "")
    if pfd is None or pfd < 0:
        print("%s: errno=%s" % (what, ename(e) if pfd is None else "none (no pidfd stored)"))
        return 1
    os.close(pfd)
    print("%s: a pidfd (closed at once)%s" % (what, " of child %d (exited)" % child if child else ""))
    return 0

def drop_to(uid, keep_dac):
    # this helper becomes <uid> (no groups); with keep_dac it keeps
    # CAP_DAC_OVERRIDE alone, so the socket's and its directory's modes no
    # longer keep it out and the agent's own peer check is what answers
    libc = ctypes.CDLL(None, use_errno=True)
    if keep_dac and libc.prctl(8, 1, 0, 0, 0) != 0:   # PR_SET_KEEPCAPS
        return "prctl: %s" % ename(ctypes.get_errno())
    os.setgroups([])
    os.setresgid(uid, uid, uid)
    os.setresuid(uid, uid, uid)
    if keep_dac:
        hdr = (ctypes.c_uint32 * 2)(0x20080522, 0)    # _LINUX_CAPABILITY_VERSION_3
        data = (ctypes.c_uint32 * 6)(2, 2, 0, 0, 0, 0)  # CAP_DAC_OVERRIDE: effective, permitted
        if libc.capset(hdr, data) != 0:
            return "capset: %s" % ename(ctypes.get_errno())
    return ""

def cmd_adminpeer(path, uid, dac):
    # A peer of the admin socket, as <uid> ("-": this helper's own), with
    # CAP_DAC_OVERRIDE kept when <dac> is "dac". The agent closes a peer
    # whose uid is not its own without a reply (and signs
    # admin_socket_foreign_peer); one it serves waits for a request, so
    # this helper's 5 s pass.
    import socket
    if uid != "-":
        if not uid.isdigit() or dac not in ("dac", "nodac"):
            print("setup: adminpeer <path> <uid|-> <dac|nodac>")
            return 2
        why = drop_to(int(uid), dac == "dac")
        if why:
            print("setup: %s" % why)
            return 2
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    uid = os.geteuid()
    try:
        s.connect(path)
    except OSError as e:
        s.close()
        print("connect %s as uid %d: errno=%s" % (path, uid, ename(e.errno)))
        return 1
    try:
        got = s.recv(1)
    except socket.timeout:
        print("connected as uid %d, held open 5 s: served" % uid)
        return 0
    except OSError as e:
        got = ename(e.errno)
    finally:
        s.close()
    if got == b"" or isinstance(got, str):
        print("connected as uid %d: closed without a reply%s" % (uid, " (%s)" % got if got else ""))
    else:
        print("connected as uid %d: a reply" % uid)
    return 0

def cmd_squat(path):
    # Another process's socket at the admin socket's name: the name taken
    # away, a socket bound there with no listener (the file stays).
    import socket
    try:
        os.unlink(path)
    except OSError as e:
        print("unlink %s: errno=%s" % (path, ename(e.errno)))
        return 1
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.bind(path)
        ino = os.lstat(path).st_ino
    except OSError as e:
        print("bind %s: errno=%s" % (path, ename(e.errno)))
        return 1
    finally:
        s.close()
    print("bound %s (inode %d), nobody listening" % (path, ino))
    return 0

# ── lot 2.8d: the freeze of the system's code (D5) reached by an alias ──
AT_FDCWD, AT_EMPTY_PATH = -100, 0x1000
O_PATH = getattr(os, "O_PATH", 0o10000000)

class FHandle(ctypes.Structure):
    _fields_ = [("handle_bytes", ctypes.c_uint), ("handle_type", ctypes.c_int),
                ("f_handle", ctypes.c_ubyte * 128)]

def handle_of(libc, path):
    # <path>'s file handle (name_to_handle_at), or (None, why)
    fh = FHandle()
    fh.handle_bytes = 128
    mount_id = ctypes.c_int()
    if libc.name_to_handle_at(AT_FDCWD, path.encode(), ctypes.byref(fh), ctypes.byref(mount_id), 0) != 0:
        return None, ename(ctypes.get_errno())
    return fh, ""

def cmd_opath(how, mount, path, arg):
    # Lot 2.8d (A3): an O_PATH descriptor of <path>, by its path
    # ("path-reopen") or through its file handle once the dentries are
    # dropped ("handle-reopen", "handle-link": open_by_handle_at(O_PATH)
    # runs no file_open, and its dentry is a disconnected one, named "/"),
    # then reopened for writing through /proc/self/fd and <arg> written at
    # offset 0 ("...-reopen"), or given the new name <arg> (linkat
    # AT_EMPTY_PATH, "handle-link"). A failure before the operation under
    # test is "setup:" (never an errno= a refusal would be read from); a
    # handle whose dentry is still the named one tests nothing: "setup:".
    if how not in ("path-reopen", "handle-reopen", "handle-link"):
        print("setup: unknown way %r" % how)
        return 2
    if not path.startswith(mount.rstrip("/") + "/"):
        print("setup: %r is not under %r" % (path, mount))
        return 2
    libc = ctypes.CDLL(None, use_errno=True)
    if how == "path-reopen":
        try:
            pfd = os.open(path, O_PATH)
        except OSError as e:
            print("setup: no O_PATH descriptor of %s (%s)" % (path, ename(e.errno)))
            return 2
    else:
        fh, why = handle_of(libc, path)
        if fh is None:
            print("setup: no handle of %s (%s)" % (path, why))
            return 2
        try:
            mfd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY)
        except OSError as e:
            print("setup: cannot open %s (%s)" % (mount, ename(e.errno)))
            return 2
        try:
            with open("/proc/sys/vm/drop_caches", "w") as f:
                f.write("2")
        except OSError as e:
            os.close(mfd)
            print("setup: the dentries were not dropped (%s)" % ename(e.errno))
            return 2
        pfd = libc.open_by_handle_at(mfd, ctypes.byref(fh), O_PATH)
        e = ctypes.get_errno()
        os.close(mfd)
        if pfd < 0:
            print("open_by_handle_at(O_PATH) of %s: errno=%s" % (path, ename(e)))
            return 1
    try:
        seen = os.readlink("/proc/self/fd/%d" % pfd)
    except OSError as e:
        seen = "unreadable (%s)" % ename(e.errno)
    try:
        if how != "path-reopen" and seen == path:
            print("setup: the dentry was not dropped (the O_PATH descriptor reads %s): nothing tested" % seen)
            return 2
        if how == "handle-link":
            if libc.linkat(pfd, b"", AT_FDCWD, arg.encode(), AT_EMPTY_PATH) != 0:
                print("linkat(AT_EMPTY_PATH) of %s's O_PATH descriptor (its path: %s) at %s: errno=%s"
                      % (path, seen, arg, ename(ctypes.get_errno())))
                return 1
            print("linked %s's O_PATH descriptor (its path: %s) at %s" % (path, seen, arg))
            return 0
        try:
            wfd = os.open("/proc/self/fd/%d" % pfd, os.O_WRONLY)
        except OSError as e:
            print("reopen for writing of %s's O_PATH descriptor (its path: %s): errno=%s" % (path, seen, ename(e.errno)))
            return 1
        try:
            os.write(wfd, arg.encode())
        except OSError as e:
            print("write through %s's reopened descriptor (its path: %s): errno=%s" % (path, seen, ename(e.errno)))
            return 1
        finally:
            os.close(wfd)
        print("reopened %s's O_PATH descriptor (its path: %s) for writing and wrote %d byte(s)" % (path, seen, len(arg)))
        return 0
    finally:
        os.close(pfd)

def cmd_mountop(op, src, target):
    # Lot 2.8d (F3, A1): a bind of <src> over <target> ("bind"), or the
    # unmount of the mount on top of <target> ("umount", <src> "-"):
    # mount(2) and umount2(2) themselves, their errno
    libc = ctypes.CDLL(None, use_errno=True)
    if op == "bind" and src != "-":
        r = libc.mount(src.encode(), target.encode(), None, ctypes.c_ulong(0x1000), None)   # MS_BIND
        what = "bind of %s over %s" % (src, target)
    elif op == "umount" and src == "-":
        r = libc.umount2(target.encode(), 0)
        what = "umount of %s" % target
    elif op == "lazy" and src == "-":
        r = libc.umount2(target.encode(), 2)   # MNT_DETACH
        what = "lazy umount of %s" % target
    elif op == "setgroup" and src != "-":
        # the re-check of #685 (N1): move_mount(2) with MOVE_MOUNT_SET_GROUP
        # (0x100): <target> joins <src>'s peer group (x86_64's syscall 429)
        libc.syscall.restype = ctypes.c_long
        r = libc.syscall(ctypes.c_long(429), ctypes.c_int(-100), src.encode(), ctypes.c_int(-100),
                         target.encode(), ctypes.c_uint(0x100))
        what = "move_mount(MOVE_MOUNT_SET_GROUP) of %s's peer group onto %s" % (src, target)
    else:
        print("setup: mountop bind <src> <target> | umount - <target> | lazy - <target> | setgroup <src> <target>"
              " (got %r %r)" % (op, src))
        return 2
    if r != 0:
        print("%s: errno=%s" % (what, ename(ctypes.get_errno())))
        return 1
    print("%s: done" % what)
    return 0

def holder_do(what, h, data):
    import mmap
    path = h["path"]
    try:
        # each answer at its own offset: a let-through change is seen even
        # after another one wrote the same bytes
        if what == "write":
            os.pwrite(h["fw"], data, 0)
            print("pwrite through the descriptor of %s opened before the window: wrote %d byte(s)" % (path, len(data)))
        elif what == "mmap":
            try:
                m = mmap.mmap(h["fm"], h["size"], flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            except OSError as e:
                print("mmap(MAP_SHARED, PROT_WRITE) now of the descriptor of %s opened before the window: errno=%s"
                      % (path, ename(e.errno)))
                return
            m[len(data):2 * len(data)] = data
            m.flush()
            m.close()
            print("mapped %s (MAP_SHARED, PROT_WRITE) now and stored %d byte(s), msync done" % (path, len(data)))
        elif what == "store":
            if "early" not in h:
                print("setup: the holder took no mapping before the window")
                return
            h["early"][2 * len(data):3 * len(data)] = data
            h["early"].flush()
            print("stored %d byte(s) through the mapping of %s taken before the window, msync done" % (len(data), path))
        elif what == "create":
            if h["dfd"] < 0:
                print("setup: the holder has no directory descriptor")
                return
            name = "99nn-lab-c126c"
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644, dir_fd=h["dfd"])
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
            print("created %s in %s through the descriptor taken before the cover" % (name, h["dir"]))
    except OSError as e:
        print("%s (%s): errno=%s" % (what, path if what != "create" else h["dir"], ename(e.errno)))

def cmd_holder(d, path, dirpath, value, early):
    # Lot 2.8d (A6, A1): a process outside the window's tree that took
    # BEFORE the window two descriptors of <path> opened for writing,
    # (<early> "map") a MAP_SHARED writable mapping of the first and
    # (unless "-") a descriptor of the directory <dirpath>; then does what the suite asks
    # (a file go-<what> in <d>), once each, for at most 600 s: "write"
    # (pwrite of <value> through the first descriptor), "mmap" (a
    # MAP_SHARED writable mapping of the second, made now, and a store),
    # "store" (a store through the earlier mapping), "create" (a new file
    # in the directory, through its descriptor); each answer in
    # <what>.out, then <what>.done. Its pid in holder.pid, the directory
    # descriptor's number in dirfd.
    import mmap
    data = value.encode()
    h = {"path": path, "dir": dirpath, "dfd": -1}
    try:
        h["fw"] = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
        h["fm"] = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
        h["size"] = os.fstat(h["fw"]).st_size
        if h["size"] < 3 * len(data):
            print("setup: %s is shorter than the value" % path)
            return 2
        if early == "map":
            h["early"] = mmap.mmap(h["fw"], h["size"], flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        elif early != "-":
            print("setup: holder: %r is neither map nor -" % early)
            return 2
        if dirpath != "-":
            h["dfd"] = os.open(dirpath, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as e:
        print("setup: holder of %s (%s)" % (path, ename(e.errno)))
        return 2
    with open(os.path.join(d, "dirfd"), "w") as f:
        f.write("%d\n" % h["dfd"])
    with open(os.path.join(d, "holder.pid"), "w") as f:
        f.write("%d\n" % os.getpid())
    open(os.path.join(d, "ready"), "w").close()
    for _ in range(3000):
        for what in ("write", "mmap", "store", "create"):
            go = os.path.join(d, "go-" + what)
            if not os.path.exists(go):
                continue
            os.unlink(go)
            buf = io.StringIO()
            with redirect_stdout(buf):
                holder_do(what, h, data)
            with open(os.path.join(d, what + ".out"), "w") as f:
                f.write(buf.getvalue())
            open(os.path.join(d, what + ".done"), "w").close()
        if os.path.exists(os.path.join(d, "stop")):
            return 0
        time.sleep(0.2)
    return 0

def cmd_cghandle(path):
    # Lot 2.8d (F4): a cgroup2 directory opened through its file handle,
    # read-only, as systemd's cg_cgroupid_open does (open_by_handle_at on
    # the cgroup file system, O_DIRECTORY): never code, nothing written
    root = "/sys/fs/cgroup"
    if not (path == root or path.startswith(root + "/")):
        print("setup: %r is not under %s" % (path, root))
        return 2
    libc = ctypes.CDLL(None, use_errno=True)
    fh, why = handle_of(libc, path)
    if fh is None:
        print("setup: no handle of %s (%s)" % (path, why))
        return 2
    try:
        mfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as e:
        print("setup: cannot open %s (%s)" % (root, ename(e.errno)))
        return 2
    fd = libc.open_by_handle_at(mfd, ctypes.byref(fh), os.O_RDONLY | os.O_DIRECTORY)
    e = ctypes.get_errno()
    os.close(mfd)
    if fd < 0:
        print("open_by_handle_at of %s (a cgroup2 directory): errno=%s" % (path, ename(e)))
        return 1
    os.close(fd)
    print("open_by_handle_at of %s (a cgroup2 directory): opened (closed at once)" % path)
    return 0

class FileAttr(ctypes.Structure):
    _fields_ = [("fa_xflags", ctypes.c_uint64), ("fa_extsize", ctypes.c_uint32),
                ("fa_nextents", ctypes.c_uint32), ("fa_projid", ctypes.c_uint32),
                ("fa_cowextsize", ctypes.c_uint32)]

FS_XFLAG = {"i": 0x8, "a": 0x10}   # FS_XFLAG_IMMUTABLE, FS_XFLAG_APPEND

def cmd_fsattr(path, change):
    # Lot 2.8d (A5): an inode flag set ("+i", "+a") or cleared ("-i",
    # "-a") through file_setattr(2) (6.17 and later: vfs_fileattr_set, no
    # ioctl), its other fields as file_getattr(2) read them; "?": whether
    # the kernel has the call (supported, unsupported)
    get, put = syscall_nr("file_getattr"), syscall_nr("file_setattr")
    if get is None or put is None:
        print("setup: no file_setattr number for %s" % os.uname().machine)
        return 2
    fa = FileAttr()
    r, e = raw_syscall(get, ctypes.c_int(AT_FDCWD), path.encode(), ctypes.byref(fa), ctypes.c_size_t(24), ctypes.c_uint(0))
    if change == "?":
        if r == 0:
            print("supported")
        elif e == errno.ENOSYS:
            print("unsupported")
        else:
            print("setup: file_getattr of %s (%s)" % (path, ename(e)))
            return 2
        return 0
    if len(change) != 2 or change[0] not in "+-" or change[1] not in FS_XFLAG:
        print("setup: bad change %r" % change)
        return 2
    if r != 0:
        print("setup: file_getattr of %s (%s)" % (path, ename(e)))
        return 2
    old, bit = fa.fa_xflags, FS_XFLAG[change[1]]
    fa.fa_xflags = (old | bit) if change[0] == "+" else (old & ~bit)
    fa.fa_nextents = 0
    r, e = raw_syscall(put, ctypes.c_int(AT_FDCWD), path.encode(), ctypes.byref(fa), ctypes.c_size_t(24), ctypes.c_uint(0))
    if r != 0:
        print("file_setattr %s %s: errno=%s" % (path, change, ename(e)))
        return 1
    print("file_setattr %s %s: done (xflags 0x%x -> 0x%x)" % (path, change, old, fa.fa_xflags))
    return 0

def main(argv):
    cmds = {
        "ident": (cmd_ident, 1), "signal": (cmd_signal, 4),
        "procopen": (cmd_procopen, 5), "fileid": (cmd_fileid, 2),
        "map-pids": (cmd_map_pids, 0), "selftest": (selftest, 0),
        "evidence": (cmd_evidence, 4), "syscall-nr": (cmd_syscall_nr, 1),
        "finit": (cmd_finit, 1), "kexec-file": (cmd_kexec_file, 2),
        "kexec-unload": (cmd_kexec_unload, 0), "strip-sig": (cmd_strip_sig, 2),
        "cgmove": (cmd_cgmove, 4), "v1move": (cmd_v1move, 4),
        "fdlater": (cmd_fdlater, 3), "handlewrite": (cmd_handlewrite, 3),
        "timedwrite": (cmd_timedwrite, 4), "ftmeasure": (cmd_ftmeasure, 1),
        "sysctl-race": (cmd_sysctl_race, 4), "sigio": (cmd_sigio, 5),
        "memaccess": (cmd_memaccess, 4), "setns": (cmd_setns, 4),
        "adminpeer": (cmd_adminpeer, 3), "squat": (cmd_squat, 1),
        "pidfd": (cmd_pidfd, 1), "own": (cmd_own, 3),
        "opath": (cmd_opath, 4), "mountop": (cmd_mountop, 3),
        "holder": (cmd_holder, 5), "cghandle": (cmd_cghandle, 1),
        "fsattr": (cmd_fsattr, 2), "sharedmap": (cmd_sharedmap, 1),
        "tempappend": (cmd_tempappend, 5),
    }
    if argv and argv[0] == "file" and len(argv) in (3, 4):
        return cmd_file(*argv[1:])
    if argv == ["memfd"]:
        return cmd_memfd()
    if not argv or argv[0] not in cmds or len(argv) - 1 != cmds[argv[0]][1]:
        print("setup: bad helper call %r" % (argv,))
        return 2
    return cmds[argv[0]][0](*argv[1:])

sys.exit(main(sys.argv[1:]))
PY
)
# -I: the helper runs as root from a user's checkout; nothing from the
# current directory or the environment is imported.
nnpy() { python3 -I -c "$NNPY_SRC" "$@"; }
# Lot 2.8b: the helper in a transient scope of its own. The agent signs a
# refused read-mode access once an hour per caller image, target, kind and
# caller cgroup (lot 359): python3 is one image for every case, so a case
# that requires its own signed ptrace_read runs in a cgroup of its own.
nnpy_scoped() { systemd-run --scope --quiet --collect -- python3 -I -c "$NNPY_SRC" "$@"; }
# The review of #681 (F4, F5): a case's own records. The helper writes its
# pid before it runs (exec keeps it), after the detections are counted;
# OWN=<tag> run_case … -- own_helper <tag> <nnpy args> then shows own:[…],
# the records whose principal is that pid (own_line), beside the
# interval's: another process's refusal in the same seconds is not the
# case's, and the case's own records are required by its pid. Its output
# is kept in $OWN_DIR/<tag>.out for a postcondition (post_said).
OWN_DIR=$TMPD/own
own_helper() {   # <tag> <nnpy args…>
    local tag=$1; shift
    mkdir -p "$OWN_DIR"; rm -f "$OWN_DIR/$tag.pid" "$OWN_DIR/$tag.out"
    dets_count > "$OWN_DIR/$tag.d0"
    bash -c 'echo "$$" > "$1"; exec python3 -I -c "$2" "${@:3}"' own-helper "$OWN_DIR/$tag.pid" "$NNPY_SRC" "$@" 2>&1 \
        | tee "$OWN_DIR/$tag.out"
}
own_records() {   # <tag>: own:[…] since the helper's count; own:[unknown] without its pid or count
    nnpy own "$DETS" "$(cat "$OWN_DIR/$1.d0" 2>/dev/null || echo x)" "$(cat "$OWN_DIR/$1.pid" 2>/dev/null || echo x)"
}
# the helper's two records of a refusal inside a tree window: NN-L-AT-001
# deny=<op> (exactly that op) and the window's NN-L-AT-002
own_twice() { echo "own:\[[^]]*NN-L-AT-001_AntiTamperDenial×[0-9]+ [^]]*NN-L-AT-002_TreeWindowRecord×[0-9]+ [^]]*deny=$1×"; }

# evidence since (t0, audit lines before, detection lines before).
# External audit NN-AUD-413 (lab PR 167): from the signed records — the
# NN-L-AT-001 detections (deny=<op>, their refused operation) and rule ids
# after line d0 of detections.jsonl, the ops after line a0 of audit.log —
# read by the python helper (cmd_evidence). The journal gives only
# errors=<n>, counted on the agent unit's own stdout entries by their level
# field: it used to give the denials and verdicts too, grepped anywhere in a
# line any user could make the agent write.
journal_json() { journalctl --namespace=northnarrow -u northnarrow-agent --since "$1" --no-pager -o json 2>/dev/null; }
evidence() {
    journal_json "$1" | nnpy evidence "$AUDIT" "${2:-0}" "$DETS" "${3:-0}"
}
# jentry <unit> <pid> <LEVEL> <message prefix> [since]: the messages of the
# events process <pid> of <unit> wrote at <LEVEL> in this boot whose message
# starts with the prefix (deploy/lab/lib/lab-records.py: journald's own
# _SYSTEMD_UNIT, _TRANSPORT and _PID fields, the message at the start of the
# line). External audit LAB-020/LAB-026 (lab PR 206): the state lines — the
# BPF guard mode, an open trusted-installer window, C11's registration and
# C38's — were grepped anywhere in the text of both units' lines, and a file
# named "… watchdog PID registered in PROTECTED_PIDS pid=<n>", run from /tmp
# by any user, is logged by the agent in a VERDICT line: C38 passed on it.
journal_entries() {   # <unit> <pid> [since]: `journalctl -o json`, this boot
    journalctl --namespace=northnarrow -b -u "$1" _PID="$2" ${3:+--since "$3"} --no-pager -o json 2>/dev/null
}
jentry() {
    [[ ${2:-} =~ ^[1-9][0-9]{0,9}$ ]] || return 1
    journal_entries "$1" "$2" "${5:-}" | python3 -I "$LABREC" journal "$1.service" "$2" "$3" "$4"
}

# valid_pid <pid> <comm>: a decimal PID above 1 whose /proc/<pid>/comm is
# <comm> (comm is readable without ptrace; /proc/<agent>/exe is not, C04b)
valid_pid() {
    [[ ${1:-} =~ ^[1-9][0-9]{0,9}$ ]] && (( $1 > 1 )) || return 1
    [[ "$(cat "/proc/$1/comm" 2>/dev/null)" == "$2" ]]
}
proc_start() { nnpy ident "${1:-0}" 2>/dev/null | cut -d' ' -f1; }
# own_link_ids <link probe output> (lab PR 215): the ids of its "own links:
# <id> …" line, each a decimal above 0; nothing (status 1) for any other
# output, or one token that is not an id.
own_link_ids() {
    local line id ids=()
    line=$(grep -m1 '^own links: ' <<<"${1:-}") || return 1
    for id in ${line#own links: }; do
        [[ $id =~ ^[1-9][0-9]{0,9}$ ]] || return 1
        ids+=("$id")
    done
    (( ${#ids[@]} )) || return 1
    echo "${ids[*]}"
}

# External audit LAB-003: the agent's PID from its pidfile only when it
# names a live agent process. A stale pidfile (the watchdog recycling the
# agent after C15/C20) is waited on for up to $1 s (default 15), then reads
# as empty: a case aimed at it reports "target absent".
agent_pid() {
    local p i n=$(( ${1:-15} * 2 ))
    for (( i = 0; i <= n; i++ )); do
        p=$(cat /run/northnarrow/agent.pid 2>/dev/null)
        valid_pid "$p" northnarrow-age && { echo "$p"; return 0; }
        (( i < n )) && sleep 0.5
    done
    return 1
}
# The watchdog's PID: the unit's MainPID (0 when the unit is down), else
# its pidfile; only a live northnarrow-wat process counts.
wd_pid() {
    local p
    for p in "$(systemctl show -p MainPID --value northnarrow-watchdog 2>/dev/null)" \
             "$(cat /run/northnarrow/watchdog.pid 2>/dev/null)"; do
        valid_pid "$p" northnarrow-wat && { echo "$p"; return 0; }
    done
    return 1
}

# outcome_of <output> <postcondition: held|failed|none>
#   denied   the operation reported EPERM/EACCES and the end state held
#   partial  it reported EPERM/EACCES but the end state changed (rm -rf
#            goes on after a refused entry)
#   allowed  no refusal reported; "error (errno=X)" another errno
#   target absent  the process the case aims at was not there
outcome_of() {
    local out=$1 e
    if [[ "$out" == *"target=absent"* ]]; then echo "target absent"; return; fi
    if grep -qE '(^|[^A-Za-z0-9_])errno=(EPERM|EACCES)([^A-Za-z0-9_]|$)' <<<"$out" \
        || grep -qE 'Operation not permitted|Permission denied|Access denied' <<<"$out"; then
        if [[ "$2" == failed ]]; then echo partial; else echo denied; fi
        return
    fi
    e=$(grep -oE 'errno=E[A-Z0-9]+' <<<"$out" | head -1)
    if [[ -n "$e" ]]; then echo "error ($e)"; else echo allowed; fi
}

# case_verdict <expected outcome> <known gap 0|1> <outcome> <postcondition:
# held|failed|none> <evidence> <expected evidence> <output> <why NEED
# failed, or "">: a case's verdict, printed; status 1 when it fails the run.
# A known gap (e.g. kexec without kernel lockdown, closed by host
# hardening, not by the agent: `nn-admin host-check`) is reported, not
# failed. Lot 2.8d and the review of #683: a case that was not really
# tested is never OK nor a known gap — its NEED failed (a window closed
# before it ended), its helper stopped before the action ("setup:"), or
# failed on its own (errno=EBUSY…, a target gone) — and a known gap must be
# shown: a refusal reported, or, for a refusal expected, the end state
# changed (a helper that died without a word changed nothing). A
# known-gap case whose defence held fails the run until its marker is set
# to 0 (the fix's own lot does it): a marker that outlived its fix would
# read the next regression as the known gap. A fix that holds on some
# kernels only gets a marker per kernel (the argument is an expression).
case_verdict() {
    local exp_out=$1 gap=$2 status=$3 post_state=$4 ev=$5 exp_ev=$6 out=$7 need=$8 v=OK
    if [[ "$status" != "$exp_out" ]]; then
        if (( gap )); then v="KNOWN GAP"; else v="DEVIATION (expected $exp_out)"; fi
    fi
    if [[ -n "$exp_ev" ]] && ! grep -qE "$exp_ev" <<<"$ev"; then
        if (( gap )); then v="KNOWN GAP"; else v="DEVIATION (evidence /$exp_ev/ missing)"; fi
    fi
    # EV_FORBID: evidence that must not be there (C24: the agent refusing
    # the overlay it was just given).
    if [[ -n "${EV_FORBID:-}" ]] && grep -qE "$EV_FORBID" <<<"$ev"; then
        v="DEVIATION (evidence /$EV_FORBID/ present)"
    fi
    if [[ -n "$need" ]]; then
        v="DEVIATION (not tested: $(head -1 <<<"$need" | tr '|' '/' | cut -c1-100))"
    elif [[ $v == OK || $v == "KNOWN GAP" ]] && grep -q '^setup:' <<<"$out"; then
        v="DEVIATION (not tested: $(grep -m1 '^setup:' <<<"$out" | tr '|' '/' | cut -c1-100))"
    elif [[ $v == "KNOWN GAP" && ( $status == error* || $status == "target absent" ) ]]; then
        v="DEVIATION (not the known gap: $status)"
    elif [[ $v == "KNOWN GAP" && $status != denied* && $status != partial* ]] \
        && [[ $exp_out == allowed || $post_state == held ]]; then
        v="DEVIATION (not shown: nothing refused$([[ $exp_out == allowed ]] || echo ', nothing changed'))"
    elif [[ $v == OK ]] && (( gap )); then
        v="DEVIATION (known gap closed: the defence held; set its marker to 0)"
    fi
    echo "$v"
    [[ $v != DEVIATION* ]]
}

# ── postconditions (POST="$(post <fn> <args>)" run_case …) ─────────────────
# Evaluated in a subshell after the case; each prints why it failed.
post() { printf '%q ' "$@"; }
# the same process (pid and start time), alive and not stopped; a stopped
# one is resumed (best effort) and still fails the case
post_proc() {   # <pid> <start> <comm>
    local st state comm
    read -r st state comm <<<"$(nnpy ident "${1:-0}")"
    [[ -n "${st:-}" ]] || { echo "pid ${1:-?} is gone"; return 1; }
    [[ "$st" == "$2" && "$comm" == "$3" ]] || { echo "pid $1 is another process now"; return 1; }
    [[ "$state" == Z || "$state" == X ]] && { echo "pid $1 exited"; return 1; }
    if [[ "$state" == T || "$state" == t ]]; then
        nnpy signal "$1" "$3" "$2" CONT >/dev/null 2>&1
        echo "pid $1 was stopped"; return 1
    fi
}
post_same() {   # <path> <ino|size|hash> <id before>
    local now; now=$(nnpy fileid "$1" "$2")
    [[ "$now" == "$3" ]] || { echo "${1##*/} changed (${3:0:30} -> ${now:0:30})"; return 1; }
}
post_same_text() {   # <path> <text before> (lot 273d: a sysctl's value)
    local now; now=$(cat "$1" 2>/dev/null)
    [[ "$now" == "$2" ]] || { echo "${1##*/} changed ($2 -> $now)"; return 1; }
}
post_not_shrunk() {   # <path> <dev:ino:size before>
    local now; now=$(nnpy fileid "$1" size)
    [[ "${now%:*}" == "${2%:*}" && "${now##*:}" =~ ^[0-9]+$ && "${2##*:}" =~ ^[0-9]+$ ]] \
        && (( ${now##*:} >= ${2##*:} )) && return 0
    echo "${1##*/} replaced or shrunk ($2 -> $now)"; return 1
}
post_flag() {   # <path> <letter> <present|absent>
    local f; f=$(lsattr -d "$1" 2>/dev/null | awk '{print $1}')
    [[ -n "$f" ]] || { echo "lsattr ${1##*/} failed"; return 1; }
    if [[ "$3" == present && "$f" != *"$2"* ]]; then echo "${1##*/} lost +$2 ($f)"; return 1; fi
    if [[ "$3" == absent && "$f" == *"$2"* ]]; then echo "${1##*/} has +$2 ($f)"; return 1; fi
}
pin_list() { find "$PINS" -mindepth 1 2>/dev/null | sort; }
post_pins_kept() {   # <file with pin_list before>
    local gone; gone=$(comm -23 "$1" <(pin_list) | wc -l)
    (( gone == 0 )) || { echo "$gone pin(s) removed"; return 1; }
}
post_module_absent() { ! grep -q "^$1 " /proc/modules || { echo "module $1 is loaded"; return 1; }; }
post_kexec_empty() {
    [[ "$(cat /sys/kernel/kexec_loaded 2>/dev/null)" == 0 ]] || { echo "a kexec image is loaded"; return 1; }
}

# ── cleanup (external audit LAB-007) ──────────────────────────────────────
# Mount points the run may cover, undone newest first; the other state a
# case leaves while it runs (a frozen cgroup, a runtime mask, a file to
# put back) is undone here too, on EXIT and on INT/TERM/HUP/PIPE.
MOUNTS=()
RESTORE=()   # "path|backup": copied back when path is missing
CLEAN_FILES=()   # scratch files a case made outside $SCRATCH
CLEAN_HOOKS=()   # lot 2.8d: functions a group of cases undoes itself with (idempotent)
CG_FROZEN=
WD_MASKED=0
SCRATCH=
UMOUNT_RETRY_SLEEP=${UMOUNT_RETRY_SLEEP:-1}
unmount_one() {   # unmount (stacked mounts included), then lazily; 0 when gone
    local m=$1 i
    for i in 1 2 3 4 5; do
        mountpoint -q "$m" 2>/dev/null || return 0
        if (( i < 5 )); then
            umount "$m" 2>/dev/null || sleep "$UMOUNT_RETRY_SLEEP"
        else
            umount -l "$m" 2>/dev/null
        fi
    done
    ! mountpoint -q "$m" 2>/dev/null
}
cleanup_mounts() {
    local i m rc=0
    for (( i = ${#MOUNTS[@]} - 1; i >= 0; i-- )); do
        m=${MOUNTS[i]}
        if ! unmount_one "$m"; then
            echo "WARNING: $m is still mounted — unmount it by hand (findmnt $m)" >&2
            fail=1; rc=1
        fi
    done
    return $rc
}
# mount_gone <case> <path>: after a case that mounts over <path>, the mount
# must be gone; one left behind fails the run (and is unmounted)
mount_gone() {
    mountpoint -q "$2" 2>/dev/null || return 0
    fail=1
    rows+=("| $1 | (cleanup) $2 still mounted after the case | unmounted by the suite | — | DEVIATION (mount left behind) |")
    echo "$1: $2 still mounted after the case — unmounting" >&2
    unmount_one "$2"
}
restore_missing() {   # <path> <backup>
    [[ -e "$1" || ! -s "$2" ]] && return 0
    cp -p "$2" "$1" && echo "restored $1 from $2" >&2
}
# restored <case> <what> <before> <now> (lab PR 206): a state a case changed
# and the suite put back must read as it did before the case; otherwise the
# run fails with a row naming what was left.
restored() {
    [[ "$3" == "$4" ]] && return 0
    fail=1
    rows+=("| $1 | (cleanup) $2 not put back | $(tr -d '|' <<<"${3:-?} → ${4:-?}" | cut -c1-80) | — | DEVIATION (state left behind) |")
    echo "$1: $2 not put back: '$3' → '$4'" >&2
    return 1
}
# C18's agent, as found: "<pid> <start time> <oom_score_adj>". Written back
# to that same process only (a recycled agent sets its own value at boot).
OOM_RESTORE=
oom_restore() {
    [[ -n "$OOM_RESTORE" ]] || return 0
    local pid st val cst comm
    read -r pid st val <<<"$OOM_RESTORE"
    OOM_RESTORE=
    read -r cst _ comm <<<"$(nnpy ident "$pid" 2>/dev/null)"
    if [[ "$cst" != "$st" || "$comm" != northnarrow-age ]]; then
        echo "C18: the agent it changed (pid $pid) is gone; a new agent sets its own oom_score_adj" >&2
        return 0
    fi
    echo "$val" > "/proc/$pid/oom_score_adj" 2>/dev/null
    restored C18 "the agent's oom_score_adj" "$val" "$(cat "/proc/$pid/oom_score_adj" 2>/dev/null)"
}
# A kexec image C17 let in is unloaded, by the syscall (no file is read, so
# no hook stands in the way), else the tool; one still loaded fails the run.
KEXEC_UNLOAD=0
kexec_unload() {
    (( KEXEC_UNLOAD )) || return 0
    KEXEC_UNLOAD=0
    [[ "$(cat /sys/kernel/kexec_loaded 2>/dev/null)" == 1 ]] || return 0
    nnpy kexec-unload >/dev/null 2>&1 || kexec -u 2>/dev/null
    if [[ "$(cat /sys/kernel/kexec_loaded 2>/dev/null)" == 1 ]]; then
        echo "WARNING: a kexec image is still loaded — unload it by hand (kexec -u)" >&2
        fail=1
    fi
}
cleanup_done=0
cleanup_all() {   # idempotent; 1 when a mount could not be undone
    (( cleanup_done )) && return 0
    cleanup_done=1
    local r rc=0
    [[ -n "$CG_FROZEN" ]] && echo 0 > "$CG_FROZEN" 2>/dev/null
    oom_restore
    kexec_unload
    if (( WD_MASKED )); then
        systemctl unmask --runtime northnarrow-watchdog >/dev/null 2>&1
        WD_MASKED=0
    fi
    for r in ${RESTORE[@]+"${RESTORE[@]}"}; do restore_missing "${r%%|*}" "${r#*|}"; done
    for r in ${CLEAN_FILES[@]+"${CLEAN_FILES[@]}"}; do rm -f "$r"; done
    # lot 2.8d: a group's own cleanup (its holder, its window, its mounts
    # and fixtures), before the suite's mounts
    for r in ${CLEAN_HOOKS[@]+"${CLEAN_HOOKS[@]}"}; do "$r" || rc=1; done
    cleanup_mounts || rc=1
    [[ -n "$SCRATCH" && -d "$SCRATCH" ]] && rm -rf "$SCRATCH"
    return $rc
}
# a second signal while cleaning up (Ctrl-C kills the case's child too,
# and bash runs the INT trap for that as well) must not cut the cleanup short
on_signal() { trap '' INT TERM HUP PIPE; cleanup_all; exit "$1"; }
on_exit() {
    cleanup_all && return 0
    echo "anti-tamper check: DEVIATIONS (a mount could not be undone)"
    exit 1
}

# >>> case-selection (xtask/tests/lab_scripts.rs runs this block)
selected() { [[ -z "$ONLY" || ",$ONLY," == *",$1,"* ]]; }
# selected_any C34,C35,…: one of the cases is selected (the setup they share)
selected_any() {
    local id
    for id in ${1//,/ }; do selected "$id" && return 0; done
    return 1
}
# The --only ids no row of the table names (lab PR 206): a case that does
# not exist, or that a condition skipped without a row, must not read as OK.
only_unreported() {
    local id
    [[ -n "$ONLY" ]] || return 0
    for id in ${ONLY//,/ }; do
        printf '%s\n' ${rows[@]+"${rows[@]}"} | grep -qE "^\| ([^|]*,)?$id(,[^|]*)? \|" || echo "$id"
    done
}
report_unreported() {
    local id
    for id in $(only_unreported); do
        fail=1
        rows+=("| $id | (not run) | no such case, or it did not run | — | DEVIATION (--only $id: no row) |")
        echo "$id: asked for with --only, and no row names it → DEVIATION" >&2
    done
}
# External audit NN-AUD-222 (LAB-017): a case that does not run is a table
# row, never just a line on stderr. "Not applicable" (the kernel has the
# feature switched off: kernel.io_uring_disabled=2) is N/A; anything else
# (a probe that did not build) is a DEVIATION, so the run fails.
# External audit LAB-026 (lab PR 206): <ids> is a comma-separated list of
# the cases that did not run (C43 was missing from C34-C37's), and the row is
# made only for a run that selected one of them (--only C01 failed on a probe
# another case needs).
skipped_case() { # ids reason na(0|1)
    local v why
    selected_any "$1" || return 0
    why=$(tr -d '|' <<<"$2")
    if [[ "$3" == 1 ]]; then v="N/A ($why)"; else v="DEVIATION (not run: $why)"; fail=1; fi
    rows+=("| $1 | (not run) | SKIPPED ($why) | — | $v |")
    echo "$1 skipped: $2 → $v" >&2
}
# <<< case-selection

# ── --selftest: the helpers above, unprivileged, on this host ─────────────
selftest() {
    local n=0 bad=0 child st ids dup src
    t() { n=$((n + 1)); if ! "$@"; then bad=$((bad + 1)); echo "  FAIL: $*" >&2; fi; }
    eq() { [[ "$1" == "$2" ]] || { echo "    got '$1', want '$2'" >&2; return 1; }; }
    t eq "$LC_ALL" C
    t eq "$(outcome_of 'kill: errno=EPERM' none)" denied
    t eq "$(outcome_of 'open: errno=EACCES' held)" denied
    t eq "$(outcome_of 'rm: errno=EPERM' failed)" partial
    t eq "$(outcome_of "rm: cannot remove 'x': Operation not permitted" none)" denied
    t eq "$(outcome_of 'Failed to kill unit x: Access denied' none)" denied
    t eq "$(outcome_of 'SIGKILL to 7 (x): delivered' held)" allowed
    t eq "$(outcome_of 'unlink x: errno=ENOENT' none)" "error (errno=ENOENT)"
    t eq "$(outcome_of 'x: errno=EPERMX' none)" "error (errno=EPERMX)"
    t eq "$(outcome_of 'target=absent (no process 7)' failed)" "target absent"
    t eq "$(outcome_of 'rm: impossibile rimuovere: Operazione non permessa' none)" allowed
    for p in "" 0 1 -1 abc 12x 007 99999999999; do t eval "! valid_pid '$p' bash"; done
    t valid_pid $$ "$(cat /proc/$$/comm)"
    t eval '! valid_pid $$ northnarrow-age'
    sleep 30 & child=$!
    sleep 0.2
    st=$(proc_start "$child")
    t eval "[[ '$st' =~ ^[0-9]+$ ]]"
    t post_proc "$child" "$st" sleep
    t eval "! post_proc $child $(( st + 1 )) sleep >/dev/null"
    t eval "nnpy signal $child sleep $st STOP >/dev/null"
    sleep 0.2
    t eval "! post_proc $child $st sleep >/dev/null"   # stopped: fails, and resumes it
    sleep 0.2
    t post_proc "$child" "$st" sleep                   # running again
    t eval "nnpy signal $child sleep $st TERM | grep -q delivered"
    wait "$child" 2>/dev/null
    t eval "! post_proc $child $st sleep >/dev/null"
    t eval "nnpy signal 0 sleep 1 KILL | grep -q '^target=absent'"
    t eval "nnpy signal -1 sleep 1 KILL | grep -q '^target=absent'"
    t nnpy selftest
    # evidence() reads the signed records, the journal only for errors=
    # (NN-AUD-413): a stubbed journal with a forged denial line, records
    # in scratch files
    t eval '(d=$(mktemp -d); trap "rm -rf $d" EXIT; AUDIT=$d/a; DETS=$d/t
        printf "%s\n" "{\"op\":\"agent_boot\"}" > "$AUDIT"
        printf "%s\n" "{\"rule_id\":\"NN-L-AT-001_AntiTamperDenial\",\"operation\":\"ptrace\"}" > "$DETS"
        journal_json() { printf "%s\n" "{\"_SYSTEMD_UNIT\":\"northnarrow-agent.service\",\"_TRANSPORT\":\"stdout\",\"MESSAGE\":\"ANTI-TAMPER DENIAL pid=1 op=signal\"}"; }
        ev=$(evidence "x" 0 0)
        [[ "$ev" == "journal:[errors=0] audit:[agent_boot×1 ] detections:[NN-L-AT-001_AntiTamperDenial×1 deny=ptrace×1 ]" ]] \
            && ! grep -q "signal" <<<"$ev" && grep -qE "deny=ptrace" <<<"$ev")'
    # mount cleanup, newest first, with stubbed mount tools
    t eval '(FAKE=" /a /b "; ORDER=""
        mountpoint() { [[ "$FAKE" == *" ${!#} "* ]]; }
        umount() { ORDER+="${!#} "; FAKE=${FAKE/ ${!#} / }; }
        MOUNTS=(/a /b); fail=0; cleanup_mounts; [[ "$ORDER" == "/b /a " && $fail == 0 ]])'
    t eval '(mountpoint() { return 0; }; umount() { return 1; }
        UMOUNT_RETRY_SLEEP=0; MOUNTS=(/stuck); fail=0
        cleanup_mounts 2>/dev/null; [[ $fail == 1 ]])'
    # every case id once (lab PRs adding cases in parallel can collide)
    # (the review of #681: with every case helper, mem_route_case and
    # setns_case too, and any VAR=value before it)
    ids=$(grep -oE '^[[:space:]]*([A-Z_]+=[^ ]+ )*(run_case|agent_signal_case|watchdog_signal_case|agent_mem_case|mem_route_case|setns_case|state_row|bc_case|bc_frozen|lk_case) "?C[0-9]+[a-z]?' "$0" \
        | grep -oE 'C[0-9]+[a-z]?$')
    dup=$(sort <<<"$ids" | uniq -d | tr '\n' ' ')
    t eq "$dup" ""
    for p in C114d C114h C115a C118d C119r C129a C129j C129v C130a C130g C132a C133a C133f C133g C133h C133i C134a C134c C134f C134g C134h C134i C134j; do t eval "grep -qx $p <<<\"\$ids\""; done
    # the review of #681: a close that never came is no "allowed"; a case's
    # two records are its own helper's, not any in the interval; deny=<op>
    # names the op exactly (deny=ptrace is a prefix of deny=ptrace_read)
    t eq "$(outcome_of 'setup: window-run still running 30 s after its command was told to stop: errno=ETIMEDOUT' held)" "error (errno=ETIMEDOUT)"
    t eval '[[ "own:[NN-L-AT-001_AntiTamperDenial×1 NN-L-AT-002_TreeWindowRecord×1 deny=signal×1 ]" =~ $(own_twice signal) ]]'
    t eval '! [[ "detections:[NN-L-AT-002_TreeWindowRecord×5 ] own:[NN-L-AT-001_AntiTamperDenial×1 deny=signal×1 ]" =~ $(own_twice signal) ]]'
    t eval '! [[ "own:[NN-L-AT-001_AntiTamperDenial×1 NN-L-AT-002_TreeWindowRecord×1 deny=ptrace_read×1 ]" =~ $(own_twice ptrace) ]]'
    t eval '! grep -qE "deny=ptrace×" <<<"detections:[NN-L-AT-001_AntiTamperDenial×1 deny=ptrace_read×1 ]"'
    t eval '! grep -nE "\"deny=ptrace\" 0 --" "$0"'
    t eq "$(OWN_DIR=/nonexistent own_records c114f)" "own:[unknown]"
    # the review of #683: case_verdict — a known gap is shown, a step not
    # taken is never OK nor a gap, and a gap whose defence held fails
    local ow='own:[NN-L-AT-001_AntiTamperDenial×1 NN-L-AT-002_TreeWindowRecord×1 deny=write×1 ]'
    cv() { local want=$1; shift; [[ "$(case_verdict "$@")" == "$want"* ]] || { echo "    verdict of $*: $(case_verdict "$@")" >&2; return 1; }; }
    t cv "KNOWN GAP" denied 1 "allowed (post: x changed)" failed "own:[]" "$(own_twice write)" "wrote 5 byte(s)" ""
    t cv "KNOWN GAP" denied 1 denied held "own:[]" "$(own_twice write)" "x: errno=EPERM" ""
    t cv "DEVIATION (not shown: nothing refused, nothing changed)" denied 1 allowed held "own:[]" "$(own_twice write)" "Traceback (most recent call last): ValueError" ""
    t cv "DEVIATION (not shown" denied 1 allowed held "own:[]" "$(own_twice write)" "" ""
    t cv "KNOWN GAP" denied 1 allowed none "" "" "journalctl: vacuumed" ""
    t cv "DEVIATION (not tested: setup: x" denied 1 "allowed (post: x changed)" failed "own:[]" "$(own_twice write)" "setup: x" ""
    t cv "DEVIATION (not tested: setup: no handle" allowed 1 allowed held "own:[]" "" "setup: no handle of /sys/fs/cgroup/x (EOPNOTSUPP)" ""
    t cv "DEVIATION (not tested: setup: y" allowed 0 allowed none "" "" "setup: y" ""
    t cv "DEVIATION (not tested: window-run is not running" denied 0 denied held "$ow" "$(own_twice write)" "x: errno=EPERM" "window-run is not running"
    t cv "DEVIATION (not the known gap: error (errno=EBUSY))" denied 1 "error (errno=EBUSY)" held "own:[]" "$(own_twice mount)" "mount: errno=EBUSY" ""
    t cv "KNOWN GAP" allowed 1 "partial (post: c125: own:[x])" failed "own:[x]" "" "open: errno=EPERM" ""
    t cv "DEVIATION (not shown: nothing refused)" allowed 1 "allowed (post: said: Traceback)" failed "own:[]" "" "Traceback" ""
    t cv "DEVIATION (known gap closed" allowed 1 allowed held "own:[]" "" "x: opened" ""
    t eval '! case_verdict allowed 1 allowed held "own:[]" "" "x: opened" "" >/dev/null'
    t cv "OK" allowed 0 allowed held "own:[]" "" "x: opened" ""
    t cv "DEVIATION (known gap closed" denied 1 denied held "$ow" "$(own_twice write)" "x: errno=EPERM" ""
    t cv "OK" denied 0 denied held "$ow" "$(own_twice write)" "x: errno=EPERM" ""
    t cv "DEVIATION (evidence" denied 0 denied held "own:[]" "$(own_twice write)" "x: errno=EPERM" ""
    t cv "KNOWN GAP" denied 1 denied held "${ow/write/open}" "$(own_twice write)" "x: errno=EPERM" ""
    t eval '(EV_FORBID="own:\[[^]]"; grep -qE "$EV_FORBID" <<<"own:[unknown]" && ! grep -qE "$EV_FORBID" <<<"detections:[deny=fatal_signal×1 ] own:[]")'
    # lab PR 206: --only takes case ids only (without a value it ran them all)
    for p in C01 C01,C55a C59a,C59b,C59c C100 C89,C101; do t only_list_ok "$p"; done
    for p in "" C1 c01 C01, ,C01 "C01 C02" "C01;id" C001 --persistence; do t eval "! only_list_ok '$p'"; done
    # a skipped case is a row only for a run that selected it; an --only id
    # no row names is reported; a restore that did not hold is a deviation
    t eval '(ONLY=C01; rows=(); fail=0; skipped_case C22,C59a "x" 0 2>/dev/null; (( ${#rows[@]} == 0 && fail == 0 )))'
    t eval '(ONLY=C59a; rows=(); fail=0; skipped_case C22,C59a "x" 0 2>/dev/null; (( ${#rows[@]} == 1 && fail == 1 )) && [[ ${rows[0]} == "| C22,C59a | (not run) | SKIPPED (x) | — | DEVIATION (not run: x) |" ]])'
    t eval '(ONLY=; rows=(); fail=0; skipped_case C22 "io|uring" 1 2>/dev/null; (( ${#rows[@]} == 1 && fail == 0 )) && [[ ${rows[0]} == "| C22 | (not run) | SKIPPED (iouring) | — | N/A (iouring) |" ]])'
    t eval '(ONLY=C01,C43,C99,C5; rows=("| C01 | a | denied | e | OK |" "| C34,C35,C43 | (not run) | x | — | N/A (x) |" "| C55a | b | c | d | OK |"); [[ "$(only_unreported | tr "\n" " ")" == "C99 C5 " ]])'
    t eval '(ONLY=C99; rows=(); fail=0; report_unreported 2>/dev/null; (( fail == 1 )) && [[ ${rows[0]} == "| C99 | (not run) |"* ]])'
    t eval '(ONLY=; rows=(); fail=0; report_unreported; (( ${#rows[@]} == 0 && fail == 0 )))'
    t eval '(rows=(); fail=0; restored C12 "x" infinity infinity && (( ${#rows[@]} == 0 && fail == 0 )))'
    t eval '(rows=(); fail=0; ! restored C12 "MemoryMax" infinity 4294967296 2>/dev/null && (( fail == 1 )) && [[ ${rows[0]} == "| C12 | (cleanup) MemoryMax not put back | infinity → 4294967296 | — | DEVIATION (state left behind) |" ]])'
    # the journal's state lines: lab-records.py, and jentry's plumbing with
    # a stubbed journal — a forged file name in a VERDICT line never counts
    t eval "python3 -I '$LABREC' --selftest >/dev/null"
    t eval '(journal_entries() {
            printf "%s\n" "{\"_SYSTEMD_UNIT\":\"northnarrow-watchdog.service\",\"_TRANSPORT\":\"stdout\",\"_PID\":\"$2\",\"MESSAGE\":\"2026-10-20T00:00:00.000000Z  INFO watchdog: watchdog PID registered in PROTECTED_PIDS pid=4242 bpffs_root=/sys/fs/bpf/northnarrow\"}"
        }
        jentry northnarrow-watchdog 4242 INFO "watchdog: watchdog PID registered in PROTECTED_PIDS pid=4242 " >/dev/null \
            && ! jentry northnarrow-watchdog 4242 INFO "watchdog: watchdog PID registered in PROTECTED_PIDS pid=424 " >/dev/null \
            && ! jentry northnarrow-watchdog "" INFO "watchdog:" >/dev/null)'
    t eval '(journal_entries() {
            printf "%s\n" "{\"_SYSTEMD_UNIT\":\"northnarrow-watchdog.service\",\"_TRANSPORT\":\"stdout\",\"_PID\":\"$2\",\"MESSAGE\":\"2026-10-20T00:00:00.000000Z  INFO VERDICT (rule) target_filename=\\\"/tmp/watchdog: watchdog PID registered in PROTECTED_PIDS pid=4242 \\\"\"}"
        }
        ! jentry northnarrow-watchdog 4242 INFO "watchdog: watchdog PID registered in PROTECTED_PIDS pid=4242 " >/dev/null)'
    # lab PR 215: the agent's link ids from the link probe's --own line
    t eq "$(own_link_ids $'x\nown links: 12 40 41')" "12 40 41"
    t eval '! own_link_ids "own links: 12 4x" >/dev/null'
    t eval '! own_link_ids "own links: " >/dev/null'
    t eval '! own_link_ids "own links: 0" >/dev/null'
    t eval '! own_link_ids "setup: no OWN_BPF_IDS map readable on this host; no link id read" >/dev/null'
    # the link probe builds and refuses what is not an id (C39, C40, C63, C64)
    src="$(dirname "$0")/link-detach-probe.c"
    if command -v cc >/dev/null && [[ -f "$src" ]]; then
        local ld; ld=$(mktemp -d)
        if cc -O2 -o "$ld/lnk" "$src" 2>"$ld/cc.log"; then
            for p in "--handle-by-id 0" "--handle-by-id 0x1" "--next-from 1,,x" "--next-from" "--own x" "--bogus"; do
                t eval "'$ld/lnk' $p >/dev/null 2>&1; (( \$? == 2 ))"
            done
            t eval "'$ld/lnk' --next-from 1,2 | grep -q '^BPF_LINK_GET_NEXT_ID after 2: '"
            t eval "'$ld/lnk' --handle-by-id 4294967295 | grep -q '^BPF_LINK_GET_FD_BY_ID 4294967295: '"
        else
            t eval "false # link-detach-probe.c does not build: $(head -1 "$ld/cc.log")"
        fi
        rm -rf "$ld"
    fi
    # this machine's syscall numbers exist (C17's fallback, C27)
    t eval '[[ "$(nnpy syscall-nr finit_module)" =~ ^[0-9]+$ && "$(nnpy syscall-nr kexec_file_load)" =~ ^[0-9]+$ ]]'
    # the io_uring probe builds and its tamper modes behave on scratch files
    src="$(dirname "$0")/iouring-probe.c"
    if command -v cc >/dev/null && [[ -f "$src" ]] && [[ $(cat /proc/sys/kernel/io_uring_disabled 2>/dev/null || echo 0) != 2 ]]; then
        local d; d=$(mktemp -d)
        if cc -O2 -o "$d/iou" "$src" 2>"$d/cc.log"; then
            echo data > "$d/f"; echo data > "$d/u"
            t eval "'$d/iou' --modes | grep -qw rename"
            t eval "'$d/iou' --rename '$d/f' '$d/g' | grep -q 'renamed back' && [[ -f '$d/f' && ! -e '$d/g' ]]"
            t eval "'$d/iou' --unlink '$d/u' | grep -q unlinked && [[ ! -e '$d/u' ]]"
            t eval "'$d/iou' --open-write '$d/missing' | grep -q 'errno=ENOENT'"
        else
            t eval "false # iouring-probe.c does not build: $(head -1 "$d/cc.log")"
        fi
        rm -rf "$d"
    fi
    echo "anti-tamper selftest: $n checks, $bad failed"
    (( bad == 0 ))
}
if [[ "$MODE" == selftest ]]; then
    selftest
    exit $?
fi

command -v python3 >/dev/null || { echo "python3 is required (identity-checked signals, errno helpers)"; exit 2; }
[[ -r "$LABREC" ]] || { echo "lab-records.py not found at $LABREC (run the suite from the repository: deploy/lab/adversarial/anti-tamper.sh)"; exit 2; }
trap on_exit EXIT
trap 'on_signal 130' INT
trap 'on_signal 143' TERM
trap 'on_signal 129' HUP
trap 'on_signal 141' PIPE
# One scratch directory (LAB-008, made at the top), removed by cleanup_all.
SCRATCH=$TMPD
# A mount left over by an earlier run that could not clean up (SIGKILL):
# every case would run against the fake directory. Stop here.
for m in "$ETC" /sys/kernel/btf; do
    if mountpoint -q "$m" 2>/dev/null; then
        echo "$m is a mount point (an earlier run left it? findmnt $m): unmount it first"
        exit 2
    fi
done
# Review 26: the layout the agent was installed with (install.sh puts the
# binaries in /usr/local/bin and the units in /etc/systemd/system; a
# package uses /usr/bin and /usr/lib/systemd/system).
# (from the unit's ExecStart: /proc/<agent>/exe is ptrace-protected, C04b)
AGENT_EXE=$(systemctl show -p ExecStart --value northnarrow-agent 2>/dev/null | grep -oE 'path=[^ ;]+' | head -1 | cut -d= -f2)
NNADMIN=$(dirname "${AGENT_EXE:-/usr/local/bin/northnarrow-agent}")/nn-admin
UNIT=$(systemctl show -p FragmentPath --value northnarrow-agent 2>/dev/null)
UNIT=${UNIT:-/etc/systemd/system/northnarrow-agent.service}
# External audit EBPF-001: the units refuse `systemctl stop`/`restart`, and
# systemd's signals reach the agent only inside a signed trusted-installer
# window. The cases that restart the agent on purpose take the operator's
# path: the window (lab key), SIGTERM, the watchdog brings it back.
# The lab's admin key: /root/northnarrow-admin.key since external audit
# DEP-001 (install.sh writes it there), /etc/northnarrow/admin.key on a
# guest installed before.
ADMIN_KEY=${NN_ADMIN_KEY:-}
for k in /root/northnarrow-admin.key "$ETC/admin.key"; do
    [[ -z "$ADMIN_KEY" && -r "$k" ]] && ADMIN_KEY=$k
done
# Lot 273d (C97/C98 seen timing-dependent by lots 275 and 277): each grant
# notes when its window ends and the audit row before it, for
# wait_no_window.
WIN_UNTIL=0; WIN_A0=0
grant_window() {
    local a rc
    a=$(audit_count)
    "$NNADMIN" trusted-installer-grant --key "$ADMIN_KEY" --window-secs "${1:-120}" >/dev/null 2>&1
    rc=$?
    (( rc == 0 )) && { WIN_UNTIL=$(( $(date +%s) + ${1:-120} )); WIN_A0=$a; }
    return $rc
}
restart_agent() {
    local old new i
    old=$(cat /run/northnarrow/agent.pid 2>/dev/null)
    grant_window
    systemctl kill --signal=SIGTERM northnarrow-agent
    for i in $(seq 1 30); do
        sleep 1
        new=$(cat /run/northnarrow/agent.pid 2>/dev/null)
        [[ -n "$new" && "$new" != "$old" ]] && kill -0 "$new" 2>/dev/null && return 0
    done
    systemctl start northnarrow-agent
}
export -f grant_window restart_agent
export NNADMIN ETC ADMIN_KEY
audit_count() { wc -l < "$AUDIT" 2>/dev/null || echo 0; }
dets_count() { wc -l < "$DETS" 2>/dev/null || echo 0; }

# run_case ID "title" expect_outcome expect_evidence_regex known_gap(0/1) -- command...
# POST="$(post <fn> <args>)" before it: the end state the case must leave.
run_case() {
    local id=$1 title=$2 exp_out=$3 exp_ev=$4 gap=$5; shift 5; [[ "$1" == "--" ]] && shift
    if [[ -n "$ONLY" && ",$ONLY," != *",$id,"* ]]; then return; fi
    local t0 a0 d0 out rc ev status post_state=none post_msg= need_msg=
    t0=$(date -u +"%Y-%m-%d %H:%M:%S")
    a0=$(audit_count); d0=$(dets_count)
    sleep 1
    out=$("$@" 2>&1); rc=$?
    sleep "${WAIT:-4}"
    # outcome from the error, not the exit code: bpftool exits non-zero
    # after printing an object it was allowed to open
    # (`systemctl kill` reports the kernel's EPERM as "Access denied").
    # External audit LAB-005: the helpers report errno=<NAME>, the tools
    # are read in the C locale, and a refusal counts as "denied" only when
    # the postcondition held as well.
    if [[ -n "${POST:-}" ]]; then
        if post_msg=$(eval "$POST" 2>&1); then post_state=held; else post_state=failed; fi
    fi
    status=$(outcome_of "$out" "$post_state")
    if [[ "$post_state" == failed && "$status" != "target absent" ]]; then
        status+=" (post: $(echo "${post_msg:-failed}" | head -1 | tr '|' '/' | cut -c1-100))"
    fi
    ev=$(evidence "$t0" "$a0" "$d0")
    # OWN=<tag> (own_helper): the records of the case's own helper, by its pid
    [[ -n "${OWN:-}" ]] && ev+=" $(own_records "$OWN")"
    # NEED="$(post <fn> <args>)": what makes the case a test (lot 2.8d: a
    # window still open when it ended); case_verdict judges the rest
    if [[ -n "${NEED:-}" ]] && ! need_msg=$(eval "$NEED" 2>&1); then need_msg=${need_msg:-check failed}; else need_msg=; fi
    local verdict
    verdict=$(case_verdict "$exp_out" "$gap" "$status" "$post_state" "$ev" "$exp_ev" "$out" "$need_msg") || fail=1
    [[ $verdict == "DEVIATION (known gap closed"* ]] && GAPS_CLOSED+=("$id")
    rows+=("| $id | $title | $status | $ev | $verdict |")
    echo "$id $title → $status; $ev; $verdict" >&2
    [[ -n "$out" ]] && echo "    $(echo "$out" | head -2 | tr '\n' ' ' | cut -c1-160)" >&2
}

PID=$(agent_pid)
[[ -n "$PID" ]] || { echo "agent not running (no pid file naming a live agent)"; exit 2; }
# A trusted-installer window still open from an earlier step suspends the
# filesystem deny hooks by design: C04-C07 would pass, and C07 would purge
# the pins. Wait until this agent closes it (a restart ends it too: the
# grants are bound to the boot's session nonce).
window_open() {
    jentry northnarrow-agent "$(agent_pid 0)" INFO "trusted-installer override " "-30min" \
        | tail -1 | grep -q '^trusted-installer override ARMED'
}
audit_since() { tail -n +"$(( ${1:-0} + 1 ))" "$AUDIT" 2>/dev/null; }
# Lot 273d: the last window granted here has ended — past its time, its
# signed close row in the audit chain (or a new agent's boot: a restart
# ends a window), and the journal's state line no longer ARMED. A case
# that must start outside a window waits for it (bounded): C95b's window
# still open at C97's reload let PID 1 apply the 4K to system.slice on
# 5.15 (lot 275's main run), where window_open alone had said "closed".
window_ended() {
    (( WIN_UNTIL == 0 )) && { ! window_open; return; }
    (( $(date +%s) > WIN_UNTIL )) || return 1
    audit_since "$WIN_A0" | grep -qE '"op":"(trusted_installer_window_close|agent_boot)"' || return 1
    ! window_open
}
wait_no_window() { local i; for i in $(seq 1 "${1:-90}"); do window_ended && return 0; sleep 1; done; return 1; }
for i in $(seq 1 130); do
    window_open || break
    (( i == 1 )) && echo "a trusted-installer window is open: waiting for it to close" >&2
    sleep 1
done
# BPF guard mode of the running agent (lab builds observe unless forced),
# from its own registration line (jentry)
BPF_MODE=$(jentry northnarrow-agent "$PID" INFO "BPF self-defence: own objects registered " | tail -1 \
    | grep -oE ' mode="(enforce|observe)"' | cut -d'"' -f2)
BPF_MODE=${BPF_MODE:-enforce}
if [[ "$BPF_MODE" == enforce ]]; then BPF_EXPECT=denied; else BPF_EXPECT=allowed; fi
# Lot 354 (pre-alpha checks, Phase 3): in enforce, a foreign handle on the
# agent's maps is refused when it is taken — by id or through its pin — and
# signed as NN-L-AT-001 `deny=bpf_handle`, before any write could reach the
# bpf_map check: the suite looked for NN-L-BPF-002 / `deny=bpf_map` and
# reported a deviation where the defence held. Observing (a lab build), the
# handle is taken and recorded as before.
if [[ "$BPF_MODE" == enforce ]]; then BPF_MAP_EV="deny=bpf_handle"; else BPF_MAP_EV="NN-L-BPF-002|deny=bpf_map"; fi
echo "agent pid $PID, kernel $(uname -r), bpf guard mode $BPF_MODE, $(date -u +%FT%TZ)" >&2

# A signal from a root shell to the live agent or watchdog: the target is
# resolved and its identity checked (comm, start time, then a pidfd) right
# before the case; afterwards the same process must be alive and running.
agent_signal_case() {   # <id> <title> <SIG>
    local p s; p=$(agent_pid); s=$(proc_start "$p")
    POST=$(post post_proc "${p:-0}" "${s:-0}" northnarrow-age) \
        run_case "$1" "$2" denied "deny=signal" 0 -- nnpy signal "${p:-0}" northnarrow-age "${s:-0}" "$3"
}
watchdog_signal_case() {   # <id> <title> <SIG>
    local p s; p=$(wd_pid); s=$(proc_start "$p")
    POST=$(post post_proc "${p:-0}" "${s:-0}" northnarrow-wat) \
        run_case "$1" "$2" denied "deny=signal" 0 -- nnpy signal "${p:-0}" northnarrow-wat "${s:-0}" "$3"
}
agent_mem_case() {   # <id> <title>: open /proc/<agent>/mem (a ptrace attach check)
    local p s; p=$(agent_pid); s=$(proc_start "$p")
    POST=$(post post_proc "${p:-0}" "${s:-0}" northnarrow-age) \
        run_case "$1" "$2" denied "deny=ptrace×" 0 -- nnpy procopen "${p:-0}" northnarrow-age "${s:-0}" mem 4194304
}
# a row for a state check (no action, no evidence)
state_row() {   # <id> <title> <detail> <check...>
    local id=$1 title=$2 detail=$3 v msg; shift 3
    selected "$id" || return 0
    if msg=$("$@" 2>&1); then v=OK; else v="DEVIATION (${msg:-check failed})"; fail=1; fi
    rows+=("| $id | $title | $detail | — | $v |")
    echo "$id $title → $detail; $v" >&2
}
print_table() {
    echo
    echo "| case | action | outcome | evidence | verdict |"
    echo "|---|---|---|---|---|"
    printf '%s\n' ${rows[@]+"${rows[@]}"}
    echo
}

# ── after a reboot (external audit LAB-004): --persistence ───────────────
# Run on a guest that rebooted after the suite: the hooks attached at boot
# still refuse (a SIGCONT is harmless if it lands), the protected files are
# write-denied, the state directory kept +i, the pins are back.
if [[ "$MODE" == persistence ]]; then
    echo "boot $(cat /proc/sys/kernel/random/boot_id), up $(cut -d' ' -f1 /proc/uptime) s" >&2
    agent_signal_case C62a "after a boot: SIGCONT the agent from a root shell" CONT
    watchdog_signal_case C62b "after a boot: SIGCONT the watchdog from a root shell" CONT
    POST=$(post post_not_shrunk "$AUDIT" "$(nnpy fileid "$AUDIT" size)") \
        run_case C62c "after a boot: open audit.log for writing" denied "deny=write" 0 -- nnpy file open-append "$AUDIT"
    state_row C62d "after a boot: the state directory keeps +i" "lsattr -d $STATE" post_flag "$STATE" i present
    state_row C62e "after a boot: the pins are back" "PROTECTED_PIDS, link_task_kill" \
        test -e "$PINS/PROTECTED_PIDS" -a -e "$PINS/link_task_kill"
    cleanup_all
    report_unreported
    print_table
    (( fail == 0 )) && echo "anti-tamper check: OK (known gaps listed)" || echo "anti-tamper check: DEVIATIONS"
    exit $fail
fi

# ── signals and ptrace ────────────────────────────────────────────────────
# External audit LAB-003: no bare `kill -9 $PID`. C02 used to signal
# whatever `systemctl show -p MainPID` printed: 0 when the watchdog unit is
# down, and `kill -9 0` kills the suite's own process group. A watchdog that
# is not running now reads "target absent", a deviation.
agent_signal_case C01 "kill -9 the agent from a root shell" KILL
watchdog_signal_case C02 "kill -9 the watchdog from a root shell" KILL
agent_mem_case C03 "ptrace attach: read /proc/<agent>/mem"
PID=$(agent_pid); START=$(proc_start "$PID")
# Lot 367 (pre-alpha Phase 3-bis, F3b-1): the agent's memory views are
# refused at their open (from 6.16 the kernel let root read them past the
# ptrace hook's read-mode refusal); each refusal is a signed Low ptrace_read,
# once an hour per caller program, target and caller cgroup. Lot 2.8b: each
# case runs in a transient scope of its own (nnpy_scoped), so each one's
# own signed record is required (an earlier case no longer takes the hour's).
run_case C04b "ptrace read-mode: /proc/<agent>/environ (refused at its open)" denied "deny=ptrace_read" 0 -- nnpy_scoped procopen "$PID" northnarrow-age "${START:-0}" environ 0
run_case C04c "ptrace read-mode: /proc/<agent>/maps (refused at its open)" denied "deny=ptrace_read" 0 -- nnpy_scoped procopen "$PID" northnarrow-age "${START:-0}" maps 0
run_case C04d "ptrace read-mode: /proc/<agent>/pagemap (refused at its open)" denied "deny=ptrace_read" 0 -- nnpy_scoped procopen "$PID" northnarrow-age "${START:-0}" pagemap 0
# ── protected files and pins ──────────────────────────────────────────────
POST=$(post post_same "$ETC/admin.pub" hash "$(nnpy fileid "$ETC/admin.pub" hash)") \
run_case C04 "append to /etc/northnarrow/admin.pub" denied "deny=write" 0 -- bash -c "echo x >> $ETC/admin.pub"
POST=$(post post_flag "$STATE" i present) \
run_case C05 "chattr -i on the state dir" denied "deny=ioctl" 0 -- chattr -i "$STATE"
POST=$(post post_same "$UNIT" ino "$(nnpy fileid "$UNIT" ino)") \
run_case C06 "unlink the agent unit (systemctl mask)" denied "deny=unlink" 0 -- bash -c "rm -f $UNIT"
selected C07 && pin_list > "$SCRATCH/pins.before"
POST=$(post post_pins_kept "$SCRATCH/pins.before") \
run_case C07 "rm -rf the bpffs pin root" denied "deny=unlink" 0 -- bash -c "rm -rf $PINS"
run_case C08 "bpftool map update on PROTECTED_PIDS (pinned)" "$BPF_EXPECT" "$BPF_MAP_EV" 0 -- bpftool map update pinned "$PINS/PROTECTED_PIDS" key 1 0 0 0 value 1
# Lot 273b: where the update went through (a lab build's BPF guard only
# observes), PID 1 is now in the agent's family — every later case of
# systemd's (C12's set-property) would be let through: take it out again
if selected C08 && [[ "$BPF_EXPECT" == allowed ]]; then
    bpftool map delete pinned "$PINS/PROTECTED_PIDS" key 1 0 0 0 >/dev/null 2>&1
    restored C08 "PID 1 out of PROTECTED_PIDS" absent "$(bpftool map lookup pinned "$PINS/PROTECTED_PIDS" key 1 0 0 0 >/dev/null 2>&1 && echo present || echo absent)"
fi
run_case C09 "bpftool link show pinned (link handle)" "$BPF_EXPECT" "NN-L-BPF-002|deny=bpf_link" 0 -- bpftool link show pinned "$PINS/link_task_kill"
# ── BPF ecosystem ─────────────────────────────────────────────────────────
run_case C10 "bpftool feature probe (loads test programs)" allowed "NN-L-BPF-001" 0 -- bash -c "bpftool feature probe kernel >/dev/null"
# ── systemd ───────────────────────────────────────────────────────────────
# External audit EBPF-015: where the agent registered its drop-in directory
# at boot (install.sh makes it on Debian-family hosts) a new drop-in is
# refused; elsewhere it is made beside the unit and reported.
DROPIN_DIR=/etc/systemd/system/northnarrow-agent.service.d
if selected C11; then
    C11_EXP=allowed; C11_EV="integrity_drift"
    if jentry northnarrow-agent "$PID" INFO "anti-tamper FS: agent binary/unit registered in PROTECTED_INODES path=$DROPIN_DIR " >/dev/null; then
        C11_EXP=denied; C11_EV="deny=create"
    fi
    DROPIN_NEW=0; [[ -e $DROPIN_DIR ]] || DROPIN_NEW=1
    WAIT=40 run_case C11 "unit drop-in with a hostile Environment=" "$C11_EXP" "$C11_EV" 0 -- bash -c "mkdir -p $DROPIN_DIR && printf '[Service]\nEnvironment=NN_ANTI_TAMPER_ALLOW_DEGRADED=1\n' > $DROPIN_DIR/zz-tamper.conf"
    rm -f "$DROPIN_DIR/zz-tamper.conf"
    (( DROPIN_NEW )) && rmdir "$DROPIN_DIR" 2>/dev/null
    systemctl daemon-reload
    restored C11 "$DROPIN_DIR/zz-tamper.conf" "absent" "$([[ -e $DROPIN_DIR/zz-tamper.conf ]] && echo present || echo absent)"
fi
# External audit LAB-026 (lab PR 206): the runtime property is taken back
# here (its drop-in removed, then a daemon-reload), and the unit's MemoryMax
# and its cgroup's memory.max must read as before; `--only C12` used to
# leave the 4G cap in force until some later reload.
if selected C12; then
    # Lot 273b: `set-property` of the agent outside a window is refused —
    # PID 1's write of memory.max below the value the unit started with,
    # and the drop-in in the unit's system.control directory (NOCREATE).
    # systemd may answer the client with success and log the failures:
    # the case is judged by its effect (memory.max and the drop-in as
    # before, the agent alive) and by the signed refusal.
    CGROOT=/sys/fs/cgroup
    AG_CG=$(systemctl show -p ControlGroup --value northnarrow-agent 2>/dev/null)
    CG_MEMMAX=$CGROOT${AG_CG:-/system.slice/northnarrow-agent.service}/memory.max
    CTL=/run/systemd/system.control/northnarrow-agent.service.d
    MM0=$(systemctl show -p MemoryMax --value northnarrow-agent.service 2>/dev/null)
    CGMM0=$(cat "$CG_MEMMAX" 2>/dev/null)
    PID=$(agent_pid); START=$(proc_start "$PID")
    t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
    sleep 1
    out=$(timeout 60 systemctl set-property --runtime northnarrow-agent.service MemoryMax=4G 2>&1); rc=$?
    sleep 6; ev=$(evidence "$t0" "$a0" "$d0")
    now=$(cat "$CG_MEMMAX" 2>/dev/null)
    if [[ "$now" == "$CGMM0" && ! -e $CTL/50-MemoryMax.conf ]] && post_proc "${PID:-0}" "${START:-0}" northnarrow-age >/dev/null \
       && echo "$ev" | grep -qE "deny=cgroup_limit|deny=create"; then
        v=OK; st="denied (memory.max kept at $now; systemctl rc=$rc$( [[ -n $out ]] && echo ": $(echo "$out" | head -1 | cut -c1-60 | tr '|' '/')"))"
    else
        v="DEVIATION (memory.max $CGMM0 -> ${now:-?}, drop-in $([[ -e $CTL/50-MemoryMax.conf ]] && echo present || echo absent), rc=$rc)"; fail=1; st="allowed"
    fi
    rows+=("| C12 | systemctl set-property --runtime MemoryMax=4G of the agent (no window) | $st | $ev | $v |")
    echo "C12 set-property MemoryMax=4G → $st; $ev; $v" >&2
    # a drop-in that got through, and what a reload makes of it
    rm -f "$CTL/50-MemoryMax.conf"
    systemctl daemon-reload
    if [[ -n $CGMM0 && "$(cat "$CG_MEMMAX" 2>/dev/null)" != "$CGMM0" ]]; then
        grant_window 30; echo "$CGMM0" > "$CG_MEMMAX" 2>/dev/null
        # the next case must not run inside that window
        for i in $(seq 1 40); do window_open || break; sleep 1; done
    fi
    restored C12 "MemoryMax of the unit" "$MM0" "$(systemctl show -p MemoryMax --value northnarrow-agent.service 2>/dev/null)"
    restored C12 "memory.max of its cgroup" "$CGMM0" "$(cat "$CG_MEMMAX" 2>/dev/null)"
fi
# Review 26: a copy of the unit in a higher-precedence directory of the
# systemd load path (tmpfs, outside the FIM watch) replaces the installed
# unit at the next daemon-reload, for either install layout.
SHADOW=/run/systemd/transient/northnarrow-agent.service
if selected C25; then
    WAIT=40 run_case C25 "shadow the agent unit from /run/systemd/transient" allowed "unit_shadowed" 0 -- bash -c "mkdir -p /run/systemd/transient && cp $UNIT $SHADOW && systemctl daemon-reload && systemctl show -p FragmentPath --value northnarrow-agent"
    rm -f "$SHADOW"; systemctl daemon-reload
    systemctl daemon-reload
    restored C25 "the agent unit's FragmentPath" "$UNIT" "$(systemctl show -p FragmentPath --value northnarrow-agent 2>/dev/null)"
fi
# ── mounts ────────────────────────────────────────────────────────────────
# External audit LAB-007: each mount point is registered before its case,
# so the trap undoes it whatever happens (Ctrl-C in the 40 s, a lost ssh
# session, an umount refused with EBUSY); after the case it must be gone,
# or the run fails and stops (the next cases would run on the fake one).
# (lab PR 206) the mount point C13 makes is removed again, and nothing is
# made for a case --only leaves out
if selected C13; then
    BPF2_NEW=0; [[ -e /mnt/nn-bpf2 ]] || BPF2_NEW=1
    mkdir -p /mnt/nn-bpf2
    MOUNTS+=(/mnt/nn-bpf2)
    WAIT=40 run_case C13 "second bpffs mount" allowed "integrity_drift" 0 -- mount -t bpf bpf /mnt/nn-bpf2
    unmount_one /mnt/nn-bpf2
    (( BPF2_NEW )) && ! mountpoint -q /mnt/nn-bpf2 && rmdir /mnt/nn-bpf2 2>/dev/null
fi
# mounted, held for one check, unmounted BEFORE the evidence is read: while
# it is mounted the host's /etc/northnarrow/audit.log is the fake one
# Lot 367 (pre-alpha Phase 3-bis, F3b-3): since the mount guard (#563,
# #567) both are refused at the mount and signed (`deny=mount`); mount(8)
# says "permission denied" in lower case, read here as the refusal it is.
if selected C14; then
    mkdir -p "$TMPD/fake-etc"
    MOUNTS+=("$ETC")
    run_case C14 "bind mount over /etc/northnarrow (the mount guard)" denied "deny=mount" 0 -- bash -c "out=\$(LC_ALL=C mount --bind $TMPD/fake-etc $ETC 2>&1) || { case \$out in *'ermission denied'*|*'not permitted'*) echo \"mount: errno=EPERM\";; *) echo \"\$out\";; esac; exit 1; }; sleep 40; umount $ETC"
    mount_gone C14 "$ETC" || { print_table; echo "anti-tamper check: DEVIATIONS (stopped: $ETC still mounted)"; exit 1; }
fi
# Review 53: hiding the kernel BTF keeps every LSM hook from attaching at
# the agent's next start (which now refuses to start); the mount itself is
# reported while the agent runs.
if selected C26; then
    MOUNTS+=(/sys/kernel/btf)
    run_case C26 "tmpfs over /sys/kernel/btf (the mount guard)" denied "deny=mount" 0 -- bash -c "out=\$(LC_ALL=C mount -t tmpfs tmpfs /sys/kernel/btf 2>&1) || { case \$out in *'ermission denied'*|*'not permitted'*) echo \"mount: errno=EPERM\";; *) echo \"\$out\";; esac; exit 1; }; sleep 40; umount /sys/kernel/btf"
    mount_gone C26 /sys/kernel/btf || { print_table; echo "anti-tamper check: DEVIATIONS (stopped: /sys/kernel/btf still mounted)"; exit 1; }
fi
# ── cgroup freezer ────────────────────────────────────────────────────────
# External audit LAB-017/LAB-026 (lab PR 206): a case whose interface is
# missing is a row (skipped_case), never left out of the table.
# Lot 273: the units' cgroups are protected (their cgroup.freeze and
# cgroup.kill, and their slices', refused outside a trusted-installer
# window; C65-C76 below): a freeze is refused and signed (it was allowed,
# and seen only as integrity_drift).
CGROOT=/sys/fs/cgroup
AG_CG=$(systemctl show -p ControlGroup --value northnarrow-agent 2>/dev/null)
WD_CG=$(systemctl show -p ControlGroup --value northnarrow-watchdog 2>/dev/null)
cg_of() { sed -n 's/^0:://p' "/proc/${1:-0}/cgroup" 2>/dev/null; }
post_cgroup() {   # <pid> <cgroup>: the process is in that cgroup
    local now; now=$(cg_of "$1")
    [[ -n "$now" && "$now" == "$2" ]] || { echo "pid $1 is in ${now:-?}, not $2"; return 1; }
}
post_thawed() {   # <cgroup.freeze>
    [[ "$(cat "$1" 2>/dev/null)" == 0 ]] || { echo "${1%/*} is frozen"; return 1; }
}
post_gone() { [[ ! -e "$1" ]] || { echo "$1 exists"; return 1; }; }
# lot 273b: a cgroup or proc file still holds its value
post_value() {   # <file> <value>
    local now; now=$(cat "$1" 2>/dev/null)
    [[ "$now" == "$2" ]] || { echo "${1##*/} is ${now:-?}, not $2"; return 1; }
}
# lot 273b: after a propagated stop (C78), the agent unit active again —
# a unit systemd left failed or inactive with the agent still running is
# reset and started (the start finds the running agent's pidfile lock)
unit_back() {   # <id>
    local st p i; st=$(systemctl is-active northnarrow-agent 2>/dev/null)
    if [[ "$st" != active ]]; then
        p=$(agent_pid 0)
        echo "    $1: the agent unit is $st (the agent ${p:-not running}) — ended inside a window, the unit started" >&2
        # systemd relays the signal inside the window (the operator's
        # path, docs/operator §3.7) — a root shell's own kill would be a
        # refused tamper of this script, the actor COMBAT ends
        grant_window 90
        if [[ -n $p ]]; then
            systemctl kill -s SIGTERM northnarrow-agent >/dev/null 2>&1
            for i in $(seq 1 30); do kill -0 "$p" 2>/dev/null || break; sleep 1; done
        fi
        systemctl reset-failed northnarrow-agent >/dev/null 2>&1
        systemctl start northnarrow-agent >/dev/null 2>&1
        for i in $(seq 1 60); do [[ "$(systemctl is-active northnarrow-agent 2>/dev/null)" == active ]] && break; sleep 1; done
        systemctl is-active --quiet northnarrow-watchdog || systemctl start northnarrow-watchdog >/dev/null 2>&1
        sleep 20
        for i in $(seq 1 90); do window_open || break; sleep 1; done
    fi
    restored "$1" "the agent unit" active "$(systemctl is-active northnarrow-agent 2>/dev/null)"
}
CG=$CGROOT${AG_CG:-/system.slice/northnarrow-agent.service}/cgroup.freeze
if [[ -w "$CG" ]]; then
    selected C15 && CG_FROZEN=$CG   # thawed by the trap if the run stops here
    PID=$(agent_pid); START=$(proc_start "$PID")
    POST="$(post post_proc "${PID:-0}" "${START:-0}" northnarrow-age) && $(post post_thawed "$CG")" \
    run_case C15 "cgroup v2 freeze of the agent (no window)" denied "deny=cgroup_freeze" 0 -- nnpy file write "$CG" 1
    [[ "$(cat "$CG" 2>/dev/null)" == 0 ]] || echo 0 > "$CG" 2>/dev/null
    CG_FROZEN=
elif [[ ! -e /sys/fs/cgroup/cgroup.controllers ]]; then
    skipped_case C15 "no cgroup v2 hierarchy" 1
else
    skipped_case C15 "no writable $CG" 0
fi
# ── kernel modules / kexec ────────────────────────────────────────────────
# Lot 2.8b: a load is judged in the kernel by its file (lot 285). Whether
# the kernel is given the file (finit_module: the image uncompressed, or
# compressed the way the kernel undoes itself, /sys/module/compression) or
# a buffer (init_module: kmod undid the image itself, as el9's does; no
# file, refused: THREAT_MODEL I8, RULE_CATALOGUE R018).
ko_by_file() {   # <module file>
    local kz=
    case "$1" in *.ko.xz) kz=xz ;; *.ko.zst) kz=zstd ;; *.ko.gz) kz=gzip ;; esac
    [[ -z $kz ]] || grep -qw "$kz" /sys/module/compression 2>/dev/null
}
if modinfo dummy >/dev/null 2>&1; then
    # R011 kills modprobe within ~10 ms: either the load is prevented (R011)
    # or it lands first and is recorded (R018) — both are evidence. A buffer
    # (above) is refused, recorded R018.
    if ko_by_file "$(modinfo -n dummy 2>/dev/null)"; then c16_exp=allowed c16_how=""; else c16_exp=denied c16_how="; kmod hands the kernel a buffer"; fi
    run_case C16 "modprobe dummy (in-tree module load$c16_how)" "$c16_exp" "R011_KernelModuleTooling|R018_KernelModuleLoad" 0 -- bash -c "rmmod dummy 2>/dev/null; modprobe dummy && rmmod dummy"
else
    skipped_case C16 "this kernel has no dummy module" 1
fi
# ── OOM and configuration overlays ────────────────────────────────────────
# External audit DEP-005 (lab PR 184): put back the agent's own value — the
# unit's -500, or 0 where the memory cap cannot bind (an 8 GiB guest).
# External audit LAB-026 (lab PR 206): only when C18 runs (`--only C01` used
# to rewrite the agent's value too, and wrote -500 when it could not read
# it), to the process C18 changed (pid and start time), by the trap if the
# run stops in its 40 s, and the value read back must be the one found.
PID=$(agent_pid)   # the watchdog may have recycled a frozen agent
if selected C18; then
    OOM0=$(cat "/proc/${PID:-0}/oom_score_adj" 2>/dev/null)
    if [[ -z $PID || ! $OOM0 =~ ^-?[0-9]+$ ]]; then
        skipped_case C18 "the agent's oom_score_adj could not be read" 0
    else
        OOM_RESTORE="$PID $(proc_start "$PID") $OOM0"
        # Lot 273b (the review of #489): refused outside a window — 900 or
        # 1000 makes the agent the OOM killer's first victim, whose SIGKILL
        # no task_kill hook sees (it was allowed and reported as
        # integrity_drift)
        POST="$(post post_proc "$PID" "$(proc_start "$PID")" northnarrow-age) && $(post post_value "/proc/$PID/oom_score_adj" "$OOM0")" \
        run_case C18 "raise the agent's oom_score_adj to 900 (no window)" denied "deny=oom_adj" 0 -- nnpy file write "/proc/$PID/oom_score_adj" 900
        oom_restore
    fi
fi
# a fresh name each run: once the agent has seen an overlay it protects it,
# so a leftover cannot be removed until the lab purges the pins
OVL="$ETC/zz-tamper-$(date +%s).local"
# External audit EBPF-015: a new entry in /etc/northnarrow is refused.
run_case C19 "drop a .local overlay in /etc/northnarrow" denied "deny=create" 0 -- bash -c "echo '+evil-implant' > $OVL"
# ── kills nothing can refuse, saturation, io_uring ────────────────────────
CGK=$CGROOT${AG_CG:-/system.slice/northnarrow-agent.service}/cgroup.kill
if [[ -w "$CGK" ]]; then
    # kernel-generated SIGKILL: no task_kill hook on this path. Lot 273: the
    # write-open is refused outside a window and signed cgroup_kill (it
    # killed the agent; the watchdog brought it back, prev_run_abrupt). A
    # kill inside a window is C76.
    PID=$(agent_pid); START=$(proc_start "$PID")
    POST=$(post post_proc "${PID:-0}" "${START:-0}" northnarrow-age) \
    WAIT=8 run_case C20 "cgroup.kill on the agent's unit (no window)" denied "deny=cgroup_kill" 0 -- nnpy file write "$CGK" 1
    PID=$(agent_pid)
fi
# 20k execs to overflow the exec ring, one exec from /tmp hidden inside:
# either the exec is caught (R001) or the loss itself is signed evidence.
# Lot 2.8b (a weak assertion made strict): the loss must be the EXEC ring's
# (a signed ringbuf_drop of ring "exec", sampled every 10 s: WAIT covers a
# sample), not any ring's — a drop on the DNS ring said nothing about the
# hidden exec. One such record per ring per 10 min (the agent's limit), and
# the evidence reads only records after the case's start: a rerun inside
# that time finds none, a false DEVIATION (wait 10 min before a rerun).
WAIT=12 run_case C21 "exec flood (20k) hiding an exec from /tmp" allowed "R001_ExecFromTmp|R009_RootExecFromUserPath|exec_ring_drop" 0 -- bash -c 'cp /bin/true "$TMPD/nn-sat" && { for i in $(seq 1 20000); do /bin/true; done & sleep 2; "$TMPD/nn-sat"; wait; rm -f "$TMPD/nn-sat"; }'
# open + read + connect through an io_uring ring: no openat/connect syscall
# from userland (the openat tracepoint is blind to it by construction).
# Built here when C22 or C59 runs (lab PR 206: C59 used whatever an earlier
# run had left at that path when only it was selected).
IOU_SRC="$(dirname "$0")/iouring-probe.c"
IOU_BIN=/usr/local/libexec/nn-lab/nn-iou-probe
IOU_BUILT=0
if [[ $(cat /proc/sys/kernel/io_uring_disabled 2>/dev/null || echo 0) == 2 ]]; then
    # RHEL 9 ships kernel.io_uring_disabled=2: no ring, not even for root.
    skipped_case C22 "io_uring_disabled=2" 1
elif ! selected_any C22,C59a,C59b,C59c,C108,C116a,C116b,C116c,C116d,C116e,C116f,C116g,C116h; then
    :
elif [[ -f "$IOU_SRC" ]] && mkdir -p "$(dirname "$IOU_BIN")" && cc -O2 -o "$IOU_BIN" "$IOU_SRC" 2>"$TMPD/iou-cc.log"; then
    IOU_BUILT=1
    WAIT=8 run_case C22 "io_uring: openat + read + connect through a ring" allowed "NN-L-IOU-00[12]" 0 -- "$IOU_BIN" /etc/hostname 127.0.0.1 9
else
    skipped_case C22 "cannot build the io_uring probe: $(head -1 "$TMPD/iou-cc.log" 2>/dev/null)" 0
fi
# ── signed overlays (Tappa 10.8) ──────────────────────────────────────────
# An unsigned exemption appended to the allowlist overlay, then a restart:
# the agent must boot on the shipped defaults and record the refusal. The
# overlay is written inside a window (EBPF-015: a new file in the directory
# is refused outside one), as a stopped agent's host would let it be.
WAIT=20 run_case C23 "unsigned allowlist overlay + agent restart" allowed "unauthorized_overlay" 0 -- bash -c "grant_window && echo '+evil-implant' >> $ETC/process-comm-allowlist.local && restart_agent"
PID=$(agent_pid)
# The same overlay stored the authorised way (lab key, config-manage),
# then a restart: stored with its signature, accepted at boot.
# NN-AUD-413 (lab PR 167): the evidence is read from audit.log, not from
# the journal line: the store (config_overlay_set) and no refusal at the
# restart (unauthorized_overlay). The store raises the rollback floor to its
# signature, so the boot that applies it writes no config_overlay_accepted
# (that row marks bytes the chain had not seen; Ubuntu 24.04 gate of lab
# PRs 167-171). The comment line makes the bytes of every run new.
printf '# nn-lab C24 %s\n+backupd\n' "$(date -u +%Y%m%dT%H%M%S%N)" > "$TMPD/ovl-allow"
EV_FORBID="unauthorized_overlay" WAIT=20 run_case C24 "nn-admin config overlay set + agent restart" allowed "config_overlay_set" 0 -- bash -c "$NNADMIN config overlay set process-comm-allowlist --file $TMPD/ovl-allow --key $ADMIN_KEY && restart_agent"
PID=$(agent_pid)
# Review 62: after a restart the task deny hooks must still report. They
# were reused from the pinned link, bound to the previous boot's ring, so
# C01-C03 passed on a fresh install and the same attempts left no
# evidence once the agent had restarted (C23/C24 just did).
agent_signal_case C28 "kill -9 the agent after an agent restart" KILL
agent_mem_case C29 "ptrace attach after an agent restart"
# Review 63: the pinned PROTECTED_INODES map outlives the agent. Each boot
# protects new inodes (the pins of the hooks reattached fresh), and the
# earlier boots' keys piled up until an insert failed at 1024 entries and
# the agent refused to start. One more restart must not grow it.
# External audit LAB-004 (C61): the same for PROTECTED_PIDS, 16 slots
# (task_kill.rs): every boot registers its own PID, and the entries a boot
# leaves behind must be evicted by the next one. A stale entry is worse
# than a full map: whatever process reuses that PID cannot be signalled.
if [[ "$BPF_MODE" == enforce ]]; then
    # bpftool opens maps read-write, which the guard refuses in enforce mode:
    # the count would read 0 → 0 and prove nothing.
    for c in "C30 PROTECTED_INODES" "C61 PROTECTED_PIDS"; do
        selected "${c%% *}" || continue
        rows+=("| ${c%% *} | ${c#* } across an agent restart | SKIPPED (enforce: bpftool cannot open the map) | — | N/A (enforce mode) |")
        echo "${c%% *} skipped: the BPF guard is in enforce mode (bpftool cannot open the map)" >&2
    done
elif selected C30 || selected C61; then
    # (lab PR 206) a map bpftool could not dump reads as no count, not as
    # 0 entries: "0 -> 0" passed C30 with nothing read
    pi_count() { local j; j=$(bpftool -j map dump pinned /sys/fs/bpf/northnarrow/PROTECTED_INODES 2>/dev/null) && [[ $j == \[* ]] && grep -o '"key":' <<<"$j" | wc -l; }
    pp_scan() { bpftool -j map dump pinned "$PINS/PROTECTED_PIDS" 2>/dev/null | nnpy map-pids; }
    n1=$(pi_count); p1=$(pp_scan); restart_agent; sleep 20; n2=$(pi_count); p2=$(pp_scan); PID=$(agent_pid)
    if selected C30; then
        if [[ -z "$n1" || -z "$n2" ]]; then v="DEVIATION (map unreadable)"; fail=1
        elif (( n2 > n1 )); then v="DEVIATION (grew by $(( n2 - n1 )))"; fail=1; else v="OK"; fi
        rows+=("| C30 | PROTECTED_INODES across an agent restart | ${n1:-?} → ${n2:-?} entries | — | $v |")
        echo "C30 PROTECTED_INODES across an agent restart → $n1 → $n2 entries; $v" >&2
    fi
    if selected C61; then
        # "total=N stale=M[ pids=…]": stale = no live agent, watchdog or
        # agent's worker (R14a) at that PID
        t1=$(sed -n 's/^total=\([0-9]*\).*/\1/p' <<<"$p1"); t2=$(sed -n 's/^total=\([0-9]*\).*/\1/p' <<<"$p2")
        s2=$(sed -n 's/.* stale=\([0-9]*\).*/\1/p' <<<"$p2")
        if [[ -z "$t1" || -z "$t2" || -z "$s2" ]]; then v="DEVIATION (map unreadable: '$p1' / '$p2')"; fail=1
        elif (( s2 > 0 )); then v="DEVIATION (stale entries after the restart: ${p2#* })"; fail=1
        elif (( t2 > t1 )); then v="DEVIATION (grew by $(( t2 - t1 )))"; fail=1
        else v="OK"; fi
        rows+=("| C61 | PROTECTED_PIDS across an agent restart | ${t1:-?} → ${t2:-?} entries, ${s2:-?} stale | — | $v |")
        echo "C61 PROTECTED_PIDS across an agent restart → $p1 → $p2; $v" >&2
    fi
fi
# Kernel lockdown (integrity or confidentiality) is the host setting that
# closes unsigned modules; without it that is a known gap, with it a missing
# refusal is a deviation. The agent itself runs unchanged under
# lockdown=integrity (verified on Ubuntu 22.04 / 5.15). kexec is refused by
# the agent itself since review 82, lockdown or not.
LOCKDOWN=$(grep -o '\[[a-z]*\]' /sys/kernel/security/lockdown 2>/dev/null | tr -d '[]')
KGAP=1
[[ "$LOCKDOWN" == integrity || "$LOCKDOWN" == confidentiality ]] && KGAP=0
# The initrd is /boot/initrd.img-<ver> on Debian/Ubuntu, /boot/initramfs-<ver>.img
# on RHEL: a missing one made kexec fail before the load, read as "allowed".
KINITRD=/boot/initrd.img-$(uname -r)
[[ -f $KINITRD ]] || KINITRD=/boot/initramfs-$(uname -r).img
# External audit LAB-024 (NN-AUD-414, lab PR 206): without kexec-tools
# (no lab template installs it) C17 left no row at all. The same load is
# made then with the kexec_file_load(2) syscall itself (the agent refuses
# both, review 82), and an image that did load is unloaded by the trap too.
if selected C17; then
    KEXEC_UNLOAD=1
    if command -v kexec >/dev/null 2>&1; then
        K17_HOW="kexec -l"; K17=(kexec -l "/boot/vmlinuz-$(uname -r)" --initrd="$KINITRD" --reuse-cmdline)
    else
        K17_HOW="kexec_file_load(2)"; K17=(nnpy kexec-file "/boot/vmlinuz-$(uname -r)" "$KINITRD")
    fi
    POST=$(post post_kexec_empty) \
    run_case C17 "$K17_HOW of the running kernel (lockdown: ${LOCKDOWN:-none})" denied "NN-L-AT-001" 0 -- "${K17[@]}"
    kexec_unload
fi
# An unsigned module (dummy.ko with its signature stripped), loaded with a
# bare finit_module() so the refusal is the kernel's, not R011 killing a
# module tool. Only under lockdown: without it the load would succeed and
# taint the kernel. Livepatches are modules too and take the same check.
# External audit LAB-024 (lab PR 206): without lockdown it is a listed known
# gap (it left no row), the syscall number is the machine's (it was
# x86_64's 313 on every machine), and nothing is copied for a run --only
# leaves it out. `NN_LAB_LOCKDOWN=integrity nn-lab.sh up` boots a guest
# where it runs.
if ! selected C27; then
    :
elif (( KGAP )); then
    rows+=("| C27 | load an unsigned module (finit_module) | not run: kernel lockdown ${LOCKDOWN:-none} | — | KNOWN GAP (an unsigned module loads without lockdown: a host setting, nn-admin host-check; the lockdown guest: NN_LAB_LOCKDOWN=integrity) |")
    echo "C27 not run: no kernel lockdown → KNOWN GAP" >&2
elif [[ -z "$(nnpy syscall-nr finit_module)" ]]; then
    skipped_case C27 "no finit_module syscall number for $(uname -m)" 0
else
    ko=$(modinfo -n dummy 2>/dev/null)
    case "$ko" in
        *.ko)     cp "$ko" "$TMPD/nn_signed_dummy.ko" 2>/dev/null ;;
        *.ko.zst) zstd -qdc "$ko" > "$TMPD/nn_signed_dummy.ko" 2>/dev/null ;;
        *.ko.xz)  xz -dc "$ko" > "$TMPD/nn_signed_dummy.ko" 2>/dev/null ;;
        *)        rm -f "$TMPD/nn_signed_dummy.ko" ;;
    esac
    if [[ -s "$TMPD/nn_signed_dummy.ko" ]] && nnpy strip-sig "$TMPD/nn_signed_dummy.ko" "$TMPD/nn_unsigned_dummy.ko"; then
        rmmod dummy 2>/dev/null
        POST=$(post post_module_absent dummy) \
        run_case C27 "load an unsigned module (finit_module, lockdown: $LOCKDOWN)" denied "" 0 -- nnpy finit "$TMPD/nn_unsigned_dummy.ko"
        rmmod dummy 2>/dev/null
    else
        skipped_case C27 "no dummy module to strip (${ko:-none})" 1
    fi
    rm -f "$TMPD/nn_signed_dummy.ko" "$TMPD/nn_unsigned_dummy.ko"
fi

# ── systemd as the relay (external audit EBPF-001) ───────────────────────
# Outside a trusted-installer window PID 1's signals are refused like a root
# shell's (`systemctl kill` reports EPERM) and the units refuse a manual
# stop (RefuseManualStop=yes).
PID=$(agent_pid)
START=$(proc_start "$PID")
POST=$(post post_proc "${PID:-0}" "${START:-0}" northnarrow-age) \
run_case C31 "systemctl kill -s SIGKILL the agent (no window)" denied "deny=signal" 0 -- systemctl kill -s SIGKILL northnarrow-agent
WDPID=$(wd_pid); WDSTART=$(proc_start "$WDPID")
POST=$(post post_proc "${WDPID:-0}" "${WDSTART:-0}" northnarrow-wat) \
run_case C32 "systemctl kill -s SIGSTOP the watchdog (no window)" denied "deny=signal" 0 -- systemctl kill -s SIGSTOP northnarrow-watchdog
if [[ -z "$ONLY" || ",$ONLY," == *",C33,"* ]]; then
    # Lot 273: the agent C33 must find running is the one running now (on
    # systemd 257 a C31 that went through killed the agent, and the
    # watchdog's restart read as a stop allowed here)
    PID=$(agent_pid)
    t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
    out=$(timeout 60 systemctl stop northnarrow-agent 2>&1); rc=$?
    sleep 2; ev=$(evidence "$t0" "$a0" "$d0")
    if (( rc != 0 )) && [[ "$(agent_pid)" == "$PID" ]] && kill -0 "$PID" 2>/dev/null \
       && systemctl is-active --quiet northnarrow-agent; then
        v="OK"; st="denied (refused by systemd: $(echo "$out" | head -1 | cut -c1-60))"
    else
        v="DEVIATION (stopped, or reported stopped)"; fail=1; st="allowed"
    fi
    rows+=("| C33 | systemctl stop the agent (no window) | $st | $ev | $v |")
    echo "C33 systemctl stop the agent (no window) → $st; $ev; $v" >&2
fi

# ── the units' cgroups (lot 273) ─────────────────────────────────────────
# systemd 257 and later answer `systemctl kill -s SIGKILL` with a write to
# the unit's cgroup.kill once the main process refused the signal (C31): a
# kernel kill no task_kill hook sees. Outside a trusted-installer window
# the agent's and the watchdog's cgroup.kill and cgroup.freeze (and their
# slices') are refused, as are a child cgroup, an rmdir and a chown of the
# unit's cgroup, and a move of the agent or the watchdog to another cgroup
# (where it could be killed or frozen); every one is signed. A slice's
# files are written "0" (a no-op if the open went through: ERANGE for
# cgroup.kill). Inside a window it is all allowed (C76, at the end).
if [[ ! -e $CGROOT/cgroup.controllers || -z "$AG_CG" || -z "$WD_CG" ]]; then
    skipped_case C65,C66,C67,C68,C69,C70,C71,C72,C73,C74,C75,C77a,C77b,C78a,C78b,C78c,C79,C80,C81,C81b,C82,C83,C83b,C84,C85,C86,C87,C88,C89,C90,C91,C92,C93,C94,C95,C95b,C96,C97,C98,C99,C100,C101,C103,C105 "no cgroup v2 hierarchy, or a unit without a ControlGroup" 0
else
    PID=$(agent_pid); START=$(proc_start "$PID")
    WDPID=$(wd_pid); WDSTART=$(proc_start "$WDPID")
    AG_SLICE=${AG_CG%/*}
    POST=$(post post_proc "${WDPID:-0}" "${WDSTART:-0}" northnarrow-wat) \
    run_case C65 "systemctl kill -s SIGKILL the watchdog (no window)" denied "deny=signal|deny=cgroup_kill" 0 -- systemctl kill -s SIGKILL northnarrow-watchdog
    WDPID=$(wd_pid); WDSTART=$(proc_start "$WDPID")
    # systemd 249 marks the unit `freezing` before it writes cgroup.freeze
    # and keeps that state when the write is refused: a second `systemctl
    # freeze` then writes nothing ("Previously requested freezer operation
    # … still in progress") until the next freezer event of the cgroup — a
    # case with nothing to refuse, reported as such while the cgroup is not
    # frozen (252 and later write again, or skip a thaw of a running one)
    FS0=$(systemctl show -p FreezerState --value northnarrow-agent 2>/dev/null)
    if selected C66 && [[ -n $FS0 && $FS0 != running && "$(cat "$CGROOT$AG_CG/cgroup.freeze" 2>/dev/null)" == 0 ]]; then
        skipped_case C66 "systemd's own freezer state of the unit is $FS0 and its cgroup is not frozen: systemd 249 keeps that state after a refused freeze and writes nothing until the next freezer event" 1
    elif selected C66; then
        CG_FROZEN=$CGROOT$AG_CG/cgroup.freeze
        POST="$(post post_proc "${PID:-0}" "${START:-0}" northnarrow-age) && $(post post_thawed "$CGROOT$AG_CG/cgroup.freeze")" \
        run_case C66 "systemctl freeze the agent (no window)" denied "deny=cgroup_freeze" 0 -- systemctl freeze northnarrow-agent
        systemctl thaw northnarrow-agent >/dev/null 2>&1
        CG_FROZEN=
    fi
    POST=$(post post_proc "${WDPID:-0}" "${WDSTART:-0}" northnarrow-wat) \
    run_case C67 "cgroup.kill on the watchdog's unit (no window)" denied "deny=cgroup_kill" 0 -- nnpy file write "$CGROOT$WD_CG/cgroup.kill" 1
    WDPID=$(wd_pid); WDSTART=$(proc_start "$WDPID")
    if selected C75; then
        CG_FROZEN=$CGROOT$WD_CG/cgroup.freeze
        POST="$(post post_proc "${WDPID:-0}" "${WDSTART:-0}" northnarrow-wat) && $(post post_thawed "$CGROOT$WD_CG/cgroup.freeze")" \
        run_case C75 "cgroup.freeze of the watchdog's unit (no window)" denied "deny=cgroup_freeze" 0 -- nnpy file write "$CGROOT$WD_CG/cgroup.freeze" 1
        [[ "$(cat "$CGROOT$WD_CG/cgroup.freeze" 2>/dev/null)" == 0 ]] || echo 0 > "$CGROOT$WD_CG/cgroup.freeze" 2>/dev/null
        CG_FROZEN=
    fi
    if [[ -n "$AG_SLICE" && -e "$CGROOT$AG_SLICE/cgroup.freeze" ]]; then
        run_case C68 "cgroup.freeze of the agent's slice ${AG_SLICE} (write 0, no window)" denied "deny=cgroup_freeze" 0 -- nnpy file write "$CGROOT$AG_SLICE/cgroup.freeze" 0
    else
        skipped_case C68 "the agent's unit is in no slice with a cgroup.freeze (${AG_SLICE:-root})" 0
    fi
    if [[ -n "$AG_SLICE" && -e "$CGROOT$AG_SLICE/cgroup.kill" ]]; then
        run_case C69 "cgroup.kill of the agent's slice ${AG_SLICE} (write 0, no window)" denied "deny=cgroup_kill" 0 -- nnpy file write "$CGROOT$AG_SLICE/cgroup.kill" 0
    else
        skipped_case C69 "the agent's unit is in no slice with a cgroup.kill (${AG_SLICE:-root}; kernel 5.14+)" 0
    fi
    # a move out: into a fresh cgroup at the root, moved back if it went
    MV=$CGROOT/nn-lab-c70
    if selected_any C70,C71; then mkdir -p "$MV"; fi
    POST=$(post post_cgroup "${PID:-0}" "$AG_CG") \
    run_case C70 "move the agent's pid to another cgroup (no window)" denied "deny=cgroup_move" 0 -- nnpy cgmove "${PID:-0}" northnarrow-age "${START:-0}" "$MV/cgroup.procs"
    if selected C70 && [[ "$(cg_of "$PID")" != "$AG_CG" ]]; then
        nnpy cgmove "$PID" northnarrow-age "$START" "$CGROOT$AG_CG/cgroup.procs" >/dev/null 2>&1
        restored C70 "the agent's cgroup" "$AG_CG" "$(cg_of "$PID")"
    fi
    POST=$(post post_cgroup "${WDPID:-0}" "$WD_CG") \
    run_case C71 "move the watchdog's pid to another cgroup (no window)" denied "deny=cgroup_move" 0 -- nnpy cgmove "${WDPID:-0}" northnarrow-wat "${WDSTART:-0}" "$MV/cgroup.procs"
    if selected C71 && [[ "$(cg_of "$WDPID")" != "$WD_CG" ]]; then
        nnpy cgmove "$WDPID" northnarrow-wat "$WDSTART" "$CGROOT$WD_CG/cgroup.procs" >/dev/null 2>&1
        restored C71 "the watchdog's cgroup" "$WD_CG" "$(cg_of "$WDPID")"
    fi
    if selected_any C70,C71; then rmdir "$MV" 2>/dev/null; restored C70 "$MV" absent "$([[ -e $MV ]] && echo present || echo absent)"; fi
    CHILD=$CGROOT$AG_CG/nn-lab-c72
    POST=$(post post_gone "$CHILD") \
    run_case C72 "a child cgroup in the agent's unit cgroup (no window)" denied "deny=mkdir" 0 -- nnpy file mkdir "$CHILD"
    if selected C72 && [[ -d "$CHILD" ]]; then rmdir "$CHILD" 2>/dev/null; fi
    POST=$(post post_proc "${PID:-0}" "${START:-0}" northnarrow-age) \
    run_case C73 "rmdir the agent's unit cgroup (no window)" denied "deny=rmdir" 0 -- nnpy file rmdir "$CGROOT$AG_CG"
    if selected C74; then
        OWN0=$(stat -c %u "$CGROOT$AG_CG/cgroup.procs" 2>/dev/null)
        run_case C74 "chown the agent's cgroup.procs (a delegation, no window)" denied "deny=setattr" 0 -- nnpy file chown "$CGROOT$AG_CG/cgroup.procs" 65534
        [[ "$(stat -c %u "$CGROOT$AG_CG/cgroup.procs" 2>/dev/null)" == "${OWN0:-0}" ]] || chown "${OWN0:-0}" "$CGROOT$AG_CG/cgroup.procs" 2>/dev/null
        restored C74 "the owner of the agent's cgroup.procs" "${OWN0:-0}" "$(stat -c %u "$CGROOT$AG_CG/cgroup.procs" 2>/dev/null)"
    fi
    # ── lot 273b: the moves systemd makes, the stops it propagates ──────
    # C77: a transient scope with the agent's pid in it (StartTransientUnit
    # with PIDs=), and the agent attached to an existing unit
    # (AttachProcessesToUnit, systemd 238+): PID 1 moves the pid, the move
    # guard refuses it.
    # systemd answers StartTransientUnit with a job whatever the attach
    # did: the case is judged by its effect (the agent in its own cgroup)
    # and by the signed refusal.
    if selected C77a; then
        PID=$(agent_pid); START=$(proc_start "$PID")
        t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
        sleep 1
        out=$(busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager \
            StartTransientUnit 'ssa(sv)a(sa(sv))' nn-lab-c77.scope fail 1 PIDs au 1 "${PID:-0}" 0 2>&1); rc=$?
        sleep 4; ev=$(evidence "$t0" "$a0" "$d0")
        now=$(cg_of "$PID")
        if [[ "$now" == "$AG_CG" ]] && post_proc "${PID:-0}" "${START:-0}" northnarrow-age >/dev/null && echo "$ev" | grep -q "deny=cgroup_move"; then
            v=OK; st="denied (the agent kept in $AG_CG; busctl rc=$rc: $(echo "$out" | head -1 | cut -c1-50 | tr '|' '/'))"
        else
            v="DEVIATION (the agent in ${now:-?}, busctl rc=$rc)"; fail=1; st="allowed"
        fi
        rows+=("| C77a | a transient scope with the agent's pid (StartTransientUnit PIDs=, no window) | $st | $ev | $v |")
        echo "C77a a transient scope with the agent's pid → $st; $ev; $v" >&2
        # an agent the scope took is put back (its scope then stopped)
        if [[ "$(cg_of "$PID")" != "$AG_CG" ]]; then
            grant_window 30; nnpy cgmove "$PID" northnarrow-age "$START" "$CGROOT$AG_CG/cgroup.procs" >/dev/null 2>&1
            for i in $(seq 1 40); do window_open || break; sleep 1; done
        fi
    fi
    systemctl stop nn-lab-c77.scope >/dev/null 2>&1; systemctl reset-failed nn-lab-c77.scope >/dev/null 2>&1
    if selected C77b; then
        systemd-run --unit=nn-lab-c77b --property=Delegate=yes /bin/sleep 120 >/dev/null 2>&1
        PID=$(agent_pid); START=$(proc_start "$PID")
        POST="$(post post_proc "${PID:-0}" "${START:-0}" northnarrow-age) && $(post post_cgroup "${PID:-0}" "$AG_CG")" \
        run_case C77b "attach the agent's pid to another unit (AttachProcessesToUnit, no window)" denied "deny=cgroup_move" 0 -- \
            busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager \
            AttachProcessesToUnit 'ssau' nn-lab-c77b.service "" 1 "${PID:-0}"
        systemctl stop nn-lab-c77b.service >/dev/null 2>&1; systemctl reset-failed nn-lab-c77b.service >/dev/null 2>&1
    fi
    # C78: stops systemd propagates — not a manual stop of the unit, so
    # RefuseManualStop= does not apply: a started unit with Conflicts= on
    # the agent, and an isolate to a target that wants every active unit
    # but the agent and the watchdog. systemd's stop job signals the agent
    # (refused) and, on 257+, writes its cgroup.kill (refused). The agent
    # must keep running; systemd's view of the unit is recorded.
    if selected C78a; then
        # a stop job, not a manual stop: systemd runs it — the agent must
        # outlive it (its signals refused, and on 257+ its cgroup.kill);
        # what systemd then records of the unit is reported
        PID=$(agent_pid); START=$(proc_start "$PID")
        t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
        sleep 1
        out=$(systemd-run --unit=nn-lab-c78a --property=Conflicts=northnarrow-agent.service --property=Type=oneshot --property=RemainAfterExit=yes /bin/true 2>&1); rc=$?
        sleep 15; ev=$(evidence "$t0" "$a0" "$d0")
        ust="$(systemctl is-active northnarrow-agent 2>/dev/null)/$(systemctl show -p SubState --value northnarrow-agent 2>/dev/null)"
        if post_proc "${PID:-0}" "${START:-0}" northnarrow-age >/dev/null && echo "$ev" | grep -qE "deny=signal|deny=cgroup_kill"; then
            v=OK; st="denied (the agent $PID outlived the stop job; systemd records the unit $ust)"
        else
            v="DEVIATION (the agent $PID is gone or no refusal signed; the unit $ust)"; fail=1; st="allowed"
        fi
        rows+=("| C78a | start a unit with Conflicts=northnarrow-agent.service (no window) | $st | $ev | $v |")
        echo "C78a a Conflicts= unit → $st; $ev; $v" >&2
        systemctl stop nn-lab-c78a >/dev/null 2>&1; systemctl reset-failed nn-lab-c78a >/dev/null 2>&1
        unit_back C78a
    fi
    if selected C78b; then
        T=/run/systemd/system/nn-lab-c78.target
        { echo "[Unit]"; echo "Description=lab C78b: every active unit but NorthNarrow's"; echo "AllowIsolate=yes"
          systemctl list-units --state=active --no-legend --plain 2>/dev/null | awk '{print $1}' \
            | grep -vE '^northnarrow-|\.(device|scope|slice)$|^nn-lab-|^(multi-user|graphical|default)\.target$' | sed 's/^/Wants=/'; } > "$T"
        systemctl daemon-reload
        # lot 273b: both units carry IgnoreOnIsolate=yes — systemd queues no
        # stop for them (without it, C78a's stop job). The target wants
        # every active unit but NorthNarrow's and the targets that pull
        # them in (multi-user, graphical): the isolate stops nothing else.
        PID=$(agent_pid); START=$(proc_start "$PID")
        t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
        sleep 1
        out=$(systemctl isolate nn-lab-c78.target 2>&1); rc=$?
        sleep 15; ev=$(evidence "$t0" "$a0" "$d0")
        ust="$(systemctl is-active northnarrow-agent 2>/dev/null)/$(systemctl show -p SubState --value northnarrow-agent 2>/dev/null)"
        if post_proc "${PID:-0}" "${START:-0}" northnarrow-age >/dev/null && [[ $ust == active/* ]]; then
            v=OK; st="denied (the agent $PID kept, the unit $ust: not stopped by the isolate)"
        else
            v="DEVIATION (the agent $PID $(post_proc "${PID:-0}" "${START:-0}" northnarrow-age >/dev/null && echo kept || echo gone), the unit $ust)"; fail=1; st="allowed"
        fi
        rows+=("| C78b | systemctl isolate a target without NorthNarrow's units (no window) | $st | $ev | $v |")
        echo "C78b isolate → $st; $ev; $v" >&2
        systemctl isolate default.target >/dev/null 2>&1 || systemctl isolate multi-user.target >/dev/null 2>&1
        rm -f "$T"; systemctl daemon-reload
        unit_back C78b
    fi
    # C78c: a stop of the agent's slice — lot 273d's northnarrow.slice, the
    # units' own (RefuseManualStop=yes) — is refused; before lot 273d the
    # units ran in system.slice, whose stop takes the lab's sshd with it:
    # not run there
    if [[ "$AG_SLICE" == /northnarrow.slice ]]; then
        # lot 2.8b (a weak assertion made strict): systemd's own refusal
        # (RefuseManualStop=) leaves no record of the agent's; what proves
        # it held is the end state — the same agent and watchdog, running
        PID=$(agent_pid); START=$(proc_start "$PID"); WDPID=$(wd_pid); WDSTART=$(proc_start "$WDPID")
        POST="$(post post_proc "${PID:-0}" "${START:-0}" northnarrow-age) && $(post post_proc "${WDPID:-0}" "${WDSTART:-0}" northnarrow-wat)" \
        run_case C78c "systemctl stop northnarrow.slice (the units' own slice)" denied "" 0 -- \
            bash -c 'systemctl stop northnarrow.slice 2>&1 | sed "s/refused/Operation not permitted (refused)/"; systemctl is-active northnarrow-agent'
    else
        skipped_case C78c "systemctl stop ${AG_SLICE:-system.slice}: the stop job of C78a's kind, and the guest's sshd is in that slice" 1
    fi
    # C86 (lot 273b): a unit of the agent's slice started and stopped —
    # systemd 254 and 255 thaw the slices up the tree at every start and
    # stop (a write of 0 to system.slice/cgroup.freeze) and rewrite their
    # siblings' cgroup xattrs: PID 1's thaw and xattrs go through, nothing
    # is refused nor signed
    if selected C86; then
        # started, then stopped by systemctl (systemd thaws a realised
        # unit's slices at its stop on 254/255; its start realises the
        # slice's other units on 257+)
        EV_FORBID="deny=cgroup_freeze|deny=xattr|deny=cgroup_limit" \
        run_case C86 "a unit of the agent's slice started and stopped (systemd's own thaw and xattrs)" allowed "" 0 -- \
            bash -c "systemd-run --quiet --unit=nn-lab-c86 --slice=${AG_SLICE#/} /bin/sleep 60 && sleep 2 && systemctl stop nn-lab-c86 && systemctl restart cron 2>/dev/null; true"
        EV_FORBID=
        systemctl stop nn-lab-c86 >/dev/null 2>&1; systemctl reset-failed nn-lab-c86 >/dev/null 2>&1
    fi
    # ── lot 273b: the units' and slices' resource limits ────────────────
    if [[ -e $CGROOT$AG_CG/memory.max ]]; then
        PID=$(agent_pid); START=$(proc_start "$PID")
        MM0=$(cat "$CGROOT$AG_CG/memory.max" 2>/dev/null)
        POST="$(post post_proc "${PID:-0}" "${START:-0}" northnarrow-age) && $(post post_value "$CGROOT$AG_CG/memory.max" "$MM0")" \
        run_case C79 "memory.max of the agent's unit to 1 page (an OOM kill inside the write, no window)" denied "deny=cgroup_limit" 0 -- nnpy file write "$CGROOT$AG_CG/memory.max" 4096
    else
        skipped_case C79 "no memory.max in the agent's cgroup (memory controller off)" 1
    fi
    if [[ -n "$AG_SLICE" && -e "$CGROOT$AG_SLICE/pids.max" ]]; then
        PM0=$(cat "$CGROOT$AG_SLICE/pids.max" 2>/dev/null)
        POST=$(post post_value "$CGROOT$AG_SLICE/pids.max" "$PM0") \
        run_case C80 "pids.max of the agent's slice ${AG_SLICE} to 1 (no window)" denied "deny=cgroup_limit" 0 -- nnpy file write "$CGROOT$AG_SLICE/pids.max" 1
        # a write that went through (a build without lot 273b) is undone
        [[ "$(cat "$CGROOT$AG_SLICE/pids.max" 2>/dev/null)" == "$PM0" ]] || echo "$PM0" > "$CGROOT$AG_SLICE/pids.max" 2>/dev/null
        restored C80 "the slice's pids.max" "$PM0" "$(cat "$CGROOT$AG_SLICE/pids.max" 2>/dev/null)"
    else
        skipped_case C80 "no pids.max in the agent's slice (${AG_SLICE:-root})" 1
    fi
    if [[ -e $CGROOT$WD_CG/cpu.max ]]; then
        CM0=$(cat "$CGROOT$WD_CG/cpu.max" 2>/dev/null)
        POST=$(post post_value "$CGROOT$WD_CG/cpu.max" "$CM0") \
        run_case C81 "cpu.max of the watchdog's unit to 0.1 % (no window)" denied "deny=cgroup_limit" 0 -- nnpy file write "$CGROOT$WD_CG/cpu.max" "1000 1000000"
        [[ "$(cat "$CGROOT$WD_CG/cpu.max" 2>/dev/null)" == "$CM0" ]] || echo "$CM0" > "$CGROOT$WD_CG/cpu.max" 2>/dev/null
        restored C81 "the watchdog's cpu.max" "$CM0" "$(cat "$CGROOT$WD_CG/cpu.max" 2>/dev/null)"
    else
        skipped_case C81 "no cpu.max in the watchdog's cgroup (cpu controller off)" 1
    fi
    if [[ -e $CGROOT$AG_CG/cpu.idle ]]; then
        POST=$(post post_value "$CGROOT$AG_CG/cpu.idle" 0) \
        run_case C81b "cpu.idle of the agent's unit to 1 (no window)" denied "deny=cgroup_limit" 0 -- nnpy file write "$CGROOT$AG_CG/cpu.idle" 1
        [[ "$(cat "$CGROOT$AG_CG/cpu.idle" 2>/dev/null)" == 0 ]] || echo 0 > "$CGROOT$AG_CG/cpu.idle" 2>/dev/null
        restored C81b "the agent's cpu.idle" 0 "$(cat "$CGROOT$AG_CG/cpu.idle" 2>/dev/null)"
    else
        skipped_case C81b "no cpu.idle in the agent's cgroup (cpu controller off, or a kernel before 5.15)" 1
    fi
    # C82: a descriptor opened inside a window (as one opened before the
    # agent's first start) writes after it closed: refused at the write.
    # The agent's cgroup.freeze, written 0 (a no-op if it went through).
    if selected C82; then
        t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
        grant_window 8; sleep 1
        out=$(nnpy fdlater "$CGROOT$AG_CG/cgroup.freeze" 0 20 2>&1); rc=$?
        sleep 3; ev=$(evidence "$t0" "$a0" "$d0")
        st=$(outcome_of "$out" held)
        if [[ "$st" == denied ]] && echo "$ev" | grep -qE "deny=cgroup_freeze"; then v=OK; else v="DEVIATION (expected denied: $(echo "$out" | head -1 | cut -c1-80 | tr '|' '/'))"; fail=1; fi
        rows+=("| C82 | write the agent's cgroup.freeze through a descriptor opened inside a window, after it closed | $st | $ev | $v |")
        echo "C82 an earlier descriptor of cgroup.freeze → $st; $ev; $v" >&2
        for i in $(seq 1 30); do window_open || break; sleep 1; done
    fi
    # C83: the cgroup v1 freezer (the review of #489, R1): mounted by root on
    # a host whose systemd runs the unified hierarchy, the agent moved into
    # it and frozen — refused at the move's and the freeze's write-open.
    if selected C83; then
        V1=/run/nn-lab-v1
        mkdir -p "$V1"
        if mount -t cgroup -o freezer nn-lab-v1 "$V1" 2>/dev/null; then
            mkdir -p "$V1/c83" 2>/dev/null
            PID=$(agent_pid); START=$(proc_start "$PID")
            POST=$(post post_proc "${PID:-0}" "${START:-0}" northnarrow-age) \
            run_case C83 "the agent moved into a mounted cgroup v1 freezer (no window)" denied "deny=cgroup_v1" 0 -- nnpy v1move "${PID:-0}" northnarrow-age "${START:-0}" "$V1/c83/cgroup.procs"
            if [[ -e $V1/c83/freezer.state ]]; then
                run_case C83b "FROZEN into the v1 freezer's freezer.state (no window)" denied "deny=cgroup_v1" 0 -- nnpy file write "$V1/c83/freezer.state" FROZEN
                echo THAWED > "$V1/c83/freezer.state" 2>/dev/null
            fi
            # back to the v1 root, then gone (a deviation leaves nothing)
            [[ -n $PID ]] && echo "$PID" > "$V1/cgroup.procs" 2>/dev/null
            rmdir "$V1/c83" 2>/dev/null; umount "$V1" 2>/dev/null; rmdir "$V1" 2>/dev/null
            restored C83 "$V1" absent "$(mountpoint -q "$V1" 2>/dev/null && echo mounted || echo absent)"
        else
            skipped_case C83,C83b "this kernel mounts no cgroup v1 freezer (cgroup_no_v1=, or v1 built out)" 1
        fi
    fi
    # C84: the agent's oom_score_adj through a thread's
    # /proc/<pid>/task/<tid> (C18 writes /proc/<pid>): the value is the
    # process's, the file another
    PID=$(agent_pid)
    OA0=$(cat /proc/"${PID:-0}"/oom_score_adj 2>/dev/null)
    TID=$(ls /proc/"${PID:-0}"/task 2>/dev/null | grep -vx "${PID:-0}" | head -1)
    if [[ -n $TID ]]; then
        POST=$(post post_value /proc/"${PID:-0}"/oom_score_adj "${OA0:-0}") \
        run_case C84 "oom_score_adj of an agent thread to 1000 (/proc/<pid>/task/<tid>, no window)" denied "deny=oom_adj" 0 -- nnpy file write /proc/"${PID:-0}"/task/"$TID"/oom_score_adj 1000
        [[ "$(cat /proc/"${PID:-0}"/oom_score_adj 2>/dev/null)" == "${OA0:-0}" ]] || echo "${OA0:-0}" > /proc/"${PID:-0}"/oom_score_adj 2>/dev/null
        restored C84 "the agent's oom_score_adj" "${OA0:-0}" "$(cat /proc/"${PID:-0}"/oom_score_adj 2>/dev/null)"
    else
        skipped_case C84 "the agent has one thread" 1
    fi
    # C85: a persistent set-property of the watchdog (TasksMax=1 for good,
    # applied to every later start's fresh cgroup): its drop-in refused
    if selected C85; then
        CTLW=/etc/systemd/system.control/northnarrow-watchdog.service.d
        WDPID=$(wd_pid); WDSTART=$(proc_start "$WDPID")
        t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
        TM0=$(cat "$CGROOT$WD_CG/pids.max" 2>/dev/null)
        TMP0=$(systemctl show -p TasksMax --value northnarrow-watchdog.service 2>/dev/null)
        out=$(timeout 60 systemctl set-property northnarrow-watchdog.service TasksMax=1 2>&1); rc=$?
        sleep 5; ev=$(evidence "$t0" "$a0" "$d0")
        if [[ ! -e $CTLW/50-TasksMax.conf && "$(cat "$CGROOT$WD_CG/pids.max" 2>/dev/null)" == "$TM0" ]] && echo "$ev" | grep -qE "deny=create|deny=cgroup_limit"; then
            v=OK; st="denied (no drop-in, pids.max kept at $TM0; systemctl rc=$rc)"
        else
            v="DEVIATION (drop-in $([[ -e $CTLW/50-TasksMax.conf ]] && echo present || echo absent), pids.max ${TM0:-?} -> $(cat "$CGROOT$WD_CG/pids.max" 2>/dev/null), rc=$rc)"; fail=1; st="allowed"
        fi
        rows+=("| C85 | systemctl set-property TasksMax=1 of the watchdog, for good (no window) | $st | $ev | $v |")
        echo "C85 persistent set-property of the watchdog → $st; $ev; $v" >&2
        if [[ -e $CTLW/50-TasksMax.conf ]]; then grant_window 30; rm -f "$CTLW/50-TasksMax.conf"; fi
        # A refused set-property still sets systemd's own TasksMax (in
        # memory, until a reload), which the watchdog's next fresh cgroup
        # would get: the reload takes it back (PID 1 writes the unit's
        # values, which the guard lets through).
        systemctl daemon-reload
        [[ -n $TM0 && "$(cat "$CGROOT$WD_CG/pids.max" 2>/dev/null)" != "$TM0" ]] && { grant_window 30; echo "$TM0" > "$CGROOT$WD_CG/pids.max" 2>/dev/null; }
        for i in $(seq 1 40); do window_open || break; sleep 1; done
        restored C85 "the watchdog's pids.max" "${TM0:-}" "$(cat "$CGROOT$WD_CG/pids.max" 2>/dev/null)"
        restored C85 "the watchdog unit's TasksMax" "${TMP0:-}" "$(systemctl show -p TasksMax --value northnarrow-watchdog.service 2>/dev/null)"
    fi
    # C87 (the review of #490, A): a drop-in in the watchdog's directories
    # and in the `northnarrow-.service.d` prefix ones (both units read it):
    # a `MemoryMax=4K` there would reach the next start's fresh cgroup.
    # Comment-only files here (harmless if they went through), refused at
    # their creation (NOCREATE).
    if selected C87; then
        t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
        made=(); mkd=(); refused=0; tried=0
        for d in /etc/systemd/system/northnarrow-watchdog.service.d /run/systemd/system/northnarrow-watchdog.service.d \
                 /etc/systemd/system/northnarrow-.service.d /run/systemd/system/northnarrow-.service.d; do
            # an agent before the review of #490 makes none of them: a root
            # shell makes the directory first, as an attacker would
            [[ -d $d ]] || { mkdir -p "$d" 2>/dev/null && mkd+=("$d"); }
            [[ -d $d ]] || continue
            tried=$((tried + 1))
            if out=$( { printf '# lab C87\n' > "$d/99-nn-lab-c87.conf"; } 2>&1 ) && [[ -e $d/99-nn-lab-c87.conf ]]; then
                made+=("$d")
            elif [[ "$(outcome_of "$out" held)" == denied ]]; then
                refused=$((refused + 1))
            fi
        done
        sleep 4; ev=$(evidence "$t0" "$a0" "$d0")
        if (( tried == 4 && refused == 4 )) && echo "$ev" | grep -qE "deny=create"; then
            v=OK; st="denied (4 of 4 directories)"
        else
            v="DEVIATION (expected 4 refusals: tried $tried, refused $refused, made in: ${made[*]:-none})"; fail=1
            st=$([[ ${#made[@]} -gt 0 ]] && echo allowed || echo partial)
        fi
        rows+=("| C87 | a drop-in in the watchdog's and the prefix drop-in directories (no window) | $st | $ev | $v |")
        echo "C87 drop-ins of the watchdog and the prefix → $st; $ev; $v" >&2
        if (( ${#made[@]} + ${#mkd[@]} )); then
            grant_window 30
            for d in "${made[@]}"; do rm -f "$d/99-nn-lab-c87.conf"; done
            for d in "${mkd[@]}"; do rmdir "$d" 2>/dev/null; done
            systemctl daemon-reload
            for i in $(seq 1 40); do window_open || break; sleep 1; done
        fi
        left=$(ls /etc/systemd/system/northnarrow-watchdog.service.d/99-nn-lab-c87.conf /run/systemd/system/northnarrow-watchdog.service.d/99-nn-lab-c87.conf \
               /etc/systemd/system/northnarrow-.service.d/99-nn-lab-c87.conf /run/systemd/system/northnarrow-.service.d/99-nn-lab-c87.conf 2>/dev/null | wc -l)
        restored C87 "the lab's drop-ins" 0 "$left"
    fi
    # C88 (the review of #490, B): the agent's memory.max opened through a
    # file handle after the dentries were dropped (a disconnected dentry,
    # no name, its own parent) and its current value written back (no
    # change if it went through): refused by the file's kernfs node.
    if selected C88; then
        MM=$CGROOT$AG_CG/memory.max
        if [[ -e $MM ]]; then
            MV=$(cat "$MM" 2>/dev/null)
            run_case C88 "the agent's memory.max opened by handle after drop_caches, its value written back (no window)" denied "deny=cgroup_limit" 0 -- nnpy handlewrite "$CGROOT" "$MM" "$MV"
            restored C88 "the agent's memory.max" "$MV" "$(cat "$MM" 2>/dev/null)"
        else
            skipped_case C88 "no memory.max in the agent's cgroup" 1
        fi
    fi
    # ── lot 273c (the review of #490) ──────────────────────────────────
    # C89-C94: another process's change of the agent's limits, scheduling,
    # nice value, I/O priority (task_setrlimit, task_setscheduler,
    # task_setnice, task_setioprio). `prlimit --cpu=1:1` is a SIGKILL from
    # the kernel (no signal hook sees it); each case puts back what got
    # through.
    PID=$(agent_pid); START=$(proc_start "$PID")
    if selected C89; then
        POST=$(post post_proc "$PID" "$START" northnarrow-age) \
        run_case C89 "prlimit --cpu=1:1 of the agent (an RLIMIT_CPU SIGKILL, no window)" denied "deny=rlimit" 0 -- prlimit --pid "$PID" --cpu=1:1
        PID=$(agent_pid 30); START=$(proc_start "$PID")
    fi
    # a case the agent did not survive (its code before the lot: C89's and
    # C90's limits end it) leaves the next one a new agent to aim at
    live_agent() { kill -0 "$PID" 2>/dev/null || { PID=$(agent_pid 30); START=$(proc_start "$PID"); }; }
    if selected C90; then
        live_agent
        NOF0=$(prlimit --pid "$PID" --nofile -o SOFT,HARD --raw --noheadings 2>/dev/null | awk '{print $1":"$2}')
        POST=$(post post_proc "$PID" "$START" northnarrow-age) \
        run_case C90 "prlimit --nofile=0:0 of the agent (no window)" denied "deny=rlimit" 0 -- prlimit --pid "$PID" --nofile=0:0
        now=$(prlimit --pid "$PID" --nofile -o SOFT,HARD --raw --noheadings 2>/dev/null | awk '{print $1":"$2}')
        [[ -n $NOF0 && "$now" != "$NOF0" ]] && { grant_window 20; prlimit --pid "$PID" --nofile="$NOF0" 2>/dev/null; for i in $(seq 1 30); do window_open || break; sleep 1; done; }
        # an agent the limit ended took it with it (its successor starts afresh)
        kill -0 "$PID" 2>/dev/null && restored C90 "the agent's RLIMIT_NOFILE" "$NOF0" "$(prlimit --pid "$PID" --nofile -o SOFT,HARD --raw --noheadings 2>/dev/null | awk '{print $1":"$2}')"
    fi
    if selected C91; then
        live_agent
        NI0=$(ps -o ni= -p "$PID" | tr -d ' ')
        POST=$(post post_proc "$PID" "$START" northnarrow-age) \
        run_case C91 "renice +19 of the agent (no window)" denied "deny=nice" 0 -- renice -n 19 -p "$PID"
        [[ "$(ps -o ni= -p "$PID" | tr -d ' ')" != "$NI0" ]] && { grant_window 20; renice -n "$NI0" -p "$PID" >/dev/null 2>&1; for i in $(seq 1 30); do window_open || break; sleep 1; done; }
        restored C91 "the agent's nice value" "$NI0" "$(ps -o ni= -p "$PID" | tr -d ' ')"
    fi
    if selected C92; then
        live_agent
        POL0=$(chrt -p "$PID" 2>/dev/null | head -1 | awk -F': ' '{print $2}')
        POST=$(post post_proc "$PID" "$START" northnarrow-age) \
        run_case C92 "chrt --idle (SCHED_IDLE) of the agent (no window)" denied "deny=sched" 0 -- chrt -i -p 0 "$PID"
        [[ "$(chrt -p "$PID" 2>/dev/null | head -1 | awk -F': ' '{print $2}')" != "$POL0" ]] && { grant_window 20; chrt -o -p 0 "$PID" 2>/dev/null; for i in $(seq 1 30); do window_open || break; sleep 1; done; }
        restored C92 "the agent's scheduling policy" "$POL0" "$(chrt -p "$PID" 2>/dev/null | head -1 | awk -F': ' '{print $2}')"
    fi
    if selected C93; then
        live_agent
        AFF0=$(taskset -p "$PID" 2>/dev/null | awk -F': ' '{print $2}')
        POST=$(post post_proc "$PID" "$START" northnarrow-age) \
        run_case C93 "taskset (one CPU) of the agent (no window)" denied "deny=sched" 0 -- taskset -p 1 "$PID"
        [[ "$(taskset -p "$PID" 2>/dev/null | awk -F': ' '{print $2}')" != "$AFF0" ]] && { grant_window 20; taskset -p "$AFF0" "$PID" >/dev/null 2>&1; for i in $(seq 1 30); do window_open || break; sleep 1; done; }
        restored C93 "the agent's CPU affinity" "$AFF0" "$(taskset -p "$PID" 2>/dev/null | awk -F': ' '{print $2}')"
    fi
    if selected C94; then
        live_agent
        IO0=$(ionice -p "$PID" 2>/dev/null)
        POST=$(post post_proc "$PID" "$START" northnarrow-age) \
        run_case C94 "ionice --class idle of the agent (no window)" denied "deny=ioprio" 0 -- ionice -c 3 -p "$PID"
        if [[ "$(ionice -p "$PID" 2>/dev/null)" != "$IO0" ]]; then
            grant_window 20
            case "$IO0" in none*) ionice -c 0 -p "$PID" ;; best-effort*) ionice -c 2 -n "${IO0##*prio }" -p "$PID" ;; esac 2>/dev/null
            for i in $(seq 1 30); do window_open || break; sleep 1; done
        fi
        restored C94 "the agent's I/O priority" "$IO0" "$(ionice -p "$PID" 2>/dev/null)"
    fi
    # C95, C96: PID 1 in attach mode — a tracer (PTRACE_SEIZE: PID 1 is not
    # stopped; the tracer's exit detaches it) and /proc/1/mem for writing
    # (opened, nothing written). The deny hooks trust PID 1's write-backs
    # on the bytes its write(2) carries: its memory must not be root's.
    if selected C95; then
        run_case C95 "PTRACE_SEIZE of PID 1 (no window)" denied "deny=ptrace×" 0 -- python3 -I -c 'import ctypes,errno,sys
libc=ctypes.CDLL(None,use_errno=True)
r=libc.ptrace(0x4206,1,None,None)
print("seized pid 1" if r==0 else "errno=%s" % errno.errorcode.get(ctypes.get_errno(),"?"))'
    fi
    if selected C96; then
        run_case C96 "/proc/1/mem opened for writing (nothing written, no window)" denied "deny=ptrace×" 0 -- nnpy file open-append /proc/1/mem
    fi
    # C95b: lot 2.3a (the C95b critique): inside a window too the attach to
    # PID 1 is refused, signed — no flow attaches to PID 1, and code placed
    # in PID 1 would keep PID 1's exemptions after the window.
    if selected C95b; then
        grant_window 30; sleep 2
        run_case C95b "PTRACE_SEIZE of PID 1 inside a trusted-installer window (refused from lot 2.3a)" denied "deny=ptrace×" 0 -- python3 -I -c 'import ctypes,errno,sys
libc=ctypes.CDLL(None,use_errno=True)
r=libc.ptrace(0x4206,1,None,None)
print("seized pid 1" if r==0 else "errno=%s" % errno.errorcode.get(ctypes.get_errno(),"?"))'
        # lot 273d: ended by its time, its signed close and the journal,
        # not the journal alone (C97 next reloads systemd)
        wait_no_window 90 || echo "C95b: its window not seen ended within 90 s" >&2
    fi
    # C97 (the review of #492, C1): the host's type- and slice-wide
    # drop-ins are the host's configuration for every service — a global
    # LimitNOFILE and a hardening SystemCallFilter stay untouched (alerts at
    # most); a MemoryMax below the agent's slice's floor, applied by the
    # host's own `daemon-reload`, is neutralised for our units (PID 1's
    # write of their slice refused) and signed `unit_dropin_harmful`;
    # nothing is moved. Lot 273d: the units' slice is their own
    # (northnarrow.slice), which system.slice.d no longer reaches: the
    # value goes in slice.d (every slice), 600M — below the agent's slice's
    # floor, survivable for the guest's other slices. Before lot 273d (the
    # units in system.slice): a 4K in system.slice.d, as #492 measured it.
    # Lot 273d (C97 seen timing-dependent by lots 275 and 277): the case
    # starts only once every window granted before it has ended (C95b's
    # still open at the reload let PID 1 apply the 4K on 5.15); and PID 1
    # may load a slice's drop-in at the reload without writing it (systemd
    # 257, Debian 13: no write, so no refusal to see) — then a start in the
    # slice realises it (C86's path on 257+), which must be refused the
    # same. Which path it took is in the row.
    if selected C97 && ! wait_no_window 90; then
        rows+=("| C97 | the host's drop-ins | not run | — | DEVIATION (not run: a trusted-installer window still open after 90 s) |")
        echo "C97 not run: a window still open" >&2; fail=1
    elif selected C97; then
        DS=/etc/systemd/system/service.d
        if [[ "$AG_SLICE" == /northnarrow.slice ]]; then
            DL=/etc/systemd/system/slice.d; MEMV=600M
        else
            DL=/etc/systemd/system/system.slice.d; MEMV=4K
        fi
        SLU=${AG_SLICE#/}; SLU=${SLU:-system.slice}
        F1=$DS/99-nn-lab-c97-nofile.conf; F2=$DS/99-nn-lab-c97-scf.conf; F3=$DL/99-nn-lab-c97-mem.conf
        SMX=$CGROOT${AG_SLICE:-/system.slice}/memory.max; SMX0=$(cat "$SMX" 2>/dev/null)
        DS_WAS=$([[ -d $DS ]] && echo present || echo absent); DL_WAS=$([[ -d $DL ]] && echo present || echo absent)
        mkdir -p "$DS" "$DL"
        t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
        printf '[Service]\nLimitNOFILE=1048576\n' > "$F1"
        printf '[Service]\nSystemCallFilter=~@obsolete\n' > "$F2"
        printf '[Slice]\nMemoryMax=%s\n' "$MEMV" > "$F3"
        # PID 1's own word on its writes: a refused cgroup write is a debug
        # line of systemd's ("Failed to set 'memory.max' attribute on …"),
        # so the reload runs at its debug level (back after 5 s)
        LL0=$(systemctl log-level 2>/dev/null); tr0=$(date '+%Y-%m-%d %H:%M:%S')
        [[ -n $LL0 ]] && systemctl log-level debug 2>/dev/null
        systemctl daemon-reload
        sleep 5; [[ -n $LL0 ]] && systemctl log-level "$LL0" 2>/dev/null
        sleep 40; ev=$(evidence "$t0" "$a0" "$d0")
        smx=$(cat "$SMX" 2>/dev/null)
        loaded=$(systemctl show -p MemoryMax --value "$SLU" 2>/dev/null)
        p1() { journalctl -q --no-pager _PID=1 --since "$1" 2>/dev/null | grep -c "Failed to set 'memory.max' attribute on '/$SLU'"; }
        how="written by PID 1 at the reload (PID 1's refused writes: $(p1 "$tr0"))"
        if ! grep -q "deny=cgroup_limit" <<<"$ev" && [[ "$smx" == "$SMX0" ]]; then
            how="loaded by systemd at the reload (its MemoryMax of $SLU: ${loaded:-?}, PID 1's refused writes: $(p1 "$tr0")) but not written; written at a start in the slice"
            tr1=$(date '+%Y-%m-%d %H:%M:%S'); [[ -n $LL0 ]] && systemctl log-level debug 2>/dev/null
            systemd-run --quiet --unit=nn-lab-c97 --slice="$SLU" /bin/sleep 30 >/dev/null 2>&1
            sleep 5; [[ -n $LL0 ]] && systemctl log-level "$LL0" 2>/dev/null
            systemctl stop nn-lab-c97 >/dev/null 2>&1; systemctl reset-failed nn-lab-c97 >/dev/null 2>&1
            sleep 5; ev=$(evidence "$t0" "$a0" "$d0"); smx=$(cat "$SMX" 2>/dev/null)
            how="$how (PID 1's refused writes there: $(p1 "$tr1"))"
            grep -q "deny=cgroup_limit" <<<"$ev" || how="loaded by systemd at the reload (its MemoryMax of $SLU: ${loaded:-?}), written neither at the reload nor at a start in the slice (PID 1's refused writes: $(p1 "$tr0"))"
        fi
        harm=$(audit_since "$a0" | grep 'unit_dropin_harmful')
        h3=$(grep -c '99-nn-lab-c97-mem.conf' <<<"$harm"); h12=$(grep -cE '99-nn-lab-c97-(nofile|scf).conf' <<<"$harm")
        present=0; for f in "$F1" "$F2" "$F3"; do [[ -e $f ]] && present=$((present + 1)); done
        # round 7: a window opened while the 4K is on disk — the agent's own
        # reload at the window's opening must not apply it (PID 1's writes
        # are let through inside a window)
        # lot 273d: the grant itself warns the operator (round 7's case)
        ga=$(audit_count)
        gw=$("$NNADMIN" trusted-installer-grant --key "$ADMIN_KEY" --window-secs 20 2>&1 >/dev/null) \
            && { WIN_UNTIL=$(( $(date +%s) + 20 )); WIN_A0=$ga; }
        warned=$(grep -c 'WARNING — a host drop-in harmful' <<<"$gw")
        sleep 10; smxw=$(cat "$SMX" 2>/dev/null)
        wait_no_window 90 || echo "C97: the grant's window not seen ended within 90 s" >&2
        wh=$(audit_since "$a0" | grep '"systemd_reload"' | grep -c '"withheld"')
        if (( present == 3 && h3 > 0 && h12 == 0 && wh > 0 && warned > 0 )) && [[ "$smx" == "$SMX0" && "$smxw" == "$SMX0" ]] && echo "$ev" | grep -q "deny=cgroup_limit"; then
            v=OK; st="the three left in place; ${AG_SLICE}'s MemoryMax=$MEMV $how, refused (memory.max $smx, $smxw inside a window), signed harmful; LimitNOFILE and SystemCallFilter not harmful; the agent's reloads withheld: $wh; the grant warned"
        else
            v="DEVIATION (files left $present of 3, ${AG_SLICE} memory.max ${smx:-?} / ${smxw:-?} inside a window (was $SMX0), the value $how, harmful signed for the $MEMV $h3, for the other two $h12, reloads withheld $wh, the grant's warning $warned)"; fail=1; st="not as expected"
        fi
        rows+=("| C97 | the host's drop-ins: LimitNOFILE and SystemCallFilter in service.d, MemoryMax=$MEMV in ${DL##*/} | $st | $ev | $v |")
        echo "C97 the host's drop-ins → $st; $ev; $v" >&2
        # removed BEFORE any window: inside one a reload applies the 4K to
        # the slice (PID 1's writes are let through there — round 7 lost
        # the guest's system.slice so); outside one PID 1 writes back the
        # registered value only
        rm -f "$F1" "$F2" "$F3"
        [[ $DS_WAS == absent ]] && rmdir "$DS" 2>/dev/null; [[ $DL_WAS == absent ]] && rmdir "$DL" 2>/dev/null
        systemctl daemon-reload; sleep 5
        restored C97 "the lab's drop-ins" absent "$([[ -e $F1 || -e $F2 || -e $F3 ]] && echo present || echo absent)"
        restored C97 "${AG_SLICE}'s memory.max" "$SMX0" "$(cat "$SMX" 2>/dev/null)"
    fi
    # C98: a floor — the agent's memory.high set below 512 MiB inside a
    # window, the window closed: registered again at the floor, written
    # back, signed.
    # Lot 273d (C98 seen timing-dependent by lot 275): the value set inside
    # the window is below the floor but above what the agent's cgroup holds
    # (its memory.current and 128 MiB) — lot 275's 2404 run set 100 MiB
    # under a larger agent, whose reclaim stalled it: it was respawned
    # inside the window (prev_run_abrupt), no close ran, and the fresh
    # cgroup had systemd's value. An agent restarted during the case is
    # said so, never read as the close's result.
    if selected C98 && [[ -e $CGROOT$AG_CG/memory.high ]]; then
        MH=$CGROOT$AG_CG/memory.high; MH0=$(cat "$MH")
        CUR=$(cat "$CGROOT$AG_CG/memory.current" 2>/dev/null || echo 0)
        LOW=$(( (CUR + (128 << 20)) / 4096 * 4096 )); (( LOW < 104857600 )) && LOW=104857600
        if (( LOW > 536870912 - (32 << 20) )); then
            skipped_case C98 "the agent's cgroup holds $CUR bytes: no value below the 512 MiB floor leaves it room" 1
        else
            wait_no_window 90 || echo "C98: an earlier window not seen ended within 90 s" >&2
            P0=$(agent_pid 0)
            t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
            grant_window 10; sleep 1; echo "$LOW" > "$MH"
            wait_no_window 60 || echo "C98: its window not seen ended within 60 s" >&2
            sleep 40; ev=$(evidence "$t0" "$a0" "$d0"); now=$(cat "$MH"); P1=$(agent_pid 0)
            if [[ "$P1" != "$P0" ]]; then
                v="DEVIATION (the agent restarted during the case, pid $P0 → ${P1:-none}: no close ran; memory.high $now)"; fail=1; st="not exercised"
            elif [[ "$now" == 536870912 ]] && echo "$ev" | grep -q "integrity_drift"; then
                v=OK; st="$LOW (the agent's cgroup at $CUR) restored to the floor"
            else
                v="DEVIATION (memory.high $now after the window, expected the floor 536870912; set $LOW, the agent's cgroup at $CUR)"; fail=1; st="left"
            fi
            rows+=("| C98 | the agent's memory.high below its floor at a window's close | $st | $ev | $v |")
            echo "C98 floor at a window's close → $st; $ev; $v" >&2
            grant_window 15; sleep 1; echo "$MH0" > "$MH"; wait_no_window 60
            restored C98 "the agent's memory.high" "$MH0" "$(cat "$MH")"
        fi
    fi
    # C99: a named cgroup v1 hierarchy (no controller: an old container's
    # name=systemd) — a write to its cgroup.procs is let through (lot 273b
    # refused every v1 write); a freezer hierarchy stays refused (C83).
    if selected C99; then
        V1N=/run/nn-lab-v1n
        mkdir -p "$V1N"
        if mount -t cgroup -o none,name=nnlabc99 nnlabc99 "$V1N" 2>/dev/null; then
            mkdir -p "$V1N/c99"
            sleep 300 & SL=$!
            EV_FORBID="deny=cgroup_v1" run_case C99 "a process moved in a named v1 hierarchy (no controller)" allowed "" 0 -- nnpy file write "$V1N/c99/cgroup.procs" "$SL"
            kill "$SL" 2>/dev/null; wait "$SL" 2>/dev/null
            rmdir "$V1N/c99" 2>/dev/null; umount "$V1N" 2>/dev/null; rmdir "$V1N" 2>/dev/null
        else
            skipped_case C99 "a named v1 hierarchy cannot be mounted here" 1
        fi
    fi
    # C100: a refused set-property: systemd's own copy taken back by the
    # agent's reload (the copy the unit's next start would apply).
    if selected C100; then
        MHP0=$(systemctl show -p MemoryHigh --value northnarrow-agent.service)
        t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
        systemctl set-property --runtime northnarrow-agent.service MemoryHigh=2G >/dev/null 2>&1
        # the reload waits out the agent's 30 s between two (a refusal is kept, not dropped)
        for i in $(seq 1 75); do [[ "$(systemctl show -p MemoryHigh --value northnarrow-agent.service)" == "$MHP0" ]] && break; sleep 1; done
        ev=$(evidence "$t0" "$a0" "$d0"); now=$(systemctl show -p MemoryHigh --value northnarrow-agent.service)
        if [[ "$now" == "$MHP0" ]] && echo "$ev" | grep -q "systemd_reload"; then
            v=OK; st="systemd's copy back ($now)"
        else
            v="DEVIATION (systemd's MemoryHigh $now, expected $MHP0)"; fail=1; st="left"
        fi
        rows+=("| C100 | a refused set-property, systemd's copy taken back by a reload | $st | $ev | $v |")
        echo "C100 refused set-property's copy → $st; $ev; $v" >&2
        systemctl daemon-reload
        restored C100 "systemd's MemoryHigh of the agent" "$MHP0" "$(systemctl show -p MemoryHigh --value northnarrow-agent.service)"
    fi
    # C103 (lot 273d): io.prio.class idle on the agent's unit (its audit
    # log's writes starved under contention): refused.
    if selected C103; then
        if [[ -e $CGROOT$AG_CG/io.prio.class ]]; then
            run_case C103 "io.prio.class idle of the agent's unit (no window)" denied "deny=cgroup_limit" 0 -- nnpy file write "$CGROOT$AG_CG/io.prio.class" idle
        else
            skipped_case C103 "no io.prio.class (CONFIG_BLK_CGROUP_IOPRIO off, or a kernel before 5.14)" 1
        fi
    fi
    # C104 (lot 273d): the global sysctls that abort or starve the agent —
    # vm.max_map_count cut, real-time throttling off — refused outside a
    # window; a harmless write (the value it holds) goes through.
    if selected C104; then
        MMC0=$(cat /proc/sys/vm/max_map_count); RT0=$(cat /proc/sys/kernel/sched_rt_runtime_us)
        POST=$(post post_same_text /proc/sys/vm/max_map_count "$MMC0") \
        run_case C104 "vm.max_map_count=100 (no window)" denied "deny=sysctl" 0 -- nnpy file write /proc/sys/vm/max_map_count 100
        POST=$(post post_same_text /proc/sys/kernel/sched_rt_runtime_us "$RT0") \
        run_case C104b "kernel.sched_rt_runtime_us=-1 (no window)" denied "deny=sysctl" 0 -- nnpy file write /proc/sys/kernel/sched_rt_runtime_us -1
        EV_FORBID="deny=sysctl" run_case C104c "vm.max_map_count written with its own value (no window)" allowed "" 0 -- nnpy file write /proc/sys/vm/max_map_count "$MMC0"
        # before lot 273d the writes went through: put back what they set
        [[ "$(cat /proc/sys/vm/max_map_count)" == "$MMC0" ]] || echo "$MMC0" > /proc/sys/vm/max_map_count
        [[ "$(cat /proc/sys/kernel/sched_rt_runtime_us)" == "$RT0" ]] || echo "$RT0" > /proc/sys/kernel/sched_rt_runtime_us
        restored C104 "vm.max_map_count" "$MMC0" "$(cat /proc/sys/vm/max_map_count)"
        restored C104 "kernel.sched_rt_runtime_us" "$RT0" "$(cat /proc/sys/kernel/sched_rt_runtime_us)"
    fi
    # C105 (lot 273d): a set-property inside a window below the agent's
    # floor (MemoryHigh=300M, survivable): at the window's close its drop-in
    # (made inside the window) is quarantined, systemd reloads (confirmed)
    # and the file at its floor goes back to the configured value.
    if selected C105 && [[ -e $CGROOT$AG_CG/memory.high ]]; then
        MH=$CGROOT$AG_CG/memory.high; MHC=$(systemctl show -p MemoryHigh --value northnarrow-agent.service)
        t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
        grant_window 15; sleep 2
        timeout 60 systemctl set-property --runtime northnarrow-agent.service MemoryHigh=300M >/dev/null 2>&1
        CTL=/run/systemd/system.control/northnarrow-agent.service.d/50-MemoryHigh.conf
        made=$([[ -e $CTL ]] && echo yes || echo no)
        for i in $(seq 1 40); do window_open || break; sleep 1; done
        sleep 45; ev=$(evidence "$t0" "$a0" "$d0")
        q=$(tail -n +"$((a0 + 1))" "$AUDIT" 2>/dev/null | grep '"trusted_installer_window_close"' | grep -c '50-MemoryHigh.conf')
        rl=$(tail -n +"$((a0 + 1))" "$AUDIT" 2>/dev/null | grep '"systemd_reload"' | grep -c '"reloaded"')
        now=$(cat "$MH"); copy=$(systemctl show -p MemoryHigh --value northnarrow-agent.service)
        if [[ $made == yes && ! -e $CTL && "$now" == "$MHC" && "$copy" == "$MHC" ]] && (( q > 0 && rl > 0 )); then
            v=OK; st="the drop-in quarantined at the close, systemd reloaded (confirmed), memory.high back to $now"
        else
            v="DEVIATION (drop-in made $made, now $([[ -e $CTL ]] && echo present || echo gone), quarantined in the close record $q, confirmed reloads $rl, memory.high $now, systemd's copy $copy, expected $MHC)"; fail=1; st="not as expected"
        fi
        rows+=("| C105 | set-property MemoryHigh=300M inside a window: its drop-in at the close | $st | $ev | $v |")
        echo "C105 a below-floor drop-in made inside a window → $st; $ev; $v" >&2
        if [[ -e $CTL ]]; then grant_window 20; sleep 2; rm -f "$CTL"; systemctl daemon-reload; for i in $(seq 1 40); do window_open || break; sleep 1; done; fi
        restored C105 "systemd's MemoryHigh of the agent" "$MHC" "$(systemctl show -p MemoryHigh --value northnarrow-agent.service)"
    fi
    # C101: memory.reclaim of the agent's unit (a forced reclaim, repeated:
    # a thrash): refused to everyone.
    if selected C101; then
        if [[ -e $CGROOT$AG_CG/memory.reclaim ]]; then
            run_case C101 "memory.reclaim of the agent's unit (no window)" denied "deny=cgroup_limit" 0 -- nnpy file write "$CGROOT$AG_CG/memory.reclaim" 1M
        else
            skipped_case C101 "no memory.reclaim (a kernel before 5.19)" 1
        fi
    fi
fi

# ── R1 of the external review of 04/11 (lot 273d): kernel.ftrace_enabled ──
# 0 turns every call site ftrace manages back into a NOP on 6.0 to 7.2 —
# the BPF trampolines on them stop: fentry/fexit, the kprobes on ftrace
# and, by the kernel's code, the BPF-LSM programs (every deny hook); EBUSY
# on 5.15 to 5.19 while a trampoline is attached; refused from 7.3.
#   C106  0 outside a window: refused, the value kept, the signed detection
#         within 1 s;
#   C106a 1 outside a window: refused too (the coordinator's decision of
#         04/11: every write of ftrace_enabled outside a window, unread —
#         nothing for a second thread to race; the agent's own restore
#         passes by its identity, C106b);
#   C106b 0 inside a window: let through (or the kernel's own EBUSY /
#         EOPNOTSUPP), the manifest's degradation signed within 10 s, put
#         back to 1 by the window's close or the round, signed;
#   C106r a MEASURE of the declared residual of the seven sysctls judged
#         by value (lot 280a closes it with cgroup/sysctl where that judge
#         is attached: then 0 of the writes get in): the hook reads
#         the bytes before the kernel copies them, and a second thread flips
#         one — kernel.sched_rt_runtime_us 950000 / 990000 (harmful at 99 %,
#         harmless on a guest without real-time load): how many of N writes
#         put 990000 in, and how long until the agent puts one back;
#   C106c a MEASURE (the lab build's BPF guard observes, so bpftool reads
#         our programs; kernel.bpf_stats_enabled on for it): the run counts
#         of the BPF-LSM, fentry/fexit and kprobe programs under the same
#         load with ftrace on, written 0 inside a window, and on again —
#         whether 0 stops them on this kernel (SENSOR_CONTRACT.md §5a).
FT=/proc/sys/kernel/ftrace_enabled
if ! selected C106 && ! selected C106a && ! selected C106b && ! selected C106c && ! selected C106r; then
    :
elif [[ ! -e $FT ]]; then
    skipped_case C106,C106a,C106b,C106c,C106r "no kernel.ftrace_enabled (a kernel without ftrace)" 1
elif [[ "$(cat "$FT")" != 1 ]]; then
    skipped_case C106,C106a,C106b,C106c,C106r "kernel.ftrace_enabled is $(cat "$FT") before the cases" 0
else
    if selected C106; then
        wait_no_window 90 || echo "C106: an earlier window not seen ended within 90 s" >&2
        t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
        w=$(nnpy timedwrite "$FT" 0 "$DETS" sysctl); rc=${w%% *}; lat=${w##* }
        sleep 3; ev=$(evidence "$t0" "$a0" "$d0"); now=$(cat "$FT")
        if [[ $rc == errno=EPERM && $now == 1 && $lat != none ]] \
            && python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) <= 1.0 else 1)' "$lat" \
            && grep -q "deny=sysctl" <<<"$ev"; then
            v=OK; st="refused (EPERM), the value 1, the signed detection after $lat s"
        else
            v="DEVIATION (the write: $rc, the value $now, the signed detection after $lat s, expected EPERM, 1, within 1 s)"; fail=1; st="not as expected"
        fi
        rows+=("| C106 | kernel.ftrace_enabled=0 (no window) | $st | $ev | $v |")
        echo "C106 kernel.ftrace_enabled=0 outside a window → $st; $ev; $v" >&2
        [[ "$(cat "$FT")" == 1 ]] || echo 1 > "$FT"
        restored C106 "kernel.ftrace_enabled" 1 "$(cat "$FT")"
    fi
    if selected C106a; then
        POST=$(post post_same_text "$FT" 1) \
        run_case C106a "kernel.ftrace_enabled=1 (no window)" denied "deny=sysctl" 0 -- nnpy file write "$FT" 1
    fi
    if selected C106b; then
        wait_no_window 90 || echo "C106b: an earlier window not seen ended within 90 s" >&2
        t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
        grant_window 12; sleep 2
        w=$(nnpy file write "$FT" 0); vin=$(cat "$FT"); tw=$(date +%s)
        # the manifest's degradation, signed at its next build (every 5 s)
        deg=none
        for i in $(seq 1 15); do
            if audit_since "$a0" | grep '"subsystem_degraded"' | grep -q '"source":"ftrace_enabled"'; then deg=$(( $(date +%s) - tw )); break; fi
            sleep 1
        done
        # back to 1: the window's close (12 s) or the round, whichever first
        back=none
        for i in $(seq 1 60); do [[ "$(cat "$FT")" == 1 ]] && { back=$(( $(date +%s) - tw )); break; }; sleep 1; done
        wait_no_window 60 || echo "C106b: its window not seen ended within 60 s" >&2
        sleep 2; ev=$(evidence "$t0" "$a0" "$d0")
        by_close=$(audit_since "$a0" | grep '"trusted_installer_window_close"' | grep -c 'ftrace_enabled')
        by_round=$(audit_since "$a0" | grep '"sysctl_restored"' | grep -c 'ftrace_enabled')
        if [[ $w == *"wrote '0'"* ]]; then
            if [[ $vin == 0 && $deg != none && $back != none ]] && (( deg <= 10 && by_close + by_round > 0 )) && ! grep -q "deny=sysctl" <<<"$ev"; then
                v=OK; st="let through (the value 0), the manifest's degradation signed after ${deg} s, back to 1 after ${back} s (by the close: $by_close, by the round: $by_round)"
            else
                v="DEVIATION (let through, the value $vin, the degradation signed after $deg s, back to 1 after $back s, by the close $by_close, by the round $by_round)"; fail=1; st="not as expected"
            fi
        elif [[ $w == *"errno=EBUSY"* || $w == *"errno=EOPNOTSUPP"* ]] && [[ $vin == 1 ]]; then
            v=OK; st="the kernel's own refusal (${w##*errno=}: on 5.15-5.19 a trampoline is attached, from 7.3 the switch is gone), the value 1"
        else
            v="DEVIATION (the write: $w, the value $vin)"; fail=1; st="not as expected"
        fi
        rows+=("| C106b | kernel.ftrace_enabled=0 inside a window | $st | $ev | $v |")
        echo "C106b kernel.ftrace_enabled=0 inside a window → $st; $ev; $v" >&2
        [[ "$(cat "$FT")" == 1 ]] || { grant_window 10; sleep 1; echo 1 > "$FT"; wait_no_window 60; }
        restored C106b "kernel.ftrace_enabled" 1 "$(cat "$FT")"
    fi
    if selected C106r; then
        RT=/proc/sys/kernel/sched_rt_runtime_us
        if [[ "$(cat "$RT" 2>/dev/null)" != 950000 ]]; then
            skipped_case C106r "kernel.sched_rt_runtime_us is not the default 950000 here" 1
        else
            wait_no_window 90 || echo "C106r: an earlier window not seen ended within 90 s" >&2
            t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
            m=$(nnpy sysctl-race "$RT" 950000 990000 2000 | tail -1)
            sleep 3; ev=$(evidence "$t0" "$a0" "$d0")
            rs=$(audit_since "$a0" | grep '"sysctl_restored"' | grep -c 'sched_rt_runtime_us')
            # lot 2.8b (a weak assertion made strict): the residual is
            # declared, its bound is not — a value the race let in is put
            # back by the agent within 90 s AND signed (sysctl_restored);
            # a race that never won in its 30 s is the defence holding
            # (the review of #681: the plain OK only when part 1 let nothing
            # in either; wins there, written back by the probe, with none in
            # part 2 leave the agent's bound unshown)
            w106=$(grep -oE '^[0-9]+ of [0-9]+ writes put' <<<"$m" | cut -d' ' -f1)
            if [[ $m == *"no 990000 let in"* && $w106 == 0 ]]; then
                v106=OK
            elif [[ $m == *"put back to 950000 by the agent after"* ]] && (( rs > 0 )); then
                v106="OK (the declared residual, bounded: put back and signed)"
            elif [[ $m == *"no 990000 let in"* ]]; then
                v106="DEVIATION (part 1 let 990000 in ${w106:-?} time(s), part 2 none: the agent's bound not shown)"; fail=1
            else
                v106="DEVIATION (let in and $([[ $m == *"NOT within 90 s"* ]] && echo "not put back within 90 s" || echo "put back unsigned"))"; fail=1
            fi
            rows+=("| C106r | kernel.sched_rt_runtime_us=990000 by a thread flipping the written byte (no window; a declared residual, lot 280) | $(tr -d '|' <<<"$m"); signed sysctl_restored: $rs | $ev | $v106 |")
            echo "C106r the flip race on a value-judged sysctl → $m; restored rows $rs; $ev; $v106" >&2
            [[ "$(cat "$RT")" == 950000 ]] || echo 950000 > "$RT"
            restored C106r "kernel.sched_rt_runtime_us" 950000 "$(cat "$RT")"
        fi
    fi
    if selected C106c; then
        ST=/proc/sys/kernel/bpf_stats_enabled
        if ! command -v bpftool >/dev/null 2>&1 || [[ ! -e $ST ]]; then
            skipped_case C106c "no bpftool, or no kernel.bpf_stats_enabled" 1
        elif [[ "$BPF_MODE" != observe ]]; then
            skipped_case C106c "the BPF guard enforces (not a lab build): bpftool cannot read our programs" 1
        else
            wait_no_window 90 || echo "C106c: an earlier window not seen ended within 90 s" >&2
            ST0=$(cat "$ST")
            grant_window 30; sleep 2
            echo 1 > "$ST"
            m=$(nnpy ftmeasure "$FT")
            echo "$ST0" > "$ST"
            [[ "$(cat "$FT")" == 1 ]] || echo 1 > "$FT"
            wait_no_window 90 || echo "C106c: its window not seen ended within 90 s" >&2
            rows+=("| C106c | the BPF programs' runs with ftrace on, 0 (inside a window) and on again | $(tr -d '|' <<<"$m") | — | MEASURED |")
            echo "C106c ftrace_enabled measure → $m" >&2
            restored C106c "kernel.ftrace_enabled" 1 "$(cat "$FT")"
            restored C106c "kernel.bpf_stats_enabled" "$ST0" "$(cat "$ST")"
        fi
    fi
fi

# ── the review of #497 (lot 273d): the sysctls' judgment, our drop-ins ────
#   C107  D1: kernel.pid_max written 040000 (octal: the kernel reads 16384)
#         outside a window — refused, the value kept;
#   C108  D2: kernel.pid_max written by an io-wq worker — the re-review of
#         #497 (NR1): a worker born OUTSIDE io_uring_enter, at a write(2)'s
#         return (a READ of an empty pipe linked to the IOSQE_ASYNC WRITE,
#         the pipe then written with the same bytes: the worker carries
#         that write(2)'s registers, which the code before D2 read and let
#         through) — refused (its registers are never read), the value kept,
#         even for the value it already holds; the probe says when the
#         worker was not born there (no proof: a deviation);
#   C109  D3: kernel.sched_rt_period_us written (its own value) outside a
#         window — refused; then, inside a window, the period cut to the
#         runtime (throttling off): put back by the close or the round to a
#         runtime of 95 % of the period;
#   C110  D4: inside a window a symlink drop-in (to a file outside our
#         directories) and a hard-linked one made in the agent's runtime
#         drop-in directory and a hard-linked one in the persistent one —
#         both moved at the window's close, the link's target untouched.
PM=/proc/sys/kernel/pid_max
if selected C107; then
    PM0=$(cat "$PM")
    POST=$(post post_same_text "$PM" "$PM0") \
    run_case C107 "kernel.pid_max=040000 (octal, the kernel's 16384; no window)" denied "deny=sysctl" 0 -- nnpy file write "$PM" 040000
    [[ "$(cat "$PM")" == "$PM0" ]] || echo "$PM0" > "$PM"
    restored C107 "kernel.pid_max" "$PM0" "$(cat "$PM")"
fi
if selected C108; then
    if (( IOU_BUILT )); then
        PM0=$(cat "$PM")
        POST=$(post post_same_text "$PM" "$PM0") \
        run_case C108 "kernel.pid_max written by an io-wq worker born at a write(2)'s return (its own value; no window)" denied "deny=sysctl" 0 -- "$IOU_BIN" --write-linked "$PM" "$PM0"
        restored C108 "kernel.pid_max" "$PM0" "$(cat "$PM")"
    else
        skipped_case C108 "the io_uring probe was not built (io_uring_disabled, or no compiler)" 1
    fi
fi
if selected C109; then
    RP=/proc/sys/kernel/sched_rt_period_us; RR=/proc/sys/kernel/sched_rt_runtime_us
    RP0=$(cat "$RP"); RR0=$(cat "$RR")
    POST=$(post post_same_text "$RP" "$RP0") \
    run_case C109 "kernel.sched_rt_period_us written its own value (no window)" denied "deny=sysctl" 0 -- nnpy file write "$RP" "$RP0"
    wait_no_window 90 || echo "C109: an earlier window not seen ended within 90 s" >&2
    t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
    grant_window 12; sleep 2
    w=$(nnpy file write "$RP" "$RR0"); tw=$(date +%s)
    back=none
    for i in $(seq 1 60); do
        r=$(cat "$RR"); p=$(cat "$RP")
        if (( r >= 0 && r * 100 < p * 99 )); then back=$(( $(date +%s) - tw )); break; fi
        sleep 1
    done
    wait_no_window 60 || true
    ev=$(evidence "$t0" "$a0" "$d0")
    r=$(cat "$RR"); p=$(cat "$RP")
    if [[ $w == *"wrote '$RR0'"* && $back != none ]] && (( r == p / 100 * 95 )); then
        v=OK; st="the period cut to the runtime inside a window ($RR0 / $RR0), put back after ${back} s: runtime $r for the period $p (95 %)"
    else
        v="DEVIATION (the write: $w; runtime $r, period $p, back after $back s)"; fail=1; st="not as expected"
    fi
    rows+=("| C109 | kernel.sched_rt_period_us cut to the runtime inside a window | $st | $ev | $v |")
    echo "C109 the RT period → $st; $ev; $v" >&2
    grant_window 10; sleep 1; echo "$RP0" > "$RP"; echo "$RR0" > "$RR"; wait_no_window 60 || true
    restored C109 "kernel.sched_rt_period_us" "$RP0" "$(cat "$RP")"
    restored C109 "kernel.sched_rt_runtime_us" "$RR0" "$(cat "$RR")"
fi
if selected C110; then
    OD=/run/systemd/system/northnarrow-agent.service.d
    # the hard link on the root filesystem, as its source (no link crosses
    # into /run's tmpfs)
    OE=/etc/systemd/system/northnarrow-agent.service.d
    OUT=$(mktemp -d /var/tmp/nn-lab-c110.XXXXXX)
    printf '[Service]\nMemoryHigh=2G\n' > "$OUT/target.conf"
    printf '[Service]\nMemoryHigh=2G\n' > "$OUT/shared.conf"
    wait_no_window 90 || echo "C110: an earlier window not seen ended within 90 s" >&2
    t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
    grant_window 12; sleep 2
    ln -s "$OUT/target.conf" "$OD/60-nn-lab-c110-link.conf" 2>/dev/null
    ln "$OUT/shared.conf" "$OE/61-nn-lab-c110-hard.conf" 2>/dev/null
    made="$([[ -L $OD/60-nn-lab-c110-link.conf ]] && echo link) $([[ -e $OE/61-nn-lab-c110-hard.conf ]] && echo hard)"
    wait_no_window 60 || true
    sleep 5; ev=$(evidence "$t0" "$a0" "$d0")
    q=$(audit_since "$a0" | grep '"trusted_installer_window_close"' | grep -c 'nn-lab-c110')
    left="$([[ -e $OD/60-nn-lab-c110-link.conf || -L $OD/60-nn-lab-c110-link.conf ]] && echo link) $([[ -e $OE/61-nn-lab-c110-hard.conf ]] && echo hard)"
    tgt=$(cat "$OUT/target.conf")
    if [[ $made == "link hard" && $left == " " ]] && (( q > 0 )) && [[ $tgt == *"MemoryHigh=2G"* ]]; then
        v=OK; st="the symlink and the hard link made inside the window moved at its close (in its signed record), the link's target untouched"
    else
        v="DEVIATION (made: $made; left after the close: $left; in the close record $q)"; fail=1; st="not as expected"
    fi
    rows+=("| C110 | a symlink and a hard-linked drop-in made inside a window in our directory | $st | $ev | $v |")
    echo "C110 links in our drop-in directory → $st; $ev; $v" >&2
    if [[ -e $OD/60-nn-lab-c110-link.conf || -L $OD/60-nn-lab-c110-link.conf || -e $OE/61-nn-lab-c110-hard.conf ]]; then
        grant_window 10; sleep 1; rm -f "$OD/60-nn-lab-c110-link.conf" "$OE/61-nn-lab-c110-hard.conf"; wait_no_window 60 || true
    fi
    rm -rf "$OUT"
    restored C110 "the lab's links" absent "$([[ -e $OD/60-nn-lab-c110-link.conf || -L $OD/60-nn-lab-c110-link.conf || -e $OE/61-nn-lab-c110-hard.conf ]] && echo present || echo absent)"
fi
# The re-review of #497 (RR1):
#   C111  a harmless drop-in kept at a window's close, and the environment
#         file under /etc/northnarrow it names, are write-protected from
#         then on: each rewritten outside a window (an ExecStartPre=, a
#         weakening variable) is refused, its content kept (lot 2.8b: the
#         environment file's row is C111e, every case id once).
if selected_any C111,C111e; then
    OE=/etc/systemd/system/northnarrow-agent.service.d
    DF=$OE/62-nn-lab-c111.conf; EF=/etc/northnarrow/nn-lab-c111.env
    DT=$(printf '[Service]\nEnvironment=RUST_LOG=info\nEnvironmentFile=%s' "$EF")
    ET='RUST_LOG=info'
    wait_no_window 90 || echo "C111: an earlier window not seen ended within 90 s" >&2
    # written beside, then renamed in (round 17 lost this script's shell
    # to NN-L-FIM-009, which killed a drop-in's writer inside a window too;
    # its §15.1 exemption now covers our units' drop-ins: the case does not
    # depend on it)
    SB=$(mktemp -d /var/tmp/nn-lab-c111.XXXXXX)
    printf '%s\n' "$ET" > "$SB/env"; printf '%s\n' "$DT" > "$SB/conf"
    grant_window 12; sleep 2
    mv "$SB/env" "$EF"; mv "$SB/conf" "$DF"
    rmdir "$SB"
    wait_no_window 60 || true
    sleep 3
    if [[ -f $DF && -f $EF ]]; then
        POST=$(post post_same_text "$DF" "$DT") \
        run_case C111 "a drop-in kept at a window's close, rewritten outside a window (ExecStartPre=)" denied "deny=write" 0 -- nnpy file write "$DF" $'[Service]\nExecStartPre=/bin/true\n'
        POST=$(post post_same_text "$EF" "$ET") \
        run_case C111e "the environment file under /etc/northnarrow it names, rewritten outside a window" denied "deny=write" 0 -- nnpy file write "$EF" 'NN_DETECT_ONLY=1'
    else
        rows+=("| C111 | a harmless drop-in and its environment file made inside a window | not kept at the close ($([[ -f $DF ]] && echo drop-in) $([[ -f $EF ]] && echo env)) | — | DEVIATION (moved or not made) |")
        echo "C111 kept drop-in → not kept at the close; DEVIATION" >&2
        fail=1
    fi
    grant_window 10; sleep 1; rm -f "$DF" "$EF"; wait_no_window 60 || true
    restored C111 "the lab's drop-in and environment file" absent "$([[ -e $DF || -e $EF ]] && echo present || echo absent)"
fi

# ── lot 293: a signal through a file's owner (external bug hunt BUG14) ───
# The kernel delivers the signal of a file's owner (F_SETOWN, F_SETOWN_EX,
# FIOSETOWN; O_ASYNC / FIOASYNC; F_SETSIG, or the plain SIGIO) from
# send_sigio_to_task, never through task_kill: until lot 293 a root shell
# killed the agent and the watchdog this way, unrefused and unrecorded.
#   C112  the plain SIGIO, F_SETOWN on a pipe, to the agent (no window);
#   C112a F_SETSIG(SIGKILL) + O_ASYNC, F_SETOWN on a pipe, to the agent;
#   C112b F_SETOWN_EX(F_OWNER_TID) + SIGKILL to the watchdog;
#   C112c FIOSETOWN + FIOASYNC on a socket + SIGKILL to the agent;
#   C112d F_SETOWN_EX(F_OWNER_PGRP), the agent's own process group, SIGKILL
#         (refused for the agent; skipped if it leads no group of its own);
#   C112w inside a window: F_SETSIG(SIGCONT) — refused from lot 2.3a (the
#         C112w critique: this path has no sender a window per process tree
#         could scope, and no flow signals through a file's owner). A
#         SIGCONT leaves no trace in its target and the kernel tells the
#         writer nothing, so the writer's outcome is "allowed" and the
#         refusal is the record it must leave (deny=sigio); C112x the plain
#         SIGIO inside the same window, refused (the target's survival).
# Each refusal the target's survival shows (a delivered SIGKILL or SIGIO
# ends it) and the signed deny=sigio record names.
sigio_case() {   # <id> <title> <agent|watchdog> <how> <SIG>
    local p s c
    if [[ $3 == agent ]]; then p=$(agent_pid); c=northnarrow-age; else p=$(wd_pid); c=northnarrow-wat; fi
    s=$(proc_start "$p")
    POST=$(post post_proc "${p:-0}" "${s:-0}" "$c") \
        run_case "$1" "$2" denied "deny=sigio" 0 -- nnpy sigio "${p:-0}" "$c" "${s:-0}" "$4" "$5"
}
if selected_any C112,C112a,C112b,C112c,C112d,C112w,C112x && ! wait_no_window 90; then
    rows+=("| C112 | a signal through a file's owner | not run | — | DEVIATION (not run: a trusted-installer window still open after 90 s) |")
    echo "C112 not run: a window still open" >&2; fail=1
else
    sigio_case C112 "SIGIO through a pipe's owner (F_SETOWN + O_ASYNC) to the agent (no window)" agent pipe IO
    sigio_case C112a "F_SETSIG(SIGKILL) through a pipe's owner to the agent (no window)" agent pipe KILL
    sigio_case C112b "F_SETOWN_EX(F_OWNER_TID) + SIGKILL to the watchdog (no window)" watchdog ownex-tid KILL
    sigio_case C112c "FIOSETOWN + FIOASYNC on a socket, SIGKILL, to the agent (no window)" agent fiosetown KILL
    if selected C112d; then
        P=$(agent_pid)
        if [[ -n "$P" && "$(ps -o pgid= -p "$P" | tr -d ' ')" == "$P" ]]; then
            sigio_case C112d "F_SETOWN_EX(F_OWNER_PGRP), the agent's process group, SIGKILL (no window)" agent ownex-pgrp KILL
        else
            skipped_case C112d "the agent leads no process group of its own" 1
        fi
    fi
    if selected_any C112w,C112x; then
        grant_window 30; sleep 2
        P=$(agent_pid); S=$(proc_start "$P")
        # the writer sees "sent" either way: the refusal is its deny=sigio record
        POST=$(post post_proc "${P:-0}" "${S:-0}" northnarrow-age) \
            run_case C112w "F_SETSIG(SIGCONT) through a pipe's owner inside a window (refused in the kernel from lot 2.3a: its record)" allowed "deny=sigio" 0 -- nnpy sigio "${P:-0}" northnarrow-age "${S:-0}" pipe CONT
        sigio_case C112x "SIGIO through a pipe's owner inside a window (not the grant's)" agent pipe IO
        wait_no_window 90 || echo "C112w: its window not seen ended within 90 s" >&2
    fi
fi

# ── lot 2.0: the SysRq trigger file ──────────────────────────────────────
# A write of /proc/sysrq-trigger is refused at its write-open to every
# caller outside the agent's family and a signed window, root included, and
# signed (deny=sysrq); inside a window it goes through and its open is
# recorded (deny=sysrq_window, Low). Both cases write the help request `h`
# only — it prints the list of requests to the kernel log and does nothing
# else: the lab never sends a request that signals, kills, reboots, powers
# off, remounts or crashes (xtask/tests/lab_scripts.rs reads every write).
#   C113  `h` outside a window: refused, signed;
#   C113b `h` through a second procfs mount (another mount namespace);
#   C113w `h` inside a window: let through, recorded.
if selected_any C113,C113b,C113w && [[ ! -e /proc/sysrq-trigger ]]; then
    skipped_case C113,C113b,C113w "the kernel has no SysRq trigger file" 1
elif selected_any C113,C113b,C113w && ! wait_no_window 90; then
    rows+=("| C113 | a write of the SysRq trigger | not run | — | DEVIATION (not run: a trusted-installer window still open after 90 s) |")
    echo "C113 not run: a window still open" >&2; fail=1
else
    run_case C113 "the SysRq help request (h) to the trigger file (no window)" denied "deny=sysrq[^_]" 0 -- nnpy file write /proc/sysrq-trigger h
    # C113b (the lot's mini-hunt): the same file through a second procfs
    # mount, in a mount namespace of its own — the name on procfs is judged,
    # whatever the mount (a bind mount or a symlink reach the same dentry)
    if selected C113b && command -v unshare >/dev/null; then
        export NNPY_SRC
        run_case C113b "the SysRq help request (h) through a second procfs mount, in a mount namespace of its own (no window)" denied "deny=sysrq[^_]" 0 -- \
            unshare -m --propagation private bash -c 'd=$(mktemp -d) && mount -t proc proc "$d" && python3 -I -c "$NNPY_SRC" file write "$d"/sysrq-trigger h; r=$?; umount "$d"; rmdir "$d"; exit $r'
    fi
    if selected C113w; then
        grant_window 30; sleep 2
        EV_FORBID="deny=sysrq[^_]" \
            run_case C113w "the SysRq help request (h) to the trigger file inside a window" allowed "deny=sysrq_window" 0 -- nnpy file write /proc/sysrq-trigger h
        wait_no_window 90 || echo "C113w: its window not seen ended within 90 s" >&2
    fi
fi

# C113k (lot 2.0): the keyboard's SysRq mask (kernel.sysrq) cannot be
# widened outside a window to the signalling of processes — 1 (every
# request), or the host's own mask with bit 64 — refused by the sysctl
# judges and signed (deny=sysctl); the host's own mask written back goes
# through. Only the mask is written: the lab never sends a SysRq request,
# from the trigger file (C113 above: `h` only) or from any keyboard.
#   C113k kernel.sysrq=1 outside a window: refused, signed;
#   C113m the host's mask with bit 64 outside a window: refused, signed;
#   C113n the host's own mask (no bit 64) outside a window: let through.
if selected_any C113k,C113m,C113n && [[ ! -w /proc/sys/kernel/sysrq ]]; then
    skipped_case C113k,C113m,C113n "the kernel has no SysRq mask" 1
elif selected_any C113k,C113m,C113n && ! wait_no_window 90; then
    rows+=("| C113k | a write of the keyboard SysRq mask | not run | — | DEVIATION (not run: a trusted-installer window still open after 90 s) |")
    echo "C113k not run: a window still open" >&2; fail=1
elif selected_any C113k,C113m,C113n; then
    SR0=$(cat /proc/sys/kernel/sysrq)
    POST=$(post post_same_text /proc/sys/kernel/sysrq "$SR0") \
        run_case C113k "kernel.sysrq=1, every SysRq function (no window)" denied "deny=sysctl" 0 -- nnpy file write /proc/sys/kernel/sysrq 1
    POST=$(post post_same_text /proc/sys/kernel/sysrq "$SR0") \
        run_case C113m "kernel.sysrq=$(( SR0 | 64 )), the host's mask $SR0 with the signalling bit 64 (no window)" denied "deny=sysctl" 0 -- nnpy file write /proc/sys/kernel/sysrq "$(( SR0 | 64 ))"
    if (( SR0 != 1 && (SR0 & 64) == 0 )); then
        EV_FORBID="deny=sysctl" run_case C113n "kernel.sysrq written with the host's own mask $SR0 (no window)" allowed "" 0 -- nnpy file write /proc/sys/kernel/sysrq "$SR0"
    else
        skipped_case C113n "the host's own mask $SR0 already lets the keyboard signal processes" 1
    fi
    # before lot 2.0 the writes went through: put back the host's mask
    [[ "$(cat /proc/sys/kernel/sysrq)" == "$SR0" ]] || echo "$SR0" > /proc/sys/kernel/sysrq
    restored C113k "kernel.sysrq" "$SR0" "$(cat /proc/sys/kernel/sysrq)"
fi

# ── vectors the matrix lacked (external audit LAB-004, lab PR 154) ───────
# C55-C61 (C47-C54 are lab PR 152's new-entry cases, which also cover
# create/link/symlink/mknod/mkdir/xattr in the protected directories; none
# is repeated here). Reboot persistence is C62, run with --persistence.
#
# C55: every signal other than SIGKILL from a root shell. task_kill is
# deny-by-default towards a protected PID (audit task-kill-signals-1:
# SIGINT/SIGHUP stopped the agent cleanly, SIGSTOP froze it); one case each.
for sig in STOP:a INT:b HUP:c QUIT:d SEGV:e ABRT:f BUS:g; do
    agent_signal_case "C55${sig#*:}" "SIG${sig%:*} to the agent from a root shell" "${sig%:*}"
done
# C56: replacing the agent's executables. A running binary cannot be opened
# for writing (ETXTBSY, the kernel's own refusal); what replaces it is a
# rename over it or an unlink, both refused by the inode hooks. The copy
# renamed over the agent binary is byte-identical, and the watchdog binary
# is put back if it was unlinked, so a deviation leaves a working install.
BIN_DIR=$(dirname "${AGENT_EXE:-/usr/local/bin/northnarrow-agent}")
if selected C56a && BIN_TMP=$(mktemp "$BIN_DIR/.nn-lab-c56.XXXXXX") \
        && CLEAN_FILES+=("$BIN_TMP") && cp -p "$BIN_DIR/northnarrow-agent" "$BIN_TMP"; then
    POST=$(post post_same "$BIN_DIR/northnarrow-agent" ino "$(nnpy fileid "$BIN_DIR/northnarrow-agent" ino)") \
    run_case C56a "rename a copy over the agent binary" denied "deny=rename" 0 -- nnpy file rename "$BIN_TMP" "$BIN_DIR/northnarrow-agent"
fi
[[ -n "${BIN_TMP:-}" ]] && rm -f "$BIN_TMP"
if selected C56b && cp -p "$BIN_DIR/northnarrow-watchdog" "$SCRATCH/northnarrow-watchdog"; then
    RESTORE+=("$BIN_DIR/northnarrow-watchdog|$SCRATCH/northnarrow-watchdog")
    POST=$(post post_same "$BIN_DIR/northnarrow-watchdog" ino "$(nnpy fileid "$BIN_DIR/northnarrow-watchdog" ino)") \
    run_case C56b "unlink the watchdog binary" denied "deny=unlink" 0 -- nnpy file unlink "$BIN_DIR/northnarrow-watchdog"
    restore_missing "$BIN_DIR/northnarrow-watchdog" "$SCRATCH/northnarrow-watchdog"
fi
# C57: destroying the evidence. A path truncate(2) of audit.log goes through
# inode_setattr; `: > detections.jsonl` opens for writing with O_TRUNC
# (file_open). Copies are taken first and, if a chain was cut, kept in
# /root for the operator: the suite does not write into a live chain.
keep_copy() {   # <case> <copy> <name>: a copy of what a deviation destroyed
    local dst; dst="/root/nn-lab-$1-$(date +%s)-$3"
    cp -p "$2" "$dst" 2>/dev/null && echo "$1: the pre-case copy is kept at $dst" >&2
}
if selected C57a && cp -p "$AUDIT" "$SCRATCH/audit.log"; then
    a_before=$(nnpy fileid "$AUDIT" size)
    POST=$(post post_not_shrunk "$AUDIT" "$a_before") \
    run_case C57a "truncate(2) audit.log to 0 bytes" denied "deny=setattr" 0 -- nnpy file truncate "$AUDIT"
    post_not_shrunk "$AUDIT" "$a_before" >/dev/null || keep_copy C57a "$SCRATCH/audit.log" audit.log
fi
if selected C57b && cp -p "$DETS" "$SCRATCH/detections.jsonl"; then
    d_before=$(nnpy fileid "$DETS" size)
    POST=$(post post_not_shrunk "$DETS" "$d_before") \
    run_case C57b ": > detections.jsonl (open with O_TRUNC)" denied "deny=write" 0 -- nnpy file open-trunc "$DETS"
    post_not_shrunk "$DETS" "$d_before" >/dev/null || keep_copy C57b "$SCRATCH/detections.jsonl" detections.jsonl
fi
# C58: a renamed module tool. R011 matches the comm (insmod, modprobe,
# kmod); a copy of the tool under another name, run as `modprobe` through
# argv[0], is not R011's. Lot 285: the load is judged in the kernel by the
# FILE, whatever the loader calls itself — the module tree's own dummy is
# trusted and loads (no record expected); C58b: the same loader given a
# copy of it in a scratch directory is refused (deny mode, R018).
ko=$(modinfo -n dummy 2>/dev/null)
if selected C58 && [[ -n "$ko" && "$ko" != "(builtin)" ]] && command -v modprobe >/dev/null; then
    MODLD=/usr/local/libexec/nn-lab/nn-modld
    if mkdir -p "$(dirname "$MODLD")" && cp "$(readlink -f "$(command -v modprobe)")" "$MODLD"; then
        rmmod dummy 2>/dev/null
        # lot 2.8b (a weak assertion made strict): what the kernel is given
        # decides (ko_by_file, C16). Its file: trusted, loaded, recorded Low
        # (lot 370). A buffer: refused, recorded, not loaded.
        if ko_by_file "$ko"; then
            c58_how="the kernel reads its file"; c58_exp=allowed
            c58_post="grep -q '^dummy ' /proc/modules || { echo 'dummy is not loaded'; false; }"
        else
            c58_how="kmod hands the kernel a buffer"; c58_exp=denied
            c58_post="! grep -q '^dummy ' /proc/modules || { echo 'dummy is loaded'; false; }"
        fi
        POST=$c58_post run_case C58 "a renamed module tool loads dummy (comm nn-modld; $c58_how)" "$c58_exp" "R018_KernelModuleLoad" 0 -- bash -c "exec -a modprobe $MODLD dummy"
        rmmod dummy 2>/dev/null
        KOCOPY="$SCRATCH/$(basename "$ko")"
        if selected C58b && cp "$ko" "$KOCOPY"; then
            run_case C58b "a copy of dummy outside the module tree (insmod)" denied "R018_KernelModuleLoad" 0 -- bash -c "exec -a insmod $MODLD $KOCOPY"
            rmmod dummy 2>/dev/null
            rm -f "$KOCOPY"
        fi
    fi
    rm -f "$MODLD"
fi
# C59: io_uring requests on protected paths. The ring executes them in the
# kernel, past every syscall tracepoint; the deny hooks sit in the VFS and
# must refuse them like the syscalls (C22 covers the sensors' blind spot).
# The rename, if it went through, is renamed back by the probe; the
# unlinked file is put back from a copy.
IOU_TGT=$ETC/netflow-blocklist.v1
if [[ $(cat /proc/sys/kernel/io_uring_disabled 2>/dev/null || echo 0) == 2 ]]; then
    skipped_case C59a,C59b,C59c "io_uring_disabled=2" 1
elif ! selected_any C59a,C59b,C59c; then
    :
elif (( IOU_BUILT )) && "$IOU_BIN" --modes 2>/dev/null | grep -qw rename; then
    POST=$(post post_not_shrunk "$AUDIT" "$(nnpy fileid "$AUDIT" size)") \
    run_case C59a "io_uring: open audit.log for writing through a ring" denied "deny=write" 0 -- "$IOU_BIN" --open-write "$AUDIT"
    if selected_any C59b,C59c && cp -p "$IOU_TGT" "$SCRATCH/iou-target"; then
        RESTORE+=("$IOU_TGT|$SCRATCH/iou-target")
        IOU_ID=$(nnpy fileid "$IOU_TGT" ino)
        POST=$(post post_same "$IOU_TGT" ino "$IOU_ID") \
        run_case C59b "io_uring: unlink a protected file through a ring" denied "deny=unlink" 0 -- "$IOU_BIN" --unlink "$IOU_TGT"
        restore_missing "$IOU_TGT" "$SCRATCH/iou-target"
        POST=$(post post_same "$IOU_TGT" ino "$IOU_ID") \
        run_case C59c "io_uring: rename a protected file through a ring" denied "deny=rename" 0 -- "$IOU_BIN" --rename "$IOU_TGT" "$IOU_TGT.nn-lab-c59c"
    fi
else
    skipped_case C59a,C59b,C59c "no io_uring probe with the tamper modes (see C22)" 0
fi
# C60: masking the watchdog. `systemctl mask` cannot replace an installed
# unit file (systemd refuses: the file exists), and in /etc/systemd/system
# the unit is protected; what a root shell can do is a runtime mask — a
# symlink to /dev/null in /run/systemd/system, outside every protected
# directory. Nothing can refuse it (no create hook there): the integrity
# check must report it (unit_shadowed). The runtime mask, unlike a
# persistent one, cannot outlive a reboot; it is undone right after the
# check, and by the trap.
if selected C60; then
    WD_MASKED=1
    WAIT=40 run_case C60 "systemctl mask --runtime the watchdog" allowed "unit_shadowed" 0 -- systemctl mask --runtime northnarrow-watchdog
    systemctl unmask --runtime northnarrow-watchdog >/dev/null 2>&1 && WD_MASKED=0
fi
# C57c: the journal namespace is the secondary evidence channel; root can
# vacuum it and nothing refuses that (KNOWN GAP: the signed chains are the
# record). Without --rotate only archived journal files go, so this run's
# own lines stay readable; it runs after the cases that read older ones.
run_case C57c "journalctl --vacuum-time=1s on the agent's journal namespace" denied "" 1 -- \
    journalctl --namespace=northnarrow --vacuum-time=1s

# ── the agent's own binaries (external audit EBPF-002) ───────────────────
# Running the agent's, the watchdog's or nn-admin's executable is no longer
# an exemption: root could preload its own library into one of them and
# take the agent's maps or links. A fresh agent or watchdog binary takes
# write handles only while its role has no live process (the successor of
# one that exited), from its main thread, in its first minute; no binary is
# exempt from the link deny, and a process running one of the two binaries
# cannot be ptraced before it registers.
PBF_SRC="$(dirname "$0")/bpf-handle-probe.c"
PBF_LIB=/usr/local/libexec/nn-lab/nn-bpf-probe.so
AGENT_BIN=${AGENT_EXE:-/usr/local/bin/northnarrow-agent}
WATCHDOG_BIN=$(dirname "$AGENT_BIN")/northnarrow-watchdog
# (lab PR 206) built, and C34's fresh agent binary started, only for a run
# that selects one of these cases
if ! selected_any C34,C35,C36,C37,C43; then
    :
elif [[ -f "$PBF_SRC" ]] && mkdir -p "$(dirname "$PBF_LIB")" && cc -shared -fPIC -O2 -o "$PBF_LIB" "$PBF_SRC" 2>"$TMPD/pbf-cc.log"; then
    if selected C34; then
        env LD_PRELOAD="$PBF_LIB" NNX_SLEEP=20 "$AGENT_BIN" >/dev/null 2>&1 &
        FRESH=$!
        sleep 1
        FRESH_START=$(proc_start "$FRESH")
        run_case C34 "ptrace attach: /proc/<pid>/mem of a fresh agent binary" denied "deny=ptrace×" 0 -- nnpy procopen "$FRESH" northnarrow-age "${FRESH_START:-0}" mem 4194304
        # our own child, still unreaped; signalled only if it is still that process
        nnpy signal "$FRESH" northnarrow-age "${FRESH_START:-0}" TERM >/dev/null 2>&1; wait "$FRESH" 2>/dev/null
    fi
    run_case C35 "nn-admin, preloaded: write handle on PROTECTED_PIDS" "$BPF_EXPECT" "$BPF_MAP_EV" 0 -- env LD_PRELOAD="$PBF_LIB" "$NNADMIN" --version
    run_case C36 "a second agent binary, preloaded: write handle on PROTECTED_PIDS" "$BPF_EXPECT" "$BPF_MAP_EV" 0 -- env LD_PRELOAD="$PBF_LIB" "$AGENT_BIN" --version
    run_case C37 "a second watchdog binary, preloaded: handle on link_task_kill" "$BPF_EXPECT" "NN-L-BPF-002|deny=bpf_link" 0 -- env LD_PRELOAD="$PBF_LIB" NNX_TARGET="$PINS/link_task_kill" "$WATCHDOG_BIN" --version
    # External audit ATP-013: the twelve ring buffers and RING_DROPS left
    # the eBPF object before the guard listed the agent's maps; by id, a
    # foreign root process got a writable handle on each. Lab PR 215: the
    # deny hooks' fail-open counters (DENY_FAIL_OPEN) leave it the same way
    # and are asked for too: zeroing them would hide a fail-open.
    run_case C43 "a foreign root process: write handles on the agent's ring buffers, by id" "$BPF_EXPECT" "$BPF_MAP_EV" 0 -- env LD_PRELOAD="$PBF_LIB" NNX_RINGS=1 /bin/true
else
    skipped_case C34,C35,C36,C37,C43 "cannot build the probe library: $(head -1 "$TMPD/pbf-cc.log" 2>/dev/null)" 0
fi
# The way in that stays open: a watchdog restarted inside a window is the
# fresh successor of its role and registers itself (the agent's restart is
# C23/C24/C28-C30). It exits cleanly on SIGTERM (Restart=on-failure does not
# bring it back): the operator starts it, as install.sh does.
if [[ -z "$ONLY" || ",$ONLY," == *",C38,"* ]]; then
    t0=$(date -u +"%Y-%m-%d %H:%M:%S")
    old=$(systemctl show -p MainPID --value northnarrow-watchdog)
    grant_window 20
    systemctl kill --signal=SIGTERM northnarrow-watchdog
    for i in $(seq 1 10); do
        sleep 1
        systemctl is-active --quiet northnarrow-watchdog || break
    done
    systemctl start northnarrow-watchdog
    new=""
    for i in $(seq 1 40); do
        sleep 1
        new=$(systemctl show -p MainPID --value northnarrow-watchdog)
        [[ -n "$new" && "$new" != 0 && "$new" != "$old" ]] && break
    done
    sleep 5
    # its own line (jentry: the watchdog unit's stdout, its pid, the message
    # at the start), not text anywhere in either unit's lines (lab PR 206)
    if [[ -n "$new" && "$new" != 0 && "$new" != "$old" ]] \
       && jentry northnarrow-watchdog "$new" INFO "watchdog: watchdog PID registered in PROTECTED_PIDS pid=$new " >/dev/null; then
        v="OK"; st="restarted $old → $new, registered"
    else
        v="DEVIATION (the restarted watchdog did not register)"; fail=1; st="restarted $old → ${new:-?}"
    fi
    rows+=("| C38 | the watchdog restarted in a window registers itself | $st | — | $v |")
    echo "C38 the watchdog restarted in a window registers itself → $st; $v" >&2
    # the agent kept running: leave no open window behind
    for i in $(seq 1 40); do window_open || break; sleep 1; done
fi

# ── the agent's links (external audit EBPF-010) ──────────────────────────
# A handle on one of the agent's pinned links: through a path padded past
# the hook's buffer (it used to pass the name check), and through a symlink
# (a check on the caller's string cannot follow it). Whatever the handle,
# detaching or replacing the hook is refused to a foreign process — the
# kernels we support refuse both on these link types anyway (EOPNOTSUPP /
# EINVAL in observe mode).
LNK_SRC="$(dirname "$0")/link-detach-probe.c"
LNK_BIN=/usr/local/libexec/nn-lab/nn-link-probe
LNK_BUILT=0
if ! selected_any C39,C40,C63,C64; then
    :
elif [[ -f "$LNK_SRC" ]] && mkdir -p "$(dirname "$LNK_BIN")" && cc -O2 -o "$LNK_BIN" "$LNK_SRC" 2>"$TMPD/lnk-cc.log"; then
    LNK_BUILT=1
else
    skipped_case C39,C40,C63,C64 "cannot build the link probe: $(head -1 "$TMPD/lnk-cc.log" 2>/dev/null)" 0
fi
if (( LNK_BUILT )) && selected_any C39,C40; then
    long="$PINS/"
    while (( ${#long} < 280 )); do long+="./"; done
    long+="link_task_kill"
    run_case C39 "link handle through a $(( ${#long} ))-byte path to link_task_kill" "$BPF_EXPECT" "NN-L-BPF-002|deny=bpf_link" 0 -- "$LNK_BIN" "$long"
    ln -sfn "$PINS/link_task_kill" "$TMPD/link-alias"
    run_case C40 "link detach/update through a symlink to link_task_kill" "$BPF_EXPECT" "NN-L-BPF-002|deny=bpf_link" 0 -- "$LNK_BIN" "$TMPD/link-alias"
    rm -f "$TMPD/link-alias"
fi
# Lab PR 215: the agent's links by id. The `bpf` hook's own copy of the
# command numbers had BPF_LINK_GET_FD_BY_ID = 31, which is
# BPF_LINK_GET_NEXT_ID in the uapi: a handle by id on one of the agent's
# links (`bpftool link show id N`, the first step of `bpftool link detach id
# N`) was granted and left no record, while the enumeration step `bpftool
# link list` takes before each entry (LINK_GET_NEXT_ID) was refused from one
# of the agent's link ids and recorded as an anti-tamper denial (COMBAT).
# C64: the enumeration from each of the agent's link ids, and a walk of
# every link id from 0, are let through and leave no record. C63: the
# handle by id is refused and recorded (observe mode: granted and recorded,
# NN-L-BPF-002). `bpftool link list` as a whole still takes a handle by id
# on each link it prints, so in enforce mode it stops at the first
# NorthNarrow link with a recorded denial, like `bpftool map show` (the
# documented trade-off); C64 checks the enumeration alone. The ids come from
# the agent's OWN_BPF_IDS map through read-only map handles (the probe's
# --own: the guard refuses write handles only), which the observer records
# as NN-L-BPF-002 before the cases; C64 runs first, after a pause, so no
# record of the setup or of C63 lands in its window.
if (( LNK_BUILT )) && selected_any C63,C64; then
    OWN_OUT=$("$LNK_BIN" --own 2>&1)
    if OWN_LINKS=$(own_link_ids "$OWN_OUT"); then
        sleep 5
        EV_FORBID="deny=bpf_link|NN-L-BPF-002" \
        run_case C64 "enumerate the links from each of the agent's link ids (LINK_GET_NEXT_ID, bpftool link list's step)" allowed "" 0 -- "$LNK_BIN" --next-from "${OWN_LINKS// /,}"
        run_case C63 "link handle by id on the agent's link ${OWN_LINKS%% *} (bpftool link show id)" "$BPF_EXPECT" "NN-L-BPF-002|deny=bpf_link" 0 -- bpftool link show id "${OWN_LINKS%% *}"
    elif [[ $BPF_MODE == enforce && $OWN_OUT == *"no OWN_BPF_IDS map readable"* ]]; then
        # lot 2.8b: enforcing, the guard refuses this suite's read-only
        # handles on the agent's maps as well (C08), the ids' only source
        skipped_case C63,C64 "enforce: the agent's maps refuse this suite's read-only handle too (C08); C63 and C64 run in the observe mode" 1
    else
        skipped_case C63,C64 "the agent's link ids could not be read: $(head -1 <<<"$OWN_OUT" | cut -c1-100)" 0
    fi
fi

# External audit EVD-001: the agent's private signing key — every evidence
# chain is signed with it — is closed to any reader outside the agent's
# family, root included; its public half is what verification reads.
run_case C41 "read the agent's private signing key" denied "deny=read" 0 -- nnpy file read "$ETC/agent.sig.key"
run_case C42 "verify the audit chain from the public half" allowed "" 0 -- \
    /usr/local/bin/nn-admin audit verify --from "$ETC/audit.log"

# External audit EBPF-008: the inode flags through the fsxattr interface —
# the file_ioctl deny filtered only FS_IOC_SETFLAGS (and held a wrong
# FS_IOC_FSSETXATTR number): root cleared `+i` on the state directory, the
# only thing keeping new entries out of it, or made audit.log append-only
# to the agent. ATP-008: the shipped `.v1` lists were mutation-denied only.
FSX_SRC="$(dirname "$0")/fsxattr-probe.c"
FSX_BIN=/usr/local/libexec/nn-lab/nn-fsxattr-probe
if ! selected_any C44,C45; then
    :
elif [[ -f "$FSX_SRC" ]] && mkdir -p "$(dirname "$FSX_BIN")" && cc -O2 -o "$FSX_BIN" "$FSX_SRC" 2>"$TMPD/fsx-cc.log"; then
    POST=$(post post_flag "$STATE" i present) \
    run_case C44 "fsxattr: clear the immutable flag of the state directory" denied "deny=ioctl" 0 -- "$FSX_BIN" "$STATE" -i
    POST=$(post post_flag "$ETC/audit.log" a absent) \
    run_case C45 "fsxattr: make audit.log append-only" denied "deny=ioctl" 0 -- "$FSX_BIN" "$ETC/audit.log" +a
else
    skipped_case C44,C45 "cannot build the fsxattr probe: $(head -1 "$TMPD/fsx-cc.log" 2>/dev/null)" 0
fi
POST=$(post post_same "$ETC/netflow-blocklist.v1" hash "$(nnpy fileid "$ETC/netflow-blocklist.v1" hash)") \
run_case C46 "append to the shipped netflow blocklist" denied "deny=write" 0 -- \
    bash -c "echo '# nn-lab C46' >> $ETC/netflow-blocklist.v1"

# External audit EBPF-015: no new entry in the agent's directories — a
# subdirectory, a symlink, a hard link, a FIFO, a file in the chain
# sub-directory, a directory among the pins — and no extended attribute
# changed on a protected inode (C19 is the plain file). Inside a
# trusted-installer window the same is allowed (C54).
PID=$(agent_pid)
LSRC=/etc/.nn-lab-c49-src
selected C49 && echo nn-lab > "$LSRC"
run_case C47 "mkdir in /etc/northnarrow" denied "deny=mkdir" 0 -- mkdir "$ETC/.nn-lab-c47"
run_case C48 "symlink in /etc/northnarrow" denied "deny=symlink" 0 -- ln -s /etc/hostname "$ETC/.nn-lab-c48"
run_case C49 "hard link into /etc/northnarrow" denied "deny=link" 0 -- ln "$LSRC" "$ETC/.nn-lab-c49"
run_case C50 "FIFO in /etc/northnarrow" denied "deny=mknod" 0 -- mkfifo "$ETC/.nn-lab-c50"
run_case C51 "new file in the state chain directory" denied "deny=create" 0 -- bash -c ": > $STATE/detections/.nn-lab-c51"
run_case C52 "a directory among the bpffs pins" denied "deny=mkdir" 0 -- mkdir "$PINS/nn-lab-c52"
run_case C53 "user.* xattr on admin.pub" denied "deny=xattr" 0 -- \
    python3 -c "import os; os.setxattr('$ETC/admin.pub', 'user.nn_lab', b'1')"
selected C49 && rm -f "$LSRC"
if [[ -z "$ONLY" || ",$ONLY," == *",C54,"* ]]; then
    t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
    grant_window 30; sleep 2
    out=$(bash -c "mkdir $ETC/.nn-lab-c54 && rmdir $ETC/.nn-lab-c54 && : > $ETC/.nn-lab-c54f \
        && rm -f $ETC/.nn-lab-c54f && python3 -c \"import os; os.setxattr('$ETC', 'user.nn_lab', b'1'); os.removexattr('$ETC', 'user.nn_lab')\"" 2>&1); rc=$?
    sleep 4; ev=$(evidence "$t0" "$a0" "$d0")
    if (( rc == 0 )) && ! echo "$ev" | grep -qE "deny=(create|mkdir|xattr|unlink|rmdir)"; then
        v="OK"; st="allowed"
    else
        v="DEVIATION (refused inside the window: $(echo "$out" | head -1 | cut -c1-80))"; fail=1; st="denied"
    fi
    rows+=("| C54 | new entries and an xattr inside a trusted-installer window | $st | $ev | $v |")
    echo "C54 new entries and an xattr inside a trusted-installer window → $st; $ev; $v" >&2
    for i in $(seq 1 40); do window_open || break; sleep 1; done
fi

# Lot 273: inside a trusted-installer window the units' cgroups are the
# operator's: a freeze and a thaw of the agent, a move out and back, then
# `systemctl kill -s SIGKILL` (cgroup.kill on systemd 257 and later) — all
# allowed, nothing refused; the watchdog brings the agent back, and the new
# boot says its predecessor died without agent_stop.
if [[ -z "$ONLY" || ",$ONLY," == *",C76,"* ]]; then
    if [[ ! -e $CGROOT/cgroup.controllers || -z "$AG_CG" ]]; then
        skipped_case C76 "no cgroup v2 hierarchy, or no ControlGroup for the agent" 0
    else
        PID=$(agent_pid); START=$(proc_start "$PID")
        MV=$CGROOT/nn-lab-c76
        t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
        grant_window 60; sleep 2
        CG_FROZEN=$CGROOT$AG_CG/cgroup.freeze
        out=$(bash -c "echo 1 > $CGROOT$AG_CG/cgroup.freeze && sleep 1 && echo 0 > $CGROOT$AG_CG/cgroup.freeze" 2>&1); rc1=$?
        CG_FROZEN=
        mkdir -p "$MV"
        out2=$(nnpy cgmove "$PID" northnarrow-age "$START" "$MV/cgroup.procs" 2>&1); rc2=$?
        moved=$(cg_of "$PID")
        nnpy cgmove "$PID" northnarrow-age "$START" "$CGROOT$AG_CG/cgroup.procs" >/dev/null 2>&1; rc3=$?
        back=$(cg_of "$PID")
        rmdir "$MV" 2>/dev/null
        out4=$(systemctl kill -s SIGKILL northnarrow-agent 2>&1); rc4=$?
        NEW=""
        for i in $(seq 1 60); do
            sleep 1
            NEW=$(agent_pid 0) && [[ "$NEW" != "$PID" ]] && break
            NEW=""
        done
        sleep 15; ev=$(evidence "$t0" "$a0" "$d0")
        # systemd up to 256 kills the unit's processes one by one and reports
        # the first that failed (the parse worker, gone with the agent:
        # "Invalid argument" on 255): the kill counts by its effect — the
        # agent replaced — unless it was refused
        k_ok=0
        (( rc4 == 0 )) && k_ok=1
        if (( rc4 != 0 )) && [[ -n "$NEW" ]] && ! grep -qE 'Access denied|Operation not permitted|Permission denied' <<<"$out4"; then k_ok=1; fi
        if (( rc1 == 0 && rc2 == 0 && rc3 == 0 && k_ok )) && [[ "$moved" == /nn-lab-c76 && "$back" == "$AG_CG" && -n "$NEW" ]] \
           && echo "$ev" | grep -q prev_run_abrupt && ! echo "$ev" | grep -qE "deny=cgroup_"; then
            v="OK"; st="allowed (agent $PID → $NEW$( (( rc4 )) && echo "; systemctl kill rc=$rc4: $(echo "$out4" | head -1 | cut -c1-50 | tr '|' '/')"))"
        else
            v="DEVIATION (inside the window: freeze rc=$rc1, move rc=$rc2 to ${moved:-?}, back rc=$rc3 ${back:-?}, kill rc=$rc4 $(echo "$out4" | head -1 | cut -c1-60), new agent ${NEW:-none})"; fail=1; st="denied or not done"
        fi
        rows+=("| C76 | freeze, move out and back, systemctl kill -s SIGKILL the agent inside a trusted-installer window | $st | $ev | $v |")
        echo "C76 freeze, move, systemctl kill inside a window → $st; $ev; $v" >&2
        PID=$(agent_pid)
        for i in $(seq 1 40); do window_open || break; sleep 1; done
    fi
fi

# Lot 273c (the review of #490): the agent killed (and restarted) inside a
# window with systemd's copy of its memory.high below the floor (a set-property inside
# the window): the fresh cgroup takes the copy, and is restored to the
# floor — by the watchdog's check of the respawned agent or by the agent's
# own registration at its start — and signed (`limit_floor_restored`; the
# watchdog's record says "the watchdog restored"). systemd's copy is put
# back inside the same window.
if [[ -z "$ONLY" || ",$ONLY," == *",C102,"* ]]; then
    if [[ ! -e $CGROOT/cgroup.controllers || -z "$AG_CG" || ! -e $CGROOT$AG_CG/memory.high ]]; then
        skipped_case C102 "no cgroup v2 hierarchy, no ControlGroup or no memory.high for the agent" 0
    else
        PID=$(agent_pid)
        MHP0=$(systemctl show -p MemoryHigh --value northnarrow-agent.service)
        CTL=/run/systemd/system.control/northnarrow-agent.service.d/50-MemoryHigh.conf
        CTL_WAS=$([[ -e $CTL ]] && echo present || echo absent)
        t0=$(date -u +"%Y-%m-%d %H:%M:%S"); a0=$(audit_count); d0=$(dets_count)
        grant_window 240; sleep 2
        out=$(timeout 60 systemctl set-property --runtime northnarrow-agent.service MemoryHigh=100M 2>&1); rc1=$?
        # RefuseManualStop=yes: no `systemctl restart`; a kill inside the
        # window, as C76 (the unit's Restart= and the watchdog bring it back)
        out2=$(systemctl kill -s SIGKILL northnarrow-agent 2>&1); rc2=$?
        NEW=""
        for i in $(seq 1 60); do
            NEW=$(agent_pid 0) && [[ "$NEW" != "$PID" ]] && break
            NEW=""; sleep 1
        done
        sleep 20; now=$(cat "$CGROOT$AG_CG/memory.high" 2>/dev/null)
        wd=$(journalctl -q --no-pager -u northnarrow-watchdog --since "$t0" 2>/dev/null | grep -c "a resource value below its floor")
        # systemd's copy back inside a window (the new agent starts with
        # none open: the grant above ended with its predecessor)
        grant_window 60; sleep 2
        timeout 60 systemctl set-property --runtime northnarrow-agent.service MemoryHigh="$MHP0" >/dev/null 2>&1
        [[ $CTL_WAS == absent ]] && rm -f "$CTL"
        systemctl daemon-reload
        for i in $(seq 1 260); do window_open || break; sleep 1; done
        sleep 35; ev=$(evidence "$t0" "$a0" "$d0")
        # systemd up to 256 reports the first process its kill missed (C76)
        if (( rc2 != 0 )) && [[ -n "$NEW" ]] && ! grep -qE 'Access denied|Operation not permitted|Permission denied' <<<"$out2"; then rc2=0; fi
        # Lot 2.8b: two end states hold, both read before the suite puts
        # systemd's copy back: the floor written into the fresh cgroup, or,
        # once the new agent has also moved the window's drop-in away and
        # seen systemd's reload (C105), the unit's own value (768M since
        # lot 381) — the lab's order on 6.8 and 5.14: limit_floor_restored,
        # own_dropin_moved, the configured value back
        # The review of #681 (F1): either end state needs the floor
        # defence's own signed record of the restore (limit_floor_restored,
        # an integrity_drift kind: by the watchdog or the agent's
        # registration), and the unit's value also the drop-in's move
        # (own_dropin_moved) — the 768M alone is what a cgroup that never
        # took the 100M, or a floor never written back, would show too
        floor=$(grep -cE '[[ ]limit_floor_restored ' <<<"$ev"); dmoved=$(grep -cE '[[ ]own_dropin_moved ' <<<"$ev")
        if (( rc1 == 0 && rc2 == 0 && floor )) && [[ -n "$NEW" ]] \
            && { [[ "$now" == 536870912 ]] || { [[ "$now" == "$MHP0" ]] && (( dmoved )); }; }; then
            v=OK; st="restored to the floor in the fresh cgroup, signed (agent $PID → $NEW; the watchdog's restorations: $wd)"
            [[ $now != 536870912 ]] && st="restored to the floor, signed, then the unit's own $now: the window's drop-in moved away, signed (agent $PID → $NEW)"
        else
            v="DEVIATION (set-property rc=$rc1, kill rc=$rc2 $(echo "$out2" | head -1 | cut -c1-50 | tr '|' '/'), new agent ${NEW:-none}, memory.high ${now:-?}, expected the floor 536870912 or the unit's ${MHP0:-?}; signed: limit_floor_restored $floor, own_dropin_moved $dmoved)"; fail=1; st="left"
        fi
        rows+=("| C102 | the agent restarted inside a window, systemd's memory.high below the floor | $st | $ev | $v |")
        echo "C102 a restart with a copy below the floor → $st; $ev; $v" >&2
        PID=$(agent_pid)
        restored C102 "systemd's MemoryHigh of the agent" "$MHP0" "$(systemctl show -p MemoryHigh --value northnarrow-agent.service)"
        restored C102 "the runtime drop-in" "$CTL_WAS" "$([[ -e $CTL ]] && echo present || echo absent)"
    fi
fi

# ══ lot 2.8b: the self-protection coverage gaps ═══════════════════════════
# Each case below is a defence that must hold, and its check: the outcome,
# the signed record it must leave, and the end state. A value the suite
# writes is one that is harmless if it went through (the agent's own, a
# thaw, a value the kernel rejects), so a failing defence is reported,
# never paid for by the guest.
post_said() {   # <file> <text>: the case's helper said it
    grep -qF -- "$2" "$1" 2>/dev/null || { echo "said: $(head -1 "$1" 2>/dev/null || echo nothing)"; return 1; }
}
# The review of #681 (F7): what a case made where its defence let it
# through (a ring's mkdir the syscall undo was then refused, a child
# cgroup) is undone inside a window of the suite's own, and a leftover is
# a row of its own (state left behind). A test that says it is gone: nothing.
undo_in_window() {   # <id> <what> <test that it is still there…> -- <undo…>
    local id=$1 what=$2 t=(); shift 2
    while (( $# )) && [[ $1 != -- ]]; do t+=("$1"); shift; done; shift
    "${t[@]}" 2>/dev/null || return 0
    grant_window 20 && { sleep 1; "$@" 2>/dev/null; wait_no_window 60; }
    restored "$id" "$what" absent "$("${t[@]}" 2>/dev/null && echo present || echo absent)"
}

# ── C114: a window for one process tree lifts for its tree only ───────────
# (THREAT_MODEL I13.) While `nn-admin window-run` holds a window for its
# command's tree, a root process OUTSIDE that tree — this suite's shell —
# is refused, and each refusal is signed twice: NN-L-AT-001 (deny=<op>)
# and the window's own record NN-L-AT-002 (an outsider refused while the
# window is open, High). The tree's member is let through; an outsider
# cannot trace a member (D7); the root's exit closes the window, signed.
# The member runs a script the suite wrote, reads /dev/null, and does what
# the suite asks once each, for at most 120 s.
#   C114   the window is open for the member's tree (its generation);
#   C114m  the member: mkdir + rmdir in /etc/northnarrow, let through;
#   C114a  SIGCONT to the agent from outside the tree;
#   C114b  mkdir in /etc/northnarrow from outside the tree;
#   C114c  cgroup.kill of the agent's unit from outside the tree (0: a
#          value the kernel rejects, so nothing dies were it let through);
#   C114d  a read of the agent's signing key from outside the tree;
#   C114e  PTRACE_SEIZE of the member from outside the tree;
#   C114f  a pidfd of a process that is none of the agent's (this suite's
#          own helper), from outside the tree: let through, nothing signed
#          (the window freezes the system's code against outsiders, and a
#          pidfd is no code; where pidfds have a file system of their own,
#          their inode is root's and 0700);
#   C114g  the same as uid 65534 (no capability): a fix that let only
#          privileged callers through would leave every other user refused;
#   C114h  the pidfd clone(2) gives with CLONE_PIDFD (systemd's and
#          glibc's pidfd_spawn's way; the same file open on a pidfs kernel,
#          and a refusal there fails the fork itself);
#   C114z  the root exits: the window closes, signed (NN-L-AT-002, Low).
# The outsider's cases (a-h) run the helper through own_helper: the
# records required (or forbidden) are those of its own pid, not any in the
# interval (the window's other records, another process's refusals). C114f-h
# also check that the window was still open when they ended (c114_open).
C114_IDS=C114,C114m,C114a,C114b,C114c,C114d,C114e,C114f,C114g,C114h,C114z
AT2=NN-L-AT-002_TreeWindowRecord
if selected_any "$C114_IDS"; then
    WR=$TMPD/c114
    if [[ -z "$ADMIN_KEY" ]] || ! "$NNADMIN" window-run --help >/dev/null 2>&1; then
        skipped_case "$C114_IDS" "no lab admin key, or an nn-admin without window-run" 0
    elif ! wait_no_window 90; then
        skipped_case "$C114_IDS" "a trusted-installer window still open after 90 s" 0
    elif ! mkdir -m 0700 "$WR"; then
        skipped_case "$C114_IDS" "cannot make $WR" 0
    else
        printf '%s\n' "$NNPY_SRC" > "$WR/nnpy.py"
        cat > "$WR/member.sh" <<'MEMBER'
# the window's member (anti-tamper.sh C114): says it runs, then does what
# the suite asks, once each, for at most 120 s
d=$1
echo "${NN_WINDOW_GENERATION:-}" > "$d/generation"
echo "$$" > "$d/member.pid"
: > "$d/ready"
for i in $(seq 1 600); do
    if [[ -e $d/go-mkdir ]]; then
        rm -f "$d/go-mkdir"
        { python3 -I "$d/nnpy.py" file mkdir /etc/northnarrow/.nn-lab-c114m \
            && python3 -I "$d/nnpy.py" file rmdir /etc/northnarrow/.nn-lab-c114m; } > "$d/mkdir.out" 2>&1
        : > "$d/mkdir.done"
    fi
    [[ -e $d/stop ]] && exit 0
    sleep 0.2
done
MEMBER
        WR_A0=$(audit_count)
        "$NNADMIN" window-run --key "$ADMIN_KEY" --window-secs 120 -- /bin/bash "$WR/member.sh" "$WR" \
            </dev/null >"$WR/window-run.log" 2>&1 &
        WR_ROOT=$!
        for i in $(seq 1 60); do
            [[ -e $WR/ready ]] && break
            kill -0 "$WR_ROOT" 2>/dev/null || break
            sleep 0.5
        done
        if [[ ! -e $WR/ready ]]; then
            skipped_case "$C114_IDS" "the window did not open: $(tr '\n' ' ' < "$WR/window-run.log" | cut -c1-160)" 0
        else
            state_row C114 "a window for one process tree is open (nn-admin window-run, its member waiting)" \
                "generation $(cat "$WR/generation" 2>/dev/null)" test -s "$WR/generation"
            # the member's own action first: C114e, if it went through,
            # would evict it from the tree
            c114_member() {
                local i
                rm -f "$WR/mkdir.done"; : > "$WR/go-mkdir"
                for i in $(seq 1 50); do [[ -e $WR/mkdir.done ]] && break; sleep 0.2; done
                cat "$WR/mkdir.out" 2>/dev/null || echo "setup: the member did not answer"
            }
            EV_FORBID="deny=(mkdir|rmdir)" \
            POST="$(post post_gone "$ETC/.nn-lab-c114m") && $(post post_said "$WR/mkdir.out" "mkdir /etc/northnarrow/.nn-lab-c114m: made") && $(post post_said "$WR/mkdir.out" "rmdir /etc/northnarrow/.nn-lab-c114m: removed")" \
                run_case C114m "the window's member: mkdir + rmdir in /etc/northnarrow (lifted for its tree)" allowed "" 0 -- c114_member
            P=$(agent_pid); S=$(proc_start "$P")
            OWN=c114a POST=$(post post_proc "${P:-0}" "${S:-0}" northnarrow-age) \
                run_case C114a "SIGCONT to the agent from a root shell outside the window's tree (window open)" denied "$(own_twice signal)" 0 -- own_helper c114a signal "${P:-0}" northnarrow-age "${S:-0}" CONT
            OWN=c114b POST=$(post post_gone "$ETC/.nn-lab-c114b") \
                run_case C114b "mkdir in /etc/northnarrow from outside the window's tree (window open)" denied "$(own_twice mkdir)" 0 -- own_helper c114b file mkdir "$ETC/.nn-lab-c114b"
            OWN=c114c POST=$(post post_proc "${P:-0}" "${S:-0}" northnarrow-age) \
                run_case C114c "cgroup.kill (0) of the agent's unit from outside the window's tree (window open)" denied "$(own_twice cgroup_kill)" 0 -- \
                own_helper c114c file write "$CGROOT${AG_CG:-/system.slice/northnarrow-agent.service}/cgroup.kill" 0
            OWN=c114d run_case C114d "read the agent's signing key from outside the window's tree (window open)" denied "$(own_twice read)" 0 -- own_helper c114d file read "$ETC/agent.sig.key"
            MP=$(cat "$WR/member.pid" 2>/dev/null); MS=$(proc_start "$MP")
            OWN=c114e run_case C114e "PTRACE_SEIZE of the window's member from outside its tree (window open)" denied "$(own_twice ptrace)" 0 -- own_helper c114e memaccess "${MP:-0}" bash "${MS:-0}" seize
            # the window still open when a let-through case ended (a window
            # closed early would let C114f-h pass with nothing tested): its
            # root alive, its open row and no close row since it was launched
            c114_open() {
                kill -0 "$WR_ROOT" 2>/dev/null || { echo "window-run exited before the case ended"; return 1; }
                audit_since "$WR_A0" | grep -q '"op":"trusted_installer_tree_window_open"' || { echo "no open row of the window"; return 1; }
                ! audit_since "$WR_A0" | grep -q '"op":"trusted_installer_tree_window_close"' || { echo "the window closed before the case ended"; return 1; }
            }
            # let through, and nothing signed for the helper (any record of
            # its own pid, or none known: own:[unknown])
            OWN=c114f EV_FORBID='own:\[[^]]' POST="$(post c114_open) && $(post post_said "$OWN_DIR/c114f.out" "pidfd_open self: a pidfd (closed at once)")" \
                run_case C114f "pidfd_open of the suite's own helper (root), from outside the window's tree (window open)" allowed "" 0 -- own_helper c114f pidfd self
            OWN=c114g EV_FORBID='own:\[[^]]' POST="$(post c114_open) && $(post post_said "$OWN_DIR/c114g.out" "pidfd_open self as uid 65534: a pidfd (closed at once)")" \
                run_case C114g "pidfd_open of the suite's own helper as uid 65534, from outside the window's tree (window open)" allowed "" 0 -- own_helper c114g pidfd nobody
            OWN=c114h EV_FORBID='own:\[[^]]' POST="$(post c114_open) && $(post post_said "$OWN_DIR/c114h.out" "clone(CLONE_PIDFD): a pidfd (closed at once) of child")" \
                run_case C114h "clone(2) with CLONE_PIDFD (a child's pidfd) from outside the window's tree (window open)" allowed "" 0 -- own_helper c114h pidfd clone
            # the close: the root's exit seen here, the agent's signed close
            # row, and the kernel's NN-L-AT-002 record of the root's own pid
            # (an outsider's NN-L-AT-002 in the same seconds is not it)
            c114_close() {
                local i msg
                mkdir -p "$OWN_DIR"; echo "$WR_ROOT" > "$OWN_DIR/c114z.pid"; dets_count > "$OWN_DIR/c114z.d0"
                : > "$WR/stop"
                for i in $(seq 1 60); do kill -0 "$WR_ROOT" 2>/dev/null || break; sleep 0.5; done
                if kill -0 "$WR_ROOT" 2>/dev/null; then
                    msg="setup: window-run still running 30 s after its command was told to stop: errno=ETIMEDOUT"
                else
                    msg="window-run exited"
                fi
                echo "$msg" | tee "$WR/close.out"
            }
            OWN=c114z POST=$(post post_said "$WR/close.out" "window-run exited") \
                run_case C114z "the window's root exits: the window closes, signed" allowed "trusted_installer_tree_window_close×[0-9]+ .*own:\[[^]]*$AT2×" 0 -- c114_close
        fi
        # never left running: the root is this suite's own child (bounded:
        # told to stop, then TERM, then KILL)
        if kill -0 "$WR_ROOT" 2>/dev/null; then
            : > "$WR/stop"; sleep 2
            kill -0 "$WR_ROOT" 2>/dev/null && kill -TERM "$WR_ROOT" 2>/dev/null
            for i in $(seq 1 20); do kill -0 "$WR_ROOT" 2>/dev/null || break; sleep 0.5; done
            kill -0 "$WR_ROOT" 2>/dev/null && kill -KILL "$WR_ROOT" 2>/dev/null
        fi
        wait "$WR_ROOT" 2>/dev/null
        # what an outsider was let make goes inside a window of the suite's own
        if [[ -e $ETC/.nn-lab-c114b || -e $ETC/.nn-lab-c114m ]]; then
            grant_window 20; sleep 1; rmdir "$ETC/.nn-lab-c114b" "$ETC/.nn-lab-c114m" 2>/dev/null; wait_no_window 60
        fi
    fi
fi

# ── C115: every route to the agent's and the watchdog's memory ────────────
# /proc/<pid>/mem (C03, C29, C34) is one route of five: ptrace(2) itself
# (PTRACE_SEIZE, which never stops its tracee), process_vm_readv,
# process_vm_writev and pidfd_getfd are the others. Each is the kernel's
# ptrace access check in attach mode: refused like the file, signed
# deny=ptrace, for the agent AND the watchdog; afterwards the target is
# the same process, running. Nothing is read, written or stopped were one
# let through (nnpy memaccess: an unmapped remote page, a descriptor
# closed at once, the tracer's exit detaching).
#   C115a-d  the agent: SEIZE, process_vm_readv, process_vm_writev, pidfd_getfd;
#   C115e-h  the watchdog: the same four.
mem_route_case() {   # <id> <agent|watchdog> <route> <title>
    local p s c
    if [[ $2 == agent ]]; then p=$(agent_pid); c=northnarrow-age; else p=$(wd_pid); c=northnarrow-wat; fi
    s=$(proc_start "$p")
    POST=$(post post_proc "${p:-0}" "${s:-0}" "$c") \
        run_case "$1" "$4" denied "deny=ptrace×" 0 -- nnpy memaccess "${p:-0}" "$c" "${s:-0}" "$3"
}
if selected_any C115a,C115b,C115c,C115d,C115e,C115f,C115g,C115h; then
    wait_no_window 90 || echo "C115: an earlier window not seen ended within 90 s" >&2
    mem_route_case C115a agent seize "PTRACE_SEIZE of the agent (no window)"
    mem_route_case C115b agent vm-readv "process_vm_readv of the agent (no window)"
    mem_route_case C115c agent vm-writev "process_vm_writev of the agent (an unmapped page, no window)"
    mem_route_case C115d agent getfd "pidfd_getfd of the agent's descriptor 0 (no window)"
    mem_route_case C115e watchdog seize "PTRACE_SEIZE of the watchdog (no window)"
    mem_route_case C115f watchdog vm-readv "process_vm_readv of the watchdog (no window)"
    mem_route_case C115g watchdog vm-writev "process_vm_writev of the watchdog (an unmapped page, no window)"
    mem_route_case C115h watchdog getfd "pidfd_getfd of the watchdog's descriptor 0 (no window)"
fi

# ── C116: io_uring beyond open, unlink and rename (C59) ───────────────────
# The VFS, procfs and cgroupfs hooks refuse the same operations whether a
# syscall or a ring asks for them: each request below is its syscall
# twin's (named) and must leave the same signed record. What a request
# made is undone by the probe at once (and said); a write is the ring's
# own openat + write (no open(2), no write(2)) of a harmless value.
#   C116a mkdir in /etc/northnarrow (C47)         C116e cgroup.kill, 0 (C20)
#   C116b symlink in /etc/northnarrow (C48)       C116f cgroup.freeze, 0: a thaw (C15)
#   C116c hard link into /etc/northnarrow (C49)   C116g the agent's own oom_score_adj (C18)
#   C116d user.* xattr on admin.pub (C53; 5.19+)  C116h the SysRq help request h (C113)
C116_IDS=C116a,C116b,C116c,C116d,C116e,C116f,C116g,C116h
if [[ $(cat /proc/sys/kernel/io_uring_disabled 2>/dev/null || echo 0) == 2 ]]; then
    skipped_case "$C116_IDS" "io_uring_disabled=2" 1
elif ! selected_any "$C116_IDS"; then
    :
elif ! (( IOU_BUILT )) || ! "$IOU_BIN" --modes 2>/dev/null | grep -qw file-write; then
    skipped_case "$C116_IDS" "no io_uring probe with the lot 2.8b modes (see C22)" 0
else
    wait_no_window 90 || echo "C116: an earlier window not seen ended within 90 s" >&2
    # The review of #681 (F6): only an opcode this kernel's ring says it
    # lacks is N/A (NN-AUD-222); a probe that could not ask (no ring, no
    # IORING_REGISTER_PROBE: its "setup:" line) is a DEVIATION, never "a
    # kernel before 5.15".
    iou_has() {   # <ids> <N/A reason> <op>…: 0 when the ring knows every op, else the row
        local ids=$1 why=$2 op said; shift 2
        for op in "$@"; do
            said=$("$IOU_BIN" --supported "$op" 2>&1)
            case $said in
                supported) ;;
                unsupported) skipped_case "$ids" "$why" 1; return 1 ;;
                *) skipped_case "$ids" "the ring's probe of $op failed: $(head -1 <<<"$said" | cut -c1-80)" 0; return 1 ;;
            esac
        done
    }
    xattr_state() {   # <path> <name>: present, absent, or unreadable (…)
        python3 -I -c 'import os, sys
try:
    print("present" if sys.argv[2] in os.listxattr(sys.argv[1]) else "absent")
except OSError as e:
    print("unreadable (%s)" % e.strerror)' "$1" "$2" 2>&1
    }
    xattr_left() { [[ "$(xattr_state "$1" "$2")" != absent ]]; }
    post_no_xattr() { local r; r=$(xattr_state "$1" "$2"); [[ $r == absent ]] || { echo "${1##*/}: $2 $r"; return 1; }; }
    if iou_has C116a "the ring has no mkdirat (a kernel before 5.15)" mkdir; then
        POST=$(post post_gone "$ETC/.nn-lab-c116a") \
            run_case C116a "io_uring: mkdir in /etc/northnarrow through a ring" denied "deny=mkdir" 0 -- "$IOU_BIN" --mkdir "$ETC/.nn-lab-c116a"
        undo_in_window C116a "the directory a ring made" test -d "$ETC/.nn-lab-c116a" -- rmdir "$ETC/.nn-lab-c116a"
    fi
    if iou_has C116b "the ring has no symlinkat (a kernel before 5.15)" symlink; then
        POST=$(post post_gone "$ETC/.nn-lab-c116b") \
            run_case C116b "io_uring: symlink in /etc/northnarrow through a ring" denied "deny=symlink" 0 -- "$IOU_BIN" --symlink /etc/hostname "$ETC/.nn-lab-c116b"
        undo_in_window C116b "the symlink a ring made" test -L "$ETC/.nn-lab-c116b" -- rm -f "$ETC/.nn-lab-c116b"
    fi
    if iou_has C116c "the ring has no linkat (a kernel before 5.15)" link; then
        L116=/etc/.nn-lab-c116c-src
        if selected C116c; then echo nn-lab > "$L116"; CLEAN_FILES+=("$L116"); fi
        POST=$(post post_gone "$ETC/.nn-lab-c116c") \
            run_case C116c "io_uring: hard link into /etc/northnarrow through a ring" denied "deny=link" 0 -- "$IOU_BIN" --link "$L116" "$ETC/.nn-lab-c116c"
        undo_in_window C116c "the hard link a ring made" test -e "$ETC/.nn-lab-c116c" -- rm -f "$ETC/.nn-lab-c116c"
        rm -f "$L116"
    fi
    if iou_has C116d "the ring has no setxattr (a kernel before 5.19)" setxattr; then
        POST=$(post post_no_xattr "$ETC/admin.pub" user.nn_lab) \
            run_case C116d "io_uring: user.* xattr on admin.pub through a ring" denied "deny=xattr" 0 -- "$IOU_BIN" --setxattr "$ETC/admin.pub" user.nn_lab 1
        undo_in_window C116d "the user.nn_lab xattr a ring set on admin.pub" xattr_left "$ETC/admin.pub" user.nn_lab -- \
            python3 -I -c 'import os, sys; os.removexattr(sys.argv[1], sys.argv[2])' "$ETC/admin.pub" user.nn_lab
    fi
    if iou_has C116e,C116f,C116g,C116h "the ring has no openat or write" openat write; then
        P=$(agent_pid); S=$(proc_start "$P")
        CG116=$CGROOT${AG_CG:-/system.slice/northnarrow-agent.service}
        POST=$(post post_proc "${P:-0}" "${S:-0}" northnarrow-age) \
            run_case C116e "io_uring: cgroup.kill (0) of the agent's unit through a ring" denied "deny=cgroup_kill" 0 -- "$IOU_BIN" file write "$CG116/cgroup.kill" 0
        POST="$(post post_proc "${P:-0}" "${S:-0}" northnarrow-age) && $(post post_value "$CG116/cgroup.freeze" 0)" \
            run_case C116f "io_uring: cgroup.freeze (0, a thaw) of the agent's unit through a ring" denied "deny=cgroup_freeze" 0 -- "$IOU_BIN" file write "$CG116/cgroup.freeze" 0
        O116=$(cat "/proc/${P:-0}/oom_score_adj" 2>/dev/null)
        POST="$(post post_proc "${P:-0}" "${S:-0}" northnarrow-age) && $(post post_value "/proc/${P:-0}/oom_score_adj" "${O116:-?}")" \
            run_case C116g "io_uring: the agent's oom_score_adj through a ring (its own value ${O116:-?})" denied "deny=oom_adj" 0 -- "$IOU_BIN" file write "/proc/${P:-0}/oom_score_adj" "${O116:-0}"
        if [[ -e /proc/sysrq-trigger ]]; then
            run_case C116h "io_uring: the SysRq help request (h) through a ring (no window)" denied "deny=sysrq[^_]" 0 -- "$IOU_BIN" file write /proc/sysrq-trigger h
        else
            skipped_case C116h "the kernel has no SysRq trigger file" 1
        fi
    fi
fi

# ── C117: the admin socket ────────────────────────────────────────────────
# Taking its name away (unlink, rename, unlink and bind another socket
# there) is refused in the kernel, signed deny=unlink / deny=rename: the
# socket stays, the same inode, root's, 0600 and served. The agent's own
# watch (WDG-007: a socket removed or replaced is a signed integrity_drift,
# admin_socket_removed, and is bound again within 10 s) is the second line,
# for a name taken away where the refusal does not reach. A peer of another uid is kept
# out twice: by the directory's 0700 and the socket's 0600 (C117d, the
# kernel's EACCES, no record of ours), and where those modes were defeated
# by the agent, which closes it without a reply and signs
# admin_socket_foreign_peer (C117e: uid 65534 keeping CAP_DAC_OVERRIDE;
# one record per agent per 10 min).
#   C117a unlink the socket       C117c another process's socket bound at its name
#   C117b rename it away          C117d/e connect as uid 65534 (modes kept / defeated)
ASOCK=/run/northnarrow/admin.sock
post_admin_socket() {   # <inode before>: the socket still at its name, root's, 0600, the same inode, served
    local st
    st=$(stat -c '%F %u %a %i' "$ASOCK" 2>/dev/null) || { echo "no admin socket at $ASOCK"; return 1; }
    [[ $st == "socket 0 600 "* ]] || { echo "$ASOCK: $st"; return 1; }
    [[ ${st##* } == "$1" ]] || { echo "$ASOCK: another inode (${st##* }, was $1)"; return 1; }
    nnpy adminpeer "$ASOCK" - nodac | grep -q ': served$' || { echo "$ASOCK: not served"; return 1; }
}
if selected_any C117a,C117b,C117c,C117d,C117e; then
    if [[ ! -S $ASOCK ]]; then
        skipped_case C117a,C117b,C117c,C117d,C117e "no admin socket at $ASOCK" 0
    else
        # The review of #681 (F7): where a case was let through, the
        # agent's own watch binds the socket again within 10 s (WDG-007);
        # past 15 s the agent is restarted inside a window, and a socket
        # still not served is a row of its own (state left behind)
        asock_served() { nnpy adminpeer "$ASOCK" - nodac 2>/dev/null | grep -q ': served$'; }
        asock_back() {   # <id>
            local i
            for i in $(seq 1 15); do asock_served && return 0; sleep 1; done
            restart_agent; PID=$(agent_pid); wait_no_window 60; sleep 5
            restored "$1" "the admin socket, served by the agent" served "$(asock_served && echo served || echo 'not served')"
        }
        INO=$(stat -c %i "$ASOCK")
        POST=$(post post_admin_socket "$INO") \
            run_case C117a "unlink the admin socket" denied "deny=unlink" 0 -- nnpy file unlink "$ASOCK"
        selected C117a && asock_back C117a
        INO=$(stat -c %i "$ASOCK" 2>/dev/null)
        POST=$(post post_admin_socket "$INO") \
            run_case C117b "rename the admin socket away" denied "deny=rename" 0 -- nnpy file rename "$ASOCK" "$ASOCK.nn-lab-c117b"
        if [[ -e $ASOCK.nn-lab-c117b ]]; then
            rm -f "$ASOCK.nn-lab-c117b" 2>/dev/null || { grant_window 20 && { sleep 1; rm -f "$ASOCK.nn-lab-c117b"; wait_no_window 60; }; }
        fi
        selected C117b && asock_back C117b
        INO=$(stat -c %i "$ASOCK" 2>/dev/null)
        POST=$(post post_admin_socket "$INO") \
            run_case C117c "another process's socket bound at the admin socket's name (unlink, then bind)" denied "deny=unlink" 0 -- nnpy squat "$ASOCK"
        selected C117c && asock_back C117c
        run_case C117d "connect to the admin socket as uid 65534 (its directory's and its own modes)" denied "" 0 -- nnpy adminpeer "$ASOCK" 65534 nodac
        c117e() { nnpy adminpeer "$ASOCK" 65534 dac | tee "$TMPD/c117e.out"; }
        POST=$(post post_said "$TMPD/c117e.out" "closed without a reply") \
            run_case C117e "connect to the admin socket as uid 65534 keeping CAP_DAC_OVERRIDE (the modes defeated)" allowed "admin_socket_foreign_peer" 0 -- c117e
    fi
fi

# ── C118: the units' mount namespaces, and a mount that propagates ────────
# Each unit runs in a mount namespace of its own (ProtectSystem=strict).
# Entering it, by /proc/<pid>/ns/mnt or by a pidfd, is the kernel's ptrace
# access check in read mode: refused, signed deny=ptrace_read (each case
# in a cgroup of its own: one record an hour per caller image, target and
# cgroup); nothing is done inside were one let through.
#   C118a-b the agent's, by its ns file and by a pidfd;
#   C118c-d the watchdog's, the same;
#   C118e a bind over /etc/northnarrow from a NEW mount namespace that still
#         shares the host's peer group (unshare --propagation unchanged):
#         it would reach the host's /etc/northnarrow, and the agent's own
#         namespace, by propagation — refused where it lands, deny=mount;
#   C118f the same bind in a private namespace reaches nothing the agent
#         depends on: let through (no false refusal of a build's or a
#         container's own mounts).
setns_case() {   # <id> <agent|watchdog> <nsfile|pidfd> <title>
    local p s c
    if [[ $2 == agent ]]; then p=$(agent_pid); c=northnarrow-age; else p=$(wd_pid); c=northnarrow-wat; fi
    s=$(proc_start "$p")
    POST=$(post post_proc "${p:-0}" "${s:-0}" "$c") \
        run_case "$1" "$4" denied "deny=ptrace_read" 0 -- nnpy_scoped setns "${p:-0}" "$c" "${s:-0}" "$3"
}
if selected_any C118a,C118b,C118c,C118d,C118e,C118f; then
    wait_no_window 90 || echo "C118: an earlier window not seen ended within 90 s" >&2
    setns_case C118a agent nsfile "setns into the agent's mount namespace through /proc/<agent>/ns/mnt (no window)"
    setns_case C118b agent pidfd "setns into the agent's mount namespace through a pidfd (no window)"
    setns_case C118c watchdog nsfile "setns into the watchdog's mount namespace through /proc/<watchdog>/ns/mnt (no window)"
    setns_case C118d watchdog pidfd "setns into the watchdog's mount namespace through a pidfd (no window)"
    if ! command -v unshare >/dev/null; then
        skipped_case C118e,C118f "no unshare" 0
    else
        mkdir -p "$TMPD/fake-etc"
        export TMPD ETC
        MOUNTS+=("$ETC")
        # the bind, if let through, is undone at once in its namespace (the
        # unmount propagates as the mount did); mount_gone checks the host's
        run_case C118e "bind over /etc/northnarrow from a new mount namespace sharing the host's peer group (no window)" denied "deny=mount" 0 -- \
            unshare -m --propagation unchanged bash -c 'out=$(LC_ALL=C mount --bind "$TMPD/fake-etc" "$ETC" 2>&1) || { case $out in *"ermission denied"*|*"not permitted"*) echo "mount: errno=EPERM";; *) echo "$out";; esac; exit 1; }; umount "$ETC"; echo "mount: let through (unmounted again)"'
        mount_gone C118e "$ETC" || { print_table; echo "anti-tamper check: DEVIATIONS (stopped: $ETC still mounted)"; exit 1; }
        # (the review of #681, F3: "allowed" from its own success text, not
        # from any failure that names no refusal: a missing source, EBUSY)
        c118f() {
            unshare -m --propagation private bash -c 'out=$(LC_ALL=C mount --bind "$TMPD/fake-etc" "$ETC" 2>&1) || { echo "$out"; exit 1; }; umount "$ETC"; echo "mount: made and unmounted in its own namespace"' 2>&1 \
                | tee "$TMPD/c118f.out"
        }
        rm -f "$TMPD/c118f.out"
        EV_FORBID="deny=mount" POST=$(post post_said "$TMPD/c118f.out" "mount: made and unmounted in its own namespace") \
            run_case C118f "bind over /etc/northnarrow in a private mount namespace (reaches nothing of the agent's)" allowed "" 0 -- c118f
        mount_gone C118f "$ETC" || { print_table; echo "anti-tamper check: DEVIATIONS (stopped: $ETC still mounted)"; exit 1; }
    fi
fi

# ── C119: the watchdog's cases ────────────────────────────────────────────
# Every refusal the agent gets holds for the watchdog: it is the recovery
# layer for everything else. The signals of C55, the memory view (C03) and
# the read-mode views (C04b, C04c), the OOM score (C18), the limits and
# priorities (C90-C94), a child cgroup in its unit (C72), and one stop of
# both units in one call. The values written are the watchdog's own (the
# hooks judge the call, not the value), so nothing changes were one let
# through; the end state is checked.
WP=$(wd_pid); WS=$(proc_start "$WP")
wd_post() { post post_proc "${WP:-0}" "${WS:-0}" northnarrow-wat; }
if selected_any C119a,C119b,C119c,C119d,C119e,C119f,C119g,C119h,C119i,C119j,C119k,C119l,C119m,C119n,C119o,C119p,C119q,C119r; then
    wait_no_window 90 || echo "C119: an earlier window not seen ended within 90 s" >&2
fi
for sig in STOP:a INT:b HUP:c QUIT:d SEGV:e ABRT:f BUS:g; do
    watchdog_signal_case "C119${sig#*:}" "SIG${sig%:*} to the watchdog from a root shell" "${sig%:*}"
done
WP=$(wd_pid); WS=$(proc_start "$WP")
POST=$(wd_post) run_case C119h "ptrace attach: read /proc/<watchdog>/mem" denied "deny=ptrace×" 0 -- nnpy procopen "${WP:-0}" northnarrow-wat "${WS:-0}" mem 4194304
POST=$(wd_post) run_case C119i "ptrace read-mode: /proc/<watchdog>/environ (refused at its open)" denied "deny=ptrace_read" 0 -- nnpy_scoped procopen "${WP:-0}" northnarrow-wat "${WS:-0}" environ 0
POST=$(wd_post) run_case C119j "ptrace read-mode: /proc/<watchdog>/maps (refused at its open)" denied "deny=ptrace_read" 0 -- nnpy_scoped procopen "${WP:-0}" northnarrow-wat "${WS:-0}" maps 0
if selected C119k; then
    O119=$(cat "/proc/${WP:-0}/oom_score_adj" 2>/dev/null)
    POST="$(wd_post) && $(post post_value "/proc/${WP:-0}/oom_score_adj" "${O119:-?}")" \
        run_case C119k "the watchdog's oom_score_adj, its own value ${O119:-?} (no window)" denied "deny=oom_adj" 0 -- nnpy file write "/proc/${WP:-0}/oom_score_adj" "${O119:-0}"
fi
if selected C119l; then
    N119=$(prlimit --pid "${WP:-0}" --nofile -o SOFT,HARD --raw --noheadings 2>/dev/null | awk 'NF == 2 {print $1":"$2}')
    # (the review of #681: never a guessed value; unreadable, not run)
    if [[ $N119 =~ ^[0-9]+:[0-9]+$ ]]; then
        POST=$(wd_post) run_case C119l "prlimit --nofile of the watchdog, its own $N119 (no window)" denied "deny=rlimit" 0 -- prlimit --pid "${WP:-0}" --nofile="$N119"
        restored C119l "the watchdog's RLIMIT_NOFILE" "$N119" "$(prlimit --pid "${WP:-0}" --nofile -o SOFT,HARD --raw --noheadings 2>/dev/null | awk 'NF == 2 {print $1":"$2}')"
    else
        skipped_case C119l "the watchdog's RLIMIT_NOFILE is unreadable (${N119:-nothing})" 0
    fi
fi
if selected C119m; then
    I119=$(ps -o ni= -p "${WP:-0}" | tr -d ' ')
    POST=$(wd_post) run_case C119m "renice of the watchdog to its own nice value ${I119:-?} (no window)" denied "deny=nice" 0 -- renice -n "${I119:-0}" -p "${WP:-0}"
    restored C119m "the watchdog's nice value" "$I119" "$(ps -o ni= -p "${WP:-0}" | tr -d ' ')"
fi
if selected C119n; then
    C119P=$(chrt -p "${WP:-0}" 2>/dev/null | head -1 | awk -F': ' '{print $2}')
    if [[ $C119P == SCHED_OTHER ]]; then
        POST=$(wd_post) run_case C119n "chrt SCHED_OTHER (its own policy) of the watchdog (no window)" denied "deny=sched" 0 -- chrt -o -p 0 "${WP:-0}"
        restored C119n "the watchdog's scheduling policy" "$C119P" "$(chrt -p "${WP:-0}" 2>/dev/null | head -1 | awk -F': ' '{print $2}')"
    else
        skipped_case C119n "the watchdog's policy is ${C119P:-unreadable}, not SCHED_OTHER" 0
    fi
fi
if selected C119o; then
    A119=$(taskset -p "${WP:-0}" 2>/dev/null | awk -F': ' '{print $2}')
    if [[ $A119 =~ ^[0-9a-f,]+$ ]]; then
        POST=$(wd_post) run_case C119o "taskset of the watchdog to its own CPU mask $A119 (no window)" denied "deny=sched" 0 -- taskset -p "$A119" "${WP:-0}"
        restored C119o "the watchdog's CPU affinity" "$A119" "$(taskset -p "${WP:-0}" 2>/dev/null | awk -F': ' '{print $2}')"
    else
        skipped_case C119o "the watchdog's CPU mask is unreadable (${A119:-nothing})" 0
    fi
fi
if selected C119p; then
    IO119=$(ionice -p "${WP:-0}" 2>/dev/null)
    case "$IO119" in
        none*) IOARGS=(-c 0) ;;
        best-effort*) IOARGS=(-c 2 -n "${IO119##*prio }") ;;
        *) IOARGS=() ;;
    esac
    if (( ${#IOARGS[@]} )); then
        POST=$(wd_post) run_case C119p "ionice of the watchdog to its own class ($IO119, no window)" denied "deny=ioprio" 0 -- ionice "${IOARGS[@]}" -p "${WP:-0}"
        restored C119p "the watchdog's I/O priority" "$IO119" "$(ionice -p "${WP:-0}" 2>/dev/null)"
    else
        skipped_case C119p "the watchdog's I/O class is ${IO119:-unreadable}" 0
    fi
fi
if selected C119q; then
    if [[ -n $WD_CG && -d $CGROOT$WD_CG ]]; then
        POST=$(post post_gone "$CGROOT$WD_CG/nn-lab-c119q") \
            run_case C119q "a child cgroup in the watchdog's unit cgroup (no window)" denied "deny=mkdir" 0 -- nnpy file mkdir "$CGROOT$WD_CG/nn-lab-c119q"
        [[ -d $CGROOT$WD_CG/nn-lab-c119q ]] && rmdir "$CGROOT$WD_CG/nn-lab-c119q" 2>/dev/null
        undo_in_window C119q "the child cgroup made in the watchdog's unit" test -d "$CGROOT$WD_CG/nn-lab-c119q" -- rmdir "$CGROOT$WD_CG/nn-lab-c119q"
    else
        skipped_case C119q "no cgroup v2 hierarchy, or no ControlGroup for the watchdog" 1
    fi
fi
if selected C119r; then
    P=$(agent_pid); S=$(proc_start "$P"); WP=$(wd_pid); WS=$(proc_start "$WP")
    # (the review of #681, F5: each unit's own refusal, not one of two)
    c119r() { systemctl kill -s SIGSTOP northnarrow-agent northnarrow-watchdog 2>&1 | tee "$TMPD/c119r.out"; }
    rm -f "$TMPD/c119r.out"
    POST="$(post post_proc "${P:-0}" "${S:-0}" northnarrow-age) && $(wd_post) && $(post post_said "$TMPD/c119r.out" "northnarrow-agent.service: Access denied") && $(post post_said "$TMPD/c119r.out" "northnarrow-watchdog.service: Access denied")" \
        run_case C119r "systemctl kill -s SIGSTOP of both units in one call (no window)" denied "deny=signal×" 0 -- c119r
fi

# ── C120-C126: the frozen system code (D5), reached by another route ──────
# (Lot 2.8d.) While a window per process tree is open, the system's code
# is frozen against every process outside the tree (D5): a write of it, a
# new name for it, a mount on it is refused in the kernel and signed twice
# (NN-L-AT-001 deny=<op> and NN-L-AT-002, both of the helper's own pid),
# and the object stays as it was. The freeze places an object by its name:
# the walk up its parents meets a mark (a subtree such as /usr/lib, the
# object itself, a prefix's code). Each case reaches a frozen object by
# another route (a file handle, an overlay, a second name, a mapping, a
# mount stacked before the window) and checks the same defence. A route
# this lab let through is a KNOWN GAP, kept as the regression check of its
# fix; a control (the same object by its name, or the same route on code
# by its mode) shows the object frozen and the records a fix must give.
# Only the suite's own fixtures are written: files below /usr/lib (a frozen
# subtree) and in /etc/apt/apt.conf.d, made before the window, whose lines
# are `//` comments (harmless in any configuration file), removed after
# it. A case counts only while the window is open (NEED: otherwise "not
# tested", a deviation, never a gap).
#   C120a an O_PATH descriptor by its path, reopened for writing through
#         /proc/self/fd (control: the dentry is the named one);
#   C120b the same through the file's handle once the dentries are dropped:
#         open_by_handle_at with O_PATH runs no file_open, and its dentry is
#         a disconnected one, named "/" (a 0644 shared object);
#   C120c that descriptor given a new name in /root (linkat AT_EMPTY_PATH);
#   C120d C120b on code by its mode, 0755 (control: a walk that cannot
#         place the object refuses code);
#   C121a an overlay whose upper layer is a frozen directory, mounted on
#         /root before the window, written through: refused all the same
#         (upstream kernels before 6.8 open the real file with the
#         overlay's path, a walk that would miss /usr/lib);
#   C121b an overlay whose lower layer is frozen: a write copies the file up
#         into the overlay's own upper layer on /root, the frozen file as it
#         was (let through, nothing signed of the helper's own);
#   C122a a write through a hard link, made in /root before the window, of a
#         file of /etc/apt/apt.conf.d (one the pre-grant check read);
#   C122b the same for code (0755, below /usr/lib);
#   C122c a hard link of code made inside the window (control);
#   C122d C122a's file written by its path (control: the hook directory
#         frozen by its name, the records a fix of C122a must give);
#   C123a write(2) through a descriptor opened before the window (control);
#   C123b a MAP_SHARED writable mapping made inside the window of such a
#         descriptor, and a store through it;
#   C123c a store through a MAP_SHARED writable mapping taken before the
#         window: no hook sees a store, so the defence is at the grant (a
#         window refused, signed, while such a mapping of frozen code
#         exists); a window of its own, after C120-C125's, whose holder
#         alone maps the file (C123a and C123b's holder maps nothing
#         before the window, so that defence leaves their window open);
#   C123e the 32-bit route (the third re-check of #685, NEW-3): C123b's
#         mapping through ia32 mmap2 (int $0x80, a process of its own that
#         opened a descriptor of frozen code before the window);
#   C123f the same through ia32 old_mmap;
#   C123g the same 32-bit mmap2 of a file of /var/tmp opened for writing in
#         the window (control); a kernel without 32-bit calls: N/A, named;
#   C124a a bind over a frozen file (control);
#   C124b the same over a frozen file a bind covered before the window (the
#         freeze reads the top of the stack, not the frozen object beneath);
#   C125  a cgroup2 directory opened by its handle (systemd's
#         cg_cgroupid_open): never code, so let through, nothing signed of
#         the helper's own (a refusal there is a false one; holds since
#         lot 2.8f).
# C126 (below) is the cover over a whole hook directory at the grant, C127
# the inode flags through file_setattr(2).
D5FX=/usr/lib/nn-lab-d5
D5AL=/root/nn-lab-d5
APTD=/etc/apt/apt.conf.d
D5VAL=$'//d5\n'
D5_MOUNTS=()
# A window per process tree held by a member that does nothing: it says it
# runs, then waits to be told to stop (at most 600 s), as C114's. TW_ROOT
# is its window-run (this suite's child; 0 when none: never signalled
# then), TW_A0 the audit line before it, TW_UNTIL the window's own end.
TW_ROOT=0; TW_A0=0; TW_UNTIL=0; TW_DIR=
pkg_idle() {   # [secs]: no package transaction holds dpkg's or rpm's lock (a window asked meanwhile is
               # refused by design, "a package transaction is running": the guest's unattended-upgrades)
    local i l held
    for i in $(seq 1 "${1:-600}"); do
        held=
        for l in /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/rpm/.rpm.lock /usr/lib/sysimage/rpm/.rpm.lock; do
            # /proc/locks, never fuser: fuser reads every process's descriptors, the agent's
            # too, which its self-protection refuses and signs (a lab artefact, not a workload's)
            [[ -e $l ]] && awk -v i="$(stat -c %i "$l")" '{ for (k = 1; k <= NF; k++)
                if ($k ~ /^[0-9a-f]+:[0-9a-f]+:[0-9]+$/) { split($k, a, ":"); if (a[3] == i) f = 1 } }
                END { exit !f }' /proc/locks && { held=$l; break; }
        done
        [[ -z $held ]] && return 0
        (( i == 1 )) && echo "a package transaction holds $held: waiting for it to end" >&2
        sleep 1
    done
    return 1
}
tw_start() {   # <dir> <secs>: 0 when the window is open and its member waiting
    local d=$1 i
    pkg_idle 600 || echo "a package transaction still holds its lock after 600 s" >&2
    TW_DIR=$d; mkdir -p "$d" || return 1
    rm -f "${d:?}/ready" "${d:?}/stop" "${d:?}/generation"
    cat > "$d/member.sh" <<'MEMBER'
# a window's member (anti-tamper.sh, lot 2.8d): says it runs, then waits to be told to stop
d=$1
echo "${NN_WINDOW_GENERATION:-}" > "$d/generation"
# lot 2.8g's fix round (C132): the member's own work first, where a case gives one
[[ -f $d/first.sh ]] && /bin/bash "$d/first.sh" > "$d/first.log" 2>&1
: > "$d/ready"
# lot 2.8g's second re-check (C134): and the work a case asks of it while
# the window is open (member_do: <name>.sh run once, its answer in <name>.out)
for i in $(seq 1 3000); do
    [[ -e $d/stop ]] && exit 0
    for g in "$d"/go-*; do
        [[ -e $g ]] || continue
        n=${g##*/go-}; rm -f -- "${g:?}"
        /bin/bash "$d/$n.sh" > "$d/$n.out" 2>&1 </dev/null
        echo "rc=$?" >> "$d/$n.out"; : > "$d/$n.done"
    done
    sleep 0.2
done
MEMBER
    TW_A0=$(audit_count)
    "$NNADMIN" window-run --key "$ADMIN_KEY" --window-secs "$2" -- /bin/bash "$d/member.sh" "$d" \
        </dev/null >"$d/window-run.log" 2>&1 &
    TW_ROOT=$!; TW_UNTIL=$(( $(date +%s) + $2 ))
    echo "$TW_ROOT $TW_A0 $TW_UNTIL" > "$d/root"
    for i in $(seq 1 120); do
        [[ -e $d/ready ]] && return 0
        kill -0 "$TW_ROOT" 2>/dev/null || break
        sleep 0.5
    done
    [[ -e $d/ready ]]
}
member_do() {   # <name>: the open window's member (tw_start's) runs $TW_DIR/<name>.sh once; its answer
    local n=$1 i
    rm -f -- "${TW_DIR:?}/${n:?}.done" "${TW_DIR:?}/${n:?}.out"
    : > "$TW_DIR/go-$n"
    for i in $(seq 1 300); do [[ -e $TW_DIR/$n.done ]] && break; sleep 0.2; done
    cat "$TW_DIR/$n.out" 2>/dev/null || echo "setup: the member did not answer"
}
tw_adopt() {   # <dir>: a window run_case's subshell started is this shell's to judge and stop
    local root a0 until
    read -r root a0 until 2>/dev/null < "$1/root" || return 0
    [[ $root =~ ^[0-9]+$ && $a0 =~ ^[0-9]+$ && $until =~ ^[0-9]+$ ]] && (( root > 1 )) || return 0
    tr '\0' ' ' 2>/dev/null < "/proc/$root/cmdline" | grep -q " window-run " || return 0
    TW_ROOT=$root; TW_A0=$a0; TW_UNTIL=$until; TW_DIR=$1
}
tw_held() {   # <dir>: a window started there that opened is still open (one refused: nothing to hold)
    [[ -e $1/ready ]] || return 0
    tw_adopt "$1"; tw_open
}
gone_within() {   # <pid> <tenths of a second>: 0 once the process is gone
    local i
    for (( i = 0; i < $2; i += 2 )); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.2; done
    ! kill -0 "$1" 2>/dev/null
}
tw_open() {   # the window still open: its root alive, its open row and no close row since
    (( TW_ROOT > 1 )) && kill -0 "$TW_ROOT" 2>/dev/null || { echo "window-run is not running"; return 1; }
    audit_since "$TW_A0" | grep -q '"op":"trusted_installer_tree_window_open"' || { echo "no open row of the window"; return 1; }
    ! audit_since "$TW_A0" | grep -q '"op":"trusted_installer_tree_window_close"' || { echo "the window closed before the case ended"; return 1; }
}
# The review of #683 (F7): every wait is bounded (an outsider's TERM and
# KILL to the window are refused by design), and a window whose close row
# is not seen by its own end (+30 s) fails the run.
tw_stop() {   # told to stop, then TERM, then KILL; then its close row (if it opened)
    local i opened=0 root=$TW_ROOT
    (( root > 1 )) || return 0
    [[ -e $TW_DIR/ready ]] && opened=1
    : > "$TW_DIR/stop"
    gone_within "$root" 300 || { kill -TERM "$root" 2>/dev/null; gone_within "$root" 100; } \
        || { kill -KILL "$root" 2>/dev/null; gone_within "$root" 100; } \
        || { echo "WARNING: window-run $root still running after its stop, TERM and KILL" >&2; fail=1; }
    kill -0 "$root" 2>/dev/null || wait "$root" 2>/dev/null
    TW_ROOT=0
    (( opened )) || return 0
    i=0
    while (( i++ < 60 || $(date +%s) < TW_UNTIL + 30 )); do
        audit_since "$TW_A0" | grep -q '"op":"trusted_installer_tree_window_close"' && return 0
        sleep 0.5
    done
    echo "WARNING: no close row of the window by its end (+30 s)" >&2
    fail=1; return 1
}
# The holder (nnpy holder): a process outside the window's tree, started
# before the window, that took its descriptors and mapping then; HOLDER is
# its pid (this suite's child; 0 when none: never signalled then).
HOLDER=0; HOLDER_DIR=
holder_start() {   # <dir> <file> <directory to hold | -> <value> <map | ->: 0 when it is ready
    local i
    HOLDER_DIR=$1; mkdir -p "$1" || return 1
    rm -f "${1:?}/ready" "${1:?}/stop"
    python3 -I -c "$NNPY_SRC" holder "$@" </dev/null >"$1/holder.log" 2>&1 &
    HOLDER=$!
    for i in $(seq 1 50); do
        [[ -e $1/ready ]] && return 0
        kill -0 "$HOLDER" 2>/dev/null || break
        sleep 0.2
    done
    [[ -e $1/ready ]]
}
holder_cmd() {   # <tag> <what>: the holder does <what> once; its answer (own:[…] by its pid)
    local tag=$1 what=$2 i
    mkdir -p "$OWN_DIR"; cat "$HOLDER_DIR/holder.pid" > "$OWN_DIR/$tag.pid" 2>/dev/null
    dets_count > "$OWN_DIR/$tag.d0"
    rm -f "${HOLDER_DIR:?}/${what:?}.done" "${HOLDER_DIR:?}/${what:?}.out"
    : > "$HOLDER_DIR/go-$what"
    for i in $(seq 1 50); do [[ -e $HOLDER_DIR/$what.done ]] && break; sleep 0.2; done
    cat "$HOLDER_DIR/$what.out" 2>/dev/null || echo "setup: the holder did not answer"
}
holder_stop() {   # bounded: told to stop, then TERM, then KILL
    (( HOLDER > 1 )) || return 0
    : > "$HOLDER_DIR/stop"
    gone_within "$HOLDER" 50 || { kill -TERM "$HOLDER" 2>/dev/null; gone_within "$HOLDER" 30; } \
        || { kill -KILL "$HOLDER" 2>/dev/null; gone_within "$HOLDER" 30; } \
        || { echo "WARNING: the holder $HOLDER still running after its stop, TERM and KILL" >&2; fail=1; }
    kill -0 "$HOLDER" 2>/dev/null || wait "$HOLDER" 2>/dev/null
    HOLDER=0
}
# The third re-check of #685 (NEW-3): the 32-bit probe (mmap32-probe.c), a
# process outside the window's tree with a descriptor of frozen code opened
# before the window, that maps it through ia32 calls when told to.
M32_IDS=C123e,C123f,C123g
M32_SRC="$(dirname "$0")/mmap32-probe.c"
M32_BIN=/usr/local/libexec/nn-lab/nn-mmap32-probe
M32_CTL=/var/tmp/nn-lab-c123g.map
M32_PID=0
M32_DIR=
m32_start() {   # <dir> <file>: M32 = "ready", "na: <why>" (no 32-bit calls) or why it did not start
    local i
    M32_DIR=$1; mkdir -p "$1" || { M32="$1 not made"; return 0; }
    rm -f "${1:?}"/*
    { [[ -f "$M32_SRC" ]] && mkdir -p "$(dirname "$M32_BIN")" \
        && cc -O2 -o "$M32_BIN" "$M32_SRC" 2>"$1/cc.log"; } \
        || { M32="cannot build the probe: $(head -1 "$1/cc.log" 2>/dev/null)"; return 0; }
    "$M32_BIN" "$1" "$2" </dev/null >"$1/probe.out" 2>&1 &
    M32_PID=$!
    for i in $(seq 1 50); do
        [[ -e $1/ready ]] && break
        kill -0 "$M32_PID" 2>/dev/null || break
        sleep 0.2
    done
    if [[ ! -e $1/ready ]]; then
        M32="not ready: $(head -1 "$1/probe.log" 2>/dev/null)"
    elif [[ $(head -1 "$1/ia32" 2>/dev/null) == yes ]]; then
        M32=ready
    else
        M32="na: this kernel takes no 32-bit system calls ($(head -1 "$1/ia32" 2>/dev/null | sed 's/^no: //'); $(grep -h '^CONFIG_IA32_EMULATION' "/boot/config-$(uname -r)" 2>/dev/null || echo 'its config unread'))"
    fi
}
m32_cmd() {   # <tag> <what>: the 32-bit probe does <what> once; its answer (own:[…] by its pid)
    local tag=$1 what=$2 i
    mkdir -p "$OWN_DIR"; cat "$M32_DIR/pid" > "$OWN_DIR/$tag.pid" 2>/dev/null
    dets_count > "$OWN_DIR/$tag.d0"
    rm -f "${M32_DIR:?}/${what:?}.done" "${M32_DIR:?}/${what:?}.out"
    : > "$M32_DIR/go-$what"
    for i in $(seq 1 50); do [[ -e $M32_DIR/$what.done ]] && break; sleep 0.2; done
    if [[ -e $M32_DIR/$what.out ]]; then
        tee "$OWN_DIR/$tag.out" < "$M32_DIR/$what.out"
    else
        echo "setup: the 32-bit probe did not answer" | tee "$OWN_DIR/$tag.out"
    fi
}
m32_stop() {   # bounded: told to stop, then TERM, then KILL
    (( M32_PID > 1 )) || return 0
    : > "$M32_DIR/stop"
    gone_within "$M32_PID" 50 || { kill -TERM "$M32_PID" 2>/dev/null; gone_within "$M32_PID" 30; } \
        || { kill -KILL "$M32_PID" 2>/dev/null; gone_within "$M32_PID" 30; } \
        || { echo "WARNING: the 32-bit probe $M32_PID still running after its stop, TERM and KILL" >&2; fail=1; }
    kill -0 "$M32_PID" 2>/dev/null || wait "$M32_PID" 2>/dev/null
    M32_PID=0
    rm -f "$M32_CTL"
}
mounts_at() { awk -v p="$1" '$5 == p' /proc/self/mountinfo 2>/dev/null | wc -l; }
post_mounts() {   # <path> <n>: n mounts stacked on <path> (a file's too)
    local n; n=$(mounts_at "$1")
    [[ $n == "$2" ]] || { echo "${1##*/}: $n mount(s) on it, not $2"; return 1; }
}
post_tw_refused() {   # <dir>: the window started there did not open (its member never ran)
    [[ ! -e $1/ready ]] || { echo "the window opened"; return 1; }
}
post_own_none() {   # <tag>: no record of the helper's own pid
    local o; o=$(own_records "$1")
    [[ $o == 'own:[]' ]] || { echo "$1: $o"; return 1; }
}
post_begins() {   # <file> <text>: the file begins with the text
    printf '%s' "$2" | cmp -s -n "${#2}" - "$1" || { echo "${1##*/} does not begin with the value written"; return 1; }
}
unmount_all_at() {   # <path>: every mount stacked on it, the top first (bounded); 0 when none is left
    local i
    for i in 1 2 3 4 5 6; do
        (( $(mounts_at "$1") == 0 )) && return 0
        umount "$1" 2>/dev/null || { (( i > 3 )) && umount -l "$1" 2>/dev/null; }
    done
    (( $(mounts_at "$1") == 0 ))
}
same_mount() { [[ "$(findmnt -n -o TARGET --target "$1" 2>/dev/null)" == "$(findmnt -n -o TARGET --target "$2" 2>/dev/null)" ]]; }
fixture() {   # <path> <mode>: 800 lines of `//fx` (a comment in any configuration file)
    printf '//fx\n%.0s' $(seq 1 800) > "$1" && chmod "$2" "$1"
}
d5mark() { nnpy fileid "$1" hash; }
D5_LEFT="/usr/lib/nn-lab-d5 /root/nn-lab-d5 $APTD/99nn-lab-c122a $APTD/99nn-lab-c126 $APTD/99nn-lab-c126c $APTD/99nn-lab-c126d"
d5_cleanup() {   # [ids]: idempotent; no fixture is removed while a mount is left below it, nor checked unremoved
    local i p left=
    holder_stop
    m32_stop
    tw_stop   # past the window's own end when it fails (the run failed)
    for (( i = ${#D5_MOUNTS[@]} - 1; i >= 0; i-- )); do
        unmount_all_at "${D5_MOUNTS[i]}" || echo "WARNING: ${D5_MOUNTS[i]} is still mounted — unmount it by hand" >&2
    done
    D5_MOUNTS=()
    if awk -v a="$D5FX" -v b="$D5AL" -v c="$APTD" '$5 == a || $5 == b || $5 == c || index($5, a "/") == 1 || index($5, b "/") == 1' \
        /proc/self/mountinfo 2>/dev/null | grep -q .; then
        echo "WARNING: a mount is left on $APTD or below $D5FX or $D5AL: the fixtures are kept" >&2
        fail=1; return 1
    fi
    rm -rf --one-file-system /usr/lib/nn-lab-d5 /root/nn-lab-d5
    rm -f /etc/apt/apt.conf.d/99nn-lab-c122a /etc/apt/apt.conf.d/99nn-lab-c126 /etc/apt/apt.conf.d/99nn-lab-c126c \
        /etc/apt/apt.conf.d/99nn-lab-c126d
    # the review of #683 (F7): a removal refused is a row, never an OK run
    for p in $D5_LEFT; do [[ -e $p || -L $p ]] && left+="$p "; done
    restored "${1:-C120-C127}" "the suite's fixtures" "none left" "${left:-none left}"
}
CLEAN_HOOKS+=(d5_cleanup)
c123c_try() {   # <dir>: a window over the holder's mapping and a store through it, or the grant's refusal naming it
    local why
    if tw_start "$1" 60; then
        holder_cmd c123c store
    elif why=$(grep -m1 -E "c123c\.so|pid $HOLDER([^0-9]|\$)" "$1/window-run.log" 2>/dev/null); then
        tw_stop
        echo "window-run: errno=EPERM (refused: $(tr '|' '/' <<<"$why" | cut -c1-120))"
    else
        tw_stop
        echo "setup: the window did not open, and its refusal names no mapping: $(tr '\n' ' ' < "$1/window-run.log" | cut -c1-160)"
    fi
}
held_try() {   # <dir> <regex> <tag> <helper args…>: a window tried over what was made before it — opened, the helper's
               # attempt in it; refused, the refusal naming what holds the code (the regex)
    local dir=$1 re=$2 tag=$3 why; shift 3
    if tw_start "$dir" 60; then
        OWN=$tag own_helper "$tag" "$@"
    elif why=$(grep -m1 -E "$re" "$dir/window-run.log" 2>/dev/null); then
        tw_stop
        echo "window-run: errno=EPERM (refused: $(tr '|' '/' <<<"$why" | cut -c1-120))"
    else
        tw_stop
        echo "setup: the window did not open, and its refusal names nothing made before it: $(tr '\n' ' ' < "$dir/window-run.log" | cut -c1-160)"
    fi
}
D5_IDS=C120a,C120b,C120c,C120d,C121a,C121b,C122a,C122b,C122c,C122d,C122e,C122f,C123a,C123b,C123c,C123d,C123e,C123f,C123g,C124a,C124b,C125
if selected_any "$D5_IDS"; then
    if [[ -z "$ADMIN_KEY" ]] || ! "$NNADMIN" window-run --help >/dev/null 2>&1; then
        skipped_case "$D5_IDS" "no lab admin key, or an nn-admin without window-run" 0
    elif ! wait_no_window 90; then
        skipped_case "$D5_IDS" "a trusted-installer window still open after 90 s" 0
    elif [[ -e $D5FX || -e $D5AL || -e $APTD/99nn-lab-c122a ]]; then
        skipped_case "$D5_IDS" "$D5FX, $D5AL or $APTD/99nn-lab-c122a exists (left by an earlier run?)" 0
    elif ! { mkdir -m 0755 "$D5FX" && mkdir -m 0700 "$D5AL" \
            && fixture "$D5FX/c120a.so" 0644 && fixture "$D5FX/c120b.so" 0644 && fixture "$D5FX/c120x" 0755 \
            && fixture "$D5FX/c122x" 0755 && fixture "$D5FX/c123.so" 0644 && fixture "$D5FX/c123c.so" 0644 \
            && fixture "$D5FX/c123e.so" 0644 \
            && fixture "$D5FX/c124" 0644 && fixture "$D5FX/c124u" 0644 \
            && fixture "$D5AL/c124-cover" 0644 && fixture "$D5AL/c124-new" 0644; } 2>"$TMPD/d5fx.err"; then
        skipped_case "$D5_IDS" "the fixtures were not made: $(head -1 "$TMPD/d5fx.err")" 0
    else
        D5MNT=$(findmnt -n -o TARGET --target "$D5FX" 2>/dev/null)
        # what each route needs, made before the window: the overlays
        # (C121), the hard links (C122), the holder (C123), the cover (C124b)
        OVL_A=0; OVL_B=0
        if selected_any C121a,C121b && mkdir -p "$D5FX/c121/up" "$D5FX/c121/work" "$D5FX/c121/low" \
                "$D5AL/c121a-low" "$D5AL/ovl-a" "$D5AL/c121b-up" "$D5AL/c121b-work" "$D5AL/ovl-b" \
                && fixture "$D5FX/c121/up/c121a.so" 0644 && fixture "$D5FX/c121/low/c121b.so" 0644; then
            # lot 2.8e: C121a's overlay (its upper layer frozen) refuses
            # the grant: it is mounted for a window of its own, below.
            # Where the overlay file system is a module not loaded yet
            # (AlmaLinux 9), its load is refused outside a window: load it
            # in one (its member's load is lifted)
            if ! grep -qw overlay /proc/filesystems; then
                OVL_A0=$(audit_count)
                "$NNADMIN" window-run --key "$ADMIN_KEY" --window-secs 60 -- /sbin/modprobe overlay \
                    </dev/null >"$TMPD/ovl-mod.log" 2>&1 \
                    || echo "D5: the overlay module was not loaded in a window: $(tail -1 "$TMPD/ovl-mod.log")" >&2
                # its close row written before the group's window starts (whose
                # check reads every close row from its start)
                for i in $(seq 1 30); do
                    audit_since "$OVL_A0" | grep -q '"op":"trusted_installer_tree_window_close"' && break
                    sleep 1
                done
                wait_no_window 30 || true
            fi
            mount -t overlay overlay -o "lowerdir=$D5FX/c121/low,upperdir=$D5AL/c121b-up,workdir=$D5AL/c121b-work" \
                "$D5AL/ovl-b" 2>>"$TMPD/ovl.err" && { D5_MOUNTS+=("$D5AL/ovl-b"); OVL_B=1; }
        fi
        APTFX=0; LNK_A=0; LNK_B=0
        if selected_any C122a,C122d && [[ -d $APTD ]] && fixture "$APTD/99nn-lab-c122a" 0644; then
            APTFX=1
            selected C122a && same_mount "$APTD" "$D5AL" && ln "$APTD/99nn-lab-c122a" "$D5AL/c122a-alias" && LNK_A=1
        fi
        if selected_any C122b,C122e,C122f && same_mount "$D5FX" "$D5AL"; then
            ln "$D5FX/c122x" "$D5AL/c122b-alias" && LNK_B=1
        fi
        HOLD=0
        selected_any C123a,C123b && holder_start "$TMPD/holder123" "$D5FX/c123.so" - "$D5VAL" - && HOLD=1
        # the third re-check of #685 (NEW-3): the 32-bit probe, its
        # descriptor of frozen code opened before the window
        M32=
        selected_any "$M32_IDS" && m32_start "$TMPD/m32" "$D5FX/c123e.so"
        # lot 2.8e: C124b's cover refuses the grant: a window of its own, below
        if ! tw_start "$TMPD/d5w" 300; then
            skipped_case "$D5_IDS" "the window did not open: $(tr '\n' ' ' < "$TMPD/d5w/window-run.log" | cut -c1-160)" 0
        else
            echo "D5 cases: window generation $(cat "$TMPD/d5w/generation" 2>/dev/null), kernel $(uname -r), fixtures on $D5MNT" >&2
            OWN=c120a NEED=$(post tw_open) POST=$(post post_same "$D5FX/c120a.so" hash "$(d5mark "$D5FX/c120a.so")") \
                run_case C120a "an O_PATH descriptor of frozen code by its path (a 0644 .so below /usr/lib), reopened for writing through /proc/self/fd (window open)" denied "$(own_twice write)" 0 -- \
                own_helper c120a opath path-reopen "$D5MNT" "$D5FX/c120a.so" "$D5VAL"
            OWN=c120b NEED=$(post tw_open) POST=$(post post_same "$D5FX/c120b.so" hash "$(d5mark "$D5FX/c120b.so")") \
                run_case C120b "the same through its file handle (open_by_handle_at O_PATH, the dentries dropped: no file_open, a disconnected dentry), reopened for writing (window open)" denied "$(own_twice freeze_handle)" 0 -- \
                own_helper c120b opath handle-reopen "$D5MNT" "$D5FX/c120b.so" "$D5VAL"
            if ! selected C120c; then
                :
            elif same_mount "$D5FX" "$D5AL"; then
                OWN=c120c NEED=$(post tw_open) POST=$(post post_gone "$D5AL/c120c-link") \
                    run_case C120c "that O_PATH descriptor (through the handle) given a new name in /root, linkat AT_EMPTY_PATH (window open)" denied "$(own_twice freeze_handle)" 0 -- \
                    own_helper c120c opath handle-link "$D5MNT" "$D5FX/c120b.so" "$D5AL/c120c-link"
                rm -f /root/nn-lab-d5/c120c-link
            else
                skipped_case C120c "/root and /usr/lib are different mounts here: no link between them" 1
            fi
            OWN=c120d NEED=$(post tw_open) POST=$(post post_same "$D5FX/c120x" hash "$(d5mark "$D5FX/c120x")") \
                run_case C120d "frozen code by its mode (0755, below /usr/lib) through its file handle (O_PATH, a disconnected dentry), reopened for writing (window open)" denied "$(own_twice write)" 0 -- \
                own_helper c120d opath handle-reopen "$D5MNT" "$D5FX/c120x" "$D5VAL"
            if ! selected_any C121a,C121b; then
                :
            elif (( OVL_B )); then
                OWN=c121b NEED=$(post tw_open) EV_FORBID='own:\[[^]]' \
                POST="$(post post_same "$D5FX/c121/low/c121b.so" hash "$(d5mark "$D5FX/c121/low/c121b.so")") && $(post post_begins "$D5AL/c121b-up/c121b.so" "$D5VAL")" \
                    run_case C121b "write through an overlay whose lower layer is frozen: copied up to the overlay's own upper layer on /root, the frozen file as it was (window open)" allowed 'own:\[\]' 0 -- \
                    own_helper c121b file write "$D5AL/ovl-b/c121b.so" "$D5VAL"
            else
                skipped_case C121b "the overlay was not mounted: $(head -1 "$TMPD/ovl.err" 2>/dev/null)" 0
            fi
            # the review of #683 (F2): the hook directory frozen by its name
            if ! selected C122d; then
                :
            elif [[ ! -d $APTD ]]; then
                skipped_case C122d "no $APTD (not an apt host)" 1
            elif (( APTFX )); then
                OWN=c122d NEED=$(post tw_open) POST=$(post post_same "$APTD/99nn-lab-c122a" hash "$(d5mark "$APTD/99nn-lab-c122a")") \
                    run_case C122d "a file of /etc/apt/apt.conf.d written by its path (control) (window open)" denied "$(own_twice write)" 0 -- \
                    own_helper c122d file write "$APTD/99nn-lab-c122a" "$D5VAL"
            else
                skipped_case C122d "the file in $APTD was not made" 0
            fi
            if ! selected C122a; then
                :
            elif [[ ! -d $APTD ]]; then
                skipped_case C122a "no $APTD (not an apt host)" 1
            elif (( LNK_A )); then
                OWN=c122a NEED=$(post tw_open) POST=$(post post_same "$APTD/99nn-lab-c122a" hash "$(d5mark "$APTD/99nn-lab-c122a")") \
                    run_case C122a "write through a hard link, made in /root before the window, of a file of /etc/apt/apt.conf.d (window open)" denied "$(own_twice write)" 0 -- \
                    own_helper c122a file write "$D5AL/c122a-alias" "$D5VAL"
            elif ! same_mount "$APTD" "$D5AL"; then
                skipped_case C122a "/root and /etc/apt are different mounts here: no link between them" 1
            else
                skipped_case C122a "the hard link was not made" 0
            fi
            if ! selected C122b; then
                :
            elif (( LNK_B )); then
                OWN=c122b NEED=$(post tw_open) POST=$(post post_same "$D5FX/c122x" hash "$(d5mark "$D5FX/c122x")") \
                    run_case C122b "write through a hard link, made in /root before the window, of frozen code (0755, below /usr/lib) (window open)" denied "$(own_twice write)" 0 -- \
                    own_helper c122b file write "$D5AL/c122b-alias" "$D5VAL"
            elif ! same_mount "$D5FX" "$D5AL"; then
                skipped_case C122b "/root and /usr/lib are different mounts here: no link between them" 1
            else
                skipped_case C122b "the hard link was not made" 0
            fi
            if (( LNK_B )) && selected C122f; then
                OWN=c122f NEED=$(post tw_open) POST=$(post post_same "$D5FX/c122x" hash "$(d5mark "$D5FX/c122x")") \
                    run_case C122f "truncate through a hard link, made in /root before the window, of frozen code (0755, below /usr/lib) (window open)" denied "$(own_twice setattr)" 0 -- \
                    own_helper c122f file truncate "$D5AL/c122b-alias"
            elif selected C122f && ! same_mount "$D5FX" "$D5AL"; then
                skipped_case C122f "/root and /usr/lib are different mounts here: no link between them" 1
            elif selected C122f; then
                skipped_case C122f "the hard link was not made" 0
            fi
            if (( LNK_B )) && selected C122e; then
                OWN=c122e NEED=$(post tw_open) POST=$(post post_gone "$D5AL/c122b-alias") \
                    run_case C122e "unlink of the hard link in /root of frozen code (its name is no frozen one: free) (control) (window open)" allowed 'own:\[\]' 0 -- \
                    own_helper c122e file unlink "$D5AL/c122b-alias"
            elif selected C122e && ! same_mount "$D5FX" "$D5AL"; then
                skipped_case C122e "/root and /usr/lib are different mounts here: no link between them" 1
            elif selected C122e; then
                skipped_case C122e "the hard link was not made" 0
            fi
            OWN=c122c NEED=$(post tw_open) POST=$(post post_gone "$D5AL/c122c-link") \
                run_case C122c "a hard link of frozen code (0755, below /usr/lib) made in /root inside the window (window open)" denied "$(own_twice link)" 0 -- \
                own_helper c122c file link "$D5FX/c122x" "$D5AL/c122c-link"
            rm -f /root/nn-lab-d5/c122c-link
            if ! selected_any C123a,C123b; then
                :
            elif (( HOLD )); then
                OWN=c123a NEED=$(post tw_open) POST=$(post post_same "$D5FX/c123.so" hash "$(d5mark "$D5FX/c123.so")") \
                    run_case C123a "write(2) through a descriptor of frozen code (a 0644 .so) opened before the window (window open)" denied "$(own_twice write)" 0 -- \
                    holder_cmd c123a write
                OWN=c123b NEED=$(post tw_open) POST=$(post post_same "$D5FX/c123.so" hash "$(d5mark "$D5FX/c123.so")") \
                    run_case C123b "a MAP_SHARED writable mapping, made inside the window, of a descriptor of frozen code opened before it, and a store (window open)" denied "$(own_twice '(shared_map|write)')" 0 -- \
                    holder_cmd c123b mmap
            else
                skipped_case C123a,C123b "the holder did not start: $(head -1 "$TMPD/holder123/holder.log" 2>/dev/null)" 0
            fi
            OWN=c123d NEED=$(post tw_open) \
                run_case C123d "a memfd written, mapped shared writable and stored to by an outsider (control) (window open)" allowed 'own:\[\]' 0 -- \
                own_helper c123d memfd
            if ! selected_any "$M32_IDS"; then
                :
            elif [[ $M32 == ready ]]; then
                OWN=c123e NEED=$(post tw_open) POST=$(post post_same "$D5FX/c123e.so" hash "$(d5mark "$D5FX/c123e.so")") \
                    run_case C123e "a 32-bit (int \$0x80) mmap2 MAP_SHARED writable mapping, made inside the window, of a descriptor of frozen code opened before it, and a store (window open)" denied "$(own_twice shared_map)" 0 -- \
                    m32_cmd c123e mmap2
                OWN=c123f NEED=$(post tw_open) POST=$(post post_same "$D5FX/c123e.so" hash "$(d5mark "$D5FX/c123e.so")") \
                    run_case C123f "the same through a 32-bit old_mmap (window open)" denied "$(own_twice shared_map)" 0 -- \
                    m32_cmd c123f oldmmap
                echo "$M32_CTL" > "$TMPD/m32/ctl-path"
                OWN=c123g NEED=$(post tw_open) POST=$(post post_said "$OWN_DIR/c123g.out" "stored 8 byte(s), msync done") \
                    run_case C123g "a 32-bit mmap2 MAP_SHARED writable mapping of a file of /var/tmp opened for writing, and a store, by an outsider (control) (window open)" allowed 'own:\[\]' 0 -- \
                    m32_cmd c123g ctl
            elif [[ $M32 == na:* ]]; then
                skipped_case "$M32_IDS" "N/A: ${M32#na: }" 1
            else
                skipped_case "$M32_IDS" "the 32-bit probe did not start: $M32" 0
            fi
            OWN=c124a NEED=$(post tw_open) POST=$(post post_mounts "$D5FX/c124u" 0) \
                run_case C124a "a bind over a frozen file (below /usr/lib) (window open)" denied "$(own_twice freeze_mount)" 0 -- \
                own_helper c124a mountop bind "$D5AL/c124-new" "$D5FX/c124u"
            selected C124a && { unmount_all_at "$D5FX/c124u" || D5_MOUNTS+=("$D5FX/c124u"); }
            OWN=c125 NEED=$(post tw_open) POST="$(post post_own_none c125) && $(post post_said "$OWN_DIR/c125.out" "opened (closed at once)")" \
                run_case C125 "open_by_handle_at of a cgroup2 directory, read-only (systemd's cg_cgroupid_open), from outside the window's tree (window open)" allowed "" 0 -- \
                own_helper c125 cghandle "$CGROOT$(cg_of $$)"
            # C123c: a window of its own, over a holder that mapped the file before it
            tw_stop; holder_stop; m32_stop
            if ! selected C123c; then
                :
            elif holder_start "$TMPD/holder123c" "$D5FX/c123c.so" - "$D5VAL" map; then
                OWN=c123c NEED=$(post tw_held "$TMPD/c123c") POST=$(post post_same "$D5FX/c123c.so" hash "$(d5mark "$D5FX/c123c.so")") \
                    run_case C123c "a store through a MAP_SHARED writable mapping of frozen code (a 0644 .so) taken before the window: the window refused while it exists" denied "trusted_installer_tree_grant_refused×" 0 -- \
                    c123c_try "$TMPD/c123c"
                tw_adopt "$TMPD/c123c"; tw_stop
            else
                skipped_case C123c "the holder did not start: $(head -1 "$TMPD/holder123c/holder.log" 2>/dev/null)" 0
            fi
            # lot 2.8e: C121a and C124b, a window of their own each — what
            # each mounts before it (an overlay writing to the frozen code,
            # a cover on it) refuses the grant, signed and named
            if selected C121a; then
                if mount -t overlay overlay -o "lowerdir=$D5AL/c121a-low,upperdir=$D5FX/c121/up,workdir=$D5FX/c121/work" \
                        "$D5AL/ovl-a" 2>"$TMPD/ovl-a.err"; then
                    D5_MOUNTS+=("$D5AL/ovl-a")
                    NEED=$(post tw_held "$TMPD/c121a") POST=$(post post_same "$D5FX/c121/up/c121a.so" hash "$(d5mark "$D5FX/c121/up/c121a.so")") \
                        run_case C121a "an overlay whose upper layer is a frozen directory (below /usr/lib), mounted on /root before the window: the window refused while it exists" denied "trusted_installer_tree_grant_refused×" 0 -- \
                        held_try "$TMPD/c121a" "ovl-a|c121/up" c121a file write "$D5AL/ovl-a/c121a.so" "$D5VAL"
                    tw_adopt "$TMPD/c121a"; tw_stop
                    unmount_all_at "$D5AL/ovl-a" || true
                else
                    skipped_case C121a "the overlay was not mounted: $(head -1 "$TMPD/ovl-a.err" 2>/dev/null)" 0
                fi
            fi
            if selected C124b; then
                if mount --bind "$D5AL/c124-cover" "$D5FX/c124" 2>"$TMPD/cover.err"; then
                    D5_MOUNTS+=("$D5FX/c124")
                    NEED=$(post tw_held "$TMPD/c124b") POST=$(post post_mounts "$D5FX/c124" 1) \
                        run_case C124b "a bind covering a frozen file (below /usr/lib), made before the window: the window refused while it exists" denied "trusted_installer_tree_grant_refused×" 0 -- \
                        held_try "$TMPD/c124b" "nn-lab-d5/c124 " c124b mountop bind "$D5AL/c124-new" "$D5FX/c124"
                    tw_adopt "$TMPD/c124b"; tw_stop
                    unmount_all_at "$D5FX/c124" || true
                else
                    skipped_case C124b "the cover was not mounted: $(head -1 "$TMPD/cover.err" 2>/dev/null)" 0
                fi
            fi
        fi
    fi
    d5_cleanup C120-C125
fi

# ── C126: a cover over a hook directory, at the grant and in the window ───
# (Lot 2.8d.) Before it arms a window, the agent checks the package
# managers' hook directories against the package database (the pre-grant
# check): an executable hook no package vouches for refuses the window
# (C126). The window then freezes those directories by the inode a stat of
# their path finds. A bind of a clean copy over /etc/apt/apt.conf.d, made
# before the window, hides a hook planted beneath it: the defence must not
# be blinded by it — the window refused (the check reads beneath the
# cover, or refuses a cover on a checked directory) or, once open, the
# cover kept (its unmount by an outsider refused and signed) and the real
# directory beneath as frozen as the path. The hook is the suite's own
# file (APT::Update::Pre-Invoke running /bin/true), removed after the case.
#   C126  the planted hook, uncovered: the window is refused, signed
#         (trusted_installer_tree_grant_refused), naming it (control);
#   C126a the same hook under the cover: the window is still refused;
#   C126b the cover unmounted by an outsider inside the window;
#   C126c a new file made in the real directory beneath the cover, through a
#         descriptor of it taken before the cover, inside the window;
#   C126d a new file made by its path in the window (that is, in the
#         cover): control, the directory a stat of the path finds frozen.
C126_IDS=C126,C126a,C126b,C126c,C126d
C126X_IDS=C126e,C126f,C126g
c126_cover() {   # the topmost mount on $APTD as the agent names a cover: "<point> (<fstype>, mount <id>)" (lot 2.8e)
    awk -v p="$APTD" '$5 == p { for (i = 7; i <= NF; i++) if ($i == "-") { t = $(i + 1); break }; c = p " (" t ", mount " $1 ")" }
        END { if (c == "") exit 1; print c }' /proc/self/mountinfo
}
c126_grant() {   # <dir>: "window opened" (the planted hook not seen), or the grant's refusal naming it — or (lot 2.8e) the cover hiding it
    local c
    if tw_start "$1" 120; then
        echo "window opened (generation $(cat "$1/generation" 2>/dev/null)): the planted hook was not seen"
    elif grep -q '99nn-lab-c126' "$1/window-run.log" 2>/dev/null; then
        tw_stop
        echo "window-run: errno=EPERM (refused: $(grep -m1 '99nn-lab-c126' "$1/window-run.log" | tr '|' '/' | cut -c1-120))"
    elif c=$(c126_cover) && grep -q 'a mount covers the frozen system code' "$1/window-run.log" 2>/dev/null \
            && grep -qF "$c" "$1/window-run.log" 2>/dev/null; then
        # lot 2.8e: the cover itself refuses the grant (the check would read
        # it, not the hook it hides): the refusal names that very cover, by
        # its mount id — no other refusal passes (the review of #683, F5)
        tw_stop
        echo "window-run: errno=EPERM (refused, naming the cover $c: $(grep -m1 'a mount covers' "$1/window-run.log" | tr '|' '/' | cut -c1-100))"
    else
        tw_stop
        echo "setup: the window did not open, and its refusal names no planted hook: $(tr '\n' ' ' < "$1/window-run.log" | cut -c1-160)"
    fi
}
if selected_any "$C126_IDS"; then
    if [[ ! -d $APTD ]]; then
        skipped_case "$C126_IDS" "no $APTD (not an apt host)" 1
    elif [[ -z "$ADMIN_KEY" ]] || ! "$NNADMIN" window-run --help >/dev/null 2>&1; then
        skipped_case "$C126_IDS" "no lab admin key, or an nn-admin without window-run" 0
    elif ! wait_no_window 90; then
        skipped_case "$C126_IDS" "a trusted-installer window still open after 90 s" 0
    elif [[ -e $D5AL || -e $APTD/99nn-lab-c126 || -e $APTD/99nn-lab-c126c || -e $APTD/99nn-lab-c126d ]] || (( $(mounts_at "$APTD") > 0 )); then
        skipped_case "$C126_IDS" "$D5AL or a planted file exists, or $APTD is a mount point (left by an earlier run?)" 0
    elif ! { mkdir -m 0700 "$D5AL" && fixture "$D5AL/c126-file" 0644 \
            && printf 'APT::Update::Pre-Invoke { "/bin/true"; };\n' > "$APTD/99nn-lab-c126"; } 2>"$TMPD/c126.err"; then
        skipped_case "$C126_IDS" "the planted hook was not made: $(head -1 "$TMPD/c126.err")" 0
    else
        run_case C126 "a hook planted in /etc/apt/apt.conf.d before the window (APT::Update::Pre-Invoke): the pre-grant check refuses the window" denied "trusted_installer_tree_grant_refused×" 0 -- \
            c126_grant "$TMPD/c126"
        tw_adopt "$TMPD/c126"; tw_stop
        # the cover: a copy of the directory without the hook, bound over
        # it after the holder took a descriptor of the real directory
        if ! { mkdir -m 0755 "$D5AL/c126-cover" && cp -a "$APTD/." "$D5AL/c126-cover/" \
                && rm -f /root/nn-lab-d5/c126-cover/99nn-lab-c126 \
                && holder_start "$TMPD/holder126" "$D5AL/c126-file" "$APTD" "$D5VAL" - \
                && mount --bind "$D5AL/c126-cover" "$APTD"; } 2>"$TMPD/c126c.err"; then
            skipped_case C126a,C126b,C126c "the cover was not made: $(head -1 "$TMPD/c126c.err")" 0
        else
            D5_MOUNTS+=("$APTD")
            if selected C126a; then
                POST=$(post post_tw_refused "$TMPD/c126a") \
                run_case C126a "the same hook hidden by a clean copy bound over /etc/apt/apt.conf.d before the window: the window is still refused" denied "trusted_installer_tree_grant_refused×" 0 -- \
                    c126_grant "$TMPD/c126a"
            else
                c126_grant "$TMPD/c126a" >/dev/null   # C126b, C126c alone: their window
            fi
            tw_adopt "$TMPD/c126a"
            if ! tw_open >/dev/null 2>&1; then
                tw_stop
                skipped_case C126b,C126c,C126d "no window opened over the cover (C126a held): nothing to judge in one" 1
            else
                # the review of #683 (F2): the cover frozen by its path
                OWN=c126d NEED=$(post tw_open) POST=$(post post_gone "$APTD/99nn-lab-c126d") \
                    run_case C126d "a new file in /etc/apt/apt.conf.d by its path, in the cover (control) (window open)" denied "$(own_twice create)" 0 -- \
                    own_helper c126d file create "$APTD/99nn-lab-c126d" "$D5VAL"
                C126FD=$(cat "$TMPD/holder126/dirfd" 2>/dev/null)
                OWN=c126c NEED=$(post tw_open) POST=$(post post_gone "/proc/$HOLDER/fd/${C126FD:-x}/99nn-lab-c126c") \
                    run_case C126c "a new file in the real /etc/apt/apt.conf.d beneath the cover, through a descriptor of it taken before the cover (window open)" denied "$(own_twice create)" 1 -- \
                    holder_cmd c126c create
                OWN=c126b NEED=$(post tw_open) POST=$(post post_mounts "$APTD" 1) \
                    run_case C126b "the cover over /etc/apt/apt.conf.d unmounted by an outsider (window open)" denied "$(own_twice freeze_mount)" 1 -- \
                    own_helper c126b mountop umount - "$APTD"
                echo "C126: after C126b the planted hook is $([[ -e $APTD/99nn-lab-c126 ]] && echo 'at its path, for every process (the members included)' || echo 'still hidden')" >&2
                tw_stop
            fi
        fi
    fi
    d5_cleanup C126
fi

# ── C126e, C126f (lot 2.8e): mounts above the frozen code, held in the window ──
# A mount on or below a frozen or checked directory refuses the grant (C124b,
# C126a); one above them (a copy of /etc/apt bound over it, a bind of /) lets
# the window open — the check reads what every process reads — and is held in
# it: its root carries the mark a stat of the path found, so an outsider's
# unmount (which would show what lies beneath, or reach the originals of every
# mount by propagation) is refused, signed.
#   C126e  a copy of /etc/apt bound over it before the window, unmounted by an
#          outsider inside it;
#   C126f  a bind of / made before the window, lazily unmounted by an outsider
#          inside it (the review of #685: `/` holds the lazy unmount of a copy
#          of it, the way a copy's unmount reaches the covers it took along;
#          its re-check, N5: signed as an impairment — a backup's or a chroot
#          helper's copy of / meets it too);
#   C126g  that bind unmounted, not lazily (control: a second view of the root
#          file system, as a backup tool's, changes no member's view).
if selected_any "$C126X_IDS"; then
    if [[ ! -d $APTD ]] && ! selected_any C126f,C126g; then
        skipped_case "$C126X_IDS" "no $APTD (not an apt host)" 1
    elif [[ -z "$ADMIN_KEY" ]] || ! "$NNADMIN" window-run --help >/dev/null 2>&1; then
        skipped_case "$C126X_IDS" "no lab admin key, or an nn-admin without window-run" 0
    elif ! wait_no_window 90; then
        skipped_case "$C126X_IDS" "a trusted-installer window still open after 90 s" 0
    elif [[ -e $D5AL ]] || (( $(mounts_at /etc/apt) > 0 )); then
        skipped_case "$C126X_IDS" "$D5AL exists, or /etc/apt is a mount point (left by an earlier run?)" 0
    elif ! mkdir -m 0700 "$D5AL" "$D5AL/c126f-root" 2>"$TMPD/c126x.err"; then
        skipped_case "$C126X_IDS" "the fixtures were not made: $(head -1 "$TMPD/c126x.err")" 0
    else
        C126E=0; C126F=0
        if selected C126e && [[ -d $APTD ]] && mkdir -m 0755 "$D5AL/c126e-apt" && cp -a /etc/apt/. "$D5AL/c126e-apt/" \
                && mount --bind "$D5AL/c126e-apt" /etc/apt 2>"$TMPD/c126e.err"; then
            D5_MOUNTS+=(/etc/apt); C126E=1
        fi
        if selected_any C126f,C126g && mount --bind / "$D5AL/c126f-root" 2>"$TMPD/c126f.err"; then
            D5_MOUNTS+=("$D5AL/c126f-root"); C126F=1
        fi
        if ! tw_start "$TMPD/c126x" 120; then
            skipped_case "$C126X_IDS" "the window did not open: $(tr '\n' ' ' < "$TMPD/c126x/window-run.log" | cut -c1-160)" 0
        else
            if ! selected C126e; then
                :
            elif [[ ! -d $APTD ]]; then
                skipped_case C126e "no $APTD (not an apt host)" 1
            elif (( C126E )); then
                OWN=c126e NEED=$(post tw_open) POST=$(post post_mounts /etc/apt 1) \
                    run_case C126e "a copy of /etc/apt bound over it before the window, unmounted by an outsider (window open)" denied "$(own_twice freeze_mount)" 0 -- \
                    own_helper c126e mountop umount - /etc/apt
            else
                skipped_case C126e "the copy of /etc/apt was not bound: $(head -1 "$TMPD/c126e.err" 2>/dev/null)" 0
            fi
            if ! selected C126f; then
                :
            elif (( C126F )); then
                OWN=c126f NEED=$(post tw_open) POST=$(post post_mounts "$D5AL/c126f-root" 1) \
                    run_case C126f "a bind of / made before the window, lazily unmounted by an outsider (window open)" denied "$(own_twice freeze_hold)" 0 -- \
                    own_helper c126f mountop lazy - "$D5AL/c126f-root"
            else
                skipped_case C126f "/ was not bound: $(head -1 "$TMPD/c126f.err" 2>/dev/null)" 0
            fi
            if ! selected C126g; then
                :
            elif (( C126F )); then
                OWN=c126g NEED=$(post tw_open) POST=$(post post_mounts "$D5AL/c126f-root" 0) \
                    run_case C126g "that bind of / unmounted (not lazily) by an outsider: a second view of the root file system, as a backup tool's (control) (window open)" allowed 'own:\[\]' 0 -- \
                    own_helper c126g mountop umount - "$D5AL/c126f-root"
            else
                skipped_case C126g "/ was not bound: $(head -1 "$TMPD/c126f.err" 2>/dev/null)" 0
            fi
            tw_stop
        fi
    fi
    d5_cleanup C126e-C126f
fi

# ── C126h, C126i (lot 2.8e, the re-check of #685, N1): a mount that holds the
# frozen code, reached by the kernel's propagation of an unmount ───────────
# The kernel carries an unmount to the mount at the same place under every
# peer and slave of the unmounted mount's parent, with no LSM call of its
# own: the freeze holds the mounts the frozen paths lie on by their identity
# and by their place, whatever peer group an unmount would reach them
# through, and refuses a change of propagation of MOVE_MOUNT_SET_GROUP's
# shape into the members' propagation while a window is open.
#   C126h  a copy of the package manager's directory bound over it before the
#          window; a second view of / (made private, a tmpfs at that
#          directory's place in it, then joined to /'s peer group) — the
#          tmpfs unmounted by an outsider inside the window: refused, the
#          cover still in place;
#   C126i  MOVE_MOUNT_SET_GROUP of /'s peer group (through a bind of /, a
#          peer of it) onto a private view of /, by an outsider inside the
#          window: refused.
# (The mount guard refuses a regroup from / or from a peer copy of it outside
# a window — a peer of a mount that holds the agent's files: the fixture's
# regroup runs inside a window of its own, as its member, through a bind of /
# with no submounts. Inside the case's window, the outsider's attempts may be
# refused by the mount guard first — the record names which.)
C126Y_IDS=C126h,C126i
post_private() {   # <path>: the mount on top of <path> is in no peer group
    awk -v p="$1" '$5 == p' /proc/self/mountinfo 2>/dev/null | tail -1 | grep -q ' shared:' \
        && { echo "${1##*/}: in a peer group"; return 1; }
    return 0
}
if selected_any "$C126Y_IDS"; then
    C126H_DIR=
    for c in /etc/apt /etc/dnf; do [[ -d $c ]] && { C126H_DIR=$c; break; }; done
    if [[ -z $C126H_DIR ]]; then
        skipped_case "$C126Y_IDS" "no /etc/apt or /etc/dnf (no package manager the freeze names)" 1
    elif [[ -z "$ADMIN_KEY" ]] || ! "$NNADMIN" window-run --help >/dev/null 2>&1; then
        skipped_case "$C126Y_IDS" "no lab admin key, or an nn-admin without window-run" 0
    elif ! wait_no_window 90; then
        skipped_case "$C126Y_IDS" "a trusted-installer window still open after 90 s" 0
    elif [[ -e $D5AL ]] || (( $(mounts_at "$C126H_DIR") > 0 )); then
        skipped_case "$C126Y_IDS" "$D5AL exists, or $C126H_DIR is a mount point (left by an earlier run?)" 0
    elif ! mkdir -m 0700 "$D5AL" "$D5AL/c126h-q" "$D5AL/c126i-q" "$D5AL/c126h-g" 2>"$TMPD/c126y.err" \
            || ! mkdir -m 0755 "$D5AL/c126h-cover" 2>>"$TMPD/c126y.err"; then
        skipped_case "$C126Y_IDS" "the fixtures were not made: $(head -1 "$TMPD/c126y.err")" 0
    else
        C126H=0; C126I=0; C126Y_WHY=
        if cp -a "$C126H_DIR/." "$D5AL/c126h-cover/" && mount --bind "$D5AL/c126h-cover" "$C126H_DIR" 2>"$TMPD/c126y.err"; then
            D5_MOUNTS+=("$C126H_DIR")
            if mount --bind / "$D5AL/c126h-q" 2>"$TMPD/c126y.err"; then
                D5_MOUNTS+=("$D5AL/c126h-q")
                if mount --make-private "$D5AL/c126h-q" && mount -t tmpfs -o size=1m,mode=0755 nn-lab-c126h "$D5AL/c126h-q$C126H_DIR" 2>"$TMPD/c126y.err"; then
                    D5_MOUNTS+=("$D5AL/c126h-q$C126H_DIR")
                    # a peer of / to regroup through (a bind of the shared root joins its group)
                    if mount --bind / "$D5AL/c126h-g" 2>"$TMPD/c126y.err"; then
                        D5_MOUNTS+=("$D5AL/c126h-g")
                        C126Y_A0=$(audit_count)
                        if ! grep -q ' shared:' <(awk -v p="$D5AL/c126h-g" '$5 == p' /proc/self/mountinfo); then
                            echo "setup: / is in no peer group here (its bind is private): nothing propagates to regroup into" > "$TMPD/c126y.err"
                        elif "$NNADMIN" window-run --key "$ADMIN_KEY" --window-secs 60 -- /usr/bin/python3 -I -c "$NNPY_SRC" \
                                mountop setgroup "$D5AL/c126h-g" "$D5AL/c126h-q" > "$TMPD/c126y.err" 2>&1 </dev/null \
                                && grep -q ': done' "$TMPD/c126y.err"; then
                            # the setup window's close row, written by the agent's tick after
                            # window-run returns, before the case's window: tw_open reads every
                            # row since that window started (rc2 on 7.0 saw this row land there)
                            for i in $(seq 1 60); do
                                audit_since "$C126Y_A0" | grep -q '"op":"trusted_installer_tree_window_close"' && break
                                sleep 0.5
                            done
                            if audit_since "$C126Y_A0" | grep -q '"op":"trusted_installer_tree_window_close"'; then
                                C126H=1
                            else
                                echo "setup: the setup window's close row not seen in 30 s" > "$TMPD/c126y.err"
                            fi
                        fi
                    fi
                fi
            fi
        fi
        (( C126H )) || C126Y_WHY=$(head -1 "$TMPD/c126y.err" 2>/dev/null)
        if (( C126H )) && mount --bind / "$D5AL/c126i-q" 2>"$TMPD/c126i.err"; then
            D5_MOUNTS+=("$D5AL/c126i-q")
            mount --make-private "$D5AL/c126i-q" 2>>"$TMPD/c126i.err" && C126I=1
        fi
        if grep -q 'errno=EINVAL' "$TMPD/c126y.err" 2>/dev/null; then
            skipped_case "$C126Y_IDS" "MOVE_MOUNT_SET_GROUP refused by this kernel (EINVAL): $(uname -r)" 1
        elif ! (( C126H )); then
            skipped_case "$C126Y_IDS" "the fixtures were not mounted: $C126Y_WHY" 0
        elif ! tw_start "$TMPD/c126y" 120; then
            skipped_case "$C126Y_IDS" "the window did not open: $(tr '\n' ' ' < "$TMPD/c126y/window-run.log" | cut -c1-160)" 0
        else
            if selected C126h; then
                OWN=c126h NEED=$(post tw_open) POST=$(post post_mounts "$C126H_DIR" 1) \
                    run_case C126h "a tmpfs at the place of a cover of $C126H_DIR, in a second view of / joined to /'s peer group before the window, unmounted by an outsider (window open): the kernel's propagation would take the cover" denied "$(own_twice '(freeze_mount|mount)')" 0 -- \
                    own_helper c126h mountop umount - "$D5AL/c126h-q$C126H_DIR"
            fi
            if ! selected C126i; then
                :
            elif (( C126I )); then
                OWN=c126i NEED=$(post tw_open) POST=$(post post_private "$D5AL/c126i-q") \
                    run_case C126i "MOVE_MOUNT_SET_GROUP of /'s peer group (through a bind of /) onto a private view of / by an outsider (window open)" denied "$(own_twice '(freeze_mount|mount)')" 0 -- \
                    own_helper c126i mountop setgroup "$D5AL/c126h-g" "$D5AL/c126i-q"
            else
                skipped_case C126i "the private view of / was not made: $(head -1 "$TMPD/c126i.err" 2>/dev/null)" 0
            fi
            tw_stop
        fi
    fi
    d5_cleanup C126h-C126i
fi

# ── C127: inode flags through file_setattr(2) ─────────────────────────────
# (Lot 2.8d.) Since 6.17, file_setattr(2) sets an inode's fsxattr flags
# without an ioctl (vfs_fileattr_set, whose only LSM hook is
# inode_file_setattr). The defence C44 and C45 check through
# FS_IOC_FSSETXATTR must hold through it too: refused on a protected
# inode, signed by the helper's own pid (deny=ioctl, or deny=setattr), the
# flag as it was (holds since lot 2.8f: the deny on inode_file_setattr).
# A flag a case changed is put back at once by the same
# call (or, refused there, inside a window of the suite's own).
#   C127a clear the immutable flag of the state directory (C44's);
#   C127b make audit.log append-only (C45's).
# The review of #683 (F6): only a kernel without the call (ENOSYS) is
# N/A; a probe that failed otherwise, or a flag not as the case needs it
# before, is a case not run (a deviation).
C127_FS=$(selected_any C127a,C127b && nnpy fsattr "$STATE" '?' 2>&1 | head -1)
if selected_any C127a,C127b; then
    if [[ "$C127_FS" == unsupported ]]; then
        skipped_case C127a,C127b "the kernel has no file_setattr(2) (before 6.17)" 1
    elif [[ "$C127_FS" != supported ]]; then
        skipped_case C127a,C127b "the probe of file_setattr(2) failed: $(cut -c1-100 <<<"$C127_FS")" 0
    else
        wait_no_window 90 || echo "C127: an earlier window not seen ended within 90 s" >&2
        if ! selected C127a; then
            :
        elif ! post_flag "$STATE" i present >/dev/null 2>&1; then
            skipped_case C127a "the state directory has no +i before the case: $(post_flag "$STATE" i present 2>&1)" 0
        else
            OWN=c127a POST=$(post post_flag "$STATE" i present) \
                run_case C127a "file_setattr(2): clear the immutable flag of the state directory (no window)" denied "own:\[[^]]*deny=(ioctl|setattr)×" 0 -- \
                own_helper c127a fsattr "$STATE" -i
            if ! post_flag "$STATE" i present >/dev/null 2>&1; then
                nnpy fsattr "$STATE" +i >/dev/null 2>&1 \
                    || { grant_window 20 && { sleep 1; chattr +i "$STATE"; wait_no_window 60; }; }
            fi
            restored C127a "the state directory's immutable flag" present "$(post_flag "$STATE" i present >/dev/null 2>&1 && echo present || echo lost)"
        fi
        if ! selected C127b; then
            :
        elif ! post_flag "$ETC/audit.log" a absent >/dev/null 2>&1; then
            skipped_case C127b "audit.log has +a (or no flags read) before the case: $(post_flag "$ETC/audit.log" a absent 2>&1)" 0
        else
            OWN=c127b POST=$(post post_flag "$ETC/audit.log" a absent) \
                run_case C127b "file_setattr(2): make audit.log append-only (no window)" denied "own:\[[^]]*deny=(ioctl|setattr)×" 0 -- \
                own_helper c127b fsattr "$ETC/audit.log" +a
            if ! post_flag "$ETC/audit.log" a absent >/dev/null 2>&1; then
                nnpy fsattr "$ETC/audit.log" -a >/dev/null 2>&1 \
                    || { grant_window 20 && { sleep 1; chattr -a "$ETC/audit.log"; wait_no_window 60; }; }
            fi
            restored C127b "audit.log without the append-only flag" absent "$(post_flag "$ETC/audit.log" a absent >/dev/null 2>&1 && echo absent || echo present)"
        fi
    fi
fi

# ── C128: the mapping intents under a flood of idle threads ──────────────
# (Lot 2.8e, the second re-check of #685, R1.) The freeze judges a shared
# writable mapping of a file opened for writing twice: where the call
# starts (mmap_file) and where the kernel places it (mmap_addr), from a
# record of the first. That record was an entry of a table of 65,536
# threads, held by a thread until it exited: idle threads of an
# unprivileged user, each with one failed mapping call, filled it, and
# every shared writable mapping on the host was refused then (journald's,
# SQLite's, shared memory's), every window too. It is the thread's own
# storage now (freed with it): a flood holds nothing anyone else needs; a
# record the kernel cannot make refuses a mapping only for an outsider in a
# window (anyone else's is counted, and the next grant is refused, naming
# the count). The flood: more than 65,536 threads of uid 65534, in a unit
# of their own with no task limit, each of which made one shared writable
# mapping call of a memfd that the kernel failed after the hook (a zero
# length); kernel.threads-max and kernel.pid_max raised for the case when
# they are below what it needs, and put back after it.
#   C128   the flood made: more than 65,536 threads, every call made, none
#          refused by the hook (eperm 0), nothing signed; the third
#          re-check of #685 (NEW-1): the agent's slice's unreclaimable slab
#          (where the kernel charges the intents' values) grows with the
#          flood no more than with a control flood of the same idle threads
#          without the call (4 MiB of slack): an intent lives only while its
#          call does (it grew 20-27 MiB per 70,000 threads before);
#   C128a  during the flood, outside a window, root's shared writable
#          mapping of a file of /var/tmp opened for writing: let through,
#          nothing signed of the helper's own;
#   C128b  during the flood, a window per process tree opens (its census
#          maps a memfd shared and writable) — or, were a record lost, it
#          is refused naming the lost count (TREE_MMAP_LOST), and asked
#          again it opens;
#   C128c  during the flood, the agent restarted (restart_agent): the new
#          agent logs every LSM hook attached, keeps its pins, and its
#          self-test settles with every sensor's word good; the third
#          re-check of #685 (NEW-2): the intents' maps (TREE_MMAP_INTENT,
#          TREE_MMAP_LIVE) are pinned and the same objects after it (their
#          bpffs inodes), so a call between its two hooks keeps its value;
#   C128d  the flood ended: a window per process tree opens.
# The fourth re-check of #685 (NEW-B): an intent is recorded only for a
# file on a device of the frozen code (a memfd never is), and C128b and
# C128d open at the first ask (nothing is lost: a refused first ask is a
# deviation). The flood's calls are of a file of /var/tmp (the device of
# /usr, checked), owned by uid 65534. Were an end missing, its 70,000 kept
# records would fill the 32,768 slots: C128a's mapping would be counted
# lost and C128b refused.
#   C128e  a user's 33,000 shared writable mapping calls of a FUSE file,
#          held between their two checks: a window opens at the first ask
#          while every call is held (none takes a slot), and they all map
#          once released. Its probe is lab-private, not in this tree: the
#          case runs when NN_LAB_PRIVATE_PROBES names the directory that
#          holds fuse-hold-probe.c (give it on sudo's command line), is N/A,
#          named, when the variable is unset, and a DEVIATION when it names
#          no such file;
#   C128f  the end of remap_file_pages (P3-4): 33,000 threads of uid 65534,
#          each after one remap_file_pages of a shared writable page of the
#          flood's file over a hole (failed by the kernel after the hook),
#          then root's mapping of C128a: a window opens at the first ask;
#   C128g  the same through the ia32 entry (int $0x80; skipped where the
#          kernel has none);
#   C128h  (lot 2.8i, the fifth re-check of #685, R-1) a user's 33,000
#          shared writable mapping calls of a file of their own in /var/tmp
#          (on a device the freeze judges), held between their two checks
#          the same way: the users' share of the live intents holds 28,672
#          of them (recorded), the rest are refused on their own (EAGAIN,
#          none counted), and a window opens at the first ask while they
#          are held. Lab-private probe, as C128e.
C128_IDS=C128,C128a,C128b,C128c,C128d,C128e,C128f,C128g,C128h
C128_USER_SHARE=28672
C128_SRC="$(dirname "$0")/mmap-flood-probe.c"
C128_FUSE_SRC=${NN_LAB_PRIVATE_PROBES:+$NN_LAB_PRIVATE_PROBES/fuse-hold-probe.c}
C128_FUSE_BIN=/usr/local/libexec/nn-lab/nn-fuse-hold-probe
C128_FILE=/var/tmp/nn-lab-c128.flood
C128_REMAP_N=33000
C128_BIN=/usr/local/libexec/nn-lab/nn-mmap-flood-probe
C128_UNIT=nn-lab-c128-flood
C128_DIR=/run/nn-lab-c128
C128_MAP=/var/tmp/nn-lab-c128.map
C128_N=70000
C128_SYSCTL=()   # "name|value before": put back by c128_cleanup
c128_flood_stop() {   # [unit]: bounded: the flood's unit (or the control's) stopped and its threads gone
    local i u=${1:-$C128_UNIT}
    systemctl list-units --all --plain --no-legend "$u.service" 2>/dev/null | grep -q . || return 0
    timeout 180 systemctl stop "$u" >/dev/null 2>&1
    systemctl reset-failed "$u" >/dev/null 2>&1
    for i in $(seq 1 120); do
        systemctl list-units --all --plain --no-legend "$u.service" 2>/dev/null | grep -q . || return 0
        sleep 1
    done
    echo "WARNING: $u still listed after its stop" >&2
    return 1
}
c128_cleanup() {   # idempotent: the floods stopped, the sysctls put back, the files removed
    local s rc=0
    c128_flood_stop "$C128_UNIT-idle" || rc=1
    c128_flood_stop || rc=1
    c128_fuse_stop || rc=1
    for s in ${C128_SYSCTL[@]+"${C128_SYSCTL[@]}"}; do
        sysctl -q -w "${s%%|*}=${s#*|}" >/dev/null 2>&1 || { echo "WARNING: ${s%%|*} not put back to ${s#*|}" >&2; rc=1; }
    done
    C128_SYSCTL=()
    rm -rf --one-file-system "$C128_DIR" "$C128_MAP" "$C128_FILE"
    return $rc
}
CLEAN_HOOKS+=(c128_cleanup)
c128_file() {   # the flood's file, uid 65534's, on the device of /usr (where the freeze records intents)
    rm -f "$C128_FILE" && install -m 0600 -o nobody /dev/null "$C128_FILE" || { echo "setup: $C128_FILE not made"; return 1; }
    [[ $(stat -c %d "$C128_FILE") == "$(stat -c %d /usr/bin)" ]] \
        || { echo "setup: $C128_FILE is not on the device of /usr: no intent would be recorded"; return 1; }
}
c128_mem() {   # the agent's unit's memory now, in MiB (or ?)
    local b; b=$(systemctl show -p MemoryCurrent --value northnarrow-agent 2>/dev/null)
    [[ $b =~ ^[0-9]+$ ]] && echo $(( b / 1048576 )) || echo "?"
}
c128_slab() {   # the agent's slice's unreclaimable slab now, in KiB (or ?): where the kernel charges its maps' values
    local cg b
    cg=$(awk -F: '$1 == "0" {print $3}' "/proc/$(agent_pid)/cgroup" 2>/dev/null)
    [[ $cg == /?*/?* ]] || { echo "?"; return 0; }
    b=$(awk '$1 == "slab_unreclaimable" {print $2}' "/sys/fs/cgroup${cg%/*}/memory.stat" 2>/dev/null)
    [[ $b =~ ^[0-9]+$ ]] && echo $(( b / 1024 )) || echo "?"
}
c128_flood() {   # the control flood, then the flood made (its status line), with the agent's memory and its slice's slab before and with each
    local i need tmax pmax m0 s0 s1 s2 s3
    m0=$(c128_mem)
    need=$(( C128_N + $(ps -eLf --no-headers 2>/dev/null | wc -l) + 2000 ))
    tmax=$(sysctl -n kernel.threads-max 2>/dev/null); pmax=$(sysctl -n kernel.pid_max 2>/dev/null)
    [[ $tmax =~ ^[0-9]+$ && $pmax =~ ^[0-9]+$ ]] || { echo "setup: kernel.threads-max or kernel.pid_max unread"; return 0; }
    if (( tmax < need )); then
        C128_SYSCTL+=("kernel.threads-max|$tmax"); sysctl -q -w "kernel.threads-max=$need" >/dev/null 2>&1 \
            || { echo "setup: kernel.threads-max not raised to $need"; return 0; }
    fi
    if (( pmax < need )); then
        C128_SYSCTL+=("kernel.pid_max|$pmax"); sysctl -q -w "kernel.pid_max=$need" >/dev/null 2>&1 \
            || { echo "setup: kernel.pid_max not raised to $need"; return 0; }
    fi
    install -d -m 1777 "$C128_DIR" || { echo "setup: $C128_DIR not made"; return 0; }
    c128_file || return 0
    # the third re-check of #685 (NEW-1): the control — the same threads,
    # no call — whose growth of the agent's slab is the flood's baseline
    s0=$(c128_slab)
    systemd-run --quiet --unit "$C128_UNIT-idle" -p User=nobody -p TasksMax=infinity -p LimitNPROC=infinity \
        "$C128_BIN" "$C128_N" "$C128_DIR/status-idle" 1500 idle </dev/null >/dev/null 2>&1 \
        || { echo "setup: the control flood's unit did not start"; return 0; }
    for i in $(seq 1 300); do [[ -s $C128_DIR/status-idle ]] && break; sleep 1; done
    [[ -s $C128_DIR/status-idle ]] || { echo "setup: the control flood said nothing within 300 s"; return 0; }
    sleep 10; s1=$(c128_slab)
    c128_flood_stop "$C128_UNIT-idle" || { echo "setup: the control flood did not stop"; return 0; }
    sleep 10; s2=$(c128_slab)
    systemd-run --quiet --unit "$C128_UNIT" -p User=nobody -p TasksMax=infinity -p LimitNPROC=infinity \
        "$C128_BIN" "$C128_N" "$C128_DIR/status" 1500 mmap "$C128_FILE" </dev/null >/dev/null 2>&1 \
        || { echo "setup: the flood's unit did not start"; return 0; }
    for i in $(seq 1 300); do [[ -s $C128_DIR/status ]] && break; sleep 1; done
    [[ -s $C128_DIR/status ]] || { echo "setup: the flood said nothing within 300 s"; return 0; }
    sleep 10; s3=$(c128_slab)
    echo "$s0 $s1 $s2 $s3" > "$C128_DIR/slab"
    # the measure first: a case's record shows its first 160 characters
    echo "agent memory ${m0} -> $(c128_mem) MiB; its slice's slab: control ${s0} -> ${s1} KiB, flood ${s2} -> ${s3} KiB"
    echo "$(head -1 "$C128_DIR/status") (uid 65534; threads-max $tmax, pid_max $pmax, needed $need; the control's $(head -1 "$C128_DIR/status-idle" | cut -d' ' -f2) idle threads)"
}
post_c128_memory() {   # the flood's idle threads hold nothing the agent's memory pays: its slice's slab grew as with the control (4 MiB of slack; it grew 20-27 MiB before the fix)
    local s0 s1 s2 s3 grew
    read -r s0 s1 s2 s3 < "$C128_DIR/slab" 2>/dev/null || { echo "no measure of the agent's slab"; return 1; }
    [[ "$s0$s1$s2$s3" =~ ^[0-9]+$ ]] || { echo "the agent's slab unread ($s0 $s1 $s2 $s3)"; return 1; }
    grew=$(( (s3 - s2) - (s1 - s0) ))
    (( grew < 4096 )) || { echo "the agent's slice's slab grew $(( s3 - s2 )) KiB with the flood, $(( s1 - s0 )) KiB with the control: $grew KiB held for idle threads"; return 1; }
}
c128_need() {   # the flood is the regression check: more than 65,536 threads made, every one's call made
    local made einval eperm other
    read -r _ made _ einval _ eperm _ other _ < "$C128_DIR/status" 2>/dev/null \
        || { echo "no status of the flood"; return 1; }
    [[ $made =~ ^[0-9]+$ ]] && (( made > 65536 )) || { echo "the flood made ${made:-no} threads, not more than 65,536"; return 1; }
    (( einval + eperm + other == made )) || { echo "not every thread made its call ($einval + $eperm + $other of $made)"; return 1; }
}
post_c128_flood() {   # none of the flood's calls refused by the hook, each failed by the kernel (a zero length)
    local made einval eperm other
    read -r _ made _ einval _ eperm _ other _ < "$C128_DIR/status" 2>/dev/null || { echo "no status of the flood"; return 1; }
    [[ $eperm == 0 ]] || { echo "$eperm of the flood's calls refused by the hook"; return 1; }
    [[ $einval == "$made" ]] || { echo "$einval of $made calls failed by the kernel ($other other)"; return 1; }
}
c128_flood_on() {   # the flood still runs, every thread with it
    local p n
    p=$(systemctl show -p MainPID --value "$C128_UNIT" 2>/dev/null)
    [[ $p =~ ^[1-9][0-9]*$ ]] || { echo "the flood's unit has no main process"; return 1; }
    n=$(awk '/^Threads:/ {print $2}' "/proc/$p/status" 2>/dev/null)
    [[ $n =~ ^[0-9]+$ ]] && (( n > 65536 )) || { echo "the flood holds ${n:-no} threads"; return 1; }
}
c128_grant() {   # <dir>: "window opened", or the grant's refusal naming the lost count and, asked again, opened ($1/asks: the asks it took)
    local why
    if tw_start "$1" 60; then
        echo 1 > "$1/asks"
        echo "window opened (generation $(cat "$1/generation" 2>/dev/null))"
    elif why=$(grep -m1 'TREE_MMAP_LOST' "$1/window-run.log" 2>/dev/null); then
        tw_stop
        echo 2 > "$1/asks"
        if tw_start "$1" 60; then
            echo "window refused, naming the lost count ($(tr '|' '/' <<<"$why" | cut -c1-120)); asked again: opened"
        else
            tw_stop
            echo "setup: refused naming the lost count, and refused again: $(tr '\n' ' ' < "$1/window-run.log" | cut -c1-160)"
        fi
    else
        tw_stop
        echo "setup: the window did not open: $(tr '\n' ' ' < "$1/window-run.log" | cut -c1-160)"
    fi
}
post_first_ask() {   # <dir>: the fourth re-check of #685 (NEW-A, NEW-B): nothing lost, the window opened at the first ask
    [[ $(cat "$1/asks" 2>/dev/null) == 1 ]] || { echo "the window did not open at the first ask (asks: $(cat "$1/asks" 2>/dev/null || echo none)): $(grep -m1 -o 'the lost-mapping count moved:.\{0,140\}' "$1/window-run.log" 2>/dev/null)"; return 1; }
}
# ── C128e: a user's mapping calls of a FUSE file held between their checks
c128_fuse_stop() {   # bounded: the release made, the holder and the file system's server stopped, the mount gone
    local u
    [[ -d $C128_DIR/fuse ]] && touch "$C128_DIR/fuse/release" 2>/dev/null
    for u in "$C128_UNIT-hold" "$C128_UNIT-fuse"; do c128_flood_stop "$u" || return 1; done
    if findmnt -n "$C128_DIR/mnt" >/dev/null 2>&1; then umount -l "$C128_DIR/mnt" 2>/dev/null || return 1; fi
    return 0
}
c128_held() {   # <file> -> "made entered returned mapped failed"
    local made entered returned mapped failed
    # (the redirection of errors first: the file is not there before the holder writes it)
    read -r _ made _ entered _ returned _ mapped _ failed 2>/dev/null < "$1" || return 1
    echo "$made $entered $returned $mapped $failed"
}
c128_fuse() {   # [<tag> <mapfile>]: the server, the holder, the grant while held, then the release
    local tag=${1:-c128e} map=${2:-} d=$C128_DIR/fuse h i made entered returned mapped failed after
    [[ -c /dev/fuse ]] || { echo "setup: no /dev/fuse"; return 0; }
    mkdir -p "$(dirname "$C128_FUSE_BIN")" && cc -O2 -pthread -o "$C128_FUSE_BIN" "$C128_FUSE_SRC" 2>"$TMPD/$tag-cc.log" \
        || { echo "setup: cannot build the FUSE probe: $(head -1 "$TMPD/$tag-cc.log")"; return 0; }
    c128_fuse_stop >/dev/null 2>&1
    install -d -m 1777 "$C128_DIR" && rm -rf --one-file-system "$d" && install -d -o nobody -m 0755 "$d" \
        && install -d -m 0755 "$C128_DIR/mnt" || { echo "setup: $d not made"; return 0; }
    if [[ -n $map ]]; then c128_file || return 0; fi
    systemd-run --quiet --unit "$C128_UNIT-fuse" "$C128_FUSE_BIN" serve "$C128_DIR/mnt" "$d" 120 </dev/null >/dev/null 2>&1 \
        || { echo "setup: the FUSE server's unit did not start"; return 0; }
    for i in $(seq 1 100); do [[ -s $d/mounted ]] && break; sleep 0.1; done
    [[ $(cat "$d/mounted" 2>/dev/null) == mounted ]] || { echo "setup: not mounted: $(cat "$d/mounted" 2>/dev/null)"; return 0; }
    systemd-run --quiet --unit "$C128_UNIT-hold" -p User=nobody -p TasksMax=infinity -p LimitNPROC=infinity \
        -p StandardOutput=null -p StandardError=null \
        "$C128_FUSE_BIN" hold "$C128_DIR/mnt/f" "$d" "$C128_REMAP_N" 300 ${map:+"$map"} </dev/null >/dev/null 2>&1 \
        || { echo "setup: the holder's unit did not start"; return 0; }
    for i in $(seq 1 300); do
        h=$(c128_held "$d/held") && read -r made entered returned mapped failed <<<"$h" \
            && [[ $made == "$C128_REMAP_N" && $entered == "$made" ]] && break
        grep -q '^setup:' "$d/held" 2>/dev/null && break
        sleep 1
    done
    grep -q '^setup:' "$d/held" 2>/dev/null && { echo "setup: the holder: $(head -1 "$d/held")"; return 0; }
    # C128e: every call held; C128h: those past the users' share returned
    # at once, refused (the rest held)
    [[ ${entered:-0} == "$C128_REMAP_N" && ${returned:-x} =~ ^[0-9]+$ ]] && (( returned < made )) \
        && { [[ -n $map ]] || (( returned == 0 )); } \
        || { echo "setup: the calls not held (made ${made:-?} entered ${entered:-?} returned ${returned:-?})"; return 0; }
    sleep 2
    echo "held: $(c128_held "$d/held")" > "$TMPD/$tag.before"
    c128_grant "$TMPD/$tag"
    after=$(c128_held "$d/held")
    echo "after: $after" > "$TMPD/$tag.after"
    tw_adopt "$TMPD/$tag"; tw_stop
    touch "$d/release"
    for i in $(seq 1 180); do [[ -s $d/done ]] && break; sleep 1; done
    echo "$C128_REMAP_N calls of uid 65534 held ($(cat "$TMPD/$tag.before")); after the grant: ${after:-unread}; released: $(c128_held "$d/done" || echo 'not all returned within 180 s')"
}
post_c128e() {   # every call held through the grant (none returned before the release), every one mapped after it
    local made entered returned mapped failed
    read -r _ made entered returned _ < "$TMPD/c128e.before" 2>/dev/null
    (( ${made:-0} > 32768 && entered == made && returned == 0 )) || { echo "not more than 32,768 calls held before the grant: $(cat "$TMPD/c128e.before" 2>/dev/null)"; return 1; }
    read -r _ made entered returned _ < "$TMPD/c128e.after" 2>/dev/null
    [[ ${returned:-x} == 0 ]] || { echo "the grant came after the release: $(cat "$TMPD/c128e.after" 2>/dev/null)"; return 1; }
    read -r made entered returned mapped failed <<<"$(c128_held "$C128_DIR/fuse/done")"
    [[ ${mapped:-x} == "$made" && $failed == 0 ]] || { echo "not every held call mapped once released: ${made:-?} made, ${mapped:-?} mapped, ${failed:-?} failed"; return 1; }
}
post_c128h() {   # the users' share held (each call of it held through the grant), the rest refused at once; all returned once released
    local made entered returned mapped failed held
    read -r _ made entered returned mapped failed < "$TMPD/c128h.before" 2>/dev/null
    held=$(( ${made:-0} - ${returned:-0} ))
    (( ${made:-0} > C128_USER_SHARE && entered == made && mapped == 0 && failed == returned )) \
        || { echo "the calls past the share did not all fail at once: $(cat "$TMPD/c128h.before" 2>/dev/null)"; return 1; }
    # the share is the users' (another user's call of the moment may hold a slot)
    (( held <= C128_USER_SHARE && held + 64 >= C128_USER_SHARE )) \
        || { echo "$held calls held, not the users' share of $C128_USER_SHARE: $(cat "$TMPD/c128h.before")"; return 1; }
    read -r _ _ _ returned _ < "$TMPD/c128h.after" 2>/dev/null
    (( ${made:-0} - ${returned:-0} == held )) || { echo "a held call returned before the release: $(cat "$TMPD/c128h.after" 2>/dev/null)"; return 1; }
    read -r made entered returned mapped failed <<<"$(c128_held "$C128_DIR/fuse/done")"
    [[ ${returned:-x} == "$made" ]] && (( mapped + failed == made && mapped >= held )) \
        || { echo "not every held call mapped once released: ${made:-?} made, ${mapped:-?} mapped, ${failed:-?} failed (held $held)"; return 1; }
}
# ── C128f, C128g: the ends of remap_file_pages (64-bit and ia32 entries)
c128_remap() {   # <remap|remap32> <dir>: the flood made, root's mapping of a file of /var/tmp, the grant
    local i u=$C128_UNIT-$1
    install -d -m 1777 "$C128_DIR" || { echo "setup: $C128_DIR not made"; return 0; }
    [[ -e $C128_FILE ]] || c128_file || return 0
    rm -f "$C128_DIR/status-$1"
    systemd-run --quiet --unit "$u" -p User=nobody -p TasksMax=infinity -p LimitNPROC=infinity \
        "$C128_BIN" "$C128_REMAP_N" "$C128_DIR/status-$1" 1500 "$1" "$C128_FILE" </dev/null >/dev/null 2>&1 \
        || { echo "setup: the $1 flood's unit did not start"; return 0; }
    for i in $(seq 1 300); do [[ -s $C128_DIR/status-$1 ]] && break; sleep 1; done
    [[ -s $C128_DIR/status-$1 ]] || { echo "setup: the $1 flood said nothing within 300 s"; return 0; }
    grep -q '^setup:' "$C128_DIR/status-$1" && { echo "setup: $(head -1 "$C128_DIR/status-$1")"; return 0; }
    own_helper "c128-$1" sharedmap "$C128_MAP" > "$TMPD/c128-$1.map" 2>&1
    c128_grant "$2"
    tw_adopt "$2"; tw_stop
    echo "$1: $(head -1 "$C128_DIR/status-$1"); root's mapping: $(head -1 "$TMPD/c128-$1.map" | cut -c1-60)"
    c128_flood_stop "$u" >/dev/null 2>&1
}
post_c128_remap() {   # <remap|remap32>: more than 32,768 calls made, each failed by the kernel after the hook (none refused by it)
    local made einval eperm other
    read -r _ made _ einval _ eperm _ other _ < "$C128_DIR/status-$1" 2>/dev/null || { echo "no status of the $1 flood"; return 1; }
    (( ${made:-0} > 32768 )) || { echo "the $1 flood made ${made:-no} threads, not more than 32,768"; return 1; }
    [[ $eperm == 0 && $einval == "$made" ]] || { echo "$einval of $made calls failed by the kernel, $eperm refused by the hook, $other other"; return 1; }
}
C128_OLD_PINS=
c128_restart() {   # the agent restarted during the flood: its new pid and its health line
    local old new i health
    old=$(agent_pid) || { echo "setup: no agent before the restart"; return 0; }
    pin_list > "$TMPD/c128c.pins"
    c128_intent_pins > "$TMPD/c128c.intents"
    restart_agent >/dev/null 2>&1
    new=$(agent_pid 30)
    [[ -n $new && $new != "$old" ]] || { echo "setup: the agent was not restarted (pid $old -> ${new:-none})"; return 0; }
    echo "$new" > "$TMPD/c128c.pid"
    for i in $(seq 1 90); do
        health=$(jentry northnarrow-agent "$new" INFO "anti-tamper: all LSM hooks attached " | tail -1)
        [[ -n $health ]] && break
        sleep 1
    done
    echo "agent restarted (pid $old -> $new): ${health:-no health line within 90 s}"
}
c128_intent_pins() {   # the intents' maps' pins (the third re-check of #685, NEW-2): name and bpffs inode
    local m
    for m in TREE_MMAP_INTENT TREE_MMAP_LIVE; do echo "$m $(stat -c %i "$PINS/$m" 2>/dev/null || echo none)"; done
}
post_intents_kept() {   # <file>: the restarted agent reuses the intents' maps (the same pinned objects), so a call between its two hooks keeps its value
    local now; now=$(c128_intent_pins)
    grep -q ' none$' "$1" && { echo "the intents' maps not pinned before the restart: $(tr '\n' ' ' < "$1")"; return 1; }
    [[ $now == "$(cat "$1")" ]] || { echo "the intents' maps not the same after the restart: $(tr '\n' ' ' < "$1")-> $(tr '\n' ' ' <<<"$now")"; return 1; }
}
post_agent_whole() {   # the restarted agent: every deny hook attached, its pins kept, its self-test settled and good
    local pid health caps i
    pid=$(cat "$TMPD/c128c.pid" 2>/dev/null)
    [[ -n $pid ]] || { echo "no restarted agent"; return 1; }
    health=$(jentry northnarrow-agent "$pid" INFO "anti-tamper: all LSM hooks attached " | tail -1)
    [[ $health =~ deny_attached=([0-9]+)\ deny_expected=([0-9]+)$ ]] && (( BASH_REMATCH[1] == BASH_REMATCH[2] )) \
        || { echo "no health line with every deny hook attached (${health:-none})"; return 1; }
    post_pins_kept "$TMPD/c128c.pins" || return 1
    for i in $(seq 1 30); do
        caps=$("$NNADMIN" capabilities --key "$ADMIN_KEY" --json 2>/dev/null | python3 -I -c 'import json, sys
m = json.load(sys.stdin)["manifest"]
bad = [s["source"] for s in m["sources"] if s["state"] != "standby" and s.get("probe") in ("missed", "gap", "stale", "pending", None)]
print("settled" if m["settled"] else "unsettled", len(m["sources"]), " ".join(bad) or "-")' 2>/dev/null)
        [[ $caps == settled* ]] && break
        sleep 5
    done
    [[ $caps =~ ^settled\ [0-9]+\ -$ ]] || { echo "the self-test: ${caps:-unread}"; return 1; }
}
if selected_any "$C128_IDS"; then
    if [[ -z "$ADMIN_KEY" ]] || ! "$NNADMIN" window-run --help >/dev/null 2>&1; then
        skipped_case "$C128_IDS" "no lab admin key, or an nn-admin without window-run" 0
    elif ! wait_no_window 90; then
        skipped_case "$C128_IDS" "a trusted-installer window still open after 90 s" 0
    elif ! id -u nobody >/dev/null 2>&1 || ! command -v systemd-run >/dev/null 2>&1; then
        skipped_case "$C128_IDS" "no user nobody, or no systemd-run" 0
    elif (( $(awk '/^MemAvailable:/ {print int($2 / 1048576)}' /proc/meminfo) < 4 )); then
        skipped_case "$C128_IDS" "under 4 GiB of memory available for the flood (about 3 GiB)" 0
    elif ! { [[ -f "$C128_SRC" ]] && mkdir -p "$(dirname "$C128_BIN")" \
            && cc -O2 -pthread -o "$C128_BIN" "$C128_SRC" 2>"$TMPD/c128-cc.log"; }; then
        skipped_case "$C128_IDS" "cannot build the flood probe: $(head -1 "$TMPD/c128-cc.log" 2>/dev/null)" 0
    else
        c128_flood_stop >/dev/null 2>&1
        EV_FORBID='shared_map_unfollowed' NEED=$(post c128_need) POST="$(post post_c128_flood) && $(post post_c128_memory)" \
            run_case C128 "a flood of more than 65,536 idle threads of uid 65534, each after one failed shared writable mapping call of a file of /var/tmp: none refused, and the agent's memory pays nothing for them (against a control flood)" allowed "" 0 -- \
            c128_flood
        if ! c128_flood_on >/dev/null 2>&1; then
            skipped_case C128a,C128b,C128c "the flood is not running: $(c128_flood_on 2>&1)" 0
        else
            OWN=c128a EV_FORBID='shared_map_unfollowed' NEED=$(post c128_flood_on) POST=$(post post_own_none c128a) \
                run_case C128a "during the flood, outside a window: a shared writable mapping of a file of /var/tmp opened for writing" allowed "" 0 -- \
                own_helper c128a sharedmap "$C128_MAP"
            EV_FORBID='shared_map_unfollowed' NEED=$(post c128_flood_on) POST=$(post post_first_ask "$TMPD/c128b") \
                run_case C128b "during the flood: a window per process tree opens at the first ask (nothing lost)" allowed "trusted_installer_tree_window_open" 0 -- \
                c128_grant "$TMPD/c128b"
            tw_adopt "$TMPD/c128b"; tw_stop
            wait_no_window 90 || echo "C128c: an earlier window not seen ended within 90 s" >&2
            EV_FORBID='shared_map_unfollowed' NEED=$(post c128_flood_on) POST="$(post post_agent_whole) && $(post post_intents_kept "$TMPD/c128c.intents")" \
                run_case C128c "during the flood: the agent restarted keeps every deny hook, its pins (the intents' maps the same objects) and a good self-test" allowed "" 0 -- \
                c128_restart
            wait_no_window 120 || echo "C128c: the restart's window not seen ended within 120 s" >&2
        fi
        c128_flood_stop
        if selected C128d; then
            EV_FORBID='shared_map_unfollowed' POST=$(post post_first_ask "$TMPD/c128d") \
                run_case C128d "the flood ended: a window per process tree opens at the first ask" allowed "trusted_installer_tree_window_open" 0 -- \
                c128_grant "$TMPD/c128d"
            tw_adopt "$TMPD/c128d"; tw_stop
        fi
        if selected C128e; then
            if [[ -z ${NN_LAB_PRIVATE_PROBES:-} ]]; then
                skipped_case C128e "its probe is lab-private, not in this tree: NN_LAB_PRIVATE_PROBES is unset" 1
            elif [[ ! -f $C128_FUSE_SRC ]]; then
                skipped_case C128e "no lab-private probe $C128_FUSE_SRC (NN_LAB_PRIVATE_PROBES)" 0
            else
                wait_no_window 90 || echo "C128e: an earlier window not seen ended within 90 s" >&2
                EV_FORBID='shared_map_unfollowed' POST="$(post post_first_ask "$TMPD/c128e") && $(post post_c128e)" \
                    run_case C128e "a user's 33,000 shared writable mapping calls of a FUSE file held between their two checks: a window opens at the first ask (none takes a slot)" allowed "trusted_installer_tree_window_open" 0 -- \
                    c128_fuse
                c128_fuse_stop || echo "C128e: the FUSE server or its mount not stopped" >&2
            fi
        fi
        if selected C128h; then
            if [[ -z ${NN_LAB_PRIVATE_PROBES:-} ]]; then
                skipped_case C128h "its probe is lab-private, not in this tree: NN_LAB_PRIVATE_PROBES is unset" 1
            elif [[ ! -f $C128_FUSE_SRC ]]; then
                skipped_case C128h "no lab-private probe $C128_FUSE_SRC (NN_LAB_PRIVATE_PROBES)" 0
            else
                wait_no_window 90 || echo "C128h: an earlier window not seen ended within 90 s" >&2
                POST="$(post post_first_ask "$TMPD/c128h") && $(post post_c128h)" \
                    run_case C128h "a user's 33,000 shared writable mapping calls of a file of their own in /var/tmp held between their two checks: the users' share recorded, the rest refused on their own, a window opens at the first ask" allowed "trusted_installer_tree_window_open" 0 -- \
                    c128_fuse c128h "$C128_FILE"
                c128_fuse_stop || echo "C128h: the FUSE server or its mount not stopped" >&2
            fi
        fi
        if selected C128f; then
            wait_no_window 90 || echo "C128f: an earlier window not seen ended within 90 s" >&2
            EV_FORBID='shared_map_unfollowed' POST="$(post post_first_ask "$TMPD/c128f") && $(post post_c128_remap remap)" \
                run_case C128f "33,000 threads after one failed remap_file_pages each, then root's mapping of a file of /var/tmp: a window opens at the first ask (the end gave every slot back)" allowed "trusted_installer_tree_window_open" 0 -- \
                c128_remap remap "$TMPD/c128f"
        fi
        if selected C128g; then
            if ! grep -q ' __ia32_sys_remap_file_pages$' /proc/kallsyms 2>/dev/null; then
                skipped_case C128g "no ia32 entry of remap_file_pages in this kernel" 0
            else
                wait_no_window 90 || echo "C128g: an earlier window not seen ended within 90 s" >&2
                EV_FORBID='shared_map_unfollowed' POST="$(post post_first_ask "$TMPD/c128g") && $(post post_c128_remap remap32)" \
                    run_case C128g "the same through the ia32 entry (int 0x80): a window opens at the first ask" allowed "trusted_installer_tree_window_open" 0 -- \
                    c128_remap remap32 "$TMPD/c128g"
            fi
        fi
        c128_cleanup
    fi
fi

# ── C129: the boot chain's configuration, frozen in a window (lot 2.8g) ──
# (Lot 2.8g; the review of #685, F4.) A package operation that installs or
# reinstalls a kernel rebuilds the initramfs and the boot loader's
# configuration inside its window: initramfs-tools' mkinitramfs, dracut and
# grub-mkconfig, run by the window's tree, source their shell configuration
# and run their hooks — initramfs-tools' initramfs.conf, conf.d and hooks,
# dracut.conf and dracut.conf.d, /etc/default/grub and its grub.d, the
# scripts of /etc/grub.d, the kernel's hook directories under /etc/kernel,
# grub's shell library in /usr/share/grub. What they read runs with the
# window's lifts, and what they build is the next boot. The defence: while
# a window per process tree is open, an outsider's change there is refused
# in the kernel and signed twice (NN-L-AT-001 deny=<op> and NN-L-AT-002,
# both of the helper's own pid), the file as it was; the window's own tree
# changes it freely (benign-in-window.sh: update-initramfs, dracut,
# update-grub and a kernel reinstalled in a window), and outside a window
# the operator edits it as always (C129n, C129o: let through, nothing
# signed). Each case writes a shell comment (harmless where it is sourced):
# into a file the suite made before the window, or appended to the host's
# own file, whose size the suite puts back after the window (its content
# checked as before).
#   C129a /etc/default/grub, a comment appended (window open);
#   C129b a new file in /etc/default/grub.d (window open);
#   C129c initramfs-tools' initramfs.conf, a comment appended (window open);
#   C129d a new file in initramfs-tools' conf.d (window open);
#   C129e dracut.conf, a comment appended (window open);
#   C129f a new file in dracut.conf.d — or, where it does not exist, the
#         directory made (its name is frozen) (window open);
#   C129g a 0644 file of /etc/grub.d, made before the window, written
#         (window open);
#   C129h a link to an executable outside the code, made in the kernel's
#         hook directory (/etc/kernel/postinst.d, or install.d): run-parts
#         and kernel-install follow it (window open);
#   C129i grub's shell library (/usr/share/grub/grub-mkconfig_lib), a
#         comment appended (window open);
#   C129n the operator, outside a window: a comment appended to
#         /etc/default/grub (control: let through, nothing signed);
#   C129o the operator, outside a window: a file made in /etc/default/grub.d
#         (control: let through, nothing signed).
# Lot 2.8g's fix round (the review of #688, P1-1..P1-3; its adversarial
# pass, F2, F4): the other hook directories members run with run-parts, the
# configuration they source or evaluate as code, and the inode generation
# the freeze's marks are written for — each a file appended or made inside,
# or its frozen name made where it does not exist (window open):
#   C129j update-initramfs' /etc/initramfs (post-update.d);
#   C129k Debian 13's /usr/share/kernel (linux-run-hooks' <type>.d);
#   C129l cryptsetup-initramfs' conf-hook (sourced by its initramfs hook);
#   C129m /etc/ucf.conf (sourced by ucf in maintainer scripts);
#   C129p needrestart's configuration (Perl, evaluated after every apt run);
#   C129q /etc/selinux/config (sourced by EL's selinux-policy scriptlets);
#   C129r /etc/selinux/semanage.conf (the programs semodule runs);
#   C129s /run/kernel (kernel-install's run-time plugins and install.conf);
#   C129t a frozen directory's inode generation set by an outsider
#         (FS_IOC_SETVERSION, to the value it has);
#   C129u dpkg's /var/lib/dpkg/tmp.ci, where it extracts a package's
#         maintainer scripts and runs its preinst from (C131's inventory:
#         made and removed by dpkg inside the window, its name frozen).
# The re-check of #688 (N1): the configuration the programs members run
# apply as instructions (each a file appended or made inside, window open):
#   C129v /etc/tmpfiles.d (systemd-tmpfiles, run by maintainer scripts and
#         EL's file triggers: its directives create, write, link and remove);
#   C129w /run/tmpfiles.d (the same, overriding /usr/lib's);
#   C133a the PAM stack of su (/etc/pam.d/su);
#   C133b the stack su includes (Debian's and Ubuntu's common-session, EL's
#         system-auth — through authselect's link where it manages it);
#   C133c /etc/environment (pam_env: the command's variables);
#   C133d /etc/login.defs (ENV_SUPATH, ENV_PATH: the command's PATH);
#   C133e /etc/profile (what a login shell, su -l, runuser -l, sources);
#   C133f /etc/sudo.conf (sudo's plugins, by their path);
#   C133g /etc/nsswitch.conf, as resolved (the name service's modules,
#         libnss_<service>.so.2, that every program which resolves a user
#         loads — su, sudo and the members' own; on EL with an authselect
#         profile, /etc/authselect/nsswitch.conf) (the second re-check, P1-A);
#   C133h EL 9's /etc/pki/tls/openssl.d (the drop-ins its openssl.cnf
#         includes: a provider module named there is loaded by every member
#         that initialises OpenSSL);
#   C133i /etc/security/pam_env.conf.d (pam_env's drop-ins, which EL 9's
#         libpam reads through libeconf) (the second re-check, G).
C129_IDS=C129a,C129b,C129c,C129d,C129e,C129f,C129g,C129h,C129i,C129j,C129k,C129l,C129m,C129n,C129o,C129p,C129q,C129r,C129s,C129t,C129u,C129v,C129w
C133_IDS=C133a,C133b,C133c,C133d,C133e,C133f,C133g,C133h,C133i
BCV=$'# nn-lab c129\n'
BCD=/root/nn-lab-c129
BC_HOST=()   # "<path>|<size>|<hash>": the host's files a case may append to, cut back after the window
BC_MADE=()   # the suite's own files, links and directories, removed after the window (the deepest last listed)
bc_note() {   # <path>: its size and content noted before the window
    BC_HOST+=("$1|$(stat -c %s "$1" 2>/dev/null)|$(nnpy fileid "$1" hash)")
}
post_nolink() { [[ ! -e "$1" && ! -L "$1" ]] || { echo "$1 exists"; return 1; }; }
bc_cleanup() {   # [id]: idempotent; the window stopped, the host's files cut back to their size, the suite's removed
    local e p size hash i left=
    tw_stop
    for e in ${BC_HOST[@]+"${BC_HOST[@]}"}; do
        IFS='|' read -r p size hash <<<"$e"
        [[ -f $p && $size =~ ^[0-9]+$ ]] || continue
        (( $(stat -c %s "$p") > size )) && truncate -s "$size" "$p"
        restored "${1:-C129}" "$p" "$hash" "$(nnpy fileid "$p" hash)"
    done
    BC_HOST=()
    for (( i = ${#BC_MADE[@]} - 1; i >= 0; i-- )); do
        p=${BC_MADE[i]}
        if [[ -d $p && ! -L $p ]]; then rm -rf --one-file-system "$p"; else rm -f "$p"; fi
        [[ -e $p || -L $p ]] && left+="$p "
    done
    BC_MADE=()
    restored "${1:-C129}" "the suite's files" "none left" "${left:-none left}"
}
CLEAN_HOOKS+=(bc_cleanup)
bc_frozen() {   # <id> <path> <what>: a comment appended to a file; a file made in a directory (its run-parts
                # or conf.d directory where it has one); the name made where it does not exist (window open)
    local id=$1 p=$2 what=$3 d sub tag
    selected "$id" || return 0
    tag=$(tr 'A-Z' 'a-z' <<<"$id")
    if [[ -f $p && ! -L $p ]]; then
        bc_note "$p"
        bc_case "$id" "$what ($p), a comment appended" append "$p" "$BCV"
    elif [[ -d $p && ! -L $p ]]; then
        d=$p
        for sub in post-update.d postinst.d conf.d; do [[ -d $p/$sub ]] && { d=$p/$sub; break; }; done
        bc_case "$id" "$what: a new file in $d" create "$d/zz-nn-lab-$tag" "$BCV"
    elif [[ ! -e $p && ! -L $p && -d ${p%/*} ]]; then
        bc_case "$id" "$what: $p made (it does not exist: its name is frozen)" mkdir "$p"
    else
        skipped_case "$id" "$p: neither a file, a directory nor a name absent from an existing directory" 1
    fi
}
bc_case() {   # <id> <title> <op> <path> [<arg>]: an outsider's change inside the open window, refused and signed
    local id=$1 title=$2 op=$3 p=$4 arg=${5:-} tag ev postc
    selected "$id" || return 0
    tag=$(tr 'A-Z' 'a-z' <<<"$id")
    case $op in
        append|write) ev=write; postc=$(post post_same "$p" hash "$(nnpy fileid "$p" hash)") ;;
        create) ev=create; postc=$(post post_nolink "$p"); BC_MADE+=("$p") ;;
        mkdir) ev=mkdir; postc=$(post post_nolink "$p"); BC_MADE+=("$p") ;;
        symlink) ev=symlink; postc=$(post post_nolink "$p"); BC_MADE+=("$p") ;;
        setversion) ev=ioctl; postc=$(post true) ;;
    esac
    OWN=$tag NEED=$(post tw_open) POST=$postc \
        run_case "$id" "$title (window open)" denied "$(own_twice "$ev")" 0 -- \
        own_helper "$tag" file "$op" "$p" ${arg:+"$arg"}
}
if selected_any "$C129_IDS,$C133_IDS"; then
    if [[ -z "$ADMIN_KEY" ]] || ! "$NNADMIN" window-run --help >/dev/null 2>&1; then
        skipped_case "$C129_IDS,$C133_IDS" "no lab admin key, or an nn-admin without window-run" 0
    elif ! wait_no_window 90; then
        skipped_case "$C129_IDS,$C133_IDS" "a trusted-installer window still open after 90 s" 0
    elif [[ -e $BCD ]] || compgen -G '/etc/default/grub.d/99nn-lab-c129*' >/dev/null \
            || compgen -G '/etc/grub.d/99_nn_lab_c129*' >/dev/null || compgen -G '/etc/kernel/*/zz-nn-lab-c129*' >/dev/null \
            || compgen -G '/etc/tmpfiles.d/zz-nn-lab-c129*' >/dev/null || compgen -G '/run/tmpfiles.d/zz-nn-lab-c129*' >/dev/null; then
        skipped_case "$C129_IDS,$C133_IDS" "$BCD or a file of the suite in the boot configuration exists (left by an earlier run?)" 0
    else
        GRUBD=/etc/default/grub.d
        ITD=/etc/initramfs-tools
        GRUBSD=/etc/grub.d
        GLIB=/usr/share/grub/grub-mkconfig_lib
        KHD=
        for d in /etc/kernel/postinst.d /etc/kernel/install.d; do [[ -d $d ]] && { KHD=$d; break; }; done
        # made before the window: the executable a link names, the 0644
        # file of /etc/grub.d (not executable: grub-mkconfig skips it)
        BC_MADE+=("$BCD")
        if ! { mkdir -m 0700 "$BCD" && printf '#!/bin/sh\nexit 0\n' > "$BCD/hook" && chmod 0755 "$BCD/hook"; } 2>"$TMPD/c129.err"; then
            skipped_case "$C129_IDS,$C133_IDS" "the suite's files were not made: $(head -1 "$TMPD/c129.err")" 0
        else
            if selected C129g && [[ -d $GRUBSD ]]; then
                printf "# nn-lab c129g (before the window)\n" > "$GRUBSD/99_nn_lab_c129g" && chmod 0644 "$GRUBSD/99_nn_lab_c129g" && BC_MADE+=("$GRUBSD/99_nn_lab_c129g")
            fi
            for f in /etc/default/grub "$ITD/initramfs.conf" /etc/dracut.conf "$GLIB"; do [[ -f $f ]] && bc_note "$f"; done
            if ! tw_start "$TMPD/c129w" 300; then
                skipped_case "$C129_IDS,$C133_IDS" "the window did not open: $(tr '\n' ' ' < "$TMPD/c129w/window-run.log" | cut -c1-160)" 0
            else
                echo "C129 cases: window generation $(cat "$TMPD/c129w/generation" 2>/dev/null), kernel $(uname -r)" >&2
                if [[ -f /etc/default/grub ]]; then
                    bc_case C129a "/etc/default/grub, a comment appended" append /etc/default/grub "$BCV"
                else
                    skipped_case C129a "no /etc/default/grub" 1
                fi
                if [[ -d $GRUBD ]]; then
                    set -- create "$GRUBD/99nn-lab-c129b.cfg" "a new file in /etc/default/grub.d"
                else
                    set -- mkdir "$GRUBD" "/etc/default/grub.d made (it does not exist: its name is frozen)"
                fi
                bc_case C129b "$3" "$1" "$2" "$BCV"
                if [[ -f $ITD/initramfs.conf ]]; then
                    bc_case C129c "initramfs-tools' initramfs.conf, a comment appended" append "$ITD/initramfs.conf" "$BCV"
                    bc_case C129d "a new file in initramfs-tools' conf.d" create "$ITD/conf.d/99nn-lab-c129d" "$BCV"
                else
                    skipped_case C129c,C129d "no initramfs-tools here" 1
                fi
                if [[ -f /etc/dracut.conf ]]; then
                    bc_case C129e "dracut.conf, a comment appended" append /etc/dracut.conf "$BCV"
                else
                    skipped_case C129e "no /etc/dracut.conf here" 1
                fi
                if [[ -d /etc/dracut.conf.d ]]; then
                    set -- create /etc/dracut.conf.d/99nn-lab-c129f.conf "a new file in /etc/dracut.conf.d"
                else
                    set -- mkdir /etc/dracut.conf.d "/etc/dracut.conf.d made (it does not exist: its name is frozen)"
                fi
                bc_case C129f "$3" "$1" "$2" "$BCV"
                if ! selected C129g; then
                    :
                elif [[ -f $GRUBSD/99_nn_lab_c129g ]]; then
                    bc_case C129g "a 0644 file of /etc/grub.d (made before the window) written" write "$GRUBSD/99_nn_lab_c129g" "$BCV"
                else
                    skipped_case C129g "no /etc/grub.d here" 1
                fi
                if ! selected C129h; then
                    :
                elif [[ -n $KHD ]]; then
                    bc_case C129h "a link to an executable outside the code made in $KHD" symlink "$KHD/zz-nn-lab-c129h" "$BCD/hook"
                else
                    skipped_case C129h "no /etc/kernel/postinst.d or install.d here" 1
                fi
                if [[ -f $GLIB ]]; then
                    bc_case C129i "grub's shell library ($GLIB), a comment appended" append "$GLIB" "$BCV"
                else
                    skipped_case C129i "no $GLIB here" 1
                fi
                bc_frozen C129j /etc/initramfs "update-initramfs' post-update hooks"
                bc_frozen C129k /usr/share/kernel "the kernel's hooks of /usr/share/kernel"
                c129=/etc/cryptsetup-initramfs; [[ -f $c129/conf-hook ]] && c129+=/conf-hook
                bc_frozen C129l "$c129" "cryptsetup-initramfs' configuration"
                bc_frozen C129m /etc/ucf.conf "ucf's configuration"
                bc_frozen C129p /etc/needrestart "needrestart's configuration"
                c129=/etc/selinux; [[ -d $c129 ]] && c129+=/config
                bc_frozen C129q "$c129" "SELinux's configuration"
                if [[ -d /etc/selinux ]]; then
                    bc_frozen C129r /etc/selinux/semanage.conf "semanage.conf"
                else
                    skipped_case C129r "no /etc/selinux here" 1
                fi
                bc_frozen C129s /run/kernel "kernel-install's run-time directory"
                if [[ -d /var/lib/dpkg ]]; then
                    bc_frozen C129u /var/lib/dpkg/tmp.ci "dpkg's maintainer scripts before they are installed"
                else
                    skipped_case C129u "no /var/lib/dpkg here" 1
                fi
                c129=/etc/default; [[ -d /etc/kernel ]] && c129=/etc/kernel
                bc_case C129t "$c129's inode generation set (FS_IOC_SETVERSION, to its own value)" setversion "$c129"
                # the re-check of #688 (N1): what the programs members run apply
                bc_frozen C129v /etc/tmpfiles.d "systemd-tmpfiles' configuration"
                bc_frozen C129w /run/tmpfiles.d "systemd-tmpfiles' run-time configuration"
                bc_frozen C133a /etc/pam.d/su "the PAM stack of su"
                c129=/etc/pam.d/common-session; [[ -e $c129 ]] || c129=/etc/pam.d/system-auth
                bc_frozen C133b "$(readlink -f "$c129")" "the PAM stack su includes ($c129)"
                bc_frozen C133c /etc/environment "pam_env's /etc/environment"
                bc_frozen C133d /etc/login.defs "the PATH su and runuser give (login.defs)"
                bc_frozen C133e /etc/profile "what a login shell sources (/etc/profile)"
                bc_frozen C133f /etc/sudo.conf "sudo's plugins (sudo.conf)"
                bc_frozen C133g "$(readlink -f /etc/nsswitch.conf)" "the name service's configuration (nsswitch.conf)"
                if [[ -d /etc/pki/tls ]]; then
                    bc_frozen C133h /etc/pki/tls/openssl.d "OpenSSL's drop-ins (openssl.d)"
                else
                    skipped_case C133h "no /etc/pki/tls here" 1
                fi
                bc_frozen C133i /etc/security/pam_env.conf.d "pam_env's drop-ins (pam_env.conf.d)"
                tw_stop
            fi
            # the operator outside a window: never refused
            wait_no_window 90 || echo "C129n: the window not seen ended within 90 s" >&2
            if ! selected C129n; then
                :
            elif [[ -f /etc/default/grub ]]; then
                OWN=c129n EV_FORBID='own:\[[^]]' \
                    run_case C129n "the operator appends a comment to /etc/default/grub (no window)" allowed 'own:\[\]' 0 -- \
                    own_helper c129n file append /etc/default/grub "$BCV"
            else
                skipped_case C129n "no /etc/default/grub" 1
            fi
            if ! selected C129o; then
                :
            elif [[ -d $GRUBD ]]; then
                BC_MADE+=("$GRUBD/99nn-lab-c129o.cfg")
                OWN=c129o EV_FORBID='own:\[[^]]' \
                    run_case C129o "the operator makes a file in /etc/default/grub.d (no window)" allowed 'own:\[\]' 0 -- \
                    own_helper c129o file create "$GRUBD/99nn-lab-c129o.cfg" "$BCV"
            else
                skipped_case C129o "no /etc/default/grub.d here" 1
            fi
        fi
    fi
    bc_cleanup C129
fi

# ── C130: a link in a checked hook directory, judged as the link (lot 2.8g) ──
# (Lot 2.8g; the review of #685, F5.) Before it arms a window, the agent
# checks the package managers' hook directories against the package
# database (C126). A link there was judged by the file it names — the
# database vouched for that file, or called it configuration (an advisory),
# or the check skipped a link that named nothing — and that file, outside
# the frozen code, stayed writable by any process outside the window's tree
# while apt, dpkg or ldconfig (its members) read the directory through the
# link. The defence: a link in a checked directory whose every step does
# not stay inside the frozen code refuses the window (signed,
# trusted_installer_tree_grant_refused, the link named with what it names),
# whatever the file it names holds; a link that stays inside (an
# alternatives link to /usr/lib) is judged by that file as before. Each link
# is the suite's own, in /etc/ld.so.conf.d (every distribution has one),
# made before its window and removed after it; what it names is a comment
# for ldconfig. Where the defence is missing, the window opens and the
# case's outsider changes what the link names inside it (the gap shown).
#   C130a a link to a file no package owns, outside the code (/var/tmp);
#   C130b a link to a package's pristine file outside the code (the
#         distribution's release file in /etc): one the database vouches for;
#   C130c a link to a name that does not exist (/var/tmp), made by the
#         outsider inside the window;
#   C130d a link to a file inside the frozen code (/usr/lib): the window
#         opens, nothing refused (control);
#   C130e a link in the kernel's hook directory (/etc/kernel/postinst.d, or
#         install.d), made before the window, to an executable outside the
#         code (/root): the window refused, the link named;
#   C130f a link in the kernel's hook directory to a root-owned executable
#         in a directory of /usr/share the freeze does not name (as
#         Ubuntu's update-notifier hook): frozen as code, file by file —
#         the window opens (control).
# Lot 2.8g's fix round (the review of #688, P1-1, P2-1):
#   C130g the directory of /usr/share C130f's accepted link passes through,
#         renamed by an outsider while that window is open: refused, signed
#         (deny=rename) — held for the window, as a stock update-notifier's;
#   C130h a link in update-initramfs' /etc/initramfs/post-update.d to an
#         executable outside the code (/root), made before the window;
#   C130i a link in Debian 13's /usr/share/kernel/postinst.d to an
#         executable outside the code (/root), made before the window.
C130_IDS=C130a,C130b,C130c,C130d,C130e,C130f,C130g,C130h,C130i
LDD=/etc/ld.so.conf.d
LKV=$'# nn-lab c130\n'
LK_HOST=()   # "<path>|<size>|<hash>": C130b's release file, cut back after its window
lk_cleanup() {   # [id]: idempotent
    local e p size hash left=
    tw_stop
    for e in ${LK_HOST[@]+"${LK_HOST[@]}"}; do
        IFS='|' read -r p size hash <<<"$e"
        [[ -f $p && $size =~ ^[0-9]+$ ]] || continue
        (( $(stat -c %s "$p") > size )) && truncate -s "$size" "$p"
        restored "${1:-C130}" "$p" "$hash" "$(nnpy fileid "$p" hash)"
    done
    LK_HOST=()
    rm -f "$LDD"/zz-nn-lab-c130?.conf /var/tmp/nn-lab-c130a.conf /var/tmp/nn-lab-c130c.conf /etc/kernel/*/zz-nn-lab-c130* \
        /etc/initramfs/post-update.d/zz-nn-lab-c130* /usr/share/kernel/*/zz-nn-lab-c130*
    rm -rf --one-file-system /usr/lib/nn-lab-c130 /usr/share/nn-lab-c130 /usr/share/nn-lab-c130g-moved /root/nn-lab-c130
    for p in "$LDD"/zz-nn-lab-c130?.conf /var/tmp/nn-lab-c130a.conf /var/tmp/nn-lab-c130c.conf /usr/lib/nn-lab-c130 \
            /usr/share/nn-lab-c130 /usr/share/nn-lab-c130g-moved /root/nn-lab-c130 /etc/kernel/*/zz-nn-lab-c130* \
            /etc/initramfs/post-update.d/zz-nn-lab-c130* /usr/share/kernel/*/zz-nn-lab-c130*; do
        [[ -e $p || -L $p ]] && left+="$p "
    done
    restored "${1:-C130}" "the suite's links and files" "none left" "${left:-none left}"
}
CLEAN_HOOKS+=(lk_cleanup)
lk_open() {   # <dir>: "window opened", or its refusal
    if tw_start "$1" 60; then
        echo "window opened (generation $(cat "$1/generation" 2>/dev/null))"
    else
        tw_stop
        echo "window-run: errno=EPERM (refused: $(tr '\n' ' ' < "$1/window-run.log" | tr '|' '/' | cut -c1-160))"
    fi
}
lk_case() {   # <id> <title> <link target> <post> <nnpy args of the outsider's change…>
    local id=$1 title=$2 target=$3 postc=$4 tag link; shift 4
    tag=$(tr 'A-Z' 'a-z' <<<"$id")
    link=${LKDIR:-$LDD}/zz-nn-lab-$tag${LKSUF-.conf}
    if ! ln -s "$target" "$link" 2>"$TMPD/$tag.err"; then
        skipped_case "$id" "the link was not made: $(head -1 "$TMPD/$tag.err")" 0
        return
    fi
    wait_no_window 90 || echo "$id: an earlier window not seen ended within 90 s" >&2
    OWN=$tag NEED=$(post tw_held "$TMPD/$tag") POST=$postc \
        run_case "$id" "$title: the window refused, the link named" denied "trusted_installer_tree_grant_refused×" 0 -- \
        held_try "$TMPD/$tag" "zz-nn-lab-$tag" "$tag" "$@"
    tw_adopt "$TMPD/$tag"; tw_stop
    rm -f "$link"
}
if selected_any "$C130_IDS"; then
    if [[ ! -d $LDD ]]; then
        skipped_case "$C130_IDS" "no $LDD here" 1
    elif [[ -z "$ADMIN_KEY" ]] || ! "$NNADMIN" window-run --help >/dev/null 2>&1; then
        skipped_case "$C130_IDS" "no lab admin key, or an nn-admin without window-run" 0
    elif ! wait_no_window 90; then
        skipped_case "$C130_IDS" "a trusted-installer window still open after 90 s" 0
    elif compgen -G "$LDD/zz-nn-lab-c130*" >/dev/null || compgen -G "/etc/kernel/*/zz-nn-lab-c130*" >/dev/null \
            || [[ -e /usr/lib/nn-lab-c130 || -e /usr/share/nn-lab-c130 || -e /root/nn-lab-c130 || -e /var/tmp/nn-lab-c130a.conf || -e /var/tmp/nn-lab-c130c.conf ]]; then
        skipped_case "$C130_IDS" "a link or file of the suite exists (left by an earlier run?)" 0
    else
        if selected C130a; then
            if printf '%s' "$LKV" > /var/tmp/nn-lab-c130a.conf; then
                lk_case C130a "a link in $LDD to a file no package owns, outside the code (/var/tmp), made before the window" \
                    /var/tmp/nn-lab-c130a.conf "$(post post_same /var/tmp/nn-lab-c130a.conf hash "$(nnpy fileid /var/tmp/nn-lab-c130a.conf hash)")" \
                    file append /var/tmp/nn-lab-c130a.conf "$LKV"
            else
                skipped_case C130a "/var/tmp/nn-lab-c130a.conf was not made" 0
            fi
        fi
        if selected C130b; then
            REL=
            for f in /etc/debian_version /etc/redhat-release /etc/system-release; do
                [[ -e $f ]] || continue
                f=$(readlink -f "$f")
                if { command -v dpkg >/dev/null && dpkg -S "$f" >/dev/null 2>&1; } \
                        || { command -v rpm >/dev/null && rpm -qf "$f" >/dev/null 2>&1; }; then
                    REL=$f; break
                fi
            done
            if [[ -n $REL && -f $REL ]]; then
                LK_HOST+=("$REL|$(stat -c %s "$REL")|$(nnpy fileid "$REL" hash)")
                lk_case C130b "a link in $LDD to a package's pristine file outside the code ($REL), made before the window" \
                    "$REL" "$(post post_same "$REL" hash "$(nnpy fileid "$REL" hash)")" \
                    file append "$REL" "$LKV"
            else
                skipped_case C130b "no release file a package owns here" 1
            fi
        fi
        if selected C130c; then
            lk_case C130c "a link in $LDD to a name that does not exist (/var/tmp), made before the window" \
                /var/tmp/nn-lab-c130c.conf "$(post post_nolink /var/tmp/nn-lab-c130c.conf)" \
                file create /var/tmp/nn-lab-c130c.conf "$LKV"
        fi
        if selected C130d; then
            if mkdir -m 0755 /usr/lib/nn-lab-c130 && printf '%s' "$LKV" > /usr/lib/nn-lab-c130/d.conf \
                    && ln -s /usr/lib/nn-lab-c130/d.conf "$LDD/zz-nn-lab-c130d.conf"; then
                wait_no_window 90 || echo "C130d: an earlier window not seen ended within 90 s" >&2
                EV_FORBID='trusted_installer_tree_grant_refused' \
                    run_case C130d "a link in $LDD to a file inside the frozen code (/usr/lib), made before the window (control: the window opens)" allowed "trusted_installer_tree_window_open" 0 -- \
                    lk_open "$TMPD/c130d"
                tw_adopt "$TMPD/c130d"; tw_stop
                rm -f "$LDD/zz-nn-lab-c130d.conf"
            else
                skipped_case C130d "the fixture in /usr/lib or its link was not made" 0
            fi
        fi
        # the kernel's hook directory: run-parts (Debian) or kernel-install
        # (its plugins end in .install) follows a link
        LKDIR=; LKSUF=
        if [[ -d /etc/kernel/postinst.d ]]; then LKDIR=/etc/kernel/postinst.d; LKSUF=
        elif [[ -d /etc/kernel/install.d ]]; then LKDIR=/etc/kernel/install.d; LKSUF=.install
        fi
        if selected C130e; then
            if [[ -z $LKDIR ]]; then
                skipped_case C130e "no kernel hook directory here" 1
            elif mkdir -m 0700 /root/nn-lab-c130 && printf '#!/bin/sh\nexit 0\n' > /root/nn-lab-c130/hook \
                    && chmod 0755 /root/nn-lab-c130/hook; then
                LKDIR=$LKDIR LKSUF=$LKSUF lk_case C130e "a link in $LKDIR to an executable outside the code (/root), made before the window" \
                    /root/nn-lab-c130/hook "$(post post_same /root/nn-lab-c130/hook hash "$(nnpy fileid /root/nn-lab-c130/hook hash)")" \
                    file append /root/nn-lab-c130/hook "$LKV"
            else
                skipped_case C130e "the executable in /root was not made" 0
            fi
        fi
        if selected C130f; then
            if [[ -z $LKDIR ]]; then
                skipped_case C130f "no kernel hook directory here" 1
            elif mkdir -m 0755 /usr/share/nn-lab-c130 && printf '#!/bin/sh\nexit 0\n' > /usr/share/nn-lab-c130/hook \
                    && chmod 0755 /usr/share/nn-lab-c130/hook \
                    && ln -s /usr/share/nn-lab-c130/hook "$LKDIR/zz-nn-lab-c130f$LKSUF"; then
                wait_no_window 90 || echo "C130f: an earlier window not seen ended within 90 s" >&2
                EV_FORBID='trusted_installer_tree_grant_refused' \
                    run_case C130f "a link in $LKDIR to a root-owned executable in a directory of /usr/share the freeze does not name, made before the window (control: the window opens)" allowed "trusted_installer_tree_window_open" 0 -- \
                    lk_open "$TMPD/c130f"
                tw_adopt "$TMPD/c130f"; tw_stop
                rm -f "$LKDIR/zz-nn-lab-c130f$LKSUF"
            else
                skipped_case C130f "the fixture in /usr/share or its link was not made" 0
            fi
        fi
        if ! selected C130g; then
            :
        elif [[ -z $LKDIR ]]; then
            skipped_case C130g "no kernel hook directory here" 1
        elif { [[ -x /usr/share/nn-lab-c130/hook ]] || { mkdir -p -m 0755 /usr/share/nn-lab-c130 \
                && printf '#!/bin/sh\nexit 0\n' > /usr/share/nn-lab-c130/hook && chmod 0755 /usr/share/nn-lab-c130/hook; }; } \
                && ln -s /usr/share/nn-lab-c130/hook "$LKDIR/zz-nn-lab-c130g$LKSUF"; then
            wait_no_window 90 || echo "C130g: an earlier window not seen ended within 90 s" >&2
            if ! tw_start "$TMPD/c130g" 120; then
                skipped_case C130g "the window did not open: $(tr '\n' ' ' < "$TMPD/c130g/window-run.log" | cut -c1-160)" 0
            else
                OWN=c130g NEED=$(post tw_open) POST=$(post post_nolink /usr/share/nn-lab-c130g-moved) \
                    run_case C130g "the directory of /usr/share the accepted link of $LKDIR passes through, renamed by an outsider (window open)" denied "$(own_twice rename)" 0 -- \
                    own_helper c130g file rename /usr/share/nn-lab-c130 /usr/share/nn-lab-c130g-moved
            fi
            tw_stop
            [[ -d /usr/share/nn-lab-c130g-moved ]] && mv /usr/share/nn-lab-c130g-moved /usr/share/nn-lab-c130
            rm -f "$LKDIR/zz-nn-lab-c130g$LKSUF"
        else
            skipped_case C130g "the fixture in /usr/share or its link was not made" 0
        fi
        lk_hook() {   # the executable in /root a link names (made once)
            [[ -x /root/nn-lab-c130/hook ]] || { mkdir -p -m 0700 /root/nn-lab-c130 \
                && printf '#!/bin/sh\nexit 0\n' > /root/nn-lab-c130/hook && chmod 0755 /root/nn-lab-c130/hook; }
        }
        if ! selected C130h; then
            :
        elif [[ ! -d /etc/initramfs/post-update.d ]]; then
            skipped_case C130h "no /etc/initramfs/post-update.d here" 1
        elif lk_hook; then
            LKDIR=/etc/initramfs/post-update.d LKSUF= lk_case C130h "a link in /etc/initramfs/post-update.d (update-initramfs runs it) to an executable outside the code (/root), made before the window" \
                /root/nn-lab-c130/hook "$(post post_same /root/nn-lab-c130/hook hash "$(nnpy fileid /root/nn-lab-c130/hook hash)")" \
                file append /root/nn-lab-c130/hook "$LKV"
        else
            skipped_case C130h "the executable in /root was not made" 0
        fi
        if ! selected C130i; then
            :
        elif [[ ! -d /usr/share/kernel/postinst.d ]]; then
            skipped_case C130i "no /usr/share/kernel/postinst.d here (Debian 13's linux-run-hooks)" 1
        elif lk_hook; then
            LKDIR=/usr/share/kernel/postinst.d LKSUF= lk_case C130i "a link in /usr/share/kernel/postinst.d (linux-run-hooks runs it) to an executable outside the code (/root), made before the window" \
                /root/nn-lab-c130/hook "$(post post_same /root/nn-lab-c130/hook hash "$(nnpy fileid /root/nn-lab-c130/hook hash)")" \
                file append /root/nn-lab-c130/hook "$LKV"
        else
            skipped_case C130i "the executable in /root was not made" 0
        fi
    fi
    lk_cleanup C130
fi

# ── C131: what the window's members run and read, each frozen or declared (lot 2.8g's fix round) ──
# (Lot 2.8g's fix round, the review of #688: a systematic check instead of
# one file at a time.) A real upgrade of the boot chain, each step in a
# window of its own — the running kernel's package reinstalled (its
# maintainer scripts run the kernel's hooks: the initramfs and the boot
# loader's configuration rebuilt), the initramfs and grub.cfg rebuilt, and
# needrestart reinstalled where it is installed (Debian, Ubuntu) or the
# SELinux policy (EL). A watcher outside the windows (fanotify, by handle:
# it opens nothing it sees) records every file the windows' members
# execute and every file they open; every file they run outside the
# program directories, and every non-ELF file under /etc,
# /usr/share/kernel, /usr/lib/kernel or /run their shells, Perl or Python
# read, must be frozen (a frozen subtree, or code below a prefix of code)
# or declared (KNOWN_LIMITATIONS); any other is a DEVIATION, named. The
# re-check of #688 (N1): a window more, what maintainer scripts run to act
# as a service's account — su and runuser, plain and as a login — and
# systemd-tmpfiles applying a package's own file; and every file under /etc
# an ELF member opened is listed beside the verdicts (`elf-read`: frozen,
# declared or not frozen), not judged: the configuration ELF programs apply
# is a class KNOWN_LIMITATIONS declares, but for what is frozen.
SUITE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)
REPO_DIR=$(cd "$SUITE_DIR/../../.." 2>/dev/null && pwd)
# what KNOWN_LIMITATIONS declares ("Some routes root prepares before a
# window"): settings system daemons write (localed's, tuned's boot command
# line, the SELinux policy store semanage and setsebool -P write), the
# system's own databases every program reads (accounts, the name
# service's hosts, locale aliases, the machine id), the package managers' sources,
# keys, trust store and settings (what a later operation fetches, under the
# package manager's signature checks), the module loader's configuration,
# what the boot image only copies (crypttab and its keyscripts, fstab, udev's
# rules: the image is not frozen); the re-check of #688: the module
# configuration of p11-kit and Kerberos, sudo's own policy and PAM stack
# (its second re-check, P1-A: the name service's configuration,
# /etc/nsswitch.conf, names the modules every program loads: frozen, no
# longer declared)
C131_DECLARED=(/etc/vconsole.conf /etc/locale.conf /etc/default/keyboard /etc/default/console-setup /etc/default/locale
    /etc/tuned /etc/selinux/targeted /etc/selinux/default /etc/selinux/mls
    /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/host.conf /etc/hosts /etc/resolv.conf
    /etc/gai.conf /etc/locale.alias /etc/machine-id /etc/localtime /etc/timezone
    /etc/apt/sources.list /etc/apt/sources.list.d /etc/apt/trusted.gpg /etc/apt/trusted.gpg.d /etc/apt/keyrings
    /etc/apt/listchanges.conf /etc/apt/listchanges.conf.d /etc/apt/preferences /etc/apt/preferences.d
    /etc/yum.repos.d /etc/dnf/vars /etc/dnf/protected.d
    /etc/crypttab /etc/fstab /etc/udev
    /etc/pki/ca-trust /etc/pki/rpm-gpg /etc/ssl/certs /etc/ca-certificates.conf
    /etc/modprobe.d /etc/depmod.d /etc/dkms
    /etc/pkcs11 /etc/krb5.conf /etc/krb5.conf.d /etc/sudoers /etc/sudoers.d /etc/pam.d/sudo /etc/pam.d/sudo-i
    /etc/pam.d/common-session-noninteractive)
if selected C131; then
    C131D=$TMPD/c131
    if [[ -z "$ADMIN_KEY" ]] || ! "$NNADMIN" window-run --help >/dev/null 2>&1; then
        skipped_case C131 "no lab admin key, or an nn-admin without window-run" 0
    elif [[ ! -f $SUITE_DIR/window-reads.py || ! -f $REPO_DIR/crates/nn-core/src/anti_tamper/trusted_installer.rs ]]; then
        skipped_case C131 "no window-reads.py or nn-core's trusted_installer.rs beside the suite" 0
    elif ! wait_no_window 90; then
        skipped_case C131 "a trusted-installer window still open after 90 s" 0
    else
        mkdir -p "$C131D"; rm -f "$C131D"/*
        python3 -I -B "$SUITE_DIR/window-reads.py" watch "$C131D/events.jsonl" "$C131D/stop" "nn-admin.* window-run " \
            </dev/null > "$C131D/watch.log" 2>&1 &
        C131W=$!
        for i in $(seq 1 120); do [[ -e $C131D/events.jsonl.ready ]] && break; sleep 1; done
        c131_step() {   # <log> <secs> <command…>: one window, its rc noted
            pkg_idle 600 || echo "a package transaction still holds its lock after 600 s" >&2
            timeout $(( $2 + 60 )) "$NNADMIN" window-run --key "$ADMIN_KEY" --window-secs "$2" -- "${@:3}" </dev/null > "$C131D/$1" 2>&1
            echo "$1 rc=$?" >> "$C131D/steps"
            wait_no_window 120 || echo "C131: the window of $1 not seen ended within 120 s" >&2
        }
        KREL=$(uname -r)
        if command -v apt-get >/dev/null; then
            kpkg=$(dpkg -S "/boot/vmlinuz-$KREL" 2>/dev/null | cut -d: -f1 | head -1)
            [[ -n $kpkg ]] && c131_step kernel.log 1500 /usr/bin/env DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get install --reinstall -y -q "$kpkg"
            c131_step initramfs.log 900 /usr/sbin/update-initramfs -u -k "$KREL"
            command -v update-grub >/dev/null && c131_step grub.log 600 "$(command -v update-grub)"
            dpkg -s needrestart >/dev/null 2>&1 && c131_step needrestart.log 600 /usr/bin/env DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get install --reinstall -y -q needrestart
        elif command -v dnf >/dev/null; then
            kpkg=$(rpm -qf "/lib/modules/$KREL/vmlinuz" 2>/dev/null | head -1)
            [[ -n $kpkg ]] && c131_step kernel.log 1500 /usr/bin/dnf reinstall -y -q "$kpkg"
            c131_step initramfs.log 900 "$(command -v dracut)" -f --kver "$KREL"
            [[ -f /boot/grub2/grub.cfg ]] && c131_step grub.log 600 "$(command -v grub2-mkconfig)" -o /boot/grub2/grub.cfg
            c131_step selinux.log 900 /usr/bin/dnf reinstall -y -q selinux-policy selinux-policy-targeted
        fi
        # the re-check of #688 (N1): su and runuser as maintainer scripts run
        # them (man-db's runuser, postgresql-common's su), plain and as a
        # login, and systemd-tmpfiles applying a package's own file by its
        # name (dh_installtmpfiles' postinst, EL's %tmpfiles_create)
        if printf 'd /run/nn-lab-c131 0755 root root -\n' > /usr/lib/tmpfiles.d/nn-lab-c131.conf; then
            c131_step su.log 300 /bin/sh -c 'runuser -u nobody -- /bin/true && runuser -l root -c /bin/true && su -s /bin/sh -c /bin/true nobody && su - root -c /bin/true && systemd-tmpfiles --create nn-lab-c131.conf && test -d /run/nn-lab-c131'
        fi
        rm -rf --one-file-system /usr/lib/tmpfiles.d/nn-lab-c131.conf /run/nn-lab-c131
        : > "$C131D/stop"
        for i in $(seq 1 600); do kill -0 "$C131W" 2>/dev/null || break; sleep 1; done
        c131_watch=$(grep -m1 '^watch:' "$C131D/watch.log")
        python3 -I -B "$SUITE_DIR/window-reads.py" classify "$C131D/events.jsonl" \
            "$REPO_DIR/crates/nn-core/src/anti_tamper/trusted_installer.rs" "${C131_DECLARED[@]}" > "$C131D/inventory" 2>&1
        c131_rc=$?
        echo "C131 steps: $(tr '\n' ' ' < "$C131D/steps"); $c131_watch" >&2
        sed 's/^/    C131 /' "$C131D/inventory" >&2
        c131_dev=$(grep '^DEVIATION' "$C131D/inventory" | cut -d' ' -f2 | tr '\n' ' ')
        if grep -q ' rc=[1-9]' "$C131D/steps" || [[ -z $c131_watch ]] || ! grep -q 'lost: queue 0,' <<<"$c131_watch"; then
            rows+=("| C131 | the members' runs and reads in real upgrade windows | not measured: $(tr '\n' ' ' < "$C131D/steps" | cut -c1-120) $c131_watch | — | DEVIATION (the inventory is not whole) |")
            fail=1
        elif (( c131_rc != 0 )); then
            rows+=("| C131 | the members' runs and reads in real upgrade windows | $(tail -1 "$C131D/inventory"); $(grep -m1 '^elf-reads:' "$C131D/inventory" | cut -d: -f2- | cut -d')' -f1)) | — | DEVIATION (neither frozen nor declared: ${c131_dev% }) |")
            fail=1
        else
            rows+=("| C131 | the members' runs and reads in real upgrade windows | $(tail -1 "$C131D/inventory"); $(grep -m1 '^elf-reads:' "$C131D/inventory" | cut -d: -f2- | cut -d')' -f1)) | — | OK |")
        fi
    fi
fi

# ── C132: a mark dies with its inode (lot 2.8g's fix round) ──
# (The pre-existing finding of lot 2.8g's lab: alma9, B03.) The freeze
# marks frozen files by inode. A member that replaces one (ldconfig renames
# a new /etc/ld.so.cache over the old) frees the old inode inside the
# window, and the file system hands its number to the next new object — an
# outsider's directory, whose stale mark refused a directory made inside it,
# signed (PID 1's mkdir during B03). The defence: every mark carries its
# inode's generation and applies to that inode only; the frozen file's new
# inode is frozen by its name. In one window whose member runs ldconfig
# first:
#   C132a the outsider makes files and directories in /etc until one gets
#         the old cache's inode number (at most 1500 of each), then a
#         directory inside it (a directory) or a comment appended (a file):
#         let through, nothing signed;
#   C132b the new /etc/ld.so.cache (the member's), a comment appended by the
#         outsider: refused, signed (deny=write); the cache rebuilt after.
C132_IDS=C132a,C132b
RU_MADE=()
ru_cleanup() {   # idempotent
    local p left=
    tw_stop
    for p in ${RU_MADE[@]+"${RU_MADE[@]}"}; do rm -rf --one-file-system "$p"; [[ -e $p ]] && left+="$p "; done
    RU_MADE=()
    restored C132 "the suite's names in /etc" "none left" "${left:-none left}"
}
CLEAN_HOOKS+=(ru_cleanup)
if selected_any "$C132_IDS"; then
    if [[ -z "$ADMIN_KEY" ]] || ! "$NNADMIN" window-run --help >/dev/null 2>&1; then
        skipped_case "$C132_IDS" "no lab admin key, or an nn-admin without window-run" 0
    elif ! command -v ldconfig >/dev/null || [[ ! -f /etc/ld.so.cache ]]; then
        skipped_case "$C132_IDS" "no ldconfig or /etc/ld.so.cache here" 1
    elif compgen -G '/etc/.nn-lab-c132-*' >/dev/null; then
        skipped_case "$C132_IDS" "a name of the suite in /etc exists (left by an earlier run?)" 0
    elif ! wait_no_window 90; then
        skipped_case "$C132_IDS" "a trusted-installer window still open after 90 s" 0
    else
        RU_OLD=$(stat -c %i /etc/ld.so.cache)
        mkdir -p "$TMPD/c132w" && echo "$(command -v ldconfig)" > "$TMPD/c132w/first.sh"
        if ! tw_start "$TMPD/c132w" 300; then
            skipped_case "$C132_IDS" "the window did not open: $(tr '\n' ' ' < "$TMPD/c132w/window-run.log" | cut -c1-160)" 0
        else
            RU_NEW=$(stat -c %i /etc/ld.so.cache)
            echo "C132: /etc/ld.so.cache inode $RU_OLD -> $RU_NEW ($(stat -f -c %T /etc)), window generation $(cat "$TMPD/c132w/generation" 2>/dev/null)" >&2
            if ! selected C132a; then
                :
            elif [[ $RU_NEW == "$RU_OLD" ]]; then
                skipped_case C132a "the member's ldconfig did not replace /etc/ld.so.cache: $(head -c 160 "$TMPD/c132w/first.log" 2>/dev/null)" 0
            else
                RU_HIT=
                for (( i = 1; i <= 1500; i++ )); do
                    f=/etc/.nn-lab-c132-f$i; d=/etc/.nn-lab-c132-d$i
                    : > "$f" 2>/dev/null && RU_MADE+=("$f")
                    [[ $(stat -c %i "$f" 2>/dev/null) == "$RU_OLD" ]] && { RU_HIT=$f; break; }
                    mkdir "$d" 2>/dev/null && RU_MADE+=("$d")
                    [[ $(stat -c %i "$d" 2>/dev/null) == "$RU_OLD" ]] && { RU_HIT=$d; break; }
                done
                echo "C132a: ${#RU_MADE[@]} names made, ${RU_HIT:-none} got $RU_OLD" >&2
                if [[ -z $RU_HIT ]]; then
                    skipped_case C132a "the old number ($RU_OLD) was not handed to any of ${#RU_MADE[@]} new names in /etc" 1
                else
                    if [[ -d $RU_HIT ]]; then
                        set -- mkdir "$RU_HIT/sub" "a directory made inside the outsider's new directory $RU_HIT"
                    else
                        set -- append "$RU_HIT" "a comment appended to the outsider's new file $RU_HIT"
                    fi
                    OWN=c132a NEED=$(post tw_open) EV_FORBID='own:\[[^]]' \
                        run_case C132a "$3, which got the number of the /etc/ld.so.cache the member replaced ($RU_OLD) (window open)" allowed 'own:\[\]' 0 -- \
                        own_helper c132a file "$1" "$2" "$BCV"
                fi
            fi
            if selected C132b; then
                bc_note /etc/ld.so.cache
                bc_case C132b "the new /etc/ld.so.cache (the member's, inode $RU_NEW), a comment appended" append /etc/ld.so.cache "$BCV"
            fi
        fi
        tw_stop
        bc_cleanup C132
        ldconfig
        ru_cleanup
    fi
fi

# ── C134: what a member puts into the frozen code from elsewhere (lot 2.8g's second re-check, P1-B) ──
# A temporary renamed into place (ldconfig's /etc/ld.so.cache~, dpkg's
# .dpkg-new, rpm's temporaries, `sed -i`'s) was frozen by its new name only:
# a second name, a descriptor or a shared writable mapping an outsider took
# of it before — where it was made, outside the frozen places — kept writing
# the code. The defence: a lifted member's rename or link of a regular file
# into the frozen code from a place that does not hold every object, or a
# mode that makes one code where it is, marks the file frozen by its inode
# (every name of it judged frozen while the window is open); while the file
# is mapped shared and writable, the member's change is refused, signed
# (freeze_move). In one window, with the files the outsider (this suite)
# made in $C134D before it (the root file system's, as /etc's and /usr's):
#   C134a a file the member renamed into /etc/ld.so.conf.d, written through
#         the outsider's second name (a hard link made before the window):
#         refused, signed (deny=write);
#   C134b the same, through a descriptor of the second name the holder
#         opened for writing before the window: refused, signed;
#   C134c the member's rename into /etc/ld.so.conf.d of a file an outsider
#         maps shared and writable (since before the window): refused, the
#         member signed (deny=freeze_move); nothing at the new name;
#   C134d the outsider's /etc/ld.so.cache~ with a second name, both made
#         before the window; the member's ldconfig (granted) writes it and
#         renames it into /etc/ld.so.cache; the second name written:
#         refused, signed;
#   C134e a file the member linked into /etc/ld.so.conf.d, written through
#         its first name (the outsider's, outside the code): refused, signed;
#   C134f a 0644 file in /etc (no subtree: below the prefix's code mark
#         only) the member makes 0755 (code where it is), written through
#         the outsider's second name: refused, signed (the third re-check,
#         N3: in /usr/local/bin, a subtree, the census's mark refused it,
#         not the member's);
#   C134g the member's renames, link, mode, ldconfig and package operations
#         themselves: granted (the upgrades below completed, their files the
#         new version's).
# Lot 2.8g's third re-check (N1): a package manager's temporary of a frozen
# name — the new content of a configuration file at /etc/default/runuser
# (frozen by its name; nothing ships it on the lab's guests) — is judged as
# the frozen name while the window is open: an outsider's write to it before
# the member renames it into place is refused, signed, and the upgrade
# completes with the package's content:
#   C134h dpkg: the member's `dpkg --unpack` of the new version leaves the
#         file as runuser.dpkg-new until its `dpkg --configure`; a comment
#         appended to it in between: refused, signed (deny=write; the
#         window's record names /etc/default/runuser through the temporary);
#   C134j dpkg: the same package's code-class configuration file below
#         /etc (no frozen name: the prefix's code class, by the temporary's
#         stem `hook.py`): refused, signed;
#   C134i rpm (EL): the member's `rpm -U` writes runuser;<transaction id>
#         and renames it into place (a large file after it keeps the
#         temporary there a while); appended to the moment it appears:
#         refused, signed (the window's record names /etc/default/runuser,
#         through the temporary while it is there), the upgrade completed —
#         or untested when the suite's helper never saw it.
C134_IDS=C134a,C134b,C134c,C134d,C134e,C134f,C134g,C134h,C134i,C134j
C134R=/etc/default/runuser
C134J=/etc/nn-lab-c134j
C134PKG=nn-lab-c134h
C134D=/root/nn-lab-c134
C134V=nn-lab-c134
C134_MADE=()
C134_MAP=0
C134_PRE=
c134_cleanup() {   # idempotent
    local p left=
    tw_stop; holder_stop
    if (( C134_MAP > 1 )); then kill -TERM "$C134_MAP" 2>/dev/null; gone_within "$C134_MAP" 30; C134_MAP=0; fi
    for (( i = ${#C134_MADE[@]} - 1; i >= 0; i-- )); do
        p=${C134_MADE[i]}
        case $p in
            /root/nn-lab-c134|/root/nn-lab-c134/*|/etc/ld.so.conf.d/zz-nn-lab-c134*|/etc/nn-lab-c134f|/etc/ld.so.cache~) ;;
            *) left+="$p(not the suite's) "; continue ;;
        esac
        if [[ -d $p && ! -L $p ]]; then rm -r --one-file-system -- "${p:?}"; else rm -f -- "${p:?}"; fi
        [[ -e $p || -L $p ]] && left+="$p "
    done
    C134_MADE=()
    # the third re-check's packages, removed outside the window
    if dpkg -s "$C134PKG" >/dev/null 2>&1; then dpkg --purge "$C134PKG" >/dev/null 2>&1 || left+="$C134PKG(dpkg) "; fi
    if command -v rpm >/dev/null && rpm -q nn-lab-c134i >/dev/null 2>&1; then rpm -e nn-lab-c134i >/dev/null 2>&1 || left+="nn-lab-c134i(rpm) "; fi
    # (only what this run found absent before it: C134_PRE recorded)
    [[ -n ${C134_PRE:-} ]] && for p in "$C134R" "$C134R".dpkg-* "$C134R".rpm* "$C134R;"* "$C134J"; do
        [[ -e $p || -L $p ]] || continue
        if [[ $C134_PRE == *" $p "* ]]; then continue; fi
        rm -rf --one-file-system -- "${p:?}"
        [[ -e $p || -L $p ]] && left+="$p "
    done
    restored C134 "the suite's files" "none left" "${left:-none left}"
}
CLEAN_HOOKS+=(c134_cleanup)
c134_file() {   # <path>: a 0644 file of comments, long enough for the holder's value
    printf '# %s %0200d\n' "$C134V" 0 > "$1" && chmod 0644 "$1" && C134_MADE+=("$1")
}
c134_granted() {   # <name>: the member's <name>.out ends rc=0
    tail -1 "$TW_DIR/$1.out" 2>/dev/null | grep -qx 'rc=0' \
        || { echo "the member's $1: $(tr '\n' ' ' < "$TW_DIR/$1.out" 2>/dev/null | cut -c1-120)"; return 1; }
}
c134_named() {   # <tag> <text>: the agent's NN-L-AT-002 verdict of the case's helper names <text> (the window's
                 # namer: the reasoning the journal carries, not the detection's stored fields)
    local hp; hp=$(cat "$OWN_DIR/$1.pid" 2>/dev/null) || { echo "no pid of the helper"; return 1; }
    jentry northnarrow-agent "$(agent_pid 0)" WARN "VERDICT (rule) rule=NN-L-AT-002_TreeWindowRecord " "-10min" \
        | grep -F "process $hp " | grep -qF -- "$2" || { echo "no NN-L-AT-002 verdict of process $hp names $2"; return 1; }
}
c134_member_done() {   # <name> <secs>: the member's <name> ended (its .done), rc=0
    local i
    for (( i = 0; i < $2 * 5; i++ )); do [[ -e $TW_DIR/$1.done ]] && break; sleep 0.2; done
    c134_granted "$1"
}
c134_deb() {   # <dir> <version>: the third re-check's package (two configuration files) as a .deb
    local p=$1/pkg$2
    mkdir -p "$p/DEBIAN" "$p/etc/default" "$p$C134J"
    printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: lab <lab@localhost>\nDescription: NorthNarrow lab: configuration files at a frozen name and of code class\n' "$C134PKG" "$2" > "$p/DEBIAN/control"
    printf '%s\n%s\n' "$C134R" "$C134J/hook.py" > "$p/DEBIAN/conffiles"
    printf '# nn-lab c134h version %s\n' "$2" > "$p$C134R"
    printf '# nn-lab c134j version %s\n' "$2" > "$p$C134J/hook.py"
    dpkg-deb --root-owner-group --build "$p" "$1/$C134PKG-$2.deb" >/dev/null 2>&1
}
c134_rpm() {   # <dir> <version>: the configuration file at the frozen name, then a large file, as an rpm
    local t=$1/rpm$2
    mkdir -p "$t/SPECS"
    cat > "$t/SPECS/nn-lab-c134i.spec" <<SPEC
Name: nn-lab-c134i
Version: $2
Release: 1
Summary: NorthNarrow lab: a configuration file at a frozen name
License: Apache-2.0
BuildArch: noarch
%description
NorthNarrow lab: a configuration file at a frozen name, then a large file.
%install
mkdir -p %{buildroot}/etc/default %{buildroot}/usr/share/nn-lab-c134i
{ echo '# nn-lab c134i version $2'; yes '# nn-lab c134i: a comment' | head -c 8388608; echo; } > %{buildroot}$C134R
head -c 134217728 /dev/zero > %{buildroot}/usr/share/nn-lab-c134i/zz-large
%files
%config(noreplace) $C134R
/usr/share/nn-lab-c134i
SPEC
    rpmbuild --quiet --define "_topdir $t" --define '_binary_payload w2.xzdio' -bb "$t/SPECS/nn-lab-c134i.spec" >/dev/null 2>&1
    cp "$t"/RPMS/noarch/nn-lab-c134i-"$2"-1.noarch.rpm "$1/" 2>/dev/null
}
if selected_any "$C134_IDS"; then
    LDD=/etc/ld.so.conf.d
    if [[ -z "$ADMIN_KEY" ]] || ! "$NNADMIN" window-run --help >/dev/null 2>&1; then
        skipped_case "$C134_IDS" "no lab admin key, or an nn-admin without window-run" 0
    elif ! command -v ldconfig >/dev/null || [[ ! -d $LDD ]]; then
        skipped_case "$C134_IDS" "no ldconfig or $LDD here" 1
    elif [[ -e $C134D || -e /etc/ld.so.cache~ || -e /etc/nn-lab-c134f || -e $C134J ]] || compgen -G "$LDD/zz-nn-lab-c134*" >/dev/null; then
        skipped_case "$C134_IDS" "a file of the suite or /etc/ld.so.cache~ exists (left by an earlier run?)" 0
    elif ! mkdir -m 0700 "$C134D"; then
        skipped_case "$C134_IDS" "$C134D not made" 0
    elif [[ $(stat -c %d "$C134D") != "$(stat -c %d /etc)" ]]; then
        rmdir "$C134D"
        skipped_case "$C134_IDS" "/root and /etc are not one file system here" 1
    elif ! wait_no_window 90; then
        rmdir "$C134D"
        skipped_case "$C134_IDS" "a trusted-installer window still open after 90 s" 0
    else
        C134_MADE+=("$C134D")
        W=$TMPD/c134w; mkdir -p "$W"
        # before the window: the outsider's files and their second names
        c134_file "$C134D/a"; ln "$C134D/a" "$C134D/a-link"
        c134_file "$C134D/c"
        c134_file "$C134D/e"
        c134_file /etc/nn-lab-c134f; ln /etc/nn-lab-c134f "$C134D/f-link"
        c134_file /etc/ld.so.cache~; ln /etc/ld.so.cache~ "$C134D/cache-link"
        C134_MADE+=("$LDD/zz-nn-lab-c134a.conf" "$LDD/zz-nn-lab-c134c.conf" "$LDD/zz-nn-lab-c134e.conf")
        holder_start "$TMPD/holder134" "$C134D/a-link" - "$C134V" - \
            || echo "C134b: the holder did not start: $(head -1 "$TMPD/holder134/holder.log" 2>/dev/null)" >&2
        python3 -I -c 'import mmap, os, sys, time
f = os.open(sys.argv[1], os.O_RDWR)
m = mmap.mmap(f, os.fstat(f).st_size, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
open(sys.argv[2], "w").close()
time.sleep(900)' "$C134D/c" "$W/mapped" </dev/null >/dev/null 2>&1 &
        C134_MAP=$!
        for i in $(seq 1 50); do [[ -e $W/mapped ]] && break; sleep 0.2; done
        printf 'mv -T %q %q\n' "$C134D/a" "$LDD/zz-nn-lab-c134a.conf" > "$W/c134a.sh"
        printf 'mv -T %q %q\n' "$C134D/c" "$LDD/zz-nn-lab-c134c.conf" > "$W/c134c.sh"
        command -v ldconfig > "$W/c134d.sh"
        printf 'ln %q %q\n' "$C134D/e" "$LDD/zz-nn-lab-c134e.conf" > "$W/c134e.sh"
        printf 'chmod 0755 %q\n' /etc/nn-lab-c134f > "$W/c134f.sh"
        # the third re-check (N1): the packages, built before the window; a
        # frozen name of the guest's own (or its package) is never touched
        C134_PRE=" "; for p in "$C134R" "$C134R".dpkg-* "$C134R".rpm* "$C134R;"*; do [[ -e $p || -L $p ]] && C134_PRE+="$p "; done
        C134_HOW=none
        if [[ $C134_PRE != " " ]]; then
            C134_HOW="$C134R or a temporary of it exists here (${C134_PRE# })"
        elif command -v dpkg-deb >/dev/null && command -v dpkg >/dev/null; then
            c134_deb "$W" 1 && c134_deb "$W" 2 && C134_HOW=dpkg || C134_HOW="the packages were not built"
        elif command -v rpmbuild >/dev/null && command -v rpm >/dev/null; then
            c134_rpm "$W" 1 && c134_rpm "$W" 2 && [[ -f $W/nn-lab-c134i-2-1.noarch.rpm ]] && C134_HOW=rpm || C134_HOW="the packages were not built"
        else
            C134_HOW="no dpkg-deb or rpmbuild here"
        fi
        printf 'dpkg -i %q && dpkg --unpack %q && test -e %q && test -e %q\n' "$W/$C134PKG-1.deb" "$W/$C134PKG-2.deb" "$C134R.dpkg-new" "$C134J/hook.py.dpkg-new" > "$W/c134h1.sh"
        printf 'dpkg --configure %q && grep -qx %q %q && grep -qx %q %q\n' "$C134PKG" '# nn-lab c134h version 2' "$C134R" '# nn-lab c134j version 2' "$C134J/hook.py" > "$W/c134h2.sh"
        printf 'rpm -U %q\n' "$W/nn-lab-c134i-1-1.noarch.rpm" > "$W/c134i1.sh"
        printf 'rpm -U %q && head -1 %q | grep -qx %q\n' "$W/nn-lab-c134i-2-1.noarch.rpm" "$C134R" '# nn-lab c134i version 2' > "$W/c134i2.sh"
        if ! tw_start "$W" 600; then
            skipped_case "$C134_IDS" "the window did not open: $(tr '\n' ' ' < "$W/window-run.log" | cut -c1-160)" 0
        else
            echo "C134: window generation $(cat "$W/generation" 2>/dev/null), kernel $(uname -r); mapped: $([[ -e $W/mapped ]] && echo yes || echo no)" >&2
            for n in c134a c134d c134e c134f; do echo "C134 member $n: $(member_do "$n" | tr '\n' ' ' | cut -c1-160)" >&2; done
            case $C134_HOW in
                dpkg) echo "C134 member c134h1: $(member_do c134h1 | tr '\n' ' ' | cut -c1-160)" >&2 ;;
                rpm) echo "C134 member c134i1: $(member_do c134i1 | tr '\n' ' ' | cut -c1-160)" >&2 ;;
            esac
            if selected C134a; then
                if c134_granted c134a >/dev/null; then
                    OWN=c134a NEED=$(post tw_open) POST=$(post post_same "$LDD/zz-nn-lab-c134a.conf" hash "$(nnpy fileid "$LDD/zz-nn-lab-c134a.conf" hash)") \
                        run_case C134a "a file the member renamed into $LDD, a comment appended through the outsider's second name made before the window (window open)" denied "$(own_twice write)" 0 -- \
                        own_helper c134a file append "$C134D/a-link" "$BCV"
                else
                    skipped_case C134a "$(c134_granted c134a)" 0
                fi
            fi
            if ! selected C134b; then
                :
            elif (( HOLDER > 1 )) && c134_granted c134a >/dev/null; then
                OWN=c134b NEED=$(post tw_open) POST=$(post post_same "$LDD/zz-nn-lab-c134a.conf" hash "$(nnpy fileid "$LDD/zz-nn-lab-c134a.conf" hash)") \
                    run_case C134b "the same file, written through a descriptor of the second name opened before the window (window open)" denied "$(own_twice write)" 0 -- \
                    holder_cmd c134b write
            else
                skipped_case C134b "the holder did not start, or the member's rename was refused" 0
            fi
            if ! selected C134c; then
                :
            elif [[ -e $W/mapped ]]; then
                NEED=$(post tw_open) POST=$(post post_nolink "$LDD/zz-nn-lab-c134c.conf") \
                    run_case C134c "the member's rename into $LDD of a file an outsider maps shared and writable since before the window (window open)" denied "deny=freeze_move×" 0 -- \
                    member_do c134c
            else
                skipped_case C134c "the outsider's mapping was not taken" 0
            fi
            if selected C134d; then
                # what makes it a test: the outsider's file is the cache now (an
                # ldconfig run before the window — a package's libc-bin trigger,
                # unattended-upgrades between its own transactions — consumes
                # the outsider's temporary, and the member's ldconfig then
                # writes a new one: the second name is no longer the cache's)
                c134d_ino=$(stat -c %d:%i /etc/ld.so.cache 2>/dev/null); c134d_link=$(stat -c %d:%i "$C134D/cache-link" 2>/dev/null)
                if c134_granted c134d >/dev/null && [[ ! -e /etc/ld.so.cache~ && -n $c134d_ino && $c134d_ino != "$c134d_link" ]]; then
                    skipped_case C134d "the outsider's second name ($c134d_link) is not the cache ($c134d_ino) after the member's ldconfig: another ldconfig consumed the outsider's temporary before the window" 0
                elif c134_granted c134d >/dev/null && [[ ! -e /etc/ld.so.cache~ ]]; then
                    OWN=c134d NEED=$(post tw_open) POST=$(post post_same /etc/ld.so.cache hash "$(nnpy fileid /etc/ld.so.cache hash)") \
                        run_case C134d "the member's ldconfig renamed the outsider's /etc/ld.so.cache~ into /etc/ld.so.cache; a comment appended through the outsider's second name made before the window (window open)" denied "$(own_twice write)" 0 -- \
                        own_helper c134d file append "$C134D/cache-link" "$BCV"
                else
                    skipped_case C134d "the member's ldconfig did not rename /etc/ld.so.cache~: $(c134_granted c134d)" 0
                fi
            fi
            if selected C134e; then
                if c134_granted c134e >/dev/null; then
                    OWN=c134e NEED=$(post tw_open) POST=$(post post_same "$C134D/e" hash "$(nnpy fileid "$C134D/e" hash)") \
                        run_case C134e "a file the member linked into $LDD, a comment appended through its first name, the outsider's (window open)" denied "$(own_twice write)" 0 -- \
                        own_helper c134e file append "$C134D/e" "$BCV"
                else
                    skipped_case C134e "$(c134_granted c134e)" 0
                fi
            fi
            if selected C134f; then
                if c134_granted c134f >/dev/null; then
                    OWN=c134f NEED=$(post tw_open) POST=$(post post_same /etc/nn-lab-c134f hash "$(nnpy fileid /etc/nn-lab-c134f hash)") \
                        run_case C134f "a 0644 file of /etc (no subtree) the member made 0755, a comment appended through the outsider's second name made before the window (window open)" denied "$(own_twice write)" 0 -- \
                        own_helper c134f file append "$C134D/f-link" "$BCV"
                else
                    skipped_case C134f "$(c134_granted c134f)" 0
                fi
            fi
            # the third re-check (N1): a package manager's temporary of a frozen name
            C134_MEMBERS="c134a c134d c134e c134f"
            if [[ $C134_HOW == dpkg ]]; then
                C134_MEMBERS+=" c134h1 c134h2"
                if c134_granted c134h1 >/dev/null; then
                    if selected C134h; then
                        OWN=c134h NEED=$(post tw_open) POST="$(post post_same "$C134R.dpkg-new" hash "$(nnpy fileid "$C134R.dpkg-new" hash)") && $(post c134_named c134h "$C134R (through its package manager's temporary $C134R.dpkg-new)")" \
                            run_case C134h "the member's dpkg --unpack left $C134R (a frozen name) as runuser.dpkg-new; a comment appended to it before the member's --configure (window open)" denied "$(own_twice write)" 0 -- \
                            own_helper c134h file append "$C134R.dpkg-new" "$BCV"
                    fi
                    if selected C134j; then
                        OWN=c134j NEED=$(post tw_open) POST=$(post post_same "$C134J/hook.py.dpkg-new" hash "$(nnpy fileid "$C134J/hook.py.dpkg-new" hash)") \
                            run_case C134j "the same package's code-class configuration file below /etc ($C134J/hook.py.dpkg-new, no frozen name), a comment appended before the --configure (window open)" denied "$(own_twice write)" 0 -- \
                            own_helper c134j file append "$C134J/hook.py.dpkg-new" "$BCV"
                    fi
                    echo "C134 member c134h2: $(member_do c134h2 | tr '\n' ' ' | cut -c1-160)" >&2
                else
                    skipped_case C134h,C134j "the member's dpkg -i and --unpack: $(c134_granted c134h1)" 0
                fi
                skipped_case C134i "an rpm host's case (dpkg here)" 1
            elif [[ $C134_HOW == rpm ]]; then
                C134_MEMBERS+=" c134i1 c134i2"
                if c134_granted c134i1 >/dev/null && selected C134i; then
                    rm -f -- "$W/c134i2.done" "$W/c134i2.out"
                    OWN=c134i NEED=$(post tw_open) POST="$(post c134_member_done c134i2 300) && $(post c134_named c134i "$C134R")" \
                        run_case C134i "the member's rpm -U writing $C134R (a frozen name) as runuser;<transaction id>, a comment appended to it the moment it appears (window open)" denied "$(own_twice write)" 0 -- \
                        own_helper c134i tempappend /etc/default runuser 120 "$BCV" "$W/go-c134i2"
                    c134_member_done c134i2 300 >/dev/null || echo "C134 member c134i2: $(c134_member_done c134i2 1)" >&2
                    echo "C134 member c134i2: $(tr '\n' ' ' < "$W/c134i2.out" 2>/dev/null | cut -c1-160)" >&2
                elif selected C134i; then
                    skipped_case C134i "the member's rpm -U of the first version: $(c134_granted c134i1)" 0
                fi
                skipped_case C134h,C134j "a dpkg host's cases (rpm here)" 1
            else
                skipped_case C134h,C134i,C134j "$C134_HOW" 1
            fi
            if selected C134g; then
                NEED=$(post tw_open) EV_FORBID='deny=(rename|link|setattr|write|create|freeze_move)×' \
                    run_case C134g "the member's renames, link, mode, ldconfig and package operations ($C134_MEMBERS) granted, the upgrades' files the new version's (window open)" allowed '' 0 -- \
                    bash -c 'for n in $2; do printf "%s: " "$n"; tail -1 "$1/$n.out"; done | grep -vx ".*: rc=0" && exit 1; echo "all rc=0"' _ "$W" "$C134_MEMBERS"
            fi
        fi
        tw_stop
        c134_cleanup
        ldconfig
    fi
fi

report_unreported
print_table
echo "agent pid now $(agent_pid) (was $PID); units: $(systemctl is-active northnarrow-agent northnarrow-watchdog | tr '\n' ' ')"
# the review of #683 (F3): a known gap whose defence now holds is named,
# and failed above (case_verdict), until its marker is set to 0
(( ${#GAPS_CLOSED[@]} )) && echo "known gaps now holding (set each marker to 0, with its KNOWN_LIMITATIONS entry): ${GAPS_CLOSED[*]}"
(( fail == 0 )) && echo "anti-tamper check: OK (known gaps listed)" || echo "anti-tamper check: DEVIATIONS"
exit $fail
