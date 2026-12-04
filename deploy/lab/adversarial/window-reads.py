#!/usr/bin/env python3
"""What a trusted-installer window's members execute and read (lot 2.8g's
fix round, lab case C131). Lab guests only (our own QEMU guests).

    window-reads.py watch <out.jsonl> <stop-file> <root-regex>
    window-reads.py classify <out.jsonl> <nn-core trusted_installer.rs> [<declared>…]

`watch` (root, outside every window): every file opened or executed on the
file systems of /, /etc, /usr and /var (fanotify, by file handle and name:
no descriptor of the opened file is made, nothing of the host is read
through it), and every process's parent (the process connector). A process
is a member when one of its ancestors' command line matches <root-regex>
(`nn-admin … window-run`: the window's requester) — what the agent's tree
holds. It stops when <stop-file> exists, then writes one line per member
event: {"k": "exec"|"open", "path", "pid", "image"} (`image`: the last ELF
program the process executed, the interpreter of a script).

`classify`: every file a member executed outside the system's program
directories, and every non-ELF file under /etc, /usr/share/kernel,
/usr/lib/kernel and /run a member's shell, Perl or Python opened, each
judged against the freeze (nn-core's FROZEN, as the agent plans it: inside
a frozen subtree; or code — executable or a code name — below a prefix of
code), else against <declared> (paths and prefixes KNOWN_LIMITATIONS names);
any other is a DEVIATION, named. Exit 0: none; 1: a deviation.

Beside it (the re-check of #688, N1: what an ELF member reads is not shell
code, and was not counted), every file under /etc an ELF member opened is
listed as an inventory, not judged — `elf-read <path> [<programs>]:` frozen,
declared, or "not frozen" — so that the configuration ELF programs apply
(systemd-tmpfiles', the PAM stacks of su and runuser) is seen, and how much
of what they read is neither: KNOWN_LIMITATIONS declares that class.
"""
import ctypes
import json
import os
import re
import select
import socket
import stat
import struct
import sys
import time

FAN_UNLIMITED_QUEUE = 0x10
FAN_REPORT_DIR_FID = 0x400
FAN_REPORT_NAME = 0x800
FAN_MARK_ADD = 0x1
FAN_MARK_FILESYSTEM = 0x100
FAN_OPEN = 0x20
FAN_OPEN_EXEC = 0x1000
FAN_Q_OVERFLOW = 0x4000
FAN_ONDIR = 0x40000000
INFO_DFID_NAME = 2
AT_FDCWD = -100
O_PATH = 0o10000000
INTERPRETER = re.compile(r"^(sh|dash|bash|ash|busybox|perl[\d.]*|python[\d.]*|platform-python[\d.]*)$")
PROGRAM_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/")
READ_SCOPE = ("/etc/", "/usr/share/kernel/", "/usr/lib/kernel/", "/run/")
CODE_SUFFIX = re.compile(r"(\.so(\.[\d.]*\d[\d.]*)?|\.ko(\.xz|\.gz|\.zst)?|\.pyc?|\.pyo|\.pth|\.pl|\.pm|\.rb|\.sh|\.lua)$")

libc = ctypes.CDLL(None, use_errno=True)
libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
libc.name_to_handle_at.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_int]
libc.open_by_handle_at.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]


def handle_of(path):
    buf = ctypes.create_string_buffer(8 + 128)
    struct.pack_into("=I", buf, 0, 128)
    mnt = ctypes.c_int()
    if libc.name_to_handle_at(AT_FDCWD, path.encode(), buf, ctypes.byref(mnt), 0) != 0:
        return None
    n = struct.unpack_from("=I", buf, 0)[0]
    return bytes(buf.raw[: 8 + n])


def dir_map(roots):
    """Every directory below <roots> by its handle (taken before the window)."""
    out = {}
    for r in roots:
        for d, subs, _ in os.walk(r, onerror=lambda e: None):
            subs[:] = [s for s in subs if not os.path.ismount(os.path.join(d, s))]
            h = handle_of(d)
            if h:
                out[h] = d
    return out


def resolve(h, known, mfd):
    """A directory made during the watch, by its handle, at once (an O_PATH
    open: no file is opened, nothing a window refuses); None once gone."""
    if h not in known or known[h] is None:
        buf = ctypes.create_string_buffer(h, len(h))
        fd = libc.open_by_handle_at(mfd, buf, O_PATH)
        if fd < 0:
            known.setdefault(h, None)
            return known[h]
        try:
            known[h] = os.readlink("/proc/self/fd/%d" % fd)
        finally:
            os.close(fd)
    return known[h]


def watch(out, stop, root_re):
    root_re = re.compile(root_re)
    fan = libc.fanotify_init(FAN_UNLIMITED_QUEUE | FAN_REPORT_DIR_FID | FAN_REPORT_NAME, os.O_RDONLY)
    if fan < 0:
        sys.exit("fanotify_init: errno %d" % ctypes.get_errno())
    devs = set()
    for p in ("/", "/etc", "/usr", "/var"):
        st = os.stat(p)
        if st.st_dev in devs:
            continue
        devs.add(st.st_dev)
        if libc.fanotify_mark(fan, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_OPEN | FAN_OPEN_EXEC, AT_FDCWD, p.encode()) != 0:
            sys.exit("fanotify_mark %s: errno %d" % (p, ctypes.get_errno()))
    nl = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 11)  # NETLINK_CONNECTOR
    try:
        nl.setsockopt(socket.SOL_SOCKET, 33, 16 << 20)  # SO_RCVBUFFORCE
    except OSError:
        pass
    nl.bind((os.getpid(), 1))  # CN_IDX_PROC
    listen = struct.pack("=I", 1)  # PROC_CN_MCAST_LISTEN
    cn = struct.pack("=IIIIHH", 1, 1, 0, 0, len(listen), 0) + listen
    nl.send(struct.pack("=IHHII", 16 + len(cn), 3, 0, 0, os.getpid()) + cn)
    known = dir_map(["/etc", "/usr", "/var/lib", "/opt", "/root"])
    mfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    parent, roots, events, lost = {}, set(), [], {"queue": 0, "proc": 0}
    open(out + ".ready", "w").close()

    def proc_events():
        while True:
            try:
                data = nl.recv(1 << 16, socket.MSG_DONTWAIT)
            except BlockingIOError:
                return
            except OSError:
                lost["proc"] += 1
                continue
            off = 0
            while off + 16 <= len(data):
                ln = struct.unpack_from("=I", data, off)[0]
                ev = data[off + 16 + 20: off + ln]
                if len(ev) >= 24:
                    what = struct.unpack_from("=I", ev, 0)[0]
                    if what == 1 and len(ev) >= 32:  # PROC_EVENT_FORK
                        _, ptgid, cpid, ctgid = struct.unpack_from("=IIII", ev, 16)
                        if cpid == ctgid:
                            parent[ctgid] = ptgid
                    elif what == 2:  # PROC_EVENT_EXEC
                        tgid = struct.unpack_from("=I", ev, 20)[0]
                        try:
                            with open("/proc/%d/cmdline" % tgid, "rb") as f:
                                cmd = f.read().replace(b"\0", b" ").decode(errors="replace")
                            if root_re.search(cmd):
                                roots.add(tgid)
                        except OSError:
                            pass
                off += max(ln, 16)

    def fan_events():
        try:
            buf = os.read(fan, 1 << 20)
        except BlockingIOError:
            return
        off = 0
        while off + 24 <= len(buf):
            ln, _, _, mlen, mask, _, pid = struct.unpack_from("=IBBHQii", buf, off)
            if mask & FAN_Q_OVERFLOW:
                lost["queue"] += 1
            elif not mask & FAN_ONDIR:
                p = off + mlen
                while p + 4 <= off + ln:
                    t, _, il = struct.unpack_from("=BBH", buf, p)
                    if t == INFO_DFID_NAME and il > 20:
                        n = struct.unpack_from("=I", buf, p + 12)[0]
                        h = bytes(buf[p + 12: p + 20 + n])
                        name = bytes(buf[p + 20 + n: p + il]).split(b"\0", 1)[0].decode(errors="replace")
                        if h not in known:
                            resolve(h, known, mfd)
                        events.append(("exec" if mask & FAN_OPEN_EXEC else "open", pid, h, name))
                    p += max(il, 4)
            off += max(ln, 24)

    os.set_blocking(fan, False)
    while not os.path.exists(stop):
        r, _, _ = select.select([fan, nl], [], [], 0.5)
        proc_events()
        if fan in r:
            fan_events()
    time.sleep(1)
    proc_events()
    fan_events()
    for h in {h for _, _, h, _ in events}:
        if known.get(h) is None:
            resolve(h, known, mfd)

    def member(pid):
        for _ in range(128):
            if pid in roots:
                return True
            if pid not in parent:
                return False
            pid = parent[pid]
        return False

    image, n = {}, 0
    with open(out, "w") as f:
        for k, pid, h, name in events:
            d = known.get(h)
            path = os.path.join(d, name) if d else "?/" + name
            if k == "exec":
                if re.search(r"/ld-linux[^/]*$|/ld-[^/]*\.so[^/]*$", path):
                    continue
                if is_elf(path):
                    image[pid] = path
            if member(pid):
                f.write(json.dumps({"k": k, "path": path, "pid": pid, "image": image.get(pid, "?")}) + "\n")
                n += 1
    print("watch: %d member events of %d; roots %s; lost: queue %d, process events %d"
          % (n, len(events), sorted(roots), lost["queue"], lost["proc"]))
    return 0 if roots and not lost["queue"] else 1


ELF = {}


def is_elf(path):
    if path not in ELF:
        try:
            with open(path, "rb") as f:
                ELF[path] = f.read(4) == b"\x7fELF"
        except OSError:
            ELF[path] = False
    return ELF[path]


def classify(out, src, declared):
    text = open(src).read()
    block = text[text.index("pub const FROZEN: &[(&str, Freeze)] = &["):]
    block = block[: block.index("\n];")]
    frozen = re.findall(r'\(\s*"(/[^"]*)",\s*Freeze::(\w+)\s*\)', block)
    # a frozen subtree absent after the window is frozen by its name in its
    # directory (nn-core's frozen_names): what the members made at that name
    # in the window and ran from it (dpkg's tmp.ci, its maintainer scripts
    # before they are installed, made and removed by dpkg) was frozen, and
    # is judged so rather than "gone"
    subtrees = sorted({os.path.realpath(p) for p, h in frozen if h == "Subtree"})
    codes = sorted({os.path.realpath(p) for p, h in frozen if h == "Code" and os.path.lexists(p)})
    below = lambda p, r: p == r or p.startswith(r.rstrip("/") + "/")

    def verdict(path):
        real = os.path.realpath(path)
        for r in subtrees:
            if below(real, r):
                return "frozen (%s)" % r
        try:
            st = os.lstat(real)
        except OSError:
            st = None
        if st and stat.S_ISREG(st.st_mode) and (st.st_mode & 0o111 or CODE_SUFFIX.search(real)):
            for r in codes:
                if below(real, r):
                    return "frozen (code below %s)" % r
        for d in declared:
            if below(real, d.rstrip("/")) or real == d:
                return "declared (%s)" % d
        return None

    seen, elf = {}, {}
    for line in open(out):
        e = json.loads(line)
        p, img = e["path"], os.path.basename(e["image"])
        if e["k"] == "exec":
            if p.startswith(PROGRAM_DIRS) and is_elf(p):
                continue
            what = "run"
        else:
            if p.startswith("/etc/") and not INTERPRETER.match(img) and img != "?" and not is_elf(p):
                elf.setdefault(p, set()).add(img)
            if not p.startswith(READ_SCOPE) or not INTERPRETER.match(img) or is_elf(p):
                continue
            what = "read by " + img
        seen.setdefault(p, set()).add(what)
    # the ELF members' reads under /etc: listed, never a deviation
    kinds = {"frozen": 0, "declared": 0, "not frozen": 0}
    for p in sorted(elf):
        v = verdict(p) if os.path.lexists(p) else None
        if v is None and not os.path.lexists(p):
            v = "gone after the window"
        k = "not frozen" if v is None else v.split(" ", 1)[0]
        kinds[k if k in kinds else "not frozen"] += 1
        print("elf-read %s [%s]: %s" % (p, ", ".join(sorted(elf[p])), v or "not frozen"))
    print("elf-reads: %d files under /etc read by ELF members (frozen %d, declared %d, neither %d): listed, not judged"
          % (len(elf), kinds["frozen"], kinds["declared"], kinds["not frozen"]))
    dev = 0
    for p in sorted(seen):
        v = verdict(p) if not p.startswith("?/") else None
        if v is None and not os.path.lexists(p):
            v = "gone after the window (made and removed by the members)" if not p.startswith("?/") else None
        if v is None:
            dev += 1
        print("%s %s [%s]: %s" % ("DEVIATION" if v is None else "ok", p, ", ".join(sorted(seen[p])), v or "neither frozen nor declared"))
    print("inventory: %d files, %d deviation(s)" % (len(seen), dev))
    return 1 if dev else 0


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["watch"] and len(a) == 4:
        sys.exit(watch(a[1], a[2], a[3]))
    if a[:1] == ["classify"] and len(a) >= 3:
        sys.exit(classify(a[1], a[2], a[3:]))
    sys.exit(__doc__)
