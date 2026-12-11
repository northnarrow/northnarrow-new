# Exec quarantine at first sight (EXPERIMENTAL, lab PR 223)

Capabilities C13 (malware prevention) and C12 (synchronous inline blocking),
Wave 4. Off by default (`--exec-quarantine off`). Code: `agent-ebpf/src/execq.rs`
(kernel), `agent/src/execq/` (controller), `scan/` (the `northnarrow-scan`
scanner), wire `common/src/wire/execq.rs`, protocol `common/src/execq.rs`.

## 1. What it does

An executable never judged on this host, run from a guarded location, is
neither denied blindly nor let run: the kernel holds the new image before its
first instruction, the agent has it scanned by a confined process and waits
for the rule engine's verdict on the same exec, then resumes it or kills it
and quarantines the file. Without a decision within a bounded budget (2 s by
default) the configured default policy applies — resume and alert in this
lot — and the decision is signed like every other.

| mode | `--exec-quarantine` | the kernel | the agent |
|---|---|---|---|
| off (default) | `off` | writes no candidate, stops nothing | — |
| observe | `observe` (and every detect-only agent) | reports candidates, stops nothing | scans them while they run; the record says what it would have done |
| enforce | `enforce` | stops candidates before their first instruction | decides, resumes or kills, records |

## 2. The kernel half

**Classification** (`note_pass`, called by `exec_check_lsm` on LSM
`bprm_check_security` for each binfmt pass, after the dentry walk the exec
sensor already does). The file of the pass is a candidate when it is in a
guarded class (`wire::execq::class`) and its identity is not cached:

| class | test |
|---|---|
| `memfd` | the dentry name starts with `memfd:` |
| `deleted` | `i_nlink == 0` (unlinked, `O_TMPFILE`) |
| `tmpfs` | tmpfs, hugetlbfs or ramfs superblock (`/dev/shm`, `/run`, a tmpfs `/tmp`) |
| `world_writable_dir` | the parent directory's mode has `S_IWOTH` |
| `tmp` | the task's own view starts with `/tmp/` (lab PR 226: `/var/tmp` is its own class) |
| `var_tmp` | the task's own view starts with `/var/tmp/` (lab PR 226) |
| `dev_shm` | the task's own view starts with `/dev/shm/` (lab PR 226) |
| `home` | the task's own view starts with `/home/` or `/root/` |
| `other_home` | `home`, and owned by neither the caller's real uid nor root (lab PR 226) |
| `guarded_mount` | an ancestor of the file is the root of a mount at a guarded point (a separate `/home`, `/tmp`, `/var/tmp`, `/root`, `/dev/shm`, `/run/user/*`), by its identity: `EXECQ_ROOTS`, the roots' device and inode, refreshed by the agent every 10 s from `mountinfo`. Lab PR 226: the root's value says which point (`root_kind`), and the file gets that point's class too (`tmp`, `var_tmp`, `dev_shm`, `home`). Lot 311: the table read as bytes (a mount that is not UTF-8 emptied it), the roots last published kept when it cannot be read (signed), a btrfs subvolume at a guarded point published too; after the review of #538 a FUSE mount is keyed by its device alone, `(dev, 0)` (its daemon names its root's inode), and a line not in the kernel's shape or a root the map refuses is a signed degradation (`docs/design/EXEC_POLICY.md` §2). Lot 318 (external bug hunt BUG108): it was the root the walk ended on, the superblock's — never the root of a btrfs subvolume mounted at `/home`, nor of a directory bound there; the guarded points themselves are published by identity too (a point is not a guarded mount: its file gets the point's class only), and the kernel looks a FUSE file's device key up |

Lab PR 226: with the exec policy on (`--exec-policy audit|enforce`,
`docs/design/EXEC_POLICY.md`) the guard holds only the execs a quarantine
cell of the policy names (the file's class × the caller's lineage tier);
without it, every candidate of its classes, as here.

The path classes read the walk's top components, so a container's or a
chroot's `/tmp` is guarded in its own view; a guarded mount is found by
identity within the task's view (lot 318; the re-check of #545, R3: not
above the task's root).

**Roots** (`EXECQ_ROOTS`, 1024 entries since lot 318; it had 64, which a
user's FUSE mounts under their home filled). The agent publishes, from its
mount table: a mount of a filesystem's own root at a guarded point; a mount
of a directory of a filesystem none of whose mounts is its root (a btrfs
subvolume: `subvol=/home`); a directory of a filesystem mounted at its root
elsewhere, bound at a guarded point itself or at a home (`/home/<user>`,
`/run/user/<uid>`). A bind deeper in a user's tree is chroot or sandbox
plumbing (`/usr` bound into `~/jail/usr`) and is left out: published, it
would class every file of `/usr` as the user's. And (the review of #545,
F2) the guarded points' own identities, `stat()` of `/tmp`, `/var/tmp`,
`/home`, `/root` and `/dev/shm` (a link followed, a btrfs subvolume's own
device), with the point's class and without `guarded_mount`, ranked with the
mounts before the FUSE roots: openSUSE's `/var/tmp` is a directory of its
`@/var` subvolume, an ostree deployment's `/home` a link to `var/home` and
its `/var/tmp` a directory of the `/var` bind — no mount at those points, so
the mounts alone left their files without a class. A point that is a
mount's root keeps the mount's entry. In the kernel
(`nn_guarded_root`) the file's ancestors are looked up from its directory
to its filesystem's root or the task's own root, whichever comes first, at
most 64 levels, each level's device as `stat()` gives it (a btrfs
subvolume's own). The re-check of #545 (R3): the search went past the
task's root, and a container whose root is a plain directory in a home (an
unprivileged LXC container's `rootfs` on the dir backend, rootless
podman's vfs or btrfs storage) took that home's class from above it —
every program of its image, owned by its root (a host subuid), was
`home` and `other_home`, held or recorded at every exec of a container
user. It stops at the task's root now, as the walk does: a container or a
chroot is classed in its own view, as before lot 318. A task of the host
has the top of its filesystem for root, and a file of another filesystem
never meets it.

**A FUSE file** (lot 318, the review of #538, F1 and F3: N8's kernel
half): a file of a user's FUSE filesystem (`fuse`, `fuseblk`: the
superblock's magic, `FUSE_SUPER_MAGIC`) outside the task's own root is
`guarded_mount` whatever the roots say. `virtiofs` shares the magic and is
left out by the superblock's type name (`sb->s_type->name`, the optional
offsets `SUPER_BLOCK_S_TYPE_OFFSET` and `FILE_SYSTEM_TYPE_NAME_OFFSET`;
without them a FUSE-magic file is guarded): a VM's or a Kata container's
shared directory, its root filesystem at times, is classed by its names and
roots like any other, as the agent's mount table reader does. The agent publishes a FUSE mount by its device alone,
`(s_dev, FUSE_BY_DEVICE)` with `FUSE_BY_DEVICE = 0` (lot 311b; it never
`stat`s a FUSE root): found, the mount point's kind applies; not found (the
map full, a mount newer than the last refresh), the file is `tmp`, `var_tmp`
and `home` as well. Its daemon answers every GETATTR, the root's included, and the
kernel takes the inode number it gives: a user's daemon gave the agent's
`stat()` one number and kept another for its root (seen on 6.18: 1 became
7), so the key the agent published never matched, and a user's FUSE mount
past the map's room had no key at all. Inside the task's root the FUSE rule
does not apply and the names decide, as for any other file: that is a
container's root on `fuse-overlayfs`, and also a chroot into a directory of
a user's FUSE mount (`virtiofs` is left out by its type name wherever it
is, not by this exemption).

**Not covered** (the review of #545, F4 and F6; follow-up lot 323): a
filesystem a user mounts in their own user namespace, which no published
root places, gives a file no class. An overlay mounted with `unshare -rm` at
`/tmp/m` (no container, no chroot: Debian, Fedora, RHEL let an unprivileged
user do it; Ubuntu 24.04 and later do not by default) ends the walk on the
overlay's root, its names say nothing and its identity is not published, so
`/tmp/m/payload` is neither held nor judged where `/tmp/payload` is; a
chroot into a FUSE directory, likewise. A chroot or a container whose root
is a directory below a guarded mount or point (a jail in a home, a
container's `rootfs` in a home) gets no class from it either, at any depth:
the walk and the identity search both stop at the task's root (R3 above;
before the re-check a jail 62 levels deep or more already had none). The
container policy — what a container user's exec from its own image, from a
home or from a user-namespace mount should be — is lot 323's: it classes a
superblock mounted in a user namespace (`s_user_ns` not the initial one)
like an unplaced FUSE file, and decides the chroot and container case with
it.

**A walk that finds no root** (lot 318, BUG108's variant): a file more than
64 levels below the task's root and its filesystem's root — a path no
installed program has, and one any user can make where they write (65
`mkdir`s by relative paths) — had no path class, so it was neither held nor
judged by a cell. It is classed `tmp`, `var_tmp` and `home` now (and
`other_home` by its owner): where a user writes. Package-managed binaries live
outside every class (`/usr`, `/opt`, `/snap`…): they are never stopped.

**Identity cache** (`EXECQ_KNOWN`, LRU, 16 384 entries, per agent run, not
pinned): `(dev, ino)` → `(ctime, size, verdict)`. A candidate whose inode is
cached under the same ctime and size skips the stop (counter `KNOWN_SKIP`),
whatever the verdict cached. The controller caches an identity only when
its ctime was read and stamped, the file is neither a memfd nor deleted,
and the decision was a resume (in observe mode, any decision); a kill is
never cached.
Any `write(2)`, truncation, `chmod`, `fallocate` or first write fault through
a shared mapping moves ctime. Offsets: `INODE_I_CTIME_SEC_OFFSET` /
`INODE_I_CTIME_NSEC_OFFSET` in the BTF table (`i_ctime` up to 6.5,
`__i_ctime` 6.6–6.10, `i_ctime_sec`/`i_ctime_nsec` from 6.11), optional:
without them nothing is cached and every exec of a guarded file is held.

**The stop** (`maybe_stop`, from the `sched_process_exec` tracepoint). That
tracepoint fires in the exec'ing task once the exec is past its point of no
return: the new `mm` is installed, `de_thread` has left one thread, nothing
can fail any more, and the task has not returned to user mode. There:

1. `bpf_send_signal(SIGSTOP)` targets the current task's thread group. A
   tracepoint program runs with interrupts enabled, so the helper calls
   `group_send_sig_info` at once (the irq_work path is for programs that run
   with interrupts off); the signal is pending when the program returns. It
   comes with `SEND_SIG_PRIV`: no permission check. The helper refuses
   kernel threads, exiting tasks and the global init (`-EPERM`): those are
   counted (`SIGNAL_FAILED`), not held.
2. On the way back to user mode the kernel delivers pending signals before
   any user instruction: the task stops (group stop) before the first
   instruction of the new image — the dynamic loader's entry for a dynamic
   binary, the entry point of a static one. No constructor, no loader code
   runs.
3. A `SIGCONT` that arrives before the task has processed the pending
   `SIGSTOP` removes it from the queue (`prepare_signal`): a fast resume is
   still a resume. A `SIGKILL` kills a stopped task.
   - Lot 2.3b refuses an outsider's `SIGCONT` to a held process, its
     `F_SETSIG` `SIGCONT` through a file's owner and a tracer's attach.
     Two resumes no hook judges remain: the kernel's own `SIGCONT` to an
     orphaned process group with a stopped member (its creator exits) and
     a terminal's hang-up. The fix round of #654 (decision 9): the agent
     reads each held process's state at every pass of its controller (at
     most every 250 ms) and at its verdict; one found running before its
     verdict (stopped no more, no stop pending; read twice, 10 ms apart)
     is killed in enforce mode, signed High ("running before its
     verdict"), never resumed on a verdict it outran. The process runs,
     unjudged, from that `SIGCONT` to the next pass: a declared residual
     of at most about a quarter of a second.
   - The fix round of #654 (P2-5): a tracer is told of the hold's
     `SIGSTOP` (a signal-delivery stop) and may discard it with
     `PTRACE_CONT` and no signal, which no hook judges. So in enforce mode
     a candidate exec'd under a tracer (a debugger, `strace -f`, a
     `PTRACE_TRACEME` child) is refused at its pass, `EPERM`, signed
     ("refused at exec"); in observe mode it is recorded ("ran under a
     tracer"). The agent traces no process: any tracer is another's. A
     traced exec of a file already judged (in `EXECQ_KNOWN`) is no
     candidate and runs as before.

Why not stop at `bprm_check_security`: the exec can still fail after that
hook (a later LSM, `ENOEXEC`, memory), and the stop would then hold the
caller's old image. The LSM hook only classifies; the candidate travels in
`EXECQ_CAND` (keyed by `task_struct`, cleared at every pass 0) to the
tracepoint. Lot 325 (the re-check of #546, R6): a plain hash of 4096
entries, never an LRU (an LRU insert could evict an entry a preemptible
program holds and give its memory to another task's candidate); a failed
exec's candidate goes when the kernel frees the exec's file (the review of
#547, F4: the LSM `file_free_security` program `execq_exec_failed`; it
stayed until the task's next exec or its end, the LSM `task_free` program
`nn_task_free`), each account holds at most 1024 candidates (the re-check
of #547, G5; lot 332, the re-check 2: the uid in the initial user
namespace, in a user namespace the account that made the outermost one,
or that namespace when root made it; never the login uid, which a
service's children set to any value; the review of #551, F1: a uid of a
user's `/etc/subuid` range — taken as a real uid, or the creator of a
namespace — is that user's, as the agent publishes the ranges
(`SHARE_SUBUID`), one of a range root owns a reserved row's
(`ROOT_SUBID_SHARE`, never root's: the re-check of #551, G1), and one of
their span no single owner is known for is the overflow row's; a namespace root made remains one share each, a
setuid-root helper's per-run namespaces included — docs/design/EXEC_POLICY.md;
`EXECQ_CAND_UIDS`, recounted by the agent every 30 s, an overflow row for
the shares it has no room for), past 3072 candidates in all a share
holding 16 or more takes no more (the global cap, lot 332), and past it a
candidate is dropped (`CAND_DROPPED`). Past 4096 in flight, the oldest
candidate made at least a second ago — found by walking the map, every
entry (lot 332; it was the first 8 slots of a ring that failed execs could
fill) — goes for the new one (`CAND_EVICTED`), or, none that old, the new
one is dropped. Either exec
runs unheld — counted in `not_held` and signed, with the ring's and the
stop signal's fail-opens, as `exec quarantine fail-open`.

**Fail-open by construction.** A stop needs the agent's heartbeat
(`EXECQ_ALIVE`, written every 250 ms) younger than 1.5 s, a free entry on
`EXECQ_EVENTS` (256 KiB), an entry in `EXECQ_STOPPED` (lot 317, the review
of #541: written before the signal — a process the map cannot name, 4096
entries, is not stopped, flag `MAP_FULL`; the map is what the agent's stop
and the next start resume) and the helper's success; otherwise the process
runs and the kernel counts why (`EXECQ_COUNTERS`; a full ring also in
`RING_DROPS[execq]`, a security ring; the agent signs the counts of the
full ring, the refused signal and the full map as a fail-open
degradation). The agent's and the watchdog's own
processes (`PROTECTED_PIDS`) are never stopped. `EXECQ_CONF` (mode, classes,
heartbeat bound) is written once, `OFF` included, and frozen
(`BPF_MAP_FREEZE`): no process, root included, can switch the guard on or
change its classes behind the agent. The sensor programs belong to the
agent's process: when it dies they detach and nothing more is stopped. What
it had stopped is in `EXECQ_STOPPED`, pinned: the next agent resumes those
processes at boot (signed `exec_quarantine` entry, `recovered_at_boot`) —
when it runs the guard: the resume is the controller's, so an agent started
with `--exec-quarantine off`, or whose guard cannot start, leaves them
stopped (`kill -CONT` by hand).

## 3. The agent half (`agent/src/execq/`)

One dedicated thread (`nn-execq`), not a tokio task: a held process's budget
must run out even when the runtime is busy. It polls the ring, the scanner's
channel and an eventfd, with the nearest deadline as timeout.

For each candidate:

1. **The file.** `/proc/<pid>/exe` when its `(dev, ino)` is the candidate's
   (the image), else the candidate by its path (a `#!` script, or the image
   of a process already gone), opened `O_NOFOLLOW`, and kept only if it is
   the inode the kernel reported. A memfd or unlinked script has no path:
   default policy, recorded as not scannable.
2. **Package trust** (`pkgtrust.rs`): a file a package lists with this
   content is trusted — dpkg's `*.md5sums` (MD5 is the only digest dpkg
   keeps; trusting a file needs a second preimage of a package's file),
   rpm's recorded `FILEDIGESTS` through the system `rpm`. Paths no package
   uses (`/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/root`, `/run/user`) skip
   the lookup.
3. **The scan** (§4), with the file's descriptor.
4. **The rule engine.** Within the budget, the process is resumed only
   after the rule engine has judged the exec's `ProcessSpawn` (`SpawnLedger`,
   marked when `process_event` returns, after a kill the rules decided was
   carried out); a budget that expires first gets the default policy
   ("exec not yet judged by the rules").
   A rule kill — R001 on a `/tmp` binary, R005 on a netcat copy — lands on
   a held process: it never ran an instruction. This is the C12 property:
   the exec rules' kills become synchronous for held execs.
5. **The decision** (`policy.rs`):

| basis | action | identity cached | record |
|---|---|---|---|
| scanned clean | resume | yes | Low |
| allow list, package database | resume | yes | Low |
| content judged clean earlier (another path) | resume | yes | none (its first sight was recorded) |
| suspicious (heuristics) | `--exec-quarantine-on-suspicious` (resume) | if resumed | Medium resumed, High killed (and quarantined) |
| block list | kill + quarantine | no | Critical |
| budget expired, not scannable, scanner unavailable | `--exec-quarantine-on-expiry` (resume) | no | Medium |
| left stopped by an agent that died | resume | no | signed audit entry |
| any decision, the process not captured (lot 317) | deferred: held until captured, then carried out | as the decision | the record (`… deferred`), then a signed audit entry `deferred` |
| a `#!` script (lab PR 226) | refused at exec in enforce mode; observe: "would refuse" | observe only | Medium |

A held process whose scanner cannot be back before its budget runs out is
decided at once on the default policy, not after the budget. A verdict that
arrives after the default policy decided (up to 30 s) still acts: a late
block-list hit kills the running process and quarantines the file; a late
clean verdict is cached. A request unanswered past its budget means a hung
scanner: it is killed and restarted.

Stopping the agent resumes every held process and clears the heartbeat
(signed `exec_quarantine` entry, `stopping`). Lot 317 (third bug hunt,
BUG-118): every process `EXECQ_STOPPED` holds, too — one the kernel stopped
after the agent last read the ring, whose report it never read, stayed
stopped until the next start of an agent with the guard on. The heartbeat
is cleared first; then the agent waits until every run of the exec program
that read it has returned (`membarrier(2)` `MEMBARRIER_CMD_GLOBAL`, which is
`synchronize_rcu()` on a host with more than one CPU — on one, no program
runs beside the agent's thread: the program runs with preemption off; a
fixed 50 ms where the call is refused), and reads the ring a last time (the
review of #541: a report the wait could not cover); then it resumes what it
held for a decision, carries out the decisions it owes (below: a kill still
kills, and a resume owed to a process a verdict since asks to kill is a
kill), and resumes the processes of that last read and the rest of the map —
named in the entry's `unreported`. Each process is known by its pid and its
start: a reused pid neither hides another process from the stop nor takes
its entry out of the map.

**The stop does not wait on the controller's work** (lot M4, #633). The
controller reached its own stop only between two of its passes, and the
agent's stop waited a fixed 2 s for it. On an rpm host each report the
controller reads asks `rpm -qf` (the package trust, below), so a pass that
handles a ring's worth of reports took seconds; the stop's deadline (2 s in
all, `TimeoutStopSec` less the kernel's release) ended the agent first, and
about a thousand processes of a burst stayed in state T on AlmaLinux 9.
Now:

- a pass handles reports for 100 ms at most, and none once the agent stops:
  the rest wait in memory, the ring is read again only once they are
  handled, and the stop releases those left as processes held without an
  entry;
- the agent's stop waits for the controller's own stop within what its
  deadline leaves (1 s at most), then **sweeps** the kernel's map from the
  stopping thread: the heartbeat cleared for good (a beat the controller
  writes later is refused: the two share the map's handle and its latch),
  the programs waited for, and every process the map names resumed — its
  kill carried out when the map says one is owed (a signed intent, then
  the outcome), one that cannot be captured left in the pinned map for the
  next start. Each sweep that does anything is a signed `stopping` entry
  with `"by": "sweep: the controller did not stop in time"` (or `"sweep
  after the controller's stop"`), the controller's own being `"by":
  "controller"`;
- the sweep signs what it has released by the stop's signing time (lot
  M7): 200 ms before the deadline's note, a sweep still releasing signs
  its `"part": "first"` — what it has done, and in `unfinished` the
  processes it has still to release — then goes on, and signs the rest at
  its end (`"part": "rest"`, with `gone` for those that ended meanwhile).
  A sweep that ends in time signs once (`"part": "whole"`). On ubuntu
  26.04 a stop whose earlier stages had taken 750 ms left the sweep half
  a second for more than 1 000 held processes, the burst still running:
  the deadline cut it and no signed entry named a process the stop had
  resumed. Count `resumed` across the entries;
- the stop's deadline sweeps the map too before it ends the process,
  whichever stage blocks: there it resumes and kills nothing (a kill owed
  stays in the pinned map for the next start), and signs nothing (the
  audit log may be held by the stage that blocks);
- a kill verdict known is owed in the map from the moment it is known (the
  review of #635): in enforce mode a scan whose verdict the policy kills (a
  block-list hit, a suspicious verdict under
  `--exec-quarantine-on-suspicious kill`) marks the held process's kill
  owed at once, while the rules' verdict on its exec is still awaited. The
  sweep then kills it (signed), the deadline's exit leaves it stopped, and
  the next start after a crash kills it: a stop the controller misses never
  resumes a binary whose kill it knew. What has no kill verdict is resumed,
  undecided, as before (fail-open).

**A process that cannot be captured is not one that ended** (lot 317,
BUG-124). The agent captures a held process by a pidfd (`ProcRef`); that
capture can fail on the agent's side (`pidfd_open` out of descriptors or
memory). Such a process was taken for one that had ended: no `SIGCONT`, no
`SIGKILL`, its pid out of `EXECQ_STOPPED`, a record saying "ended while
held" or "already ended" — and nothing would ever resume it. Now the
capture is tried again at the decision; while it fails the decision is
owed: the record's response says `resume deferred` or `kill deferred` with
the error, the process stays held, its pid stays in the map, the decision
is retried at every pass of the controller, and once the process is
captured it is carried out — a signed `exec_quarantine` entry `deferred`
names the pid, the action, the result and the wait. A kill's attempt that
failed on the capture is a signed action of its own (its intent, then a
failure). The rules' verdict is awaited for such a process as for any other
held one. A late verdict that kills, on a process whose resume is still
owed, acts on a held process: the kill takes the resume's place (the review
of #541, F1), and an owed resume is never paid to a process a verdict asks
to kill. A kill owed is marked in the pinned map (`ExecqStopped::stop_ns` =
`u64::MAX`, F2): the agent's stop leaves such a process stopped
(`stopping`'s `left`) and the next start kills it (`recovered_at_boot`'s
`killed`). So a block-listed binary whose capture fails does not run — while
this agent runs, across its stop and across a crash, as long as the next
agent runs the guard: one with `--exec-quarantine off`, or whose guard
cannot start, leaves it stopped (§2), neither run nor killed. At the boot, a
process left stopped by a previous agent that cannot be captured is not
counted gone (`recovered_at_boot`'s `deferred`) and gets its decision —
resumed, or killed when its kill is owed — once it can be captured; at the
stop it stays in the pinned map (`stopping`'s `left`) for the next start. `ProcRef::liveness()` tells the three answers apart (live,
gone, not captured), and `xtask/tests/process_liveness.rs` keeps every
caller on it.

## 4. The scanner (`northnarrow-scan`)

A separate binary the agent spawns and supervises (`scan/src/supervisor.rs`):

- **Account.** `northnarrow-scan`, a system user `install.sh` and the
  packages create (no home, no shell, its own group); refused if it is root
  or in group 0. The agent drops to it with `setgroups(0)`/`setgid`/`setuid`
  (`CAP_SETUID`, `CAP_SETGID` in the agent unit's bounding set) and sets
  `PR_SET_PDEATHSIG` after the drop. Empty environment, `/` as cwd, stdin
  and stdout `/dev/null`, stderr to the agent's journal.
- **Confinement** (`harden.rs`, `seccomp.rs`). Refuses to run as root;
  `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE` 0 (no core, no ptrace by its own
  user), every descriptor above its socket closed (`close_range`),
  `RLIMIT_NPROC` 0, `RLIMIT_NOFILE` 16, `RLIMIT_CORE` 0, `RLIMIT_AS` capped.
  Then, once its configuration is read, a seccomp filter that kills the
  process (`SECCOMP_RET_KILL_PROCESS`) on any system call outside: `read`,
  `pread64`, `lseek`, `fstat`, `close`, `recvmsg`, `sendmsg`, `brk`,
  `munmap`, `mremap`, `madvise`, `futex`, `sched_yield`, `clock_gettime`,
  `getrandom`, `rt_sigreturn`, `rt_sigprocmask`, `sigaltstack`,
  `restart_syscall`, `getpid`, `gettid`, `exit`, `exit_group`; `mmap` and
  `mprotect` without `PROT_EXEC`; `write` to fd 2 only; `fcntl(F_GETFD)`
  only; `tgkill` to itself only; another architecture's numbers (x32) never.
  No `open*`, no `exec*`, no `socket`/`connect`, no `clone`, no `ptrace`, no
  `bpf`: no filesystem access but the descriptors it is handed, no network.
  Hand-written classic BPF (no libseccomp: no C in production). Tested by
  forking children under the filter (`scan/src/seccomp.rs` tests).
- **Channel** (`ipc.rs`). A `SOCK_SEQPACKET` socket pair on descriptor 3,
  one postcard message per packet (≤ 64 KiB), at most one descriptor per
  packet (`SCM_RIGHTS`, received `MSG_CMSG_CLOEXEC`, extras closed,
  truncation refused). The configuration (`ScanConfig`: the hash lists, the
  threshold, the read limits) comes in a memfd sealed against any change.
  The scanner answers `Ready` only with its filter in place and its uid
  reported; the supervisor checks both.
- **Supervision.** A scanner that exits, is killed, breaks the protocol or
  does not say ready within 5 s is restarted: at once, then after 1, 2, 4…
  30 s. A loss is a signed `subsystem_degraded` naming the exit status and
  what waits for it; the same cause again within 10 minutes is held back and
  counted into the next record of it (another cause is recorded at once).

**The engine** (`engine.rs`): SHA-256 of the whole file (up to 1 GiB, else
`unscanned`), the signed block list (→ malicious) and allow list (→
trusted), then explainable heuristics on the first 64 MiB (`heuristics.rs`,
a bounded hand-written ELF reader in `elf.rs`). Each finding is a stable code
with a weight; the file is suspicious when the weights reach 3:

| code | weight | what |
|---|---|---|
| `elf.upx_marker` | 3 | UPX's `UPX!` header or banner |
| `elf.unusual_interpreter` | 3 | `PT_INTERP` outside the system library directories |
| `script.unusual_interpreter` | 3 | a `#!` interpreter outside the system directories (or relative) |
| `elf.packed_no_sections` | 2 | no section table, an executable segment of entropy ≥ 7.2 |
| `elf.high_entropy_code` | 2 | an executable section of entropy ≥ 7.2 |
| `elf.rwx_segment` | 2 | a `PT_LOAD` segment readable, writable and executable |
| `elf.entry_outside_code` | 2 | the entry point in no executable segment |
| `elf.needed_without_interpreter` | 2 | `DT_NEEDED` libraries and no `PT_INTERP` |
| `elf.malformed` | 2 | header tables past the end of the file |
| `elf.suspicious_imports` | 2 (≤ 256 KiB), 1 | `ptrace`, `memfd_create`, `process_vm_writev`, `fexecve`, `execveat`, `init_module`, `setns`, `unshare`, `bpf`… |
| `elf.static_stripped` | 2 (staging class), 1 | no interpreter, no dynamic section, no symbol table |

No single weak sign makes a verdict (a static stripped Go binary in `/tmp`
scores 2); a UPX-packed copy of a harmless binary scores 9. Measured on the
development host (WSL 6.18) over the 941 executables of `/usr/bin`,
`/usr/sbin` and `~/.cargo/bin` (666 ELF, 275 scripts): none suspicious, 21
with one finding of weight 2 at most (`elf.suspicious_imports` in `nsenter`,
`peekfd`, `ip`, `kmod`…).

## 5. The signed hash list

`/etc/northnarrow/execq-hashes.local`, overlay kind `execq-hashes`
(`OverlayKind::ExecqHashes = 13`), verified by the overlay gate like every
`.local` overlay (`config-manage` signature over its SHA-256 and length, this
agent's id, the rollback floor), MUTATE-protected with its `.sig`:

```text
# comment
block <sha256> [label]
allow <sha256> [label]
```

A malformed line or a digest listed twice refuses the whole file (a
signature never covers content the loader would skip). Stored with `nn-admin
config overlay set execq-hashes --file F --key K`; applied at the next agent
start, handed to the scanner in its sealed memfd. Nothing ships in it.

## 6. YARA

Asked: YARA rules in signed packs, with yara-x or the yara C library.

- **yara (libyara via bindings)**: C — against the charter's "no C in
  production" (VISION_TECHNICAL rule 1, checked by CI for `onig_sys` and
  `zstd-sys`); its parsers are the attack surface the scanner exists to
  confine, with a memory-safety CVE history. Refused.
- **yara-x 1.22** (pure Rust, BSD-3-Clause): measured with
  `default-features = false`, 137 crates, among them wasmtime 48 and
  cranelift 0.135 (Apache-2.0 WITH LLVM-exception). Two blockers in this
  lot: it declares `rust-version = 1.95` (the workspace supports 1.89, and
  `xtask/tests/supply_chain.rs` holds the MSRV to the locked dependencies,
  so even an optional dependency raises it workspace-wide); and its rules
  run as cranelift-compiled code — executable memory the scanner's filter
  refuses (`mmap`/`mprotect` with `PROT_EXEC` kill it), which is the line
  that keeps a parser of hostile files from becoming a code-execution
  primitive. Its Pulley interpreter (`pulley` feature) would avoid the JIT;
  its footprint and speed are unmeasured. (Lot 400a raised the workspace's
  `rust-version` to 1.98 for aya 0.16: the first blocker is gone, the
  second stands.)

Shipped: the hash and heuristic engine. The `yara` cargo feature of
`northnarrow-scan` is reserved and fails the build with the reason;
`ScanConfig::yara_rules` is in the protocol and the scanner reports a pack it
cannot apply. Follow-up: yara-x with `pulley` in the scanner only, the MSRV
raise as its own PR, a signed overlay kind for rule packs (content never
compiled into the binary), its footprint and per-file cost measured in the
lab.

## 7. Records and status

A decision is a record in the signed detection chain, rule
`NN-L-EXECQ-001_FirstSightQuarantine`, category `malware_prevention`, through
the per-rule budget — except a resume on content already judged clean (its
first sight was recorded), a clean verdict that arrives after the default
policy resumed the process, and the records the per-rule budget holds back
(counted in the next record's `suppressed_before`); a process resumed at
boot is a signed audit entry, not a record. ATT&CK (Enterprise 20.0, lab PR 221's typed mapping,
`execq::ATTACK`; `mitre_version` "20.0"): tactic TA0002, technique T1204.002
(User Execution: Malicious File), plus T1059.004 / T1059.006 / T1059.007 /
T1059 for a script by its interpreter. The record's `execq` field: the verdict,
SHA-256, format, the reasons (`code (+weight): detail`), the decision
(`would …` in observe mode), its basis, the classes, whether the process was
held and for how long. `response` says what was done (`resumed`, `killed
while held; quarantined (vault …)`, `ended while held` when the rules killed
it, `resume deferred: …` / `kill deferred: …` when the process could not be
captured — lot 317).

Signed audit entries: `subsystem_degraded` for a guard that cannot start
(no scanner account, the exec sensor not on LSM, a kernel configuration that
failed), for a scanner loss (one per cause per 10 minutes, the repeats
counted), and for the fail-open execs — run without being held because the
events ring was full or the stop signal was refused (at most one per 10
minutes, with the counts since the previous one; the ring's drops are also
counted in its ring-drop slot `execq`, signed `ringbuf_drop`) or the
controller did not beat within 1.5 s (`STALE`, counted from its first beat);
`execq_stalled` while the controller has not beaten for 1.5 s, which the
agent's heartbeat watches from its own thread (lot 2.8q). A candidate whose
file does not answer within the exec pumps' 500 ms (its user's FUSE, a hard
NFS mount whose server is down) is `file not scannable`, the default policy;
`exec_quarantine` for `recovered_at_boot` (with `deferred`: the processes
not captured yet, and `killed`: the kills a previous agent owed, lot 317),
`stopping` (with `unreported`, `recaptured`, `killed` and `left`, lot 317;
`by`, and for the stop's sweep `kills_left` and `gone`, lot M4; `part`
and `unfinished` for the sweep's, lot M7)
and `deferred` (a decision carried out once its process was captured, lot
317).

`nn-admin status --key` (signed telemetry; appended fields of
`StatusResponse`): `execq_state` (`off`, `enforce`, `observe`, `degraded:
…`) and the counts held, resumed, killed, quarantined, default policy, known
identity (kernel skips), known content, not held, scanner deaths.

`NN-L-EXECQ-001` is outside the frozen V2 validation denominator
(`docs/validation/v2-rules.tsv`): the guard is experimental and off by
default; it enters a new registry version when it leaves that status.

## 8. Threat model

Considered: an unprivileged user or a compromised service dropping a binary
where it can write (a staging directory, its home, a world-writable
directory, memory) and running it — the most common first stage on Linux.
The guard sees the image before it runs and has it judged by content, not
only by location.

What it does **not** stop:

- **Interpreted code.** A `#!` script executed directly from a guarded
  location is a candidate. Lab PR 226 (design review): the interpreter
  opens the script by its path once it runs — and a shell reads it as it
  goes — so a scan made while it is held cannot vouch for what it executes
  (the file rewritten, or another renamed onto the path, in between).
  Handing it a sealed memfd copy would mean rewriting a stopped process's
  argv and planting a descriptor in it; the simplest safe option is taken:
  in enforce mode the kernel **refuses** the exec at the interpreter's pass
  (`-EACCES`, before the point of no return; `SCRIPT_REFUSED`, counted, a
  Medium record, decision `refuse`; a binfmt_misc input likewise). Observe
  mode opens the script by path (its inode checked), hashes it against the
  lists, judges its `#!` line and records "would refuse". A script handed to an interpreter
  (`bash /tmp/x.sh`, `python3 x.py`, `curl … | sh`, `perl -e`) is no exec of
  the script: the exec is the interpreter's, package-managed, never held. The
  exec rules and the FIM see what they see.
- **Known binaries reused** (living off the land): a package-managed
  binary, or a copy of content judged clean, runs as it always did.
- **Execution without `execve`**: `ld.so /tmp/x` maps the file instead of
  executing it (the image is the loader); `LD_PRELOAD`; code injected into a
  running process (`ptrace`, `process_vm_writev`, `/proc/<pid>/mem`); an
  interpreter's in-memory code.
- **Kernel-mode code** (a module, an eBPF program, an exploit): out of
  scope; R018 and the BPF guard are other lines.
- **Root.** Root can kill the scanner (the default policy then applies and
  each loss is signed), run the agent detect-only, or change the system
  clock. The scanner is deliberately not a protected pid: that membership
  exempts from the inode and BPF-map guards, which a process parsing
  hostile files must not have.
- **Content changed under a cached identity.** The cache trusts ctime and
  size. On kernels that refuse to execute a file open for writing (`ETXTBSY`,
  Ubuntu 24.04's 6.8), content cannot change between two runs without moving
  ctime; a page already mapped shared and writable before the first run is
  the residual case (writes through it fault again only after writeback).
- **Fail-open paths**, by design: a stale heartbeat, a full ring, a refused
  signal, observe mode — each counted.

Side effects to know:

- **Job control.** A held process is in group stop: an interactive shell
  with job control sees `Stopped` and gives the prompt back; the resume
  continues the job in the background (`fg` brings it back). A parent that
  waits for its child with `WUNTRACED` sees the stop too: `sudo` and `su`
  stop themselves when their command stops (`sudo`'s pty mode stops its
  whole process group), and the resume continues the command, not them —
  a script that runs a held file through `sudo` or `su` hangs until they
  are continued (KNOWN_LIMITATIONS). A parent that waits without
  `WUNTRACED` (a non-interactive shell, most services) sees only the
  hold's delay. A debugger sees the `SIGSTOP`.
- **Latency of first sight** (§9), and of every exec of a guarded file on a
  kernel without the ctime offsets.

## 9. Expected overhead (to be measured, lab check 5)

- Guard off: one array lookup per binfmt pass and per exec.
- Guard on, exec outside the guarded classes: the classification (a few
  probe reads, one hash-map lookup per ancestor of the file up to its
  filesystem's root — lot 318); no stop.
- Known identity: one LRU lookup and two probe reads; no stop.
- First sight: the stop, the ring's wake-up, two opens, the package lookup
  (skipped in the usual locations), the scan, and the rule engine's verdict
  on the same exec. The engine alone, measured in process on the
  development host (best of 5, file in memory): `true` (27 KB) 47 µs, `ls`
  (142 KB) 166 µs, a 21 MB Rust binary 19 ms, 64 MiB of data 69 ms (SHA-256
  about 1 GB/s). Expected end to end: about 1–5 ms for a binary under
  1 MB, up to 100 ms for 64 MB; a copy of known content costs the same scan
  but writes no record. A build that runs thousands of new binaries from a
  home directory pays this once per binary.

## 10. Configuration

| flag | env | default |
|---|---|---|
| `--exec-quarantine off\|observe\|enforce` | `NN_EXEC_QUARANTINE` | `off` |
| `--exec-quarantine-budget-ms MS` (100–10000) | `NN_EXEC_QUARANTINE_BUDGET_MS` | 2000 |
| `--exec-quarantine-on-expiry resume\|kill` | `NN_EXEC_QUARANTINE_ON_EXPIRY` | `resume` |
| `--exec-quarantine-on-suspicious resume\|kill` | `NN_EXEC_QUARANTINE_ON_SUSPICIOUS` | `resume` |
| `--exec-quarantine-scanner PATH` | | `northnarrow-scan` next to the agent |
| `--exec-quarantine-scan-user USER` | | `northnarrow-scan` |
| `--execq-hashes-local PATH` | | `/etc/northnarrow/execq-hashes.local` |

The guard needs the LSM exec sensor (`--exec-sensor lsm`, the default, on a
kernel booted with `bpf` in its LSM list); otherwise it is degraded and
signed as such.

## 11. Lab checks and open items

The guest checks (`deploy/lab/execq/execq-check.sh`, `nn-lab.sh
execq-check`): a new binary held, scanned, resumed and recorded, its second
run not held; a block-listed test binary killed before its first instruction
and quarantined; a UPX-packed binary flagged; a package-managed binary never
held; the latency with and without the guard; the scanner killed during a
scan. The kernel half loads on 5.15, 6.1, 6.8 and 6.12
(`deploy/lab/nn-lab.sh verifier-check`, 2026-10-21). Owed: RHEL 9; the
latency numbers; the job-control effect measured; YARA (§6); a
`fanotify` `FAN_OPEN_EXEC_PERM` variant, which blocks inside `execve`
invisibly to the parent but needs `CAP_SYS_ADMIN`, has no kernel timeout and
does not see a memfd.
