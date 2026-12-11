# Upgrade notes: 0.2

> These notes apply from `v0.1.1-alpha` onward: it is the first tag that carries the changes below.

What changes for an operator who upgrades from `v0.1.0-alpha` to
`v0.1.1-alpha`, and to the builds of `main` after it, on the way to the
next release (0.2). It covers three self-protection and robustness fixes,
the maintenance after the alpha and stage S1 of the roadmap (the
verifier's margin, the eBPF compiler, the cross-cutting migrations). The
changes up to the alpha are in `UPGRADE_NOTES_WAVE4.md` (frozen at the
alpha) and `UPGRADE_NOTES_AUDIT_16f7563.md`. `CHANGELOG.md`, its
`[0.1.1-alpha]` section, has each change by its lot. The stage's lab
round, on six kernels:
<https://github.com/northnarrow/northnarrow-new/blob/main/docs/validation/results/stage-s1-2026-11-26.md>.

`v0.1.1-alpha` says `0.1.1-alpha` (`0.1.1~alpha` in the packages), which
dpkg and rpm sort after the first alpha's `0.1.0~alpha`: the upgrade is
`install.sh --upgrade`, or the package command with the newer package and
`NN_GRANT_KEY` (`INSTALL_UPGRADE_UNINSTALL.md` §2.2). A build of `main`
made after the tag says `0.1.1-alpha` too, until the next tag: to put one
over an installed `v0.1.1-alpha`, use `install.sh --upgrade`, or
`rpm -U --replacepkgs` for the `.rpm` (§8).

## Before you upgrade

1. Nothing in the units, the configuration or the keys has to change. The
   agent keeps its pins, chains and keys across the upgrade, as before.
2. **Building from source** needs the new toolchains (§1): Rust 1.100.1
   (the workspace's minimum is 1.98), and `nightly-2026-08-05` with
   bpf-linker 0.10.3 for the eBPF object. `rustup` takes both from the
   `rust-toolchain.toml` files.
3. **A `move_mount(2)` of a peer copy of a protected mount is refused**
   outside a trusted-installer window, in any namespace (§3). A tool that
   moves such a copy (Debian 13's `mount --move` of one, CRIU's
   `MOVE_MOUNT_SET_GROUP` from one) gets `EPERM` and a signed High.
4. **`mount --make-*` on util-linux 2.39 and later** (Debian 13's 2.41)
   goes through `mount_setattr(2)`, which is still not refused. Its change
   of propagation on a guarded mount is now counted as it happens (§3).
5. **Exec quarantine** (experimental, off by default): a stop now signs
   one or two `stopping` entries, and a WARN's text changed (§7).
6. **More FIM records:** a watched file read again after an `exec` is
   recorded again (§5).
7. **The SysRq trigger file is refused outside a trusted-installer
   window** (§9). A script that writes `/proc/sysrq-trigger` on purpose
   (a crash-dump test, an emergency reboot) gets `EPERM` and a signed
   High, unless it runs inside a window.
8. **A stop signal the agent or the watchdog did not request restarts
   the role and is signed** (§9), and the watchdog exits with a new
   status, 21. Monitoring that reads the watchdog's exit status sees it.
9. **`kernel.sysrq`:** a write that would let the keyboard signal
   processes is refused outside a window; a host whose mask already lets
   it gets the advisory `sysrq_keyboard_signals` in `nn-admin status`
   (§9). The distributions' default masks raise neither.

## 1. The toolchain and the eBPF compiler (lots 396, 397, 400a, 1.2)

- The workspace and the eBPF crate are on Rust edition 2024; the pinned
  toolchain is 1.100.1; `rust-version` (the minimum) is 1.98, which aya
  0.16 needs. No behaviour changes with them.
- User space uses aya 0.16 and aya-obj 0.6. aya 0.16 checks a pinned map
  it reuses (type, key and value size, entries, flags); the start-in-cgroup
  tracker's marks map is adopted at its pinned size after a
  `kernel.pid_max` or `kernel.threads-max` change, so a start after such a
  change keeps its marks, as with the alpha.
- The eBPF object is built with aya-ebpf 0.3 by `nightly-2026-08-05`
  (rustc 1.99, LLVM 22.1.8), with bpf-linker 0.10.3 as before. The
  verifier processes fewer instructions in all (−6.7 % on 5.15, −13.2 % on
  7.0, the lab's measure), and no program fails on the lab's six kernels
  (§11).
- CI keeps the eBPF object it tested, with its sha256, as the artefact
  `ebpf-object`; the release workflow prints the sha256 of the object it
  embeds. Comparing the two before a tag is still a maintainer's step by
  hand.
- Nothing to configure.

## 2. Time stamps: `jiff` instead of `chrono` (lot 1.6)

- Every time the agent writes (the signed chains, the protocol, the
  exports, the CLI) is the same text byte for byte; times read from text
  (`--since`, the heartbeat verifier, `net resolve`) are read with the same
  grammar as before, leap seconds included.
- `cargo audit` no longer needs the exception for `chrono`
  (RUSTSEC-2026-0543, unmaintained).
- Nothing to configure; no format changed.

## 3. The mount guard: peer copies, `mount_setattr(2)` counted at once (lot 1.1)

- **Its margin on the verifier.** `sb_mount` and `move_mount` are each an
  entry program and the stages it tail-calls. Every mount-guard program is
  below 52 % of the 900,000-instruction gate on 5.15 and 6.1 (the
  `sb_mount` program was at 92.3 % in the alpha). A stage that a kernel's
  verifier refuses leaves its hook unattached and signs the degradation,
  as a refused hook did.
- **A peer copy moved away is refused.** A `move_mount(2)` of an attached
  peer copy of `/`, `/run`, `/proc`, `/sys`, the cgroup root, the bpffs or
  another mount the agent's paths go through is refused in any namespace
  outside a trusted-installer window, and signed (`NN-L-AT-001`, "a peer
  copy of a protected mount moved away"). A move of such a copy through
  `mount(2)` (`MS_MOVE`) outside the guarded namespaces is judged by its
  target, and what follows by the unmount guard and the integrity round
  (`KNOWN_LIMITATIONS.md`, "Self-protection against root").
- **`mount_setattr(2)`.** It has no LSM hook and is still not refused. A
  change of propagation it makes on a guarded mount, a held peer group or
  the pin directory's lock is now counted as the kernel makes it (an
  `fentry` on `change_mnt_propagation`), and the guard follows it within
  a second. The signed finding is still the integrity round's (about 30 s).
  Per-mount flags (read-only, `noexec`) do not go through that function
  and stay with the round. A kernel without the function starts the agent
  with a signed degradation ("… not at once"); the six lab kernels have it
  (§11).
- **For you, on util-linux 2.39 and later** (Debian 13's 2.41; check
  `mount --version` for `fd-based-mount`): `mount --make-*` and `mount -o
  remount,bind,ro` use `mount_setattr(2)`. They succeed, and the integrity
  round signs them High. `UPGRADE_NOTES_WAVE4.md` §52.1 said `mount
  --make-rshared /` is refused: that holds for a `mount(2)` caller only.
- An agent or a watchdog run by hand in PID 1's namespace no longer takes
  PID 1's entry out of the guard when it exits. Each re-creation of the
  lock is numbered in its finding ("its re-creation N in this run"), each
  a High of its own.
- New pins under the pin root: `MOUNT_SB_STAGES`, `MOUNT_MOVE_STAGES` and
  the propagation program's link; `MOUNT_GUARD_CONF` has six entries.
- Nothing to configure.

## 4. Ubuntu 26.04 (7.0): the exec and open fallbacks see every CPU (lot 1.3)

- On 7.0 a BPF program on a syscall tracepoint runs only for the calls
  made on CPU 0 (`KERNEL_COMPATIBILITY.md`, "Syscall tracepoints on Ubuntu
  26.04's 7.0"). The default sensors (the LSM `bprm_check_security` and
  `file_open` programs) were never affected; the exec and file-open
  sensors' tracepoint modes were.
- Now, when a sensor starts in tracepoint mode, a boot self-test makes one
  harmless call on every online CPU. Where the tracepoint misses a CPU,
  the sensor moves to the raw `sys_enter` tracepoint, which runs on every
  CPU. The choice is signed: `nn-admin status` and the capability manifest
  name the fallback (`raw_tp:sys_enter (execve, user memory)`, `(openat,
  …)`), and the degradation (`exec_sensor`, `file_open_sensor`) names the
  CPUs each attach point was seen and missed on. The lab measured 10 of 10
  execs recorded on each of 4 CPUs (§11).
- Its cost: a filter on the number of every system call of the host,
  while it runs.
- The test runs once, at the boot (`SENSOR_CONTRACT.md` §5c).
- Nothing to configure.

## 5. A file read again after an exec; the DNS sensor's port filter (lot 1.4)

- **The read-repeat filter keys on the program as well as the task.** A
  read-only open of a watched file that the same process repeats within a
  second is still recorded once. A process that reads such a file, runs
  `exec`, and reads it again under the new program now gets a second
  record, its own. Expect a few more FIM records on hosts where a wrapper
  reads a credential file and then executes the real tool.
- **The DNS response program reads only port 53.** A datagram received on
  a socket connected to another port is skipped before any helper runs.
  One narrow case changes: a datagram from port 53 that a socket queued
  before it connected to another port, then received with `recvfrom`, is
  no longer read.
- Every program's deepest call chain is within 448 of the verifier's 512
  bytes.
- Nothing to configure.

## 6. A DNS answer read before its query (lot M5)

- The agent reads DNS queries and responses from two rings, in no order
  between them. A response read before its query left the question
  "asked, never answered" for 300 s, and a later connection of that
  process to an address no response named drew no NN-L-NET-028 record.
  Now a response the process received answers its question in either
  order (`NETWORK_TELEMETRY.md` §4).
- **For you:** a host may see an NN-L-NET-028 (Medium) record where the
  alpha recorded none: a connection to an address no DNS answer gave,
  after a lookup whose response the agent happened to read first.
- Nothing to configure.

## 7. The exec quarantine's release on stop and restart (lot M4)

Only for hosts that run the exec quarantine (`--exec-quarantine`,
experimental, off by default).

- **A stop during an exec burst leaves nothing stopped.** The agent's
  stop used to wait a fixed 2 s for the quarantine's controller to stop
  itself. On an rpm host (AlmaLinux 9) a controller busy with a burst's
  package lookups did not get there before the stop's deadline ended the
  agent, and the processes it held stayed in state `T` until the next
  start. Now the stop waits for the controller only within what its
  deadline leaves, then releases from the stopping thread every process
  the kernel's map still names: resumed, or killed when a kill is owed.
  The deadline's own exit releases them too (it resumes only). A process
  the agent cannot capture stays in the pinned map for the next start, as
  before.
- **The signed `exec_quarantine` entry `stopping` gains `by`:**
  `controller` for the controller's own stop; `sweep after the
  controller's stop` or `sweep: the controller did not stop in time` for
  the stop's release. The release's entry also carries `gone` (ended
  before it reached them) and `kills_left`. A stop can now sign two
  `stopping` entries, the controller's and then the release's when it
  found something left: count `resumed` across them.
- **In enforce mode, a kill verdict already known is carried out on every
  release path.** A process whose scan asks for its kill, still waiting
  for the rules' verdict, is killed (signed) by the stop's release and by
  the next start after a crash, and stays stopped at the deadline's exit,
  where it used to be resumed.
- A new WARN, `exec quarantine controller did not stop in time — the
  stop's sweep releases what the kernel holds`, replaces `… did not stop
  within 2 s — the processes it holds stay stopped …`.
- **The release signs what it has done before the stop's deadline** (lot
  M7, builds of `main` after `v0.1.1-alpha`). A release still running
  200 ms before the deadline's note signs a first `stopping` entry
  (`"part": "first"`: what it has resumed or killed, and in `unfinished`
  what it has still to release), goes on, and signs the rest at its end
  (`"part": "rest"`). A release that ends in time signs one entry, as
  before (`"part": "whole"`). Count `resumed` across every `stopping`
  entry of the stop, as before: there can now be three (the controller's,
  then the release's two parts). Before, a release the deadline cut (seen on
  ubuntu 26.04, a burst of more than 1 000 held processes on a slow guest)
  left no signed entry: every process was released, but the audit chain
  named none. A WARN says when a release signs early: `exec quarantine:
  the stop's sweep signs what it has released at the stop's signing time,
  and goes on with the rest`.
- **Not covered yet:** after the agent was killed (SIGKILL, the OOM
  killer), the next start releases what it held only when the exec
  quarantine runs again; `uninstall.sh` after such a crash removes the
  pins and leaves those processes stopped (`KNOWN_LIMITATIONS.md`,
  "Detection coverage").
- Nothing to configure.

## 8. The `.rpm` and AlmaLinux 9 (lot 1.10)

- AlmaLinux 9 (5.14 el9, SELinux enforcing) is a guest of the nightly lab
  run, and the `.rpm` is tested in the lab. Measured on AlmaLinux 9.9: the
  alpha's signed `.rpm` installed with dnf's signature check, then a build
  of `main` put over it in place (`rpm -U --replacepkgs`, refused without
  `NN_GRANT_KEY`, the keys and the agent's id kept), a cold boot with both
  units active, `rpm -e` and `uninstall.sh --package --purge` leaving
  nothing, and no SELinux denial in any phase.
- Lot R1 (2026-11-27): the published `v0.1.0-alpha` `.rpm` upgraded with
  `rpm -U` to a `.rpm` of the `v0.1.1-alpha` release branch on AlmaLinux
  9.9, and the same with the `.deb` on Ubuntu 22.04 (`INSTALL_UPGRADE_UNINSTALL.md`
  §6).
- Fedora, Rocky and RHEL itself, and an upgrade between two packages both
  built by the release workflow, are not tested (`KNOWN_LIMITATIONS.md`,
  "Kernels and distributions").
- Nothing to configure.

## 9. Self-defence: the SysRq trigger, stops not requested, the keyboard mask (lot 2.0)

- **The SysRq trigger file is refused outside a window.** A write of
  `/proc/sysrq-trigger`, at its open and on a descriptor already open, is
  refused to every caller outside the agent's family, root included,
  whatever request it carries, unless a signed trusted-installer window
  is open: `EPERM`, and a signed NN-L-AT-001 (`deny=sysrq`, High). Each
  SysRq request acts on the whole host, outside every other hook. Inside a
  window the write goes through and its open is recorded
  (`deny=sysrq_window`, Low).
- **A stop the agent did not request is not a clean stop.** A stop
  signal (SIGTERM, SIGINT, SIGHUP for the agent; SIGTERM, SIGINT for the
  watchdog) is a clean stop only in the host's shutdown or with a signed
  trusted-installer window in force at its delivery. Any other still ends
  the process, and now:
  - the agent signs an `unrequested_stop` finding (High) that names the
    signal and its sender as the kernel delivered them, stops with the
    reason `unrequested_signal` (not a clean reason, so the off-host
    verifier reports the stop), and exits with an error; the watchdog
    starts it again, as after any death;
  - the watchdog exits with the new status **21** and leaves an
    `unrequested_stop` record, which the agent signs (High); systemd
    restarts the watchdog (`Restart=always`), and its start brings the
    agent back when it is down too;
  - the finding is held in `nn-admin status` until an acknowledgement
    covers it, like a role's death.

  The stops that were requested keep their behaviour: `install.sh`,
  `uninstall.sh` and the upgrade stop the units inside their own window,
  and so does the operator's trusted-installer flow
  (`INSTALL_UPGRADE_UNINSTALL.md` §3.7); the host's shutdown; an
  admin-signed shutdown.
- **The keyboard SysRq mask cannot be widened outside a window.**
  `kernel.sysrq` is one of the guarded sysctls: a write that would let a
  keyboard signal processes is refused outside a signed window, by both
  sysctl judges, and signed (`deny=sysctl`, naming `kernel.sysrq` and the
  value). It is never opted out by the per-rule policy's `sysctl-allow`.
  A narrower mask goes through, as do the distributions' defaults
  (Ubuntu 176, Debian 438, RHEL and AlmaLinux 16).
- **The agent never rewrites the host's mask.** A mask found letting a
  keyboard signal processes (set at boot by `sysctl.d`, or inside a
  window) is the integrity round's signed advisory
  `sysrq_keyboard_signals` ("SysRq can signal processes from a
  keyboard"), listed by `nn-admin status` under the advisories while it
  holds, and ended when the mask is narrowed. No sensor is degraded by it.
- **For you:** run a script that uses the trigger file on purpose inside
  a window; narrow a `kernel.sysrq` that lets a keyboard signal
  processes if the host does not need it; acknowledge an
  `unrequested_stop` once you know who sent the signal.

## 10. Smaller changes

- **The export worker (lot 1.8).** A failing OS random generator in the
  syslog sink's TLS key exchange is now that sink's fault, with no key
  made from it, instead of a panic that ended the worker.
- **The TLS provider (lot 398).** rustls-rustcrypto 0.1.0-pre.0: the TLS
  1.3 suites, groups and signature schemes the export offers are the same
  (`EXPORT.md` §7).
- **Landlock (lot 399).** On a kernel with Landlock ABI 10 or later the
  worker declares ABI 9, the rights it asks for; before, the core would
  have refused every worker's hello there. No lab kernel has ABI 10.
- **`nn-admin chain verify` during a rotation (lot M13).** A check that
  ran while the agent rotated a log verifies the set again, so it never
  says `OK` over two states: before, it could say `OK` with the rotated
  archive's rows not counted, or a false break. A rare false `BROKEN`
  remains possible while the retention runs: run the check again. A set that keeps rotating
  through four passes is `BROKEN` with "rotated during each of 4 passes":
  run the check again. New, and `BROKEN`: an archive the signed manifest
  records as rotated, that is not on disk and was not evicted (the newest
  archives removed).
- **The stop's deadline (lot M13).** The stop's wait for the sensor pumps
  is bounded by the stop's drain budget; a stop cut at its deadline names
  each stage and when it began in its ERROR line (`stages=`).
- **A ClientHello read before its connect (lot M11).** The TLS pump can
  read a flow's ClientHello before the connect's pump has handed the
  connect to the flow tracker (it waits for the DNS pumps first); the
  fingerprint was then dropped. It is now kept for the connect (at most
  1,024 at once): more closed rows in `netflow.jsonl` and more open-flow
  snapshots carry `ja3`, `ja4` and `sni` (`NETWORK_TELEMETRY.md` §3).
- **`nn-admin feedback-report` (lot FB1).** New: an anonymous report the
  user reads and shares by hand ([the feedback page](https://github.com/northnarrow/northnarrow-new/blob/main/docs/FEEDBACK.md)). `nn-admin status`
  adds one invitation line at most once a week when its output is a
  terminal; scripts, pipes, `--json` and `NO_COLOR` never see it.
  `sudo nn-admin feedback-report --stop-asking` (the command the line
  names, run as the line's reader ran `status`) switches it off,
  `feedback_invite = off` in `/etc/xdg/nn-admin/nn-admin.conf` for a host
  (outside `/etc/northnarrow`, where self-protection refuses a new file).
- Nothing to configure.

## 11. What the stage's lab round measured

On `main` at `7f4834ce`, the eBPF object of that commit's CI run, six
kernels, 2026-11-26:

| kernel | programs loaded / not counted / failing | highest share of the 900,000 gate | deepest stack chain |
|---|---|---|---|
| 5.14 (AlmaLinux 9.9) | 128 / 2 / 0 | `execmap_check` 33.9 % | 448 |
| 5.15 (Ubuntu 22.04) | 123 / 7 / 0 | `module_read_file_observe` 53.3 % | 448 |
| 6.1 (Debian 12) | 124 / 6 / 0 | `module_read_file_observe` 53.3 % | 448 |
| 6.8 (Ubuntu 24.04) | 127 / 3 / 0 | `execmap_check` 29.1 % | 448 |
| 6.12 (Debian 13) | 126 / 4 / 0 | `execmap_check` 33.9 % | 448 |
| 7.0 (Ubuntu 26.04) | 125 / 5 / 0 | `execmap_check` 30.8 % | 448 |

"Not counted" are the documented optional programs
(`KERNEL_COMPATIBILITY.md`, "Verifier headroom"). The privileged suites
passed on 5.15 and 7.0 (186 passed, 0 failed, on each); on 7.0 the exec
fallback recorded 10 of 10 execs on each of the 4 CPUs; the `.rpm` passed
30 of 30 package steps on AlmaLinux 9. These are our own guests, not a
third party's.

## 12. The scripts' window per process tree (lot 2.4a)

- **What changes.** With an installed release that knows the window per
  process tree, `install.sh`, `uninstall.sh` and the package hooks no
  longer open the host-wide window: the window covers the script's (or
  the package manager's) own processes, and the units stop through the
  agent's controlled stop. Which window each run gets:
  `INSTALL_UPGRADE_UNINSTALL.md`, "The window per process tree (lot 2.4a)".
- **A release tarball or a source tree** runs itself again under
  `nn-admin window-run` before it stops anything; its output shows
  `running again under nn-admin window-run`. Its standard input is then
  `/dev/null` (`uninstall.sh` asks its confirmation before).
- **Opening a window by hand around a package command** is now
  `sudo nn-admin window-run --key <key> -- apt-get install …` (or `dnf …`).
- **`NN_GRANT_KEY=… apt-get …`** (install, `--reinstall`, upgrade,
  remove, purge; `apt`, `aptitude`) works between two releases that know
  the window per tree: the agent lets through the apt front end above the
  window's dpkg (its own parent, packaged, `DPKG_FRONTEND_LOCKED` set),
  named in the window's signed record. Any other holder of a package lock
  still refuses the window ("wait for it to end, then ask again").
- **An upgrade from v0.1.1-alpha** still uses the old agent's host-wide
  window (one line says so); the next upgrade uses the new one. The
  scripts tell the two apart by the RUNNING agent (its pin root); a help
  they cannot read, a pin root they cannot read or a newer agent beside
  an older `nn-admin` stops the run instead of falling back.
- **A hook or loader file no package vouches for** refuses the window by
  its SHA-256; `NN_ACCEPT_FOREIGN="<sha256> …"` accepts it for the run,
  through the hooks and the scripts (each one named and recorded).
- **The hooks' window** (`--for-package`) is closed by our scriptlet when
  its work ends; a hook that fails with the agent still running closes it
  through the agent's controlled restart (said, recorded).
- **`uninstall.sh`** disables the units before it stops them (each link
  systemd names for the unit leased; a refused lease keeps the unit enabled
  and fails the run); a stop the agent refuses, a failure or a signal
  before the stop enables them again, read back.
- **Test settings** (`PROC_ROOT`, `STAGE_ROOT`, `BPFFS_ROOT`, … — every
  `install.sh`/`uninstall.sh` environment setting but the layout's
  `REPO_ROOT`, `TARGET_DIR`, `BIN_DIR`, `UNIT_DIR`, `EXPORT_DIR`,
  `NN_AUDIT_GROUP`) are ignored on a real host, each said on a line.
- **The release's agent is checked before it runs**: its staged copy must
  have the digest of the tree's verified `MANIFEST.sha256`, and an agent
  that prints no version stops the run (it used to go on as "unknown").


## 13. The upgrade's handover: no gap in the LSM hooks (lot 2.4b)

- **`install.sh --upgrade` of a release tarball** no longer removes the
  running agent's hooks before the new agent loads. Before the stop the
  script names the new agent and watchdog to the running agent
  (`nn-admin window-successor`, new admin request): it registers them by
  the tree's `MANIFEST.sha256`, their inode and its `i_generation`. The
  old pin root moves to `/sys/fs/bpf/northnarrow-handover` and stays
  attached until the new agent has attached its whole set and passed a
  self-test only its own set can refuse (a `sleep` it starts, protected in
  its new set alone, signalled by an unprotected child: the old set lets
  the signal through); then the new agent releases the old set, drains and signs
  its records, and signs one `upgrade_handover` record (the span, what was
  released). A failed proof keeps the old set and rolls the upgrade back
  (signed, `result: refused`). Both sets are attached for a few seconds:
  expect two copies of each of our programs in `bpftool prog` meanwhile.
- **New files while an upgrade runs**: `<bin>/.northnarrow-agent.nn-prev`
  and `.northnarrow-watchdog.nn-prev` (the old binaries' inodes, for a
  rollback; removed at the commit), `/var/lib/northnarrow/handover.manifest`
  (removed after the release; format 2 since the fix round of #662: it
  names the boot and the next pin root, `/sys/fs/bpf/northnarrow-next`,
  which the old agent makes before its stop — a format-1 manifest of an
  earlier build of this lot is not taken: the new agent runs alone, said)
  and `/run/northnarrow/handover.state` (the new agent's word —
  `attached`, `releasing`, `released`, `kept`, `alone` — signed with the
  agent key for its window and boot; read with `nn-admin handover-state`,
  never as raw text).
- **A leftover `/sys/fs/bpf/northnarrow-handover`** (an interrupted
  upgrade) never blocks a start: the agent runs on its own set and signs a
  High `upgrade_handover_leftover`; the next `install.sh` or `uninstall.sh`
  removes it inside its window.
- **Every LSM program of the agent stays attached through a restart, an
  upgrade or a crash.** Until this lot about twenty of them (the FIM
  observers, the exploit guard's, the exec sensor's, `task_free`'s, the
  kernel-read option's `locked_down` guard, and the exec policy's, the exec
  quarantine's and the connect deny's when they are on) lived with the
  agent's process: in the lab a controlled restart left them detached for
  6.7 s (5.15) to 10.2 s (6.8). They are pinned now, as
  `/sys/fs/bpf/northnarrow/{prog,link}_<program>`: expect about thirty more
  entries in the pin root. A previous start's pins of a program the new
  start does not run (its option turned off) are removed once it started.
  A `debug-trigger` (lab) build's observing BPF guard still lives with the
  process.
- **A refused handover rolls back completely**: the installer waits for
  the refusing new agent's exit, resets its failed unit and starts the old
  agent, which adopts its own set again (`systemctl --failed` empty).
- **A staged binary held open for writing takes the purge path.** The
  running agent refuses to register a successor while any writable
  descriptor or writable shared mapping of it exists (signed: an extent
  swap through such a descriptor could rewrite it after its check); close
  editors or tools holding the new binaries before the upgrade. While a
  successor is registered (the seconds of a handover), the extent-swap and
  move ioctls are refused on every file system (`xfs_fsr`, `e4defrag`,
  `duperemove` fail with `EPERM` meanwhile), and so are the ioctls that
  change the successor itself.
- **A start that cannot prove its pin root its own is never refused for
  it** (signed High, `upgrade_handover_root_unproven`): another root kept
  filling every root it made. It sets aside what it found at the name
  (`northnarrow-taken-<n>`, never loaded on), loads at the name as a plain
  start does and never releases the handover's set; the next `install.sh`
  or `uninstall.sh` removes it. With a verified manifest
  and a root it proves its own (made, protected, empty) it adopts and
  releases the old set as in a normal handover
  (`upgrade_handover_root_taken`, High).
- **A set of the handover attached beside the agent's own no longer
  refuses the agent's watchdog**: the watchdog the agent's set admits is
  made family there (its pid, its role slot; that set's role-only inodes
  withdrawn), at each of its starts, and evicted there once it no longer
  holds its role; each step is signed (`upgrade_handover_family`).
- **Still with a gap**: an upgrade from v0.1.1-alpha or older, any
  package-manager upgrade, a build from source (KNOWN_LIMITATIONS,
  "Upgrades that still leave a gap in the LSM hooks").

## 16. In the event bus, a flood never drowns the refusal it hides (lot M15)

- **What changes.** The event bus's tamper queue splits its flood slots
  into two lanes, the refused operations' and the `bpf()` records': a
  `bpf()` flood (root's `bpftool` loops) no longer makes the refusals wait
  and be dropped. On a lane that already dropped a refusal for want of room
  in the last second, a uid holding an eighth of the refusals' lane is not
  made to wait: its refusal is counted as a drop at once, and another
  uid's refusal takes the next free slot. The waits on that lane are taken
  from a budget of 100 ms a second: once it is spent, every refusal that
  finds no room at once is counted as a drop at once, whatever its uid or
  program name.
- **A new signed row, `event_bus_refusals`.** Within a second of a drop,
  each sample (10 s) and at the stop, the refusals the queue did not take
  (dropped, or capped with their uid's flood) are named per actor, object
  and hook (pid, uid, `comm`, operation, device and inode, with the count
  and the first and last record time), then per object and hook and per
  hook with their first and last actor. A tool that alerts on
  `event_bus_drop` keeps working: the same drops are still counted there
  and still raise `TelemetryLoss`. Refusals the kernel itself could not
  record under a flood on every CPU are still only counted (stage 1 or 2
  of the loss stages). The design: [the event bus, §2c-2](https://github.com/northnarrow/northnarrow-new/blob/main/docs/architecture/EVENT_BUS.md).
- **A held refusal's sample.** In `detections_held`, a held NN-L-AT-001
  record of a refusal is now sampled by its hook and object (its text
  naming the `comm` and pid), not by its `comm`.
- **Nothing to do** for an operator; the row is in the audit log
  (`nn-admin audit read`).

## 17. The package flow without a gap, and the exit that works (lot 2.4c)

- **A package upgrade hands the hooks over** (`apt`, `dnf`, `rpm -U`,
  `dpkg -i`) when the running agent knows the handover (any release after
  v0.1.1-alpha): the pre-unpack hook (`install.sh --package-prepare`)
  leaves the agent running through the unpack, and the configure step
  names the installed binaries as its successors, stops it and starts the
  new agent beside its set (INSTALL_UPGRADE_UNINSTALL.md §6, "A package
  upgrade with no gap"). From v0.1.1-alpha or older the first package
  upgrade keeps its gap; the next one hands over.
- **The packages ship `/usr/share/northnarrow/MANIFEST.sha256`** (root's,
  in the payload; nothing the agent checks signs it — KNOWN_LIMITATIONS,
  "The package flow trusts the package's files on disk"): the
  installed binaries and units, our `postinst` / `%post` hook as the
  package manager runs it, and `install.sh`. The agent names a package's
  successors only for our configure hook, identified by those digests:
  `rpm -vv` (which writes `set -x` before the hook) takes the purge path,
  signed (`trusted_installer_tree_member_refused`).
- **New files while a package upgrade runs**:
  `/var/lib/northnarrow-upgrade/package-handover` (the transaction's
  state, with the boot's id), the transaction's copies beside it,
  hard links to the original inodes — `<bin>/.<name>.nn-prev` beside the
  role binaries, `.<name>.nn-keep` beside every regular file of the
  installed package under `/usr` — until no set of ours that names those
  inodes lives (the handover directory, or the canonical pin root of a
  previous agent that runs or died: kept then until that set goes, named
  in `package-handover.keep-deferred` with the boot), and after a rollback
  `/var/lib/northnarrow-upgrade/package-rolled-back` (the configure step
  and the `.rpm`'s `%posttrans` refuse until the package is installed
  again). All are removed at the commit, the rollback or the package
  manager's abort.
- **A failed new agent rolls the package's files back** to the previous,
  protected version; the package manager records the new one (`.deb`
  half-configured, `.rpm` with a failed `%post` / `%posttrans`).
- **An interrupted package upgrade**: before the agent's stop, the previous
  agent runs on; after it, no agent runs until the next boot (the key
  cannot help in that boot: the configure step says to reboot). A power
  loss, a crash or a reboot before the configure step rewrote the install
  manifest leaves a real upgrade's next boot **without an agent** (it
  refuses binaries the manifest does not name); once the step wrote it,
  the boot starts the new agent. After the boot, `dpkg --configure -a` /
  `rpm -U --replacepkgs --oldpackage` of the newer package (with
  `NN_GRANT_KEY` when an agent runs) completes it: it rewrites the
  manifest, starts the enabled units and checks their health, or fails
  saying so, keeping the previous version's copies after a power loss or
  a crash (a configure step killed after the stop and run again in that
  boot removed them: the way back is the previous package) (KNOWN_LIMITATIONS, "A
  package upgrade interrupted after the agent's stop"). Root cannot end
  the configure step from outside its window (`kill -9`, `cgroup.kill`,
  SysRq refused).
- **A configure step that finds the agent stopped and its units enabled**
  (no transaction of this boot, no restart list) starts them and checks
  their health; before, it configured and started nothing. Units that are
  not enabled are not started (a first install, as before).
- **The way out with the hooks pinned**: the scripts and the guide now
  name a boot with `systemd.mask=northnarrow-agent.service
  systemd.mask=northnarrow-watchdog.service` on the kernel command line,
  not `systemctl disable` (refused while the hooks live). `rollback.sh`
  run in such a boot restores and enables the previous version and starts
  nothing (the system log says so; the next normal boot starts it).
## 13. The watchdog's round: the arm, the stand-down, systemd (lot 2.5)

- **The agent's vacated role is taken only when the watchdog arms it.**
  While the watchdog supervises, an agent started by anything but the
  watchdog's own restart (for example `systemctl start
  northnarrow-agent` in the seconds between the agent's death and the
  watchdog's judgement of the host) gets no handle on its pins and
  exits; the watchdog's start follows. It was taken and recorded after
  it (`role_taken_by_another_start`, High). While the watchdog holds
  (`watchdog HOLDING` in its journal), the role stays armed: your
  `systemctl start northnarrow-agent` still ends a hold. A watchdog that
  cannot write the arm signs `pin_handle_failed` (`arm_agent_role`) and
  the role is taken as before. With no watchdog running, nothing changes.
  A hold arms the role whatever held it, the respawn gate's refusal
  included: a start you make in a hold the gate made, outside a signed
  window, takes the role, and is now signed `role_taken_by_another_start`
  (High, naming the refusal) where it was the successor's note. Open a
  window first, as the hold's journal line says. A hold's or a
  stand-down's renewal of the arm that fails is signed
  (`arm_agent_role_renewal`).
- **A controlled restart inside a script's window is still `role_vacated`.**
  The restart `close_package_window` and the package hooks ask
  (`window-stop --restart`, lot 2.4a) is signed `role_vacated` (High) by the
  watchdog until a later lot writes a `restart` verb beside the window's
  grant: expect one such row per package upgrade.
- **A window's stand-down now names its verb and its window.** The
  watchdog reads, beside the window's signed grant, whether both roles
  stand down (`stop`, as before) or the agent alone (`upgrade`: the
  watchdog keeps watching, arms the role for the agent the window starts,
  and starts the agent itself once the span the grant signed ends or the
  kernel closes the window). A stand-down that names a window the kernel
  does not hold is refused: the agent is started again, and the refusal
  is signed at the next start. The stand-down and its end are rows of the
  watchdog's witness chain (`role_released`, then the successor's row, or
  `role_stand_down_ended`, High). The agent and `nn-admin` that write the
  `upgrade` verb come with a later lot: until then every controlled stop
  stands both roles down, as before.
- **systemd's private socket is asked with a bound.** A listener there
  that never answers, or a path that does not resolve, no longer holds
  the agent's integrity round, a reload or the watchdog's judgement for
  good: the connect fails within its time limit, and the answer is "not
  known".
- **The host's shutdown, as the kernel hook judges it.** PID 1 is taken as
  `systemd-shutdown` only by its name and, where its executable can be
  read, by its executable too. On a host whose kernel refuses no stop
  signal (no `bpf` in the LSM chain, the degraded opt-in), the watchdog
  takes PID 1's own stop job while systemd reports `stopping` as the
  host's shutdown: a reboot no longer leaves a false unrequested stop
  (High) of the watchdog.
- **A watchdog that fails leaves its pidfile.** Only a stop it was told to
  make removes it; after a failure the agent reads the watchdog gone
  (`watchdog_gone`), never stopped by its own stop.
- **Smaller changes.** A stop cut at its deadline after the agent was
  frozen or starved signs its note before it exits (the note was lost).
  The rows of a watchdog that the agent cannot certify are imported after
  the same wait even when the agent starts again within it. The witness
  chain keeps writing when its rotation is refused, a cut chain that
  cannot be renamed is copied aside, the cut copies are bounded (16), and
  a release row names the boot it was signed in. A witness row appended
  while the previous one's sync is still running (a slow disk) waits for
  it instead of being lost; appends to a path that does not answer share
  that wait (2 s), not one each. A chain whose rotation is refused stops at
  1 MiB with a last row (`witness_chain_full`, High), the later rows the
  journal's. A status line PID 1 does not take within 250 ms is dropped
  (it held the watchdog for good). The watchdog removes the agent's
  pidfile only while it names the agent that exited, and renews the arm
  while it waits for the agent it started.
## 15. The integrity round's host signals and the agent's CPUs (lot 2.6)

- **New signed findings of the integrity round** (`integrity_drift`, every
  30 s ±20 %):
  - `protected_path_moved` (High): a directory of the agent's — its own
    (`/etc/northnarrow`, `/var/lib/northnarrow`, `/run/northnarrow`), its
    binaries' and its units' — no longer resolves to the inode it had at
    the agent's start. An ancestor renamed or exchanged moves the agent's
    tree from under the paths its next start reads. A round inside a
    trusted-installer window judges none; the first round after one takes
    a new baseline.
  - `storage_low` (less than 64 MiB or 1,024 inodes left) and
    `storage_full` (less than 1 MiB or 16 inodes, High) for each file
    system of the state, run and config directories; one that counts no
    inodes (btrfs, a tmpfs without `nr_inodes`) is judged by its bytes. The agent keeps an 8 MiB reserve
    file, `/var/lib/northnarrow/storage.reserve` (made only with room for
    it), and removes it when that file system is full, so the row has room;
    it is made again once there is room. The room is the agent's own: it
    writes as root, so on ext2/3/4 the blocks the file system keeps for
    root (5% by default) count, and a user who fills the file system
    raises nothing; elsewhere (XFS, btrfs, ZFS, NFS) no block is kept for
    root, and a full file system is one for the agent too. While the
    reserve is not in place its 8 MiB count as used, so `storage_full`
    holds until the file system has room beyond it (releasing it is no
    room), and a refill after it cleared is signed at the next round:
    `storage_full` is never held back by the drifts' ten-minute back-off,
    nor are `file_max_low`, `nr_open_low` and `protected_path_moved`.
  - `file_max_low` (High): `fs.file-max` below the file handles in use plus
    a quarter (and never below 8,192): new files and sockets of a process
    without `CAP_SYS_ADMIN`, the agent's, fail. `nr_open_low` (High):
    `fs.nr_open` below the agent's own hard file limit, so its unit's next
    start fails to set `LimitNOFILE=`.
  - `kernel_older_than_last_boot` (High), once: this boot runs an older
    kernel release than the last boot the agent ran in (recorded in
    `/var/lib/northnarrow/last-boot-kernel`). Two releases of one flavour
    are compared by all their numbers; of two flavours (Ubuntu's `-aws`,
    `-azure` or `-oem` and `-generic`, whose ABI numbers are apart), by
    their upstream version only, and the row names both flavours. A record
    that cannot be read (a directory, a FIFO, a link, an oversized file) is
    the same High as unverifiable, and the record is written again.
  - `clock_jump`, once per step: the wall clock stepped by more than 2 s
    against the boot clock between two rounds (a suspend moves both and is
    no step).
  - `cgroup_not_unified`: `/sys/fs/cgroup` is a hybrid or legacy tree.
- **A row the round could not write is signed later**: a drift found while
  the audit log could not be written (a read-only or full file system) is
  signed by the next round that can, with `found_at` and `signed_late`,
  even when it ended meanwhile (then its end is signed right after). A
  one-shot event (`kernel_older_than_last_boot`, `clock_jump`, a cgroup
  floor's restore) waits the same way: at most 64, and the events past
  them are counted in one row of their kind once those are signed; a
  refused shutdown marker's file is removed only once its row is signed. A
  read-only state, run or config directory is also a line of `nn-admin
  status` (`state_fs_read_only`) at once, while it holds.
- **`kernel.ftrace_enabled`**: the round notes a 0 as its degradation
  (`ftrace_enabled`) before it puts 1 back, whatever the manifest's 5 s
  refresh saw.
- **The CPUs**: the watchdog's CPUs are judged like the agent's (the
  `watchdog_cpus` degradation while it may run on fewer than the agent
  should); CPUs online at the agent's start taken offline, and their
  return, are signed records (`cpus_offline`); a narrowed CPU affinity of
  the agent's own threads that holds two rounds is widened back, signed
  (`own_cpus_widened`; the CPU self-test's thread is never widened).
- **COMBAT at the start**: a COMBAT entered before the ladder is armed
  would engage the ladder once it is, if the posture is still COMBAT then;
  a release or an end before that drops it. The window is latent: no path
  reaches COMBAT before the ladder today. The copy-on-first-write guard
  starts before the ladder.
- **Memory**: the agent bounds glibc's malloc arenas to 4 in its code (the
  unit cannot: `MALLOC_*` variables are refused at the start) and gives its
  free heap back every 5 minutes.

*For you:* the reserve uses 8 MiB of `/var/lib`'s file system; an
uninstall without `--purge` leaves it with the state (remove it by hand).
An NTP step of more than 2 s at boot is one `clock_jump` record. A host
that lowers `fs.file-max` or `fs.nr_open` on purpose keeps the High while
the value holds.
## 15. The loader's files, PID 1's defaults and the units' slice (lot 2.7)

- **`nn-admin host-check`, preload row.** A bare name in
  `/etc/ld.so.preload` is now resolved through `ld.so.cache` and the
  directories `ld.so.conf.d` names. A list that was `ok` because its library
  sat in `/usr/local/lib` or a vendor's directory is now `fail`, named. A
  name on a FUSE, network or automounted file system is now "not judged"
  instead of a stat that could hang.
- **A new degradation, `loader_next_start`.** It names a library our
  binaries load that was replaced at its path, or that the loader now
  resolves to another file, or an `ld.so.conf.d` directory holding a
  64-bit library of such a name, unless a package transaction accounts for
  it (a package database or journal written after the file changed); or
  that what the loader reads could not be judged (a cache past 16 MiB, a
  configuration directory on a FUSE or network file system: "unverifiable").
  *For you:* if you did not change it, treat it as
  tampering; if you did (a library installed by hand, a custom
  `ld.so.conf.d` entry), restart the agent inside a trusted-installer
  window: the new start runs what is there, and the degradation is gone.
  It never stops a start.
- **PID 1's configuration.** A `system.conf` or `system.conf.d` setting
  that reaches our units harmfully (for example `DefaultLimitNOFILE=64`, a
  `DefaultEnvironment=` with an `NN_`, `NORTHNARROW_` or loader variable)
  is now `unit_dropin_harmful`, and the agent withholds its own reloads
  while it is there, as for a drop-in. PID 1's narrowed `CPUAffinity=` or
  NUMA policy (tuned's `cpu-partitioning` writes one) is
  `unit_dropin_breaks_agent`, a record only: it never withholds a reload. Defaults that both units
  set themselves (`DefaultTimeoutStopSec=`, `DefaultTasksMax=`,
  `DefaultOOMPolicy=`…) are not judged.
- **`northnarrow.slice` sets `CPUWeight=200`.** Under a full CPU flood of
  `system.slice` and `user.slice` our units get up to one half of the CPU
  if they ask for it (two thirds against one of them); without contention nothing changes.
- **Our units' own drop-in directories on a FUSE, network or automounted
  file system.** The integrity round, a window's close and
  `northnarrow-agent --own-dropins check` no longer read them there: each
  such directory (or drop-in) is an `own_dropin_not_moved` record that says
  `unverifiable`, and the installer's check prints `cannot judge <path>`
  and exits 3 (an upgrade stops there, as for a drop-in it would move).
  *For you:* our units' drop-in directories belong on the root file system;
  move them back. A drop-in of ours larger than 1 MiB is now quarantined as
  one that cannot be judged whole.

## 18. R011: a `modprobe` gone before its environment was read is Low (lot M18)

- **The record of the system's `modprobe` by module name, run by root, is
  Low whether or not the exec pump read its environment in time.** A
  `modprobe` of a module already loaded or built in exits within a
  millisecond, often before its environment is read: that exec used to be
  recorded Medium (lot 340), the same exec read clean Low, so the severity
  of one packaged command depended on a race (seen on Ubuntu 24.04). Now
  both are Low. The two are told apart in the signed record: an R011
  record of a module tool whose environment the exec pump did not read
  (its process gone first, or the exec's facts no longer known) carries
  `"unverified": "environment"`; one read clean has no such field. The
  field is in `nn-admin detections`, in the export (raw row, and the OCSF
  finding's `unmapped.northnarrow.unverified`), and `nn-admin status`
  counts today's records with it (`unverified : N environment`). The
  agent's journal `VERDICT` line still says "exited before its environment
  could be read" (unsigned). A variable that was read (`MODPROBE_OPTIONS`,
  `LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`) is still a kill, a non-root
  exec still High unless it cannot load a module, and R018 still judges
  what is loaded.
  *For you:* an alert or a report filtered on R011 at Medium no longer
  sees these records; filter on the record's `unverified` field (R011,
  `environment`) if you track them. An `nn-admin` and an agent of the same
  release read each other's status, as before (the status's
  `records_today` grew by one field).

## 19. An interrupted upgrade comes back protected (lot 2.4d)

- **A new file while an upgrade runs**:
  `/etc/northnarrow/install-manifest.pending.json`, the digests of the
  binaries the upgrade brings, bound to the install manifest it
  supersedes. A package's pre-unpack hook writes it; `install.sh
  --upgrade` writes it just before its switch. The manifest's rewrite and
  a rollback remove it. A boot whose binaries match it, and not the
  manifest, starts the agent protected: its `agent_boot` entry says
  `binary_integrity: verified-pending`, and its journal names the step to
  run with the key. Before, that boot refused the new agent until the
  step ran. The file is synced to disk before its rename and before the
  binaries' switch, as the switch's own files are (§20); the rewritten
  manifest is synced before the pending one goes. An upgrade from a
  release older than this one wrote none:
  its first interrupted upgrade still boots without an agent.
  The pending manifest is protected like the manifest it supersedes
  (both `/etc` lists). While the previous agent runs on through a
  package's unpack, the pre-unpack hook stages it and hands it to that
  agent (`nn-admin window-pending`, a new admin request); the agent puts
  its own protected copy in place and signs it
  (`trusted_installer_tree_pending_manifest`). An agent that refuses it,
  or an `nn-admin` that does not know the request, leaves none (the hook
  says so). An unpack that fails (`abort-upgrade`) removes it. A start
  verified against it shows a `binary_integrity` degradation in
  `nn-admin status` (and a trust level below L3) until the configure step
  runs; a pending manifest the boot refuses is named in the signed
  refusal. The agent never replaces a name it finds at the pending
  manifest's place: a name the hook could not remove (another name of a
  protected file) is refused, said by the hook and signed, and no pending
  manifest is put in place until the operator removes it in one boot
  with both units masked. A key file (`admin.pub`, `agent.sig.key`) whose protection entry is
  gone stays refused to every process outside the agent's family, and a
  start that meets one inode under two names keeps both protections.
- **A package's configure step killed after the agent's stop**: run again
  in the same boot (`dpkg --configure -a`), it starts the installed agent
  first — no key needed for that start — then the watchdog; without the key it then stops before its own
  writes, the agent running, the package unconfigured. Before, it failed
  until a reboot (`no agent can start in this boot`, which it still says
  when the installed agent does not take over). An rpm has no configure
  step of its own: install the package again with the key (without it the
  old set keeps enforcing alone until the next boot).
- **The BPF guard at a restart**: the previous start's guard hooks stay
  pinned and enforcing until the new start registered its own objects and
  armed its mode; their pins are then replaced. A restart's journal says
  `BPF self-defence: a guard hook attached but NOT pinned after the
  census` if one of them could not be pinned (attached while the agent
  runs, a deny-hook failure for the map guard).
- **No INTEGRITY DRIFT at a clean restart**: the role marks' two mapping
  hooks are armed before the start's census of its pin directory and
  retired with the guard's. Before, every restart signed four
  `foreign_pin` entries (`prog_`/`link_` of `mmap_file` and
  `file_mprotect`: the previous start's own pins) and logged `INTEGRITY
  DRIFT … count=4`; a `foreign_pin` at a restart now names an entry that
  is really not the agent's.
- **Role binaries keyed by their inode's generation too**: `OWN_EXE_INODES`
  values carry the generation (`FS_IOC_GETVERSION`) read at the start; the
  wire type of the map changed (an agent and its eBPF object come from one
  build).

## 20. After a power loss: no system daemon contained, no install without its admin key (lot M19)

- **The system daemons the host depends on are never killed or contained.**
  `systemd-journald`, `systemd-udevd` and a package manager proper while it
  runs (`dpkg`, `apt-get`, `rpm`, … as root) join PID 1, the agent, its
  watchdog and the SSH service: no response kills, soft-egress-blocks,
  throttles or quarantines them, and unlike the SSH service they never make
  the COMBAT ladder isolate the host. What they attempt against the agent is
  still refused by the kernel and signed (`COMBAT_RECOVERY.md` §3.6).
  *For you:* nothing to do. A signed NEUTRALIZE outcome may now name a
  spared `system-daemon(…)`, and a COMBAT whose only offenders are such
  processes kills nothing, does not isolate, and goes back to INVESTIGATE
  for any other offender (a signed row NEUTRALIZE → INVESTIGATE). Only the
  host's own binaries count (the file at the path, root's, not a
  container's: a package manager in a container is judged as any process).
  A COMBAT you force (`nn-admin force-posture`), or one with no attributed
  offender, keeps the full ladder: it reaches ISOLATE at the window's end
  as before, and a system daemon attributed to it is spared the kill but
  escalates.
- **Of SSH, only the listener is spared — never a session.** The SSH
  service is now the host's own sshd image, in the host's namespaces, the
  MainPID systemd records for `ssh.service` or `sshd.service`. Another
  root sshd in that unit and a socket-activated `sshd@…` connection were
  spared before and are not now. *For you:* a COMBAT can kill or contain
  the SSH session you are logged in with (its shell, its tunnels, its
  `sshd`): the way back in is the console and break-glass
  (`COMBAT_RECOVERY.md` §3.6) — keep console access (hypervisor, BMC) and
  the offline admin key at hand, and put your admin network in the
  management carve-out (§2).
- **An install never ends without `admin.pub`.** With a key file already at
  `/root/northnarrow-admin.key` and no `admin.pub`, `install.sh` used to
  warn and leave the agent with no admin socket; it now writes the new key
  to `/root/northnarrow-admin.key.<n>` (named in its output) and leaves the
  old file alone; when it cannot make an `admin.pub` at all it stops (exit
  1) before starting anything. *For you:* take the key from the path the
  install names; remove the old file if it is not needed (`nn-admin
  host-check` and the signed `admin_key_on_host` advisory name both, and
  `uninstall.sh --purge` removes both). An `admin.pub` with no key line the
  agent parses is refused like a missing one. An agent that
  finds no valid `admin.pub` at start says so in `systemctl status
  northnarrow-agent` (`DEGRADED: no admin socket …`): `COMBAT_RECOVERY.md`
  §1.2 is the recovery.
- **The installer syncs before it starts the agent** (and `nn-admin init`
  syncs what it writes): a power loss right after an install no longer
  brings `admin.pub` or the install manifest back empty. *For you:* an
  install takes the time of one `sync` longer (bounded at 120 s,
  `NN_SYNC_TIMEOUT`; a slower one is said, not fatal), and an upgrade
  fsyncs each new binary and unit before the rename that puts it in place.
- **No COMBAT ruleset is said like no admin.pub.** An agent whose
  `combat-rules.v4` is missing or invalid (no admin socket either) now
  signs it and shows `DEGRADED: no admin socket — the COMBAT ruleset …` in
  `systemctl status`; `COMBAT_RECOVERY.md` §1.2 is the recovery.

## 21. The pin directory's lock at an upgrade, and its re-creation on AlmaLinux 9 (lot 2.4e)

- **An upgrade that hands over no longer signs `pin_lock_missing`.** The
  new agent's unit step makes the pin directory's lock while the old
  agent's set is still attached; that set now lets the step through at the
  root it made for its successor (only the lock's maker, only its two
  steps). *For you:* the first upgrade from a published alpha
  (v0.1.1-alpha and older) has no handover — it takes the purge path — and
  may sign this High once; the upgrades after it hand over and do not. A
  `pin_lock_missing` at any later upgrade is unexpected: treat it as one
  you did not cause (KNOWN_LIMITATIONS, the pin directory's lock).
- **On AlmaLinux 9 a lock lost outside an upgrade is made again** by the
  integrity round, as on the other distributions (it never was: SELinux
  refused PID 1 the pipes the request handed it). The finding of a
  re-creation that fails now says why: `systemd-run`'s exit status and
  what it wrote; the step's own line is in `journalctl -u
  northnarrow-pin-lock`. *For you:* nothing to do; the finding is still
  High and signed while the lock is missing.

## 22. `file_setattr(2)` refused on the agent's files; a cgroup's handle let through in a window (lot 2.8f)

- **On a kernel from 6.17, `file_setattr(2)` of the agent's files is
  refused**, as `chattr` of them is: the immutable or append-only flag
  (or any other attribute of `struct file_attr`) of a file or directory
  the agent protects, changed by a process outside its family and outside
  a trusted-installer window, gets `EPERM` and a signed
  `ANTI-TAMPER DENIAL … op=ioctl` (`NN-L-AT-001`). A member of a window
  changes them as before. The boot line counts one more deny hook there
  (`deny_attached=29 deny_expected=29` on Ubuntu 26.04's 7.0); kernels
  before 6.17 have neither the system call nor the hook, and their counts
  do not change. *For you:* nothing to do; a deny-hook shortfall naming
  `inode_file_setattr` on a 6.17+ kernel is a failed attach, which
  refuses the start like any other (`NN_ANTI_TAMPER_ALLOW_DEGRADED=1` to
  run degraded).
- **While a window per process tree is open, an `open_by_handle_at` of a
  cgroup (cgroup2 or a v1 hierarchy) by a process outside the tree is no
  longer refused** (it was, signed High `deny=read`: systemd opens some
  cgroups by their ids). A handle of any other file system opened by an
  outsider is still refused and signed, and the cgroup files of the
  agent's units and the window's members' `cgroup.kill` and
  `cgroup.freeze` keep their refusals. *For you:* nothing to do; fewer
  `NN-L-AT-001` / `NN-L-AT-002` records during an upgrade on a busy
  systemd host.

## 23. The window's freeze judges by inode, and refuses what root prepared before it (lot 2.8e)

A window per process tree (`nn-admin window-run`, `install.sh`,
`uninstall.sh`, the package hooks) can now be **refused before it opens**,
signed (`trusted_installer_tree_grant_refused`), with what it found named:

- a mount on or below a frozen directory or a directory the pre-grant
  check reads (`findmnt` shows it): unmount it, then ask again. A mount
  above them (`/usr`, `/var`, `/boot` or `/home` on a file system of
  their own, a container's) is a host's layout and refuses nothing;
- an overlay whose upper layer or work directory lies in one, in any
  mount namespace (a namespace that cannot be read refuses too, named);
- a shared writable mapping of a frozen file, found by the kernel's own
  count of each frozen file (the census): `fuser -v <file>` names its
  holder; stop it, then ask again;
- a census that cannot be taken whole: a frozen directory that cannot be
  read, a frozen root on an overlay or a FUSE file system (`systemd-sysext`
  merged over `/usr`), more than 4 million names or 20 s, or a kernel on
  which the census cannot prove its count on its own file;
- a frozen file that gained a hard link while the window was being
  opened, or a frozen directory replaced then;
- the mount guard not armed on this kernel (`nn-admin status` lists it
  among the degradations).

The census adds a moment to each grant: two walks of the frozen code (the
window's signed open record notes the files, their names, the frozen files
with other names and the milliseconds, `census`) and a read of the mount
namespaces (`holds`).

**Inside a window**, a process outside its tree is now also refused, and
each refusal signed: a write, truncation, change of attributes or shared
writable mapping of a frozen file through any of its names (a hard link
made before the window), a new hard link to a frozen file; a rename of
`/etc`, `/var` or `/run`, a mount over them, an unmount or a move of a
mount laid over the frozen code, a lazy unmount (`umount -l`) of a copy of
`/`; a change under `/etc/alternatives`, the alternatives databases,
`/usr/share/debconf` and `/usr/share/initramfs-tools` (an
`update-alternatives` run outside the window's tree). On the file system
that holds the system code, a write to a root-owned file through a file
handle (`open_by_handle_at`, the kernel NFS server's cold handles) is
refused too, signed as an impairment rather than an attack. A fresh mount
namespace that only changes how its mounts propagate (`unshare -m`, `ip
netns exec`, a unit with `PrivateTmp=` or `ProtectSystem=`, a container)
and a write to a file with several names that is not the system code (a
container's image layers, `rsync --link-dest`, `rsnapshot`) are not
judged. *For you:* run such work inside the window's command, or after
the window.

Since its re-check, the grant also writes the mounts the frozen paths lie
on in PID 1's namespace (a separate `/usr`, `/var` or `/run`, a cover)
before it takes effect and reads them again after: a mount laid or taken
meanwhile refuses the window, named (`the mounts that hold the frozen
code changed while the window was armed`), as does a frozen path that
lies on a FUSE file system's mount or on a stack of mounts. Inside the
window, an outsider's unmount that would take one of these mounts —
through the kernel's propagation from a copy at its place too — and a
`move_mount` with `MOVE_MOUNT_SET_GROUP` into the members' mounts are
refused, signed as a tamper. A copy of `/` lazily unmounted or moved by
an outsider, and a lazy unmount in PID 1's namespace of more than 32
mounts, are refused and signed as an impairment (`freeze_hold`): run a
backup's or a chroot helper's `umount -l` after the window. A shared
writable mapping, by a process outside the tree, whose second check the
kernel cannot record (no memory for the thread's own record) or, before
Linux 6.2, read back, is refused and signed (`shared_map_unfollowed`);
outside a window such a mapping is
never refused: it is counted, and the next grant is refused, naming the
count and its causes — ask again, and the window opens when no other was
lost. The record of a mapping call lives only until its second check (or
the call's end), at most 32,768 at once (16 MiB; past that, a mapping is
counted as above, the cause named), and only for a file on a device of
the frozen code (a FUSE or tmpfs file is never recorded), so the agent's
memory does not grow with idle threads. An upgrade from v0.1.1-alpha to
this version counts nothing. From this version on, at every upgrade's
handover the new agent counts as lost only its predecessor's mapping
calls still between their two checks after a wait of at most a second,
and what the predecessor counted without answering: then, and only
then, the next grant — your next package operation, or a failed
upgrade's rollback — is refused once, named, and the count is signed in
the handover record (`mapping_intents`); ask again (install.sh's
rollback asks again by itself, once). A failed upgrade's rollback also
moves the new `northnarrow-agent` and `northnarrow-watchdog` aside in its
window before it drops their pins: on a systemd older than 254 (RHEL 9,
Ubuntu 22.04, Debian 12), a new watchdog that does not start is
restarted every 2 s and pulled the new agent back before the previous
files were, and the rollback ended unfinished (exit 4).

## 24. Fewer records while a window is open: systemd's I/O weight, the deny self-test, reads of protected processes (lot 2.8h)

Nothing to do at the upgrade. What changes in the signed records:

- **PID 1's default I/O weight in the agent's slice or units goes
  through.** systemd writes `io.bfq.weight` as a bare weight (`100`), the
  kernel reads it back as `default 100`; on an AlmaLinux 9 host (BFQ
  registered) a package transaction that made systemd enable the `io`
  controller had this write refused and signed High (`cgroup_limit` by
  PID 1, `NN-L-AT-001` and `NN-L-AT-002`), followed by a reload the agent
  asked systemd for. Both forms of the same weight now go through for
  PID 1; any other value is still refused and signed, as before.
- **The deny self-test inside a window is not signed.** About 25 High
  `NN-L-AT-002` records "outside the trusted-installer window's tree"
  against a short-lived child of the agent, once a minute while a window
  was open, no longer appear: the agent takes them as its own. The journal
  line `deny self-test: its refusals while a trusted-installer window was
  open ... taken as its own` counts them. Only an attempt the round
  planned is taken, on its planned target and device, once: a
  `NN-L-AT-002` record of any other process, of another attempt of the
  child, or a second record of one attempt stays.
- **A read of a protected process during a window is Low.** `ps -eLf`,
  `top` or `lsof` run outside the window's tree are refused a read-mode
  access of the agent's processes and of the window's members (the
  installer's processes); the window's copy of each refusal (`NN-L-AT-002`,
  `ptrace_read`) is now Low instead of High. The record does not tell the
  agent's processes from a member's, and says so: its target is "a process
  the agent protects", and its response "the hook refused; the kernel's
  outcome not observed" (no longer "denied in kernel"). Why Low for a
  member too: the read is refused only while the window is open, and
  process monitors read every process, so each such High was a benign
  tool's. A rule or a SIEM query that alerted on every High `NN-L-AT-002`
  sees fewer of them; an attach-mode `ptrace`, a signal or any other
  outsider's refusal during a window, of the agent or of a member, is
  still High. `NN-L-AT-001`'s record of a read-mode refusal names its
  target the same way.
- **The window's ring carries the refused target's device.** Its records
  keep their size (56 bytes): four bytes of padding now hold the low 32
  bits of the refusal's `target_dev` (`target_dev` in the event; absent
  when 0). A consumer that decodes the ring's raw records reads the same
  fields at the same offsets as before.

Unchanged, and worth knowing: a memory limit of the agent's units in a
drop-in that is not a multiple of the page size (a byte count such as
`MemoryMax=1500000000`) is rounded down to the page by the kernel, and
systemd writes the unrounded bytes again at each later realisation of the
unit, which the guard refuses as another value. Write memory limits in `M`
or `G` (systemd's percentages are already page multiples).

## 25. The boot chain's configuration frozen in a window; a link judged as the link (lot 2.8g)

While a window per process tree is open (`nn-admin window-run`,
`install.sh`, `uninstall.sh`, the package hooks), a process **outside** its
tree is now refused, signed High, a change of what the rebuild of the boot
image and the boot menu reads: `/etc/initramfs-tools`, `/etc/dracut.conf`
and `/etc/dracut.conf.d`, `/etc/default/grub` and `/etc/default/grub.d`,
`/etc/grub.d`, `/etc/kernel`, `/usr/share/grub` and `/etc/os-release`
(`/etc/default` itself against a rename only). Nothing changes for the
window's own tree (a kernel upgrade's `update-initramfs`, dracut,
`update-grub`, `kernel-install`) nor outside a window: edit
`/etc/default/grub` when no window is open, or as a command of your own
window (`nn-admin window-run --key <key> -- <command>`).

A window can now be refused before it opens by a **symbolic link** in a
directory the pre-grant check reads (`/etc/apt/apt.conf.d`,
`/etc/ld.so.conf.d`, `/etc/dnf/plugins` …) or in the boot chain's frozen
directories above, when it leads out of the code the window freezes: to a
file elsewhere (even one a package owns), to a name that does not exist,
through a link that leaves it. The refusal names the link and the first
place that is not frozen; no `--accept-foreign` digest accepts it. Replace
the link with the file it names, or remove it. A link into the frozen
directories, to a root-owned executable below `/usr` (Ubuntu's
`update-notifier` kernel hook), or to `/dev/null` is not refused.

Since the fix round of lot 2.8g (the review of #688):

- More is frozen against processes outside the tree while a window is
  open: Debian 13's `/usr/share/kernel` (the kernel's hooks), update-initramfs'
  `/etc/initramfs` (`post-update.d`), `/etc/cryptsetup-initramfs`,
  `/etc/ucf.conf`, `/etc/needrestart` (needrestart's configuration,
  evaluated after every apt operation), EL's `/etc/selinux/config` and
  `/etc/selinux/semanage.conf` (`/etc/selinux` itself against a rename
  only), `/run/kernel`, and what the lab's inventory of a real boot-chain
  upgrade found members read as code or naming code: `/etc/debconf.conf`,
  `/etc/kernel-img.conf`, OpenSSL's configuration (`/etc/ssl/openssl.cnf`,
  EL's `/etc/pki/tls/openssl.cnf` and its `openssl.d`, `/etc/crypto-policies` and
  `/usr/share/crypto-policies`), `/etc/default/mdadm`, `intel-microcode`
  and `amd64-microcode`, dpkg's `/var/lib/dpkg/tmp.ci` (a package's
  maintainer scripts before they are installed), EL's
  `/etc/sysconfig/kernel` and `kdump` and
  `/etc/selinux/.config_backup`. `update-crypto-policies` is refused while
  someone's window is open. A configuration-management run (Ansible,
  Puppet, Salt, a cloud-init module) that edits any frozen file during
  someone's window is refused, signed; run it outside windows, or inside
  one of its own.
- The freeze's marks hold their own inode only (its generation, on ext4,
  XFS, Btrfs and F2FS): a frozen file a package replaces inside its window
  (`ldconfig` and `/etc/ld.so.cache`) no longer leaves a mark on the next
  object the file system gives its number to — a service's new private
  `/tmp` directory was refused a directory inside it (seen on AlmaLinux 9
  during `dnf reinstall chrony` in a window). While a window is open, a
  process outside the tree that sets an inode's generation
  (`FS_IOC_SETVERSION`, ext4's `SETVERSION` and `SWAP_BOOT`) is refused,
  signed. A frozen place whose generation the agent cannot read for
  another reason than "this file system keeps none" refuses the window,
  named.
- The kernel's map of frozen names holds 128 (was 64), the map of frozen
  files with other names keeps each one's generation: both are pinned
  state, set up fresh by the upgrade (as every pinned map of the freeze;
  a rollback sets up its own).
- A link the pre-grant check accepts through directories the freeze does
  not name (`/usr/share/update-notifier`) now holds those directories
  against a rename for the window (at most 16; past that the window is
  refused, named). A `/usr/local` (or another frozen path) that is itself
  a link to a place of your own (`/opt/local`, `/srv/local`) no longer
  refuses the window: the places on its way are held for the window and
  what it names is frozen like the code below `/usr`. A link that masks
  with `/dev/null` passes only if `/dev/null` is the null device.

Since the re-check of that fix round (configuration that the programs a
window's members run apply as instructions, with the window's lifts):

- Also frozen against processes outside the tree while a window is open:
  systemd-tmpfiles' `/etc/tmpfiles.d` and `/run/tmpfiles.d` (maintainer
  scripts and EL's file triggers run `systemd-tmpfiles --create`); the PAM
  stacks `su` and `runuser` load (`/etc/pam.d/su`, `su-l`, `runuser`,
  `runuser-l`, `other`) with what they include (Debian's and Ubuntu's
  `common-auth`, `common-account`, `common-password`, `common-session`;
  EL's `system-auth` and `postlogin`, and authselect's own files of those
  names); `pam_env`'s `/etc/security/pam_env.conf` (and EL 9's `pam_env.conf.d`) and `/etc/environment`;
  `/etc/login.defs` (and `login.defs.d`), `/etc/default/su`, `runuser` and
  `login` (the `PATH` they give); what a login shell sources
  (`/etc/profile`, `/etc/profile.d`, EL's `/etc/bashrc`); sudo's
  `/etc/sudo.conf`. `/etc/pam.d`, `/etc/authselect` and `/etc/security`
  themselves only against a rename: sshd's and sudo's stacks, `limits.conf`
  and the other modules' settings stay writable. Run `authselect`,
  `pam-auth-update` and your own edits of these files outside windows, or
  as a command of your own window; a service that writes `/run/tmpfiles.d`
  outside a window (`kmod-static-nodes`) is not affected.
- A first-boot script that edits a frozen file can meet the first window
  of `unattended-upgrades` (or `dnf-automatic`): the common cloud-init
  `runcmd` that seds `/etc/needrestart/needrestart.conf`
  (`$nrconf{restart}`) while `apt-daily-upgrade` runs is refused, signed
  High, and under the alpha profile locks COMBAT against the writer. Make
  such edits before the timers' first run, or inside a window of their own
  (`nn-admin window-run`).
- The kernel's maps of frozen objects and frozen names hold 256 each
  (were 128): pinned state, set up fresh by the upgrade (a rollback sets up
  its own).
- A symbolic link in `/etc/tmpfiles.d`, among the PAM stacks above, or any
  of the files above that is itself a link, is judged at the grant like
  the boot chain's (EL's `system-auth` and `postlogin`, links to
  authselect's own files, are held; a mask to `/dev/null` passes). The
  links of `/etc/profile.d` are not judged (Lmod and environment-modules
  link their shell code there).

Since its second re-check:

- Also frozen against processes outside the tree while a window is open:
  the name service's configuration, `/etc/nsswitch.conf` (it names the
  `libnss_*` modules every program that resolves an account loads, the
  members' `su` and `sudo` among them), on EL with what it resolves to
  (`/etc/authselect/nsswitch.conf`) and authselect's own input
  (`/etc/authselect/user-nsswitch.conf`), each judged as a link at the
  grant like the PAM stacks; and ldconfig's temporary cache,
  `/etc/ld.so.cache~`. Run `authselect`, and the edits of configuration
  management, outside windows or as a command of your own window: the
  packages that add a name service (`libnss-*`, winbind, sssd) change it
  inside their own window, as members.
- A regular file a member renames or links into the frozen code from a
  place that is not frozen whole, or makes code where it is, is frozen by
  its inode for the rest of the window (every other name of it with it).
  While any process maps that file shared and writable, the member's
  change is refused, signed as an impairment (`freeze_move`, the member
  named; NN-L-AT-001 High, never COMBAT on its own): end the mapping's
  holder and run the package operation again.
- NN-L-AT-002's record of an outsider's refused change of a file now
  names the frozen place it met (the file itself, the frozen directory
  above it, or the directory that holds a frozen name; else its device as
  major:minor and its inode) and the window (its generation, and its
  root's tgid, name and start). The record's JSON gains two optional
  fields, `frozen_place` and `window_root`; an older reader ignores them.
- No pinned map changes size or layout: the marks share the census's
  table of second names (65,536).

Since its third re-check:

- A package manager's temporary of a frozen name — dpkg's
  `<name>.dpkg-new` and `<name>.dpkg-tmp`, rpm's `<name>;<transaction id>`
  — is judged as the frozen name itself while a window is open, and one of
  a name of code below a prefix of code (`hook.py.dpkg-new`) as code: a
  process outside the tree that writes, renames or removes it is refused,
  signed High (NN-L-AT-002 names the frozen name through the temporary);
  the window's own package operation is let through. A temporary with any
  other name is not judged so (KNOWN_LIMITATIONS).
- A member's refused move (`freeze_move`) names the operation refused (a
  rename, a hard link, a change of mode or owner) and the file's device
  and inode, and the window ring carries a new record of it,
  NN-L-AT-002 `member_refused` (High), which names the place the file was
  being put (an older reader of the window records shows it as an
  unknown kind, 10). A moved file whose inode the kernel check cannot
  read is refused, never let into the code unmarked.
- No pinned map changes size or layout.

## 26. A rollback: what users hold, what it restores, a kill or a power cut (lot 2.8i)

- **Mapping calls of unprivileged users.** The callers whose uid is not 0
  (outside the agent and a window's tree) now share at most 28,672 of the
  32,768 records the window's freeze keeps between a shared writable
  mapping call's two checks; the other 4,096 stay root's. Past that share
  such a call, of a file opened for writing on a file system that holds
  part of the frozen code (`/var/tmp`, a disk-backed `/tmp`, a home
  directory on the root file system), fails with `EAGAIN`, signed as an
  impairment (`shared_map_unfollowed`), and nothing is counted: a local
  user holding many calls in flight no longer gets your package
  operations' windows, or a failed upgrade's rollback, refused. Ordinary
  work never comes near the share (each record lives for one mapping
  call); calls still held at an upgrade's handover are counted there
  once, as before (the rollback asks once more and its window opens). A
  process whose memory map such a call holds no longer stalls the agent
  either: the start reads each running process's command line within
  half a second (one not read: the process is known by its image), and
  where reading a process's mappings waits on that lock, the upgrade's
  check of the new binaries names such a process unread — the handover
  is refused, signed, and the upgrade goes on without it. The pinned map `TREE_MMAP_LIVE_USER` is new: set up fresh by the
  upgrade, as every pinned map of the freeze.
- **The rollback.** Both units have a new first command after bpffs's
  check, `ExecStartPre=+/usr/bin/test ! -e
  /run/northnarrow/upgrade-rollback.lock`: a failed upgrade's rollback
  holds that empty directory from before the new units stop until the
  previous files are back and loaded (it replaces the `.nn-down` move of
  the new binaries, and covers a handover's take-down too); a reboot lifts
  it, an `install.sh` run removes one an earlier run left, `uninstall.sh`
  too, and the agent's round reports one found beside it outside a window
  (`upgrade_rollback_lock`, held while found). The rollback restores only
  files that match the record it took in memory at the backup, from the
  installed files (bytes, type, mode, owner, link target): a copy — or a
  role binary or package file kept by its own inode — that does not is
  refused before the new version is taken down and again before anything
  is placed (exit 4, the sources named; the new version keeps running when
  it ran). Restored files take their mode, owner and times from the copy,
  no longer its extended attributes; links are made again from the
  record. The restore puts the role binaries back after every other file,
  then the agent's unit, then the watchdog's, each on disk before its
  rename. A rollback cut short is not resumed at the next boot
  (`KNOWN_LIMITATIONS.md`). `rollback.sh` is still written only at exit 4,
  self-contained (it carries the record and every function), never
  through a link at its name, and the exit-4 message and its `auth.crit`
  line give its SHA-256; it takes the gate while it restores.
  `install.sh` runs as root with `PATH=/usr/sbin:/usr/bin:/sbin:/bin`.
- **The units' environment.** Every unit of ours also unsets bash's
  start-up variables (`BASH_ENV ENV SHELLOPTS BASHOPTS PS4 CDPATH
  GLOBIGNORE`), and every bash a unit or a package hook of ours starts
  runs with `-p` (`uninstall.sh`'s at-boot finish unit, the package hooks'
  `bash -p install.sh`, the scripts' own re-runs; the units we ship run
  no shell). One of these variables
  or the loader's injection (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`)
  set for our units — a drop-in's `Environment=`/`EnvironmentFile=`,
  PID 1's `DefaultEnvironment=`, `systemctl set-environment` — is a new
  High record, `unit_env_hostile` (held while found) — a drop-in in our
  own units' directories that the round keeps (one from before the
  install) too, no longer `own_dropin_preinstall_harmful`.
- **Records.** A frozen name's temporary that does not exist yet (an
  outsider's create, link or rename to it while a window is open) is now
  signed with its directory's key, and the record names the directory's
  frozen names (`a new name in <dir>: …`) instead of `0:0`. Two
  refusals of the old set that every handover meets — journald's read of
  the agent's processes, and a directory's removal on an inode number one
  of the replaced files held — carry a `note` in their
  `upgrade_handover_predecessor_record`.
- **ldconfig's auxiliary cache.** While a window is open, a process
  outside its tree is refused, signed High, a change of
  `/var/cache/ldconfig/aux-cache` or `aux-cache~` (ldconfig takes each
  unchanged library's name and kind from it when it rebuilds
  `/etc/ld.so.cache`); `/var/cache/ldconfig` and `/var/cache` only
  against a rename. The window's own `ldconfig` is not affected.

## 27. Fewer false alarms on ordinary system work; soft egress on AlmaLinux 9 (lot 2.8j)

Nothing to do at the upgrade. What changes in the signed records and in
COMBAT:

- **Terminal sessions no longer draw `NN-L-FIM-019` High.** `script`,
  `tmux`, `screen` and terminal emulators run libutempter's packaged
  helper, which appends the session's login record to `wtmp`; that append
  was High with a kill of the helper (under `enforcing`, of the
  terminal's own helper). The packaged helper's append of whole records,
  when the kernel's record says it made every write since the file's
  last record, has no verdict now. Any other writer, a copy of the
  helper, a write that is not an append of whole records, or the
  helper's append after another process's write in the same record keeps
  the High and the kill.
- **An initramfs build no longer draws `NN-L-FIM-025` or an R003 kill.**
  `dracut-install` copying a binary with its file capability (`arping`)
  into its staging tree (`/var/tmp/dracut.XXXXXX/initramfs/`, or
  dracut-ng's `dracut.dXXXXXX`; root's and 0700) is no grant — nor the
  packaged `cp` it runs when the file system cannot clone the file
  (ext4). The dynamic loader `ldd` runs to trace each staged file is
  recorded Medium, never killed (in COMBAT it was a `KillProcessTree`
  that could fail the initramfs): the eBPF exec program reads the
  loader's environment at its exec and finds `ldd`'s trace mode and no
  other `LD_` variable, and the run is dracut's own — root's, `ldd`'s
  command line (the loader and the one file), the file in that root 0700
  staging tree, and the file names no library for auditing
  (`DT_AUDIT`/`DT_DEPAUDIT`, read by the agent from the file; one it
  cannot read or parse gets no exemption). A `setcap` in that tree, a
  staging directory others can reach, and any other loader exec of a
  staged file (an `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `LD_DEBUG`,
  `LD_WARN`/`LD_BIND_NOW` with a value, `GLIBC_TUNABLES`, a loader option,
  an environment past 128 KiB or 512 reads, a traced process, a user's
  `ldd`, root's outside a dracut tree, a traced file naming an auditing
  library) is judged as a run and killed where the posture kills; a
  program staged in `/var/tmp` or `/dev/shm`, or a memfd, named as the
  loader is judged as the staged exec it is, whatever its arguments, and
  an unlinked image R004 exempts (the parent's own after an upgrade) that
  is the loader still has its program judged (a memfd program: Critical).
  The loader's `--list` of a staged or fileless file is judged as a run
  too (it runs the libraries the file names for auditing); `--verify`
  stays a Low record. **Note:** a user's `ldd`, or `ld.so --list`, of a
  file in `/tmp`, `/var/tmp` or `/dev/shm` was recorded Medium since #578;
  it is killed again where the posture kills (run `ldd` on a copy outside
  those directories). dracut's own environment is about 90 reads
  (measured); `sudo -E`, `su` without `-` or `--preserve-env` add the
  caller's session (Ubuntu 26.04's sudo-rs ignores `-E`). The read's
  bound is 512 reads and 128 KiB (it was 128 reads, which a session of
  about 40 variables crossed through a kernel package): past it dracut's
  traces are judged as runs (fail safe) — a `sudo -E dracut` from a
  240-variable session gives its loader about 320 reads (measured).
- **apt's debconf step is Low.** A package's `config` script run by
  debconf's preconfigure from `/tmp` during an apt run is recorded at Low
  by `R009_RootExecFromUserPath`, even when the apt run started before the
  agent; any other root exec from `/tmp` is High as before — so is the
  preconfigure's run by perl with an option (`-I`, `-M`) or with
  `PERL5OPT`/`PERL5LIB` in its environment.
- **Package downloads and `podman pull` no longer draw
  `NN-L-CHAIN-008`.** The download of a package transaction run under
  `sudo` — by apt's method binaries or dnf itself, the files the kernel
  executed — and the packaged `podman` asked to fetch an image (`pull`,
  `run`, `create`, `build`) are not "a privilege escalation followed by
  egress". Every other process of the transaction (a shell escaped from
  `sudo apt-get`'s pager or hook, the `curl` it runs), `curl` or a shell
  under `sudo`, and `podman push` still are. `NN-L-NET-008` does not
  record these flows (it records a staging image's).
- **The telemetry probe's own kill is not signed.** About 1,440
  `NN-L-AT-001` `fatal_signal` Low records a day per host (the probe's
  `SIGKILL` of its own target, every round) no longer appear; a fatal
  signal by any other sender, to another target, or a second record still
  is signed. A SIEM query that counted them sees none.
- **AlmaLinux 9: COMBAT's soft egress now blocks.** At its start the
  agent has `nft --check` its drop ruleset, so the kernel loads the
  module the rule needs (`nft_socket`) before the module-load judge runs.
  Before, every COMBAT on AlmaLinux 9 reported the soft egress failed and
  `R018` signed the refused load as High. A new journal line at start says
  the ruleset was checked; if `nft` rejects it, the boot signs the
  degradation `soft egress unavailable: …` and COMBAT reports the soft
  egress failed, as before. The check is not run — signed `soft egress not
  checked at the agent's start: …` — when the kernel's module helper
  (`/proc/sys/kernel/modprobe`) is not the system's `modprobe` or the
  modprobe configuration has an `install`, `softdep` or `alias` line on
  the modules it loads, or when either (or `/proc/modules`) cannot be
  read; `nft` is waited for 3 s at most; a module loaded
  meanwhile beyond the drop rule's is named in a signed record. ISOLATE's own modules are unchanged
  (`KNOWN_LIMITATIONS.md`: load them at boot on such a host).

## 28. A loader known by its file; a manual dracut rebuild stays quiet (lot 2.8l)

Nothing to do at the upgrade. What changes in the signed records and in
the posture:

- **A program run through a loader with no loader's name is judged.**
  Debian's and Ubuntu's optional musl loader (`/lib/ld-musl-x86_64.so.1`,
  a link to musl's `libc.so`) and glibc before 2.34 (`ld-2.NN.so` behind
  `/lib64/ld-linux-x86-64.so.2`: images of Ubuntu 20.04, Debian 11, UBI
  8, Amazon Linux 2) are known by their file's name, in any container
  (rootless too) or chroot, and the host's by its file too. A program in
  `/tmp`, `/var/tmp` or `/dev/shm`, or a descriptor, run through them is
  judged as through the named loaders: killed where the posture kills.
  The host's musl `--list` and `ldd` are Low records; a container's loader
  is not the system's, and its `--list` and `ldd` of such a program are
  judged as runs (`KNOWN_LIMITATIONS.md`).
- **A manual initramfs rebuild no longer raises ENGAGED.** With dracut
  106 and later (Debian 13) or dracut-ng (Ubuntu 26.04), a `sudo dracut
  -f` stripped the files it staged and the mass-write arm raised the
  posture to ENGAGED for 24 h. The packaged `strip` run by root in
  dracut's root-private staging tree under `/tmp` or `/var/tmp` is not
  counted now; any other writer there, or that `strip` anywhere else,
  still is.
- **`R011`: dracut's `modprobe` listing in a manual rebuild is Low** (a
  Log record; it was High), as in a package transaction's rebuild. A
  SIEM rule on `R011` High sees about nine fewer per rebuild on Ubuntu
  26.04, one on Debian 13.

## 29. A refused rollback is signed; an upgrade's stop holds the rollback's gate (lot 2.8m)

- **A refused rollback is signed.** When a failed upgrade's rollback finds
  a copy (or a role binary kept by its own inode) that is not the file it
  recorded at the backup, it still stops at exit 4, naming the files, and
  now also appends the finding to
  `/var/lib/northnarrow-upgrade/rollback-refused`: the agent's round signs
  it High (`upgrade_rollback_refused`), held in `nn-admin status` until you
  acknowledge it, and a later start signs it again while the file is
  there. Read it, then remove it. A copy changed after the check is placed,
  then caught by a last check of every restored file against the whole
  record — mode and owner included, no longer the bytes alone (exit 4); in
  a package upgrade, the record its pre-unpack step took. A file the
  restore could not place (no space, a read-only file system, a refused
  rename) is no changed copy: it is kept apart, in
  `/var/lib/northnarrow-upgrade/rollback-unplaced`, which the round signs
  as such.
- **An upgrade holds the gate over its stop.** `install.sh --upgrade` now
  takes the rollback's gate (`/run/northnarrow/upgrade-rollback.lock`)
  before it stops the running units and lifts it once the new units are
  loaded, before it starts them: an installed watchdog restarting for ever
  on a systemd older than 254 (RHEL 9) no longer pulls the agent back in
  during the stop — from an installed release whose units carry the gate
  (§26), not an older one's. So does a package upgrade's configure step
  that takes the agent's hooks over — from the pre-unpack step when the
  watchdog is not running (its restart would start the unpacked one). An
  `install.sh` stop that does not end rolls back nothing it never
  switched: the files are left as they are (no restore under a running
  agent), the units started again. A package's configure step stops after
  its unpack: a failure from there puts the previous files back.
- **An earlier gate.** An `install.sh` run that finds a rollback's gate
  removes it only beside a running agent (left there, it is stale), and so
  does a package's pre-unpack step (one a failed unpack left would keep the
  units it stops from starting again); with no agent running `install.sh`
  refuses before it changes anything — a rollback may
  still hold it: wait for it to end, or reboot (as after an upgrade killed
  outright once its units stopped, which leaves the gate).
- **Kept inodes.** A rollback takes a file kept by its own inode only for
  what it kept: `.nn-prev` for the two role binaries, `.nn-keep` for the
  package's own files. What the upgrade created is removed after its
  phase's files are back, no longer before them.

## 30. A protected file's entry leaves with its inode (lot 2.8n)

Nothing to do at the upgrade. What changes:

- **The pin root holds three more pins**: the map `PROTECTED_IGEN` (the
  inode generation each protected entry was registered with) and the
  program `protected_inode_free` with its link (`prog_inode_free_security`,
  `link_inode_free_security`). The handover's signed manifest lists them
  like the others. A forced rollback to an earlier build purges the pin
  root, as every rollback does: no pin of this release is left for the
  earlier build to find.
- **A file the system frees takes its entry with it while the agent
  runs** (ext4, XFS, Btrfs, F2FS): on the kernel's report the agent
  removes the entry, so a new file the file system gives that number is
  no longer refused. A protected file a window removed or replaced (a
  `window-run`) no longer leaves an entry that refuses, for example, a
  transaction's backup directory, and the false COMBAT it raised is gone.
  Our unit links carry no generation: their entries stay until the next
  start, as `KNOWN_LIMITATIONS.md` says.
- **As before**, a set with no agent keeps the entry until the next start
  or its release (a crash, a stop, and an upgrade's previous set for the
  ten seconds or so until its release): `cron`, `mandb` or
  `systemd-tmpfiles` can meet a number the upgrade freed there, refused
  and signed among that set's records at its release.
- **`nn-admin status` counts one more ring loss**, `protected_free`: a
  report the kernel had no room for (its entry stays until the next start;
  nothing is unprotected).
- **A kernel that refuses the program**: signed at the start as an observe
  hook not attached; an entry then lasts until the next start, as before.

## 31. A file system that does not answer holds neither the mount roots nor the exec quarantine (lot 2.8q)

- **Two new signed degradations.** `mount_roots_unanswered`: a mount's root
  did not answer within 100 ms (a FUSE daemon, a hard NFS or CIFS mount
  whose server is down, an automount in progress, on the way to its mount
  point): that mount is not placed meanwhile, its files reported without
  their path. The mount roots are read from the kernel's path cache, which
  never waits; only what it cannot give (ZFS, `/proc/sys`, `/sys`) is read
  on a helper. `execq_stalled`: the exec quarantine's controller has not
  beaten for 1.5 s, so the kernel lets every exec run, unheld and
  unreported; the agent's heartbeat watches it and the degradation ends at
  the next beat.
- **A late controller is counted in the fail-open record.** The signed
  `exec quarantine fail-open` record now also counts the execs the kernel
  let run because the controller did not beat within 1.5 s (from its
  first beat on).
- **A candidate whose file does not answer is not scannable.** The exec
  quarantine reads a candidate's file within the exec pumps' bound
  (500 ms, one held read per user): past it the candidate is decided by
  `--exec-quarantine-on-expiry` with the basis `file not scannable (…did
  not answer…)`, signed `exec_reads_unanswered`. Before, such a read held
  the controller until the file system answered. The exec pumps' share of
  the users now holds one read per user, 16 users at once (was two reads
  for every user together).
- **Package trust only on a path no user can mount on.** dpkg and rpm are
  asked about a candidate only when its path reaches it through
  directories of root's that no one else may write (`rpm -qf` killed past
  500 ms). A packaged file anywhere else is scanned like any other file:
  expect `scanned clean` instead of `trusted: … lists the file` there.
- **A credential file's owner under a FUSE is unknown.** The open sensor
  reads it without asking a FUSE: the credential rules only report such
  an open.
