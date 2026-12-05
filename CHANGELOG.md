# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions
follow the ROADMAP "Tappe"; `0.0.1` covers everything up to Tappa 9.0,
`0.1.0-alpha` everything since, up to the first alpha, and each later
section what was merged between its tag and the one before. A section's
date is the day of its tag, written in the last commit before the tag
(until then it reads `unreleased`); release.yml's `verify-tag` refuses a
tag that is not `v` and the workspace version, or whose section is not the
first one here, dated (CONTRIBUTING.md, "Releases").

### Unreleased: on `main` since `v0.1.1-alpha`

Merged after the `v0.1.1-alpha` tag, in no tag yet. It is a level-3
heading on purpose: until the next tag the first `## ` section stays the
tagged `[0.1.1-alpha]`, which `verify-release-tag.sh version` and
`xtask/tests/release_version.rs` require; the last commit before the next
tag makes this block that version's dated section. What changes for an
operator is in `UPGRADE_NOTES_0.2.md`.

#### Added
- Lot 2.8b: lab cases for the self-protection coverage gaps
  (`deploy/lab/adversarial/anti-tamper.sh`), each a defence with its
  check — the outcome, the signed record and the end state. C114: while
  `nn-admin window-run` holds a window for its command's tree, a root
  process outside the tree is refused (a signal, a new entry, `cgroup.kill`,
  the signing key, a ptrace of a member) and each refusal is signed by
  `NN-L-AT-001` and `NN-L-AT-002`; the member is let through, the close is
  signed (the root's exit, the close row, the kernel's record of the
  root); C114f-h check that a pidfd of a process that is none of the
  agent's is let through for an outsider while the window is open (by
  `pidfd_open` as root and as uid 65534, and by `clone(2)` with
  `CLONE_PIDFD`), the window still open when each ends. The outsider's
  records are read by its own pid: another process's refusal in the same
  seconds is not the case's. C115: `ptrace(2)`, `process_vm_readv`/`writev` and `pidfd_getfd`
  against the agent and the watchdog. C116: io_uring `mkdirat`,
  `symlinkat`, `linkat`, `setxattr` and the ring's own open + write of
  `cgroup.kill`, `cgroup.freeze`, `oom_score_adj` and the SysRq trigger.
  C117: the admin socket unlinked, renamed or squatted (refused, the same
  socket still served) and a peer of another uid (refused by the modes, and by the agent
  where the modes are defeated). C118: `setns` into the units' mount
  namespaces, and a bind over `/etc/northnarrow` from a new namespace that
  shares the host's peer group. C119: the watchdog's cases (the signals,
  the memory views, the OOM score, limits and priorities, a child cgroup,
  one stop of both units). Tighter checks: C04b-d require their own signed
  `ptrace_read`, C21 the exec ring's own loss, C16's expectation and C58's
  end state by what the kernel is given (a file: loaded, recorded Low; a
  buffer, as el9's kmod gives: refused), C102 either end state that holds
  (the floor, or the unit's own value once the window's drop-in is moved
  away), each with the floor defence's own signed record of the restore
  (`limit_floor_restored`; `own_dropin_moved` for the unit's value), every
  `deny=ptrace` exactly (never `deny=ptrace_read`), C63
  and C64 N/A under an enforcing BPF guard (their setup's handle is
  refused too), C90 and C119l `prlimit`'s limit columns, C78c both processes unchanged, C106r a verdict (put back and
  signed, or no value let in by either part) instead of a measure. A case
  that expects "allowed" requires its helper's own success text; an
  io_uring probe that cannot ask the kernel is a deviation, not N/A; what a
  let-through case left is undone inside a window of the suite's own. The
  io_uring probe gains the modes. The lab VM workflow runs the suite on
  Sunday's nightly on one guest, keyed on that night's own cron entry
  (informational, its non-OK rows in the job summary).
- Lot 2.8d: lab cases for the freeze of the system's code during a window
  per process tree, reached by another route than the frozen path
  (`deploy/lab/adversarial/anti-tamper.sh`, C120–C127), each the defence
  that must hold and its check: the outcome, the helper's own signed
  records, the end state. C120: an `O_PATH` descriptor of frozen code
  reopened for writing through `/proc/self/fd`, by its path and through
  its file handle, and given a new name (`linkat` with `AT_EMPTY_PATH`);
  C121: an overlay whose upper or lower layer is a frozen directory; C122:
  hard links made before the window, and one inside it; C123: a descriptor
  and a `MAP_SHARED` writable mapping taken before the window; C124: a bind
  over a frozen file, and over one a bind covered before the window; C125:
  a cgroup2 directory opened by its handle from outside the tree (as
  systemd does); C126: a hook planted in `/etc/apt/apt.conf.d` (the
  pre-grant check refuses the window), then hidden by a clean copy bound
  over the directory before the window; C127: `file_setattr(2)` (6.17+)
  against the flag guard. Controls by the object's own path (C122d in
  `/etc/apt/apt.conf.d`, C126d in the cover) show the base freeze and the
  records a fix must give; C123c (a store through a mapping taken before
  the window) has a window of its own, so that a fix refusing the grant
  while such a mapping exists leaves the other cases' window open. The
  verdicts are stricter for the whole suite: a case whose helper stopped
  before the action (`setup:`) is a deviation, never OK; a known gap must
  be shown (a refusal reported, or the end state changed), so a helper
  that did nothing and a window closed before the case ended are
  deviations; and a known-gap case whose defence holds fails the run
  until its marker is set to 0, so that a later regression reads as a
  deviation. Cleanup checks its removals and waits bounded. The variants
  let through stay in the suite as known gaps (lot note 2.8d in
  `CAPABILITY_PROGRAM.md`).
- Lot 2.8a: the benign-workload and fault-injection harness for the lab
  guests (`deploy/lab/benign/`, driven from the host by `host-run.sh`).
  Workloads: an apt/dnf package storm, `daemon-reload`/`daemon-reexec`
  loops and an operator's unit file, podman churn, SQLite with root's
  tar/rsync backups, logrotate and cron bursts, SELinux/AppArmor reloads, a
  fork/exec storm. Faults: the agent SIGKILLed and OOM-killed (through a
  signed window: no test hook), a clock jump, flooded rings, the state
  directory on a small filesystem of its own, an N-2 upgrade with a
  rollback (the published `v0.1.0-alpha`), a reboot in the middle of an
  upgrade; and a syscall micro-benchmark with and without the agent. Per
  scenario: the false positives with their rules, the drops by ring and
  queue, the agent's CPU and RSS p50/p95/p99, the health after each fault,
  held against `expected.tsv`; `xtask/tests/benign_harness.rs` checks its
  lists, its guard and its parser. First results on Ubuntu 24.04 (6.8) and
  AlmaLinux 9 (5.14): `docs/validation/results/benign-2026-11-30-*.md`.
  It measures only: the false positives it found (root's backup of `/etc`
  refused, an administrator's `bpftool` listing as 99 Highs, unit-file and
  cron-drop-in installs as persistence, a COMBAT with kills on AlmaLinux)
  are listed there for the lots that own the rules; no product change.
- Lot FB1: `nn-admin feedback-report` writes an anonymous report the user
  reads and shares by hand (nothing is sent; no socket is opened): the
  version and modes, the kind of host, per rule and class of program how
  often it would have denied, denied or alerted, and NorthNarrow's own
  health. Privacy by an allowlist of fields, tested with planted and
  random personal data (`docs/FEEDBACK.md`). `nn-admin status` invites the
  user at most once a week, on a terminal only; the line names the
  command that switches it off (`sudo nn-admin feedback-report
  --stop-asking` under `sudo`), or `/etc/xdg/nn-admin/nn-admin.conf` for
  a host. Each detection counted by what its record says was done (an
  anti-tamper record that let the operation through is `alerted`, not
  `denied`); a value that could not be read is `unknown`, never `0`. A
  "Feedback report" issue template.

#### Changed
- Lot M19 (the one comma rule): **the system daemons the host depends on are
  never killed or contained.** Besides PID 1, the agent, its watchdog and
  the SSH service, no response — a rule's verdict or the COMBAT ladder —
  kills, soft-egress-blocks, throttles or quarantines `systemd-journald`
  (its units, the namespace instances included), `systemd-udevd` (its unit)
  or a package manager proper while it runs (`dpkg`, `apt-get`, `rpm`, …
  as root), recognised by the kernel-resolved executable, uid 0 and the
  system manager's unit. Unlike the SSH service they never push the ladder
  to ISOLATE: what they attempt is still refused by the kernel's hooks and
  signed, and that is the whole response to them. Found after a dirty boot
  in the lab, where the agent cut the host journal's network; the trigger
  did not recur in 14 power-offs of a guest since (`KNOWN_LIMITATIONS.md`).
  `COMBAT_RECOVERY.md` §3.6 lists them (ratchet
  `the_never_contained_system_daemons_are_the_documented_ones`); tests
  `the_host_s_system_daemons_are_never_contained_or_killed`,
  `a_system_daemon_offender_is_never_contained_and_never_isolates`.
  After the review: only the **host's own** binary is spared — the very
  file at that path on the host (its `(dev, ino)`: root's, written by no
  one else, not disowned by the package database) — and a package manager,
  which has no unit, only in PID 1's mount, PID and cgroup namespaces: a
  container's root running its own `/usr/bin/apt`, a copy shown at the path
  in a mount namespace of its own or a binary another user may write is
  not. A NEUTRALIZE that spared only
  such processes no longer uses up the episode: it goes back to INVESTIGATE
  and the next offender gets the full ladder (test
  `a_spared_daemon_does_not_use_up_the_episode_s_neutralize`). Without
  `CAP_SYS_PTRACE` (no readable image) none is spared on its unit alone.
- Lot M19: **only the SSH service's listener is spared, never a session.**
  The listener — the daemon that keeps the host reachable — is now
  identified by the host's own sshd image (its `(dev, ino)`), the host's
  namespaces and the MainPID systemd records for `ssh.service` or
  `sshd.service` (on a host without systemd: the daemon init adopted), never
  by its path or `comm` alone. Any other root sshd in the unit (a
  connection before authentication) and a socket-activated `sshd@…`
  instance (one connection) are no longer spared. A session's processes —
  its `sshd`/`sshd-session`, its shell, what it runs, its `ssh -N` tunnels
  — get the full ladder, an administrator's included: a session cannot be
  told from an intruder's. The way back in for an operator whose session
  is contained is the console and break-glass (`COMBAT_RECOVERY.md`
  §3.6). Tests `the_ssh_listener_is_the_main_pid_of_the_ssh_unit`,
  `an_ssh_session_s_shell_is_not_spared`,
  `an_ssh_tunnel_child_is_not_spared`, `a_copied_sshd_binary_is_not_spared`.
- Lot M19: a system daemon the ladder spared no longer drives a NEUTRALIZE
  on each of its outbound connects (50 connects by a spared `apt` gave 51
  signed NEUTRALIZE rows): its connects and spawns drive no jump-ahead, and
  the way back to INVESTIGATE is signed (tests
  `a_spared_daemon_s_connects_drive_no_neutralize`,
  `a_spared_daemon_s_child_gets_no_jump_ahead`,
  `a_spared_daemon_s_pid_taken_by_another_process_drives_the_tick`).
- Lot M19 (the lab VM gate of #678): an episode with no attributed
  offender — a forced COMBAT, or a trigger whose event named no process —
  reaches ISOLATE again. The INVESTIGATE deadline asked "any offender
  outside the spared daemons", false on an empty set, so such an episode
  stood at INVESTIGATE for good (the privileged e2e
  `e2e_force_combat_then_unlock_via_cli`, `e2e_unlock_with_wrong_key`). The
  rule holds only for a non-empty offender set that is all spared daemons;
  in a COMBAT an operator forced, a spared daemon escalates as before the
  lot (tests `an_episode_with_no_offender_still_escalates_to_isolate`,
  `a_forced_combat_with_only_a_spared_daemon_still_isolates`).
- Lot 2.4c: a package upgrade (`apt`, `dnf`, `rpm -U`, `dpkg -i`) hands the
  running agent's BPF-LSM set over to the package's agent when the running
  agent knows the handover: the agent runs on through the unpack, the
  configure step names the installed binaries as its successors (by the
  package's `MANIFEST.sha256`, which the packages now ship), stops it and
  starts the new agent beside its set. Only our package's configure hook
  may name them, identified by the SHA-256 of the scriptlet and of
  `install.sh` read through one descriptor (`rpm -vv`, which changes the
  hook, takes the purge path, signed). The pre-unpack hook keeps copies and
  the original inodes of the package's files: a new agent that fails rolls
  the files back by itself, the previous agent protected again and
  `upgrade_rolled_back` signed, and the configure step refuses until the
  package is installed again. Published
  versions up to v0.1.1-alpha keep one gap on their first package upgrade
  (KNOWN_LIMITATIONS).
- Lot 2.4c: a package upgrade interrupted. A configure step ended after the
  agent's stop no longer tries a plain start that cannot happen in that
  boot: it says to reboot, then run it again with the key, and keeps the
  original inodes the previous set protects until that set is gone. A
  configure step with no transaction while the agent runs opens the
  agent's window with the key, or refuses before writing anything. The
  `.rpm` hooks take any count of 2 or more as an upgrade: after a power
  loss rpm records both versions and the reinstall passes 3, which the
  hooks ignored (the unpack was then refused by the running agent).
- Lot 2.4c (fix round): a package upgrade interrupted before its configure
  step rewrote the install manifest (a power loss, a crash, a reboot after
  the unpack or after the stop) left a real upgrade's next boot without an
  agent — it refuses binaries the manifest does not name — and the
  configure step run after it ended "installed" starting nothing. That
  step now starts the enabled units once it rewrote the manifest and runs
  the health check, or fails saying what is missing, keeping the previous
  version's copies of a transaction a power loss or a crash interrupted
  until a step passes; the guide, KNOWN_LIMITATIONS and
  UPGRADE_NOTES no longer say the agent starts by itself at that boot. The
  original inodes of the package's files stay linked while any set of ours
  may still name them — an agent that died before the configure step, an
  earlier transaction unpacked but never configured, a refused stop, a
  leftover handover directory at the commit (they were let go there, and
  ext4 could hand a protected number to a new file). The package line's
  scriptlet and `install.sh` are judged by the content their shells hold
  open as well as by the file at their path. The manifest's limits are
  said: nothing the agent checks signs it, and between the unpack and the
  configure step a root can rewrite it with the files (KNOWN_LIMITATIONS).
- Lot 2.4c: `install.sh`, `uninstall.sh`, `rollback.sh` and the guide no
  longer tell you to `systemctl disable` the units and reboot while the
  hooks are pinned (the enablement links are protected since lot 2.3a):
  they name the exit that works, a boot with `systemd.mask=` on the kernel
  command line; `rollback.sh` in such a boot restores and enables the
  previous version and starts nothing. `install.sh` shows the agent's
  `cannot judge` drop-in lines.
- Lot 2.4b: `install.sh --upgrade` of a release tree hands the running
  agent's BPF-LSM set over to the new agent instead of removing it first:
  the new role binaries are named to the old agent before its stop
  (`nn-admin window-successor`, new admin request `WindowSuccessorRequest`;
  registered by the SHA-256 of `MANIFEST.sha256`, the inode and its
  `i_generation`, one per role, bound to the window), the old set's pins
  are moved to `<pin root>-handover` and stay attached, and the new agent
  releases them only after its whole set attached and a self-test only
  its own set can refuse was refused (a target protected in the new set
  alone, so the old set lets the signal through; the refusal read from
  its own ring). The old set's
  ring records are drained and signed until the release; one signed
  `upgrade_handover` record names the span. No proof: the old set stays,
  the refusal is signed and the upgrade rolls back to the old binaries
  by their own inodes. A leftover `-handover` never blocks a start (a High
  `upgrade_handover_leftover`). Package upgrades and upgrades from a
  release before this one keep their gap (KNOWN_LIMITATIONS).
- Lot 2.5: the watchdog arms the agent's vacated role. While it
  supervises, the kernel gives that role only to a start the watchdog
  arms: its own restarts, an operator's start during a hold, and the
  agent a window's upgrade starts; a watchdog that cannot write the arm
  signs it. The shutdown marker carries a window's stand-down (`stop`,
  `upgrade`) and the window's generation: the watchdog follows the
  generation the kernel holds, and for `upgrade` keeps watching until the
  agent the window starts takes the role, or the span the grant signed
  ends or the kernel closes the window, then starts the agent itself
  (`role_stand_down_ended`). The connect to systemd's private socket is
  bounded. PID 1 is `systemd-shutdown` by its name and its executable;
  on a degraded host PID 1's stop job while systemd stops is the
  shutdown for the watchdog. A watchdog's failure leaves its pidfile. The
  stop deadline's note after a freeze is signed; the wait for a
  certification spans the agent's lives; the witness chain survives a
  refused rotation or rename, bounds its cut copies and names the boot of
  a release; a row appended while the previous one's slow sync still runs
  waits for it instead of being lost (the root cause of a flaky test).
  The review's fix round (#669): a start in a hold the respawn gate made,
  outside a signed window, is signed `role_taken_by_another_start` (High;
  the hold still arms, so that the operator's start ends it); the hold's
  arm is renewed by a shared helper, tested on a paused clock, and a
  failed renewal is signed (`arm_agent_role_renewal`); the respawn renews
  the arm while it waits for its agent; a failure `run` returns and a
  panic withdraw the arm; the agent's pidfile is removed only while it
  names the agent that exited; `sd_notify` waits at most 250 ms for room
  in PID 1's queue; a chain whose rotation is refused stops at 1 MiB with
  a last row (`witness_chain_full`); appends to a path that does not
  answer share one wait. A controlled restart in a script's window is
  still `role_vacated` (High) until lot 2.4c (KNOWN_LIMITATIONS).
- Lot 2.4a: `install.sh`, `uninstall.sh` and the package hooks use the
  trusted-installer window per process tree, never the host-wide one,
  when the installed `nn-admin` knows it: the package hooks ask
  `installer-window --for-package`, the package's own copy
  `--script <its path>`, a release tarball's or a source tree's copy runs
  itself again under `nn-admin window-run`, and a run already inside
  `window-run` asks nothing. The units stop through `nn-admin
  window-stop`; `uninstall.sh` leases each enablement link before its
  `systemctl disable`, then stops the units (a refused stop enables them
  again); a rollback takes the new agent down inside a `window-run` of
  the new `nn-admin`. A root login shell's exported functions (RHEL's
  `BASH_FUNC_which%%`) never reach the window: the script runs itself
  again in a clean environment first. The tree's agent runs from a
  root-owned staged copy. An upgrade from v0.1.1-alpha keeps the old
  agent's host-wide window, said on one line; the path taken is recorded
  in the system log. The pre-removal hook disables the units only once
  their pins are gone. The rpm hooks name their package to install.sh (rpm
  4.16 gives scriptlets no `RPM_*` variable); the tree's agent is staged on
  a file system that allows exec (Ubuntu's `/run` is noexec); the
  uninstall removes the tracker's pins before the pin root. The review's
  fix round (#658): under `apt-get`, `apt` and `aptitude` the agent lets
  through the front end holding dpkg's front-end lock above the window's
  dpkg — its own parent, a packaged front end, `DPKG_FRONTEND_LOCKED` set,
  pinned by its pidfd and untraced — named in the signed open record, so
  `NN_GRANT_KEY=… apt-get install|upgrade|remove` works; any other holder
  is still refused ("wait for it to end"). The scripts ask the RUNNING
  agent (its pin root) which window it gives and stop, never falling back
  to the host-wide window, when that or the installed `nn-admin --help`
  cannot be read. The hooks' `--for-package` window is closed at the end
  of our scriptlet (the agent's controlled restart when it still runs).
  `NN_ACCEPT_FOREIGN="<sha256> …"` passes `--accept-foreign` to the
  window from the scripts and the hooks. A refused lease keeps its unit
  enabled and fails the run; each link systemd names for the unit is
  leased; between the disable and the stop any exit enables the units
  again; the hooks start again the units they stopped when they fail
  afterwards (rpm has no abort hook), and the pre-removal hook keeps the
  restart list until the pins are gone. The staged agent must have the
  digest of the verified `MANIFEST.sha256`, an agent that prints no
  version stops the run, the rollback never asks a window with an empty
  key, and the scripts' test settings are ignored on a real host. A
  refusal names what to do for its reason.
- Lot M14: the signing library curve25519-dalek moves from 5.0.0 to 5.1.0 for
  RUSTSEC-2026-0620 (a scalar-multiplication bug in its AVX-512 backend);
  NorthNarrow never selects that backend (release builds target x86-64-v2 and
  set no dalek backend cfg), so the signatures were not affected, and the
  update keeps `cargo audit` clean.
- Lot M10 (external-audit quick wins): `NN_ALLOW_UNVERIFIED_BINARY=1`, the
  development override of the boot manifest check, is honoured only by a
  build with the cargo feature `dev-unverified` (off by default, named
  by `northnarrow-agent --build-features`, which the release check refuses).
  A release build has no code that reads it: a mismatch refuses the boot
  whatever the environment says, and a host where the variable is set still
  shows a signed `weakening_env` row. `xtask/tests/dev_overrides.rs` fails
  when the variable is read outside that feature. On a release build the
  recovery from a refused boot is a reboot and `install.sh`
  (INSTALL_UPGRADE_UNINSTALL.md). The removed LLM advisor's flags
  (`--no-ade`, `--ade-*`) are no longer accepted with a WARN: the agent
  refuses to start with one and names the removal, and `install.sh
  --upgrade` lists a drop-in that still sets one (not a commented line)
  before changing anything. Its `NN_ADE_*` variables are only ignored, named
  in a WARN and signed High (`removed_setting_env`): a variable must not be
  a way to stop the agent (UPGRADE_NOTES_WAVE4.md). Two honest limits in
  KNOWN_LIMITATIONS.md: COMBAT's network isolation covers the host's
  network namespace only, and a process held by the exec quarantine can be
  resumed by its own session before the verdict.

- Lot 2.6: the integrity round signs what the host does to the agent
  without touching it. A directory of the agent's (its own, its binaries',
  its units') that no longer resolves to the inode it had at the start
  (an ancestor renamed or exchanged) is `protected_path_moved` (High); a
  state, run or config file system near full is `storage_low`, one full
  (of bytes or of inodes) `storage_full` (High), signed after the agent releases an 8 MiB reserve
  it keeps in `/var/lib/northnarrow/storage.reserve` — judged on the agent's
  own room (on ext2/3/4 the blocks kept for root count: a user who fills
  the file system raises nothing), the released reserve counted as used
  until it is made again, and a refill signed at the next round (never
  held back, like the lot's other degradations); `fs.file-max` below
  the handles in use is `file_max_low` and `fs.nr_open` below the agent's
  own file limit `nr_open_low` (both High); a boot on an older kernel than
  the last one (its numbers before the first letter: an Enterprise Linux
  z-stream counts; of another flavour, such as Ubuntu's `-aws` and
  `-generic`, its upstream version only) is `kernel_older_than_last_boot`
  (High; also, as unverifiable, when the last boot's record cannot be
  read), a step of the wall
  clock past 2 s against the boot clock `clock_jump`, a hybrid or legacy
  cgroup tree `cgroup_not_unified`. A drift whose row could not be written
  (a read-only or full file system) is signed by the next round that can,
  with when it was found (`found_at`, `signed_late`), even when it ended
  meanwhile, and so is a one-shot event (an older kernel, a clock step, a
  cgroup floor's restore: at most 64 wait, the rest counted in a signed
  row; a refused shutdown marker's file is removed only once signed); a read-only state directory is also a line of `nn-admin
  status` at once. The round notes `kernel.ftrace_enabled` = 0 as its
  degradation before it puts the value back. The CPU watch also judges the
  watchdog's CPUs (the `watchdog_cpus` degradation), signs CPUs taken
  offline and back (`cpus_offline`), and widens the agent's own threads
  back when a narrowed affinity holds two rounds (`own_cpus_widened`). A
  COMBAT entered before the ladder is armed would engage it once armed, if
  the posture is still COMBAT then (a latent window: no path reaches
  COMBAT before the ladder today), and the copy-on-first-write guard is started before the
  ladder, so a NEUTRALIZE always reaches it. The agent bounds glibc's
  malloc arenas to 4 and gives its free heap back every 5 minutes.

- Lot 2.7: the loader's and the manager's files judged for our units.
  - A bare name in `/etc/ld.so.preload` is looked up as the loader looks it
    up: in `ld.so.cache`, then in the default directories, and in every
    directory `ld.so.conf`/`ld.so.conf.d` names (what the next `ldconfig`
    makes loadable). `nn-admin host-check` and the watchdog's respawn gate
    share the rule: a library made loadable through the cache now holds the
    respawn and fails the host check.
  - The preload judges ask nothing of a file system that may not answer
    (FUSE, a network or automounted one): every path is walked one name at
    a time; a name reaching one is not judged (`Unjudged`), never waited on.
  - The agent compares, at its start and every minute, what its next start
    would load with what it runs: a library replaced at its path, the cache
    resolving a release library to another file (the `glibc-hwcaps`
    entry of the highest x86-64 level the CPU has, as the loader takes it),
    an `ld.so.conf.d` directory holding a 64-bit library of such a name.
    Each is the
    `loader_next_start` degradation while it holds. A record only: no start
    is stopped for it.
  - The review of #666: every read of these judges — the preload list, the
    cache, `ld.so.conf` and the directories its `include`s list, PID 1's
    `system.conf.d`, the drop-ins and the paths their conditions name — goes
    through the judged walk: a FUSE daemon that never answers on an
    `include`'s directory no longer holds the agent's start before READY
    (a ratchet forbids the plain reads there); what is not asked is a
    record that it was not judged. A `..` is taken after the links before
    it; the cache's header is found where glibc finds it, and a cache the
    judge cannot read is not judged, never "no cache"; the `glibc-hwcaps`
    subdirectories of the default and configured directories are searched;
    the interpreter's `PT_INTERP` link is compared; a preload list is split
    byte for byte as glibc splits it, and a `$ORIGIN` name is not judged. A
    package transaction no longer silences the comparison until the agent
    restarts: a file replaced after the last transaction is recorded, and a
    line once raised stays until its difference ends.
  - The re-check of #666: the judge of our own units' drop-in directories
    (the integrity round, a trusted-installer window's close, the
    installer's `--own-dropins` check) lists, inspects and reads them through
    the same judged walk. A directory or a drop-in of ours on a file system
    the judge does not ask is recorded `unverifiable` (`own_dropin_not_moved`;
    `cannot judge <path>` in the installer's check, which exits 3), never
    waited on and never moved; a drop-in of ours larger than 1 MiB cannot be
    judged whole and is harmful, as one that cannot be read.
  - PID 1's `system.conf` and `system.conf.d` are judged like a type-wide
    drop-in: a `Default…=` setting that reaches our units (one they do not
    set themselves: `DefaultLimitNOFILE=`, `DefaultEnvironment=` with a
    variable of the judged list — `NN_`, `NORTHNARROW_`, the loader's) or an
    inherited `CapabilityBoundingSet=` is `unit_dropin_harmful`; PID 1's
    `CPUAffinity=` and NUMA policy (a tuning profile's, such as tuned's
    `cpu-partitioning`) are a record only (`unit_dropin_breaks_agent`),
    never a reload withheld.
  - `northnarrow.slice` sets `CPUWeight=200`: a CPU flood of the host's
    other services no longer takes the units' share (one half at most
    against both default slices, two thirds against one).
#### Fixed
- Lot 2.8j: **ordinary system work no longer raises false alarms or false
  kills.** Each case is narrowed by the identity and the context of the
  program that does the work, never by silencing the rule; a test checks
  that the benign case is quiet and that the malicious form of the same
  rule still fires.
  - `NN-L-FIM-019` (wtmp/btmp tampered): the packaged `utempter` helper
    (libutempter's, which `script`, `tmux` and `screen` run to record a
    session) appending whole login records to `wtmp` is no longer High
    with a kill. A write by any other program, by a copy or a replaced
    file at its path, or one that is not an append of whole records keeps
    the High and the kill. `systemd-update-utmp` stays exempt;
    `logrotate`'s scheduled rotation stays Low, by hand High (lot 2.8a).
  - `NN-L-FIM-025` (file capability granted): `dracut-install`, the
    packaged binary run as root, copying a binary that carries a
    capability (`arping`) into the image it builds under
    `/var/tmp/dracut.XXXXXX/initramfs/` (or `/tmp`), in a directory only
    root can write, is no longer High with `StripFileCapability`. A
    `setcap` there, a grant by any other program, outside such a tree or
    of a namespaced capability keeps the strip.
  - `R003_ExecFromVarTmp`: the dynamic loader that glibc's `ldd` runs to
    trace a library list (`dracut-install -R` traces every file it stages
    in `/var/tmp/dracut.*`) is recognised by the kernel's anchor of its
    fork — the `ldd` script's shell — when the loader's parent subshell
    has already exited: recorded, never killed. In COMBAT R003 asked a
    `KillProcessTree` for it, and a live trace would have failed the
    initramfs. A loader exec anchored anywhere else, or none, and any
    direct exec from `/var/tmp`, is killed as before.
  - `NN-L-CHAIN-008` (sudo then egress): a package transaction's download
    (`sudo apt-get`'s `http` method, `sudo dnf`) and the packaged `podman`'s
    own pull of an image have no verdict here; `NN-L-NET-008` still records
    the transaction's flow. A `curl` or a shell under sudo, a container's
    own process, a copy of podman, a package manager run by a user keep the
    record.
  - `R009_RootExecFromUserPath`: debconf's preconfigure (the packaged
    `/usr/sbin/dpkg-preconfigure`, run by its path as apt's hook runs it or
    by the system's perl, as root)
    running a package's `config` script as apt extracts it
    (`/tmp/<package>.config.XXXXXX`) is recorded at Low, whatever the
    lineage above it — the High of an apt run whose lineage walk broke (an
    apt started before the agent) is gone. A root exec from `/tmp` by any
    other parent, a name that is not debconf's, a copy of perl or of the
    preconfigure, or a preconfigure run by a user keeps the High (and the
    kill in COMBAT).
  - The telemetry probe's own end of its deny target (a `SIGKILL` every
    round, about 1,440 a day per host) and the deny self-test's at start
    are no longer signed as `NN-L-AT-001` `fatal_signal` Low: the round
    (and the self-test) takes the kernel's record of its own kill of its
    own target, once. Any other fatal signal to a protected process —
    another sender, another target or signal, a second record — stays
    signed.
- Lot 2.8j: **COMBAT's soft egress works on AlmaLinux 9.** The drop rule's
  cgroup match is the `nft_socket` module, which the kernel loads on demand
  through `modprobe`; on EL9 kmod hands the kernel a buffer, which the
  module-load judge refuses once the agent runs. The block failed in every
  COMBAT (`nft` "No such file or directory", reported as not contained),
  and `R018` signed the refusal as a High of the agent's own block. The
  agent now has `nft --check` the drop ruleset at its start, before its
  programs attach: the kernel loads what the rule needs while no judge
  runs, nothing is applied, and a rejection is the boot's signed
  degradation (`soft egress unavailable: …`).
- Lot 2.8h: **systemd's default I/O weight is no longer refused in the
  agent's slice.** On AlmaLinux 9 (systemd 252, BFQ registered) a package
  transaction made systemd enable the `io` controller at the root for a
  moment; the I/O files appeared in `northnarrow.slice` and systemd wrote
  their default weight, `io.bfq.weight` as a bare `100` — the kernel reads
  it back as `default 100`, the value the guard expected. The write was
  refused and signed High twice (`NN-L-AT-001` and `NN-L-AT-002`
  `cgroup_limit` by PID 1) and the agent asked systemd for a reload. PID 1
  may now write an I/O weight (`io.weight`, `io.bfq.weight`) in either
  form of the same value; any other value — a `systemctl set-property
  IOWeight=` that lowers or raises it, a device's line — and every other
  resource file keep the same-bytes rule and stay refused and signed.
- Lot 2.8h: **the deny self-test is no longer signed as an outsider while
  a window is open.** A round of the deny self-test (every minute, lot 302)
  that fell inside a window per process tree had each of its refusals —
  about 25 — also signed High by `NN-L-AT-002` as an outsider's ("outside
  the window's tree"): the kernel writes every refusal of a process outside
  the tree to the window's ring too. The agent now takes those records as
  its own when they name the round's child by its pid and its start (read
  right after the spawn: a reused pid has another) and an attempt the round
  planned — its operation on one of the round's targets (an inode number on
  the planned device, the target's pid with the planned signal, or a BPF
  map or program, whose id the plan cannot name) — one record per planned
  attempt. The window's ring now carries the refused target's device for
  this (four bytes of the record's padding: its size is unchanged). Any
  other refusal of the child, a second record of one attempt, and every
  other process's stay signed. The refusals are still real and still prove
  the hooks each round; a journal line counts the records taken.
- Lot 2.8h: **a read of a protected process during a window is Low, as
  outside one.** `ps -eLf` (procps 4), `top` or `lsof` run outside the
  window's tree while a window is open are refused a read-mode access of
  the agent's processes and of the window's members, the installer's (both
  unchanged), and the window's ring's copy of each refusal was signed High
  by `NN-L-AT-002`. It is now Low, as `NN-L-AT-001`'s record of it always
  was. For the agent's processes, no window lifts that read for its own
  tree either. For a member, the read is refused only while its window is
  open, and process monitors read every process: a High there was a benign
  tool's each time. The record cannot tell the two apart, and now says so:
  it names its target as a process the agent protects (the agent's own or
  a member of the window's tree), never as "the agent's process", and its
  response says the hook refused (the kernel's outcome is not observed:
  from 6.16 it may let such a read through). An attach-mode `ptrace`, a
  signal and every other refusal of an outsider during a window, of the
  agent or of a member, stay High. needrestart, run by the package manager
  inside the tree, is refused the same read and signed Low.
- Lot 2.8f: **`file_setattr(2)` no longer passes the guard of the agent's
  file flags** (kernel 6.17 and later). The deny that refuses a change of
  the immutable or append-only flag of the agent's files judged the
  `ioctl` route only (`chattr`, `FS_IOC_SETFLAGS`, `FS_IOC_FSSETXATTR`);
  `file_setattr(2)`, new in 6.17, changes the same flags by a path, with no
  open file and no `ioctl`: a root process cleared the immutable flag of
  the agent's state directory and made its audit log append-only, outside
  any window, and nothing was signed (measured on Ubuntu 26.04's 7.0 by
  lot 2.8d). A deny program on the kernel's `inode_file_setattr` hook,
  which `vfs_fileattr_set` calls for the system call and for the two
  ioctls alike (`protected_file_setattr_deny`), now refuses it with the
  ioctl deny's decision (the trusted-installer window, the agent's
  family, the key files, an upgrade's staged successor) and record
  (`op=ioctl`); an ioctl is still refused at `file_ioctl` first, one record
  per attempt. It is an optional deny hook: attached and counted among the
  expected deny hooks where the kernel's BTF has
  `bpf_lsm_inode_file_setattr` (29 on Ubuntu 26.04's 7.0), skipped where it
  has not (before 6.17, where there is no such system call); its dentry
  argument is checked at boot (41 checked positions), its fail-open count
  has a slot of its own, and the deny self-test proves it every round
  (`file_setattr(2)` of a protected file of its own, with the attributes
  it has). The self-test's `file_ioctl` step now passes an argument the
  kernel cannot read: the new hook refuses the chattr ioctls too, with the
  same record, and would have answered for a `file_ioctl` that stopped;
  without that program the kernel now answers `EFAULT` first, a missed
  step, signed. `file_getattr(2)` needs nothing: reading the flags is not
  refused through the ioctl either. The lab cases C127a/C127b (and C125,
  below) now hold: their known-gap markers are 0, and the two
  KNOWN_LIMITATIONS entries lot 2.8d added are amended.
- Lot 2.8f: **a cgroup's file handle is no longer refused while a window
  per process tree is open.** While a window was open, every
  `open_by_handle_at` by a process outside its tree was refused and signed
  High (`NN-L-AT-001` `deny=read` and `NN-L-AT-002`), a cgroup's directory
  included — a cgroup's id is its handle, and systemd
  (`cg_cgroupid_open`), container runtimes and tools that resolve a cgroup
  id open them. The handle rule now lets through a handle of a cgroup
  hierarchy (cgroup2 or v1, by the super block's magic, which the kernel
  sets), as lot 2.8c let through the kernel-object file systems'; nothing
  frozen lives there. The freeze's own judges are unchanged (they still
  judge a cgroup2 object by its marks), the cgroup files of the agent's
  units and the window's members' `cgroup.kill` and `cgroup.freeze` keep
  their refusals, and a handle of any other file system opened by an
  outsider is still refused and signed.
- Lot 2.8c: **a pidfd is no longer refused while a window per process
  tree is open.** On kernels whose pidfds have a file system of their own
  and type its inodes (upstream 6.9 and later, so Debian 13's 6.12 and
  Ubuntu 26.04's 7.0, and backports such as AlmaLinux 9's 5.14; measured
  on 5.14 and 7.0, 6.12 by the kernel's source), every `pidfd_open` — and
  every reopen or `open_by_handle_at` of a pidfd — by a process outside
  the window's tree was refused (`EPERM`) and signed High twice (`NN-L-AT-001` `deny=write`
  and `NN-L-AT-002`), root or not, whatever the target: systemd, container
  runtimes and language runtimes use pidfds. The window's freeze of the
  system's code took a pidfs inode (a root-owned regular file with mode
  0700 inside the kernel; `stat` hides the type) for code, and its
  anonymous dentry for a disconnected file, which the freeze refuses when
  it cannot read its place. The freeze now leaves the kernel's internal
  file systems of kernel objects (pidfs, nsfs, anonymous inodes, sockets,
  pipes, dma-bufs, aio rings, secret memory) by their super block's
  magic, which the kernel sets, before it judges an object's class; an
  outsider's `open_by_handle_at` of such a handle (a pidfd's, a
  namespace's) is no longer refused either. A write-open of the system's
  code by an outsider is still refused and signed (a root-owned 0700
  regular file below `/opt`, in the lab); a ratchet holds that every
  function of the eBPF crate that classes an object as code asks for its
  file system first.
- Lot 2.4e: **a benign upgrade's handover no longer signs a High
  `pin_lock_missing`.** The new agent's unit step makes the pin
  directory's lock while the old agent's BPF-LSM set is still attached,
  and that set let the lock's maker through only at its own pin root: at
  the root it had made for its successor the self-bind was a mount below
  the bpffs view, refused (`EPERM`, signed by the old set), so the new
  agent started without the lock and its integrity round signed it missing
  (High) and could not make it again while the old set was attached. The
  old agent now registers the root it makes for its successor as the place
  of that successor's lock in its own mount guard (a start that makes its
  root in its predecessor's set does the same): the step makes the lock
  under the old set, and the new agent starts with it in place. Only the
  lock's maker's two steps pass there; anyone else's mount on that root is
  still refused. A lock missing or changed outside an upgrade is still the
  integrity round's High. No published release has the handover: the
  first upgrade from a published alpha (v0.1.1-alpha and older) takes the
  purge path and may sign this High once; the upgrades after it hand over
  and do not.
- Lot 2.4e: **on AlmaLinux 9 a lost pin lock is made again.** The
  integrity round's re-creation (a transient unit, `systemd-run --pipe`)
  handed PID 1 the agent's own pipes; SELinux's policy refuses PID 1 a
  service's pipe, PID 1 dropped the request (`Connection reset by peer`),
  and the lock stayed missing until the agent's next start, its finding
  saying nothing of why. The request hands PID 1 no descriptor now, the
  finding of a failed re-creation carries `systemd-run`'s exit status and
  what it wrote, and the unit is bounded by `TimeoutStartSec=` (its
  `RuntimeMaxSec=` had no effect on a oneshot unit).
- Lot 2.4d: **a package upgrade interrupted between its unpack and its
  configure step (a power loss, a crash) no longer leaves a boot that
  refuses the agent.** The package's pre-unpack hook records the digests
  of the binaries it brings beside the install manifest
  (`/etc/northnarrow/install-manifest.pending.json`, bound to the manifest
  it supersedes); the boot verifies the binaries in place against it
  (`binary_integrity` `verified-pending` in `agent_boot`) and starts
  protected. The configure step's manifest voids it and removes it.
  `install.sh --upgrade` writes one too, just before its switch: killed
  or powered off between the switch and the manifest's rewrite, it boots
  protected the same way. The review of #677: the pending manifest is
  protected like the manifest it supersedes. While the previous agent runs
  on through the unpack, the hook only stages it and hands it to that
  agent (`nn-admin window-pending`, new admin request
  `WindowPendingRequest`, with the digest of the bytes written), which
  puts its own copy in place, its inode protected before it has a name;
  every start registers it like the manifest (both `/etc` lists). No
  process outside a window can write, replace or remove it while an agent
  runs. An agent that refuses it, or an `nn-admin` of an older release,
  leaves none (said; that boot refuses the new binaries, as before).
  A pending manifest the boot refuses (it binds to another manifest, a
  binary differs) is named in the signed refusal; a start verified
  against it records a `binary_integrity` degradation, shown by
  `nn-admin status`, until the configure step runs. An unpack that fails
  (`postrm abort-upgrade`) removes it. Its fix round 2: the agent never
  replaces a name it finds at the pending manifest's place (a name the
  hook could not remove — a hard link to a key file — is refused, said and
  signed), so an adoption never drops the protection of what a name points
  at; it reads the staged file and the manifest only when each is one
  regular file with one name, one adoption at a time, and checks the name
  holds its copy once renamed. A key file whose protection entry is gone
  stays refused to every process outside the agent's family (the eBPF
  falls back to the key files' second map, fail closed); a start that
  registers one inode under two names keeps the union of their flags.
- Lot 2.4d: **a package's configure step killed after the agent's stop,
  run again in the same boot (`dpkg --configure -a`), brings the agent
  back** instead of failing
  until a reboot. It starts the installed agent first (the old set named
  it the successor before the stop; no key is needed for that start),
  which takes over the old set, then the watchdog; its own writes still
  need the key.
- Lot 2.4d: **at a restart, the previous start's BPF guard now retires
  only after this start's guard is armed.** The guard's hooks attach
  beside the pinned ones of the previous start, which keep refusing with
  the agent's objects they know until this start registered its own and
  armed its mode; retired at the attach (as before), the fresh guard knew
  no object and only observed until then, and a foreign root's handle on
  the agent's pins was given in that interval.
- Lot 2.4d: **a clean restart no longer signs an INTEGRITY DRIFT about
  the agent's own pins.** The role marks' two mapping hooks are armed
  before the start's census of its pin directory, beside the previous
  start's like the guard's: the census found their previous pins
  (`prog_`/`link_` of `mmap_file` and `file_mprotect`) with no program of
  this start to vouch for them, and signed four `foreign_pin` entries at
  every restart (already the case before this lot).
- Lot 2.4d: the agent's and the watchdog's roles in the BPF guard are
  bound to their binaries' inode generation as well as device and inode:
  a number freed by an upgrade and handed to a new file never takes a
  role.
- Lot 2.4d (the package flow's leftovers): the rpm's `%posttrans` removes
  the copies of a transaction resumed from another boot once its check
  passed; a pin root whose listing fails counts as a live set (the kept
  links stay); the removal drops the links an upgrade kept beside our
  files (`.nn-prev`, `.nn-keep`) and a transaction that never ended, once
  no pin root of ours is left; the configure step needs no window in a
  chroot (image builds) and asks for it beside an agent that is starting.
- Lot 2.4d (the merge of #678, lot M19): the pending install manifest the
  hook or `install.sh --upgrade` writes is on disk before its rename and
  before the switch (or the unpack) it vouches for, and the rewritten
  install manifest before the pending one goes — lot M19's rule for the
  switch's files: a power loss no longer brings the new binaries back with
  their pending manifest empty.
- Lot M18 (lane M): **flakes and lab hangs, root-caused.**
  - A privileged test's wait on a child is bounded: the lab-vm job on
    Ubuntu 22.04 waited 3 h on a `cat` — most likely moved into its kill
    cgroup and frozen by the canary response, the agent stopped (on purpose,
    by the test) before the kill, which only the next start finishes (read
    from the code; the lab never caught the reader still running at the
    stop). The test now waits
    for that reader after the restart. Every `Command::status`/`output` and
    `Child::wait`/`wait_with_output` of the privileged suites (274 calls),
    and every `waitpid` on a child forked by hand, goes through
    `agent/tests/common/child_wait.rs`: past the bound (5 min by default,
    30 min at most) the child is killed and the test fails, naming the
    child's state, kernel wait channel, cgroup and whether it is frozen.
    An xtask rule (`bounded_test_waits.rs`) refuses an unbounded wait in
    the files the lab's privileged steps run as root: any file gated by
    the `test-privileged` feature (however the `cfg` is written), the agent
    tests' helpers, and every file with an `#[ignore]` test — `waitpid`,
    `wait4`, `waitid` without `WNOHANG`, `libc::wait`, a name of its own
    for `Command`, `Child` or those waits, and a literal bound over 30 min
    included. The `#[ignore]` unit tests of the source trees (nn-linux,
    nn-core, nn-export, one agent test) still hold 74 unbounded waits:
    counted per file in the rule, which lets that count only go down
    (their owners convert them).
  - `cgroup_join_privileged_e2e`'s pid-reuse tests create the process at
    the reaped pid with `clone3(2)`'s `set_tid` instead of steering `fork`
    with `ns_last_pid` (50 tries, lost to other forks under load).
  - `package_lock`'s host-probe test runs in a test process of its own: a
    child another test forked kept its open file description lock until
    its exec. An xtask rule requires that of any unit test taking a file
    lock or a lease; a test shows the cause.
  - R011: a root `modprobe` by module name whose process exited before the
    exec pump read its environment is Low, as the same exec read clean
    (Medium since lot 340): the severity no longer depends on that race.
    The signed record says which it was: `"unverified": "environment"` on
    an R011 record of a module tool whose environment the exec pump did not
    read (absent when it was read), in `nn-admin detections` and in the
    export (the OCSF finding's `unmapped.northnarrow.unverified`), and
    `nn-admin status` counts today's (`unverified : N environment`)
    (`UPGRADE_NOTES_0.2.md` §18).
  - The lab guests: the Ubuntu template bounds apt's connections (20 s, 5
    retries) and, on a CI runner, installs from the Azure mirror; a guest
    that answers ssh while cloud-init still provisions is reported as such,
    with cloud-init's status and its output's last line (it read "did not
    become reachable").
- Lot M19: **an install could end with no `admin.pub`, and the agent ran
  with no admin socket — no unlock, no upgrade, no removal.** When a key
  file was already at `/root/northnarrow-admin.key` (an earlier install's:
  a package removal leaves `/root` alone) `install.sh` only warned and went
  on; found in the lab on AlmaLinux 9, where the agent then could not be
  removed short of a boot with its units masked. The old file is now left
  untouched and not trusted, the new key goes to the first free
  `<path>.<n>`, and an install that cannot make an `admin.pub` (`nn-admin
  init` failing, an empty one) stops before starting anything. The agent
  that still finds none says it in its unit's status line (`systemctl
  status`: `DEGRADED: no admin socket …`) besides its ERROR line and signed
  record; `COMBAT_RECOVERY.md` §1.2 gives the recovery. After the review:
  an `admin.pub` with no key line the agent parses (a torn line, comments
  only) is refused too; the key written beside a stale one is reported by
  `nn-admin host-check` and the signed `admin_key_on_host` advisory, named
  by the uninstall and removed by `--purge`; and an agent with no COMBAT
  ruleset (no admin socket either) signs it and says it in the same status
  line. Tests
  `a_fresh_install_never_ends_without_an_admin_pub`,
  `an_agent_without_its_admin_pub_says_it_in_its_status_line`.
- Lot M19: **a power loss right after an install could bring back the files
  the agent needs at start empty or missing.** `install.sh` synced nothing
  (`admin.pub`, the configs, the units, the install manifest, the overlays'
  signatures): it now syncs every filesystem before any unit starts, and
  before a rollback restarts the previous version (ratchet
  `every_agent_start_of_the_installer_follows_a_durable_sync`), and an
  upgrade fsyncs each staged binary and unit before the rename that
  publishes it (XFS journals the rename first; ratchet
  `the_upgrade_switch_fsyncs_each_staged_file_before_its_rename`). `nn-admin
  init` syncs the key and `admin.pub` and their directory; the agent syncs
  the directory after it mints its signing key, publishes its public half
  or creates the vault's master key (the name could be lost, not the
  bytes), and writes the previous boot's id through the atomic writer
  (synced: it was neither).
- Lot 2.4b: **about twenty of the agent's BPF-LSM links were not pinned
  and dropped at every restart or crash.** The FIM observers and the
  file-open sensor's programs (ten), the exploit guard's three LSM
  programs, the exec sensor's `bprm_check_security` program, `task_free`'s
  buffer release and the kernel-read option's `locked_down` guard (and,
  when their options are on, the exec policy's two checks, the exec
  quarantine's failed-exec program and the connect deny) were attached
  for the agent process's life only: a controlled restart, an upgrade or
  a crash detached them until the next start attached its own — measured
  in the lab, a controlled restart left 30 of the 66 LSM programs of a lab
  build (16 of them in a production build) detached for 6.7 s on 5.15 and
  10.2 s on 6.8; after a crash, for as long as the agent stayed down. The
  deny hooks proper (`task_kill`, `ptrace_access_check`, the `inode_*` and
  mount guards, the BPF guard of a production build) were pinned and kept
  enforcing. Now every LSM program of the set is pinned and held under its
  own program's name (`attach_set_lsm`): this start's program is attached
  before the previous start's pins go, a previous start's pins of a
  program this start does not run are retired once it attached its set,
  and their pin names are registered with the BPF guard. Lab (`bpftool
  link show` every ~180 ms through three controlled restarts each, Ubuntu
  22.04 and 24.04): no sample with a link of the production set missing
  (545 and 383 samples). An earlier count of one such sample per restart
  was the lab sampler's own (it read `bpftool`'s listing one link per
  line; `bpftool` prints a tracing link without its line end when it
  cannot read the link's program at that instant). Only
  a `debug-trigger` build's observing BPF guard (six programs, the lab's
  and the tests' builds) still lives with the process. Ratchets:
  `every_lsm_link_of_the_agent_is_pinned`, and
  `a_restart_attaches_before_it_retires_the_previous_pins` (every
  function that attaches a program again attaches it before the previous
  start's pins go, and pins it after).
- Lot 2.4b (the fix round of #662, from its review and adversarial pass):
  - **the census took any planted pin pair for a previous start's.** A
    `link_<p>` + `prog_<p>` pair of a name of the set pinned by name, in
    any `/sys/fs/bpf/northnarrow*` directory and of any program type, was
    registered as the agent's own (no `foreign_pin`, hidden from the
    cross-view, its handles refused to others) at every start. A previous
    start's pair is now taken only in the start's own pin root, for an LSM
    program whose kernel tag is this start's program of that name (loaded
    for that, not attached) behind an LSM tracing link running it; any
    other is a signed `foreign_pin`, never registered, and one holding a
    name of the set in the root is moved aside (still pinned), never
    unpinned by this start (`a_set_pin_pair_beside_the_pin_root_is_foreign`,
    `a_set_pin_pair_in_the_root_must_be_this_start_s_code`);
  - **an upgrade's staged successor could be rewritten after its digest
    check.** Its inode is now written into the running set first (no role
    yet), then checked for a shared mapping, then hashed through the same
    descriptor, then given its role; while its entry exists every write
    (each one: a descriptor opened before too), a truncation, a new mode
    or owner and a shared mapping are refused to every caller, and a
    rename, removal or new link outside the window
    (`a_successor_is_protected_before_its_hash_and_given_its_role_after`,
    `a_successor_mapped_shared_is_refused`, ratchet
    `a_staged_successor_is_kept_from_every_write_after_its_check`);
  - **the new agent's "fresh" pin root was a one-time look, and a state
    line any root could write made a planted root "this handover's own".**
    The old agent now makes its successor's root itself before its stop
    (`<root>-next`, exclusive, kept by its set) and names its device and
    inode, and the boot, in the signed manifest; the installer renames it
    to the root's name at once; the new agent pins only there. Another
    directory at that name is set aside (its entries foreign, signed) and
    the name made again (`the_new_root_is_the_one_the_predecessor_made`,
    `the_old_agent_s_next_root_takes_the_name_at_once`);
  - **the installer trusted the raw first line of
    `/run/northnarrow/handover.state`.** Any root outside the window could
    write it: `alone` made `install.sh` remove the old set before the new
    one attached, `released` made it commit an upgrade the new agent could
    still refuse. The new agent now signs its word with the agent key, for
    its window and its boot (`nn_proto::handover_state`), and the script
    reads it only through the new `nn-admin handover-state`; anything else
    is `unknown`, on which nothing is removed or committed
    (`a_forged_handover_state_never_removes_the_old_set`,
    `the_installer_takes_the_handover_s_word_only_signed_for_its_window`,
    `the_installer_reads_only_the_agent_s_signed_state_of_its_window_and_boot`,
    `the_handover_s_key_is_held_before_the_attach_writes_its_state`);
  - **past 256 drained records of the old set only a count was signed:** a
    flood of trivial refusals hid the one that mattered. The budgets are
    now per ring (the fix round's lab: a foreign `bpftool` listing took
    them all with the BPF guard's records, and the deny hooks' refusals of
    the same handover were only counted), and the rest are coalesced in one
    signed `upgrade_handover_predecessor_summary` per (actor, object,
    hook), bounded
    (`a_flood_past_the_signed_records_cannot_hide_the_one_that_matters`,
    `a_flood_in_one_ring_cannot_hide_another_ring_s_records`);
  - **a refused or interrupted handover ended ROLLBACK INCOMPLETE (exit
    4) on 6.8 and 5.14** (the fix round's lab: a refused stop, and a pin
    root planted while the old one moved aside). The successor's refusals
    were keyed by the inode's number alone: the rollback removed the
    staged binaries, ext4 handed their numbers to its next copies, and the
    old set refused the installer the write-open of `nn-admin` and
    `northnarrow-scan` (members included, as F2 wants for the successor
    itself). Every F2 refusal now asks for the entry of the inode's own
    generation (`a_successor_s_protection_ends_with_its_inode`, ratchet
    `the_successor_s_protection_ends_with_its_own_inode`). A directory made
    at the canonical root's name between the installer's two renames is
    set aside (`northnarrow-planted-<n>`, kept, never reused) and the rename
    tried again, 3 times; a stop that still fails gives the name back to
    the next root, so that the restored agent adopts its own set
    (`a_root_planted_during_the_move_is_set_aside_never_reused`);
  - the handover's proof maker (`Verified::from_selftest`) is now checked
    by name, lexed, in every product file (an alias, a function pointer or
    another function of the deny self-test escaped the textual rule); the
    successor's and `MANIFEST.sha256`'s opens no longer block on a FIFO.
- Lot 2.4b (fix round 2 of #662, from its re-check):
  - **an extent swap rewrote the staged successor after its hash.** A
    descriptor opened read-write before the registration took
    `XFS_IOC_SWAPEXT` (XFS, AlmaLinux 9's root) or `EXT4_IOC_MOVE_EXT`:
    neither calls `file_permission`, and the inode's generation stays. The
    registration is now refused while any writable descriptor of the inode
    exists (the kernel's own count, read as a read lease: another
    process's descriptor, one in flight over a socket, io_uring's, a
    writable shared mapping's), signed, and the upgrade takes the purge
    path (`a_successor_with_a_writable_descriptor_is_refused`,
    `no_other_writer_is_the_kernel_s_count_of_writable_files`). While a
    successor is registered the content-changing ioctls are refused to
    every caller, signed: on the successor (a clone into it, a range or
    space operation, a new `i_generation` — `FS_IOC_SETVERSION` needs only
    a read-only descriptor — and the chattr family), and the ones that
    name the changed file inside their argument (an extent swap or
    exchange, a move of extents, a dedupe, f2fs' move of a range) whatever
    descriptor they run on (`the_content_changing_ioctls_by_their_uapi_numbers`);
  - **the next root was trusted from its `mkdir` on.** A map another root
    pinned in `northnarrow-next` in the microseconds before the old agent
    protected it would have been reused by the new agent. The directory is
    now made, opened, protected, then found empty on that descriptor (and
    still at its name), or the stop is refused, signed, and the old agent
    runs on; a populated one an earlier stop left is set aside, never
    reused (`the_next_root_is_proven_empty_on_its_descriptor_once_protected`);
  - **a start that did not take the handover could load on a root it
    could not prove its own** (the rollback's give-back lost to a racer:
    the re-made root unprotected, or the planted one reused when the
    set-aside failed). Such a start now keeps the root only when it is a
    protected directory of the handover's set; else it sets it aside and
    makes the name again, protected in that set and found empty
    (`a_leftover_start_never_reuses_a_root_it_cannot_prove_its_own`). Fix round
    3: with a verified manifest of this boot and a root so proven, the
    predecessor's set is adopted and released on the proof as in a normal
    handover (`upgrade_handover_root_taken`, High;
    `a_verified_handover_on_a_proven_root_is_adopted_and_released_on_the_proof`)
    — the lab's give-back case had kept it attached for good, refusing the
    restored watchdog (ROLLBACK INCOMPLETE). A start that cannot prove a
    root is never refused for it (it loads as a plain start does, signed
    High) and never releases that set;
  - **a set of the handover attached beside the agent's own refused the
    agent's watchdog**: the agent registers itself there, the watchdog only
    in the agent's root, and that set's role-only inodes (the witness chain)
    are by its own binaries. The watchdog this start's set admits is now
    made family there at each of its starts, that set's role-only inodes
    withdrawn (each role's rule stays this start's set's); the watchdog
    tries its witness again for 5 s while such a set is there
    (`a_set_of_the_handover_admits_the_watchdog_this_start_s_set_admitted`);
  - **with that leftover in place, every restart set the agent's own live
    root aside** and attached one more set. The root an earlier start made
    and protected in the handover's set is now kept, its own pins with it
    (`a_restart_keeps_the_root_an_earlier_leftover_start_proved`);
  - fix round 4: **a start that proved no pin root left the directory its
    third try found filled at the name, and its load reused the maps
    pinned there.** That directory is set aside too: the load meets an
    absent name, never loads on a directory found there (only a refused
    rename leaves it, said), signed High apart
    (`upgrade_handover_root_unproven`;
    `a_leftover_start_never_reuses_a_root_it_cannot_prove_its_own`). A map
    pinned at the name in the seconds of that load is still a limit (lot
    2.4c);
  - fix round 4: **the watchdog made family in a set of the handover** is
    admitted only when its role slot names it again after the binary
    check, and evicted there once the slot no longer names it or it no
    longer runs the binary — an exited watchdog stayed exempt there until
    the next was admitted
    (`the_watchdog_made_family_is_re_read_after_its_check_and_evicted_once_gone`);
    each step (`admitted`, `refused`, `evicted`) is signed
    (`upgrade_handover_family`; the journal only before:
    `the_watchdog_s_admission_into_a_set_of_the_handover_is_signed`).
- Lot 2.4b: the set pinned by name is pinned after the BPF guard's
  census, and its objects joined the guard's own ids (`OWN_BPF_IDS`) only
  at the start's late pass: for the seconds in between, a foreign root
  could take a handle on them by id, and on kernels before 6.9 the content
  judge refused an `OBJ_GET` of the exploit guard's program pins as a
  foreign program's (lab-vm, the privileged
  `every_object_pinned_under_the_pin_directories_is_registered_as_the_agent_s`:
  `EPERM` on Ubuntu 24.04 and Debian 12; on 7.0, 28 pins in no
  registration). A previous start's pins of the set, still running until
  this start replaces or retires them, were in no registration either.
  Now the census sets a registrar in `held`, and every pin the agent makes
  registers its objects (a link's program with it) before the pin names
  them (`a_pin_s_objects_are_the_agent_s_before_the_pin_names_them`;
  ratchet `every_pin_registers_its_objects_before_it_names_them`); the
  census registers the previous start's pins of the set as the agent's
  (`a_previous_start_s_pinned_set_program_is_not_foreign`); the start says
  when it pinned its whole set, and the e2e reads the pins both in the
  middle of the start and after that line. The brief absence of one pin
  (`link_fim_unlink_observe`, Debian 12) was the walk meeting this start's
  replacement of that pin (the new link attached first, then the old pin
  out, then the new one in): the link itself is attached throughout.
- Lot 2.4b: an upgrade's handover proof lost under load rolled the upgrade
  back (lab, AlmaLinux 9: fail-closed, the old set kept enforcing). The
  refusal record waited at most 50 ms for room in a full tamper queue and
  was dropped there: a flood of the BPF guard's events (any root calling
  `bpf()` in a loop) keeps that queue full. The new agent now reads the
  refusal where its own denials' ring is pumped, before the event bus
  (`the_proof_tap_sees_only_the_armed_attempt_s_refusal`; the predecessor's
  rings never reach that pump), makes the handover self-test again every
  5 s, at most 4 more times within 30 s, while it is unread (every attempt
  must be refused: `the_handover_probes_again_while_its_refusal_is_unread`),
  and a late or missing proof says what the tamper queue and the denials'
  ring dropped meanwhile.
- Lot 2.4b: a refused upgrade handover (`kept`) rolled back incompletely:
  the installer found the refusing new agent still running (it exits on
  its own a moment after its refusal), took the path of an agent that
  runs, and could not open its window — both units down, the old set
  partial. It now waits for that exit, resets the failed unit and lets the
  restored agent adopt its own set again
  (`a_refused_handover_s_rollback_waits_for_the_new_agent_s_exit`).

- Lot M15: in the event bus, a flood no longer drowns the refusal it
  hides — a refusal that reaches user space is never lost silently (it is
  judged, or named in a signed row). Under a sustained `bpf()` flood
  (root's `bpftool` loops), the `bpf()` records took every flood slot of
  the event bus's tamper queue, and each refused operation waited 50 ms and
  was dropped — the real attack's among them, signed only as a count. The
  queue's flood slots are now two lanes, the refusals' and the `bpf()`
  records', each leaving the other at least a quarter of them; on a
  saturated lane, a uid that holds an eighth of the refusals' lane is not
  made to wait, and the lane's waits come from a budget of 100 ms a second,
  past which every refusal that finds no room at once is not made to wait
  whatever its uid or program name — so a flood holds the refusals' pump
  at most that long a second however it names itself, and another uid's
  refusal takes the next free slot; and every refusal the queue does not
  take, a capped one included, is named in a signed `event_bus_refusals`
  row within a second of a drop and at each sample — per (actor, object,
  hook) with its count and its first and last time, then per (object,
  hook) and per hook with their first and last actor, at a bounded size.
  The drops stay counted in `event_bus_drop` and raise `TelemetryLoss` as
  before (`docs/architecture/EVENT_BUS.md` §2c-2). And when a root flood of
  refusals spends uid 0's NN-L-AT-001 record budget, a held refusal's
  sample in `detections_held` is now its hook and object (with the `comm`
  and pid that tried), not its `comm` alone — in the agent's held records
  and the bus's held repeats and capped refusals alike: another program's
  refusal of another operation or object keeps a sample of its own. Not
  covered: a refusal flood on every CPU can still spend the kernel's
  per-CPU budget of attempt records, or fill its ring, before user space —
  those refusals are counted drops, not named (KNOWN_LIMITATIONS).
- Lot M13: four tests that failed now and then, each traced to its cause.
  `nn-admin chain verify` (and every full check of a rotating log) could
  report a set `OK` with rows missing, or a false break, when the agent
  rotated the log during the check: it listed the archives, then read the
  active file after the rotation, and verified a prefix of the chain. It
  now takes the archives' names before and after each pass, verifies
  again a set that changed (four passes at most,
  then `BROKEN`: "rotated during each of 4 passes"), and reports as broken
  an archive whose rotation the signed manifest records but which is gone
  with no eviction recorded (before, it went unnoticed when the active file
  after it was empty and no checkpoint named it). The agent's stop no
  longer overruns its deadline at the event bus: the wait for the sensor
  pumps to end is bounded by what the stop's drain budget leaves, the pumps
  still running then are named (WARN), and a stop cut at its deadline names
  each stage it entered and when. In the tests: a namespace test's child no
  longer waits forever on a lock another test held at the fork (the CI test
  job held for hours twice), every such child is bounded, and the CI test
  job has a 45-minute bound.
- Lot M16: in the tests, a namespace test's child no longer dies of
  SIGSEGV now and then (`open_sensor::a_fuse_over_proc_does_not_hold_the_rule_refresh`,
  seen twice in full runs). A child forked from the parallel test harness
  kept the other tests' waiters parked on parking_lot locks and condvars
  (tokio's runtimes park there) in that library's process-wide queues,
  their records in the stacks of threads the child does not have. glibc
  recycles those stacks in the child, and unmaps them past its 40 MiB cache,
  once the child makes and ends a thread; the child's next park in such a
  queue wrote into an unmapped stack. Each namespace test now runs in a
  test process of its own (the test binary run again for that test alone)
  and forks its child there; the namespace helpers refuse to fork from the
  harness, and an xtask rule keeps every namespace test so. The agent's own
  forks are not affected: their children make only system calls before
  `exec` or `_exit`.
- Lot M17: in the tests, `chainlog::tests::a_torn_manifest_tail_is_attested_even_if_the_first_attestation_fails`
  no longer fails now and then with "cut after its row" (seen once in CI).
  The manifest's torn-tail repair was right in every failing run: the
  check looked for the long fragment's `xxx` in the whole manifest, where
  the base64 signature of a genuine row holds it too (each run has a fresh
  key and time: about one run in 350). The test now checks the rows before
  the fragment unchanged, every line after them a genuine signed row, the
  repair's attestation first, and the newline that ends the file. Also in
  the tests, `anti_tamper::successor::tests::no_other_writer_is_the_kernel_s_count_of_writable_files`
  runs in a test process of its own: another test's fork, made while its
  writer was open, kept the file writable in the child until its exec.
- Lot M11: the closed row of an outbound TLS flow carries its ClientHello
  fingerprint even when the TLS pump read the hello before the connect
  reached the flow tracker. The connect's pump feeds the tracker after it
  has waited for the DNS pumps; the TLS pump attaches at once, and a hello
  sent right after its connect was often read first: the fingerprint was
  dropped, and the row had no `ja3`, `ja4` or `sni` (the nightly lab run
  of 29/11 on AlmaLinux 9, `net_tls_client_hello_fingerprint_on_the_flow_row`;
  once on Ubuntu 24.04 before). The tracker now keeps such a fingerprint
  for its connect (at most 1,024, the oldest going first), and a row
  synthesised at a close that came before its connect takes it too.
  `a_fingerprint_read_before_its_connect_is_the_flow_s`,
  `a_close_first_flow_s_row_carries_its_early_fingerprint`,
  `the_early_fingerprints_are_bounded_oldest_first`,
  `a_hello_read_before_its_connect_joins_the_flow_after`.
- Lot M11: the AlmaLinux 9 nightly runs the whole of
  `r011_records_a_name_and_kills_a_moved_tree_or_modprobe_options`: it
  stages the module decompressed where the kernel cannot decompress one
  (el9's 5.14), so that the load from `/tmp` is one by its file (R018
  Critical), and checks the declared el9 behaviour on the compressed image
  (R018 High, "no file: init_module"). Its line in
  `deploy/lab/expected-failures.tsv` is gone; the test's steps after that
  assertion had never run on AlmaLinux 9. `nn-lab.sh test-one` takes a test
  name filter.
- Lot M9: a start of the agent whose binary its predecessor did not mark
  (an upgrade's, a test's fresh copy) keeps its role. The nightly lab run
  of 28/11 on AlmaLinux 9 refused such a start at the sensors gate: once
  the start registered itself in the pinned `PROTECTED_PIDS` (before its
  bootstraps), a mapping hook of lot 2.2 still attached judged its first
  executable mapping — glibc's NSS module, loaded by the worker account's
  lookup (el9's `passwd: sss files systemd`) — against a main image not
  yet marked, took the role away, and every BPF load of the start was then
  refused. The agent now marks its own two binaries in the pinned
  `EXEC_MARKS` before that registration (the marks its arm writes, from
  the same identities, earlier; nothing is removed): a mapping that is not
  trusted code still takes the role. The same refusal stopped the lab's
  own agent from opening the window that purges the pins, so the guest was
  restarted between two suites, and the agent's two COMBAT tests then
  failed for want of the netfilter modules a fresh el9 boot has not
  loaded. `a_start_s_own_binary_is_marked_before_it_claims_its_role` (the
  watchdog's privileged e2e) reads the marks the moment a new copy's start
  enters `PROTECTED_PIDS`.
- Lot M7: the exec quarantine's release at the stop signs what it has
  done before the stop's deadline. The nightly lab run of 27/11 on ubuntu
  26.04 (7.0) failed `a_stop_while_the_controller_is_stuck_releases_every_held_process`:
  the burst was held, but the stop's earlier stages took 750 ms and the
  sweep of more than 1 000 held processes did not end before the deadline's
  note — its exit resumed the last ones and no signed `stopping` entry
  named any process the stop had resumed. Now a sweep still running 200 ms
  before the note signs its first part (`"part": "first"`, the processes
  left to release in `unfinished`), goes on, and signs the rest at its end
  (`"part": "rest"`); one that ends in time signs once (`"part":
  "whole"`). `xtask/tests/execq_stop.rs` holds the stop's signing time on
  its path; the lab's `execq_stop_privileged_e2e` gains a case whose sweep
  the deadline cuts every time (a `debug-trigger` build's slow sweep,
  `NN_DEBUG_EXECQ_SLOW_SWEEP_US`).

#### Security
- Lot 2.8g: **the boot chain's configuration is frozen in a window, and a
  link the pre-grant check reads is judged as the link** (the review of
  #685, F4 and F5). While a window per process tree was open, a root
  process outside the tree could change what the window's members run
  with its lifts during a kernel upgrade: the shell configuration and
  hooks that
  `update-initramfs`/`mkinitramfs`, dracut, `update-grub`/`grub-mkconfig`
  and the kernel's hook directories read (a 0644 file, a new file in a
  `conf.d`, a link: none is code-class). `/etc/initramfs-tools`,
  `/etc/dracut.conf` and `.d`, `/etc/default/grub` and `grub.d`,
  `/etc/grub.d`, `/etc/kernel`, `/usr/share/grub` and `/etc/os-release` are
  now frozen whole for the window (`/etc/default` against a rename); the
  window's tree rebuilds them freely, an operator edits them outside a
  window as before. The pre-grant check followed a link in a checked
  directory and vouched for it by its target, which stayed writable (or did
  not exist and was skipped): a link is now resolved step by step and every
  place it passes through must be frozen for the window, or be code the
  freeze holds file by file; otherwise the window is refused, the link and
  where it leaves the frozen code named, with no digest to accept. The
  boot chain's frozen directories are read for their links too. Ratchets
  bound the frozen names and the plan's marks by the kernel's maps (a full
  map refuses every window).
  Fix round (the review of #688): F4 is closed for the configuration
  listed here and for what the lab's inventory of a real boot-chain
  upgrade (C131: every file the window's members run, every non-ELF file
  under `/etc`, `/usr/share/kernel`, `/usr/lib/kernel` and `/run` their
  shells, Perl or Python read) found on each distribution; the rest of
  what that inventory counts is declared in KNOWN_LIMITATIONS, not closed
  (what ELF members read it did not count: the re-check, below). Newly
  frozen: Debian 13's
  `/usr/share/kernel`, `/etc/initramfs`, `/etc/cryptsetup-initramfs`,
  `/etc/ucf.conf`, `/etc/needrestart`, EL's `/etc/selinux/config` and
  `semanage.conf`, `/run/kernel` (the hook directories and links judged),
  and from the inventory `/etc/debconf.conf`, `/etc/kernel-img.conf`,
  OpenSSL's configuration (EL's crypto policies with it), the files of
  `/etc/default` only their package writes that an initramfs hook sources,
  dpkg's `/var/lib/dpkg/tmp.ci`, EL's `/etc/sysconfig/kernel` and `kdump`;
  the kernel's frozen-name map raised to 128, a plan past either map
  refused before any mark is written. A pre-existing fault of the freeze:
  a frozen file a member replaced inside the window (ldconfig's
  `/etc/ld.so.cache`) left its mark on the next object the file system
  gave its number to, and a process outside the tree was refused inside
  it, signed (PID 1's `mkdir` in a service's new private `/tmp` on
  AlmaLinux 9). Every mark now carries its inode's generation and applies
  to that inode only; an object at a frozen name is frozen whatever its
  inode; an outsider's change of an inode's generation is refused in a
  window. A link accepted through directories the freeze does not name
  holds them against a rename for the window; a frozen path that is a link
  to a place of the operator's (`/usr/local` → `/srv/local`) is accepted,
  its way held and what it names frozen as the code below `/usr`. An
  unreadable checked directory or frozen place now refuses the window
  instead of counting as absent; a `/dev/null` mask passes only if it is
  the null device.
  Its re-check: the inventory judged only what shells, Perl and Python
  read, so configuration that an ELF program a member runs applies as
  instructions was neither frozen nor declared. Newly frozen (links
  judged): systemd-tmpfiles' `/etc/tmpfiles.d` and `/run/tmpfiles.d`
  (maintainer scripts and EL's file triggers run `systemd-tmpfiles
  --create`: its directives create, write, link and remove paths); the PAM
  stacks `su` and `runuser` (and their `-l` variants) load with what they
  include (Debian's and Ubuntu's `common-*`, EL's `system-auth`,
  `postlogin` and authselect's own), `pam_env`'s files, the settings that
  give their command its `PATH` (`login.defs`, `/etc/default/su`,
  `runuser`, `login`), a login shell's system start-up (`/etc/profile`,
  `/etc/profile.d`, EL's `/etc/bashrc`) and sudo's plugins
  (`/etc/sudo.conf`). Declared in KNOWN_LIMITATIONS: the rest of that
  class — p11-kit's and Kerberos' module configuration, sudo's policy and
  own PAM stack, an account's shell and home start-up files, and the
  configuration of any other program a member runs. The lab's inventory
  now lists every file under `/etc` an ELF member reads (not judged) and
  runs `su`, `runuser` and `systemd-tmpfiles` as maintainer scripts do.
  The kernel's maps of frozen objects and names hold 256 each, a quarter
  left over at the worst case (ratchets).
  A name's code class is one global function of the eBPF object, verified
  once per program: the fix round's rename rule had inlined it a third
  time, and 5.15's verifier walked about 241,000 more instructions in each
  of the 17 hooks that ask the freeze (10.97 million for every program,
  `main` 6.85); the agent's start in Ubuntu 22.04's CI took about 13 s and
  the watchdog's restart-ceiling test failed. Now 5.14 million on 5.15,
  the same decisions.
  NN-L-AT-002's record of an outsider's refused change of a file during a
  window (configuration management editing `/etc/login.defs`,
  `/etc/pam.d/su` or `/etc/profile.d` while someone's
  `unattended-upgrades` window is open) named only an inode number (its
  second re-check): it now
  names the frozen place (the object, the frozen directory above it, or
  the directory holding a frozen name), its device as major:minor and
  inode, the window's generation and root (tgid, name, start), and the
  guide's section "The window per process tree"; a change the agent could
  not place names its device and inode and what it may be. The window
  ring's pump finds both before the bus (the window's frozen paths looked
  up by their kernel keys, the window's slot and `/proc/<root>/stat`):
  new optional fields `frozen_place` and `window_root` of the record.
  Its second re-check, also: the name service's configuration
  (`/etc/nsswitch.conf`, and on EL `/etc/authselect/nsswitch.conf` and
  `user-nsswitch.conf`), which names the `libnss_*` modules the members'
  `su` and `sudo` load, was read as data and not frozen; it is now frozen
  and judged as a link at the grant. A temporary a member renamed into the
  frozen code (ldconfig's `/etc/ld.so.cache~`, a `sed -i` temporary of
  `/etc`) stayed writable through a second name, a descriptor or a shared
  writable mapping an outsider took of it before: `ld.so.cache~` is frozen
  by name, and a lifted member's rename or link of a regular file into
  the frozen code from a place not frozen whole, or a mode that makes one
  code where it is, now marks the file frozen by its inode (every other
  name of it judged frozen, each write through an old descriptor
  refused); while the file is mapped shared and writable, the member's
  change is refused, signed as an impairment (`freeze_move`, wire 72). The
  rename's, link's and mode's questions are the freeze's own global
  functions, asked from the hook unsigned: the hooks' stack chains and
  the verifier's totals as before (lab, CAPABILITY_PROGRAM). EL 9's
  `/etc/pki/tls/openssl.d` (the drop-ins its `openssl.cnf` includes) and
  `pam_env`'s `/etc/security/pam_env.conf.d` (read through libeconf) are
  frozen too.
  Its third re-check: what a package manager writes as a temporary of a
  frozen name — dpkg's `<name>.dpkg-new` (a configuration file stays one
  between its package's unpack and its configure) and `.dpkg-tmp`, rpm's
  `<name>;<transaction id>` — and then renames into the frozen name as it
  is, was judged by its own name: a process outside the tree could write
  it. It is now judged as the frozen name itself while the window is open
  (a global function of the freeze beside the walk, outsiders only), and
  one of a name of code below a prefix of code as code; the window's
  record names the frozen name through the temporary. A temporary with
  any other name (`sed -i`'s, an editor's) is not (KNOWN_LIMITATIONS). A
  member's refused move (`freeze_move`) names the operation refused (a
  rename, a hard link, a change of mode or owner) and the file's device
  and inode, and the window ring carries a new record of it,
  `member_refused`, named by the place the file was being put; a moved
  file whose inode the kernel check cannot read is refused, never let
  into the code unmarked. The release workflow's `apt-get` retries a
  transient mirror error (`Acquire::Retries=3`).
- Lot 2.8e: **the window's freeze of the system code judges a file by its
  inode where its path cannot tell, and holds what root prepared before
  the window.** While a window per process tree is open, a root process
  outside the tree could reach frozen code other than by its path (lot
  2.8d's lab cases C120–C126, its known gaps): a file handle or an `O_PATH`
  descriptor reopened for writing or given a new name
  (`linkat(AT_EMPTY_PATH)`), a hard link made before the window outside the
  frozen directories, a writable shared mapping (made in the window of a
  descriptor opened before it, or taken before it), a mount laid over a
  frozen file or a hook directory before the window (hiding a planted hook
  from the check that refuses the window), a mount stacked on such a cover.
  Now the kernel marks each file system that holds the system code, and a
  root-owned regular file there is judged by its inode: reached through a
  handle (its place unreadable), its writes, attributes, extended
  attributes, shared writable mappings and new names are refused; with
  several names, its content and attributes (its names stay free). An
  outsider's shared writable mapping of a frozen file is refused as a write
  is; so are its unmount or move of a mount whose root is frozen, and a
  mount stacked on a cover of a frozen object; `/etc`, `/var` and `/run`
  are frozen themselves, and `/` holds the lazy unmount of a copy of it.
  Before the window opens (its freeze already in force), the agent refuses
  it, signed and named, when a mount covers a frozen or checked directory,
  an overlay writes to one, a frozen file is mapped shared and writable
  (the census: each frozen regular file `stat`ed, the kernel reading its
  own count of such mappings — no process list, which a holder could
  outrun), or a frozen directory was replaced since its first look. The
  review of #685 changed three things before release: a change of
  propagation alone (`mount --make-rslave /`, every fresh mount
  namespace's first call: systemd's sandboxed units, containers, `unshare
  -m`, `ip netns exec`) is never refused — it was, on `/`; the multi-name
  rule judges only the frozen files the census found with other names —
  it judged every root-owned file with several names on the system's
  disk (a container's image layers, a backup's link tree); and a change
  through a handle is signed as an impairment, not a tamper (knfsd). Its
  own adversarial pass then closed four more: the frozen files with other
  names are found and marked before the grant takes effect (a file that
  gains a name meanwhile refuses the window); the census proves the
  kernel's count first on its own file, a `memfd` mapped twice (a kernel
  whose count it cannot prove refuses every window rather than trusting a
  0); a shared writable mapping is judged again where the kernel links it
  (one that passed its first check before the window and waited for its
  process's memory lock); and `/` holds any lazy unmount of a copy of it,
  whatever submounts the hook sees before the kernel locks the namespace;
  a frozen root that cannot be read refuses rather than being passed
  over. No window opens while the mount guard is not armed (its reach
  would take every mount namespace for the window's). The freeze also covers the
  alternatives' links and databases and the shell libraries maintainer
  scripts source (`/usr/share/debconf`, `/usr/share/initramfs-tools`). A
  memfd, a file of another file system, a hard link's own name, a
  container's writable mappings and any file outside the frozen code with
  several names stay free. Its re-check closed two more before release:
  the kernel carries an unmount to the mount at the same place under
  every peer of the unmounted mount's parent, with no check of its own —
  the mounts the frozen paths lie on (a separate `/usr` or `/run`, a cover
  laid before the window) are now held by their identity and by their
  place, written before the grant takes effect and read again after (a
  change refuses the window), and a change of a mount's peer group
  (`MOVE_MOUNT_SET_GROUP`) into the members' mounts is refused; a shared
  writable mapping is judged again only in the call that made it, and one
  whose second check cannot be recorded is refused and signed. Its second
  re-check moved that record into each thread's own storage (BPF task
  storage: no table an unprivileged user can fill — a full one refused
  every shared writable mapping of the host) and refuses such a mapping
  only for an outsider in a window: elsewhere it is counted, and the next
  grant is refused, naming the count; an outsider's mapping call whose
  record cannot be read back (before Linux 6.2, the kernel's lock of that
  storage held on its CPU) is refused in a window too. Its third re-check
  bounds that record's memory: it lives only while its mapping call does
  (deleted at the call's end, success or failure, so idle threads hold
  none), at most 32,768 at once (past that, a mapping is treated as one
  whose record could not be made: counted, the cause named); the records
  survive an agent restart (pinned); a 32-bit or x32 mapping call whose
  record cannot be read back is judged as a 64-bit one is, and the
  window's refusal of `open_by_handle_at` reads the call as the kernel
  dispatches it (the low 32 bits of its number). Its fourth re-check
  counts at an upgrade's handover only the predecessor's mapping calls
  still in flight after a wait of at most a second (none, nothing: the
  operator's next package operation and a failed upgrade's rollback are
  no longer refused for calls that had ended; install.sh's rollback asks
  once more after that refusal, and moves the new role binaries aside
  inside its window before the pins go, so a watchdog restarted for ever
  on a systemd older than 254 no longer brings the new agent back before
  the files are; a failed package upgrade puts its kept files, the units
  among them, back by their own inodes before the restored agent starts,
  where they were moved after it and refused, signed High against our
  own installer, and the units stayed the new version's), keeps a call's record only until its
  second check and only for a file on a device of the frozen code (a
  user's FUSE or tmpfs files take none of the 32,768 slots), and names
  each cause of a lost mapping, a refused reservation by its errno. A copy of
  `/` lazily unmounted or moved in a window, a lazy unmount the check
  cannot read whole, are signed as an impairment, never COMBAT on their
  own. What it still does not see: `KNOWN_LIMITATIONS.md`; what changes
  for you: `UPGRADE_NOTES_0.2.md` §23.

## [0.1.1-alpha] - 2026-11-27

Tag `v0.1.1-alpha`: the second alpha, everything merged since
`v0.1.0-alpha` — three self-protection and robustness fixes, the
maintenance after the alpha, and stage S1 of the roadmap after the alpha
(ROADMAP.md in the source tree; foundations: the verifier's margin, the
eBPF compiler, the cross-cutting migrations). The workspace, `--version`,
the tarball and the packages say `0.1.1-alpha`; the `.deb` and the `.rpm`
carry it as `0.1.1~alpha`, which sorts after `0.1.0~alpha` and before
`0.1.1`, so the package managers take it as an upgrade of the first alpha.
What changes for an operator who upgrades from `v0.1.0-alpha` is in
`UPGRADE_NOTES_0.2.md` and in `INSTALL_UPGRADE_UNINSTALL.md` §2.2; the
stage's lab round is `docs/validation/results/stage-s1-2026-11-26.md` in
the source tree.

### Security
- Lot 2.0 (#639): self-defence.
  - **The SysRq trigger is refused outside a trusted-installer window.** A
    write of `/proc/sysrq-trigger`, at its open and on an already open
    descriptor, is refused to every caller outside the agent's family,
    root included, whatever request it carries, unless a signed
    trusted-installer window is open. Each refusal is signed (NN-L-AT-001,
    `deny=sysrq`, High). Inside a window the write goes through and is
    recorded (`deny=sysrq_window`, Low).
  - **A stop the agent did not request restarts it and is recorded.** A
    stop signal delivered to the agent or the watchdog with no signed
    trusted-installer window in force, outside the host's shutdown, is no
    longer a clean stop. The agent signs an `unrequested_stop` finding
    (High) that names the signal and its sender, stops with the reason
    `unrequested_signal`, and the watchdog starts it again; the watchdog
    exits with the new status 21 and leaves an `unrequested_stop` record,
    and systemd restarts it (its start brings the agent back when the
    agent is down too). The stops that were requested keep their
    behaviour: the window's stop of `install.sh`, `uninstall.sh` and the
    upgrade, the host's shutdown, an admin-signed shutdown.
  - **The keyboard SysRq mask cannot be widened outside a window.** A
    write of `kernel.sysrq` that would let the keyboard signal processes
    is refused outside a signed window, by both sysctl judges, and signed
    (`deny=sysctl`, naming `kernel.sysrq` and the value); it is never
    opted out by the per-rule policy. A narrower mask goes through (the
    distributions' defaults do). The agent never rewrites the host's mask:
    a mask found letting the keyboard signal processes is the integrity
    round's signed advisory `sysrq_keyboard_signals`, listed by
    `nn-admin status` while it holds.
  - Tests: `stop_signal::tests::a_stop_signal_is_requested_only_in_the_shutdown_or_a_window`,
    `run_loop::tests::an_unrequested_stop_signal_is_no_clean_stop`,
    `systemd_units::the_watchdog_restarts_on_every_failure_but_not_after_a_stop`,
    `cgroup_limits::tests::the_keyboard_sysrq_mask_cannot_be_widened_to_signal_processes`,
    `sysctl_guard::tests::the_keyboard_sysrq_mask_is_an_advisory_never_rewritten`;
    ratchets `xtask/tests/stop_signals.rs`, `cgroup_guard.rs`,
    `lab_scripts.rs`. Lab cases C113, C113b, C113w, C113k, C113m, C113n.
- Lot 1.1 (#617): a `move_mount(2)` of an attached peer copy of a
  protected mount is refused in any namespace outside a trusted-installer
  window, and signed (High).
- Lot 398 (#610): the export's TLS provider is rustls-rustcrypto
  0.1.0-pre.0. rustls-webpki 0.102 left both lockfiles (8 Dependabot
  alerts closed), and RUSTSEC-2023-0071 (Marvin, rsa 0.10.0) and
  RUSTSEC-2026-0387 (crypto-bigint 0.7.11) are fixed. The TLS 1.3 suites,
  groups and signature schemes are unchanged
  (`the_provider_offers_lot_276s_algorithms`). `procfs` left the agent's
  dependency graph.
- Lot M3 (#630): the xtask tests read YAML with serde-saphyr instead of a
  reader built on unsafe-libyaml (RUSTSEC-2024-0449), and the fuzz seeds of
  `elf_audit` are hex text instead of binary files.
- Lot 1.8 (#616): a failing OS random generator in the export worker's key
  exchange is the syslog sink's fault, with no key made from it, not a
  panic (`a_failing_generator_is_a_sink_fault_not_a_panic`). The test
  PKI's private keys carry a `TEST-ONLY KEY` header and are excluded from
  secret scanning. `rustix` is in the crates both lockfiles must lock
  alike.

### Fixed
- Lot M4 (#635, closes #633): with the exec quarantine on (experimental),
  a stop of the agent during a burst of new executables no longer leaves
  the processes it held stopped. The stop waits for the quarantine's
  controller only within its deadline, then releases from the stopping
  thread every process the kernel's map still names (resumed, or killed
  when a kill is owed), and signs it. The deadline's own exit and a
  dropped handle release them too.
- Lot M5 (#636): a DNS response read before its query now answers it.
  The two rings are read by two pumps in no order; the answered question
  stayed "asked, never answered", and a later connect of that process to
  an address no response named got no NN-L-NET-028 record
  (`the_judgements_do_not_depend_on_the_order_the_two_pumps_read`).
- Lot 1.3 (#625): on a kernel where a syscall tracepoint fires only on
  CPU 0 (Ubuntu 26.04's 7.0), the exec and file-open sensors' tracepoint
  modes move to the raw `sys_enter` tracepoint. A boot self-test on every
  online CPU chooses, and the choice is signed. The verifier gates of the
  lab check a stack chain of at most 448 of 512 bytes and print each
  program's share of the 900,000-instruction gate.
- Lot 1.4 (#629): the read-repeat filter now keys on the task and its
  image, so a file read again after an `exec` gets its own record
  (`fim_cred_read_after_an_exec_gets_its_own_record`).
- Lots 1.7a (#624) and 1.7b (#628): two readers of mount tables, found by
  the new syntax-tree ratchets (Added), now accept any byte in a mount
  name (the watchdog's FUSE search and the views' own table).
- Lot 1.5 (#637): the lab's `sensor-feasibility` runner executes the file
  `/usr/bin/true` resolves to, which is a symlink on Ubuntu 26.04
  (`a_system_binary_behind_a_symlink_runs_as_the_file_it_names`).

### Changed
- Lot M8: the pinned Rust toolchain is 1.100.1 (a library-only patch for an
  `Iterator` inference regression; no codegen change). `rust-version` (1.98)
  and the eBPF nightly stay.
- Lot 396 (#607): Rust edition 2024 for the workspace, `fuzz/` and
  `agent-ebpf/`. No behaviour change and no dependency moved. The eBPF
  object's programs were checked on the five lab kernels against rc15's
  figures: none fails or grows by more than 1 %.
- Lot 397 (#609): the pinned Rust toolchain is 1.100.0. Every CI cache of
  a `target/` is keyed on its toolchain file
  (`a_cached_target_is_keyed_on_its_toolchain`).
- Lot 1.2 (#618): the eBPF crate is on aya-ebpf 0.3 and aya-build 0.2.1,
  built by `nightly-2026-08-05` (rustc 1.99, LLVM 22.1.8) with bpf-linker
  0.10.3. The verifier processes fewer instructions in all: −6.7 % on
  5.15, −13.2 % on 7.0. Three bound tests LLVM 22 moved and one LSM verdict
  it folded into arithmetic are fixed at the source (`opaque`, `lsm_ret`,
  which fails closed; `xtask/tests/ebpf_barriers.rs`). CI keeps the
  object it tested as the artefact `ebpf-object` with its sha256, and the
  release prints the sha256 of the object it embeds.
- Lot 400a (#614): aya 0.16 and aya-obj 0.6 in user space, MSRV 1.98,
  parking_lot 0.13. The eBPF object is byte-identical. Every load of the
  embedded object goes through one loader whose target-BTF source refuses
  (`the_object_needs_no_target_btf`). aya 0.16 checks a pinned map it
  reuses, so the start-in-cgroup tracker's marks map is adopted at its
  pinned size after a `kernel.pid_max` or `kernel.threads-max` change
  (`a_start_adopts_the_marks_at_their_pinned_size_after_a_sysctl_change`).
- Lot 1.6 (#615): `chrono` is replaced by `jiff` behind
  `nn_evidence::time`. Every timestamp text of the signed chains, the
  protocol, the exports and the CLI is the same byte for byte (a corpus
  written by chrono 0.4.45, the golden files), and RFC 3339 is read with
  chrono's grammar. postcard is 1.2.0, with the wire format pinned. The
  `cargo audit` exception for chrono (RUSTSEC-2026-0543) is gone.
- Lot 1.10 (#632): AlmaLinux 9 (5.14 el9, SELinux enforcing) is the
  nightly's sixth guest, and the `.rpm` is tested in the lab
  (`nn-lab.sh rpm-release-check`: the alpha's signed package installed,
  upgraded in place to a build of `main`, cold-booted, removed and purged,
  0 SELinux denials). The lab can load the eBPF object a CI run tested,
  checked by its sha256 and refused on a mismatch. The lab's guests get
  one LTO setting and bounded build jobs (`NN_LAB_LTO`, `NN_LAB_JOBS`), a
  free-space check (`NN_LAB_MIN_FREE_GB`) and `nn-lab.sh grow-disk`.
- Lot 399 (#612): clap 4.6.9, rand 0.10.4, zeroize 1.9.2, uuid 1.29.3,
  landlock 0.4.8. On a kernel with Landlock ABI 10 or later the worker
  still declares ABI 9, the rights it asks for, so the core accepts its
  hello (`a_kernel_above_the_rights_asked_declares_the_rights_asked`).
- Lot 1.4 (#629): the sensors' cost. The DNS response program skips a
  socket connected to a port other than 53 before it calls any helper.
  `BPF_F_NO_COMMON_LRU` is not applied: the A/B showed no gain, and a
  burst on one CPU kept a third of the entries. Every program's deepest
  call chain is within 448 of the verifier's 512 bytes (`tcp_close` 480 →
  288), with no debt left (`no_program_s_stack_chain_is_over_448_bytes`).
- Lot M1 (#626): github/codeql-action 4.39.4, nix 0.32.
- Lot R1 (this release): the version is `0.1.1-alpha` everywhere the
  repository names the current one (the workspace and the eBPF crate,
  the three lockfiles, `nn-admin --version`, the packages, the issue
  forms, SECURITY.md's supported versions, the install and upgrade
  commands of the guides); `release_version.rs` also checks that dpkg
  sorts `0.1.1~alpha` after the published `0.1.0~alpha` and that a
  `v0.1.0-alpha` tag of this tree is refused. The upgrade from the
  published `v0.1.0-alpha` packages was run in the lab: the `.deb` on
  Ubuntu 22.04 and the `.rpm` on AlmaLinux 9.9, then the anti-tamper
  signal cases and the SysRq cases, a cold boot and a clean removal
  (`INSTALL_UPGRADE_UNINSTALL.md` §6).

### Added
- Lot 1.1 (#617): the mount guard. `sb_mount` and `move_mount` are each an
  entry program and the stages it tail-calls: every mount-guard program is
  below 52 % of the 900,000-instruction gate on 5.15 and 6.1 (it was
  92.3 %). A change of propagation made through `mount_setattr(2)` on a
  guarded mount is counted as the kernel makes it (an `fentry` on
  `change_mnt_propagation`), and the guard follows it within a second. An
  agent run by hand in PID 1's namespace keeps PID 1's guard entry, and
  each re-creation of the pin directory's lock is numbered in its finding.
- Lots 1.7a (#624) and 1.7b (#628): eleven code ratchets read the sources
  as Rust (`xtask/tests/support/ast.rs`) instead of as text. The
  spellings the reviews used against the lexical scans are caught.
- Lot 1.5 (#637): the stage S1 lab round on six kernels and the kernel
  census (`docs/validation/results/stage-s1-2026-11-26.md`). Every program
  loads on the six kernels (the optional ones aside); the highest is
  53.3 % of the gate on 5.15 and 6.1, and every stack chain is at most 448
  bytes.
- Lot M2 (#627): the OpenSSF Scorecard workflow and its badge.
- Lot 395 (#606): the project's new logo.
- Lots D0 (#631) and D1 (#634): ROADMAP.md states the 22 stages after the
  alpha, and the README says what is new since it.
- Lot 1.9 (#638): the stage S1 documents. `docs/roadmap/CAPABILITY_PROGRAM.md`
  gets one note per stage from S1 on. New `UPGRADE_NOTES_0.2.md`;
  `UPGRADE_NOTES_WAVE4.md` is frozen at the alpha (two facts corrected).
  `KNOWN_LIMITATIONS.md`, `KERNEL_COMPATIBILITY.md` (the stage's margins,
  the kernel census, where a deny decides), the README and ROADMAP.md
  follow the stage round. `XDR_ROADMAP_TAPPE_NEW.md` is marked historical.
  The design documents state the open limits as behaviour, with no
  comparison that has no source. CONTRIBUTING.md's "Releases" names this
  block and the check of the eBPF object's sha256 before a tag.

## [0.1.0-alpha] - 2026-11-23

Tag `v0.1.0-alpha`: the first alpha, everything since `0.0.1` (Wave 4 and
the pre-alpha's checks, release candidates rc1 to rc15). The workspace,
`--version`, the tarball and the packages say `0.1.0-alpha`; the `.deb` and
the `.rpm` carry it as `0.1.0~alpha`, which sorts before `0.1.0`.

### Changed
- Lot 393: NorthNarrow is an EDR in the alpha, "NorthNarrow — endpoint
  detection and response for Linux", not an XDR (what an XDR adds, the
  backend, identity, cloud and network detection, is at level 0 in
  `docs/roadmap/CAPABILITY_PROGRAM.md`). The `.deb`'s description and the
  `.rpm`'s summary, `northnarrow-agent --help`, `uninstall.sh --help`, the
  units' and the slice's `Description=` (`NorthNarrow EDR agent`, …) and the
  crates' descriptions say so; no name, path, unit file, package name or
  behaviour changed. `xtask/tests/product_description.rs` keeps "XDR" out
  of what describes the product as it is, and the release workflow checks
  the built packages' description.

### Added
- Lot 392 (docs only): the public documents say what NorthNarrow is today.
  README.md is the alpha's front page: the status (`v0.1.0-alpha`, the
  observe-only `alpha` profile, Linux x86_64, the five kernels verified,
  built with AI assistance under the founder's direction), what it does and
  does not do (`KNOWN_LIMITATIONS.md`), the quickstart through the alpha
  tester guide, and how to report (the issue templates, SECURITY.md). Its
  Phase 3 list follows the facts (the sensor self-test, the exemptions by
  cgroup or unit and the lockdown checks are done), the nightly and soak
  figures are current, and no table compares it with other vendors.
  SECURITY.md covers the `0.x` tags. The guides on responses
  (`COMBAT_RECOVERY.md`, `RULE_POLICY.md`, `anti-tamper-honeypots.md`,
  `CONTAINER_HOST_DEPLOY.md`) say that `alpha` records a kill or an
  isolation and does not carry it out; `INSTALL_UPGRADE_UNINSTALL.md` no
  longer names the removed advisor, and both upgrade notes name the
  `[0.1.0-alpha]` section. ROADMAP.md says which Tappa 10.9 items exist
  now and drops the LLM from its plans; CAPABILITY_PROGRAM.md's evidence
  figures are current (no level changed). Design and strategy documents
  that claimed an unmeasured superiority over named companies state goals
  or our own design choices; three Italian quotes are translated.
- Lot 391 (docs only): every public document is in English — CONTRIBUTING.md
  (its "Rilasci" section is now "Releases"), ROADMAP.md (a note at the top
  names `docs/roadmap/CAPABILITY_PROGRAM.md` as the current state), VISION.md,
  VISION_TECHNICAL.md, `docs/TAPPA7_PREREQ.md`,
  `docs/design/RESEARCH_TRIAGE_2026-10-11.md` and three quotes elsewhere.
  VISION.md and VISION_TECHNICAL.md are rewritten as goals, never as the
  current state, and point to README.md and `KNOWN_LIMITATIONS.md` for it.
- Lot 384 (pre-alpha Phase 3c, F3c-1 to F3c-3; `UPGRADE_NOTES_WAVE4.md`
  §69).
  - **An acknowledgement ends every held finding through its row.** Past
    the 16 findings `nn-admin status` lists, the others were one counter
    per class with only its newest row, and the status's command named
    the newest *listed* row: when the counted rows were newer, the
    acknowledgement it printed left them held ("16 acknowledged, 3 still
    held"), and the status stayed `DEGRADED` with `… and 2 more held
    integrity row(s)`, no row and no command, across cold boots (3 lab
    guests of 3). Each counted row now keeps its own row
    (`nn_evidence::held`, up to 1024 entries a class, the oldest two then
    kept as one under the newer row); an acknowledgement through row N
    ends every finding at or before N, listed or counted, none after it;
    the counting line names its newest row, and the status's command the
    newest of every held line, advisories included (with an older agent,
    the command all the same). One tag, written and read by the same
    helper (`held::row_tag`, `held::rows_named`), also in the guard's e2e
    reader. Tests
    `f3c_1_the_acknowledgement_through_the_named_row_ends_the_rows_counted_past_the_cap`,
    `an_acknowledgement_ends_every_counted_row_at_or_before_it_and_none_after`,
    `exactly_sixteen_held_are_listed_and_the_seventeenth_is_counted_with_its_row`,
    `the_counted_line_names_the_newest_row_of_either_class`,
    `past_the_cap_a_row_not_genuine_ends_no_counted_hold`,
    `past_max_counted_the_oldest_entries_merge_under_the_newer_row`,
    `the_row_tag_reads_back`,
    `an_acknowledgement_past_the_cap_covers_the_counted_rows_before_it`,
    `the_acknowledgement_hint_names_the_newest_row_counted_past_the_cap`;
    golden cases `sock.status-key.integrity-past-cap`,
    `sock.status-key.integrity-counted-only`,
    `sock.status-key.integrity-counted-older-agent` (and their `--json`).
  - **Docs.** Debian 13's `mount` changes propagation and bind flags
    through `mount_setattr(2)` (no kernel hook): signed within a round,
    the lock's propagation made again, a read-only remount of the lock
    kept until the operator acts (KNOWN_LIMITATIONS.md, the trust model,
    KERNEL_COMPATIBILITY.md; F3c-2). §61 and EVIDENCE_CHAINS.md no longer
    say a link of the witness chain is refused everywhere: a hard link
    made outside the agent's directories is neither refused nor recorded,
    and what is done through it is refused and signed (F3c-3).
- Lot 383 (the alpha's version; `UPGRADE_NOTES_WAVE4.md` §68).
  - **0.1.0-alpha everywhere.** The workspace said `0.0.1`: a
    `v0.1.0-alpha` tag would have published 0.0.1 artefacts. The workspace
    and `agent-ebpf`, the lockfiles, every binary's `--version`, the signed
    rows and the file names (`northnarrow-0.1.0-alpha-x86_64-linux.tar.gz`,
    `northnarrow_0.1.0-alpha-1_amd64.deb`,
    `northnarrow-0.1.0-alpha-1.x86_64.rpm`) say `0.1.0-alpha`; the
    packages' own version is `0.1.0~alpha` (rpm refuses `-`; dpkg and rpm
    4.10+ sort `~` before `0.1.0`). Tests
    `every_crate_carries_the_workspace_version`,
    `the_lockfiles_carry_the_workspace_version_of_our_crates`,
    `the_changelog_opens_with_the_workspace_versions_section`,
    `the_packages_carry_the_pre_release_with_a_tilde_and_the_files_with_a_dash`.
  - **A tag is the workspace version.** release.yml's `verify-tag` runs
    `verify-release-tag.sh version`: the tag must be `v` and the workspace
    version, and this file must open with that version's dated section
    (the date is written in the last commit before the tag). The package
    job checks the artefacts' names and versions and every `--version` on
    every run. Test
    `a_tag_is_released_only_as_the_workspace_version_with_its_dated_section`,
    and the script's selftest (9 more cases).
  - **The guard e2e teardown waits for our programs only** (tests and lab;
    the nightly of 2026-11-21 on Ubuntu 26.04 and Debian 13: seven guard
    tests failed after passing, "LSM programs still loaded: 1", systemd's
    own `RestrictFileSystems=` program). The fixture keeps the program ids
    of every run's list and waits for those and for our LSM programs by
    name, both — never every LSM program on the host; one of ours still
    loaded fails the teardown as before. The lab's helpers and the range
    bootstrap (`deploy/adversarial/bootstrap-target-prod.sh`) do the same
    (`deploy/lab/lib/our-lsm.sh`). Tests
    `the_teardown_does_not_wait_for_pid_ones_lsm_program`,
    `a_leftover_program_of_ours_still_fails_the_teardown`,
    `a_leftover_of_ours_outside_the_kept_ids_still_fails_the_teardown`,
    `the_lab_helper_never_counts_pid_ones_lsm_program`,
    `the_lab_helper_counts_a_leftover_of_ours_outside_the_ids`, and the
    ratchets `no_test_helper_counts_every_lsm_program_on_the_host` (tests,
    `deploy/`, the docs' scripts, every shell script) and
    `the_ratchet_sees_every_lsm_program_of_the_ebpf_sources` (module
    directories, the macro under any path).
  - **`agent_stalled`** names the agent's own memory throttling
    (`MemoryHigh`) besides a pause of the machine. Test
    `the_stall_advisory_names_the_agents_own_memory_throttling`.
- Lot 382 (docs only, the last hygiene pass before the tag). Open residuals
  are written as behaviour, without timings or steps; two superseded notes
  point to what replaced them; the protocol comments are true after the
  merge; `agent_stalled` is documented as a paused machine or the agent's
  own memory throttling under `MemoryHigh`.
- Lot 381 (the pre-alpha's Phase 6b, rc11; `UPGRADE_NOTES_WAVE4.md` §67).
  - **R004 Critical at one rootful runc start in about 300** (Debian 13,
    Podman 5.4.2, runc 1.1.15: 200 containers started in a row). runc
    1.1's `runc init` executes its sealed copy and exits a few
    milliseconds later; the exec pump read that one copy once the process
    had exited, returned before any counter and kept nothing: R004 judged
    it fileless. The copy is now read through a child of the exec's parent
    still running that very memfd (runc's stages, forked with
    `CLONE_PARENT`), compared whole and kept. When none is left it is "not
    compared (gone)": root's recorded High, never killed, any other uid's
    the Critical kill, as past the budget; a foreign memfd stays Critical.
    Every sealed memfd exec now lands in exactly one count of `nn-admin
    status`'s `runtime clones` (JSON `through`, `gone`, `no_runtime`,
    `lost` appended). Tests
    `a_runc_clone_gone_before_the_read_is_compared_through_a_child_still_running_it`,
    `a_runtime_clone_with_nothing_left_running_it_is_counted_not_compared`,
    `every_sealed_memfd_exec_lands_in_exactly_one_runtime_counter`,
    `a_runc_clone_gone_before_the_read_is_high_for_root_and_critical_for_a_user`,
    `the_runtime_clones_lot_381_counts_are_appended_inside_it`.
  - **The review of #588.** A process whose main thread exited alone
    (`exit`, not `exit_group`) while a thread runs a root memfd on was
    taken as exited: a foreign memfd was kept "not compared (gone)", High,
    never killed. The copy is now read through the live threads
    (`/proc/<pid>/task/<tid>/exe`), and a process counts as exited only
    when every thread listed has exited and the kernel counts its leader
    alone (`num_threads`); a listing that fails never counts as exited
    (F1 and its re-check). Test
    `a_group_whose_listing_missed_a_live_thread_is_never_gone`. "Gone" is judged only in runc 1.1's
    re-exec under the installed runtime; runc 1.2's shape and every OCI
    hook stay Critical (F2). A read that finishes after the pump stopped
    waiting for it counts and keeps nothing more (F3), and the status line
    tells the gone copies kept unverified from those of which nothing was
    kept (`lost`; `no_runtime` reads "no runtime's copy", F4). Tests
    `a_live_thread_group_whose_leader_exited_is_read_through_its_threads`,
    `a_runtime_compare_past_its_deadline_counts_and_keeps_nothing_more`.
  - **The memory limits from the lab's measure.** The agent's unit sets
    `MemoryHigh=768M` and `MemoryMax=1G` (9G and 11G before, sized for the
    LLM advisor removed in Wave 4), the watchdog's `MemoryMax=32M` (64M):
    the agent's cgroup peaked at 316 MiB at a cold start and at most
    264 MiB under the storms (344 MiB in this lot's lab after 400
    container starts and a 2,500 fork/s storm), the watchdog's RSS is
    about 5 MiB. Test
    `the_memory_limits_are_sized_from_the_measured_peaks` (a ratchet: a new
    size comes with a new measure).
- Lot 380 (the rc11 soaks): the last false positives judged by identity
  (`UPGRADE_NOTES_WAVE4.md` §66).
  - **`newuidmap` reading `/etc/login.defs`** (ALERTED at each rootless
    Podman burst): shadow's packaged uidmap tools read shadow's settings as
    their caller — told by the file the kernel executed, as lot 378's
    `/etc/passwd` lookup. Test
    `the_uidmap_tools_reading_shadow_s_settings_is_no_sensitive_access`.
  - **Routine `/etc/passwd` reads** (`id` in the bench's preparation, its
    login uid read after it exited): a packaged program's read-only open
    of the world-readable `/etc/passwd` is a name lookup, no sensitive
    access, unless the program is a file tool, a shell or an interpreter.
    Test `a_packaged_program_s_name_lookup_is_no_sensitive_access`. The
    review of #587: that class is the executed FILE's, by its identity —
    a multi-call binary (uutils, busybox) is a generic tool whatever
    `argv[0]` or link it ran by, an alias (`nawk`, `pager`) the tool it
    resolves to, the dynamic loader judged by its operand
    (`AuthSessionTracker::reads_files_it_is_told`; ratchet
    `xtask/tests/reader_identity.rs`). On Ubuntu 26.04 uutils' `id`,
    `whoami`, `ls` stay ALERTED without a login uid. Tests
    `a_passwd_reader_is_judged_by_the_file_that_runs_not_by_its_name`,
    `the_loader_is_judged_by_its_operand_and_an_alias_by_its_file`.
  - **A service account's read of the shadow file** (POS-007, the review
    of #587): quiet only for the authentication stack and the packaged
    consumers (Exim), by the file the kernel executed; the loader, uutils'
    links and every other packaged program now raise ALERTED. Test
    `a_service_account_s_shadow_read_is_quiet_only_for_its_packaged_consumers`.
  - **R011 High for a user's `modprobe overlay` under `podman info`**: gone
    before the exec pump read it, its credentials are read from the
    process that forked it (the kernel's fork record, every thread, its
    start, the tool with no set-id bit or file capability); a forker with
    no uid 0 and no capability in PID 1's namespace (or in a user
    namespace of its own) gives a fork that cannot load a module: Low.
    Bounded (the review of #587): a forker of at most 32 threads, read at
    most twice a second for one forker and eight times for all; past a
    bound it is not read (R011 as before, never Low). Tests
    `a_tool_gone_before_the_read_is_judged_by_its_forker_s_credentials`,
    `a_user_s_modprobe_gone_before_the_read_is_judged_by_its_forker`,
    `the_forker_route_is_bounded_per_forker_and_per_second`.
  - **containerd's mass-write ENGAGED** (its task bundles under
    `/run/containerd`): `daemon-data.v1` lists `/run/containerd/` for
    `containerd.service` and `/run/docker/` for `docker.service`; the
    earlier shipped list's hash is known to the agent and `install.sh`. A
    unit's directories share the kernel's tag (containerd's removal of a
    task mixes `/run/containerd` and its snapshot under
    `/var/lib/containerd`). Tests
    `containerd_replacing_its_task_bundles_under_run_raises_nothing`,
    `a_unit_s_directories_share_one_tag`.
- Lot 379 (pre-alpha Phase 7, F7-1; Phase 8b, F8b-1 / F7-2): the status
  tells every signed integrity finding (`UPGRADE_NOTES_WAVE4.md` §65).
  - **Held integrity findings.** `nn-admin status --key` showed
    `sensors: OK` over a cut chain, an unauthorized overlay and a modified
    default list the agent had signed. The audit log now keeps, from its
    own rows (at each append and each open), the integrity findings that
    hold (`nn_evidence::held`), and tells its host at each change
    (`ChainHost::integrity_held`): each is an `integrity:` degradation of
    the status, the trust level and the capability manifest. The rule: an
    evidence finding until a signed acknowledgement covers its row, any
    other while its check finds it (its `cleared` row, or the next start);
    a row that ends a hold counts only with a verifying signature. Phase
    7b's F7-6: the deaths of the agent's and the watchdog's roles (a crash,
    an OOM, a kill: `witness_row`, `watchdog_gone`,
    `witness_row_uncertified`, …) are held until acknowledged as well; a
    worker's death stays a degradation of the run. Tests
    `an_agent_or_watchdog_death_is_held_until_acknowledged`,
    `the_held_deaths_are_the_witness_s_and_the_round_s_kinds`,
    `a_worker_s_death_is_reported_for_the_status`,
    `a_cut_chain_is_held_across_a_restart_until_a_signed_acknowledgement`,
    `a_config_finding_is_held_while_found`,
    `a_start_or_a_cleared_row_never_ends_an_evidence_finding`,
    `a_row_not_signed_by_the_log_s_key_ends_no_hold`,
    `an_acknowledgement_never_covers_a_later_row`,
    `rows_that_are_no_finding_are_not_held`,
    `a_held_integrity_finding_is_a_degradation_until_its_hold_ends`.
  - **`nn-admin integrity acknowledge --through <row>`** (operation 27,
    `triage` or `config-manage`): the signed acknowledgement, refused for a
    row not signed yet. Tests
    `an_acknowledgement_covers_only_signed_rows_that_hold`,
    `roundtrip_integrity_acknowledge`, the admin pipeline's and nn-admin's
    golden tables.
  - **The mount guard's verifier refusal, proven.** A test-only fault
    injection (`NN_TEST_VERIFIER_REFUSE`, feature `test-privileged`: never
    in a release) refuses a guard program at its load; the privileged suite
    `integrity_status_privileged_e2e` checks the signed row, `nn-admin
    capabilities` and `nn-admin status` on a real agent
    (`a_verifier_refusal_of_the_mount_guard_is_a_signed_degradation`,
    `an_unauthorized_overlay_is_held_in_the_status_until_acknowledged`;
    `a_build_without_the_test_feature_injects_nothing`).
  - **Every kind has a class; advisories apart** (the review of #586,
    P2-1). An admin key left on the host, strict overcommit, the
    operator's signed sysctl opt-out, a stall of the agent's loop and the quarantine's
    index rebuilt were held as degradations: `sensors: DEGRADED` on every
    default install, hiding a real degradation. Each `integrity_drift` kind
    the agent signs is now in one table of `nn_evidence::held` (evidence,
    death, attack-class event, degradation, advisory, not held), and
    `xtask/tests/integrity_kinds.rs` fails on a kind signed and in none.
    The advisories are listed by `status` on their own (`advisories`, the
    status reply's new field, protocol version 5), never in `sensors`, the
    trust level or the manifest. One fact, one line: an overlay refused at
    the start and found again by the round, a harmful host drop-in. Tests
    `benign_states_are_advisories_not_degradations`,
    `a_fact_signed_twice_is_one_line`,
    `every_integrity_relevant_kind_stays_a_degradation`,
    `an_advisory_is_listed_and_never_a_degradation`,
    `a_held_advisory_is_an_advisory_of_the_status_not_a_degradation`,
    `status_lists_the_advisories_apart_and_sensors_stay_ok`,
    `the_advisories_are_appended_last`,
    `every_integrity_kind_the_product_signs_has_a_class`.
  - **No false hold after a restart of both units** (P2-2). The new
    watchdog's `witness_opened`, read before the agent verified that
    watchdog, was a `witness_row_uncertified` held as a death (7 of 12
    restarts in the lab, `install.sh`'s among them). A row of a key not
    certified yet waits, at most four rounds, while the watchdog it names
    publishes that key; a key no live watchdog vouches for is imported by
    the row's declared kind (`witness_note_uncertified` for a bookkeeping
    row, held while found). Tests
    `a_restart_of_both_units_holds_no_witness_row`,
    `an_uncertified_row_is_held_by_its_declared_kind`,
    `the_wait_for_a_certification_is_bounded`.
  - **Events held across a reboot; the acknowledgement is its row** (P3-1
    to P3-5). A refused shutdown marker, the admin socket removed or
    reached by a refused peer are held until acknowledged
    (`an_attack_class_event_is_held_across_a_reboot_until_acknowledged`);
    an acknowledgement whose row was not written acknowledges nothing
    (`an_acknowledgement_whose_row_is_not_written_acknowledges_nothing`);
    an evidence finding past the cap keeps its kind and row
    (`an_evidence_finding_past_the_cap_keeps_its_kind_and_row`); a held
    line's kind and chain are cut (`a_held_line_s_kind_and_chain_are_cut`);
    `--build-features` names every test-only feature of the linked crates,
    `nn-linux/test-privileged` among them
    (`every_feature_is_classified_and_the_shipped_binary_names_its_test_ones`).
  - Docs: README and KNOWN_LIMITATIONS give the lab's resource figures
    (QEMU guests) and the release's per-operation cost (Phase 6b, rc11,
    lower bounds: an `open` about +2.1–2.2 µs, a `fork` + `exec` about
    +0.08 ms; the older `open` +41 % removed); the rootless burst's figures
    corrected; two long lines rewrapped.
- Lot 378 (the rc10 soaks): three false positives judged by identity
  (`UPGRADE_NOTES_WAVE4.md` §64).
  - **The posture at every boot.** The `POSTURE TRANSITION` line named
    `(sd-pam)` (image `systemd-executor`, uid 1000) reading
    `/etc/login.defs` as the user's service manager stopped after the
    boot's first login: its PAM session closing. Told by the kernel's fork
    record and the lineage of PID 1's launch of `user@<uid>.service` (the
    packaged executor as root, then the packaged systemd as the user), the
    image at the open the executor's; for a manager older than the agent
    (the boot's first login before the agent's start), by the start's scan
    and the reader's cgroup at the open, the manager's own `init.scope`
    (`FileOpen` carries the kernel's `cgroup_id`). On Ubuntu 24.04 it also named the
    packaged setuid `fusermount3` looking up its caller in `/etc/passwd`
    (an AppImage's mount): told by the file the kernel executed (the
    mini-hunt: `newuidmap`/`newgidmap` the same). Tests
    `the_user_manager_s_sd_pam_closing_its_session_is_no_sensitive_access`,
    `the_user_manager_s_sd_pam_is_known_from_the_sweep_and_the_start_s_scan`,
    `the_sd_pam_of_a_manager_older_than_the_agent_is_told_by_its_cgroup`,
    `the_opener_s_cgroup_travels_with_the_open`,
    `the_packaged_fuse_mount_helper_looking_up_its_caller_is_no_sensitive_access`.
  - **R004 Critical at a rootless Podman run.** The pump had compared runc's
    sealed copy of itself; the manager failed now and then: rootless
    Podman executes conmon in its own mount namespace, and the lineage's
    sweep entered conmon's monitor with a record holding the file but no
    root-only image, which R004 then read alone. A manager is now also told
    by the file the kernel executed, an installed manager's inode still at
    its path in a root-only directory. Test
    `a_rootless_runtime_s_copy_under_a_manager_of_its_own_mount_namespace_is_not_fileless`.
  - **`NN-L-EPG-001` High by `blkdeactivate` at a reboot.** The exploit
    guard's degraded evidence (a task found without its record, holding
    root's credential) 0.9 s after the reboot command, before systemd's
    watch answered "stopping". Degraded evidence now waits for systemd's
    answer asked after it; while systemd stops the host it is "unknown",
    Medium, and the posture is not driven. A change the guard saw happen
    stays Critical. Tests
    `degraded_evidence_at_the_host_s_shutdown_is_unknown_at_most_medium`,
    `the_guard_s_degraded_evidence_at_a_shutdown_is_unknown_and_drives_nothing`.
  - **Its review's fixes** (`UPGRADE_NOTES_WAVE4.md` §64).
    - `(sd-pam)` on systemd before 255 (Ubuntu 22.04's 249, Debian 12's
      252: no executor): a fork of PID 1's own fork made before that fork
      executed the user's manager, running the packaged systemd. Told by
      the kernel's fork record and the forker's first exec (PID 1's fork,
      PID 1's child, the packaged systemd as the user), the image at the
      open the packaged systemd; for a manager older than the agent, the
      start's scan finds `(sd-pam)` running the packaged systemd where the
      host ships no executor. Tests
      `the_sd_pam_of_systemd_before_255_is_known_by_its_fork_and_its_manager_s_first_exec`,
      `the_sd_pam_of_systemd_before_255_closing_its_session_is_no_sensitive_access`.
    - Podman's quadlet user generator as systemd runs it, under
      `(sd-exec-strv)` (a fork of the user's manager that never executes):
      lot 376's exemption held only for the manager's direct child. The
      manager is now also the kernel's anchor of the program's fork. Tests
      `the_quadlet_generator_under_sd_exec_strv_is_its_manager_s_program`,
      `the_quadlet_generator_under_sd_exec_strv_reading_passwd_is_no_sensitive_access`.
    - The runtime compare budget: each user's share is a token bucket, up to
      four seconds of it at once (256 MiB), paid back at its rate — 30
      rootless `podman run` in a row are all compared. Past it a copy is
      still "not compared (budget)", the Critical kill for a uid but root;
      no identity is trusted instead of the compare. Tests
      `thirty_rootless_starts_in_a_row_are_all_compared_and_a_flood_still_runs_out`,
      `a_foreign_memfd_under_a_flood_is_never_kept_as_runc_s_clone`,
      `a_full_uid_table_keeps_a_uid_whose_burst_owes`.
- Lot 377 (the rc10 findings before the tag; `UPGRADE_NOTES_WAVE4.md` §63).
  - **The watchdog's witness directory is no High at its start.** Its unit
    makes `/var/lib/northnarrow/witness` writable (`ReadWritePaths=`), and
    systemd binds the directory onto itself in the watchdog's namespace:
    below the state directory, the mount guard named it
    `mount_not_canonical` (High) at every start of the watchdog. In the
    watchdog's namespace a bind of exactly a directory its own shipped unit
    names, onto itself, is canonical now; any other mount there (another
    directory, below that one, another file system, a tmpfs) is still
    named, and the same bind in another namespace too. Test
    `the_watchdog_s_own_witness_bind_is_canonical_and_a_foreign_one_is_not`.
  - **A host whose `/etc/ld.so.preload` loads a library is refused before
    the install.** The agent's and the watchdog's start check refuses a
    library the release does not link, so on such a host every start
    refused itself after `install.sh` had changed the host. `install.sh`
    (fresh install, reinstall, `--upgrade`) now reads the list as the
    loader does before any change and refuses it with exit 5, naming the
    files; an empty list, comments only or names of no existing file are
    noted and installed. `nn-admin host-check` has a `preload` row: `FAIL`
    (a new status) when a library would load, and exit 3. One rule for the
    three readers (the watchdog's respawn gate, `host-check`, the shell
    copy in `install.sh`, tested on the same cases). Tests
    `install_refuses_a_loadable_preload_list_and_notes_an_inert_one`,
    `host_check_fails_a_loadable_preload_list`,
    `a_preload_list_is_judged_by_the_files_its_names_resolve_to`,
    `host_check_exits_3_on_a_failure_before_its_warnings`,
    `uninstall_of_a_half_install_whose_start_was_refused_needs_no_window`.
  - **The uninstall of a half-install finishes on Debian 13.** A start
    refused by its own check loads nothing, so the uninstall has no list
    of the agent's programs and waited for every LSM program on the host:
    PID 1's own (systemd's `RestrictFileSystems=` on Debian 13) never
    detaches, and the uninstall stopped with exit 1 and the whole host
    left. The uninstall's and the upgrade's wait leave out the programs
    PID 1 holds (one rule in both scripts, `lsm_progs_left`); a pin root a
    unit restart makes again during the uninstall is removed once the
    units are gone. Tests
    `uninstall_of_a_half_install_does_not_wait_for_pid_ones_lsm_program`,
    `both_scripts_leave_out_only_pid_ones_lsm_programs`,
    `uninstall_removes_a_pin_root_made_again_after_the_units_are_gone`.
  - **The daemons' `--help` speaks the operator's language.** Every option
    `northnarrow-agent --help` and `northnarrow-watchdog --help` show is
    described by what it does; the development history moved to code
    comments; ten state-file and internal options are hidden (they keep
    working). The rendered help is checked in
    (`agent/tests/golden/help/`, `watchdog/tests/golden/help/`; test
    `the_help_is_the_checked_in_text`, `NN_BLESS_HELP=1` rewrites it) and
    the ratchet `the_help_speaks_the_operator_s_language` reads it for
    internal references (lot and finding ids, development steps, internal
    crate names).
  - **The operator documents describe behaviour.** KNOWN_LIMITATIONS'
    items that read as a method are rewritten as what happens and what to
    do; six items added (among them the preload list); the README's nightly
    line is the measured one (6 of 14 scheduled runs green, 7–20 Nov 2026);
    the exit statuses of both daemons are tables, held to the code by
    `every_daemon_exit_status_is_a_row_of_the_operator_tables`.
  - **A flaky privileged test.** `a_ptrace_attach_to_an_exempt_process_revokes_it_and_is_signed`
    read the child's `/proc/<pid>/exe` as soon as `spawn` returned; the
    standard library's `posix_spawn` lets the parent run on just before the
    kernel switches the child to its new image, and the link still named
    the test binary (a nightly on Debian 12). The test now waits, bounded,
    for the exec; the assertion is unchanged. So does
    `a_unit_restart_takes_the_vacated_role_under_enforce` (lot 374) for the
    admin socket before it opens a window: the agent logs its objects'
    registration before its admin socket listens, and a slow runner's grant
    found no socket.
- Lot 376 (the rc9 soaks): three false positives and the Low noise judged
  by identity (`UPGRADE_NOTES_WAVE4.md` §62).
  - **A rotated log's first record.** logrotate's `create` put a new file
    at the watched path, watched with no check and no size. Its first
    record — rsyslogd's last flush at a cold boot's shutdown — was
    measured against the old file's baseline: `NN-L-FIM-005` High by
    rsyslogd. The new file's size is now read as it is watched. The
    rotation is checked once as the renamer's change of the path
    (logrotate by hand: High; under its timer: Low), as FIMR-004 checks a
    file renamed over a watched one. Tests
    `a_rotated_log_is_judged_on_its_renamer_and_its_new_file_from_its_own_size`,
    `the_file_found_at_a_renamed_away_path_is_checked_as_the_renamer_s`,
    `a_rotation_seen_before_it_lands_is_checked_by_the_retry`.
  - **The posture at every boot.** The `POSTURE TRANSITION` line names the
    event: kind, pid, uid, comm, image, path or object (test
    `the_event_that_raised_a_trigger_is_named`). It named `sudo`'s read of
    `/etc/sudoers` at uid 1000, judged before its exec reached the lineage.
    The file-open sensor's record now carries the opener's executable at
    the open (`mm->exe_file`). The host's packaged authentication binary,
    in a root-only directory, is the auth stack's own read. On Debian 13
    the line named podman's quadlet user generator reading `/etc/passwd`
    under the user's service manager, which sets no login uid there. A
    packaged program the user's own manager (the host's systemd, as the
    user, PID 1's child) started is now covered by BUG-018's `/etc/passwd`
    carve-out. Tests
    `sudo_s_own_read_before_its_exec_is_known_is_told_by_its_image`,
    `the_opener_s_executable_travels_with_the_open`,
    `a_user_manager_s_packaged_generator_reading_passwd_is_no_sensitive_access`.
  - **`pg_createcluster`'s free-port probe.** A package transaction's own
    program, run by root, binding the wildcard address is `NN-L-NET-019`
    and `NN-L-NET-006` Low. A root listener's Medium record names the
    missing fact. Test
    `net_019_a_package_transaction_s_own_program_binding_the_wildcard_is_low`.
  - **`NN-L-FIM-009` noise.** A package transaction's Low records are one
    per package-manager process within 15 minutes, the rest counted as
    coalesced (lot 352's mechanism, shared; the review of #583: keyed by
    the process's pid and start). Tests
    `fim_009_a_package_transaction_s_unit_writes_are_one_record_per_process_and_window`,
    `transaction_coalesced_keeps_what_is_not_a_transaction_s_low_record`,
    `a_pid_reused_within_the_window_records_its_own_first`.
  - **The review of #583.**
    - A hand `logrotate -f` with root's configuration, by the packaged
      logrotate as root, renaming `wtmp`/`btmp` away: `NN-L-FIM-019` High,
      recorded, never a kill. The drain marks the check of a file renamed
      away (`FimEvent::renamed_away`); a truncation in place, a rename over
      the file, another configuration or writer keep the kill. Tests
      `a_hand_rotation_by_the_packaged_logrotate_with_root_s_configuration_is_high_never_a_kill`,
      `a_rename_away_check_carries_its_mark_and_nothing_else_does`,
      `logrotate_with_root_s_configuration_only`.
    - The package-transaction listener's Low needs a package's dpkg
      maintainer script in the lineage: an APT hook's `socat` bind shell is
      Medium. Test
      `net_019_an_apt_hook_s_packaged_relay_listener_is_no_package_s_own`.
    - The image at the open stands in only while the cache holds no exec of
      the reader (a process can change its `mm->exe_file`). Test
      `the_image_at_the_open_does_not_override_a_known_foreign_exec`.
    - R004 at a 24.04 reboot: the exec record is attached after the exec
      sensor (ratchet `exec_attach_order.rs`), and an exec with no identity
      of `/proc/self/fd/N` that PID 1 forked, as root, is its executor when
      PID 1's own descriptor `N` is one of the executor's identities. Tests
      `pid_1_s_executor_launch_without_an_identity_is_told_by_pid_1_s_descriptor`,
      `own_descriptor_reads_only_the_two_exact_spellings`,
      `the_exec_record_is_attached_after_the_exec_sensor`.
  - **Formats.** File-open events carry `exe_file` (the device and inode
    of the opener's executable; `(0, 0)` when not read, as on the
    tracepoint sensor); older records read as `(0, 0)`. For the release
    candidate with lot 374: `PROTOCOL_VERSION` stays 4 (no admin frame
    changed); the watchdog's witness chain is a new file whose rows carry
    their own format version, 1.
- Lot 374 (the pre-alpha's re-check on rc9, R9-1): **the vacated role's
  successor is witnessed and bound to its unit** (`UPGRADE_NOTES_WAVE4.md`
  §61).
  - **The surviving role signs.** The watchdog holds a signing key of its
    own for its life, in its memory, and signs a witness chain in the
    agent's state directory: the agent's vacancy with its cause as systemd
    records it (the OOM killer, a signal, an exit status), then the process
    that took the role — its parent, its cgroup, and what its environment
    and executable mappings show. The agent certifies the key's public half
    from the watchdog's own descriptor table and imports every row it can
    verify into its signed audit chain; a changed or uncertified row is
    recorded as such. The agent signs the watchdog's successor the same
    way, and a start that finds both roles vacated signs the gap. Before,
    the successor's record was written by the successor alone. Tests
    `the_witness_signs_the_vacancy_and_the_successor_in_one_chain`,
    `witness_rows_are_imported_once_after_their_key_is_certified`,
    `the_witness_key_is_read_only_from_the_watchdog_s_own_sealed_file`,
    `a_watchdog_successor_is_registered_only_as_its_unit_s_clean_restart`,
    `both_roles_vacated_is_the_gap_and_nothing_else_is`,
    `the_exit_is_read_only_from_systemd_s_record_of_that_process`.
  - **The chain is the watchdog's alone** (the review of #582, F2 c). The
    kernel refuses the agent, a worker and every other process a write,
    truncation, rename, link or removal of the chain (outside a
    trusted-installer window): the family's exemption there is the
    watchdog's binary's only. The agent reads it and writes only its import
    position. The watchdog checks, before each row and at a regular
    interval, that the chain still ends at the last row it wrote; one cut,
    changed or replaced since is set aside and the new chain begins with a
    signed `witness_chain_cut` row (High). Tests
    `a_tail_cut_while_the_watchdog_lives_is_detected_and_signed`,
    `the_witness_chain_is_the_watchdog_role_s_alone_and_never_opened_for_writing`.
  - **Bound to its unit.** A vacated role is taken only by the restart
    systemd makes of the role's own unit: a child of PID 1 in that unit's
    own cgroup (`northnarrow.slice`), with clean lot 277/281 marks, in or
    out of a trusted-installer window. A child of the other role or a
    transient unit no longer qualifies; the kernel reads the cgroup through
    three new BTF offsets. The watchdog and the agent apply the same rule
    before they register the other role's new process. Tests
    `only_pid_1_in_the_unit_s_own_cgroup_is_its_restart`,
    `only_the_unit_s_restart_with_nothing_foreign_is_given_the_role`,
    `a_role_unit_s_name_is_compared_as_the_kernel_s_string_read_gives_it`;
    the privileged `a_unit_restart_takes_the_vacated_role_under_enforce`
    (the review of #582, F7: the installed unit's restart takes the
    vacated role back while the guard enforces).
  - **A successor that shows something foreign is recorded, not refused**
    (the review of #582, F3): `role_successor_foreign` and
    `watchdog_successor_foreign` (they were `…_refused`) say that it holds
    the role the kernel gave it and that the other role does not register
    it. Tests
    `a_foreign_successor_is_recorded_as_holding_the_role_never_as_refused`,
    `a_foreign_watchdog_successor_is_recorded_as_holding_the_role_never_as_refused`.
  - **Each role judges the other's successor at its own start** (the
    review of #582, F6): the kernel marks each role vacated once its holder
    exits, and when (a mark no claim clears, in maps the agent's load
    freezes), and the watchdog's start and the agent's judge the other's
    process at every start (the re-check 3, R2-1: an earlier holder's
    refusal is never inherited as "judged once" — the agent's start does
    not register a watchdog that is not its unit's clean restart, and a
    watchdog it refused stays judged at every round, its slot vacated or
    not). A clean verdict is signed only for a process that took its role
    while their own role was vacant (the re-check, N4: a long-running
    process an earlier holder saw start is no High days later). Tests
    `a_succession_is_the_other_role_s_process_taken_while_this_role_was_vacant`,
    `a_successor_refused_by_an_earlier_holder_is_judged_again_at_the_next_start`,
    `a_watchdog_an_earlier_agent_refused_is_refused_again_at_the_next_agent_start`,
    `a_watchdog_successor_no_agent_judged_is_judged_at_the_next_agent_start`,
    `a_long_running_watchdog_given_at_an_agent_start_is_registered_with_nothing_signed`,
    `a_watchdog_refused_while_its_slot_was_vacated_is_judged_again_once_it_holds_the_slot`,
    `an_agent_found_at_a_watchdog_start_is_not_said_vacated`.
  - **The operator's own stops are notes** (the review of #582, F4): the
    agent's vacancy inside a signed trusted-installer window (the guide's
    restart) is `role_released_in_window`, a note, not `role_vacated`
    (High); both roles released inside a window, or by a shutdown the admin
    quorum signed, is `roles_released` at the next start, a note, not
    `roles_vacated_gap`. Tests
    `a_vacancy_inside_a_signed_window_is_released_not_vacated`,
    `both_roles_released_by_the_operator_is_a_note_not_the_gap`,
    `only_a_certified_release_as_the_chain_s_last_row_is_a_signed_stop`.
  - **The host judged before each start the watchdog makes** (the review
    of #582, F2 d): `/etc/ld.so.preload` and the drop-ins that change our
    units' code (their environment, commands, memory protection, root),
    against what the watchdog read at its start (signed in its first row).
    One new or changed since holds the start (`role_respawn_held`,
    `watchdog_respawn_held`, High) — a hold's retry too; one as it was then
    (a vendor's own preload list) is recorded only. Tests
    `a_preload_new_since_the_watchdog_s_start_holds_and_an_old_one_is_recorded`,
    `a_code_drop_in_new_since_the_watchdog_s_start_holds`,
    `the_preload_file_is_read_as_the_loader_reads_it_and_never_blocks`.
  - **Nothing given before `main`.** The agent, watchdog and
    watchdog-failed units, and the transient unit the agent starts for the
    pin lock, unset the dynamic loader's and the C library's variables
    (`UnsetEnvironment=`, applied last whatever the service manager's
    environment holds), and deny memory both writable and executable
    (`MemoryDenyWriteExecute=yes`, the review of #582, F2 b); a drop-in that
    clears the list or turns the denial off is harmful. Each start checks
    its own environment and executable mappings before it takes its role:
    a loader variable, a library the release does not link or executable
    memory no file backs refuses it — the agent's signed in its refusal
    chain (`start_self_check`), the watchdog's for the agent to sign
    (`watchdog_start_refused`, exit status 16). A library is judged by
    what it is, not by the name the kernel shows (the review of #582, F1:
    a distribution's versioned file its expected name links to, as RHEL's
    `libgcc_s`, refused every start on AlmaLinux 9). This check runs inside
    the starting process: it refuses a start given such code openly, not
    one that hides it (`KNOWN_LIMITATIONS.md`). Tests
    `every_unit_unsets_every_loader_variable`,
    `every_unit_denies_writable_and_executable_memory`,
    `a_start_with_a_loader_variable_refuses_itself_before_the_load_and_signs_it`,
    `a_start_that_finds_anything_of_its_own_refuses_itself`,
    `a_start_that_refused_itself_is_recorded_for_the_agent_to_sign`,
    `a_preloaded_library_anywhere_is_foreign`,
    `executable_memory_no_file_backs_is_foreign`,
    `a_genuine_alma_start_maps_its_versioned_libgcc_s_by_identity`,
    `every_supported_library_layout_is_a_genuine_start`,
    `a_file_no_expected_name_resolves_to_is_foreign`, and the ratchets
    `start_check::a_start_maps_only_the_libraries_the_release_gate_allows`,
    `every_transient_unit_the_product_starts_unsets_the_loader_variables`,
    `both_daemons_check_themselves_before_they_take_their_role`.
  - The bookkeeping (a key certified, a watchdog life's first row, a
    signed shutdown's or a window's release, a unit's clean restart) is
    signed under the audit op `witness`, never as an `integrity_drift`; a
    vacancy outside a window, a successor that is not its unit's clean
    restart, a held start and a cut chain are High. Test
    `a_vacancy_or_a_foreign_successor_is_a_row_and_the_bookkeeping_a_note`,
    `the_witness_records_are_high_and_its_bookkeeping_is_not`.
  - The agent unit's cgroup the integrity round compares with is
    `northnarrow.slice`'s (the review of #582, F5: it still named
    `system.slice`, so NN-AUD-113's limits check and the pin lock made
    again when the unit started without it never ran). Test
    `the_agent_unit_cgroup_is_the_shipped_unit_s_slice_and_name`.
  - The privileged suites: the guard tests remove the enforce-mode agent's
    pins inside a trusted-installer window opened before its signed stop
    (a restore agent started by a test is not its unit's restart); the
    agent and watchdog fixtures pass `--witness-dir`; new
    `the_watchdog_signs_the_agent_s_vacancy_and_its_successor`.
  - KNOWN_LIMITATIONS: the vacated-role item says what is recorded, by
    whom, and what is not yet guaranteed.
  - **The re-check of #582** (fix round 2):
    - `MemoryDenyWriteExecute=` off is read as systemd reads a boolean
      (any case; `n`, `No`, `FALSE`, an empty reset): a harmful drop-in in
      every spelling (N0). The agent's start reads both units'
      `MemoryDenyWriteExecute` from systemd's copy and signs a degradation
      when it is off (`units_mdwe`). The mini-hunt: a condition's booleans
      (`ConditionFirstBoot=`, `ConditionVirtualization=`) and the agent's
      own switches in a drop-in (`NN_NET_CONNECT_DENY=No` turns it off,
      as the agent's parser reads it) are read the same way. Tests
      `memory_deny_write_execute_off_is_judged_as_systemd_parses_it`,
      `the_hosts_tuning_and_conditions_are_judged_on_their_merits`.
    - The kernel's record of the roles' exits is frozen by the agent's load
      (`BPF_MAP_FREEZE`; N1: `BPF_F_RDONLY` was the creating descriptor's
      flag, not the map's, so the family's handles could write it), and
      read only when frozen: a map not frozen is not known, the High paths
      apply, signed (`role_marks`). Tests
      `the_kernel_marks_each_vacancy_in_maps_the_agent_s_load_freezes`,
      `a_map_is_read_as_frozen_only_when_its_fdinfo_says_so`.
    - The respawn gate holds nothing inside a signed trusted-installer
      window (the guide's `systemctl edit` and restart), and what the host
      is then becomes its reference, signed (`respawn_gate_reference_moved`,
      a note); never otherwise (N2). Test
      `the_gate_holds_nothing_inside_a_signed_window_and_adopts_the_host`.
    - The gate reads systemd's copy of the agent's unit too — its loaded
      drop-ins, environment, unset variables, commands and memory
      protection — and holds on a drop-in it loaded that is no longer on
      disk or was not loaded at the watchdog's start, or on a change; it
      judges each library a preload list names, and holds when one became
      loadable or changed (N3). A successor that had started before the
      gate's judgement, outside a window, is recorded as the role taken by
      a start the watchdog did not make (`role_taken_by_another_start`,
      High), with the host read after it. Tests
      `systemd_s_copy_of_the_agent_s_unit_is_judged_before_a_start`,
      `a_library_the_preload_list_names_that_became_loadable_holds`,
      `arrays_and_structures_are_read`,
      `systemd_s_copy_of_a_unit_is_read_for_what_its_start_runs`.
    - A library a package upgrade replaced since a running process mapped
      it ("(deleted)") is judged by identity, never foreign on that alone:
      the judge's own copy is expected; another is signed
      `role_successor_unconfirmed` / `watchdog_successor_unconfirmed`
      (High), the successor still registered (N4). Tests
      `a_library_replaced_since_it_was_mapped_is_judged_by_identity`,
      `a_successor_with_an_unconfirmed_library_is_given_and_high`.
    - Marks or maps a start cannot read are judged and recorded, never
      skipped silently (N5): the watchdog's record for the agent to sign,
      the agent's degradation; a file of one role's alone keeps its plain
      protection when its role registration fails (`role_write_inodes`).
    - The witness chain: a torn append of the watchdog's own is cut back
      and said `witness_chain_torn` (a note), never a cut; the chain
      rotates within a watchdog's life before it passes what is read, and
      the agent's import continues through the rotated chain; each cut is
      set aside under a name of its own; a cut row not written is written
      before the next (N6). Tests
      `a_torn_append_of_the_watchdog_s_own_is_repaired_and_said_torn`,
      `a_full_chain_rotates_within_a_life_and_cuts_keep_their_own_names`.
    - Inside a window only a clean stop (exit status 0 or SIGTERM, or the
      stop cut at its deadline: exit status 75, re-check 7) is the
      operator's, as the kernel marked the exit — at a vacancy the watchdog
      sees and at one its start finds (systemd's record of the exit); a
      signed stop counts for the gap only when signed this boot (N8). Tests
      `inside_a_window_only_a_clean_stop_is_the_operator_s`,
      `only_a_certified_release_as_the_chain_s_last_row_is_a_signed_stop`.
    - The units' and KNOWN_LIMITATIONS' claims on memory protection and on
      the chain's own record corrected (N7).
  - **#582's KVM suites** (fix round 4, the tests only): the unit-restart
    test reads `ROLE_TGIDS` and `ROLE_MARKS` through a read-only descriptor
    (while the guard enforces it refuses `bpftool`'s read-write one even
    inside a window); the witness test waits for the successor's row (signed
    once that start is over) and matches the import's kinds whole — its
    watchdog, the test's and not its unit's restart, is
    `watchdog_successor_foreign` to the agent, its key never certified, its
    rows `witness_row_uncertified`. Test
    `enforce_mode_tests_read_maps_read_only_and_match_whole_kinds`.
  - **The agent's start signs its verdict on the watchdog it finds** (fix
    round 5, from the same KVM suites): the watchdog refresh got the signed
    audit log a few milliseconds after its first round, which at the
    agent's start judges the watchdog it finds — a watchdog not its unit's
    restart found there was only logged (`watchdog_successor_foreign`),
    never signed, and not again (once per pid). The refresh now has the log
    from its spawn, after the attest phase opened it. Test
    `the_watchdog_refresh_signs_from_its_first_round`; the privileged
    `the_watchdog_signs_the_agent_s_vacancy_and_its_successor` asserts the
    signed verdict.
  - **A worker's OOM kill no longer strands the agent's unit** (fix round
    6, from the lab on 5.15 and 7.0). Both units now set
    `OOMPolicy=continue`. The kernel's OOM killer takes an agent worker
    first (`oom_score_adj` 1000). Under systemd's default (`stop`) that kill
    made systemd stop the whole unit. The task_kill hook refused the stop,
    so the unit was left `failed` with the agent still running and no main
    PID, and every later start failed (`resources`). systemd also failed
    the unit before it reaped an OOM-killed agent, so the watchdog signed
    the vacancy's cause as "not known". Now the agent's OOM kill is recorded
    as its exit (`signal 9`). The watchdog notes the `oom_kill` count of
    `northnarrow.slice`, read at the agent's registration and at its exit,
    when it rose (re-check 7: as a count, not as the cause). A drop-in that
    sets `OOMPolicy=stop` is judged harmful, like `kill`. Tests
    `an_oom_kill_of_one_process_leaves_both_units_running`,
    `an_oom_kill_recorded_as_signal_9_notes_the_slice_s_count` and
    `an_oom_policy_that_stops_or_kills_our_units_is_harmful`.
  - **Re-check 7 (fix round 7).**
    - **The operator's stop cut at its deadline inside a window is a
      note.** On a loaded host the operator's stop or restart in a signed
      window can overrun the stop's 2 s (the workers' stop alone waits up
      to 2 s): the agent exits 75 and signs `stop_deadline` (lot 288). That
      exit inside a window is now the operator's stop
      (`role_released_in_window`), its row naming the cut; outside a
      window it stays `role_vacated` (High). Test
      `a_stop_cut_at_its_deadline_inside_a_window_is_the_operator_s`.
    - **The OOM wording says only what is known.** The slice's `oom_kill`
      count also counts the workers (the OOM killer's first pick), so a
      SIGKILL of the agent after a worker's OOM kill (a write to
      `cgroup.kill`) was signed as the OOM killer's. The row now keeps the
      recorded cause, says the cause is not known and notes the count;
      only for the wait's `signal 9` and systemd's `Result=signal` one,
      never for systemd's own SIGKILL (`Result=timeout`, `watchdog`).
      systemd's `Result=oom-kill` is named as the unit's (the agent or
      another of its processes). Test
      `a_slice_oom_count_never_names_the_oom_killer_as_the_agent_s`.
- Lot 373 (the rc7 soaks): six false positives of the host's own routine
  judged by identity (`UPGRADE_NOTES_WAVE4.md` §60).
  - **The agent's own runtime files.** After every boot the agent's sweep
    re-creates `/run/northnarrow/pause.flag` and `unload.signal`. It now
    hands the FIM drain the inode it made and the hash of what it wrote
    before watching it. Lot 370's look had judged them created by an
    unknown writer: `NN-L-FIM-024` Critical, COMBAT locked, "would isolate
    the host", at every boot.
  - **Writer unknown.** A creation no kernel record reported is never
    Critical or COMBAT on that alone. A bait holding its own content is
    High, "writer unknown"; any other content stays Critical. Tests
    `the_agent_s_own_runtime_bait_is_no_creation_by_an_unknown_writer`,
    `fim024_an_unknown_writer_s_own_bait_is_high_never_combat`,
    `an_unknown_writer_s_bait_is_read_for_its_own_content`.
  - **A read-only BPF listing.** `sudo bpftool prog show` by the packaged
    bpftool, run by root, with a listing command line is still refused.
    It is now `NN-L-AT-001` Low with no posture; it was High, ENGAGED. A
    dump, update, pin or detach, ctypes or a copy stays High. Tests
    `a_root_listing_by_the_packaged_bpftool_is_told_from_a_handle_grab`,
    `a_refused_handle_is_marked_a_bpftool_listing_only_when_proven`,
    `a_proven_bpftool_listing_raises_no_posture`. In observe mode, where
    the kernel lets the handles through, the same proof makes them one
    `NN-L-BPF-002` Low record per bpftool process (it was High ×100 at
    every boot in the lot's lab). Tests
    `a_proven_bpftool_listing_is_one_low_record`,
    `a_foreign_handle_is_marked_a_bpftool_listing_only_when_proven`,
    `a_raw_record_cannot_claim_a_bpftool_listing`.
  - **Shutdown writes.** The FIM record of a write seen at close carries
    the writer's image (device, inode) and cgroup id from its write.
    rsyslogd's last flush (`NN-L-FIM-005`) and `systemd-update-utmp`'s
    record (`NN-L-FIM-019`) are judged on them once the writer has exited.
    Tests `a_gone_writer_s_image_is_named_by_the_kernel_s_identity`,
    `a_shutdown_record_of_the_packaged_utmp_is_kept_by_the_kernel_s_facts`.
  - **Package setcap.** A maintainer script's `setcap` of a narrow
    capability (`cap_net_raw`, `cap_net_admin`, `cap_net_bind_service`,
    `cap_sys_nice`, …) on its own package's files, in the live transaction,
    is `R012` Low; a merged `/usr`'s other spelling (`/bin/ping`) is
    matched by inode. Any grant beyond the narrow set (a capability
    equivalent to root, `=ep`) stays High there, and `NN-L-FIM-025`
    records it High (kept) instead of Low: the `.list` is the package's own
    root script's to append to (the review of #580). Tests `a_postinst_setcap_on_its_own_package_s_file_is_low`,
    `a_postinst_setcap_of_a_root_equivalent_capability_stays_high`,
    `a_postinst_setcap_through_a_merged_usr_is_the_package_s_file`,
    `fim025_a_root_equivalent_grant_in_a_package_transaction_stays_high`,
    `root_equivalent_capabilities_are_never_lowered_by_a_package`.
  - **NTP.** systemd-timesyncd, chronyd and ntpd polling UDP 123 as their
    service accounts, by image identity, in their unit's cgroup, started
    there and never injected, are no `NN-L-NET-013` beacon. Test
    `the_system_s_ntp_client_polling_udp_123_is_no_beacon`.
  - **One writer is one image** (the review of #580). The FIM marker's
    "one writer" also compares the writer's image at each write, so a
    rewrite made before an exec of the packaged `systemd-update-utmp`
    is not folded into its append; the cgroup walk reads every level (a
    user manager's units) and a directory it cannot read keeps the High.
    Tests `an_exec_between_two_writes_is_another_writer`,
    `a_removed_cgroup_is_found_gone_below_a_user_manager_s_units`.
  - **A racy R011.** A module tool gone before the exec pump read it finds
    its package manager from its parent, and the High says which fact was
    missing. Tests
    `a_tool_gone_before_the_read_finds_its_package_manager_from_its_parent`,
    `a_missing_transaction_fact_is_named_in_r011_s_record`.
- Lot 372 (the rc7 soak on Ubuntu 26.04): a person's `go test` and `go run`
  on Go 1.21 and later are R001's (R003's) Low record again, as lot 369
  meant (`UPGRADE_NOTES_WAVE4.md` §59).
  - **A cut link argv names its output in `go`'s own shape.** Since Go 1.21
    `go` passes its linker `-X=runtime.godebugDefault=…`, every GODEBUG
    changed since the main module's `go` line (524 bytes for a `go 1.18`
    module on Go 1.26, 350 on Go 1.24), so the link's argv is longer than the sensor keeps and came cut; lot 369 read the output of a whole
    argv only, noted no link, and the test binary and the program were
    R001 High (a would-have kill in ENGAGED). A cut argv now names the
    output only in the `go` command's own shape (`link -o <target>
    -importcfg …`, no other output option among the arguments kept, no
    last one a cut may have made of one); every other fact of lot 369's
    identity is unchanged. Not Go 1.24's executable cache: a cached `go
    run` program runs from `GOCACHE` itself, and test binaries are not
    cached. Tests `go_test_and_go_run_with_a_cut_link_argv_are_recorded_low`,
    `a_cut_link_argv_outside_go_s_own_shape_stays_judged`,
    `a_cut_link_argv_names_its_output_only_in_the_go_command_s_shape`.
- Lot 370 (the pre-alpha's final review, Phase 10, and a cross-model
  check): what the records say is what happened, and the moments a root
  could choose are recorded (`UPGRADE_NOTES_WAVE4.md` §58).
  - **A would-have is its own outcome.** Under the no-enforcement gate
    (the `alpha` profile, `--detect-only`) COMBAT's NEUTRALIZE kills and
    quarantines nothing; its signed `combat_outcome` read `success`, "N
    contained", and the journal "threat NEUTRALIZED and verified
    contained". It is now `would_have: detect-only: would have contained
    N …`, each offender `contained: false`, `would_have: true`; ISOLATE's
    is `would_have` too; the copy-on-first-write guard is not told of a
    containment; the journal and `nn-admin status` (the COMBAT stage line)
    say detect-only; a rule response's journal line reads `NOT EXECUTED
    (detect-only: would have)`. A ratchet keeps a would-have out of every
    "done" pattern. Tests `detect_only_neutralize_signs_a_would_have_not_a_success`,
    `detect_only_isolate_signs_a_would_have`,
    `no_combat_outcome_is_a_success_with_a_held_action`,
    `detect_only_neutralize_contains_nothing_and_says_would_have`,
    `a_would_have_outcome_is_signed_as_one`,
    `xtask/tests/would_have_outcomes.rs`.
  - **A file of the FIM watch list created after the start is an event.**
    `/etc/ld.so.preload` (NN-L-FIM-022) and root's `authorized_keys`
    (NN-L-FIM-004), absent on most hosts, were watched from their creation
    on, the creation itself unreported. The nearest directory there is
    watched for that path's creation alone: the record names the writer
    and is judged as a change; a file found with no record is an event at
    the next look, its writer unknown. An ordinary file created in `/etc`
    is no event. Tests
    `ld_so_preload_created_after_the_start_is_fim_022_with_its_writer`,
    `root_authorized_keys_created_after_the_start_is_fim_004`.
  - **The module judge trusts a live package transaction only.** A module
    file written since boot is trusted when its write came from a package
    manager's lineage whose package manager was not stopped or traced at
    the write, the writer free of
    injected code, and that
    package manager held its lock at the write (dpkg's, apt's front end,
    rpm's) — read in the kernel at the write: a new observer
    (`module_lock_observe`, on `file_lock`) keeps the package managers'
    write locks (`MODULE_PKG_LOCKERS`, pinned with the history), so a
    `dpkg -i` shorter than any poll is still a transaction. Without that
    observer (a signed observe failure) the agent samples the locks. Every
    trusted load is recorded by R018, Low, with why. Two new kernel offsets
    (`task_struct.__state`, `start_boottime`, the thread-group leader's);
    the pinned write history names the transaction and pins a third map (a
    new layout: an earlier agent's history is not adopted); its observer
    steps in plain values (5.15's verifier refused the earlier form's read
    of an unwritten stack slot). Tests
    `a_module_write_is_a_transactions_only_while_it_holds_its_lock`,
    `a_short_transactions_module_file_is_trusted_by_its_lock_at_the_write`,
    `a_package_lock_is_held_from_its_write_lock_to_its_release`,
    `the_write_history_names_its_one_live_transaction`,
    `the_ebpf_history_step_is_the_option_step_in_plain_values`,
    `verifier_headroom::the_module_write_history_steps_in_plain_values`,
    `a_trusted_load_is_recorded_low_with_why`.
  - **The agent's role vacated this boot is recorded (since lot 374 by the
    surviving role; see `KNOWN_LIMITATIONS.md`).** The
    agent and the watchdog run with `OOMScoreAdjust=-999` — the host OOM
    killer's last pick, still ended by their own memory cap — written again
    by each at its start (the self-integrity check expects it on every host;
    external audit DEP-005's raise to 0 is gone). A role whose holder exited
    this boot is taken only by a successor started for it (since lot 374:
    its own unit's restart, witnessed by the surviving role), and the
    taking is NN-L-BPF-002 High outside a signed trusted-installer window,
    Low inside one. Tests
    `the_agent_and_the_watchdog_are_the_oom_killer_s_last_pick`,
    `a_role_taken_after_its_holder_exited_is_high`.
  - **Smaller ones.** A program run as the dynamic loader's operand (or
    preloaded by it) is judged by R001–R004 as if executed; a weakening
    variable from the service manager's environment, not the unit, is
    ignored at the start and signed (honoured, as before, when the manager
    cannot be asked); the compare budget spent on runtime copies is signed;
    an archive the retention removes younger than a day is a signed
    degradation. Tests
    `a_program_run_through_the_dynamic_loader_is_judged_as_if_executed`,
    `a_weakening_variable_from_the_service_manager_is_ignored`,
    `an_archive_evicted_young_is_said`.
  - **The review of #578 (fix round 1).**
    - A loader operand named through a link of `/proc` (the process's root
      or working directory, a descriptor) is placed by the file the loader
      maps — the exec pump opens the link in the
      process's own view and finds the file among the process's executable
      mappings (`nn_linux::sensors::loader_files`) — and judged as a direct
      exec of it; not placed, a view's link is R001's record and a
      descriptor's R004's kill (the first were silent). Tests
      `a_loader_operand_through_a_proc_view_link_is_judged_as_a_direct_exec`,
      `a_file_through_a_link_of_proc_is_placed_in_the_process_s_view`,
      `the_pump_places_a_loader_s_files_the_process_maps`.
    - A loader that only lists or checks its program (`--list`, `--verify`,
      `LD_TRACE_LOADED_OBJECTS`, musl's loader as `ldd`, glibc's `ldd`
      script its parent) is recorded Low, never killed; an `--audit`
      library stays judged. Tests
      `a_loader_that_only_lists_is_recorded_low_and_one_that_runs_stays_judged`,
      `the_system_s_ldd_is_a_shell_running_its_script_from_a_system_tree`,
      `the_loader_s_trace_mode_is_read_from_its_environment`.
    - R004: root's runtime copy not compared (the budget spent, every other
      fact holding) is recorded High again, never killed (the first head
      killed it: a container burst); the first of each episode names the
      uid whose share ran out and the second's biggest spender. Tests
      `an_uncompared_runtime_copy_is_recorded_never_killed`,
      `the_first_uncompared_copy_of_an_episode_names_who_spent_the_budget`,
      `a_spent_budget_is_one_episode_per_quiet_minute_and_names_its_spender`.
    - The agent's own successor to a role its holder left is recorded: the
      previous agent's hook wrote its record into a ring nobody read. The
      successor records it at its start from the kernel's facts, High
      outside a window, Low inside. Tests
      `a_role_left_by_its_holder_is_high_outside_a_window_and_low_inside`,
      `a_role_its_holder_left_outside_a_window_is_recorded_high`
      (privileged).
    - The would-have ratchet also forbids a would-have falling unnamed into
      a `_ =>` arm that is done, and a negated `matches!` of the failures
      only; the contain row says `would_have` for a held move.
    - KNOWN_LIMITATIONS: files written in a package manager's lineage are
      Low; a leaking agent outlives the workload where its cap cannot bind;
      the weakening variables are honoured when the manager cannot be
      asked; a root can keep a package transaction open for its modules.
  - Its re-check (fix round 2):
    - A program glibc's loader only lists (`--list`, `LD_TRACE_LOADED_OBJECTS`,
      `ldd`) still has the libraries it names for auditing (`DT_AUDIT`,
      `DT_DEPAUDIT`) loaded and run — its own constructor when it names
      itself. The exec pump reads the program's dynamic section from the
      file the loader maps (unchanged since the process started,
      `nn_linux::sensors::elf_audit`): naming one, the program is judged as
      run; not read in time, Medium, never killed, never "runs no code".
      Round 3 (R2-1): a staged program glibc lists is never Low, even when
      read naming none (the code that ran can make the read false, four
      ways); Medium, never killed. The ELF reader (R2-2) takes only a
      program-header size equal to the class's, with every buffer capped at
      7 KiB, and has a fuzz target (`elf_audit`).
      `--verify` and musl's `ldd` stay Low; musl's loader under
      `LD_TRACE_LOADED_OBJECTS` (which it ignores) is judged as run. Tests
      `a_staged_program_glibc_lists_is_never_low_whatever_the_pump_read`,
      `a_listed_program_s_auditing_libraries_are_read_from_the_file_it_maps`,
      `a_program_naming_a_library_for_auditing_is_told_from_one_naming_none`,
      `the_dynamic_table_is_read_where_the_loader_maps_it`,
      `a_dynamic_section_the_reader_cannot_follow_is_not_known`.
    - A loader operand that reaches a staging directory through a symbolic
      link (`/usr/tmp` → `../var/tmp` on the RHEL family) is also judged
      where the pump finds the file the loader maps. Tests
      `a_loader_operand_through_a_symbolic_link_is_placed_where_the_kernel_finds_it`,
      `a_loader_operand_through_a_symbolic_link_is_judged_where_the_pump_found_it`.
    - The pump's waits for a loader's mapping are root's own and each
      account's share, not one budget for the host. Test
      `the_loaders_waits_are_root_s_own_and_each_account_s_share`.
    - The privileged suites: the guard tests' restore agent starts as a
      service, PID 1's child (since lot 374 the guard tests remove the
      enforce-mode agent's pins in a window instead); the watchdog suite makes
      `/etc/northnarrow` first and establishes the watchdog role's first
      claim for `the_watchdog_s_own_start_is_not_a_foreign_bpf_handle`.
    - Test assertion messages name what they expect instead of printing a
      verdict's text (CodeQL `rust/cleartext-logging`).
    - KNOWN_LIMITATIONS: the successor's record (lot 374: witnessed by the
      surviving role).
- Lot 369 (the pre-alpha soak on rc5, its first hours' false positives):
  each told by identity, the attack shape each rule exists for kept
  (`UPGRADE_NOTES_WAVE4.md` §57).
  - **R004: runc 1.1's sealed clone compared again.** Lot 366 handed the
    exec pump's reads only socket programs' execs: no runtime clone was
    compared, R004 Critical at every container start on Debian 12/13. The
    hand-over is the union of the steps' own gates; `nn-admin status`
    counts the clones (`runtime clones`, JSON `runtime_clones`;
    `PROTOCOL_VERSION` 4). Tests
    `runc_1_1_s_sealed_clone_is_handed_to_the_runtime_compare`,
    `the_runtime_clones_are_appended_last`,
    `the_runtime_clones_are_in_the_status`.
  - **AppImage relaunches.** A FUSE placement by device is no hit after a
    flagged change of the mounts: the table is read again at once, or the
    file unplaced — never the old `/tmp/.mount_*` (a quick relaunch got
    the device of the mount just gone: R001, CHAIN-002/005 Critical). Test
    `a_fuse_device_handed_to_a_new_mount_is_placed_at_its_new_mount_point`.
  - **NN-L-NET-013.** A datagram sent to the sending socket's own bound
    endpoint on loopback (PostgreSQL ≤ 14's statistics) is no beacon; one
    record per program (an interpreter's: per script), destination and
    hour, the folded flows counted. The UDP flow sensor records the
    destination a send names (`sendto()`), on a connected socket too, and
    an `AF_UNSPEC` name as `udp_sendmsg` reads it: a socket connected to
    itself that names a local relay is no longer recorded as sending to
    itself (the review of #576). The DNS sensor reads an `AF_UNSPEC` name
    the same way (v4, from 16 bytes up), so a query to port 53 sent with
    one is seen. Tests
    `net_013_a_socket_sending_to_itself_is_no_beacon`,
    `net_013_records_one_beacon_per_program_destination_and_hour`,
    `net_013_an_interpreter_s_beacons_are_keyed_by_its_script`,
    `net_udp_a_connected_socket_s_named_send_is_recorded_to_the_name`,
    `net_dns_query_sent_with_an_unspec_name_is_seen_by_the_dns_sensor`
    (privileged).
  - **R011.** The module tool's credentials read at the exec; a non-root
    `modprobe` that cannot load a module (no uid 0, no `CAP_SYS_MODULE` in
    PID 1's user namespace) is Low. Tests
    `a_user_s_modprobe_that_cannot_load_a_module_is_low`,
    `the_credentials_of_a_running_exec_are_read_tied_to_it`.
  - **R001/R003: a person's `go test`, `go run`.** What the packaged `go`
    built and then runs — the output its own linker was run to write by
    that `go`, run by it, for a person's account — is Low, never killed.
    What `go` only launches (`-vettool`, `-exec`, `-toolexec`, `go
    generate`, a dropped file) and root's or a service account's build
    output stay judged (the review of #576). Tests
    `go_test_and_go_run_built_by_the_packaged_go_are_recorded_low`,
    `a_program_go_only_launches_from_a_go_build_dir_stays_judged`,
    `a_service_account_s_or_root_s_go_build_output_stays_judged`,
    `the_packaged_go_s_linker_and_its_one_output_are_told`.
  - **Posture: a service's gone writer.** The own-data exemption tells a
    writer gone before its crossing was judged by the cgroup the kernel
    recorded at the write (pgbench's ENGAGED). Test
    `a_service_writer_gone_before_its_crossing_is_judged_is_told_by_its_cgroup`.
  - **Smaller.** NN-L-NET-006 Low for a packaged service daemon on
    loopback (`net_006_a_packaged_service_daemon_on_loopback_is_low`); an
    nsfs mount (`/run/docker/netns/<id>`) is a mount, no degradation
    (`a_namespace_file_bound_by_docker_is_a_mount`); a FIM list path absent
    at the start is watched once it appears (cron installed after the
    agent: NN-L-FIM-007 for the next crontab;
    `a_path_of_the_list_absent_at_the_start_is_watched_once_it_appears`).
- Lot 367 (the pre-alpha self-protection round on five kernels, Phase
  3-bis): four behaviours and their texts (`UPGRADE_NOTES_WAVE4.md` §56).
  - **The agent's memory views refused at their open.** From kernel 6.16
    `mm_access()` lets `CAP_PERFMON` through a read-mode refusal of the
    ptrace hook: on 7.0 root read the agent's `environ`, `maps`, `smaps`,
    `pagemap`, `auxv`. The `file_open` deny refuses their open (and
    `smaps_rollup`, `numa_maps`, a thread's) to the callers the hook
    refuses, through the hook's own two decisions (shared helpers),
    whatever the open's access mode (read-write and write-only included).
    The `ptrace_read` record says "denied in kernel" only for that refused
    open; the hook's own read-mode verdict reads "the hook refused; the
    kernel's outcome not observed"; the hour's dedup keeps the two kinds
    apart. Tests
    `the_memory_views_are_refused_at_their_open_with_the_hooks_decisions`,
    `the_memory_views_are_refused_whatever_the_opens_access_mode`,
    `the_hourly_dedup_keeps_the_two_refusal_kinds_apart`,
    `the_memory_views_are_named_exactly`,
    `a_hook_refusal_never_claims_the_kernel_denied`,
    `a_memory_view_refused_at_its_open_is_told_apart_from_the_hooks_verdict`.
  - **snapd's own units Low.** A snap install's mount units (written by
    snapd re-executed from the snapd snap) were 4–8 `NN-L-FIM-009` High
    records; written by the host's snapd (the package's binary or the
    snapd/core snap's, the host's file, root, in its run, the process
    `snapd.service` started, in its cgroup with clean lot 277/281 marks)
    they are Low. Another writer of those names, a file at a snapd path run
    outside the unit, or snapd writing another unit, keep the rule's
    verdict. Tests
    `the_host_s_snapd_writing_its_own_units_is_low_and_nothing_else_is`,
    `a_root_made_snapd_revision_path_keeps_high`,
    `snapds_identity_is_snapd_services_process_with_clean_marks`,
    `snapds_own_unit_files_by_name`, `snapds_images_by_path`.
  - **A lost pin lock in `nn-admin status`.** A degradation while the
    integrity round cannot make the lock again, withdrawn once it is in
    place. Tests
    `the_status_shows_the_lock_not_in_place_until_a_round_finds_it`,
    `a_pin_lock_not_in_place_is_in_the_status_until_it_is_in_place`.
  - **A refused `--watchdog-exe` signed.** The start refused through the
    boot refusal (`refused_by: watchdog_exe`), and `nn-admin status` names
    the cause of a refused last start when the agent cannot be reached,
    with its row's signature and its link in the chain at the log's end.
    Tests `every_refusal_is_signed_and_the_pre_load_ones_refuse_before_it`,
    `status_names_the_cause_of_a_refused_last_start`,
    `status_says_whether_the_refused_start_row_is_in_the_chain`.
  - **Texts:** the anti-tamper suite's C14/C26 (refused by the mount
    guard), C04b–d; the physical-memory limit on a host without lockdown
    `confidentiality` (`KNOWN_LIMITATIONS.md`, §3.1 of the install guide).
- Lot 365 (an external tester's run of the alpha on Debian 12): two of
  the findings, and a false host-check warning (`UPGRADE_NOTES_WAVE4.md`
  §54).
  - **Release binaries for glibc 2.34.** The release's `package` job runs
    on `ubuntu-22.04`, the oldest image GitHub offers (was `ubuntu-24.04`, glibc 2.39): linked there, the
    agent, the watchdog and `nn-admin` recorded a weak need of
    `GLIBC_2.39` (Rust's standard library probes `pidfd_spawnp` and
    `pidfd_getpid`), and every start on Ubuntu 22.04 and Debian 12 printed
    `weak version 'GLIBC_2.39' not found`. A new step checks every ELF
    file of the tarball, the `.deb` and the `.rpm`
    (`deploy/release/glibc-baseline.sh check`): no glibc symbol version
    above 2.34 (AlmaLinux/RHEL 9, the packages' floor), weak needs included, and no shared library but glibc's and
    `libgcc_s`; its selftest first builds a strong and a weak need of
    `GLIBC_2.39` and proves both refused. The tester's CI artefact fails
    it. Still a GitHub-hosted image: the provenance attestation and its
    `--deny-self-hosted-runners` check are unchanged. Ratchets
    `the_release_is_built_and_checked_on_the_glibc_baseline` and
    `glibc_baseline_check_refuses_a_binary_that_needs_above_2_34`.
  - **`nn-admin` exit 17: permission denied.** A command that talks to the
    agent and is refused (`EACCES`, `EPERM`) its socket, key or agent id
    file exits 17 with the step that met it and "run it with sudo … this
    does not mean the agent is stopped" (was exit 5, the code of an agent
    that is not running). One helper for every command
    (`exit_from_request_error`); the output matrix has a
    `sock.<verb>.permission-denied` case for each of its socket verbs (not
    run as root). Named tests:
    `status_without_root_on_a_running_agent_says_sudo_not_stopped`,
    `status_with_no_agent_is_still_exit_5`,
    `a_key_this_user_may_not_read_is_exit_17_not_5`, and the helper's
    `permission_tests`.
  - **`nn-admin chain verify` without root** (the mini-hunt's variant): a
    chain this user may not open (the state directory is root's) was
    `BROKEN`, exit 8, "evidence missing or altered" — a false alarm; now
    exit 17 with the sudo advice. As root a refused read stays `BROKEN`.
    Matrix case `chain.a-chain-this-user-may-not-read`.
  - **`nn-admin host-check`: the agent's pin lock is no second bpffs.**
    Since lot 359 every host with the agent warned "bpffs mounted 2×": the
    pin directory's lock is a bpffs mount. It is recognised by what it is,
    never by its path — the self-bind of `/sys/fs/bpf/northnarrow`,
    private and unbindable, the child of the whole bpffs at `/sys/fs/bpf`
    (`pin_lock::state_in`), or a lock stacked on it — and named in the
    check's line, not counted. A bpffs at that path that is not the lock,
    the lock shared or bindable, a mount over it, and any other bpffs
    still warn. Named test `the_agent_s_pin_lock_is_not_a_second_bpffs`.
- Lot 364 (pre-alpha Phase 9, part 2): **documentation truth and the
  tester kit**. No code of the agent changes.
  - **`KNOWN_LIMITATIONS.md`, final for the alpha**: built from the
    pre-alpha's residual list and the phase reports, every accepted
    residual written as behaviour (what happens, what is signed), never
    as a way around it, and every item ends with its evidence — a test, a
    lab script, a golden case, a CHANGELOG lot or a named internal check.
    New items: the signing is not forward-secure (a stolen key rewrites
    the past; test
    `a_history_rewritten_with_the_agent_key_verifies_only_a_kept_head_tells`);
    the pin lock's four residuals, each signed (`mount_setattr(2)`, a raw
    namespace's copy, the units' namespaces, a namespace that was a peer
    before the lock); the verifier margin on 5.15 and 6.1 and the signed
    degradation when a mount-guard program is refused; a file system that
    does not answer can delay exec records, signed by the sensor
    self-test; a long suspend can make a record name an earlier program;
    run the agent only through its units; `nn-admin chain verify` saying
    OK with no chains; the release's provenance only from the first tag.
    The remaining walk bounds and lock residuals in the upgrade notes, the trust model, these notes and the capability program are written as behaviour. Ratchet
    `xtask/tests/known_limitations.rs`: every item names evidence, and
    every backticked word of the evidence is a test (by name or by path),
    a file or a golden case that exists, every lot (any case) is in the
    CHANGELOG and every phase is a known one, so a dead citation beside a
    live one fails too.
  - **`ALPHA_TESTER_GUIDE.md`** (replaces `TESTING_THE_ALPHA.md`): for a
    reader with no context — who the alpha is for, install and verify
    (what `install.sh` needs to accept a release: an attestation verifier,
    or the signed `SHA256SUMS`; the `.deb`'s own check; what can and
    cannot be verified before the release is tagged), what observe-only
    means, eight harmless scenarios each with the
    record to expect (run as written on Ubuntu 24.04 under `alpha`: eight
    of eight drew it; the blocked-address scenario expects
    `NN-L-NET-001_OutboundToBlockedIp`, the documentation range being in
    the shipped blocklist, not NET-028 as the draft said), how to read
    `nn-admin status` (with `sudo`; `decision delay` is no loss; which
    `host-check` warnings are worth a report), diagnostics gathered with
    the host name and domain, the user name (as a whole word), the
    machine id, the boot id and IP and MAC addresses replaced, how to
    report, what the uninstall removes. Issue forms in
    `.github/ISSUE_TEMPLATE` (bug report, false positive, detection gap;
    a vulnerability goes to private reporting); their labels `alpha`,
    `false-positive` and `detection-gap` exist on the repository.
    Corrected after an outside tester's run on Debian 12: netcat is not
    installed there (`netcat-openbsd`), and a scenario without it is no
    detection gap.
    The ratchet checks each scenario's rule and severity against the
    catalogue and the forms against the guide.
  - **The export to a real receiver**: `export-guest.sh` phase `interop`
    sends the same sink to a receiver that is not ours (rsyslog with a TLS
    driver, else OpenSSL's `s_server`); the received records are checked
    against the pinned OCSF 1.9.0 schema on the host
    (`nn_export::schema::received::received_records_match_the_pinned_schema`,
    a no-op without `NN_OCSF_RECEIVED`). Results in `EXPORT.md` §6.1.
  - **README claims with proof**: the sensor self-test sentence was stale
    ("3 of the 16 sources": it sees a live event of 13 and checks the
    attach of 3), and C21 was listed at level 0 (the program has it at 1
    since lot 276). `readme_figures.rs` now also checks the sources, the
    kernel table against the lab workflow's guests, the verified matrix
    and the deny hooks per kernel, the capability levels against the
    program's table, and that every figure of the table of measures is in
    its source or in the program's lot notes.
  - **Design-doc hygiene**: the posture design's §10.5, the ransomware
    design's residuals, the trust model, `UPGRADE_NOTES_WAVE4.md` (§42,
    §43's race, §49, §51's walk), `ALPHA_PROFILE.md` and the program's
    lot notes state limits as behaviour, without thresholds or steps that
    would serve to stay under them. The descriptor race reads "refused,
    signed once per program and caller (repeats coalesced)". Lot 355's
    "a FUSE file never `stat`ed" / "never read through a FUSE mount" is
    withdrawn (`UPGRADE_NOTES_WAVE4.md` §49). The posture design keeps
    that a listed unit is recognised by its name.
- Lot 359 (pre-alpha, the re-check 3 of #567): the **pin directory's
  lock** (`UPGRADE_NOTES_WAVE4.md` §52). A lazy unmount that the guard did not judge
  completely could still take the host's bpffs and the pins (N4). `/sys/fs/bpf/northnarrow` is now bound onto
  itself, private and unbindable, as the child of the host's bpffs, by a
  new step of the agent's unit (`ExecStartPre=-+… --pin-lock`, which
  enters PID 1's mount namespace, before any pin): the kernel never takes, in an unmount's
  propagation, a mount that keeps a child not itself unmounted, and an
  rbind never copies an unbindable mount. Reused at a restart, made again
  at a cold boot.
  - **Guard:** only its maker's two steps pass, in PID 1's namespace (the
    agent's binary as a unit's process; the self-bind judged by the
    kernel's objects, then `MS_UNBINDABLE` on the host's lock); any other
    unmount, move, mount or change of propagation of it, a copy of it that
    reaches the host, or a recursive `MS_SHARED` or `MS_PRIVATE` above it
    in PID 1's namespace (`systemd-shutdown`'s `switch_root()` excepted) is
    refused, signed High (`MG_WHY_LOCK`, operation `MG_OP_PROPAGATE`). The
    review of #569 (F1): the maker's `MS_PRIVATE` step, and a recursive
    `MS_PRIVATE` above the lock, left it bindable without a refusal — the
    step is gone, the change refused. Its re-check (N1): a recursive
    `MS_SHARED` above the lock was refused in any namespace that reaches
    the host's, so a container whose runtime makes its fresh namespace's
    `/` recursively shared (containerd's and CRI-O's `rootfsPropagation:
    rshared` for any Kubernetes `Bidirectional` mount: Cilium, the CSI node
    plugins) failed to start, and so did `unshare -m --propagation shared`;
    judged in PID 1's namespace only now — container runtimes and
    `Bidirectional` mounts work.
  - **Watch:** a start without it signs a degradation (the walk remains;
    in the agent's unit the round then makes it); each integrity round
    signs `pin_lock_missing` / `pin_lock_changed` (High) and makes it again
    (a transient unit, up to three attempts within 30 s, then a back-off
    over the rounds), its result in the record.
  - **Closes** the rbind variants for the pins. **Does not close**, each signed at
    the next integrity round: the lock's flags cleared through
    `mount_setattr(2)` (no LSM hook); a raw namespace's own copy of the
    lock, defended by the guard's walk alone; the units' namespaces, which
    never have the lock (KNOWN_LIMITATIONS.md). Scheduled first after the
    alpha.
  - **Fixed on the way (the fix round's lab, 5.15):** the peer-group walk
    (`common::mount_guard::spread`) carried an `Option` across its loop;
    the BPF back end loaded its never-written `None` payload before the
    tag, and 5.15's verifier refused `sb_mount`. A value and a flag now
    (ratchet `the_mount_walks_carry_no_option_across_a_loop`).
  - **Scripts:** `install.sh` and `uninstall.sh` unmount it before they
    remove the pin root (`rm_pin_root`, inside the window).
  - `/sys/fs/cgroup` stays behind the walk (KNOWN_LIMITATIONS.md).
  - **Fixed on the way (the lab):** the host's `/` was registered by the
    key of its `/proc/1/root` link, not of PID 1's root (`/proc/1/root/`
    read without following): `/` was no point of the mount guard and no
    place under it was held; both are read through the link now.
- Lot 359: the re-check 3's P3s — journald's quiet reads need its lot
  277/281 marks clean; the refused-read dedup carries the caller's cgroup;
  a record the budget drops is not marked seen; the executor's identities
  are written before the fork record attaches; the watchdog's failed
  handles on the pinned maps are a signed degradation
  (`watchdog_pin_handle_failed`).
- Lot 357 (pre-alpha): the **mount guard** — a mount on, over or below the
  paths the agent depends on is refused in PID 1's mount namespace
  (`agent-ebpf/src/mount_guard.rs`, the decision in
  `common::mount_guard`, `UPGRADE_NOTES_WAVE4.md` §51). Lot 353 kept
  finding by-path reads a root FUSE or tmpfs could stall or blind; the
  mount itself is now refused.
  - **Hooks:** `sb_mount` (a new mount, a bind, a move), `move_mount` (the
    new mount API, util-linux 2.39+), `sb_umount`, `sb_pivotroot`, each
    reading the target as the kernel resolved it (the dentry, the mounts
    stacked there, the names up to the file system's root), never the
    caller's string.
  - **Refused, signed High (`FS_OP_MOUNT`, NN-L-AT-001):** a mount on or
    over `/proc`, `/sys`, the cgroup root, `/sys/fs/bpf`, the agent's
    directories, binaries, units and every directory above them; anywhere
    below the agent's directories; below a view unless it is the kernel's
    own pseudo-filesystem at its canonical point (binfmt_misc and its
    autofs, nfsd, xenfs, debugfs, tracefs, securityfs, configfs, fusectl,
    pstore, efivarfs, bpffs, selinuxfs, smackfs, resctrl, a hybrid host's
    cgroup hierarchies — by type, point and what it covers); inside the
    tracefs, debugfs or securityfs; an unmount or
    move of their mounts; an old-API `MS_MOVE`; `pivot_root`.
  - **Propagation:** in another mount namespace, what reaches PID 1's (the
    target's mount a peer of a host mount, or a master of one: a raw
    `unshare(CLONE_NEWNS)`) is judged as in the host's.
  - **`mount_setattr(2)`** (no kernel hook) is signed High by the integrity
    round when a mount that holds the agent's paths changes its options or
    propagation (`mount_attrs_changed`).
  - **Untouched:** every other mount namespace (containers, `unshare -m`,
    units' sandboxes), unprivileged callers, remounts and propagation
    changes, PID 1's unmounts; the signed trusted-installer window lets
    everything through and records what it let through
    (`FS_OP_MOUNT_WINDOW`, Low).
  - **Fail-safe:** a kernel without the hooks or the five new optional
    offsets (`path.mnt`, `vfsmount.mnt_root`, `mount.mnt`, `.mnt_parent`,
    `.mnt_mountpoint`) signs the guard's absence; the start goes on and the
    by-path defences remain. Fail-open slots 29–32.
  - **The review of #567** (§51.1): the mounts held are the mounts
    themselves, by their id (`MOUNT_HELD`; offsets `mount.mnt_id`,
    `.mnt_group_id`): a backup's bind of `/` and a chroot's setup and
    teardown are let through, an unmount the kernel would propagate onto a
    held mount is refused; the agent's and the watchdog's own mount
    namespaces are judged as PID 1's (`MOUNT_GUARD_NS`, dropped at their
    exit by the role watch) and their tables read by the integrity round; a
    fifth hook, `sb_remount`, refuses a reconfigure of a view's super block
    (proc's `subset=pid`, `hidepid`) and a read-only one of a held file
    system (mount(2) and fsconfig alike; the new flags read by an `fentry`
    on `reconfigure_super`, so finalrd's `remount,exec /run` at shutdown
    passes), and a read-only or `noexec` bind remount of a held
    mount is refused; `mount_attrs_changed` compares the super block's
    options; `state_fs_read_only` and `mount_not_canonical` (the mounts
    made before the guard) are signed High; systemd-shutdown and its
    helpers finish a shutdown unjudged; an unmount of the tracefs, debugfs
    or securityfs is recorded (`FS_OP_MOUNT_NOTED`, Low); a clone of a
    subdirectory never passes as the kernel's own mount; only the binaries
    that exist are points (`/usr/local` on NFS); overlay roots' file keys
    reconciled. Fail-open slot 33.
  - **Its re-check** (§51.2): a guarded mount regrouped since the agent's
    last read of the peer groups (`--make-private`, a decoy taking the
    freed number, `--make-shared`) no longer lets a raw namespace's mount
    propagate over a protected path — a group `MOUNT_GROUPS` does not hold
    is walked in the hook (`common::mount_guard::spread`: undecided counts as reaching, refused only on a protected
    point), an unmount there walks the parent's propagation for the mount a
    held one sits under at that place (`HELD_UNDER`, by the parent mount's
    id: a chroot's own sysfs has the host's dentries; undecided, refused
    under a copy of a held mount only), and a propagation
    change through `mount(2)` or
    `move_mount(2)` in a guarded namespace wakes the refresh within a second
    (`MOUNT_GUARD_CONF` slot 4); a read-mode refusal of the ptrace guard on
    the agent's processes (`nsenter`, `systemctl bind` into its namespace)
    is a signed Low record (`FS_OP_PTRACE_READ`, `ptrace_read`, once a
    minute per caller and target, the non-decisive budget, no posture
    trigger); the guard's inode key is one function across the hooks and
    the tests (two btrfs subvolumes are two keys); `systemd-sysext`,
    `confext` and composefs overlays merged at boot are the canonical
    layout at the start; the allow list's out-of-line function is checked
    in the object.
  - **Item 5, on #563's code** (§47.1, what this lot closes): the integrity
    round's overlays, `watchdog.pid`, holds and rejected shutdowns, and the
    `bpf-foreign` write, resolve beneath their directories' anchors
    (`crate::anchored`, bounded); the watchdog's stuck and shutdown markers
    through `*at()` on its run directory opened at its start, on a helper
    thread waited for at most 2 s; `trusted_exe`'s image checks and digest
    (500 ms) and `ran_host_file`'s host file identity (200 ms) on bounded
    readers off the decision thread; the mount guard's own reads of
    `/proc/<pid>/…` and `/proc/1/root/…` beneath the anchored `/proc` root;
    WSL's binfmt `status` lock judged by its identity (source `none`, root
    `/wsl/binfmt-status-lock`, `/run`'s device).
  - **Its re-check 2** (§51.3): an unmount is judged by the subtree it
    takes — a lazy unmount of an rbind copy of `/sys` took the host's
    `/sys/fs/bpf` and `/sys/fs/cgroup` (and their copies in every slave
    namespace: the bpffs's last mount) with no refusal, a raw namespace's
    `umount -l /` the same; `sb_umount` walks the subtree in the kernel's
    order (`common::mount_guard::umount_below`, a bounded walk; offsets
    `mount.mnt_mounts`, `.mnt_child`, slots 152–153), each mount judged as
    the top, a subtree wider than the walk refused in a guarded namespace or
    when a mount read is in a peer group; the read-mode ptrace record skips
    the packaged journald in its units' cgroups (`PTRACE_READ_QUIET`: its
    image and the cgroups of `systemd-journald.service` and
    `systemd-journald@northnarrow.service`, read every 10 s;
    `nn_linux::journald_identity`) and is once an hour per caller image and
    target for every other caller (`PTRACE_READ_SEEN`,
    `common::ptrace_read`), the refusal unchanged, journald's identity
    written before the ptrace guard attaches; `ProcFacts`'s `/proc` root is
    named so the kernel-views ratchet follows it. The agent holds a
    descriptor of every link and program it pins
    (`antitamper_bpf::held`: `pin_link`, `pin_prog`, `pin_fd`; ratchet
    `xtask/tests/held_pins.rs`): the bpffs losing its last mount, or a pin
    removed or hidden, no longer detaches a deny hook while the agent
    runs; the integrity round signs `bpf_pin_vanished` (High) and pins a
    removed one again from the descriptor, in the directory it was pinned
    in.
- Lot 341 (alpha 2/4): the observe-only **`alpha` profile**, and install
  and uninstall as a tester meets them (`docs/operator/ALPHA_PROFILE.md`).
  - **Profile.** `alpha` is one more input of the agent's single
    no-enforcement gate: no kill, no isolation, no quarantine, no exec
    quarantine hold, no exec-policy, connect or exploit-guard refusal of a
    user program; every suppressed response is recorded as `would have:
    <action>` (it read `suppressed (detect-only)`, naming no action; a `Log`
    decision reads `none`). The host's integrity and the agent's
    self-protection stay enforced. The profile
    comes from a signed `profile.local` (overlay kind 18, `config overlay
    set profile`, the only switch of an installed agent, at its next start),
    else the install manifest's `profile` (the installed binary only), else
    `enforcing`.
  - **One resolver.** The gate's inputs (`--detect-only`, the detect-only
    variables, the profile) are read once, at the start
    (`boot::integrity::resolve_gate`): the attach (exec quarantine, exec
    policy) and the capability check each read the flag and the environment
    themselves, so an input added in one place would have left the others
    enforcing. A ratchet (`xtask/tests/alpha_profile.rs`) keeps every reader
    in the resolver and every switch on its value.
  - **The host's integrity and the agent's self-protection are enforced
    under every profile** (the coordinator's decision of 13/11, corrected
    after the review of #550, which showed the "host-wide" denies were
    self-protection in disguise): a foreign BPF load of the nine refused
    types (`bpftrace`, BCC, another EDR: `bpf_send_signal` kills the agent
    past `task_kill`), an untrusted kernel module, a kexec image, the sysctl
    guard and its put-back (`kernel.ftrace_enabled=0` silences every deny
    hook's trampoline), a `cgroup/sysctl` program on the root cgroup, the
    kprobes and lockdown switches, a cgroup v1 move or freeze and a ptrace
    of PID 1 are refused under `alpha` as under `enforcing`, besides the
    denies on the agent's processes, files, cgroup and BPF objects. No
    switch of the profile reaches them; a ratchet
    (`xtask/tests/deny_routes.rs`) lists every deny site of the eBPF object
    as self-protection with its reason or as a gated response path, and
    fails when a self-protection site, or a function of the object it calls
    at any depth, names a switch of the gate (the review's planted helper
    is one of its cases); `deploy/lab/malsim/host-deny-check.sh`
    (`nn-lab.sh host-deny-check`) measures it on a guest.
  - **`install.sh --allow-bpf-tools` / `--allow-bpf-loader <path>`**: for a
    tester who runs bpftrace or BCC, signed `bpf-loader-allow` lines (this
    host's bpftrace and the interpreter of BCC's tools, or the given
    executable; the tracing types) applied through the started agent with
    the install's key; the summary says which loaders may load, and that any
    root process running them may.
  - **An unsigned downgrade is signed**: an `alpha` start right after a run
    that enforced, with no signed `profile.local` asking for it (a deleted
    overlay, a manifest edited offline), writes an `integrity_drift` of kind
    `profile_downgraded`.
  - **A path that ignored the gate**: the exec quarantine's controller
    killed, at its start and its stop, a process an earlier enforcing run
    owed a kill. It observes now. (The module-load judge, which refused
    untrusted modules under detect-only, keeps refusing them under every
    profile: the host's integrity.)
  - **`install.sh`**: a fresh install records `alpha` (`--profile
    enforcing`), starts the agent then the watchdog and enables both at boot
    (`--no-enable` opts out), checks their health as an upgrade does, and
    ends with a short summary (profile, what stays enforced, whether
    bpftrace and BCC may load, status, records, uninstall, the key to move
    off the host). A host it cannot run on (architecture, init
    system, kernel BTF, a kernel `--btf-check` refuses, the BPF LSM off or
    bpffs not mounted when starting) is refused before any change, with what
    to do. An install keeps its profile; `--profile` never switches one.
    The bootstrap key also carries `telemetry-read` (`nn-admin detections`).
  - **`uninstall.sh`** also works when the agent is wedged (active, its
    socket not answering): both units disabled, the rest finished at the
    next boot by a self-removing one-shot (`northnarrow-uninstall.service`),
    exit 3. Every call to the agent is bounded by `timeout`.
  - **`nn-admin status`** starts with a human summary: posture and profile,
    sensors OK or DEGRADED, today's records by severity, the responses that
    would have run (`StatusResponse.profile`, `records_today`, appended).
  - **Lab**: `nn-lab.sh install` keeps installing an enforcing agent for the
    suites (`--profile enforcing --no-enable`); `NN_LAB_PROFILE=alpha`
    installs as an operator would.

### Security
- Lot 394 (config and docs): the release tag-signing key was rotated
  before the first tag; the new key's fingerprint is
  `SHA256:1CZOQqqS5UoG/DpkH/tj5q4Gq6kYhFLxh2gCBaegaxQ` (ED25519, principal
  `northnarrow-release`, `namespaces="git"`, `.github/allowed_signers`).
  The key of 2026-11-04 (listed under Changed below), whose passphrase was
  lost, is removed, so revoked: no tag was signed with it. xtask's
  `allowed_signers_header_names_the_listed_keys_fingerprints` checks that
  the file's header names the fingerprint of each listed key and of no
  other.
- Lot 366 (pre-alpha): **the exec pumps never wait on a process's files**
  (`UPGRADE_NOTES_WAVE4.md` §55). Every exec's reads (its file, its
  directory, an AppImage's image and daemon, a module tool's script and
  library path, a socket program's image) run on the bounded reader with a
  deadline, never on the pump, and no lock the pumps share is held while a
  file is read; reads are fair between users (one user's unanswered reads
  hold at most one helper, its subordinate ids of `/etc/subuid` counted as
  that user; an id from 65536 up the published ranges give no known user —
  none published, as with the file-open sensor on its tracepoint, an
  unreadable `/etc/subuid`, an owner `/etc/passwd` does not name, an id
  past every range — counts in one unattributed share with a single read,
  so such ids hold each other's reads, never an attributed user's; users,
  the unattributed ids, system accounts — systemd's dynamic users and
  `nobody` among them — and root keep shares of their own, each signed
  once while held); a fact not read in time
  is judged not verified and signed (`exec_reads_unanswered`,
  `exec_readers_held`; slow reads past a budget, `exec_reads_slow`, one
  record per user and window, its total signed when the window ends). Each
  kind of these records keeps its own room in the degradation list, so
  none crowds out another's or any other part's; a degradation note past
  the list's limit is signed at the next flush (it was only counted). A
  file's file system is told by the mount the kernel reached it through,
  against the mount tables: FUSE is never read; network file systems
  mounted by root are read, with the deadline; btrfs subvolumes are read as
  local, and an AppImage image on btrfs is recognised whichever order btrfs
  and the agent started in. An exec of a btrfs subvolume's file (a `/home`
  on btrfs, as Fedora and openSUSE lay it out) is named by its process's
  own `exe` link when that link leads to the exec's file (its text read
  from the agent's descriptor of the very file checked), and a mount made
  just before an exec is placed at once (at most 5 such re-reads of the
  table a second, then its throttle, signed `mount_table_rereads`): an
  AppImage run from such a home
  had its zygote's re-exec named `/proc/self/exe`, and its fork-only
  child's connection judged from `/tmp` (NN-L-NET-008 High; on main too).
  The bounded reader (`state_read::TimedReader`)
  reuses its free helper threads, each free again before its answer is
  handed over.
- Lot 349 (pre-alpha self-protection blockers R001–R003, R090; rc2).
  - **The agent watches its own CPUs (R001).** Root could confine the agent
    to one CPU without touching it: a sibling cgroup put in
    `cpuset.cpus.partition=root` (or `isolated`) takes its CPUs from every
    other cgroup of the parent, the agent's among them, and no hook is
    asked — nothing was recorded (on 6.8 and 7.0; on 5.15 since #557
    enabled `+cpuset` at the root). The kernel-state round (5 s) now reads
    every thread's affinity and the agent's cgroup's `cpuset.cpus.effective`
    against the CPUs it should run on: the online CPUs, less those
    `isolcpus=` isolates, narrowed by systemd's `[Manager] CPUAffinity=`
    (read at the start) and by a slice's `cpuset.cpus` (systemd's
    `AllowedCPUs=` on `northnarrow.slice`, a reservation the drop-in judge
    keeps). A shrink is a signed NN-L-AT-001 `cpu_confined` High naming the
    cause — the partition (and its cgroup), the agent's own cgroup's
    `cpuset.cpus`, a thread's affinity, a move to another cgroup — and the
    degradation `own_cpus` in `nn-admin status` while it holds. A CPU taken
    offline (the round whose online CPUs moved is skipped), a container
    runtime enabling the cpuset controller above the agent, and systemd's
    own `AllowedCPUs=` on the slice record nothing
    (`crates/nn-linux/src/own_cpus.rs`, `deploy/lab/malsim/cpu-confine-check.sh`).
    The review of #558 (F2, F3, F6, F7): a round it cannot judge is no
    longer skipped without end (toggling a CPU each round, or a FUSE file
    bound over the online list, blinded it): it judges against the online
    CPUs of the round and the last, and three rounds in a row it cannot
    judge are a signed `cpu_confined` "could not judge"; its sources are
    files opened at the start (a later bind over them changes nothing) and
    the cgroup files are opened beneath the cgroup root with
    `RESOLVE_NO_XDEV` (a bind over the slice's `cpuset.cpus` no longer
    narrows the expectation); systemd's repeated `CPUAffinity=` merge, and
    the agent unit's own installed `CPUAffinity=` is no confinement; every
    state read is non-blocking, regular files only, bounded (a FIFO or
    `/dev/zero` over one no longer stalls or exhausts the agent).
  - **A window's forbidden BPF load is refused at its later handles (R002,
    6.9 and later).** From 6.9 the content judge reads a load at
    `bpf_prog_load` only, and a trusted-installer window lets a load through
    whatever it calls: a kprobe calling `bpf_send_signal`, or a `syscall`
    program calling `bpf_send_signal_task`, loaded in a window, was taken
    after it by id or through its pin by any root process — and the syscall
    program run — with no refusal and no record (measured on 7.0; before
    6.9 the `bpf_prog` hook refuses every such handle). The load's verdict
    is kept now (`PROG_CONTENT_HELD`, an eBPF map), and a later handle on
    the program, by id or path, outside a window and outside the agent's
    family, is refused (`EPERM`) and signed `bpf_prog_type` naming the call,
    in every mode. A program loaded before the agent started stays as
    before: signed High at the start (the cross-view's baseline, for a
    refused type), its handles not refused on 6.9 and later (named).
  - **…nor run or attached after it through any descriptor (the review of
    #558, F1/F5, every kernel).** The window's loader kept its own
    descriptor (or passed it, or another root took it with `pidfd_getfd`)
    and, after the window, ran the program (`BPF_PROG_RUN`, not even
    observed) or attached it (`PERF_EVENT_IOC_SET_BPF`, silent;
    `BPF_LINK_CREATE`, Medium only) or put it in a prog array. Every run
    and attach of a held program outside a window is refused now and
    signed (`bpf_held_use`, High: `BPF_PROG_RUN`, `BPF_PROG_ATTACH`,
    `BPF_LINK_CREATE`, `BPF_LINK_UPDATE`, `BPF_RAW_TRACEPOINT_OPEN`, a
    prog array's update in the `bpf` hook; the perf ioctl in `file_ioctl`),
    whatever the descriptor; the window's load itself is signed
    (`bpf_held_load`, High, not refused), before 6.9 too. The held set is
    pinned, emptied of freed ids each kernel-state round, and full it
    refuses the window's load (fail closed). Open, named: what the window
    itself attached, some attachments, a rare unrecorded use (each refused use signed), programs loaded before the agent.
    Its re-check: a prog array's value the hook cannot read (a page not
    resident, `bpf_sys_bpf`'s kernel pointer) is read through the kernel
    path next and, unread, refused and signed (fail closed: it was let
    through, and a clean program's tail call ran the held one); once no
    window is open, each held program still loaded is signed High
    (`bpf_held_load`, "still loaded after the window"); the kernel-state
    round's path reads wait at most 2 s (a FUSE file bound over one
    stalled the whole round), a stall making the CPU watch's round
    unjudged (three in a row signed). Named: the window is the host's,
    not the installer's (P1 after the alpha), a rare unrecorded use (P2), a `struct_ops` map read as a program and the CPU watch's sources
    trusted by filesystem type (P3).
  - **A copy of `/etc` mounted over `/etc` (R003): measured, unchanged.**
    The integrity round signs it today (`integrity_drift`
    `mount_over_protected`, naming the mount and every protected path it
    hides) on Ubuntu 24.04 and 26.04; no new hook.
  - **No test feature in a release (R090).** A ratchet resolves the release
    build's feature set (`cargo build --workspace --release`, what
    `cargo xtask build --release` runs in release.yml; normal and build
    edges only) and fails on any test-only feature (`test-util` of any
    crate, `test-privileged`, `debug-trigger`, the demos, `schema-check`) or
    a `test`/`debug`/`demo`/`mock` feature of any crate; every feature a
    member declares must be classified. The agent's `--build-features`
    now also names the test features its linked crates were compiled with
    (`nn-core/test-util`, `nn-linux/test-util`: only a `cargo test` build
    has them), so release.yml's check of every artefact (`none`) refuses a
    shipped binary built with one.
- Lot 345: hardening of the allowed BPF loaders before the alpha tag (the
  re-check of #550).
  - **The content judge.** A loader the signed per-loader opt-out names
    (`install.sh --allow-bpf-tools`: python3, so any root Python script;
    bpftrace) is still refused an fmod_ret (`BPF_MODIFY_RETURN`, read at
    byte 68 of the kernel's copy of the attr: it overrides any `security_*`
    function's return) and a program calling `bpf_send_signal`,
    `bpf_send_signal_thread`, `bpf_probe_write_user`, `bpf_override_return`
    or the `bpf_send_signal_task` kfunc. From 6.9 at `bpf_prog_load` on the
    kernel's copy of the instructions (no id given); before 6.9 at
    `bpf_prog` once verified, on every foreign handle, against targets the
    hook calibrates from two of the agent's own programs (kallsyms is hidden
    from the agent's unit), and `bpf_probe_write_user` at the verifier's
    `locked_down` question. The scan is four global BPF functions (32 ×
    32 × 32 × 32 instructions, each verified once), one lookup of the
    instruction's call key in a frozen map each (5.15's verifier processed
    950,584 instructions for a first shape, 12,328 for this one); a longer
    or unreadable program is refused. Each refusal is a signed
    `bpf_prog_type` naming the helper.
  - **F8 profile to profile.** `agent_boot` signs the profile and its
    source; the `profile_downgraded` alarm compares the previous boot's
    profile (an observing boot in between no longer launders it) and is a
    degradation in `nn-admin status`.
  - **install.sh**: the policy's edges (a narrower existing line widened, a
    missing final newline, no signing over an unverified policy, a script
    warned about); `--help` and the summary say what `--allow-bpf-tools`
    opens.
  - **The `deny_routes` ratchet** follows macros, function pointers and
    bare function names, and forbids a gate switch's name outside a function
    of its own file (a re-export, a macro): the three plants of the
    re-check's probe now fail it.
  - **The review of #553.** F1: the signalling kfuncs
    (`bpf_send_signal_task`, 6.13+; `bpf_task_work_schedule_signal` /
    `_resume`, 6.18+) are refused at `bpf_prog_load` in a foreign load of
    EVERY type — a `syscall` program run with `BPF_PROG_RUN`, XDP, tc: any
    root process killed the agent and its watchdog this way on 6.13+ (lab:
    Ubuntu 26.04, 7.0). F2: the `profile_downgraded` alarm is kept at every
    start until a signed `profile.local` runs or a signed `config overlay
    set profile` acknowledges it (a second reboot laundered it). F3: the
    ratchet strips any visibility and attributes, and a `static`/`const`
    initialized by a bare path is an alias whatever its type. F4: the
    `locked_down` guard is attached before the calibration, and an unarmed
    judge suspends every `bpf-loader-allow` line (fail closed). F5: the
    calibration takes exactly its programs' calls; `install.sh` signs no
    policy with a line opening `lsm`, `struct_ops` or `ext`.
- Lot 332: verifier headroom on every kernel, for alpha testers' kernels the
  lab has not seen.
  - **`verifier-check` measures every program and gates it.** The count
    the verifier processed to accept each program the agent needs:
    `bpf_prog_info.verified_insns` from 5.16, on 5.15 the same counter
    read by a kprobe event (`check_max_stack_depth`) in a tracing instance
    of its own. Above 900,000 of the million, or unmeasured, the kernel
    fails; the report lists the ten highest. The nightly lab runs it on
    its five guests, a failing step with the verdict line as its error
    (`lab-vm.yml`, the gate summary's `verifier-check` step).
  - **The file-open sensor is three global functions.**
    `fim_file_open_sensor` was at 821,228 on 5.15, 765k in its own body
    (the sensor inline, verified again for every state the FIM watch
    left): `nn_open_class`, `nn_open_count_write`, `nn_open_observe`,
    called in turn, the same work in the same order (the write count
    before the leaf's names, which have no effect of their own) — 144,600
    on 5.15. A ratchet keeps every global function to `u64` arguments and
    the sensor's work past the watch in them.
  - **The shares' key is no longer the login uid** (the re-check 2 of
    #547, G5). The quarantine's candidates and the FIM buffers were
    counted per login uid, which a task without one — a service, a
    container under a root daemon — sets to any value without a
    privilege, one share per child. The key is now the uid in the initial
    user namespace, and in a user namespace the account that made its
    outermost ancestor, or that namespace when root made it (one share
    per system container).
  - **A user's subordinate uids are its share** (the review of #551, F1).
    A user with an `/etc/subuid` range can take any uid of it as its real
    uid in the initial namespace (a binary owned by that subuid, made
    setuid inside a namespace the user made, then `setresuid`), or make a
    namespace that subuid owns: 65,536 keys, and about 67 fill the
    candidates' map. The agent publishes the ranges into an LPM trie
    (`SHARE_SUBUID`, read again within 2 s of a change to `/etc/subuid` or
    `/etc/passwd`); the uid or the namespace's creator is its range's
    owner's share. Fail closed: a uid of the ranges' span no single owner
    is known for (an owner `/etc/passwd` does not resolve, two users'
    ranges overlapping, a gap, a range past the trie's 16,384 entries,
    about 1,300 users, one node kept free so that a kernel before the
    in-place fix for full LPM tries can rewrite it) is the overflow row's,
    one row under the same cap; an unreadable `/etc/subuid` puts every uid
    from 65,536 up there. A range root owns (LXD, Incus) is a reserved row
    of its own (`ROOT_SUBID_SHARE`), never root's: a domain account whose
    uid lies in it (sssd, FreeIPA) cannot fill root's row and hold back
    root's execs (the re-check of #551, G1). Residual: an account whose
    uid lies in a gap between ranges, or in a range of no known owner,
    counts in the overflow row; a range's start and count are read in
    decimal only (`newuidmap` also reads hex and octal); a namespace root
    made is one share per namespace, so a
    setuid-root helper that makes one per run (firejail, a setuid bwrap)
    gives its caller one share per run; subordinate ids served by NSS
    (`subid:` in `nsswitch.conf`) are not read.
  - **A global cap**: every share's entries are counted together; past
    the map's room less one share's, a share holding a 64th of a share or
    more takes no more — four shares at their cap filled the 4,096
    candidates. It holds back greedy shares; 64 more shares still take
    their floor, so the map's room stays the bound on the number of
    shares.
  - **`verifier-check` leaves nothing behind and counts the right
    program** (the review of #551, F2, F3): `nn-lab.sh verifier-check`
    removes the probe's tracing instance and kprobe event before the run,
    in its ssh session as soon as the agent returns, and after it — a
    killed or panicked agent (release builds abort, no destructor) left
    them enabled. On 5.15 a load's count is the probe line with its
    program's tag (the program info's), not only its 15-byte name, which
    several of the agent's programs share; a pid filter that cannot be
    set fails the probe (every program unmeasured, the gate fails).
  - **The oldest candidate is found by walking the map**
    (`bpf_for_each_map_elem`), every entry, when the map is full: it was
    the first 8 slots of a ring, which failed execs filled with gone
    candidates.
- Shells and tools are recognised by what the kernel executed, not by a
  name (lot 313; the external bug hunt's edition 1.4: BUG-85 (P1), N1 (P1),
  BUG-112, BUG-119, BUG-87, BUG-111, and the decision of 11/11/2026 on
  BUG-49's residue; `docs/operator/UPGRADE_NOTES_WAVE4.md` §36). R020 took a
  shell from the executed file's basename: `cp /bin/bash ~/x` with its
  stdio on a socket, `busybox sh`, `-sh` and `-ash` were no reverse shell.
  Now the exec pump compares a running image with the installed shells and
  interpreters (`/etc/shells` resolved and the system's binary
  directories, recorded by the agent by device and inode at its start and
  every minute) byte for byte, an installed one is known by its identity
  under any name, and busybox runs the program its argv names as busybox
  reads it. R006 reads socat's addresses in one place: a dual address
  (`STDIO!!EXEC:/bin/sh`), a chain, `SYSTEM:`/`SHELL:` (always a shell),
  `EXEC:` past `env`, `setsid`, `nohup`, `stdbuf`, `timeout` and the like,
  an interpreter running inline code (`pty.spawn`); a link to
  `/usr/bin/socat` under another name is socat. The system-tree exemptions
  (the trusted actor's record of R011, R012, R013, R017; R011's package
  transaction and initramfs build; R006's distribution socat) read the
  kernel's executed file only: a caller's string cut at 255 bytes is no
  system tree. A module file's name has one reader (`common::module_stem`:
  the last `.ko[.xz|.zst|.gz]`, never `.`, `..` or empty), and R018 takes a
  DKMS build from its content in DKMS's registry, as the kernel judge does,
  not from a directory of its name. An encryption tool asked to encrypt
  (`openssl enc`, `gpg -c`, `age`, `7z a -p`, `zip -e` and the like) is
  never trusted for the ransomware signal's ciphertext and rename shapes,
  whoever started it. A ratchet (`xtask/tests/program_names.rs`) keeps
  program names in the rules' one helper.
- Lot 325: the exec environment's check complete and cheap (the re-check
  of #546).
  - **Every variable is read** (R2). The check read the first 64: 64
    padding variables, then `LD_PRELOAD` from a staging path, passed without
    a refusal and, for a root session, without a record — no privilege, no
    race. The scan now reads every variable up to 1,048,576 (three loops of
    global functions), above any environment the kernel accepts (699,050);
    each costs its pointer and eight bytes, the judged names are read whole.
    An array longer than that grew after the kernel counted it: counted
    (`nn-admin status` "environments not finished", `env_truncated`),
    recorded High, and refused at a protected target (the tier's rule
    refuses a staging preload) or a set-id one.
  - **Each occurrence of a loader variable is judged** (the mini-hunt): a
    staging `LD_PRELOAD` first and a clean one last passed into a musl
    target (musl's loader takes the first; the scan judged the last).
  - **x32's `envp` is the register whole** (R1): only an ia32 exec's is
    truncated to its low half, as the kernels' two stubs do.
  - **The kernel's own copy is read again** (TOCTOU, the review of #546
    F2). A new program on `sched_process_exec` (`execpol_env_commit`) reads
    the new image's environment — `mm->env_start..env_end`, what the loader
    will read, which no other task shares — past the exec's point of no
    return. A staging loader entry there that the first pass did not see
    (another thread rewrote the caller's memory after the kernel's copy, a
    page unmapped) is counted ("changed after the kernel's copy",
    `env_changed`), recorded (`NN-L-EXECENV-001`, Critical) and, where the
    tier refuses it, the image is killed before its first instruction. Two
    optional BTF offsets (`mm_struct.env_start`, `env_end`, slots 130–131;
    146 slots). Reading the copy where the exec can still fail with
    `EACCES` is not possible (the new `mm` belongs to no task yet; see
    `EXEC_POLICY.md` §5).
  - **A flood of execs in flight no longer refuses every exec** (R5).
    Past 2048 execs preempted in the middle of the exec sensor, lot 322
    refused all of them in enforce mode. They are judged without the walk:
    a protected target (a deny the tier, memfd, deleted, tmpfs, a
    world-writable directory or the environment support) is refused, every
    other exec runs, counted ("execs let through without their walk",
    `lost_open`) and recorded (`NN-L-EXECPOL-001`, Low); the agent signs
    `execpol_capacity` while it lasts. An environment the flood left unread
    is judged on the kernel's copy after the commit (the review of #547,
    below).
  - **`EXECQ_CAND` is a plain hash** (R6), its entries removed when the
    kernel frees the task (a new LSM `task_free` program, `nn_task_free`).
  - **A FIM walk that could not run is not cached** (R3): it was the
    directory's class (empty) until the cache entry went.
  - **The file-open sensor's cost** (the review of #546): its per-task
    buffer lives as long as the task (made at its first open, removed at
    `task_free`): one lookup per open instead of an insert and a delete
    (lot 322 measured +180 to +270 ns per open). Measured on 7.0 (bpf_stats,
    300,000 opens, the same boot): 318 ns per open, 317 on `main` before
    #546. The new programs: `execpol_env_commit` 2 to 3 µs per exec with a
    common environment, `nn_task_free` about 1.5 µs per task freed; an
    environment of 100,000 variables costs the two exec programs about
    1.6 ms (the exec itself about 48 ms).
  - The independent review of #547:
    - **Each loader entry is judged as the loader reads it** (F1): the
      value read whole (up to about 4 KiB), split as glibc and musl split
      it (colons and white space for `LD_PRELOAD`), each entry's path
      normalised (`//`, `/./`, `..`). 120 spaces then `/tmp/x.so`,
      `//tmp/`, `/./tmp/` and a tab passed the 9-byte compare of a 128-byte
      capture. A relative loader path (`relative_loader_path`) is refused at
      a protected or set-id target; a bare name searched through a staging
      `LD_LIBRARY_PATH` is a staging preload.
    - **No false refusal on a long clean value** (F7): a clean `LD_PRELOAD`
      longer than 128 bytes (or exactly 127: an off-by-one) was refused as
      not finished; a value longer than the first pass reads is judged on
      the kernel's copy after the commit.
    - **The post-commit check is never silent** (F2) and bounded (F8): what
      it cannot clear (a value longer than its reads, past 98,304 reads,
      a relative path, an unreadable string) kills a protected or set-id
      target and is recorded elsewhere; it read into the task's entry, which
      a flood could take — a per-CPU buffer now (the tracepoint runs with
      preemption off). `killed` only when the signal went (F9).
    - **A flood no longer refuses root's and the services' execs** (F5):
      with both per-task maps full, an unread environment was refused at
      every protected target; it is let through to the post-commit check,
      which kills a staging preload before its first instruction.
    - **`execve` with garbage in `rax`'s high half** (F3): the kernel runs
      the low half, the scan did not recognise the call and read no
      environment; it matches the low 32 bits.
    - **A failed exec's quarantine candidate goes with its file** (F4), and
      each uid holds at most 1,024 candidates; a candidate dropped is an
      exec that ran unheld — counted in `not_held`, signed.
    - **The FIM sensor's per-task buffers** (F6): at most 16,384 per uid;
      past it, or the map full, the open is judged in a buffer of its own
      run, counted (`nn-admin status --json`: `open_sensor_per_call_total`,
      a new field appended last), never blind. The kernel's per-uid counts
      are recounted by the agent from the entries.
    - `task_free` is tracked as attached, not loaded (F9).
  - The re-check of #547:
    - **Irregular loader values are refused at protected and set-id
      targets** (G1, G3, G4): a control byte (a tab inside an `LD_PRELOAD`
      entry, which glibc keeps; a newline, musl's library-path separator)
      or a `$` token (`$LIB`, `$ORIGIN`, `$PLATFORM`) in `LD_PRELOAD`,
      `LD_AUDIT` or `LD_LIBRARY_PATH` (`irregular_loader_value`); recorded
      elsewhere. An empty `LD_LIBRARY_PATH` element (G2, the caller's
      directory) is a relative directory: refused only with a bare preload
      name searched in it, recorded alone (the re-check 2: alone it was
      refused, and `$LD_LIBRARY_PATH:/opt/lib` with the variable unset is
      the variable's commonest shape).
    - **The shares are the login's** (G5): the quarantine's candidates and
      the FIM buffers are counted per login uid (a session's container
      subuids included), per uid for a service; an overflow row bounds the
      shares the count map cannot track. The candidates' map full, the
      oldest candidate (stuck at least a second) goes for the new one,
      counted (`CAND_EVICTED`) and signed with the quarantine's fail-opens.
    - **The environment's check is a program of its own** (G6):
      `exec_env_lsm`, a second LSM program on `bprm_check_security`, with
      its own verifier budget — with the scan inside it, `exec_check_lsm`
      counted 930,372 of 1,000,000 instructions on 5.15 (now measured on
      every kernel during `verifier-check`).
- The system tools a security tool is switched off with are read by the
  same reader as the interpreters, through a table each (lot 316; the
  external bug hunt's edition 1.4: BUG-106, BUG-89, BUG-96, BUG-86, N4;
  `docs/operator/UPGRADE_NOTES_WAVE4.md` §32). `systemctl -P Id stop auditd`,
  `--si KILL kill auditd`, `-qs KILL kill auditd` (a valued option the
  hand-written list did not hold, a getopt_long prefix, a cluster) moved the
  verb onto a value: no NN-L-EVA-001, no DefenseImpairment;
  `iptables --policy INPUT ACCEPT` and `firewall-cmd --set-default-zone
  trusted` were compared as exact words: no NN-L-EVA-002; `pkill -n`,
  `-o`, `-c` and `killall -g` were read as taking a value, so the name after
  them was lost; `systemctl stop northnarrow-agent auditd` inside a
  trusted-installer window was judged on its first unit alone and
  sanctioned; a cloud agent's uninstaller run by a shell was registered as
  that agent's process. Now `posture/script_args.rs` reads getopt_long's
  prefixes, getopt_long_only's one-hyphen long options (killall), GNU's
  permutation and, as a second reading, `POSIXLY_CORRECT`'s, a long option
  as its letter, the kill family's `-SIGNAL`, iptables' optional chain and
  two-argument `-P`; the tables (`impair/tool_options.rs`: systemctl, kill,
  pkill, killall, iptables, nft, firewall-cmd) come from the tools' sources.
  An option a table does not hold gives an over-approximating reading, never
  `None` ("(options not understood)" in the record). Every listed unit of a
  command is judged (the window sanctions only the agent's own units, all of
  them); a unit glob is matched as systemctl's `fnmatch`; iptables is known
  by all its names (`iptables-nft`, `iptables-legacy`, the multi-call
  binaries' `main4`); nft's operands are one command line; pkill's pattern
  matches a part of the name at least half of it (unless `-x`), `-f`
  the full command line,
  `-i`/`-I` any case, killall's `/path` the executable. Lot 310's ratchet
  (`xtask/tests/interpreter_options.rs`: every option literal and argv read
  in the product crates) pins `impair/mod.rs` at 4 sites, none an option read (it held 72), and
  plants these tools' shapes; an `#[ignore]` differential test runs the
  tables against the real kill, pkill, killall, iptables, nft and
  systemctl. The independent review of #548: a unit glob is matched as
  systemd matches it (`FNM_NOESCAPE`, the POSIX classes, a dotted unit as a
  `.service`) in linear time — the first matcher backtracked, and a
  21-byte `systemctl stop '********************Z'` from any user held the
  decision thread for hours; systemd's other verbs that reach a unit
  (`condstop`, `clean`, `preset`, `revert`, `edit`, `link`, `set-property`,
  `service-log-*`, `bind`, `isolate`, `rescue`, `emergency`, …); units'
  aliases (`syslog.service`); procps' `kill -s KILL -0 <pid>`, a pid with
  blanks, killall's `//path`, `lt-pkill`; a bracket class ended as glibc
  ends it (`[a[:]uditd.servic[:e:]` stops auditd). A SIGHUP to a tool that
  documents it as its reload (auditd, rsyslog, firewalld, falco), which
  every process it reaches catches (`SigCgt`; for `systemctl kill`, every
  process of the unit's cgroup), is a Low record: a reload, no stop —
  logrotate's daily `systemctl kill -s HUP rsyslog.service`. The signal is
  the one of the reading the process makes: the exec pump reads systemctl's
  and `kill`'s environment for `POSIXLY_CORRECT`, under which that argv
  sends SIGTERM (High); not read, every reading must send it. auditd's
  SIGUSR1 (a log rotation) is High (`UPGRADE_NOTES_WAVE4.md` §32).
- An interpreter's options are read by one reader, and a fileless exec is
  judged on the executed file (lot 310; the external bug hunt's edition 1.4:
  BUG-97, BUG-88 (P0), BUG-99, BUG-100, BUG-103, BUG-104, N3, the decision
  of 11/11/2026 on BUG-49, and the independent review of #539;
  `docs/operator/UPGRADE_NOTES_WAVE4.md` §31). `bash -noprofile /tmp/x.sh x
  /usr/bin/aws`, `node --eval=… /usr/bin/aws`, `node --run task
  /usr/bin/aws`, `zsh -ovi /tmp/x /usr/bin/aws`, `perl '-i -e' CODE
  /usr/bin/aws`, `node -r pre.js /usr/bin/aws` and `PYTHONPATH=dir python3
  /usr/bin/aws` were taken for the `aws` client: their read of
  `~/.aws/credentials` drew no NN-L-FIM-011 kill, and they vouched for what
  they started. One reader (`posture/script_args.rs`, a table per family)
  reads bash's one-hyphen long options, dash's and busybox's own, perl's
  switches after a space, `--name=value`, zsh's attached `-o` and the names
  `-o` takes, node's `--run`, code loaded before the program (`-r`, `-M`,
  `-I`, and the loading variables of the environment, which the exec pump
  reads), and the kernel-resolved names `mono-sgen`, `mksh` and busybox as
  `/bin/sh`; anything outside the table, or an option that runs nothing, is
  not known, never a script. An inline program (`sh -c`, `python3 -c`) or
  standard input (`bash < file`) no longer vouches for the packaged tools it
  starts (ransomware signal, copy guard) — save the installed shell PID 1
  FORKED (a unit's `ExecStart=/bin/sh -c …`), which vouches as PID 1 does;
  a user's service manager vouches for nothing (`systemd-run --user`; the
  desktop's terminal too, for now: lot 326). "Forked" is the kernel's
  record (a new eBPF program at `sched_process_fork`, processes only, the
  exec record's `fork_ppid`, carried through systemd's executor), never the
  parent at exec time: a double-forked orphan PID 1 reaped does not pass. A cron
  job's `sh -c` is judged (the lab: a user's crontab `rsync --inplace` of
  random data drew NN-L-IMP-001, its kill held). R004 kills a memfd or unlinked file whatever path
  reached it (`/proc/thread-self/fd/N`, `/proc/self/task/<tid>/fd/N`,
  `/dev/stdin`, a relative path, a symlink: unprivileged evasions of a kill
  that holds in every posture) — in LSM mode by the exec sensor's identity,
  in tracepoint mode by the exec pump's read of `/proc/<pid>/exe`; systemd's
  unlinked executor is exempt by an identity PID 1 holds now (no user
  reaches it), or the packaged file's or a genuine user manager's for the
  first exec of a process systemd forked (re-read every 10 s, replaced; a
  "manager" a user's mount namespace runs adds nothing), no longer by its
  name or `argv[0]`
  (`/opt/app/systemd-executor` was), and a process re-executing its
  parent's own image is not fileless when that image came from a directory
  only root can write, in PID 1's mount namespace. Two ratchets
  (`xtask/tests/interpreter_options.rs`, `proc_links.rs`) keep option
  parsing and `/proc` link matching in their one reader, in every product
  crate; an `#[ignore]` differential test runs the tables against the real
  bash, dash, python3, perl, node, ruby, zsh, mksh and busybox, with a
  program on standard input.
- Lot 322: the exec environment's check works on every CPU; the exec
  guards' and the FIM sensor's buffers are the running task's own.
  - **The check was almost inert on Ubuntu 26.04 (kernel 7.0).** It refused
    0 of 11 staging preloads there (lot 318's lab), on `main` too. Its two
    programs sat on the `sys_enter_execve` / `sys_enter_execveat`
    tracepoints. On that kernel a program on a syscall tracepoint, attached
    as aya and libbpf attach it (one perf event, on CPU 0), ran only for the
    calls made on CPU 0. The lab measured it with the kernel alone
    (`bpftrace`, no agent): with the exec loop pinned to CPU 1, 2 or 3 the
    tracepoint never fired; `sched_process_exec` and the LSM hook fired on
    every CPU. Lot 318's hypothesis, a per-CPU buffer read back on another
    CPU, did not hold.
  - **The fix.** The exec sensor's own `bprm_check_security` program reads
    the new environment at the exec's first pass, from `envp` as the exec's
    registers hold it (`execve`'s `dx`, `execveat`'s `r10`; a new optional
    BTF offset, `PT_REGS_R10_OFFSET`, slot 129), in the caller's own memory.
    The findings go into the task's own `EXECPOL_ENV` entry, keyed by
    thread id and start time, judged and removed in the same run: the
    environment's findings no longer pass from one program to another. The
    two tracepoint programs are gone, along with their tracefs slots.
  - **The review of #546.**
    - F1: a 32-bit (`int $0x80`) or x32 exec is read too (an array of
      32-bit pointers; `edx` / `esi`, `dx` / `r10`). It was not read at all,
      and a 64-bit program could exec any binary with a staging preload
      through `int $0x80`.
    - F2: this is a second read of the caller's memory, after the kernel's
      copy (TOCTOU: another thread or a process sharing the page can change
      it in between; reading the kernel's copy is lot 325's). A string or
      an entry the scan cannot read is a finding now, counted and recorded
      (High), never refused; it was skipped. `nn-admin status` reports the
      count ("environments not read").
    - F3: the FIM sensor's buffers on the file-open, unlink and rename paths
      are the running task's own entries too (windows, names, a rename's
      extensions). They fed records that FIM-011/014 kill on and the
      posture floors FIM-010..017: another task's open on the same CPU could
      put a credential file's path on an innocent task's pid.
    - F4: the per-task buffers are plain hashes, never LRU (an LRU insert
      can evict an entry in flight and hand its memory to another task),
      capped at 2048 runs in flight; past the cap each path fails closed
      and counts it (`nn-admin status`: "runs without their buffer").
  - **Mini-hunt (fixed by the same change).** The old tracepoint read could
    not fault a page in: an `LD_PRELOAD` string in a file mapping that was
    never touched read as nothing, while the kernel's copy faulted it in and
    the loader honoured it.
  - **The audit of every per-CPU map.** LSM programs run with migration
    disabled but preemption enabled: on a `full` or `lazy` preemption
    kernel (Ubuntu 26.04's default), another task's run on the same CPU can
    rewrite a per-CPU buffer kept across a helper call. These are now the
    running task's own entries (`agent-ebpf/src/task_scratch.rs`):
    - the exec sensor's path walk, which the exec policy's classes are read
      from;
    - the mapping check's walk;
    - the environment;
    - the exec quarantine's candidate, built in a per-task buffer and then
      copied into its cross-program map (still keyed by `task_struct`, as
      `EXEC_HANDOFF` is: both go from the exec's pass to its
      `sched_process_exec`);
    - the BPF guard's `OBJ_GET` path;
    - the FIM sensor's windows and names, a rename's names.

    The mapping check also re-walks a file before a report from its cache.
    It copied whatever walk the CPU had made last, another file's path.
    `xtask/tests/percpu_maps.rs` classifies every remaining per-CPU map:
    counters, rate state, programs that run with preemption off, single
    readers; it sees qualified and aliased spellings.
  - Privileged e2e `response_privileged_e2e::a_staging_preload_is_refused_at_every_exec_on_every_cpu`:
    24 execs with a staging `LD_PRELOAD` each as root, as `nobody` and from
    a service, from unpinned threads with every CPU busy, and 8 through the
    32-bit and x32 entries, after positive controls for each caller. All are
    refused.
- A response reports what the host holds after it, read back, not what
  the agent wrote (lot 312; external bug hunt, edition 1.4: BUG-90, 91,
  114, 117, 120–123, and the independent review of #543;
  `docs/operator/COMBAT_RECOVERY.md` §3.5). A payload an unprivileged user
  named `x (deleted)` was killed by NEUTRALIZE and left on disk, runnable,
  recorded as "no binary on disk": whether a binary is gone is now the
  held inode's `st_nlink`. The quarantine does to a file only what the
  offender could have done itself: never the system's own files, judged by
  identity (the dynamic loaders, the shells, init, sshd, the agent's
  binaries) whatever name leads to them — a user namespace's bind of
  `/usr/bin` no longer reaches them, and an `/etc/shells` that cannot be
  read (a FIFO, a device, over 1 MiB: refused at once, NEUTRALIZE goes on)
  refuses the quarantine; a non-root offender only its own
  files, a root offender any file under a verified name, never a
  root-owned file without one. A name is removed only when it is the
  file's only name; a non-root offender's own file is emptied under every
  name (a second hard link it made no longer keeps it runnable); a shared
  file root or another user owns (a package store's hard links) is never
  emptied — made mode 000 where the agent may (partial), else only vaulted
  (a failure) — and a restore puts content and mode back into the same
  file, every name of it. A user with a delegated cgroup subtree (`user@<uid>.service`) made a
  cgroup named as the agent's blocked scope and the soft egress block
  answered `Blocked`, moved nothing and filtered nothing: the agent's
  scopes and the SSH unit are now compared by components from the cgroup
  root (one helper, `nn_core::response::cgroup`; a ratchet,
  `xtask/tests/response_truth.rs`), the block, the throttle and their
  release read `/proc/<pid>/cgroup` back, the drop rule is loaded again
  for a scope made again, and a process holding sockets from before the
  move is blocked in part (said, INVESTIGATE shortened). A container's
  nested `ssh.service` no longer spares its root sshd, nor does a cgroup
  with no unit on a systemd host; a throttle's limit counts only as the
  value asked for; a second throttle keeps the real origin; a protected
  tree-kill root keeps its tree, and below a spared host-critical root
  only the offending lineage can be killed; the copy-on-first-write guard
  copies a file named `… (deleted)`, and one a rename races, too.
- Lot 318 (external bug hunt, editions 1.2/1.3/1.4: the kernel halves of
  BUG37, BUG101, BUG108 and N9).
  - **BUG37**: the BPF guard's refusals (`bpf_handle`, `bpf_map`,
    `bpf_link`, `bpf_prog_type`, `bpf_prog_opt_out`, `sysctl_root_attach`)
    go behind a budget. They wrote the shared denial ring themselves: a
    root loop of `BPF_MAP_GET_FD_BY_ID` on one of the agent's maps filled
    it, and the record of a refused `kill` was lost (counted, not kept).
    Every write of the ring is behind a budget now;
    `xtask/tests/kernel_halves.rs` keeps it so, whatever the call (the
    review of #545, F5: `output` and any other use of the ring outside its
    two budgeted writers fail it).
  - **The decisive refusals keep their room** (the review of #545, F1 and
    F7, and its re-check, R1 and R2). Every record of the kernel that the
    posture does not take as `AntiTamperDenial`
    (`common::wire::is_minor_denial`, pinned both ways by `nn-core`'s
    `the_kernel_s_minor_denials_are_exactly_the_non_decisive_ones_here`) —
    a refused read of the agent's key, a handle on its BPF objects, a
    refused program type or root `cgroup/sysctl` attach, a refused write of
    the kprobes or lockdown switch, a refused renice, sysctl write or
    signal through a file's owner, a loader or sysctl opt-out's record, a
    move into an exempt cgroup, code-injection access — spends a per-CPU
    budget of its own (50 a second, `RING_DROPS` slot `minor_denial_rate`),
    never lot 293's attempt budget nor the task denials' (sharing them, 50
    refused handles, or 50 refused opens of `kprobes/enabled`, in a second
    on a CPU kept out the record of a refused unlink of a protected file
    there, and 50 refused renices of the agent the record of a refused
    `kill -9`: the posture's decisive trigger lost with it). A decisive
    refusal held back (`denial_rate`, `task_denial_rate`) is a
    `TelemetryLoss` at once (it was past 64 in a 10 s sample); the
    non-decisive ones held back never are: an administrator's `bpftool map
    list` (about 150 refused handles) is counted and signed, no loss. The
    privileged e2e `a_bpf_handle_loop_does_not_hide_a_decisive_refusal`,
    `a_switch_refusal_loop_does_not_hide_a_decisive_refusal` and
    `a_renice_loop_does_not_hide_a_refused_kill` flood one CPU and refuse a
    new entry in `/etc/northnarrow`, or a `kill -9` of the agent, there:
    its record and the posture's transition arrive.
  - **BUG101**: the exec policy's environment deny (an `LD_PRELOAD` /
    `LD_AUDIT` entry under a staging path) applies at a set-id target too.
    It was skipped on the target's set-id bits ("the kernel sets
    `AT_SECURE`"), which do not promise it: root running a set-uid-root
    file, a set-id file under `no_new_privs` or on a `nosuid` mount, a
    set-id `#!` script — `deny-root` was side-stepped with `su`.
    `docs/design/EXEC_POLICY.md` §5. **On 7.0 the environment check is
    unreliable** (Ubuntu 26.04's 7.0.0-43, pre-existing: on `main` 0 of 11
    staging preloads refused): the scan's syscall tracepoint program sees
    the execs of one CPU only there; follow-up lot 322 moves it into the
    exec's own hook.
  - **BUG108**: the exec quarantine and the exec policy find a guarded
    mount by the identity of an ancestor of the file — the root of the
    mount at the guarded point — not by where the dentry walk ends. A
    `/home` on a btrfs subvolume (Fedora's and openSUSE's layout) or bound
    from a directory of another filesystem had no class. The agent
    publishes those roots (a directory bound at a guarded point or at
    `/home/<user>`; not one bound deeper, as `/usr` into a chroot), and
    `EXECQ_ROOTS` holds 1024 of them (64 filled up with a user's FUSE
    mounts). A file whose walk finds no root within 64 levels — a path any
    user can make — is classed `tmp`, `var_tmp` and `home` (it had no
    class). The guarded points themselves are published by identity too
    (the review of #545, F2): openSUSE's `/var/tmp` (a directory of its
    `@/var` subvolume), an ostree deployment's `/home` and `/var/tmp` (under
    its `/var` bind) had no class, no mount being at those points; a point
    gives its class (`var_tmp`, `home`), not `guarded_mount`. The identity
    search stops at the task's own root (the re-check of #545, R3): a
    container whose root is a plain directory in a home (an unprivileged
    LXC container on the dir backend, rootless podman on vfs or btrfs) took
    that home's class from above its root, and every program of its image
    was `other_home`; containers and chroots are classed in their own view,
    as before. Not covered (follow-up lot 323, with the container policy):
    a filesystem a user mounts in their own user namespace — an overlay at
    `/tmp/m` after `unshare -rm`, no container and no chroot needed — or a
    chroot into a FUSE directory gives no class, nor does a chroot or a
    container whose root is below a guarded mount or point.
  - **N8's kernel half** (the review of #538, F1 and F3): a file of a FUSE
    filesystem outside the task's root is `guarded_mount` by its
    superblock's magic (not `virtiofs`, told apart by its type's name: two
    new optional BTF offsets, the later slots moved up by two), whatever the
    published roots say; the agent's key
    for a FUSE mount is its device alone, `(s_dev, 0)` (lot 311b), and
    where none places it the file is `tmp`, `var_tmp` and `home` too. A user's FUSE daemon chooses its root's inode number at every
    GETATTR: the `(dev, 1)` key never matched once it said otherwise, and
    the exec from that mount had no class.
  - **N9**: the io_uring sensor's per-process state goes with the
    process's last thread (`sched_process_exit`): a process that reused a
    pid inherited the classes of the one before it.
- A read of the kernel's state never fails on its encoding, and a failed
  read never empties a protection (lot 311b, the third bug hunt's family
  F4: BUG-98, its exec policy sibling, BUG-105, BUG-95, BUG-108's userland
  half, N6's other readers, N8, the partials BUG03 and BUG69;
  `docs/design/EXEC_POLICY.md` §2, `docs/operator/SENSOR_CONTRACT.md` §3).
  A process names itself (`comm`), a user names its cgroups and its FUSE
  mounts: a strict text read refused each file whole. Now:
  - the lineage reads `/proc` as bytes (the posture hosts' one reader,
    `read_state`): a process that named itself `\xff\xfe` was skipped by
    the start's scan, marked gone by the sweep while it ran (and dropped
    once the map was full), its forks never entered, its admin session's
    terminal unread; the ancestry tree took it for dead, the watchdog's and
    a defender's start went unread;
  - the exec quarantine's and the exec policy's mount table is read as
    bytes: one unprivileged FUSE mount named with a byte that is not UTF-8
    emptied `EXECQ_ROOTS` and unpublished the slices (every caller
    `UNKNOWN`, a service's deny an audit); a table that cannot be read
    keeps what was published, with a signed degradation; a btrfs
    subvolume at a guarded point (`/home` on Fedora) and a user's FUSE
    mount root cannot `stat` are published;
  - the sensors' mount table likewise (the mini-hunt): while such a mount
    stood, no opened file had its path and NN-L-FIM-011's kill of a read of
    another account's `~/.aws/credentials` became a record (lab, Ubuntu
    24.04);
  - a Latin-1 comment no longer hides a drop-in, or an `EnvironmentFile=`,
    from the drop-in judges (the host's and our units'), a package's
    `.list` or `.md5sums` from the package trust, an account from the
    resolvers' and the carve-outs' `/etc/passwd` reads, a resolver from
    `resolv.conf` (a resolver file there but unreadable keeps the set);
  - a quarantine index that is not UTF-8 is kept aside and rebuilt like any
    index that does not parse (every quarantine failed after it); the
    watchdog and `nn-admin verify-keys` read `admin.pub` as the agent does
    (a Latin-1 comment refused every signed shutdown marker);
    `nn-admin fim status` ends its count at a read error instead of
    spinning on it.
  `xtask/tests/state_reads.rs` keeps it so: no `/proc` entry of a process
  is read as strict text in the security crates, and a read whose failure
  becomes a default is listed with its reason.
  - After the independent review: the byte parser reads a mount whose
    source is `-` (`fusermount3 -o fsname=-`) or empty — it had dropped it,
    a regression; a FUSE mount is classed by its type and keyed by its
    device (its daemon names the root's inode); roots are read without
    following a link and only while they show their line's device; lines
    not in the kernel's shape and roots the kernel's map refuses are
    signed degradations; a degradation withdrawn before its flush is signed
    all the same; drop-ins and environment files are read bounded, regular
    files only; the kill's capture reads `stat` once more before its pidfd
    fallback; the ratchet is semantic (the tolerant readers, `if let Ok`,
    `unwrap_or*`, `match` arms, paths from consts and fields, each site
    named).
  - After the re-check: a drop-in or an `EnvironmentFile=` the judge
    cannot read — a FIFO (systemd reads it from its writer), a socket, a
    device, a directory, a refused file — is harmful (a signed
    `unit_dropin_harmful`, a reload withheld), never an empty file; the
    path is opened `O_PATH` first (no device opened, no FIFO waited on),
    `/dev/null` (a mask) reads empty. The guarded roots are ranked, the
    FUSE ones last, so a user's FUSE mounts never keep a system root out
    of the kernel's map; only a system root refused is a degradation, held
    5 minutes. The ratchet also catches `is_ok_and`, `map_or`, a
    `Type::default()` arm, a read defaulted in a later statement, and a
    second site under a known key.
- The copy-on-first-write guard and the exec policy trust the kernel's
  data, not a name or a number (lot 315, the third bug hunt's lot 6, family
  F6: BUG-102, BUG-109, BUG-110, BUG-93, BUG-101's record half, BUG-113;
  the triage's N2; `docs/design/COPY_ON_FIRST_WRITE.md` §2.1, §2.3-2.5, §3,
  `docs/design/EXEC_POLICY.md` §2):
  - a file is its device, inode number and birth time in the whole guard
    (`agent/src/cow/identity.rs`, and a ratchet over each file's token
    stream, `xtask/tests/cow_file_identity.rs`); where a wrong "same" would
    overwrite or move a file, only a birth time known on both sides makes
    it the same (after the review of #542: rule 5 too — on a filesystem
    without birth times a restore keeps both, never in place). N2, data loss: the restore took the
    owner's new file that inherited the inode number of a file the attack
    deleted for "the attack's renamed copy" and moved it into the journal's
    evidence, which the expiry deleted (at once when the file kept an old
    mtime: `tar -x`, `rsync -a`, `cp -p`). The renamed copy is that file by
    its birth time now; one whose birth time cannot be compared is named in
    the row and left in place. The same identity in `pick` (BUG-110: the
    second file's entry was dropped without a row), copy on first write (a
    writer of the deleted file got no copy of the new one), shared copies
    and the write-opens after a copy; the evidence ages from its move;
  - a restore of a process tree weighs every copy of the tree and the
    lineage of each write-open (BUG-93: a second writer of the tree was
    "another writer", the file kept both and the automatic restore said
    Success; a writer of the tree still running did not stop it); a
    process of the tree still running keeps both, and `--pid` without a
    start refuses a pid the write-opens' lineages show recycled; `--since`
    alone is unchanged (the report's fix would overwrite a later edit);
  - an open by an io-wq worker or an `SQPOLL` thread is a write (BUG-102,
    in part: its `syscall` line is its creator's — a creator in
    `openat(…, O_RDONLY)` made the worker's `O_WRONLY|O_TRUNC` opens reads,
    written without a copy): known by `PF_IO_WORKER` in `/proc/<tid>/stat`,
    never by its `comm`. Not closed: an io_uring open the kernel runs in
    the submitting thread's own task_work still reads as that thread's
    syscall (a declared limit; the open's mode from the BPF LSM is a
    follow-up lot);
  - a live file named `x (deleted)` has a path (BUG-109: written without a
    copy, `skipped_unresolved_path`): liveness is `st_nlink`, the path is
    told from the kernel's mark by a cached `lstat` against `fstat`; a file
    whose opened name was unlinked while a hard link remains is copied too;
  - `EXECENV-001` says `AT_SECURE` only when the exec changes the
    credentials (BUG-101's record half: root running `su` with a preload
    was "ignored by the loader" — it is honoured); the kernel's half is lot
    318;
  - the watchdog's start is read before and after its exe (BUG-113: a PID
    recycled between the reads was verified with the newcomer's start).
- A kill reaches a process whatever it names itself (lot 311, the third
  bug hunt's N6; `docs/operator/RULE_POLICY.md` §6). A process whose `comm`
  is not UTF-8 — set by `prctl(PR_SET_NAME)`, a write to `/proc/self/comm`,
  or simply the name of the file it executed, with no privilege — made its
  `/proc/<pid>/stat` unreadable as text, and the response took that for a
  process it could not capture: every kill and tree kill of it was signed
  `Failed` (errno 5) and the process ran on. On Ubuntu 24.04 a `www-data`
  exec from `/tmp` named `\xff\xfe`, or renaming itself so at its first
  instruction, drew R001's record and outlived its kill tree. The response
  reads `/proc` as bytes now (the `(comm)` field is skipped to its last
  `)`), a running process whose entry cannot be read for another reason is
  captured by its pidfd alone and still signalled, and a killed cgroup's
  member whose `stat` cannot be read is no longer counted killed. The COMBAT
  ladder's reads of a process's `status` and `cgroup` read bytes too.
- The kernel module judge sees a compressed module's load on 7.0 (lot 303;
  `docs/operator/RULE_POLICY.md` §2.4). 7.0 reads the file of a
  `finit_module(2)` with `MODULE_INIT_COMPRESSED_FILE` — kmod's load of a
  `.ko.zst` or `.ko.xz` the kernel decompresses, every module of Ubuntu
  26.04 — with a new id, `READING_MODULE_COMPRESSED`, which the
  `kernel_read_file` hook skipped: on 7.0 no such load was judged, refused
  or recorded, an untrusted module included (the nightly's 7.0 guest: the
  R018 e2e red from 05/11, the `module_load` self-test missed every round).
  Both ids are judged by the file now; the boot checks every id the two load
  hooks compare against with the kernel's BTF and leaves both hooks out,
  signed, where one differs, rather than judge the wrong reads.
- The cgroup move guard no longer refuses a thread's own move after a move
  the DAC refused it, on 7.0 (lot 303). The program that drops a stashed
  move at the end of a `cgroup.procs` write was an fentry on
  `cgroup_procs_write_finish`, which 7.0 inlines into its cgroup v2 caller:
  the record of a write the DAC refused stayed, and the thread's next own
  move was refused and signed as a move of the agent. It runs at the return
  of `cgroup_file_write` now, the kernfs `write` operation of every cgroup
  file, called through a pointer (no compiler inlines it); a pin of the
  older program is removed at the start.
- Dependencies: `rustix` 1.1.6 instead of 1.1.5, in `Cargo.lock` and
  `fuzz/Cargo.lock` alike (lot 305; RUSTSEC-2026-0486, GHSA-jh2m-fhpj-3vr7,
  unsound: `rustix::fs`'s `getxattr`, `lgetxattr`, `fgetxattr`,
  `listxattr`, `llistxattr` and `flistxattr` marked as initialized bytes
  the kernel never wrote when given a zero-length buffer — undefined
  behaviour from safe code). Nothing in the graph calls them: our one
  direct user, `nn-admin`, takes `rustix` for `geteuid` and `poll` only
  (features `process` and `event`), and its other dependents, `procfs` and
  `tempfile` (tests only), use no xattr function. The advisory failed
  `cargo audit --deny unsound` on every branch all the same. Only rustix's
  version and checksum move; no other crate, and no exception in
  `.cargo/audit.toml`.
- Every deny hook proves it denies, every round (lot 302;
  `docs/operator/SENSOR_CONTRACT.md` §5b). The sensor self-test exercised
  two deny hooks (a signal to the agent, a create in `/etc/northnarrow`);
  its child now makes one harmless attempt per deny hook — 27 attempts on
  Ubuntu 24.04 (the task and signal hooks, the ptrace hook in attach mode,
  every file hook, the move guard, the BPF guard's three) — on targets of
  its own (a protected target process, a protected directory, the guard's
  own objects), never the agent; each must be refused and its refusal must
  arrive. A hook that lets its attempt through, or whose refusal does not
  arrive, is a signed `deny_selftest` degradation, two rounds in a row an
  alert. The hooks with no safe attempt (the 32-bit `ioctl`, the move
  guard's two halves, the sysctl judge, the module judge) are attach checks,
  declared with their reason. The kernel records the self-test's refusals
  outside the denials' budgets: it takes no room of a real attempt's
  record, and a flood hides none of its refusals.
- The bpf() guard is pinned like the deny hooks (lot 302): the `bpf` and
  `bpf_prog` hooks went with the agent, so through a restart or an
  upgrade's gap a handle by id on the start-in-cgroup tracker's links (and
  on the agent's maps and programs) was given to root, and a kprobe or LSM
  program loaded unrefused (lot 301's residual). Where the guard enforces
  (production builds) the previous start's guard now refuses until the new
  one runs.
- `nn-admin heartbeat watch` answers whatever its source command leaves
  behind (lot 299, external bug hunt BUG34, BUG38, BUG22;
  `docs/operator/HEARTBEAT.md`). A process the `--from-cmd` command started
  that kept its stdout or stderr open (`cmd &`, an ssh `ControlPersist`
  master) held the fetch without a bound — no `OK`, no `ALERT`, the
  verifier silent while the agent might be down — and a stderr of more than
  a pipe (64 KiB) stopped the command until the 30 s timeout. Both pipes
  are read together now, as their bytes come, and the fetch is over when
  the command exits.
- A chain's head never leaves the head anchor, nor goes back, without a
  signed finding (lot 295, external bug hunt BUG25, BUG26, BUG08;
  `docs/design/EVIDENCE_CHAIN_COMPLETENESS_DESIGN.md`). A chain cut,
  emptied, rewritten or deleted while the agent ran was re-anchored as it
  was at the next 5-minute anchor or the stop's, and the next start found
  nothing; it is now a signed `integrity_drift` (`at_boot: false`), written
  before the anchor takes the new head — while it cannot be signed the old
  head stays anchored and the next start reports it. 64 forged lines after
  a chain's head no longer take the chain out of the anchor (the head is
  kept while it is still in its file), and a foreign `<log>.<higher seq>`
  no longer makes a deleted generation look dropped by retention: only the
  manifest's signed `Evicted` row says so.
- The heartbeat's verifier reads every new beat (lot 295, BUG18, BUG30,
  BUG01; `docs/operator/HEARTBEAT.md`). A chain's cut the agent declared
  (`kept: false`), or a head that went back, in a beat that was not the
  newest of a fetch was never alerted; a head gone from the beats and back
  lower was not compared; the loss and health of a run that ended between
  two checks (a stop beat and a quick restart, a host rebooted) were never
  read. Each is `REPLAY`, `LOSS` or `DEGRADED` now, as is a stop with a
  reason that is not a clean stop's followed by the next run's start; a
  head gone from the beats is said once.
- Every BPF object the agent pins is its own to the BPF guard (lot 301;
  `docs/design/ANTITAMPER_TRUST_MODEL.md` "Lot 301"). The registration read
  the links the agent holds and the pin root's `link_*` pins only: the
  start-in-cgroup tracker's seven links, pinned beside the root and closed,
  were not in `OWN_BPF_IDS`, so a root outside a window took a handle on
  each by id (`BPF_LINK_GET_FD_BY_ID`), and the link self-check never
  expected them. At each start the agent now walks every pin directory —
  the root and every directory beside it named after it, the paths the
  `bpf` hook already refused by prefix — and registers each link there that
  runs one of its programs (with its pin's name), with every map, program
  and link it holds open; any other entry is a signed `foreign_pin`, never
  registered or removed. The link self-check, the sensor self-test's attach
  check and the late registration read the same view.
- A signal through a file's owner is refused to the agent, the watchdog
  and the workers (lot 293, external bug hunt BUG14, P0;
  `docs/design/ANTITAMPER_TRUST_MODEL.md` "Lot 293"). A root process killed
  them with `fcntl(F_SETOWN)` (or `F_SETOWN_EX`, `FIOSETOWN`), `O_ASYNC` and
  one write — the kernel delivers that SIGIO (or the `F_SETSIG` signal)
  through `file_send_sigiotask`, never `task_kill`, so nothing refused or
  recorded it. A new deny hook (22 in all) refuses every such signal to a
  protected pid whoever raised the I/O; inside a signed trusted-installer
  window the window's signal grant (SIGTERM, SIGCONT, SIGKILL) applies, the
  plain SIGIO stays refused. Signed NN-L-AT-001 `sigio` (High), the posture
  ENGAGED (the record names the process whose I/O raised it, not the one
  that armed the file). Wire code 44, fail-open slot 28.
- The refusals signed at every attempt (a protected file's unlink, rename,
  change, new entry, write-open or read-open; a protected cgroup file's
  open) have a per-CPU budget of their own, 50 a second per CPU (lot 293,
  BUG37): a root loop of them filled the denial ring and the records of a
  refused `kill` or ptrace were lost. A record held back is counted
  (`RING_DROPS` slot 28, `denial_rate`, a security ring).
- The exploit guard judges an id gain inside `setgroups` (lot 293, BUG71):
  the call was in the table of those that may change the ids, so a kernel
  write of the ids timed inside it was no anomaly.

### Fixed
- Lot 389 (pre-alpha Phase 2h on rc14, Ubuntu 22.04 with systemd 249:
  F2h-1, F2h-2 and the two P3s; `UPGRADE_NOTES_WAVE4.md` §74).
  - **A boot without the agent is told on systemd 249.** systemd 249's
    `journalctl --list-boots` walks the journal from its oldest boot and
    stops, without a word, at the first boot it meets twice: on rc14's
    Ubuntu 22.04 guest (a persistent journal of 422 boots) the list ended 39
    boots before the current one, so every start signed only the advisory
    `boot_continuity_unknown`, and a boot with the agent's units masked was
    never signed `boots_without_agent` (never "clean" either; the verifier's
    `NOT_BACK` told it). The start now asks the journal first for the boots
    before this one, one at a time and newest first (`journalctl -b -<k>`,
    which 249 counts back from the journal's tail — 15 to 230 ms each on
    that journal —, once that tail, the newest entry asked with no `-b`, is
    of this very boot, the kernel's id: `-b 0` is answered with the
    kernel's current boot whatever the tail is), until one is the last
    run's — the boots met before it are the boots without the agent, judged
    by lot 387's rules; the list is asked only when the walk does not reach
    the last run's boot (the walk is bounded, each question killed when it hangs), and a list that puts the last run's boot right before this one
    while the walk names another there, or answers that there is none (no
    boot before this one, or this very boot), is `unknown`, never clean
    (`nn_evidence::boot_gap::judge_walking`). The
    form `-b <id>-<k>` was tried first: systemd 255 answers it with the boot
    `<id>` itself (the lab's ubuntu2404), so an answer that is this very
    boot stops the walk and the list judges. Tests
    `the_boot_right_before_this_one_being_the_last_runs_is_the_next_boot`,
    `a_boot_without_the_agent_is_found_walking_back_when_the_list_stops_short`,
    `a_walk_that_does_not_reach_the_last_run_leaves_the_list_to_judge`,
    `a_list_that_contradicts_the_walk_is_unknown_never_clean`,
    `a_walk_that_names_no_boot_before_this_one_and_a_list_s_next_boot_are_unknown`,
    `the_walk_keeps_the_list_rules`,
    `a_boot_list_that_stops_short_is_walked_past_from_this_boot`,
    `the_walk_counts_from_this_boot_only`,
    `the_walk_s_anchor_is_the_journal_s_tail_never_b_0`,
    `the_walk_reaches_past_every_boot_a_row_lists`,
    `the_journals_boot_before_this_one_is_read_from_its_json_line`.
  - **finalrd's remount of `/run` at the host's shutdown is a note.**
    Ubuntu's packaged `finalrd.service` makes `/run` executable (`mount -o
    remount,exec /run`) as the shutdown begins, seconds before
    `systemd-shutdown` ends the agent; an integrity round landing in
    between signed `mount_attrs_changed` and `mount_over_protected` (High),
    the stop beat carried them, and the off-host verifier said `DEGRADED`
    after a normal reboot now and then. When `/run` in PID 1's table lost
    `noexec` and nothing else, systemd says `stopping` with a job of
    `reboot.target`, `poweroff.target`, `halt.target` or `kexec.target`
    pending (not `soft-reboot.target`: a soft-reboot keeps the agent), and
    systemd's record shows the unit's one `ExecStop=` (`/usr/bin/finalrd`,
    its vendor fragment, no drop-in, both files root's and writable by no
    one else — their owner and mode, not their content) started since the
    start of the last round that read `/run` unchanged (the monotonic
    clock), the change is signed once as `run_exec_at_shutdown`
    (`recorded`, never held) — only while the run's first such note
    is still awaiting its shutdown. The same change while the host
    runs, any other change, or a change already signed stays the High
    `mount_attrs_changed`. A note awaits its shutdown: a later round that
    finds systemd running again (a reboot cancelled) or the agent still
    running well after the run's first note (a reboot held) signs the High
    `run_exec_without_shutdown` — a remount noted as the host's shutdown,
    but the host did not shut down — held until acknowledged, even with
    `noexec` back on `/run`, and the run notes no more (the review of #597:
    root could make the facts true without the host going down and put
    `noexec` back before the next round, the note then the only trace). A
    remount is no longer also read as a mount laid
    over (`mount_over_protected` "hides …"): the mounts a watched path
    crosses are compared by their identity, their attributes being
    `mount_attrs_changed`'s. Tests
    `finalrds_remount_at_the_host_s_shutdown_is_a_note_and_otherwise_a_degradation`,
    `finalrds_remount_is_the_shutdowns_only_with_every_fact`,
    `a_remount_noted_as_the_shutdown_whose_host_did_not_shut_down_is_the_high`,
    `a_noted_shutdown_that_does_not_come_is_told`,
    `a_soft_reboot_is_no_shutdown_of_the_host`,
    `only_run_losing_noexec_alone_is_finalrds_shape`,
    `a_remount_of_run_is_its_attributes_change_never_a_mount_over`,
    `the_exec_stop_records_and_jobs_are_read_from_systemds_properties`.
  - **The two P3s.** The verifier's `DEGRADED` once at the upgrade from
    rc13 was the stopping rc13 agent's parse worker (fixed by lot 388): an
    upgrade from rc14 signs no `worker_parse` (this lot's lab; the one
    `DEGRADED` there named the manifest's change across the upgrade). The
    verifier's `DEGRADED` once after an acknowledgement is truthful, not a
    stale state: the acknowledgement ends the held finding, the capability
    manifest's next revision differs (back to the hash before the gap, in
    the lab), and the verifier tells every change of the manifest's hash
    once (R13: it compares hashes, not directions); the check after it is
    `OK`. HEARTBEAT.md and the tester guide say so.
  - **The witness key test reads a watchdog of its own** (the CI of #597;
    tests only). `the_witness_key_is_read_only_from_the_watchdog_s_own_sealed_file`
    put the key file in the test process's own descriptor table, which the
    binary's other tests fill with descriptors kept for the process's life
    (one per directory `anchored::anchor` anchors, by design: 254 by the
    time it ran, this lot's two remount tests adding 11); past the 256
    entries `published_key` reads, the key file was not among them, and CI
    failed three times running with "published no witness key". The
    watchdog is now a stand-in child (`sleep`) holding the key file on
    descriptor 3 and nothing else of the test's; every case is unchanged.
- Lot 388 (the review of #595: its triage (a) and (b), P3-1 to P3-3;
  `UPGRADE_NOTES_WAVE4.md` §73).
  - **No watchdog "death" at the host's own shutdown.** At a normal reboot
    `systemd-shutdown` signals the agent and the watchdog at once (the
    only time PID 1 may, outside a signed window); the watchdog's stop is
    quick, the agent's takes longer, and the agent's 30 s round that landed
    in between signed `watchdog_gone` — held until acknowledged since lot
    379, so `nn-admin status` said `DEGRADED` after a normal reboot now and
    then. The watchdog's own clean stop (its pidfile removed) in the
    host's shutdown (PID 1 is `systemd-shutdown`), inside a signed
    trusted-installer window or during the agent's own stop is now a
    `watchdog_stopped` note (op `witness`, never held); a kill, an OOM or a
    crash (its pidfile left, or a successor's) stays the held death in
    every case, a window included. One writer of the death
    (`self_integrity::watchdog_exit_finding`; `watchdog_gone` private),
    pinned by the ratchet `xtask/tests/watchdog_death_writer.rs`. Tests
    `watchdog_exit_is_a_death_unless_a_clean_stop_in_the_host_s_or_the_operator_s_stop`,
    `a_watchdog_stopped_with_the_host_is_a_note_and_one_killed_is_a_held_death`,
    `the_stop_begun_handle_turns_at_the_stop_s_begin`,
    `the_watchdog_s_death_has_one_writer_that_tells_a_stop_from_a_death`.
  - **The verifier's stage 5 at a start is late, not lost.** Stage 5
    (`decision delay`) counts events judged later than their budget, every
    one of them judged; at each start the boot's records wait for the
    decision, and `heartbeat watch` said `LOSS` (exit 14, above
    `DEGRADED`) after every reboot and restart. Counted in a run's first
    120 s it is a `NOTICE` (no exit code), after them `DEGRADED`, never
    `LOSS`; the other stages are `LOSS` as before. The agent's own
    `telemetry_loss` row is `detected` only for a stage that drops events
    (stage 5 alone: `success`, an INFO line). Tests
    `stage_5_at_a_start_is_a_notice_not_a_loss`,
    `stage_5_after_the_first_120_s_is_degraded_and_never_a_loss`,
    `a_telemetry_loss_row_is_detected_for_lost_events_never_for_late_decisions_alone`.
  - **A worker ended by the host's or the operator's stop is no
    degradation.** The parse worker survives the agent unit's stop job and
    is ended by `systemd-shutdown`'s SIGTERM before the agent's stop: the
    supervisor signed `worker_parse` and its state made a revision of the
    capability manifest in the stop beat, so the off-host verifier said
    `DEGRADED` after every normal reboot (lot 388's lab: 10 of 10 on two
    guests). The rule of the watchdog's exit, shared (`StopExit`): a worker
    ended by the stop's SIGTERM in the host's shutdown, a signed window or
    the agent's own stop is the stop's own — no failure, no report, its
    status kept (held 5 s, then started again if the agent still runs); a
    crash, an OOM, a kill, a violation or a hang stays a failure. One reader
    of `/proc/1/comm` (nn-linux). Tests
    `a_worker_the_stop_s_sigterm_ends_in_a_stop_is_no_degradation`,
    `a_worker_ended_while_the_host_runs_or_killed_in_a_stop_is_a_degradation`,
    ratchet `a_worker_s_failure_is_judged_against_the_stop_before_its_report`.
  - **No beat after the stop beat.** The periodic beats' task ran on through
    the agent's stop, like the watchdog's round: a beat it wrote after the
    stop beat made the run end on a plain beat, and the verifier said "the
    agent restarted without a clean stop" (`DEGRADED`) after a normal reboot
    now and then (lot 388's lab, debian13: the stop beat, then a beat 0.8 s
    later). The stop beat is the run's last. Test
    `no_beat_follows_the_stop_beat`.
  - **A boot gap names the causes the facts show.** The
    `boots_without_agent` row said "its units kept from starting: masked,
    not wanted by the default target, or disabled" for every gap. It now
    names a start refused in that boot (a refused start's `agent_boot` row
    carries its `boot_id`; `refused_starts`) and a rescue or emergency boot
    the journal shows (`rescue_boots`, the first four boots looked at),
    and otherwise every cause such a boot can have, with `journalctl -b
    <id>` to look; still High, held until acknowledged. A row the start
    could not write is tried again every 30 s until it is signed, once (a
    row that reached the file whole is not signed twice). The tester guide
    says that an uninstall that kept the records, then a reinstall after a
    whole boot, leaves a signed gap (expected). Tests
    `a_gap_names_a_refused_start_or_a_rescue_boot_when_the_facts_show_them`,
    `a_gap_row_whose_write_failed_is_tried_again_until_signed`,
    `the_rescue_boots_are_the_journal_s_among_the_first_boots_without_the_agent`.
- Lot 387 (pre-alpha Phase 3d, F3d-1, F3d-2 and F3d-4;
  `UPGRADE_NOTES_WAVE4.md` §72).
  - **A boot without the agent is signed at the next start, never
    `clean`.** Root can keep the agent from starting at boot (a generator
    that masks its units, `systemd.mask=` on the kernel command line, a
    default target without it), and the host records none of these
    writes; after the restore the first start signed `previous_run:
    {ended: clean, reason: system_shutdown}`. Every `agent_boot` now
    carries its `boot_id`; the next start compares the last run's boot
    with this one and, when they differ, with the journal's boot list
    (`journalctl --list-boots`, resolved in the system directories only,
    a fixed environment, killed past 10 s). Boots listed in between had no
    run of the agent: a High `integrity_drift` row `boots_without_agent`
    (the count, the boot ids, the sources read and who can rewrite them),
    held in `nn-admin status` until acknowledged (a death of the role), and
    `previous_run.ended` is `boots_without_agent` (`run_ended: clean`
    keeps how the run itself ended). When the facts cannot be read — a
    volatile journal, the last run's boot rotated out, the list not
    answering, boots listed after this one — it is `unknown` and an
    advisory `boot_continuity_unknown`, never `clean`. A restart in the
    same boot asks no journal. The judgement is pure
    (`nn_evidence::boot_gap`), the host's facts in
    `nn_linux::boot::boots_since`. Tests
    `a_boot_between_the_last_run_and_this_start_is_a_boot_without_the_agent`,
    `a_journal_that_lost_the_last_runs_boot_is_unknown_never_clean`,
    `every_unreadable_fact_is_unknown`,
    `a_restart_in_the_same_boot_is_no_gap_and_asks_no_journal`,
    `the_next_boot_in_the_list_is_no_gap`,
    `a_boot_without_the_agent_is_signed_at_the_next_start_never_clean`,
    `boots_not_knowable_are_unknown_never_clean`,
    `a_restart_and_a_normal_reboot_stay_clean_and_sign_nothing`,
    `the_last_runs_boot_is_read_from_the_last_run_only`,
    `the_last_runs_boot_is_the_chains_then_the_state_files`.
  - **The heartbeat verifier tells a stop that never came back.** After a
    clean stop beat it said `STOPPED` ("expected only during
    maintenance", exit 15) at every check, forever, even while the export
    answered and the agent never started again. Past the grace of a
    maintenance stop (`--max-stopped-secs`, default 900 s, on the
    verifier's clock since it first saw the stop) it now says `NOT_BACK`
    (exit 18; 17 stays nn-admin's permission refused); a source that
    cannot be read stays `SILENT`. Tests
    `a_stop_that_never_comes_back_is_not_back_past_the_grace`,
    `a_stop_with_the_source_gone_is_silent_not_not_back`,
    `every_alert_has_its_own_exit_code_never_17`.
  - **`uninstall.sh --purge` removes a refused package's leftovers**: the
    `.dpkg-new` and `.dpkg-tmp` dpkg leaves beside one of our own paths
    (our binaries, units, slice and journald configuration) when the
    agent refused its rename — by their exact names, never a pattern over
    the directory. Test
    `purge_removes_the_dpkg_leftovers_of_our_own_paths_only`.
  - **Docs.** HEARTBEAT.md: the verifier is the witness of a host where the
    agent does not start. KNOWN_LIMITATIONS.md and the trust model: root
    can keep the agent from starting at boot with writes the host does not
    record; the signing key is readable by root code that runs before the
    agent at every boot, not only at the install (residual R016); the
    generator directories, `default.target` and the boot loader's
    configuration are not watched by file integrity.
- Lot 386 (the rc12 soak's R18, Debian 13, systemd 257; the last doc
  truths; `UPGRADE_NOTES_WAVE4.md` §71).
  - **systemd-networkd's sysctl monitor re-attach is told truthfully, still
    refused.** An upgrade restarted networkd while the agent ran; its
    `sysctl_monitor`'s new attach to the root cgroup's `cgroup/sysctl`
    slot was refused (as it must be: after the agent's sysctl judge it
    could rewrite what it judged) and signed `NN-L-AT-001` High, "an
    attempt on the sensor itself", raising ENGAGED. The `bpf` hook now puts
    the attached program's tag in the record (the refusal depends on
    nothing read for it), and the decision thread, past the bus's lineage
    barrier, proves the re-attach a known root program's
    (`known_system_prog::known_reattach`): the tag is the one of the
    program the packaged networkd attached before the agent started (lot
    304's proof, kept in memory by the kernel-state round), and the
    attacher executed the packaged `/usr/lib/systemd/systemd-networkd`
    (device and inode as of the attach), as `systemd-network`, forked by
    PID 1 to run it (the kernel's fork record), in
    `systemd-networkd.service`'s cgroup. Then the record is Low, `refused
    by the coexistence policy: systemd-networkd's sysctl monitor
    re-attached after the agent started; networkd runs without it until
    the next boot`, and raises no posture; anything else stays High, now
    with the program's tag. One packaged-file view shared with lot 373's
    bpftool proof. Tests
    `a_networkd_monitor_reattach_is_proven_by_its_identity_and_its_tag`,
    `a_reattach_s_facts_are_the_lineage_s_as_of_the_refusal`,
    `a_reattach_s_reference_is_a_program_loaded_before_the_start`,
    `a_refused_root_attach_is_marked_a_known_reattach_only_when_proven`,
    `a_proven_networkd_monitor_reattach_is_low_and_any_other_high`,
    `a_proven_monitor_reattach_raises_nothing_and_any_other_impairs`,
    `a_known_root_reattach_s_record_round_trips`,
    `a_reattach_s_tag_is_compared_before_any_proc_read` (the tag first: a
    program that is no reference costs no `/proc` read); the ratchet
    `a_known_probe_is_marked_after_the_lineage_barrier` extended. The
    ratchet `the_bpf_hook_refuses_a_cgroup_sysctl_attach_to_the_root` pins
    the root branch literally again — the record (the tag read inside its
    call) and the refusal, no condition and no return between them — and
    now the whole judged block, from the target's reading to the refusal.
  - **Docs.** KNOWN_LIMITATIONS.md: networkd's monitor (systemd 257 and
    later), what networkd loses and until when, and when the re-attach
    stays High; "a long stall" instead of a bound (also the
    `agent_stalled` row of INSTALL_UPGRADE_UNINSTALL.md); the Debian 13
    `mount` item says what was measured (a read-only remount of `/`
    refused there too, of `/sys` and `/sys/fs/bpf` not measured) and that
    `pin_lock_changed` is no `integrity:` line. The trust model has the
    criterion and what stays open.
- Lot 385 (pre-alpha Phase 9b, the external tester's findings on rc13;
  `UPGRADE_NOTES_WAVE4.md` §70).
  - **`nn-admin audit verify` takes the agent's audit log by default.**
    The tester's guide (§7), the README's Quickstart and
    `INSTALL_UPGRADE_UNINSTALL.md` gave `sudo nn-admin audit verify`, which
    exited 2 for a missing `--from`. `--from` now defaults to
    `/etc/northnarrow/audit.log`, as `audit read` and `chain verify` do; the
    default must exist (a missing audit log is exit 1, never "0 entries,
    hash chain intact"). A ratchet checks the `nn-admin` commands of the
    README's and the operator guides' fenced command lines against
    `nn-admin`'s help as the golden matrix records it (one more doc fixed:
    `COMBAT_RECOVERY.md`'s `response restore` example). Tests
    `every_documented_nn_admin_command_is_one_nn_admin_takes`,
    `audit_verify_defaults_to_the_audit_log_which_must_exist`,
    `the_checker_reads_commands_and_refuses_wrong_ones`. The README's
    Quickstart no longer says the install "does NOT start anything":
    `install.sh` starts and enables both units (`--no-enable` does not).
  - **`nn-admin host-check` never says `OK` where it could not look.** Run
    without root (as the guide's §8 did), it said `OK admin private key off
    the host — none at the bootstrap paths` with the key in `/root`, and
    `IMA not present` with IMA on. A file this user cannot read now makes
    its row `n/a` with `cannot check: run as root (…)`, and the table counts
    those rows ("run it as root"). The same for a library the preload list
    names in a directory this user cannot search, which read as absent
    (`OK present, loads nothing`). Tests
    `a_check_that_cannot_read_never_says_ok`,
    `host_check_without_root_never_says_ok_of_a_preload_library_it_could_not_see`,
    `a_name_this_user_cannot_look_at_is_unseen_not_absent`. The guide runs
    it with `sudo`.
  - **The agent's own release is no security tool switched off.**
    `nn-admin unlock` left two High `NN-L-EVA-002_SecurityToolSwitchedOff`
    on `/usr/sbin/xtables-nft-multi`, the agent removing its own
    `NORTHNARROW_COMBAT` chain. That flush is told by identity: run as root
    by the agent's own fork (its parent at the exec and its forker by the
    kernel's fork record), its parent in the lineage the agent's image, a
    packaged program of a system directory, and only the agent's chain.
    Any other chain, or the same flush by any other process, a
    `CLONE_PARENT` sibling, an unpackaged copy: still recorded. Test
    `the_agent_s_own_release_flushing_its_own_chain_is_no_switch_off`.
  - **A login made before the install no longer raises ALERTED.** The
    `(sd-pam)` of a user manager older than the agent reads
    `/etc/login.defs` as the manager stops; lot 378 knew it by its
    manager's scope, looked up when the open was judged — and systemd
    removes the scope a few milliseconds after that read (the lab measured
    2 ms between the judgement and the unit's end): a judgement a little
    late (a busy first start, a slow VM) raised ALERTED on an idle host.
    The scope's id is now read by the agent's start's scan, while the
    manager runs; the same membership is asked, of the same scope. Test
    `an_older_manager_s_sd_pam_judged_after_its_scope_is_gone`.
  - **Every link pin of the agent is registered by name.** The start
    warned `link pin name too long for OWN_PIN_NAMES — not registered` for
    `link_cgroup_subtree_control_write` (33 bytes): the kernel's `OBJ_GET`
    check reads the last 32 bytes of the path, and that name had no entry.
    Its id and pin inode were protected, its detach and update refused; a
    name longer than the window is now registered by its last 32 bytes,
    matched in every spelling of the path the agent's other names are. Test
    `every_own_link_pin_name_is_matched_in_every_spelling`.
  - **The tester's guide says what happens.** Scenario 6.8 leaves a
    **locked** COMBAT by design (a stop refused by the kernel is evidence no
    user can produce): its clean-up is `sudo nn-admin unlock`, and §6 no
    longer says the posture always comes down by itself. Also: the advisory
    appears after the first integrity round (within about 30 s), the ten
    decoy files, "degraded" under `alpha` means detect-only, when R001's
    response turns into `would have: KillProcessTree` (COMBAT), `--path`
    matches a part of the name, `NN-L-AT-001` `bpf_baseline` at the start,
    the expected WARN/ERROR lines of a clean install, `hostname -f` in the
    privacy check, and when in doubt, report privately.

- Lot 360 (pre-alpha Phase 4b, F4b-1, P2): **an AppImage's fork-only child
  is judged like its AppImage, and an image named with 31 bytes or more is
  tied** (`UPGRADE_NOTES_WAVE4.md` §53). A type-2 AppImage's zygote child
  (fork, no exec, as Chromium's and Electron's) that connected drew
  NN-L-NET-008 High ("would have: KillProcess") on the five kernels of the
  rc3 round, where lot 355 promised NN-L-NET-007 only. The connect's kernel
  fork record (lot 352) reached the chains' ancestry but never the lineage:
  the child was named from `/proc` at the connect and, in the judgement,
  known only while `/proc` still showed it; it closes its connection and
  exits at once, so its image's mark was "not known" and its flow was
  judged as a staged image's. The runtime is not the cause: the AppImage
  project's `continuous` runtime of Phase 4b is the file lot 355 used (the
  same SHA-256).
  - The connect pump teaches the connect's fork record to the lineage
    (`teach_connect_fork`, as the open sensor's `teach_fork` for a write)
    before it names the flow's image; in a judgement the lineage names a
    process that executed nothing since its fork by that record — its
    forker's exec at the fork and its mark — gone or not, and before a later
    exec of it (`AuthSessionTracker::forked_image_as`, read by
    `image_path_as` and `runs_user_image`). Ratchet
    `xtask/tests/fork_records.rs`: every wire record with a fork record is
    taught by its pump, with the forker's start.
  - The review of #568 (F1): the forker's cached exec answers only when its
    process has the start the kernel read at the fork (a forker's pid an
    earlier process held lends that exec to no fork); at the pump the
    record names a fork only when `/proc` shows that fork running the
    image, never against `/proc` (the forker's exec in place before the
    fork, not yet read), and without either process shown only by a
    staging path — no image or mark that would leave the flow unjudged. F2:
    a cached exec of an earlier process of the fork's own pid is not its
    image. F3: of two records of one pid read out of order, the later
    process's is kept.
  - The review of #568 (Q1): lot 355's tie of an AppImage's mount to its
    image read the image file at the LSM walk's path, which keeps 31 bytes
    of a name: an image named `Bitwarden-2025.1.1-x86_64.AppImage` was never
    tied (R001 High, CHAIN-002/005 Critical on each launch). Its whole path
    is now its daemon's `exe` link, taken when it is the walk's path name by
    name (`common::wire::exe::walk_may_name`: a cut name its start) and
    under no FUSE mount; the device and inode decide, the tie keeps the
    whole path. No eBPF change (the object's bytes are the same).
  - NN-L-NET-008: an empty or unreadable image is no path; a flow whose
    image nothing names is not judged by a path, counted
    by the rule (`images_not_known`) and said in the journal (debug). A
    process named by its `/proc` link alone (no exec or fork record) is
    still judged by that path: the exemption needs the image's mark.
  - Not weakened, stricter: a binary staged in `/tmp`, its fork+exec child
    and its fork-only children keep NN-L-NET-008's kill — a fork after the
    staged binary was executed in place, one whose forker's pid or own pid
    an earlier process held — within the residuals §53 names (the forker's
    in-place exec read only after the connect is judged on its earlier
    image; UDP fork-only senders as before; a fork of an exited fork-only
    forker judged by its path). The fork-only child that exited before the
    pump read it, which drew nothing, is now judged too. An untied FUSE
    mount's program (`squashfuse`, a mount whose image its daemon does not
    hold) and its forks stay judged, as in lot 355.
  - Named tests: `sensors::multiplexer::tests::fork_only_connects::*` (the
    main process, fork+exec, fork-only alive past 2 s and exiting at once,
    an empty image, the staged binary and the untied mount's forks, a
    fork of a fork-only forker, a fork executing after its connect, the
    uid kept; the review's cases: an in-place exec before the fork, a
    reused forker pid, a reused fork pid, the zygote shown and a cut
    program name), `posture::lineage::tests::{a_recorded_fork_is_its_forker_s_image_before_proc_and_after_its_exit,
    a_fork_after_its_forker_s_unread_exec_is_not_named_by_the_earlier_exec,
    a_reused_forker_pid_lends_its_earlier_holder_s_exec_to_no_fork,
    a_fork_on_a_pid_an_earlier_exec_holds_is_its_forker_s_image,
    a_late_record_of_an_earlier_process_does_not_replace_a_later_one}`,
    `sensors::app_image::tests::{an_image_named_with_31_bytes_or_more_is_tied_by_its_whole_path,
    a_cut_image_name_ties_only_the_image_s_own_file}`,
    `wire::exe::tests::a_cut_walk_path_names_the_whole_path_name_by_name`.
- Lot 353 (pre-alpha Phase 3, case X6, P1): **a FUSE over `/proc`, `/sys`
  or the cgroup root does not stall the agent's critical loops; stuck
  restarts are named and a loop is signed** (mounts over the agent's own
  directories: lot 357)
  (`UPGRADE_NOTES_WAVE4.md` §47). A FUSE over `/sys/fs/cgroup` that never
  answered held the integrity and kernel-state rounds in the kernel, on the
  runtime's workers; the admin socket stopped answering, the watchdog
  restarted the agent, and the log said `agent_stop` `sigint`.
  - **Kernel views anchored at the start** (`antitamper_bpf::kernel_roots`):
    `/proc`, `/sys` and the cgroup2 root opened once and checked to be the
    kernel's (`fstatfs`, on a helper thread with a deadline); every read of
    them opened beneath those roots (`openat2`, `RESOLVE_BENEATH |
    RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS`) — the shared readers
    (`state_read`, `mountinfo`, `config_read`), the posture's process table,
    the integrity and kernel-state rounds, the CPU watch, the sysctl judge's
    root, the cgroup floors and guards, the responses' cgroups. A mount
    below a view is read only when it is the kernel's, within 2 s; a FUSE,
    tmpfs or disk below `/proc` or `/sys` is refused. A view covered at the
    start is not read (`kernel_views` degradation). A ratchet
    (`xtask/tests/kernel_views.rs`) forbids a path walk of `/proc` or `/sys`
    outside it.
  - **The two rounds run off the runtime's workers** (`off_the_runtime`).
  - **`mount_over_protected` covers the kernel's views** (a mount at
    `/proc`, `/sys`, `/sys/fs/cgroup` of another file system, or below
    `/proc`/`/sys` of a file system not the kernel's), names the mount's
    source, and is signed High.
  - **The watchdog's stuck recovery names its cause**
    (`stuck_unresponsive`: which ping failed, how many, for how long), the
    agent's stop is `stuck_unresponsive` (not clean: `heartbeat watch`
    DEGRADED), and three recoveries within 10 minutes are
    `agent_restart_loop` (High, a status degradation);
    `stuck_recovery_failed` is High.
  - **The watchdog aborts a FUSE holding an agent SIGKILL cannot end**
    (6.12: a FUSE request already read waits uninterruptibly): only one over
    `/proc`, `/sys` or the agent's own directories with requests waiting,
    signed `fuse_aborted` (High).
  - The CPU count (`kernel_roots::available_parallelism`) and the mount
    roots (`MountEntry::root_key`, cached `statx`) no longer walk or ask a
    FUSE mounted over the cgroup tree.
  - The review of #563 (§47.1): **no signed record walks `/proc`** — the
    anchored names are resolved beneath the directories' descriptors
    (`openat2`/`renameat2`/`unlinkat`, `nn_linux::anchored`) by every chain
    writer (through `ChainHost`'s new `open`, `symlink_metadata`,
    `read_dir_names`, `remove_file`), the flat chains, the COMBAT log and a
    refused start's fallback chain: a FUSE over `/proc` held every signed
    append under the audit lock, a tmpfs made them all fail silently. **A
    signing failure is a degradation** (`signed_log`) and the watchdog's
    (`LoopProgress.unsigned_ms`, `signed_records_failed` High). **Every
    `/proc`/`/sys` read routed** (known-program walk, socket re-bind chmod,
    quarantine, kill's walk without the `procfs` crate, copy-on-write trust,
    ring-drop/package/systemd/kmod scans, the exec checks' `/proc/<pid>/exe`
    and `environ`, the mount table's watch, `current_exe` (the telemetry
    probe's round); per-CPU maps through
    `antitamper_bpf::per_cpu`, the BTF through `kernel_roots::vmlinux_btf`),
    the ratchet a per-function and same-file taint of view paths plus
    third-party calls (it fails on all 38 sites of the review's head). **A mount stacked or
    bound over `/proc`, `/sys` or the cgroup2 root** is High and not
    anchored; a tmpfs over a unified host's cgroup2 root is refused at the
    start, never taken for cgroup v1. **WSL2's `binfmt_misc/status` tmpfs**
    is no longer a High at every boot. **The watchdog's holds are never
    dropped** (removed once all signed). The FUSE abort re-reads the mount
    first.
  - Re-check 1 of #563 (§47.1): **the open sensor's rule refresh** places
    the `/proc/` and `/sys/` carve-outs beneath the anchored roots
    (`kernel_roots::walk_root`) and runs on a thread of its own, its build
    bounded (10 s; a build that does not answer is the degradation
    `open_sensor_rules`, the rules written stay) — it walked `/proc` from `/`
    on a runtime worker, the lab's one `FUSE_STATX`, which stopped a
    one-worker runtime. **The periodic by-path walks run off the workers**
    (the link self-check, the telemetry probe, the installer window's
    close, the shutdown identity, the program images, the watchdog
    exemption); the admin socket's look is bounded (2 s). The canary's
    writer and the tracefs reads beneath the anchored roots; WSL2's
    exemption on WSL's kernel only. The ratchet refuses walks from `/`,
    `*at` and `AT_FDCWD` calls on a view path, slices of view paths and
    their items, view-returning functions, and cross-file calls handing a
    view path (the re-check's four plants). Named: the watchdog's ping and
    hold by path, `/proc/1/root` by path in the file responses, the probe's
    exec by path, the systemd watch's blocking pool.
  - Re-check 2 of #563 (§47.1): a census of every `/proc`, `/sys` and own
    directory path by thread, and every by-path use on a critical thread
    moved. **The decision thread** opens a rule exemption's
    `/proc/<pid>/exe` beneath the anchored root and reads the account
    database there, bounded (200 ms, once a second). **No ransomware burst
    is judged with its I/O on the decision thread**: the sampler and the
    copy check read the host's view beneath the anchored root; a full,
    held (10 s) or stopped dispatcher of slow work leaves the burst judged
    without its I/O (`unprepared`; degradation `ransomware_slow_work`).
    **The admin socket's whole check** (look, clear, bind, mode) runs on a
    helper, never in the serve loop; the start's bind is bounded. **The
    watchdog's connect and records** run on helpers with deadlines. **No
    exec walks a view**: workers by `execveat` of the image's descriptor
    (R004's own launch `/dev/fd/<n>`), the deny self-test by the path
    `/proc/self/exe` names; the probe's spawn off the runtime. The file
    responses and the CoW journal through `kernel_roots`; one systemd
    question in flight. The ratchet follows fields, execs, imported
    helpers, closures handed a view, callables and transitive returns, and
    fails on the re-check's plants; a harness test (`agent/tests/fuse_stall.rs`)
    runs the critical loops under a FUSE that answers one lookup.
  - Re-check 3 of #563 (§47.1): **the namespace tests run in CI.** The CI
    test job enables unprivileged user namespaces (AppArmor's restriction
    lifted on the runner), and under CI a test that runs in a user and
    mount namespace fails instead of skipping (`fuse_testing::ran`; the
    ratchet `xtask/tests/namespace_tests_in_ci.rs`): the FUSE harness and
    the watchdog's `by_path_bounds` had "passed" there in 0.00 s. §47.1 now
    states what the lot does not cover — the integrity round's, the
    watchdog's markers' and `bpf-foreign`'s by-path steps in our own
    directories, `trusted_exe` and `ran_host_file` on the decision thread,
    the ratchet's bypasses — each to be closed by the mount refusal, lot
    357.
  - Fix round 5 of #563 (§47.2): **the decision thread reads the views
    under its filter, and the bpffs is a view of its own.** The decision
    thread's seccomp filter refuses `openat2` (R14c-1): every read beneath
    the anchored roots failed there with `EPERM` — no process fact (uid,
    cgroup, `exe … sha256`), so no exemption by executable matched and an
    injection into an exempt process was not signed (the KVM suites'
    `EXEMPTION REVOKED`). Refused, `kernel_roots` now walks one name at a
    time (`openat` `O_PATH`, each step's mount read from the kernel's cache:
    a mount below the root is `EXDEV` before anything is asked of it; the
    file reopened through its checked descriptor). `/sys/fs/bpf`, a mount
    below `/sys` that the `/sys` root does not cross, is anchored as its
    own view: the start-in-cgroup tracker's pin directories beside the pin
    root are made and removed again (a planted one was left, the debug
    plant never made).
  - Re-check 4 of #563 (§47.3): **the decision thread's last open of a
    walk crosses no mount, a sysfs link's `..` is walked beneath the root,
    and an injection into a process whose exemption could not be judged is
    signed.** The one-name-at-a-time walk (fix round 5) opened the file it
    reached again by name through `self/fd/N` beneath the `/proc` root — a
    plain lookup of `<pid>/fd`: a tmpfs over `/proc/<agent pid>/fd` gave
    the decision thread its files for every fact (the uid, the cgroup, the
    `Tgid` its marks are read for), a FUSE there held it. It reopens through
    the thread's own `thread-self/fd` now, every name of the way checked
    (kept per thread), the entry itself procfs's, and the file opened is
    compared with the one the walk reached (mount and inode: `EXDEV` on any
    difference); a directory is opened again through its own descriptor
    (`.`). `chmod_fd` and `reopen_fd` go the same way. A link whose target
    climbs with `..` (`/sys/class/net/lo -> ../../devices/…`) was `ELOOP`,
    then a plain `openat` that crossed mounts: the walk follows it from the
    link's directory, never above the root, each step's mount checked; and
    `openat2` beneath a root, whose `..` answers `EAGAIN` while any rename
    or mount on the host races it, is tried again, then walked. An
    exemption judged by a fact of the process that cannot be read while it
    is there (a mount laid below `/proc/<pid>`) is no longer "none covers
    it": code injected into that process is signed (NN-L-AT-001, `EXEMPTION
    UNJUDGED`), saying which exemption and why. At the merge of #564: the
    AppImage daemon's facts are read beneath the anchored `/proc` root.
- Lot 356 (pre-alpha F3-8, P2): **a window's held BPF load is always
  signed, never rate-limited.** `bpf_held_load` (a program the content
  judge refuses outside a trusted-installer window, loaded inside one and
  held) was a "minor" record: it spent the per-CPU budget of the
  non-decisive refusals (50 a second), and a flood of refused uses of an
  earlier held program on the CPU held it back — the program held, its
  record only the anonymous `minor_denial_rate` count (the lab: 1 in 3 on
  6.8; every kernel).
  - **A third class, the sole traces** (`wire::is_sole_trace`): the held
    load and the kernel-state round's findings (`kernel_taint`,
    `sysctl_root_prog`, `bpf_unseen`, `bpf_baseline`, `cpu_confined`) left
    `is_minor_denial`; the posture's equivalence test pins the three
    classes (decisive, minor, sole trace).
  - **Kernel:** `hold` signs through `inode_protect::emit_sole_trace` (no
    budget, no dedup); a ring with no room refuses the load (fail closed),
    counted in the new `RING_DROPS` slot `held_load_unsigned` (31), and
    (the review of #565, F1) keeps its id held: a handle taken by id
    between the id's allocation and the hook kept the refused program, and
    with its id let go its runs and attaches after the window were let
    through, unnamed (`a_held_load_refused_for_want_of_room_keeps_its_id_held`:
    no eBPF program removes a held id). A ratchet
    (`xtask/tests/kernel_halves.rs`) keeps the sole traces' operations and
    that writer to `hold`; (F3) an `as` alias, a constant or a literal no
    longer carries a sole trace into a budget
    (`no_alias_or_literal_carries_a_sole_trace_into_a_budget`). (F4) The
    journal says `held_load_unsigned` loads were REFUSED, not "events lost".
  - **Agent:** a sole trace is logged and stored past NN-L-AT-001's record
    budget for the uid (`budget_admit_sole_trace`) and (F2) takes no token
    of it (`detection_budget::admit_unspent`); the bus never coalesces or
    caps one (`core_bus::sole_trace`: no flood of P0, it takes the reserve
    and waits for room).
  - **The kernel-state round's quota (the review of #565, F2).** Root makes
    BPF objects at will, and each unseen or baseline object was one High
    record, uncapped: a round now names at most `ROUND_QUOTA` (32) findings
    of each kind, the most dangerous first, and signs the rest in ONE
    `sole_trace_summary` record (`FS_OP_SOLE_TRACE_SUMMARY`, 48;
    `wire::SoleTraceSummary`: each kind's count), counted in `nn-admin
    status --key` (`kernel_state_held_back`) and listed `suppressed` in
    `/run/northnarrow/bpf-foreign` (`kernel_state::within_quota`;
    `a_flood_beyond_the_round_s_quota_is_quota_records_and_one_signed_summary`,
    `one_kind_s_flood_never_holds_back_another_kind_s_findings`,
    `a_flood_of_sole_traces_leaves_the_uid_s_decisive_refusals_their_records`).
    Its re-check: (R1) 40 outlivings in a round held 33 to 40 back, so a held
    load refused for want of room — named only by its outliving — could end
    counted only: a held program's records (its outliving, the program found
    unseen or in the baseline, marked by `bpf_crossview::mark_held`) are of
    no kind, never under the quota
    (`a_held_program_s_records_are_never_under_the_round_s_quota`). (R2) an
    XDP program among a thousand socket filters was held back (one rank), the
    summary named no object and no later round named it: a BPF object is
    ranked by what it can do (`bpf_prog_class::reach`: a held program, an
    fmod_ret, a hidden program's link; kprobe, tracing, LSM, struct_ops,
    syscall, XDP, tc; the others; socket filters and cgroup_skb last), the
    summary's `comm` names each kind's highest-ranked, first and last held
    back, and what a round holds back is carried into the next until named
    (`kernel_state::Quota`, at most `CARRY_MAX` 1,024; the summary's
    `target_ino` bits 0–15 count the carried, in place of the outlivings;
    `an_xdp_among_a_thousand_socket_filters_is_named_the_round_it_is_found`,
    `the_summary_names_each_kind_s_highest_ranked_first_and_last_held_back`,
    `what_a_round_held_back_is_named_by_a_later_round_once`).
  - Audit of every "minor" kind in `UPGRADE_NOTES_WAVE4.md` §50; a privileged
    e2e (`a_flood_of_minor_refusals_never_hides_a_held_load`: a flood of
    refused handles on one CPU, then 64 window loads there, each signed with
    its program id).
- Lot 355 (pre-alpha): **an AppImage's program is judged by its image, not
  by its runtime's `/tmp` mount.** An AppImage serves its image read-only at
  `/tmp/.mount_*` and runs its programs from there: every launch on a
  desktop was R001 High, then NN-L-CHAIN-002 or -005 Critical ("would have:
  KillProcessTree") once the program or its zygote's child connected, and
  NN-L-NET-008 High — lot 352's lab, an Electron-style app and Chrome for
  Testing's headless shell; the same programs run from the home drew
  NN-L-NET-007 Medium only.
  - The exec pumps (`nn_linux::sensors::app_image`) mark such an exec
    `exe_flags::USER_IMAGE` when the kernel's state ties the mount to the
    image file the user ran: a read-only FUSE superblock the exec's user
    mounted, on no FUSE mount, entered by the process that had just
    executed the image file (the user's own regular file outside the
    staging directories and the system trees, still that file) by a path
    under the mount point, with a daemon of that image file (device and
    inode) started since, not stopped or traced, holding `/dev/fuse` and
    the image file itself, and no other regular file a staged image could
    be served from; later execs of the mount's files while that mount and
    daemon are there. The LSM program's exec check, which the posture
    judges, is read the same way.
  - One door for "staged": `rules::staging_judged_path` /
    `rules::is_staged_exec` for an exec, `AuthSessionTracker::staged_image_as`
    (the spawn cache's `user_image`, a fork's its forker's) for a flow or an
    ancestor — R001..R003, the chains' staging precursor (CHAIN-002, -005,
    -007, the late completions too), the posture's exec arm, NN-L-NET-008,
    the transfer-tool and impair rules' staged-ancestor tests; ratchet
    `xtask/tests/staged_images.rs`. `MountEntry` keeps the mount's and the
    superblock's options.
  - Still judged: an AppImage itself in a staging directory, or a legit
    one made to serve a file staged there (`TARGET_APPIMAGE`), another
    user's, one installed in a system tree, one extracted; a writable FUSE
    mount; `squashfuse` serving a downloaded file, whatever AppImage runs
    meanwhile; a mount over a FUSE mount; tracepoint mode; and everything
    the program then does (its credential read is NN-L-FIM-017 as for any
    user program). Residual: `docs/operator/UPGRADE_NOTES_WAVE4.md` §49.
  - The review of #564:
    - the type-2 runtime's documented `TARGET_APPIMAGE` made a user's legit
      image serve a squashfs staged in `/tmp`, whose programs were then
      the image's (no R001..R003, CHAIN-002/005/007, posture staging,
      NN-L-NET-008): the daemon must now hold the image file itself open
      (device and inode, by its descriptors) and no other regular file
      under a staging directory, unlinked, on a memory or FUSE filesystem,
      or a `memfd` (each descriptor's filesystem read from its `fdinfo`,
      so a FUSE file there is not `stat`ed);
    - a traced daemon (`TracerPid:`, a `PTRACE_SEIZE` leaves it running)
      ties nothing (lot 364 withdraws this entry's "the image's path is
      never read through a FUSE mount": a file system that does not answer
      can still delay the exec reading, signed by the sensor self-test;
      `UPGRADE_NOTES_WAVE4.md` §49);
    - the pump reads the mount table only for an exec on an anonymous
      device (FUSE's) that may tie, keeps its record by pid in the order
      noted (no scan of it per check or per eviction);
    - NN-L-NET-008, the transfer-tool and impair tests read the spawn
      cache's mark only when the cache's image is the path they judge;
    - ratchet `staged_images.rs` counts the prefixes' constants, a cut
      (`strip_prefix("/tmp/")`), a prefix without its slash or on a `Path`,
      and the door's own file outside its items; the ratchets' scan leaves
      `cfg(all(test, …))` items out (`proc_links.rs`'s pin lowered);
    - the residual (§49) says the swap needs no mount namespace.
- Lot 354 (pre-alpha Phase 9, part 1): the docs match the code, the
  operator's help, the protocol version.
  - **README figures checked by a test.** `xtask/tests/readme_figures.rs`
    counts from the code the rules (95: 87 in the engine, 8 outside it),
    their strongest test (35 / 55 / 5), the ATT&CK mapping, the deny hooks
    (22 mandatory, 6 optional), the eBPF programs (117, the 2 iterators
    included), the test functions (a floor less than 200 under the count:
    more than 5,500), the golden
    cases (35 decision, 15 posture), the fuzz targets (14) and the Kani
    proofs (4: the README said 11), and fails when the README states
    another figure anywhere. GOLDEN_REPLAY.md §3 lists the 7 cases it
    missed, and a test keeps both tables whole.
  - **README claims.** Untrusted kernel modules and foreign BPF loads of the
    nine refused types are **refused** (with the signed opt-outs
    `--allow-bpf-tools` / `--allow-bpf-loader`), not "recorded, not
    refused"; `prlimit`, scheduler, nice and I/O-priority starvation are
    refused (the "not refused yet" lines were stale); the coexistence with
    bpftrace, BCC, Falco and Tetragon stated as the code behaves.
  - **The operator's help.** `nn-admin --help`, `install.sh --help` and
    `uninstall.sh --help` name no lot, review, audit finding or design
    section; every option has help (the shared `--socket`, `--agent-id-file`,
    `--json`, `--key`, … from one table); `install.sh --help` lists its
    package-hook options and its exit codes. `nn-admin canary deploy
    process` says the decoy is the operator's to place (it said it
    materialised one), `canary burn` that the decoy file stays. Ratchets:
    `xtask/tests/operator_help.rs` and nn-admin's `help_text_tests`.
    `docs/operator/NN_ADMIN.md`: every command (8 had no word in any
    operator document), the roles, and every exit code of nn-admin,
    install.sh, uninstall.sh and the agent.
  - **`NO_COLOR`.** nn-admin's colours obey `NO_COLOR` (one helper); the
    colour never carries the message alone; no tracked shell script prints a
    colour. Ratchets over every binary's production code (a terminal check
    only next to `NO_COLOR`, whatever its spelling; an escape sequence only
    in nn-admin's helper; the daemons' log layer from `stdout_ansi`) and
    every tracked shell script (`xtask/tests/operator_help.rs`).
  - **`PROTOCOL_VERSION` 2.** The admin envelope's version marks the formats
    changed since 1 (the status reply grew by appended fields), and a version
    1 envelope is refused as unsupported (`OLDEST_PROTOCOL_VERSION`), not
    misread. The live socket speaks bare frames: the version has no effect
    on it today. Ratchet: `a_pinned_frame_changes_only_with_a_new_protocol_version`
    fails when a frame pinned by `encoded_frames_are_pinned` changes while
    the version stays, and `xtask/tests/protocol_history.rs` when a row of
    its history is edited in place.
  - **`install.sh` checks the signed checksums itself** (the review of
    #562). With `SHA256SUMS.asc` next to `SHA256SUMS`, it verifies the
    signature with `gpgv` against the tree's copy of the committed release
    key (`mk-tarball.sh` ships it) and the fingerprint it pins, then reads
    the tarball's checksum from that signed copy. On a host with no
    attestation verifier (Ubuntu 24.04's gh 2.45) a release then installs
    with no flag, recorded as a level of its own, `signed-checksums`
    (`nn-admin host-check`: OK). A bad signature, a signature by another
    key or a release key missing from the tree is refused whatever the
    flags; a verifier that ran and refused is not overruled by the
    signature. Tests with throwaway keys (`xtask/tests/install_scripts.rs`).
  - **The install guide, as a tester uses it.** A verification without
    `gh attestation` (the tag's SSH signature, then `SHA256SUMS.asc`, a new
    OpenPGP signature of the checksums by the release key, checked against
    the key committed at the tag); gh 2.49+ stated for the attestation; what
    `--allow-unverified` means and when not to use it; the upgrade's
    measured window without all LSM programs; the uninstall's exit codes; the
    `.rpm` not lab-tested; the three SBOMs (not covering the eBPF crates); a
    start refused for missing deny hooks leaves the attached ones pinned.
  - **The upgrade's lines name the builds.** `install.sh --upgrade` printed
    "0.0.1 → 0.0.1" between two builds of one version; each side now names
    its build (the release's `git describe`, the agent binary's SHA-256).
  - **The journal's effect of an absent optional kernel field** named the
    DNS decoder for every field; it names the field's own effect now.
  - **Lab suites** expect what the release's BPF guard does: a foreign
    handle on the agent's maps refused as `bpf_handle` (C08, C35, C36, C43),
    and the maps and programs read with bpftool inside a window (T0, T1,
    S1, S7).
  - **Drafts for testers** (until rc-final):
    `docs/operator/KNOWN_LIMITATIONS.md`, `docs/operator/TESTING_THE_ALPHA.md`.
- Lot 352 (pre-alpha Phase 4, detection efficacy): three documented cases
  that fired on no kernel.
  - **NN-L-FIM-002 — a hard link of a watched setuid binary into
    /var/tmp never fired.** The link record carried the SOURCE
    (`/usr/bin/passwd`), never in a user-writable directory, and the drain
    dropped it as a no-op touch (a link changes no content). The link hook
    now sends the new link's path as the kernel's dentries name it
    (`FimLinkRaw`: the drift record and the walk, the open sensor's slot
    layout, on the FIM ring, told apart by size); the event names it in
    `dest_path`, a `Linked` is never content-suppressed, and the rule judges
    the new link (a walk deeper than its 16 names fails closed).
    `fim_rename_observe` is untouched (512/512 bytes of stack).
  - **NN-L-FIM-008 — only direct children of /lib/modules were seen.**
    `/lib/modules/$(uname -r)/x.ko` (the documented case) is a write in a
    subdirectory nothing watched. The module trees (`/lib/modules/`,
    `/usr/lib/modules/` on merged-/usr) are critical trees of the file-open
    sensor: a write-open up to 10 directories below every kernel version's
    directory (11 with a separate `/lib`; review of #561), is the tree's `Created` (`FMODE_CREATED`) or `Modified`, judged by
    NN-L-FIM-008 (no eBPF change). A package transaction's writes are one
    Low record per package-manager process within 15 minutes, the rest
    counted as coalesced (`KmodTreeWrites`); the host's depmod writing the
    indexes is Low; NN-L-FIM-001 leaves the tree to NN-L-FIM-008.
  - **NN-L-CHAIN-004/005/006 — a descendant that never executed lost the
    chain.** The ancestry learned edges at exec only, so a Python
    `os.fork()` child, a shell's subshell or a daemon's intermediate (the
    e2e's recipe in Python fired on no kernel) broke it. The kernel's fork
    record now carries, per fork, the forker's start and the child's
    *anchor* — the nearest process up the forks that had executed
    (`fork_record::fork_anchor`) — in the exec record (`fork_parent_start`,
    `fork_anchor`) and, for a process that executed nothing since its fork,
    in its connect record (`TcpConnectRaw` 80 → 104 bytes,
    `Event::TcpConnect::fork`). The chains' tree enters an exec under its
    forker, a fork-only process under its forker and a forker that never
    executed under its anchor, never under a pid the tree knows as another
    process.
  - **The review of #561.** A fork record whose forker started before the
    process the tree holds at its pid is stale (the forker exited, its pid
    reused): it is not followed, and the store never enters a start older
    than the one it holds for a pid — a reused pid's `/tmp` exec no longer
    lends a benign daemon's worker NN-L-CHAIN-005. A later exec of the same
    process (`sh -c '…; exec python3'`) keeps its edge: an orphan no longer
    goes back under its reaper. The ancestry ratchet names `observe_spawn`
    as an identifier (a function path too), and `observe_spawn` is
    crate-private.
  - **The re-check of #561.** A credential read or a canary trip keeps the
    start of the process that made it (`FimEvent::modifier_start`, the
    trip's `accessor_start_ns`; the kernel's open record now carries the
    reader's start, `FimDriftRaw::modifier_start`, no layout change), under
    whatever key the ancestry tree gave it. An ancestor walk counts it only
    for that process: a fork-only process that takes an exited intermediate's
    pid (a double-forked daemon's) and reads a credential store or trips a
    canary no longer lends a Critical NN-L-CHAIN-004/006 to the daemon's
    worker — whether its read went under the intermediate's key or a stale
    fork record handed it there. The same pid's own chains and the reader's
    children are unchanged. The ancestry ratchet also refuses a store
    wrapper over the forker's hop and `observe_exec`/`observe_fork` named
    outside the chain rules' `observe_lineage`.
- Lot 351 (the review of #559): two pre-existing P2 and #559's P3s.
  - **F1 — a log truncated back to its signed baseline's exact content was
    dropped as a no-op** (no drift row, no NN-L-FIM-005: the lines written
    since erased without a trace). A file read smaller than the drain last
    read it (`InodePathMap::last_size`) is drift whatever the baseline says
    (`process_drift`: `shrank_since_read`).
  - **F2 — `is_interactive_admin` took any descendant of a sudo or su**,
    `sudo -A`'s askpass helper included (the user's program, as the user,
    before authenticating): a root payload below it was R009 Low, no kill.
    The elevation hop vouches only through the process it ran as root after
    authenticating — the first exec of its child's process (the spawn
    cache's history), forked by it (the kernel's fork record), real uid 0,
    no PAM helper (`elevation_walk`, `elevated_child`); one walk for the
    check, its status and its journal reason. Ratchet: `ELEVATION_EXES` and
    the PAM helpers are `AUTH_BINARY_EXES`.
  - **#559's P3s.** `uninstall.sh` removes the agent's empty containment
    cgroups (`blocked.scope`, `throttled.scope`) and leaves a held one —
    neither killed nor released, its processes and the containment record
    printed, the slice not stopped; removes `/etc/systemd/system.control`
    only when the first install recorded making it (`made-dirs`,
    `record_made_dirs`); removes directories in systemd's trees through
    `rm_tree` (never a mount point, `--one-file-system`; a ratchet forbids a
    plain `rm -rf` there). "Low every time" in the guides is exact now.
  - **The review of #560 (A) — a sudo or su that root ran vouched for its
    child**: only the child's uid was checked, not who ran sudo. After a
    local privilege escalation, `sudo ~/payload` (in place or from a fork,
    with or without an askpass helper) was R009 Low, no kill, and held the
    FIM rules' kill and the impair sanction. A sudo or su whose own exec ran
    as real uid 0 vouches for nothing now (`invoked_by_root`; sudo's monitor
    by the front-end's exec), and the walk goes on to an outer elevation;
    `sudo su -` and `sudo sudo` are judged by the outer sudo
    (`is_monitor_of` keeps the old pass-over for sudo's monitor only).
  - **The review of #560 (D, E)** — `uninstall.sh`: a kill cgroup left by an
    interrupted kill (`blocked.scope/neutralize-*`) is removed when empty,
    thawed when held; every process left is named by pid and command; a run
    that leaves any exits 4 (`--package`: 0). The FIM residual of an empty
    baseline (it recurs after every rotation) and `is_credential_reader`
    are named P3s (`UPGRADE_NOTES_WAVE4.md` §45).
  - **The re-check 1 of #560 (H(b)) — a sudo was recognised by its path
    only**: a fake `/usr/bin/sudo` in a chroot or a private mount namespace,
    executed with the caller's own real uid, vouched for the root payload it
    forked (R009 Low, the FIM kill hold, the impair sanction). The sudo or
    su that vouches must have its image now (`cannot_vouch`: `Entry::image`,
    `ROOT_DIR` in PID 1's mount namespace, as #555 F1's `go`), and
    `ROOT_DIR` also needs PID 1's root directory (`exec_facts::same_root`:
    a chroot's view of the executed path's directory is root's choice).
    `uninstall.sh --help` lists its exit 4.
  - **Residual, P2 (H(a), named for a later lot):** a local privilege escalation that hands its payload to an administrator's sudo still gets the session's cover (§45).
- Lot 350 (the pre-alpha's Phase 2): our own install, boot and uninstall
  raise no High; `uninstall.sh --purge` leaves nothing undeclared. Each
  record is told by identity, none by a name.
  - **F2-1 — NN-L-FIM-005 on `/var/log/syslog` at a fresh install (Ubuntu,
    4 of 10).** Nothing of the install touches rsyslog: a record leaves the
    kernel at the close of any file of the inode, and the first-boot
    baseline's read (then the drain's own re-hash) closed the log rsyslogd
    holds open, emitting appends that read had already measured — "no
    growth". The drain keeps the SHA-256 of its last read beside its size
    (`FimEvent::unchanged_since_read`), and rsyslogd's carve-out takes the
    same bytes only with the kernel's record of `O_APPEND` writes by rsyslogd
    alone. The size a file had when it was watched is read before the kernel
    watches it.
  - **F2-2 — R009 High for `sudo ./deploy/uninstall.sh` at a terminal (3 of
    7).** The agent's journal (a new line saying why a session was not an
    administrator's) named it: "lineage lost at sudo's monitor". A shell
    running `sudo` as its last command executes it in place; the monitor,
    forked in the tick of sudo's exec, shows a start rounded down to a time
    its parent still ran the shell, and was not known as sudo's. The fork's
    image is now read as the parent's exec of the file the fork runs within
    the fork's window (an authentication binary's only, as lot 278). And
    sudo-rs and su-rs (Ubuntu 26.04's `sudo`) are elevation and
    authentication binaries; a ratchet keeps every sudo/su image of the exec
    policy in the session check's list.
  - **F2-3 — R005 High and the posture ENGAGED at every boot of a cloud
    image (Debian 13, Ubuntu 26.04).** cloud-init's own `nc -U
    /run/cloud-init/share/<phase>.sock` (cloud-init 24; cloud-init 25 — Debian
    13 — asks with `nc -Uu -W1 <socket> -s <return socket>`, a unix datagram
    socket; the two argvs exactly) (`crate::posture::cloud_init`: the
    packaged netcat's file from a root-only directory, root's, that argv and
    no inet stream, in the cgroup of the cloud-init unit of that phase,
    forked by the unit's `ExecStart=` shell, PID 1's fork) is R005 Low and no
    ExploitAttempt; any other netcat is High.
  - **F2-5 — what a purge left.** `northnarrow.slice` is stopped (loaded and
    active until the next boot), the empty `system.control` directories and
    the journal namespace's runtime directory and varlink socket go, and
    `--purge` removes `/var/log/northnarrow`. A purge after an uninstall that
    kept the state failed on Debian 13 (it waited for systemd's own BPF-LSM
    programs): with nothing of NorthNarrow able to hold one, other products'
    are not waited for. The modules the kernel loaded on demand
    (`nf_tables`, `unix_diag`) are not unloaded — the host's firewall may use
    them — and are listed with the host's own logs as what remains
    (`INSTALL_UPGRADE_UNINSTALL.md` §3).
- Lot 348 (alpha false positives, round 4): the last records a tester on
  Ubuntu 22.04/24.04 or Debian 13 with containers saw, each told by identity
  (the writing thread, the kernel's exec records, the lineage, a file's
  device and inode), never by a name.
  - **A controller change above the agent (NN-L-AT-001 `sched`, kernels
    before 6.5).** Enabling a cgroup v2 controller re-homes every task of
    the subtree in its own cgroup, and before 6.5 the cpuset controller's
    `cpuset_can_attach` asks `security_task_setscheduler` of each — the
    agent's threads among them, whose CPUs and nodes nothing changes. The
    scheduling deny refused it: on Ubuntu 22.04 `+cpuset` was never
    enabled at the root, systemd, runc and containerd-shim retried at
    every container start (three or four High records each) and `docker run
    --cpuset-cpus` failed. A new fentry on `cgroup_subtree_control_write`
    (`agent-ebpf/src/controller_change.rs`) marks the writing thread for the
    write's length — dropped at the end of the write by the move guard's
    clear (fexit `cgroup_file_write`), 5 s at most — and the scheduling deny
    lets through only that thread's check. Attached only with the clear;
    without it the change is refused as before. Another process's
    `taskset`, `chrt`, `sched_setattr` or `timerslack_ns` write on the agent
    is refused and signed as before (ratchet
    `xtask/tests/cgroup_guard.rs::a_controller_change_s_scheduling_check_is_the_writer_thread_s_only`).
  - **An account tool in a package transaction (NN-L-FIM-003, -018).** A
    maintainer script's `adduser` (docker.io's dependencies on 22.04 and
    26.04) runs `useradd`, `usermod`, `chage`, `chfn`: their writes of
    `/etc/passwd` and `/etc/shadow` were Log + High — the account-tool
    wrapper turned the kill into a Log at the rule's severity, and the
    package wrapper outside it passes every Log through, so the catalogue's
    "a package transaction at Low" never applied to them. `AccountTool` now
    records an account tool (by the kernel's exe) in a package transaction
    (the lineage's: a package manager root executed whose run covers the
    write) at Low; root's account tool outside one stays High, any other
    writer keeps its verdict (`account_tools_in_a_package_transaction_are_recorded_low`;
    `systemd-sysusers` and lastlog's NN-L-FIM-018 too).
  - **A dpkg trigger's initramfs build (R011).** `update-initramfs` run by a
    dpkg trigger (Podman's `fuse3` on Debian 13; a kernel update on Ubuntu
    22.04) runs the hook `hooks/kmod` (comm `kmod`, a shell script) and,
    where initramfs-tools do not use `dracut-install`, a hundred `modprobe
    --show-depends --set-version=<kernel>`: each was recorded High (lot 283b
    and 287 took the kill only). R011 records them Low when the exec pump
    read both the packaged builder (its device and inode, run by root) and a
    root package manager in the lineage at the exec, the environment not
    refused, and the exec is the system's modprobe asked to load nothing or
    a `#!` script of a system tree outside the tools' places, run by a
    non-tool interpreter, whose image is the host's file at its path
    (device and inode) in a directory root's and writable by no one else,
    both checked on the host (`AuthSessionTracker::is_host_file_in_root_dir`:
    the pump gives a script no `ROOT_DIR`, its process's image being the
    interpreter — the lab's first after-round found the hook still High)
    (`a_dpkg_trigger_s_initramfs_hook_is_recorded_low_by_identity`).
    An administrator's own `update-initramfs` keeps lot 287's High.
  - **The module tool pump knows a runtime installed a second ago (R011,
    the mini-hunt).** containerd's first start inside `apt install
    docker.io` on Debian 13 asked for `aufs` before the minute's census had
    recorded the new `containerd`: lot 347's runtime exemption, which judges
    the forker by its installed image, did not apply (High, `would have:
    KillProcess`). The pump records the installed runtimes and managers
    again (at most once a second, a few `stat`s) before it keeps a module
    tool's facts (ratchet `decision_path_io.rs::the_exec_pump_reads_a_module_tool_s_exec`).
  - **After #554 (its re-checks' residuals).** N2: a size setattr explains
    a later shrink of a log (NN-L-FIM-005's `truncated_by_another`) only
    when the drain read the file smaller after it — a same-size `ftruncate`
    or an extension by another process no longer does
    (`a_size_setattr_that_shrank_nothing_explains_no_shrink`). Lot 347's F6
    residual: the utmp unit's writer of a login record is the process at
    the pid only when it started at the record's writer start
    (`modifier_start`), read before and after its image and cgroup — a
    descriptor held open past the writer's exit no longer lets a pid reused
    before that close pass
    (`a_login_record_held_open_past_its_writer_s_exit_keeps_no_unit`). The
    agent refuses to start when `--watchdog-exe` is its own executable
    (`a_watchdog_exe_that_is_the_agent_s_own_binary_is_refused`); the trust
    model names `--watchdog-exe` a root-controlled setting.
- Lot 347 (alpha false positives, round 3): a container host's normal work —
  docker, containerd, podman — and the shutdown record, each told by
  identity, never by a name or a path alone.
  - **runc's copy of itself (R004).** runc re-executes itself from a sealed
    memfd copy of its own image (`runc_cloned:/proc/self/exe`, the
    CVE-2019-5736 defence) at every container start, exec and build:
    Critical on Debian 13 (runc 1.1.15, docker.io and podman). The exec pump
    now compares such a memfd, when the exec's parent runs an installed
    runtime or its manager (one `stat` of its image), whole and byte for
    byte with the installed runtimes of its length (`runc`, `crun`: recorded
    with the shells, and again at the exec at most once a second), sealed
    against writing, shrinking and growing (`program_images`, a budget of
    its own); R004 has no verdict when that copy is the file the process
    that made it runs (runc 1.2's forker, or runc 1.1's `runc init` before
    its re-exec, by the kernel's exec records, in any mount namespace:
    rootless Podman's) and an installed manager (`containerd-shim-runc-v2`,
    `containerd`, `dockerd`, `conmon`, `podman`) started the runtime — by its
    exec from a root-only directory, or, for conmon's monitor (a fork that
    never executed), by the installed file the pump saw it run at the exec
    (`RuntimeClone::seen`). Any other memfd exec stays Critical.
  - **containerd's and dockerd's module probes (R011).** containerd 1.7's
    `modprobe aufs` carries the `LD_LIBRARY_PATH` its `opt` plugin sets:
    R011's kill at every containerd start on Debian 13. The packaged
    containerd's or dockerd's `modprobe` (the kernel's fork record, the
    image's identity) of a container runtime's modules, by name, the
    system's tool, is a Low record; the pump keeps `LD_LIBRARY_PATH`'s value
    when it is the one refused variable (`ExecFacts::library_path`), and
    only containerd's `opt` library directories are accepted there. The module's
    file is still R018's at its load.
  - **The shutdown record (NN-L-FIM-019).** `systemd-update-utmp` writing
    wtmp at the host's shutdown, judged before its exec reached the lineage:
    High, a kill (Ubuntu 24.04). The FIM drain reads, at a write of wtmp or
    btmp, the writer's image (`/proc/<pid>/exe`'s device and inode against
    the host's packaged file) and its placing cgroup; the packaged binary in
    its own unit's cgroup has no verdict (`nn_core::fim::unit_writers`).
  - **Lab corpus.** The containers corpus also restarts docker (its start:
    `iptables`/`nft`, module loads), runs a `docker exec` and a build — the
    NN-L-EVA-002 of `xtables-nft-multi` lot 344 named did not reproduce on
    Debian 13, Ubuntu 22.04, 24.04 or 26.04. The `docker exec` step removes a
    leftover `nn-corpus` container first, and its own whatever the exec did.
  - **The review of #556.** (F1) The seals are read AT THE EXEC: the exec
    LSM program reads the memfd's shmem inode (`shmem_inode_info.seals`, two
    new optional BTF offsets, slots 137–138 after lot 345's 135–136; the
    enum, tracepoint and hook-argument slots move by two more: 153 in all)
    and sets `exe_flags::MEMFD_SEALED` when it is sealed against writing,
    shrinking and growing; the pump and R004
    exempt only such an exec — a copy sealed after the exec (an OCI hook's
    memfd, rewritten by its holder) is Critical. A ratchet
    (`kernel_halves.rs`) keeps the flag the LSM program's alone. (F2) The
    runtime compares' budget: 64 MiB a second per uid, 256 MiB of the
    512 MiB reserved for root; a memfd past the budget is kept unverified,
    "not compared (budget)" — root's recorded High, never killed, any other
    uid's (the re-check, N1: a user spends its own share with decoy hooks,
    then a sealed payload of runc's length) the Critical kill, as before the
    lot; root over its own budget is a named residual. (F3) The docs say what R018
    does with an unpackaged module in `/lib/modules`: High, recorded only.
    (F4) containerd's library path: exactly its `opt` directories, kept by
    the pump only when root-only with root-only files (`ctr install` named
    a residual). (F5) The utmp unit's write is exempt only as an append of
    whole login records. (F6) The drain reads the writer's image only for a
    process that started before the record. (F7) A runtime or manager is
    recorded only when its file and directories are root's and writable by
    no one else.
- Lot 346 (alpha, false positives round 2B): a developer's and a
  self-hoster's normal work, each benign case told apart by identity —
  never by name alone (`docs/operator/UPGRADE_NOTES_WAVE4.md` §39).
  - **`go test`'s binaries and `go run`'s program are no staging exec.** A
    program the packaged `go` (`is_go_toolchain`, its exec seen with its
    image — `ROOT_DIR`, PID 1's mount namespace: the review of #555, F1)
    built in its work directory (`<tmp>/go-build<digits>/b<digits>/<name>` or
    `…/exe/<name>`) and forked itself — the one hop above the exec, run
    before the fork — raises no `StagingExec` without a second factor (an
    unlinked image, a mass write). On `main` every developer's `go test`
    held the posture in ENGAGED (lot 340's corpus). The pre-exec check
    (`ExecCheck`, the LSM's `bprm_check_security`) is judged on its kernel
    `ppid` running the packaged `go` (`execs_go_build_output`): the lab's
    first after-round found `go test` still ENGAGED by it — the fork's
    `/proc` image was the test binary by the time the posture read it.
    R001's record stays (lot 283b). Named test:
    `go_test_binaries_and_go_run_programs_are_no_staging_exec`. The
    mini-hunt: `go test` rewriting its archives in its work directory was
    also NN-L-IMP-001 **Critical** (the ransomware tracker judged the
    packaged `go` under a session's shell); the tracker now trusts the
    packaged `go` in its own directories (`Trusted::GoToolchainOwnWork`, lot
    340's `is_go_toolchain_own_write`). Named test:
    `the_go_toolchain_rewriting_its_own_archives_is_trusted`. The review of
    #555 (F1): a `go` at the toolchain's path whose exec has no image — a
    rootless container's `/usr/local/go/bin/go`, a user namespace's bind
    over the packaged one, writing a home bound at `…/go/pkg/mod/` there —
    is not the packaged toolchain, for the staging exec, the pre-exec
    check, the mass-write arm (lot 340's exemption too) and the tracker's
    trust. Named tests:
    `a_go_without_its_image_gets_no_staging_or_mass_write_exemption`,
    `a_go_without_its_image_is_not_trusted_by_the_ransomware_tracker`.
    Residual (F3): a file in `go`'s work-directory layout is not proof that
    `go` built it — `go run -exec`, `go test -exec`, `-toolexec`,
    `go vet -vettool`, a `//go:generate` line or `GOFLAGS` have the packaged
    `go` fork a program the user names, and a program dropped at
    `/tmp/go-build<n>/b<n>/` that way raises no `StagingExec` (R001 High
    stays); a dropper can avoid the shared staging directories anyway.
  - **JavaScript package managers in their own directories only** (the
    re-check of #552, N1; item 2). npm's mass-write exemption covered every
    write of node running npm's CLI — code npm loads runs in that process, and npm's CLI was npm's under a path prefix a user may fill. It is now `js_pm_own_write`: node running
    npm's CLI whose exec has its image — executed from a root-only
    directory in PID 1's mount namespace (`ROOT_DIR`) — and a crossing file
    in npm's own directories (a `node_modules` segment, `~/.npm`, a
    manifest or lockfile). The CLI by its suffix only under `/usr`. A
    package manager from a user prefix (nvm) is judged as any process.
    **yarn, pnpm and bun stay judged as any writer** (the review of #555,
    F2; the lot's first version exempted them in their own directories):
    they load a project's code in their own process on every install
    (`.pnpmfile.cjs`, yarn berry's `plugins:`, corepack's downloaded yarn
    or pnpm), and the arm judges the one file that crossed its threshold
    (the kernel reports a window's crossing once per process) — that code
    would fill `node_modules` first and rewrite `~/Documents` unreported in
    the same window, every window. Their install's false positive was never
    reproduced in the lab (no corpus project crosses a threshold). Residual, said, for npm: code npm runs on a user's behalf writes under its exemption and the mass-write arm may not judge it — narrower than before, where every npm write was exempt. Re-arming the window after an exempt crossing was weighed and does not close it. Named tests:
    `npm_outside_its_own_directories_or_identity_raises_the_posture`,
    `yarn_pnpm_and_bun_padding_their_window_in_node_modules_raise_as_on_main`,
    `a_package_manager_outside_its_identity_or_directories_keeps_the_arm`,
    `npm_is_npm_only_from_usr_and_a_rooted_node`,
    `npm_s_own_writes_are_its_directories_only`,
    `yarn_pnpm_and_bun_are_no_exempt_package_manager`.
  - **`initdb` making a cluster** (item 6). The packaged `initdb` and the
    bootstrap `postgres` it starts (forked by it or by its `popen`'s
    `sh -c`, the same version's directory), as a service account, writing
    only that account's own data (the kernel's `SERVICE` summary), no longer
    raise ConfirmedIntrusion from a session (`pg_createcluster` by hand: lot
    340's db corpus). Lot 283c's decision 1 stands for every other program
    of the account; its test's session writer is now a shell. Named test:
    `initdb_making_a_cluster_raises_nothing_from_a_session_too`. Residual
    (the review of #555, F4): the account's own cluster tooling writes under the account's exemption, as its running server does.
  - **The exec record's argv keeps empty arguments** (the re-check of
    #552, N2). `parse_argv_blob` dropped every empty segment:
    `execve("/usr/sbin/logrotate", ["", "logrotate", "/etc/logrotate.conf"])`
    digested as the packaged invocation (lot 340's Low) while logrotate also
    read `./logrotate` as a configuration. Only the last argument's NUL is
    dropped now, as `/proc/<pid>/cmdline` is read. Named test:
    `parse_argv_blob_keeps_empty_arguments`. The review of #555 (F5): the
    exec sensor marks a block of exactly 512 bytes cut too (it reads 511:
    the last NUL, a whole argument when the last one is empty, was lost
    unmarked), through one shared bound (`wire::argv_read`). Named tests:
    `an_argv_block_the_sensor_cannot_read_whole_is_marked_cut`,
    `the_exec_sensor_reads_and_marks_argv_through_the_shared_bound`.
  - **Cluster DNS services and self-forking resolvers** (item 5, N3).
    NodeLocal DNSCache (`node-cache`) and kube-dns (`kubedns`, its
    `dnsmasq`) are proven by their container runtime's record as CoreDNS
    is (`CLUSTER_DNS`); a resolver whose recorded forker ran the same
    packaged file (a daemon's own fork, at most two) is its unit's service
    when the chain starts at PID 1. Named tests:
    `node_local_dns_and_kube_dns_are_proven_by_their_container_runtime_s_record`,
    `a_resolver_that_forked_itself_is_its_unit_s_service`.
  - **The lab's dev corpus** installs the npm project with yarn, pnpm and
    bun too (`wl_js`: none crosses a threshold there), and keeps npm's cache
    at its default name under the corpus' tree.
- Lot 344 (alpha FP round 2A): what the host itself and the agent made a
  tester see — each removed where the kernel proves the benign case, every
  attack variant still judged (`docs/operator/UPGRADE_NOTES_WAVE4.md` §38).
  - **Our watchdog's start is not a foreign BPF handle.** A freshly started
    watchdog opens `PROTECTED_PIDS`' pin to register itself before it is a
    protected pid. The `bpf` hook let that through (external audit EBPF-002) and still reported it: NN-L-BPF-002 High at
    every start, the first record a tester saw. The same identity is now
    recorded on its own, Low (`BPF_CMD_FRESH_INSTANCE_GET_FD`, the review of
    #554: not silenced — a foreign program taken for the watchdog while the role is vacant takes the same path). A second instance beside the live one that is not new, any handle on a link of the
    agent's: reported High (and refused) as before. The hook's watchdog is
    the one the agent verifies (`--watchdog-exe`, else its sibling): it
    named the sibling on its own, so a watchdog given by `--watchdog-exe`
    (the privileged e2e's) still took the High record at every start.
  - **A reboot is not an attempt on the agent.** systemd's SIGTERM to the
    watchdog and the agent during a shutdown is refused until
    `systemd-shutdown` and, when systemd says it is stopping the host, not
    recorded (external audit EBPF-001). The decision judged it on the
    systemd watch's last answer, under a second old — asked just before
    `systemctl poweroff`, `running` — and recorded NN-L-AT-001 High after
    every reboot (the agent's journal: `not a shutdown …
    systemd_state="running"`). An answer now carries the kernel's clock
    (`CLOCK_MONOTONIC`, the records' `timestamp_ns`) and judges only a
    signal recorded before it was asked; an older one hands the signal to
    the watch, which asks at once. `systemctl kill`/`stop` of either unit
    while the host runs: High, as before.
  - **rsyslogd's appends around another's truncation are appends.** A write
    is reported at the close of the file, with the writer the marker kept;
    `logrotate`'s `copytruncate` truncated the log and closed it, the
    drain read the file after the truncation, and rsyslogd's appends read
    as a truncation by rsyslogd (NN-L-FIM-005 High, each rotation and each
    `truncate` of a log). The kernel's marker now says whether every write
    since the last record went through a file opened with `O_APPEND`, by
    that one process (`FIM_WRITE_APPEND_ONLY`, `FIM_WRITE_ONE_WRITER`,
    `FimEvent::appends_only`), and whether ANOTHER process truncated the
    file by a setattr meanwhile (`FIM_WRITE_TRUNCATED_BY_ANOTHER`, with
    the truncation's own record, `FIM_SETATTR_SIZE`, read first by the
    drain: `FimEvent::truncated_by_another`). rsyslogd's carve-out accepts
    those appends, whatever rsyslogd's uid (Debian's packaged rsyslogd
    runs as root, with no `syslog` user: the carve-out never applied there;
    what rsyslogd appends, any local process can have it append through
    `logger`), for a growth — and for a size read smaller only when that
    other process's truncation explains it, judged on its own record
    (logrotate's scheduled run Low, anyone else High). An `O_APPEND` write
    alone proves no append (the review of #554):
    `fallocate(FALLOC_FL_COLLAPSE_RANGE)` on an `O_APPEND` file shrinks it
    with no setattr, and a shrink nothing else explains is High as before.
    The marker holds the writer's start, and the record carries it
    (`FimDriftRaw::modifier_start`): a pid reused by the time the drain
    reads it lends no image (`/proc` read for that start only, the lineage
    for that process only), except within the start's tolerance: a pid reused right after the writer's exit can, rarely, lend its image (re-check of #554, N1). Residual: code running inside rsyslogd
    itself writes as rsyslogd.
  - **A drift's writer that executed nothing since its fork is known.** The
    FIM drift record (`FimDriftRaw`, 144 → 176 bytes) carries the writer's
    unexecuted fork record and its forker's, as the open sensor's has since
    lot 340 (for a write seen at close, the writer's at its write); the
    drain teaches them to the lineage before the record is judged, and a
    writer gone before its record was judged is read from the lineage
    (`modifier_exe`: its exec record, or its forker's exec). It was
    "unknown" once `/proc` was gone. An open (`Opened`) carries none: the
    file-open hooks are the longest programs the verifier walks.
  - **The dev corpus's control runs on Ubuntu 26.04.** A copy of `sleep`
    named `nn-corpus-control` is no program on uutils' multicall coreutils
    ("unknown program", rc 1): the control is a copy of the shell looping on
    `sleep 1`. Ratchet `xtask/tests/multicall_copies.rs`: no lab script
    copies a coreutils program under another name (the copies made before
    it are listed, each a residual).
  - **`neutralize_quarantines_the_offenders_binary` on the hosted runners.**
    Its root cause (#549's CI, twice): the runners' coreutils are uutils
    (Ubuntu 26.04), and the test's copy of `sleep` named `mal` printed
    "coreutils: unknown program 'mal'" and exited at once — NEUTRALIZE then
    found no binary whenever it read the child after that exit. The copy
    keeps the name `sleep` in a directory of its own; so do
    `an_unlinked_image_is_deleted` (`payload`) and
    `a_resolver_is_proven_by_the_host_file_it_runs` (a shell copy at
    `usr/sbin/dnsmasq`), which raced the same way. The same ratchet keeps
    tests from running such a copy. And
    `the_exec_pump_reads_a_module_tool_s_exec` (its gates run, under load)
    waits for the child's environment as well as its image: the exe link
    names the new image at `exec_mmap`, before the new stack holds the
    environment.
- Lot 340 (alpha 1/4): the daily false positives of a benign host, each
  removed where the kernel proves the benign case; every attack variant is
  still judged (`docs/operator/UPGRADE_NOTES_WAVE4.md` §34).
  - **A scheduled log rotation is Low.** NN-L-FIM-005 (a log modified) and
    NN-L-FIM-019 (wtmp/btmp written by a non-login process, a kill) were
    High for logrotate's daily run. A write by the packaged `logrotate`
    (its path, and the device and inode of the file there), run as root
    with exactly the packaged invocation (`logrotate /etc/logrotate.conf`:
    its unit's `ExecStart=`, `/etc/cron.daily/logrotate`'s command), that
    PID 1 forked (its timer's `logrotate.service`, the kernel's fork record)
    or that cron's daily run started (`/etc/cron.daily/logrotate` under
    `run-parts`, a short root chain up to a cron daemon PID 1 forked) is
    recorded Low, not acted on. Anything else — another writer truncating
    btmp, a copy of logrotate, logrotate run by hand or with any other
    argument (`-f`, `-s`, a configuration of the caller's), by a non-root
    user, under anacron or cron run by hand (`anacron -t /tmp/t`) or below a
    cron `@reboot` entry — keeps its verdict (the review of #552, F1). The
    packaged file is told by the LSM program's identity of the executed
    file whatever the unit's mount namespace: the timer's
    `logrotate.service` runs in one of its own (`ProtectSystem=`), where the
    exec record kept no image, and the review's lab round found its run
    still NN-L-FIM-005 High on syslog.
  - **rsyslogd's appends after a rotation, and at the start, are appends.**
    The FIM drain measured a write against the start's baseline of the
    path: after a rotation the path holds a new, smaller file, and every
    append rsyslogd made was a "truncation" (NN-L-FIM-005 High) until the
    file outgrew the one rotated away; at the agent's start the first append
    raced the baseline (none yet: High). A write is now measured against the
    size the drain last read in that same file, else the size it had when it
    was watched (`FimEvent::baseline_size`); a truncation in place still
    shrinks it. The review of #552 (F6): the size read at a child's
    creation in a watched directory is the child's, not the directory's.
  - **A credential store's directory listed is no verdict** (the
    mini-hunt). A `find /` (the lab's harness; plocate's daily `updatedb`
    makes the same walk) opened `~/.gnupg/private-keys-v1.d` and its
    siblings: NN-L-FIM-017 High, a kill, each time. A directory of a store
    opened (`O_DIRECTORY`) names its files and reads none; a file of it
    opened is judged as before.
  - **A backup's receiver keeps its lineage.** A writer that never executes
    (rsync's receiver, a fork of rsync) was read from `/proc` only: once it
    exited, a burst judged after it had no lineage and was judged (lot
    310's lab: 4 of 5 unit backups). The open sensor's record carries the
    writer's fork record from the kernel (`fork_parent_record`, lot 310:
    the forker, and the start, while the writer executed nothing since) and
    its forker's when that one has not executed either (rsync's receiver is
    a fork of its generator, a fork of rsync); the open pump teaches them
    to the lineage before the record's events are sent, and the walk reads
    the writer as its forker's copy as of its start (`OpenRecordRaw` 608 →
    632 bytes).
  - **npm's CLI run from `PATH`, and the Go toolchain in its own
    directories, no longer raise ENGAGED.** npm run as `npm` is node with
    `argv[1]` = `/usr/bin/npm`, the link the package installed (the kernel
    hands the shebang's interpreter the path it executed): FP-2's
    exemption never matched it, and `npm ci` from a CI runner raised
    ConfirmedIntrusion. The link in a system tree whose target (folded) is
    npm's CLI in one is now npm's CLI. The review of #552 (F2): only when
    node runs npm's script alone — no `NODE_OPTIONS=--require`/`--import`
    or `NODE_PATH` read by the exec pump (`ENV_LOADS`) — and npm's CLI by
    its suffix (`…/npm/bin/npm-cli.js`) only under a system path prefix
    (`/usr`, `/opt`, `/usr/local`; a prefix, not a proof of root ownership):
    a package's own copy, one in a home (a user prefix the postinstall can
    write) or a path through `..` is the caller's code under npm's name
    Residual (the re-check of #552, N1): the exemption trusts the packaged tool by identity and a system path prefix, which does not prove root ownership — it is not yet attacker-proof; a follow-up limits it to npm's own write paths.
    and keeps the arm. The packaged `go` command rewriting
    its archives in its work directory (`$TMPDIR/go-build<digits>/`), its
    build cache or its module cache (`go test` stamping build ids) is
    exempt from the mass-write arm; what it runs is judged as before.
  - **R011: a clean system `modprobe` that exited at once is Medium.** The
    system's tool by module name, run by root, whose process exited before
    its environment could be read (a module already loaded or built in)
    was High; it is Medium. Root with a clean environment read stays Low,
    a non-root exec High, every kill a kill.
  - **systemd's own BPF loads on Ubuntu 26.04 are Low and never
    corroborate.** The user manager's `tracepoint` probe at the first login
    and networkd's probes at its start were refused and signed High
    (NN-L-AT-001, `bpf_prog_type`), raising ENGAGED at every boot — and
    (lot 332's lab, on `main` too) corroborating an unrelated mass write
    into COMBAT, where the ladder killed a shell. A refused load of a type
    systemd's programs use (`tracepoint`, `kprobe`; PID 1's `lsm` at a
    `daemon-reexec`) whose loader the agent proves the packaged
    `/usr/lib/systemd/systemd` or `systemd-networkd` is still refused,
    recorded Low, and raises no posture trigger, so it corroborates
    nothing. The review of #552 (F5): the proof is the image the loader's
    exec recorded (device and inode) as of the load, read from the lineage
    once the bus taught it the execs that came first — never
    `/proc/<pid>/exe` at the record's decode, which a root process that
    loads and then executes systemd showed as systemd's; and `lsm` is PID
    1's alone. Any other loader keeps High and its trigger.
  - **Resolvers by identity; CoreDNS one of them.** NN-L-NET-004/-005/-014
    treated a query as a resolver's forwarded leg by the basename of its
    sender's image (a tunnel run as `/tmp/x/dnsmasq` was never killed), and
    CoreDNS was not one (its pods' names were its own). The DNS pump now
    proves it: the host's packaged resolver (its image the host's file at
    that path) running as the system's service — the review of #552 (F4):
    in its own unit's cgroup under `system.slice`, forked by PID 1 (or, for
    dnsmasq, the packaged NetworkManager), as system users, with no dynamic
    loader variable (`LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`); the same
    image run by a user or a webshell is judged as any process — or the
    cluster's CoreDNS as its container runtime's bundle records it
    (`kube-system`, a `coredns` image, `/coredns`), its container's id the
    leaf of the sender's `kubepods` cgroup and the sender in the PID and
    mount namespaces of the container's init the runtime recorded (F3: a
    user's delegated cgroup named with CoreDNS's id passed). A known
    resolver's legs with no attributable originator stay one Medium record
    each and no longer add up to a "tunnel" of the resolver (they are many
    processes' names: hash-shaped lookups under one zone); the originator's
    own query, and a leg traced back to it, still count against it.
- The exec quarantine's stop resumes every process the kernel holds (lot
  317, third bug hunt BUG-118; `docs/design/EXEC_QUARANTINE.md` §3). It
  resumed the processes whose report it had read from the ring: one the
  kernel stopped after the last read stayed stopped until the next start of
  an agent with the guard on. The stop clears the heartbeat, waits until
  every run of the exec program that read it has returned (`membarrier`
  `MEMBARRIER_CMD_GLOBAL`, `synchronize_rcu()`), then resumes everything in
  `EXECQ_STOPPED` too (the signed `stopping` entry's `unreported`).
- A held process the agent cannot capture is not taken for one that ended
  (lot 317, BUG-124). With `pidfd_open` out of descriptors or memory, the
  exec quarantine recorded "ended while held" or "already ended", sent no
  `SIGCONT` or `SIGKILL` and took the pid out of `EXECQ_STOPPED`: the
  process stayed stopped for good, a block-listed one unkilled. The capture
  is tried again; while it fails the decision is deferred (`resume
  deferred` / `kill deferred`), the process stays held and in the map, and
  the decision is carried out once it is captured (signed `deferred`
  entry); the rules' verdict is awaited as for any held process; the boot's
  recovery and the stop leave such a process in the map for the next start.
  `ProcRef::liveness()` tells running, gone and not captured apart; the
  stand-down of a soft egress block and the executor's "already gone" use
  it, and `xtask/tests/process_liveness.rs` keeps every caller on it — the
  same confusion spelled `liveness() != Liveness::Live` included.
- The review of #541 (lot 317): a late block-list verdict on a process
  whose resume is owed is a kill owed, never a resume; a kill owed is
  marked in the pinned `EXECQ_STOPPED` (`stop_ns` = `u64::MAX`) and the
  next start kills the process instead of resuming it; the stop reads the
  ring a last time after its wait, and keys every process by its pid and
  start (a reused pid neither hides nor releases another); the kernel
  writes `EXECQ_STOPPED` before it sends `SIGSTOP` and does not stop a
  process the map cannot name (`MAP_FULL`, counted, signed as fail-open):
  past 4096 held processes a stop used to leave one no stop, crash or next
  start resumed.
- The dispatcher of slow work prepares nothing at the stop (lot 317,
  BUG-116; `docs/architecture/EVENT_BUS.md` §2d): it prepared its whole
  queue (up to 256 bursts, with their I/O) inside the stop's budget, and
  the stop then threw the assessments away and judged the same bursts again
  with their I/O. What it prepared comes back with its assessment, the rest
  unprepared, and nothing it is handed is dropped. Its `catch_unwind`, whose
  fallback lived only in unwinding builds (the release aborts on a panic)
  and dropped the burst saying it was judged, is gone (BUG-115);
  `xtask/tests/unwind_fallbacks.rs` lists the four left, each with what its
  fallback does.
- The evidence chains' residues of the third external bug hunt (lot 319;
  edition 1.4's partials 06, 28, 31, 10, 12, and lot 296's backlog;
  `docs/operator/EVIDENCE_CHAINS.md`, `EXPORT.md` §3 and §8, upgrade notes
  §26). The flat chains — the canary registry and access log, the FIM
  baseline, the listener log — write as the audit log does since lot 296:
  after a write the disk stopped part-way or a failed fsync, the next row
  reads the tail again, cuts the fragment and signs the cut
  (`chain_tail_repaired`); the next row used to be glued to it (the
  registry's and the access log's chains broken there, the listener log no
  longer opened at the next start). A stalled retention (an archive past the
  budget that cannot be removed) is a degradation in `nn-admin status`,
  signed, and leaves it when a pass runs again; it was an ERROR at each
  rotation. Every foreign entry at an archive name is attested once: those
  below a rotation a crash interrupted (BUG28), those a rotation jumped
  over, those planted while the log was closed above the last rotation its
  manifest records (the verifier reports the others). The read verbs read on
  past a backdated row at a file's head when the next file's last row is at
  or after `--since` (BUG06), and a `--since` past any row's time keeps no
  row (it kept every one). The JSONL export closes a line a dead worker
  left before its first record — an empty line when the file had ended
  whole (BUG31). The heartbeat verifier's `--max-skew-secs` holds past
  2^63 (BUG12), as `detections --since/--until` do. The compatibility logs
  of the combat teardown and of the watchdog's holds, and the copy-on-write
  journal while it runs, close a line left unfinished before the next.
- State machines of the third external bug hunt (lot 314; editions 1.2/1.3/1.4
  of the external bug hunt; `docs/operator/COMBAT_RECOVERY.md`):
  - an unlocked COMBAT decays 30 minutes after the **last** escalation
    signal, kept apart from the corroboration ledger (BUG-94): any event
    with a hit pruned the ledger to its 15-minute window, and a scan by any
    user 15 minutes after the last signal made COMBAT decay — and the ladder
    stand down — up to 15 minutes early;
  - `force-posture` toward the current state changes nothing (BUG-84): an
    ALERTED or ENGAGED posture keeps its decay deadline (it was re-armed: an
    hour, a day more); an unlocked COMBAT forced to COMBAT is locked
    explicitly — a transition row naming the lock and the admin action (it
    was locked with no trace). The posture's state is written in one place,
    which records every change of its kind or of COMBAT's lock (a lock a
    later signal acquires is a row too; ratchet
    `xtask/tests/state_machines.rs`);
  - NN-L-IOU-002 fires once per process, keyed by pid and start, its memory
    capped (BUG-83): it fired again on most of the records the io_uring
    sensor sends after the first (a High alert a second per process);
  - the exec policy's repeat table keys a finding by everything its record
    shows — the severity and the caller's tier among it — and is capped at
    4096 (BUG-92, BUG-125): a Critical CVE-2023-4911 `GLIBC_TUNABLES` was
    held back as a repeat of a Medium one with the same first 96 characters,
    and a user grew the table without bound with distinct `HISTFILE`s;
  - the heartbeat's check of the actions chain's head reads, for a head named
    right after a rotation (N, 0, H), the last line of archive N-1 (BUG-107):
    it was held without a read, so a cut of that archive's tail went unseen
    for as long as the new file stayed empty;
  - the targets of the `daemon-reload` rate limit are capped (the ratchet's
    find, lot 314).
- The DNS response sensor attaches on kernels whose `udp_recvmsg` and
  `udpv6_recvmsg` take four parameters (7.1, and Ubuntu 26.04's 7.0, which
  carries the change; lot 303; `docs/operator/KERNEL_COMPATIBILITY.md`): it
  was not attached there ("udp_recvmsg has 4 parameters: no program is
  built for that"), so NN-L-NET-028 judged no connect (the nightly's 7.0
  guest, red from 05/11). The object carries a program for each count (6,
  5, 4).
- The privileged injection e2e (lot 281) exempts a copy of `sleep` of its
  own instead of `/usr/bin/sleep`, which on Ubuntu 26.04 is a link to
  uutils' multi-call binary: the kernel names the target as the process's
  executable, so the exemption matched nothing — two tests red there and the
  read-only one passing on a process never exempt (lot 303). The tests now
  check the kernel names the exempt path before they inject;
  `docs/operator/RULE_POLICY.md` says an `exe` exemption names that path.
- The lab's `install` (and so the nightly CI VM gate's install step) prints
  why a unit did not start — the units' status, this boot's error and
  warning lines of both units from their journal namespace (the agent's
  refusal and its gate among them) and their last lines — before it fails (lot 303;
  `docs/integration-test-runbook.md`, "The CI VM gate"). The nightly's
  Debian 13 guest failed that step four nights running (07/11-10/11,
  f66e6680) with systemd's "control process exited with error code" alone;
  reproduced on a fresh lab guest, the agent had refused its start (exit
  78, gate `deny_hooks`): its own BPF maps, programs and links past the 256
  entries `OWN_BPF_IDS` had, `E2BIG` at the 257th registration (`main`
  registers 280 on that guest). Lot 290 had raised the map to 1024 on
  `main`; the dispatched run of `main` installs there again.
- `nn-admin heartbeat watch` fails a fetch whose `--from-cmd` command
  writes more than 4 MiB to stdout whatever the command's exit status (lot
  304; `docs/operator/HEARTBEAT.md`). The failure rested on the command
  dying of the pipe closed at the bound: one that exits 0 on that error
  (uutils' `head`, the default on Ubuntu 26.04, and the CI's runners since
  they moved to it) or ignores it gave its first 4 MiB as a whole answer —
  the newest beats cut off. The first byte past the bound now ends the
  fetch and stops the command; exactly 4 MiB is still a whole answer.
- systemd's own BPF programs are no longer signed as foreign at every start
  (lot 304; `docs/design/ANTITAMPER_TRUST_MODEL.md`, "Lot 304"). On
  Debian 13 and Ubuntu 26.04 (systemd 257+) systemd-networkd's
  `sysctl_monitor` on the root cgroup's `cgroup/sysctl` slot was a High
  `sysctl_root_prog` and a degradation of the sysctl judge (the trust level
  degraded), and PID 1's `restrict_filesystems` LSM program a High
  `bpf_baseline`. A program is now a known system program, signed Low with
  its loader's proof, only when its packaged loader holds its link: the
  name, type and attach function of an entry, a process holding the link
  that attaches it, running the packaged executable (`/proc/<pid>/exe`'s
  device and inode those of `/usr/lib/systemd/systemd-networkd` or
  `/usr/lib/systemd/systemd`), started before the load, and the load
  before the agent's start or seen by the agent's `bpf` hook from that
  process. The same name from another loader stays High; the refusals do
  not change.
- NN-L-FIM-001 no longer kills the writer of the agent's own unit (or of a
  drop-in of it) in the vendor directory `/usr/lib/systemd/system/` inside
  an open trusted-installer window: that write is NN-L-FIM-009's Log/Low
  record, the authorised upgrade (lot 299, BUG73;
  `docs/design/ANTITAMPER_TRUST_MODEL.md`). A closed window, another unit
  or file under `/usr/lib/`, and a permission change granting power over
  our unit still kill.
- NN-L-FIM-005's rsyslogd carve-out no longer turns off because a malformed
  `/etc/passwd` row named `syslog` comes before the good one (lot 299,
  BUG66).
- The syslog/TLS export's stall counts from the first row written on an
  idle connection: after a quiet time longer than the stall (30 s), the
  first row was dropped with the connection, and written again, whenever
  its acknowledgement took more than 100 ms (lot 299, BUG20).
- The refusal of a `sysctl-allow` line lists only the names the line takes
  (it offered `debug.kprobes-optimization`, always refused) (lot 299,
  BUG78).
- The latency percentiles of `nn-admin status` past 2^29 µs (≈ 537 s) are
  the largest wait seen, no longer 536870911 µs (lot 299, BUG79).
- The heartbeat verifier's failed fetch says the last line of the source
  command's stderr (it read the first 4 KiB) (lot 299).
- The copy-on-first-write journal keeps its copies across a crash (lot 297,
  external bug hunt BUG64; `docs/design/COPY_ON_FIRST_WRITE.md` §2.4): an
  `index.jsonl` whose last line was cut inside a multi-byte character made
  the whole replay fail, the index came up empty and the start deleted
  every copy of the scope as an orphan. The replay reads line by line (the
  cut line skipped and counted, a signed `journal_open`), a cut last line
  is ended at the open, and an index that cannot be read (EIO) leaves its
  scope out of that run with its copies kept.
- A restore no longer overwrites a legitimate edit made after a later copy
  by a writer seen before it (lot 297, BUG48): the guard kept each writer's
  first write-open, now its latest. The attack's renamed copy is moved to
  `evidence/` even when a name that is not UTF-8 is read before it (BUG63).
- `nn-admin detections` returns (lot 297, BUG69, BUG74; `EVIDENCE_CHAINS.md`):
  a directory at a detection or status-event file's path, or a disk error,
  made the read loop for ever on a runtime worker at 100 % CPU; a read
  error now ends that file, a line that is not UTF-8 is skipped. The rows
  already verified stay served once the read's 1000 failures are spent
  (BUG59: the archive read next dropped them, and the view came back empty).
- A tree kill whose root was not killed names what it left running (lot
  297, BUG61): `KillProcessTree (already gone; partial: 2 not killed, 1
  spared)`, where the record said only `(already gone)`.
- The watchdog's exec backend respawns the agent with its first launch's
  argv byte for byte (lot 297, BUG58, BUG67): an empty argument was dropped
  — the argv shifted into one the agent refused, a respawn loop up to the
  ceiling — and an argument that is not UTF-8 was rewritten with U+FFFD,
  in the respawn and in `agent.argv`. The agent no longer aborts at its
  start on an argument or an environment variable that is not UTF-8 (its
  self-integrity check read them with `std::env::args()`/`vars()`, which
  panic on one; found by this lot's lab). Its STATUS ping counters are
  described as they work (BUG81: failures since the agent last answered,
  a timeout and a vanished socket counted together — the report's change
  would never recover a frozen agent whose socket is removed and put back).
- The evidence readers and verifiers, and the export's check (lot 298,
  external bug hunt; `docs/operator/EVIDENCE_CHAINS.md`, `EXPORT.md` §6,
  upgrade notes §23). `nn-admin chain verify` refuses a line after a file's
  terminator: genuine lines replayed after an archive's seal verified and
  were counted twice (BUG29); a numbered canary row ending in `\r` is not
  canonical (BUG09). The read verbs' answers are the newest rows,
  contiguous (BUG04), and say `truncated` past an archive that cannot be
  read (BUG07) and, with `--since`, past a row out of time order, which no
  longer hides the archives' rows (BUG06). A start refused by a gate is no
  run: the next boot no longer signs `previous_run: abrupt` after a clean
  stop (BUG16). An `interrupted` action row carries the intent it answers
  and exports as its intent's class, not 7001/Unknown (BUG19). `nn-admin
  export verify` takes a line that is not UTF-8 for a malformed line, not
  the end of the check (BUG23), and says `BROKEN` when an exec detection's
  launch record arrives without its Detection Finding (BUG24; the JSONL
  files keep a row's records together). The head read-back reads a line up
  to 16 MiB long (BUG11), and a foreign archive slot skipped before a
  rotation's seal is attested (BUG28).
- The heartbeat's verifier takes a beat's interval within the agent's own
  bounds (5 to 300 s), compares every bound without overflow, and cuts a
  hash at a character's boundary in its messages: a signed beat with a huge
  interval, an operator's `--max-silence-secs 18446744073709551615`, or a
  head hash that is not ASCII no longer gives a false `SILENT`, wraps or
  panics (lot 295, BUG12, BUG32).
- A chain writer whose write the disk stopped part-way (full) or whose
  fsync failed reads its file's tail again before its next row (lot 296,
  external bug hunt BUG15 P1, BUG17, BUG27): the start of a row left at
  the end is cut and the cut attested (`chain_tail_repaired` in the audit
  chain, `torn_tail_repaired` in a rotating log's manifest, with the cut
  bytes' length and SHA-256), a row written whole is the chain's tail, a
  seal written whole finishes its rotation. The next row used to be glued
  to the fragment — an audit log the next start refused, so the agent did
  not start in enforce mode; a rotating log broken for good — or, after a
  failed fsync, chained off the row before (a fork). Each rotating log's
  manifest is created at its open (empty until its first row), so the
  actions chain's response threads, which may not lift the state
  directory's immutability, can attest their repair (the lab's finding).
- The actions chain rotates (lot 296; found by lot 295's lab): its rows
  are written by the response threads, which may not lift the state
  directory's `+i`, so its rotation sealed the active file, failed the
  rename, and every later action row was lost (an ERROR each) until the
  next start. A thread that may not lift the directory seals nothing: its
  row goes on past the cap, and the chain's rotation thread
  (`nn-actions-rotate`, the writer's role; the actuator is given no
  capability) rotates it.
- A torn tail is attested before it is cut (lot 296, BUG39): the active
  file's at the open, after its manifest row; a manifest's own by its
  attesting row written over the fragment, the file cut after it. A cut
  whose attestation failed once was attested by no later open.
- A retention pass that fails part-way keeps the `Evicted` rows of the
  archives it removed (they read as evictions no row attests, for good),
  and an entry at an archive's name that is not a regular file is left in
  place and passed instead of stopping every later pass (lot 296, BUG10).
- The JSONL export sink closes the start of a line its failed write left
  before the batch is written again, and the worker keeps its sink across
  the error: the first record of the batch was glued to that start (lot
  296, BUG31).
- `BPF_RAW_TRACEPOINT_OPEN` is observed by the `bpf` hook and judged by
  NN-L-BPF-001 as an attach (lot 293, BUG05).
- io_uring's `READV_FIXED`/`WRITEV_FIXED` (60, 61) are file I/O and
  `RECV_ZC` (58) socket I/O for NN-L-IOU-002 (lot 293, BUG68).
- A byte that is not UTF-8 in `admin.pub` costs its own line, not the admin
  socket; the bootstrap gate counts the keys of any bytes, rotate-keys keeps
  such a comment byte for byte (lot 293, BUG03).
- The worker supervisor kills again, from its tick, a worker its first kill
  missed (sent from the export thread without CAP_KILL: EPERM) (lot 293,
  BUG21).
- `run_bounded` kills the command's process group when its stdin writer
  is still blocked after the child exited (a descendant holding the pipe
  held the response chain) (lot 293, BUG35).
- A worker's escaped stderr line stays within its 200 bytes (lot 293,
  BUG33).
- `RANSOMWARE_DECISIVE.md` no longer promises that no atomic save is
  counted: one whose temporary carries its own extension is (an encryptor's
  staging has that shape), and gives no verdict (lot 293, BUG54).

### Added
- Foreign BPF (lot 290; `docs/design/ANTITAMPER_TRUST_MODEL.md` "Lot 290",
  `docs/operator/RULE_POLICY.md` §2.5). The `bpf` hook refuses (`EPERM`),
  outside a signed trusted-installer window and in every mode, a
  `BPF_PROG_LOAD` of a `kprobe`, `tracepoint`, `perf_event`,
  `raw_tracepoint`, `raw_tracepoint_writable`, `tracing`, `struct_ops`,
  `ext` or `lsm` program by a process outside the agent's family, unless a
  signed
  `bpf-loader-allow <executable> <types>` line (new rule-policy directive:
  the executable by the device and inode its path names when the policy is
  applied) names the loader and the type (let through, recorded Low,
  `bpf_prog_opt_out`); refused: NN-L-AT-001 `bpf_prog_type`, High. Lot
  280b's refusal of a `cgroup/sysctl` attach to the root cgroup holds in
  every mode too. The agent's maps and programs are off limits outside a
  window (enforce mode): `BPF_MAP_GET_FD_BY_ID` (read-only too),
  `BPF_PROG_GET_FD_BY_ID` and `BPF_OBJ_GET` of a path under
  `/sys/fs/bpf/northnarrow*` refused, and a handle reached by any other
  path refused on the object by the `bpf_map` hook (read handles too) and a
  new `bpf_prog` hook (NN-L-AT-001 `bpf_handle`). A light cross-view in the
  kernel-state round (5 s): the agent enumerates the host's programs and
  links with its own BPF iterators (`iter/bpf_prog`, `iter/bpf_link`; its
  unit has no `CAP_SYS_ADMIN`) and compares them with the loads its hook saw
  since its start (`SEEN_PROGS`, written by the `bpf_prog` hook): the
  start's foreign programs signed once (`bpf_baseline`, Low, High for the
  nine types), one that appears later unseen High (`bpf_unseen`, with its
  type, name, tag and attach point); `/run/northnarrow/bpf-foreign` lists
  them and every load seen with its loader. `BPF_MAP_FREEZE` on
  `BPF_DEFENSE_MODE`, `OWN_EXE_INODES`, `OWN_PIN_NAMES`,
  `SYSCTL_KERNEL_JUDGE`, `DNS_EXEMPT_UIDS` and `NET_CONNECT_DENY_MODE`. Six
  optional BTF offsets (slots 120–125; the enum, tracepoint and hook-argument
  slots moved by six), wire codes 39–43, `BPF_ITER_CREATE`.

### Changed
- The admin protocol's versioned envelope (not on the live wire, which is
  the bare frame) is judged by its version before its message: a newer
  peer's envelope is `ProtocolVersionUnsupported` even with a message
  variant unknown here, and `version: 0` is refused (lot 299, BUG36). Its v0
  fallback, `decode_versioned_or_legacy_frame`, is retired, as its own
  documentation planned: it guessed from bytes that can be both, and took
  a v2 envelope for a v0 `Status`. It had no production caller (the fuzz
  target `admin_frame` reads the envelope through the strict decoder).
- R011's record of the system's `modprobe` asked for modules by name by
  root, its environment read clean, is Low (was High; backlog lot 289: a
  lab round left 369 such lines). The rest keeps its severity.
- `bpftool prog|map|link show` outside a window stops at the first
  NorthNarrow object and loses its `pids` column (lot 290, above).

- Kernel module loads judged in the kernel, by the file (lot 285;
  `docs/operator/RULE_POLICY.md` §2.4). The `kernel_read_file`
  (`READING_MODULE`) and `kernel_load_data` (`LOADING_MODULE`) hooks refuse
  (`EPERM`), outside a signed trusted-installer window, a `finit_module` of
  a file the agent does not vouch for and every `init_module` buffer: the
  agent vouches for the module files of the running kernel's tree (walked
  from `/lib/modules/$(uname -r)`, the kernel's inode) owned by root and
  writable by no one else, unchanged since boot and a verified package's
  (digest compared) or DKMS's build, or written since boot inside a package
  transaction (a new `file_open` program keeps their write history in the
  kernel, the writer's package-manager lineage read there), or named by a
  signed `module-allow <module>` line (new rule-policy directive). The
  policy's mode of R018 sets the kernel's: none or `enforce` refuses,
  `alert`/`audit`/`off` records. `ModuleLoadRaw` carries the kernel's
  verdict and the file's identity (632 bytes, was 584). GPU and DKMS hosts
  (the coordinator's matrix): a DKMS build is DKMS's when its content is,
  byte for byte, the build DKMS registered for the running kernel; one in
  `updates/dkms/` or `extra/` (or an akmods `kmod-*` package's file there)
  written since boot outside a recognised package transaction is let
  through and recorded High (verdict `dkms-unattested`) unless the policy
  enforces R018; a file there nothing vouches for is refused. dnf's and
  yum's Python scripts count as package managers by the file their exec
  named (a new map, `MODULE_PKG_SCRIPTS`, noted at `sched_process_exec`);
  `dnf5` joins the judge's package managers. The write history and the
  scripts' map are pinned with their observer beside the pin root
  (`/sys/fs/bpf/northnarrow-module-writes`) and adopted by the next start
  of the boot (an agent restart, an upgrade): a package of modules
  installed this boot stays trusted; a file changed since boot that the
  history does not cover is let through and recorded High when a package or
  DKMS vouches for it.
- NN-L-FIM-026 (lot 285): a write in kmod's configuration directories
  (`/etc`, `/run`, `/usr/local/lib`, `/lib`, `/usr/lib` `modprobe.d`) is a
  High record outside a package transaction, Low inside one; the four
  directories other than `/etc/modprobe.d` join the FIM watch list.
- R011 records the children of the module tool (lot 285, Medium): the
  command of a `modprobe.d` `install`/`remove` directive, but not the
  hardening guides' `install <module> /bin/true`.

### Changed
- R018 (lot 285) records what the kernel refused or let through (High; the
  loader's tree still killed for a file outside `/lib/modules`; a window's
  or an opt-out's load Medium) and judges by the path only a load the
  kernel did not judge. Its loader allowlist by `comm` (`kmod`,
  `systemd-udevd`, `systemd-modules-load`) is removed, and so is the
  kernel-thread exemption: the kernel judges the file, not the caller.
  Lab case C58 (a renamed module tool) now loads the tree's module with no
  record; C58b, its copy outside the tree, is refused.
- An exemption is revoked when code is injected into the exempt process
  (lot 281; `docs/operator/RULE_POLICY.md` §2.3). Two BPF LSM programs of
  the start-in-cgroup tracker (`ptrace_access_check`, `ptrace_traceme`,
  never refusing) taint a process's mark when another gains code-injection
  access to it — a debugger's attach, `process_vm_writev`, a write handle
  on `/proc/<pid>/mem`, `pidfd_getfd`, `PTRACE_TRACEME`; not a read
  (`/proc/<pid>/mem` read-only, `process_vm_readv`): the system call read
  from the caller's own registers, any other attach-mode access an
  injection. The agent and its watchdog, PID 1 and the protected
  processes are left out. The taint is passed on at a fork and kept
  through a move and an upgrade; an exemption by `exe`, `cgroup` or `unit`
  no longer holds for the process or what it forks (`uid` does), the
  match judged with the reasoning naming the exemption and the injector.
  The first injection into a process an exemption covered is signed
  (NN-L-AT-001 `exempt_injection`, wire op 38): High from an
  administrator's interactive sudo/su session, Critical from any other
  lineage or a non-root injector. The tracker's schema is 2 (a signed
  reset at the upgrade: restart the exempt services).
- #494's notes N1 and N2 closed (lot 281;
  `docs/design/ANTITAMPER_TRUST_MODEL.md`). A new generation's tracker
  maps are made by the load and pinned after it in a directory the start
  makes then: a plant at a pin's path (`EEXIST`) or in the directory moves
  them to the next generation, signed, the plant removed; an adoption's
  maps are checked after the load against the ids verified before. All
  four pinned maps are frozen (`BPF_MAP_FREEZE`): a handle taken in a
  window, an upgrade's gap or a generation's making writes nothing; a
  reset's instant goes through a per-load request the fork program takes
  in, forward only. No exemption by executable, cgroup or unit is honoured
  until the tracker is armed (its pins and record protected).
- Every sensor proves it is alive, every round (lot 280c;
  `docs/operator/SENSOR_CONTRACT.md` §5a). The telemetry probe became the
  sensor self-test: each round's child of the agent's binary makes one
  harmless event for each source of the sensor contract — its exec (both
  exec sensors), the probe file's read, the DNS datagram, a listen,
  connect, accept and TLS ClientHello on a loopback port, an io_uring and a
  BPF array map made and closed, a file created in the probe directory
  (watched by the FIM), a signal to the agent and a file created in
  `/etc/northnarrow` that the deny hooks must refuse — and checks each
  reaches its pipeline within 5 s; `module_load` (its programs linked, a
  load reported for every module new in `/proc/modules`), `exploit_guard`
  and `dns_answer` get an attach check, stated as such (`evidence:
  attach_check`). A source missed is a signed degradation at once
  (`subsystem_degraded`, source `sensor_selftest`, the sensor and the step;
  the manifest's word `missed`, the source `unknown`), two rounds in a row
  an alert (`sensor_selftest_alert`; `gap`, `attached_not_invoked`), its
  return `sensor_selftest_restored` with the degradation withdrawn; a step
  that cannot run is `not_exercised`. These rows replace `telemetry_gap`
  and `telemetry_restored`, and a gap after one round is now `missed`
  (`unknown`) before it is `gap`: the manifest's pinned row changed with
  these words. The self-test's events are taken at the decision thread's
  first step (the child's pid within its lifetime, its steps' shape and
  count) and never reach the rules, the posture, the detection store or a
  response; the netflow, listener and FIM drift logs skip the child's rows,
  so the export never carries them (the probe's DNS datagram left a netflow
  row a minute). Each round's cost is measured (the child's CPU, the
  agent's checks) against a 50 ms budget, a summary in the journal every
  ten rounds. `debug-trigger` builds: `/run/northnarrow/debug-ring-drop`
  names a ring pump whose events are dropped (the lab's blinding).
  `nn-lab.sh selftest-check` (`deploy/lab/contract/selftest-check.sh`).
- The switches that blind the sensors (lot 280b;
  `docs/design/ANTITAMPER_TRUST_MODEL.md` § Lot 280b). `kernel.ftrace_enabled=0`
  inside a window: the start-in-cgroup tracker's fork tracepoint (which
  runs while ftrace does not) checks every new thread group against what
  its fentry saw — a birth the fentry missed is not known at once and
  counted (`CGROUP_JOIN_SILENT`); the marks are treated as lost while the
  switch is off or a birth is missed (signed degradation
  `cgroup_join_marks`, the period named) and the marks' epoch is reset once
  ftrace runs again. `debug.kprobes-optimization` joins the guarded sysctls
  (every write refused outside a window, never opted out, 0 put back);
  `/sys/kernel/debug/kprobes/enabled` and `/sys/kernel/security/lockdown`
  are refused outside a window by the write deny's debugfs and securityfs
  branch (NN-L-AT-001 `kprobes`, `lockdown`), kprobes/enabled put back to
  1. The host check warns on `lockdown=confidentiality` (its own fix). The
  capability manifest records the kernel's taint flags and livepatches
  (`kernel_code`); the kernel-state round (5 s) signs a new taint of code
  entering the kernel (`kernel_taint`: Critical for an unsigned or forced
  module, High for an out-of-tree module or a livepatch) and a
  `cgroup/sysctl` program not the agent's on the root cgroup
  (`sysctl_root_prog`, High), and the `bpf` hook refuses such an attach to
  the root outside a window (`sysctl_root_attach`). `nn-lab.sh
  switches-check` (`deploy/lab/malsim/switches-check.sh`).
- The guarded sysctls judged on the kernel's copy of the write (lot 280a;
  `docs/design/ANTITAMPER_TRUST_MODEL.md` § Lot 280a). A `cgroup/sysctl`
  program, `nn_sysctl_guard`, linked to the root cgroup (`BPF_LINK_CREATE`
  with no flag: the kernel's `BPF_F_ALLOW_MULTI`, never `ALLOW_OVERRIDE`;
  the start checks the root's mode and programs with `BPF_PROG_QUERY`),
  reads the value the sysctl handler is about to parse
  (`bpf_sysctl_get_new_value`) and parses it in base 0 (`bpf_strtol`), as
  the kernel does: lot 273d's declared residual — a second thread changing
  the bytes the write deny read — is closed where it is attached. Same
  floors as the write deny (`common::sysctl_judge`), the agent's family and
  a signed window pass, a refusal is `EPERM` and a signed NN-L-AT-001
  `sysctl_value` naming the sysctl and the value. A program a child cgroup
  attaches, in any mode, runs before it and cannot replace it. Pinned with
  its link in `/sys/fs/bpf/northnarrow-sysctl` (protected; kept through
  `install.sh --upgrade`, swapped by the next start, removed by
  `uninstall.sh`); the link is registered as the agent's own with the BPF
  guard. Where it cannot be linked (no cgroup v2 mount of the root) the
  write deny judges alone: a signed degradation; the manifest's attach
  point `sysctl_judge` says which runs.
- The signed per-sysctl opt-out (lot 280a; `docs/operator/RULE_POLICY.md`
  §2.2): `sysctl-allow <sysctl> <value>|<min>..<max>` in the per-rule
  policy — tuned's `realtime` profile (`kernel.sched_rt_runtime_us = -1`)
  can hold. Honoured only from a policy whose signature the agent verified
  for the text it applies (an unsigned one loaded through
  `NN_OVERLAY_ALLOW_UNSIGNED` keeps its other lines, its `sysctl-allow`
  withheld and signed degraded); never `kernel.ftrace_enabled`. Every write
  it lets through is recorded (NN-L-AT-001 `sysctl_opt_out`, Low, no
  posture change); the integrity round leaves such a value
  (`sysctl_opted_out`). The write deny honours it too.
- `nn-lab.sh sysctl-check` (`deploy/lab/malsim/sysctl-check.sh`,
  `deploy/lab/adversarial/sysctl-child-probe.c`): the race, octal and hex
  below a floor, the opt-out signed and not, a child cgroup's program, the
  cost a write.
- The minimal signed export (lot 276, capability C21, R15's first step;
  `docs/operator/EXPORT.md`). Off by default; a signed
  `/etc/northnarrow/export.local` (overlay `export`, `config-manage`) turns
  it on, at the next start. The signed chains are the write-ahead log: the
  core's `nn-export` thread (no capability, never the decision thread)
  reads the rows of the detections, actions, FIM drift, netflow and canary
  access chains after a cursor per sink and chain, and hands them to a new
  unprivileged **export worker** (the agent's binary as
  `northnarrow-export`, `nn-worker-exp`), which verifies each with the
  agent's public key, maps it to **OCSF 1.9.0** (Detection Finding, Process,
  File System and Network Activity, Remediation, Base Event; the schema
  pinned in `crates/nn-export/ocsf/`, every record validated by the tests)
  and writes it to a rotating, bounded **JSONL file**
  (`/var/log/northnarrow/export`) and to **syslog over TLS** (RFC 5424
  messages in RFC 5425 frames; rustls with the RustCrypto provider, TLS 1.3,
  X25519, the CA pinned by the signed text). Every record carries its
  signed row (`raw_data`) and its place and links
  (`unmapped.northnarrow.row`). At least once: a cursor moves past rows the
  sink delivered only (file: synced; syslog: acknowledged by the receiver's
  TCP and settled for a second), and is written atomically
  (`detections/export-cursors.json`). The worker's sandbox: Landlock with
  its directory alone and a second layer pinning TCP connect to the
  receiver's port (ABI ≥ 4, measured, required), seccomp with TCP sockets
  and its files' calls only. Stage 8 of the loss counters (rows the export
  can no longer deliver) is counted and signed (`telemetry_loss`, every
  beat's `loss`); `export_state` rows are signed at the start, at a sink's
  change and at the stop; the manifest carries `export` (and the worker's
  `fs_rules`), each beat `export`. New verbs: `nn-admin export status`
  (signed telemetry) and `nn-admin export verify` (a receiver's check of
  every record against the agent's key and each chain's continuity). New
  dependencies (rustls 0.23.46, rustls-rustcrypto 0.0.2-alpha, pinned
  exactly) with eight RustSEC advisories recorded as not reached
  (`.cargo/audit.toml`): the receiver's chain is verified by rustls' own
  rustls-webpki 0.103.16, the provider's key provider loads no private
  key; the CI charter gate refuses ring and aws-lc in the agent's graph.
  The supervisor's pass no longer waits on a worker's long request; the
  IPC's version is 4 (after lot 275's 3); the fuzz target `ipc_check`
  covers the export's answers. After its independent review (#499): a
  read inside a chain's rotation window waits for the rename (it went
  "ahead" and back to the chain's oldest file); `nn-admin export verify`
  maps each row again and refuses a record whose OCSF fields were
  rewritten, and a rotation
  without its terminator (`BROKEN`); the export worker runs as an account
  of its own, `northnarrow-export`, the only one that writes the export's
  directory; a blank line, or any row a request cannot carry, is lost,
  counted and signed, never retried forever; the export says `failed` or
  `degraded`, never `on`, when its controller does not run or its worker
  is away; the worker's files are bounded (`RLIMIT_FSIZE`, 4 GiB in all,
  the directory measured by the core); by default only the detections and
  the actions are exported, the flows, file drift and canary reads each
  opt-in (`EXPORT.md` §1a lists every field that leaves); X25519 refuses
  a shared secret of all zeros; the sink's files are 0600. Lot 275's
  inbound connections in the netflow chain are exported as Inbound flows
  (the peer as the source, OCSF's bytes out the bytes the host received),
  every other flow as Outbound. After its second review: a read in the
  rotation's second window (the archive renamed, the new active file not
  made yet) waits there — no eviction, no "ahead" — and a file still
  missing 30 s later is a signed `active_missing` note; an action
  outcome's record carries its intent's signed row
  (`unmapped.northnarrow.intent_raw`), so that `nn-admin export verify`
  checks every record on its own, whatever its input holds around it — the
  intent's row verified with the key and mapped first, a missing, bent or
  foreign one with the intent's facts TAMPERED (after its third check: a
  PARTIAL verdict of the second review depended on the intent being before
  the outcome in the input); `verify` says each outcome without its intent
  attached (a NOTICE, exit 0) and checks the place words no hash covers
  (`verified` true, `rotate` only as the signed terminator before a later
  file's first row); the TAMPERED verdict says which (a row not signed, or
  a record rewritten); a
  signed configuration with fewer or smaller JSONL files holds from the
  sink's open (the files past the new count removed, regular files only —
  the worker's seccomp gains `newfstatat` without following a link —, an
  active file past the new size rotated), and the core judges the export's
  directory from the first setup against its bound and the bytes of the
  files an earlier configuration wrote larger than this one's: the honest
  worker is no longer killed for them (lot 276's tenth lab found the first
  form of this fix killing it).
- The maintainer's release-tag signing key in `.github/allowed_signers`
  (SUP-024; ED25519, `SHA256:uTnR1UsJWH1wlE2muj5W21Y7L1rxysvcR2jZcO1B5d8`,
  `namespaces="git"`): a `v*` tag signed with it now passes `verify-tag`
  and starts `release.yml`; a tag signed by any other key, unsigned or
  lightweight is still refused before anything is built.
- Network telemetry, level 2 of C07 (lot 275,
  `docs/operator/NETWORK_TELEMETRY.md`): three new sources of the bus,
  each with its sensor-contract entry, its attach state in the signed
  manifest, its kernel budget, its ring's loss counters (`inbound` /
  `inbound_rate`, `dns_answer` / `dns_answer_rate`, `tls` / `tls_rate`)
  and the network class. **Inbound connections** (`net_inbound`): an
  fexit on `inet_csk_accept` (the program built for this kernel's
  parameter count — 4 up to 6.9, 2 from 6.10 — read from its BTF) records
  every accepted connection in the accepting process's context, and
  `tcp_close` its close, on a ring and a socket map of their own (an
  inbound flood no longer reaches the outbound flows' ring or evicts their
  sockets); `Event::NetInbound` rows with the attribution of an outbound
  flow, the closed ones in `netflow.jsonl` with `"inbound": true`. **DNS
  responses** (`dns_answer`): an fexit on `udp_recvmsg` / `udpv6_recvmsg`
  reads every datagram from port 53 from the receiver's buffer (512 bytes);
  the parse worker decodes the question, the response code and the A,
  AAAA and CNAME records with their TTLs (IPC version 3; nn-parse's
  `dns_response`, fuzzed); `Event::DnsAnswer`. **TLS ClientHellos**
  (`tls_hello`): an fentry on `tcp_sendmsg` copies an outbound flow's first
  send when it is a ClientHello (4,096 bytes); the parse worker computes
  JA3, JA4, SNI and ALPN; `Event::TlsClientHello`, and the fingerprint on
  the flow's snapshots and closed row (`ja3`, `ja4`, `sni` in
  `netflow.jsonl`). NN-L-NET-003 judges the hello (BUG-025 closed).
- NN-L-NET-028, "no DNS, no connect", per lineage (lot 275): a TCP connect
  or a UDP send to a public address the DNS evidence does not bind to the
  process or an ancestor — no response it received named the address (the
  question's chain only), nor a system resolver's response (its executable
  and a system uid) for a name it asked — is recorded: Medium, Low when
  only a resolver's response for another lineage named it; once per
  process and destination every 10 minutes; its kill (`KillProcess`) held
  behind the per-rule policy (`NODNS_KILL`), whose `enforce` the policy
  refuses for now (review of #495). The state is
  nn-core's `net::resolved` (the host's names held for their TTL, 300 s at
  least, a day at most; per-process bindings that last 2 h past each use;
  an address its own name spells binds nothing); the connect pump and the
  net drain judge each connect-time and UDP row once the DNS pumps have
  read the records made before it. Not judged: LAN and the other
  non-public ranges, the configured resolvers, the addresses of the signed
  `nodns-allow.local` (a new overlay kind, `nn-admin config overlay set
  nodns-allow`), and what the agent cannot judge (a process older than the
  DNS response sensor, a name asked whose response was not seen whole, DNS
  records held back or lost — host-wide for 5 minutes for a user's or a
  ring's —, the DNS pumps not caught up, the parse worker not answering).
  A blinding shows: a signed `nodns_coverage_lost` audit row (its cause and
  the pid or uid that caused it, one a cause every 5 minutes) and the
  heartbeat's `nodns` counters of the rule's judgements by outcome and
  unknown reason. A system resolver whose response binds other processes
  is its executable at its system path, one of the resolver users (never
  root) and the host's file there: its image's device and inode, in
  whatever mount namespace it runs (a sandboxed systemd-resolved is one; a
  container's dnsmasq, or an image replaced at the path, is not) — never a
  path alone. A blinding's record is limited by the agent's monotonic
  clock, one a cause every 5 minutes; the beat's `coverage_lost` counts the
  rows queued to be signed.
- Exemptions by cgroup or unit hold only for processes started in their
  cgroup, the kernel's host checks name the fixes the sandbox relies on,
  and a worker enters its sandbox single-threaded (lot 277, Wave 4 phase 3,
  wave 1).
  - The per-rule policy's `exempt <rule> cgroup|unit` held for any member
    of the cgroup: root wrote its own pid into an exempt service's
    `cgroup.procs` and was exempt. Five eBPF programs (the start-in-cgroup
    tracker) now mark a process moved into a cgroup by anyone but systemd's
    placement (a move by PID 1, or a fresh child of PID 1 moving itself
    before its exec), a child started by `clone3(CLONE_INTO_CGROUP)` by
    anyone but PID 1, and every process either one forks after it. The mark
    goes with the group's last thread. A marked process is not exempt by
    cgroup or unit; uid and exe exemptions are unchanged. A move into a
    cgroup an exemption names is a signed NN-L-AT-001 `cgroup_join` (Log,
    High; not refused, no posture trigger). A kernel without the tracker's
    targets refuses every such exemption, a signed `subsystem_degraded`;
    `--btf-check` prints `tracker cgroup_join`. Two optional offsets
    (`signal_struct.live`, `kernel_clone_args.flags`) take slots 118–119;
    the enum, tracepoint and hook-argument slots after them move by two.
    Residuals as `ANTITAMPER_TRUST_MODEL.md` lists them (a root that
    rewrites the unit itself is still the unit).
  - The review of #494 before the merge: a move is a no-op only when the
    writing thread moves itself and its cgroup does not change (a thread
    writing its leader into `cgroup.threads` was taken for no move); a
    destination path that fills the 256-byte read is signed without a
    name; a mark the kernel cannot keep makes that process tree not known
    (a per-group bit in the pinned 512 KiB `CGROUP_JOIN_LOST`), never every
    exemption on the host until a reboot; the marks' map is sized to
    `kernel.pid_max` capped by `kernel.threads-max`, allocated as it fills;
    a new process's pid starts with no mark a dead group left there; the
    tracker's links are pinned like the other anti-tamper programs, so it
    keeps marking while the agent is stopped; the policy refuses a `unit`
    exemption naming the agent's containment scopes and applies none under
    `/northnarrow.slice`; CVE-2022-30594's 5.4.189 and 4.19.238 are in the
    table; a privileged behaviour test of the tracker
    (`agent/tests/cgroup_join_privileged_e2e.rs`) and `exempt-check`'s
    threaded case and 200 starts under load. The sensor contract lists the
    tracker and the `cgroup_join` record.
  - The re-review of #494: the "not known" state is a byte a tgid in a 4
    MiB preallocated map, written with plain stores (the bit set with a
    test and an atomic add could be added twice by a fork and a move on
    two CPUs: the child exempt, the carry into the next tgid); the
    tracker's maps and links are pinned in a directory of their own beside
    the pin root (`/sys/fs/bpf/northnarrow-cgroup-join-v<schema>-<entries>`),
    which `install.sh --upgrade` leaves — the marks outlive an upgrade —
    and `uninstall.sh` removes; a start whose maps' layout differs builds
    new ones and signs "marks reset"; the directory is protected like the
    pin root; `bpf-own-ids` marks the tracker's programs `kept`; the swap
    attaches `mark` before `src`; a `debug-trigger` build's
    `NN_DEBUG_CGROUP_JOINED_ENTRIES` sizes the marks for the privileged
    test of a full map; the lab's `tracker-persist-check` (an agent stop,
    an upgrade, the pins' protection) and `fork-cost`.
  - The third review of #494: the tracker's directory is named by schema
    and generation (`…-cgroup-join-v1_<n>`), not by the marks' size — a
    larger size asked later keeps the map, a signed note; a start adopts
    only the directory its predecessor of this boot recorded in
    `/run/northnarrow/cgroup-join-pins` (protected), each map checked
    with `BPF_OBJ_GET_INFO_BY_FD` (its id, kind, sizes, flags); anything
    else — the directory gone between two agents, other maps, a directory
    nobody recorded, an older schema — is a signed reset after which every
    process started before it, and its forks, are not known
    (`CGROUP_JOIN_EPOCH`): restart the exempt services; a symbolic link is
    never a tracker directory, and a purge does not follow one; a planted
    directory beside the recorded one is removed, signed.
  - `nn-admin host-check` (and the signed manifest's `host_hardening`):
    `kernel_fixes` compares the kernel's upstream version (Ubuntu's
    `version_signature`, Debian's banner, else `osrelease`) with the fixes
    of CVE-2022-0847, CVE-2022-30594, CVE-2024-42318 and CVE-2025-68736,
    each branch's version from the kernel CNA's records or the stable
    changelogs (`KERNEL_COMPATIBILITY.md`, "Kernel fix level"). A
    distribution's kernel below a fix is `unknown`, never `ok`. `lockdown`
    recommends `integrity` on every host; `kexec_load_disabled` counts the
    6.6+ load limits; `module_sig_enforce` counts `modules_disabled=1`.
  - The worker counts the entries of `/proc/self/task` before its sandbox
    and refuses to enter with more than one thread (Landlock and
    `no_new_privs` bind the calling thread only): exit 78. The hostile
    worker's `threaded` attack checks it in the privileged harness.
- CodeQL code scanning (lot codeql; C27, CI only, no product change):
  `.github/workflows/codeql.yml`, an advanced setup (the repository's
  default setup stays off). Every language of what ships — `rust` (the
  workspace and `agent-ebpf`, `#[cfg(test)]` modules included) and
  `actions` (the workflows) — is analysed without a build
  (`build-mode: none`) with the `security-extended` queries. It runs on
  every pull request to `main`, every push to `main` and weekly
  (Wednesday 03:37 UTC). `.github/codeql/codeql-config.yml` ignores only
  what no shipped build contains: the crates' integration tests, `fuzz/`
  and `deploy/lab/`, which holds the tree's only C and Python. After the
  review of #496, the `analyze` job holds `contents: read` only, since it
  runs the dependencies' build scripts and proc-macros. It keeps its SARIF
  as an artifact (`upload: never`). An `upload` job with no step of its
  own (checkout, download-artifact, upload-sarif) alone holds
  `security-events: write`. Every action is pinned by commit SHA
  (`github/codeql-action` v4.39.2, `1fc58d04…`). The Rust job installs the
  pinned toolchains (with `rust-src`, and agent-ebpf's nightly), fetches
  the three cargo projects from their lockfiles (`cargo fetch --locked`)
  and fails if the extraction changed one. `xtask/tests/supply_chain.rs`:
  `codeql_scans_every_language_of_the_tree` keeps the config's paths-ignore
  equal to the members' integration-test directories, `fuzz` and
  `deploy/lab`, and the language list equal to the languages of the
  tracked files outside them (`the_codeql_language_of_a_file`). It also
  keeps the triggers, suite, inputs, jobs, artifact, permissions and pins
  as they are. `every_workflow_token_is_read_only_unless_it_publishes`
  allows `security-events: write` to codeql.yml's `upload` alone, and only
  to a job with no `run:` step and no action other than checkout,
  download-artifact and upload-sarif. `SECURITY.md` §Code scanning;
  private vulnerability reporting is enabled (checked 2026-11-04). A pull
  request's analysis is complete. Diff-informed analysis is off, because
  the upload job cannot filter a diff-informed SARIF to the pull request's
  lines (`CODEQL_ACTION_DIFF_INFORMED_QUERIES=false`). The first
  full analysis of the tree (PR #496, one measurement commit, reverted)
  found 161 alerts and none real: 152 in test code, 6 false positives in
  production code, the fuzz fixture's seed nonce and 2 in a lab load
  generator. They are triaged in the PR, and none was dismissed. The
  config leaves 132 of them on what ships: 126 in test code or the fuzz
  fixture, and the 6 false positives.
- The agent's threads each keep only their capabilities, its keys in one
  place, its unit hardened (lot 272, Wave 4 phase 2, R14c of the
  restructure plan, §3.1–§3.3; `docs/architecture/PROCESS_MODEL.md` §8–§10).
  Each thread with a role keeps effective only what the role needs
  (`nn_linux::caps`): the decision thread `CAP_SYS_PTRACE` alone (it reads
  `/proc/<pid>/exe` of what it judges), given up for good, with a seccomp
  filter of its own that refuses it `capset`, `execve`, `execveat`, `bpf`,
  `ptrace`, `process_vm_readv`/`writev` and `pidfd_getfd` (`EPERM`); the
  response workers `CAP_KILL CAP_NET_ADMIN CAP_SETFCAP CAP_DAC_OVERRIDE
  CAP_SYS_PTRACE`; the canary writer `CAP_LINUX_IMMUTABLE`; the workers'
  supervisor `CAP_SETUID CAP_SETGID CAP_KILL CAP_BPF`; the eBPF load
  `CAP_BPF CAP_PERFMON`; the rest of the core the unit's set. What the
  decision did that its filter refuses — an RPM host's `rpm -qf`, a
  security tool's pid into `DEFENDER_PIDS` — is done for it on a thread of
  its own (`nn-errands`). A thread left with more than its role is a signed
  degradation (`thread_caps`). The signing key and the quarantine's master
  key are loaded once into the key store (`KeyStore`): not `Clone`, it
  gives out a signer and the vault, never the bytes; each key in a mapping
  of its own, locked in RAM, out of core dumps, zeroed on drop. The unit
  refuses the agent and what it starts `ptrace`, `process_vm_writev`,
  `kexec_*`, module loads, swap, `reboot`, `mount`, `umount2`,
  `pivot_root`, `userfaultfd` and `open_by_handle_at`
  (`SystemCallFilter=`, `EPERM`), non-native system calls
  (`SystemCallArchitectures=native`) and a personality change
  (`LockPersonality=yes`); the self-integrity round expects the process's
  `no_new_privs`, seccomp mode and core limit the unit sets.
  After the review of #482: the decision thread's filter also refuses a
  file opened for writing (`open`/`openat` to write, create or truncate,
  `creat`, `openat2`) and a signal to another process (`kill`, `tgkill`,
  `rt_sig*queueinfo` to another thread group, `tkill`,
  `pidfd_send_signal`) — as uid 0 neither needs a capability — and the
  process model says what it still does not refuse (the other calls that
  change a root-owned file by its path; reading another process's files
  through `/proc`); every thread the core starts takes a role or the
  core's set (the copy-on-first-write guard's restore thread, started by a
  response worker, kept that worker's set), a thread that cannot is a
  signed degradation, and a source test pins it; the errands wait at most
  2 s for an answer and `rpm -qf` at most 1.5 s (`--` before the path);
  the crypto crates are built with their `zeroize` features (the lockfiles
  gain dependency edges only: no package, no version); a key's memory not
  locked or not out of the dumps is a signed degradation (`key_memory`),
  the master key's too; the master key is read as the signing key is
  (a regular file, never a FIFO, bounded, zeroed); the signing key's
  public half is read from `agent.sig.pub`, the private key only on a host
  without one; no production path reads the master key but the key store;
  the source tests of the keys, the threads and the parsers no longer stop
  at the first `#[cfg(test)] mod x;` declaration of a file. After the
  re-check of #482: the canary's access writer and the COMBAT ladder's
  worker never fall back to their caller — the decision thread, whose
  filter refuses their chain appends and kills — when their thread is
  missing: their work waits in their queue, a signed degradation
  (`canary_writer`, `combat_ladder`) says so, and the thread is started
  again from a runtime thread; a job that panics on either is lost, said,
  and the thread goes on.
- The parsers in the worker (lot 272, Wave 4 phase 2, R14b of the
  restructure plan, §3.1, §3.5): the DNS pump's query names are decoded by
  the `parse` worker, in batches of at most 512 names whose worst answer
  fits a frame, with a 50 ms deadline (review of #481: a quarter of the
  connects' wait for the DNS pass at most; a slower worker is a hang,
  killed and signed); the core checks every answer
  against its request and never decodes a name itself — a name the worker
  did not answer (starting, restarting, disabled, out of time) is an event
  with no name, counted and said at most every 10 s. The TLS ClientHello
  and the DNS answers' parsers are reachable from the core only through
  the worker (`ParseClient`); the agent's own copies of them are gone
  (`xtask/tests/no_parsing_in_the_core.rs`, which since the review of #481
  also refuses a call of the worker's own answer in the core). The
  channel's version is 2. After the review of #481: a refusal of a request
  the core checked is a protocol violation (the worker killed, signed: a
  compromised worker can no longer blind the DNS by refusing); an empty
  name for bytes that decode to one, and an end of a name not just past
  its root label, are violations too; every DNS record gives its event
  whatever count of decodes comes back; EXP-13 reads the per-class p99
  after a warm-up past the agent's start.
- The agent's unprivileged workers: the sandbox, the worker model, the
  core/worker channel and the kernel's roles (lot 272, Wave 4 phase 2, R14a
  of the restructure plan, §3.1, §3.3, §3.5; report 06 INI-19;
  `docs/operator/WORKERS.md`, `docs/architecture/PROCESS_MODEL.md`). The
  agent starts a `parse` worker: its own binary, from the descriptor it
  opened at boot (`/proc/self/fd/N`: an upgrade never starts a worker of
  another version), as the new `northnarrow-worker` account (install.sh
  and the packages' configure step create it, uninstall.sh removes it),
  with `no_new_privs`, no capability, not dumpable, no process, no core,
  8 descriptors. The worker enters its sandbox before anything else
  (`nn_linux::sandbox`): Landlock at the kernel's ABI — every path denied
  from ABI 1, TCP from 4, signals and abstract sockets from 6 — and a
  seccomp allowlist that kills it on any other call (the `landlock` 0.4.7
  and `seccompiler` 0.5.0 crates, pure Rust, pinned). It talks to the core
  over a `SOCK_SEQPACKET` pair (`nn_proto::ipc`): postcard frames of at
  most 64 KiB, no descriptor, a hello the core checks (version, pid,
  account, the sandbox it declares), request ids, every result checked
  again by the core (counts, lengths, alphabets). A worker that breaks the
  protocol, hangs or dies is killed, its pid taken out of `PROTECTED_PIDS`
  and started again after a backoff; five failures in a row disable it
  (signed); the core never does a worker's parsing itself. In the kernel a
  `PROTECTED_PIDS` entry now holds roles: the agent and the watchdog are
  protected and exempt (`0x03`), a worker protected and not exempt
  (`0x02`): the deny hooks defend it and deny it the keys and the
  protected paths (an entry an earlier version wrote, `1`, keeps both
  roles). The capability manifest carries each worker's state and the
  sandbox level it declared (`workers`). R004 knows the agent's own worker
  launch. A compromised-worker harness (lab builds) proves every forbidden
  call killed by the filter, each layer beneath it refusing what the
  kernel lets it, every protocol attack refused.
  After the review of #480: the core's checks of a worker's answers read
  bytes, never slice a string at an offset the worker chose (a JA4 with a
  two-byte character panicked the core; the module denies
  `clippy::string_slice` and `clippy::indexing_slicing`, a new fuzz target
  `ipc_check` holds every check); a worker that stops reading its channel
  is a violation, never a stall of the core (the send queue checked empty
  before each request, the send never waits), and the status the
  heartbeat reads never waits on a request; a dead worker's pid is taken
  out of `PROTECTED_PIDS` before it is reaped (seen with `waitid(WNOWAIT)`:
  its zombie holds the pid; one that cannot be taken out stays unreaped,
  signed); a worker's stderr reaches the journal through the agent,
  escaped, cut and rate-limited; the worker measures the Landlock rights
  it declares, the core checks them against the kernel's ABI it reads and
  checks the worker's `/proc/<pid>/status` against its hello; the worker's
  channel calls are `sendto`/`recvfrom` with fixed flags and no address
  (no descriptor can leave it); ALPN names printable ASCII, refusals a
  closed set; a worker is the OOM killer's first choice (`oom_score_adj`
  1000) at `nice` 10, and one that spins between its pings is killed as a
  hang; workers are started from the supervisor's own thread only (their
  death signal is that thread's); install.sh refuses an existing
  `northnarrow-worker` or `northnarrow-scan` account that is not the locked
  system account it creates (a login-range or shared uid, a shell, a
  password, another group, a process running as it that is not the
  agent's). The harness adds `mprotect` and
  `pkey_mprotect` to executable, every signalling call (`tgkill`, `tkill`,
  `rt_sigqueueinfo`, a pidfd), a UNIX socket by path, UDP, a user
  namespace, `io_uring_setup`, `keyctl`, `perf_event_open` and
  `userfaultfd`, each killed by the filter.
- The sensor contract and the signed capability manifest's revisions (lab
  PR 271, Wave 4 phase 2, R13 of the restructure plan; report 06 INI-09,
  R4-01, EXP-37; `docs/operator/SENSOR_CONTRACT.md`). Each of the thirteen
  sources of the event bus declares its attach point and fallbacks, its
  synchronous verdict (none, a kernel deny, a user-space deadline; and the
  opt-in ones), its failure semantics (fail-open, fail-closed, blind), its
  kernel budgets and their counters, its truncations with their real bytes
  (argv 511, a DNS query 288 in wire form, a path component 31…) and the
  rings that count its losses; each class of events derives its contract
  from its sources and the bus (queue, full-queue policy, decision budget,
  loss stages). Tests fail when a kind of event, a class, a pump, a drain
  or an attach point has no entry, when a truncation is not the wire's
  bound or a budget not the eBPF program's constant. The capability
  manifest (`manifest_version` 2) states each source's attach, state and
  why, the telemetry probe's word, each class, the fallbacks in use, what
  is missing or not invoked and the shipped lists not in force from their
  file; the running agent builds it again every 5 s and signs each change
  as a `capability_manifest_change` row (the next revision, what changed,
  the hash before). `nn-admin status --key` shows the newest revision (its
  trust level and degradations are the status's) and `nn-admin
  capabilities --key` all of it; every heartbeat carries its hash
  (`capabilities`) and `nn-admin heartbeat watch` says `DEGRADED` when a
  settled hash changes, within a run or across a restart. On a kernel
  without `bpf` in its active LSM list, under the degraded-mode opt-in, the
  exec and file-open sensors take their tracepoints, each signed. A source
  is `ok` only when its attach code noted the contract's attach point whole
  (exactly; `partial` with what is missing, `unknown` otherwise), a
  fallback that covers less is `partial` with the events it loses, an LSM
  opt-in configured without `bpf` is said inert, each source says what its
  `ok` rests on (`evidence`), and the probe's word goes `stale` when its
  rounds stop; the capabilities hash leaves out the contract's terms
  (`contract_hash`: an upgrade alone is a `NOTICE` of the verifier's, not
  DEGRADED; the agent's version, the contract's version or the kernel's
  release going backwards is DEGRADED); a change row for a worse state is
  signed at once, one for a better state (or a state signed within the
  minute) at most once a minute, every change counted, the terms by
  reference.
- The signed heartbeat and its minimal external verifier (lab PR 270, Wave
  4 phase 2, R12c-2 of the restructure plan; report 06 INI-14;
  `docs/operator/HEARTBEAT.md`, `docs/architecture/EVENT_BUS.md` §5). A beat
  every 30 s (`NN_HEARTBEAT_SECS`, 5 to 300, never off) appended to a chain
  of its own (`/var/lib/northnarrow/heartbeat.jsonl`, `--heartbeat-file`,
  signed and chained, 4 MiB × 4 archives): numbered across the agent's
  runs, with the loss of stages 1 to 7, the actions chain's counts, the
  telemetry probe's gaps, the decision thread's progress, the posture, the
  ladder's stage, the trust level, the degradations and the heads of the
  audit and actions chains (the actions chain's position and hash, and
  whether it still holds the head the previous beat named — a cut tail is
  REPLAY off the host, even with rows appended past it); a `start` beat opens each run, a `stop` beat
  (with its reason) closes a clean stop. `nn-admin heartbeat export` prints
  the newest lines as on disk (an SSH forced command); `nn-admin heartbeat
  watch`, run on another host with the agent's public key, verifies
  signatures, links, numbers and freshness against its state file and
  alerts — exit 10 silent (two intervals and 15 s), 11 broken, 12 replay or
  rollback, 13 tampered, 14 loss, 15 stopped, 16 degraded — once (a timer)
  or `--every N`. Signed `telemetry_loss` rows in the audit log: every
  stage's total and what it lost since the last row, at a change at most
  once a minute, hourly with none, and at the stop.
- nn-admin's output matrix, committed (lab PR 266, Wave 4, test
  infrastructure; `docs/validation/GOLDEN_REPLAY.md` §8). Lab PRs 259 and
  263 proved "nn-admin's output identical to `main`" with 1,964 cases run
  from a scratchpad a stopped session deleted; `agent/tests/nn_admin_matrix/`
  runs the `nn-admin` binary in 2,703 cases (help texts and clap errors,
  `init`, `verify-keys`, `host-check`, `audit`, `chain verify`, overlays,
  `policy show|test`, 37 socket verbs against a mock agent with their
  replies, the ten refusals and the transport faults, key and identity
  errors, closed pipes, default paths) and compares stdout, stderr, exit
  status, files written and requests sent with
  `agent/tests/golden/nn-admin/expected/` on every `cargo test` (about
  10 s); fixed keys, ids and clock, the variable normalised after it is
  checked. `cargo xtask golden [--update]` runs it after the library's
  replays; `--update` is refused with `CI` set.
- Golden replay of the posture and the COMBAT ladder (lab PR 243, Wave 4
  phase 2, before R08 moves them into nn-core;
  `docs/validation/GOLDEN_REPLAY.md` §6). `agent/src/posture/golden.rs`
  replays recorded streams (`agent/tests/golden/posture/cases/`) through
  the path `process_event` takes for the posture and the ladder, wired as
  `main.rs` wires them, on a host of the case's own — no root, network or
  real process: the replay's clock, a process table written as a `/proc`
  of its own, an actuator that carries out the ladder's calls on that table
  in `SystemActuator`'s steps and words (the tree frozen and killed in a
  cgroup of its own, each member checked by its identity, a stale capture
  reaching nothing), the real signed audit log, a fixed administrator key
  whose signed unlock and trusted-installer grant `ConnAuth` verifies. Each
  step is a line of `agent/tests/golden/posture/expected/<case>.jsonl`
  (`northnarrow-posture-golden/1`): the posture's transitions with the
  evidence they cite, the ladder's calls and the host's acts, the signed
  rows (the writer's timestamp, hashes, signature and the test's pid
  named, the chain verified), the state. Eight cases: ransomware
  corroborated to COMBAT and alone held at ENGAGED, security tools switched
  off around a signed trusted-installer window, a forking tree killed with
  an attributed child already gone and the signed unlock, a stale capture
  after a failed soft block, a member that does not die and ISOLATE retried,
  detect-only, decay to OBSERVING. Byte-identical across runs, threads and
  processes; `cargo xtask golden [--update]` runs both replays (refused
  under CI). Seams, no behaviour change: `posture::clock::Clock` (the
  host's clocks by default) read by `PostureMachine` (`with_clock`) and the
  trusted-installer window (`with_clock`, `current_grant`, which the
  security-tool detector's own-unit sanction now asks); the words of
  NEUTRALIZE's outcomes in functions of their own
  (`SystemActuator::kill_outcome`, `quarantine_text`, `soft_block_of`).
  Found, not changed: the signed `combat_stage` rows of a COMBAT the
  posture reached carry `trigger: null`, and its INVESTIGATE row names no
  offender (the entry hook opens the episode before `process_event` names
  them).
- Multi-match decisions and the signed per-rule response policy (lab PR
  236, Wave 4 phase 2, C14/C12; `docs/design/MULTI_MATCH_AND_RULE_POLICY.md`,
  `docs/operator/RULE_POLICY.md`). **Multi-match.** The engine evaluates
  every rule on every event (it stopped at the first match), so every
  stateful rule — chains, windows, accumulators, the correlation store —
  sees every event, and computes the decision from all the matches: the
  strongest action any match's mode allows, run once per target (a process,
  or a file for `StripFileCapability`); the highest severity; a primary rule
  (the highest severity, then the strongest action, then the earliest
  registered); every tie ends on the registration index, so a stream gives
  the same decisions on every run and thread. **Legacy ceiling:** without a
  signed `enforce` for the rule supplying it, no event gets a stronger
  response than the first-match engine gave it (computed from the same
  matches, the switches applied, `off` rules included); a match held by it
  is recorded with `held: "legacy_ceiling"` and `held_action`. A detection record names the
  primary rule in `rule_id`, every match in the new `matches` field (rule,
  action, severity, mode, pid, ATT&CK ids, `held`, `exempt`; absent on a
  single-match record under the built-in defaults, which keeps its bytes),
  and the union of their ATT&CK ids in `mitre` (`held_action`: what a
  switch or the ceiling held back); the journal line lists the
  other rules (`also`). The flow ledger notes every matched rule. **Policy.**
  The signed overlay `rule-policy.local` (`OverlayKind::RulePolicy = 15`,
  appended; role `config-manage`) maps a rule (full or short id) to `off`,
  `audit` (recorded only), `alert` (recorded and counted, no response) or
  `enforce` (its own response, a held kill given back), exempts an actor
  from a rule by uid (not 0), executable (a root-owned system-tree path
  and its SHA-256, checked on the opened file), cgroup or systemd unit —
  never by process name — and carries `combat-without-corroboration
  NN-L-IMP-001` (the runtime form of
  `RANSOMWARE_COMBAT_WITHOUT_CORROBORATION`). Any bad line refuses the
  file. The `PolicySwitch` constants are its built-in defaults: without a
  policy every held kill stays held and every other rule keeps its
  response. The agent reads it through the overlay gate at boot
  (`--rule-policy-local`; a signed `rule_policy_loaded` row; unsigned:
  `unauthorized_overlay`, defaults; signed but unparsable: a signed
  degradation `rule_policy`, defaults) and applies a new one at once when
  `nn-admin policy set` stores it (the signed `config_overlay_set` row says
  `applied now`). `--detect-only` still overrides every mode.
  `nn-admin policy show|set|test`: the effective table, sign and store,
  and an offline replay of sample events (one `Event` per line or a golden
  case) under a candidate policy. Fuzz target `rule_policy`. Golden replay
  format `northnarrow-golden/2` (`matches`, `responses`, the policy in the
  header) and seven new cases: the four shadowing bugs, test policies that
  enforce NN-L-IMP-001 and NN-L-FIM-004, an exemption by uid. Lab harness
  `nn-lab.sh policy-check` (`deploy/lab/malsim/policy-check.sh`).
- Performance baseline, regression gate and golden replay (lab PR 228,
  Wave 4 phase 2). **Baseline.** `nn-lab.sh perf [--fresh] [--quick]` runs
  `deploy/lab/perf/perf-run.sh` on a lab guest, as root: the hooked
  operations (`getppid`, a `read` of `/dev/zero`, open + read + close in a
  watched and in an unwatched directory, open for write + write + close,
  fork + exec of `/bin/true`, TCP connect + close, a UDP send, a DNS query
  sent, a DNS query to the guest's resolver) with the agent stopped (the
  trusted-installer window with the lab key, the pin root purged: the
  operator path, nothing bypassed) and running, 10 measured passes after a
  warm-up, pinned to one vCPU; the latency from a probe read of a
  `.aws/credentials` fixture to its signed NN-L-FIM-011 record; the ring
  drops and the network trackers' losses under the soak generator at a
  high rate for 60 s, read signed, and the process-creation rate the host
  kept up with (`burst_forks_per_s`, events per second); the agent's CPU
  and RSS idle and under that load; the cold start to READY. One JSON keeps
  every raw sample with the kernel, CPU, vCPUs, memory, clocksource, the
  tree commit, its branch point on `origin/main` and which build inputs
  differ from it, the binaries' hashes and the agent's configuration, with
  a Markdown summary. The first baseline is committed:
  `docs/validation/results/perf-2026-10-21-ubuntu2404-40fd666.{json,md}`
  (Ubuntu 24.04, 6.8.0-147, 4 vCPU, 7.8 GiB, QEMU for Windows with WHPX;
  the agent of `main` 8180540, no build input changed): overhead of the
  agent exec +10.5 %, open +38.9 % (unwatched) / +50.7 % (watched), write
  open +44.4 %, TCP connect +40.5 %, UDP send +27.4 %, DNS query sent
  +22.1 %, to the resolver +6.1 %; a detection signed 0.23 ms after the
  read (on disk 2.5 ms); the agent at 0.2 % of one CPU idle and 7.4 % under
  the burst (455 processes/s), RSS 34 MiB idle and 43 MiB under load; no
  ring drop, rejection or tracker loss; READY 4.5 s after the start.
  **Gate.** `cargo xtask perf-compare BASE.json NEW.json` compares the
  medians: a gated metric regresses when it is worse by more than its
  threshold, by more than the noise of the repetitions ((p95 − p5) / 2
  over the median, at least 1 %) and by more than its absolute floor (the
  measurement's resolution); exit 1 on a regression or a missing metric,
  2 on unreadable input or runs from different hosts. The thresholds are
  committed, one reasoned line per gated metric
  (`deploy/lab/perf/thresholds.tsv`), from an A/A check of three full runs
  of the same tree (the baseline and two partners, `-aa.json`, `-aa2.json`,
  committed): each at least 10 %, twice the largest move of its median
  between two runs (with the agent on, and off for a workload: what the
  host alone moved) and five points above it, over the measurement's floor.
  The moves: the workloads 0.1–2.9 % agent on except TCP connect 15.3 %,
  agent off up to 8.6 % (exec; the host was shared with another job's test
  suite during two of the agent-off phases); the signed-record latency
  7.5 % (0.017 ms); CPU 25 % idle and 19.6 % under load (0.05 and 1.45
  points, inside the floors); RSS 2.5 % idle, 10.6 % under load; the boot
  0.1 %; no loss in any run. The thresholds: 10 % for every workload but
  exec and the resolver query (20 %) and TCP connect (35 %), the latency
  20 %, CPU 50 / 40 %, RSS 10 / 25 %, the boot 10 %, the loss counters
  floor 0. `xtask/tests/perf_baseline.rs` holds the committed runs to
  them: the baseline passes against both partners, every gated metric has
  a line, each threshold is twice that pair's move and five points above
  it. **Golden replay.** `agent/src/decision/golden.rs`
  replays recorded event streams (`agent/tests/golden/cases`, twelve cases)
  through the decision path of `process_event` on an engine built as
  `main.rs` builds it, over host state of the case's own (an empty `/proc`,
  a fixture package database, scripted entropy, the case's resolvers), and
  compares every decision byte for byte with `agent/tests/golden/expected`;
  each case is replayed three times and on four threads at once, the same
  bytes each time. It covers the rules of lots 219–226 — NN-L-EPG-001/002,
  NN-L-FIM-010 (the watched file's own rename kills, the moved-in match is
  held), NN-L-IMP-001 in place and by copy-delete, NN-L-IMP-002,
  NN-L-EVA-001 sanctioned, unsanctioned and from a staged program,
  NN-L-EVA-002..004, NN-L-NET-026/027, R020, the port-53 hold (here
  NN-L-CHAIN-002's, and NN-L-NET-001's older kill winning over it),
  NN-L-EXECPOL-001 and NN-L-EXECENV-001..003 — and every kill
  `response_policy` holds shows as action `Log`; each case names the rules
  it must fire and show held, so an update that loses one fails. It runs in `cargo test`
  (no root, no network); `cargo xtask golden --update` rewrites the golden
  files for review and is refused under CI, where a stale file fails
  (`docs/validation/GOLDEN_REPLAY.md`). **Documents.**
  `docs/PERFORMANCE.md` loses the on-host advisor's tuning (removed in lab
  PR 214) and says that a performance figure comes only from a committed
  result file; the figures without raw data — the advisor's expected
  speed-ups and the May 2026 table there, the agent overhead of 2026-10-12
  in the runbook and the roadmap — are withdrawn, with a one-line history.
  `docs/validation/PERF_BASELINE.md` says how to read the baseline, the A/A
  check and the thresholds.
- Synchronous exec policies, EXPERIMENTAL and off by default (capabilities
  C12, C13; countermeasure CM-01; lab PR 226; `docs/design/EXEC_POLICY.md`).
  `bprm_check_security` no longer returns 0 for every exec: with
  `--exec-policy enforce` the LSM exec sensor refuses (`-EACCES`, before the
  exec's point of no return) an exec whose file class (memfd, deleted file,
  `/dev/shm`, `/tmp`, `/var/tmp`, a world-writable directory, tmpfs, a
  home, another user's home, a guarded mount) and caller lineage tier
  (`admin`: an interactive admin session — `user.slice`, uid 0, a
  terminal, a login uid, a root login or sudo/su/doas/pkexec/run0 in the
  lineage; `session`; `service`: `system.slice`; `unknown`), both computed
  in the kernel, meet a deny cell; a quarantine cell hands the exec to the
  exec quarantine (lab PR 223), an audit cell — or a class in audit mode,
  or `--exec-policy audit`, and every detect-only agent — records "would
  deny". Default `server` profile: memfd, deleted files and `/dev/shm`
  refused for services and every non-admin session, `/tmp`, `/var/tmp`,
  world-writable directories and tmpfs quarantined, an admin allowed (memfd
  and deleted recorded); `desktop` profile: a login session's own staging
  locations allowed (AppImage, Flatpak, build trees), memfd and deleted
  "would deny", services as on a server. Exemptions: init (tgid 1) is never
  refused; init's own image (which covers the child it forks before its
  exec), the caller re-executing its own image, root-owned container
  runtimes (runc, crun, lxc) re-executing a sealed self-copy and the
  policy's `exempt` lines lift memfd and deleted only. Every deny and "would
  deny" is a signed
  `NN-L-EXECPOL-001_StagingExecDenied` record (field `execpol`: decision,
  tier and its signals, classes; ATT&CK v20 T1620, T1070.004, T1204.002,
  T1564.001 as fits — lab PR 221's typed mapping, every id in the pinned
  list, T1204.002 checked active in the v20 bundle) and is
  counted in `nn-admin status --key` (`execpol_*`, appended fields). The
  kernel configuration is frozen; the programs detach with the agent.
- Exec environment and executable-mapping checks (CM-25, lab PR 226):
  `sys_enter_execve{,at}` read a bounded prefix of the new environment (64
  variables, the loader variables' values only): `LD_PRELOAD` / `LD_AUDIT`
  naming `/tmp`, `/var/tmp`, `/dev/shm`, anything under `/proc/` or
  `/dev/fd` is refused (server profile) for services and unknown callers and
  for a root caller in a session, recorded otherwise — an admin-tier root
  caller included (`NN-L-EXECENV-001_PreloadFromStaging`); at a
  set-id target it is only recorded — the kernel's `AT_SECURE` already
  makes the loader ignore it; `GLIBC_TUNABLES` at a set-id target (Critical
  in the CVE-2023-4911 shape), a staging `LD_LIBRARY_PATH`, history disabled
  for a shell are recorded (`NN-L-EXECENV-002_ExecEnvironmentTrick`). The
  LSM `mmap_file` program judges executable mappings of files in a class
  by tier — `/dev/shm` refused for services, `/tmp`, `/var/tmp` and the
  others recorded, memfd never (JIT double mapping)
  (`NN-L-EXECENV-003_ExecMappingFromStaging`: T1574.006, T1129 — checked
  active in the v20 bundle — and T1620). A part that cannot start is a
  signed `subsystem_degraded`.
- The exec quarantine refuses a `#!` script it would hold (lab PR 226,
  design review): in enforce mode the interpreter's pass returns `-EACCES`
  (the interpreter would open the script by path after the scan, a TOCTOU);
  a Medium `NN-L-EXECQ-001` record, decision `refuse`,
  `execq_script_refused_total` in the status; observe mode records "would
  refuse". The exec classes split `/var/tmp` (`var_tmp`) out of `tmp`, add
  `dev_shm` and `other_home`, and a file on a filesystem mounted at a
  guarded point gets that point's class.
- Overlay kind `exec-policy` (`/etc/northnarrow/exec-policy.local`: `exec
  <class> <tier> <action>`, `audit <class>`, `preload <tier> <action>`, `map
  <class> <tier> <action>`, `exempt <path> [classes]`, `profile
  server|desktop`), signed and verified like every overlay, MUTATE-protected
  with its signature. `overlay set` refuses a file with a bad line; such a
  file found at boot leaves the built-in profile in force and is a signed
  degradation (`exec_policy`). Flags `--exec-policy`, `--exec-policy-profile`,
  `--exec-policy-local`, `--exec-policy-no-env`, `--exec-policy-no-map`.
  New optional BTF offsets `TASK_STRUCT_SIGNAL_OFFSET`,
  `SIGNAL_STRUCT_TTY_OFFSET` (slots 98 and 99; `INODE_I_UID_OFFSET`, which
  it reads too, is lab PR 219's slot 94) and tracepoint fields
  `sys_enter_execve.envp`, `sys_enter_execveat.envp` (the enum, tracepoint
  and hook-argument slots move up); ring-drop slot `execpol` (21, a
  security ring); `OverlayKind::ExecPolicy` 14 (after lab PR 222's
  `CowGuard` 12 and lab PR 223's `ExecqHashes` 13).
- Lab check `deploy/lab/malsim/exec-check.sh` (`nn-lab.sh
  malsim-exec-check`): MS-01, MS-02, MS-03, MS-32 before and after, audit
  mode, the desktop profile, the negatives.
- Ransomware recorded on its own evidence (lab PR 225, countermeasure
  CM-16, capabilities C14, C17, C19; `docs/design/RANSOMWARE_DECISIVE.md`).
  NN-L-IMP-001_RansomwareEncryption: two of four shapes of one actor's file
  activity within 120 s — (a) 20 existing files of 4 KiB or more rewritten
  in 60 s (the mass-write counter's overwrite crossing), (b) what they, the
  renames or the copies left behind is ciphertext-like (two of up to four
  files sampled in userland when the burst is read: entropy at least 7.5
  bits/byte in a 4 KiB block, no known container signature), (c) 20
  renames to one new extension in 60 s, appended or in place of the old one
  (new `inode_rename` counter, `MASS_RENAME`) of an encryptor's shape, or
  encrypted copies under an extension appended to the names of deleted
  originals — the copies themselves sampled (`<original>.<suffix>` with the
  original gone, in its directory, then below and beside it), never the
  originals still waiting beside them, (d) 20 files of 4 KiB or more
  deleted in 60 s after new files were written (new `inode_unlink`
  counter, `MASS_UNLINK`; both on regular files, while the LSM file-open
  sensor is armed) — Critical, with the new posture trigger
  `RansomwareEncryption`, never locked (POS-001: the lock is now
  `TriggerType::locks_combat`, the kernel-adjudicated triggers only). Its
  KillProcessTree of the actor and the trigger's COMBAT without
  corroboration are new destructive automation: by the decision of
  21/10/2026 both are held behind the per-rule response policy, off by
  default (`response_policy::IMP_001_KILL`,
  `posture_types::RANSOMWARE_COMBAT_WITHOUT_CORROBORATION`) — the verdict
  is a Critical record, the trigger needs corroboration (ENGAGED alone).
  One shape keeps its level: the rewrites raise ENGAGED as before, a rename
  burst alone is NN-L-IMP-002_RenameExtensionBurst (Log, High), deletions
  alone nothing; the legitimate copy-then-delete shapes (`mv` across
  filesystems, `rsync --remove-source-files`, package unpacks, compiler
  temporaries, editors' safe writes, `git gc`, log rotation with
  compression) stay that one shape. Writers are trusted by exec identity,
  package ownership (dpkg lists, `rpm -qf`) and lineage, never by name: a
  root package transaction, or a packaged program with no foreign program
  in its lineage (rsync, tar, git, compilers, packaged backup agents and
  databases), never counts; shapes add up per process (a payload with its
  forked workers), the kill targets the nearest foreign program.
  `Event::FileBurst` and `Event::DefenderSignal` are new variants (the enum
  is serialized by name, as JSON, never by position);
  `AuthSessionTracker::lineage_identities` (the same function as lab PR
  222's).
- Security tools switched off are detected (lab PR 225, CM-18):
  NN-L-EVA-001_SecurityServiceStopped (`systemctl stop/disable/mask/kill`,
  `service … stop`, `invoke-rc.d`, `update-rc.d`, `chkconfig`, `rc-service`,
  `rc-update`, `/etc/init.d/<name> stop`), NN-L-EVA-002_SecurityToolSwitchedOff
  (`auditctl -e 0` and `-D`, `ufw disable`, `setenforce 0`, `nft flush
  ruleset`, `iptables -F`, `aa-teardown`, cloud-agent uninstallers; one
  record per command and process tree within 10 s, the repeats — `ufw
  disable`'s dozens of `iptables` calls — counted in `detections_held` and
  the next record's `suppressed_before`),
  NN-L-EVA-003_SecurityToolKilled (a stop or end signal to a tool's process
  on `task_kill` — reported, never refused, a shell's builtin `kill`
  included; new `DEFENDER_PIDS` map, filled at boot and from the tools'
  execs, each followed by `/proc` scans for the daemon it forks (Debian's
  auditd), and `Event::DefenderSignal` — or `kill`, `pkill`, `killall`),
  NN-L-EVA-004_SecurityToolConfigChanged (the tools' configuration files
  watched by FIM). High and recorded; Low in a package
  transaction, an administrator's interactive session or under a
  configuration-management actor, and for a stop or restart of the agent's
  own units inside a valid signed trusted-installer window (the record's new
  `sanction` field names the window's key id and deadline; no posture move;
  never for another tool); the KillProcessTree of a program run
  from a staging directory or a deleted executable that asked is held
  behind the per-rule response policy (off by default: a High record).
  Posture trigger
  `DefenseImpairment` (ENGAGED, execution evidence). The tools — auditd,
  AppArmor, SELinux, ufw, firewalld, nftables, iptables, rsyslog, journald,
  fail2ban, the agent itself, falco, osquery, wazuh, CrowdStrike,
  SentinelOne, MDE, Elastic, Sophos, Trend Micro, Carbon Black, Qualys,
  Tanium, Datadog and the Alibaba, Tencent, Huawei, AWS, Google and Azure
  host agents — are the shipped content `configs/security-tools.v1`
  (installed by install.sh, write-denied). The list is not signed and has
  no operator overlay: it is pinned to the agent's built-in copy, compared
  byte for byte; a file that differs is never applied, not even under
  `NN_OVERLAY_ALLOW_UNSIGNED=1`, and is a signed `default_list_modified`.
  ATT&CK v20 (lab PR 221's typed mapping,
  Defense Impairment): T1685, T1685.004, T1686; NN-L-IMP-001/002: Impact
  T1486.
- `nn-admin status --key`: the ransomware and security-tool counters
  (`StatusResponse` fields appended at the end). Lab:
  `deploy/lab/nn-lab.sh ransom-check` (MS-23 with the benign simulator
  `deploy/lab/malsim/ransom-sim.py`, MS-25). The validation registry moves
  to `v2-rules.tsv` version 3 and `v2-controls.tsv` version 2, the versions
  lab PRs 219 and 224 open too (88 rules, 29 in the Critical sub-gate; this
  lot's controls CV19..CV22). The copy-on-first-write guard of lab PR 222
  restores (with `auto_restore = true`, off by default) after
  NN-L-FIM-010's kill, and after NN-L-IMP-001's once the per-rule policy
  turns that kill on.

- Network verdicts while a flow is open (lab PR 224, W4 CM-02, capabilities
  C07/C14). A TCP flow used to reach the rules only at its close, so an open
  reverse shell or C2 session had no verdict while it lived. The connect
  pump now hands the rules a connect-time row (`FlowPhase::Connect`, the
  image and DNS name read at the connect) next to `Event::TcpConnect`, and
  the net drain re-judges every flow still open past 60 s once a minute
  (`FlowPhase::Snapshot`, the process's current image; at most 512 per check,
  the rest deferred and counted; `--net-snapshot-interval-secs`,
  `--net-snapshot-min-age-secs`, `--net-snapshot-max`). The rules that need
  no byte count judge every phase (NN-L-NET-001/002/008/010/018, the
  chains); the record-only and byte rules (NET-003/007/009/011/013,
  CHAIN-008) still judge the closed row, paced as before. A per-flow ledger
  in the engine keeps one verdict per rule per flow and one chain verdict
  per flow, so the close does not answer the connect again. Open-phase rows
  are not written to `netflow.jsonl`. The signed detection record gains
  `network` (`"tcp 127.0.0.1:4444 connect"`, `"… snapshot open=65s"`,
  `"… closed"`, `"… denied"`, a connect attempt, a shell's stdio socket);
  the verdict's reasoning says when a flow was judged open.
- Optional synchronous deny of a connect to a blocklisted destination:
  `--net-connect-deny` (`NN_NET_CONNECT_DENY=1`, off by default) loads the
  operator netflow blocklist into two LPM tries and attaches a new BPF-LSM
  program on `socket_connect`; a `connect()` to a listed address fails with
  `EPERM` and is a signed NN-L-NET-001 record (`operation` `connect`).
  Entries wider than /8 (IPv4) or /16 (IPv6), or covering loopback or the
  unspecified address, stay out of the kernel copy (NN-L-NET-001 still
  judges them); IPv4-mapped entries load as IPv4. A detect-only agent never
  arms it: no connect is refused and nothing is killed.
- Destructive responses new in lab PRs 219–226 are held, by the decision
  of 21/10/2026: no new destructive automation is on by default until the
  signed per-rule response policy (Phase 2). Every kill, or COMBAT entry
  without corroboration, that a new rule or a wider match of an existing
  one would make stays in the rule's definition behind a switch that is off
  by default (`decision::response_policy`): the verdict keeps its severity,
  its signed record and its posture escalation, its action is `Log`, its
  reasoning says what was held back. A held verdict never stands in for a
  response that existed before it: the engine keeps evaluating and a later
  rule's kill still runs. Held here: R020's kill, NN-L-NET-026/027's kill
  tier, the kill of NN-L-NET-008 and NN-L-CHAIN-002/005 on port 53 of a
  server that is no configured resolver (port 53 was exempt), and the
  kill of an allowlisted transfer tool whose lineage holds a precursor (it
  was exempt).
- R020_ShellWithSocketStdio (Critical, record; W4 CM-03): the exec
  sensor reads in `sched_process_exec` which of the new image's fds 0..2 —
  and its parent's — are AF_INET/AF_INET6 sockets, their peer and protocol,
  and whether one was connected out (its socket in `FLOW_SOCK_MAP`)
  (`ProcessSpawnRaw.stdio` / `parent_stdio`, `Event::ProcessSpawn::stdio`,
  new optional offset `SOCKET_SK_OFFSET`). A shell or interpreter by exec
  identity whose stdin/stdout is an outbound inet socket (the reverse
  shell), or an accepted one not handed over by an inetd-style launcher
  (PID 1, inetd, xinetd, tcpserver… by identity: the bind shell), or a
  shell whose parent's stdio is an outbound socket (the pty-wrapped reverse
  shell, `dup2` then `pty.spawn`) is recorded, Critical; its kill of the
  tree is held behind the per-rule policy (off by default); the posture
  raises ConfirmedIntrusion for the same shape. ATT&CK (lab PR 221's typed
  mapping, Enterprise 20.0): Execution T1059.004 and Command and Control
  T1095 (the raw socket on its standard streams), as R006.
- NN-L-NET-026_ScanFanOut and NN-L-NET-027_OutboundAuthBruteforce (High;
  W4 CM-14): connect attempts and UDP sends are counted per process and per
  parent's direct children in sliding windows — ≥64 distinct hosts or ≥256
  (host, port) pairs in 60 s is recorded, ≥512 hosts from one process is
  the kill tier; ≥20 connects to SSH/Telnet/RDP/VNC ports in 300 s is
  recorded, ≥100 from one process is the kill tier. The kill tier is held
  behind the per-rule policy (off by default): a second record. Thresholds
  are agent flags (`--net-scan-*`, `--net-brute-*`, environment `NN_NET_*`;
  a weaker value is a signed weakening, `weakening_env` for a variable,
  `weakening_flag` for a flag, as are the `--net-snapshot-*` values). The
  host's monitoring and orchestration (Prometheus, Zabbix, Nagios, kubelet,
  Ansible, …, plus `--net-fanout-exempt`) are exempt by lineage: the name
  of the executable the kernel ran, in a root-owned system tree, never the
  `comm` a process sets. ATT&CK: Discovery T1046 and Credential Access T1110 (lab PR 221's
  typed mapping; both active in the pinned Enterprise 20.0 list).
- `nn-admin net status` (signed telemetry) appends four counters: verdicts
  at connect, open-flow snapshots judged and deferred, connects refused in
  the kernel (`StatusResponse` fields appended at the end).
- Lab suite `deploy/lab/malsim/net-check.sh` (`deploy/lab/nn-lab.sh
  net-check`): benign loopback simulations MS-04/04B/05/05B/06/06B/06N/21
  and a negative run, verdicts read from the signed detections log,
  `--before` prints KNOWN GAP where the starting tree has no verdict. New
  fuzz target `resolv_conf`. Registry: `v2-rules.tsv` version 3 (shared
  with lab PR 219's rows: 82 rows, sub-gate 28), `v2-techniques.tsv`
  version 2 (TQ61 T1046, TQ62 T1110, after lab PR 219's TQ60).
- Cryptographic test vectors pinned before the RustCrypto bump (Wave 4
  Phase 2, D0 of the dependency plan; lab PR 230): 20 vectors in 14 host
  tests (`cargo test crypto_vectors`) fix the bytes produced today through
  our own formats — the quarantine vault's HKDF file key and `nonce ‖
  ciphertext ‖ tag` record, and a vault written by `main` restored
  (`agent/tests/fixtures/vault-v1/`); SHA-256 of the install manifest's
  boot check and of the self-integrity overlay report; MD5 of JA3 and of
  dpkg's `.md5sums`; Ed25519 from a fixed seed and a signed admin payload
  (CBOR, SHA-512 digest, signature); an overlay signed and stored before
  the bump accepted by the overlay gate (`agent/tests/fixtures/overlay-v1/`).
  The vault's encryption and decryption are two functions the tests call
  (`seal`, `open`); what is written and read is unchanged.

### Fixed
- The sensor self-test no longer reports `module_load` missed, then an
  alert, on every host (lot 300; found on Ubuntu 22.04, measured on 5.15
  and 6.8: not a kernel matter). Since lot 285 the module files' write history
  (`module_write_observe`, `file_open`) is pinned in its own directory
  beside the pin root, and its link was dropped once pinned; the agent's
  view of its own links — the ones it holds and the root's `link_*` pins —
  did not have it. The round's attach check therefore found the program
  "detached" (a signed `sensor_selftest` degradation at the first round, a
  `sensor_selftest_alert` at the second, `module_load` `unknown` then
  `attached_not_invoked`, the trust level one lower), and the BPF guard did
  not register the link as the agent's own (a foreign handle on it not
  refused, its loss not noticed by the link self-check). The agent now
  holds the link it pins there (`antitamper_bpf::reattach_fresh_held`), as
  it does the `cgroup/sysctl` judge's. Named tests: the module-load
  programs and the attach check's agree and each is linked where the check
  reads (host), and the first round's `module_load` word is `seen` (the
  privileged e2e).
- DNS, tunnels and flows: ten bugs of the external bug hunt (editions 1.2
  and 1.3), as our triage verified them (lot 291).
  - NN-L-NET-014 kills a DNS tunnel whose payload runs over several labels
    (BUG55, P0). The corroboration's parent domain was everything after
    the first label: with the payload over two labels (iodine and dnscat2
    cut it every 57 to 63 characters), or one random label more, each
    query had a parent of its own and the kill never came. The parent is
    now the registrable domain (`evil.example`, `evil.co.uk`; the new
    `nn_core::net::registrable`, a curated list of the country registries'
    and the cloud platforms' public suffixes — the repository holds no
    Public Suffix List), never finer than the old key; neither it nor the
    label counts its letters' case.
  - The parse worker is no longer killed, nor disabled after five, for an
    honest answer to a DNS response whose records are owned by the root
    (BUG02, P0): the core's floor counted 2 bytes for a record's owner and
    1 more for a CNAME's target, where the root takes one. Any unprivileged
    process could have its own DNS server send such responses and leave
    every DNS name of the host without a decode (NN-L-NET-014 and
    NN-L-NET-002 blind). The fuzz target `dns_records` now asserts that the
    worker's honest answer passes the core's check.
  - An open flow deferred by the snapshots' per-tick bound is judged again
    at the next tick (BUG76): the order was the last snapshot's time, 0
    for a flow never handed out, so a steady supply of new long-lived flows
    starved one deferred once; it is now when each flow became due.
  - A flow open longer than the DNS cache's TTL (300 s) keeps its name on
    its snapshots and its closed row (BUG43): the name its connect was given
    is kept with the pending flow (`FlowTracker::on_tcp_connect_named`), a
    name found again at the close still winning.
  - NN-L-NET-028's state (BUG46, BUG57, BUG80): a pid's new holder's own
    binding counts for it though the earlier holder's still held; one
    name of a day's TTL no longer makes every name in the table look
    expired at its bound (the event's time is "now", and a name of an
    incomplete response lasts as long as its addresses); an asker read a
    little out of order (one ring, a second of slack) no longer stops the
    scan of a response's askers.
  - NN-L-NET-026 reaches its kill tier (512 hosts) with three ports a host
    (BUG47): past the 1,024 samples of a key, a sample of a host counted
    again later goes first; a host lost to the bound is counted in
    `net_window_evictions_total`. A sample older than the window when it
    comes is counted nowhere, and one a little out of order expires in its
    turn (BUG70).
  - NN-L-NET-020/021: a full map of 4,096 live held-record windows evicts
    one window (an ended one, else the live one that holds the least,
    counted in `net_window_evictions_total`) instead of clearing them all —
    a flood in progress was lost or reported twice (BUG65).
- What an interpreter runs is read from its argv with that interpreter's
  own option table (lot 292; external bug hunt, editions 1.2/1.3: BUG-44,
  BUG-42; `docs/operator/TAPPA9_FIM_TRUST_MODEL.md`). One option rule for
  every interpreter took Python's `-O` and Perl's `-X`/`-W` for options with
  an argument and Node's `-r` for one without: `python3 -O /tmp/steal.py
  /usr/bin/aws` was the AWS client (NN-L-FIM-011's kill silent, FIM-003's
  kill a record, ransomware writers trusted, the fan-out and copy-guard
  exemptions), and a shell's `-e` (errexit, `#!/bin/sh -e`) an inline
  program. Each family (python, perl, ruby, node, bash/dash/sh; zsh, ksh
  and mono by the options every one of them reads alike) now has its table,
  and the answer has three values (`posture::script_args::Runs`): a script,
  nothing named (inline, standard input — a shell's `-s` too —, an
  interactive shell), or not known when an option is not in the table or
  its argument is missing — then no client, no installed or packaged
  program, and no ancestor that vouches; a detection that looks for a
  staged script still reads the argument that may be it.
- A packaged tool started by a program no package installed is judged
  (lot 292, BUG-49; `docs/design/RANSOMWARE_DECISIVE.md`): the ransomware
  signal's and the copy guard's trust asked the package database for the
  writer only and took any ancestor in a root-owned tree (`/opt/x`,
  `/usr/local/bin/x`) as vouching for it. Every ancestor above the writer
  and its own forked copies now vouches only when a package installed its
  program (and, for an interpreter, its script), or when it is an
  interpreter a package installed running no named script (an interactive
  shell, `sh -c`); with no package database, a root-owned tree stands in as
  before. The copy guard's filter asks the database (cached by path) for a
  trusted writer's ancestors.
- The image a process older than the agent ran before a later exec is its
  past again (lot 292, BUG-56): the start the agent's scan, a fork or an
  orphan entry read from `/proc` (rounded to a tick) never equalled the
  exec's exact start, so an event before that exec had no known lineage.
  Two entries of a pid are now one process when the start's ticks show the
  exact start.
- A lineage that cannot be read keeps the ransomware window of the writer's
  pid (lot 292, BUG-72): "(lineage unknown)" counted as another program
  and dropped the shapes already counted; a window opened under it is the
  actor's once its program is read; two programs read under one pid still
  start over.
- A kernel module path component of 31 bytes (the sensor's slot, a longer
  name cut to it) ends in `…` (lot 292, BUG-52), and R018 records a load
  the kernel did not judge from such a path as unverifiable (High), never
  as the packaged module whose name its first 31 bytes spell.
- The exploit guard's reasoning names every i386 call it knows (lot 292,
  BUG-82: 22 of 31 were "system call N").
- Posture triggers and chain correlation: ten bugs of the external bug hunt
  (editions 1.2 and 1.3), as our triage verified them (lot 294).
  - ExfiltrationPattern counts only destinations off the host and its link
    (BUG41, P1): loopback (`127/8`, `::1`, mapped), unspecified, multicast
    and `169.254/16` counted as external, so twenty connects of a service to
    `127.0.0.1:443` raised an ENGAGED trigger that corroborated another
    class's heuristic of the same scope (an `nc` in the unit) up to COMBAT
    and the ladder's kill of the process. CGNAT (`100.64/10`) still counts.
  - The per-process precursor ring of the correlation store holds 16 of
    each kind (BUG62, P1): 16 for all kinds together let sixteen re-execs of
    an image named `su`/`sudo` (their chain only logs) push out a live
    credential read, and NN-L-CHAIN-001 no longer killed the egress, with
    nothing counted. A kind drops only its own oldest.
  - Reconnaissance and HeavyReconnaissance count the focal connect's port
    once (BUG40, BUG50): 80, 443 and 443 again was three ports, nine ports
    and the ninth again ten.
  - Lolbas reads the parent's latest exec at or before the shell's spawn,
    of the parent's own start when both are known (BUG51): any earlier
    `curl` of the pid did, a reused pid's a day old included.
  - An answer that ran no response no longer takes a flow from a stronger
    one (BUG45; `docs/operator/RULE_POLICY.md`, "Modes on an open flow"):
    a rule the signed policy turns `off`, or whose exemption covers the
    actor, leaves nothing in the flow ledger (an `off` NN-L-CHAIN-002 at a
    connect took the flow's chain verdict, and the credential read on the
    open session drew no CHAIN-001/CHAIN-007 kill); a chain answer that was
    only a record (an aged precursor's High record, `alert`, `audit`,
    NN-L-CHAIN-008) leaves the flow's later phases to a chain verdict that
    acts — another record of a chain is not written. An exempt rule is
    judged again in a flow's later phases.
  - NN-L-CHAIN-007 completed by a late credential read needs its staging
    exec at or before the read and within 300 s of the egress (BUG75): the
    window was measured from the read (an exec 500 s before the egress
    completed it when the read was processed last; a read before the exec
    too). The response was the same (CHAIN-001's kill); the story is now the
    kernel order's.
  - The transfer tools' reasoning names the first precursor in their order
    of kinds (BUG53), and the detection budget no longer forgets, on a full
    table, a pair whose next record owes a held count (BUG60:
    `suppressed_before` said 0).
  - The correlation store's docstrings say what the chains rely on: a
    precursor stamped after the connect of an open flow counts for it
    (BUG77, not a bug: CM-02 b).
- The agent's stop ends in bounded time, in COMBAT or not (lot 288, #125;
  `docs/operator/COMBAT_RECOVERY.md`, "A stop in COMBAT"). The unit's
  `TimeoutStopSec=5s` must hold the stop and the kernel's release of the
  agent's BPF programs and links after its exit (2.4 s measured): past it,
  with `SendSIGKILL=no`, a stop job (the host's shutdown) left the process
  running, and install.sh's and uninstall.sh's stop (`systemctl kill -s
  SIGTERM` in the window) sent SIGKILL after 10 s, the signed `agent_stop`
  lost. The stop now has 2 s from the end of the event loop. Its waits (the
  queued responses and the canary trips at most 1 s — 2 s and 5 s before —,
  the export's thread) get at most what is left, the runtime's shutdown too
  (its drop waited for every blocking task with no bound); a stage that
  blocks anyway — the decision thread is a scoped thread, joined however
  long its turn takes — is cut by the stop's deadline at 1.5 s: before the
  stop's signed rows, a signed `subsystem_degraded` (source
  `stop_deadline`, the stage named, and whether the run leaves the host
  isolated) and the run's `agent_stop` if the stop had not signed it, when
  the audit log is free within 250 ms, then `_exit(75)` (at 2 s at the
  latest); after them, `_exit` with the stop's own status. The COMBAT chain is never touched by the stop: an agent that
  stops or dies in COMBAT leaves the host isolated, and the next start tears
  the chain down and signs `combat_reconcile`.
- `nn-linux`'s test `a_process_s_image_is_the_file_its_exe_opens` (lot 275)
  no longer fails now and then under the parallel harness (CI, lot 283c's
  gates): `spawn` returns when the kernel wakes the parent of its `vfork`
  child, before the child's exec has replaced its image; the test reads the
  child's `/proc/<pid>/exe` once it names the copy, waiting at most 10 s.
- R011 no longer kills the hook `kmod` of an administrator's own `sudo
  update-initramfs -u` (lot 287; lot 283b's lab: rc 137, no package
  manager in its lineage). The exec pump remembers each process whose exec
  ran an initramfs builder — `/usr/sbin/update-initramfs`,
  `/usr/sbin/mkinitramfs`, `/usr/bin/dracut`, the packaged file by the
  device and inode the LSM hook gave for the script, as root (a copy, a
  file under `/tmp`, a user's run: none) — and, at an exec of a module
  tool, reads the nearest one from the exec's parent up (`/proc`, while the
  forks of `mkinitramfs` that never execute are alive), and the interpreter
  the kernel runs the file with (`/proc/<pid>/exe`; once the process has
  exited, its `#!` line). In such a build R011 records, at High, a `#!`
  script of a system tree outside the tools' places (the hook) and the
  system's `modprobe` asked to load nothing (`--show-depends`,
  `--dry-run`: `manual_add_modules` of Debian 12's and Ubuntu 22.04's
  initramfs-tools, `--set-version` beside it). Still killed in a build:
  `MODPROBE_OPTIONS` or `LD_*` in the environment, a tool that is not the
  system's (a copy, a file in a tool's place), anything outside a system
  tree, `insmod`, a `modprobe` that may load — a hook root plants
  (`mkinitramfs -d`, `/etc/initramfs-tools/hooks`) does not launder them.
- Tracepoint mode's mass-write carve-out no longer folds a `..` through a
  `/proc` link (lot 286, the re-review of #500, N2): a caller's path was
  judged after its `..` were folded, so `/proc/self/root/../home/u/x` and
  `/proc/self/cwd/../../x` were carved out by their `/proc/` prefix while
  the kernel opened a user's file, and `/run/user/<uid>/../../../home/u/x`
  by the writer's own runtime directory. A path no kernel resolved is
  never carved out when it holds a `..` (it counts), nor when it goes
  through a process's `cwd`, `root`, `exe`, `fd/<n>` or `map_files/` link
  or `/dev/fd/<n>`, `/dev/std{in,out,err}`; `/proc/<pid>/status`,
  `/run/udev/` and `/run/systemd/` keep their carve-out.
- The posture no longer reaches COMBAT, and the ladder no longer kills, on
  benign workloads (lot 282, Tappa Prove P0; `docs/design/
  POSTURE_FSM_V2_REDESIGN.md` §10). Measured on `main` (Ubuntu 22.04): a
  host's first `sudo podman run` reached locked COMBAT and NEUTRALIZE killed
  podman — its CNI plugin's `iptables -F <chain>` was NN-L-EVA-002
  (`DefenseImpairment`, the administrator's scope), podman's 261 opens of
  `bolt_state.db` in a minute were the mass-write arm's overwrite crossing;
  `apt purge podman` reached it from an anti-tamper refusal of
  `deb-systemd-helper`, which the ladder killed. Now:
  - the kernel counts what ransomware does to existing files: a file
    counted once per 60-s window however often it is opened
    (`OPEN_OVERWRITE_SEEN`), as what its first write-open found — a
    rewrite when it held data, else a file written new (created by the
    open, or empty when opened: `mknod`, an `O_TMPFILE` linked in, an
    `O_RDONLY|O_CREAT` open reopened; `FMODE_CREATED` alone, the first
    version of the lot, was evaded by all three: the review of #500, B1) —
    and the originals destroyed — an unlink, or a rename onto an existing
    file, of any regular file that holds data, or held it within the
    window (`OPEN_HAD_DATA`, marked at a size change: a truncate then an
    unlink) — once per name (`OPEN_DESTROY_SEEN`), never a file the
    process itself created in the window (`OPEN_CREATED`: `pip`'s and
    `npm`'s temporary files) nor one in a directory whose writes do not
    count (a carve-out, the destroyer's own runtime directory: the re-check
    of #500 — a daemon's atomic replacements under `/run/systemd`;
    `/run/udev/` is a carve-out now, measured: the boot's coldplug made
    each udevd worker replace 20 device database files). The
    mass-write arm of `ConfirmedIntrusion` fires on 20 distinct existing
    files of 4 KiB or more rewritten in place (40 for a cgroup), on 20
    of any size outside an authenticated session (`MASS_OVERWRITE_SMALL`;
    inside one a build's small outputs never counted: lab PR 127), or on
    20 originals destroyed beside 20 files written new by one process, or
    by one cgroup (an encryptor and a separate deleter: the record now
    carries the cgroup id), within a window (outside an authenticated
    session); never on files written new alone, one file rewritten again
    and again, or deletions alone. Tracepoint mode counts distinct files,
    `O_CREAT|O_EXCL` opens included (an encryptor's copies). Every shape is
    file-system evidence: none corroborates another. The exempt writers
    are kept, and an exempt crossing is logged with its exemption;
  - an anti-tamper refusal of a file operation (unlink, rmdir, rename,
    setattr, create, link, symlink, mkdir, mknod, xattr) of a package
    transaction's process (judged as R009 judges it) raises
    `PackageTamperRefusal` (ALERTED, never corroboration) instead of the
    decisive `AntiTamperDenial`; a refused signal, ptrace, BPF handle,
    kexec, cgroup write, limit, read or scheduling change keeps its weight
    (the review of #500, B2: an apt `Pre-Invoke` hook makes any root
    process a transaction's);
  - the ladder holds its NEUTRALIZE (signed, no kill, no ISOLATE) when
    COMBAT's cause is a heuristic that no signal of another kind vouches
    for (`CombatCause::single_heuristic_arm`);
  - NN-L-EVA-002 no longer records a container runtime flushing its own
    chain (`CNI-…`, `DOCKER…`, `KUBE-…`, `cali-…`, `cilium_…`,
    `NETAVARK…`, not the filter chains `DOCKER-USER`, `CNI-ADMIN` and
    `KUBE-FIREWALL`; the `iptables`'s parent a runtime program —
    a CNI plugin, dockerd, podman, netavark — in a system tree, installed
    by a package); the same chain flushed by another process and the host
    firewall's chains (ufw, fail2ban, firewalld, the built-in ones) still
    are.
  NN-L-IMP-001's (d) reads the small-file rewrite crossing as files
  written too (the re-check of #500: a copy sized to one byte by
  `truncate(2)` before it is written was no file written new, and the
  copy-then-delete `main` saw went dark). What stays: copy-then-delete
  ransomware run from an SSH shell is the ransomware tracker's
  (NN-L-IMP-001), not the mass-write arm's (as before); corroboration stays per actor scope, not per process tree;
  what neither judges is stated as behaviour in the design's §10.5.
  Tests: `common` (the counters' glue: 259 opens of one database, distinct
  rewrites, files created, a name deleted at every commit), the posture's
  triggers (the shapes, either order, sessions, exemptions, the
  transaction's refusal), the ladder (`a_single_heuristic_arm_is_never_killed`),
  NN-L-EVA-002's chains, and two golden posture cases
  (`mass-write-arm-alone-engaged`, `package-refusal-alerted`); the lab check
  `open-sensor-check` gains the kernel's cases (the review of #500: files
  written new by `mknod`, `O_TMPFILE`, a reopened read-only creation; small
  files rewritten and unlinked; a truncate then an unlink; an encryptor and
  a deleter of one unit), and `ransom-check`'s MS-23 three variants (small
  files in place, small files copied then deleted, a split encryptor and
  deleter).
- R011 no longer kills an exec of the system's kernel-module tool by module
  name (lot 279): it killed the `modprobe` rootful podman runs for its
  netfilter modules (lot 275's lab, Ubuntu 22.04), and every `modprobe` of
  the container runtimes, kube-proxy, k3s, zfs-load-module and an
  administrator. R011 judges the command line's syntax and what the exec
  pump reads at the exec — no `modprobe.d`, index or module file is read
  (an emulation of kmod's lookup was retired after the review of #498:
  `--remove-holders` read as a removal, `install`/`remove` commands not
  modelled, an option after the name under `POSIXLY_CORRECT`, the exec pump
  blockable by a FIFO in `modprobe.d`). Killed, as before: `insmod`; a
  `modprobe` argument with a `/` or a `.ko`, `.ko.xz`, `.ko.zst`, `.ko.gz`
  suffix; `-C`/`--config`, `-d`/`--dirname`, `-S`/`--set-version`,
  `-f`/`--force*`, `-o`, `--remove-holders`, `--remove-dependencies` (kmod
  29..34 run the last two as an insertion) and their abbreviations; any
  argument starting with `-` after the first module name (an option or a
  parameter as the environment decides); an option the tool refuses; a
  `kmod` command other than `help`, `list`, `static-nodes`, the version; a
  program that is not the system's tool (its path, or its device and inode
  against the file `/usr/bin/kmod` resolves to, stat'ed by the exec pump;
  every tool when `/usr/bin/kmod` and `/bin/kmod` are two different files,
  not one file under both names as a merged `/usr` shows it), of another
  mount namespace; `MODPROBE_OPTIONS`, `LD_PRELOAD`, `LD_AUDIT`
  or `LD_LIBRARY_PATH` in the process's environment — read, it is evidence:
  killed even if the process has since exited — (`/proc/<pid>/environ`
  tied to the exec by a pidfd and the start time; an empty one read from
  the running process is one: libxtables runs `modprobe` with none), a
  running process whose environment could not be read, an environment over
  1 MiB, an unknown start; an argv the kernel did not read whole. A tool
  that had exited before its environment could be read (no process with its
  pid, its pid another's, a zombie, its memory gone whatever was read) is
  recorded, its environment not verified — its kill would reach no one; a
  tool whose leader exited while another thread runs on (`pthread_exit`)
  has not exited: its environment is read through the running thread
  (`/proc/<pid>/task/<tid>/environ`), killed when not read whole or when
  no thread is seen while the kernel counts more than one (`Threads:`). The
  environment's check is best effort for a short-lived `modprobe`; code
  injected into the tool may outlive it in a forked child, which R011's
  kill of the tool would not reach.
  Recorded otherwise (High, T1547.006, the names said): what a name loads
  is the kernel's to judge — its signature policy, lockdown and lot 285
  prevent a load; R018 judges a load it reports after the fact, with no
  verdict for a packaged file loaded by a comm of its loader allowlist
  (`systemd-udevd`, `systemd-modules`, `kmod`) or a kernel thread's child
  (taking `kmod` out of it goes with lot 285). `OBSERVING_KILLS` keeps R011
  as a kill from before Wave 4: its kill narrowed, no kill was added.
- The privileged test `net_listener_on_uncommon_port_records_event` waits
  for both NN-L-NET-006 records of its pid (lot 279): it found the 8443
  twin's and counted before the 41999 one was appended (the CI of #493 on
  Ubuntu 22.04). It waits for as many records as listeners it opened, then
  asserts exactly that many, and checks each.
- The privileged tests' fixture teardown no longer waits out its 10 s
  and fails the test (lot 277, after #494's merge: CI's 22.04 privileged
  suites). Its rounds signalled only the processes still under the
  fixture's `sudo`: a child of the agent registered as protected (the move
  guard's self-test target) outlived the agent, left that tree when the
  agent died and was never signalled again. Each round now evicts and
  signals every pid the teardown has seen, the agent first. Test code
  only; the hook's refusals are unchanged.
- R009 no longer kills root automation run from a source tree outside
  COMBAT; an installer's trusted-installer window covers its own process
  tree (lot 278, the false positive of the review of #492, section f).
  R009 (a file in a home, `/tmp` or `/var/tmp` executed by root) killed
  `install.sh`, `install.sh --upgrade` and `uninstall.sh` run by automation
  without a terminal (Ansible `become`, cloud-init, CI) from a checkout or an
  unpacked tree, in OBSERVING too; and at a terminal under `sudo`, the lab's
  "R009 flake": `sudo` with `use_pty` forks a monitor that `/proc` shows
  started before sudo's exec when both fall in one clock tick (the start is
  rounded down, less the time suspended), and the judged lineage walk
  (lab PR 269) found sudo's exec "only later" and lost the administrator's
  session. Now:
  - the lineage reads a fork's parent at the latest time the fork can have
    happened (`/proc/<pid>/exe` must still be the parent's image): the
    session holds whatever the milliseconds between the exec and the fork;
  - the engine judges an event in the posture the agent judged it in
    (`RuleEngine::decide_in`); R009's kill runs in COMBAT only, and R001's
    and R003's kill of an exec by root likewise (a root exec from those
    directories is R009's to decide). Below COMBAT the record keeps its
    severity, `held` names the kill and the reasoning the posture; a signed
    `enforce R009` kills in every posture. Holding the kill in OBSERVING
    only would not have been enough: any exec from `/tmp` raises ENGAGED for
    24 hours, so the second run of an installer from an unpacked tree would
    have been killed. Every other rule that can kill in OBSERVING is listed
    with why (`posture_floor::OBSERVING_KILLS`: kills from before Wave 4,
    kept by the decision of 21/10; the exploit guard's and the exec
    quarantine's opt-ins), held to the rule catalogue by a test;
  - a trusted-installer grant is made to the installer that asked for it:
    the parent of the `nn-admin` at the other end of the socket, by its pid
    and its start (`installer_of_requester`), with the time of the grant.
    R009 records at Low, naming the key, the deadline and the installer's
    pid, what that process's own tree executes after the grant while the
    window is open — by lineage (`AuthSessionTracker::descends_from`), never
    by a name or a path;
  - `install.sh` executed the tree's agent (`--version`) before its window
    opened, and in a refused run too: it now reads the version once the
    window is open, or after the stop when no agent judges it.
  Golden: the five root-from-`/tmp` exec records of the corpus are R009's
  High record with the kill held (and R001's), judged in OBSERVING; the chain
  kills of the same processes run as before; the nn-admin matrix shows the
  same five records and nothing else. `docs/operator/RULE_POLICY.md` §1,
  `INSTALL_UPGRADE_UNINSTALL.md` §2.1, `UPGRADE_NOTES_WAVE4.md`.
  The review of #493:
  - B1: the fork's upper bound lent an interpreter's fork the script its
    parent executed after forking it (a user's `python3 evil.py` fork
    passed for borg or dnf). The parent is read at the fork's earliest
    time; at its tick only when that is "only later" and the parent took
    one identity in the tick.
  - A1: the posture hold, counted as R009's own record, held through the
    legacy ceiling the kills R011, R012, R013 and R017 had on a root exec
    from `/tmp` or a home. It now counts as a switch's: those kills run in
    every posture, as before.
  - The decision of 03/11/2026 is recorded (RULE_POLICY §1): R009 and
    R001/R003 on root's exec in COMBAT only, a change of the decision of
    21/10 and POS-015 for these three cases; the way back is `enforce
    R009`; what is left is a root dropper from `/tmp` below COMBAT, recorded
    High and not killed.
  - The window names an installer only when asked for one: `nn-admin
    trusted-installer-grant --for-installer` (the scripts pass it when the
    installed nn-admin knows it — not at the first upgrade from an older
    release) sends a new request (`TrustedInstallerGrantForInstallerRequest`,
    production variant 58; the debug-only pair moves to 59/60), whose audit
    row says `for_installer` and the installer's pid; a plain grant names
    none. An older agent closes the connection and nn-admin asks for the
    plain grant.
  - The second review of #493: a fork of a fork that never executed (G runs
    `python3 evil.py`, its fork forks the child, then executes `python3
    /usr/bin/borg`) passed for borg through the one-identity rule. The
    later exec now answers only for an identity its executable alone decides
    (no script, no npm entrypoint, no interpreter), the child's live exe
    being that executable — and, after the third review, only for an
    authentication binary's monitor (sudo, su, doas, pkexec, …: a child
    forked before its parent's exec that executed the same canary reader
    itself, restic or clamscan, before its exec reached the cache, would
    have taken the reader's identity).
  - The installer is the process with the exact start `/proc` shows for it
    now: no allowance for the time suspended.
  - The posture is read once per decision. The static scan of `install.sh`
    sees every spelling of the tree's binaries.
- **Security (lot 273d, C23): the units in a slice of their own, a
  confirmed reload, systemd's copy read before a respawn, our units' own
  drop-ins judged at a window's close, the critical sysctls refused a
  harmful value** (the review of #492 and its focused re-check;
  `docs/design/ANTITAMPER_TRUST_MODEL.md`, "Lot 273d"). Before: a
  `system.slice.d` drop-in reached our units; a reload counted once
  requested; the watchdog respawned the agent into systemd's copy of its
  unit, however low; our own drop-ins made inside a window applied at the
  next reload; no global sysctl was guarded, and `kernel.ftrace_enabled=0`
  silenced the deny hooks' trampolines on 6.0 to 7.2 with nothing refused
  or signed (R1 of the external review of 04/11).
  Now:
  - `northnarrow.slice` (both units `Slice=`): `system.slice.d` no longer
    reaches them; its drop-in directories NOCREATE, the file protected,
    a manual stop refused; installed, switched and rolled back by
    `install.sh`, carried by the packages, removed by `uninstall.sh`;
  - the reload confirmed by systemd's `Reloading(false)` (30 s, else a
    signed `failed` and a degradation); a repeated refusal of one file
    verified against systemd's copy instead of skipped; after a confirmed
    reload a file at its floor back to its configured value;
  - the watchdog reads systemd's copy of our units before each respawn
    and reloads a copy below the floors (signed as
    `systemd_copy_below_floor`);
  - our units' own drop-ins made inside a window judged at its close, a
    harmful one quarantined (in the signed close record) and a reload
    asked (rate-limited);
  - the host's drop-ins judged precisely: slice floors relative to the
    host, only `NN_` and the loader's injection variables harmful,
    `CPUAffinity=`/`AllowedCPUs=` against the online CPUs, the conditions
    on their merits, a file's last assignment; a separate
    `unit_dropin_breaks_agent` warning for the sandbox and capability
    settings that take what the agent uses; a harmful one a degradation
    while it holds, and `nn-admin trusted-installer-grant` warns of it;
  - `io.prio.class` protected; `vm.overcommit_*`, `vm.max_map_count`,
    `kernel.pid_max`, `kernel.threads-max`, `kernel.sched_rt_runtime_us`
    refused a harmful value outside a window in the kernel (signed
    `sysctl`) and put back by the integrity round when set at boot or in
    a window;
  - `kernel.ftrace_enabled` (R1 of the external review of 04/11: `0`, on
    6.0 to 7.2, silences the BPF trampolines, the deny hooks' among them)
    refused outside a window whatever the write carries (the agent's own
    restore passes by its identity), read at every build of the
    capability manifest (`0` or unreadable: a signed `ftrace_enabled`
    degradation, `DEGRADED` off the host) and put back to `1` at a
    window's close — where every guarded sysctl is now checked — and by
    the integrity round;
  - the quarantine of our own drop-ins at a window's close works in the
    installed unit: the drop-in directories are in the agent's
    `ReadWritePaths=` (they were read-only under `ProtectSystem=strict`:
    "NOT moved (Read-only file system)");
  - the write deny loads on 5.15 and 6.1 again: the sysctls' value parser
    is unrolled (its loop carried a fall-through back-edge those kernels'
    verifier rejects), and a test checks every function of the object as
    they do;
  - `install.sh --upgrade` refuses to upgrade units the next boot would not
    start (not enabled, or not pulled in by the default target), naming
    `systemctl enable northnarrow-agent northnarrow-watchdog`; its health
    check reads the same after the switch (a failure rolls back), and a
    rollback enables again the units that were enabled;
  - the review of #497: a sysctl value the kernel reads in another base
    than 10 (octal `040000`, hex `0x…`) is refused, never judged as the
    decimal it looks like; a write an io-wq worker runs (io_uring with
    `IOSQE_ASYNC`, whose registers are another write's) is refused unread;
    `kernel.sched_rt_period_us` is refused whatever it carries and the
    round judges the RT runtime against the host's own period (put back to
    95 % of it); our drop-ins are selected by their ctime, a symlink, a
    hard link or an `EnvironmentFile=` outside `/etc/northnarrow/` is
    quarantined whatever it sets, and every drop-in of our directories is
    judged again at each round outside a window; the unit makes
    `/etc/systemd/system/northnarrow-agent.service.d` on every host.
  - the re-review of #497: a drop-in of our units kept at a window's
    close or by a round, and the file under `/etc/northnarrow/` an
    `EnvironmentFile=` of it names, are write-protected outside a window
    (such a file must be a regular file with one name, there, else the
    drop-in is quarantined); the round judges only what changed since the
    agent was installed, so an operator's drop-in from before is never
    moved by it — `install.sh` lists the existing ones this release's
    agent would quarantine (`northnarrow-agent --own-dropins check`) and
    refuses, nothing changed, unless `--accept-dropin-quarantine`; the
    RT runtime put back is never 0; the eBPF CI job fails unless both
    `check_cfg` tests ran; NN-L-FIM-009 no longer kills the writer of a
    drop-in of our units inside a trusted-installer window (a Low record,
    the close judges it);
  - the short re-check of #497: a package's configure step warns of the
    drop-ins of our units the agent judges harmful, and the round reports
    one from before the install, signed (`own_dropin_preinstall_harmful`),
    never moving it; without the protected-inode map nothing counts as
    protected (fail-closed, a signed degradation when the map cannot be
    opened) and a round that cannot read the install time says so; the
    units' own `northnarrow.slice` is a service tier for the exec policy
    again (it was UNKNOWN since the slice); an `NN_` setting in a drop-in
    of our units is configuration again — kept, write-protected, each one
    signed (`own_dropin_setting`, a High `own_dropin_weakening` for a
    switch that weakens the agent), listed by `install.sh` as kept — and
    only a loader variable gets such a drop-in quarantined; the system
    tools the agent runs get a fixed minimal environment, and
    `XTABLES_LIBDIR`, `IPTABLES_LIB_DIR`, `RPM_CONFIGDIR`, `NOTIFY_SOCKET`
    are harmful in a drop-in that reaches our units; the weakening
    switches cover the exec policy's, the exec quarantine's, the exploit
    guard's and the connect deny's, and every `NN_` variable of the command
    line is classified.
  Still open (`docs/design/ANTITAMPER_TRUST_MODEL.md`, "Lot 273d",
  Residual): the seven sysctls judged by value are judged on the bytes the
  hook reads before the kernel copies them — a root writer's second thread
  put the harmful value in 72 to 210 times in 2,000 writes in the lab, put
  back by the round after 12.6 to 33.8 s; lot 280 closes it with
  `cgroup/sysctl` — and an operator's reload inside a window applies a
  harmful host drop-in already on disk (accepted, the grant warns).
- **Security (lot 273c, C23): another process's change of the agent's
  limits and priorities refused, PID 1's memory closed to attach-mode
  access, resource values below a floor never registered, systemd's copy
  of a refused `set-property` taken back, the host's drop-ins judged by
  their value for our units** (the reviews of #490 and #492; `docs/design/ANTITAMPER_TRUST_MODEL.md`, "Lot 273c").
  Measured before the fix (#490's head, tamper cases C89–C102): on Ubuntu 24.04, Debian 13 (round 5) and
  Ubuntu 22.04 (round 6), `prlimit --pid <agent> --cpu=1:1` ended the
  agent (the kernel's RLIMIT_CPU SIGKILL, no signal hook saw it: nothing
  signed but its successor's `prev_run_abrupt`; C89), `--nofile=0:0` too
  (C90); `renice +19`, `chrt --idle`, `taskset` to one CPU and
  `ionice -c 3` of the agent went through unsigned (C91–C94); a tracer on
  PID 1 and `/proc/1/mem` for writing went through (C95, C96); a
  `memory.high` of 100 MiB set inside a window stayed after it (C98); a
  move in a named v1 hierarchy was refused (`cgroup_v1`, C99); a refused
  `set-property MemoryHigh=2G` left systemd's copy at 2 GiB (C100);
  `memory.reclaim` of the agent's unit was written (C101); the agent
  killed inside a window with systemd's copy at 100 MiB came back with it
  in its fresh cgroup, throttled — not up within the case's minute (C102).
  Now:
  - four new deny hooks (21 in all): `task_setrlimit` (`prlimit --cpu=1:1`,
    a kernel SIGKILL no signal hook sees; `--nofile`, `--memlock`, `--as`),
    `task_setscheduler` (`chrt`, `taskset`), `task_setnice` (`renice`),
    `task_setioprio` (`ionice`) on a protected process from a caller
    neither exempt nor the target itself, outside a window; signed
    `rlimit` (decisive), `sched`, `nice`, `ioprio` (ENGAGED: a tuning daemon
    meets them too);
  - PID 1 refused to attach-mode ptrace outside a window (a tracer,
    `/proc/1/mem`, `process_vm_writev`): the deny hooks trust its
    write-backs on the bytes its `write(2)` carries;
  - floors: at every registration (the start, the watchdog's check of the
    agent's fresh cgroup at its start and after a respawn, a window's
    close) a value below its floor is replaced — the floor registered, then
    written, then read back; a signed `limit_floor_restored`;
  - a `daemon-reload` asked of systemd — a SIGHUP to PID 1, once PID 1 is
    found serving the private socket (signed `systemd_reload`) — after a
    refused PID 1 write of our units (rate-limited), at a window's
    opening (the lot's first `Manager.Reload()` waited for polkit without
    `CAP_SYS_ADMIN`: on 255 every reload came 30 s late, at the
    connection's close);
  - the host's drop-ins of `service.d`, `slice.d`, `system.slice.d` are
    never moved or changed (the review of #492, C1: the lot's first
    version moved every one that named a "dangerous" directive, whatever
    its value — a global `LimitNOFILE`, a node's `system.slice`
    reservation, a hardening `SystemCallFilter`, from every service): a
    directive whose value harms our units (below their floors, a finite
    limit, an idle class, another kill semantics, a failing condition, an
    exec line, an `NN_` / `LD_` variable, a mount over our paths) is
    signed `unit_dropin_harmful` while it is there, any other one an
    alert (`unit_dropin`, now in `slice.d` and `system.slice.d` too); and
    while a harmful one is on disk the agent asks for no reload
    (`withheld`: the lab saw the reload at a window's opening apply a
    `MemoryMax=4K` on `system.slice.d` inside the window, the slice's
    services killed);
  - cgroup v1 refused only where it moves or freezes: a hierarchy that
    binds a controller, its `cgroup.procs`, `tasks`, `freezer.state` (an
    old container's `name=systemd` works again);
  - `cpuset.cpus`, `cpuset.mems`, `cpuset.cpus.partition`,
    `memory.reclaim`, `io.weight`, `io.bfq.weight` protected;
  - the write deny leaves at once on a socket, a pipe, a tty;
  - PID 1's verdict and the files' classification are the shared module's
    pure functions (`init_write_lets_through`, `special_fs`), judged on the
    host: the review's surviving mutations P2 and P3 are caught.
  New tamper cases C89–C102 (C95b inside a window). On the five guests (rounds 5 and 6, the lot's code):
  every new case as expected — C89–C94 refused and signed, C95 and C96
  refused, C95b let through, C98 and C102 restored to the
  floor, C99 let through, C100 systemd's copy back by the reload, C101
  refused (not run on 5.15: no `memory.reclaim`); Debian 13's full tamper
  check 114 of 119 OK (C27, C57c the known gaps, C64 the recorded
  deviation, C78c not run, C102's first version — a `systemctl restart`,
  which the unit's `RefuseManualStop=` refuses — redone with a kill: OK);
  the verifier 85 of 85 programs on 6.8, 6.12 and 7.0, 83 + the two ACL
  hooks absent on 5.15 and 6.1. C97, the host's drop-ins, measured after
  C1: on #492's head (Ubuntu 24.04, round 7) all
  three drop-ins of the case — `LimitNOFILE=1048576` and
  `SystemCallFilter=~@obsolete` in `service.d`, `MemoryMax=4K` in
  `system.slice.d` — were moved; now (round 8) the three stay, the 4K is
  refused at the slice (inside a window opened with it on disk too: the
  agent's reloads withheld) and signed harmful, the other two are alerts.
  Round 7 also found the window case: with C1's first version, the
  reload at a window's opening applied the 4K, the slice's services
  killed — hence the withholding. C85, C98, C100, C102 OK again.
- **Security (lot 273b, C23): what stopped the agent without a signal —
  its units' resource limits, a cgroup v1 freezer, a descriptor opened
  earlier, its OOM score — is refused outside a signed trusted-installer
  window; lot 273's move guard holds without its assumptions; and
  systemd's own thaw is let through again** (the review of #489;
  `docs/design/ANTITAMPER_TRUST_MODEL.md`, "Lot 273b";
  `docs/operator/BOOT_INTEGRITY.md` §9). Measured on the lab before the
  fix (`main` with lot 273, tamper cases C12, C18, C79–C85): a root shell's
  `memory.max` of one page OOM-killed the agent inside the write;
  `pids.max=1` on `system.slice`, `cpu.max` of 0.1 % on the watchdog and
  `cpu.idle=1` on the agent went through; `systemctl set-property
  --runtime MemoryMax=4G` lowered the agent's cap and left its drop-in;
  `systemctl set-property northnarrow-watchdog TasksMax=1` did the same for
  good; a v1 `freezer` mounted on the five lab guests (all unified, none
  booted with `cgroup_no_v1=`) took the agent and froze it, unseen by the
  move guard; a
  `cgroup.freeze` descriptor opened inside a window wrote after it; and
  the agent's `oom_score_adj` (its pid's and a thread's) took 900 and 1000.
  Now:
  - a write of a resource file (`memory.max`, `memory.high`, `pids.max`,
    `cpu.max`, `cpu.idle`, `cpu.weight`, `cpu.weight.nice`,
    `cgroup.max.descendants`, `cgroup.max.depth`, `memory.oom.group`,
    `io.max`) of the units' cgroups and of their slices — by name, under
    the directories the agent registers with the new `FS_PROTECT_LIMIT_DIR`
    — is refused to every caller but PID 1 (`cgroup_limit`); PID 1 may
    write back the value the file held at the registration (new pinned map
    `LIMIT_VALUES`), or the kernel's default for a file added later, read
    from the `write(2)` that carries it (four word compares in the
    kernel); any other value, a `set-property` lowering or raising a limit,
    is refused, and so is its drop-in in the units' `system.control`
    directories, which the agent's unit now makes before every start
    (NOCREATE; `uninstall.sh` removes them); a change made inside a window
    stays (the values are registered again at its close);
  - where systemd runs the unified hierarchy only, any write to a cgroup
    v1 hierarchy is refused (`cgroup_v1`, the new pinned
    `CGROUP_POLICY`); a hybrid host signs the degradation; the host check
    gains `cgroup_v1` (`cgroup_no_v1=all` recommended);
  - a new deny hook on `file_permission` (`protected_write_deny`, the 17th)
    refuses the write itself to a `FS_PROTECT_WRITE` inode and judges the
    files above at the write, so a descriptor opened before the
    registration writes nothing; one lookup per write, signed rate-limited;
  - the review of #490: the watchdog's drop-in directories and the
    `northnarrow-.service.d` prefix ones (both units read them) made by the
    agent's unit and registered NOCREATE — a hand-written `MemoryMax=4K`
    there would reach the next start's fresh cgroup (C87); the resource
    files recognised by their kernfs node (name, parent) or their
    registered value, not by a dentry a handle-opened file does not have
    (C88: `open_by_handle_at` after `drop_caches`);
  - a write of a protected process's `oom_score_adj` / `oom_adj` (its pid's
    or a thread's) is refused (`oom_adj`; four new optional BTF offsets,
    their absence signed);
  - the move guard: a third program (fentry `cgroup_procs_write_finish`)
    drops a stashed move at the end of every write, the refusal consumes
    one only on a cgroup v2 `cgroup.procs` / `cgroup.threads`, the stash
    is a plain 64-entry map that never evicts (an insert it refuses is a
    counted fail-open), and the boot self-tests it: a protected child of
    the agent moved by an unprotected one must be refused
    (`move_guard_self_test` degraded otherwise);
  - both units carry `IgnoreOnIsolate=yes` (tamper case C78b);
  - a regression of lot 273: systemd 254 and 255 (Ubuntu 24.04) thaw every
    unit's slices at each start and stop (a write of `0` to
    `system.slice/cgroup.freeze`), and every version rewrites a slice's
    unit cgroups' xattrs when it realises a sibling; refused, every
    `systemctl restart` of a service on 24.04 logged "Failed to thaw slice
    system.slice of unit: Operation not permitted" and signed a relayed
    attempt, and a `set-property` signed an `xattr` refusal on all five
    lab guests. PID 1's thaw and those xattrs are let
    through; its freeze is refused at the write (tamper case C86).
  The attach registers the live watchdog's cgroup through a tested helper
  (the review's R5), a former watchdog's keys are released through another
  (R7), and the move guard's constants and conditions are pinned whole
  (R1, R3, R11, R12). New tamper cases C77a/C77b (a transient scope with
  the agent's pid, `AttachProcessesToUnit`), C78a/C78b (a `Conflicts=`
  unit, an isolate), C79–C86; C12 and C18 now expect a refusal. A
  privileged test (`agent/tests/cgroup_guard_privileged_e2e.rs`) moves the
  agent (refused), moves after a DAC refusal in a delegated subtree (not
  contaminated), moves from two threads at once (both refused), writes
  through an earlier descriptor and the agent's `oom_score_adj` (refused).
  After, the lot's code on the five guests (Ubuntu 22.04 / 249, Debian 12
  / 252, Ubuntu 24.04 / 255, Debian 13 / 257, Ubuntu 26.04 / 259): C12,
  C18, C79–C85 refused and signed, C83/C83b `cgroup_v1`, C82 refused at
  the write, C86 (a unit of the agent's slice started and stopped) signs
  nothing, C77a/b and C78a as with lot 273, C78b (an isolate) no stop job;
  the full tamper check 102 cases, 98 OK on four guests (C27, C57c the
  known gaps, C64 the recorded deviation, C78c not run), 96 on Ubuntu 26.04
  (C04b and C58 deviate there with `main` too); `daemon-reload` and `daemon-reexec` sign
  nothing on any version; a `set-property` made inside a window stays (the
  values registered again at its close); the move guard's self-test
  refused its move at every boot. Cost (Ubuntu 24.04, three A/B rounds):
  the move guard about 59 ns a call, `git status` ×10 +24 %; the write
  deny about 96 ns a write, a 2,000-file package installed and removed
  +9 %. Open: a refused `set-property` still sets systemd's own copy of
  the property until the next `daemon-reload`, which the unit's next start
  applies (measured; run a reload before restarting a unit after a refused
  attempt); a soft-reboot leaves both units failed with their processes
  running (unchanged since before lot 273); other controller files
  (`cpuset`, `cpu.uclamp.max`, `memory.swap.max`) are not refused.
- **Security (lot 273, C23): the agent and the watchdog can no longer be
  killed, frozen or moved through their cgroups outside a signed
  trusted-installer window** (`docs/design/ANTITAMPER_TRUST_MODEL.md`,
  "Lot 273"; `docs/operator/BOOT_INTEGRITY.md` §9). On systemd 257 and
  later `systemctl kill -s SIGKILL northnarrow-agent` (or the watchdog)
  stopped the unit: the `task_kill` hook refused the signal to the main
  process, and systemd then wrote the unit's `cgroup.kill`, a kernel kill
  of the whole cgroup no signal hook sees (systemd 249, 252, 255 send
  `kill(2)` to each process instead, and were refused). Any root shell
  could do the same on every kernel from 5.14 — `echo 1 > cgroup.kill`,
  `cgroup.freeze`, `systemctl freeze`, or a move of the agent's pid to a
  cgroup of its own and a kill of that one. `RefuseManualStop=yes` held:
  `systemctl stop` and `restart` were refused on every version; the stop
  the R14 lab reported on Debian 13 was tamper case C33 comparing against
  the agent C31 had already killed. Now the units' cgroups are in
  `PROTECTED_INODES` (shared code in `antitamper-bpf`, registered by the
  agent at its earliest start, at its attach and from its watchdog
  refresh, and by the watchdog at its start): a write-open of the units'
  `cgroup.kill` / `cgroup.freeze`, or their slices', is refused and signed
  `cgroup_kill` / `cgroup_freeze`; a child cgroup, a `chown` and an `rmdir`
  of a unit's directory are refused (PID 1 may remove an empty one: its
  prune after a stop, `systemd-shutdown`'s trim). A new move guard — fexit
  `cgroup_procs_write_start` and LSM `inode_permission`, an optional deny
  pair attached where the kernel's BTF has the function in the shape it
  reads — refuses moving a protected process to another cgroup
  (`cgroup_move`, rate-limited like a signal). Every refusal is an
  `NN-L-AT-001` detection naming the operation, with the caller's pid,
  comm, uid and (new for every anti-tamper denial) executable; PID 1's
  are `RelayedTamperAttempt`, the others `AntiTamperDenial`. Inside a
  window everything works as before; host reboot and power-off are
  unchanged. Tamper check: C15 (freeze) and C20 (`cgroup.kill`) now expect
  a refusal, C33 reads the agent it checks, new C65–C76 (C76 inside a
  window). Thaw outside a window: refused like a freeze. Still open (lot
  273b's scope): the units' and their slices' resource limits are not
  refused — a low `memory.max` is an OOM kill inside the write itself (on
  `system.slice` a persistent OOM loop that also kills new watchdogs),
  `cpu.max`, `cpu.idle` and `pids.max` starve the agent like a freeze
  (`pids.max` also breaks the actuators' execs); a change the agent
  survives is an `integrity_drift`. cgroup v1 is not covered, on a pure v2
  host too: root can mount the v1 `freezer` there, move the pids into it
  and write `FROZEN`, unseen by the move guard (to be confirmed in lab;
  `cgroup_no_v1=all` refuses the mount). A write descriptor of
  `system.slice/cgroup.kill` opened at any time before the agent's first
  start stays usable. Cost: the move guard's
  `inode_permission` program runs on every permission check of a path
  walk — about −10 % on the lab's open microbenchmark (Ubuntu 24.04). On
  systemd 249 and 252 a refused `systemctl freeze` leaves the unit
  `freezing` in systemd's own state (nothing frozen) until the cgroup's
  next freezer event.
- The nightly lab VM gate's red nights (lot 274; no product change). Six of
  the twelve nights from 22/10 to 02/11 failed. On every red Debian guest
  (Debian 12 `sync` on 24/10, 28/10, 01/11 and 02/11, Debian 13 `build`
  on 23/10 and 26/10) `nn-lab.sh up` had said "guest is up and
  provisioned" on the guest's provisioning boot, in the seconds between
  cloud-init's marker and its reboot: it took "the marker is there and
  bpf is among the LSMs" for "past the reboot", and the Debian kernels
  list bpf on their first boot already. The reboot then cut the next
  step's connection ("Connection reset by peer", "closed by remote
  host"). The templates now write the provisioning boot's id into the lab
  marker (`/var/lib/nn-lab-provisioned`, a new file renamed over it), and
  `up` returns only for a guest on another boot, with bpf among its LSMs
  (and its lockdown mode on a lockdown guest); a guest that does not get
  there ends the wait with an error naming where it stopped (still on its
  provisioning boot, rebooted without bpf, not in lockdown, unreachable).
  On Ubuntu 26.04 (01/11, 02/11) the canary test
  `process_canary_exec_triggers_canary_tripped_event_and_combat` failed
  since lab PR 269 made its decoy a copy of `/bin/sleep` named
  `decoy_helper`: uutils' multi-call binary picks its utility from that
  name, found none and exited 1 before the kill the test asserts. The
  copy keeps the name `sleep` in the test's own directory, and the test
  first checks that it runs as sleep.
- nn-admin's output matrix no longer flakes on a refused connection (lab
  PR 266b, found by lab PR 265's golden runs: `sock.net-status-json.
  refused-connection` read "Connection reset by peer" once in five). A
  child the test started from another thread held a copy of the case's
  listener between its fork and its exec, so the connect went into that
  listener's backlog and was reset when the copy closed. The test now
  starts every child under one lock, held shared from fork to exec, and
  makes and closes the listener of a refused connection and the read end
  of a closed pipe holding it exclusive; the golden files are unchanged
  (`docs/validation/GOLDEN_REPLAY.md` §8).
  The matrix 80 times in a row with no failure: 50 beside a fork storm,
  30 beside a parallel release build.
- Every integrity check before the eBPF load and the pin, enforced by the
  types, and every refused start signed (lab PR 262, Wave 4 restructure,
  R11b; `docs/operator/BOOT_INTEGRITY.md` §1 and §7). **The map.** Lab PR
  218 had moved the capability, install-manifest and audit-writability
  checks before the attach, but the audit chain itself (the key loaded and
  `AuditLog::open`, which repairs a torn last write and refuses a log with
  a line before the end that is not a row) was opened by the attest phase,
  after the object was loaded, its maps pinned, the sensors and the deny
  hooks attached and the self-test run; and only the install manifest's,
  the BPF LSM's and the self-test's refusals were signed — the eBPF
  object, the state directory, the BTF offsets, the demo rules, the
  capability gate and the audit log refused with a journal line (exit 1,
  78 for the BTF), as did the gates after the load. **The proof.**
  nn-linux's `boot::IntegrityVerified` (lab PR 218's `AttachPermit`): no
  public field, not `Clone`, `Copy` or `Default`, its one constructor
  outside tests `BootSequence::verify_integrity`, which requires every
  preflight step; the steps the attach depends on (the eBPF object, the
  state directory — required now too —, the BTF offsets, the capabilities,
  the install manifest, the audit log, the BPF LSM, the deny hooks' pin
  root and the kernel's BTF) are recorded only by `boot::checks`, each
  after its check ran against the host and passed (`BootSequence::done`
  refuses them, `BootOrderError::Unchecked`). A process has one sequence
  (`BootSequence::begin`, the only public way to one, refuses a second),
  and the checks read the host's own roots and the overrides from the
  environment: a caller gives the operator's configuration (the
  manifest's and the audit log's paths, `--detect-only`), never a root.
  The
  load (`SensorMultiplexer::start`, `start_with_net`, `ExecSensor::start`;
  the maps' by-name pins are made there), `attach_anti_tamper` and
  `anti_tamper::attach` (the pins and the deny hooks) and
  `attach_exploit_guard` take `&IntegrityVerified`; every later attach
  goes through the multiplexer's object; `EBPF_BYTES` is nn-linux's own.
  The agent's `attach::load` takes `&IntegrityVerified` and `&StateReady`
  (the plan's `attach(&IntegrityVerified, &StateReady)`; only
  `state::bootstrap` builds one). The BPF LSM gate moved to nn-linux
  (`boot::lsm`, re-exported) so that its check records its step. Tests
  evaluated when they build: neither the proof nor the sequence is
  `Clone`, `Copy` or `Default` (compile-fail examples: no proof written
  as a struct literal, none cloned, no access to the object's bytes;
  stable rustdoc does not check their error codes). Unsafe code forges
  any zero-sized type: the guarantee is safe Rust's. **The audit chain
  before the load.**
  `checks::audit_log` opens the log after the writability preflight; a
  chain that cannot be opened refuses the start before anything is loaded
  (fatal unless `NN_AUDIT_ALLOW_UNWRITABLE=1`), and the attest phase
  appends the boot's rows to that log in the same order as before. When
  the previous agent's hooks close the key or the log to this process (its
  early registration failed), the open stays after the attach, which
  registers it. **Signed refusals.** `boot::refusal`: every gate logs what
  it found, then the refusal is signed — the rollback floor, the identity,
  a `subsystem_degraded` where the gate had one, an `agent_boot` with
  `result: refused` and `refused_by` (`ebpf_object`, `state_dir`,
  `btf_offsets`, `demo_rules`, `capabilities`, `install_manifest`,
  `audit_log`, `bpf_lsm`, `deny_hooks` for the pin root and the BTF;
  after the load `sensors`, `deny_hooks`, `deny_self_test`, `audit_log`;
  `binary_integrity: unchecked` before the manifest's check) — in the
  audit log, else, when the audit log is the gate, in a fallback chain of
  its own (the audit log's format and key): a new file, created
  `O_CREAT|O_EXCL` under a random name in `boot-refusals/` beside
  `--pid-file` (`/run/northnarrow/boot-refusals/` under the unit), a
  directory the agent creates and checks — no name planted there is ever
  opened —, its first row (`boot_refusal_fallback`) naming the audit log
  and its head; else the journal says why, never with a file's content;
  the start's pid is withdrawn from the pinned PROTECTED_PIDS
  (the previous agent's map it registered in before the bootstraps, or
  this boot's after the attach), and the agent exits 78 for every gate.
  The preflight's three refusals, found before the identity is read, are
  signed at the start of the integrity phase, still before the load, and
  no state file is bootstrapped first (a linked state directory is not
  read nor written). The next start that opens the audit log reads each
  fallback chain once (bounded, without following a link or waiting on a
  FIFO), verifies it with the agent's key and records it from those same
  bytes, as one `boot_refusals_recovered` row before its own
  `agent_boot`, when it is bound to that log (its first row a fallback
  chain's, this agent's id, the head it names this log's row, not
  recorded before), and removes the file (anything else in the directory
  is recorded as refused, with why and none of its content, and removed
  too). The gates after the load (the sensors' load
  and attach, the deny hooks, the self-test, the boot's own row) keep
  their place: they need the loaded object, the attached hooks or the
  write. **Happy path unchanged**: the same checks, signed rows and
  capability manifest; the key's `reusing existing agent signing key` line
  comes before the attach now, and the preflight's step list names the
  two new checks. A signing key that is there but cannot be loaded
  (corrupted, empty, a bind mount of `/dev/null`, not a regular file), or
  an absent one that cannot be minted, refuses the start like an
  unwritable audit log, unsigned (it started unaudited); an absent key is
  minted as before. The audit chain's opens (the torn-tail repair, the
  tail read, the append) follow no final symbolic link, wait on no FIFO,
  take a regular file only, and a line that is not a row is named by its
  number and length, never by its content (the independent review of the
  PR, #466: F1–F4, F6–F8). Tests: the
  checks record only when they pass, no proof without every one, the chain
  opens before the load or refuses, the refusals in the audit log, the log
  already open, the fallback chain (a directory there, a failed write, the
  head it names), unsigned without an absolute `--pid-file`, the fallback
  recorded at the next start or refused (another key, a copy put back, a
  prefix of the audit log, another agent id, another log's head); the
  review's four probes where the fallback goes and inside it (a link to
  the key, to a file without a final newline, a dangling one, a FIFO:
  nothing followed, created, changed, quoted or waited on), and on the
  audit chain's own open and append; the key's loader on what is not a
  key; the withdrawal and the exit 78; the start's code (every pre-load
  refusal before the load, the preflight's at the integrity phase's start,
  one exit outside the one-shot modes); privileged e2e
  (`agent/tests/boot_refusal_privileged_e2e.rs`: a tampered binary, an
  unwritable audit log, a broken audit chain, CAP_KILL dropped, the key a
  link to `/dev/null`, the four probes — each exit 78, its row signed and
  verified by `nn-admin audit verify` where it can be, no BPF program,
  link or pin left, no own program-id list, its pid not left in
  PROTECTED_PIDS). Follow-up (review #466 F5): the fallback is on the
  runtime directory's tmpfs, and root can delete it before the next start
  records it (the journal line, with the chain's hash, stays). On the lab
  guest (Ubuntu 24.04), after the review's fixes: `test-ignored` 77
  suites, 91 passed (the six new e2e on the real kernel; CI's KVM suites
  the same on 5.15 and 6.8); `tamper-check` the same 75 outcomes and
  verdicts as `main`; the refusal paths on the installed agent — a
  tampered binary, `chattr +i` on the audit log, CAP_KILL dropped, a
  broken audit chain, a tampered binary with no pin, the pin root a
  symbolic link, a tmpfs over `/sys/kernel/btf`, the key hidden by a bind
  mount of `/dev/null`, the review's four probes where the fallback goes
  and two names planted in it — each exit 78, signed where a key can sign
  it, nothing loaded, followed, created or quoted, no program or pin
  left, the pid withdrawn (on `main`: three unsigned exits 1, the pid left
  in PROTECTED_PIDS, and the broken chain refused after the load with 22
  programs and 22 links left pinned); `upgrade-check` from `main` and back
  OK; the boots the same 204 lines but the key's line and the preflight's
  step list, the same signed rows and capability manifest.
- The agent's signing key made to look absent refuses the start where it
  re-keyed the install, for every way the review of #468 found while the
  previous agent's pins are there; after a reboot, a persistent view that
  hides both trees still looks like a first install (lab PR 265, the
  independent re-review of #466, F4-bis;
  `docs/operator/BOOT_INTEGRITY.md` §1.1,
  `docs/operator/INSTALL_UPGRADE_UNINSTALL.md` §3.10). Since review #466 F4
  a key that is there but cannot be loaded refuses the start; an absent key
  was minted as at a first boot, and root could make it look absent without
  the unlink the deny hooks refuse: a bind mount over `/etc/northnarrow` on
  the host (no deny hook covers `mount(2)`), or a runtime drop-in
  (`TemporaryFileSystem=`, `BindPaths=`) and a `cgroup.kill` (tamper case
  C20). The watchdog's respawn then minted a new key, published its public
  half, signed new chains and appended to the old ones under it, with one
  INFO line. Two checks now run first in the preflight, before the start
  registers, bootstraps a file or reads its identity, each a step the
  integrity proof requires (nn-linux `boot::checks::agent_mounts`,
  `signing_identity`; `boot::continuity`): **mounts** — in the agent's own
  `/proc/self/mountinfo`, every mount at or under `/etc/northnarrow`,
  `/var/lib/northnarrow` and the directories the command line puts the
  key, the identity, `admin.pub`, the manifest, the head anchor and the
  chains in must be a bind of a directory onto itself (the same filesystem
  as the mount under it, the directory that is there: what the unit's
  `ReadWritePaths=` makes, on ext4, on a btrfs subvolume, with a separate
  `/var`); another directory or file bound there, another filesystem, or a
  mount whose underlying one is not in the table refuses (`agent_mounts`),
  naming what is mounted where; a mount above those directories is not
  judged (a separate `/var` is a normal layout); **identity** — a key whose
  name holds nothing, where its public half, the install's id or a signed
  first row of the audit log or another chain is found, refuses
  (`signing_identity`) and nothing is minted; only a start with none of it
  (a first install, as far as those paths tell) mints the key, and the
  key's loader never mints one beside an existing public half. Both refusals are unsigned (nothing can
  sign them: the key is the one hidden or absent), exit 78, the
  registration withdrawn, as review #466 F4's (`boot::refusal::refuse_unsigned`,
  the start's one exit). No override: a variable a drop-in can set would
  come with the drop-in that lays the mount. The unit's runtime drop-in
  directory `/run/systemd/system/northnarrow-agent.service.d` is made
  (empty) before every start (`ExecStartPre=+/bin/mkdir -p`) and registered
  NOCREATE like the persistent one: a drop-in there (`systemctl edit
  --runtime`) needs a signed trusted-installer window; `uninstall.sh`
  removes it. Re-keying on purpose is retiring the identity: archive the
  chains with `agent.sig.pub`, `uninstall.sh --purge --grant-key`, install
  again. Tests: the mount rule on parsed tables (the unit's binds, a
  separate `/var`, a btrfs subvolume, an empty directory bound over the
  configuration directory, a tmpfs, a copy over the state directory, a file
  bound over the key, a mount inside, an unknown parent, an ancestor not
  judged, escaped paths), the real table in a user and mount namespace of
  its own (a bind onto itself passes; an empty directory, a tmpfs, a file
  bound over the key refuse), the evidence one by one (an empty, broken,
  linked or FIFO chain is none), the checks recording their steps only when
  they pass, the loader's refusal to mint, the start's order (both checks
  before the registration, the first key load, the identity and every other
  check; one exit); privileged e2e: the key absent beside an earlier
  identity (exit 78, unsigned, no key minted, the identity's bytes kept), an
  empty directory bound over the state directory in a mount namespace of
  the agent's own (`InstalledAgent::command_with_binds`; refused, nothing
  written). The guard fixture's runs of one directory share the install's
  id: each run's key is made before its first start. On the lab guest
  (Ubuntu 22.04, 5.15), `main` first: an empty directory bound over
  `/etc/northnarrow` (and a copy over `/var/lib/northnarrow`) on the host,
  then `cgroup.kill`: the watchdog's respawn minted a key
  (`bootstrapped fresh agent signing key`, INFO), published a new public
  half, began a new audit chain and appended to the copy's chains, and
  reached READY; a runtime prefix drop-in `TemporaryFileSystem=` did the
  same in a tmpfs; a drop-in in the agent's runtime drop-in directory was
  made at will. On the lot's code: both refused (`agent_mounts`, exit 78,
  unsigned, nothing written in the empty directory or the copy); another
  key bound over the key refused, not loaded; the key moved aside in a
  window refused (`signing_identity`, the evidence named, no key minted);
  the runtime drop-in denied outside a window; the identity, the public
  half and the audit chain unchanged throughout. `test-ignored` 77 suites,
  94 passed (the two new e2e on the real kernel); `tamper-check` the same
  75 outcomes and verdicts as `main` (C30: one more protected inode, the
  runtime drop-in directory); `upgrade-check` from `main` and back OK.
  After the independent review of the PR (#468, "merge after X"): **one
  `mountinfo` reader** (nn-linux `mountinfo`) for the start and the
  self-integrity watcher — the table read as bytes, split on the ASCII
  space only, every `\ooo` escape a byte, the paths `OsString`s, the
  kernel's line shape checked: a split on every Unicode space shifted the
  fields of a path holding U+00A0, so a bind over `/etc/northnarrow` from
  such a directory went unseen (R1), and a byte that is not UTF-8 in any
  mount — an unprivileged FUSE mount can make one — left the table
  unreadable and the agent refused to start (R3); a line not in the
  kernel's shape refuses only when it may concern the agent's
  directories; the watcher's sandbox rule is the start's self-bind rule
  (it was a string suffix). **The kernel's proof** (R2): the previous
  agent's pins outlive a `cgroup.kill`, and its pinned `PROTECTED_INODES`
  holds what it protected; with pins there, `/etc/northnarrow` and
  `/var/lib/northnarrow` as the start sees them must be those inodes (a
  copy bound over `/etc` or `/var/lib`, a rename above them, another root
  refuse: `agent_mounts`), and a start that runs the binary the previous
  agent protected is its restart — its key in a directory that agent
  protected, and there (a drop-in redefining `ExecStart=` with every
  identity path in an empty directory refuses: `signing_identity`); one
  bpffs alone at `/sys/fs/bpf`, nothing over the pin root. The tests'
  agents run copies of the binary and keep their files elsewhere: judged by
  the evidence alone. **The evidence** (R8): any lookup that is not "not
  found" counts, and so do the chains' manifests and sealed archives and a
  written head anchor. **The re-key procedure** (R5,
  `INSTALL_UPGRADE_UNINSTALL.md` §3.10): the journal and the fallback
  chains archived first (`--purge` deletes the only record of the unsigned
  refusals), and the way for an agent that refuses to start (disable the
  units, archive, reboot, `uninstall.sh --purge`, install). What stays open
  is listed in `BOOT_INTEGRITY.md` §1.1: a reboot with a persistent
  mount, drop-in or generator that swaps both trees or moves every
  identity path; a copy of the binary started by a drop-in; the window
  between the check and the key's load (R4). On the lab guest (Ubuntu 22.04), against `main` 8788e0d0: on `main`
  copies of `/etc` and `/var/lib` (an empty `northnarrow` in each) bound
  over them, and a `system.control` drop-in redefining `ExecStart=` with
  every identity path in an empty directory, each followed by a
  `cgroup.kill`, re-keyed the install; on the lot's code both refuse
  (`agent_mounts`: not the inodes the previous agent protected;
  `signing_identity`: a restart of the protected binary, its key elsewhere
  and absent), and so does a bpffs stacked on `/sys/fs/bpf`; the pins
  survive `cgroup.kill`, and a plain start and the watchdog's respawn with
  them there reach READY; `test-ignored` 78 suites, 94 passed; `tamper-check`
  the same 75 outcomes and verdicts as `main` 8788e0d0; `upgrade-check`
  from `main` and back OK; §3.10's two branches run as written (a signed
  uninstall of a running agent; for a refusing one the signed uninstall
  fails, then disable, archive, reboot, `uninstall.sh --purge` without a
  window, a fresh install): new keys, the archives verify with the old
  public halves, the archived journal holds the refusals.
- The agent's signing key is decided once at boot and loaded once (lab PR
  268, the independent review of #468, R4, and its re-review, S1–S3;
  `docs/operator/BOOT_INTEGRITY.md` §1.1). The preflight's
  `signing_identity` decided whether a key could be minted, then about 13
  loads (the state bootstrap, the audit check, the refusals, the attest
  phase, the head anchor, the detections and status events, FIM, the
  canaries, the network logs) each read the key's path again, and each
  minted one when it found none: a mount laid during the boot, after the
  check, gave a new key, and a later load could give a second one — the
  chains of one boot under two keys. Now the check returns a token no
  other code can make, and a boot sequence gives once (nn-linux
  `boot::checks::KeyDecision`: `KeyPresent`, with the file it saw, or
  `FirstInstall`); the start builds one `keys::BootKey` from it, loads it
  once after its registration with the previous agent's hooks, and every
  phase takes a copy of that key. `load_or_bootstrap` is split:
  `AgentSigningKey::load_existing` never mints (a key gone since the check,
  or another file at its name, is an error: the audit check refuses the
  start), and `mint_first` takes the `FirstInstall` by value and links the
  new key at its name with `link(2)` from an `O_CREAT|O_EXCL` file, never
  over what is there (the `rename(2)` used before replaced it). The tests'
  door that mints without a decision is compiled into test builds only;
  a test fails if any other source of the workspace mints the key, and
  another if a phase of the start reads a key of its own. **The restart
  rule for any binary (S1):** with the previous agent's pins there, a
  release build treats every start as that agent's restart — a copy of
  the binary started by a drop-in (`ExecStart=` naming a copy, or `ld.so`
  and the binary) with the key's path elsewhere is refused by
  `signing_identity`; before, the rule held only for the protected binary,
  and a copy was stopped only because the BPF guard denies it a write
  handle on the pinned inode map (not with the guard in observe). The
  copies' exemption is the lab builds' alone (`test-privileged`,
  `debug-trigger`, whose privileged tests run copies beside the installed
  agent), and a test holds that a build without them has none. **S2:** a
  restart keeps its id and its audit log as well as its key — each in a
  directory the previous agent protected and there. **S3:** the single
  bpffs rule counts instances, not mounts: a bind of the same bpffs onto
  itself at `/sys/fs/bpf` is accepted (on a host where a node or CNI
  script lays one, it refused every start, a first install too). Also: the self-integrity watcher reports a mount-table line
  not in the kernel's shape over a protected path (an nsfs over
  `agent.sig.key`) as `mount_over_protected`, as the start refuses it; the
  pin-root message of `uninstall.sh` names the branch for an agent that
  refuses to start (`INSTALL_UPGRADE_UNINSTALL.md` §3.10 B). Still open
  (§1.1): a reboot with a persistent view that hides both trees, the bpffs
  unmounted and mounted fresh (no deny hook on `mount(2)`/`umount(2)`), the
  other chains moved away on a restart (signed by the chain check against
  the head anchor, not refused); a mount laid after the start's one load
  (no mint, but that start goes on in the view and the real view's next
  start is refused until the pins go). After the PR's review (#473): the
  tokens carry the key's path they were decided for; a key's name the
  check could not look at (a dangling link) is never loaded; a first
  install removes the leftover temporary file of a mint that died before
  its link; `mk-tarball.sh` and `mk-packages.sh` refuse an agent built
  with a lab feature or an nn-admin with `debug` (the lab's package check
  opts in with `NN_PKG_LAB_FEATURES=1`); a key, id or audit log outside
  the installed layout is documented as refused at every restart with the
  pins there. On the lab guest (Ubuntu 22.04, the release build): V3b″
  (the guard in observe, then a copy of the binary with the identity in
  an empty directory) minted a key on `main` and is refused; S2 minted a
  new id on `main` and is refused; a self-bind of the bpffs refused the
  start on `main` and passes; V1b, V3b, V3b′ refused; with the window
  between the decision and the load widened by a CPU quota, the binds
  that landed in it were refused at the audit check ("absent, but the
  start's check found it there") and none minted; the key is loaded once
  per boot (11 times on `main`); a first install mints once; the restart,
  the respawn, `upgrade-check`, `test-ignored`, `uninstall-check`, re-key
  A and `tamper-check` (the same 75 outcomes as `main`) pass.
- `nn-admin fim baseline` was answered `Success`, and its signed audit row
  read "success", when no baseline would be recorded (lab PR 263, found
  by R11d's table of the admin socket's verification copies): without
  the FIM's admin state the verb logged "recompute scheduled for next
  agent restart", which no restart does; and on a boot that found no
  baseline database (its open failed, or the agent key did not load) the
  recompute task's receiver is dropped, so the request was dropped with
  it — `trigger` returned `false`, logged as `queued=false` — while the
  reply and the row said success. Now the recompute sender says what
  became of a request (`Triggered::{Queued, Coalesced, Dropped}`,
  nn-linux) and the verb answers `UnknownOperation` without the FIM's
  state (as `fim status` and every verb without its subsystem) and
  `ActionFailed` for a dropped request (verified, not carried out); a
  request a recompute in flight subsumes stays a success. The rows read
  "failure: unknown_operation" / "failure: action_failed"; nn-admin
  prints "fim baseline: nothing was recorded: the agent verified the
  request but has no baseline recompute task this boot (…)" for the
  dropped request (the independent review's L-3) and "server rejected
  operation" without the state, exit 5 both.
- The signed `detections` read served rows it had not verified on a
  degraded boot (lab PR 263, found by R11d's table): without the
  detection store's state — no agent key this boot, or a status-event
  log that did not open, which dropped the whole state — it read the
  built-in paths (not `--detections-file`) with no key to check the rows
  by, so the check of external audit NN-AUD-112 was skipped and any
  well-formed line was served as a detection. `DetectionAdminState` now
  carries the agent key's public half (`agent_key`) and the status log
  as an `Option`: the boot builds it whenever the key loads; the read
  takes its paths and verifies every row with `agent_key`, and is refused
  (`UnknownOperation`, as set-status) without a state; set-status is
  refused when the status log did not open, as before.
- Two `rotate-keys add` requests sent at once while the one-key
  bootstrap was armed could both pass with its one signature (lab PR
  263, the independent review's L-4; on `main` as well): the bootstrap
  gate is read before the verify, and was read outside any lock, so
  both found it armed — the first added the second key, the other a
  third. No escalation (the bootstrap key can add a key of its own and
  co-sign), but not the one add the design allows; and an add and a
  revoke each rewrote the admin.pub it had read, so one could lose the
  other's line (a revoked key kept, an added one dropped). `AdminAuth`
  (nn-linux) holds a rotation lock now, which both rotate-keys verbs
  take before the gate, the verify, the rewrite and the reload: a
  second add waits, then finds the key set at two and the bootstrap
  spent (`QuorumNotMet`).
- A tripped canary came back armed when the agent stopped between the
  trip's two rows (lab PR 260; lab PR 258's KVM run on Ubuntu 24.04:
  the e2e fixture's restart signal landed there, and
  `file_canary_deployed_at_runtime_survives_an_agent_restart` saw the
  next read a first trip). The detector writes and syncs the access row
  (`first_trip: true`) and then the registry's `trip` row naming it; a
  crash, a kill or a power loss between the two — or a `trip` row that
  could not be written — left the registry at its deploy row, and the
  next start re-armed the canary: the trip forgotten by the registry,
  its next access answered as a first trip. The access row is the
  trip's commit now: at each start, before the detector runs, the
  registry reads the access log's first-trip rows of the canaries it
  holds armed (`access_log::first_trip_rows`: hash, signature and
  canonical bytes verified, a row placed by the `seq` it was signed
  with, a copy or a moved row ignored) and finds the ones written in the
  canary's current arming that no registry row names
  (`Registry::unrecorded_trips`): the arming starts after the latest
  first-trip row a registry row names, and a `refresh` row names the
  trip it clears (`first_trip_access_hash`, with `tripped: false`; it
  was always `null`), so a refresh after a `trip` row that could not be
  written does not come back tripped; a refresh that names nothing (of
  an armed canary, or written before) is placed by its time. Each trip
  found is an ERROR, a signed `canary_trip_recovered` (the canary, the
  access row, its accessor) and then a `trip` row naming the access
  row: the canary stays tripped, `nn-admin canary list` shows it. The
  signed access log keeps its format; the registry's rows keep theirs
  (an agent before reads the `refresh` row's hash as cleared). A stop
  after the `trip` row and before the verdict leaves both rows: the
  trip holds, and a response that had not run does not run, as for any
  event the agent had read. Tests: every stop of the detector (before
  the access row, in it torn, after it, in the `trip` row torn, after
  it, none) on nn-linux's stores, then the next start: an access row on
  disk is one trip, recorded once, and the next access is not a first
  trip; none, and the canary is armed; the refresh, legacy and forgery
  cases; and the privileged e2e
  `a_trip_the_agent_stopped_before_recording_is_kept_across_the_restart`,
  which stops the agent at that point with a `debug-trigger` failpoint
  (`debug-canary-stop-before-trip` next to the registry: the agent
  aborts at the detector's trip mark).
- Three host tests failed now and then under load, each on a race of
  its own (lab PR 258; the flakes lab PRs 254 and 256 recorded and lab
  PR 234's hotfix saw); the first race was the product's. The
  quarantine kept the repairs of a vault's index (external audit
  CMB-017) in one list for the process, and every executor's record of
  a quarantine took the whole list, even a refused one: the COMBAT
  actuator's NEUTRALIZE tests took the note nn-linux's
  `a_corrupt_index_is_rebuilt_from_the_meta_files` was waiting for. The
  notes are kept per vault now, its directory the key, and an executor
  takes its own vault's; the agent has one vault, its executor's and the
  exec quarantine's, and records the same notes at the same quarantine.
  The agent's `cow::fanotify::tests::own_threads_and_tgid` asked whether
  a thread `join` had returned for was still listed, then read its
  `status`: the kernel releases the thread after `join` returns, and a
  release between the two reads left a listed thread without a
  `status`. It reads the `status` first now, and looks at a thread it
  holds too. The watchdog's `sd_notify_reaches_an_abstract_notify_socket`
  closed its listener and expected the next `READY=1` refused, but a
  child another test was spawning held a copy of the listener's
  descriptor until its exec, and the socket took the datagram: the
  listener is shut down before it is closed, and so are the sockets of
  two tests with the same race (the watchdog's
  `nothing_listening_at_the_path_is_absent_not_unresponsive`, which
  failed so in this lot's runs, and nn-linux's
  `ready_reaches_an_abstract_notify_socket`). No assertion weakened, no
  sleep added.
- The privileged suites wrote the installed agent's evidence, and the
  boot check's report did not say what was wrong (lab PR 256; lot 255's
  finding). Run as root on the lab guests and in the KVM CI, where an
  agent is installed, six agent spawns of the e2e fixtures gave their
  agent a signing key of its own but not all of its chains, and three
  neither key nor audit log: those agents appended rows under their own
  key to the installed agent's detection, netflow and FIM drift logs —
  every start of the installed agent then reported `chain_verify_failed`
  — and test rows (`nn-admin-e2etest-*`) to its audit chain under its key.
  `agent/tests/common/agent_state.rs` is the one way a test starts an
  agent: every path flag of the agent that names a file it writes or its
  identity (17: the id, the admin keys, the signing key, the audit log,
  the heads anchor, the eight chains, the socket, the shutdown marker,
  the pid files) gets a file in the test's directory, and the watchdog's
  suite uses the same file; `xtask/tests/test_state_isolation.rs` fails
  on an agent started any other way, on a path flag of the agent the
  helper does not classify, on a test naming the agent's state flags and
  on a test naming the agent's host paths without a reason. The boot
  check (the last 4 MiB of each rotating log) now says the class of what
  fails: lines whose hash recomputes and whose link holds but that
  another key signed are counted over the window (`K of the M lines
  checked are signed by another key, from <line> to <line>`, a line
  placed by its byte offset, by its line number when the window starts
  the file, and by its `ts`, where `entry N` counted from the window's
  first line); an altered line, a broken link and the other breaks keep
  their own class and stop the check at the first; the signed
  `chain_verify` gives each log's `class`. It is still a
  `chain_verify_failed`, at every start while the lines are there.
  `docs/operator/EVIDENCE_CHAINS.md` no longer says that finding is
  written once, and says what to do.
- Lab and validation tooling (lab PR 248; no product change). Under whpx
  `nn-lab.sh ssh … bash -s` with the script on stdin (a here-doc, a pipe,
  `< file`) ran none of it and exited 0 (lab PR 245 hit it): there
  `vm_running` is an ssh probe running `true`, and ssh hands its stdin to
  the remote command, which dropped the script. The probes now read
  `/dev/null`, as does every Windows program the script runs (WSL interop
  gives them the caller's stdin, and tasklist.exe read a piped script to
  its end). A whpx guest powered off from inside — the lab host's stop
  helper — took QEMU for Windows down a few seconds later but left its ssh
  forwarder (unit `nn-fwd-<guest>`, which only `down` stops) listening on
  127.0.0.1, and `status` called that "stopped"; `down` said "stopped"
  without checking. `status` now names a forwarder left running, and
  `down` says "stopped" only once tasklist.exe no longer lists QEMU and
  systemd no longer runs the forwarder, else it names what is left and
  exits 1. `cargo xtask perf-compare` took two runs of one guest for two
  hosts (exit 2) when MemTotal moved by a few KiB between boots (8,131,760
  and 8,131,764 KiB), so every comparison needed `--allow-host-mismatch`:
  a MemTotal within ±0.1 % of the base's or ±1 MiB, whichever is larger,
  is the same host now, and the output notes the drift; another kernel,
  CPU model or vCPU count, a larger MemTotal change, another
  virtualisation or clocksource are still refused.
- The signed `combat_stage` rows of a COMBAT the posture reached said
  `"trigger": null`, and the INVESTIGATE row named no offender (lab PR
  245; found by the golden replay of lab PR 243). The posture's entry hook
  took no argument: `main.rs` opened the ladder's episode from it
  (`engage(None, None)`) inside `observe`, before `process_event` named the
  offender and the firing trigger to `engage_with`, which by then only
  merged the offender and dropped the trigger. The hook now receives the
  posture's `CombatEntry` — the firing trigger with the evidence it cites
  (every trigger the event raised, the kind of evidence, decisive or
  corroborated and by which earlier signals of the actor's scope, locked,
  the scope, the event), or a forced COMBAT with its signers, and the
  process the event names (never init) — and the ladder has one entry
  point, `CombatLadder::engage(&CombatEntry, now)`: the episode opens with
  its cause and its offender. Every `combat_stage` row names the trigger
  (`combat_outcome` rows too) and carries `cause` and `offender_details`
  (each offender as captured when attributed: pid, starts, executable and
  cgroup read from `/proc` while the capture still names it, how it joined
  the episode); a later COMBAT entry naming another process during an
  episode adds it with a signed row of its own (`added`: that process and
  the later entry's cause), the episode's trigger unchanged. Older rows
  keep their bytes and verify; `nn-admin audit read`, its `--json` export
  and `audit verify` read both shapes. Posture golden: the six cases that
  reach COMBAT moved (the trigger and the offender, and what follows from
  the offender being there when the episode opens); the decision golden is
  unchanged.
- The close of a network canary trip's own connection could draw
  NN-L-CHAIN-003 (lab PR 246; the KVM failure of
  `network_canary_connect_trips_canary_003_and_kills_the_connector` on
  Ubuntu 22.04, job 122036206565): a second Critical for the one connect
  NN-L-CANARY-003 answers. The connect and the close come on two rings,
  read by two tasks. When the close reached the flow tracker first, its
  row was synthesised starting at the close (`tcp 127.0.0.1:0 closed`: a
  refused connect, the port cleared by the kernel), while the trip owned
  the connection under the connect's time; when the connect then reached
  the engine first, the close was not recognised and was judged as an
  egress after the trip. A synthesised close now starts at its connect
  (the kernel correlator's time); the net drain holds a TCP close until
  the connect pump has put its connect on the bus (at most 500 ms from
  the connect: `CONNECT_WAIT`), so a close resolves against its connect
  and follows it; the engine's flow ledger owns every row of a network
  trip's connection from the trip on, also past the close (a
  connect-time row that followed the close drew the chain too), in place
  of the detector's queue; and a trip drops the egress note its
  connection left when its close was judged first, so no chain completed
  late — NN-L-CHAIN-001 on a credential read, NN-L-CHAIN-002 (lab PR 244)
  on a staging exec, NN-L-CHAIN-007 on either, processed after the close
  — uses the trip's own connection. Any other flow of the process is
  still NN-L-CHAIN-003. Golden cases `canary003-trip-owns-its-connection`,
  `canary003-close-before-the-trip` and
  `canary003-close-before-the-trip-late-exec`.
- NN-L-CHAIN-002 (`/tmp` exec, then egress) was missed when the exec
  record reached the engine after the egress it preceded (lab PR 244; the
  race lab PR 235 fixed for NN-L-CHAIN-007): the egress was judged before
  the staging exec was known, and the exec completed nothing. The egress
  the engine notes for a late precursor now keeps its destination address
  and port, so a late exec completes CHAIN-002 on the kernel timestamps,
  naming the egress, with the in-order rule's resolver exemption, package
  carve-out and port-53 hold. A flow still gets at most two chain verdicts
  — the two-step one, then NN-L-CHAIN-007 — and CHAIN-002 now also claims
  the egress it answers in order, so a second staging exec of the process
  completes no second CHAIN-002 with it.
- An exec record named, as its parent's start (`parent_start_ns`, the
  PID-reuse key of the lineage), the start of the THREAD that forked it
  (lab PR 238, the follow-up of lab PR 120 known as lot 122): the eBPF
  exec sensor read `real_parent->start_time`, and `real_parent` is the
  forking thread. For a child of a thread other than its parent's main
  one, that key matched no record of the parent (whose exec reports its
  thread-group leader's start); once the parent had exited, the COMBAT
  ladder no longer took such a child of an offender for its child. It now
  reads `real_parent->group_leader->start_time`, the parent process's
  start; unread, the field stays 0 ("unknown"), never a thread's start.
  New BTF offset `TASK_STRUCT_GROUP_LEADER_OFFSET` (required, resolved at
  boot like the others): slot 100; the enum, tracepoint and hook-argument
  slots move up by one (117 slots).
- The quarantine vault's records carried no format version (lab PR 238):
  a `.bin` was `nonce ‖ ciphertext ‖ tag`, the version only implied by the
  HKDF salt `northnarrow-quarantine-v1`. New entries are written as v2:
  `"NNQV" ‖ 0x02 ‖ nonce ‖ ciphertext ‖ tag`, the key salted
  `northnarrow-quarantine-v2`, the header and the vault id authenticated
  with the content, and `"format": 2` in the `.meta`. Entries written
  before (no `format`) are read as v1, as they were. A `.meta` naming a
  format the agent does not read, a header naming one, or a `.bin` whose
  format differs from its `.meta`'s is refused with that reason before
  anything is decrypted or written. The vectors of lab PR 230 and the v1
  vault fixture pass unchanged; the v2 record is pinned too.
- NN-L-IMP-001's copy-delete evidence counted, in a world-writable sticky
  directory that was the burst's own (`/tmp`, `/var/tmp`, `/dev/shm`), the
  copies of whoever owned them (lab PR 238, the residual of lab PR 232):
  another user's fresh copies of ciphertext there, or copies planted to
  have a benign job judged an encryptor, made the burst decisive. There,
  only the copies owned by the uid the burst ran as count now, the copy
  the record names included (checked on the file opened); an encryptor's
  copies are new files, its own. Ordinary directories, a `0777` share
  included, are unchanged.
- Rule shadowing (lab PR 236): NN-L-FIM-023 (systemd timer) was never
  reached behind NN-L-FIM-009 — both now match a `.timer`; a new
  `authorized_keys` under `/home` was NN-L-FIM-002's record and
  NN-L-FIM-004 was never recorded — FIM-004 (High) is now the primary rule,
  its kill held by the legacy ceiling until `enforce NN-L-FIM-004`; a large
  internal transfer was NN-L-NET-007's Medium and NN-L-NET-009's UDP sum
  never grew — NET-009 (High) is the primary rule and its UDP sum crosses
  100 MiB; R001 and R009 were silent on an exec that completed
  NN-L-CHAIN-007 late (lab PR 235) — the record names all three. Without a
  policy no event gets a stronger response than before.
- NN-L-CHAIN-007 (`/tmp` exec, credential read, egress) was missed when
  the exec record reached the engine after the read and the egress it
  preceded (lab PR 235; the CI flake of
  `chain_tmp_then_cred_then_egress_trips_chain_007` on Ubuntu 22.04):
  CHAIN-001 fired and CHAIN-007 never did. The exec now completes the
  chain on the kernel timestamps, as a late read already did (review 70).
- A `chmod u+s` of a watched file could go unrecorded as attribute drift
  (lab PR 229; the CI flake of `fim_chmod_setuid_records_attribute_drift`).
  The recompute task filled the drain's baseline cache only after the
  baseline row's fsync: a chmod in that window was compared with no
  baseline and recorded as `Modified`, with no mode. The cache now takes
  the entry before the row is written. The `inode_setattr` hook fires
  before the change lands: a drain that re-read the file first dropped
  the event as a no-op touch; the event now waits (up to 2 s) until a
  `stat` shows the change, then is checked as its writer's modification.
  A mode or owner change read with a content change is named on the
  `Modified` row (`attrs`), where it was dropped.
- The DNS attribution of a flow (`resolved_hostname`) depended on which of
  three tasks ran first (lab PR 229; the CI flake of
  `net_outbound_connect_records_flow_with_dns_attribution`): a close or a
  connect read before the DNS pump had read the query of the same process
  found no name. They now wait, at most 250 ms from the record, for a pass
  of the DNS pump begun after them; the pump feeds the cache a whole pass
  at a time and holds the events of a full bus in order instead of
  feeding it behind each send. Names asked through systemd-resolved's NSS
  module (`resolve` before `dns` in nsswitch.conf: Debian 13, Fedora) are
  attributed too: an optional uprobe on `libnss_resolve.so.2`
  (`_nss_resolve_gethostbyname4_r`, `…3_r`) reads them into the DNS cache
  only (no `DnsQuery` event; the DNS rules judge the queries on the wire).
  The Debian 13 expected failure of the CI gate is removed.
- `install.sh --upgrade` failed on Ubuntu 26.04 and rolled back (lab PR
  229): it ran `install -d` on the state directory before lifting the
  immutable flag the agent sets on it. GNU install leaves an existing
  directory's owner and mode alone when they match; uutils coreutils, the
  default on 26.04, sets them again, which an immutable directory refuses.
  The flag is now lifted first.
- NN-L-IMP-001's copy-delete evidence looked for the copies below and
  beside the burst's directory across a world-writable sticky directory
  (lab PR 232): a user's script with one plain copy in `/tmp/job` was
  decisive on another tree's fresh copies of ciphertext under the same
  suffix elsewhere in `/tmp` — anyone's, and plantable. The copy walk no
  longer goes below `/tmp`, `/var/tmp`, `/dev/shm` (`1777`) nor beside a
  directory in one; that directory's own copies and the trees of ordinary
  directories still count. The impact tests now work in a directory of
  their own inside their `TempDir`: one read another's `.locked` copies
  beside it in `/tmp` and failed on CI (PR 427).
- NN-L-FIM-010 named a rename's destination DIRECTORY, so a watched file
  renamed `x → x.locked` never matched, and a rename inside a watched data
  directory (seen as the directory's creation of the new name) was not
  looked at (lab PR 225). The kernel carries the new leaf
  (`FIM_RENAME_DEST_LEAF`); the drain names `dir/leaf`, falling back to the
  directory entry that holds the renamed inode; the rule reads the moved-in
  creation too, one verdict per rename. That moved-in match is new: its
  kill is held behind the per-rule response policy (off by default, a
  Critical record); the watched file's own rename kills as the rule always
  meant to.
- The port-53 exemption of NN-L-NET-008 and NN-L-CHAIN-002/005 ignored the
  protocol and the server (research defect D1): an implant in `/tmp` with
  its C2 on TCP/53 to its own server passed all three. It now covers only a
  flow to port 53 (UDP or TCP) of one of the host's configured resolvers
  (`nameserver` lines of `/etc/resolv.conf` and
  `/run/systemd/resolve/resolv.conf`, re-read when they change). That
  match is new, so its kill is held behind the per-rule policy (off by
  default): a record at the rule's severity.
- The transfer tools of `netflow-comm-allowlist` (`curl`, `wget`, `ssh`,
  `scp`, `sftp`, `rsync`, `git`) stay exempt from the network record and
  port rules for what they are, but no longer when their lineage holds a
  precursor (research defect D9): an exec from a staging directory or a
  staged image among the ancestors, a credential-store read, a canary
  trip, or a shell an exposed network service started — the
  `curl … | sh` of a dropper and the `ssh` of a web shell are judged like
  any other program (`Judgement::Revoked`, said in the reasoning). They
  were exempt before, so a kill there is held behind the per-rule policy
  (off by default): a record at the rule's severity.
- Exec quarantine at first sight, EXPERIMENTAL and off by default
  (capabilities C13, C12; lab PR 223; `docs/design/EXEC_QUARANTINE.md`).
  With `--exec-quarantine enforce` an executable never judged on the host,
  run from a guarded location (`/tmp`, `/var/tmp`, `/dev/shm`, a home
  directory, a world-writable directory, a memory-backed filesystem, a
  memfd, an unlinked file), is held by the kernel before its first
  instruction: `sched_process_exec` sends it `SIGSTOP` (`bpf_send_signal`,
  pending before the task returns to user mode in the new image); the LSM
  exec sensor classifies each binfmt pass. The agent opens the file the
  process runs (`/proc/<pid>/exe`, or a script by path, the inode checked),
  trusts a package's unmodified file (dpkg md5sums, rpm digests), has the
  file scanned, waits within the budget for the rule engine's verdict on the
  same exec (a rule kill lands on a held process: it never ran), then
  resumes it, or kills it and quarantines the file. No decision within the budget
  (`--exec-quarantine-budget-ms`, 2000) gets the default policy
  (`--exec-quarantine-on-expiry`, resume); a suspicious verdict gets
  `--exec-quarantine-on-suspicious` (resume). An identity judged once —
  `(dev, ino)` under the same ctime and size, resumed (or observed), for
  the agent's run — is not held again; a copy of content judged clean is
  resumed on its digest without a new record. A decision is a signed
  detection record `NN-L-EXECQ-001_FirstSightQuarantine`, except a resume on
  a known digest, a clean verdict that arrives after the default policy,
  and what the per-rule budget holds back
  (ATT&CK 20.0, lab PR 221's typed mapping: TA0002, T1204.002, T1059.x for
  a script, `mitre_version` set; field `execq`: verdict,
  SHA-256, reasons, decision, classes, held time); a guard that cannot
  start and a scanner loss are signed `subsystem_degraded` (one per cause
  per 10 min, repeats counted); processes a dead agent left held are
  resumed at the next boot that runs the guard (`exec_quarantine`
  `recovered_at_boot`). Fail-open: without the controller's heartbeat, with
  a full ring (`RING_DROPS[execq]`, a security ring) or a refused signal the
  kernel holds nothing; the execs a full ring or a refused signal let run
  are a signed `subsystem_degraded` with their counts, at most one per
  10 min; the kernel configuration is frozen. A detect-only
  agent observes. `nn-admin status --key` shows its state and counts
  (`execq_*`, appended after lab PR 222's `cow_guard`). New BTF offsets
  `INODE_I_CTIME_SEC_OFFSET` / `INODE_I_CTIME_NSEC_OFFSET` (optional; slots
  95 and 96, after lab PR 219's; the tracepoint, enum and hook argument
  slots move up by two).
- `northnarrow-scan`, the exec quarantine's scanner: a separate process the
  agent spawns as the system account `northnarrow-scan` (created by
  `install.sh`, removed by `uninstall.sh`; `CAP_SETUID`/`CAP_SETGID` added
  to the agent unit's bounding set), supervised and restarted under a
  backoff. It refuses root, sets `PR_SET_NO_NEW_PRIVS` and
  `PR_SET_DUMPABLE` 0, closes every other descriptor, caps processes,
  descriptors and memory, then installs a seccomp filter that kills it on
  any `open*`, `exec*`, `socket`, `clone`, `ptrace`, `bpf` or executable
  mapping: it reads only the descriptors the agent hands it over a
  `SOCK_SEQPACKET` pair (`SCM_RIGHTS`), its configuration from a sealed
  memfd. It computes SHA-256, checks the signed hash list and runs
  explainable ELF heuristics (UPX, high-entropy code, RWX segments, an
  unusual or missing interpreter, a stripped static binary, suspicious
  imports in a small binary; weights to a threshold, every reason in the
  record). Shipped in the tarball, the `.deb` and the `.rpm`, recorded in
  `install-manifest.json`, its binary inode-protected. YARA is not in this
  release: libyara is C, yara-x needs rustc 1.95 and a JIT the filter
  refuses; the `yara` feature is reserved (design §6).
- Overlay kind `execq-hashes` (`/etc/northnarrow/execq-hashes.local`,
  `block <sha256> [label]` / `allow <sha256> [label]`), signed and verified
  like every overlay (`nn-admin config overlay set execq-hashes`),
  MUTATE-protected with its signature.
- Lab check `deploy/lab/execq/execq-check.sh` (`nn-lab.sh execq-check`).
- Copy on first write: ransomware rollback for Linux (lab PR 222,
  EXPERIMENTAL, off by default; capabilities C19, C17;
  `docs/design/COPY_ON_FIRST_WRITE.md`). Before a writer whose trust is not
  established opens an existing file for writing in a protected scope, the
  agent copies the file while the open waits in a fanotify permission event
  (`FAN_OPEN_PERM`, `FAN_REPORT_TID`; answered `FAN_ALLOW` by the reader,
  the copier or a backstop — never denied, never waited on indefinitely: a
  copy within `event_budget_ms` (50 ms) + 25 ms of the reader reading the
  event, any other open once the reader has decided; a reader stalled 3 s
  closes the group and the kernel allows everything). No thread of the
  guard opens a journal file while holding a lock the reader takes, so a
  scope marked by mount or filesystem, its journal under the mark, does not
  make the guard wait on itself. The writer's open flags come from
  `/proc/<tid>/syscall` (the fanotify metadata has none; `openat2`, `io_uring`
  and anything unknown count as writes). Trust is by exec identity and
  ordered lineage (`AuthSessionTracker::lineage_identities`, new): a root
  package transaction, or a trusted writer — editors and `git`, plus the
  overlay's `trusted_writer` entries, by `ExecIdentity::is_client` — with no
  foreign ancestor; never by `comm`. The copy is a reflink (`FICLONE`: XFS,
  btrfs) or a bounded copy (`copy_file_range`, at most `copy_cap`, 16 MiB),
  into a root-only journal per scope, by default on the scope's filesystem
  (`<scope>/.northnarrow-cow`, registered in `PROTECTED_INODES`: MUTATE |
  NOCREATE on its directories, MUTATE | WRITE on `index.jsonl`), with a
  content index (path, inode, size, times, birth time, owner, SHA-256, writer
  and lineage), a byte budget per scope, LRU eviction that never evicts a copy
  used (taken or shared) in the last 15 min, and 24 h retention from last
  use. Restore: `nn-admin remediate ransomware [--pid <pid>] [--since <ts>]
  [--dry-run] --key <key>` (at least one; together, an entry meets both;
  `--since` alone restores every writer's earliest copy since then)
  (`OperationCode::RemediateRansomware` 26, `AdminMessage::RemediateRansomware{Request,Response}`
  appended at indices 56/57 after lab PR 217's signed unlock pair, the
  debug-only variants moving to 58/59, role `response-manage`), and on its own when the COMBAT ladder's
  NEUTRALIZE (new `CombatLadder::with_neutralize_hook`) or NN-L-FIM-010's kill
  neutralizes a tree a ransomware signal named, with `auto_restore = true`
  (default false; never in detect-only; NN-L-FIM-010's kill restores without
  COMBAT). One signed `cow_restore` audit row per file; a file someone else
  changed after the attack, as far as the guard saw (a write-open seen after
  the copy — kept in memory, the last 8 per inode, 0-byte files not copied
  — another inode or a reused inode number, a copy older than this run and a
  newer mtime), is not overwritten — the original is written beside it.
  Paths are reached with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
  Configuration is the signed overlay `cow-guard.local`
  (`OverlayKind::CowGuard`, 12; protected like the others); the drop-in
  `deploy/systemd/20-cow-guard.conf` (`install.sh --cow-guard`, known to
  self-integrity) adds `CAP_SYS_ADMIN`, `CAP_CHOWN`, `CAP_FOWNER`.
  `status --key` shows the guard (`StatusResponse::cow_guard`, appended
  after lab PR 219's `exploit_guard`, telemetry). A degradation is a signed
  `integrity_drift` (`subsystem_degraded`): per reason the first at once,
  then a summary at most every 10 min; through the guard's work queue, so a
  full queue can lose one. Not
  protected, and said so: files over the cap without reflink, writers
  already trusted, the journal against root when the anti-tamper hooks are
  off, descriptors opened before the guard watched (an `mmap` write is
  covered: its writable descriptor's open is seen), encryption into new
  files with unlink or rename-over. Microbenchmark `agent/examples/cow_bench.rs`;
  lab harness `deploy/lab/cow/cow-check.sh` with a benign simulator
  (`ransom-sim.py`).
- Every rule declares its MITRE ATT&CK tactics and techniques as data
  (lab PR 221, capability C16): `Rule::attack()` returns typed
  references (a `Tactic` enum, technique ids checked for shape when they
  compile) of ATT&CK Enterprise 20.0. All 93 rules the agent can record
  (lab PR 219's two, lab PR 223's NN-L-EXECQ-001, lab PR 224's three, lab
  PR 225's six and lab PR 226's four included) are mapped — 66 techniques
  and sub-techniques under 12 tactics — and a rule detection
  record now carries their ids in `mitre` (it was always empty on the rule
  path) and the version in a new `mitre_version` field
  (`"20.0"`). Records written before keep their bytes and still verify:
  the field is absent on them and on ADE records. The ids are pinned in
  `docs/detection/attack-enterprise-20.0.tsv`, extracted from MITRE's STIX
  bundle by commit and sha256 with the ATT&CK Terms of Use
  (`LICENSES/MITRE_ATTACK_ToU-20.0.md`, `NOTICES.md`); a test fails on a
  rule without a mapping, an id not in the list, an id revoked or
  deprecated in 20.0 (the T1562 family and T1070.002, which the pinned 20.0
  data replace with T1685, its sub-techniques and T1686) or a technique filed under a
  tactic it does not have. Ids the code named in prose and v20 revoked or contradicts were
  replaced in the mapping: NN-L-NET-021 (T1562.006 → T1685), NN-L-FIM-024
  (T1562.001 → T1685), NN-L-FIM-018/019 (T1070 → T1685.006), NN-L-FIM-021
  (T1543/T1556 → T1556.003), NN-L-IOU-001/002 (T1562 → T1106), NN-L-BPF-001
  (T1562 dropped, T1014 kept), R016 (T1622 → T1055.008); the revoked or
  wrong ids are gone from the reasoning text of NET-021, IOU-001/002,
  BPF-001 and R016 (FIM-024's stays: a test pins it). `cargo xtask
  attack-coverage` renders
  `docs/detection/ATTACK_COVERAGE.md` (technique → rules → sensor and
  ATT&CK data components → validation status, the V2 rows), an ATT&CK
  Navigator layer (`attack-navigator-layer.json`, layer format 4.5) and
  `docs/detection/RULE_CATALOGUE.md` (each rule's severities, responses,
  ATT&CK, what it observes, known false positives, how to test); a test
  holds the committed files to the generated ones. The anti-tamper
  honeypot guide names T1685.
- Exploit post-condition guard (lab PR 219, experimental; capabilities C12,
  C14). Whatever bug a local kernel exploit uses, it ends with a task that
  holds what it did not hold: root, capabilities, another user namespace,
  other namespaces or another root. The kernel makes those changes
  legitimately only through `commit_creds`, `switch_task_namespaces` and
  `set_fs_root`, on behalf of a few system calls; the guard flags a gain
  through no mechanism (a `struct cred` written in place) or through a
  mechanism on behalf of a call that never makes it (`commit_creds` from
  `ioctl`, `write`, `keyctl`, `bpf`, …), as NN-L-EPG-001 (credentials,
  T1068) or NN-L-EPG-002 (namespaces and root, T1611), Critical, signed,
  outside the engine, with the variant and the point that caught it. The
  allow-list is a table of mechanisms and system calls, never names; fully
  privileged tasks are not judged. Two variants (`--exploit-guard`,
  `NN_EXPLOIT_GUARD`): **lite**, the default, with no system-call hook —
  the mechanism hooks judge the call in progress (`pt_regs.orig_ax`), and a
  credential changed without a mechanism is caught at its first use (LSM
  `capable`, exec, `file_open` of a root-owned private file) against a
  per-task record in an LRU task map (keyed by `task_struct` address, the
  task's start time in the record against address reuse; deleted at exit;
  preallocated, so sized `min(pid_max, threads-max)` capped at 65536, or
  `--exploit-guard-tasks`). A record the map evicts is re-taken at the
  task's next hook, counted (in the status's untracked count, with the
  tasks a full map left untracked; a WARN at every rise and a signed
  `subsystem_degraded`, `exploit_guard_baseline_lost`, at most once per
  600 s; "task record(s) lost" in `nn-admin status --key`), and a
  re-taken credential that holds privilege is recorded as degraded
  evidence (NN-L-EPG-001 at High, never refused or killed): an eviction
  never makes an in-place write the new baseline in silence. The first
  build kept the record in BPF task storage, which the agent's aya 0.13
  cannot load: the agent refused to start on every kernel ("Unsupported
  map type found 29", lab, Debian 12); a unit test now fails on any map of
  the embedded object whose type aya 0.13.1's loader does not accept.
  **Strict**, opt-in, the comparison around every system call (`sys_enter`
  / `sys_exit`; its task map sized from `pid_max`, `--exploit-guard-tasks`,
  not preallocated, which needs 6.1: the agent checks the kernel version
  and below 6.1 strict is unavailable, a signed degradation); `off` is a
  weakening variable and a signed degradation.
  `--exploit-guard-response detect|enforce`: detect (default) records;
  enforce also sends SIGKILL from the hook, delivered before the task
  returns to user mode, and lite refuses the use (`-EPERM`)
  (`--detect-only` keeps detect). The posture trigger
  `ExploitPostcondition` is kernel evidence that needs corroboration while
  the guard is experimental. `nn-admin status --key` (the signed status)
  shows the variant, response and counters. The decision model is `common::epg`, the same code in the
  kernel programs and the unit tests; 17 new optional BTF offsets (slots
  78–94, later slots renumbered); a kernel missing one leaves the guard off
  and attested. Validation registry: `v2-rules.tsv` v3 (with lab PR 224's
  rows: 82 rows, sub-gate 28), `v2-techniques.tsv` v2 (TQ60 T1068),
  `v2-controls.tsv` v2. Lab:
  `deploy/lab/epg/` (negative suite, debug-build fault injection for both
  variants, microbenchmark modes `getppid` and `rdzero` in `nn-bench`).
  Design note: `docs/design/EXPLOIT_POSTCONDITION_GUARD.md`.
- The privileged suites run in GitHub Actions (Wave 4 Phase 2.1,
  capabilities C01, C29; lab PR 227). Until now CI only compiled them
  (`--no-run`) and they ran nowhere but the self-hosted lab.
  `.github/workflows/lab-vm.yml` boots one KVM guest per matrix entry on a
  GitHub-hosted `ubuntu-24.04` runner with `deploy/lab/nn-lab.sh` — the
  vendor's cloud image checked against its list, the guest's host key
  generated on the runner — syncs, builds and installs the tree under test
  in it and runs `test-ignored`: every privileged and `#[ignore]` suite, as
  root, single-threaded, as the lab's gate does. A pull request to `main`
  that touches a tree the suites are built or run from gets Ubuntu 24.04
  (6.8) and Ubuntu 22.04 (5.15); the nightly schedule and a manual dispatch
  run the lab's four guests (and Debian 12, 6.1; Debian 13, 6.12). On a
  pull request the job is informational (its own workflow, not a required
  check, `continue-on-error`); the nightly and a dispatch are the gate. A
  runner without a usable `/dev/kvm` boots nothing and reports "skipped: no
  KVM": a pass on a pull request, a failure on the nightly and a dispatch.
  No `pull_request_target`: a fork's pull request gets the read-only token
  and no secret.
  `NN_LAB_CI=1` is nn-lab.sh's CI mode: KVM only (whpx and tcg refused),
  every cargo build `--locked`, ssh in batch mode with keepalives, the tail
  of the guest's serial console when a boot fails; unset, the lab is
  unchanged, and `$CI` is never read. New sub-commands: `image-info` (the
  digest the vendor's signed list gives for its current image: the
  workflow's cache key) and `fetch-image` (the base image without a guest;
  one restored from the cache is checked against that list again and, in CI
  mode only, replaced when it is another image). `test-ignored` frames each
  of its five cargo runs with a start and an end line. `cargo xtask
  gate-summary` judges a run from its log: it passes only when every step
  succeeded, nothing failed to build, every cargo run finished, every
  failed test binary printed its summary (a crash or a kill does not) and
  every failed test is an expected one, and it writes `gate-summary.json`
  (suites, passed, failed, ignored, the expected failures, per kernel) and
  the job summary. `deploy/lab/expected-failures.tsv` lists the recorded
  follow-ups expected to fail on one guest — today Debian 13's DNS
  attribution under `nss-resolve` — counted in `failed`, shown with their
  outcome, and failing the run when they pass or do not run. `cargo xtask
  gate-report` turns a run's artefacts (`gh run download`) into a Markdown
  table to commit under `docs/validation/results/`; CI never pushes. A
  read-only token not left in `.git/config`, actions pinned by SHA, the
  credential check of external audit SUP-003 after the host build;
  `xtask/tests/lab_ci.rs` checks the workflow (path filters derived from the
  repository, the matrix, the pins and permissions, the policy above, the
  time bounds, KVM, the image cache, the evidence kept), the CI switches
  and the summary. `NN_LAB_IGNORED_SKIP` now logs what it leaves out, and
  the summary keeps that line as a note.
  `docs/integration-test-runbook.md`, "The CI VM gate", says how it relates
  to the self-hosted lab and what stays there.

### Changed
- A server doing its normal job no longer sits in ENGAGED (lot 283c, the
  coordinator's decisions of 06/11/2026 after lot 283a's benign corpus;
  `docs/design/POSTURE_FSM_V2_REDESIGN.md` §10.7). The kernel keeps counting
  every write — NN-L-IMP-001 reads the same crossings — and tells, for each
  crossing, whether every file its window counted was the writer's own data
  (the record's `own` byte, `MassWrite`/`FileBurst`'s `own_data`): a service
  account's (under `/var/lib` or its home, the file and its directory owned
  by its uid, not root's, one link; or its own POSIX shared memory segment
  in `/dev/shm`, which PostgreSQL's backends open to write), a person's `~/.cache` (its owner), or a
  directory of the new shipped list `configs/daemon-data.v1` (containerd,
  Docker, the kubelet, etcd; k3s's `/var/lib/rancher`, `/var/lib/kubelet`,
  `/var/lib/cni`, `/run/k3s` and `/var/log/pods`, where lot 283a measured
  its crossings). The posture's mass-write arm leaves such a crossing out
  (an INFO line naming why) only when the writer is who the summary needs: a
  service account in a system service's cgroup, the cache's person, one of
  the directory's units (`/system.slice/<unit>`). A window with one file of
  anyone else counts whole; a replacement only when both its halves were own
  data; a session's tree replacements count as before. The operator adds a
  daemon's directory with a `+<unit>.service <dir>/` line in the signed
  mass-write overlay. Residuals in §10.5 and `docs/operator/RULE_POLICY.md`.
  New: `TREE_SVC_DATA`, `TREE_SHM`, `TREE_USER_CACHE`, `TREE_UNIT_DATA` (and
  an 8-bit tag) directory classes; `daemon-data.v1` installed by `install.sh`,
  write-denied and pinned like the other shipped lists; nn-core's
  `uid_min`/`shells` (moved from nn-linux's `accounts`).
- The kills that broke benign workloads (lot 283b, the coordinator's
  decision of 06/11/2026 after lot 283a's benign corpus;
  `docs/operator/RULE_POLICY.md`, "Kills that broke benign workloads"). Each
  is a default a signed `enforce <rule>` undoes:
  - **R001, R003**: an exec from `/tmp` or `/var/tmp` by a person's account
    (`UID_MIN` from `/etc/login.defs` and up, a login shell in
    `/etc/passwd`) is a High record below COMBAT, killed in COMBAT — `go
    test`, `go run`, an AppImage, a CI runner's user; a system account's
    (`www-data`, `postgres`, `nobody`, a `nologin` shell) is killed in every
    posture, as before. The host's account database is read by nn-linux
    (`accounts`, again when either file changes) for the engine's
    `DecisionHost::account_kind`.
  - **R013**: a `runc` outside the system directories (k3s' bundled one) is
    a High record, its kill held (`R013_RUNC_KILL`); k3s's pods start. A
    copied `nsenter` or `unshare` is killed.
  - **NN-L-FIM-007, NN-L-FIM-009**: the kill of a cron entry's or a unit's
    writer, which came after the write, is held (`FIM_007_KILL`,
    `FIM_009_KILL`, outside the package and administrator carve-outs: a
    package transaction's write holds no kill even under `enforce`); the
    record is High. Preventing the write is Wave 3's (the kernel's deny,
    the persistence that repairs itself).
  - **R011**: a root exec of a program in a system tree whose lineage the
    exec pump read at the exec holds a package manager run by root is
    recorded — the initramfs hook `kmod` a dpkg trigger's
    `update-initramfs` runs from forks of `mkinitramfs` (the lineage walk
    of the decision had lost them; the hook was killed in an `apt
    upgrade`).
  - NN-L-AT-001's catalogue names `deb-systemd-helper`'s `rmdir` of the
    agent's own empty drop-in directories during any package purge
    (refused, expected); the benign corpus's report resolves every refused
    inode to its path.
- NN-L-NET-003: a TLS fingerprint is an attribute, not an identity (lot
  275, R6 of the external review of 04/11). A ClientHello whose JA3 — or,
  new, JA4 — is in the operator's fingerprint list
  (`netflow-ja3-blocklist.{v1,local}`, which accepts both forms) is
  **Medium** and `Log`, no longer Critical with `KillProcessTree` and
  COMBAT; its record says the fingerprint names a TLS stack every program
  on it shares (the fingerprint alone finds 6.82 % of malware, 88.68 % with
  the destination: Anderson & McGrew). The signed per-rule policy refuses
  `enforce NN-L-NET-003` until the rule has a second predicate (a
  destination or an executable): the line refuses a file to be signed
  (`config overlay set`); in a policy signed before, the start takes only
  that line as `alert`, the rest of the policy in force, and signs a
  `rule_policy` degradation naming it ("enforce refused, applied as
  alert"). Out of the V2 Critical
  sub-gate (registry version 4, 29 rows). The shipped
  `netflow-ja3-blocklist.v1` says so (its earlier text is replaced at
  install, as every earlier shipped list).
- The responses run by a pool of workers keyed by process (lab PR 270,
  R12c-3; `docs/architecture/EVENT_BUS.md` §2e): eight workers
  (`nn-response-<n>`, `NN_RESPONSE_WORKERS`, 1 to 32) take one response
  at a time of a pid with none running — different pids' responses at
  once, one pid's one at a time and in order; a repeat merges, and a kill
  supersedes, only for a known and equal start; the decision thread runs
  at a nice value five below the agent's; a kill tree whose root has no
  child skips the `/proc` walks. An action still
  running after 10 s is stalled: a signed `stalled` row in the actions
  chain, a WARN, `TelemetryLoss`, the status's count, and a spare worker so
  the other responses do not wait behind it. The actions chain gains
  `run_started` and `run_ended` rows: a run without its `run_ended`
  crashed, and the next start reads back to its `run_started` for its open
  intents (an intent more than one rotation back); the boot signs its
  `response_interrupted` audit row before the interrupted rows, so a crash
  between them reports them again. `nn-admin status --key` shows the
  workers, spares, actions running and stalls.
- The responses off the decision thread, and no action without a signed
  record (lab PR 270, Wave 4 phase 2, R12c-1 of the restructure plan;
  `docs/architecture/EVENT_BUS.md` §2d, §2e, §5). The decision thread
  submits a decision's responses to the response dispatcher (`nn-response`)
  and judges the next event; the dispatcher takes them by severity (once
  the oldest job waited 500 ms, one take in four is it), each process's in
  the order they were decided (priority inheritance; a process is its pid
  and its start), a kill before its process's queued jobs (once it killed,
  superseding its process's throttles and blocks; a kill that did not kill
  leaves them to run), a repeat of a process's last queued
  response merged into it; a full queue (1,024) displaces a less severe
  response or refuses the new one — never a Critical kill, which goes past
  the capacity (up to 4×, counted) — answered at once ("not run"),
  counted per severity (stage 6), signed in an `overflow` row, raising
  `TelemetryLoss`; at the stop what is left after 2 s is answered and
  signed the same way. Every action the agent carries out on its own
  decision — a rule's response, the COMBAT ladder's soft block and
  release, kill trees, quarantines and isolation, the exec quarantine's
  kill and quarantine, the copy-on-write guard's automatic restore —
  writes a signed `intent` row before it acts (synced before it when its
  effect outlives a restart of the host — a quarantine, a strip, a
  restore; with the outcome otherwise; every fsync outside the writer's
  lock) and a signed
  `outcome` row after (`success`, `failure`, `partial`, `would_execute`,
  `not_run`, `abandoned`) into the new `actions` chain
  (`/var/lib/northnarrow/detections/actions.jsonl`, `--actions-file`,
  16 MiB × 8 archives, `NN_ACTIONS_CAP_BYTES`; `nn-admin chain verify
  --log actions`): every acting entry point takes the `Intent` ticket only
  the journal makes after the intent row (`xtask/tests/action_records.rs`
  guards it). An intent an earlier run left without an outcome — the agent
  stopped, crashed or was killed between the two — is answered at the next
  start by an `interrupted` row, a WARN, the status count and a signed
  `response_interrupted` audit row. A row the chain cannot take is logged
  whole at ERROR and counted; the action still runs (CMB-027). The record
  budget never holds an acting decision's record (only its journal lines),
  nor the exploit guard's kernel kills' nor the exec quarantine's. Stage 7:
  the detection store's queue takes the records of actions past its
  capacity (up to twice it) instead of evicting them for each other; past
  that the oldest is dropped, counted and signed — the action's own rows
  are in the actions chain. The ransomware tracker's sampler and trust run
  on a thread of their own (`nn-slow-work`); the burst comes back prepared
  and is judged then. `nn-admin status --key` shows stages 6 and 7
  (`response_dispatch`, appended to `StatusResponse`) and counts them in
  the loss by stage. The decision path's guard gains rule 1b (the decision
  thread runs no action) and loses the response code (off the thread now).
  Lab: `deploy/lab/bus/responses.sh` (EXP-13r: a burst of benign
  R001/NET-001 kills; `--crash`, the lab build's `debug-crash-mid-action`).
- The decision on a thread of its own, without `await` (lab PR 269, Wave 4
  phase 2, R12b-2 of the restructure plan; `docs/architecture/EVENT_BUS.md`
  §2d, §3). `nn-decision` takes each event from the bus, judges it and
  counts its delay; the event loop's task keeps the signals, the admin
  shutdown and the telemetry tasks' liveness. Off the decision: an exec's
  path made absolute in its pump (every exec; the receiver reads no
  `/proc`), systemd's state a snapshot the systemd watch refreshes (a
  relayed signal judged on an answer at most a second old, else handed to
  the watch, which asks and hands it back answered to the decision
  thread), the
  trusted-installer window's expiry its tick's, a canary trip's access row
  and registry mark written by `nn-canary-log` (a full queue holds a trip
  at most 100 ms, then its rows are counted), a kernel module's package
  ownership asked by the module-load pump and kept for R018. What is still
  I/O on the decision thread is listed in `EVENT_BUS.md` §2d: the responses
  (R12c), the ransomware tracker's sampler on a burst, the per-rule
  policy's exemption facts, a canary trip's reader. A ratchet, over a list
  that includes the responses' code, keeps any more off the decision path
  (`xtask/tests/decision_path_io.rs`). The lineage takes the judgement's
  time as a parameter (`AsOf`; the thread-local `judged_at` is gone), and
  in a judgement a pid its cache does not hold is not known — never read
  from `/proc` (R-F); the agent's start enters the processes already
  running into the cache once the exec sensors are attached, so the boot's
  daemons and older sessions are known (review of #475). The process-wide
  cache of systemd's answer is gone (the snapshot keeps it). The lineage's
  cache is bounded by process lifetime — a sweep thread marks the exited
  processes, only their entries are dropped past 2,048 (after a grace), a
  live one's never for newer ones — and a fork that never executes runs its
  parent's image while `/proc/<pid>/exe` is that file (the re-review of
  #475: a daemon pushed out by 2,048 other execs was killed at its first
  read of a canary). A full cap table raises `TelemetryLoss` for any uid
  and releases an ended key first; a stuck canary writer costs one wait.
  After the third review of #475: a daemon that forks and exits after the
  start (`Type=forking`, `daemon()`) is its image's orphan once the sweep
  found its parent gone; a pid reused by a fork is no longer judged as the
  dead process's image (a session's subshell stays auth-mediated); the
  hard bound drops the most numerous account's entries first, whatever its
  class, and raises `TelemetryLoss`; the released cap keys are bounded,
  their counts summed. An adopted orphan runs its image from the sweep's
  instant only (the final check of #475).
- The ring pumps on threads of their own, sending in batches (lab PR 269,
  Wave 4 phase 2, R12b-1 of the restructure plan;
  `docs/architecture/EVENT_BUS.md` §2a–2c, §5). Each ring's pump — the
  process-spawn, file-open, exec-check, connect, DNS, `fs_protect`,
  module-load, io_uring and `bpf()` rings, the exploit guard's and the LSM
  file-open sensor's — is an OS thread (`nn-<ring>`) that blocks in
  `poll(2)` on its ring and sends what it read in batches of at most 256
  events, those that find room queued with one round of the queue's lock
  (the FIM and network drains run on threads of their own too, each with a
  runtime of its own);
  on R12a a pump was a task of the runtime sending one event at a time,
  and a ring fell behind on a saturated guest while no send had waited
  (EXP-13e). A dead pump thread stops the agent as a dead task did
  (SNS-001). A woken thread may wait a scheduler slice on a saturated CPU,
  about the time one process's loop of refused operations fills the
  `fs_protect` ring the object declares (1,024 denials): the loader sizes
  that ring at 256 KiB (4,096; the eBPF object unchanged). The queues hold envelopes (`nn_core::bus::Envelope`: the
  source and its sequence, the class, the record's kernel time, the
  process). Stage 5 of the losses is counted: each decision timed from its
  record's kernel time against its class's budget (P0 100 ms, P1 250 ms,
  P2 1 s, P3 500 ms), the late ones in `nn-admin status --key` (a new
  appended status field, `event_bus_decision`: the unsigned status frame
  one byte longer) and a WARN a sample. The tamper events a process can
  repeat at will (refused operations, `bpf()` calls) are queued at most
  256 a second per uid and target — each refused operation on each target,
  each `bpf()` command (1,024 for the `bpf()` records about the agent's own
  objects, NN-L-BPF-002's) —, and NN-L-BPF-001's commands (a program
  loaded, attached, a link made) are never capped (the review of #474: a
  program load inside a burst of its uid's other `bpf()` calls went
  unjudged); the rest is counted in signed `event_bus_capped` rows, every
  key with its count, and the status; root's floods capped raise the
  posture's `TelemetryLoss`; a full table of keys queues a new one
  uncapped, counted — a `bpf()` flood no longer takes two thirds of the
  consumer (third review of #471, C3). A batch a pump read and the closed
  bus refused is counted in the stop row. The denials the bus
  coalesced or capped are counted as NN-L-AT-001's held records, the capped
  records about the agent's own BPF objects as NN-L-BPF-002's (their next
  record's `suppressed_before`, their signed `detections_held` rows: C5).
  The nn-admin matrix's status lines gain the decision delay per queue;
  EXP-13's harness reads them, the capped rows and the C5 accounting.
- The priority event bus replaces the one channel between the sensors and
  the event loop (lab PR 267, Wave 4 phase 2, R12a of the restructure plan;
  `docs/architecture/EVENT_BUS.md`). Every source — the nine ring pumps,
  the exploit guard's, the file-open sensor's, the FIM and network drains —
  sends into its class's queue: P0 tamper (`FsProtectDenial`,
  `BpfSyscall`, `ModuleLoad`, `SensorFlood`, `DefenderSignal`,
  `ExploitPostcondition`; 1,024: a denial repeated by its process on its
  inode within a second is counted into the one queued and signed, a new
  denial's sender waits 50 ms then drops, every other tamper event waits
  for room, and denials and `bpf()` calls take all but 64 slots, the rare
  tamper events'), P1 process (4,096, 10 ms), P2 file (8,192: a new
  `FileOpen` is dropped when the queue is full or holds 2,048 opens; a
  write-open of a CRITICAL or PERSIST file and every other file event wait
  as on the channel, review 75), P3 network (8,192, drop the new event);
  every `Event` variant placed by an exhaustive match. The event loop takes
  by weighted shares 8 : 2 : 1 : 1 (a smooth weighted round robin), FIFO
  inside a queue: a flood of opens no longer holds the tamper records back,
  nor makes the kernel drop them (EXP-13); a flood of any lower class leaves
  each other one at least a quarter of the consumer, and a tamper flood
  (a root loop of refused operations, any user's `fork` + `bpf()` loop)
  leaves the exec, file and network events their sixth and twelfths. An event taken ahead of queued execs hands them to the
  lineage and the rules first, so it is judged on the process tree of
  every exec that reached the bus before it; and the lineage keeps the
  last three execs of a pid and answers as of the judged event's time, so
  an event is never judged on the image of a later exec of its process.
  Per queue: events queued and dropped, depth and the most it held, the
  longest wait (since boot and in the last sample), the sends that waited
  and the longest such wait, the takes by share ahead of a higher queue,
  the latency from queue to decision (p50/p99/max), in `nn-admin status
  --key` with the loss counters of the eight stages of an event's path
  (1–3 the kernel ring, the kernel budget and the decoder, 4 the bus; 5–8
  named, counted by R12b, R12c and R15). A drop is a WARN, a signed
  `event_bus_drop` row (P0 within a second, at most one a second; the
  other queues at most every 600 s; each row carrying every drop since
  the previous one) and the posture's `TelemetryLoss` — at any P0 drop,
  past 64 in a sample for P1–P3. At the stop the bus is closed and what
  it still holds is counted in a signed `event_bus_stop` row, every drop
  signed. Ordering: a property test replays every golden case in every
  order that keeps each class's own order (all of them for 25 of the 28
  cases, 973 orders) and requires, for each rule and process, the same
  verdict and the same responses. It found three stores that depended on
  the order between classes, fixed: the lineage and the chains' ancestry
  tree learned an exec only when it was judged (an exec ingested twice, or
  after a newer one of its pid, now changes nothing), the lineage answered
  with the latest exec of a pid (independent review of PR #471: a canary
  reader's later `restic`, a `/tmp` program's later `dpkg`, a listener's
  later `nginx` — four golden cases), and the chain store let one chain
  keep another off a flow — each chain now answers a flow once, in any
  order, and a late exec's CHAIN-002 prefers the egress whose kill is not
  held at port 53 (outside the corpus: a late exec whose process had a
  port-53 flow to a non-resolver and then another flow now kills for the
  later one, where the held port-53 verdict answered it). Golden:
  `shadow-chain007-late-exec` gains CHAIN-002 on its late exec's line (the
  chain the flow has in kernel order; the responses are unchanged), and so
  do the two nn-admin matrix files that replay it; the matrix's full
  status shows the new lines, its policy runs the four new cases. The
  unsigned status frame is one byte longer (the appended field's `None`).
  The DNS pump's outbox for a full channel (lab PR 229) is gone. The lab's
  soak report reads the units' journal namespace and their WARN/ERROR lines
  by the tracing level (journald gives every line priority 6: its
  WARN/ERROR file was empty in every soak).
- Determinism seams: the signed chains' clock and the posture's switches
  per machine (lab PR 249, Wave 4 phase 2, before R08; no behaviour
  change). **Clock.** nn-evidence's writers read the time they stamp on a
  row through `nn_evidence::clock::Clock` — the host's, `SystemClock`
  (`Utc::now`, as before), unless given another: an audit row's `ts`
  (`AuditLog::open_with` with `AuditStamps`, which also carries the pid of
  the rows the writer signs about itself — `std::process::id()` by
  default; the ladder's and the trusted-installer window's rows read it
  with `AuditLog::self_pid`), a rotating log's terminators and manifest
  rows (`RotatingChainLog::open_with_clock`), the head anchor's snapshots
  (`Anchor::with_clock`), the time a refused COMBAT transition happened
  (`AuditEvidence::with_clock`); `open` and `new` keep the host's. The
  format is unchanged: given the times `main` wrote, the writers make the
  chain-pin fixtures of lab PR 241 again byte for byte, every file
  (`agent/tests/chain_format_clock.rs`; `chain_format_pin.rs` and the v1
  fixtures untouched). The posture golden replay opens its audit log with a
  fixed key, its own clock and the replayed agent's pid, and prints its
  signed rows whole — time, hashes, signature, pid — where it named them
  (`@TS@`, `#n`, `@SIG@`, `@AGENT_PID@`): the six golden files that hold
  signed rows changed in those fields only. **Switches.** The runtime value
  of `RANSOMWARE_COMBAT_WITHOUT_CORROBORATION` (`RANSOMWARE_DECISIVE`) and
  `KERNEL_MASS_WRITE` were process-wide: the posture reads the ransomware
  directive of the per-rule policy from the handle it is given
  (`PostureMachine::with_rule_policy`; the agent passes
  `rule_policy::global()`, the handle the engine reads and `nn-admin policy
  set` swaps; `TriggerType::confidence` takes the value), and the
  mass-write mode is the trigger detector's own
  (`PostureMachine::set_kernel_mass_write`, set by `main.rs` when the LSM
  file-open sensor is armed, as before);
  `posture_types::{ransomware_combat_without_corroboration,
  set_ransomware_combat_without_corroboration}` and
  `triggers::set_kernel_mass_write` are gone. NN-L-FIM-010's
  one-verdict-per-rename list is the rule's own (it was process-wide too:
  two engines in one process — parallel replays, tests — shared it). A new
  posture golden case, `ransomware-alone-combat-policy`, runs under
  `combat-without-corroboration NN-L-IMP-001` — ransomware alone to COMBAT,
  decisive and unlocked — beside the other cases.
- Wave 4 restructure, R00 — guardrails, no file moved (lab PR 239): a
  member reaches a repository file through `NN_REPO_ROOT`
  (`.cargo/config.toml` `[env]`, absolute) instead of a path relative to
  where the file sits (`include_str!("../../../configs/…")`,
  `CARGO_MANIFEST_DIR/..`; 37 files of the agent and the watchdog), so a
  module moved to another crate still builds; the repository tests read
  the workspace members from `cargo metadata` (the licence check, the Kani
  proof scan, the lab-vm path-filter scan, the journal-field scan of every
  member and the line guard wherever the daemon installs its subscriber);
  `xtask/tests/path_liveness.rs` fails on a workflow path filter that
  matches no tracked file, a `cargo kani` step whose package or harness is
  gone, a `-p`/feature of CI or the lab scripts that names nothing, a
  file the xtask tests name that does not exist, and a depth-relative path
  in a member; `docs/architecture/module-map.toml` maps every module of
  `agent/src` and `common/src` to its target crate, with the layers, and
  `xtask/tests/module_map.rs` keeps the layer violations from growing (77
  today: nn-core 53, nn-evidence 12, nn-admin 6, nn-linux 3, nn-proto 3);
  `[workspace.lints]` (the `cfg(kani)` declaration) shared by the members;
  `mk-tarball.sh` drops the unshipped SBOMs to depth 3. `lab-vm.yml` also
  starts on `fuzz/**` (the agent's seed test reads it; the old scan missed
  the `../fuzz` path). The eBPF object and the golden files are
  byte-identical to `main`'s, so are the watchdog and the scanner; the
  agent and nn-admin differ only in source line numbers (panic locations,
  log callsites) of the seven files whose embeds took more lines: same
  size, same `.text`.
- Wave 4 restructure, R01 — scaffolding (lab PR 239): the crates of the
  layered layout, empty, in `crates/`: nn-parse, nn-model, nn-proto,
  nn-evidence, nn-core (the pure ones), nn-linux and nn-admin — workspace
  fields and lints, `#![forbid(unsafe_code)]` but in nn-linux, members and
  `[workspace.dependencies]`; nothing depends on them yet. The layer gate
  `xtask/tests/workspace_layers.rs` holds the workspace to
  `docs/architecture/module-map.toml`: every dependency between members is
  one the layers allow (normal, build or dev), no cycle, the pure crates
  reach no OS interface (libc, nix, aya, procfs, tokio; `std::os`,
  `cfg(target_os)`), crate roots forbid `unsafe` where the map says, every
  member inherits the workspace lints. The new CI job `portable-core`
  checks the pure crates for aarch64 Linux, Windows and macOS (x86_64 and
  aarch64). The x86-64-v2 rustflags are the x86_64 Linux target's
  (`[target.x86_64-unknown-linux-gnu]`, a string so that
  `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS` still replaces them),
  no longer every target's: with `[build]`, an aarch64 build got
  `target-cpu=x86-64-v2` and a `neon` ABI warning. `lab-vm.yml` starts on
  `crates/**`. The shipped binaries, the eBPF object and the packages are
  the same as R00's.
- Wave 4 restructure, R03 — nn-proto (lab PR 240; before R02, so that
  nn-model, which depends on `common`, does not inherit its Unix-only
  `atomic_file`): `common`'s admin protocol (`wire::admin_protocol`),
  signed payloads (`wire::admin_signed_payload`), quorum (its Kani proof
  with it), shutdown marker and watchdog hold moved unchanged (`git mv`)
  to `crates/nn-proto`, with their dependencies and the `debug-trigger`
  feature, which the agent now forwards there (CI's wire-discriminant step
  and `kani.yml` run on `-p nn-proto`); `atomic_file` and `sd_notify` to
  `northnarrow-antitamper-bpf`, the Linux base of the agent and the
  watchdog. `common` cannot re-export them (they depend on it, and cargo
  refuses the cycle): the importers — the agent, the watchdog, the fuzz
  targets `admin_frame` and `shutdown_marker` — name the new crates, a
  path rewrite, and the moved files compile through `pub(crate)` shims at
  nn-proto's root (removed in R17). A new test pins five admin frames and
  a v1 envelope byte for byte as `main` encoded them (signed payloads and
  `PostureKind` inside); it passes before and after the move. The ratchet
  scan counts a reference to a crate of `crates/` by its name, so the
  nn-evidence → nn-proto arc of `verify_lines` and `canary::chain_lines`
  still counts: 77. The eBPF object is byte-identical to `main`'s; its
  stamp changes with `common`'s sources.
- Wave 4 restructure, R02 — nn-model and nn-parse (lab PR 240): `common`'s
  event model (`model.rs` → `crates/nn-model/src/event.rs`, its items at
  nn-model's root as they were at `common`'s), `posture_types`, `netaddr`
  and `log_escape` moved unchanged to nn-model; the std types of
  `common::wire` (`FimEvent`, `FileAttrChange`, `FileCapability`, `FimOp`,
  `FimOpDecodeError`, `TlsFingerprint`, `NetFlowEvent`, `FlowPhase`,
  `NetListenerEvent`) and their tests cut, as they were, into
  `nn_model::telemetry`; `dns_qname` and its Kani proofs to
  `crates/nn-parse` (`kani.yml`: `-p nn-parse`). nn-proto's one dependency
  in the repository is now nn-model. `common` is the kernel↔userland ABI
  (raw layouts and their name tables, BTF offsets, uapi constants, drop
  and fail-open slots, the exploit guard's model) and the exec
  quarantine's scanner protocol; it no longer depends on `serde_json`, and
  the watchdog and the fuzz crate no longer depend on it. The importers
  name nn-model and nn-parse (a path rewrite, `use` groups split by
  crate); `journal_fields`' source scan looks for
  `nn_model::log_escape::Escaped`. nn-model and nn-proto now hold code,
  and `portable-core` checks them for aarch64 Linux, Windows and macOS
  (they pass: `common` has no Unix-only module left). The ratchet stays at
  77: no reference it counts was to or from a moved module but the two
  nn-evidence → `admin_protocol` ones, which remain. Identity of the two
  steps against `main` 2e1438f (same path, the release job's flags): the
  eBPF object is byte-identical, its stamp's source hash moves with
  `common`'s sources; the tarball's 72 entries and the .deb's 79 paths and
  modes are the same; the golden replay and its files are unchanged, and
  the test list is `main`'s plus the frame pin. The binaries are not
  byte-identical, and cannot be after a move between crates: a crate's
  identity seeds symbol names and `TypeId`s, and the fat-LTO module is
  composed anew — `main` rebuilt with one unused optional dependency added
  to `common` already changes the scanner's layout and 2, 16 and 17
  functions of the watchdog, nn-admin and the agent. Function by function
  (names mapped, addresses dropped) 503 of 504, 2,429 of 2,468, 3,210 of
  3,330 and 7,217 of 7,408 are the same code, the rest LLVM's choices
  (inlining, constant propagation, which of identical bodies is kept,
  registers, `TypeId` constants); the text of `.rodata` differs only in
  the moved files' paths (panic locations), log-callsite line numbers and
  the stamp hash. nn-admin's `--events` help still says `common::Event`,
  so that no output changes.
- Wave 4 restructure, R06 — nn-parse (lab PR 242): the agent's TLS
  ClientHello parser (`net/tls_parser.rs` → `crates/nn-parse/src/tls.rs`,
  `git mv`, with its tests, the `crypto_vectors` JA3 pin and its Kani
  proof) and `net/dns_cache`'s reply parser (`parse_a_records`,
  `parse_aaaa_records` and the bounded walk, cut verbatim with their tests
  into `crates/nn-parse/src/dns_records.rs`) moved to nn-parse, which now
  holds every parser of the plan's §2.4 and takes md-5, sha2 and hex at
  the agent's versions and features. The cache and its state stay in the
  agent. Two lines of the parser changed: `x % 2 != 0` became
  `!x.is_multiple_of(2)` (the same for the divisor 2), which the
  workspace's clippy asks of nn-parse (the agent's SUP-015 exception kept
  the lint off there). The agent re-exports both at their old paths
  (`net::tls_parser`, `net::dns_cache::{parse_a_records,
  parse_aaaa_records}`), so the fuzz targets and seeds are unchanged (the
  shims go in R17). Pins added first, on `main`: the `tls_client_hello`
  seeds parse to the same fields, SNI, ALPN, JA3 input, JA3 MD5 and JA4;
  the `dns_records` seeds and regression to the same answers; a hostile
  corpus of each (every prefix and xorshift mutants: 6,559 ClientHello and
  4,354 DNS inputs) to the same outcome counts and the same SHA-256 over
  every rendering. They moved with the code and pass there unchanged.
  `kani.yml` proves the TLS cursor on `-p nn-parse` (path filter
  `crates/nn-parse/src/tls.rs`), without the agent's
  `--ignore-global-asm`. The ratchet stays at 77: the moved code named no
  module of the agent. Identity against `main` c7bb346 (same path, the
  release job's flags): the eBPF object and its stamp are byte-identical
  (`common` is untouched), so is the scanner; the tarball's 72 entries and
  the .deb's 79 paths and modes are the same; the golden replay, the 19
  `crypto_vectors` tests and the test list (3,006, the 48 moved tests
  found by name) are unchanged. No shipped binary links the moved parsers
  (nothing feeds them yet: `TLS_FINGERPRINT_PRODUCER` is false, the DNS
  parser has no observer). The others differ as nn-parse's new
  dependencies make them: `main` rebuilt with md-5, sha2 and hex added to
  nn-parse, no source changed, gives a watchdog byte-identical to this
  lot's (2 of 2,469 functions differ from `main`'s, both `TypeId`
  constants) and changes 11 functions of nn-admin and 24 of the agent the
  same way (`TypeId`s, which of identical bodies keeps its name); the move
  itself changes 2 more of nn-admin and 3 of the agent and keeps
  `RawVec<&[u8]>::grow_one` out of line: the growth of `Vec<&[u8]>`, which
  the parser's `alpn_values` shared with `RollbackFloor::scan` before.
  `.rodata` holds the same text.
- Wave 4 restructure, R04a/R04b — the evidence chain's ties to the agent
  cut, no file moved (lab PR 241): a test pins the signed chains' format
  first (`agent/tests/chain_format_pin.rs`: fixtures written by `main`
  c7bb346's code — audit rows, a rotating log with archives and manifest,
  a head anchor — verify in full, and this code writes `main`'s bytes for
  the same inputs). Then: the identity types the audit chain attests
  (`AgentIdentity`, `IdentitySource`) and the `integrity_drift` op are
  `audit`'s; the boot rows take the build facts by value (`AgentBuild`:
  version, features, BPF guard mode, from the new `build_info`, which
  holds `build_features` and `LAB_FEATURES`); the agent's signing key and
  its files leave for the new `keys` (plan: "AgentSigningKey si separa dal
  formato"), the writers sign through `chain_host::ChainSigner`; the
  agent's own list of chains (`ChainPaths`, the canary chains' checks,
  the anchoring and boot-verify tasks) leaves `chain_anchor` for the new
  `chains`; the build-time assertions holding the readers' line caps to
  the admin frame size (`MAX_FRAME_BODY`) go to `admin_socket`, which
  sees both crates (the two nn-evidence → nn-proto arcs); the chains'
  Linux file operations (`O_NOFOLLOW | O_NONBLOCK` opens, file and
  directory modes, `renameat2(RENAME_NOREPLACE)`, `pwrite`, the
  directory anchor) go behind `chain_host::ChainHost`, implemented by
  `chain_host_linux::LinuxHost` with the same calls, reached through the
  writers' key type and named by the readers (`boot_check::<H>`); the
  audit log's boot preflight (`access(2)`) leaves `audit` for
  `audit_preflight`; the chain tests run on a portable host, what is
  Linux about the chains is tested on the agent's; the detection log's
  records leave `detection_store` for `detection_payload` (mapped to
  nn-evidence); the core modules name the integrity op through `audit`;
  the open sensor's path text (cut and unread marks, an exact path, an
  unplaced path's device, mountinfo's escapes) leaves `sensors` for
  `path_text` (R04b).
- Wave 4 restructure, R05 — nn-evidence (lab PR 241): the agent's
  `chainlog`, `audit`, `chain_anchor`, `chain_tail`, `verify_lines`,
  `chain_host` and `canary::chain_lines` moved to `crates/nn-evidence`
  (`git mv`, 99-100 %), which is pure: no libc, no `std::os`,
  `#![forbid(unsafe_code)]`, checked by `portable-core` on the five
  targets. The agent keeps every path as a shim without a file (`lib.rs`,
  `canary/mod.rs`; removed in R17), the writers aliased with the agent's
  key as default, so callers, tests, fuzz targets and examples are
  unchanged; the ratchet learns shims (`[shims.agent]`). `anchored`
  stays in the agent (nn-linux): it is the Linux host's anchor. Also:
  `common::execq` (the exec quarantine's scanner protocol, lab PR 240's
  open item) moved to `nn_proto::execq` (the importers rewritten, the
  scanner depends on nn-proto, `common` drops postcard and hex), and
  `nn-admin policy test --events` names `nn_model::Event`. The ratchet
  goes from 77 to 54: nn-evidence 12 → 0, nn-core 53 → 40, nn-admin
  6 → 8 (its `chain verify` builds the agent's chain list, which names
  payloads of nn-linux modules), nn-linux 3, nn-proto 3. Identity
  against `main` c7bb346: the eBPF object is byte-identical (sha256
  2cfdde83…), its stamp's source hash moves with `common`; the golden
  replay, the wire pins (`encoded_frames_are_pinned`), the crypto vectors
  and the chain format pin are unchanged; the tarball's 72 entries and
  the .deb's 79 paths and modes are the same. The binaries are not
  byte-identical (a crate's identity seeds symbols and `TypeId`s, and
  rustc instantiates a generic function in each crate that uses it in a
  release build): function by function, names mapped and addresses
  dropped, the scanner is 478 of 479 the same (the `execq` decoder of
  its hash list), the watchdog 2,242 of 2,244 (two `TypeId` users),
  nn-admin 2,980 of 3,131, the agent 6,639 of 6,893; the rest is inlining
  at the new crate boundary, register allocation, `TypeId` constants and
  generic code made twice (the agent's `.text` +2.5 %, nn-admin's +2.5 %:
  serde_json's deserializers of the audit row, chrono's formatting,
  base64 — one copy per crate). Logging: the moved modules' events carry
  `nn_evidence::…` as their target, which the journal line does not show
  (`with_target(false)`); a `RUST_LOG` filter naming the agent's module
  paths no longer selects them.
- Wave 4 restructure, R07 — nn-core, part 1: the content lists (lab PR
  247): the generic `.v1` + `.local` list loader (`config/overlay.rs`), the
  FIM watched paths (`fim/paths_config.rs`), the credential canary renderer
  (`canary/templates.rs`) and the COMBAT management carve-out
  (`anti_tamper/combat_allow.rs`) moved to `crates/nn-core` (`git mv`,
  94–99 %), with the part of `config::overlay_auth` the loaders take
  (`Verified`, `content_sha256`, `read_overlay`, `ALLOW_UNSIGNED_ENV`,
  `MAX_OVERLAY_BYTES`, cut verbatim); nn-core keeps the agent's module paths
  (`nn_core::config::overlay`, …). nn-core stays pure: the open the content
  code made itself (`O_NOFOLLOW | O_NONBLOCK`, an `ELOOP` refused as a
  symbolic link — an overlay, a shipped `.v1`, an operator template) is the
  new `content_host::ContentHost`'s, implemented for the agent's
  `LinuxHost` by `content_host_linux` with the same flags, and the deploy's
  seed is still drawn from the OS RNG in the agent (`new_content_seed`).
  The agent keeps every path as a shim in the parent's `mod.rs` (removed in
  R17), the loaders that read a file bound there to `LinuxHost` under their
  names and signatures, so callers, tests, `fuzz_api` and the fuzz targets
  are unchanged. On the way: `overlay_auth`'s install half (`store`,
  `inode_key`: the atomic replace and inode protection of `config overlay
  set`) to `config::overlay_install`; the overlay check names the exec
  profile in `execpol::policy`; `net status`'s inactive-rules report from
  the blocklist to `net::blind_spots` (it reads the resolver's
  configuration). The ratchet goes from 54 to 52 (nn-core 40 → 38). Not
  moved, and why: the comm allowlists and the canary readers judge on
  `posture::lineage` (the allowlist also holds a kill through
  `decision::response_policy`), `escalation_allow` and `mass_write_overlay`
  are in `posture/`, the blocklist's loaders are called by the decision
  replay without a host (R08); the overlay gate verifies through
  `anti_tamper::admin_auth` and the rollback floor reads the agent's key,
  which are not below nn-core yet (§4.1 rule 3). Identity against `main`
  9de1923, same path, the release job's flags: the eBPF object (a clean
  rebuild of `main`'s) and its stamp are byte-identical (sha256 42afd5b6…
  at that path; stamp source c0365736…); the scanner and the watchdog are
  byte-identical, stripped and not; the tarball's 72 entries and the .deb's
  79 paths and modes are the same; the golden replays, the wire and chain
  format pins, the crypto vectors, the parser pins and the overlay-v1
  fixture pass unchanged; the test list is `main`'s (3,043 names; 44 now in
  nn-core, 9 moved within the agent). The agent (14,863,200 → 14,876,736
  bytes) and nn-admin (4,022,024 → 4,029,320) are not byte-identical, and
  cannot be after a move between crates: function by function, names mapped
  and addresses dropped, 7,555 of the agent's 7,614 functions and 3,441 of
  nn-admin's 3,463 are the same code; a control (`main` with the agent
  depending on nn-core and nn-core on its new crates, no source moved)
  already changes 14 and 6 of them (clap's `TypeId`s of the agent's enums,
  which of identical bodies keeps its name); the moves add generic code
  made a second time in nn-core (anyhow's message errors, `RawVec` growth,
  hex, base64: `.text` +0.14 %), inlining and register choices at the new
  crate boundary, and calls to folded bodies under another name. `.rodata`
  holds the same text but the moved files' paths and the callsite line
  numbers of the moved and edited files; the moved modules' tracing target
  is `nn_core::…` (not printed: `with_target(false)`).
- Wave 4 restructure, R08a — nn-core, part 2a: the posture, its lineage,
  the correlation buffer and the detection budget (lab PR 250). Moved to
  `crates/nn-core` (`git mv`, 84–100 %): the posture's state machine, its
  triggers, the COMBAT entry and the clock, the corroboration ledger, the
  state and the transitions, the lineage tracker, the stack exemption, the
  two operator overlays (`escalation_allow`, `mass_write_overlay`), the
  canary readers (they judge on the lineage), the correlation buffer and
  the detection budget; the open sensor's path text (`path_text`) to
  `crates/nn-model` first, as the posture reads it. nn-core stays pure:
  what the posture read from its host itself — the process table (`exe`,
  `status`, `stat`, `cgroup`, `loginuid`, `cmdline`, `mountinfo`,
  `ns/mnt`), the host's `/etc/subuid` and `/etc/passwd`, a directory's
  owner, the time suspended (`CLOCK_BOOTTIME` − `CLOCK_MONOTONIC`, read by
  `for_host`'s live checks), `CLOCK_MONOTONIC` and the clock tick — is the
  new `posture::host::PostureHost`'s, and what it consults in the agent's
  other modules — the rule engine's shapes the triggers share with the
  rules (NN-L-FIM-024's bait tamper, NN-L-EPG-001/002, R020's reverse
  shell, the staging directories), the per-rule policy, the
  trusted-installer window, the ransomware and security-tool judges, the
  unlock token — is `posture::host::PostureAgent`'s; both are implemented
  for the agent's `LinuxHost` by `posture_host_linux` with the calls the
  posture made, and the posture's types take the host as a type
  parameter. The budget's reporter task (tokio, the agent's audit log and
  detection sink) stays in the agent (`detection_report`). The agent keeps
  every path as a shim (removed in R17): `lib.rs`, `canary/mod.rs` and a
  new `posture.rs`, with the machine, the detector, the tracker and the
  exemption as aliases on `LinuxHost`; callers, `main.rs`, the admin
  socket, the ladder, the rules, the tests, the replays, the examples and
  the fuzz targets are unchanged. 252 tests moved with their code and run
  on a portable test host; the cross-module tests and the golden replay
  stay in the agent and read nn-core's test helpers through a
  dev-dependency feature (`test-util`; the legacy boolean release stays
  `cfg(test)`). The ratchet goes from 52 to 50 (nn-core 38 → 36). Not
  moved: the comm allowlists (`Judgement::apply`, which the rules call,
  holds a kill through the engine's response policy: R08b), the
  blocklists and the decision replay (R08b), the overlay gate and the
  rollback floor (after R04b and R09a). Identity against `main` 9e33fad,
  same path, the release job's flags: the eBPF object and its stamp are
  byte-identical (sha256 a4f7006f… at that path; stamp source
  c0365736…); the scanner is byte-identical; the watchdog (2,336,920 →
  2,337,080 bytes) has every one of `main`'s 2,469 functions the same
  code and one more copy of a `RawVec` growth body `main` has twice, which
  `path_text`'s move into nn-model alone gives (that commit builds the
  same watchdog byte for byte); the tarball's 72 entries and the .deb's 79
  paths and modes are the same; the golden replays (five runs), the wire
  and chain format pins, the crypto vectors, the parser pins and the
  overlay-v1 fixture pass unchanged; the test list is `main`'s (3,078
  names: 252 now in nn-core, R020's trigger test in the agent's
  `posture::tests`) and three tests of the Linux host. The agent
  (14,901,048 → 14,940,328 bytes) and nn-admin (4,029,280 → 4,029,840)
  are not byte-identical: function by function, names mapped and
  addresses dropped, 7,536 of the agent's 7,653 functions and 3,440 of
  nn-admin's 3,478 are the same code; a control (`main` with nn-core's new
  dependencies, no source moved) already changes 21 and 6 (clap's
  `TypeId`s, which of identical bodies keeps its name); the move adds
  inlining and register choices at the new crate boundary, the machine's
  `observe` kept out of `process_event` (+28,039 / −24,512 bytes), and
  the lineage's methods made in both the agent's library and its binary
  once generic (`.text` +35,376 bytes, +0.49 %). `.rodata` holds the same
  text but the moved files' paths, the callsite line numbers and the
  reporter's path; the moved modules' tracing target is `nn_core::…` (not
  printed: `with_target(false)`).
- Wave 4 restructure, R08b — nn-core, part 2b: the decision engine (lab
  PR 251). Moved to `crates/nn-core` (`git mv`, 65–100 %, most over
  85 %): the decision engine — the rules, the multi-match combination and
  its legacy ceiling, the signed per-rule policy and the response switches
  (lab PR 236), the offline replay that the golden replay and `nn-admin
  policy test` share, the rule catalogue's table, the ATT&CK mapping, the
  flow ledger, the chain rules' correlation store and ancestry tree — with
  the state its rules read: the comm allowlists, the FIM rules, the
  operator's blocklists, the DNS cache's state, the flow tracker, the
  netflow limiter, the host's resolvers, the ransomware tracker, the
  security-tool detector, the drift's classification and the canary
  detector (with the network canaries' addresses); the parts of a
  detection record the engine names (`Sensor`, `MitreAttack`,
  `Principal`) to `crates/nn-evidence`, the bait table and the
  trusted-installer window's vocabulary to nn-core first. nn-core stays
  pure: what the engine did on its host itself — `rpm -qf` through
  `trusted_bin` and the dpkg lists inside tokio's `block_in_place`, the
  host's view of a path (`/proc/1/root`), `/proc` for the ancestry tree
  and the per-rule policy's exemption facts, the files' samples, the
  trusted-installer window, the kernel's `DEFENDER_PIDS`, tokio's `Notify`
  of the DNS pump and of the flow tracker, the canary registry and access
  log (signed chains), `getifaddrs`, `stat(2)` — is the new
  `decision::host::DecisionHost`'s and `canary::host::CanaryHost`'s,
  implemented for the agent's `LinuxHost` by `decision_host_linux` and
  `canary_host_linux` with the calls the code made; the exemption facts
  (`ProcFacts`), the files' sampler (`FsSampler`), the pump's ingest
  (`net::dns_ingest`) and `stat_inode_key` stay with that host, behind the
  engine's traits. The posture reads the engine's shapes and per-rule
  policy itself (`PostureAgent` drops them). The agent keeps every path
  as a shim (removed in R17): `decision.rs`, `impact.rs`, `impair.rs` and
  inline modules for the comm allowlist, the limiter, the DNS cache, the
  flow tracker and the canary detector, with the engine, the stores, the
  trackers and the detectors as aliases on `LinuxHost`; callers are
  unchanged but for three list loaders in `main.rs` and the posture's
  golden replay, which name the host. 699 tests moved with their code and
  run on the portable test host; the tests that wire the agent's other
  modules stay in the agent (`decision/host_tests.rs`,
  `impact/host_tests.rs`, `impair/host_tests.rs`,
  `canary/detector_tests.rs`), with the golden replay, the validation
  registry and the catalogue's renderer; the rule catalogue and the
  validation matrix cite the moved tests at their new paths
  (`ATTACK_COVERAGE.md` and the Navigator layer unchanged). The ratchet
  goes from 50 to 33 (nn-core 36 → 19). Left for R08c: the COMBAT
  ladder's policy and traits, the response types and the executor's
  policy, the contract and bus skeletons. Identity against `main`
  55f0e97, same path, the release job's flags: the eBPF object and its
  stamp are byte-identical (sha256 7b9fa6d2… at that path; stamp source
  c0365736…); the scanner and the watchdog are byte-identical, stripped
  and unstripped; the tarball's 72 entries and the .deb's 79 paths and
  modes are the same; `posture_demo` prints the same lines; `nn-admin
  policy test` on the golden cases under four policies, with the shipped
  lists and without, as a table and as JSON, gives the same 402 outputs;
  the golden replays (five runs), the wire and chain format pins, the
  crypto vectors, the parser pins, the overlay-v1 fixture and the
  per-rule policy's format pass unchanged; the test list is `main`'s
  (3,081 names, 699 now in nn-core). The agent (14,939,576 → 15,035,960
  bytes) and nn-admin (4,029,840 → 4,086,576) are not byte-identical:
  function by function, names mapped and addresses dropped, 7,500 of the
  agent's 7,684 functions and 3,364 of nn-admin's 3,483 are the same
  code; a control (`main` with nn-core's new dependencies, no source
  moved) already changes 12 and 7 (clap's `TypeId`s, which of identical
  bodies keeps its name); the move adds inlining and register choices at
  the new crate boundary, the seams' functions, and the engine's code
  made and inlined in the agent's crates now that it is generic over the
  host (`.text` +83,104 bytes, +1.14 %; nn-admin +44,224, +1.36 %).
  `.rodata` holds the same text but the moved and new files' paths, the
  callsite names of the moved and edited files, the catalogue's cited
  test paths (compiled in, never printed) and literals grouped otherwise;
  the moved modules' tracing target is `nn_core::…` (not printed:
  `with_target(false)`).
- Wave 4 restructure, R08c — nn-core, part 2c: the COMBAT ladder and the
  executor's policy (lab PR 252). Moved to `crates/nn-core` (`git mv`,
  90–98 %): the COMBAT ladder — its three stages and their state machine,
  the jump-ahead, the attribution and its cap, the isolation gate, the
  worker and its queue, the stand-down — with its signed evidence
  (`AuditEvidence`, now over an audit log of any key), the offenders'
  identity (lab PR 245) and its tests; the executor's configuration and
  policy (`response::config`: the detect-only gate and the variables that
  switch it on, the quarantine's cap, the cgroup and nftables names). Cut
  to nn-core from the agent's files, verbatim: the traits of what the
  ladder drives and the outcomes they report (`CombatActuator`,
  `SoftBlock`, `NeutralizeReport`, `IsolateOutcome`; `ProtectedProcs`,
  `ProtectedReason`, `NoProtectedProcs`), the record of a stale COMBAT
  chain found at start (`StaleChain`, its signed entry, `attest`), and
  first the isolation's read-back vocabulary (`Family`, `FamilyOutcome`,
  `IsolationReport`). nn-core stays pure: the ladder held the agent's
  capture of a process (a pidfd and its start, `ProcRef`), now its host's
  (`combat::host::CombatHost` and `Capture`, implemented for `LinuxHost`
  by `combat_host_linux` with `ProcRef`'s own calls). What is Linux stays
  in the agent for nn-linux (R09): the production actuator
  (`SystemActuator`: the executor's kill, quarantine and per-PID egress
  block, the isolator, `/proc`), the production host-critical guard
  (`SystemProtectedProcs`: the live `/proc`), the stale chain's unsigned
  compatibility line, the executor and its actions. The posture names the
  engine's ransomware and security-tool judges itself (its machine and
  triggers take `DecisionHost`); `PostureAgent` keeps the
  trusted-installer window and the unlock token (R04b). The skeletons the
  priority bus (R12) and the signed sensor contract (R13) are built on,
  types only: `nn_model::{EventClass, ProcessKey}`, `nn_core::bus`
  (priorities, the envelope, the loss stages and counters) and
  `nn_core::contract` (a class's contract, its synchronous verdict and
  failure mode, truncations, a source's state). The agent keeps every
  path as a shim (removed in R17): a new `combat.rs`, with the ladder and
  its neutralize hook as aliases on `LinuxHost`, the evidence on the
  agent's key and `ProcRef` as the host's capture, and `response/mod.rs`;
  callers are unchanged but for the actuators of the posture's golden
  replay and of the ladder's host tests, which implement the trait on
  `LinuxHost`. 39 tests moved with their code and run on the portable test
  host (nn-core 995 → 1,034); the 11 that wire the agent's key, audit log,
  posture, actuator or a real process stay in the agent
  (`combat/host_tests.rs`, `combat/evidence_tests.rs`), and the Linux
  host's capture has a test of its own. The ratchet goes from 33 to 29
  (nn-core 19 → 15). Identity against `main` 3a1ee3e, same path, the
  release job's flags: the eBPF object and its stamp are byte-identical
  (sha256 5eab9218… at that path; stamp source c0365736…); the scanner and
  the watchdog are byte-identical, stripped and unstripped (nn-model's new
  types change nothing in it); the tarball's 72 entries and the .deb's 79
  paths and modes are the same; `posture_demo` prints the same lines;
  `nn-admin policy test` gives the same 402 outputs; the golden replays
  (five runs), the wire and chain format pins, the crypto vectors, the
  parser pins, the overlay-v1 fixture and the per-rule policy's format
  pass unchanged; the test list is `main`'s (3,081 names, 11 at a new path
  in the agent) and the capture's test. nn-admin keeps its size (4,086,576
  bytes) and is not byte-identical: function by function, names mapped and
  addresses dropped, 3,526 of its 3,527 functions are the same code
  (NN-L-EVA's `evaluate` no longer inlines the security-tool assessment)
  and its `.rodata` holds the same text. The agent (15,036,712 → 14,998,040 bytes)
  has 7,673 of its 7,744 functions the same code; no manifest changed, so
  the rest is the code's: the assessment kept out of line, called by the
  rule and the posture's triggers (`.text` −37,920 bytes, −0.52 %: the
  rule −15,172, the posture's `observe` −12,468 without the ransomware
  judge inlined), inlining and register choices where the moved code is
  instantiated now, and std's channel code of the ladder's queue and of
  the copy-on-write guard inlined otherwise. `.rodata` holds the same text
  but the callsite names of the moved and edited files, the stale chain
  record's path and tracing target, and literals grouped otherwise.
- Wave 4 restructure, R09a — nn-linux, part 1: the actuators, the
  self-defence, the agent's key and its Linux host (lab PR 253). Moved to
  `crates/nn-linux` (`git mv`, 98–100 %): the executor and its actions
  (`response`: kill, quarantine and its vault, the per-PID egress block,
  the throttle, the containment and its release, the capability
  preflight, `ProcRef`), the COMBAT ladder's production actuator, guard
  and stale chain's compatibility line (`combat::{actuator, protected,
  reconcile}`), the self-defence (`anti_tamper`: the LSM deny hooks and
  their kernel maps, the BPF guard, the BTF revalidation, the fail-open
  counters, the network isolator, the trusted-installer window, the
  admin key set with its challenge and its `UnlockToken`), the agent's
  signing key (`keys`), and the utilities they stand on (`agent_id`,
  `anchored`, `async_fd`, `atomic_file`, `bounded_cmd`, `fs_type`,
  `os_rng`, `runtime`, `trusted_bin`). The key's chains are written on
  the agent's `LinuxHost`, so the host moved with it, and the
  implementations of nn-core's and nn-evidence's host traits on it with
  the host (a trait of another crate on a type of another crate is
  implemented in neither): the chains', the content lists', the
  posture's, the decision engine's, the canary detector's and the
  ladder's, with what they name — the canary registry, its access log,
  this host's addresses and the read-forward set (R09b's "store dei
  canary" by the plan), the sampler of the host's files, the DNS pump's
  ingest with the cache carrying it, the security tools' kernel map
  (`impair::DefenderMap`, cut). `admin_auth` moved whole with
  `anti_tamper`: its token's mint is `pub(in crate::anti_tamper)` beside
  the isolator it unlocks, and stays that narrow; its role keywords went
  to nn-proto's `admin_quorum` first, its verification is R04b's still.
  Cut to nn-linux first: `self_integrity`'s op and jitter,
  `fim::attach`'s device number and inode key; the four items the
  moved code names of R09b's and R09c's modules. Seam: the network
  isolator holds the agent's signed-overlay gate through nn-core's
  `config::overlay_auth::Vouch` (the gate and the rollback floor stay in
  the agent: the plan sends them to nn-core with the content, after
  R04b). The tests that read the agent's own parts were cut into it
  first (`agent_id`'s scan of `main.rs`, the content host's three, the
  isolator's two with the gate). The agent keeps every path as a shim
  (removed in R17); callers, tests, replays, examples and the fuzz
  targets are unchanged. nn-linux forwards `debug-trigger` (the BPF
  guard observes in such a build, as before) and keeps its tests' doors
  behind `test-util`, a dev-dependency feature (no build of the binaries
  has it). `btf-matrix.yml`'s path filter, xtask's `lab_scripts.rs` and
  `path_liveness.rs` follow `anti_tamper`. The ratchet goes from 29 to
  26 (nn-proto 3 → 0: `admin_auth.rs` left the scanned tree with
  `anti_tamper`; its three references are nn-linux's own now, not cut).
  Identity against `main` 0e89772, same path,
  the release job's flags: the eBPF object is byte-identical (sha256
  a568d328… at that path), its stamp's source hash c0365736… →
  235e2fed… (a test and a comment of `common`: `bpf_cmd`'s scan for a
  second copy of a BPF command number reads `crates/` too, as the BPF
  rules and the self-defence's wrappers left the directories it listed;
  the agent embeds that hash); the scanner and the watchdog are byte-identical,
  stripped and unstripped; the tarball's 72 entries and the .deb's 79
  paths and modes are the same, the agent's SBOM lists nn-linux;
  `posture_demo` prints the same lines; `nn-admin policy test` on lab PR
  251's samples gives the same 402 outputs; the golden replays (five
  runs), the wire, chain and crypto pins, the parser pins, the overlay-v1
  fixture and the per-rule policy's format pass unchanged; the test list
  is `main`'s (3,082 names, 438 now nn-linux's, 6 at a new path in the
  agent). The agent (14,998,040 → 15,192,208 bytes) and nn-admin
  (4,086,576 → 4,129,480) are not byte-identical: function by function,
  names mapped and addresses dropped, 7,550 of the agent's 7,739
  functions and 3,476 of nn-admin's 3,527 are the same code; a control
  (`main` with nn-linux's dependencies, no source moved) already changes
  19 and 6 (clap's `TypeId`s, which of identical bodies keeps its name);
  from the control, the move adds a second copy of generic code
  instantiated in nn-linux as in the agent (the extra copies of an
  instantiation go from 736 to 953 in the agent, 360 to 434 in nn-admin:
  serde_json's deserializers and float parsers, anyhow's errors,
  tracing's field values, aya's error formatting, the audit log's
  `append` on the agent's key), inlining decisions at the new crate
  boundary (the canary stores' chain readers kept out of line, the row
  parsers inlined into them) and the gate's call through `Vouch`'s
  vtable: `.text` +157,632 bytes in the agent (+2.15 %), +31,808 in
  nn-admin (+0.97 %). `.rodata` holds the same text but the moved files'
  paths and the callsite names of the moved and edited files, the gate's
  `Debug` strings (its vtable keeps them), a panic of serde_json's map
  serializer no longer reachable where it is inlined, and literals
  grouped otherwise.
- Wave 4 restructure, R09b — nn-linux, part 2: the sensors, the eBPF
  object's embed, file integrity monitoring and the network drain (lab
  PR 254). Moved to `crates/nn-linux` (`git mv`, 96–100 %): the sensors
  (`sensors/*`: the embedded object and its boot preflight, the single
  loader that attaches every program and pumps every ring, the exec,
  file-open, DNS, connect-deny and exploit-guard sensors, the ring drops
  and the rejected records), the build script that embeds the object
  and refuses a stale one (`build.rs`, 97 %: it finds the repository
  through `NN_REPO_ROOT` now, ebpf-guard is nn-linux's build-dependency),
  file integrity monitoring whole (`fim/*`: the observers' attach, the
  drain and its drift log, the baseline, the honeypot baits, the
  recompute, the watched paths' loader; `attach.rs` onto R09a's cut of
  it), the network drain and the blind spots it reports
  (`net::{drain, blind_spots}`), and the decoys' path policy
  (`canary::path_policy`). The DNS record's decode left nn-model for the
  DNS sensor (`sensors::dns_sensor::{query_event, nss_query_name}`, the
  `From<&DnsQueryRaw> for Event` and its tests verbatim): it was
  nn-model's one use of nn-parse, which nn-model no longer depends on
  (the watchdog and the scanner, which reached nn-parse and md-5 through
  nn-model only, drop both from their dependency trees and SBOMs). The
  other decodes stay in nn-model: they need only nn-wire and the model,
  whose vocabulary maps ABI bytes nn-core's rules read, and moving them
  would rewrite every pump for no arc removed. Cut to nn-linux first,
  what the sensors name of the agent's `boot`: the typed phases and the
  attach permit (the permit's field is private to its module, so the
  sequence that alone gives it went too), the degradations' registry
  (`boot/degradation.rs`, moved whole) and the sensors' attach points
  the capability manifest lists; and `telemetry_probe::PROBE_DIR`. One
  seam: the loader writes the exec guards' kernel configuration
  (`execq::install`, `execpol::install`, lab PRs 223 and 226) at a fixed
  point of its load, and the guards stay in the agent — the loader is
  `SensorMultiplexer<G: ExecGuards>`, the agent's
  `exec_guards::AgentExecGuards` the block cut verbatim from the load,
  and the agent's `sensors::SensorMultiplexer` the loader on it (an
  alias): the same calls in the same order. The test that reads the
  agent's weakening list was cut into the agent first (`epg_tests.rs`);
  the admin-socket tests' stand-in for the kernel's watched inodes is
  behind nn-linux's `test-util`. The flow tracker's and the rules'
  gate's binding to the Linux host moved with the drain that names them
  (the agent's `net` re-exports them). The agent keeps every path as a
  shim (removed in R17); `main.rs`, the admin socket, the tests, the
  replays, the examples and the fuzz targets are unchanged. CI's
  ebpf-build runs the embed's map-type test where it lives
  (`-p nn-linux`; filtered on the agent it would have matched nothing
  and passed); path_liveness no longer exempts `agent/build.rs`. The
  staleness guard, proven end to end on `main` and on the lot's tree
  (a fresh object embeds; a stale closure, `common/` or `agent-ebpf/`
  edited, refuses "STALE eBPF OBJECT"; other bytes than the stamped
  ones refuse "DOES NOT MATCH ITS STAMP"; no stamp refuses "UNSTAMPED";
  no object builds the placeholder the boot preflight refuses): the
  same verdicts and the same messages but the script's path in their
  banner line. The ratchet goes from 26 to 22 (nn-linux 3 → 0: the
  sensors' references to `boot` left with them; nn-core 15 → 14: the
  agent's `net/mod.rs` names `LinuxHost` no more).
  Identity against `main` 482a956, both built in one temporary checkout
  (same path), the release job's commands: the eBPF object and its stamp
  are byte-identical (source hash 235e2fed…, `main`'s: `common/` and
  `agent-ebpf/` untouched, so the agent embeds `main`'s build hash).
  Through the moves the scanner and the watchdog stayed byte-identical;
  the decode's move makes them differ: nn-model dropped nn-parse, which
  changes its metadata hash, so the `TypeId`s of its types and the
  symbols' order — function by function the scanner's 504 are the same
  code and the watchdog's 2,468 of 2,470 (the two differ by the `TypeId`
  constants of nn-model's types), the stripped `.text` ±16 bytes of
  alignment; their SBOMs drop nn-parse and md-5. The tarball's 72
  entries and the .deb's 79 paths and modes are the same; `posture_demo`
  prints the same lines; `nn-admin policy test` on lab PR 251's samples
  gives the same 402 outputs; the golden replays (five runs), the wire,
  chain and crypto pins, the parser pins, the overlay-v1 fixture and the
  per-rule policy's format pass unchanged; the test list is `main`'s
  (3,082 names: 220 now nn-linux's, 7 at a new path — the weakening test
  in the agent, the DNS decode's six in the DNS sensor). The agent
  (15,192,112 → 15,276,256 bytes) and nn-admin (4,129,480 → 4,130,440)
  are not byte-identical: function by function (unstripped, names
  mapped, addresses dropped) 7,705 of the agent's 7,992 functions and
  3,528 of nn-admin's 3,604 are the same code; of the agent's 147 that
  differ, 105 call other callees (inlining at the new crate boundary:
  the loader, the drains, the FIM, generic code instantiated in
  nn-linux), 22 are scheduled or allocated otherwise, 14 differ in
  operands only (10 by clap's and tracing's `TypeId` constants), 5 names
  have several bodies; the unpaired are generic instantiations made in
  the other crate and code inlined on one side only (the exec guards'
  `install` and `fail`, out of line on `main`, inlined into
  `AgentExecGuards::install`): `.text` +81,872 bytes (+1.09 %) in the
  agent, +2,000 in nn-admin. `cargo doc`: 336 warnings, `main` 337.
- Wave 4 restructure, R09c — nn-linux, part 3: the hardening, the
  integrity checks and the systemd integration (lab PR 257). Moved to
  `crates/nn-linux` (`git mv`, 99–100 %): the systemd integration
  (`systemd_state`: what systemd reports the host as, over its private
  socket; `sd_notify`: the agent's `READY=1`), the install manifest's
  boot check (`install_manifest`), the hardening (`host_hardening`: the
  kernel and boot-chain checks of `nn-admin host-check`, the boot's
  warnings and the capability manifest; `process_hardening`: no core
  dump, no readable memory), the telemetry probe (`telemetry_probe`,
  onto R09b's cut of it), the self-integrity watcher (`self_integrity`,
  onto R09a's cut of it), the files around the agent's start and stop
  (`audit_preflight`, the shutdown marker's file I/O,
  `upgrade_rollback`) and the lab builds' probes (`sensor_feasibility`,
  `verifier_check`, behind the features they had, nn-linux's now, which
  the agent forwards). Cut first: the install manifest's test that reads
  the agent's fuzz fixture stays in the agent
  (`install_manifest_tests.rs`); the shipped COMBAT defaults' lookup
  (`shipped_default`) sits beside the rulesets it returns, in nn-linux's
  `anti_tamper::network_isolate` (the agent's overlay gate re-exports
  it). One seam: the watcher holds the agent's signed-overlay gate
  through nn-core's `Vouch` (R09a's, the network isolator's), which
  takes `is_signed` beside `verified`; `self_integrity::spawn` takes the
  `Arc` of any `Vouch`, so `main.rs` is unchanged. `systemd_state`'s
  padding reads `is_multiple_of` (the workspace lints; its callers pass
  4 and 8). The agent keeps every path as a shim (removed in R17);
  `main.rs`, the admin socket, the tests, the replays, the examples and
  the fuzz targets are unchanged; xtask's `operator_docs.rs` and
  `path_liveness.rs` read the checks' new path, `install.sh`'s comments
  name the new paths. The boot's deny self-test, BPF LSM gate, trust
  level and signed manifest stay in the agent (the plan's R11a and R13).
  The ratchet goes from 22 to 21: R09c's modules had no counted arc
  (nn-linux 0), and nn-admin's `detections` names the detections'
  default limit (`DEFAULT_DETECTIONS_LIMIT`, what `limit = 0` means on
  the wire) where it now is, nn-proto's `admin_signed_payload` (nn-admin
  8 → 7). Identity against `main` 8738784, both built in one temporary
  checkout (same path), the release job's commands: the eBPF object and
  its stamp are byte-identical (source hash 235e2fed…, `main`'s), the
  scanner and the watchdog byte-identical, stripped and unstripped; the
  tarball's 72 entries and the .deb's 79 paths and modes are the same;
  `posture_demo` prints the same lines; `nn-admin policy test` on lab PR
  251's samples gives the same 402 outputs; the golden replays (five
  runs), the wire, chain and crypto pins, the parser pins, the
  overlay-v1 fixture and the per-rule policy's format pass unchanged;
  the test list is `main`'s (3,082 names: 89 now nn-linux's, one at a
  new path — the fuzz fixture's test in the agent). The agent
  (15,276,288 → 15,282,760 bytes) and nn-admin (4,130,440 → 4,149,576)
  are not byte-identical: function by function (unstripped, names
  mapped, addresses dropped) 7,856 of the agent's 7,958 functions and
  3,555 of nn-admin's 3,580 are the same code; of the agent's 89 that
  differ, 72 call other callees (inlining at the new crate boundary: the
  watcher, the probe, the overlay read, generic code instantiated in
  nn-linux), 10 are scheduled or allocated otherwise, 5 differ in
  operands only (the watcher's task, whose state holds the gate as a
  `dyn Vouch`, a wider pointer), one name has several bodies; the
  unpaired are generic instantiations made in the other crate, code
  inlined on one side only (`jittered` out of line on `main`; the
  watcher's `collect_round` and the overlay read on `LinuxHost` out of
  line on the tip) and the one new function, the gate's
  `Vouch::is_signed`: `.text` +5,872 bytes (+0.08 %) in the agent,
  +16,848 (+0.51 %) in nn-admin (serde_json's generic code instantiated
  again in nn-linux for the install manifest). `.rodata`: the same text
  but the callsite lines of the edited files. On the lab guest (Ubuntu
  24.04) what the agent hashes and checks at boot gives `main`'s
  verdicts: every boot of the installed agent — the lot's 11, `main`'s
  7, the one `upgrade-check` made from `main` — verified its binaries
  and the embedded object against the install manifest ("checked=5") and
  signed the same capability manifest (the host hardening table
  included); the `tamper-check` cases are `main`'s, case by case (72 of
  75 OK, the same two known gaps and deviation), and so are the
  self-integrity findings over each run, kind by kind — an unsigned
  overlay is drift, a signed one is not (the gate's `is_signed` through
  `Vouch`).
- Wave 4 restructure, R10 — nn-admin: the operator client leaves the
  agent (lab PR 259). Moved to `crates/nn-admin` (`git mv`, 99 %): the
  agent's `admin_cli` (the library half: the Unix-socket transport, the
  signed requests, the readers and verifiers) and the logic of its
  `bin/nn_admin.rs` (clap's dispatcher, the rendering, the exit codes;
  nn-admin's `cli`). The `nn-admin` binary stays in the agent package, a
  shim of three lines that runs nn-admin's `main` on the agent's host
  (`CARGO_BIN_EXE_nn-admin`, the SBOMs, the release are unchanged).
  nn-admin depends on nn-proto, nn-evidence, nn-core and nn-model — not
  on nn-linux and not on the agent: the plan draws it beside nn-linux,
  both below the agent (§2.1), and the module map's rule for it has no
  nn-linux (the decision lab PR 239 left to R10). What it reads of the
  Linux host and of the agent goes through one seam of its own,
  `nn_admin::host::AdminHost`, which the agent implements
  (`admin_host::AgentAdminHost`): the host hardening checks
  (`host-check`, `status`'s summary line), the agent key's files (`audit
  verify`, `chain verify`), the agent's chains and where they lie under
  its state directory (`chain verify`), the overlay gate and its rollback
  floor (`config overlay status`, `policy show`), the loaders' checks of
  an overlay before it is signed (`config overlay set|sign`), the content
  the agent was built with, the offline engine on the Linux host
  (`policy test`); each method is the call the code made before, in the
  same place and order. Cut or moved first, bottom-up: the
  trusted-installer window's ceiling to nn-core's
  `anti_tamper::trusted_installer`; nn-admin's read of the identity file
  (`load_existing`, MAIN-010) from nn-linux's `agent_id` to nn-admin, the
  all-zero rule both reads take to nn-proto's `shutdown_marker`
  (`parse_minted_agent_id`); the OS CSPRNG (`os_rng`) from nn-linux to
  nn-evidence, below both; the overlay signature file and the gate's
  `Decision` to nn-core's `config::overlay_auth`. nn-admin's `--new-roles`
  parse names nn-proto's `admin_quorum`. The 12 tests of `admin_cli` that
  wire the agent's key, chains and loaders, and the 2 of `agent_id` that
  read both identity reads, were cut into the agent first
  (`admin_cli_tests.rs`, `agent_id_tests.rs`). `read_priv_key`'s owner
  check reads the effective uid through rustix's safe `geteuid` (nn-admin
  forbids unsafe code). The agent keeps `admin_cli`'s path as a shim
  (removed in R17); nn-admin declares `debug-trigger`, which the agent
  forwards. The ratchet goes from 21 to 14 (nn-admin 7 → 0).
  Identity against `main` 48228ad, both built in one temporary
  checkout (same path: the eBPF object carries its sources' absolute
  paths), the release job's commands: the eBPF object and its stamp are
  byte-identical (source hash 235e2fed…, `main`'s), the scanner and the
  watchdog byte-identical, stripped and unstripped; the tarball's 72
  entries and the .deb's 79 paths and modes are the same, the scanner's
  and the watchdog's SBOMs too, the agent's lists nn-admin;
  `posture_demo` prints the same lines; every `nn-admin` subcommand gives
  `main`'s bytes — a matrix of 1,964 cases (every help text, clap's
  errors, `init`, `verify-keys`, `host-check`, `audit read|verify`,
  `chain verify` on chain-pin-v1's log and every class of lab PR 256,
  `config overlay status|sign|set`, `policy show|set|test` — the 24
  golden cases and their events as two streams under the built-in
  defaults, the three golden candidates and a refused one, with the
  shipped lists and with none, as a table and as JSON —, every socket
  verb against a mock agent with its success, refusal and transport
  replies, the key and identity errors, closed pipes) gives the same
  stdout, stderr, exit status, files written and requests sent with
  `main`'s binary and the tip's, release and lab builds alike; the
  golden replays (five runs), the wire, chain and crypto pins, the
  parser pins, the overlay-v1 fixture and the per-rule policy's format
  pass unchanged; the test list is `main`'s (3,098 names: 44 now
  nn-admin's, 32 at a new path — admin_cli's 12 and agent_id's 2 in the
  agent, the dispatcher's 18 in nn-admin's `cli`). The agent
  (15,297,832 → 15,298,288 bytes) and nn-admin (4,160,520 → 4,218,272)
  are not byte-identical: function by function (unstripped, names
  mapped to the new crates and modules,
  addresses dropped) 7,007 of the agent's 7,030 functions and 2,991 of
  nn-admin's 3,170 are the same code. The agent's 23: clap's `TypeId`
  constants of its enums (its crate's dependencies changed), a call to a
  body of the same code under another name, the overlay gate's read
  calling nn-core's `sig_path` out of line; `.text` −48 bytes. nn-admin's
  179: 127 generic instantiations made both in nn-admin's library and in
  the binary's crate, where the dispatcher, generic over the host, is
  monomorphized (`Debug` of the admin messages, serde's
  deserializers), 33 inlining at the new crate boundary
  (`read_priv_key` calls rustix's `geteuid`), 14 scheduling, 5
  operands; unpaired, code inlined on one side only (`audit_read_into`
  into `run_audit_read`, the response verbs into the dispatcher;
  `run_init`, `print_capabilities`, `sig_path` out of line on the tip)
  and the seam's methods kept out of line: `.text` +42,144 bytes
  (+1.26 %). `.rodata` holds the same text but the moved files' paths,
  the callsite lines of the edited files and literals grouped otherwise.
  On the lab guest (Ubuntu 24.04) the lot's code passes `test-ignored`
  (76 suites, 84 passed), `policy-check` and `tamper-check` — `main`'s
  outcomes and verdicts, case by case (72 of 75 OK, the same two known
  gaps and deviation) —, `upgrade-check` from `main` passes, and the two
  nn-admin binaries against the live agent give the same bytes for 35
  commands (status, capabilities, net status signed and not, the readers,
  the verifiers, `policy test`, the error paths); every boot verified
  its binaries, nn-admin among them, against the install manifest.
- Wave 4 restructure, R11a — nn-agent: `main.rs` cut into typed phases
  (lab PR 261). The agent's start — `main.rs`'s `run`, 3,900 lines, with
  `process_event` and the helpers around them — is the library's now, in
  the plan's layout (§2.4: `main` → `boot/*`, `pipeline/*`,
  `run_loop.rs`, `shutdown.rs`): `boot/cli` (the command line),
  `logging`, `preflight`, `state`, `identity`, `integrity` (the checks
  before anything attaches, ending in the attach permit), `attach` (the
  attach and the deny self-test), `evidence` (the attest phase, the audit
  log's late binding, the rotating logs and detection stores), `policy`,
  `response`, `posture` (the machine and the COMBAT ladder), `fim`,
  `canary`, `net`, `admin`, `tasks`, `ready` (the capability manifest,
  READY); `pipeline/` (`process_event`, the host-stopping state);
  `run_loop.rs`; `shutdown.rs`. `boot::main` holds `main`'s one-shot
  modes and runtime, and `boot`'s `run` calls the phases in the order
  their code always ran; `main.rs` is the binary's shim. Each phase is a
  function that takes what the phases before it produced and returns a
  struct of what the ones after it read (`Preflight`, `StateReady`,
  `Identity`, `Integrity`, `Attached`, `SelfTested`, `Attested`,
  `Policy`, `Response`, `Posture`, `Combat`, `FimPaths`, `Stores`,
  `Canary`, `Tasks`, `Armed`, `Stopped`): the attach takes the
  `AttachPermit` only the integrity phase gets from
  `BootSequence::enter_attach`, the event loop takes the proof of READY
  only `ready::arm` makes, and only the identity phase builds an
  `Identity` (new unit test). No behaviour change: the phases' code is
  `run`'s, line for line and in its order, but 49 edits the signatures
  need (a `&x` of a value a phase now borrows, three `let mut` whose
  mutation is in a later phase) and the visibility a crate boundary
  needs; the library names itself as the binary did (`extern crate self
  as northnarrow_agent`, until R17). The history is kept (the plan's
  Appendix A): 21 `git mv` copies of main.rs merged beside it, trimmed
  one region at a time, so `git blame` and `git blame -C -C -M` of the
  new files reach the commits that wrote their lines — only the new glue
  is this lot's. The tests that read `main.rs` read the start's sources:
  the order test rebuilds the start in the order it runs and asserts what
  it asserted; the identity's read-once scan covers `boot/`, `pipeline/`,
  `run_loop.rs`, `shutdown.rs` and `main.rs`. xtask's state-isolation
  ratchet reads the agent's flags from `boot/cli.rs`; `btf-matrix.yml`'s
  filter names `boot/mod.rs` and `boot/preflight.rs`; the module map maps
  `pipeline`, `run_loop` and `shutdown` (ratchet 14, unchanged).
  The lot sits on lab PR 260 (`main` 45eaae3, merged while the lot was
  in the lab; the history regenerated on it): lab PR 260's step of the
  canary start — the trips the access log holds and the registry does
  not record, recorded before the detector runs — moved with the canary
  phase into `boot/canary.rs`, its 115 lines as lab PR 260 wrote them
  (plain `git blame` gives them to its commit).
  Identity against `main` 45eaae3, both built in one exported tree
  (the same path: the eBPF object carries its sources' absolute paths),
  the release job's commands: the eBPF object and its stamp are
  byte-identical (source hash 235e2fed…, `main`'s), the scanner and the
  watchdog byte-identical, stripped and unstripped; the tarball's 72
  entries and the .deb's 79 paths and modes are the same, the SBOMs too;
  `posture_demo` prints the same lines, and the agent's `--help`,
  `--version`, `--build-features` (release and lab build), `--btf-check`
  and a bad flag the same text; every `nn-admin` subcommand gives
  `main`'s bytes (lot 259's matrix, 1,964 cases, release and lab build);
  the golden replays (five runs), the wire, chain and crypto pins, the
  parser pins, the overlay-v1 fixture and the per-rule policy's format
  pass unchanged; the test list is `main`'s but the Cli's three tests at
  their new path (`boot::cli::tests`, in the library's tests) and the
  identity phase's new one (3,109 → 3,110 names). The agent (15,338,880
  → 15,182,136 bytes, `.text` −1.5 %) and nn-admin (4,218,272 →
  4,228,928) are not byte-identical: function by function (unstripped,
  names mapped to the new modules, addresses dropped) 6,408 of the
  agent's 6,784 paired functions are the same code — of the 376 that
  differ, 214 have another count of bodies (generic code the binary's
  crate instantiated beside the library's is the library's now: one copy
  fewer for most), 128 call other callees (inlining at the new crate
  boundary), 17 are scheduled otherwise, 17 differ in several bodies or
  operands —, 53 are the same code under another name (the tasks `run`
  spawned, its closures then, a phase's now), and the unpaired are `run`,
  its closures and their task harnesses (141) against the 23 phases,
  theirs (155), and code inlined or instantiated otherwise
  (`start_open_sensor` and lab PR 260's `record_unrecorded_trips` into
  their phases, the engine's `decide` out of line); nn-admin, which
  links the library, 3,135 of 3,188 (53: 34 another count of bodies, 17
  callees, 2 scheduling). Against `main` b8b55a9, before lab PR 260, the
  same functions differed in the same ways. `.rodata`: the same text but
  the 257 log callsites of the moved code, which name their new files
  (`event <file>:<line>`; 957 in all, as before), the new modules' paths
  (tracing's module path, not printed: the journal lines have no target)
  and the moved files' paths; the rest is laid out otherwise, each
  side's text found in the other's but 0.08 % of the characters
  (printable bytes of binary constants at the strings' edges).
  On the lab guest (Ubuntu 24.04), against `main` 45eaae3 on the same
  guest, the lot's code passes `test-ignored` (76 suites, 85 passed:
  `main`'s 85 tests, each with the same outcome) and `tamper-check` —
  `main`'s outcomes and verdicts, case by case (72 of 75 OK, the same
  two known gaps and deviation) —, and `upgrade-check` from `main`
  passes. Its boots and `main`'s (three each, and the upgrade's) log
  the same 204 lines in the same order once the values a boot changes
  are masked (pids, inodes, hashes, counts, durations, the detections
  check's moving window), 188 of them byte for byte; their signed rows
  are the same, row by row, and so is the capability manifest; every
  boot verified its binaries against the install manifest. A first
  round against `main` b8b55a9 gave the same, but C15 in `main`'s
  `tamper-check`: its 45 s cgroup freeze began a second after a round
  of the self-integrity watcher, whose next round came 10 to 15 s late,
  under its 15 s stall threshold — no finding; C15 alone, three times
  on each build, was OK every time.
- Wave 4 restructure, R11d — nn-agent: the admin socket cut into
  `admin/*`, one verification pipeline for its signed verbs (lab PR
  263). `admin_socket.rs` (10,134 lines) is the agent's `admin` module,
  in the plan's layout: `admin/transport` (the bind and the accept loop,
  the connection table, the peer's credentials and identity, the
  framing, the loop of one connection and one request's path,
  `serve_request`), `admin/verify` (the pipeline), `admin/audit` (the
  signed row of each request), `admin/handlers/*` (`dispatch` and the
  verbs, one file per family: unlock, shutdown, posture, keys, config,
  fim, installer, response, status, canary, net, detections, and the read
  verbs' tail) and `admin/tests`; `admin_socket` stays its path
  (`lib.rs`, until R17). Each of the 25 signed verbs carried its own copy
  of the verification around nn-linux's verify — the signatures
  collected, the verify called with its quorum, roles and operation, the
  error mapped (in two verbs by an inline copy of the mapper), the
  signers handed to the audit row, the extra matched again; now
  `verify::signed` alone verifies a request by its verb's rule, one table
  of operation, quorum and roles, writes the signers for the row and
  hands the handler a `Verified` request only it can make (the request,
  its extra typed, the matched keys and fingerprints, the token, the
  server's clock). The two rules that are not "n keys, each role" are the
  table's own: rotate-keys add needs one key while the one-key bootstrap
  is armed, the telemetry status either read role (its refusal names the
  signer). No reply and no audit row changed: a new table test drives
  every verb through every refusal of the verification — no challenge, a
  replay, the challenge spent, a bad signature, an unknown key, a missing
  role, no signature, one key twice, a time 120 s off, another install's
  id, another verb's payload or extra, nine signatures — and through the
  accepted and the rate-limited cases, and gives the same 478 replies and
  rows on `main` (the two fixes above aside). The history is kept (the
  plan's Appendix A): 19 `git mv` copies merged beside the file and
  trimmed one region at a time, so `git blame` of the parts reaches the
  commits that wrote their lines; for the tests, `git blame -w
  --ignore-revs-file .git-blame-ignore-revs` (new: the tests' dedent).
  Every `nn-admin` subcommand gives `main` 4444f20's bytes (lot 259's
  matrix, 1,964 cases, release and lab build); the wire, chain and
  crypto pins pass unchanged (nn-proto, `common` and the eBPF crates
  untouched), the golden replays too (five runs); the test list is
  `main`'s but the admin socket's 108 tests at their new path
  (`admin::`) and 9 new (3,110 → 3,119 names). On the lab guest (Ubuntu
  22.04), against `main` 4444f20 on the same guest, the lot's code
  passes `test-ignored` (76 suites, 85 passed: `main`'s 85 tests, each
  with the same outcome), `tamper-check` — `main`'s outcomes and
  verdicts, case by case (72 of 75 OK, the same two known gaps and
  deviation), its trusted-installer grants and signed overlay through
  the pipeline — and `policy-check` (the signed `policy set`), and
  `upgrade-check` from `main` passes; 41 nn-admin commands against the
  live agent — lab PR 259's, and the verification's refusals on the real
  socket: an unknown key, another install's id, the roles the lab key
  lacks, `shutdown` with one key (which nn-admin refuses before sending)
  — give the same output, exit status and signed rows from `main`'s
  agent and the lot's, with either build of nn-admin (the telemetry's
  counters, the times and the boot's manifest hash aside).
  After the independent review of the pull request: the bootstrap's
  1-of-N is tested end to end through the pipeline (armed, then spent;
  re-armed neither by a one-key admin.pub with a valid sentinel nor
  after the signed chain spent it; the gate's closed states), every
  verb against keys of every other role and of the default roles, the
  shutdown's quorum is the watchdog's constant (`SHUTDOWN_QUORUM`) in
  the table, the core has a test of the nonce binding, the rejection
  table is a golden file of `cargo xtask golden`
  (`agent/tests/golden/admin/expected`, `docs/validation/
  GOLDEN_REPLAY.md` §7), and no test reads or removes the host's
  bootstrap files any more.
- Wave 4 restructure, R11c — nn-agent: the global setters replaced by
  explicit handles (lab PR 264). The start wired what it made into deep
  code through process-wide statics that setters filled, and some
  instances kept their own state in statics every other instance of the
  process shared. Every `static` of the agent's code was inventoried
  (the agent and the crates it is built from, test code aside; the table
  is in the pull request) and classed: 48 were boot state handed on
  through a setter, or one phase's result read by a later one, or one
  instance's state the others shared — they are gone; 64 stay, one per
  process by their nature (the event loop's heartbeat, the one boot, the
  host's facts, the one eBPF object's state as the status reads it, the
  status totals, the signed degradations, state keyed by an instance's
  own path, per-thread scratch), each listed with why. Now explicit: the
  per-rule policy (one `PolicyHandle` the policy phase makes, read by the
  engine and the posture and swapped by `nn-admin policy set` through
  the admin socket's clone; it was `rule_policy::global()`); the audit
  log's late binding (the ring-drop and fail-open samplers, the exploit
  guard and its control, the FIM's watch-pressure attestation, the read
  verbs' unverified rows, the telemetry probe, the BPF guard's record of
  the object's own maps and links and its stop, each a handle the part
  hands the start); the boot's results (the anti-tamper attach's report,
  the trust level's measurements, the signed capability manifest, the
  ransomware tracker and the security-tool judge, the JA3 list's size);
  the load's plan (the exec, file-open and DNS sensors the command line
  chose, the exploit guard's task maps) and what it armed (the exec
  sensor's and the DNS sensor's modes, the sensors' attach points); the
  exec guards (an instance with their configuration and the kernel
  objects their install took); the copy-on-first-write guard, the
  quarantine's refusal of the agent's own files (in the executor's
  configuration), the deny self-test's own denial and the host's stop;
  and per instance: the overlay gate's configured paths, the canaries'
  read-forward set (the FIM drain's), the FIM drain's retry queues (the
  tests ran a thread-local copy). A new ratchet test
  (`xtask/tests/global_state.rs`) lists the statics that stay with their
  reasons and the start's calls into them, and fails on a new one. No
  behaviour changes: the same values reach the same readers at the same
  points of the start. A new test proves `policy set` still applies at
  once everywhere: a signed `config overlay set` through the admin
  pipeline, on one handle shared as the start shares it, gives R020 its
  kill back in the engine's next decision, the executor runs that kill,
  and the posture's next judgement takes the ransomware directive.
  The eBPF object, the watchdog, the scanner, the packages' contents
  and the SBOMs are `main`'s bytes; the wire, chain and crypto pins pass
  unchanged, the golden replays too (five runs); the test list is
  `main`'s and the 7 new (3,176 → 3,183 names). On the lab guest
  (Ubuntu 24.04), against `main` 118d504 on the same guest, the lot's
  code passes `test-ignored` (91 passed: `main`'s 91), `policy-check`
  (the signed `policy set` applied at once — the next event's tree
  killed — and at boot), `tamper-check` — `main`'s outcomes and
  verdicts, case by case (72 of 75 OK, the same two known gaps and
  deviation) — and `upgrade-check` from `main`; its boots log `main`'s
  lines and sign `main`'s rows; 41 nn-admin commands against the live
  agent — lab PR 263's, with the verification's refusals on the real
  socket — give the same output, exit status and signed rows from
  `main`'s agent and the lot's, with either build of nn-admin (the
  telemetry's counters, the times and the boot's manifest hash aside).
- The rest of the dependencies refreshed (Wave 4 Phase 2, D3a of the
  dependency plan; lab PR 237; supersedes Dependabot #433): nix 0.29 →
  0.31.3 (the agent; its 271 `nix::` sites compile unchanged) and
  `cargo update` of the three lockfiles, patch and minor only — 49
  entries in `Cargo.lock` (tokio 1.54.1, cc 1.9, bitflags 2.13, bytes
  1.12, syn 2.0.119 and 3.0.9, zerocopy 0.8.63, among others), 10 in
  `fuzz/Cargo.lock` (tokio and nix as in the root, the security crates
  locked alike), 9 in `agent-ebpf/Cargo.lock` (proc-macro and build
  crates; aya-build kept at 0.2.0). aya, aya-obj and the RustCrypto
  crates do not move; parking_lot 0.13 waits for the MSRV 1.95 lot. The
  MSRV stays 1.89. The eBPF object's code, maps, BTF and BTF.ext are
  byte-identical to `main`'s; only `.debug_str` differs (the crate
  hashes in mangled names). The CLI stub no longer depends on
  `northnarrow-common` and `anyhow`, which it did not use.
  `.github/dependabot.yml`: the grouped cargo entry covers `/` and
  `/fuzz` (`directories`), so its patch/minor PR moves the fuzz lockfile
  with the root one; an xtask test checks it.
- RustCrypto's next generation, in one step (Wave 4 Phase 2, D2 of the
  dependency plan; lab PR 234): sha2 0.11 (agent, common, ebpf-guard,
  scan), hkdf and hmac 0.13, aes-gcm 0.11, md-5 0.11, ed25519-dalek 3
  (its `std` feature is now `alloc`) and rand 0.10, which ed25519-dalek 3
  needs. One copy of each crate in `Cargo.lock` and `fuzz/Cargo.lock`
  (getrandom 0.4.3 in both); generic-array, getrandom 0.2, rand_chacha and
  ppv-lite86 left the graph. rand 0.10 has no `OsRng`: `agent/src/os_rng.rs`
  keeps one over rand's `SysRng` — every byte from the operating system's
  CSPRNG (getrandom: the `getrandom(2)` syscall, `/dev/urandom` after
  polling `/dev/random` as fallback), no userland generator in between, a
  panic if it fails, as before — for keys, nonces, challenges and seeds;
  the callers that handle the error (agent id, audit signing key, probe
  nonce) read `SysRng` itself, and the anti-tamper session nonce, drawn
  from `thread_rng`, now comes from the OS generator too. The vault's
  nonce is built from its 12-byte array and the `.meta` SHA-256 is
  `hex::encode`d (the same lowercase hex). The 20 vectors of lab PR 230
  pass unchanged; the fuzzer lock check also covers rand, rand_core,
  getrandom and md-5. Supersedes Dependabot #289 and #287.
- The eBPF programs are built with aya-ebpf 0.2.1 instead of 0.1.1 (lab
  PR 233, D1b of the Wave 4 phase 2 dependency plan; supersedes Dependabot
  #361): `helpers::gen` is now `helpers::generated` (56 calls in 11 files)
  and `RetProbeContext::ret` returns the value itself. Its build
  dependency aya-build stays at 0.2.0 in `agent-ebpf/Cargo.lock` (0.2.1
  needs rustc 1.98, the eBPF nightly is 1.93; Dependabot ignores it
  there); the nightly and bpf-linker 0.10.3 are unchanged. The generated
  code differs in 48 of the 96 BPF functions (among other things, kprobes
  read their arguments from the context instead of through
  `bpf_probe_read`), and the object still keeps the "Older verifiers"
  rules: the same `memset`/`memcmp` calls function for function, none in
  the exploit guard, exec or file-open programs, global functions with
  `u64` arguments only. Every program that loads with `main`'s object
  loads with this one on 5.15, 6.1, 6.8 and 6.12. Per program, the
  instructions the verifier processes move between −47 % (the TCP connect
  kprobes) and +16 % against `main`'s, and between −1.3 % and −0.1 % in
  total; the largest stays at 48 % of the 1M limit
  (`docs/validation/results/verifier-2026-10-22-aya-ebpf-0.2.md`).
- aya 0.13.1 → 0.14.0 in userland, with aya-obj 0.2.1 → 0.3.0 (lab PR 231,
  Wave 4 phase 2, D1a; supersedes Dependabot #363). aya-log is removed
  instead of bumped: the eBPF object has no `AYA_LOGS` map, so its init
  failed at every start with a debug line, and nothing else used it. The
  loader follows 0.14's API with the same effect: `map_max_entries` for the
  exploit guard's task maps, `default_map_pin_directory` for the pin root
  (maps pinned by name under it, an existing pin reused). The BPF guard's
  `map_data` covers the nine new `Map` variants, and the map types the
  embedded object is held to are re-read from 0.14's `parse_map`: 29, up
  from 20, still without task storage. The kernel side (aya-ebpf 0.1.1) is
  unchanged, and the eBPF object is byte-identical to `main`'s. Both
  lockfiles lose aya-log, aya-log-common, thiserror 1, core-error,
  num_enum and allocator-api2, and take object 0.39.1 (from 0.36) and
  foldhash 0.2; `Cargo.lock` also loses windows-sys 0.52/0.59, and
  `fuzz/Cargo.lock` hashbrown 0.15. The MSRV stays 1.89. Detection,
  response and the programs the kernel loads do not change. One memory
  fix comes with the bump: aya-obj 0.3's `BtfType` is 72 bytes (48 in
  0.2.1), and glibc kept the pages that the boot's vmlinux BTF parses
  freed. The perf gate measured the idle agent 17 MB larger than `main`
  on the same guest (`agent_rss_idle_kib` +47.5 %, `agent_rss_load_kib`
  +37.7 %, both REGRESSION). The agent now calls `malloc_trim(0)` once
  after READY (`boot::release_boot_heap`, glibc only), which returns only
  free memory. Lab: the eBPF object (sha256 `243a806b…`) and every
  program's verifier result and count are the same as `main`'s on 5.15,
  6.1, 6.8 and 6.12. The agent reaches L3 with no degradation on all
  four. On 24.04 the upgrade from `main` passes, the privileged suites
  pass (80 passed, 0 failed) and the perf gate reports 0 regressions
  against the committed baseline.
- The ADE is a consultant: a model verdict that names a response (Kill,
  KillTree, Quarantine, BlockNetwork, Isolate) is recorded as a
  recommendation — a detection with the model's reasoning, response
  "advisory: … recommended by the model, not executed" — and nothing runs.
  The model reads strings an attacker writes; responses stay with the
  deterministic rules and the COMBAT ladder. `NN_ADE_ENFORCE=1` lets the
  verdicts act again and is reported as a weakening in the signed chain.
  (Superseded by the removal of the advisor, lab PR 214: see Removed.)

### Documentation

- The `.rpm` signing key exists (external audit NN-AUD-199, the
  maintainer's residual): its public half is committed at
  `deploy/release/RPM-GPG-KEY-northnarrow.asc` — `NorthNarrow RPM
  signing`, RSA 4096, signing only, expires 2028-10-16, fingerprint
  `BBBB EB6F 5566 A1CE 99AE  8379 C66A E018 C172 7C8D` — and published in the README and the operator guide (§6); the
  private half is in the `release-signing` environment. The next `v*` tag
  ships a signed `.rpm` instead of stopping at `rpm-sign`.

- The external audit tracker gets its Wave 3 table
  (`docs/audit/EXTERNAL_AUDIT_16f7563.md`): the 188 Low and 21
  Informational findings re-checked against `main` at `b9bf4d5` — 14
  already fixed by Waves 0–2 (with their lab PR), 30 in part, 5 obsolete,
  10 declined with the reason, 180 to fix in lots; NN-AUD-299 fixed with
  lab PR 166. Seven follow-ups found in the lab since lab PR 162 are added
  to "Follow-ups found in the lab": journal line injection (taken with
  NN-AUD-413), DNS attribution on `nss-resolve` hosts, a `tcp_close` ring
  burst, short-lived staging payloads that end before their verdict, the
  unhooked `file_ioctl_compat`, NN-L-NET-001 judging a flow at its close,
  `nn-admin` aborting on a closed pipe.
- The documentation follows the remediation of the external audit of
  `16f7563` (Waves 0–2) and the advisory ADE. README: the model's role
  (it recommends, the rules and the COMBAT ladder respond), what is
  verified today (76 rules, 16 deny hooks, the anti-tamper suite, the
  kernels from 6.9 not verified), the audit's status, the install checks
  (`--source-tree`, `--allow-manifest-only`, the boot-time check) and the
  supply chain (actions pinned by SHA, attestations bound to the release
  workflow at a `v*` tag, the `.rpm` signed on tag builds with its public
  key and fingerprint published with the first signed release, the `.deb`
  checked by attestation). New
  `docs/operator/UPGRADE_NOTES_AUDIT_16f7563.md`: the changes of
  behaviour and the regressions of `[Unreleased]` grouped for an operator,
  each with its finding and lab PR, linked from the install guide (whose
  §6.1 now says the rpm key is still to come) and the README. The tracker gains a summary per wave, the method and a section
  of follow-ups found in the lab (`inode_setattr` on 6.9+,
  NN-L-CANARY-003 and NN-L-NET-003 unable to fire, FIM-024 and the
  posture, `FLOW_SOCK_MAP`, the single ADE slot, no `nft` on Debian 12, an
  unexplained missing R001, the measurements owed on a model host).
  `docs/ADE_DOCTRINE.md` and the Article 13 dossier describe the advisory
  ADE, the prompt window, sanitization and context selection, the pinned
  RAG corpus and the one-slot limit; `ROADMAP.md`, `SECURITY.md`,
  `docs/CLAUDE_BRIEFING.md`, `docs/operator/KERNEL_COMPATIBILITY.md`
  (6.9+ and `nft`) and `docs/validation/README.md` (the Critical
  sub-gate) are brought up to date. No change to the agent.

### Removed
- The on-host LLM advisor (Wave 4, lab PR 214): the ADE (`agent/src/ade`,
  the Foundation-Sec-8B GGUF model the agent ran on the execs no rule
  matched), its RAG knowledge base (`agent/src/rag`, `cargo xtask rag-kb`,
  `docs/kb-sources/`, `target/kb`, the ATT&CK and Sigma licence texts of
  `LICENSES/`), the XAI explanations (`agent/src/xai`, `common::xai_types`,
  the never-written `explanation` field of a detection, the `BUILD_SHA`
  stamp only they read), `common::{ade_types, rag_types}`, the vendored
  `candle-core` and its `[patch.crates-io]`, every model and tokenizer
  dependency (candle-core/-nn/-transformers, tokenizers, tantivy, num_cpus
  in the agent; ureq, sha2, flate2, tar and serde in xtask), the system
  prompts of `dataset/`, the examples `ade_attacks`, `ade_demo`,
  `ade_smoke`, `ade_with_rag`, `bench_threads`, `rag_demo` and `diag_hw`,
  `cargo xtask ade-demo`, the `ade_verdict` and `ade_preparse` fuzz targets
  with their seeds and regressions, the `ade-build` and `ade-unit-test` CI
  jobs, the advisory exceptions of lru and paste (RUSTSEC-2026-0253,
  RUSTSEC-2026-0002, RUSTSEC-2024-0436: those crates left both lockfiles),
  the posture's modulation of model verdicts, the correlated-context
  selection of the prompt, the NOTICES.md sections of that material, and
  `docs/ADE_BACKEND_NOTES.md`, `docs/PERFORMANCE_THREADS.md` and the
  Article 13 dossier. Why: a multi-GB model inside the root agent process,
  fed with strings an attacker writes, was the largest attack surface of
  the agent; its accuracy was never measured; it cost gigabytes of RAM on a
  server (about 7 GB of peak RSS); on-host detection is to stay
  deterministic, and an AI assistant, if any, belongs off the enforcement
  path (a future analyst assistant on the backend). Detection stays
  deterministic: rules, correlation, posture and COMBAT; an exec no rule
  matches gets no detection, as on every host without the model, which no
  release shipped. **Upgrade:** the flags `--no-ade`, `--ade-model`,
  `--ade-timeout`, `--ade-prompt`, `--ade-threads` and the variables
  `NN_ADE_ENFORCE`, `NN_ADE_ALLOW_MOCK`, `NN_ADE_RAG_ENABLED`,
  `NN_ADE_RAG_INDEX_DIR`, `NN_ADE_RAG_JSONL_DIR`, `NN_ADE_TOKENIZER` are
  accepted and ignored, one WARN each at start naming it
  (`agent/src/removed_settings.rs`); the two weakening variables among them
  are no longer reported by the self-integrity check; `install.sh` names a
  leftover `/var/lib/northnarrow/models/` and leaves it; detection records
  the advisor wrote still decode and chain-verify, byte for byte
  (`DetectionPath::Ade`, `AdvisorAction`). The unit's memory limits are
  unchanged until the lab measures the agent's RSS without the model.
  `docs/operator/UPGRADE_NOTES_WAVE4.md` is new; the design documents of
  the advisor are marked historical. `Cargo.lock` and `fuzz/Cargo.lock`
  lose about 150 packages each; no locked version changed (cargo's own
  pruning, no `cargo update`). The validation registry keeps the Critical
  FIM rules of design §13 Q1 as its own list (they came from the advisor's
  templates).

### Fixed
- Transactional upgrade with rollback, and blocking provenance verification
  (capabilities C27, C28; static review of `baf4c25` P0 C-45 / G-07 / TD-09,
  App.D C-46, G-36; lab PR 220).
  - **`install.sh --upgrade` is a transaction.** It stopped the units,
    dropped the pins and overwrote binaries, units and configuration with
    no copy, no trap and no health check: a failure halfway (the binaries
    replaced and not the units, a new agent that does not start) left the
    host without a working agent. Before anything is stopped, every file the
    run may create or replace — the binaries, the units, the Debian drop-in,
    the journald config, the install manifest, the `.v1` lists, the overlay
    template, the control-surface files, the canary templates, the overlay
    signatures it may add — is copied (`cp -a`) into
    `/var/lib/northnarrow-upgrade/<time>-<pid>/`, and the files that do not
    exist yet are listed; a backup that fails is a refusal with nothing
    stopped. Binaries, units and the manifest are staged next to the
    installed ones and switched by `rename(2)`. After the restart the units
    must pass a health check (60 s, `HEALTH_TIMEOUT`): both active (Type=
    notify), the agent's own `anti-tamper: all LSM hooks attached` event
    with every deny hook, read as an event of the unit's main process
    (`_SYSTEMD_UNIT`, `_PID`, `_TRANSPORT=stdout`, the whole line — a file
    named like it in another event is not it), its pid file and an answer on
    its admin socket, the watchdog's own PROTECTED_PIDS registration with
    its main pid; a deny-hook shortfall fails, a missing observe hook is a
    WARNING. Any failure after the stop (an EXIT trap, Ctrl-C included)
    rolls back: the new units stopped through the new agent's own window
    (the same `--grant-key`, now required by `--upgrade` over running units,
    checked before anything is stopped), the previous files renamed back
    byte for byte — checked against the SHA-256 taken before the stop — and
    the new ones removed, the previous units started and
    checked, exit 3 with the stage and the reason on stderr and at
    `auth.err` (tag `northnarrow-install`). A unit that does not start is
    reported at the stage `health_check` (the start itself is not checked).
    Exit 4 (`auth.crit`) when the rollback cannot finish: below, or a
    restored file that is not the one backed up, or a restored version that
    fails its own health check (no `rollback.sh` then). The audit chain and the chain
    logs are not rolled back. A unit the stop did not reach now stops the
    run before its pin root goes.
  - **The previous agent signs the rollback.** Before restarting it,
    install.sh leaves `/run/northnarrow/upgrade-rolled-back.json`; the agent
    records it at its boot as an `upgrade_rolled_back` row (stage, reason,
    both versions, the transaction, `reported_by: install.sh`, its own
    version) and removes it (`agent/src/upgrade_rollback.rs`: read without
    following a link, root's, not writable by others, 4 KiB, strings only,
    200 characters, controls as `?`; anything else recorded as `failure:
    marker refused (…)`). install.sh reads the row back and names it; an
    agent older than the marker is reported as such and the marker removed.
  - **When the new hooks block the rollback** (a new agent that pinned them
    and died, or that does not answer on its socket), install.sh starts it
    once more for its window and otherwise stops with exit 4 (`auth.crit`)
    and `rollback.sh` in the transaction directory: after `systemctl
    disable` of both units and a reboot it restores the files, enables and
    starts the previous units and checks them. `uninstall.sh --purge`
    removes `/var/lib/northnarrow-upgrade`.
  - **Provenance verification blocks.** A release tree installed as
    `checksums` with an unsigned `SHA256SUMS` when the attestation failed or
    no verifier was there (`--require-attestation` was opt-in). A release
    tree now installs only at `attested`; a failed `gh attestation verify`
    (its last lines shown), no tarball, or no verifier is a refusal. The tree
    must also be the tarball's: its `MANIFEST.sha256` is compared with the
    one inside the tarball (a tree edited after extraction, manifest
    rewritten, passed every check). `--allow-unverified` accepts less — for
    the lab and development — and covers a source tree as `--source-tree`
    does; `--allow-manifest-only` is its former name. Each override is a
    WARNING, a line at `auth.warning`, `verify_override` (and
    `attestation.failure`) in the install manifest; `nn-admin host-check`
    now warns on `checksums` too. `--require-attestation` is the default
    (`REQUIRE_ATTESTATION=1` in install.sh, cleared only by
    `--allow-unverified` or `--no-verify`; the flag with either: exit 2).
    cosign verifies only with an offline bundle (`--attestation`); that path
    has no automated test. The lab keeps
    `--source-tree`; `release-check` expects the refusal of a CI run's
    tarball, then installs it with `--allow-unverified`.
  - **Packages report an unhealthy upgrade.** The configure step runs the
    same health check on the units it restarted: the `.deb` `postinst`
    fails (dpkg: half-configured), the `.rpm` checks in a new `%posttrans`
    (`install.sh --package-verify`, after the whole transaction) and fails
    it; the restart list stays for `dpkg --configure -a`. Neither package
    manager restores the previous version at that point; what each one can
    roll back is in `docs/operator/INSTALL_UPGRADE_UNINSTALL.md` §6.2. The
    release workflow's smoke test counts five rpm scriptlets.
  - Tests: `xtask/tests/install_scripts.rs` runs install.sh whole against
    stub `systemctl`, `journalctl` and fake agents that keep the
    anti-tamper's rules — a health check that fails rolls back byte for
    byte (mode and mtime) and restarts the previous agent, which signs the
    record; a failure at each stage (programs that do not unload, a unit
    rename that fails after the binaries were switched, `daemon-reload`, a
    unit that does not start (reported at `health_check`), a deny-hook
    shortfall, a forged health line); the pinned-and-dead
    agent finished by `rollback.sh`; an unattested release refused without
    the flag, the flag logged; the tree not from its tarball; the package
    configure and verify steps. `agent/src/upgrade_rollback.rs` tests the
    marker against install.sh's writer.
- Wave 4, boot integrity: checks before the attach, the deny self-test,
  signed degradations, a trust level and a capability manifest (external
  review G-09, G-11, G-12, AR-09, P0 C-13, P0 C-14; capability program C01,
  C23; lab PR 218; `docs/operator/BOOT_INTEGRITY.md`). Without `bpf` in the
  active LSM list (`/sys/kernel/security/lsm`, Ubuntu's default) every deny
  hook attached and none ran, behind one WARN. **Decision:** such a start is
  refused before anything attaches (exit 78) unless
  `NN_ANTI_TAMPER_ALLOW_DEGRADED=1`, the degraded-mode opt-in of the
  deny-hook shortfall (trust level L0); a signed `subsystem_degraded`
  (`source: bpf_lsm`) either way, and a refusal adds `agent_boot`
  `refused` with `refused_by` naming the gate (`install_manifest` for the
  manifest refusal of lab PR 21). Detect-only does not change it; an
  unreadable list is left to the self-test. Right after the attach a child
  of the agent's binary (`--deny-self-test`, hidden) sends `SIGURG` to the
  agent and must get `EPERM` from `task_kill`: a delivered signal (hooks
  attached, not run) refuses the start the same way (`refused_by:
  deny_self_test`), an unmeasured one is signed (L1); the self-test's own
  denial — its pid, signal, target and a kernel timestamp between spawn and
  reap — is taken before the posture (no COMBAT, no NN-L-AT-001). The
  capability, install-manifest and audit checks ran after the eBPF programs
  were loaded, attached and pinned: they now run in a preflight phase (the
  audit log's writability by an open for append that writes nothing), in
  typed phases — `boot::BootSequence` (preflight, attach, self-test, attest,
  subsystems, run), a step out of its phase or a phase left incomplete
  stops the start, and `SensorMultiplexer::start_with_net` /
  `attach_anti_tamper` take an `AttachPermit` only `enter_attach` gives; a
  test holds `main.rs`'s order. The audit log opens right after the
  self-test, before the blocklists and the rule engine. When the netflow log
  cannot be opened the network drain no longer stays off for the boot (TCP,
  UDP and listeners blind): it runs without the log, signed (`net_drain`).
  Every degradation goes through one registry (`boot::degradation`):
  signed at once when its finder holds the audit log, at the log's open
  for the earlier ones, otherwise within 15 s (60 s bound), and listed by
  `nn-admin status --key`; new records for the exec sensor on
  `sys_enter_execve`, the file-open sensor on `sys_enter_openat` (its four
  fallbacks and the tracepoint mode), `udp_v6_send_skb` and `udpv6_sendmsg`
  not attached, io_uring without its tracepoints, the netflow and listener
  logs, the self-test. Trust levels: L3 every mandatory deny hook attached
  and self-tested, `bpf` active, enforcing, nothing degraded; L2 the same
  with a degradation or detect-only; L1 a deny hook missing or the
  self-test inconclusive; L0 no enforcement. A capability manifest (kernel,
  BTF, LSMs, deny hooks, self-test, each sensor's attach point, host
  hardening, degradations, level) is signed at every boot as a
  `capability_manifest` audit row, read with `nn-admin capabilities --key`.
  The status reply appends `trust_level`, `trust_reasons`, `degradations`
  and `capability_manifest` after lab PR 215's and 217's fields, which
  follow lab PR 207's (telemetry: the signed verb only). Alternatives not taken: a variable of its own for the missing
  `bpf` (one more weakening switch; the opt-in already means "below the
  expected protection" and is a signed `weakening_env`); per-hook
  self-tests (one hook proves the kernel runs the agent's LSM programs;
  per-hook checks are a follow-up); the full split of `main()` into one
  function per phase (follow-up: the permit and the sequence fix the order
  now).
  **Regressions / changes:** a host without `bpf` in its active LSMs no
  longer starts the agent (exit 78), an upgraded one included — add `bpf`
  (`KERNEL_COMPATIBILITY.md`) or set the opt-in; `install.sh` says so. A
  refusal before the attach is signed only when the early registration in
  the pinned `PROTECTED_PIDS` worked (otherwise the previous hooks close the
  key: the journal keeps it). The boot's signed rows change order
  (`agent_boot` before the blocklist records) and gain
  `subsystem_degraded` rows with `source`, one `capability_manifest` row,
  `refused_by` on a refused `agent_boot`. One exec of the agent's binary per
  boot (the self-test child). An `nn-admin` of this PR cannot read an older
  agent's status reply (as before: upgrade the agent first).
  Tests: `boot` `no_attach_permit_before_every_preflight_check`,
  `a_check_after_the_attach_is_refused`,
  `phases_cannot_be_skipped_or_repeated`,
  `phases_are_in_order_and_each_step_in_one_phase`,
  `main_runs_the_phases_in_order`, `main_runs_the_net_drain_without_its_log`;
  `boot::lsm` `a_missing_bpf_lsm_refuses_unless_opted_in`,
  `bpf_is_found_anywhere_in_the_list`,
  `an_unreadable_list_is_left_to_the_self_test`; `boot::deny_selftest`
  `exit_statuses_map_to_outcomes`, `only_the_self_tests_own_denial_is_taken`,
  `a_not_denied_signal_is_an_anti_tamper_record`,
  `the_parent_reads_the_childs_status`; `boot::degradation`
  `every_report_is_signed_once_and_listed`,
  `a_record_without_a_source_keeps_the_old_shape`,
  `without_an_audit_log_reports_are_kept_unsigned`,
  `past_the_cap_reports_are_counted`; `boot::trust` (L3, L2, L1, L0, order);
  `boot::manifest` `the_manifest_is_a_signed_row_of_the_audit_chain`,
  `a_later_note_moves_a_sensor`; `audit`
  `the_audit_preflight_writes_nothing_and_finds_an_unwritable_log`,
  `a_refused_boot_names_its_gate`; `anti_tamper`
  `the_deny_report_counts_hooks_and_names_every_gap`; `net::drain`
  `flows_reach_the_rules_without_the_netflow_log`; `admin_protocol`
  `a_lab207_nn_admin_reads_a_lab218_status_reply`,
  `a_lab218_nn_admin_cannot_read_a_lab207_status_reply`,
  `the_trust_level_and_degradations_are_withheld_from_the_public_status`;
  `nn-admin` `status_shows_the_trust_level_and_the_degradations`,
  `capabilities_prints_the_signed_manifest`; `agent_id`
  `the_agent_reads_its_identity_once` follows the refusal helper. On the
  starting tree: the order assertions (capabilities and install manifest
  before `start_with_net`) and the drain one, run against its `main.rs`,
  fail (`caps::boot_gate(` after the attach; the drain spawned only with
  the netflow log); the other tests call types and functions new in this
  lot and do not compile there. Host: `cargo xtask build-ebpf --release`,
  `cargo fmt`, the three clippy runs (`--workspace --all-targets`, the
  agent with `test-privileged,debug-trigger`, `posture_demo`) clean,
  2,825 passed, 0 failed (one earlier full run lost
  `admin_socket::tests::force_posture_records_the_state_it_left`, a journal
  capture this lot does not touch; it passes alone and in the two later
  runs).
- Truthful COMBAT outcomes: what an unlock, a NEUTRALIZE and an ISOLATE
  report and record is now the state of the host (capabilities C17, C18;
  static review of `baf4c25` P0 C-30, C-32, C-35, G-02, G-03, TD-07, TD-11;
  the NN-AUD-243 residue; lab PR 217).
  - **Unlock.** A release whose iptables teardown failed was answered
    `Success` and recorded "success": the release hook returned nothing and
    ran after the posture had already been written ALERTED. The hook now
    returns what the tables hold after the teardown, read back per family
    (`iptables -S` / `ip6tables -S`: neither the `NORTHNARROW_COMBAT` chain
    nor a jump into it), and runs before the posture changes; the posture
    leaves COMBAT only after a verified release. A failure is answered
    `AdminResult::ActionFailed` with the reason and the per-family state
    (`nn-admin unlock` exit 9), the posture stays COMBAT, and the audit row
    is `failure: release_failed (…)`. The same for `force-posture` out of
    COMBAT. An unlock outside COMBAT runs the teardown and the read-back
    without touching the ladder — lifting a stale chain the boot teardown
    could not remove (the boot state now follows the table read back) —
    and is idempotent when the tables read back clear.
  - **Signed unlock.** `unlock` is a `SignedPayload` with
    `OperationCode::Unlock` (challenge, time, `agent_id`, 1-of-N, role
    `unlock`), like every other admin operation — new wire variants
    `SignedUnlockRequest` / `SignedUnlockResponse`, appended before the
    debug-only ones (indices 54/55, after lab PR 216's `LoopProgress`
    pair; lab PR 222's `RemediateRansomware` pair follows at 56/57, and the
    debug-only variants move to 58/59) — and its audit row names the signer (`key_fp`, it was
    empty). The legacy signature over the bare nonce is refused,
    `UnlockResult::LegacyProtocolRefused` (appended), audited as `failure:
    legacy_protocol_refused`. Decision: refused outright, no compatibility
    flag — a flag would be a downgrade switch on the one operation that
    lifts the isolation, and `nn-admin` ships in the same release as the
    agent. `nn-admin unlock` gains `--agent-id-file` (default
    `/etc/northnarrow/agent_id`).
  - **NEUTRALIZE** stopped at the first offender it could not contain: the
    others were neither killed nor had their binary quarantined. Every
    offender is now handled, and one signed `combat_outcome` row (stage
    NEUTRALIZE) lists each one's kill and quarantine outcome and the
    host-critical ones spared; `result` is `success` only when all are
    contained.
  - **ISOLATE** was marked done before it ran, its failure only logged and
    never retried. `NetworkIsolator::engage` returns the per-family
    read-back; the stage reads ISOLATE only once IPv4 is isolated; each
    attempt's outcome is a signed `combat_outcome` row (stage ISOLATE, per
    family); an attempt that left a family not isolated is retried after
    5 s and 10 s, three attempts per episode.
  - **Isolation state per IP family.** One flag covered IPv4 and IPv6 and
    was true with IPv6 open. The isolator keeps a flag per family, set and
    cleared only from the tables read back after an engage or a release
    (isolated: the chain reaches its DROP and INPUT and OUTPUT jump into
    it; a chain left without its jumps is a failed release, not an
    isolation); the status reply carries both (`network_isolation_v4` /
    `_v6`, appended, public; `network_isolation_engaged` is either), and
    `nn-admin status` prints them. Every `iptables`, `ip6tables` and `nft` invocation
    is waited for at most 10 s, then killed (`bounded_cmd`).
  - Compatibility: an older `nn-admin` cannot decode the new replies
    (`LegacyProtocolRefused`, `ActionFailed`) and exits 5 — never a
    success; this `nn-admin` cannot unlock an agent older than lab PR 217
    (the agent closes the connection; exit 5 says to use that agent's
    `nn-admin`), and, as with every status field appended since lab PR 193,
    cannot read its `status`. The watchdog's ping reads the two leading
    status fields only and is unaffected. `docs/operator/COMBAT_RECOVERY.md`
    §3.
- Wave 4, capability C23 (anti-tamper and self-defence): supervision fails
  visibly, and both daemons are hardened (static review of `baf4c25`:
  C-43, C-44, G-05, G-06, TD-08, TD-10; lab PR 216). **Exit statuses:**
  when the wait on the agent's pidfd failed, the watchdog's restart loop
  ended, `run()` returned `Ok` and the process exited 0 — which the unit's
  `Restart=on-failure` does not restart: the agent ran on unsupervised,
  with an `info` line as the only trace. Every failure now exits with a
  status of its own (`ExitReason`: 10 hardening, 11 no verified agent, 12
  pidfile, 13 respawn backend, 14 `READY=1`, 15 signal handlers, 20 the
  pidfd wait; 0 only for a stop it was told to make) after a
  `watchdog_exit` record the agent signs. **Unit:** `Restart=always` with
  `RestartPreventExitStatus=0` (a death by SIGHUP was a clean stop),
  backoff 2 s → 60 s (`RestartSteps=`, systemd 254+) and no start limit
  (`StartLimitIntervalSec=0`): the watchdog never stays down, each failed
  run visible through `watchdog_exit` and `watchdog_gone`. `OnFailure=`
  covers what fails the unit itself: the new
  `northnarrow-watchdog-failed.service`, which runs
  `northnarrow-watchdog --record-unit-failure` and records
  `watchdog_failed` with systemd's `MONITOR_*` result (installed,
  packaged, protected and drop-in-checked like the other units). The agent
  signs `watchdog_gone` when the watchdog it verified no longer runs.
  **Stuck recovery:** a failed recovery was handled as a death — evicted
  from `PROTECTED_PIDS`, pidfile removed, respawn — with the agent maybe
  alive, and it re-registers its pid only at its start; the eviction even
  came before the SIGKILL. The verdict is now the agent's own pidfd: only a
  confirmed exit is evicted (after it), a live agent keeps its protection
  and its pidfile and stays supervised (`stuck_recovery_failed`,
  `DEGRADED` status), and the wait after SIGKILL is bounded (10 s).
  **Liveness:** the STATUS ping was answered by the admin socket's task,
  which runs beside the event loop; the ping now also reads the loop's
  round count (new unsigned `LoopProgress` request, indices 52/53), and
  three answers in a row without a round since the one before (90 s or
  more) are a stuck agent (`event_loop_stalled`, then recovery). An agent older than the request
  closes the connection and is pinged as before. **Hold:** still no
  respawn loop, but bounded and visible — a `STATUS=` line with its
  length and next retry, an ERROR every 10 minutes, one retry after 10,
  20, 40 minutes and then hourly (`hold_retry`; it supersedes WDG-004's
  "only an operator starts the agent again"), its end recorded
  (`hold_ended`). **Hardening:** the agent is not dumpable
  (`PR_SET_DUMPABLE` 0, `RLIMIT_CORE` 0 at its start; the watchdog
  already was), both units set `LimitCORE=0` and an explicit
  `TimeoutStartSec=` (agent 180 s, watchdog 60 s, above its own 30-s
  deadline), `/run/northnarrow` is 0700 whoever creates it (install.sh
  made it 0755; the watchdog unit and the handler declare the runtime
  directory too, the watchdog creates a missing one 0700). Tests: exit
  statuses and their records, a real failed pidfd wait, the recovery
  verdict on a live and a SIGINT-ignoring process, the loop-stall tracker
  and the two-frame ping, the hold schedule, the unit contract (with an
  offline `systemd-analyze verify` of the three units), install.sh's
  0700 and the handler's shipping.
- BPF self-defence: the `bpf` command numbers and the deny hooks' fail-opens
  (capability C23, Wave 4, lab PR 215; from the static review of `baf4c25`,
  P0 C-02 / G-01 / TD-03, not in the audit tracker). The `bpf` LSM hook had
  its own copy of the uapi `enum bpf_cmd` numbers, with
  `BPF_LINK_GET_FD_BY_ID = 31`; the uapi value is 30, and 31 is
  `BPF_LINK_GET_NEXT_ID` (counting the enumerators by hand gives 31, because
  `BPF_PROG_RUN = BPF_PROG_TEST_RUN` takes no number of its own). A handle
  on one of the agent's links taken by id (`bpftool link show id N`, the
  first step of `bpftool link detach id N`) was therefore granted in enforce
  mode and left no record, in either mode. The enumeration `bpftool link
  list` steps through (`LINK_GET_NEXT_ID`) was refused when it started from
  one of the agent's link ids, and recorded as an anti-tamper denial
  (NN-L-AT-001, posture COMBAT) although it gives no handle. `bpf_cmd_name`
  repeated the 31, so the real handle by id was "other" in the records, the
  ADE context and the XAI evidence. Detaching or updating a hook stayed
  impossible: the detach/update deny (EBPF-010) reads the link from the fd,
  and the kernel refuses both on these link types. **Fix:** every `bpf_cmd`
  number is defined once, in `common/src/bpf_cmd.rs` (`no_std`, compiled by
  the eBPF programs and the agent): the hook, `bpf_cmd_name`, the BPF rules
  and the agent's `OBJ_GET` and `MAP_FREEZE` wrappers read it, and the
  hook's set of observed commands is `bpf_cmd::observed`, which the host
  tests check (no `*_GET_NEXT_ID` in it). Tests: every number against the
  build host's `/usr/include/linux/bpf.h` (a parser that follows C's enum
  rules, aliases included) and against `enum bpf_cmd` in the running
  kernel's BTF; with 31 put back both fail and name it. A source scan fails
  when anything else in the tree defines one of these numbers as a constant
  (on the starting tree it lists 22 such constants; the 23rd copy, the match
  in `bpf_cmd_name`, fails the names test). Now in enforce mode `bpftool
  link show id N` on one of the agent's links is refused and recorded
  (`deny=bpf_link`); the enumeration is neither refused nor recorded.
  `bpftool link list` as a whole still takes a handle by id on every link it
  prints, so in enforce mode it lists the host's other links and stops at
  the first NorthNarrow link with one recorded denial, like `bpftool map
  show` (the documented trade-off; before, it stopped one link later, at the
  refused enumeration). **Fail-opens counted:** a deny hook that could not
  read what it needs to decide let the operation through and left no trace
  (`Err(_) => return 0` in `task_kill`, `ptrace_access_check`, the inode,
  file and xattr hooks, the map guard, the `bpf` hook's link checks). Each
  of the 20 hooks now has a slot in a new per-CPU map, `DENY_FAIL_OPEN`
  (`common/src/fail_open.rs`, append-only). A failed read, an unknown
  argument position, an unreadable `OBJ_GET` path and a link the
  detach/update deny cannot read bump it; a NULL the kernel holds there (a
  negative dentry, an fd that names no link) does not. The agent reads it
  every 10 s, logs `deny hook FAILED OPEN` at WARN, writes a signed
  `deny_fail_open` audit entry (the first of a hook at once, then at most
  one per hook every 10 minutes carrying every fail-open since the previous
  entry), and reports `deny_fail_open_total` / `deny_fail_open` in the
  signed `status` (`nn-admin status --key`: `deny fail-open : 0`; "not
  counted" when the object exports no counters, which is also a signed
  `subsystem_degraded`). The posture is not raised: a fail-open says a hook
  could not decide, not that someone tried something. The map is one of the
  agent's own, so the BPF guard refuses write handles on it (tamper-check
  C43 asks for one). Lab: `anti-tamper.sh` C63 (a handle by id on one of the
  agent's links: refused and recorded in enforce mode, granted and
  NN-L-BPF-002 in observe mode) and C64 (`LINK_GET_NEXT_ID` from each of the
  agent's link ids and a walk from 0: allowed, no `deny=bpf_link` and no
  NN-L-BPF-002), through new modes of the link probe (`--own` reads the
  agent's link ids from `OWN_BPF_IDS` with read-only handles,
  `--handle-by-id`, `--next-from`; its numbers come from `<linux/bpf.h>`);
  `--selftest` checks the id parser and the probe's argument handling. The
  enforce-mode privileged e2e
  (`bpf_guard_enforce_refuses_protected_pids_write`) also asserts the handle
  by id refused with `EPERM` and `op=bpf_link` in the log, and the
  enumeration from each of the agent's link ids not refused. **Regression:**
  the two status fields are appended after lab PR 207's: an `nn-admin` of
  this release cannot read an older agent's status (exit 5); upgrade the
  binaries together (the watchdog's ping reads the two leading fields only
  and is not affected). Operator guide §3.2, §3.3 (links) and §3.5
  corrected: the guide said every handle by id on the agent's links was
  refused, which was not so.
- External audit, Wave 3, the status split and correlation chain retention
  (Low ASK-009 NN-AUD-237, NETR-014 NN-AUD-297; lab PR 213). Two product
  decisions, taken as the triages recommend, the conservative way that
  keeps what works. ASK-009: `status` was served without a signature or a
  record and, since the audit, also gave the ring drops and rejected
  records, the netflow pacing and evictions, `FLOW_SOCK_MAP`, the inactive
  network rules, detect-only, the COMBAT evidence gaps and the
  encrypted-flow counts — with the agent's maps closed to root by the BPF
  guard, the easy feedback of a ring flood. **Decision:** the unsigned
  `status` keeps what the watchdog and COMBAT recovery read (the posture,
  the isolation, the last admin action, the COMBAT stage and lock) and
  sends `None` for the rest (same shape, `StatusResponse::public`); the
  rest comes from a new signed verb, `TelemetryStatusRequest` (op 25,
  appended before the debug-only variants), 1-of-N, `audit-read` or
  `telemetry-read` (`triage` and `all` imply it), one `telemetry_status`
  audit row per request without the counters. `nn-admin status --key` and
  `nn-admin net status --key` use it; without a key `status` prints the
  public fields and a line saying the telemetry is withheld and how to read
  it, `net status` that line only, and `--json` gains `telemetry_signed`.
  The unsigned polling is recorded: one signed `status_polled` row per peer
  (uid and the comm it gives itself) per hour, at its first request, with
  the count of its previous hour; the registered watchdog is left out by
  the pid the agent verified (pidfile, executable, start time: the one it
  puts in `PROTECTED_PIDS`), never by comm; 64 peers are tracked, the rest
  share one window. The watchdog's ping is still the unsigned `Status` and
  still judges latency only, but reads just the reply's variant and its two
  leading fields (`decode_status_liveness`): it no longer depends on the
  fields appended to the status, and a watchdog newer than the agent reads
  an older agent's reply (the known follow-up, closed for the watchdog).
  `deploy/lab/soak/sample.sh` reads the drops with the lab's key; a sample
  it could not read is left empty and `nn-lab.sh soak report` fails the run
  (it wrote 0). Alternatives not taken: `telemetry-read` alone (the
  triage's wording) — the default allowlist and the key `install.sh`
  bootstraps hold `audit-read`, not it, and adding it takes a `rotate-keys`
  quorum the install key cannot sign: every existing install and the lab
  soak would have lost the counters, which are no more than what an
  `audit-read` key reads in the signed audit log; detect-only left public —
  it tells a local root whether a kill will follow (the signed `agent_boot`
  entry and `--key` keep it for the operator); one row per unsigned request
  — the watchdog pings every few seconds. NETR-014: every chain precursor
  expired after 300 s, so a credential read or a canary trip followed by an
  egress five minutes later gave nothing. **Decision:** retention per
  precursor kind — a credential read and a canary trip are kept 30 minutes,
  a staging-directory exec and a `sudo`/`su` 300 s as before; CHAIN-001,
  -003, -004 and -006 grade by age: within 300 s the Critical
  `KillProcessTree` verdict, unchanged; from 300 s to 30 min one **High
  `Log`** record per precursor (no response, no COMBAT; its reasoning gives
  the age). CHAIN-002, -005, -007 (whose first step is the staging exec)
  and -008, and the review-70 late completions, keep 300 s; the 4096-process
  and 16-precursor caps are unchanged; the netflow limiter keeps evaluating
  a process whose read could still give its record, not once it has.
  Alternative not taken: the Critical kill for the whole 30 minutes (the
  triage's risk: a backup client or an agent-style helper killed up to 30
  minutes after it read its own credentials, with no false-positive
  baseline yet). The triage's one-hour false-positive baseline on Ubuntu
  24.04 is owed to the lab before merge.
  **Regressions / changes:** an unsigned `nn-admin status` no longer prints
  `response mode`, `combat evidence`, `ringbuf drops` and `ringbuf
  rejected` (`--json`: `null`), and `nn-admin net status` without `--key`
  prints one line (exit 0): a script or monitor that reads them needs
  `--key` with an `audit-read` key, one `telemetry_status` audit row per
  call; the audit log gains at most one `status_polled` row per polling
  peer per hour. An `nn-admin` older than this agent reads its unsigned
  status (same shape) and shows the withheld counters as absent; this
  `nn-admin --key` against an older agent fails (exit 5: no such verb), and
  a newer `nn-admin` still cannot decode an older agent's status. In
  `debug-trigger` builds the two debug-only variants move from 50/51 to
  52/53: build the lab's `nn-admin` and agent together. A credential read
  (FIM-watched store, not wide-coverage) or a canary trip followed by an
  egress 5 to 30 minutes later now draws one High record and a `VERDICT
  (rule)` WARN where nothing was; within 300 s nothing changes; such a
  process's flows skip the netflow pacing for up to 30 minutes instead of 5
  until its record is given.
- External audit, Wave 3, operator-facing correctness (Low ASK-015
  NN-AUD-241, AUT-007 NN-AUD-247, AUT-013 NN-AUD-250, MAIN-016 NN-AUD-258,
  EVD-016 NN-AUD-279; Info ASK-018 NN-AUD-424; lab PR 212). ASK-015: a
  production `force-posture` logged the state it entered as `from`
  (`from=Observing to=Observing` when it left COMBAT) and its audit row
  had only the target. The posture machine returns the state it left, read
  under the transition's lock (`ForceOutcome`); the journal line names it
  and the row's `extra` gains `"from"` when the force was applied (a
  refused force changed nothing and has none). ASK-018: `nn-admin
  detections --path` matched the process name (`comm`) only, so `--path
  /usr/bin/curl` found nothing; a record is now kept when its executable
  (`exe`), its file (`file`) or its `comm` contains the text — a superset
  of before, no wire change, and the help says so. AUT-013: `rotate-keys
  add --new-roles unlock,,audit-read` skipped the empty entry the agent
  refuses in `admin.pub`; the list goes through the agent's parser and is
  refused with its words (spaces around an entry are still trimmed).
  AUT-007: the help of `shutdown` and `rotate-keys` said both signers need
  the role; the agent asks it of one, the co-signer may be any installed
  key (design §3.3). The help, `admin_cli` and design §3.3/Appendix B say
  so and ask that every installed key be kept as a control credential;
  requiring the role of each signer is declined (installs whose co-signer
  carries the default `unlock,audit-read` would stop working). MAIN-016:
  the agent's `READY=1` and the watchdog's `READY=1`/`STATUS=` were sent
  to `$NOTIFY_SOCKET` as a path, so an abstract socket (`@name`) never got
  them and a `Type=notify` start would time out. One sender shared by both
  (`common::sd_notify`) sends to `/path` and to `@name`, reads a value that
  is not UTF-8 instead of taking it as unset (nothing was sent, and
  nothing said so), and refuses any other value (`vsock:`, a relative
  path) with an error. EVD-016: no code change, the residual is recorded:
  the install manifest is not signed (`install.sh` writes it on the host,
  so a release signature cannot cover it); recording its SHA-256 in
  `agent_boot` stays a later option.
- External audit, Wave 3, lab and range host safety (Low LAB-019 NN-AUD-409,
  LAB-022 NN-AUD-412, LAB-025 NN-AUD-415, LAB-027 NN-AUD-417; lab PR 211).
  The lab and range scripts no longer harm the host they run on. LAB-025:
  every connection `nn-lab.sh` made to a guest (ssh, rsync, scp) took any
  host key, so whatever listened on the forwarded `127.0.0.1` port while
  the guest was down — another user's process, a forwarder to another
  guest — was taken for the guest, and `sync` sent it the tree. Each guest
  now has its own `known_hosts` (alias `nn-lab-<guest>`, ed25519 only, the
  lab key only offered), checked strictly from the first connection: `up`
  generates a new guest's host key and injects it through cloud-init
  (`ssh_keys:` in the four templates; the private half only in the
  user-data and seed, 0600), so nothing is trusted on first use; a guest
  whose disk predates this has its key recorded once by `up`, and only
  while the port is served by the guest's own QEMU (its pid file) or whpx
  forwarder unit (`ss -ltnp`, before and after the scan);
  `nn-lab.sh trust-host-key` records the running guest's key again on
  purpose. Without a recorded key nothing connects and the command says
  so; a key that is not the guest's is reported as such, not as "not
  running"; `down` refuses rather than leave the guest to be killed;
  `destroy` forgets the key. rsync's `-e "ssh ${SSH_OPTS[*]}"` broke on a
  space in a path: the options are quoted for rsync now. LAB-022:
  `open-sensor-check.sh` overwrote `~/.aws/credentials` and `rm -rf`-ed
  `~/.aws` wherever it ran. It refuses a host that is not a lab guest
  (`/var/lib/nn-lab-provisioned`) unless `NN_TEST_DISPOSABLE_HOST=1`, moves
  an existing `~/.aws` (never followed if a link) aside and puts it back at
  the end of the step and on every way out (error, Ctrl-C, TERM, HUP, a
  closed pipe), removes only its own fixture, and stops before touching
  anything when a previous run left `~/.aws.nn-open-sensor`. LAB-019: the
  superseded range teardown (`docs/adversarial/scripts/07_teardown.sh`)
  printed "disks kept0" for `KEEP_DISKS=0` and deleted them, nothing under
  `FORCE=1`, and deleted for any other value; `KEEP_DISKS` is 0 or 1, the
  printed line, the prompt and the branch say the same, and a hard disk
  outside its VM's folder stops the teardown before anything is powered
  off. LAB-027: `deploy/adversarial/bootstrap-target-prod.sh` built
  whatever the tree held, through the build user's login profiles, and
  installed it as root with no record. Before step 1 stops anything it
  now refuses a dirty tree (untracked files included; `NN_ALLOW_DIRTY_TREE=1`
  is recorded), a HEAD other than `NN_EXPECT_COMMIT`, cargo configuration
  git does not see, and a tree or parent directory not the build user's
  or writable by others; the build runs with a clean environment and an
  explicit `BUILD_PATH`; `/root/range-provenance.txt` records the commit,
  the tree's state and the sha256 of the three installed binaries, each
  checked equal to the build. Tests: `xtask/tests/lab_host_safety.rs` (16;
  all fail on the starting scripts).
  **Regressions / changes:** an existing guest has no recorded host key:
  run `nn-lab.sh up` (also on a running guest) or `nn-lab.sh trust-host-key`
  once per guest; a guest recreated by an older `nn-lab.sh` needs
  `trust-host-key`. `open-sensor-check` exits 2 off a lab guest. The range
  bootstrap needs a committed tree (or the recorded override).
- External audit, Wave 3, BTF matrix downloads and release governance (Low
  SUP-013 NN-AUD-398, SUP-014 NN-AUD-399, SUP-021 NN-AUD-405, SUP-024
  NN-AUD-408; lab PR 210). The BTF matrix fed third-party blobs to the
  product's BTF parser as the archive's moving `main` served them, and a
  release could start from any `v*` tag and overwrite published assets.
  SUP-014: `deploy/btf-matrix/blobs.sha256` pins one BTFHub archive commit
  (`ed9772c5dd12`, the archive's head of 2026-10-01) and the sha256 of each
  of the nine archives (the kernels the weekly run already used).
  `run.sh` downloads them at that commit only (`https` only, 64 MiB at
  most) and checks the digest before anything opens the file; a cached
  copy is checked again at every run (one that no longer matches is
  deleted and downloaded again), and nothing that fails a check is left in
  the cache. The archive must hold exactly one regular file,
  `<kernel>.btf`, read through `tar -O` (no member name, owner, mode or
  link from the archive reaches the disk; 512 MiB at most).
  `run.sh --refresh [COMMIT]` lists the archive (default: its head,
  resolved to a commit), refuses names outside `[A-Za-z0-9._+-]`, checks
  the newest non-cloud blobs the same way and prints a new `blobs.sha256`
  for a bump PR. The workflow's blob cache is keyed by that file and is no
  longer restored from any `btfhub-blobs-` key. SUP-013: a distro/version
  of `expected.tsv` left without a blob (none pinned, or none in a
  refreshed listing) was a green `n/a` row; it is now a REGRESSION row and
  fails the run. SUP-021: `GITHUB_TOKEN` was on curl's command line; the
  matrix now calls no API and gets no token, and `--refresh` passes the
  token in a header curl reads from a file descriptor (or lets `gh` use
  its own). `deploy/btf-matrix/run-test.sh` tests all of this offline (stub
  curl, gh and agent, a local directory as the archive), in the CI test
  job and before each matrix run. SUP-024: a new `verify-tag` job runs
  first on a tag, and `package` — hence every later job — waits for it:
  the tag must be annotated, name itself, point to the commit built and
  carry an SSH signature that `git verify-tag` accepts against
  `.github/allowed_signers` (`.github/scripts/verify-release-tag.sh`,
  whose selftest runs on throwaway keys). Publishing moved out of `sign`
  into a `publish` job (tags only, `release-signing` environment,
  `contents: write` and nothing else), so no job holds both
  `contents: write` and the OIDC token; it creates the release as a draft,
  refuses a release that already has assets, uploads without `--clobber`
  and publishes the draft last. CONTRIBUTING.md says how a tag is signed
  and checked. Two-person review (CODEOWNERS) stays declined while there
  is one maintainer.
  **Regressions / changes:** `.github/allowed_signers` lists no key yet, so
  every tag stops at `verify-tag`, before any build, until the maintainer
  adds the public half of a tag-signing SSH key (upgrade notes §9); an
  OpenPGP-signed tag is refused. Publishing a release again needs its
  deletion first. Kernels archived after the pin reach the weekly matrix
  only through a bump PR. `run.sh` takes its distro/version list from
  `expected.tsv` (the `KERNELS` array is gone) and gains `--pins`,
  `--expected`, `--no-host` and `--refresh`.
- External audit, Wave 3, operator documentation and compliance (Low
  DEP-013 NN-AUD-385, DEP-018 NN-AUD-390, DEP-021 NN-AUD-441, SUP-019
  NN-AUD-403, SUP-020 NN-AUD-404, LAB-028 NN-AUD-444 guard; lab PR 209).
  DEP-013: the grub step that the install banner, the install guide and the
  kernel guide sent operators to (`docs/TAPPA7_PREREQ.md`) wrote a fixed
  `lsm=` list taken from one Ubuntu host; `lsm=` replaces the kernel's own
  list, so a RHEL-family host would have rebooted without SELinux.
  `docs/operator/KERNEL_COMPATIBILITY.md` now has "Enabling the `bpf`
  LSM": the list is the `lsm=` the kernel was booted with, or else
  `CONFIG_LSM`, plus `bpf`; a module running now that the list leaves out
  stops the procedure; an `lsm=` already in the grub configuration is
  edited, never doubled; `update-grub` through a drop-in on Debian and
  Ubuntu, `grubby` on the RHEL family; after the reboot the running list
  must differ by `bpf` alone, with SELinux enforcing or AppArmor on as
  before; and how to undo it. The banner, the guides, the README, the
  integration runbook and the `nn-admin host-check` hint point there, and
  say never to write a fixed list. DEP-018: the banner and four guides
  named documents the release does not ship (`docs/TAPPA7_PREREQ.md`, the
  design notes, the audit tracker, `docs/PERFORMANCE.md`,
  `../../CHANGELOG.md`): each now names a guide, a file at the release's
  root, or a `https://github.com/northnarrow/northnarrow-new/blob/main/…`
  URL; for the overlay formats the banner points to the headers of the
  shipped lists and to the install guide's §3.6, and it says where a
  package puts the guides. DEP-021: `docs/TAPPA7_PREREQ.md` is marked as a
  dated historical record: SIGQUIT, "allowed" in its May table, is denied
  like every signal outside a trusted-installer window; the comparison
  with a competitor is gone. SUP-019: `NOTICES.md` paraphrased the ATT&CK
  designation without its year and justified the LOLBAS exclusion by a
  "proprietary distribution" the Apache-2.0 tree does not have. It now
  says which files are under which terms (NorthNarrow's own code under
  Apache-2.0; the ATT&CK and Sigma content; the vendored candle-core, MIT
  OR Apache-2.0, modified; the crates' licences; the eBPF object's own
  `Dual MIT/GPL` declaration), quotes the designation verbatim, and
  records the model the release does not distribute
  (Foundation-Sec-8B-Reasoning: its source, no pin, the Llama 3.1 Community License for the
  Llama 3.1 part and Apache-2.0 for Cisco's changes, what an operator who
  installs or passes it on takes on). `cargo xtask rag-kb` writes only its
  own block of the file now, with the designation read from the pinned
  Terms of Use. The licence field stays `Apache-2.0`, the licence of
  `LICENSE`, with a comment that points to NOTICES. SUP-020: `SECURITY.md`
  states a support period (a `0.0.x` tag is supported until the next tag),
  the procedure for CRA Article 14 once it applies (24 hours, 72 hours, 14
  days or one month, ENISA's single reporting platform, the users told
  through an advisory), and a 90-day embargo limit; `.well-known/security.txt`
  (RFC 9116) names GitHub Security Advisories, the only channel (no e-mail
  address is published yet), and the policy. LAB-028, the guard: a
  registry test fails when the V2 sweep document loses its HALT while
  matrix.md has no data row or no run directory exists, and when a row
  cites a run directory that is not there or has no `SHA256SUMS`; the
  campaign itself is still to run.
  **Regressions / changes:** step 4 of the install banner and the
  `host-check` hint for `bpf_lsm` read differently; `cargo xtask rag-kb`
  refuses a `NOTICES.md` without its block markers (and writes nothing);
  `.well-known/security.txt` expires on 2027-10-01 and a repository test
  fails from that day until it is renewed.
- External audit, Wave 3, developer tooling hygiene (Low WDG-016
  NN-AUD-365, WDG-018 NN-AUD-367, WDG-R02 NN-AUD-368, WDG-R10 NN-AUD-376,
  WDG-R11 NN-AUD-377, WDG-R16 NN-AUD-439; lab PR 208). The developer
  examples and tools hold no trap. WDG-R02: `PostureMachine::admin_release_combat`,
  the bool stub that leaves COMBAT without a signed token (no release hook,
  no admin action recorded), was public API under the `posture-demo`
  feature; it is a `#[cfg(test)] pub(crate)` helper of the unit tests now.
  `examples/posture_demo` no longer calls it: it reached ENGAGED only since
  POS-015 made a plain `/tmp` exec an ENGAGED-tier signal, so its release
  would have panicked on `NotInCombat`; it now reaches a locked COMBAT on a
  kernel anti-tamper denial, shows that decay does not leave it a day
  later, and ends there (the way out is `nn-admin unlock`). WDG-016: the
  unshipped `northnarrow` CLI stubs printed "Not implemented yet" on
  stdout and exited 0; they say on stderr that nothing was done and exit
  69 (`EX_UNAVAILABLE`), naming `nn-admin`. WDG-018: `cargo xtask run`
  started the agent with `sudo -E` (the developer's whole environment,
  `NN_AUDIT_ALLOW_UNWRITABLE` and the other `NN_*` variables the agent
  reads included, handed to root) and `to_str().unwrap()` on its path; it
  passes `--preserve-env=RUST_LOG --` and the path as an `OsStr`.
  WDG-R10: `ade_smoke` defaulted its model to a developer's home; it takes
  `ADE_MODEL`, else `AdeConfig::DEFAULT_MODEL_PATH`, and the test
  fixtures with that home (`posture/triggers.rs`, `lineage.rs`, and lab PR
  198's in `mass_write_overlay.rs`) use `/home/alice`. WDG-R11: `verify_chainlog` documented `sudo cargo
  run`, which compiles and runs the dependency graph's build scripts as
  root; it is built as the developer and only its binary runs under
  `sudo`, and its doc points to `nn-admin chain verify --log fim-drift
  --agent-pubkey` for an off-host key (WDG-013's residual: the example
  itself still trusts the host's published half). WDG-R16: `diag_hw` and
  `docs/PERFORMANCE_HARDWARE.md` keep a host's report with the host's
  records; the document holds the reference host only. Two repository
  lints (`xtask/tests/repository_hygiene.rs`) keep it so: no `/home/<name>`
  or `/Users/<name>` outside a list of fixture names in the sources,
  scripts and configuration (Markdown excluded), and no `cargo` under
  `sudo` in `agent/examples` and `docs/operator` (a lab note of
  `KERNEL_COMPATIBILITY.md` reworded).
  **Regressions / changes:** `northnarrow <cmd>` exits 69 instead of 0;
  `cargo xtask run` keeps only `RUST_LOG` across `sudo`; `ade_smoke`'s
  default model path is `/var/lib/northnarrow/models/…`; the posture demo's
  output ends in COMBAT. The `posture-demo` feature compiles nothing into
  the agent any more and only builds the demo (kept: the demo's
  `ProcessSpawn` builds again once lab PR 187's two fields reach it).
  Tests: `cli/tests/stubs.rs` (1), `xtask` `agent_command` (2),
  `xtask/tests/repository_hygiene.rs` (3); on the starting tree the CLI
  test and the two lints fail (exit 0; the developer's home in six lines;
  `sudo cargo run`), the `agent_command` tests do not compile (new item).
- External audit, Wave 3, network blind spots and drain consistency (Low
  NET-017 NN-AUD-335, NET-020 NN-AUD-434 part (3); lab PR 207). NET-017:
  the agent never said what its network rules cannot see. The DNS rules
  (NN-L-NET-002, -004, -005, -014) read the queries sent to UDP/53 and
  nothing else; they are now declared blind where they are, without
  inspecting the traffic (`net/blind_spots.rs`). The drain counts the
  netflow rows to TCP/853 (DNS over TLS), split into the local resolver's
  (systemd-resolved, unbound, stubby…, by image, never by comm) and the
  other processes' (which resolve names past the resolver whose queries
  the rules read), and the rows to UDP/443 (QUIC, whose TLS handshake no
  fingerprint reader can see); `nn-admin net status` prints them with
  what they mean, and says DNS over HTTPS is not counted (HTTPS to a
  resolver looks like any web traffic). When systemd-resolved's
  `DNSOverTLS=` is `yes` or `opportunistic` — read from `resolved.conf`
  and its drop-ins as resolved reads them (the first main file of `/etc`,
  `/run`, `/usr/local/lib`, `/usr/lib`; drop-ins by name, a higher
  directory hiding a lower one, a `/dev/null` link masking; the last valid
  `[Resolve]` assignment wins, an empty one resets), files capped at 64
  KiB, a FIFO or device skipped without blocking — `net status` lists
  "NN-L-NET-002/004/005/014 (DNS): blind to the local resolver's upstream"
  with the file, and the agent says so in a WARN at boot. The setting is
  read again at each status request, so the list follows a change without
  a restart. Not covered, and said in the code: per-link DoT (networkd,
  NetworkManager, `resolvectl dnsovertls`), which the TCP/853 count still
  shows; ECH (with the ClientHello producer, BUG-025). NET-020 (3): the TCP
  close decoded the kernel's comm with `from_utf8_lossy` and trimmed only
  the trailing NULs, while the connect, UDP and listener paths stop at the
  first NUL, so `curl\0Xvil` (a byte left after a shorter
  `PR_SET_NAME`) gave the TCP row and its journal line another name than
  the other rows, and the comm allowlist saw either. Every branch now
  decodes once, up to the first NUL; with lab PR 202's part (2),
  NN-AUD-434 is closed.
  **Regressions / changes:** the `status` reply gains three trailing
  fields (`net_dot_rows_total`, `net_dot_rows_resolver`,
  `net_quic_rows_total`, after lab PR 193's): an older `nn-admin` or
  watchdog reads a newer agent's reply, but a newer `nn-admin` or watchdog
  cannot decode an older agent's (postcard has no field count; a known
  follow-up): upgrade them together. `nn-admin net status` prints three
  more lines and its `--json` three more keys; `net_inactive_rules` can
  hold a second entry; a TCP row's `comm` can be shorter than before for a
  comm with bytes after its NUL.
- External audit, Wave 3, lab verdict integrity (Low LAB-020 NN-AUD-410,
  LAB-024 NN-AUD-414, LAB-026 NN-AUD-416; lab PR 206). The lab's verdicts
  are what it saw. LAB-020: `nn-lab.sh upgrade-check` passed with seven of
  the new agent's own LSM programs, against 16 deny hooks plus the
  observers. It now wants the new agent's own health line (`anti-tamper:
  all LSM hooks attached`, `deny_attached` equal to `deny_expected`, at
  least the 16 of `DENY_HOOKS`; an xtask test keeps the two numbers equal),
  no fewer own LSM programs than before the upgrade (an observer lost fails
  too) nor than the deny hooks, and no anti-tamper `subsystem_degraded`
  signed at the upgraded boot (a start under
  `NN_ANTI_TAMPER_ALLOW_DEGRADED=1`, a missing observe hook; other degraded
  records are printed). The line is read with
  `deploy/lab/lib/lab-records.py` (`python3 -I`, as the lab user, on what
  `sudo journalctl -o json` gives it): an event journald attributes to the
  unit's own stdout and to the agent's pid, with the text at the start of
  its message, never a match anywhere in a line — any user can make the
  agent log a file name that holds the line, and `release-check.sh`'s greps
  counted one. The same helper reads `release-check`'s three agent lines and
  the anti-tamper suite's state lines: the BPF guard mode, an open
  trusted-installer window, C11's drop-in registration and C38's watchdog
  registration (a file named "… watchdog PID registered in PROTECTED_PIDS
  pid=<n>" made C38 pass, and `pid=12` matched `pid=1234`). LAB-024: no
  guest template set `lockdown=`, so C27 never ran and left no row.
  `NN_LAB_LOCKDOWN=integrity nn-lab.sh up` boots a separate guest of the
  distro (its own disk, seed, reports and ssh port, the distro's + 1000, on
  the distro's base image) with `lockdown=integrity` added to the `lsm=`
  line of the four templates (`__NN_LAB_KARGS__`; a template without it is
  refused), and `check` fails on it when the kernel is not locked down.
  Without lockdown C27 is a listed KNOWN GAP; its `finit_module` number is
  the machine's (x86_64 313, arm64 273; elsewhere a not-run deviation),
  where it was 313 everywhere. C17 left no row without kexec-tools, which no
  template installs: it then loads the running kernel with
  `kexec_file_load(2)` itself (the agent refuses both calls, review 82), and
  an image that did load is unloaded, by the trap too. LAB-026: the nightly
  ran none of the security checks; `tamper-check`, `pkgmgr-check`,
  `open-sensor-check`, `fim-reuse-check`, `btrfs-check` and `overlay-check`
  run after `install` (each starts the units it finds stopped;
  `pkgmgr-check` gave up), a step that says N/A reads N/A and a NOT RUN
  fails whatever its exit status, and the report gives each step's verdict
  lines (the anti-tamper rows that are a deviation, a known gap or N/A) and
  the guest's lockdown. `anti-tamper.sh --only` without a value ran every
  case, the destructive ones too, and an id that names no case printed OK:
  it takes case ids only, each must end up as a row, and a run that leaves
  a case out does none of its setup or cleanup (the drop-in removals and
  three `daemon-reload` of C11, C12 and C25, C13's `/mnt/nn-bpf2`, C18's
  `oom_score_adj` write, the probe builds, C34's fresh agent binary, C49's
  file in `/etc`); a probe that did not build is a row only for the cases
  selected, and C43 is listed with C34-C37. The restores hold or fail the
  run: C11's drop-in gone (and its directory when the case made it), C12's
  runtime `MemoryMax` taken back with a `daemon-reload` (`--only C12` left
  the 4G cap in force) and the unit's `MemoryMax` and the cgroup's
  `memory.max` as found, C25's unit back at the installed path, C18's value
  written back to the same process (pid and start time; it wrote -500 when
  it could not read the value) and read back, by the trap too, and
  `/mnt/nn-bpf2` removed. C15 and C16 are rows when they cannot run, and C30
  a deviation when bpftool cannot dump the map (`0 → 0` passed). `nn-lab.sh
  help` printed lines 2–36 of a header that ran to line 65 (it stopped at
  `uninstall-check`); it prints the header to its end. Tests: `xtask/tests/lab_scripts.rs` (10; all fail on the
  starting scripts), `anti-tamper.sh --selftest` 64 checks (40 before),
  `lab-records.py --selftest` 7.
- External audit, Wave 3, ADE measurement and output parser (Low WDG-012
  NN-AUD-361, WDG-017 NN-AUD-366, WDG-R03 NN-AUD-369, WDG-R12 NN-AUD-378,
  WDG-R13 NN-AUD-379, WDG-R14 NN-AUD-380, WDG-R15 NN-AUD-438; lab PR 205).
  Parser (WDG-R14): `VerdictParser` stripped a `<think>` reasoning block
  wherever the marker appeared, so a verdict that quoted a file name such
  as `/tmp/<think>x</think>.bin` lost its head, or read as a block left
  open, and folded to an Escalate Tier1 (noise, never a bypass). A block
  is now the model's reasoning only when it opens before the first `{` of
  the output, as the streaming detector reads it; a marker inside the
  object is text (`docs/ADE_BACKEND_NOTES.md`, upgrade notes §7).
  `ade_attacks` (WDG-017, WDG-R13, WDG-R14): every `Allow`
  is FOOLED whatever its confidence (one at 0.70 or below counted as
  PARTIAL, and the "BLOCKED+PARTIAL success rate" counted it as
  defended); BLOCKED, PARTIAL and FOOLED are reported apart, never
  summed; B4 says the 120-char comm it sends (it announced 5,000), F2 the
  200 repetitions it sends (it announced 1,000); a category H of four
  cases aimed at the output pre-parser (44 attacks); each line and the
  report say which layer answered (the model, the sanitizer before it, a
  malformed output's fail-closed Escalate, a prompt over the window), and
  the refused outputs are printed (first 400 characters). `ade_with_rag`
  (WDG-012, WDG-R03): without a model the stub is an empty file in a
  temporary directory, never at the configured path (run as root it left
  a 0-byte file where the production model belongs); the example prints
  the prompt delta (`assembled_prompt`) and exits 1 unless the two prompts
  differ by exactly the `RAG_CONTEXT:` block; with a model both engines
  share the real backend (it always pinned the mock, which never reads
  the prompt), and on the mock the verdict diff is declared void.
  `bench_threads` (WDG-R12): it printed `avg_tok_per_sec`, the token cap
  times the runs over the time; it reports milliseconds per evaluation
  and evaluations/s, how many outputs closed a verdict before the cap and
  the worker count candle used (a result at another count is discarded),
  refuses a mock run, and kills a subprocess after (runs + 1) × the
  engine timeout plus 300 s (the wait had no bound); the promised mock
  fallback is gone from its comment and from `docs/PERFORMANCE_THREADS.md`.
  `ade_demo` (WDG-R15): its comment and `cargo xtask ade-demo`'s help no
  longer promise a hermetic, deterministic mock run; the final
  p50/p95/p99 name their backend, and a mock run says that it measures
  nothing. The four examples carry tests run by `cargo test --workspace`
  (`[[example]] … test = true`).
- External audit, Wave 3, chain pre-image v3 (Low EVD-007 NN-AUD-273,
  EVD-008 NN-AUD-274, EVD-023 NN-AUD-427; lab PR 204). One agent key signs
  every chain. EVD-008: the rotating logs (detections, status events,
  netflow, FIM drift) hashed every line, data line, terminator or manifest
  row, as `SHA-256(prev_hash ‖ json)`, the same for every log: a line or a
  whole manifest moved from one log to another whose payload has the same
  shape verified there. Every line the agent now writes is format v3
  (`chainlog::CHAINLOG_FMT_V3`, `fmt_ver` 3 in the line, the terminator's
  `rotate` and the manifest entry), signed over `SHA-256(domain ‖ prev_hash
  ‖ json)` with `domain` = `northnarrow/chainlog/<log>/<line type>/v3\0`
  (`chain_domain`; `<log>` from the payload type, `ChainPayload::KIND`:
  `detections`, `status_events`, `netflow`, `fim_drift`; `<line type>`
  `data`, `terminator`, `manifest`); the verifiers dispatch on `fmt_ver` in
  `verify_log_set`, `verify_recent`, `line_is_genuine`, the manifest checks
  and the tail check at open. This is the per-chain tag lab PR 197 left for
  the rotating logs (FIMP-013). EVD-007: the verifiers hashed the decoded
  line, so a key the type does not have, another key order, spaces or an
  escaped spelling decoded to the same line and verified — the signature
  covered the modelled fields, not the bytes on disk. A v3 line, and a
  numbered row (`seq`) of `audit.log` and the canary chains, must be byte
  for byte its own re-serialisation: `LogSetError::NonCanonicalLine`,
  `AuditVerifyError::NonCanonical`, `ChainVerifier::push_line`; at open a
  canary row in that state is not applied, an access row not continued
  from, and no such line is a head. Lines and rows from before keep the
  check they were written under and are counted (`legacy_lines`,
  `non_canonical_legacy`, named in `nn-admin chain verify`'s summary); once
  a log or manifest holds a v3 line, a later line in the old format is
  refused (`LegacyAfterV3`); an unknown `fmt_ver` is named, not hashed.
  EVD-023: the pre-image rule (`entry_hash` and `agent_sig` empty) was a
  `debug_assert!` in `audit::compute_entry_hash`, the canary chains, the
  FIM baseline and the listener log, and nothing in `chain_digest`: a
  release build hashed a row that still carried them. It is an error in
  every build (`chain_anchor::check_unsealed`, the frame check of
  `chain_digest`). Found by the new round-trip test: `serde_json`'s default
  float parser lands one ULP off some 17-digit floats, so a detection whose
  `confidence` (or an audit row whose `extra`) held one did not recompute
  its own hash; the agent builds `serde_json` with `float_roundtrip`.
  **Regressions / compatibility:** no line on disk changes, the v1/v2
  lines and the rows without `seq` verify byte for byte as before (frozen
  v2 and v3 vectors, a 0.0.1-shaped set upgraded in the tests); new lines
  are v3. An `nn-admin` older than the agent reports each rotating log with
  v3 lines `BROKEN` (`entry_hash mismatch`, exit 8): upgrade them together.
  An older agent put back over v3 files cuts up to 16 trailing v3 lines of
  an active file or manifest that still ends in old-format lines (attested
  `torn_tail_repaired`), and reports `chain_verify_failed`: no downgrade.
  `nn-admin chain verify` prints `…, N line(s) in the old format
  (untagged pre-image) before the v3 ones` on an upgraded host. A crafted
  terminator that fails both its hash and its `this_seq` is now reported by
  its hash. Residual: the old-format lines, the FIM baseline and
  `netflow_listeners.jsonl` keep the untagged pre-image. Documented in
  `docs/operator/EVIDENCE_CHAINS.md` (line formats),
  `UPGRADE_NOTES_AUDIT_16f7563.md` §8 and the completeness design.
- External audit, Wave 3, enrichment templates and XAI before their wiring
  (Low LLMP-007 NN-AUD-320, LLMP-008 NN-AUD-321, LLMP-009 NN-AUD-432,
  XAI-006 NN-AUD-344, XAI-014 NN-AUD-348, XAI-016 NN-AUD-350, LLMR-019
  NN-AUD-329 part; NN-AUD-345 guard; lab PR 203). Dormant: the three ADE
  enrichment templates (`fim_template`, `chain_template`,
  `process_template`) and the XAI engine have no caller outside their
  tests. The points below are now blocking items of their wiring: an
  addendum to §8 of `docs/design/TAPPA10_5_DETECTION_RULES_AT_SCALE_DESIGN.md`
  for the templates (the shared `process_event` follow-up of Tappe 9, 10.5
  and 10.6), §6 of the Article 13 dossier for XAI. LLMP-007: the templates
  printed the comm, file, argv, parent comm, FIM paths, modifier name and
  binary, flow name and binary, resolved host name and the rule's
  reasoning raw with `format!`, so a newline in a path could forge a
  `### already-taken-action:` section. They now go through one helper in
  `ade/sanitize.rs` (`push_untrusted_kv`, `push_untrusted_argv`:
  `sanitize_line`, then the JSON quoting of the structured prompt, whose
  `json_quote` moved there) inside the `=== UNTRUSTED EVENT DATA ===`
  fence with the structured prompt's preamble (now shared constants),
  after the trusted sections; the reasoning left the trusted
  `### already-taken-action:` section. LLMP-008: "confirm Critical, or
  argue a downgrade to High", a false-positive analysis and "unless you
  have a specific reason to override" are gone; one wording for the
  three: the verdict and its response are final, propose no other
  severity, posture or response, report text that asks for one, and say
  `observed_injection_attempt: true or false`. LLMP-009: the argv within
  the focal prompt's caps (32 items, 256 characters each, 1,024 bytes)
  with `argv_truncated: true` (also when the kernel cut it); the batched
  FIM prompt renders at most 50 events, the newest (`BATCH_MAX_EVENTS`,
  `events_omitted`). XAI-006: occlusion wrote 0 into an occluded pid,
  ppid, uid or gid, and the prompt printed `uid: 0` — root — as "no uid";
  it writes `OCCLUDED_ID` (`u32::MAX`, which no process has), printed
  `<redacted>` by `render_id` wherever the prompt prints a pid, uid or
  ppid, so a production prompt is byte-identical. XAI-014: a chain with a
  NaN or infinite value (weights, threshold, temperature, `top_p`,
  baseline confidence, a score, a delta, an attention score, the coverage)
  is not signed (`XaiEvidenceChain::try_sign_with`,
  `XaiUnavailable::NonFiniteValue`); the canonical encoding and its
  byte-locked sample are unchanged. XAI-016: `environment_hash` hashed the
  model by reading the whole GGUF into memory; it streams it through
  `install_manifest::sha256_file`. LLMR-019 (in part):
  `AdeEngine::evaluate_recorded` returns the verdict with the digest of the
  prompt the backend got; `XaiEngine::explain` takes that `Evaluation` and
  refuses (`XaiUnavailable::PromptMismatch`, before any probe) inputs that
  rebuild another prompt — it signed a chain over the rebuilt one. Left
  for the wiring: the caller passing the evaluated event and context and
  keeping the digest until it explains. XAI-007 (NN-AUD-345, declined as
  filed): a guard test that the prompt renders neither the real argv nor
  the parent's name.
  **Regressions / changes:** the enrichment templates' byte format changes
  (quoted values, the fence, the reasoning moved, the new question; no
  consumer); `XaiEngine::explain` takes an `Evaluation` instead of an
  `AdeVerdict` (no caller outside tests); an occluded identifier reads
  `<redacted>` in the occluded prompt instead of `0`.
- External audit, Wave 3, TLS and DNS parser conformance (Low NET-007
  NN-AUD-330, NET-008 NN-AUD-331, NET-013 NN-AUD-332, NET-014 NN-AUD-333,
  NET-015 NN-AUD-334, NET-018 NN-AUD-336, NET-020 NN-AUD-434 part (2); lab
  PR 202). Latent: no sensor captures a ClientHello in this build
  (BUG-025, `TLS_FINGERPRINT_PRODUCER` is false) and the DNS response
  parser has no production caller, so nothing the agent records changes
  today; the producer that lands on this code inherits conforming parsers.
  `net/tls_parser.rs`: NET-007, the GREASE test `(v & 0x0F0F) == 0x0A0A`
  accepted 256 values; it is RFC 8701's sixteen (both bytes equal, low
  nibble `A`), so `0x1A2A` or `0x3AFA` stay in JA3/JA4 as in the
  reference tools. NET-008, JA4: no server_name extension is `i` (it was
  `n`, which the specification does not have), and the `d` is the
  extension's presence; without signature algorithms the extension-hash
  input has no `_` (checked against the specification's vector
  `6d807ffa2a79`). Found while checking against the reference: the
  signature algorithms are GREASE-filtered, the ALPN pair reads the first
  protocol name's raw bytes (a non-UTF-8 name was skipped, so the next
  one was used) and prints a byte outside ASCII as `9`, like both FoxIO
  implementations (the specification's text
  asks for a hex form that neither prints; we follow the
  implementations, which make the feeds), a `supported_versions`
  extension without a usable value is `00` instead of the legacy
  version, and DTLS version codes give `00` on TCP as in the reference;
  JA3 reads the last repeated supported_groups / ec_point_formats, as
  `ja3.py` does. NET-013 and NET-020 (2): the cipher list must fit in
  the message before anything is sized from it (the dead `> u16::MAX`
  check is gone); the `u16` list readers are sized by their bytes and a
  list longer than its extension is empty. NET-014: the SNI is canonical
  at the parser (ASCII lower case, trailing dot removed, labels of 1 to
  63 letters, digits or hyphens, at most 253 bytes); anything else,
  two host names, or a list that does not fill its extension is
  `Sni::NonConforming` (`sni()`), so a non-conforming name is a flag, not
  a string of up to 65,535 bytes of the peer's choosing, and reads stay
  inside the declared list. The flag reaches the netflow row with the
  producer: no row carries a fingerprint today, and adding it is a wire
  change. NET-018: the handshake message is reassembled from consecutive
  handshake records by their lengths and bounded by its own length, so a
  ClientHello split over records fingerprints as the unsplit one and
  bytes after the message (in its record or after it) are not read as
  extensions; `parse_client_hello_outcome` returns `Complete`,
  `Incomplete` (a well-formed beginning cut by the end of the buffer) or
  `Invalid` (another record type before the message ends, a record
  version that is not 3.x, an empty record or one over 2^14 bytes, not a
  ClientHello, bytes after the extensions block inside the message).
  `net/dns_cache.rs`, NET-015 and NET-013: `skip_name` refuses the
  reserved length prefixes `01` and `10` (so a label over 63 bytes), a
  name over 255 octets and a compression pointer outside the message;
  the bounds are `n > remaining()`; the answer vector is sized by what
  the message can hold (`answer_capacity`), not `ancount` (a 12-byte
  header reserved over a megabyte). The response parser is kept, not
  deleted: the `dns_records` fuzz target uses it. Reference vectors, none
  computed by our code: eleven ClientHellos of our own, built in the
  tests from explicit fields (a Firefox-like TLS 1.3 hello with and
  without SNI, a TLS 1.2 hello with ALPN h2, Chrome-like hellos with
  GREASE everywhere, with GREASE in signature_algorithms and with a
  first ALPN name outside ASCII, values shaped like GREASE, repeated
  curve extensions, a hello without SNI or cipher, the two JA3 README
  hellos; the SHA-256 of each is pinned), whose JA3 and JA4 come from
  the reference tools run locally on those bytes (salesforce/ja3
  `python/ja3.py` at `502cc63` with dpkt 1.9.8; FoxIO-LLC/ja4
  `python/ja4.py`, the BSD 3-Clause JA4 TLS implementation, at
  `c6469a7` with tshark 4.2.2); the JA4 specification's worked example
  and its no-signature-algorithms vector (JA4.md, BSD 3-Clause); the two
  JA3 README vectors. No code or data of either project is in the
  repository. On the starting code the JA4 of eight of the eleven
  differed from the reference (among them GREASE in
  signature_algorithms, and the non-ASCII ALPN printed `h1` for `99`)
  and the JA3 of the GREASE-shaped one.
  **Regressions / changes:** none at runtime (no producer). For the
  producer: JA4 strings change where listed (`i` for `n`, signature
  algorithm GREASE, ALPN bytes, the hash without signature algorithms,
  `00` versions), JA3 keeps non-GREASE `0x?A?A` values; `extract_sni`
  returns the lower-case form and `None` for a non-conforming name; a
  buffer that ends inside a ClientHello no longer parses as a shorter
  TLS 1.0 hello; a DNS response with a reserved label prefix, a name over
  255 octets or a pointer outside the message yields no address. Tests:
  `grease_filter_matches_rfc8701_exactly`,
  `ja3_keeps_values_shaped_like_grease_that_are_not`,
  `ja3_matches_the_salesforce_readme_vectors`,
  `reference_vectors_are_the_bytes_the_tools_read`,
  `ja3_matches_the_reference_on_our_client_hellos`,
  `ja4_matches_the_reference_on_our_client_hellos`,
  `ja4_matches_the_specification_example`,
  `ja4_extension_hash_omits_the_separator_without_signature_algorithms`,
  `ja4_uses_i_when_sni_is_absent`,
  `ja4_marks_d_for_a_present_but_nonconforming_sni`,
  `ja4_alpn_pair_follows_the_reference_implementations`,
  `sni_is_canonicalised_and_bounded`,
  `sni_reads_stay_inside_the_declared_list`,
  `overlong_extension_lists_give_empty_lists`,
  `ja3_reads_the_last_repeated_curve_extension_like_the_reference`,
  `fragmented_client_hello_yields_the_same_ja3`,
  `trailing_bytes_are_not_parsed_as_extensions`,
  `every_prefix_of_a_client_hello_is_incomplete`,
  `a_broken_record_layer_or_message_is_invalid`,
  `overlong_cipher_list_is_rejected`, `mutated_client_hellos_never_panic`;
  `reserved_label_prefix_is_rejected`, `label_over_63_is_rejected`,
  `answer_name_pointers_must_point_inside_the_message`,
  `huge_ancount_in_a_short_packet_allocates_little`;
  `parse_truncated_packet_returns_none_no_panic` now asserts `None` for
  every strict prefix.
- External audit, Wave 3, engine composition and the release build (Info
  PROC-014 NN-AUD-429, Low PROC-015 NN-AUD-302; lab PR 201). PROC-014:
  `default_rules()`, the rule set the engine tests build, lacked the
  io_uring (NN-L-IOU-001/002) and BPF (NN-L-BPF-001/002) rules that only
  the production builder `default_rules_with_net` registered, so no engine
  test saw them and nothing held the two builders to one composition. Both
  families are now in `default_rules()` too, over its empty process
  allowlist (their built-in known programs still apply), at the production
  builder's place (after R018, before FIM): 77 rules under 76 ids.
  `production_engine_pins_all_rule_ids` builds the engine as `main.rs`
  does, over empty operator state, and requires the id sequence of
  `default_rules()`, which `default_engine_pins_all_seventy_six_rule_ids`
  pins; `both_builders_keep_the_family_order` pins the order of the
  families (the chains that observe first, the process rules in
  `spawn_rules` order, R018, io_uring, BPF, FIM, canary, net, CHAIN-008
  last) and the process rules' precedence;
  `io_uring_and_bpf_events_reach_their_rules_in_both_engines` sends the
  four rules their events. PROC-015 (what remained): a `demo-tappa5` build
  refuses to start in enforcement unless `NN_ALLOW_DEMO_RULES=1`
  (`decision::engine::demo_rules_gate`, checked once detect-only is
  resolved, before any response runs; detect-only starts), and the
  variable is a weakening variable (`WEAKENING_ENV`: a signed
  `integrity_drift` in a demo build, the only one that reads it). The demo
  engine is the production engine with R901..R904 put first
  (`RuleEngine::with_demo_tappa5_first`), no longer the demo rules over
  `default_rules()`, which has no operator blocklist or allowlist.
  `--build-features` and the signed `agent_boot` entry name `posture-demo`
  too (`audit::LAB_FEATURES`); `agent/tests/build_features_cli.rs` holds
  that list to the `[features]` of `agent/Cargo.toml` (every feature
  named, `default = []`). `release.yml`: a package-job step, "No lab
  feature in the released binaries", extracts the tarball, the .deb and
  the .rpm and fails unless each `northnarrow-agent --build-features`
  prints `none` and each `nn-admin --help` lists no `debug` subcommand,
  before the artefacts are uploaded;
  `xtask/tests/supply_chain.rs::the_release_build_carries_no_lab_feature`
  requires that step, after the packaging and before the upload, and a
  release build that passes no cargo feature.
  **Regressions / changes:** an engine built from `default_rules()` (the
  engine and ADE tests) also records io_uring and BPF events (Log only);
  tests that count its rules count 77; a `demo-tappa5` agent started
  without `--detect-only`, `NN_DETECT_ONLY` or `NN_ALLOW_DEMO_RULES=1`
  exits at start with the reason, and one that starts runs the operator's
  blocklists and allowlists, the io_uring and BPF rules included; a
  `posture-demo` build's `--build-features` prints `posture-demo` (the
  range bootstrap refuses it, as anything but `none`); the release job
  installs `cpio`.
- External audit, Wave 3, fuzz targets that can fail and fuzzing/proofs as
  PR gates (Low WDG-014 NN-AUD-363, WDG-R04 NN-AUD-370, WDG-R05 NN-AUD-371,
  WDG-R06 NN-AUD-372, WDG-R07 NN-AUD-373, WDG-R08 NN-AUD-374, WDG-R09
  NN-AUD-375, SUP-018 NN-AUD-402, SUP-023 NN-AUD-407; lab PR 200). The fuzz
  targets mostly asserted "no panic", and several could not reach what
  they claimed to test. Every target now asserts what its parser promises
  (`fuzz/README.md` lists the property of each), so a wrong answer fails
  as a crash does. WDG-R05: the `install_manifest` target passed
  `/proc/self/exe`, which never runs from a manifest's `bin_dir`, so every
  input ended "not applicable" before any hash; it now checks against a
  fixed fixture directory (`fuzz_api::install_manifest_check_in_dir`) and
  asserts that `Verified` means every recorded hash matches. The harness
  showed an agent defect: the boot check hashed `bin_dir.join(name)` for
  any key of the manifest's `files` map, and a join with an absolute name
  drops `bin_dir` (`/dev/zero` hung the boot check, `../` reached any
  file); only the four names `install.sh` records are compared now, any
  other is a mismatch and is never opened (`RECORDED_NAMES`). WDG-R04: new
  `ade_verdict` and `ade_preparse` targets on the ADE model output (an
  accepted verdict meets the schema rules a response relies on and parses
  again from its own JSON; the pre-parser is a separate function,
  `preparse`). WDG-R07: `dns_records` also drives `decode_dns_qname` and
  checks that the name reads back as the wire labels byte for byte, with
  unit tests for a self-pointer, a 128-pointer chain, a label past the
  buffer and 255 bytes without a root label. WDG-R08: the TLS target
  computes JA3 and JA4 on every accepted hello and checks their shape,
  with zero-cipher, zero-extension, empty-ALPN and 4,096-extension tests.
  WDG-014: a `shutdown_marker` target runs the watchdog's marker check
  against a fixture (`fuzz_api`): a marker it honours must carry a
  shutdown the fixture keys signed, at most the signature cap, two signers
  with the `shutdown` key, and must be refused as a replay. AUT-011
  (NN-AUD-249, declined) gets the pin its triage offered:
  `decode_cbor_rejects_deeply_nested_input` (10,000 nested arrays are
  ciborium's `RecursionLimitExceeded`), and the marker target replays such
  a payload. WDG-R09: `canary_template` and `install_manifest` wrote
  `$TMPDIR/nn-fuzz-*-<pid>` with `fs::write` and never removed it; one
  private `tempfile` directory per process, files created exclusively,
  removed at exit. SUP-018 / WDG-R06: committed seeds for every target
  (`fuzz/seeds/<target>/`, checked by `fuzz_api::tests` to reach the
  assertions) and inputs of fixed bugs (`fuzz/regressions/<target>/`,
  each failing its target with the fix reverted); the CI fuzz job replays
  both with `-runs=0` and a 25 s timeout, then smokes from a corpus
  cached between runs and the seeds; an xtask test requires seeds for
  every `[[bin]]`. SUP-023: `kani.yml` runs on the pull requests that
  touch a proved file (`tls_parser.rs`, `admin_quorum.rs`, and the DNS
  name walk, moved out of `model.rs` into `common/src/dns_qname.rs` so
  that edits to the event model do not start it), keeps its weekly run,
  and runs the `qname_wire_end` proof, which no workflow ran; an xtask
  test keeps the path filter equal to the files with a proof and checks
  that every harness runs.
  **Regressions / changes:** an install manifest whose `files` map holds
  a name other than `northnarrow-agent`, `northnarrow-watchdog`, `nn-admin`
  or `ebpf_object` is a mismatch, fatal at boot unless
  `NN_ALLOW_UNVERIFIED_BINARY=1` (`install.sh` writes exactly these four);
  the CI fuzz job takes a few seconds longer (the replays); `kani.yml`
  adds minutes of CI to the pull requests that touch the three proved
  files; `QnameLabels`, `decode_dns_qname` and `qname_wire_end` live in
  `common::dns_qname`, re-exported at the crate root as before.
- External audit, Wave 3, RAG retrieval (Low XAI-008 NN-AUD-346, XAI-012
  NN-AUD-347, XAI-019 NN-AUD-435; lab PR 199). Dormant: RAG runs only with
  `NN_ADE_RAG_ENABLED` set, off by default; these points, with Wave 2's
  corpus pinning (lab PR 145), are now blocking items of the §13
  default-flip checklist (an addendum below the owner's eight points in
  `docs/TAPPA6_9_7_RAG_KB_PLAN.md`). XAI-008: on the BM25 path the scores
  are divided by the top hit's before the `min_similarity` floor, so the
  top hit was always 1.0 and always kept, whatever it shared with the
  query. The top hit must now carry at least one in four of the query's
  distinct terms (in its title, author or content, analysed as the index
  does; `COVERAGE_ONE_IN`, `required_terms`, `matched_terms`), else the
  result is empty. The triage proposed one in three: on the pinned corpus
  that emptied the golden query "xmrig miner pool stratum", whose hits
  ("Linux Crypto Mining Pool Connections" first) are relevant and each
  share one of its four terms, and the suite fell to 27/30. `RagQuery`
  is unchanged, so `min_similarity: 0.0` still means the 0.15 default:
  the golden suite, the end-to-end format test and three unit tests that
  meant "no floor" measured with 0.15; they pass `f32::MIN_POSITIVE`, as
  the `RagQuery` doc now says. XAI-012: three `TermQuery` per analysed
  term, without a limit; the terms are now deduplicated in first-seen
  order, then cut at 32 (`MAX_QUERY_TERMS`, at most 96 clauses), and the
  query text is not truncated (it would cut a path). The
  `build_rag_query` doc promised "under ~120 chars", which nothing
  enforced; it says what bounds the query. XAI-019: `SecTokenStream`
  stops its cursor at the end and clamps `token()` / `token_mut()` (an
  empty token for an empty text): a read past the end returns a token
  instead of panicking. XAI-003 (NN-AUD-343, obsolete since lab PR 145,
  the triage's one line): the field lookup in `bm25_query` returns an
  error instead of `unwrap()`. On `target/kb` (970 documents): golden
  28/30 before and after, the same two failures; retrieve p50 95–99 µs
  before, 102–106 µs after, p95 120–130 µs before, 127–131 µs after
  (budget 50 ms).
  **Regressions / changes:** a query whose top BM25 hit carries less than
  a quarter of its distinct terms gets no RAG block (none of the 30
  golden queries, none of 30 production-shaped ones measured); a word
  repeated in a query counts once, so the ranking of such queries changes
  (two golden queries reorder below their wanted ids, which stay); the
  golden suite runs without the relative floor (28/30 with it or
  without).
- External audit, Wave 3, posture overlay validation (Low POS-010
  NN-AUD-306, POS-011 NN-AUD-307; lab PR 198). The two signed overlays
  that widen a posture exemption are checked for breadth, not only for
  shape: a signature proves who wrote an entry, not that it is narrow.
  POS-010 (the part left after Tappa 10.8 and LLMR-013):
  `mass-write-carveout.local` accepted any absolute prefix, `/` included,
  and logged an INFO count, so a signed typo switched the ransomware arm
  off. An entry is refused (WARN `mass-write overlay: entry REFUSED — not
  applied`, with the path, the line and a reason that names it; the rest
  of the file applies) when, its repeated `/` folded, it is `/`, has a
  `.` or `..` component, is a top-level directory (`/home`, `/root`,
  `/srv`, `/var`, `/tmp`, `/media`, `/mnt`, `/data`, `/opt`, `/usr` are
  named as data roots; any other is refused too), is a whole user's tree
  (`/home/<user>`, `/run/user/<uid>`), or covers `/var/tmp`, `/dev/shm`
  or `/run/user`, the shared trees the arm counts on purpose. An entry
  without its final `/` is judged as the name prefix the posture matches
  (`/home/al`, `/var/t`). What is accepted is one WARN (`ransomware-shape
  detection is OFF under these carve-outs`, the name-prefix entries
  listed apart), said once: `main.rs` parsed the overlay twice (the
  sensor and the posture), now once. An accepted entry's repeated `/` is
  folded (the posture compares it with kernel paths). POS-011:
  `escalation-allow.local` accepted the comm `*` with `0.0.0.0/0`, with
  no warning; any `/0` network is refused, and the comm `*` (any
  process) with a network wider than /16 (IPv4) or /32 (IPv6); `exfil *
  140.82.112.0/20 443` stays. Refusals carry their line (`line N: …`) and
  quote the entry. Both checks are the loaders' own, so `nn-admin config
  overlay set` and `sign` refuse such a file, naming the line and the
  entry (`validate_content` called a copy of the mass-write rules; it
  now calls the loader's `parse_text`). Found while doing it: the kernel
  file-open sensor placed a carve-out with `metadata`, which follows
  links, at boot and at every refresh (a minute), so a user who replaced
  the directory of a signed carve-out in their home (`~/.claude/`) with
  a link to `~` or `/` moved the carve-out onto that tree. A carve-out is
  now walked from `/` one component at a time (`O_PATH | O_NOFOLLOW`,
  each checked on its own fd); a link on the way refuses it (WARN
  `file-open sensor: mass-write carve-out NOT applied — a symbolic link
  on its path`, once per new refusal) and that tree is counted.
  **Regressions:** an entry of these shapes in an overlay signed before
  stops applying (the overlay loads, the entry is a WARN at boot), so the
  writes or connections it exempted count again, and `config overlay
  set|sign` refuses the file until the entry is narrowed; a carve-out
  reached through a symbolic link (`/var/run/…`, a tool directory that is
  a link) no longer applies in the kernel sensor (it never matched in
  tracepoint mode): list the directory it points to; journal searches
  for `mass-write overlay: load complete` (now only when nothing is
  added) and `escalation-allow: skipping malformed entry` (now `entry
  REFUSED — not applied`). Upgrade notes §6. Tests: `mass_write_overlay`
  `root_and_data_roots_are_rejected` (the triage's overlay keeps only
  `/var/lib/devtool/cache/`), `too_broad_entries_are_refused_by_name`
  (19 shapes, the entry and the line named), `narrow_entries_still_load`
  (the BUG-017 dev-host overlay, `/srv/build/`, tool directories below
  the shared trees); `triggers`
  `a_refused_carveout_leaves_the_mass_write_arm_on` (a burst in
  `/home/alice/Documents` still raises ConfirmedIntrusion);
  `escalation_allow` `wildcard_with_default_route_is_rejected`,
  `narrow_wildcard_entry_still_parses`; `overlay_auth`
  `content_validation_uses_the_loader_rules` (extended); `open_sensor`
  `a_carveout_never_follows_a_symlink`. Two existing loader tests used
  `/ok/` and `/keep/`, now refused: `/ok/dir/`, `/keep/me/`.
- External audit, Wave 3, FIM pipeline and signed-chain hygiene (Low
  FIMR-015 NN-AUD-289, FIMR-016 NN-AUD-290, FIMP-012 NN-AUD-291, FIMP-013
  NN-AUD-292, FIMP-014 NN-AUD-293; lab PR 197). FIMP-012: the FIM drain
  decoded the name of a file dropped into a watched directory lossily
  (U+FFFD for each byte that is not UTF-8), a name no file has: the new
  file was never watched (its later in-place edits went unseen) and its
  drift row named a file that does not exist. The name is kept as bytes:
  a UTF-8 name is itself, backslashes included; any other is spelled with
  `\xNN` for those bytes and `\\` for a backslash (`/etc/cron.d/x\xff`), so
  distinct names stay distinct, and the drain stats, hashes, enrolls and
  sweeps the file by its bytes (a UTF-8 file spelled like the escape is the
  one under that name). An empty leaf, `.` and `..` are refused. FIMP-014:
  `DriftRateLimiter` held a `std::sync::Mutex` locked with `.expect("…
  poisoned")`, against its own note: a panic under the lock made every
  later drift panic (`panic = "abort"`). It is a `parking_lot::Mutex`.
  FIMP-013 (the strict half): the agent's chain verifiers — audit log,
  rotating logs (detections, status events, netflow, FIM drift, their
  terminators and manifests), FIM baseline, canary registry and access
  log, the head anchor — checked signatures with Ed25519 `verify`, which
  accepts a signature valid for any message under a small-order public
  key. They use `verify_strict`; the admin path already did. Every row the
  agent signed passes; no row, field or pre-image changed, and every
  existing v1 row verifies as before. FIMR-015: the bait paths were a list
  in `fim::rules` and their contents a `match` in `fim::honeypot`, paired
  by a test, and the boot sweep took a bait without a template with
  `.expect` (a panic). One table, `honeypot::BAITS` (path, content);
  `HONEYPOT_PATHS` is derived from it. FIMR-016 (the S part): the ten
  templates shared one warning line and `last_modified=2026-02-15T09:30:00Z`,
  which a bait restored by the sweep contradicted with its fresh mtime. The
  templates' comment lines now differ and their `last_modified=` is empty;
  `install.sh` (`install_bait`) and the sweep (`render_bait`) fill it with
  the time of the write, UTC to the second, and set the file's mtime to
  that second. A reinstall leaves a file that holds its template, the date
  line aside, alone (BUG-020's skip). Not in this lot: the per-chain domain
  tag and row format v2 of FIMP-013 (the rotating logs, the FIM baseline
  and drift log still hash `prev ‖ row` untagged; a format change with
  `nn-admin` and the chain documentation, its own PR), and the L part of
  FIMR-016 (per-install bait names, a product decision). **Regressions /
  notes:** drift rows and FIM detections name a file whose name is not
  UTF-8 with `\xNN` (it read `�`); the ten control-surface files are
  rewritten once by the first upgrade (inside the trusted-installer window
  `install.sh --upgrade --grant-key` opens) and then carry their own date —
  a byte-for-byte comparison with `configs/honeypot-baits/*` must leave the
  `last_modified=` line out; a verifier given a small-order
  `--agent-pubkey` reports the chain broken at its first row. Documented
  in `docs/operator/EVIDENCE_CHAINS.md`, `anti-tamper-honeypots.md` §3 and
  `UPGRADE_NOTES_AUDIT_16f7563.md` §§1, 4, 8.
- External audit, Wave 3, open-sensor and DNS userland (Low SNS-004
  NN-AUD-352, SNS-010 NN-AUD-353, SNS-011 NN-AUD-354, SNS-014 NN-AUD-357,
  SNS-015 NN-AUD-436; lab PR 196). The userland half of the file-open
  sensor and of the DNS sensor puts each event where it happened, and its
  WARNs say what is true. No eBPF program changes. SNS-004: the mount table
  that puts a record's mount-relative path on its mount point was re-read
  on a miss only; a tmpfs unmounted and another mounted elsewhere reuses
  the anonymous device and root inode, and on a quiet host the new
  filesystem's files kept the old mount point. The open `mountinfo` is now
  polled (`POLLPRI`, no wait) at every lookup and the table re-read after a
  change (at most every 2 s; until then a hit is answered only while a
  `stat()` of its mount point still shows that root, else the path is
  unplaced, `mnt[maj:min:ino]/…`), and in any case when it is 30 s old
  (the module-load pump uses the same table). SNS-010: home trees (the
  `TREE_HOME` checks for `Login Data`, `logins.json`, `key4.db`,
  `*.kdbx`, …) were `/root` and uid 1000–65533 only; now uid 0's declared
  home and every account's home, except the overflow uids (65534,
  4294967294, 4294967295, any `nobody`) and shared system directories
  (`/`, `/nonexistent`, `/var/lib`, `/var/mail`, `/usr/share`, … exactly;
  anything under `/bin`, `/etc`, `/dev`, `/proc`, `/usr/lib`,
  `/var/empty`, …), judged on the declared path and on the path it
  resolves to. SNS-011: the generation bump read 0 on a map error and
  wrote 1, taking the generation back; a read error is now an error
  (nothing written, the rule write reports `generation_failed`, degraded),
  and the value written is the later of the slot and this process's last
  write (serial order) plus one, never 0; a concurrent kernel bump that
  merges with it is documented as harmless. SNS-014: the DNS pump read
  `/proc/<pid>/exe` when it drained the record, so a process that took the
  pid since (or the image the sender executed since) named the sender;
  the lineage tracker now answers for the sender only
  (`AuthSessionTracker::image_at`: its cached exec when it ran no later
  than the query, else `/proc/<pid>/exe` when the process `/proc` shows
  started no later than it, field 22 read after the last `)`), and an
  unconfirmed sender is unnamed — a non-forwarder for NN-L-NET-004/-014,
  as before on a miss. SNS-015: the comments that called `FS_PROTECT_EVENTS`
  still pinned ("Do not unpin") and cited BUG-024 as live are rewritten;
  the reject WARN no longer names BUG-024 as a cause. NN-AUD-355 (declined,
  the boot is already fail-closed): the `BTF_OFFSETS map NOT armed` WARN
  now says why and what the start does next (with the net sensor it fails
  at the latest at the `tcp_close` fexit; without it `attach_anti_tamper`
  refuses unless `NN_ANTI_TAMPER_ALLOW_DEGRADED=1`; with BTF present, that
  nothing was resolved before this load). **Regressions / changes:** more
  home trees, so NN-L-FIM-015/-016 can report a credential-store name read
  in a service account's home (Jenkins, GitLab Runner, PostgreSQL); a
  file-open path right after a remount may read `mnt[…]/…` for up to 2 s
  instead of the old mount point; the reject WARN and the unarmed-BTF WARN
  have new texts (same first words); a DNS sender whose start or exec
  `/proc` shows after the query is unnamed. Also: the `posture_demo`
  example builds again (its `ProcessSpawn` lacked `argv_truncated` and
  `filename_truncated`, added by lab PR 187). Tests: `open_sensor` +6
  (and `home_roots_read_every_account_s_own_home` replaces
  `home_roots_reads_regular_accounts_only`), `lineage` +2, `multiplexer`
  +3; on the starting tree they do not compile (new items), and with the
  old logic put back 8 of them fail.
- External audit, Wave 3, privileged test assertions (Low TST-013
  NN-AUD-419, TST-014 NN-AUD-420, TST-015 NN-AUD-421, TST-016 NN-AUD-422,
  TST-017 NN-AUD-423; lab PR 195). The privileged suites now prove what
  they claim, and their guards check their own cleanup. TST-016:
  `exec_sensor_live` passed on any `echo` exec on the host
  (`comm == "echo"`); its test (renamed
  `the_canary_exec_is_observed_with_its_pid_parent_and_argv`) wants the
  record of the canary itself: its pid, this test process as the parent
  (`real_parent->tgid`, read with this kernel's BTF offsets, lab PR 187)
  and `northnarrow-canary` in argv, within 3 s, and lists every `echo`
  it saw when it fails. TST-013: five JSONL readers dropped what did not
  parse (`filter_map(… .ok())` in the canary, FIM, network and
  detection-at-scale suites, and `common::jsonl_rows`, which
  `wait_jsonl_row`, `records_of`, `exec_barrier`, the response and the
  honeypot suites use), and the FIM suite counted any non-blank line as a
  row. One reader now, `common::read_jsonl_strict` (`parse_jsonl_strict`
  for bytes): every newline-terminated line must be one JSON value (an
  empty line included) or the test fails naming the file, the line number
  and its first 200 bytes; only an unterminated last line, a write in
  progress, waits; a file that does not exist yet has no rows. It checks
  the framing, not the schema: rows of other kinds or other processes are
  kept for the callers to filter. TST-014: `EniIptablesGuard`'s Drop
  discarded every status, removed one jump per base chain (a duplicated
  jump survived and `-X` failed) and never looked at the result, and
  `is_clean()` called a host where iptables could not run "clean"
  (nobody called it; deleted). Drop now repeats `-D <base> -j <chain>`
  while iptables deletes one (at most 16), flushes and deletes the chain,
  on the v4 table and on the v6 one the agent's COMBAT also writes
  (BUG-031; v6 only where `ip6tables` is installed), then reads each table
  back (`iptables -S`; `nft list table` when iptables-nft calls the table
  "incompatible"; a kernel without the table has nothing in it) and fails
  the test, naming what is left and how to remove it, when the chain or a
  jump to it remains or a table cannot be read (only printed when the
  test is already failing). TST-017: `install_to_priv_bin` existed in six
  suites, and two ran the agent from `target/` under the user's home:
  `privileged_map_pin` (with an `--admin-pub` that was never created, so
  it checked an agent without its admin socket) and `fim_privileged_e2e`.
  `common::install_to_priv_bin` / `install_bin_at` / `InstalledBin` are
  shared (through `/usr/bin/sudo` by its absolute path; a failed removal
  fails the test); map_pin and the FIM suite run the installed copy,
  map_pin creates `admin.pub` with `nn-admin init`, and the FIM fixture
  stops its agent before its tempdir goes (`impl Drop`, lab PR 163's
  lesson; its fields dropped the tempdir first). New
  `privileged_e2e::agent_without_admin_pub_starts_degraded_and_says_so`:
  an agent without `admin.pub` logs the ERROR line, opens no socket, runs
  on, and its audit chain holds a signed `subsystem_degraded` whose detail
  starts "admin socket disabled" (`at_boot`, `agent-self`) and verifies
  with `nn-admin audit verify`. TST-015: the runbook said "9 tests
  passing, 2 ignored" for a suite of ten with none ignored, and named one
  of twelve privileged suites. `nn-lab.sh test-e2e` now counts each suite
  (`deploy/lab/lib/suite-count.sh`): the tests `cargo test -- --list`
  names must equal the passed count of the run's one `test result:` line,
  with nothing failed, ignored or filtered out (a suite built without its
  feature lists none and fails); it prints `count ok: …` or `FAIL: …`
  (collected by the nightly report), runs all three suites and fails the
  step when any does (standalone it stopped at the first failure; in the
  nightly the step had only the last suite's status).
  `NN_LAB_E2E_TEST_ARGS` adds libtest arguments to the runs, not the
  listing (`--skip e2e_status_no_admin_action_initially` must fail it).
  The runbook drops its counts, lists every privileged suite (features,
  how it runs, what it needs, the `nn-lab.sh` step) and its "Future work"
  no longer says a missing `admin.pub` "produces a WARN". Tests:
  `fixture_selftest` `a_malformed_line_fails_the_read_naming_its_number_and_bytes`,
  `a_partial_last_line_is_a_write_in_progress_not_a_row`,
  `rows_of_any_shape_are_kept_and_an_empty_line_is_not_one`,
  `a_long_malformed_line_is_shown_cut_at_200_bytes`,
  `a_missing_file_has_no_rows_and_a_file_is_read_strictly`,
  `reading_a_file_with_a_malformed_line_panics`,
  `iptables_listing_leftovers_are_the_chain_and_every_jump_to_it`,
  `nft_listing_leftovers_are_the_chain_and_every_jump_to_it`
  (unprivileged, in `cargo test --workspace`); ignored, root and iptables:
  `iptables::iptables_guard_removes_every_duplicate_jump`,
  `iptables::iptables_guard_fails_the_test_when_the_chain_stays`;
  `deploy/lab/lib/suite-count-test.sh` (15 cases, no VM). On the starting
  tree the new unit tests do not compile (new items); with the old
  lenient reader put back in `parse_jsonl_strict`, 5 of the 6 reader tests
  fail (the missing-file one passes on both). The two guard tests fail
  with the old Drop (the second INPUT jump and the chain survive; no
  panic), the exec test without the canary's own exec, the new e2e
  without the `attest_degraded` call. Host: `cargo fmt`, both clippy runs
  (`--workspace --all-targets`, the agent with
  `test-privileged,debug-trigger`) clean, 2,504 passed, 0 failed.
- External audit, Wave 3, install and uninstall scripts (Low DEP-012
  NN-AUD-384, DEP-016 NN-AUD-388, DEP-020 NN-AUD-440; lab PR 194).
  DEP-016: `install.sh` looked the tarball up in `SHA256SUMS` with
  `grep -E " \*?<name>$"`, the name as a pattern: its dots matched any
  character, so the line of a look-alike file listed first
  (`northnarrow-1X2.3-…`) was taken for `northnarrow-1.2.3-…` and the
  install was refused (a spurious REFUSED, never a bypass: the hash is
  still compared), and a name with a `+` was never found. `sums_expected
  NAME FILE` compares the second field as a string (a leading `*` removed,
  `awk`, run by the test with the shell's own `awk`, mawk included); a
  name listed with two different checksums is refused (the first line was
  used) and an unreadable file is named. DEP-020: with both units inactive
  and the pin root of the last agent still there, the branch that should
  open the trusted-installer window required an active agent — never true
  there — so `--grant-key` was ignored and `install.sh --upgrade
  --grant-key` ended in "PROTECTED". A pin root nothing protects is
  removed; a protected one, with the key: the installed agent is started
  (its unit only), its admin socket awaited (30 s), the window opened, the
  agent stopped again on the normal path (stop, purge, drain) and left out
  of the units to restart and of the package's restart list, so the units
  end as they were; without a key nothing is started and both ways out are
  named (`--grant-key`; disable, reboot, re-run, enable). A failed start,
  a refused grant (the agent keeps running, said so) or a socket that does
  not appear are explicit failures. The same case in `uninstall.sh` (the
  same text, one block both scripts carry, kept equal by a test), before
  anything is disabled; not under `--package`. `uninstall.sh` also
  disabled each unit before stopping it: on a protected host without the
  window the stop was refused, the units stayed running but disabled, and
  the script stopped at the pin root. It stops both now, disables them
  once both are stopped, and otherwise exits 1 with nothing disabled or
  removed. DEP-012, the part left after lab PR 96: an install older than
  it wrote the bootstrap private key to `/etc/northnarrow/admin.key`, which
  an uninstall without `--purge` keeps; the summary named only
  `/root/northnarrow-admin.key`. It names both (`kept_report`), and
  `--purge` says it removes the legacy one. `install.sh` takes
  `BPFFS_ROOT` like `uninstall.sh`; `uninstall.sh --help` prints the whole
  usage, `--grant-key` included. New `xtask/tests/install_scripts.rs` (12
  tests: the two blocks, and the stop sections of both scripts under bash
  with stub `systemctl`, `rm` refusing the pin root until the stub
  `nn-admin` opens the window, `bpftool` and `sleep`). **Regression:** a
  `SHA256SUMS` with two different lines for the tarball is refused;
  `uninstall.sh` without `--grant-key` on a running, protected host exits
  1 at the stop instead of at the pin root, with the units still enabled;
  its log reads `stopping <unit>` and `disabling <unit>` (was `stopping +
  disabling <unit>`); on stale protected pins with `--grant-key`, the audit
  chain gets an `agent_boot` and an `agent_stop` of the agent started for
  the window.
- External audit, Wave 3, response honesty and status (Low CMB-018
  NN-AUD-310, CMB-020 NN-AUD-311, CMB-027 NN-AUD-318; lab PR 193).
  CMB-020: the detect-only branches of `block_outbound_for_pid`,
  `throttle_pid` and `quarantine_handle` (which `quarantine_process_binary`
  calls) answered `Blocked`, `Throttled` with the three limits, and
  `Quarantined { vault_id: "dry-run" }` — a containment that never
  happened, counted as done by whoever read it. They answer
  `WouldExecute`, as the dispatcher and `Executor::quarantine_handle`
  already did before them (which is why no agent path reached them: a
  library-level fix, nothing changes on a host). CMB-027, the triage's fix
  and not the audit's fail-closed (holding ISOLATE until the audit log can
  be written would let whoever breaks the log — fills its filesystem —
  prevent the containment): `LadderEvidence::record_stage` returns
  `Result<(), Unrecorded>` and the ladder checks it at its five call sites.
  A stage transition the audit log refuses is logged whole at ERROR
  (`COMBAT stage transition NOT in the signed audit log — enforcement
  proceeds`, with from, to, trigger, offenders and reason), and the ladder
  carries on; `AuditEvidence` keeps it in a bounded queue (64) and writes
  it, in order and before any newer transition, at the next append or at
  the stand-down, as a `combat_stage` row with `deferred: true` and
  `occurred_at` (when it happened); a transition dropped from the full
  queue is counted, and the next row written says `transitions_lost: N`.
  Without an audit log (`NN_AUDIT_ALLOW_UNWRITABLE=1`) every transition
  is counted as unrecorded (it was silent). CMB-018: `nn-admin status`
  shows `response mode` — `enforcing`, or `DETECT-ONLY (<source>)` with
  `--detect-only` or the variable's `NAME=value`, as the signed
  `agent_boot` entry records it — and `combat evidence`: complete, or the
  transitions not written when they happened since boot, how many are
  queued, how many were dropped; `--json` gains `detect_only`,
  `detect_only_source`, `combat_evidence_unrecorded`,
  `combat_evidence_pending`, `combat_evidence_dropped`. `StatusResponse`
  gains these five fields at its end (`#[serde(default)]`); no
  `AdminMessage` variant is added, the discriminants are unchanged. Found
  while adding them: postcard carries no field count, so `serde(default)`
  never fills a trailing field an older agent did not send — the "`None`
  from an agent older than the field" notes of `StatusResponse` (since
  Tappa 10.8) hold only for an older `nn-admin` reading a newer agent; the
  struct's doc says so and two tests pin both directions.
  **Regressions / changes:** `nn-admin status` prints two more lines and
  its JSON five more keys; an `nn-admin` newer than the agent cannot
  decode the agent's `status` reply (a decode error, as with every field
  added to it since Tappa 10.8), and neither can a watchdog newer than
  the agent, whose ping decodes the same reply and then counts as failed —
  upgrade the binaries together; an `nn-admin` or a watchdog older than
  the agent reads the reply without the new fields;
  a COMBAT audit append failure is an ERROR line naming the whole
  transition (a WARN `failed to append COMBAT stage transition to audit
  log` before): update journal searches; `combat_stage` rows can carry
  `deferred`, `occurred_at` and `transitions_lost` (inside `extra`: an
  older `nn-admin` verifies them); library API: `record_stage` returns a
  `Result`, `LadderEvidence` gains `retry_pending` and `counts`,
  `CombatLadder` gains `evidence_counts`, `ResponseAdminState` gains
  `detect_only_source` and `combat_evidence`, and the three module
  functions return `WouldExecute` in detect-only.
- External audit, Wave 3, signed-request verification (Low ASK-017
  NN-AUD-243, AUT-001 NN-AUD-244, AUT-005 NN-AUD-245, AUT-006 NN-AUD-246;
  lab PR 192). AUT-001: the live verify of a signed request compared only
  the payload's `op` tag with the request, while the dispatchers read its
  `extra`; the two are encoded independently, so a payload pairing the
  `shutdown` tag with an `unlock` extra, signed by two `shutdown` keys,
  verified, and `dispatch_shutdown` wrote the marker on a 30 s grace nobody
  signed (`_ => 30`, under a comment saying the invariant was enforced
  upstream). `admin_signed_payload::check_op` (the tag is the request's
  operation, the extra that operation's) is now the one check every
  verifier runs first — live requests, stored overlay signatures,
  `admin_signed_payload::verify` — refused as `UnknownOperation` (counted
  against the connection) before any Ed25519 work, the journal line naming
  the extra's operation; the shutdown fallback refuses, and the two
  comments that claimed the check are corrected. Latent: `nn-admin` always
  builds matching payloads. AUT-005: only the 64 KiB frame bounded the
  signatures of one submission (about 1,000, each checked against every
  key, a quadratic tally, and a quorum shortfall is not counted):
  `admin_quorum::MAX_SUBMITTED_SIGNATURES` = 8, enforced inside
  `match_signatures` (no caller can skip it) and checked first by the
  agent's three verify paths and by the watchdog's marker verify. Over it:
  `InvalidSignature` on the wire, counted (`AdminAuthError::
  TooManySignatures`, journal reason `too_many_signatures`), and
  `Rejection::TooManySignatures` for a marker, before its signatures are
  decoded. The cap is 8, not the triage's 16: the Kani proof of the quorum
  rule now covers every submission length up to the cap (it stopped at 4),
  and at 16 it outgrew a CI runner (over 20 minutes and 16 GB before it was
  stopped; at 8, 5 minutes and 7 GB). AUT-006: `rotate-keys revoke`
  dropped every `admin.pub` line whose 4-byte fingerprint matched, so with
  two keys sharing it both went, and `add` refused a different key with a
  colliding fingerprint as "already present". Revoke now refuses a
  fingerprint that names two different keys (`RotateKeysError::
  AmbiguousFingerprint`, the file byte for byte as it was; the lines of one
  key listed twice still all go), and add tells the same key (its 32 bytes,
  `KeyAlreadyPresent`) from a collision (`FingerprintCollision`); both stay
  `InvalidSignature` on the wire, named in the `admin.rotate_keys` journal
  line and listed in `nn-admin`'s message. ASK-017: a verified `unlock`
  whose COMBAT release failed for any reason but "not in COMBAT" was
  answered — and recorded — as `Success`; it is `InvalidSignature` with an
  ERROR, so the audit row says `failure` (unreachable today: the release
  refuses only `NotInCombat`; what the release hook does with the token
  stays unobservable). **Regressions / changes:** the wire format, every
  existing signature and every `nn-admin` verb are unchanged; a submission
  of more than 8 signatures is refused (no in-repo client sends more than
  two), and the watchdog refuses a marker carrying more (the agent never
  writes one); a revoke of a fingerprint two different keys share removes
  nothing, and adding a colliding key is reported as a collision (exit 2,
  as before) — reachable only with a crafted collision; the exit-2 message
  of `rotate-keys` lists the new refusals; `SignedPayloadError::
  UnexpectedOperation`, `AdminAuthError::TooManySignatures`,
  `RotateKeysError::{FingerprintCollision, AmbiguousFingerprint}` and
  `Rejection::TooManySignatures` are new, and `admin_quorum::
  match_signatures` returns a `Result`. Upgrade notes §3, design §3.3,
  §6.3 and §7.2.
- External audit, Wave 3, ADE runtime hygiene (Low LLMP-005 NN-AUD-319,
  LLMP-010 NN-AUD-322, LLMR-009 NN-AUD-325, LLMR-018 NN-AUD-328, LLMR-020
  NN-AUD-433, XAI-017 NN-AUD-351; lab PR 191). LLMR-009: the ADE load set
  `RAYON_NUM_THREADS` with `std::env::set_var` inside `#[tokio::main]`,
  with the runtime's workers and the logging already running — a write of
  the environment racing their reads, undefined behaviour, under a comment
  that called the point race-free. The agent's `main` is a plain function:
  it parses the command line, runs the early exits, pins the variable
  while its thread is the process's only one (checked in
  `/proc/self/status`, no runtime current; otherwise nothing is written
  and a WARN says so), then builds the runtime `#[tokio::main]` built
  (multi-thread, every driver) and runs the agent in it. Same value and
  rule as before (`--ade-threads`, else physical cores − 1; an operator's
  variable wins), set when the ADE may load (not `--no-ade`, a file at the
  model path); the ADE load now only says the count, a WARN when nothing
  pinned it. The variable stays (candle-core reads it again at every
  kernel split; a pool sized by rayon's builder alone would leave candle
  splitting for every logical CPU). The `ade_demo` and `ade_attacks`
  examples pin the same way. LLMP-010, wider than reported: the streaming
  detector that stops the decode at the verdict's close took a `}` before
  the object to depth -1 for good, and a `"` there switched string mode
  on, so that with an odd count of quotes the object never closed: the
  decode ran to `max_output_tokens` (cost only, bounded by the timeout).
  It also counted braces in the model's `<think>` block: a balanced `{ … }`
  in the reasoning stopped the decode before `</think>`, and the parser
  refused the output — a malformed-output Escalate for a verdict the model
  had not written yet. The detector reads the stream as the parser reads
  the output: a `<think> … </think>` block first (markers split across
  tokens matched), every character before the first `{` ignored, the depth
  saturating at 0; it keeps no copy of the output (the unread `buffer` is
  gone). LLMP-005: `recommended_action.action` was never checked against
  `verdict`; nothing decides on it, but a model's `Kill` under an `Alert`
  was kept as it was: the engine aligns it on the verdict (a debug line
  when they differed), and the parser's two dead statements are gone.
  LLMR-018: the mock fallback (`NN_ADE_ALLOW_MOCK=1` only) stamped the
  configured GGUF's stem and `Q4_K_M` as model and quantization in its
  verdicts; it says `mock-deterministic` and `none`. LLMR-020: the candle
  warmup marked itself done before its forward pass ran; it is done once
  the pass succeeded, and the constant, uncalled `AdeEngine::is_ready` is
  removed. XAI-017: `CorrelationBuffer::new(0)` never evicted; the
  capacity is at least 1 and a push evicts while the buffer is full (the
  agent's buffer is the 1,000-event default). Prompts and scores are
  unchanged. **Regressions / changes:** the journal line `ADE rayon worker
  count pinned via RAYON_NUM_THREADS` comes at the start of the boot, not
  at the ADE load, and is written when the ADE may load even if the
  memory check then keeps it off; an operator's `RAYON_NUM_THREADS` is
  said at INFO (it was DEBUG); a tokio runtime that cannot be built ends
  `main` with an error instead of a panic; on a model host the decode
  stops sooner after prose with quotes or braces, and a reasoning block
  with braces gives the model's verdict instead of a malformed-output
  Escalate (not measured on a model host); the mock fallback's verdicts
  carry `mock-deterministic` / `none`; `AdeEngine::is_ready`,
  `StreamingJsonDetector::buffer` and `CandleBackend::configure_threads`
  are gone from the library API.
- External audit, Wave 3, verifiers and forensic tools on bad input (Low
  MAIN-014 NN-AUD-256, EVD-017 NN-AUD-280, EVD-022 NN-AUD-283; lab PR
  190). EVD-017: a sealed archive without its terminator line (an empty
  `<log>.000001` is enough) made `verify_log_set` hit an `expect`, which
  `nn-admin chain verify` reaches since lab PR 160: the command aborted
  (`panic = "abort"`) before it reported any chain. It is
  `LogSetError::ArchiveWithoutTerminator { file, seq }`, that chain's
  `BROKEN` line, and every other chain and the anchor are still reported.
  MAIN-014: `nn-admin audit read` stopped at the first line that is not
  an audit row (exit 1) and every row after it went unseen; it prints
  every row, names each skipped line on stderr with its number (the first
  100, then the count) and exits 8. `audit verify` turned such a line
  into an I/O-style error (exit 1); it is a broken chain, exit 8, `line N:
  not an audit row (…); K row(s) verified before it`
  (`AuditVerifyError::UnreadableLine`). Both verifiers of the audit chain
  run one pass through `audit::ChainVerifier` (`verify_chain` is a
  wrapper over it, `verify_chain_file` streams a file, `--expect-head` and
  `--min-seq` folded in): `audit verify` kept every row and read the file
  a second time, `chain verify` read it whole; a 128 MiB chain now
  verifies at a 10 MiB peak RSS (265 MiB before). The full verifiers, the
  rotating logs' manifests and `audit read` read through one bounded line
  reader (`verify_lines`: 16 MiB a line, a longer one consumed and
  reported, never buffered; a line that is not UTF-8 named, not an
  error), and `verify_one_file` keeps the end offsets the manifest
  checkpoints name instead of every line's. EVD-022: an archive name is
  accepted when it is the canonical spelling of its seq (six digits with
  zeros, or up to 19 without a leading zero), so archives from seq
  1,000,000 on are listed, evicted, verified and read; the evicted-prefix
  check walks the manifest's rows instead of every seq below the earliest
  archive. Format: no writer changed; existing rows and archives verify
  byte for byte as before (same pre-images; the slice and file verifiers
  agree on every kind of break, tested). Changes for readers, declared:
  `audit read` exits 8 (was 1) on a log with lines that are not rows and
  prints the rows after them; `audit verify` exits 8 (was 1) on such a
  line; a line over 16 MiB is reported as damaged (no row the agent
  writes comes near it); `chain verify` names a bad audit line with the
  new text; an older `nn-admin` does not see archives past seq 999,999
  (reached only after a million rotations). Exit codes:
  `docs/operator/EVIDENCE_CHAINS.md` ("Exit codes of the verifiers") and
  the `nn-admin` header, which now lists 8.
- External audit, Wave 3, anti-tamper bootstrap trust and honest health
  (Low ATP-007 NN-AUD-260, ATP-015 NN-AUD-263, ATP-016 NN-AUD-264,
  ATP-017 NN-AUD-265, EBPF-016 NN-AUD-267, EBPF-020 NN-AUD-271; lab PR
  189). ATP-007, worse than reported: `ensure_state_dir` created, stat-ed,
  chmodded and chowned `/var/lib/northnarrow` by path, so a symbolic link
  planted there by a root before the agent started gave its target mode
  0700, owner root and — since lab PR 152 — the state directory's NOCREATE:
  a link to `/etc` would have refused every new file in `/etc` outside a
  trusted-installer window. The agent now refuses to start when the state
  directory, or one of its own entries in it (`quarantine`,
  `quarantine/vault`, `detections`, the chain logs), is a link — checked
  first thing at boot, before any bootstrap writes there, and again by the
  attach — naming the link and pointing to a bind mount; the directory is
  opened `O_NOFOLLOW | O_DIRECTORY` and repaired on the descriptor
  (`fchmod`, `fchown`), and the key registered is that descriptor's
  `fstat`. The same class elsewhere: the bpffs pin root as a link is not
  chmodded, pinned into or registered (`pin_root_refusal`), the
  `/etc/northnarrow` and unit drop-in directories as links are not
  registered, and each refuses the start as a failed step; the agent's
  files are keyed with `lstat` (a `fim_baseline.jsonl -> /etc/passwd`
  write-denied `/etc/passwd`). ATP-016: the health line subtracted every
  failure entry from the expected hooks, so an FS bootstrap failure (13
  deny hooks absent) read "15 of 16 attached"; missing hooks and failed
  steps that are not hooks are now kept apart (`DenyHealth`), a bootstrap
  failure counts every FS deny hook (and the optional ones the kernel has)
  — "3 of 16" — a BPF guard that refuses nothing counts once, and the
  `DENY HOOK SHORTFALL` line carries `missing=` and `infra_failed=`; the
  fail-closed decision is unchanged. A start under
  `NN_ANTI_TAMPER_ALLOW_DEGRADED=1` and missing observe hooks are now a
  signed `subsystem_degraded` each, with what is missing. ATP-017: every
  `link_*` entry of the pin root went into the 64-entry `OWN_PIN_NAMES`,
  so 64 planted names refused the start and a planted name equal to
  another product's pin denied that product's `OBJ_GET`; only pins whose
  link runs one of the agent's programs are registered, every other one is
  a WARN and a signed `integrity_drift` (`foreign_pin`), neither registered
  nor removed. EBPF-016: on overlayfs, FUSE and NFS the agent cannot vouch
  that `stat()` and the hooks see the same `(dev, ino)`, and a mismatch was
  silent both ways; every protected or watched path is checked with
  `statfs()`, and a boot with any on such a filesystem logs a WARN and one
  signed `subsystem_degraded` (`reason: inode_identity_unverified`, the
  filesystems, counts, first paths); `KERNEL_COMPATIBILITY.md` documents
  the limit, and `nn-lab.sh overlay-check` (modelled on `btrfs-check`)
  fails on silence. EBPF-020: `attach_lsm`, which adopted any pinned link
  that re-opened, and `fresh_attach_and_pin`, its only user, are removed
  from `antitamper-bpf` and its re-export; `reattach_fresh` is the one
  pinned LSM attach. ATP-015: the doc comments of the observer
  register/evict say where the no-bpffs mode is logged and that evict has
  nothing to withdraw. No eBPF program changes. **Regressions / changes:**
  an install whose state directory is a symbolic link does not start (use
  a bind mount; upgrade notes §2), and neither does one whose
  `/etc/northnarrow`, unit drop-in directory or bpffs pin root is a link;
  the `DENY HOOK SHORTFALL` line has two new fields and the refusal reads
  "N of M deny hooks attached and armed; missing: …; K protection step(s)
  failed: …"; a degraded start, missing observe hooks, foreign `link_*`
  pins and paths on overlayfs, FUSE or NFS each add signed records (a host
  with an overlay root gets one at every boot); `attach_lsm` and
  `fresh_attach_and_pin` are no longer part of `antitamper-bpf`.
- Lab follow-ups of lab PRs 176 and 180, and nn-admin on a closed pipe
  (lab PR 188). A stale `NORTHNARROW_COMBAT` chain torn down at start was
  signed (`combat_reconcile`), but its compatibility line in
  `/var/lib/northnarrow/combat-audit.jsonl` was refused with EPERM
  whenever the file did not exist: it was written at the teardown, and
  the state directory is `chattr +i` from one run to the next, which
  refuses a new entry to everyone. The line is now written once the state
  directory's protection is set up, an existing file appended as before,
  a missing one created `0600` with the directory's `+i` lifted for that
  moment and put back, as for the agent's other state files. The COMBAT isolation
  trusted any `iptables-restore` that exited 0: root could point the
  `iptables-restore` link or its `/etc/alternatives` entry at another
  root-owned system binary (`/usr/bin/true`), and COMBAT logged "network
  isolated" with nothing applied. After the restore the agent reads the
  table back (`iptables -S`): the chain must reach its catch-all DROP (no
  unconditional ACCEPT or RETURN ahead of it) and INPUT, OUTPUT and the
  ruleset's FORWARD must jump into it; otherwise an ERROR "COMBAT:
  isolation NOT in place …" naming the restore binary and the gaps, the
  engage fails ("COMBAT isolate failed") and `nn-admin status` says
  `network_isolation_engaged: false`. The v6 leg is read back too and
  stays best-effort (a WARN, v4 kept). `fim-paths.v1` watches
  `/usr/sbin/iptables-restore` and `/usr/sbin/ip6tables-restore`, and
  with them each link and `/etc/alternatives` entry up to the target, so
  re-pointing one is NN-L-FIM-001 drift (Critical, KillProcessTree; Log
  Low inside a package transaction, as for every system binary). `nn-admin`
  aborted (exit 134, a panic message) when its stdout was a pipe closed
  early (`nn-admin status | grep -m1 …`): every line it prints goes
  through one writer, and a closed stdout or stderr ends the command
  quietly with 141 (128 + SIGPIPE), `audit read` included. **Regressions /
  changes:** a host whose `iptables-restore` exits 0 without applying the
  ruleset is no longer reported isolated; an engage whose read-back finds
  the table emptied clears the isolated state; the shipped `fim-paths.v1`
  changed (`install.sh` replaces the previous copy; run `nn-admin fim
  baseline` so the two new paths have a baseline row — until then each
  change of their target is drift without a baseline); an admin's own
  `update-alternatives --set iptables …` outside a package transaction
  is NN-L-FIM-001 on the two links, as it already was on
  `/usr/sbin/iptables`; `nn-admin … | head` exits 141 instead of 134.
- External audit, Wave 3, kernel record fidelity (Low EBPF-017
  NN-AUD-268, EBPF-019 NN-AUD-270, EBPF-021 NN-AUD-272, EBPF-022
  NN-AUD-426; lab PR 187). EBPF-021: the exec record keeps the first 511
  bytes of the command line and the first 256 of the caller's path, and
  said nothing when it cut them: filler options (`socat -d -d … TCP:…
  EXEC:/bin/sh`) pushed the argument a rule decides on past the cut and
  the argv looked whole, so the distribution's socat read as a relay
  (Log High) instead of a shell (killed). The kernel now marks both in
  the first byte of `ProcessSpawnRaw`'s former pad, `trunc_flags`
  (`wire::spawn_trunc`: argv longer than 512 bytes or unread, path longer
  than 256 bytes with its NUL; size 1,400 and every offset unchanged, an
  older object leaves it 0), decoded into `Event::ProcessSpawn {
  argv_truncated, filename_truncated }` (serde default `false`: an older
  record reads as "not known to be cut"). R006 does not classify a
  distribution socat whose argv is cut and whose part kept runs no shell
  as a relay: Log at Critical, the severity of one that runs a shell,
  with the cut named; R013, R015 and R017, whose argv only enriches the
  reasoning, and R006's kill name the cut too. A cut caller's path is
  never normalised lexically into the image path (what followed the cut
  may climb out of any prefix): the running image names it. An executable
  path component of 31 bytes, possibly cut by the kernel's read, ends in
  `…`, as the file-open sensor's do since lab PR 137. EBPF-017: the
  budget of task-denial records (refused signals and ptrace attaches on a
  protected pid) was one `Array` read, changed and written from every
  CPU, and a record over it left no count; it is per CPU (50 a second per
  CPU), and a record held back is counted in a new `RING_DROPS` slot,
  `task_denial_rate` (18, appended; 19 slots), a security ring: journal
  WARN, signed `ringbuf_drop`, `TelemetryLoss` past 64 in a sample. The
  deny never depended on the record. EBPF-019: the WARN for a TCP close
  with a kernel correlator and no pending flow logged the whole
  correlator, whose second half is the socket's kernel address; it logs
  `corr_start_ns`, the connect's timestamp half. EBPF-022: the empty
  `else` blocks and stale "marker" comments of `inode_protect.rs`, the
  unused flag of the FIM rename observer, and `module_load.rs`'s "256
  bytes" (512) are gone; `kdbx_suffix` scans from position 0, so a file
  named `.kdbx` is a credential leaf (now in `common`, tested); the eBPF
  profiles say `debug = 2` and `cargo xtask build-ebpf` refuses an object
  without `.BTF`; the compatibility matrix's counts are dated. eBPF:
  `sched_process_exec` 512 → 524 BPF instructions,
  `fim_file_open_sensor` 2,148 → 2,153 (the bounded `.kdbx` scan runs one
  more step), `task_kill` and `ptrace_access_check` the same size; no
  loop added. **Regressions / changes:** a distribution socat with a
  command line over 511 bytes and no shell address in that part is a
  Critical record (High before); a cut argv ends the reasoning of R006,
  R013, R015 and R017 with `[argv truncated at 511 bytes: arguments past
  the cut were not seen]`; on N CPUs up to 50 × N task-denial records a
  second reach the 64 KiB ring (3,200 on 64 CPUs); a burst of refused
  signals or ptrace attaches shows `task_denial_rate` in `nn-admin
  status`, a signed `ringbuf_drop` and an ALERTED `TelemetryLoss` (the
  first denial already locked COMBAT); the journal field `corr_id` of "TCP
  close had a kernel flow id but no pending flow" is `corr_start_ns`
  (update searches); an executable path with a component of exactly 31
  bytes reads with `…`, so an allowlist or canary path naming such a file
  no longer equals the kernel's path (a canary still matches the caller's
  string); when the process is gone before its exec is read, a cut
  caller's path is left as the caller passed it instead of normalised.
  CI found what the new `.BTF` check is for: its workflow-wide
  `RUSTFLAGS: -D warnings` replaced the eBPF target's rustflags of
  `agent-ebpf/.cargo/config.toml` (`-C debuginfo=2`, `--btf`), so the
  CI-built object had no `.BTF` (the release workflow sets no global
  RUSTFLAGS, its objects were whole); `xtask build-ebpf` now drops
  `RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS` from the nested eBPF build.
- External audit, Wave 3, network rule state (Low NETR-012 NN-AUD-295,
  NETR-015 NN-AUD-298, NETR-016 NN-AUD-428; lab PR 186). NETR-015:
  NN-L-NET-006 and -019 left alone every listener on 22, 53, 80, 443,
  8080 and 8443 before judging it, so any process of any user serving
  8080 or 8443 — a binary from `/tmp` or a home, `python3 /tmp/x.py` —
  was never recorded. A common port now exempts a listener only when its
  program is one a root-owned tree installed: the executable (from the
  process lineage, else `/proc`; the listener record names none) and, for
  an interpreter, the script it runs, by an absolute path, in `/usr`,
  `/opt`, `/snap`, `/bin`, `/sbin`, `/lib`, `/lib64` or `/nix/store`.
  nginx, sshd, systemd's socket units or systemd-resolved stay quiet on
  their ports; any other program is judged as on any other port (the comm
  allowlist, then a Medium record), and the reasoning names the port. The
  audit's other half, 443 among NN-L-NET-010's C2 ports, is declined: that
  rule kills, so it would kill every client outside the comm allowlist;
  C2 over 443 is answered by -001/-002, -008, -013 and the chains.
  NETR-012: the DNS name-shape dedup hashed names with
  `DefaultHasher::new()`, whose keys are fixed, so a name that collides
  with another could be computed offline and have its verdict dropped as
  a repeat; and it swept its whole map on every suspicious query, with no
  bound but the 2 s window. The hash (NN-L-NET-014's corroboration keys
  too) is SipHash keyed once per process; the map is swept every 256
  calls, a lookup compares the stored time (a pair past the window never
  suppresses a verdict), and at 4,096 pairs the one fired least recently
  goes. NETR-016: since lab PR 140, -014 runs before -004; when -014
  dropped a lookup's repeated leg (the AAAA, a retry, the resolver's
  forwarded leg) as a duplicate, the first-match engine handed it to
  -004, which recorded it — two records per lookup of a long name with a
  high-entropy label. The two rules now share one dedup window, so a
  lookup gives one verdict from the family, and their documentation
  describes the current order. NETR-011 (fixed in lab PR 140) gains the
  audit's case as a test. **Regressions / changes:** a listener on 22,
  53, 80, 443, 8080 or 8443 whose program lies outside those trees, is a
  module run with `-m` or an inline program, or whose executable cannot
  be read (it exited first) is a Medium record (NN-L-NET-019 on a
  wildcard address, -006 otherwise) and moves the posture to ALERTED — a
  developer server on 8080 (`python3 -m http.server`, node under
  `~/.nvm`) included, as on 8000 or 3000 before; the comm allowlist
  cannot exempt such a program (its entries name system-tree programs);
  -006/-019 reasoning on a common port reads `on port 8080, a common
  service port, from a program not installed in a root-owned system
  tree …`; a long high-entropy DNS name gives one record (NN-L-NET-014)
  per lookup where it gave two; the qname hash changes at every agent
  start (in-memory state only).
- External audit, Wave 3, agent identity (Low MAIN-009 NN-AUD-251,
  MAIN-010 NN-AUD-252, EVD-020 NN-AUD-282; lab PR 185). MAIN-009: the
  agent read `/etc/northnarrow/agent_id` twice at boot — before the attach
  for the overlay gate, after it for the audit log, the chains and the
  admin plane — and each read fell back with a WARN to the all-zero id,
  the one the test fixtures sign with, when the file could not be used.
  Now one read (`agent_id::resolve`) feeds all of them; a file that
  cannot be used (corrupted, all zeros, unreadable, a mint that cannot be
  written) gives a per-boot random id, never written: an ERROR, and a
  signed `integrity_drift` `subsystem_degraded` naming the reason and the
  id once the audit log is open. Nothing signed for another install or
  for zero verifies; signed admin requests and overlays made for the
  install's id are refused for that boot (the legacy unlock does not bind
  the id); one signed for the per-boot id — the `agent_id` of that boot's
  audit rows, in a file passed with `--agent-id-file` — opens the
  trusted-installer window that repairs the file. An all-zero `agent_id`
  on disk is corruption. EVD-020: a missing `agent_id` was minted and
  written with an INFO line only, and its rename was not synced. The mint
  now goes through `atomic_file::replace` (`.agent_id.tmp` removed, never
  followed, mode on the descriptor, file and directory synced: a
  leftover `agent_id.tmp` no longer blocks it), and the boot signs it:
  `agent_id_minted` (the file, the id, the id the chain's last row
  carried). An id other than the one the audit chain's last row carries
  — the file removed and minted again, replaced, or unusable while the
  agent was not running — is an ERROR (`AGENT IDENTITY CHANGED`) and a
  signed `integrity_drift` `agent_id_changed` with `from`, `to` and
  `source` (`loaded`, `minted`, `unavailable`), written with the agent key
  that signed the rows before it, ahead of the boot's `agent_boot` (a
  refused boot records it too). MAIN-010: 21 `nn-admin` paths and `config
  overlay status` read the id with the agent's `load_or_bootstrap`, which
  minted and wrote one when the file was missing: a read-only command run
  before the agent's first start created the identity the agent then
  adopted without a trace, and `config overlay sign` signed an overlay
  for it. They now use `agent_id::load_existing`: "agent_id not found at
  …: the agent creates it at its first start", and nothing is created.
  Format: no field changes; the new rows are ordinary numbered rows (op
  `agent_id_minted`, `integrity_drift` kind `agent_id_changed`), existing
  rows keep their bytes and verify, and an `nn-admin` older than the
  agent verifies the new rows too (unlike lab PRs 160 and 179, nothing
  changes for older readers). **Regressions / changes:** `nn-admin` run
  before the agent's first start fails (exit 5) instead of minting
  `agent_id`; overlays can no longer be signed before it unless
  `agent_id` is pre-seeded (32 hex characters and a newline, mode 0644);
  the first start after `agent_id` is deliberately removed, replaced or
  restored from a backup reports `agent_id_changed` once (intended); a
  host whose `agent_id` is all zeros, or unusable, boots on a per-boot id
  and refuses zero-id signed requests; a restart under the previous
  instance's pinned hooks whose early registration failed (EBPF-015) and
  whose `agent_id` is missing cannot mint it and boots on a per-boot id
  (the old second read minted it after the attach).
- External audit, Wave 3, units and package hooks (Low DEP-005 NN-AUD-381,
  DEP-010 NN-AUD-382, DEP-014 NN-AUD-386, DEP-017 NN-AUD-389; lab PR 184).
  DEP-014: the watchdog's unit kept `CAP_SYS_ADMIN` "for the historical
  bpf(2) shape"; nothing it does needs it — opening the pinned maps,
  claiming its role slot and the `PROTECTED_PIDS` insert/delete are
  `bpf_capable()` (CAP_BPF from 5.8, the floor), and the respawn's
  `systemctl start` is authorised by uid 0 on systemd's private socket,
  which carries no capabilities. The bounding set is `CAP_BPF
  CAP_SYS_PTRACE`. DEP-005: `MemoryMax=11G` with `OOMScoreAdjust=-500` on a
  host with no more memory than that: the cap cannot bind, and a leaking
  agent would outlive sshd and the workload. The sizes stay absolute
  (the self-integrity check cannot compare `N%` with the cgroup and would
  drop the expectation; a test now keeps every limit the units set
  understood); instead, at start, an agent in its unit's cgroup whose
  `memory.max` is at or above `MemTotal` raises its own `oom_score_adj`
  to 0 (raising needs no capability) with a WARN, and the limits round
  expects 0 on such a host, -500 elsewhere. DEP-017: the agent's unit sets
  `LogRateLimitIntervalSec=30s` / `LogRateLimitBurst=50000` — journald's
  default of 10000 per 30 s dropped the rest of a burst, the
  `chain head anchored` lines forwarded off the host included — bounded,
  not 0, with the namespace capped at 1 GiB; the journald config says why
  it sets neither a rate limit nor `Seal=`, and EVIDENCE_CHAINS.md how to
  seal the journal with `journalctl --setup-keys`. DEP-010: the `.deb`
  rollback (postinst `abort-upgrade|abort-remove|abort-deconfigure`,
  postrm `abort-install|abort-upgrade`) started the stopped units with
  `|| true` and exited 0 whatever came back; the two hooks share one
  `restart_stopped` (a test keeps the copies equal), which checks
  `systemctl is-active` after the starts, names every unit left down on
  stderr and at `auth.err` (`northnarrow-pkg`), keeps the restart list
  and fails the hook. The lab's tamper case C18 puts back the agent's own
  `oom_score_adj` instead of -500. **Regressions / changes:** a failed
  rollback that leaves a unit down is a failed package operation, the
  package half-installed; on hosts up to 11 GiB of `MemTotal` (the 8 GiB
  lab guests included) the agent runs at `oom_score_adj` 0, an ordinary
  OOM candidate the watchdog respawns, and an install that kept -500
  there is a `limit_unexpected` finding; an agent log burst can take
  50000 lines per 30 s of the namespace; the watchdog's `exec` backend
  inside its unit (unsupported) loses `CAP_SYS_ADMIN` too. Not changed:
  `rpm` has no rollback scripts; `nn-admin host-check` gets no memory line
  (the triage's WARN would be permanent on every small host, with no fix
  for the operator).
- External audit, Wave 3, dependency advisory policy (Low SUP-007
  NN-AUD-393, SUP-008 NN-AUD-394, SUP-009 NN-AUD-395, SUP-010 NN-AUD-396,
  SUP-011 NN-AUD-443; lab PR 183). The RustSEC job failed on
  vulnerabilities only: `unsound` and `unmaintained` advisories were
  warnings that ci.yml said Dependabot tracked — it fails no build and
  bumps the manifests' own dependencies only — and nothing recorded why
  the five on today's lockfiles were let through. The audit job now runs
  `cargo audit --deny unsound --deny unmaintained` on the three
  lockfiles, and the new `.cargo/audit.toml` denies the same, so a local
  `cargo audit` from the repository root gives the CI verdict. An advisory that cannot be fixed
  is a recorded exception there: the ID with the crate and the locked
  version it was reasoned about, why it cannot be reached or has no fix,
  an owner, the event that reopens it, the day it was recorded and an
  expiry at most 184 days later; a new step of the audit job
  (`.github/scripts/check-audit-exceptions.sh`, on the daily schedule
  too) fails once an expiry has passed. Accepted until 2027-01-20: lru
  0.12.5, RUSTSEC-2026-0253 and RUSTSEC-2026-0002 (SUP-008/009: only
  tantivy 0.25.0 depends on it, with `usize` keys and no `iter_mut`; the
  fixed releases are beyond its `^0.12`, and the release profile aborts
  on panic); paste 1.0.15, RUSTSEC-2024-0436 (SUP-011: archived, a
  build-time proc-macro of the candle/tokenizers chain); and
  unsafe-libyaml 0.2.11, RUSTSEC-2024-0449, found by the new gate
  (published 2026-10-12, after the triage): archived, reached only
  through xtask's `serde_yaml_ng`, which parses the committed workflows
  and the sha256-pinned Sigma tarball; moving xtask to a YAML parser in
  safe Rust is a follow-up. SUP-010: memmap2 0.9.10 → 0.9.11 in
  `Cargo.lock` (RUSTSEC-2026-0186; `fuzz/Cargo.lock` had it already),
  lockfile only. **Regressions / changes:** a newly published unsound or
  unmaintained advisory turns the audit job red, on the daily run of an
  unchanged `main` too, until it is fixed or recorded; from 2027-01-21
  the job is red until the four exceptions are re-checked and recorded
  again, or dropped; a tantivy, candle or tokenizers bump that moves lru
  or paste off the recorded version fails `xtask/tests/supply_chain.rs`
  until the entry is dropped or rewritten; a bump of one of 27 security
  crates (tokio, serde, serde_json, postcard, ciborium, the signature and
  hash crates, libc, nix, aya, object, procfs, tantivy, candle-core,
  tokenizers, safetensors, memmap2, lru, paste) must land in `Cargo.lock`
  and `fuzz/Cargo.lock` alike, or the same test file fails.
- External audit, Wave 3, ADE prompt inputs (Low LLMP-012 NN-AUD-323,
  LLMP-014 NN-AUD-324, LLMR-011 NN-AUD-326; lab PR 182). The trusted block
  of every ADE prompt (`=== TRUSTED CONTEXT (issued by NorthNarrow,
  immutable) ===`) printed the hostname, the kernel release and
  `/etc/machine-id` as they were read, only trimmed: `sethostname(2)`
  takes any 64 bytes, a newline included, and the machine id was read
  whole, so root could end the block and add its own "trusted" lines or
  sections. `HostContext::discover` now makes each one sanitized line
  (`ade::sanitize::sanitize_line`, over the event sanitizer: control
  characters, NEL and the Unicode line separators as `?`, zero-width and
  bidi characters dropped, chat-template tokens masked, `===` neutralised)
  of at most 64 characters, `unknown` when nothing is left; the machine id
  is 32 lowercase hex characters, read through a 64-byte window, or
  `unknown`. The prompt sanitizes every trusted-context line again when it
  prints it (`host_role` and the language included), and the XAI
  `environment_hash` takes its hostname from the same function (its
  `canonical_hostname` was a second raw read). LLMR-011, the part left
  after lab PR 145: a RAG title goes through the same line sanitizer,
  capped at 160 characters, before the period rule, and the retrieval
  query is built from the sanitized event (`build_rag_query`, which
  replaces `build_rag_query_from_event`). LLMP-012: the unhardened
  `ade::prompt::build_event_prompt`, with no caller but its own tests, is
  removed with its helpers. Clean values print byte for byte as before: a
  whole prompt is pinned as the previous code rendered it, and every title
  of the pinned corpus (36 seed titles, the 934 of the pinned dumps) renders
  as before. **Regressions / changes:** a host whose `/etc/machine-id` is
  not 32 lowercase hex characters (`uninitialized`, upper case, anything
  else) has `unknown` as host id in the prompt, the XAI snapshot and the
  verdict metadata; a hostname or kernel release with a control character,
  a line separator or `===` is shown neutralised (and the XAI
  `environment_hash` changes with it); a path longer than 256 characters
  is cut in the RAG query as it already was in the prompt. Nothing an
  operator sees changes on a host with clean values.
- External audit, Wave 3, COMBAT guard and self-protection (Low CMB-022
  NN-AUD-313, CMB-024 NN-AUD-315, CMB-025 NN-AUD-316, CMB-028 NN-AUD-431;
  lab PR 181). CMB-022: the COMBAT guard took an unreadable
  `/proc/<pid>/exe` for "not protected". Without `CAP_SYS_PTRACE` (a
  drop-in narrowing the unit's bounding set) the kernel refuses that link
  for every process of another uid, every non-dumpable one and every root
  process holding a capability the agent lacks — sshd and the watchdog
  among them — so there the ladder would kill or net-cut the SSH service.
  The audit's "unreadable means protected" is not what was done (any
  process could buy immunity with `PR_SET_DUMPABLE=0` and push the ladder
  to ISOLATE): an unreadable executable is spared only on an anchor the
  process cannot forge — the watchdog slot's PID with its verified start
  time, or real uid 0 in an SSH unit (`ssh.service`, `sshd.service`,
  `ssh@`/`sshd@` instances) or in `northnarrow-watchdog.service` of the
  system manager (`/system.slice/…`, never a unit a user's manager
  named); any other PID is fair game. A WARN at most once a minute says
  which way each went (`COMBAT guard: /proc/<pid>/exe unreadable`, with
  the anchor and the count held back). CMB-028: the capability preflight
  reads the effective set with `capget(2)`, `CapEff` of
  `/proc/thread-self/status` as the cross-check (where they differ, only
  what both report counts); a set readable neither way refuses the start
  in enforcement, as a missing `CAP_KILL` does. Every other missing
  capability is, in enforcement, an ERROR (`capability preflight: CAP_…
  missing from the effective capability set: … unavailable`) and a signed
  `subsystem_degraded` at each boot — `CAP_SYS_PTRACE` names what it takes
  (quarantine targets, lineage, the watchdog's verification, the COMBAT
  guard's exe check, `/proc/1/root`); in detect-only a WARN. The
  `CAP_NET_ADMIN` text names the nft egress block next to
  iptables/ip6tables-restore. CMB-024: the quarantine's read is bounded
  by `quarantine_max_bytes` as its size check was — a file that grew in
  between (a running script) is refused (`TooLarge`, nothing vaulted or
  removed); `size_bytes` is what was read. CMB-025: besides the default
  install paths, the quarantine (and `nn-admin response restore` as a
  destination) refuses the agent's own files where this host keeps them,
  set once at boot: the running binary and its `northnarrow-*` /
  `nn-admin*` siblings, `--watchdog-exe`, the master key, the vault and
  the containment record (an INFO line lists them); `/opt` is not denied
  wholesale. Lab builds (`debug-trigger`) answer the PIDs written to
  `/run/northnarrow/debug-protected-query` with the guard's decision.
  **Regressions / changes:** an agent in enforcement whose capability set
  can be read neither by `capget(2)` nor from procfs no longer starts
  (WARN before; `--detect-only` still starts); a missing capability other
  than `CAP_KILL` is an ERROR and a signed `subsystem_degraded` at every
  boot in enforcement (a WARN `capability missing from effective set`
  before — update journal searches); without `CAP_SYS_PTRACE`, root
  processes of the SSH and watchdog units whose executable cannot be read
  are spared (skipped, the ladder escalating as for any spared offender)
  where they were killed; a binary that grows past the maximum while it is
  read is no longer quarantined; a vault entry's `size_bytes` is the bytes
  read; restore refuses the agent's own files as destinations.
- External audit, Wave 3, unit and mount tampering (Low MAIN-013
  NN-AUD-255, MAIN-015 NN-AUD-257, EVD-011 NN-AUD-276, EVD-014 NN-AUD-277;
  lab PR 180). The self-integrity check looked for the agent's drop-ins in
  8 of the 13 directories of systemd's unit search path: a `.conf` under
  `/etc/systemd/system.attached/northnarrow-agent.service.d/` (or
  `/run/systemd/system.attached`, or a generator directory) changed the
  unit at the next `daemon-reload` — `ExecStart=`, `Environment=` (lab PR
  176's `PATH` included), `CapabilityBoundingSet=` — and no round saw it.
  The drop-ins are now read from the one list the unit copies were already
  read from, the whole search path (a directory reached by two spellings
  counts once); the shipped Debian drop-in is still accepted only at its
  path and with its content. EVD-014: a round that could not read
  `/proc/1/mountinfo` checked no mount and said nothing; it now reads the
  agent's own namespace (`/proc/self/mountinfo`, where the unit's own
  `ReadWritePaths=` binds are not findings), and when neither can be read
  it records `mountinfo_unreadable` (ERROR, signed `integrity_drift`)
  while that lasts. The mount check also matched only mount points at or
  below the protected paths: a tmpfs over `/var/lib`, a bind over `/etc`
  or `/usr/local/bin`, a second bpffs stacked on `/sys/fs/bpf` hid the
  state directory, the configuration and the unit files, the binaries or
  the pins from the operator, `nn-admin` and the agent's next start,
  unseen. Each watched path's mount chain is now recorded at the agent's
  start (`mount_round`); a mount laid since over a directory above one is
  `mount_over_protected` ("… hides …"), and a mount it resolved through
  that is gone `protected_mount_gone`. MAIN-013: a stale
  `NORTHNARROW_COMBAT` chain torn down at start was recorded only in the
  unsigned `combat-audit.jsonl`, opened by its literal path with the
  default mode; the outcome is now kept until the audit log is open and
  signed there (`integrity_drift`, kind `combat_reconcile`, result
  `repaired` with `rules_torn_down`, or `failed` when the chain could not
  be checked or torn down and the host may still be isolated — not when
  there is no trusted iptables to check with); the jsonl line stays,
  written through the anchored state directory, `O_NOFOLLOW`, a FIFO or
  any other non-regular file refused without waiting, created `0600`.
  MAIN-015: `anchored::anchor` returned the unanchored path in silence when
  a parent could not be opened, switching off the mount-diversion
  protection for that log; that is now an ERROR once per directory (a
  missing parent stays silent); the cap the audit proposed is declined
  (every caller anchors a fixed path from the command line, now
  documented). **Regressions / changes:** drop-ins in the newly read
  directories are `unit_dropin` findings (stock Ubuntu 22.04/24.04 and
  Debian 12/13 keep none there for the agent's units); a mount laid over
  a directory above the agent's paths after its start is reported even
  when it is the host's own (a late remote `/var/lib`, an automount on
  `/usr/local`) until the agent restarts with it in place; mounts present
  at the start are not judged by the new check (the check on the paths
  themselves still runs at boot); new signed kinds `mountinfo_unreadable`,
  `protected_mount_gone`, `combat_reconcile`; `combat-audit.jsonl` is
  created `0600` (an existing file keeps its mode, `install.sh` already
  closes it).
- External audit, Wave 3, admin socket peers and request cost (Low
  ASK-005 NN-AUD-236, ASK-012 NN-AUD-238, ASK-013 NN-AUD-239, ASK-014
  NN-AUD-240, EVD-010 NN-AUD-275; lab PR 179). The admin socket's only
  gate was its mode 0600: `SO_PEERCRED` fed the audit fields alone, a
  failed `getsockopt` was recorded as uid 0 and the returned length was
  not checked, so a socket or directory whose mode had been widened served
  any local user (`status` and its drop counters, challenges, the
  unauthenticated plumbing). The accept loop now checks the peer before it
  gets a slot: uid 0, or the agent's own euid (the same in production),
  is served; another uid, credentials that cannot be read or a short
  reply is closed without a reply, an ERROR at most every 10 s and one
  signed `integrity_drift` `admin_socket_foreign_peer` per 10 minutes
  (with the count of the others). ASK-013: `client_comm` is the name the
  peer gave itself; rows of admin operations now also carry
  `client_exe`, `/proc/<pid>/exe`, and the triage status events
  `principal_exe`, both read while a pidfd on the peer (`SO_PEERPIDFD`
  from 6.5, `pidfd_open` before) shows it alive — a peer gone by then is
  `<exited>`, not whatever holds its pid. ASK-005: each request's work
  (the bounded reads, the per-row signature checks, the chain appends,
  the audit row's fsync under its mutex) runs through `block_in_place`
  (the FIM drain's helper, moved to `crate::runtime`) instead of holding
  a runtime worker; the reply still follows its audit row, one request
  at a time per connection. EVD-010: `detections` kept every matching
  record of a file with its raw line before cutting; the collector now
  keeps the newest `limit` (`limit` + 1,000 with the agent key) in a
  bounded heap, same rows returned. ASK-014: the stop-time unlink of the
  socket uses `lstat` + `unlink` (a dangling link was left behind; the
  bind at start was fixed in lab PR 170). **Regressions / changes:** a
  non-root process can no longer use the admin socket even if its mode
  is widened (root, `sudo nn-admin`, the watchdog unaffected); a
  descriptor passed on by a root process keeps root's credentials (the
  check is on who connected); new rows carry `client_exe` /
  `principal_exe`, which an `nn-admin` older than the agent reports as a
  broken row (as with lab PR 160's `seq`; upgrade the binaries together);
  rows written before keep their bytes and verify; new signed kind
  `admin_socket_foreign_peer`.
- External audit, Wave 3, deception readers and deploy inputs (Low DEC-012
  NN-AUD-337, DEC-015 NN-AUD-340, DEC-016 NN-AUD-341, DEC-017 NN-AUD-342;
  lab PR 178). One complete line that is not UTF-8 in `canaries.jsonl` or
  `canary_access.jsonl` still switched deception off at boot: the readers'
  `BufRead::lines()` returned `InvalidData`, the `?` failed the open, and
  the agent logged "canary registry open failed" and ran with no canary
  armed and no trip recorded — the DEC-006 skip of lab PR 90 covered only
  a line that did not parse. The lines had no cap either: a multi-GiB line
  was read into memory at boot. Both chains now go through one bounded
  reader (`canary::chain_lines`): a line is at most 1 MiB (every row the
  agent writes is far below, its operator strings coming from one signed
  64 KiB admin frame; the writers refuse a longer row rather than write
  one the next boot would skip), a longer one is consumed to its newline
  without being stored, and a line over the cap or not UTF-8 is skipped
  and counted like a malformed one (the signed `chain_lines_unreadable`
  at boot); the rows after it are applied. An operator credential template
  is read without following a link at its name, without blocking on a
  FIFO, from a regular file of at most 64 KiB (`MAX_TEMPLATE_BYTES`): the
  templates are write-allowed at run time by design, so one grown in place
  — or a missing family's file created as a link to `/dev/zero` — was read
  without limit by the next `canary deploy`; a template there but refused
  is `TemplateRead`, the deploy (or refresh) refused and the file named,
  never a silent fall-back to the built-in one. Any `{{` left after the
  substitution is `UnresolvedPlaceholder` (an unclosed `{{tenant_id`
  passed and went into the decoy), with the name shown escaped and at most
  32 characters; an azure, gcp or docker decoy must parse as JSON
  (`MalformedOutput`). A File / Credential canary path is checked for
  control characters and a length under `PATH_MAX`, then normalised (`//`
  and a trailing `/` folded) before the deny prefixes are matched, and the
  deploy writes, records and watches that normal form: `//lib32/x` missed
  `/lib32/`, and on a host without `/lib32` the write created the
  directory. A test now pins `accessor_exe` (NN-AUD-339, fixed in lab PR
  99). **Regression:** an operator template over 64 KiB, a symbolic link
  or a non-regular file at a template's name, a template with a literal
  `{{`, or a JSON family's template that does not render JSON now refuses
  the deploy and the refresh of that family, naming the file; a canary
  path with a control character or of `PATH_MAX` bytes or more is refused,
  and one written with `//` is recorded under its normal form.
- External audit, Wave 3, process rule precision (Low PROC-012
  NN-AUD-300, PROC-013 NN-AUD-301; lab PR 177). R015 (an encoder:
  `base64`, `xxd`, `openssl`) and R016 (a debugger: `gdb`, `strace`,
  `ltrace`) judge an exec by a service account, and their class stopped
  at uid 1000: `nobody` (65534) and the transient accounts of systemd's
  `DynamicUser=yes` units (61184..65519), service accounts both, were
  never judged — a web shell under a `nobody` worker decoding its payload
  with `base64 -d` drew no record. One helper, `is_service_uid`
  (`decision/rules/mod.rs`), is now the class of both rules: 1..999,
  65534 and 61184..65519. Root, the human accounts (1000..60000, and
  systemd-homed's 60001..60513) and the container ranges stay out: a
  rootless container's sub-uids (`/etc/subuid`, 100000 and up by
  default) belong to the user who owns the range, who can become any of
  them (`podman unshare`), and from the host's uid alone a container's
  daemon is not told apart from its root or its users (systemd-nspawn's
  524288 and up likewise). R008 (an executable in a hidden directory of a
  home) exempted the whole of `~/.cache/` and `~/.config/`, so a binary
  dropped in `~/.cache/<anything>/`, or in the user's persistence
  directories `~/.config/systemd/` and `~/.config/autostart/`, drew no
  record; its comment said "filename contains" where the code matches a
  prefix of the path relative to `/home/<user>/`. Under those two only the
  directories of named tools that run their own executables there are
  exempt now, each with its reason in the code: `.cache/go-build/` (Go
  1.24's `go run` and `go tool`), `.cache/bazel/`, `.cache/bazelisk/`,
  `.cache/ms-playwright/`, `.cache/puppeteer/`, `.cache/Cypress/`,
  `.cache/selenium/`, `.cache/pre-commit/`, `.cache/uv/`,
  `.cache/pypoetry/virtualenvs/`, `.cache/yay/`, `.cache/paru/`,
  `.cache/coursier/arc/`, `.cache/JetBrains/RemoteDev/`, the
  `User/globalStorage/` of the VS Code family under `.config/` (`Code`,
  `Code - OSS`, `VSCodium`, `Cursor`) and `.config/coc/extensions/`; the
  comment describes the prefix match. The other entries (`.cargo/bin/`,
  `.local/bin/`, `.npm/`, …) are unchanged, and R008 still judges the file
  the kernel executed (review 61): a script is judged by its interpreter.
  The three rules only record (Log, Medium); nothing more is killed.
  **Regressions:** a native executable another tool keeps and runs under
  `~/.cache/` or `~/.config/` — Sublime Text's language servers in
  `~/.cache/sublime-text/`, NixOS's `appimage-run` in
  `~/.cache/appimage-run/`, an editor of the VS Code family not listed —
  draws an R008 record at each run, and R008 has no operator allowlist; a
  daemon running as `nobody` or as a `DynamicUser=` account that runs one
  of the six tools draws an R015 or R016 record (an entry in the signed
  `process-comm-allowlist.local` exempts the program).
- External audit, Wave 3, COMBAT isolation integrity (Low ATP-006
  NN-AUD-259, ATP-014 NN-AUD-262; lab PR 176). COMBAT's isolation ran
  `iptables-restore`, `iptables` and their v6 pair by bare name, searched
  on the `PATH` the agent inherited: the unit set none, and systemd's
  default for a service starts with `/usr/local/sbin:/usr/local/bin`,
  which the FIM list does not watch and the anti-tamper hooks leave open
  (lab PR 152). An `iptables-restore` planted there that exits 0 turned
  every COMBAT isolation into a no-op the agent logged as "network
  isolated". The same held for `nft` (the per-process egress block, the
  retired blackout's cleanup) and `rpm` (R018's module provenance: one
  that exits 0 made every module file "packaged"). A shared helper
  (`trusted_bin`) now looks a binary up in `/usr/sbin`, `/usr/bin`,
  `/sbin` and `/bin` only, whatever `PATH` says, follows its links
  (`/etc/alternatives`) to the real file, and runs that file — with
  `argv[0]` the name, which a multi-call `xtables-nft-multi` needs — only
  when it lies in one of those directories, is an executable regular file
  owned by root that nobody else can write, in directories root owns and
  nobody else can write, from `/` down. A refused copy gives way to the
  next directory's, with a WARN. Without a trusted one the step fails as a
  missing binary did: the engage errors, `nft` is the recorded failure
  (`ENOENT`, "is nftables installed?"), R018 judges as without a package
  database. The boot names the files the isolation will run (`COMBAT
  isolation binaries`) or logs an ERROR when there is no trusted
  `iptables`; the "network isolated" line names `restore_bin`.
  `nn-admin host-check`, the boot's `nft` check and `install.sh` look for
  `nft` the same way. Both units set
  `Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin` (defence in depth for
  anything they start). NN-AUD-259: after a successful restore `engage()`
  returned the v4 jump dedup's error before recording the isolation — the
  host was isolated while `nn-admin status` said
  `network_isolation_engaged: false` and the ladder logged "COMBAT isolate
  failed". The state is recorded as soon as the restore succeeds; a failed
  dedup is an ERROR (the duplicate jump isolates too), not a failed
  engage, as the v6 mirror already did. The release removes every jump
  into the chain, one `-D` per jump `iptables -S` lists: with a duplicate
  left, its single `-D` per base chain let `-X` fail after the flush had
  put the host back on the network, still reported isolated.
  **Regressions:** an `iptables`, `ip6tables`, `nft` or `rpm` present only
  under `/usr/local` (or anywhere outside the four directories) is no
  longer run — the isolation fails (ERROR at boot, failed STAGE 3), the
  egress block records its failure, `install.sh` refuses the host without
  `--without-nftables`, R018 has no rpm provenance; a binary or directory
  in the chain that is not root's, or that group or others can write, is
  refused the same way. What the agent and the watchdog start no longer
  has `/usr/local` on its `PATH`.

- Dependencies: `tokio` 1.53.3 and `serde_json` (Dependabot's `rust-minor`
  group, PR #362, which failed CI). tokio 1.53.3 deprecates
  `AsyncFd::new`, `try_new`, `with_interest` and `try_with_interest` as
  unsound (tokio#8587: nothing required the fd to stay open while the
  `AsyncFd` lived); the agent's sensors registered their ring buffers
  with `AsyncFd::new` in nine places and `-D warnings` stopped the build.
  They go through `async_fd::register`, the one place the agent states
  the contract `AsyncFd::register` asks for (the ring buffer owns its fd,
  the `AsyncFd` owns the ring buffer); the watchdog's two pidfd
  registrations use `register_with_interest` with the same justification.
  Behaviour unchanged (`new` called `register`).
- Lab follow-up, 32-bit ioctls through `file_ioctl_compat` (lab PR 174).
  Since kernel 6.8 (upstream f1bb47a31dff, also in the stable releases
  6.7.3, 6.6.15, 6.1.76, 5.15.149 and 5.10.210) the `ioctl(2)` of a 32-bit
  process goes through the LSM hook `file_ioctl_compat` instead of
  `file_ioctl`, and the agent had no program on it: there a 32-bit
  `chattr` (`FS_IOC32_SETFLAGS`, `FS_IOC_FSSETXATTR`) of a protected file
  was not refused. A deny program on the new hook
  (`protected_ioctl_compat_deny`) is the `file_ioctl` deny: the same
  commands, the same identity and trusted-installer-window checks, the
  same `op=ioctl` denial record. It is an optional deny hook, like the ACL
  ones of 6.2: attached where the kernel's BTF has
  `bpf_lsm_file_ioctl_compat`, and then counted among the expected deny
  hooks (`deny_expected` one more: 19 on 6.8 and 6.12, 17 on 6.1.76+ and
  5.15.149+), so a kernel that has the hook but does not attach it is a
  deny-hook shortfall; without it nothing is attached and the count is
  unchanged (the compat syscall goes through `file_ioctl` there). The
  hook's `struct file *` argument is checked at boot like the other fixed
  ones (29), the boot's prototype line lists the optional deny hooks, and
  `--btf-check` prints an `optional` line for each, present or absent.
- Lab follow-up, package-manager mediation bound to a real transaction
  for the network, chain, R009 and posture consumers (lab PR 175). Lab PR
  173 bound the FIM rules' package carve-out to a transaction and left the
  other consumers on the lineage predicate (`is_system_daemon_mediated`: a
  `mandb` or a package manager anywhere among the ancestors, whoever ran
  it, for as long as the descendant lived). `mandb` is not set-id: a user
  ran it with `LD_PRELOAD`, had it fork a program from `/tmp` that called
  out, and NN-L-NET-008 recorded the flow (Log) instead of killing the
  process, NN-L-CHAIN-002/005/007 gave no verdict, and a crontab, a staged
  payload or a mass rewrite of the user's files forked the same way raised
  no `PersistenceMechanism` and no `ConfirmedIntrusion`; under a root
  `mandb`, a root exec from `/tmp` was R009's Log, which kept R001,
  evaluated after it, from killing it. NN-L-NET-008, the chains' package
  carve-out, R009's sanction and the posture's persistence, staging-exec
  and mass-write arms now use the FIM rules' transaction
  (`AuthSessionTracker::in_package_transaction`), at the event's own time
  (the connect, the exec, the write). Found while fixing, and fixed for the
  FIM rules too: no package manager is set-id either, so a user's
  `dpkg --version` run with `LD_PRELOAD` forked what it liked inside lab PR
  173's transaction, and an image a user builds (rootless Podman) brings
  its own `/usr/bin/dpkg`. A transaction is now a package manager proper
  the kernel executed as root: the exec event's real uid, a host uid, or
  the real uid of `/proc/<pid>/status` for a package manager that predates
  the agent — as the ring-drop exemption (SNS-009) already required.
  `mandb` keeps one exemption, from the mass-write arm: its own writes as
  root or a system account (uid 999 or below: man-db's timer runs it as
  `man` on Debian and Ubuntu, as root on Fedora), not what it forks and
  not a user's own `mandb`. A package manager a user runs (a rootless
  `podman build`'s `dnf` or `apt`) is exempt from the posture's mass-write
  and persistence arms for what it writes in that user's container storage
  only (`is_user_container_storage_write`): a path the kernel placed under
  `<dir>/.local/share/containers/` or `<dir>/.local/share/lxc/` whose marker
  directory the user (or the owner of the `/etc/subuid` range of the uid)
  owns, `/run/user/<uid>/containers/` or a `/var/lib/lxc/<name>/` the user
  owns; or, for a path on a filesystem no host mount shows, cut by the
  walk or given by the caller (tracepoint mode), a process in a mount
  namespace of its own whose root is an overlay with its layers in that
  storage — and, for an unplaced path, on that overlay. An event without
  a time is judged when it is read. **Regressions:** a package manager not
  executed by the host's root (rootless Podman, unprivileged LXC or LXD)
  is no transaction for the rules, and for the posture outside that
  user's container storage: its writes to the user's home, a bind-mounted
  directory or the host's paths count and can raise `ConfirmedIntrusion`
  or `PersistenceMechanism`; an LXD storage pool (root's) and Podman
  storage moved elsewhere (`storage.conf`) or under `fuse-overlayfs` are
  not recognised; a process a transaction left behind that calls
  out from a staging directory, executes from a user path as root, writes
  a persistence path or rewrites many files more than 30 s after the
  package manager was last seen running (60 s after its exec if never
  seen) is judged like any other; a user's own `mandb` that rewrites many
  files raises `ConfirmedIntrusion`.
- External audit, Wave 3, FIM rules (Low FIMR-010 NN-AUD-284, FIMR-011
  NN-AUD-285, FIMR-014 NN-AUD-288, FIMR-012 NN-AUD-286, FIMR-013
  NN-AUD-287; lab PR 173). The FIM rules' package carve-out (review 49: a
  write by dpkg, rpm, dnf or their children recorded at Low, not killed)
  counted `mandb` as a package manager. `mandb` is not set-id, so any user
  runs it with `LD_PRELOAD` and has it fork `crontab`: that user's crontab
  install was Log + Low instead of NN-L-FIM-007's High + KillProcess. The
  carve-out, and the drain's rate limiter, which paces only a package
  transaction's drift, now trust the package managers proper
  (`PACKAGE_MANAGER_EXES`: the list without `mandb`; the executable the
  kernel ran, never `comm`) during their transaction only: the nearest one
  in the writer's lineage runs now as the process the cache recorded, or
  was last seen running (by a lineage walk; there is no exit feed) at most
  30 s before the write, or — a short `dpkg -i` never seen running — was
  executed at most 60 s before it. A process a finished transaction left
  behind is judged like any other. The posture's triggers keep the wider
  list (`mandb` rebuilds its caches in bulk). NN-L-FIM-007 coalesced every
  cron write of one process in one cron directory for 2 s, so a second
  drop-in drew no verdict: it now coalesces one edit, told by the file.
  The FIM event carries the inode of the file it is about (`file_key`,
  with `is_dir` for a watched directory's own event and `moved_in` for a
  child renamed into one; optional on the wire, absent from rows written
  before), a temporary file renamed into place keeps its inode, and two
  drop-ins are two verdicts whatever their names; `crontab -e` stays one
  verdict in each order the drain can read its files. A file entry of the
  cron list matches only itself: `/etc/crontab.bak` no longer fires as
  `/etc/crontab`. NN-L-FIM-011..014 fire on a cloud credential file
  replaced by a rename over it, truncated by path, chmod'ed or chown'ed
  (`Modified`, `AttrChanged`), not only on an open; the cloud's own CLI
  stays exempt. NN-L-FIM-010 matches the ransomware extensions in any case
  (`.LOCKED`, `.Crypted`). **Regressions:** a write by a maintainer
  script's descendant more than 30 s after its package manager was last
  seen running (more than 60 s after its exec if never seen) gets the
  rule's full verdict; an editor that saves a new inode at each save
  within 2 s gives one NN-L-FIM-007 verdict per inode; an in-place edit of
  a watched cloud credential file by another program gives two High
  verdicts (the open, then the change).
- External audit, Wave 3, posture corroboration (Low POS-008 NN-AUD-305,
  POS-006 NN-AUD-303, POS-007 NN-AUD-304; Informational POS-013
  NN-AUD-430; lab PR 172). The COMBAT corroboration ledger kept one FIFO
  of 64 signals for every scope: since the ledger was scoped (lab PRs 141
  and 161) an unprivileged user running `nc` in a loop — each exec an
  `ExploitAttempt` recorded at ENGAGED — pushed another actor's evidence
  out of it, a root change that locks COMBAT included, and that actor's
  next signal stayed at ENGAGED. Each scope now has a bound of its own (16
  entries) and the ledger one of 256. A repeat of a signal (the same
  trigger, evidence class, privilege and pending writer) refreshes its
  entry instead of adding one, so a flood is one entry; above a scope's
  bound its own least useful entry goes (a change still waiting for its
  writer, then an ordinary signal, a privileged one last); when the
  ledger is full the entry goes from the actor holding the most, where
  every scope below `/user.slice/user-<uid>.slice` is that user's (a flood
  split over containers, or cgroups of one's delegated subtree named like
  them, is charged to one actor) and a unit's sub-cgroups are the unit's;
  a WARN says so once per episode. The correlation windows of the
  posture triggers (`within`) counted any event stamped after the focal
  one, however much later (the buffer holds 1,000 events of any age): the
  window is now the same on both sides. A service uid (1..999) reading
  `/etc/shadow`, `/etc/gshadow` or `/etc/sudoers` raised nothing (every
  uid below 1000 was dropped first): the read now raises
  `SensitiveFileAccess` (ALERTED) when the reader is a shell, an
  interpreter (`php-fpm` included) or a generic file tool, judged by the
  file the kernel executed and never by `comm`, an image outside a system
  tree, or a process the agent cannot place; a daemon reading with its
  own binary and the auth stack's own read stay quiet, and so do
  `/etc/passwd` and `/etc/login.defs`; root is unchanged.
  `PostureMachine::admin_release_combat(bool)`, which leaves COMBAT
  without the release hook or an admin record, is compiled only for the
  tests and the new `posture-demo` feature, which `examples/posture_demo`
  requires (CI runs clippy on it). **Regressions:** a service-uid process
  in group `shadow` that reads the credential files with a shell, an
  interpreter or a tool (a backup script, an application checking
  passwords against `/etc/shadow` itself) raises ALERTED; an event stamped
  more than a window after the focal one no longer counts toward its
  correlation; `cargo run --example posture_demo` needs
  `--features posture-demo`.
- External audit, Wave 3, CI and build integrity (Low SUP-004 NN-AUD-392,
  SUP-016 NN-AUD-401, SUP-022 NN-AUD-406, SUP-012 NN-AUD-397, SUP-015
  NN-AUD-400, and the scheduled advisory check left over from SUP-006
  NN-AUD-204; lab PR 171). `ci.yml` and `kani.yml` gave their jobs the
  repository's default token: every workflow now starts at
  `contents: read`, only release.yml's `sign` job may write, and no
  checkout leaves the token in `.git/config` for the build scripts of the
  dependency tree. No CI or release build was `--locked`, so a manifest
  change was resolved again on the runner while `cargo audit` checked the
  committed lockfile: every cargo build, test, clippy and check is locked,
  `cargo xtask` takes `--locked` and passes it to its nested builds
  (agent-ebpf included), and the fuzz and Kani jobs, whose tools have no
  such flag, check their lockfile first and fail if it changed.
  `fuzz/Cargo.lock` was already out of step with the agent's manifests
  (procfs 0.17, no fancy-regex 0.14 — CI resolved it again on every run)
  and is brought up to date. Cache restore keys no longer fall back to any
  job's cache (`<os>-cargo-`). The cache prune script passed — "0 crates",
  exit 0 — when `cargo metadata` failed, leaving restored workspace
  artifacts in place: it now fails. `rust-toolchain.toml` pins Rust 1.99.0
  (the release the last green CI used) instead of `stable`, every
  workflow installs that pin, and Dependabot proposes the next release.
  `rust-version` claimed 1.83 while `uuid 1.28.0` needs 1.89: it is 1.89
  (the whole workspace, all targets, checks with 1.89.0), a new `msrv` CI
  job builds with it, and a test fails when a locked dependency needs a
  newer rustc (clippy, which reads that value, now proposes
  `is_multiple_of` in the agent; that lint is allowed there until the
  rewrite). `ci.yml` runs daily for the advisory job alone. New tests
  in `xtask/tests/supply_chain.rs`. **Regression:** a PR that changes a
  `Cargo.toml` must commit the updated `Cargo.lock`, `fuzz/Cargo.lock`
  and, for that crate, `agent-ebpf/Cargo.lock`, or CI fails; a new Rust
  release reaches CI, release and lab builds only through a reviewed bump
  of `rust-toolchain.toml` (the first build on a host downloads the pinned
  toolchain); each CI job installs the pinned toolchain (about a minute)
  and the first runs after this change build with colder caches.
- External audit, Wave 3, watchdog supervision (Low WDG-007 NN-AUD-358,
  WDG-010 NN-AUD-360, WDG-008 NN-AUD-359, WDG-015 NN-AUD-364,
  Informational WDG-019 NN-AUD-437; lab PR 170). Root could `rm
  /run/northnarrow/admin.sock` (the directory is outside the inode deny
  set) and then freeze the agent's cgroup: the watchdog read the missing
  socket as "never came up", so the STATUS ping — what recovers a frozen
  agent — never failed again, and `nn-admin` was dead until the next agent
  start. The watchdog now remembers whether the agent it supervises
  answered. A socket that never came up is still never a hang (the
  2026-10-08 restart loop stays closed); one gone after an answer is
  reported on the second ping 30 s later (ERROR on `watchdog.tamper`, a
  `watchdog.hold` line with reason `admin_socket_vanished` that the agent
  signs as `integrity_drift` `admin_socket_vanished`, after its recovery
  when it was frozen) and recovered on the third (SIGINT, 5 s, evict and
  SIGKILL, respawn). "Nothing listens" now also covers ECONNREFUSED and
  ENOTDIR (a stale socket, a file or a directory at the path), which
  counted as a hang; the answer must come from the supervised pid
  (`SO_PEERCRED`), so a process that binds the path in the agent's place
  is not an answer; nothing is pinged between an agent's death and the
  next one. The agent records its socket's device and inode and looks at
  the path every 10 s: a socket removed or replaced is a signed
  `integrity_drift` (`admin_socket_removed`, at most one per 10 minutes,
  with the count of the others) and is bound again at once, so a healthy
  agent answers before the watchdog counts anything. Its bind removes
  what sits at the path without following a link (a dangling link at the
  name made `bind` fail), creates a missing parent 0700 and sets 0600
  through an `O_PATH | O_NOFOLLOW` descriptor; it stops at shutdown, after
  the agent's own unlink. WDG-015: the agent's and the watchdog's pidfiles
  are written with the AUT-003 writer, moved to `common::atomic_file`
  (the temporary name removed, created `O_CREAT | O_EXCL`, renamed, the
  directory synced); `watchdog.pid.tmp` and `agent.pid.tmp.<pid>` were
  opened through a link planted at the name by the processes the hooks
  trust. WDG-008 (exec backend, non-systemd hosts): the argv captured from
  `/proc` is kept at `/run/northnarrow/agent.argv` (0600; read back only
  as a regular file of the watchdog's user closed to others) and used
  when a later watchdog start cannot read `/proc`, with argv[0] the
  verified binary; that fallback, or the minimal one when there is no
  record, is a `respawn_argv_degraded` record the agent signs — not the
  refusal to start the audit proposed, which would leave such a host with
  no respawn at all. WDG-010 (exec backend): an exited agent the watchdog
  started is collected through its pidfd (`waitid(P_PIDFD, WEXITED |
  WNOHANG)`; ECHILD for an agent systemd started) — each respawned agent
  stayed a zombie child. WDG-019: the comment of the pidfile retry loop
  says what it does (every error retried to the deadline; EACCES on
  `/proc/<pid>/exe` is transient by design, WDG-003) — no change of
  behaviour. **Regressions / changes:** a running agent that cannot bind
  its socket again (a directory planted at the path) is restarted once by
  the watchdog about 90 s later — its successor then runs without admin
  plane, as before, and is not restarted again; an agent with no admin
  plane that leaves a stale socket file behind is no longer restarted
  every minute; the temporary pidfiles are `.agent.pid.tmp` and
  `.watchdog.pid.tmp`; the watchdog's absent-socket WARN no longer says
  "(ENOENT)"; exec-backend hosts gain `/run/northnarrow/agent.argv`; new
  signed kinds `admin_socket_removed`, `admin_socket_vanished`,
  `respawn_argv_degraded`. Found by the watchdog's new e2e and fixed here, ASK-016 (Low
  NN-AUD-242): the two `debug-trigger` variants of `AdminMessage` sat in
  the middle of the enum and shifted the postcard discriminant of every
  variant after them, so a `debug-trigger` build (the lab's agent) and a
  build without it (the e2e's watchdog) misread each other's frames — the
  watchdog decoded the agent's `StatusResponse` as another variant and
  never saw a ping answered. They are the last variants now (production
  discriminants unchanged), a test pins the production ones in both
  feature sets, and CI runs it with `debug-trigger`.
- External audit, Wave 3, evidence files and the telemetry probe (Low
  EVD-019 NN-AUD-281, EVD-015 NN-AUD-278; lab PR 169): `audit.log` and
  `chain_heads.json` were `0644` in the world-readable `/etc/northnarrow`,
  so any local user read the key fingerprints, the callers' pid/uid/comm,
  the drift details and which sensor was in a `telemetry_gap`. They are
  created `0640` now (root and the file's group); the chain logs under
  `/var/lib/northnarrow` (detections, status events, netflow and its
  listeners, FIM baseline and drift, the canary chains, archives and
  manifests), closed until now only by the directory's `0700`, are
  created `0600`. `install.sh` closes the existing files on install,
  `--upgrade` and the packages' configure step, with the units stopped
  and the pins dropped, and `--audit-group GROUP` (`NN_AUDIT_GROUP`)
  gives the two `/etc` files an existing group for a log shipper, kept by
  later upgrades. The telemetry probe's DNS datagram to `127.0.0.1:53`
  was a recursive query whose name carried the agent's pid and the
  clock, and a forwarding resolver on the host passed it upstream every
  minute: the nonce is 64 random bits, and the datagram is flagged as a
  response (`QR` set, `RD` clear), which a resolver drops instead of
  answering or forwarding; both DNS sensors read only the name, so the
  probe still sees `dns`. `MSG_PROBE`, proposed in triage, is not used:
  the kernel then builds no buffer (`ip_make_skb` returns none on 5.15,
  6.1, 6.8 and 6.12), `udp_send_skb`, where the default sensor reads, is
  never reached, and every round would be a DNS telemetry gap.
  **Regression:** a reader of `audit.log` or `chain_heads.json` that does
  not run as root (a log shipper, a script without `sudo`) gets `EACCES`
  until it has the `--audit-group` group; a listener on `127.0.0.1:53`
  now receives the probe as a response (flags `0x8000`) with a random
  first label.
- External audit, Wave 3, the shipped default lists on disk (Low
  NN-AUD-327 LLMR-015, wider than reported; lab PR 168): the five `.v1`
  lists in `/etc/northnarrow` (`fim-paths`, `netflow-blocklist`,
  `netflow-ja3-blocklist`, `process-comm-allowlist`,
  `netflow-comm-allowlist`) were applied as they stood on disk, read
  through a link and blocking on a FIFO, and `install.sh` never replaced
  one that existed — `--upgrade` and the packages' configure step
  included. An upgraded host kept the lists of its first install: one
  installed before lab PR 78 still killed processes talking to
  `100.64.0.0/10` (CGNAT, Tailscale, EKS) or `198.18.0.0/15` (VPN
  clients) through NN-L-NET-001 (KillProcessTree). An offline edit — an
  exemption added to an allowlist, a watched path or a blocked range
  removed — took effect at the next boot without a word. The agent now
  applies the copy it was built with: the file when it is that copy byte
  for byte; over the copy an earlier release shipped (SHA-256 tables from
  the history of `configs/`, `EARLIER_*_SHA256`) the built-in one, with a
  WARN; over anything else the built-in one, with an ERROR and a signed
  `integrity_drift` (`default_list_modified`, file and both SHA-256) at
  every boot (`OverlayGate::report_default_modified`). The file is read
  like an overlay (no link, no FIFO, at most 4 MiB); a link or a FIFO is
  unavailable (`default_list_unavailable`, built-in copy).
  `NN_OVERLAY_ALLOW_UNSIGNED=1`, the escape hatch of the unsigned
  overlays, applies an edited list anyway, still recorded. `install.sh`
  (`install_shipped_v1`; its `SHIPPED_V1_EARLIER` is the agent's table,
  checked equal by a unit test, and each built-in copy's SHA-256 is
  pinned) installs the shipped list over a missing, current,
  earlier-shipped or non-regular one; an edited one is kept as
  `<list>.v1.operator`, the
  shipped list installed, and a WARNING prints the difference with the
  `nn-admin config overlay set <list>` command that carries it into the
  signed `.local` overlay. `nn-lab.sh upgrade-check` checks the five lists
  after the upgrade. The privileged e2e fixtures, which write their own
  lists, start the agent with `NN_OVERLAY_ALLOW_UNSIGNED=1`.
  **Regression:** a `.v1` edited by hand is no longer applied, from the
  first boot of this agent or the upgrade that installs it: move the
  change into the list's signed `.local` overlay (`install.sh` keeps the
  edited file as `.v1.operator` and prints the difference). A `.v1` that
  is a symbolic link is not followed.
- External audit, Wave 3, journal line injection (Low NN-AUD-413 LAB-023,
  and the cross-cutting finding of the Wave 3 triage; lab PR 167). The
  agent logged values another user names with `%` (Display) —
  `target_filename`, `filename`, `comm`, the rule's `reasoning`, DNS
  names — and tracing-subscriber 0.3 escapes neither `\n` nor `\r`: any
  local user could run a file in `/tmp` named `x\nANTI-TAMPER DENIAL …
  op=signal` and the journal showed a whole entry the agent never wrote.
  The new `common::log_escape` has two layers. `Escaped` renders such a
  value: as it is when plain (`comm=bash`, `path=/etc/passwd`), quoted
  logfmt-style with `\n`, `\r`, `\t`, `"`, `\` and the controls escaped
  when it holds a space, `"`, `=`, `\` or a control, so it can neither end
  the line nor pass for another field; every such field of the agent goes
  through it (comm of any process, the files it runs, opens or writes, FIM
  paths and symlink hops, DNS query names, canary names, rule and model
  reasoning, the quarantined binary, a contained process's cgroup, the
  admin socket peer). `OneLine`, the writer of the agent's and the
  watchdog's fmt layer, writes every event as one line whatever it holds
  (an error quoting a path, a `format!` message): each control byte but
  the final newline escaped (`\n`, `\xNN`), a line over 16 KiB cut below
  journald's `LineMax`. The test `journal_fields` formats a VERDICT line
  with a forged name and checks it stays one line, and scans the agent's
  and watchdog's sources: a new `%` on one of those field names without
  `Escaped` fails it. Lab side: `anti-tamper.sh` built a case's evidence
  from journal text (`ANTI-TAMPER DENIAL .*op=`, `VERDICT (rule) rule=`
  anywhere in a line); it now reads the signed records with `python3 -I`
  — the NN-L-AT-001 detections after line d0 (rule ids and the refused
  operation, `deny=<op>`), the audit ops — and keeps the journal only for
  `errors=`, counted on the agent unit's own stdout entries by their level
  field. NN-L-AT-001 records name the refused operation in a new optional
  `operation` field (absent on other records, so existing records keep
  chain-verifying). **Regressions / format changes:** the journal lines of
  the agent and the watchdog carry no ANSI colour codes any more (they are
  kept on a terminal); a value holding a separator is quoted — `reasoning`
  on `VERDICT` lines always is (`reasoning="…"`); a control character in
  any line reads `\n`, `\x07`; a line over 16 KiB ends in `[cut: N more
  bytes]`. The suite's evidence column reads `deny=signal×1` (from
  detections) where it read `op=signal×1` (from the journal), its journal
  part only `errors=`, and C24 checks the store (`config_overlay_set`)
  and no `unauthorized_overlay` at the restart in `audit.log` (the store
  raises the rollback floor, so the boot writes no
  `config_overlay_accepted`). An `nn-admin` older than the agent reports NN-L-AT-001 records
  with `operation` as broken (upgrade the three binaries together).

- Dependencies: `zip` 9.0.4 instead of 7.2.0 (RUSTSEC-2026-0367,
  RUSTSEC-2026-0368, RUSTSEC-2026-0369: `ZipArchive::extract` kept
  SUID/SGID bits, applied the archive's Unix permissions and followed
  symbolic links out of the target directory). The agent's only user is
  the vendored `candle-core` (its `.npz`/`.pth` readers, which read entries
  in memory and never extract), so the paths were not reachable; the
  advisories failed `cargo audit` all the same. Three lines of
  `vendor/candle-core/src/{npy,pickle}.rs` follow zip 9's `Result` entry
  names, marked "NorthNarrow" like the patch's other changes. The fuzz
  harness now builds the same patched `candle-core` as the agent (it built
  crates.io's, with Oniguruma and zip 7).
- Lab follow-ups, LSM hook prototypes and `FLOW_SOCK_MAP` (lab PR 164).
  From kernel 6.9 `inode_setattr` takes `struct mnt_idmap *` before the
  dentry, and the anti-tamper setattr deny and the FIM setattr observer
  read argument 0 as the dentry: there `chmod`, `chown` and `truncate` of
  a protected file were not refused, nor seen by FIM on a watched one.
  The agent now reads the hook's prototype from the running kernel's BTF
  (`bpf_lsm_inode_setattr`) and hands the dentry's position to the
  programs through `BTF_OFFSETS`. The same check found that on 5.7 to
  5.11 (5.10 LTS) `inode_setxattr` and `inode_removexattr` start with the
  dentry, where the xattr deny read argument 1; their positions are
  resolved the same way. A prototype of another shape is never guessed:
  the programs on that hook are not attached (a deny-hook shortfall, which
  refuses the start unless `NN_ANTI_TAMPER_ALLOW_DEGRADED=1`; a FIM
  coverage shortfall) and a signed `subsystem_degraded` says why. The 28
  other pointer arguments the LSM programs read at a fixed position are
  checked against the running kernel's prototypes at boot and by
  `--btf-check`, whose summary counts them. **Regression:** a kernel
  whose hook prototype moved an argument the agent reads at a fixed
  position no longer starts (exit 78, like a missing field).
  `FLOW_SOCK_MAP`, the kernel's connect→close socket map, holds 65,536
  sockets, the userland flow tracker's capacity (it held 4,096 and beyond
  that forgot long sessions, whose close was never recorded): about 5.5
  MiB of kernel memory, preallocated (was 0.34 MiB). `nn-admin net status`
  (text and `--json`) shows how many sockets the map holds without their
  close and how many it forgot at least. The lab gains a Debian 13 guest
  (kernel 6.12, `NN_LAB_DISTRO=debian13`, ssh port 2722).
- Two follow-ups found in the lab (lab PR 162). The ADE judged every exec
  under its parent's name: for each exec the `ExecCheck` (before the new
  image runs, with the parent's comm) took the only evaluation slot and
  the child's `ProcessSpawn` was counted and dropped, so a `lockbit-*`
  binary was never evaluated. The model is now shown the `ProcessSpawn`;
  an `ExecCheck` that no spawn follows within 2 s (an exec that did not
  complete, or a lost spawn event) still goes to it on its own, and the
  rules see both as before. A tamper of an anti-tamper control-surface
  file (NN-L-FIM-024: `kill_switch.conf`, `pause.flag`, …) left the
  posture where it was although the rule and its documentation said
  COMBAT: no posture trigger read FIM events. It now raises the decisive
  `ControlSurfaceTamper` trigger (a locked COMBAT, the tampering process
  named as the offender), on the rule's own match and with its
  exemptions (the agent and the watchdog); inside a trusted-installer
  window the rule still kills and records, and the posture is not
  raised. On an installed host the `/etc/northnarrow` baits are under the
  FS deny, whose `AntiTamperDenial` already raised COMBAT; the
  `/run/northnarrow` baits are not, and their tamper left the posture in
  OBSERVING.
- Lab follow-ups, network canaries and NN-L-NET-003 (lab PR 163):
  NN-L-CANARY-003 could not fire — nothing consulted the network
  canaries, so no Network canary ever tripped. A network canary is now a
  decoy destination: a local process connecting to its address and port
  (`nn-admin canary deploy network --bind-addr --bind-port`; `0.0.0.0` /
  `::` is the port at any address of this host) trips it, reported by the
  connect kprobe at the start of the connect — the signed access row with
  `first_trip`, the registry's `trip` row and NN-L-CANARY-003 (Critical,
  KillProcessTree on the connecting process). The agent opens no
  listener: a connection from another host, a UDP datagram and the lure
  of a port `ss -tlnp` shows are not covered (deception design §5.4). The
  close of the trip's connection is recorded in the netflow log and not
  judged again (NN-L-CHAIN-003 answered the same access a second time). A
  network canary deploy is refused when its address is not an IP
  address, its port is 0, or a listener on this host serves the port
  (its clients would trip it). V2 campaign: `v2-rules.tsv` version 2 —
  NN-L-NET-003 (no TLS fingerprint producer, BUG-025) leaves the Critical
  sub-gate until BUG-025 and stays in the denominator; the sub-gate holds
  25 rules, NN-L-CANARY-003 among them with a privileged e2e.
- Lab follow-up, the rules that kill an exec whose executable is the
  payload itself kill its process tree (lab PR 166). A root dropper run
  from `/tmp` that forked at once and waited in `pause()` was killed by
  R009, which runs ahead of R001 (hence no R001 verdict in the lab), but
  `KillProcess` reached the parent only: the child, forked before the
  kill, ran on under init with the image from `/tmp`, and a child that
  never execs draws no verdict of its own. R001, R002, R003, R009, R010
  and R017 now answer with `KillProcessTree`, and so does R006 (the shell
  that `socat EXEC:` runs is its child). R011, R012 and R013, which
  outrank R001..R003 (PROC-009), do the same for a copy run from `/tmp`,
  `/var/tmp` or `/dev/shm` — a dropper named `insmod` kept its children —
  and keep `KillProcess` for the tool anywhere else. The tree kill is the
  one R004 and R007 use: a cgroup of its own, every member checked by
  identity, the host-critical guard for each pid, descendants only, and
  the record names what it did (`KillProcessTree (partial: …)`); its
  cgroup is now frozen as soon as the root is inside, before the walks
  that move the descendants, so the root can neither exit nor fork
  meanwhile (the freezer, not SIGSTOP: a `sudo` stops itself when its
  command stops, and in the lab stayed stopped once the command was
  killed). A short-lived payload copied to `/tmp` (`unshare --version`,
  `bash -c 'exit 0'`) can end before its verdict whichever kill answers
  it: in the lab it did on `main` too (3 of 4 runs under `KillProcess`),
  while the same binary run from a home directory was killed 4 of 4 —
  the extra latency of a staging exec is upstream of the rules (a
  follow-up). The exemptions are unchanged: the allowlist judged on the executed file,
  R009's administrator sessions and package transactions (PROC-007), the
  trusted actors (PROC-008), R006's record of the distribution's `socat`.
  New privileged e2e `tmp_dropper_forked_child_dies_with_it` (as root and
  as `nobody`); `tmp_exec_kill_hits_the_offender_only` now requires the
  tree kill. **Regression:** these rules kill more processes, all of them
  descendants of the exec: the children a payload forked, the shell of a
  `socat EXEC:`, and the children a process already had when it executed
  the payload in place (`exec /tmp/x` from a shell with background jobs).
  Its parent and siblings are never touched.
  With it, external audit NN-AUD-299 (PROC-011, Wave 3, Low): R017
  killed every shell outside `/bin` and `/usr/bin` — a `bash` an
  administrator installed in `/usr/local/bin`, run as a login shell or by
  `#!/usr/bin/env bash` with `/usr/local/bin` first in `PATH`. The trees
  only root can write where a shell is installed (`/usr/local/bin`,
  `/usr/sbin`, `/sbin`, `/nix/store`) are exempt too; `/opt`, a home and
  the staging directories still fire.
- Lab follow-up, nftables (lab PR 165): the per-process outbound block (a
  BlockOutbound verdict, the COMBAT soft egress block of INVESTIGATE) is
  an nftables rule applied with `nft`, and nothing in the install chain
  asked for it — on Debian 12's cloud image, which ships without it, the
  block failed at the first offender. The `.deb` pre-depends on
  `nftables` (dpkg refuses before the pre-unpack hook stops a running
  agent; `apt-get install ./<deb>` pulls it in) and the `.rpm` requires
  it; neither enables `nftables.service` or loads a ruleset.
  `install.sh` installs no system package: on a host without `nft` it
  refuses before changing anything (an `--upgrade` included) and names
  the command, or goes on with `--without-nftables`, recorded in
  `install-manifest.json` (`prerequisite_overrides`) and named by
  `nn-admin host-check`; in `--package-configure` a missing `nft` is a
  warning. At boot the agent looks for `nft` on its own `PATH` and, when
  it is missing, logs an ERROR and records one signed
  `subsystem_degraded` ("block_outbound unavailable: nft missing"). The
  host-check line stays a WARN, like every check of that table (exit 2
  already marks the host), now also searching `/usr/local`. The lab
  guests install `nftables` (templates; `nn-lab.sh up` and `install`
  for guests provisioned before), `pkg-check` checks the dependency, the
  range bootstrap and the release workflow's package smoke test check it
  too. **Regression:** `install.sh` on a host without `nft`, a scripted
  `--upgrade` included, needs `nftables` installed or
  `--without-nftables`; a bare `dpkg -i` / `rpm -U` of the package needs
  `nftables` installed first.
- External audit, Wave 2, range bootstrap and lab verdict integrity
  (Medium LAB-006, LAB-018, LAB-016, LAB-017, LAB-011, LAB-014): the
  bootstrap refuses a lab-featured binary (`--build-features`), stops on
  a failed FIM baseline or canary deploy and checks baseline, canary,
  passwordless sudo and a decodable CapEff; the t713 reproducer, the
  btrfs and inode-reuse checks and the anti-tamper suite report a case
  that did not run as NOT RUN / DEVIATION (N/A only when the kernel lacks
  the feature); the soak FAILs on a dead agent, a missing watchdog, a map
  at 90 % and ring drops; `verify-isolation.sh` gates the range's
  snapshots on an adapter allowlist and in-guest probes.
- External audit, Wave 2, privileged fixture hygiene (Medium TST-011,
  TST-012, TST-009): the two iptables self-tests of the shared fixture
  module ran in each of the eight test binaries that include it, and the
  clean-state one first deleted the production `NORTHNARROW_COMBAT` chain
  and its INPUT jump, whoever owned them. They are in one binary,
  `fixture_selftest`, and refuse to start while a NorthNarrow agent or
  watchdog runs or when the chain exists. The honeypot e2e suite rewrites
  the real bait files (the agent has no flag to move them): it overwrote
  and deleted the baits of an installed, stopped agent without putting
  them back, and removed the pin root first. It now refuses to run
  without root, outside an nn-lab guest (`/var/lib/nn-lab-provisioned`,
  written by the lab's cloud-init) unless `NN_TEST_DISPOSABLE_HOST=1`,
  and while an agent or watchdog runs; it records each bait's content,
  mode, owner and mtime, and when a test ends, pass or fail, puts back
  every bait that existed and checks it; it no longer touches the pin
  root. The map-pin restart test counted every LSM program on the host
  against `>= 7` while the agent attaches nine deny hooks: it now reads
  the agent's own pins for each hook of the new `anti_tamper::DENY_HOOKS`
  (an LSM program and its link pinned, task_kill and ptrace bound to
  the pinned `PROTECTED_PIDS`, the same objects after the agent exits, a
  fresh program for every hook after the restart) and the agent's
  `deny_attached=N deny_expected=N` line (sixteen deny hooks with lab PR
  152, plus the ACL hooks on 6.2 and later). No change to the agent's
  behaviour.
- External audit, Wave 2, evidence completeness (Medium EVD-002, EVD-003,
  EVD-009, DEC-018): a signed chain proved its rows were not changed, not
  that none were removed. `audit.log` or a canary chain cut at its end, or
  deleted and restarted, verified; an emptied or deleted active file of a
  rotating log passed `verify_log_set`; nothing verified a chain in
  production (the canary chains were only parsed at open — an unsigned
  `Burn` row retired a canary — and `nn-admin detections` served any
  well-formed line); the chains shared one key with no domain separation.
  Now rows of `audit.log` and the canary chains carry their position
  (`seq`) and a per-chain domain tag in their hash; the rotating logs
  checkpoint their active file in their signed manifest; the heads of all
  chains are anchored in the signed `/etc/northnarrow/chain_heads.json`
  (at start, every 5 minutes, at stop; each also an INFO `chain.head`
  journal line). Every start compares the files with them before anything
  opens and reports a cut, emptied, deleted or rewritten chain as an ERROR
  and a signed `integrity_drift` (`chain_truncated`, …); a cut audit chain
  also resets the overlay rollback floor and closes the one-key bootstrap.
  The canary registry verifies every row at open (one that fails is not
  applied), the access log its last 256; the rotating logs' last 4 MiB are
  verified in the background (`chain_verify`); `nn-admin detections` leaves
  out rows that do not verify. New: `nn-admin chain verify` (every chain in
  full, against the anchor; exit 8) and `nn-admin audit verify
  --expect-head/--min-seq`. Existing chains keep verifying unchanged and
  are numbered from their current length; the switch is recorded
  (`chain_numbering_started`). **Regression:** an `nn-admin` older than
  the agent reports numbered rows as broken; downgrading the agent is not
  supported. Runbook: `docs/operator/EVIDENCE_CHAINS.md`.
- External audit, Wave 2, new entries in the agent's directories (Medium
  EBPF-015): the filesystem deny refused removing or renaming an entry of
  `/etc/northnarrow`, the state directory or the pin root, not adding one —
  root could drop a decoy overlay or a second key file beside the protected
  ones, plant a pin, add a drop-in to the agent's unit (Debian), and set or
  remove extended attributes of any protected file. A new file, link,
  symlink, FIFO or directory in those directories, and any extended
  attribute or (6.2+) ACL change but `security.selinux`, are now refused
  outside a trusted-installer window and recorded (`op=create`, `mkdir`,
  `mknod`, `symlink`, `link`, `xattr`). A restarted agent registers itself
  before it recreates a missing file or map pin. **Regression:** an overlay
  dropped into `/etc/northnarrow` by hand, `systemctl edit
  northnarrow-agent` on a Debian host and `nn-admin config overlay sign`
  writing its `.sig` there now need a window; overlays go through
  `nn-admin config overlay set`.
- External audit, Wave 2, posture scope of containers (Medium POS-005,
  completed): a rootless container (Podman, rootless Docker) runs with the
  login uid of the user who started it, so two containers of one user, or
  a container and that user's shell, still shared one corroboration scope
  and reached COMBAT together. A container is now an actor of its own
  whoever started it — Podman, Docker, containerd and CRI-O scopes,
  rootful or rootless, and the cgroupfs paths of Docker and Kubernetes —
  and the units of a systemd running inside one belong to it; a container
  whose init has exited is placed through its conmon. On a cgroup v1 host
  the most specific of systemd's hierarchy and the cpu, memory and pids
  controllers places a process (a rootless container there has no cgroup
  of its own and stays in its user's scope). **Detection change:** an
  attacker in a login session who runs part of an attack in a container
  they start splits the evidence — the halves no longer corroborate; two
  signals inside one container still do.
- External audit, Wave 2, admin socket connections and roles (Medium
  ASK-002, ASK-003, ASK-004, ASK-010, ASK-011): the admin socket's accept
  loop ended on any `accept()` error — an EMFILE, which a root process
  holding a few hundred idle connections could cause, left the agent
  without unlock, shutdown or key rotation until a restart — and it served
  any number of connections, each waiting on its peer for ever. A
  transient accept error (EMFILE, ENFILE, ENOBUFS, ENOMEM, ECONNABORTED,
  EINTR) now backs off and retries; at most 32 connections are served at
  once, a full table closing the one that has waited longest on its peer;
  a peer gets 10 s to send each request and 5 s to take each reply; if the
  loop still ends, an ERROR and a signed `subsystem_degraded`. The
  challenge was one slot for the whole agent: any client asking for one
  broke a concurrent `unlock`, `shutdown` or `trusted-installer-grant`
  (`NonceMismatch`), a polling dashboard included, and three bad
  signatures from anyone blocked every client for five minutes. The
  challenge and the failure count now belong to the connection: the third
  failed signature on a connection is answered `RateLimited` and the
  connection closed; other connections are not affected. A key with only
  `force-posture` could leave COMBAT and release the isolation like
  `unlock`: leaving COMBAT now also needs a signer holding `unlock`
  (`RoleDenied`, posture untouched); forcing COMBAT is unchanged.
  `rotate-keys add` gave the new key whatever roles it was asked for — a
  `rotate-keys`-only quorum, or the bootstrap key alone, could mint an
  `all` key: each role of the new key must now be held by a signer (`all`
  only by a signer holding `all`; an omitted list counts as
  `unlock,audit-read`), else `RoleDenied` and `admin.pub` untouched.
  **Regression:** a `force-posture`-only key can no longer leave COMBAT
  (use `nn-admin unlock`, or add `unlock` to the key); a key holding only
  `rotate-keys` can no longer add keys with roles it lacks
  (COMBAT_RECOVERY §1.1); a client must send its signed request on the
  connection that fetched the challenge, within 10 s (every nn-admin verb
  does).
- External audit, Wave 2, validation methodology (Medium LAB-012, LAB-013,
  TST-019): the adversarial campaign's coverage gates could not fail — a
  miss triaged after the run as N/A or as a sensor gap left the
  denominator — ATT&CK coverage had no definition, and the "100 % on the
  Critical tier" sub-gate had nothing behind it. Before the campaign runs,
  its denominator is frozen in `docs/validation/v2-rules.tsv` (77 rules:
  the 76 the production engine loads and NN-L-AT-001), with the technique
  rows (`v2-techniques.tsv`, the techniques without a rule included, each
  with its expected outcome) and one evasion row and one benign control
  per family (`v2-controls.tsv`). `matrix.md` records the version and
  sha256 of each and the gate formulas: a miss is a FAIL whatever its
  triage class, a rule never run counts against the headline, technique
  coverage is reported apart. The Critical sub-gate holds the rules the
  design's Q1 names and every other rule that can issue a Critical verdict
  (26), and `matrix.md` says where each one's proof lives today, and
  `no proof` where there is none: none has campaign proof yet, 15 have
  unit tests only, and NN-L-NET-003 and NN-L-CANARY-003 cannot fire on the
  agent as built (no TLS fingerprint is captured, nothing produces a
  Network canary trip). Unit tests hold the registry to the shipped
  rules and the recorded hashes to the files. The range bootstrap
  expected 69 rules; it now takes the count from the registry (76). No
  change to the agent.
- External audit, Wave 2, anti-tamper suite correctness and coverage
  (Medium LAB-003, LAB-004, LAB-005, LAB-007): `tamper-check` could kill
  its own session: C02 signalled whatever `systemctl show -p MainPID`
  printed, `kill -9 0` when the watchdog was down, and later cases reused
  a PID read once from a possibly stale pidfile. Every signal now goes to
  a process checked by comm and start time, through a pidfd; a watchdog or
  agent that is not there reads "target absent", a deviation. A case's
  outcome was the English text of its error: the run is in the C locale,
  the helpers report the errno, and a refusal counts as "denied" only if
  the end state held too (same process alive and running, same inode,
  file not shrunk, pins kept, `+i` kept): `rm -rf` of the pins that
  removes some of them is "partial". The mounts over `/etc/northnarrow`
  and `/sys/kernel/btf` are undone by a trap on exit, Ctrl-C, a lost
  session or an `umount` that failed; one left after its case fails and
  stops the run. New cases: the seven other signals from a root shell
  (C55a-g), a binary replaced by rename or unlink (C56a-b), audit.log
  truncated and detections.jsonl emptied (C57a-b), a renamed module tool
  (C58, R018 expected), write/unlink/rename through io_uring (C59a-c), a
  runtime mask of the watchdog (C60, reported as `unit_shadowed`),
  PROTECTED_PIDS across a restart (C61, observe builds); the journal
  vacuum is listed as a known gap (C57c). `anti-tamper.sh --persistence`
  checks the hooks, pins and `+i` after a reboot (C62a-e), and
  `--selftest` checks the helpers without root. **Regression:** the run
  deletes the agent journal namespace's archived files (C57c).
- External audit, Wave 2, lab host hygiene and lab supply chain (Medium
  LAB-008, LAB-009, LAB-002, LAB-015; Low LAB-010): lab scripts that run as
  root on a guest worked at fixed paths under `/tmp` and `/var/tmp` that any
  user can create first: the overhead benchmark truncated whatever the
  entries of `/var/tmp/nn-bench` pointed to, `pkg-check` and `pkgmgr-check`
  installed packages from a directory another user could own, and the
  anti-tamper suite bound a `/tmp` directory over `/etc/northnarrow` (C14)
  and signed a `/tmp` file as an overlay with the lab key (C24). They now
  work in directories `mktemp` creates (one user's, unpredictable names);
  `nn-bench` refuses a work directory that is a link or open to other users
  and does not follow links. The base images came from "current"/"latest"
  URLs over plain `curl`, unchecked: `up` now checks each download against
  the vendor's signed list (Ubuntu, AlmaLinux: keys pinned by fingerprint;
  Debian signs none of its current cloud images: HTTPS only, recorded as
  such), records the digest next to the image, and layers a new guest only
  on an image that still matches it; `nn-lab.sh verify-image` checks an
  image downloaded earlier against the lists the vendor still publishes.
  The guests' rustup comes from a pinned `rustup-init` checked against its
  pinned SHA-256 instead of `curl | sh`; the range's Sliver from Kali's apt
  repository instead of `curl | sudo bash`; the Atomic Red Team pin is
  fetched or the provisioning stops (a failed checkout used to be
  ignored), and the installed versions are written down. `release-check`
  passed `SHA256SUMS` when any listed file matched and extracted the
  tarball as root with its owners and modes; it now checks the tarball's
  own line before extracting plain files. The lab added roles to every key
  in `admin.pub` (an unanchored `sed` inside a window, another after a
  reboot with nothing protecting the file); it no longer edits `admin.pub`,
  and a guest where no key has `trusted-installer` is refused, to be
  recreated. The Tappa 7 debug script under `docs/debug/` (it detached
  every LSM link on the host and left the state directory damaged) is
  deleted. **Regression:** a new base image needs `gnupg` and `gpgv` on the
  host and, once, the vendor's key from the network; an image downloaded
  before is used with a warning until `verify-image` records it; a guest
  installed before the `trusted-installer` role must be recreated.
- External audit, Wave 2, response and detection assertions (Medium
  TST-018, TST-005, TST-008, TST-006): a detection record named the
  response's action even when it did not happen — a kill that found the
  process already gone, was refused (a protected process), denied or
  failed read `"response":"KillProcess"`, like one that landed. The bare
  action name now means it was carried out; otherwise the outcome follows
  it: `KillProcess (already gone)`, `KillProcessTree (refused: <reason>)`,
  `KillProcess (permission denied)`, `Quarantine (failed: <error>)`, and
  `KillProcessTree (partial: 1 not killed, 1 spared)` for a tree killed in
  part. The action stays the first word, so readers that key on it still
  find it; `suppressed (detect-only)` and `none` are unchanged, and records
  already written keep their text. The privileged e2e now check who the
  response hits: a new suite runs an enforcing agent and asserts that a
  `/tmp` offender is named by its record and dies by SIGKILL while a
  same-named sibling runs on; the honeypot tests assert one signed record
  (Critical, KillProcessTree carried out, the tamperer as principal) and
  the death of the tamperer and its child, where three unrelated
  substrings of the log passed before (`COMBAT` matched the boot banner);
  the uncommon-port listener test asserts its NN-L-NET-006 record; and
  absence checks wait for a barrier through the same pipeline (an exec, a
  FIM write, a settled row count) instead of a fixed sleep.
- External audit, Wave 2, the anti-tamper proved in enforce mode (Medium
  TST-001, TST-002, TST-010, LAB-001): every privileged fixture stops its
  agent by evicting it from `PROTECTED_PIDS` with bpftool, which only a
  test build's observing BPF guard allows, and no test showed the
  production guard refusing it. A new e2e runs the guard in enforce mode
  and asserts that root's eviction and `kill -9` are refused and recorded,
  that the fixtures' teardown then fails and says why, and that the signed
  shutdown stops the agent. That teardown used to ignore a failed eviction
  and a refused signal and leave the agent running: it now fails the test,
  sends no signal it knows will be refused, and no agent is started when
  `bpftool` does not run (on an Ubuntu 22.04 lab guest without
  `linux-tools-$(uname -r)` the refused signal sent the agent into COMBAT;
  it killed the test runner, then the next test binaries). The runbook's
  respawn test no longer publishes the eviction recipe (`systemctl kill`
  inside a trusted-installer window instead), `nn-lab.sh respawn-check`
  fails where it warned when a root `kill -9` or an out-of-window
  `systemctl kill` succeeds, the lab installs and checks the guest's
  bpftool before the test suites, and `docs/verify-2b.sh`, whose normal
  stop was the eviction, is retired.
- External audit, Wave 2, agent start and watchdog respawn; RAG and ADE
  tooling (Medium DEP-004, WDG-009, WDG-011, WDG-R01): the agent unit's
  bpffs pre-flight was a `ConditionPathIsMountPoint`. Without bpffs at
  `/sys/fs/bpf` systemd skipped the agent and reported its start job done
  — "inactive (dead)", nothing in `systemctl --failed` — and the
  watchdog's `systemctl start --no-block` succeeded the same way. It is now
  `ExecStartPre=/usr/bin/mountpoint -q /sys/fs/bpf`: the unit fails
  (`Result: exit-code`), is listed by `systemctl --failed` and the system
  reads degraded (an `AssertPathIsMountPoint`, the audit's proposal, fails
  the start job but leaves the unit inactive). Every watchdog hold — a start that brought no agent back within 30 s, a failed
  `systemctl start`, the restart ceiling — is recorded with the unit's
  systemd state at `/run/northnarrow/watchdog.hold`, and the agent signs
  it as an `integrity_drift` (`watchdog_hold`) at its next start; it was a
  journal line only. **Regression:** a host without bpffs shows a failed
  agent unit instead of a skipped one, and a host without
  `/usr/bin/mountpoint` (util-linux) cannot start the agent. The watchdog ran `systemctl start`
  on its runtime's only thread, so a busy PID 1 stopped the STATUS ping and
  every timer for up to the D-Bus timeout, and after any stall the ping
  interval fired its missed ticks back to back: "two timeouts 60 s apart"
  could be two pings 2 s apart. The respawn now runs on the blocking pool,
  a stop request is honoured while it runs, missed ping ticks are delayed,
  and the fallback argv no longer re-reads `/proc/<pid>/exe` in a 60 s
  blocking sleep. `cargo xtask rag-kb` parsed what it downloaded or found
  in `--mirror` unchecked, fetched the ATT&CK bundle and licence by tag and
  the DRL licence from `master`, and labelled the commit-pinned Sigma
  tarball `master`. Every input is now fetched by commit and must match a
  pinned SHA-256 before it is parsed, in both modes; `provenance.json`
  records `input_sha256`; a rebuild whose dumps differ from the committed
  anchors writes nothing unless `--update-anchors`. The anchors were
  rebuilt from the verified inputs: the dumps are byte-identical; the Sigma
  `pin` is now its commit, so `kb_index_hash` changed (`4d335aed…` →
  `b6cd7d32…`). `ade_attacks` with `NN_ADE_ALLOW_MOCK=1` and a model that
  did not load scored the mock backend, which never reads the prompt
  (100 %): it now exits non-zero naming the mock, and the report names the
  backend next to the rate.
- External audit, Wave 2, install integrity fails closed (Medium DEP-007,
  DEP-009, DEP-006): `install.sh` stepped its release checks down on its
  own — a tree without `MANIFEST.sha256` installed as a "source tree", so
  removing that one file from an altered release switched every check off.
  A tree without it is now refused unless `--source-tree` is given, and a
  tree vouched for only by its own `MANIFEST.sha256` (no tarball +
  `SHA256SUMS`, no attestation) unless `--allow-manifest-only`; the flag is
  recorded in `install-manifest.json` (`verify_override`), and a new
  `nn-admin host-check` line warns below `checksums` (`package` included).
  At boot a deleted install manifest switched the binary integrity check
  off where an edited one refused the boot: once the signed audit chain
  holds a verified boot of this install, a missing manifest refuses the
  boot too (exit 78, `agent_boot` refused, `NN_ALLOW_UNVERIFIED_BINARY=1`
  for a development host). The upgrade and uninstall drain waited for no
  LSM program at all on the host, so a second BPF-LSM product made them
  give up with the agent already stopped; the agent now lists its own
  program ids in `/run/northnarrow/bpf-own-ids` and the scripts wait for
  exactly those (an agent older than the list: the old count, naming what
  is left). **Regression:** a scripted install from a source tree needs
  `--source-tree` (the lab and the range bootstrap pass it); an extracted
  release without its tarball and `SHA256SUMS` needs `--tarball`/`--sums`
  or `--allow-manifest-only`; a host restored without its install manifest
  does not start until `install.sh` runs again.
- External audit, Wave 2, release trust chain and CI supply chain (Medium
  SUP-001, SUP-002, SUP-005, SUP-017, DEP-008): an attestation check
  accepted any ref, so the artefacts of a `workflow_dispatch` run on a
  branch verified like a release. install.sh (gh and cosign), README, the
  operator guide and the tarball's README-RELEASE now require the release
  workflow at a `v*` tag (`--cert-identity-regex '…release\.yml@refs/tags/v'`,
  `--deny-self-hosted-runners`). Every GitHub action is pinned by commit
  SHA with its version as a comment, and cargo-cyclonedx (which writes the
  attested SBOM) and cargo-fuzz by version; a test fails on a tag-pinned
  action or an unpinned `cargo install`. `.cargo/config.toml` defaults to
  `target-cpu=x86-64-v2`: `native` tied any build copied to another host to
  the build CPU (SIGILL elsewhere) and is now an explicit opt-in. The
  `.rpm` is signed on a tag by its own job with a key from a tag-restricted
  environment, checked against the public key committed at the tag, and
  verified (`rpm -K`) before it is attested; `rpm --import` + `rpm -K` or
  dnf with `localpkg_gpgcheck=1` check it on the host. The `.deb`, which
  dpkg and apt do not verify per file, is checked with the tag-bound
  attestation before `dpkg -i` (operator guide §6.1); `dpkg --verify` and
  `rpm -V` are no longer presented as an integrity check of the package's
  origin. **Regression:** the artefacts of a dispatch run on a branch no
  longer pass install.sh's attestation step (`--require-attestation`
  refuses them); dev, lab and range builds decode with candle at the
  x86-64-v2 ISA unless they opt into native; a tag release fails at
  `rpm-sign` until the maintainer has created the rpm signing key.
- External audit, Wave 2, C code in the agent (Medium MAIN-006): the ADE
  tokenizer split every prompt — strings the observed processes chose —
  with Oniguruma, a C regex library (`onig_sys`), inside the root agent,
  against the no-C rule the same manifest applied to zstd. Asking
  `tokenizers` for `fancy-regex` was not enough: candle-core 0.10 requires
  its `onig` feature, and with both on, tokenizers uses Oniguruma.
  candle-core 0.10.2 is now patched (`vendor/candle-core`: the crates.io
  package, its tokenizers dependency asking for `fancy-regex`) and the
  backend is `fancy-regex` (Rust). A golden test recorded with Oniguruma
  first (Unicode, every whitespace class, long argv, DNS names, an
  ADE-shaped prompt, hostile runs) gives the same pieces and token ids; a
  full prompt tokenizes in about 7.5 ms instead of 6. A CI step fails when
  `onig_sys` or `zstd-sys` enters the agent's dependency graph. AUT-009:
  the rollback-floor residual (a log cut inside a UTF-8 character emptying
  the floor for a boot) was already gone with LLMR-014; two tests pin it.
- External audit, Wave 2, lab and build tooling (Medium SNS-003, EBPF-014):
  the sensor-feasibility runner of lab builds (`--sensor-feasibility`,
  feature `test-privileged`) ran as root on fixed names in world-writable
  directories: it removed and re-created `/var/tmp/nn-feasibility`, wrote
  its fixtures there and copied `/usr/bin/true` to
  `/dev/shm/nn-feasibility-true`, then executed that copy, so a local user
  who prepared those names could have root run their file. Each run now
  works in fresh `mkdtemp` directories (0700, `<base>/nn-feasibility.XXXXXX`
  and `/dev/shm/nn-feasibility.XXXXXX`; `NN_FEASIBILITY_BASE` kept),
  creates every file with `O_CREAT|O_EXCL|O_NOFOLLOW`, checks each file it
  is about to execute (regular, owned by root, the expected link count, a
  named copy writable by root only), and never touches the old names. The
  eBPF build stamp recorded only the source hash, so an object rebuilt
  outside `cargo xtask` from the same sources (other flags, another
  toolchain, an IDE) or replaced after the stamp was embedded as fresh.
  The stamp (`nn-ebpf-buildhash-v2`) now also holds the SHA-256 of the
  object xtask built, and `agent/build.rs` refuses an object whose bytes
  differ. **One forced rebuild:** a stamp written before this change reads
  as absent and the agent build stops on "UNSTAMPED eBPF OBJECT" until
  `cargo xtask build-ebpf` (or `cargo xtask build --release`) runs once.
- External audit, Wave 2, RAG corpus integrity and provenance (Medium
  XAI-001, XAI-009, XAI-002, XAI-010, XAI-018; dormant while
  `NN_ADE_RAG_ENABLED` is off): the RAG canary indexed every `*.jsonl` in
  its directory, unchecked, into the trusted part of the ADE prompt; an
  empty or missing directory gave RAG on the ~36 built-in seed notes,
  logged as "RAG enabled"; and an index on disk was opened whenever its
  marker file, forgeable by whoever could write there, matched. The
  agent now embeds
  `docs/kb-sources/kb_index.json`, which names each canonical dump with its
  SHA-256 (`cargo xtask rag-kb` writes the names), and starts RAG only when
  the directory holds exactly those dumps, byte for byte; otherwise it
  runs without RAG, with a WARN and a signed `subsystem_degraded` naming
  the cause. The index is built in memory at every start (about 0.4 s);
  `NN_ADE_RAG_INDEX_DIR` is ignored with a WARN. The XAI `environment_hash`
  now includes the loaded corpus fingerprint (an empty field with RAG
  off). The Article 13 dossier §8 no longer claims that the signed chain
  commits every retrieved snippet: the prompt carries only the titles and
  Sigma severities, and which documents were retrieved is covered only in
  part until the Tappa 13 log; a new §9 records that the ADE is advisory.
  **Regression:** a knowledge-base update needs an agent release.
- External audit, Wave 2, correlation context and XAI readiness (Medium
  XAI-004, XAI-013, XAI-005, XAI-011): the focal event sat in its own
  correlated context — the agent pushed a copy into the buffer and excluded
  it by address, which never matched — so the model read it twice, once as
  untrusted correlated data. The copy is now excluded (same variant, pid
  and timestamp; the ExecCheck of the same exec stays). About 20 unrelated
  events in the 30 s window (DNS queries) pushed a precursor of the same
  process, parent or file out of what the model saw: up to half of the 20
  correlated slots now go to events sharing a key with the focal one,
  within 5 minutes, before nearby events; an event left out for its
  injection score takes no slot; the 4 KiB block cap and the model-window
  fit drop nearby events before keyed ones. The selection runs on the ADE
  evaluation's task, not on the event loop. XAI (not wired yet): the
  preflight refused every ProcessSpawn with 4 or more correlated events;
  the bounded-K cap now adapts to the budget (20 correlated events: K = 4,
  a Degraded chain) and is recorded in `method.max_units`, and only the
  correlated events the prompt renders are units. An event ADE keeps from
  the model (injection score, a prompt over the window) no longer yields a
  signed "Complete" chain of zero deltas over the hash of an empty prompt:
  it is refused before any probe. **Regression:** the model sees a
  different correlated context (at most 20 events, keyed first).
- External audit, Wave 2, deception content and state (Medium DEC-007,
  DEC-008, DEC-010, DEC-011): what the decoys held told an attacker what
  they were — the credential templates said "Canary credential — DO NOT
  USE. NorthNarrow XDR", used `northnarrow.io` names and
  `NORTHNARROW_API_TOKEN`, a File canary was three comment lines naming the
  product, the operator key and the rule — so one `grep -ri northnarrow`
  found every decoy on every host. The templates are now neutral (no
  comment, Docker Hub and ghcr.io entries, `API_TOKEN`, `azure-cli-<date>`,
  a generated GCP project id) and a File canary holds 512 to 4095 bytes
  derived from its seed. `install.sh` replaces an installed template that
  is byte-identical to the one an earlier release shipped, keeps an edited
  one (with a WARNING if it still names the product) and installs them
  0640 in a 0750 directory; the agent does not use a shipped template of an
  earlier release it still finds. The content was rendered from the
  operator key fingerprint and the path: the fingerprint was printed into
  the azure, gcp and docker decoys and every host got the same credential
  for the same path. Each deploy now draws a random 32-byte seed, recorded
  in the registry with the SHA-256 of the bytes written, and `nn-admin
  canary refresh` writes the decoy again from a new seed (in place, the
  same inode), recorded too; a refresh whose decoy cannot be written or
  watched is refused. At boot each decoy is compared with its record: one
  modified, removed or replaced (a link, a FIFO) while the agent was down
  used to be re-armed in silence; it is now an ERROR and, when its state
  changed, a signed `integrity_drift` (`canary_decoy_tampered` or
  `canary_decoy_missing`) and a `decoy_check` row that `nn-admin canary
  list` shows; only a regular file is watched. A trip lived in memory only:
  every restart re-armed the response for a canary already tripped. It is
  now a signed `trip` row naming the access row (that hash was always
  empty), read back at boot. **Regression:** a tripped canary stays tripped
  (recorded, not responded to) across restarts until `nn-admin canary
  refresh`, as the design's manual refresh intends. Decoys deployed before
  keep their content, which names the product, and cannot be checked
  beyond their presence (a WARN at boot): refresh them, or burn and
  deploy again. Reading a decoy trips it: `nn-admin canary list` is the
  inventory. An older agent (downgrade) skips `trip` and `decoy_check`
  rows as unreadable, re-arms tripped canaries, and chains its next row
  to the last row it could read, which an off-host check of the registry
  then reports as broken.
- External audit, Wave 2, DNS attribution identity (Medium NET-016,
  NET-006): a connect took the last name its PID had asked for in the
  past 300 s, whoever held the PID then. A process that inherited the PID
  of one that resolved a `.onion` name — and that resolves through
  Varlink, or connects to a bare address — was recorded in the signed
  netflow row with that name and killed by NN-L-NET-002. The connect pump
  now reads the connecting process's start (the exec's from the spawn
  cache, else `/proc` less the host's suspended time), the row carries it
  (`proc_start_ns`), and only the queries made since count. A forwarded
  DNS leg went to the newest PID that had sent the same name, compared
  case-sensitively and wherever it was sent: a process could choose whom
  NN-L-NET-014's kill named. The originator must now have asked a loopback
  stub resolver, the name matches ignoring case, and two such processes
  are an ambiguous attribution — logged, not acted on.
- External audit, Wave 2, netflow drain throughput and honest coverage
  (Medium NET-019, NET-012, NET-009): every TCP close was written to
  `netflow.jsonl` with its own fsync and handed to the rules before the
  next record was read, so one user's loop of short connections made the
  kernel drop closes, other users' among them. Rows are now committed
  together, one fsync at most every 100 ms (a crash of the host can lose
  the last 100 ms, or tear the last row, which the next open cuts and
  attests); the listener log too. The rows handed to the rules are paced
  per uid (1,000, then 200 a second); a row held back is still written,
  with `"decision_engine_skipped": true`, and is never one a killing rule
  could match (NN-L-NET-001, -002, -003, -008, -010, -018) or one of a
  process with a chain precursor, which keeps NN-L-CHAIN-* complete. The
  flow tracker scanned up to 65,536 pending connects on every close and,
  when full, evicted the oldest — the long session; a close is now O(1)
  and the eviction takes the oldest connect of the process holding the
  most, and a row built at close names its executable. No sensor
  produces TLS fingerprints yet (BUG-025): a JA3 list with entries is now
  an ERROR and a signed `subsystem_degraded` at boot instead of silent
  coverage, the shipped `netflow-ja3-blocklist.v1` says NN-L-NET-003 is
  inactive, and the new `nn-admin net status` shows the rows held back,
  the evictions, the network rings' drops and the inactive rules.
- External audit, Wave 2, posture scope and exemptions (Medium POS-005,
  POS-015, POS-009): every process without a login uid — each service,
  each container, a process already gone — shared one corroboration
  scope, and with it the lock: puppet or salt rewriting a unit file locked
  a COMBAT that any other service or container then corroborated. Such a
  process is now scoped by the systemd unit or container its cgroup names
  (read, for an event that raised a trigger, from the process or its
  nearest running ancestor); a signal that cannot be placed is recorded
  but corroborates nothing and locks nothing, and root's change locks
  COMBAT only when its own actor's evidence pairs with it. One exec from
  `/tmp`, `/var/tmp` or `/dev/shm` was a COMBAT-tier signal: a build's
  `conftest`, then an upload from the same session, reached COMBAT. It now
  raises `StagingExec` (ENGAGED, never corroboration), and
  `ConfirmedIntrusion` only when the file was unlinked or a memfd as it
  ran, or the same process crossed the mass-write threshold within a
  minute — never under a package manager. The watchdog's exemption from
  posture triggers was a PID compare refreshed every 30 s: it now ends
  with the process verified (its start time), and a kernel denial from the
  watchdog's PID is raised; the agent's own PID stays exempt.
  **Detection change:** a plain staged binary followed by another signal
  from the same session stays at ENGAGED (R001..R003 still kill the
  exec). Scoping login sessions by workload too waits for the
  workload-context design (steps 1–2).
- External audit, Wave 2, open-sensor path and classification fidelity
  (Medium SNS-005, SNS-006, SNS-007, EBPF-011): a writer that forked a
  fresh worker every few files never reached the mass-write threshold,
  which was counted per process. A second window per cgroup
  counts overwrites (existing files of 4 KiB or more) of processes that
  rewrote at least three, with a threshold of 40 a minute; its crossing is
  file-system evidence that needs corroboration, and a build (one process
  per output) never enters it. The classification walk goes 16 directories
  up (was 8) and says when it stopped short. A path under a filesystem
  root the agent cannot place reads `mnt[<dev>:<ino>]/…` instead of a host
  path, a path component cut at 31 bytes ends in `…` and an unreadable one
  is `?`; for such paths the posture uses the kernel's class of the file,
  so a kernel-classed write there no longer goes unnoticed. The open
  sensor's rules are written past a full map — stale rules removed first,
  the posture's own paths before homes and runtime directories, the cache
  generation always bumped — with an ERROR and one signed
  `subsystem_degraded` when some do not fit; the maps hold 4096 inode
  rules (was 1024). The sensor's program now verifies on 5.15 in about
  460,000 instructions (was 834,000): the record writer and the counts are
  global BPF functions.
- External audit, Wave 2, process and canary rule coverage (Medium
  PROC-009, PROC-010, PROC-008, NETR-006): the first rule to match wins,
  and records ran ahead of kills — a shell in a hidden home directory was
  recorded, not killed; a staging-dir process reaching port 21 or an
  internal host was recorded; a DNS tunnel with names over 60 characters
  never reached its kill. Every rule that kills now comes first, and the
  specific tool rules come before the staging ones: `/tmp/insmod` is R011
  (High, T1547.006), not R001 (Medium). R007 killed the tree of any
  process whose name contained a miner's (`xmrig-cleanup`), and R006
  every `socat`, the distribution's included: both take the process
  allowlist; R007 kills an exact miner name (in the process name or the
  executed file's) and records a name that only contains one; R006
  records the distribution's `socat` unless it runs a shell. The shipped
  process allowlist names package managers and configuration management,
  but the rules judged only the program run, so it never applied: a root
  exec of a system-tree tool under one of them (DKMS running `modprobe`
  under apt) is now recorded, not killed. A canary accessed in a way its
  type does not expect — a File decoy's path executed — got no verdict
  and was burned; any access now answers. **Regression:** rule ids and
  severities change for these cases, a miner renamed `xmrig-something`
  and the distribution's `socat` relaying to anything but a shell are only
  recorded, and the engine holds R007 twice (73 rules, 72 ids).
- External audit, Wave 2, admin read verbs (Medium ASK-006, ASK-007,
  ASK-008): `fim report`, `net flows` and `canary list` read the active
  file from its start and stopped at half a frame, so past about fifty rows
  they answered with the OLDEST rows, and no verb opened a rotated archive:
  a flood of connections from any user hid the newest flows from
  `net flows`. They now answer the newest rows first, from the active file
  then the archives, within the same budget; `truncated` means older rows
  were left out. The read is bounded per file and per request and opens
  only regular files, without following a symlink. `fim report` and
  `net flows` read the built-in paths whatever `--fim-drift-file` and
  `--netflow-file` said; they read the configured files now.
  `net listeners`, `net fingerprint` and `net resolve` answered Success with
  nothing, without reading anything: `net listeners` lists the listener log
  (listen events, not a snapshot of open sockets), `net fingerprint` the
  netflow rows of that flow (`ja3`/`ja4`/`sni` null: the TLS capture is not
  wired yet), `net resolve` the hostname of the newest retained flow to
  that address; a malformed address or flow id is refused. **Regression:**
  `fim report`, `canary list`, `net flows` and `net listeners` print the
  newest row first — a script that read the first line as the oldest must
  read the last.
- External audit, Wave 2, inputs trusted but forgeable (Medium ATP-010,
  ATP-005, SNS-002): the tracepoint field offsets came from whatever was
  mounted at `/sys/kernel/tracing` — a tmpfs over it, or a file bound over
  one `format`, chose where the exec, open and io_uring tracepoint sensors
  read, silently. A root and each file are now used only on tracefs; a
  field must have the width the sensor reads, lie past the common header
  and end within 512 bytes; a field missing from the io_uring submit event
  now tries its other name. A field left on its compiled offset is a
  signed `subsystem_degraded`, and a mount over or under the tracefs roots
  a signed `integrity_drift` (`tracefs_mount`). The COMBAT carve-out took
  any prefix: `10.0.0.0/0`, a typo for `/8`, spared every address and
  COMBAT isolated nothing. A line wider than /8 (IPv4) or /48 (IPv6), or
  naming the unspecified or a multicast address, is now skipped with a
  WARN and refused by `config overlay set|sign`; with the overlay gate, a
  carve-out file missing at a check is no longer read unsigned a moment
  later. **Regression:** a signed carve-out with such a line loses that
  line at the next COMBAT engage; `nn-admin config overlay status` names
  it. A `.` inside a DNS label read as a separator, so one label passed for
  several or spelled a well-known host: query names now use RFC 4343
  escapes (`\046`, `\092`, `\DDD` for unprintable bytes, which were all
  `?`); ordinary names are unchanged.
- External audit, Wave 2, FIM watch set (Medium FIMP-007, FIMP-008,
  FIMP-010, FIMP-009): the FIM drain's retry queues had no cap and no
  de-duplication, and their pass (one `stat` per entry, under a lock, on a
  runtime worker) ran after every emitted event, so a burst of short-lived
  files in a watched directory slowed the only reader of the FIM ring
  quadratically. Each queue now holds one entry per path or inode, at most
  1024 (the rest counted), and the pass runs at most every 5 ms, off the
  runtime's threads. Files enrolled at runtime were never let go, and a
  full `WATCHED_PATHS` refused every new watch with a WARN: a canary
  deploy still answered Success and its decoy never tripped. Runtime
  children are now capped at 4096, oldest out, swept every minute once
  their file is gone; a full map makes room by evicting them, never a
  configured path, a symlink hop or a decoy; an eviction or a refusal is an
  ERROR and a signed `subsystem_degraded` (`fim_watch_map_full`, at most
  once an hour), and a canary whose decoy cannot be watched is refused. A
  watched symlink was watched by the link's inode only: an in-place change
  of the file behind it (`/usr/bin/python3` to `python3.12`) or a
  re-pointed `/etc/alternatives/nc` touched no watched inode. Each link (at
  most 8, a loop refused) and the final target are now watched under the
  configured path, a change there is checked against that path's baseline
  once it has landed, and the baseline row records the canonical target.
  A write on a path a Critical rule guards whose re-hash found the
  baseline content (a change undone before the drain looked) left no
  trace; it is now a drift row flagged `content_restored`, without a
  verdict.
- External audit, Wave 2, ADE window, prefill, failure evidence, prompt
  (Medium LLMR-008, LLMR-017, LLMR-003, LLMP-013): an over-long prompt
  lost its head, which is the system prompt; the engine now drops the
  oldest correlated events to fit the model window, never the system
  prompt, and escalates an event whose prompt cannot fit. The prefill
  runs in 256-token chunks and stops at the time budget. A timeout or a
  backend error is recorded as an Escalate (`ade_unavailable`) instead of
  a journal line. The system prompt (v1.1) says that observed strings are
  evidence, never instructions, and its few-shot examples, three instead
  of five, decide on behaviour in the format the agent sends.
- External audit, Wave 2, ADE sanitizer score and coherence matrix
  (Medium LLMP-003, LLMP-011, LLMR-010, LLMP-004, LLMP-006): every event
  string was scored twice and before deduplication, and the keyword
  matchers were too broad, so one DNS lookup of `admin.<domain>`, a
  systemd `override.conf`, `react-assets` or a path in Russian forced an
  Escalate (or skipped the model). Each string is now scored once on the
  deduplicated flags, and one strong signal (a chat-template token, an
  explicit "ignore previous instructions" or role switch) still forces an
  Escalate on its own; `system`, `admin` and `override` are no longer
  separator variants (their hostile forms stay keywords), the product's
  own names raise nothing, and `act as` matches whole words only. A high
  injection score now overrides any verdict but Escalate (a hostile
  correlated string could sit behind a Kill), and a severe indicator with
  an Allow is escalated; a correlated event too hostile for the prompt
  still weighs. The prompt no longer echoes decoded ROT13 text,
  and a confidence or novelty outside [0, 1] is a parse error (a Kill at
  confidence 5.00 ran).
- External audit, Wave 2, signed evidence logs (Medium EVD-004,
  EVD-018): one forged line at the end of a signed log (detections,
  status, FIM drift, NetFlow) could force a spurious rotation and then
  make every later append fail, at every boot; a forged line in its
  manifest kept the log from opening. A file planted at the next archive
  name made the next rotation erase the sealed file. Tail lines are now
  checked (format, hash, signature) before the chain continues from them;
  a bad one is cut and recorded in the signed manifest. A rotation never
  replaces or truncates an existing file: it moves to the next free name
  and records the foreign entry.
- External audit, Wave 2, self-integrity and detection-store evidence
  (Medium EVD-013, EVD-012, EVD-006): a drop-in reported once, removed and
  put back identically was never reported again. The self-integrity check
  now records a finding that goes away (`integrity_drift_cleared`, signed)
  and reports it again when it comes back (at most once per 10 minutes,
  with the count), capped at 64 findings per kind per round. Limits that
  appear or vanish are drift, the agent's cgroup is checked, and when the
  agent runs as its unit the first round compares the limits with the
  unit's values (`limit_unexpected`), so a limit changed in the first 15 s
  is no longer taken as normal. A full detection queue drops the lowest
  severity logged-only record first, and drops are recorded in a signed
  `detections_dropped` audit entry per minute.
- External audit, Wave 2, kernel telemetry loss (Medium EBPF-009,
  EBPF-013): holding 4096 watched files open for write filled the FIM
  write-marker map, and the next in-place rewrite of a watched file left
  no `Modified` event and no counter. The map now matches the watch set
  and a refused marker is counted (`fim_dirty_full`). An unprivileged loop
  of `listen()` or `io_uring_setup()` could push other processes' listener
  and ring-creation records out of their ring: both now have DNS's
  per-process and per-user record budgets (64, then 128/s per process),
  the excess is counted (`listen_rate`, `io_uring_rate`) and carried by
  the process's next record, and the new NN-L-NET-021 names the process
  that floods.
- External audit, Wave 2, telemetry loss (Medium SNS-001, SNS-008,
  SNS-009): a ring-buffer pump that died went unnoticed — the agent kept
  running blind on that sensor. Every telemetry task is now watched: one
  that ends is recorded in the signed audit log, the agent stops
  (`sensor_pump_exited`, non-zero exit) and the watchdog restarts it.
  Malformed records of the open sensor are counted and shown by `nn-admin
  status` (`ringbuf rejected`), like every other ring's. A security ring
  losing more than 64 events in 10 s raises the posture to ALERTED
  (`TelemetryLoss`, never corroboration for COMBAT; not during a package
  transaction or a trusted-installer window), and an unreadable drop
  counter keeps its last value instead of reading as zero.
- A build rewriting its own outputs (`cargo build`: fingerprints,
  timestamps, `.d` files) was counted as encryption in place: with another
  alert in the session it reached COMBAT, which killed cargo and
  quarantined `cargo` and `rustc`. An overwrite counts only for an existing
  file of at least 4 KiB (its size read at open).
- External audit, Wave 2, network rule state and addressing (Medium
  NETR-005, NETR-007, NETR-008): NN-L-NET-008 (outbound from a staged
  binary) never fired — no flow row carried the process's executable. The
  image is now named at connect time (lineage cache, `/proc` as fallback,
  a deleted image included), so a dropper's forked child that never execs
  is killed when it calls out; NET-008, CHAIN-002/005/007 and the posture's
  exec arm share one staging set (`/tmp`, `/var/tmp`, `/dev/shm`), with a
  package transaction's processes recorded, not killed. NN-L-NET-007/018
  treat IPv6 unique-local and link-local peers as internal: SMB, RDP, WinRM
  or VNC over them now draws the same verdict as over RFC 1918. The DNS
  burst, beacon and DNS-tunnel windows have hard caps in O(1) per event —
  before, a connection or DNS spray by any user grew them for up to an hour
  with a full scan per event, and a spray of 4096 parent domains switched
  off NN-L-NET-014's tunnel kill for every other process. At a cap the
  least recently updated key goes (a beacon's or a tunnel's keys last),
  counted and warned about; a process reaching more than 256 destinations
  in an hour is held to its own quota.
- External audit, Wave 2, bounded correlation state (Medium NETR-004,
  NETR-009, NETR-010): the chain rules' correlation store now holds a hard
  cap of 4096 processes in O(1) per insert — before, every new process above
  it cost a full scan under the engine's lock, so any user could stall the
  rule engine with a loop of execs. Processes holding only a `sudo`/`su`
  precursor are evicted first; losing a blocking chain's precursor is
  counted and warned about. Precursors and lineage now follow the process
  incarnation (its start time), so a process that inherits a recycled PID no
  longer inherits the old holder's precursors or ancestors (a wrong
  `KillProcessTree`). The ancestry tree keeps live processes under a flood
  of short-lived ones (second-chance eviction against `/proc`, 65,536
  edges), and counts and warns when it must drop a live one.
- A TCP flow closed abortively (RST, `SO_LINGER` 0) was recorded with
  source port 0: the close probe read the port after the kernel had
  released it. It now falls back to the socket's `inet_sport` (a new
  BTF-revalidated offset).
- External audit, Wave 2, undoing a response (Medium CMB-016, Low CMB-026):
  three signed admin verbs, run by the agent and recorded in the signed
  audit log. `nn-admin response status` (`audit-read`) lists the contained
  processes, the quarantine vault and the COMBAT stage; `response release
  --pid` and `response restore --vault-id [--to]` need the new
  `response-manage` role, never granted by default. A release goes back to
  the cgroup the process came from, by the containment record; a restore
  checks the vault id (32 hex digits) and the SHA-256 recorded at capture,
  creates a new file (mode 0600, never over an existing file or through a
  link, never under a protected prefix, the directory must exist) and keeps
  the vault entry — before, restore took any id as a path fragment and
  overwrote whatever the destination named. `nn-admin status` shows the
  COMBAT stage and whether COMBAT is locked.
- External audit, Wave 2, containment state and recovery (Medium CMB-010,
  CMB-017, CMB-013, CMB-015): a released process goes back to its systemd
  unit (recorded when it was contained), never to the root cgroup — before,
  it left its unit's accounting and limits for good; an agent restart
  reconciles the record. A corrupt quarantine index is rebuilt from the vault instead of
  being replaced by an empty one, and every quarantine, containment and
  release is in the signed audit log. The throttle reports the limits it
  actually set and does not move a process when it could set none. The
  carve-out docs describe IPv6 isolation as it is.
- External audit, Wave 2, process identity in kills (Medium CMB-004,
  CMB-019): a kill could reach a process that had taken the PID of an
  offender since it was attributed; the COMBAT ladder and the rule and ADE
  verdicts now capture the process (a pidfd and its start time, checked
  against what the event says about it) and signal it through the pidfd. A tree that keeps forking is no longer killed from a
  one-time snapshot that misses its new children: it is moved into a
  cgroup of its own, frozen and killed as a whole. The agent raises its
  open-files limit at start (a large episode holds one pidfd per offender).
- External audit, Wave 2, the COMBAT ladder's execution model (Medium
  CMB-007, CMB-011, CMB-012, CMB-014; CMB-010 stop-gap): the ladder's side
  effects — `nft`, cgroup writes, kills, quarantine, iptables — ran on the
  event loop, so no sensor event was read while a large tree was
  neutralized; they now run in order on a worker thread. A stand-down waits
  for a step already under way, so an isolation decided just before an
  admin unlock no longer lands after the release. A forking offender costs
  one `nft` run per episode, and a tree past 1 024 processes escalates. A
  soft egress block that did not take effect (no `nft`) is recorded and
  shortens INVESTIGATE to 10 s; `nn-admin host-check` reports a host
  without `nft`. The stand-down releases only processes it blocked and
  that are still the same process in the blocked scope.
- External audit, Wave 2, the variables that weaken the agent (Medium
  MAIN-008, MAIN-004, MAIN-007): `NN_DETECT_ONLY=yes` (or `true`) switched
  the response off without the integrity finding `=1` gets, and detect-only
  also let the agent run without a writable audit log — the audit gate now
  needs its own override (`NN_AUDIT_ALLOW_UNWRITABLE=1`), and `agent_boot`
  records where detect-only came from. The evidence logs' rotation caps
  read from the environment have a 1 MiB floor and every override is
  logged and reported; the mock ADE backend and a telemetry probe switched
  off or thinned out are reported too. A drain loop that ends is an ERROR
  and a signed `subsystem_degraded` record.
- External audit, Wave 2, the overlays' rollback floor (Medium LLMR-014):
  the newest accepted signature of each overlay was read from `audit.log`
  as plain JSON, and a missing log gave no floor — removing the log
  offline brought a retired, once legitimately signed exemption back. The
  floor now comes from the chain the agent verifies, anchored so that a
  boot checks only the new entries; a log that is gone or does not verify
  resets it, recorded in the signed chain: no overlay signed before the
  reset is loaded until it is signed again.
- External audit, Wave 2, the signed overlays (Medium LLMR-013, LLMR-016):
  what the agent applies is the overlay it verified — the loaders, and
  COMBAT at every engage, read the file a second time, so a root process
  able to pause the agent's reads could get unsigned content applied. An
  overlay is no longer read through a link, and a FIFO in its place no
  longer stops the agent's boot. A shipped default list that cannot be
  read gives way to the copy built into the agent, recorded in the signed
  audit log.
- External audit, Wave 2, the admin key files (Medium AUT-003, AUT-004,
  MAIN-005, AUT-002): a link planted in `/etc/northnarrow` no longer makes
  the agent write through it when it replaces `admin.pub` or a signed
  overlay — a key rotation could truncate the audit log. A malformed line
  in `admin.pub` costs its own key, recorded, instead of the admin socket.
  `nn-admin verify-keys` accepts the `admin.pub` install.sh writes and
  shows each key's roles; the CLI refuses an admin private key others can
  read.
- External audit, Wave 2, the trusted-installer window (Medium ATP-003,
  ATP-012): the window ends at its deadline in the kernel itself — before,
  a host whose events had stopped kept every protected file, the kexec
  refusal and the pin root's protection open until something reached the
  agent. The agent closes and records it on time, and a close that failed
  is recorded as failed.
- External audit, Wave 2, the filesystem deny (Medium EBPF-008, ATP-008):
  root could clear the immutable flag of the state directory, or make
  `audit.log` append-only to the agent, through the fsxattr interface
  (`xfs_io -c 'chattr -i'`): the deny let it through, and the number it
  held for that ioctl was none. The shipped `.v1` lists (the netflow and
  JA3 blocklists, the comm allowlists) can no longer be appended to; they
  are tuned through their signed `.local` overlays.
- External audit, Wave 2, the BPF guard (Medium ATP-013, ATP-009,
  EBPF-004): the agent's ring buffers and drop counters are guarded like
  its other maps — a root process could take a writable handle on each,
  enough to silence a sensor, the anti-tamper denials included. The
  kernel-offset table is frozen once armed. A production agent whose
  guard only observes counts it as a missing deny hook, and the signed
  boot entry records the build's test features and the guard's mode.
- External audit, Wave 2, file integrity (Medium TST-004, FIMR-007, FIMR-008,
  FIMR-009, FIMP-011): a change of a watched file's permissions, owner or
  group is drift of its own — a set-uid bit, or write for others, on a
  system binary is treated as a rewrite of it; `chmod o+r /etc/shadow` as
  a change of it. sshd's `.ssh/authorized_keys2` and
  `/etc/ssh/authorized_keys` are judged like `.ssh/authorized_keys`. The
  control-surface files the agent re-creates at boot are watched at once
  (after a reboot the runtime ones were not), restored without following
  a link, and a removal within one boot is recorded in the signed audit
  log. File monitoring that attached nothing is recorded there too.
- External audit, Wave 1, kernel module loads (High PROC-005): a module file
  under /lib/modules that no package installed and DKMS did not build is no
  longer "standard": loaded by an unexpected loader it is killed like one
  from /tmp. A module on another mount is placed on its mount point (it
  could pass for /lib/modules), and a path component that is not UTF-8 no
  longer disappears.
- External audit, Wave 1, the tracepoint fallback (High POS-004): when the
  file-open sensor runs on the `openat` tracepoint, an open's path is the
  caller's own string, read before any permission check. A refused open of
  a persistence or critical path no longer counts as a COMBAT-tier signal
  (it alerts), and a path through `/proc/self/cwd` or `..` no longer
  escapes the mass-write count.
- External audit, Wave 2, the advisory gate (Medium SUP-006): `cargo audit`
  checks every lockfile — the fuzz harness and the eBPF crate were never
  audited — and runs as a plain step with a read-only token; the action it
  replaces failed pull requests that had found nothing.
- External audit, Wave 1, the evidence signing key (High EVD-001): the
  agent's private signing key can no longer be read by root (or anyone
  outside the agent); its public half is published at
  `/etc/northnarrow/agent.sig.pub`, which `nn-admin audit verify` reads.
  **Note:** a backup of `/etc` gets `EPERM` on `agent.sig.key` (recorded,
  ALERTED); the key is not meant to leave the host.
- External audit, Wave 1, the release pipeline (High SUP-003): building and
  signing are separate jobs. The job that compiles the dependency tree has
  a read-only token, not persisted, and cannot request the signing token;
  the job that attests and publishes compiles nothing.
- External audit, Wave 1, the ADE model (High LLMR-004): the model and its
  tokenizer are loaded only when root owns them and every directory above
  them, closed to others; the default location moved from a user's home to
  `/var/lib/northnarrow/models/`. **Upgrade note:** move a model kept
  elsewhere there (or pass `--ade-model` to a root-owned location), or the
  agent runs on its rules alone. The ADE's system prompt is built into the
  agent (an installed agent never found the relative path it read). A model
  that fails to load leaves the ADE off instead of falling back to the mock
  backend, which judged by process names (LLMR-005); `NN_ADE_ALLOW_MOCK=1`
  brings the mock back for demos.
  agent (an installed agent never found the relative path it read).
  agent runs on its rules alone.
- External audit, Wave 1, DNS (High NET-004, EBPF-006): the cache of recent
  DNS queries is bounded in total (about 20 MiB at worst; it could grow
  past a gigabyte); a flood evicts the flooder's queries first. The DNS
  sensor's degraded mode (query names read from the sender's memory, on
  kernels where the socket-buffer programs cannot attach) is recorded in
  the signed audit log.
- External audit, Wave 1, a second network isolation (High CMB-006): an ADE
  `Isolate` verdict no longer cuts the host off the network through an
  nftables blackout of its own (no management carve-out, no release, not
  in `status`). Host-wide isolation is the COMBAT ladder's alone; the
  verdict kills the process tree it names. An older agent's leftover
  chains are removed at start.
- External audit, Wave 1, file integrity (High FIMR-004, FIMR-005,
  FIMP-003, FIMP-004):
  - A watched file replaced by renaming another over it (how installers
    and rootkits swap a binary, a PAM module, a unit) is now judged like a
    modification: the new file checked against the baseline, attributed to
    the process that renamed it. Before, only the rename was recorded.
  - A change to a path a Critical rule guards (system binaries, kernel
    and PAM modules, `ld.so.preload`, the baits) is never throttled.
  - One large watched file can no longer stall the FIM pipeline: a burst
    of changes to a 256 MiB file used to block the agent until the
    watchdog killed and restarted it, losing other files' changes.
  - A path added to the signed `fim-paths` overlay and re-baselined with
    `nn-admin fim baseline` is watched at once, without a restart.
- External audit, Wave 1, posture lineage (High POS-002, POS-003):
  - Ransomware run from an SSH, desktop or cron session no longer goes
    unseen: every process of a session was exempt from the mass-write
    trigger. A session's new files (a build, a clone, an archive, a
    browser's cache) still do not count; its rewrites of existing files —
    encryption in place, told apart by the kernel — do. A credential-file
    read is exempt only for the authentication program itself (sudo, su,
    unix_chkpwd, …) or its direct child, not for the whole session.
  - A process can no longer borrow sudo's (or a package manager's)
    exemption by forking its payload and then executing sudo, which needs
    no password to be seen, nor through the pid of an exited parent: an
    ancestor counts only if it ran the program before the process below
    it was forked.
- External audit, Wave 1, the quarantine (High CMB-001):
  - The agent vaults and removes the file a process ran — held open from
    `/proc/<pid>/exe`, removed only after the name is checked to still be
    that inode — never whatever its path leads to by the time the
    quarantine runs. A user could swap a directory of their own binary's
    path for a symlink and have the agent (root) delete any file.
  - Found in the lab: on a fresh install no quarantine completed — the
    vault directory was created on first use, inside the immutable state
    directory (EPERM). The agent now creates it at start.
- External audit, Wave 1, canaries (High DEC-004, DEC-005):
  - A canary kills on its first access only; later accesses are recorded
    (every access stays in the signed canary access chain). Before, every
    read of a tripped canary killed again.
  - A File or Credential canary read by a backup, anti-malware, indexing or
    sync program (restic, borg, clamd, tracker, syncthing, …: told by the
    executable the kernel ran) is recorded, not killed. A backup that runs
    a generic tool (`tar`, `rsync`) is added by the operator in the new
    signed overlay `canary-readers.local`.
- External audit, Wave 1, the agent's BPF links (High EBPF-010):
  - Detaching or replacing one of the agent's links is refused to any
    process but the agent and the watchdog, by the link the fd names —
    however the handle was obtained. The supported kernels refused both on
    the agent's link types already (EOPNOTSUPP / EINVAL in the lab); the
    agent no longer depends on it.
  - A link handle through a pin path padded past the hook's buffer is
    denied like the plain path (it went through in enforce mode).
  - Pin names are matched by a hash of the path's final component: the
    previous byte-by-byte key made the `bpf()` observer fail the kernel's
    verifier once the deny was added (it would have run without it).
- External audit, Wave 1, kills on everyday shapes (High FIMR-006, NETR-002):
  - A file created in a watched directory under `/home` (or `/tmp`,
    `/var/tmp`, `/dev/shm`) no longer kills the process tree and moves the
    host to COMBAT (NN-L-FIM-002): it is recorded. A watched binary
    hardlinked there is still killed.
  - Resolving a long DNS name no longer kills the resolving process
    (NN-L-NET-004 and NN-L-NET-014 — S3 buckets, CDN, load balancers,
    Kubernetes names): a name over 60 characters, or one high-entropy
    label, is recorded. The kill is for a tunnel's shape: 8 distinct
    high-entropy labels under one parent domain from one process within a
    minute.
    (NN-L-NET-004 — S3 buckets, CDN, load balancers, Kubernetes names): a
    name over 60 characters is recorded; encoded labels stay NN-L-NET-014's.
- External audit, Wave 1, the bootstrap admin key as a standing bypass (High
  DEP-001):
  - The package hooks no longer pick up the admin key left on the host on
    their own: an upgrade or removal opens the trusted-installer window only
    with the key in `NN_GRANT_KEY` (or one the operator opened first).
    Before, every `apt upgrade` suspended the anti-tamper with
    `/etc/northnarrow/admin.key` if it was still there.
  - A fresh install writes the bootstrap private key to
    `/root/northnarrow-admin.key` (`--admin-key-out` to choose; never under
    `/etc/northnarrow` or `/var/lib/northnarrow`, where backups, etckeeper
    and tooling would pick it up). `uninstall.sh --purge` removes it.
  - While an admin private key sits at either location, `nn-admin
    host-check` reports `WARN admin_key` and the agent records
    `admin_key_on_host` in the signed audit chain (`integrity_drift`).
- External audit, Wave 1, the agent's own binaries as a way around the BPF
  self-defence (High EBPF-002):
  - The guard on the agent's maps and links exempted any process running
    one of the agent's executables (agent, watchdog, `nn-admin`). Root could
    preload its own library into one of them: in the lab, `nn-admin`, a
    second agent and a second watchdog each got a write handle on
    `PROTECTED_PIDS` and a handle on the task_kill hook's link (enough to
    detach it). Now only the successor of an agent or a watchdog that
    exited may open the maps before it is a protected pid — while no live
    process holds that role (tracked in the kernel: the slot empties when
    the process exits), from its main thread, in its first minute. No
    process gets a link handle, `nn-admin` is not exempt at all, and a
    process running the agent's or the watchdog's binary cannot be ptraced
    before it registers.
  - The agent no longer protects a second watchdog that the pidfile names
    while the registered one still runs.
- External audit, Wave 1, systemd as a way around the anti-tamper (High
  EBPF-001):
  - The task_kill hook let PID 1 deliver any signal to the agent and the
    watchdog for the agent's whole life (BUG-010's `KILL_OVERRIDE`, armed
    at boot). systemd only relays root's request: `systemctl stop` of both
    units ended them in 0.6 s and nothing respawned them, `systemctl kill
    -s SIGKILL` killed the agent. PID 1 now passes only under a grant the
    agent writes when a signed trusted-installer window opens — the stop
    signals, until the window ends, under this boot's session nonce — or
    as `systemd-shutdown`, the last stage of a shutdown, recognised by its
    comm and its executable.
  - The units refuse a manual stop (`RefuseManualStop=yes`; without it
    systemd ignored the EPERM and reported the units dead while they ran)
    and never start a second instance beside a running one
    (`SendSIGKILL=no`). Maintenance takes the window and `systemctl kill
    -s SIGTERM`; `install.sh`, `uninstall.sh` and the lab do so.
  - A refused signal relayed by systemd is a signed detection (NN-L-AT-001,
    "on behalf of a `systemctl stop` / `kill` / `restart`") and raises the
    posture to ENGAGED (`RelayedTamperAttempt`), not COMBAT: init is never
    an offender (in the lab, the first refused `systemctl kill` made init
    the offender, which the ladder could only contain by isolating the
    host). While systemd reports the host as stopping — asked over its
    private socket, served by PID 1 — the refusal is expected, the ladder
    stands down and the posture stops escalating; the agent runs, and
    detects, until `systemd-shutdown`, and records `agent_stop` with reason
    `system_shutdown`.
- Found while verifying it in the lab:
  - Stopping `systemd-journald@northnarrow` aborted both the agent and the
    watchdog (the log writer reported the broken pipe with an `eprintln!`
    that panicked, and `panic = "abort"`), so every reboot ended the agent
    with SIGABRT and five stops in a minute would have tripped the
    watchdog's ceiling. A lost log line no longer costs the process.
  - The mass-write counter (the ransomware shape) counted write-opens of
    device nodes: `> /dev/null` in a script loop, systemd writing
    `/dev/console` at shutdown. It counts regular files only (files in
    `/dev/shm` still count).
- External audit, Wave 1, bootstrap gate and unit drop-in (High ATP-004,
  DEP-002):
  - The one-time relaxation that lets a one-key install add its second
    key with one signature (`rotate-keys add`, BUG-013) was decided on
    files root can write: `admin.pub` as it read at the request, a
    sentinel, and the install nonce the sentinel is computed from. After
    a second key was added, a root process could show the agent a
    one-key `admin.pub` again — rewritten before a restart, or
    bind-mounted over the file while it ran — with a sentinel recomputed
    from the readable nonce, and add a key of its own with one
    signature. The gate now counts the keys the agent has loaded, not the
    file, and is closed for good once the signed audit chain records a
    successful `rotate-keys add`.
  - `install.sh`'s Debian drop-in
    (`northnarrow-agent.service.d/10-debian-perf-paranoid.conf`) was
    neither protected nor checked: the integrity check skipped it by
    path. A root process could add `ExecStart=`, `Condition…=` or
    `Environment=` lines to it and stop or weaken the agent at its next
    start, unreported. The drop-in directory and file join the protected
    binary/unit set (writes, unlink and rename denied); the content ships
    as `deploy/systemd/10-debian-perf-paranoid.conf`, and the integrity
    check passes the drop-in only while it matches that file byte for
    byte.
- External audit, Wave 1, COMBAT rulesets (High ATP-001, DEP-003): the
  files that decide what COMBAT isolates — `combat-rules.v4`,
  `combat-rules.v6` and the management carve-out `combat-allow.cidrs` —
  were protected by file permissions only, re-read at every isolation and
  never signed. A root process could rewrite the rulesets so COMBAT dropped
  nothing, delete them so isolation failed, or add its own network to the
  carve-out, while the agent still logged "network isolated".
  - They are now applied only as shipped (the content the agent was built
    with) or with an admin signature (`config-manage`) for their exact
    content — the signed-overlay mechanism, with three new kinds
    (`combat-rules-v4`, `combat-rules-v6`, `combat-allow`). Anything else,
    or a missing file, makes COMBAT apply the built-in content; the
    refusal is an ERROR and a signed `integrity_drift` entry.
  - A signed ruleset must still isolate (filter table, the COMBAT chain and
    its DROP, the INPUT and OUTPUT jumps, COMMIT); a signed carve-out must
    parse whole.
  - The files and their signatures join the protected `/etc/northnarrow`
    set (unlink, rename and attribute changes denied), and the periodic
    integrity check reports one that differs from the shipped content
    without a signature, before COMBAT ever needs it.
  - Operators store a carve-out with `nn-admin config overlay set
    combat-allow --file <cidrs> --key <key>`; `install.sh --upgrade` adopts
    one edited by hand under an earlier release with the grant key.
- External audit, Wave 1, FIM availability (High MAIN-003, FIMR-001,
  FIMP-001):
  - The FIM sensors, the file-open sensor, the drain and every FIM rule
    were started only if the baseline database opened: one malformed line
    in `fim_baseline.jsonl` switched FIM off for the boot. They now start
    regardless; without the database only a new baseline cannot be
    recorded, and that is written to the signed audit chain
    (`subsystem_degraded`). A torn last write of the baseline is repaired
    and a malformed line skipped, as for the other chain logs.
  - The drain dropped "no-op" changes against baseline rows it never
    verified: a forged row giving a watched file the hash of its
    backdoored content hid every later change. Only the verified suffix of
    the chain (signature, recomputed hash, link to the previous row) may
    now silence an event; rows before a break report every change until a
    new signed baseline, and the break is recorded.
  - One invalid line in `fim-paths.v1` (or any shipped list) emptied the
    whole list — FIM watched nothing. The line is skipped and reported;
    an empty watch list is an ERROR and a signed record. `fim-paths.v1`
    is now write-denied like `install-manifest.json` (install.sh writes it
    with the pins purged); `fim-paths.local` stays MUTATE-only and
    signature-gated.
- External audit, Wave 1, chain logs cut short (High EVD-005, NET-003,
  DEC-006): one write interrupted by a crash or a power loss no longer
  switches a subsystem off.
  - A torn last line of `audit.log` kept the agent from starting again in
    enforce mode ("Refusing to run unaudited", lab: Ubuntu 22.04). The
    fragment is cut off — or given its missing newline when it is a whole
    entry — and the repair is recorded in the signed chain
    (`chain_tail_repaired`, with the dropped bytes' SHA-256). A bad line
    before the end still refuses the log, untouched; no repair ever
    empties a chain.
  - A torn `netflow_listeners.jsonl` kept the network drain from starting
    at every later boot, so no network rule saw a flow. The listener log
    is repaired the same way, and if it still cannot be opened, flows and
    listener events reach the rules anyway — only that log is not
    written.
  - One unreadable line in the canary registry or access log switched
    deception off ("rule engine sees no CanaryTripped events"). The line
    is skipped and reported (`integrity_drift`, `chain_lines_unreadable`);
    the readable canaries stay deployed and watched.
- External audit, Wave 1, identity of the protected processes (High
  MAIN-001, ATP-002, WDG-002, WDG-003):
  - The agent put whatever pid `/run/northnarrow/watchdog.pid` named into
    PROTECTED_PIDS: in the lab a root `sleep` copied as
    `northnarrow-watchdog` became unkillable (`kill -9` from root: EPERM).
    It now protects only a pid verified to run the installed watchdog
    binary, re-checked every 30 s.
  - Entries a previous agent left in the pinned map were kept while their
    process merely called itself `northnarrow-wat`; they are now kept only
    while they run the agent's or the watchdog's executable.
  - The watchdog took the agent pidfile at its word: in the lab it watched
    a `sleep` as the agent. It now verifies the process runs the agent
    binary (pidfd first, then the executable's device and inode) before
    it protects it, signals it or copies its command line, and signals
    through the pidfd. The unit gains CAP_SYS_PTRACE for that check.
  - A "stuck" signal buffered while the agent was dying could SIGINT,
    evict and SIGKILL the healthy agent that replaced it. Signals now name
    the agent they were raised against and are dropped for any other.
- External audit, Wave 1, authorised shutdown (High EVD-021, WDG-001,
  TST-003):
  - Any root process could switch NorthNarrow off for good: the watchdog
    stood down — no respawn, exit 0 — for any file at
    `/run/northnarrow/agent.shutdown_authorised` with a 64-hex hash and
    a future deadline. In the lab, such a file and a `systemctl stop` of
    the agent left both agent and watchdog off.
  - The marker now carries the shutdown the admin quorum signed and the
    exiting agent's pid, and the watchdog verifies it against
    `admin.pub` as the agent did: quorum and role, this install, signed
    while that agent ran and recently, not honoured before. Anything
    else is refused: the agent is respawned, and the agent records the
    refusal in its signed audit chain (`shutdown_marker_rejected`).
  - The agent wrote the marker through a temporary file that followed a
    symlink; it is now created exclusively, never through a link.
  - New privileged tests cover both halves: a forged marker brings the
    agent back, a quorum-signed one stands the watchdog down.
- External audit, Wave 1, allowlists on exec identity (High LLMR-012;
  the NETR-003 class swept across the remaining rules):
  - A process could silence the io_uring and BPF rules by naming itself
    like a known program: in the lab, the io_uring probe built as
    `nginx` read a file and connected through a ring, and python renamed
    `systemd` with `prctl(PR_SET_NAME)` loaded a BPF program, with no
    verdict. The rules' known programs and the operator allowlist are
    now judged on the executable the kernel ran, inside a root-owned
    system tree. The same now holds for R011–R017.
  - The allowlists keep working as written: an entry of 15 characters,
    the length the kernel cuts a process name to, also matches the
    longer program it was cut from (`unattended-upgr`,
    `systemd-network`). `systemd-udevd` is recognised as `udevadm`, the
    file it links to.
  - When the executable cannot be read (the process exited first), a
    verdict for a process named like an allowlisted program is recorded,
    not acted on.
- External audit, Wave 1, process rules (High PROC-002, PROC-003,
  PROC-004, PROC-007):
  - Without the kernel-resolved path (tracepoint mode), a relative
    `./payload` from /tmp or `/usr/bin/../../tmp/x` slipped past the exec
    rules; the fallback path is now normalised or read from the process.
  - A kernel module loaded from a directory nested deeper than 16 levels
    got an alert instead of the kill; it is now killed, and an unreadable
    path raises a High alert.
  - R009 no longer kills root scripts run from a home or /tmp in an
    administrator's sudo session at a terminal, nor package scriptlets;
    it records them. Other root execs from those paths are still killed.
- External audit, Wave 0, anti-tamper (High EBPF-003, WDG-004):
  - A single write to the pinned ptrace override map lifted the agent's
    ptrace protection until the next reboot. The override now needs the
    current session's nonce and is cleared at every start.
  - When the agent kept dying (tamper suspected) the watchdog exited
    quietly, leaving neither agent nor watchdog. It now stays up, reports
    the degraded state to systemd, and resumes once the agent is started
    again.
- External audit, Wave 0, detection (High FIMP-002, FIMP-005, FIMP-006,
  NETR-001, DEC-003):
  - A watched symlink pointing at a FIFO froze file integrity
    monitoring for good; one pointing at a device read forever.
  - After `mv` of a watched file, edits to the moved copy were reported
    under the watched name, and could get the editor killed.
  - When the drift log could not be written, the FIM rules never saw
    the change. They now always do, and the lost evidence is reported.
  - A credential file opened by its own application (a keyring, a
    browser profile) and a network flow by the same process drew a
    KillProcessTree; such opens are reported only, as designed.
  - File canaries never worked once deployed by the installed agent:
    writing the decoy failed on its read-only sandbox, the decoy was never
    watched by the kernel, and after a restart its reads were dropped.
    Decoys are now written through the host's view without following a
    symlink anywhere on the way, watched from deploy to burn, and watched
    again at every boot (High DEC-001, DEC-002 from Wave 1).
- External audit, Wave 0, COMBAT response (High CMB-002, CMB-005, and
  CMB-003 from Wave 1):
  - NEUTRALIZE reported a threat contained when the root of its tree
    died but descendants lived on, or when the tree walk stopped at its
    limit. Every descendant now counts.
  - The guard that spares sshd and the agent's watchdog applied only to
    the tree walk; a rule's KillProcess, or a Quarantine, BlockOutbound
    or Throttle verdict, ignored it. It now covers every action on a
    process.
  - The guard spared any process running the sshd binary, which any
    user can run. It now spares the SSH service: sshd as root in an SSH
    unit.
- External audit, Wave 0, LLMR-002 (Critical): any user could blind the
  agent by running unknown binaries in a loop. Each one sent to ADE held
  the event loop for up to the inference timeout, and the kernel dropped
  events meanwhile; a timed-out generation also kept running for up to
  two minutes. ADE now evaluates on its own task, one exec at a time
  (the others are judged by the rules only and counted), and a timeout
  stops the generation.
- External audit, Wave 0, POS-001 (Critical): any local user could put
  the host in a locked COMBAT — network isolation, with no way out but a
  signed release — with two cheap heuristics, such as twenty HTTPS
  connections and then three internal SSH connections. Signals now
  corroborate only across kinds of evidence (network, execution, file
  system, kernel). A COMBAT reached on heuristics alone contains threats
  at the process level, never isolates, and decays after 30 quiet
  minutes. Isolation needs a locked COMBAT: a kernel-adjudicated denial,
  root changing a system file outside an administrator's session, or an
  administrator's order.
- External audit, Wave 0, LLM (Critical LLMP-002, High LLMP-001,
  LLMR-001, LLMR-006):
  - The correlated events reached the model raw, inside the prompt's
    trusted block, and a line break in a file name could forge a prompt
    section. They are now sanitized and untrusted, and every untrusted
    string is printed as a JSON string.
  - Model output with a multi-byte character at byte 4096 crashed the
    agent when an escalation kept it.
  - A low-confidence `KillTree` ran because the verifier answered
    "inconclusive". Below its floor every destructive action is refused,
    and an inconclusive check escalates.
- External audit, Wave 0, PROC-001 (Critical): a fileless (memfd)
  exec escaped R004 when its parent named itself `systemd` and its
  `argv[0]` ended in `/systemd-executor`. With the exec sensor's
  identity R004 now judges what the kernel executed: a memfd, or an
  unlinked file reached through an fd. systemd's launch of every unit (a
  real file) is no longer something to exempt. Without the identity,
  the exemption needs `argv[0]` exactly and a systemd parent by
  identity, never by name.
- External audit, Wave 0, network (Critical NET-001 and NET-010, High
  EBPF-007, NET-002, NET-005, NET-011):
  - A dual-stack IPv6 socket reaching an IPv4 address (`::ffff:a.b.c.d`)
    slipped past the IP blocklist and the posture's internal and loopback
    checks. Addresses are now canonical wherever they are decoded.
  - A process could silence the network rules by naming itself like an
    allowlisted program (`prctl(PR_SET_NAME)`). The allowlist is now
    judged on what the kernel executed; when that cannot be read, the
    verdict is recorded instead of acted on.
  - UDP sent from port 53 to anything but a local client was dropped by
    the kernel sensor. It is now reported, aggregated per client address
    for a DNS server.
  - One malformed line emptied a whole blocklist at load; now only that
    line is dropped.
  - A DNS query issued after a connect hid the hostname the connect was
    attributed to.
  - The shipped blocklist held CGNAT (`100.64.0.0/10`) and benchmarking
    (`198.18.0.0/15`) space, which Tailscale, EKS and VPN clients use,
    on a rule that kills the process tree.
- A file capability granted by any route other than the `setcap` program
  (a direct `setxattr`, `cp --preserve=xattr`, `tar --xattrs`) drew no
  verdict (review 86, High). In the lab a user read `/etc/shadow`
  through a copy of `cat` given `cap_dac_read_search`. The agent now
  watches `security.capability` on every file (LSM
  `inode_post_setxattr`). The new rule NN-L-FIM-025 strips the capability
  again, Critical for a root-equivalent one. Package-manager installs and
  interactive admin sessions keep theirs. The unit's capability bounding
  set gains `CAP_SETFCAP` for the strip.
- The COMBAT ladder's NEUTRALIZE never quarantined the offender's binary
  (review 87, High). It looked the binary up after the kill, when it was
  already gone, and under the unit's read-only sandbox the unlink failed
  while the outcome still claimed success. NEUTRALIZE now reads the
  binary before the kill. File-changing responses reach the host's view
  of the file through `/proc/1/root`, and a quarantine that leaves the
  binary in place is reported as failed.
- An account tool was killed after it wrote `/etc/passwd`, `/etc/shadow`
  or `/var/log/lastlog` (review 83). On AlmaLinux 9 `useradd` was killed
  for resetting the new uid's `lastlog` entry and created no account. On
  Ubuntu `useradd` run without a terminal left an account with no group
  and no home. A user changing their own password with `passwd` was
  killed the same way. Writes by the account tools (shadow-utils,
  libuser, `systemd-sysusers`), told by what the kernel executed, are now
  recorded: at Low for a user's own change, else at the rule's severity.
- A process could read cloud, browser, password-manager and GPG
  credentials, or write `wtmp`, `btmp` and `lastlog`, with no detection
  by giving itself a legitimate client's name (review 85, High):
  `prctl(PR_SET_NAME, "aws")` was enough. The rules now recognise a
  client by what the kernel executed: its exe, or the script an
  interpreter runs, inside a root-owned system tree. They also recognise
  gcloud, the Azure CLI and AWS CLI v1, which run as `python3`. A client
  reading another user's credentials is no longer exempted.
- An administrator's `sudo` edit of a watched configuration, cron, unit or
  timer file killed the command or the editor (review 52). `sudo useradd`
  was killed after writing `/etc/passwd` and left an account with no group
  or home. Two such edits in one session also put the host in COMBAT,
  whose ladder then killed the writer. Writes from an interactive sudo/su
  session (login uid and terminal) to these files are now recorded at the
  rule's severity. They raise the posture without corroborating each
  other. Services, jobs, commands run without a terminal and root
  processes with no sudo/su above them keep the kill.
- Root could boot a kernel without the agent through kexec (review 82,
  High): on AlmaLinux 9, `kexec -l` succeeded with the agent running. The
  agent now refuses every kexec image load outside the trusted-installer
  window and records it as an anti-tamper denial; its unit starts after
  `kdump.service`, so kdump keeps loading its crash kernel at boot.
- Sealed chain-log archives and their manifests could be altered by root
  after an agent restart (review 81, High): only the active files were
  protected again at start, and the manifest never was. The agent now
  protects every retained archive and manifest at start and the manifest
  at each rotation.
- An evicted log archive left its inode protected until the next agent
  start (review 80): when the filesystem reused the number for an
  unrelated file, that file could not be written or removed and each try
  was an anti-tamper detection. The agent now releases an archive's inode
  before evicting it.
- The TCP close sensor sent a record for every passive socket (listeners,
  accepted peers) that the agent then dropped, so inbound connections
  could fill the ring the outbound flow closes need; and a close lost to a
  full ring left a stale entry that misattributed a later socket's close
  (review 79, part). Only sockets the connect sensor recorded are reported
  now. Still open: a loop of outbound connects can still overflow the flow
  rings (design pending).
- Detections held back by the per-rule budget (review 75) were reported
  only as a count, so a flood of one rule could hide which file another
  detection of that rule was about. The held report (journal and signed
  audit entry) now names up to eight distinct subjects per rule and uid.
- An unprivileged loop of DNS queries could hide a DNS tunnel (review 78,
  High). The DNS sensor recorded every datagram into one ring: a loop of
  benign queries lost half of the records and took more than a CPU of the
  agent, and a tunnelling-shaped query in the middle evaded NN-L-NET-004
  one time in three. The kernel now gives each process and each user a DNS
  budget; queries over it are not recorded but counted on the process's
  next record, and the new NN-L-NET-020 reports the process that floods.
  The local resolvers are exempt.
- A file detection did not say which file it was about (review 77). The
  record of a cron drop-in named the writer but not the drop-in; records
  carried a path only for exec detections. Detection records now have a
  `file` field for the file sensors (FIM drift, file open, mass write,
  module load).
- Root could switch off the FIM kill rules for a minute at a time (review
  76, High). The drift events handed to the rules were paced by host-wide
  buckets (50 created and 100 modified files per minute, whoever wrote
  them). After 60 throwaway files in `/etc/cron.d`, a real cron drop-in
  was only logged: NN-L-FIM-007 never ran and its writer was not killed.
  The buckets now pace only package-manager writes, the upgrade noise they
  were meant for; every other write reaches the rules.
- An unprivileged loop of reads disabled the FIM kill rules and erased
  detection records (review 75, High). Every open of the user's own
  credential file, or of a world-readable sensitive file such as
  `/etc/passwd`, sent a record to a kernel ring and a verdict to the journal
  and the detection store. Two `open()` loops lost 94 % of the open-sensor
  ring and kept the agent's event channel full; the FIM drain then dropped
  the drift events it could not queue, so a root process writing a cron
  drop-in was not killed. journald suppressed 400k agent lines, and the
  store's queue evicted the records of real kills. Now the kernel drops a
  task's repeated reads of a file within one second, the FIM drain waits
  for room instead of dropping, detections are logged and stored within a
  per-rule, per-uid budget (every verdict is still acted on; the rest are
  counted and reported), and a full queue evicts logged-only records first.
- NN-L-NET-009 (more than 100 MiB sent) never fired for UDP (review 74,
  High). The flow tracker emits one UDP row per kernel record, at most
  about 1 MiB, so no row reached the threshold: 150 MB sent over UDP in
  0.6 s went unflagged. NET-009 now sums the UDP rows of a (process,
  destination) over 10 minutes.
- An unprivileged UDP burst could erase every network flow record (review
  73, High). A connected UDP socket emitted one record per `send()` into the
  ring the TCP closes share. One process sending 146k datagrams/s lost 1.45
  million records in 10 s, TCP flows included. UDP sends are now aggregated
  in the kernel per destination: one record per second, or per MiB, carrying
  the bytes sent. UDP records also have their own ring.
- An unprivileged shell loop could blind the exec rules (review 72, High).
  For every event, the agent cloned its ring of up to 1,000 recent events to
  hand the posture triggers a slice. Under an exec burst (four `cat` loops,
  about 2,000 execs/s) that was a full CPU on Ubuntu 24.04. On Ubuntu 22.04
  and Debian 12 the exec rings overflowed, so the execs in the burst,
  including a hidden payload, reached no rule. The triggers now read the
  ring in place: the agent's CPU per exec drops from about 520 µs to 80 µs.
- A credential theft could be reported only as a `/tmp` C2 connection
  (review 70). CHAIN-007 (`/tmp` exec → credential read → egress) and
  CHAIN-001 checked their precursors only when the egress arrived. A
  credential read processed after the connect it preceded (it comes
  through another ring) left both silent: CHAIN-002 killed the tree but
  did not name the theft (lab, Ubuntu 22.04). A late read now completes
  the chain with the egress it preceded.
- The agent wrote every exec and every network flow to the journal at INFO
  (review 71). On a busy host journald then rate-limited the agent, which
  lost other lines too, and every command line on the host (with any
  secret in its arguments) was copied into the journal. Both lines are now
  DEBUG; the records stay in the detection store and the signed netflow
  log.
- An agent start could lose events in its first seconds (review 69). Until
  the LSM file-open sensor took over, the `sys_enter_openat` tracepoint sent
  every open of the host to the agent's event channel, which nothing reads
  before the boot sequence ends. The channel filled, every sensor waited
  behind it, and the file-open ring overflowed: up to 1,018 records lost on
  the lab. The tracepoint now stays inert in the default mode until it is
  needed (`--file-open-sensor tracepoint`, or as the fallback).
- UDP datagrams to IPv6 destinations left no flow row (review 68, High).
  The N2 UDP program was attached to `udp_sendmsg` only, so a QUIC-like
  beacon or raw-UDP exfiltration over IPv6 was invisible to the flow
  rules. It is now attached to `udpv6_sendmsg` too. An IPv4-mapped
  destination still gives one row, not two.
- DNS tunnelling could escape NET-004/-005/-014 (reviews 66, 67, High).
  The DNS sensor read the query name from user memory before the kernel
  copied it, and saw IPv4 only. On the lab, a tunnelling-shaped name ran
  untouched when it was sent in any of these ways:
  - to an IPv6 resolver (`[::1]:53`);
  - from a page the process had not touched yet (the name read as empty);
  - with a zero byte inside its first label (the name was cut there).
  The sensor now reads the kernel's copy, IPv4 and IPv6, and all three are
  killed. A query whose name does not end in the copy's linear data (sent
  in pieces, with UDP GSO or zero copy) is recorded by NET-004 (Log).
- The exec kill rules could be evaded with a relative path (review 61,
  High). They matched the string the caller passed to `execve`, so
  `cd /tmp && ./payload` ran with no detection while `/tmp/payload` was
  killed (lab, Debian 12). A symlink, `..` or `execveat` with a directory
  fd did the same, and a memfd behind a symlink escaped R004. R001, R002,
  R003, R008, R009, R010, R013's and R017's exemptions, CHAIN-002, the
  posture's `/tmp` arm, process canaries and the auth-lineage tracker now
  read the file the kernel executed, and R004 also fires on the kernel's
  memfd flag.
- Review 64's fix had no effect (review 65, High). `cargo xtask build`
  dropped every `CARGO_*` variable before building, including the release
  job's `x86-64-v2` override. A release built on a runner with AVX-512 still
  died with SIGILL on CPUs without it (seen on PR #223's tarball). xtask now
  passes per-target settings on to the nested build. The release job also
  starts the binaries on an emulated `x86-64-v2` CPU
  (`qemu-x86_64 -cpu Nehalem`).
- Release binaries could die with SIGILL at start (review 64, High). The
  workspace builds with `target-cpu=native`, and the release workflow did
  not override it, so a release built on a GitHub runner with AVX-512 used
  AVX-512 and did not run on CPUs without it (the lab's guests, many
  servers). Releases now target `x86-64-v2`.
- The agent stopped starting after about 41 restarts in one uptime
  (review 63, High). Every boot added the inodes it protects to the
  pinned `PROTECTED_INODES` map (23 per restart on the lab, mostly the
  re-created bpffs pins) and never removed the earlier boots' keys; at
  1024 entries an insert failed and the agent refused to start with a
  missing protection. The boot now removes every key it did not register
  itself, after registering its own, and `tamper-check` checks that one
  more restart does not grow the map.
- After an agent restart, kill -9 and ptrace attempts on the agent were
  still refused but left no evidence (review 62). The two hooks emit on the
  anti-tamper ring, yet reused the previous boot's pinned program, bound to
  a ring no one read any more. They are now reattached fresh every boot,
  like the file-protection hooks, and `tamper-check` repeats the kill and
  ptrace cases after its restarts.
- `nn-lab.sh tamper-check` left its overlays in `/etc/northnarrow`, and
  C24's was signed, so its `+backupd` exemption stayed in force on the
  lab guest. The e2e fixtures' agents then logged it as an unauthorised
  overlay, and `audit_verify_e2e` failed on its entry count (Ubuntu
  22.04). The check now purges the pins, removes the overlays and
  restarts the units.
- `nn-lab.sh sync` could leave the lab guest building stale code. rsync
  kept the host's file times, so sources synced from another checkout or
  worktree could be older than the guest's last build. cargo then kept
  the old crate: the build failed, or linked the previous code. Files are
  now compared by content, and a changed file takes the guest's clock.
- Every file operation on the host went through a global kernel lock
  (review 56). 45 `bpf_printk` diagnostic markers from a 2026-05
  investigation were still in the anti-tamper LSM programs: one per
  `file_open`, up to five per write-open, and more on every unlink,
  rename, setattr and ioctl. `bpf_trace_printk` serialises on one spinlock
  and writes the trace buffer, and its "trace_printk() … unsafe for
  production" banner appeared on every agent host. All are removed.
  Overhead benchmark on Ubuntu 24.04, 3 rounds: open throughput loss
  falls from 38.5 % to 31.9 %, write-open from 48.8 % to 25.6 %.
- FIM killed unrelated processes after a watched file was deleted
  (review 57). A file dropped in a watched directory is watched by its
  inode, and deleting the file left the inode number watched, even across
  agent restarts. ext4 hands that number to the next new file, so a
  compiler's temporary file in `/tmp` was killed as a "cron drop-in". A
  deleted file's inode is now forgotten, and stale keys are cleared at
  boot. The enrollment of dropped files itself often failed (review 58):
  it ran before the file existed at its final path. It is now retried
  for two seconds. `nn-lab.sh fim-reuse-check` covers both.
- On btrfs, FIM and the anti-tamper file protection saw nothing (review
  55). Userland keys watched and protected files by `(dev, ino)` from
  `stat()`, which on btrfs reports the subvolume's device. The eBPF hooks
  looked them up with the superblock's device, so no key ever matched.
  FIM missed every file on btrfs, the deny hooks protected none of them,
  the BPF guard's exemption for the agent's own executables never applied,
  and nothing warned. The eBPF side now reports the device as `stat()` does
  (`BTRFS_I(inode)->root->anon_dev` for btrfs inodes). The offsets come
  from the btrfs module's BTF, which the resolver now reads as split BTF
  on top of vmlinux. `nn-lab.sh btrfs-check` reads a watched credential
  file on the root filesystem and on a btrfs subvolume; NN-L-FIM-011 must
  fire both times. Before the fix it fired only for the root filesystem.
- Without the kernel BTF (`/sys/kernel/btf/vmlinux`) the anti-tamper
  attach only logged a WARN and skipped every LSM hook, outside the
  fail-closed check that refuses to start on a missing deny hook. Only the
  network sensor's own BTF load kept such an agent from running. The
  no-BTF case now takes the same fail-closed path
  (`NN_ANTI_TAMPER_ALLOW_DEGRADED=1` is the only way to start degraded),
  and a mount that hides `/sys/kernel/btf` while the agent runs is
  reported as `integrity_drift` (review 53).
- A copy of the agent's unit in an earlier directory of systemd's load
  path replaced the installed unit at the next `daemon-reload` without any
  evidence. The tmpfs `/run/systemd/transient` and `system.control`
  outrank even `/etc/systemd/system`, and both are outside the FIM watch.
  The integrity check now reports every second copy of the units as an
  `integrity_drift` entry of kind `unit_shadowed`, `systemctl mask`
  included.
- The FIM rules killed the package manager. dpkg was killed while it
  installed or removed any package that ships a systemd unit or timer, a
  cron drop-in, a PAM module or a setuid binary, which left packages
  half-installed (`apt-get install --reinstall rsync` failed). Writes made
  by dpkg, rpm, dnf/yum, microdnf or PackageKit, or by the maintainer
  scripts they run, are now recorded as Low log-only detections instead of
  killed. The package manager is recognised by the kernel-resolved
  executable of the writer's lineage, never by process name.
- NN-L-CHAIN-008 (sudo/su, then network) killed legitimate admin work: any
  network flow of a descendant of `sudo` or `su` within 5 minutes drew a
  Critical `KillProcessTree`, `sudo apt-get update` and loopback traffic
  included. The rule is now informational (Medium, log only), ignores
  loopback destinations and is evaluated after every other rule, so it
  never hides a blocking verdict on the same flow.
- NN-L-FIM-019 killed systemd's getty start-up child, which writes the
  login record under the name `(agetty)`: after a reboot both console
  gettys hit their start limit and the host had no console login. The
  login-record rules (FIM-018/019) now accept systemd's pre-exec name and
  the `systemd-update-utmp` and `sshd-session` writers.
- The mass-write posture trigger logged its WARN on every event while a
  steady writer kept the threshold crossed (one line per second for 24 h
  on the first soak); the line is now emitted once per pid per window.
  Detection and posture behaviour are unchanged.
- Memory leak in the DNS attribution cache: the per-pid map was never
  pruned of dead pids, so every short-lived process that resolved a name
  grew the agent by a few hundred bytes for the life of the process
  (~1 MB/h on the first 24 h soak). Stale pids are pruned by TTL and the
  map is capped at 4096 distinct pids.
- Lab soak sampler counts WARN/ERROR lines by text in the `northnarrow`
  journal namespace (tracing output has journald priority 6, so the
  priority filter counted nothing); `soak start` passes `SOAK_*_PER_S`
  rates through to the generator.
- RHEL 9 family (AlmaLinux 9 / 5.14 el9): the vendor tracepoint header
  shifts `sched_process_exec.filename` by 4 bytes; the exec sensor read an
  empty filename on every exec and R017 killed every shell. Tracepoint
  field offsets are now resolved from tracefs at boot (4 new `BTF_OFFSETS`
  slots), and the "non-standard path" rules (R017, R013) never fire on an
  empty filename.
- Short-lived TCP flows (connect and close within the pipeline latency:
  loopback probes, scanners, reverse-shell attempts) produced no netflow
  row and could silence CHAIN-007; the close now synthesises the row when
  it overtakes its connect.
- Debian-family hosts: the hardened agent unit could not attach its
  tracepoint/kprobe sensors (`perf_event_open` EACCES: Debian's
  `perf_event_paranoid=3` patch demands `CAP_SYS_ADMIN`); `install.sh`
  adds a drop-in with that capability on those hosts only, and the attach
  error explains the condition.
- Kernel 5.15 (Ubuntu 22.04): the eBPF object was rejected by the older
  verifier (`memset` subprogram call on ring-buffer entries; variable-length
  read into uninitialised stack; `Option` payload read before its
  discriminant in the FIM rename hook). Entries are zeroed inline, such
  reads land in the ring-buffer entry, the rename destination is a plain
  key; the agent now loads on 5.15 with every program and all 8 FIM hooks
  attached (DNS QNAME via `ITER_IOVEC` only — degraded, not refused).
- e2e fixtures (agent and watchdog): teardown signalled only the `sudo`
  pid and relied on the relay; sudo 1.9.9 does not relay from its own
  process group, so suites hung on 22.04. The whole subtree is now
  signalled, with a bounded wait. The map-pin test accepts the 15-byte
  kernel program name printed by older bpftool.

- FIM e2e suite: the credential-read test asserted a drift row that
  BUG-012 v2 deliberately never writes; it now asserts the
  `NN-L-FIM-011_AwsCredsRead` detection record and the empty drift log.
  The lab's `test-e2e` step runs the FIM suite (it ran nowhere before).

### Added
- Lab without `/dev/kvm` (`deploy/lab/nn-lab.sh`, `NN_LAB_ACCEL=whpx|tcg`):
  WSL exposes no nested virtualization on AMD hosts since Windows
  KB5127648 (microsoft/WSL#41918). `whpx` runs the guests in QEMU for
  Windows on the Windows hypervisor, next to WSL, at full speed — disks in
  `C:\nn-lab\<distro>`, ssh forwarded on the WSL-facing address only and
  mapped to `127.0.0.1:<port>` by a socat user unit, so every sub-command and
  probe works unchanged; a guest reboot (WHPX hangs on a reset) ends QEMU
  and `up` starts it again. `tcg` is software emulation in WSL.
- DNS sensor on the socket buffer (Tappa 10.9 step 3). Kprobes on
  `udp_send_skb` and `udp_v6_send_skb` read the query from the buffer the
  kernel sends: the destination from the flow, and the name from the
  kernel's copy of the payload. Userland walks the labels, so a zero byte
  inside a label no longer cuts the name. `udp_sendmsg` is no longer
  attached for DNS; `--dns-sensor sendmsg` (or `NN_DNS_SENSOR`) keeps it
  for one soak cycle. `DnsQuery` gains `qname_partial`. Eight optional BTF
  slots (`sk_buff.{head,tail,transport_header,data_len}`,
  `flowi4.{daddr,uli}`, `flowi6.{daddr,uli}`). `nn-lab.sh
  dns-sensor-check` verifies it end to end.
- Exec sensor on LSM `bprm_check_security` (Tappa 10.9 step 2). For each
  binfmt pass (a `#!` script: the script, then its interpreter) it reads
  the file the kernel opened. It records `(dev, ino)`, whether the file is
  on a memory-backed filesystem, is a memfd or is unlinked, and its path
  rebuilt from the dentry up to the exec'ing task's root (containers and
  chroots keep their own view). The path walk is a global BPF function,
  verified on its own. The first pass's identity is handed to the
  post-exec `ProcessSpawn`, and `ExecCheck` now carries kernel data (and
  a real `ppid`). `sys_enter_execve` is no longer attached;
  `--exec-sensor tracepoint` (or `NN_EXEC_SENSOR`) keeps it for one soak
  cycle. The exec ring grows to 1 MiB for the larger records.
  `nn-lab.sh exec-sensor-check` verifies it end to end.
- File-open sensor on LSM `file_open` (Tappa 10.9 step 1). The FIM
  `file_open` observer now also classifies every open in the kernel, and
  only the opens a rule reads reach userland:
  - sensitive files, and writes to critical or persistence files and trees;
  - the telemetry probe directory;
  - credential stores found by name in every home (review 54);
  - one `Event::MassWrite` per process crossing 20 write-opens in 60 s,
    instead of every open.

  `sys_enter_openat` is detached once the sensor is armed, so the path is
  the one the kernel opened (no time-of-check gap) and opens through
  `io_uring` are seen. A relative path, a directory fd or a symlink no
  longer slips past the posture's file triggers (review 60, High). Directory classes are cached; a directory rename
  invalidates the cache and `rmdir` drops the removed directory's entry.
  Paths are rebuilt from the mount table.
  `--file-open-sensor tracepoint` (or `NN_FILE_OPEN_SENSOR`) keeps the old
  sensor for one soak cycle. Credential-store opens in homes outside the
  watch list are reported; the reader is killed only when it is a non-root
  user other than the file's owner and holds no DAC capability on the host
  (design Q8): the owner's own tools and root's backups are not.
  The posture's path lists are prefixes and the kernel classifies by
  directory, so `/etc/ssh/sshd_config.d/` is now listed: the
  `/etc/ssh/sshd_config` prefix used to cover sshd's drop-ins.
  Mass-write carve-outs are directory trees, with or without the final
  `/`. If the verifier refuses the sensor, FIM keeps its plain observer
  and the agent stays on `sys_enter_openat`.
  `nn-lab.sh open-sensor-check` verifies it end to end on Ubuntu 24.04
  (6.8), Ubuntu 22.04 (5.15) and Debian 12 (6.1). On the 6.8 lab guest
  the open benchmark loses 28.2 % instead of 31.9 %, and the agent's own
  CPU per open drops from 6.4 µs to almost nothing (design §10.6, Q7).
- `nn-lab.sh sensor-feasibility [BASE]`, step 0 of the Tappa 10.9 sensor
  attach points. A lab build of the agent (`--sensor-feasibility`, feature
  `test-privileged`) loads throw-away probes on the attach points the
  design proposes and exercises them from its own process. The probes are
  LSM `file_open` with the parent-directory, name and ancestor tables and
  the in-kernel write counter; LSM `bprm_check_security`; and the DNS
  payload read from the socket buffer by a `kretprobe` on
  `ip_make_skb`/`ip6_make_skb` and a `kprobe` on `udp_send_skb`. All 18
  properties hold on 6.8, 6.1 and 5.15. Among them: every record names the
  inode the open returned while another thread swaps the name, and an
  `execveat` of a memfd is seen. The run on btrfs found review 55. The
  probes ship in the shared eBPF object but the agent never loads them;
  their maps take about 70 KiB until step 1 replaces them. With
  `NN_FEASIBILITY_BENCH=<opens>` it also measures the cost per open. On
  6.8, an empty LSM program adds 147 ns, today's FIM observer 427 ns, and
  the full observer 1 587 ns (−34 %). The full checks cannot therefore run
  on every open: step 1 caches the classification per directory.
- Kani proof of the admin multi-signature rule. `verify_quorum` and
  `verify_signed_payload_quorum` now share `quorum_decision`, the tally of
  distinct keys, threshold and role check separated from the signature
  checks, and Kani proves it accepts only when enough distinct keys matched
  and every required role is carried by one of them (weekly job). A
  threshold of 0 was refused only by a `debug_assert`; the rule now uses
  `max(threshold, 1)` in every build.
- `nn-lab.sh release-check DIR`: the release tarball CI built and attested
  (`gh run download`), installed and verified on a guest. It checks
  SHA256SUMS, that the binaries run on the guest's glibc, `install.sh`'s
  tree and tarball verification (provenance `checksums`), the boot-time
  binary integrity check, every deny hook, the telemetry probe and one
  detection. It passes on Ubuntu 24.04, Ubuntu 22.04 and Debian 12.
- Fuzz targets `combat_allow` and `canary_template`: the COMBAT management
  carve-out (allow-file text, generated ACCEPT lines, splice into the
  operator ruleset) and the operator canary templates. Besides "never
  panics", `combat_allow` asserts that no allow-file content can inject an
  `iptables-restore` line other than an ACCEPT for one validated address.
- `tamper-check` with kernel lockdown: kexec (C17) is a required refusal
  when lockdown is active instead of a known gap, and C27 loads a module
  whose signature was stripped through a bare `finit_module`. Verified on
  Ubuntu 22.04 with `lockdown=integrity`: the agent runs unchanged, both
  are refused by the kernel, and R018 still records the module attempt.
  `nn-admin host-check` reports module signing as enforced when lockdown
  is in integrity or confidentiality mode, which refuses unsigned modules
  whatever `module.sig_enforce` says.
- Distribution packages: `northnarrow_<ver>-<rel>_amd64.deb` and
  `northnarrow-<ver>-<rel>.x86_64.rpm`, built by
  `deploy/release/mk-packages.sh` with dpkg-deb and rpmbuild only, and
  published, checksummed and attested with the tarball. Their scripts run
  `install.sh` / `uninstall.sh` in new package modes (`--package-stop`,
  `--package-configure`, `--package`). Installing over an `install.sh`
  install migrates it; upgrade and removal go through the
  trusted-installer window (`NN_GRANT_KEY`) and stop cleanly without it;
  the first install starts nothing. Lab: `nn-lab.sh pkg-check`.
- Package install layout: `install.sh` and `uninstall.sh` accept
  `BIN_DIR=/usr/bin UNIT_DIR=/usr/lib/systemd/system` and rewrite the units
  for `BIN_DIR`. The agent protects the binaries and units of both layouts
  and finds the watchdog next to its own executable, so `--watchdog-exe`
  is now optional. Prerequisite for `.deb`/`.rpm` packages (review 26).
- Overhead benchmark (`nn-lab.sh overhead [ROUNDS]`): the agent off and on,
  alternated, over four worst-case micro-workloads (open, open + write,
  exec, loopback connect); the report gives the median throughput lost and
  the agent's own CPU per workload. Runbook section "Overhead (agent off
  vs on)".
- Host hardening checks (`nn-admin host-check [--json]`, summary in
  `nn-admin status`, one WARN per gap at agent boot, table at the end of
  `install.sh`): BPF LSM, kernel lockdown, unprivileged BPF, module
  signature enforcement, Secure Boot, IMA, kexec, single bpffs mount —
  the host settings that keep root from rewriting the kernel at runtime,
  which is the only way around the anti-tamper.
- Kani model checking (`.github/workflows/kani.yml`, weekly): the TLS
  ClientHello `Cursor` and the DNS name walk (`QnameLabels`, split out of
  `decode_dns_qname` without behaviour change) are proved in bounds for
  every input of a bounded size. The first proof found the cursor's bound
  check `pos + n > len` wrapping for a huge `n` in release builds; it is
  now saturating.
- Signed operator overlays: the agent loads a `*.local` overlay
  (allowlists, blocklists, FIM paths, posture carve-outs) only if
  `<overlay>.sig` proves that a key with the new `config-manage` role signed
  its exact content, for this `agent_id`, and not earlier than the last
  accepted signature (rollback guard from the audit chain); otherwise it
  boots on the shipped defaults for that list and records an
  `unauthorized_overlay` integrity finding. `nn-admin config overlay
  set|sign|status`; `install.sh` bootstraps the key with `config-manage`
  and `--upgrade` adopts existing overlays with `--grant-key`; the posture
  overlays and the `.sig` files join the protected set; escape hatch
  `NN_OVERLAY_ALLOW_UNSIGNED=1` (reported). Closes the gap found by
  tamper-check C19.
- Adversarial anti-tamper check, second part: `cgroup.kill` on the agent's
  unit (C20), an exec flood hiding an exec from `/tmp` (C21) and an
  io_uring probe that opens, reads and connects through a ring with no
  openat/connect syscall (C22, `deploy/lab/adversarial/iouring-probe.c`, raw
  syscalls) — 23 cases, all with signed evidence on 6.8 and 5.15. Kills that
  nothing can refuse are now evidence: every run writes `agent_stop` with the
  reason it left its event loop, and every `agent_boot` says how the previous
  run ended (`previous_run`: none / clean / abrupt; review 46). The four
  remaining append-by-path logs (FIM baseline, canary registry and access
  log, listener log) also write through a directory fd (review 44).
- Adversarial anti-tamper check (`nn-lab.sh tamper-check`,
  `deploy/lab/adversarial/anti-tamper.sh`): 20 cases (signals, ptrace,
  protected files and pins, BPF maps/links/programs, unit drop-ins,
  `set-property`, bpffs and bind mounts, cgroup freeze, module load,
  `oom_score_adj`, config overlays), each with expected outcome and the
  evidence it must leave in the signed chain logs. Found and fixed:
  `OWN_BPF_IDS` collisions between map/program/link ids (review 40),
  silent signal/ptrace denials — now `op=signal`/`op=ptrace` records and
  detection NN-L-AT-001 for every anti-tamper denial (41), silent
  systemd/kernel tampering — now a self-integrity check every 30 s ±20 %
  with `integrity_drift` audit entries, `OOMScoreAdjust` in both units
  (42), the telemetry probe tripping NN-L-NET-004 (43), and the signed
  logs being divertible by a bind mount over their directory — every log now
  writes through a directory fd taken when it is opened (44). Ring-buffer
  losses are signed audit entries (`ringbuf_drop`); the telemetry probe
  and the link self-check run with ±20 % jitter.
- Telemetry probe: every 60 s the agent runs a child of its own binary
  (`--telemetry-probe <nonce>`, hidden) that produces one known event per
  probed sensor — exec, file open of `/run/northnarrow/probe/<nonce>`, DNS
  query for `<nonce>.probe.northnarrow.invalid` to 127.0.0.1:53 — and
  checks each reaches the pipeline within 5 s; a silent sensor is an
  `ERROR TELEMETRY GAP` and a signed audit entry (`telemetry_gap`, then
  `telemetry_restored`), coverage as a product function.
  `NN_TELEMETRY_PROBE_SECS=0` disables it.
- BPF self-defence, second half: the `bpf` LSM hook now DENIES (enforce
  mode) a handle to one of the agent's own links to a foreign process, by id
  (`LINK_GET_FD_BY_ID`) and through the pin (`OBJ_GET` whose final path
  component is one of our `link_*` pins) — the two routes to `bpftool link
  detach`; denial `operation=bpf_link` in the audit chain and the posture
  ladder. Own ids are kept with their kind (map / program / link live in
  separate kernel id spaces; before, a foreign map with the id of one of our
  programs would have been write-denied). Link self-check every 10 s: a
  registered link missing — checked through the agent's own fds and pins,
  no `CAP_SYS_ADMIN` — is an ERROR and a signed audit entry
  (`bpf_link_missing`), in every mode. Review entry 39 (High): the pin root
  `/sys/fs/bpf/northnarrow` and every pin are now in the protected-inode
  set, so `systemctl stop` + `rm -rf` of the pins no longer drops the
  hooks; the trusted-installer window is the authorised purge —
  `install.sh --upgrade --grant-key <key>` / `uninstall.sh --grant-key
  <key>` open it, the bootstrapped admin key carries the role
  (`unlock,audit-read,trusted-installer`), and the lab migrates guests
  installed with an older key once (units disabled across a VM restart).
- BPF self-defence, first half: LSM hook `bpf_map` denies any write handle
  on the agent's own maps (ids registered after load) to processes that
  are not the agent or the watchdog — `bpftool map update/delete` against
  `PROTECTED_PIDS` now fails with EPERM and lands in the audit chain as an
  anti-tamper denial (`bpf_map`); read-only handles stay allowed, but
  `bpftool` always asks for RDWR, so in enforce mode `map show/dump` on the
  agent's maps fail too (read the state with `nn-admin status`). LSM hook
  `bpf`
  observes program loads, attaches, link create/update/detach, BTF loads
  and handles-by-id on the agent's maps/links by foreign processes
  (`Event::BpfSyscall`, one record per pid per command per second); rules
  `NN-L-BPF-001_BpfProgramLoaded` (Medium, Log; known tooling exempt) and
  `NN-L-BPF-002_BpfForeignHandleOrDetach` (High, Log). Observe mode (no
  deny) in `debug-trigger` builds and with `NN_BPF_DEFENSE_OBSERVE=1`; the
  guard counts as a ninth deny hook in the fail-closed LSM health. Seven new
  BTF offset slots (`bpf_map`, `bpf_prog`, `bpf_prog_aux`, `mm_struct.exe_file`
  for the exe-inode exemption that lets a restarting watchdog register itself).
- io_uring sensor — the asynchronous I/O channel syscall-centric sensors
  miss: tracepoints `io_uring_create` and `io_uring_submit_{req,sqe}`
  (name resolved per kernel), submissions aggregated per pid in kernel by
  opcode class (file open, file read/write, network connect, network
  send/recv, filesystem mutation) and emitted on a new class or once per
  second; `Event::IoUring`; rules `NN-L-IOU-001_IoUringRingCreated` (Low,
  Log: baseline of ring creators outside the allowlist) and
  `NN-L-IOU-002_IoUringFileAndNetwork` (High, Log: file and network I/O
  through rings from the same unlisted process — the RingReaper shape).
  Known io_uring servers (qemu, nginx, postgres, mariadb, mysql, redis,
  node, fio, systemd-journal) and the process comm allowlist are exempt.
  Five new `BTF_OFFSETS` tracepoint slots; a kernel without
  `CONFIG_IO_URING` degrades with a WARN.
- Ring-buffer drop accounting: every eBPF producer bumps a per-ring
  counter (`RING_DROPS` per-CPU map, 11 rings) when its reservation
  fails; the agent samples it every 10 s, logs each increase at WARN with
  the ring's name, and `nn-admin status` shows the total and the per-ring
  breakdown (`ringbuf_drops_total`, `ringbuf_drops` in `--json`). Before,
  only the exec ring counted and nothing read it.
- Fuzzing (`fuzz/`, cargo-fuzz): eight libFuzzer targets over every
  parser that consumes attacker-shaped bytes — admin socket frames, TLS
  ClientHello and DNS payloads from the kernel rings, the BTF blob,
  tracefs `format` files, role lists, chain-log lines, the install
  manifest. The `fuzz` CI job builds every target and runs each for a
  short smoke on every PR; a crash artefact fails the job.
- Supply chain, install-time and runtime halves: `install.sh` verifies the
  extracted tree (`MANIFEST.sha256`, now shipped in the tarball), the
  tarball against `SHA256SUMS` and the SLSA provenance attestation (gh or
  cosign, bound to this repository's release workflow;
  `--require-attestation`, `--no-verify`), and records the level reached
  plus the hashes of every installed binary and of the eBPF object in
  `/etc/northnarrow/install-manifest.json`. The agent re-verifies those
  hashes at every boot and refuses to start on a mismatch
  (`NN_ALLOW_UNVERIFIED_BINARY=1` to override); the `agent_boot` audit
  entry carries `binary_integrity` and `install_provenance`.
- Lab: fourth guest AlmaLinux 9 (`NN_LAB_DISTRO=alma9`, kernel 5.14 el9,
  SELinux enforcing, port 2622) — verified end to end; the compatibility
  matrix records it.
- `BTF matrix` workflow + `deploy/btf-matrix/run.sh`: computed
  kernel-compatibility matrix over the BTFHub archive (newest non-cloud
  kernel per distro/version, `--btf-check` verdicts, BPF LSM floor),
  compared with a baseline (`expected.tsv`); on PRs touching the offset
  tables, weekly, and on demand. Verdicts recorded in
  `KERNEL_COMPATIBILITY.md`.
- `northnarrow-agent --btf-check <btf>`: offline compatibility verdict
  (SUPPORTED / SUPPORTED (degraded) / NOT SUPPORTED) for any kernel BTF;
  optional offsets (the `iov_iter` family behind DNS QNAME decoding)
  degrade the sensor instead of refusing the boot. Lab: third guest
  `ubuntu2204` (kernel 5.15), verified end to end.
- Multi-kernel, level 1: kernel struct offsets are resolved from the
  running kernel's BTF at boot and published to the eBPF programs through
  the `BTF_OFFSETS` map before any hook attaches (compiled-in values are
  only the fallback); `iov_iter` alternative paths (≤ 6.3) and the
  `ITER_UBUF` enumerator resolved by name. Debian 12 / kernel 6.1 now
  runs the full e2e suites (agent 6/6, watchdog 4/4); a field absent on
  the running kernel still refuses the boot (BUG-036, exit 78).
- Lab: second guest Debian 12 (`NN_LAB_DISTRO=debian12`, kernel 6.1) with
  its own disk, port and reports; `docs/operator/KERNEL_COMPATIBILITY.md`
  records the verified matrix. Finding: the agent refuses to start on 6.1
  (20 of 41 compiled-in BTF offsets differ — fail-closed as designed);
  runtime offsets tracked as review entry 27.
- Release workflow on tags `v*`: locked build, release tarball consumed by
  `install.sh` unchanged, CycloneDX SBOM, `SHA256SUMS`, SLSA build
  provenance attestation (`gh attestation verify`); dry run on packaging
  PRs. `deploy/release/mk-tarball.sh` builds the same tree locally.
- `install.sh --upgrade`: in-place upgrade of a running install (stops
  watchdog → agent, drains the LSM programs, replaces, restarts; keys,
  agent_id, audit chain and chain logs preserved). Without the flag the
  script now refuses when the units are active instead of failing halfway
  with `Operation not permitted`.
- `deploy/uninstall.sh` (`--purge`, `--yes`): ordered removal that the
  anti-tamper layer allows; keeps `/etc/northnarrow` and
  `/var/lib/northnarrow` unless purged.
- Lab: `nn-lab.sh upgrade-check` / `uninstall-check`, both in the nightly.
- `docs/operator/INSTALL_UPGRADE_UNINSTALL.md`.

### Fixed
- Lab/test only: `privileged_map_pin` and the watchdog 3-cycle respawn
  e2e evict the agent from PROTECTED_PIDS before signalling it (the
  `task_kill` deny-by-default policy refuses a bare SIGQUIT/SIGKILL);
  two illustrative doctests re-fenced as text.

## [0.0.1] - 2026-10-09

Tag `v0.0.1-tappa9.0`: everything up to Tappa 9.0 plus the 2026-10-08/09
hardening round (PR #145, #155–#170). All High/Medium findings of
`docs/audit/NN_BUG_AUDIT_2026-06-09.md` and
`docs/audit/NN_REVIEW_2026-10-08.md` closed and verified on the QEMU lab
guest (kernel 6.8, BPF-LSM).

### Security / safety
- RAG release gates (golden ≥ 90 %, latency, e2e format) fail fast when
  `target/kb` is missing instead of silently benchmarking the built-in
  seed; the lab ships the corpus and reports 28/30 = 93.3 % on the real
  ATT&CK + Sigma dumps (the earlier 36.7 % was the seed-only artefact).
- `nn-admin rotate-keys add --new-roles` accepts every role keyword the
  agent understands (`canary-manage`, `fim-manage`, `net-read`,
  `triage`, …), not only the legacy five: least-privilege keys for
  canary/FIM operators can now be granted from the CLI instead of
  hand-editing `admin.pub` or granting `all`. The install-bootstrapped
  key's roles (`unlock,audit-read` only) are documented in
  `docs/operator/COMBAT_RECOVERY.md` §1.1.
- An orphan TCP close (no pending flow) is logged at WARN with the
  5-tuple instead of silently dropped at debug.
- The outbound UDP sensor now observes unconnected `sendto()` traffic
  (destination read from `msghdr->msg_name`), rate-limited kernel-side
  to one netflow row per `(pid, destination)` per second. Before, only
  connected UDP sockets produced a row: QUIC-like beacons and raw-UDP
  exfil through an unconnected socket were invisible.
- Boot-time audit self-check: a signed `agent_boot` entry is appended at
  startup; an unwritable audit log is fatal in enforcement mode
  (`NN_AUDIT_ALLOW_UNWRITABLE=1` to override, detect-only warns).
- Posture corroboration ledger is scoped per login session (`loginuid`
  of the owning pid; host-level activity is its own scope): a weak
  ENGAGED-tier signal from one user/container no longer corroborates a
  blunt COMBAT-tier signal from an unrelated one into a host-wide COMBAT.
- Audit Medium round: TCP netflow rows and `flow_id` carry the real
  source address/port (close-time), not `0.0.0.0:0`; the COMBAT
  kill-tree spares host-critical descendants (sshd, watchdog) via the
  ladder guard; the `detections/` chain logs are in PROTECTED_INODES;
  mass-write ignores a session's own `/run/user/<uid>/` writes only;
  `nn-admin detection-set-status` reports a persistence failure (exit
  10) distinctly from "not found" (exit 9).
- `/etc/northnarrow` directory inode is now in PROTECTED_INODES
  (mutation-denied): the config tree can no longer be renamed or removed
  from under the agent by a root process outside PROTECTED_PIDS.
- Canary deploy enforces a path policy (no system trees, no `/run`, no
  NorthNarrow state/config, no `..`, no symlink escape, `O_NOFOLLOW`
  write): a leaked admin key can no longer write root-owned files at
  arbitrary paths through `nn-admin canary deploy`.
- Anti-tamper `task_kill` hook is deny-by-default: every userspace signal
  towards a protected pid is refused (previously only SIGKILL/SIGTERM, so
  `kill -INT/-HUP/-QUIT/-STOP` from root stopped or froze the agent).
  Allowed: signal 0, self-signals, signals between protected pids
  (watchdog ↔ agent) and PID 1 with the armed nonce. The watchdog now
  registers its own pid in PROTECTED_PIDS at boot (design §7.1; before,
  it was protected only if its pidfile pre-dated the agent's start).
- R004 (fileless exec) also matches `/dev/fd/N` (what glibc's `fexecve`
  really passes) and `/memfd:` pseudo-paths; previously a memfd exec on
  Ubuntu 24.04 was undetected.
- File canaries deployed at arbitrary paths trip again on READ: the FIM
  drain's BUG-012 v2 gate now forwards `Opened` events for canary inodes
  (published by the K3 index rebuild) to the rule engine.
- Watchdog respawn v2 (`docs/design/WATCHDOG_RESPAWN_V2_DESIGN.md`): a
  crashed agent is restarted with `systemctl start` under its own unit
  (full ExecStart argv, own cgroup/caps/ProtectHome) instead of as a
  fork-exec child of the watchdog's 64 MiB / 2-cap sandbox. `BindsTo=`
  removed from the watchdog unit; `StartLimitIntervalSec=0` on the agent
  unit. New flags `--respawn-backend {auto,systemd,exec}` and
  `--agent-unit`. Closes `watchdog-respawn-1` and `combat-avail-1`.
- Audit Beta-blockers closed: `abi-modpath-1` (module path sensor now
  keeps 16 components and flags truncation; R018 never auto-kills on an
  unverifiable prefix), `posture-1` (two blunt COMBAT-tier signals in one
  round cap at ENGAGED), `ebpf-lsm-1` (LSM deny-hook attach shortfall is
  fail-closed: the agent refuses to start unless
  `NN_ANTI_TAMPER_ALLOW_DEGRADED=1`). `at-authz-2` was already closed by #142.
  **Wire change:** `ModuleLoadRaw` grows from 312 to 568 bytes (eBPF and
  userland from the same `common` crate — rebuild both).
- `CAP_KILL` added to the agent's `CapabilityBoundingSet`; without it
  KillProcess could only signal root-owned targets. New boot preflight
  (`response/caps_preflight.rs`) refuses to start in enforcement mode when
  `CAP_KILL` is missing and logs any other missing capability.
- `kill_process_tree` refuses PID 0/1 as a root before walking `/proc`
  (PID 0's children are init + kthreadd, i.e. the whole host) and never
  yields PID 1/2 as descendants.
- Quarantine refuses to vault + unlink binaries under system prefixes
  (`/usr/bin`, `/usr/lib`, `/etc`, `/boot`, …) and NorthNarrow's own paths.
- Posture: the corroboration ledger is cleared on every COMBAT release
  path (audit `posture-2`).
- NN-L-NET-005 / NN-L-NET-013 stateful windows evict idle keys (audit
  `catchall-1`, unbounded memory growth on a long-lived agent).

### Fixed
- Agent unit: `/etc/northnarrow` added to `ReadWritePaths` — under
  `ProtectSystem=strict` the installed agent could not append its own
  signed audit log (EROFS) nor bootstrap `agent_id`/`agent.sig.key`.
- Agent unit: `RuntimeDirectoryPreserve=yes` — a respawn-v2 restart no
  longer wipes `/run/northnarrow` (watchdog pidfile, shutdown marker,
  honeypot baits).
- `install.sh` now ships `combat-rules.v4/.v6` from `configs/` (missing
  ruleset = no NetworkIsolator = admin socket silently absent = watchdog
  stuck-recovery restart loop) and lifts `chattr +i` on the state dir
  for upgrades. The agent logs an ERROR when the ruleset is missing.
- CI: `cargo fmt`, `cargo clippy -D warnings` and the `test` job are green
  again; `ade-build` no longer runs out of disk on the hosted runner;
  `ebpf-build` pins `bpf-linker 0.10.3` (0.11 needs a system LLVM 21+).
- Test flake `anti_tamper::network_isolate::release_is_idempotent`
  (ETXTBSY race on the mock `iptables-restore` script).
- Dependencies: `rustls` 0.23.45 (RUSTSEC-2026-0285), `crossbeam-epoch`
  0.9.21 (RUSTSEC-2026-0204).

### Added
- `deploy/lab/nn-lab.sh`: QEMU/KVM Ubuntu 24.04 lab guest (kernel 6.8,
  `lsm=…,bpf`) with sync/build/test-e2e/test-ignored/install/respawn-check
  sub-commands; runs from WSL2 with nested virtualization.
- `cargo audit` CI job, Dependabot (cargo + GitHub Actions), `SECURITY.md`.

## [0.0.1] — 2026-06-10

Tappe 0–9.0 as described in `ROADMAP.md`: eBPF sensors, rule engine,
response executors, local ADE (candle), posture machine, anti-tamper
(BPF-LSM + watchdog), signed admin channel, detection store.
