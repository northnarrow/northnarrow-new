# Known limitations of the alpha

> Checked again for the v0.1.0-alpha tag, for `main` after stage S1, and
> for the v0.1.1-alpha tag (2026-11-27): an item S1 or a later lot changed
> names its lot.

This page is for people who test the NorthNarrow alpha. It lists what we
know does not work yet, or works only in part, so that you can tell a
known limit from a new problem. Each item says what happens and what it
means for you, with the workaround when there is one.

The alpha installs with the `alpha` profile: the agent detects, judges and
records, and it never kills, blocks or quarantines a user's program
([ALPHA_PROFILE.md](ALPHA_PROFILE.md)). In this release a false positive is
a record, not a broken program. The agent's protection of itself stays on.

Something that is not on this page is worth a report:
[ALPHA_TESTER_GUIDE.md](ALPHA_TESTER_GUIDE.md#9-report-what-you-found) says
how.

**The evidence.** Every item ends with where it was shown:

- a test, by its name (`cargo test <name>` in the source tree finds it; a
  name with a dot is a case of the `nn-admin` golden matrix, a path is a
  lab script of the source tree);
- a CHANGELOG entry, by its lot (`lot 359`: the CHANGELOG's "Lot 359"
  entry, shipped next to these guides);
- an internal check: the pre-alpha phased checks are our own lab reports
  on the release candidates, not published. They are cited by name and
  section: Phase 0 (inventory, and its numbered list of residuals),
  Phase 1 (build and supply chain), Phases
  2, 2b and 2c (install, upgrade and uninstall), Phase 3 (self-protection),
  Phases 4 and 4b (detection), Phases 8 and 8b (kernels and verifier).

## Install and upgrade

- **Hosts the installer refuses.** `install.sh` stops before it changes
  anything on a host that is not x86_64, does not run systemd, has no
  kernel BTF, runs a kernel the agent does not support or, when it is to
  start the agent, has the BPF LSM off or bpffs not mounted. Each refusal
  says what to do. *For you:* on Ubuntu, add `bpf` to the kernel's LSM list
  and reboot before you install
  ([KERNEL_COMPATIBILITY.md](KERNEL_COMPATIBILITY.md#enabling-the-bpf-lsm-kernel-command-line)).
  A distribution outside the tested list is named, not refused.
  *Evidence:* `a_host_the_release_cannot_run_on_is_refused_with_what_to_do`;
  `install_sh_refuses_a_host_without_nft_unless_told`; lot 341; internal
  check Phase 2 §4.6.
- **Upgrades that still leave a gap in the LSM hooks.** An `install.sh
  --upgrade` of a release tree hands the old agent's BPF-LSM set over to
  the new agent (INSTALL_UPGRADE_UNINSTALL.md §2.1, "The handover"): no
  instant without our hooks. Three upgrades cannot hand over and keep the
  gap they had — the old set removed before the new agent attaches:
  - **from a release before the handover** (v0.1.1-alpha and older): the
    old agent does not know the request (its package's `prerm` or the
    script's purge path stops it first);
  - **a package upgrade** (`apt`, `dnf`, `rpm -U`) **whose running agent
    cannot hand over** (lot 2.4c hands the others over, §6 of the guide):
    the first package upgrade from v0.1.0-alpha or v0.1.1-alpha — the new
    package's pre-unpack hook finds an agent without the handover and stops
    it before the unpack, as before; the next upgrade hands over —, and a
    configure step the agent does not take as our package's own (another
    package's scriptlet, our hook under `rpm -vv`): the purge path, signed;
  - **a tree without `MANIFEST.sha256`** (a build from source), a tree not
    root's (unpacked by another user, then run with `sudo`) or one the
    running agent refuses (signed): the purge path, said on one line.

  What the handover still trusts (the fix round of #662; the design's
  trust model, "the upgrade's handover", in the repository): the tree's
  `MANIFEST.sha256` is root's and not writable by others but not signed
  with a release key; the proof probes the signal hook only (the other
  hooks are counted attached, not probed); a root outside the window that
  deletes or rewrites `/run/northnarrow/handover.state` makes the upgrade
  wait and roll back with the old set kept (never act on it); the first
  start after a boot has no predecessor to tell a planted pin root from an
  earlier start's, and a leftover without a manifest that verifies keeps
  the canonical root (it cannot be told either). In the handover the new
  watchdog's first write to its witness chain can be refused once by the
  previous version's protection (a predecessor record; the chain goes on).
  Measured in the lab (lot 2.4b, 30/11; a sampler every 100–400 ms of
  `bpftool link show`, and of `/proc/kallsyms` where an enforcing BPF
  guard refuses `bpftool`; "missing" is a program or link of our set
  absent from a sample):

  | upgrade | Ubuntu 22.04, 5.15 | Ubuntu 24.04, 6.8 | AlmaLinux 9, 5.14 |
  |---|---|---|---|
  | before this release: `install.sh --upgrade` (lot 2.4a's measure: none of our programs loaded) | not measured | 2.3 s | 29.9–30.6 s |
  | this release → this release, `install.sh --upgrade` of a release tree (the handover) | no sample missing a link (`bpftool`, 115–137 samples per run, 3 runs; `/proc/kallsyms`, no program missing in 157–224); both sets attached ~4.7 s | the same (`bpftool`, 100–120 samples, 3 runs); both sets ~6.2 s | no sample missing a link (`bpftool`, 13 runs of 68–232 samples, 10 of them under a `bpf()` flood); both sets ~5.0–5.5 s |
  | v0.1.1-alpha → this release (`.deb` / `.rpm`, the old package stops its agent) | below the old set's 32 hooks for 6.2 s, never fewer than 3 | below them for at least 14.2 s, never fewer than 3 | below them for at least 40.2 s (the first readable sample 7.6 s in: the old enforcing guard refuses `bpftool` before), never fewer than 3 |
  | a controlled restart (`nn-admin window-stop --restart`), before this release | 16 links detached for 6.7 s | 10.2 s | not measured |
  | the same, this release | no sample missing a link (545 samples, 3 restarts) | no sample missing a link (383 samples, 3 restarts) | no sample missing a link (313 samples, 4 restarts) |

  Samples `bpftool` could not list whole (a program unloaded while it
  listed them) are not judged and are counted apart: 4 of 549 on 5.15, 29
  of 412 on 6.8 in the restarts above. A sample read from
  `/proc/kallsyms` while many programs unload (the release of the old
  set) can skip names: such samples (one in ~150, the same read counting
  trampolines twice) are not counted as missing. An earlier count of "one
  sample with four links missing" at a restart was the sampler's own:
  `bpftool link show` prints a tracing link without its line end when it
  cannot read the link's program at that instant, and the sampler read one
  link per line — the same links were in that listing.
  *For you:* upgrade from this release on with `install.sh --upgrade` of
  the release tarball, inside a maintenance window for the package path.
  *Evidence:* lot 2.4b lab rounds; `the_upgrade_runs_the_handover_s_steps_in_order`,
  `an_upgrade_names_its_successors_before_the_stop_or_takes_the_purge_path`.
- **A package upgrade interrupted after the agent's stop.** The package's
  configure step stops the old agent, then starts the new one beside the
  old set (lot 2.4c). If that step ends between the two in the same boot,
  the old set stays attached and enforcing (in
  `/sys/fs/bpf/northnarrow-handover`) but **no agent runs** — no
  detection, no response — **until one of two things happens**: the next
  boot, or the operator runs the configure step again. Nothing restarts
  the agent on its own in that boot: the watchdog was stopped with it.
  Since lot 2.4d the configure step run again (`dpkg --configure -a`)
  starts the installed agent first, with or without the key: the old set
  named it the agent's successor before the stop. An rpm has no configure
  step of its own: installing the package again needs the key (it
  completes then); without it the old set keeps enforcing alone until the
  next boot. The new agent takes over the old set, and the
  watchdog starts. Without the key the step then stops before its own
  writes (the package stays unconfigured); with it, it completes. If that
  start does not take over, or the step was ended between the stop and the
  move of the pin root (the set still at the canonical root), it says
  `no agent can start in this boot` and fails: only the next boot brings
  an agent back. Root cannot end the step from outside its window
  (`kill -9`, its scope's `cgroup.kill` and SysRq are refused); a process
  inside the window's tree can — under apt or `dpkg -i`, another
  package's scriptlet of the same dpkg run; under dnf, a dnf plugin.
  The agent resumed by the watchdog with no step run again is planned
  for the trust sprint.
  **A power loss, a crash or a reboot** during a package upgrade: the
  next boot starts the new agent, protected, in every stage — once the
  configure step rewrote the install manifest by that manifest, before it
  (after the unpack — under apt the whole gap between its two `dpkg`
  runs —, after the stop and the move) by the **pending install manifest**
  the pre-unpack hook wrote (lot 2.4d; `binary_integrity:
  verified-pending` in its `agent_boot` entry, and a degradation in
  `nn-admin status` until the configure step runs) — while that pending
  manifest is the one the hook wrote: the running agent puts it in place
  protected, and every later start protects it like the manifest (the next
  bullet); one that does not bind to the manifest in place, or whose
  binaries differ, is refused, named in the signed refusal. A pre-unpack
  hook of an older release, or one whose running agent did not take it
  (`nn-admin window-pending` refused or unknown: said), wrote none: interrupted before the manifest's rewrite,
  that upgrade's boot refuses the new agent (its binaries are not the ones
  the manifest names), and **no agent runs until the configure step runs
  again**, which rewrites the manifest, starts the enabled units and
  checks their health, or fails saying so. After a power loss or a crash
  the previous version's copies are kept until a step passes; a configure
  step that ended after the stop and was run again in the same boot
  removed them, and the way back is then the previous package. Either way
  the package stays unconfigured (the `.rpm` recorded in both versions)
  until the configure step runs again. `install.sh --upgrade` killed or
  powered off between its switch and the manifest's rewrite boots the same
  way (its pending manifest, written before the switch, after the agent's
  stop: no running agent takes it, so it is protected only from the next
  agent's start on, like a fresh install's files).
  *For you:* after a failed or interrupted package upgrade, check
  `systemctl is-active northnarrow-agent`; if it is inactive, run
  `sudo NN_GRANT_KEY=… dpkg --configure -a` (rpm: `rpm -U --replacepkgs
  --oldpackage` of the newer package) — it starts the agent first — and
  check that it ends with the health check passed; if it says `no agent
  can start in this boot`, reboot and run it again — §6 of the guide.
  *Evidence:* lot 2.4c lab rounds (Ubuntu 24.04, AlmaLinux 9: a kill
  from another package's scriptlet after the stop, the power lost at four
  stages — one build packed three times, so those boots found the
  manifest still matching; the fix round's two-build round, CAPABILITY_PROGRAM);
  the two-build rounds of lot 2.4d (CAPABILITY_PROGRAM);
  `a_configure_step_killed_after_the_stop_keeps_the_inodes_until_the_previous_set_goes`,
  `a_configure_step_killed_after_the_stop_starts_the_successor_first_when_run_again`,
  `an_upgrade_interrupted_before_its_configure_step_verifies_against_the_pending_manifest`,
  `an_upgrade_by_the_script_records_its_staged_binaries_as_pending_before_its_switch`,
  `a_refused_pending_manifest_is_named_in_the_signed_refusal`,
  `a_configure_step_after_a_boot_that_refused_the_new_agent_starts_it_or_fails`,
  `an_rpm_reinstall_after_a_power_loss_still_runs_our_hooks`.
- **The package flow trusts the package's files on disk between the
  unpack and the configure step** (lot 2.4c). The configure step names the
  installed binaries as the running agent's successors by the digests of
  `/usr/share/northnarrow/MANIFEST.sha256` — root's file in the package's
  payload, signed by nothing the agent checks (the `.rpm`'s signature
  covers the package file, the `.deb`'s attestation the download) — and
  holds our scriptlet and `install.sh` to that manifest. The running set
  protects the inodes it registered at its start, not the unpacked files:
  under apt, between its two `dpkg` runs (no window is open), any root can
  rewrite the unpacked binaries, `install.sh`, our `postinst` and the
  manifest consistently, and the configure step run with the key then
  trusts them; under `rpm`, `dnf` and `dpkg -i` the code paths are frozen
  while the window is open, but the manifest is data, not frozen: a
  member of the window can rewrite it. The data files the configure step
  installs that the new agent has no built-in copy to judge (the journald
  namespace configuration, the baits, the canary templates) are not
  frozen even in the window (the `.v1` lists and the Debian drop-in are
  judged against built-in copies). A rewritten manifest that names
  nothing of ours, or a failed prepare, takes the purge path (said). Not a
  regression: before lot 2.4c the agent was stopped through the whole
  package upgrade. The fix (the running agent checks the manifest against
  a release signature, or keeps the freeze on our package's paths until
  the configure step's commit) is a later lot's. Since lot 2.4d a role
  binary's entry carries its inode's generation (`FS_IOC_GETVERSION`): a
  new file handed a freed number never takes the agent's or the
  watchdog's role (a kernel whose `inode.i_generation` offset is not
  resolved keeps the device and inode alone — not said at the start; an
  upgrade's handover then refuses its successors, signed, and takes the
  purge path —, and so does a file system with no generation, said in the
  journal at the start, not signed). A protected file's entry is keyed by
  device and inode. On ext4, XFS, Btrfs and F2FS an entry leaves with its
  file when the file system frees it: the kernel reports the file to the
  running agent, which removes the entry. Elsewhere (ZFS included), for a
  symbolic link (the units' enablement links), for the watchdog's witness
  chain, for a file that stops existing without being freed (an unmounted
  file system, a deleted Btrfs subvolume), in a set with no agent (a crash,
  a stop, an upgrade's previous set until its release, about ten seconds),
  for a report the kernel had no room for (counted: `protected_free` among
  the ring losses of `nn-admin status`), and where the kernel refuses that
  clean-up (signed at the start), it lasts until the agent's next start, or
  that set's release: a new file given its number can be refused meanwhile
  (in an upgrade, signed among the previous set's records at its release). So does the
  entry of a file whose generation was changed after its protection
  (`FS_IOC_SETVERSION`, ext4 without `metadata_csum`), and every entry where
  the start could not locate the inode's link count or generation (not said
  at the start). The clean-up matches by generation: on ext4 without
  `metadata_csum`, where root can set a new file's generation, and on XFS
  after 2³² frees of one inode, a new protected file given a destroyed
  one's number and generation can lose its entry to that one's report (said
  in the agent's journal). A second name made for a protected file (a hard link) is
  protected like the first: it cannot be removed outside a window.
  *For you:* check the package's origin before installing (§6.1 of the
  guide), and never leave our package unpacked and unconfigured
  (`dpkg --unpack` alone, an apt run stopped by another package's
  failure): complete it with
  `dpkg --configure -a` at once.
  The **pending install manifest** (lot 2.4d) is what the next boot trusts
  in that gap, and it is not among the files any root can rewrite there:
  the pre-unpack hook hands it to the running agent (`nn-admin
  window-pending`, with the digest of the bytes it wrote), which puts its
  own copy in place, its inode protected before it has a name, and every
  later start registers it like the manifest — outside a window no
  process can write, replace or remove it while an agent runs, so a
  rewrite of the unpacked binaries in that gap makes the next boot refuse
  them (said, signed), not trust them. A member of the window can rewrite
  it, as it can the manifest. An agent or an `nn-admin` of an older
  release cannot take it: the hook then leaves none, and that boot
  refuses the new binaries, as before lot 2.4d. An unpack that fails
  (`abort-upgrade`) removes it. The agent never replaces a name it finds
  at the pending manifest's place (the hook removed the earlier one
  first): a name the hook could not remove — a member's hard link to
  `admin.pub` or `agent.sig.key`, whose names no window removes — is
  refused (said by the hook, signed by the agent), so an adoption never
  drops the protection of what a name points at; such a name stays until
  the operator removes it in one boot with both units masked, and until
  then no pending manifest is put in place. A key file whose entry is gone anyway stays
  refused to every process outside the agent's family, window or not
  (fail closed, `kept_without_entry`); a start that registers one inode
  under two names keeps the union of their protections, so at a start
  the key's read refusal is never narrowed by a link at another name.
  While the agent runs, one registration by path (the copy-on-write
  journal's) can still narrow a key's flags; that is open, for the trust
  sprint. The agent reads
  the staged file and the manifest only when each is one regular file
  with one name, and one adoption runs at a time.
  *Evidence:* lot 2.4c (its fix round: code reading of the review of #674);
  `another_package_s_scriptlet_in_the_same_transaction_names_no_successor`,
  `a_reused_inode_number_never_takes_a_role`,
  `a_package_line_s_scripts_are_judged_by_the_shell_s_descriptor`,
  `deploy/release/mk-packages.sh`; for the pending manifest, the
  fix round of lot 2.4d (the review of #677) and its lab round (CAPABILITY_PROGRAM),
  `the_pending_install_manifest_is_protected_like_the_manifest`,
  `the_running_agent_adopts_a_staged_pending_manifest_protected_before_it_has_a_name`,
  `the_adoption_refuses_what_the_hook_did_not_write`; its fix round 2,
  `a_pending_name_linked_to_a_key_file_is_refused_and_the_key_keeps_its_entry`,
  `the_adoption_reads_only_lone_regular_files`,
  `the_copy_keeps_its_entry_while_a_name_points_at_it`,
  `two_names_of_one_inode_keep_the_union_of_their_flags`,
  `a_key_file_without_its_entry_stays_refused`,
  `the_running_agent_adopts_the_pending_manifest_the_hook_stages`,
  `an_aborted_upgrade_leaves_no_pending_manifest`.
- **A handle by id on a starting agent's own new BPF objects** (lot 2.4d,
  the review of #677). At every start the agent loads its new maps and
  programs before its census registers their ids and arms its BPF guard.
  The previous start's guard stays pinned and enforcing until then, but it
  knows only the previous start's ids; at the first start of a boot there
  is none. A handle by id (`BPF_MAP_GET_FD_BY_ID`,
  `BPF_PROG_GET_FD_BY_ID`) taken on THIS start's new objects between the
  load and the census survives: writes through a handle already held are
  not judged, and nothing looks for foreign holders of the agent's ids, so
  it is neither refused nor signed (an entry put into its map of the
  agent's own binaries before that map is frozen stays there). The
  previous start's pinned objects stay guarded with no gap; at a restart,
  every open of a pin stays guarded with no gap; at the first start of a
  boot, an open of this start's pins before the census is the same
  residual (measured: lot 2.4d's restart case, 20 of 20). The fix —
  register the ids and arm the guard right after the load, check that map
  holds only the census's entries before it is frozen, and look once after
  the census for foreign holders of the agent's ids — is the trust
  sprint's (T.1). *For you:* nothing to do; it needs root at the instant of
  a start.
  *Evidence:* code reading (the review of #677, F2); the S7 case of the
  lab rounds of lot 2.4d (CAPABILITY_PROGRAM).
- **A host with a library preload list.** When `/etc/ld.so.preload` names
  a library that exists (a command logger, another vendor's agent), every
  program on the host loads it, and the agent and the watchdog refuse to
  start with a library the release does not link (`start_self_check`,
  `watchdog_start_refused`; exit 78 and 16). `install.sh` (a fresh
  install, a reinstall, `--upgrade`) reads the list before it changes
  anything and refuses such a host with exit status 5, naming the files;
  a list it cannot read as a regular file is refused the same way. An
  empty list, or one that loads nothing, is noted and the install goes on;
  each start still refuses a library that becomes loadable later.
  `nn-admin host-check` fails such a list (exit 3). The `.deb` and `.rpm`
  do not run this check: on such a host the agent's start is refused.
  *For you:* remove the entry or the file, or test on a host without one.
  *Evidence:* `a_preloaded_library_anywhere_is_foreign`;
  `install_refuses_a_loadable_preload_list_and_notes_an_inert_one`;
  `host_check_fails_a_loadable_preload_list`; lot 374.
- **The upgrade has a short window with partial protection.** During
  `install.sh --upgrade`, for about 6 to 15 seconds, not all of the agent's
  kernel programs are attached, and the watchdog is absent for about 18
  seconds. It happens only inside the signed trusted-installer window the
  upgrade opens with your key, the same kind of window a reboot has.
  *For you:* do not run a test you want recorded while an upgrade runs.
  *Evidence:* internal check Phase 2b §4.3 (sampled every 0.2 s, Ubuntu
  24.04 and Debian 13).
- **An upgrade needs your admin key.** Over running units, `--upgrade`
  refuses to start without `--grant-key` and a key with the
  `trusted-installer` role. The key `install.sh` writes,
  `/root/northnarrow-admin.key`, has that role. *For you:* keep it until
  you uninstall. *Evidence:* `an_upgrade_without_a_key_changes_nothing`.
- **A refused upgrade leaves its window open.** When `install.sh
  --upgrade` stops on a check after it opened the trusted-installer window
  (the host, the drop-ins of the agent's units), nothing is installed, but
  the window stays open until its deadline (300 s), and the whole host with
  it (see "Self-protection against root"). *Workaround:* end it sooner with
  a new grant of the shortest length, `sudo nn-admin
  trusted-installer-grant --key <key> --window-secs 1`. *Evidence:*
  internal check Phase 3b.
- **Tracing tools are refused unless you name them at install.** bpftrace,
  BCC tools and `bpftool feature probe` load kernel tracing programs. The
  agent refuses them under every profile; each refusal is a signed High
  record and raises the posture. *Workaround:* install the tools first,
  then do a fresh install with `install.sh --allow-bpf-tools` (or
  `--allow-bpf-loader <path>`), see [ALPHA_PROFILE.md](ALPHA_PROFILE.md)
  §1.2. A tool installed later needs a signed policy line by hand. Run
  `bpftool feature probe` inside a trusted-installer window. The opt-out
  is wide: see "Self-protection against root" below. *Evidence:*
  `the_bpf_hook_refuses_the_rootkit_grade_types_in_every_mode`; lot 345;
  internal check Phase 8 §4.6 (bpftrace with the opt-out on 5.15 and 7.0).
- **The profile is set at install.** A fresh install is `alpha`. Later runs
  of `install.sh` keep the profile they find, and `--profile` does not
  switch an installed agent. *Workaround:* a signed `profile.local` and a
  restart inside a window ([ALPHA_PROFILE.md](ALPHA_PROFILE.md) §4).
  *Evidence:* `install_on_a_running_host_is_unchanged`;
  `the_start_signs_an_unsigned_downgrade_to_alpha`; lot 341.
- **The installer can still leave a High record.** `sudo ./deploy/install.sh`
  and `sudo ./deploy/uninstall.sh` at a terminal are recorded Low. If the
  agent loses the exec record of the sudo chain (a full event ring under
  load), the run can be recorded High (`R009_RootExecFromUserPath`).
  *For you:* harmless under `alpha`; on an idle host it is worth a report.
  *Evidence:* internal check Phase 2b §4.2 (no High from our own install,
  upgrade or uninstall in 25 fresh installs); internal check Phase 2 §7.

## Uninstall

- **Exit codes.** `uninstall.sh` exits **0** when removed and clean; **3**
  when the agent was wedged (its socket did not answer), so no window could
  open and the rest of the removal runs at the next boot (reboot to
  finish); **4** when it removed the agent but found processes the agent
  had contained (frozen, or moved into its own scopes): they were thawed
  and listed by pid and command, and now run outside any unit. *For you:*
  under `alpha` nothing is contained, so 4 is rare; if you see it, decide
  for each listed process whether to keep or kill it
  ([INSTALL_UPGRADE_UNINSTALL.md](INSTALL_UPGRADE_UNINSTALL.md) §3).
  *Evidence:* `uninstall_help_lists_every_exit_code`; internal check Phase
  2b §4.4.
- **Two kernel modules stay loaded until the next reboot.** After
  `uninstall.sh --purge`, `nf_tables` (with `nfnetlink` and `libcrc32c`
  where nothing else had loaded them) and, on Ubuntu 26.04, `unix_diag`
  stay loaded. The kernel loaded them on demand for the agent; unloading
  one the host's firewall or a container runtime uses would break it. A
  reboot clears them. *Evidence:* lot 350; internal check Phase 2 §4.2.
- **The host's own logs keep the agent's lines.** systemd's lines about the
  units stay in the system journal (and in `/var/log/syslog` where rsyslog
  runs). `--purge` removes only the agent's own journal namespace.
  *Evidence:* internal check Phase 2 §4.2.
- **Without `--purge`, keys and evidence stay.** By design: the admin key,
  the signed audit chain and the records stay for a later reinstall. The
  summary names every private key left on the host; `--purge` removes them
  all. *Evidence:* `uninstall_names_every_private_key_it_leaves`.

## Packages and supply chain

- **The `.rpm` is tested on AlmaLinux 9 only.** Since lot 1.10 the lab
  checks it on AlmaLinux 9.9 (SELinux enforcing): the alpha's signed
  package installed with dnf's signature check, a build of `main` put over
  it in place, a cold boot, the removal and the purge, with nothing left
  and no SELinux denial; the stage round's package check passed 30 of 30
  steps. Fedora, Rocky and RHEL itself, an upgrade between two released
  versions and `gh attestation verify` on that host were not tried. The
  `.deb` (Ubuntu 24.04, Debian 13) and the tarball were tested before the
  alpha. *For you:* on another RPM distribution, please report what you
  see, even when it works. *Evidence:* lot 1.10;
  `deploy/lab/pkg/release-rpm-check.sh`; `deploy/lab/pkg/pkg-check.sh`;
  the stage round,
  <https://github.com/northnarrow/northnarrow-new/blob/main/docs/validation/results/stage-s1-2026-11-26.md>; internal check Phase
  2b §4.5 (the Debian package).
- **The SBOMs do not cover the eBPF object.** The release has three
  CycloneDX SBOMs: the agent (which covers `nn-admin` too), the watchdog
  and the scanner. The eBPF object built into the agent is a separate crate
  with its own dependencies (`aya-ebpf` among them), and none of the three
  lists them. *Workaround:* they are pinned in that crate's own lock file,
  `agent-ebpf/Cargo.lock`, in the source tree at the release tag.
  *Evidence:* lot 354; internal check Phase 1 §4.3.
- **`gh attestation verify` needs gh 2.49 or newer.** Ubuntu 24.04 ships
  gh 2.45, which has no `gh attestation` command. *Workaround:* keep
  `SHA256SUMS` and `SHA256SUMS.asc` next to the tarball: `install.sh` then
  checks the signed checksums with `gpgv` and installs with no flag
  ([INSTALL_UPGRADE_UNINSTALL.md](INSTALL_UPGRADE_UNINSTALL.md) §5).
  *Evidence:* `a_release_signed_by_the_release_key_installs_and_a_bad_signature_never_does`;
  lot 354.
- **The release's provenance is proven only from the first tag.** The
  build-provenance attestation and the real `SHA256SUMS.asc` are produced
  by the tagged release; the release candidates were checked on CI builds
  of the same tree, which carry neither. *For you:* before the tag, read
  [ALPHA_TESTER_GUIDE.md](ALPHA_TESTER_GUIDE.md#before-the-release-exists)
  for what you can and cannot verify. *Evidence:* internal check Phase
  2c §7; internal check Phase 1 §7.
- **One architecture.** x86_64 only: no ARM64. *Evidence:* internal check
  Phase 0 §4.1.
- **The tarball is not byte-reproducible.** A rebuild gives a different
  file, because file times are kept on purpose (a staleness check needs
  them). The build-provenance attestation is the integrity anchor instead.
  *Evidence:* internal check Phase 1 §4.1 (the same sections, paths
  differ).

## Signed evidence

- **The signing is not forward-secure.** Every record is signed with one
  key that lives on the host for the agent's whole life. A root user who
  steals that key can rewrite the chains' past, not only add new rows: a
  history written again from its first row verifies as the original did.
  Only a head kept elsewhere (the beats an off-host verifier fetched, an
  export already sent) tells the two apart. *For you:* to keep evidence a
  compromised host cannot rewrite, export it or let an off-host verifier
  fetch the heartbeat ([EXPORT.md](EXPORT.md), [HEARTBEAT.md](HEARTBEAT.md)).
  Forward-secure signing is future work. *Evidence:*
  `a_history_rewritten_with_the_agent_key_verifies_only_a_kept_head_tells`.
- **A signature proves the key, not the host.** The agent keeps its
  signing key from readers while it runs. Before it runs, the key is a
  file root can read — at every boot, not only at the install: any root
  code that starts before the agent (a systemd generator, an
  `ExecStartPre=` of a drop-in, an initramfs hook) can read it, and a
  generator that only reads it leaves no record. A root who obtains it can
  write lines that verify, and forge the heartbeat. Hardware attestation
  or a key sealed off the host's files (a TPM, the kernel keyring) is
  future work
  ([HEARTBEAT.md](HEARTBEAT.md#what-it-does-not-prove)). *Evidence:* the
  same test; internal check Phase 3 §7.2 (residual R016, of the design).
- **The evidence lives on the host.** A root who stops the agent inside a
  window, or reads the disk from another system, can remove or roll back
  its files. Verification shows a cut chain only against a head you kept
  elsewhere ([EVIDENCE_CHAINS.md](EVIDENCE_CHAINS.md)). *Workaround:*
  forward the agent's journal off the host, or turn on the export.
  *Evidence:* `forged_tail_then_cut_while_down_is_not_found_at_boot`.
- **A flood of records can push older ones off the host.** Each log keeps
  a fixed number of archives of a fixed size, whatever their age. Records
  arriving faster than that budget — a flood, an unprivileged user's
  included — remove the oldest archives from the host. Each removal is
  signed in the log's manifest, and an archive removed less than a day
  after it was sealed is a signed degradation in `nn-admin status`
  (`chain_early_eviction`), but its records are gone from the host.
  *For you:* turn on the export to keep a copy off the host
  ([EXPORT.md](EXPORT.md)). *Evidence:* `an_archive_evicted_young_is_said`;
  lot 370.
- **A held integrity finding ends at the operator's acknowledgement.** A
  cut or rewritten chain stays in `nn-admin status` (an `integrity:`
  degradation, the trust level at most L2) until `nn-admin integrity
  acknowledge` covers its row; a configuration or host finding until its
  check no longer finds it ([EVIDENCE_CHAINS.md](EVIDENCE_CHAINS.md#what-nn-admin-status-holds)).
  A death of the agent or the watchdog (a crash, an OOM, a kill) and an
  attack-class event (a refused shutdown marker, the admin socket removed)
  are held until acknowledged as well, across a host reboot. The
  watchdog's own clean stop in the host's shutdown, inside a signed window
  or during the agent's stop is a note, not a death, and a worker ended by
  the stop's SIGTERM then is no degradation (lot 388); a restart of
  the watchdog alone inside a window that the agent's 30 s round sees only
  once its successor runs is still held as one (the safe side: acknowledge
  it). A witness row
  of a key no live watchdog vouches for (a watchdog that lived less than
  one 30 s round) is held by its declared kind: a vacancy until
  acknowledged, a bookkeeping row while found. An admin key left on the
  host, strict overcommit, the operator's signed sysctl opt-out and a stall of the agent's loop
  (`agent_stalled`: a paused machine, or the agent's own memory throttling
  under `MemoryHigh`) are advisories: listed, not degradations. Events the
  agent lost are counted apart (since its start) and make `sensors` DEGRADED.
  The acknowledgement takes a key with `triage` or `config-manage`: a
  holder of such a key can clear the status, not the evidence (the rows,
  its own signed row, `chain verify`). A drift of the integrity round that
  ends and comes back is signed again with its count; until that next
  signed row, `status` may show it as ended. Past 16 findings the others
  are counted, each with its row; the status names the newest held row
  and the command, and an acknowledgement through a row ends every finding
  at or before it (lot 384). Past 1024 counted entries of one class, the
  two oldest are kept as one under the newer row: an acknowledgement
  through an earlier row leaves both held; the one the status names covers
  them. *Evidence:*
  `f3c_1_the_acknowledgement_through_the_named_row_ends_the_rows_counted_past_the_cap`;
  `a_watchdog_stopped_with_the_host_is_a_note_and_one_killed_is_a_held_death`;
  `a_worker_the_stop_s_sigterm_ends_in_a_stop_is_no_degradation`;
  `past_max_counted_the_oldest_entries_merge_under_the_newer_row`;
  `sock.status-key.integrity-counted-only`;
  `a_cut_chain_is_held_across_a_restart_until_a_signed_acknowledgement`;
  `a_row_not_signed_by_the_log_s_key_ends_no_hold`;
  `an_agent_or_watchdog_death_is_held_until_acknowledged`;
  `an_unauthorized_overlay_is_held_in_the_status_until_acknowledged`;
  `benign_states_are_advisories_not_degradations`;
  `an_attack_class_event_is_held_across_a_reboot_until_acknowledged`;
  `a_restart_of_both_units_holds_no_witness_row`; lot 379.
- **`nn-admin chain verify` with no chains says OK.** On a state directory
  that holds no chain (a purged host, a wrong `--state-dir`), it prints
  `OK` with 0 rows for each chain and exits 0. *For you:* read the row
  counts, not only `OK`. *Evidence:* `chain.no-audit-log`; internal check
  Phase 0 §5 (F0-3).
- **The heartbeat verifier and pre-release versions.** The off-host
  verifier (`nn-admin heartbeat watch`) says `DEGRADED`, "the sensor
  contract changed backwards", when it cannot tell that the agent's or the
  kernel's version is newer than the last one it saw: a pre-release tag
  such as this alpha's, a kernel of another flavour. *For you:* read the
  version it names; after an upgrade you made, it is not a downgrade.
  *Evidence:* `a_contract_going_backwards_is_degraded`;
  `docs/operator/SENSOR_CONTRACT.md` (§5).
- **A clock set back can hide rows from a `--since` read.** After the
  host's clock went back across a rotation of a log, a read with `--since`
  (`fim report`, `net flows`, `net listeners`, `canary list`) can leave out
  rows of the older archives without saying `truncated`; `nn-admin chain
  verify` and the files still hold them
  ([EVIDENCE_CHAINS.md](EVIDENCE_CHAINS.md)). *Evidence:*
  `a_head_before_since_with_an_older_archive_still_stops`; lot 319.
- **A read verb's answer during a rotation.** `fim report`, `net flows`,
  `net listeners` and `canary list` read a log's active file and its
  archives one after the other, with no snapshot of the set: an answer
  read while the agent rotates that log can leave out, or repeat, the rows
  of the archive rotated in between, and not say so. `nn-admin chain
  verify` reads a set that rotated during its pass again, and the files
  hold every row. *For you:* ask again; for the complete record, use
  `nn-admin chain verify` and the files
  ([EVIDENCE_CHAINS.md](EVIDENCE_CHAINS.md)). *Evidence:*
  `a_rotation_during_the_verify_is_not_a_shorter_chain` (the same race, on
  the verifier).
- **Under a flood, a refused operation can reach the chain as part of a
  summary (lot M15).** When the event bus's tamper queue cannot take a
  refusal, the refusal is named in a signed `event_bus_refusals` row per
  actor, object and hook, with its count and first and last time — not
  judged on its own, and not an `NN-L-AT-001` record. A row keeps its keys
  first come, for its interval (about a second while refusals are dropped,
  else 10 s): at most 128 (actor, object, hook) keys, 8 per actor group
  (uid and `comm`, which root changes freely: 16 groups fill them); then
  128 (object, hook) keys with only the first and last actor (root fills
  them too, for instance with signals: the "object" is the signal and the
  protected process); past those, per hook only, where another actor's
  refusal on another object is counted but its actor and object are named
  only if it was the hook's first or last of the row. *For you:*
  `event_bus_drop` and `TelemetryLoss` still say that a flood was on; read
  the `event_bus_refusals` rows for who tried what. *Evidence:*
  `every_refusal_not_queued_is_signed_by_actor_object_and_hook`,
  `past_every_bound_the_summary_is_bounded_and_counts_all`.
- **A refusal the kernel did not record is only counted (lot M15).** The
  kernel records at most 50 refused attempts a second per CPU, a budget
  shared by every process on that CPU, in a ring of bounded size. A root
  flood of refusals on every CPU spends that budget (it costs little and
  needs no stall), and another process's refusal on any CPU is then not
  recorded at all: the deny holds, but only its count is signed
  (`ringbuf_drop`, stage 1 or 2 of the loss stages, past the threshold
  `TelemetryLoss`), never who or what. What lot M15 guarantees starts at
  user space: a refusal the bus receives is never lost silently. *For
  you:* a `TelemetryLoss` with the attempt budget's or the ring's drops
  during a tamper attempt means attempts may be missing from the chain.
  *Evidence:* `attempt_denials_over_budget_are_a_security_loss`,
  `the_stages_split_the_kernel_s_drops_and_name_the_rest`.
- **A refusal held past the record budget can be counted, not named.**
  Past NN-L-AT-001's record budget of a uid, a held refusal is a sample of
  the signed `detections_held` row, by its hook and object, with at most 8
  samples per (rule, uid) in a row; past them, the refusals of that uid are
  counted only. *Evidence:* `a_held_refusal_is_named_by_its_hook_and_object`.
- **An actor in the refusals' row has no start time.** It is its uid,
  `comm` and pid: two processes with the same pid (reused by chance, or
  chosen by root with `clone3` and `set_tid`), uid, `comm`, hook and object
  within one row are one key — the count is right, the two identities are
  not separable. *Evidence:*
  `a_refusal_not_queued_is_named_by_actor_object_and_hook` (the key).
- **A few refusals are counted, not named, at the edges.** Those a pump
  had read when the bus closed at the stop are counted in the signed stop
  row, not named. An agent that crashes loses at most about a second of
  the names of the refusals dropped (the capped ones: up to the 10 s
  sample); the drops themselves are signed within a second. A row whose
  append fails is lost, its refusals still counted in the drop rows.
  *Evidence:* `the_stop_counts_and_signs_what_is_still_queued`,
  `the_refusals_dropped_are_named_with_p0_s_drop_row`.

## Self-protection against root

The agent is **hardened against root, not root-proof.** Outside a signed
trusted-installer window, its kernel hooks refuse root's attempts to stop,
blind, freeze, trace or change it, and the refusals are signed
`NN-L-AT-001_AntiTamperDenial` records (rate-limited, repeats coalesced).
Some things cannot be refused
without breaking the system: for those the agent records what happened,
most within one integrity round (about 30 seconds). Below is what stays
open for the alpha, and the record it leaves. The full analysis is in the
[trust model](https://github.com/northnarrow/northnarrow-new/blob/main/docs/design/ANTITAMPER_TRUST_MODEL.md).
*For you, for this whole section:* treat any of these records that you did
not cause as an incident.

- **A trusted-installer window opens the whole tree, or the whole host.**
  `install.sh`, `uninstall.sh`, the package hooks and `nn-admin
  window-run` open a window for one process tree: while it is open, that
  tree (not every root process) may stop the agent, load kernel modules
  or BPF programs and change the agent's files. The window is host-wide,
  open to every root process, only for `nn-admin trusted-installer-grant`
  (deprecated) and for an upgrade run by a `v0.1.1-alpha` agent. A BPF
  program loaded in the window that would be refused outside it is
  recorded High at its load (`bpf_held_load`). After the window it cannot
  be run or attached again, but what was attached inside the window keeps
  running, and each such program still loaded is recorded High. *For you:*
  keep windows short, and open one only when you need it. *Evidence:*
  `a_window_s_forbidden_load_is_signed_at_its_load`;
  `a_held_program_is_refused_at_every_run_and_attach`;
  `a_held_program_still_loaded_after_its_window_is_signed_once`; lot 356;
  internal check Phase 3 §7.1.
- **A few routes root prepares before a window still reach the frozen
  system code during it.** While a window per process tree is open, the
  system's code is frozen against every root process outside the tree, by
  its path and, where the path cannot tell, by its inode (lot 2.8e): a file
  handle or an `O_PATH` descriptor reopened, a hard link made before the
  window (found by the census before the grant takes effect), a new
  writable shared mapping, an unmount or a stack on a mount that covers
  the code are refused and signed — and, since the re-check of lot 2.8e,
  an unmount that would take a mount the frozen code lies on in PID 1's
  namespace (the mount itself; the mount at its place under a mount in a
  peer group, which the kernel's propagation of an unmount reaches with
  no check of its own; one below a lazy unmount), and a change of a
  mount's peer group (`MOVE_MOUNT_SET_GROUP`) that would join the
  members' mounts; a mount covering a frozen or checked
  directory, an overlay writing to one, a writable shared mapping of the
  code (the kernel's own count of each frozen file), or a frozen directory
  replaced while the window is armed refuses the window itself. Not yet
  refused, and not recorded: a descriptor opened for writing before the
  window through an overlay or a FUSE passthrough file whose file
  underneath is a hard link of the code, mapped shared inside the window
  (the kernel shows the hook the overlay's file); a shared writable
  mapping whose own `mmap` call was past the kernel's last check of it when
  the window was armed (the call's own work, under its process's memory
  lock: microseconds, or the time it takes to unmap a large range it
  replaces); on kernels before 6.5 (Ubuntu 22.04's 5.15, the el9 5.14), a
  page of the code pinned for a device's writes before the window (RDMA,
  `io_uring` registered buffers), which no mapping count shows; a change by
  `ioctl` (a reflink or a range dedupe into a descriptor opened before the
  window), by the block device or a loop device's direct I/O; a rename,
  removal or cover of a directory the freeze does not name below `/usr`,
  `/opt` or `/boot` (their code is frozen file by file), or a file system
  mounted below one (`/boot/efi`, a separate `/opt`: neither frozen nor
  counted); a change of a mount's attributes (`mount_setattr`); the package
  database, which the pre-window check trusts, prepared with the files; a
  mount whose own kernel check ran before the window was armed and that
  the kernel attaches while it is open (a bind whose source's lookup is
  held across the grant: neither judged nor seen — backlog: refuse the
  grant while a process outside the tree is inside a mount call); among
  what the tools that rebuild the boot image and the boot menu read inside
  a window (their own configuration is frozen since lot 2.8g), the files
  of `/etc/default` other than grub's that some initramfs hooks source
  and system daemons write outside any package operation (`keyboard`,
  `console-setup`, `locale`; those only their own packages write —
  `mdadm`, `intel-microcode`, `amd64-microcode` — are frozen since the fix
  round of lot 2.8g), the console and locale settings `localed` writes
  (`/etc/vconsole.conf`, `/etc/locale.conf`, which dracut's i18n module
  reads: freezing them would refuse `localectl` during someone's window),
  tuned's boot command line (`/etc/tuned/bootcmdline`, which its
  kernel-install plugin reads: the tuned daemon writes it), dkms's configuration
  and the module sources it
  builds from (`/etc/dkms`, `/usr/src`), and the module loader's
  configuration (`/etc/modprobe.d`, `/run/modprobe.d`, copied into the
  image, read by a member's `modprobe`) — not frozen, so a change of them
  outside the tree during a window runs when a member rebuilds the boot
  image (a kernel upgrade), and a `modprobe` a maintainer script runs
  carries out the `install` lines of the module loader's configuration at
  once; likewise the hook directories of other
  packages' tools a maintainer script runs (`/etc/ca-certificates/update.d`,
  run by `update-ca-certificates`: the lab's inventory of what members run
  and read covers the boot chain's upgrade, needrestart, EL's SELinux
  policy, and `su`, `runuser` and `systemd-tmpfiles` as maintainer scripts
  run them; it judges what members run and what their shells, Perl and
  Python read, and only lists what their other programs read), and what
  members read as data: the system's own databases
  (accounts, hosts, locale aliases, the machine id; the name service's
  configuration, `/etc/nsswitch.conf`, which names the modules every
  program that resolves an account loads, is frozen since lot 2.8g's
  second re-check, with what it resolves to on EL —
  `/etc/authselect/nsswitch.conf` — and authselect's own input,
  `user-nsswitch.conf`), the
  SELinux policy store (`semanage` and `setsebool -P` write it), the
  package managers' sources, preferences, keys, trust store and settings
  (`/etc/apt/sources.list*`, `preferences.d`, `trusted.gpg.d`, `keyrings`,
  `/etc/yum.repos.d`, `/etc/dnf/vars`, `protected.d`, `/etc/pki/ca-trust`,
  `/etc/pki/rpm-gpg`), which choose what a later operation of the same
  window fetches under the package manager's own signature checks, and
  what the boot image only copies (`/etc/crypttab` and its key scripts,
  `/etc/fstab`, udev's rules: the image in `/boot` is not frozen), and
  the copy of each scriptlet `rpm` writes to a temporary file of
  `/var/tmp` just before its shell reads it (a member's temporary file in
  a directory every process writes: dpkg's maintainer scripts, extracted
  to `/var/lib/dpkg/tmp.ci`, are frozen); likewise, beyond what is frozen,
  the configuration a program a member runs reads and that can make it
  load or run code — frozen (since the re-check of lot 2.8g's fix round)
  are what the package operations the lab inventoried use: the boot
  chain's tools', the package managers' hooks and plugins, the loader's,
  PID 1's, the interpreters' start-up, debconf's, ucf's, needrestart's,
  OpenSSL's and the crypto policies, the SELinux scriptlets', systemd-tmpfiles'
  (`/etc/tmpfiles.d`, `/run/tmpfiles.d`), the PAM stacks `su` and
  `runuser` (and their `-l` variants) load with what they include,
  `pam_env`'s files, the settings that give their command its `PATH`, a
  login shell's system start-up (`/etc/profile`, `/etc/profile.d`, EL's
  `/etc/bashrc`) and sudo's plugins (`/etc/sudo.conf`); not frozen:
  p11-kit's module configuration (`/etc/pkcs11/modules`,
  `/usr/share/p11-kit/modules`, read by `trust` in EL's `update-ca-trust`),
  Kerberos' plugin configuration (`/etc/krb5.conf`, `krb5.conf.d`), sudo's
  policy and its own PAM stack (`sudoers`, `sudoers.d`, `/etc/pam.d/sudo`
  and `sudo-i`, Debian's `common-session-noninteractive`), the PAM stacks
  of the other services a member may run (`passwd`, `chpasswd`, `chsh`,
  `chfn`, `newusers`; what they include is frozen), the accounts
  database (an account's shell, which `su` and `runuser` start), the
  start-up files in an account's own home a login shell sources (root's
  `.profile`, `.bash_profile`, `.bashrc` among them), the locale file
  `pam_env` reads for `su` on Debian and Ubuntu (`/etc/default/locale`, a
  link to `/etc/locale.conf`: `localed` writes it), and that of any other
  program a member runs; what was in the boot chain's frozen directories
  before the window (a file root put there, as a custom grub entry or a
  cloud image's drop-in, or an executable in a hook directory) is frozen
  as it was, never compared with the package database (file integrity monitoring's job), and so is
  what a mount laid before the window shows; a symbolic link judged at the
  grant (lot 2.8g) that ends at code below `/usr`, `/etc`, `/opt` or
  `/boot` through directories the freeze does not name holds by that code
  and, since the fix round of lot 2.8g, by those directories held against
  a rename for the window (at most 16; past that the window is refused,
  named) — one of them a member replaces inside the window is not held
  again; one that masks with `/dev/null` by the device node (checked to be
  the null device at the grant); a link in a frozen subtree the check does
  not read (`/usr/local/bin`, `/etc/alternatives`' targets other than the
  frozen places, `/etc/profile.d`, where Lmod and environment-modules
  link their shell code below `/usr/share`) is never judged: what it names is frozen only if it is
  code below a prefix of code — so Lmod's and environment-modules' shell
  files below `/usr/share` (`/usr/share/lmod`, `/usr/share/Modules`),
  which a login shell sources through those links, are not frozen: a
  change of them by a process outside the tree during a window runs in a
  member's login shell (`su -l`, `runuser -l`); likewise not frozen: the
  kernel settings files `sysctl --system` and `systemd-sysctl` apply
  (`/etc/sysctl.conf`, `/etc/sysctl.d`, `/run/sysctl.d`,
  `/usr/lib/sysctl.d`), whose settings can name a program the kernel runs
  (`kernel.core_pattern`'s pipe, `kernel.modprobe`) — an outsider's change
  of them during a window takes effect when a member applies them (procps'
  and systemd's maintainer scripts do); and the shell libraries outside
  the frozen directories that the maintainer scripts of packages the lab
  did not exercise source (a package's own helper below `/usr/share/<package>`
  that its `postinst` sources, as a class: what the lab's inventory of the
  members' reads saw is frozen or declared here); on a file system whose inode generation
  the agent does not read (any other than ext4, XFS, Btrfs and F2FS:
  tmpfs, whose numbers come from a counter, a FAT `/boot/efi`, ZFS) the
  freeze's marks are by inode number, as before, so a number such a file
  system frees inside the window and hands to an outsider's new object
  carries the old mark (ZFS reuses its object numbers: on a ZFS root,
  Ubuntu's or Proxmox's, such an object's change by a process outside the
  tree can be refused, signed); a mount the freeze
  holds that a member itself unmounts inside the window frees its id for
  the rest of the window; a lazy unmount, in a mount namespace the mount guard does
  not judge, of a tree of more mounts than the kernel's check reads (32),
  or nested deeper than it reads (8 levels), whose first mounts are
  private — what lies past them is not read (the mount guard's own rule,
  which lets a container runtime's old root through), so a mount of PID
  1's namespace that the frozen code lies on, reached from there by
  propagation, can be taken with no refusal and no record.
  While a window is open, a file opened through its handle (other than
  `O_PATH`) by a process outside the tree is refused and signed High; a
  cgroup's (systemd opens its directories that way) is let through, as it
  holds no code (lot 2.8f); on the file system that holds the system code, the kernel NFS
  server's write through a cold handle to a root-owned file of a
  `no_root_squash` export is refused too (signed as an impairment). A host
  whose `/usr` is merged by `systemd-sysext` (an overlay) cannot open a
  window while it is merged: the census refuses; so does a host whose
  system code has more than 65,536 frozen files with other names (an
  all-hard-linked `/usr`, as an ostree deployment's), named. A regular
  file a member of the tree renames or links into the frozen code from a
  place that is not frozen whole (a temporary renamed into place:
  ldconfig's cache, a `sed -i` of a file in `/etc`), or makes code where
  it is (its execute bit, its owner), is frozen by its inode for the rest
  of the window, every other name of it with it (lot 2.8g's second
  re-check): a write through a second name or a descriptor an outsider
  took before is refused, signed. The member's change itself is refused,
  signed as an impairment (`freeze_move`, the member named, never COMBAT
  on its own), while any process maps the file shared and writable, or
  when the table of those marks (shared with the census, 65,536) is full,
  or where the kernel check cannot read the file's inode (never seen: the
  kernel asks these hooks of a name that has one): the package operation
  is run again once the mapping's holder has ended. Since lot 2.8g's third
  re-check the record names the operation refused (a rename, a hard link,
  a change of mode or owner) and the file's device and inode, and the
  window's record (`NN-L-AT-002`, `member_refused`) names the place the
  file was being put. A package manager's temporary of a frozen name —
  dpkg's `<name>.dpkg-new` (a configuration file between its package's
  unpack and its configure, a file being unpacked) and `<name>.dpkg-tmp`,
  rpm's `<name>;<transaction id>` — is judged as the frozen name itself
  while the window is open, and one of a name of code below a prefix of
  code (`hook.py.dpkg-new`) as code: a change of it by a process outside
  the tree is refused, signed (the window's record names the frozen name
  through the temporary); the tree's own work on it is let through.
  Not closed: a temporary with any other name — `sed -i`'s, an editor's,
  another tool's, or one whose name is longer than the 40 bytes the check
  reads — that a process outside the tree writes before a member renames
  it into the frozen code: what it wrote becomes the frozen file's content
  (the move marks the file from then on, not what was written before),
  and so does an outsider's write to a temporary of an executable whose
  name is not code below a prefix of code, before the member sets its
  mode; a directory a member renames into the frozen code is frozen
  at its new place, but a second name an outsider made before of a file
  inside it is not marked; and a shared writable mapping whose kernel
  check ran before the member's change and that the kernel records just
  after it (a window of microseconds, as for the census) keeps writing the
  file. A layout
  that mounts
  below the code refuses every window as a cover (WSL2's `/usr/lib/wsl`, a
  live system's `/usr/lib/live/mount`, an NFS `/usr/local/bin`), and so
  does, while it is mounted, an overlay whose upper directory the mount
  table gives as a relative path (container runtimes do for images with
  very many layers). While a window is open, a few things benign work can
  do are refused too, signed as an impairment (never COMBAT on their
  own): a lazy unmount or a move of a copy of `/` by a process outside the
  tree (a backup's or a chroot helper's), a lazy unmount in PID 1's mount
  namespace of a tree of more than 32 mounts, and a shared writable
  mapping, by a process outside the tree, of a file opened for writing
  whose second check the kernel cannot record (no memory for the thread's
  own record, or 32,768 mapping calls already between their two checks:
  the bound below), and, before Linux 6.2 on a fully preemptible kernel,
  any mapping call (`mmap`, `shmat`, `remap_file_pages`, in 64-bit, x32 or
  32-bit form; an anonymous mapping's too) by such a process that comes
  while the kernel's lock of per-thread BPF storage is held on its CPU
  (its second check cannot be read back). Outside a window such a mapping is never refused: it is
  counted, and the next window's grant is refused, naming the count and
  its causes (asked again, the window opens when no other was lost); one
  whose mapping call is still under way after that refusal, and completes
  after the next grant's check of the frozen code, is not seen. Root can
  make that refusal at will where the kernel has fault injection (a record
  failed on purpose): it costs one refused grant, named, never a mapping
  let through unjudged. The record a mapping call keeps for its second
  check is made only for a file on a device that holds the frozen code (a
  file of a FUSE file system, of `/dev/shm`, of a tmpfs `/tmp` or of
  `/run/user` is never recorded: the freeze has nothing to judge there)
  and lives only until that check, or the call's end whatever its
  outcome; at most 32,768 live at once, so idle threads hold none and the
  agent's memory cgroup pays 16 MiB at most, whatever the number of
  threads; past that bound a mapping is treated as one whose record the
  kernel could not make (above). Since lot 2.8i the callers whose uid is
  not 0 (outside the agent and a window's tree) share at most 28,672 of
  those records; the other 4,096 are root's (the package managers', the
  installer's, journald's). Past that share an unprivileged caller's
  shared writable mapping of a file opened for writing, on a file system
  that holds part of what the window freezes (`/var/tmp` lies on one in
  every layout, and so does a `/tmp` that is not a tmpfs), fails on its
  own (`EAGAIN`), signed as an impairment, and nothing is counted: a
  local user who keeps many mapping calls in flight at once no longer
  delays the trusted-installer window, your package operations or a
  failed upgrade's rollback (calls still held at an upgrade's handover
  are counted there once, as below: the rollback asks once more and its
  window opens). Nor does a process whose memory map such a call holds
  stall the agent (lot 2.8i): the agent's start reads each running
  process's command line within half a second (one not read: the process
  is known by its image), and where reading a process's mappings waits on
  that lock, an upgrade's check of the new binaries names such a process
  unread — the handover is refused, signed, and the upgrade goes on
  without it (a gap until the new agent attaches, as for any refused
  handover). What does not hold: while one user keeps the
  share full, the other unprivileged users' shared writable mappings of
  files on those file systems fail the same way (a database's
  shared-memory file in a home directory on the root file system); and a
  process of uid 0 (a container's root without a user namespace too) can
  still keep enough calls in flight to delay the window, as before (root
  can stop the package manager anyway). What holds: no mapping is let
  through unjudged; each refusal is signed and names its cause; the files
  never recorded (above) take no part of the bound; and once those calls
  end, a grant asked again opens (as above). *For you:* on such a refusal,
  find the process holding an unusual number of threads (`ps -eo
  pid,user,nlwp,comm --sort=-nlwp | head`), end it, and ask again; a
  rollback stopped at exit 4 is finished as `INSTALL_UPGRADE_UNINSTALL.md`
  §2 says. Status naming the largest holders is planned. A call's end can be skipped — before Linux
  6.2 while the same lock is held on its CPU, and on any kernel that can
  preempt a BPF program (fully preemptible or real-time; lazy preemption
  not verified) while another run of the same end program is preempted
  on that CPU (the fexit trampoline's guard against recursion, kept on
  every kernel) — and then keeps the record until the thread's next
  mapping call or its exit (within the bound). The records survive an
  agent restart (pinned). At an upgrade's handover the new agent counts
  as lost only its predecessor's mapping calls still between their two
  checks after a wait of at most a second (a record a skipped end kept
  on an idle thread counts too) and the losses its predecessor had not
  answered: then the next grant — your next package operation, or a
  failed upgrade's rollback, which asks once more — is refused once,
  named; none, nothing is counted. An upgrade from v0.1.1-alpha counts
  nothing (its agent records no mapping call); a predecessor's set the
  new agent cannot read counts one. Each count is signed in the handover
  record (`mapping_intents`). Before Linux 6.0 a livepatch (kpatch,
  Canonical Livepatch) of `vm_mmap_pgoff`, `vm_mmap`, `do_shmat` or a
  `remap_file_pages` entry cannot apply while the agent's ends are
  attached there (ftrace takes either a patch or a BPF trampoline on one
  function), and an agent started after such a patch cannot attach that
  end: tree windows are refused, signed at its start (not measured in
  the lab). An unmount, in a
  mount namespace whose mounts are peers of PID 1's (`unshare -m
  --propagation unchanged`, not made slave), of a mount at the place of
  one the frozen code lies on is refused as a tamper even when the kernel
  would not take the original (it has submounts). *For you:* before an
  upgrade, check that nothing is mounted over the package manager's
  directories or `/usr` (`findmnt`), keep windows short, and treat root's
  activity during a window as you would outside it. *Evidence:*
  `deploy/lab/adversarial/anti-tamper.sh` C120–C126i (C125, a cgroup's
  handle, holds since lot 2.8f) and C128 (C128h: the users' share, lot
  2.8i); `the_users_never_take_root_s_slots`;
  `deploy/lab/adversarial/benign-in-window.sh`;
  `a_lost_mapping_s_check_refuses_the_next_grant_named_and_once`;
  `a_rollback_asks_once_more_after_a_refusal_for_the_lost_mapping_count`;
  lots 2.8d, 2.8e.
- **A watchdog that keeps failing to start, on a systemd older than
  254.** Its unit restarts it for ever (`Restart=always`); the growing
  backoff (`RestartSteps=`, `RestartMaxDelaySec=`) is systemd 254's, so on
  RHEL 9, Ubuntu 22.04 or Debian 12 it is restarted every 2 s, and each
  start pulls the agent's (`Wants=`). A failed upgrade's rollback holds a
  gate on both units from before the new units stop until the previous
  files are back and loaded (`/run/northnarrow/upgrade-rollback.lock`,
  lot 2.8i; lot 2.8e moved the new binaries aside instead), and an
  `install.sh` upgrade holds it from before the running units stop until
  the new units are loaded (lot 2.8m), as does a package upgrade's
  configure step that takes the agent's hooks over (from its stop, after
  the unpack; from the pre-unpack step when the watchdog is not running,
  whose restart would start the unpacked one): such an upgrade completes.
  An uninstall, or a package operation that stops the agent for its
  unpack (no handover), does not: once the pins are gone, the agent the
  loop pulls starts again and attaches, and the operation stops. If the
  unpack after such a pre-unpack step fails, the gate stays — the agent
  runs on, but is not started again should it stop — until the next
  boot, or until an `install.sh` run or the next package operation's
  pre-unpack step lifts it beside the running agent. When that unpack had
  put the new watchdog in place (an rpm upgrade, or a deb unpacked and not
  configured), the next package operation cannot hand over (it keeps the
  earlier unpack's files for the running agent), and once the gate goes
  the restart loop it held starts that watchdog beside the running agent,
  before the stop, which cannot end it: the operation fails before it
  replaces anything (`northnarrow-watchdog still runs after the stop`), the
  package's hook starts the agent again on the files in place (checked
  against their pending install manifest), and NN-L-BPF-002 (High: the
  agent takes its role after its holder exited) and `witness_unavailable`
  (High) are recorded; run the package command again. An uninstall after
  such a gate removes it too, and then meets the restart loop as above.
  Between apt's two
  dpkg runs (the unpack, then the configure step) that gate stands beside
  the running agent, whose round reports it (`upgrade_rollback_lock`, not
  High). After an upgrade from such a
  watchdog, systemd's own queued restart starts the new watchdog as soon
  as the new agent is up, before the handover has ended: its witness can
  be refused to it (signed High, `witness_unavailable`, until the next
  start). *For you:* on such a host, boot once
  with both units masked (the procedure `INSTALL_UPGRADE_UNINSTALL.md` §2
  gives for an unfinished rollback), then uninstall or install.
  *Evidence:*
  `a_watchdog_restarting_forever_does_not_bring_the_new_agent_back_in_a_rollback`;
  `the_take_down_holds_the_gate_before_the_units_stop_and_the_pins_go`;
  `a_handover_s_take_down_holds_the_gate_before_the_new_agent_s_exit`;
  `an_upgrade_from_a_watchdog_restarting_forever_holds_the_gate_over_its_stop`;
  `a_package_s_configure_step_failing_after_its_stop_puts_the_previous_files_back`;
  `a_package_s_pre_unpack_step_lifts_a_gate_left_beside_the_running_agent`;
  the lab's alma9 (lots 2.8e, 2.8i): the rollbacks of U2 and U3 complete;
  (lot 2.8m) six upgrades from such a watchdog completed, one of them with
  the new watchdog's witness refused;
  the removal of a release whose watchdog exits at its start left the
  agent active; (lot 2.8m round 3) such a retry refused at its stop, both
  units running after it.
- **A rollback cut short is not resumed (lot 2.8i).** From its take-down
  until the previous files are back, a failed upgrade's rollback keeps our
  units from starting (the gate above); a full reboot lifts it, a
  `systemctl soft-reboot` does not (`/run` is kept). A rollback
  killed, or cut by a reboot or a power loss, is not finished at the next
  boot: the units start the files in place — the new version's, the
  previous version's, or a mix, which the agent's install-manifest check
  refuses at its start (signed, the unit failed) — and no
  `upgrade_rolled_back` record is left. In the instant between the
  restore's role binaries and their units, a cut can leave the previous
  agent under the new version's unit files. *For you:* reinstall the
  previous release from its verified package or release tarball
  (`INSTALL_UPGRADE_UNINSTALL.md` §2). Any root process can create the
  gate: our units then do not start until it goes, the next boot or the
  next install (which removes it beside a running agent, and refuses with
  none: a rollback may still hold it); the agent's round reports one found
  beside it outside a window (`upgrade_rollback_lock`), and a running
  agent is not stopped. A run killed between the gate and the units' stop
  leaves it beside the running agent, reported the same way.
  *Evidence:* `our_units_do_not_start_while_a_rollback_holds_its_gate`;
  `the_restore_puts_the_role_binaries_back_after_every_other_file_on_disk`;
  `a_rollback_lock_beside_the_running_agent_is_found_outside_a_window`;
  the lab's power cuts at five steps of a rollback on Ubuntu 24.04 and
  AlmaLinux 9 (`docs/operator/INSTALL_UPGRADE_UNINSTALL.md` §2).
- **The upgrade transaction's directory is not protected (lot 2.8i).**
  `/var/lib/northnarrow-upgrade` holds a failed upgrade's copies, and its
  `rollback.sh` when the rollback stops at exit 4; the agent does not hold
  it against root. A rollback restores only files that match the record
  taken from the installed files at the backup (bytes, type, mode, owner,
  link target): a source that does not is refused before anything is
  taken down or placed, and one changed after that check is placed, then
  caught by the last check of every restored file against the record;
  either way `install.sh` stops at exit 4, naming the files. Each such
  finding is kept in `/var/lib/northnarrow-upgrade/rollback-refused`,
  which the agent's round signs High (`upgrade_rollback_refused`), held
  until you acknowledge it; a file the restore could not place (no space,
  a read-only file system, a refused rename) is kept apart in
  `rollback-unplaced`, signed High as such (`could not place every
  file`) and held the same way.
  A record removed before the running agent's next round (up to about
  40 s) or before any agent runs is not signed, and only an agent of this
  release or later signs one. The extended attributes of a role binary put back by its own
  inode (`.nn-prev`, the two role binaries only) are not compared.
  `rollback.sh` lies
  there too: run it only if its SHA-256 is the one `install.sh` printed.
  A package upgrade's rollback trusts what its pre-unpack step wrote
  there: the configure step reads its record of the installed files (a
  copy changed between the two steps is refused), and records the
  package's other kept files itself. *Evidence:*
  `the_restore_places_only_what_the_backup_recorded`;
  `a_file_the_restore_cannot_place_is_never_a_changed_copy`;
  `a_kept_inode_changed_since_the_record_is_never_put_back`;
  `rollback_sh_puts_a_package_handover_s_files_back_by_their_own_inodes`;
  `a_backup_changed_during_the_run_is_not_restored_silently`;
  `a_rollback_lock_beside_the_running_agent_is_found_outside_a_window`.
- **A protected file replaced inside a window stays protected by its
  inode number for a while.** When an upgrade (or another window) removes
  or replaces one of the agent's protected files, its protection stays on
  the file's inode number until the hooks that hold it end: the agent's
  next restart, or, at an upgrade's handover, the previous agent's set
  released. A file system that hands that number to a new, unrelated file
  (ext4 and XFS do, soon) has that file's writes refused meanwhile, each signed
  as a record of the set that refused it — a benign process's write
  failing with "Operation not permitted" during or right after an
  upgrade; repeated, such refusals can raise COMBAT. An upgrade whose own
  write meets one stops and rolls back. *For you:* a refused write by a
  benign process, recorded against the previous agent's set during an
  upgrade, is this; it ends with that set. *Evidence:* the labs of lots
  2.8i and 2.8m (cron's writes and the new watchdog's own on Ubuntu 24.04,
  rsyslog's state file on AlmaLinux 9, refused during handover upgrades).
- **A refused use of a held program is signed once.** When a program
  held from a window is used again, the use is refused; repeats by the same
  caller are coalesced into one signed record per program and caller, so
  the count of records is not the count of attempts. In rare cases a use can get through: it is not refused and leaves no record of its own, and the program's load record and its "still
  loaded after the window" record remain. *Evidence:* internal check Phase
  3 §7.1 and §7.3 (measured on 6.8, 6.12 and 7.0); lot 356.
- **What was loaded before the agent started.** A kernel module loaded
  before the agent started is beyond its reach. BPF programs present at its start are recorded (High for the types refused outside a window, Low for the others); on kernels from 6.9 their
  later use is not judged. *For you:* install on a fresh VM. *Evidence:*
  `the_start_is_the_baseline_and_a_later_unseen_program_is_signed_once`;
  internal check Phase 3 §7.1 (residual R002).
- **Root can keep the agent from starting at boot.** Before the agent
  starts, root can keep it from starting: a systemd generator that masks
  its units, `systemd.mask=` on the kernel command line, a default target
  that does not pull it in, a `systemd-tmpfiles` line (or a generator, a
  mount) that makes a rollback's gate (`/run/northnarrow/upgrade-rollback.lock`)
  at every boot. The host records none of these writes
  (`systemctl disable` is: NN-L-EVA-001). Two witnesses tell it:
  - The off-host heartbeat verifier — the witness of a host where the agent
    does not start. The last beat is the stop at shutdown; past the grace
    of a maintenance stop (`--max-stopped-secs`, 15 minutes by default)
    with no beat back while the host still answers, it says `NOT_BACK`
    (exit 18), no longer `STOPPED` ([HEARTBEAT.md](HEARTBEAT.md)).
  - The agent's next start. It compares the boot of its last run (the
    `boot_id` of its signed `agent_boot`) with the journal's boots before
    this one, walking back from this boot (lot 389: on an older systemd
    the journal's own boot list can stop short of this boot on a long
    journal), then with the boot list when that walk does not reach it:
    each boot in between had no run of the agent. It signs
    `boots_without_agent` (High: the count and the boot ids), held in
    `nn-admin status` until you acknowledge it, and its `previous_run` is
    then not `clean`. When the journal cannot tell (a volatile journal
    keeps only this boot; the older boots rotated or removed; a stretch of
    boots without the agent too long for an older systemd's journal to
    walk; the walk and the list disagreeing), it says `unknown` (an advisory), never `clean`.

  Every source of that judgement but this boot's id can be rewritten by
  root before the agent starts: the audit chain (with the signing key, see
  "A signature proves the key, not the host"), the state file
  `last_boot_id`, the journal (removed, vacuumed or made volatile; a boot
  that runs no journald leaves no entry, and the list's order is the
  journal's). The record states what the agent could read, not proof.
  A start that runs at boot and stops again leaves a run in that boot:
  the verifier's `NOT_BACK` tells it, the next start does not. *For you:*
  run the heartbeat verifier off the host
  ([HEARTBEAT.md](HEARTBEAT.md)); after a planned stop of the agent over
  reboots, acknowledge the record (`nn-admin integrity acknowledge`).
  *Evidence:*
  `a_boot_without_the_agent_is_signed_at_the_next_start_never_clean`,
  `a_stop_that_never_comes_back_is_not_back_past_the_grace`; lot 387;
  `a_boot_without_the_agent_is_found_walking_back_when_the_list_stops_short`;
  lot 389.
- **`/run` made executable while the host goes down is a note.** Ubuntu's
  packaged `finalrd` makes `/run` executable as every shutdown begins. When
  `/run` lost `noexec` and nothing else, systemd (PID 1, over its private
  socket) says `stopping` with a job of `reboot`, `poweroff`, `halt` or
  `kexec.target` pending (its id; the job's type is not read; a
  soft-reboot is no shutdown of the host), and systemd's record shows the
  unit's own stop run since the round before — its vendor unit file, no drop-in, its one `ExecStop=`
  `/usr/bin/finalrd`, both files root's and writable by no one else (their
  owner and mode, not their content) — the change is signed as
  `run_exec_at_shutdown` (a note, no degradation). The mount table names
  no actor: a root process that makes the same change within that window
  while the host goes down is noted the same, and the facts are what PID
  1's private socket answers. A note awaits its shutdown: when a later
  round finds systemd running again (a reboot cancelled), or the agent
  still running well after the run's first note (a reboot held), it signs
  the High `run_exec_without_shutdown` — a remount noted as the host's
  shutdown, but the host did not shut down — held until you acknowledge
  it, even if `/run` is `noexec` again by then; the run then notes no
  more. Any other change, or the same change while the host runs, is the
  High `mount_attrs_changed` — and so is the change first seen by a round
  in the shutdown's last stage (PID 1 is then `systemd-shutdown`, which
  answers no more; the agent is ended right after). One budget a run: a "shutdown" that did not
  come spends it, so finalrd's remount in a real shutdown later in the same
  run is the High; a real shutdown that keeps the agent running long after
  the note signs both Highs. *For you:* on Ubuntu, expect the
  note after some reboots; on `run_exec_without_shutdown`, find what held
  or cancelled the reboot before you acknowledge it. *Evidence:*
  `finalrds_remount_at_the_host_s_shutdown_is_a_note_and_otherwise_a_degradation`,
  `finalrds_remount_is_the_shutdowns_only_with_every_fact`,
  `a_remount_noted_as_the_shutdown_whose_host_did_not_shut_down_is_the_high`;
  lot 389.
- **Some BPF paths are not judged.** Some network program attachments and
  some map contents are not judged; their load is still recorded.
  *Evidence:* internal check Phase 3 §7.1 (residuals R002, R132); lot 356.
- **An allowed tracing tool can read everything.** With
  `--allow-bpf-tools`, any root process that runs a named program may load
  tracing programs (for BCC that is any root Python script), and a tracing
  program can read the memory of every process, the agent's keys included.
  *For you:* use the opt-out on a test VM only. *Evidence:*
  `an_allowed_loader_cannot_load_what_kills_or_blinds_the_agent` (what it
  still cannot load); lot 345.
- **A module installed by a package transaction is trusted.** A module
  file written in the running kernel's tree since boot is trusted when the
  package database or DKMS's registry vouches for its content and the
  write came from a live package transaction: the package manager's
  process held its lock, was not stopped or traced, and the writer
  descends from it with no code injected. A module written by root inside
  a package transaction it controls is trusted too. Every load the kernel
  trusted is recorded, Low, with why it was trusted. The lock is read in
  the kernel at the write, however short the transaction. A transaction that took its
  lock while the agent's lock observer was not attached — before the
  agent's first start of the boot, or in the moment of an upgrade between
  the old agent's purge and the new one's start — holds no lock the kernel
  knows: its module files are judged as written outside one (DKMS's build
  let through and recorded High, a package's file elsewhere refused) until
  the next transaction rewrites them or the next boot. If that observer
  cannot attach (a signed observe failure), the agent samples the locks
  instead, and a transaction that begins and ends between two of its
  samples is not seen. *Evidence:*
  `a_short_transactions_module_file_is_trusted_by_its_lock_at_the_write`;
  `a_module_write_is_a_transactions_only_while_it_holds_its_lock`;
  `a_trusted_load_is_recorded_low_with_why`; lot 370.
- **Unsigned kernel modules on a host without lockdown.** The module-load
  judge refuses modules the agent does not trust, but the kernel itself is
  the host's to protect: without kernel lockdown and module signing, root
  keeps ways into the kernel that no hook of the agent sees (the anti-tamper
  lab's known gap). *For you:* enable lockdown and module signing on a host
  you care about; `nn-admin host-check` reports both. *Evidence:* internal
  check Phase 3 §7.1 (C27, as declared on 4 kernels).
- **Mounts.** A mount on, over or below the agent's directories, binaries,
  units, `/proc`, `/sys`, the cgroup root or the bpffs, and an unmount or a
  move of the mounts that hold them, is refused in the host's mount
  namespace and in the agent's and the watchdog's own; so is one made
  elsewhere that would propagate into those. What is not refused is
  signed:
  - a change of a protected mount's attributes is not refused: the next
    integrity round signs it (`integrity_drift`, `mount_attrs_changed`,
    High);
  - a mount namespace of its own (a container's, one made with `unshare`)
    is judged where it reaches the host's mounts; what it changes in its
    own copies only is its own; but a lazy unmount there of a tree wider
    (32 mounts) or deeper (8 levels) than the check reads, whose first
    mounts are private, is not read past them, and what it reaches by
    propagation is neither refused nor signed;
  - on a kernel where the mount guard is not attached, every such mount is
    a signed degradation, and the mount watch (`mount_over_protected`)
    remains;
  - the emergency remount (`SysRq-u`) typed on a keyboard is not refused
    (since lot 2.0 a write of the SysRq trigger file is, outside a
    window): it makes every block-backed file system read-only and is
    signed High (`state_fs_read_only`); restrict `kernel.sysrq` if the
    host needs no emergency remount.

  *For you:* some administration needs a window: a runtime `systemd-sysext`
  or `confext` refresh, a remount of `/proc`, `/sys`, the cgroup root or the
  bpffs, a read-only remount of `/` or the agent's file systems, `systemctl
  soft-reboot`, and on Ubuntu 22.04 a `mount --move` in the host's
  namespace. Container runtimes, including Kubernetes' bidirectional
  mounts, work. A host whose `/` is a tmpfs, or an ostree host, signs its
  layout as not canonical at each start (`mount_not_canonical`).
  *Evidence:* `a_protected_mounts_attributes_changed_are_reported`;
  `a_mount_over_protected_is_signed_high`;
  `the_guard_is_not_attached_without_the_offsets_it_reads`; lot 357;
  lot 2.0; internal check Phase 8b §7.
- **The pin directory's lock: residuals, each signed.** The directory
  that keeps the agent's kernel programs pinned is locked in place. For the
  alpha the lock does not cover every case. In each, the agent keeps its
  kernel programs attached (it holds a descriptor of every one), and an
  integrity round, about 30 seconds apart, signs what happened (High); a
  loss that comes back soon after one already signed is reported again
  later, as every drift finding is:
  - a change of the lock's own settings through `mount_setattr(2)`, which
    has no kernel hook, is not refused. A change of its propagation: since
    lot 1.1 the kernel's change is counted as it is made and the guard
    follows it within a second; the next round signs it
    (`pin_lock_changed`, `mount_attrs_changed`) and makes the lock again.
    A kernel without the function the count sits on starts with a signed
    degradation; the six lab kernels have it. A read-only bind remount: signed
    (`mount_attrs_changed`), not undone — the lock stays read-only, and
    the agent's writes of pins there fail (each a signed degradation),
    until you act (below);
  - another mount namespace's own copy of the lock is not judged as the
    host's lock: the host's bpffs view and the pins can be lost through
    it. Signed `protected_mount_gone` and `pin_lock_missing`. Since lot
    1.1 a `move_mount(2)` of an attached peer copy of a held mount (the
    lock, `/sys`, the bpffs) is refused in any namespace; a move of one
    through `mount(2)` outside the guarded namespaces is judged by where
    it lands, and what follows by the unmount guard and the round;
  - the systemd units' own mount namespaces, the agent's and the
    watchdog's among them, never have the lock. That namespace's view of
    the bpffs can be lost, not the host's nor the pins; what reads the pins
    by path there fails until a restart. Signed `protected_mount_gone`;
  - a mount namespace that was already a peer of the host's when the lock
    was made does not hold the lock: the host's bpffs view can be lost
    through it. Signed `protected_mount_gone`.

  Lot 1.1 narrowed the first two, as above. A start that finds
  no lock (a kernel without `open_tree(2)`, an error) signs a degradation
  and the round makes it.

  **The lock at an upgrade** (lot 2.4e). An upgrade that hands the old
  agent's set over (INSTALL_UPGRADE_UNINSTALL.md §2.1, "The handover")
  makes the lock with no finding: the old set lets the new agent's unit
  step make it at the root it made for its successor. Before lot 2.4e that
  set refused the step (`EPERM`), and every such upgrade signed
  `pin_lock_missing` (High) two or three times. No published release has
  the handover, so only builds of the development branch signed it. **The
  first upgrade from a published alpha** (v0.1.1-alpha and older) has no
  handover: it takes the purge path (the old agent and its set removed
  first), and the new agent's step makes the lock with no set to judge it.
  That upgrade may sign this High once; the upgrades after it hand over
  and do not. A lock lost **outside an upgrade** is still signed High at
  the next round and made again by a transient unit
  (`northnarrow-pin-lock`). On AlmaLinux 9 that re-creation failed every
  time before lot 2.4e, and the finding did not say why: the lock stayed
  missing until the next start of the agent (a restart, a reboot).
  The transient unit's request handed PID 1 the agent's own pipes; there
  SELinux's policy refuses PID 1 (`init_t`) a service's pipe (measured
  from a service's domain: `write` on its `fifo_file` denied, the same
  call working in permissive mode or without the pipes), and PID 1
  dropped the request (`Connection reset by peer`). The request hands PID
  1 no descriptor now. A re-creation that fails says why in its finding:
  `systemd-run`'s exit status and what it wrote (the step's own line:
  `journalctl -u northnarrow-pin-lock`). Measured in the lab (2026-12-02,
  our own guests, package upgrades; the lock sampled every 0.5 s in PID
  1's mount table):

  | case | Ubuntu 24.04 / 6.8 (`.deb`) | AlmaLinux 9 / 5.14 (`.rpm`) |
  |---|---|---|
  | v0.1.1-alpha → this release (the purge path) | out of the table 8.1–8.6 s, made by the step; no `pin_lock_missing` (2 runs) | 30.8 s; none (2 runs) |
  | this release → this release (the handover), before lot 2.4e | the step refused; 2 High; made again by a round 43.8 s after the old set's release (56.9 s out of the table) | the step refused; 3 High; never made again (200 s watched) |
  | the same, lot 2.4e | 0.5–1.0 s (the installer's unmount to the step); none (2 runs) | 0.5 s; none (2 runs) |
  | an upgrade the new agent refuses (the old agent restored), lot 2.4e | 1.0 s; none | 0.5 s; none |
  | the lock unmounted outside an upgrade (inside a window) | 1 High; made again by the next round (15 s, 26 s) | before the re-creation's fix: 3 High in 150 s, never made again (`Connection reset by peer`); with it: 1 High, made again in 5 s |

  *For you:* if a `protected_mount_gone`,
  `pin_lock_missing`, `pin_lock_changed` or `bpf_pin_vanished` appears that
  you did not cause, do not restart the agent before a reboot: its
  descriptors keep its hooks while it runs. A `pin_lock_missing` during an
  upgrade other than the first from a published alpha is one of them. A lock left read-only stays so
  across the agent's restarts (a lock in place is reused); remount it
  read-write inside a trusted-installer window, or reboot (the lock is
  made again at the first start). *Evidence:*
  `a_lost_or_changed_lock_is_a_finding_and_made_again`;
  `a_start_without_the_lock_is_a_degradation`;
  `a_removed_held_pin_is_a_high_pinned_again`;
  `a_mount_gone_from_under_the_agents_paths_is_reported`;
  `a_propagation_change_counts_on_a_guarded_or_held_mount_or_the_lock`;
  `a_move_of_a_peer_copy_of_a_held_mount_is_refused_in_any_namespace`;
  `the_successors_lock_passes_the_predecessors_set_only_at_the_root_it_registered`;
  `every_root_made_for_a_successor_is_the_place_of_its_lock_in_the_set_that_judges_it`;
  `a_lock_missing_outside_an_upgrade_stays_a_signed_high`;
  `a_failed_remake_says_why_in_its_finding`;
  `the_remake_hands_pid_1_no_descriptor_of_the_agent`;
  lot 359; lot 1.1; lot 2.4e (its lab rounds: CAPABILITY_PROGRAM);
  internal check Phase 2c §7; internal check Phase 8b §4.2.
- **On Debian 13 the system's `mount` changes mount flags without a
  refusal.** Its `mount` (util-linux 2.41, built with the new mount API:
  `mount --version` lists `fd-based-mount`) changes a mount's propagation
  and a bind mount's flags through `mount_setattr(2)`, which has no kernel
  hook. So on Debian 13 the everyday tool takes the path the guard cannot
  refuse: a propagation change of the pin directory's lock, of `/`, `/sys`
  or `/sys/fs/bpf`, or a read-only bind remount of the lock, returns
  success where Ubuntu 22.04 and 26.04 (whose `mount` uses `mount(2)`)
  refuse it and record `NN-L-AT-001` High. A read-only remount of `/` is
  refused on Debian 13 too; one of `/sys` or `/sys/fs/bpf` was not
  measured. What Debian 13 records instead is the integrity round's:
  `mount_attrs_changed` (High) and, for the lock, `pin_lock_changed`,
  within one round (about 30 s; 4 to 28 s measured). `mount_attrs_changed`
  is an `integrity:` degradation of `nn-admin status`; `pin_lock_changed`
  is a signed record, not an `integrity:` line (`nn-admin status` shows the
  `pin_lock` degradation only while the lock is not in place). The
  lock's propagation is made again within that round; a read-only remount
  of the lock is signed and stays until you act, as in the item above; the
  other mounts' changes are signed, not undone. Since lot 1.1 a change of
  propagation there is counted as the kernel makes it, and the guard
  follows it within a second; the record is still the round's. Another
  distribution whose `mount` is built the same way (util-linux 2.39 and
  later) behaves like Debian 13. *For you:*
  on such a host, treat a `mount_attrs_changed` or `pin_lock_changed` you
  did not cause as an incident, read the mount it names, and put it back
  inside a trusted-installer window. *Evidence:*
  `a_lost_or_changed_lock_is_a_finding_and_made_again`;
  `a_protected_mounts_attributes_changed_are_reported`; lot 384; lot 1.1;
  internal check Phase 3c §4.3.
- **The unmount guard reads a bounded part of the mount tree.** An
  unmount is judged on the part of the mount tree the guard reads. Outside
  the host's namespace some unmounts that take a host mount the agent
  relies on are not refused; the agent's hooks stay attached while it runs
  and the integrity round signs `protected_mount_gone` (High). In the
  host's namespace an unmount wider
  than the guard reads is refused even when it is harmless: use `umount
  -R`, or a window. *Evidence:* `a_mount_gone_from_under_the_agents_paths_is_reported`;
  lots 357 and 359.
- **A FUSE file system over the agent's paths.** The agent reads `/proc`,
  `/sys` and its own state beneath views it opened at its start, with
  deadlines, and refuses a mount over them (above). A FUSE mounted over
  those paths before the guard attached, or on a kernel without it, is
  signed (`mount_over_protected`); an agent stuck on one is restarted by
  the watchdog and signed (`stuck_unresponsive`, `stuck_recovery_failed`),
  and a FUSE connection holding it is aborted (`fuse_aborted`).
  *Evidence:* `a_stuck_recovery_and_a_restart_loop_are_signed`;
  `a_fuse_on_the_way_is_never_read`; lot 353; internal check Phase 3
  §7.3.
- **Run the agent and the watchdog only through their units.** The mount
  guard of the host's namespace is complete only when the agent and the
  watchdog run as their units; started by hand, outside them, the guard
  there is not supported. *For you:* start, stop and restart them only
  with `systemctl`, inside a window. *Evidence:* lot 359.
- **Changes systemd needs are recorded, not refused.** Some changes
  systemd itself needs (unit properties, drop-ins outside the directories
  the agent guards), and some changes to the agent's settings, are a
  signed `integrity_drift` at the next round, within about 30 s
  ([INSTALL_UPGRADE_UNINSTALL.md](INSTALL_UPGRADE_UNINSTALL.md) §3.5). A
  `daemon-reload` inside a signed window applies a drop-in already on
  disk. *Evidence:* `dropins_are_read_from_every_directory_of_the_unit_search_path`;
  `a_process_without_the_unit_s_confinement_is_drift`; internal check
  Phase 3 §7.1 (residual R015).
- **A refused `set-property` stays in systemd's memory.** systemd changes
  its own copy of the property before the agent refuses the write.
  `systemctl show` then reports the new value, and the unit's next start
  would apply it. The refusal is signed. *Workaround:* run
  `sudo systemctl daemon-reload` before you restart the agent.
  *Evidence:* lot 273b; internal check Phase 3, appendix A (C100).
- **A memory limit that is not a page multiple is refused at its next
  realisation.** PID 1 may write back a limit of the agent's units only as
  the value the kernel holds (an I/O weight in either of its forms, since
  lot 2.8h). The kernel rounds a memory limit down to the page; a drop-in
  that gives one in bytes that are not a page multiple
  (`MemoryMax=1500000000`) is applied at the unit's start, and systemd's
  next write of the unrounded bytes (a `daemon-reload`, a package
  transaction) is refused and signed as a change of the unit. *For you:*
  write memory limits of our units in `M` or `G` (systemd's percentages
  are page multiples already). *Evidence:*
  `init_writes_only_the_value_expected_there`,
  `another_io_weight_or_another_kind_is_still_refused`; lot 2.8h.
- **A soft-reboot leaves the units `failed`.** `systemctl soft-reboot`
  (systemd 254 and later) cannot stop the agent: it survives with its
  protection, but the new userspace's systemd marks the units `failed`
  (systemd 255, 257) or stopped (259). *Workaround:* use a full reboot.
  *Evidence:* lot 273b.
- **A stop pulled in by another unit.** When a unit that conflicts with the
  agent's unit starts, the agent refuses the signals and keeps running, but
  systemd records its unit as stopped (`systemctl status` says `inactive`).
  *For you:* `nn-admin status` tells you the agent runs; a reboot puts
  things back. *Evidence:* internal check Phase 3, appendix A (C78a,
  C78b).
- **Kills nothing can refuse.** The kernel's OOM killer, a crash or a power
  loss end the agent without asking. The watchdog brings it back, and the
  next start records how the previous run ended (`previous_run` with
  `"ended":"abrupt"` in its signed `agent_boot` entry). The agent and the
  watchdog run with `oom_score_adj` -999: the host's OOM killer picks them
  last, and their own memory cap still ends a leak with a kill and a
  restart. On a host with less memory than the agent's cap (1 GiB since
  lot 381; it was 11 GiB) the cap cannot bind: a leaking agent outlives every other process, the
  workload and `sshd` included, which the OOM killer picks first. A kill
  nothing can refuse can still end the agent or the watchdog, and its role
  stays vacated until a successor takes it. What is recorded then, and by
  whom (lot 374):
  - The agent's vacancy and its successor are signed by the watchdog, the
    surviving role, in a witness chain of its own: the vacancy with its
    cause as systemd records it (an OOM kill in its unit, a signal, an
    exit status; "not known" when systemd has not recorded it in time;
    after a SIGKILL, the slice's OOM kill count when it rose, the cause
    then not known: the count is the slice's, the workers' too), then the
    process that took the role — its parent, its cgroup, and whether its
    environment or its executable mappings hold anything the release does
    not start with. The watchdog's key lives in its memory for its life;
    the agent certifies its public half from the watchdog's own descriptor
    table and imports every row it can verify into its signed audit chain
    (`witness_row`, High, for a vacancy outside a signed window, a
    successor that is not its unit's clean restart, a held start or a cut
    chain). The chain is the watchdog's to write alone: the kernel refuses
    the agent's and every other process's write of it outside a
    trusted-installer window, and the watchdog checks that it still ends at
    its last row, a chain that does not is set aside and the new one says
    so (`witness_chain_cut`). A row changed, or signed by a key the agent
    never certified, is recorded as such (`witness_chain_broken`,
    `witness_row_uncertified`).
  - Before each start of the agent it makes, the watchdog compares what
    the host would give the successor before its start — a loader preload
    list and each library it names, a drop-in that changes our units'
    code, systemd's copy of the agent's unit — with what it read at its
    own start: a change holds the start (`role_respawn_held`,
    `watchdog_respawn_held`, High) until an operator acts; what was there
    before is recorded only. Inside a signed trusted-installer window
    nothing is held, and the window takes the host as it then is as the
    new reference, changes made before it included
    (`respawn_gate_reference_moved`, signed): a later start in the same
    watchdog life is judged against it. *For you:* when the agent does not
    come back, read the watchdog's journal before you open a window (a
    held start is a `watchdog HOLDING` error line there). A successor that
    started before that judgement, outside a window, is
    recorded as the role taken by a start the watchdog did not make
    (`role_taken_by_another_start`, High), after that start.
  - A clean stop inside the host-wide trusted-installer window (the
    operator's restart or stop under `trusted-installer-grant`, also when
    cut at its deadline: exit status 75, `stop_deadline`) is a note
    (`role_released_in_window`), as is a shutdown the admin quorum signed
    (`role_released`); another exit inside a window stays `role_vacated`.
    *Not yet guaranteed:* the controlled restart a script asks inside its
    window per process tree (`nn-admin window-stop --restart`:
    `close_package_window` and the package hooks, since lot 2.4a) is
    signed `role_vacated` (High) by the watchdog, one per restart — the
    kernel's exit mark knows only the host-wide window, and the restart
    writes no proof beside the window's grant. A later lot (2.4c) writes
    a `restart` verb beside the grant, which the watchdog then signs as a
    note. *For you:* after a package upgrade, a `role_vacated` row whose
    cause is a clean exit, at the time of the package's window, is that
    restart.
  - The watchdog's vacancy and its successor are signed by the live agent
    (`watchdog_gone`, then `watchdog_succession` or
    `watchdog_successor_foreign`). Each role's start judges the other
    role's process at every start: one that is not its unit's clean
    restart is signed (`…_successor_foreign`) and the agent's start does
    not register a watchdog it finds so, whatever an earlier holder
    concluded — an earlier refusal never lapses with the holder that made
    it. A verdict that the process is clean is signed only when it took
    its role while the judging role was vacant. A library replaced on
    disk since a process mapped it is judged by identity: not the judging
    role's own copy, it is signed High (`role_successor_unconfirmed`,
    `watchdog_successor_unconfirmed`) for such a successor, and the
    process keeps its registration; a long-running process that an
    earlier holder saw take its role is not signed for it.
  - When both roles were vacated, the next agent start signs the gap it
    finds (`roles_vacated_gap`), or a note when the operator released both
    (`roles_released`).
  - The taking is NN-L-BPF-002: High when no signed trusted-installer
    window was open, Low inside one (the installer's restart).
  Only the restart systemd makes of the role's own unit takes a vacated
  role: a child of PID 1 in that unit's own cgroup, with clean lot 277/281
  marks, in or out of a window. A process started anywhere else, a
  transient unit included, is refused the role by the kernel and is
  recorded. A unit's restart that shows something foreign holds the role
  the kernel gave it: recorded (`role_successor_foreign`,
  `watchdog_successor_foreign`), not refused, and the other role does not
  register it. The units unset the dynamic loader's and the C library's
  variables, whatever the service manager's environment holds, and deny
  memory both writable and executable; a start that finds a loader
  variable, or an executable mapping of a library the release does not
  link, refuses itself before it takes its role, signed
  (`start_self_check`, `watchdog_start_refused`). What is not yet guaranteed: a successor that runs
  code root gave it before its start, and that hides it, is not reliably
  told from its unit's clean restart; what it signs then, its import of
  the watchdog's rows included, is not evidence, and neither is the
  absence of the watchdog's rows about it. The watchdog's judgement of the
  host before a start covers the starts it makes. Since lot 2.5 a start it
  did not make takes no vacated agent role while the watchdog supervises:
  the kernel gives the role only while the live watchdog arms it, which
  it does for its own starts, while it holds (so that your
  `systemctl start northnarrow-agent` ends a hold), and while an
  upgrade's stand-down waits for the agent the window starts. A start
  made in those spans takes the role and is recorded after it, as
  before. A hold arms the role whatever held it, the respawn gate's
  refusal included (a preload or a drop-in new since the watchdog's
  start): there the gate does not bind, and a start outside a signed
  window takes the role the gate refused. Such a start, made while the
  gate's refusal stands (the hold's own, or its last retry's), is signed
  as the role taken by a start the watchdog did not make
  (`role_taken_by_another_start`, High, naming the refusal); not arming
  such a hold is a later lot's, once that row has measured how often it
  happens (a deny there would refuse your own start). *For you:* in a
  hold the gate made (`role_respawn_held`), open a window before you
  start the agent, as above. A watchdog that cannot write the arm says so (a signed
  `pin_handle_failed` naming `arm_agent_role`, or `arm_agent_role_renewal`
  when a hold's or a stand-down's renewal fails) and the role is then
  taken as before the arm. A watchdog killed without a teardown (an OOM
  kill, a SIGKILL inside a window) leaves its arm for at most 30 s; its
  failures and its panics withdraw it. With the watchdog gone too, the successor's own test
  decides, as before. While the watchdog is gone too, or
  runs without its witness (`witness_unavailable`, High), the agent's
  vacancy is recorded only by the next start (`previous_run`, the
  succession record, the gap it finds), and a change to the chains made
  while neither role runs may not be found without a head kept elsewhere. On a host without systemd (the watchdog's `exec`
  respawn backend) a vacated role is not taken again until the next boot.
  The agent judges a process that takes the watchdog's role at its next
  round, while the kernel's guard refuses one outside the unit at once.
  Since the review of lot 2.5: a witness chain whose rotation is refused
  (its old name taken) grows on to what the agent reads (1 MiB) and no
  further: its last row says it is full (`witness_chain_full`, High) and
  the rows after it, until it can rotate, are the watchdog's journal's
  only. A status line to systemd (`STATUS=`, `READY=1`) that PID 1 does
  not take within 250 ms is dropped, and the journal says so: a PID 1 that
  stops reading no longer holds the watchdog. Appends to a path that does
  not answer share one wait of 2 s, the later ones refused at once until
  it answers. *Not yet guaranteed:* the agent's own rule for the host's
  shutdown still reads PID 1's name only, so on a degraded host (no `bpf`
  in the LSM chain) the agent signs a false unrequested stop at a reboot
  (lot 2.6); the agent's liveness in a pinned map read by the watchdog,
  and an alarm on an agent round that never returns, are lot 2.6's. The
  stand-down's verb is outside the grant's signature: each verb is at
  most as permissive as no verb (both roles stand down), and a later verb
  must stay so.
  *Evidence:* `previous_run_none_abrupt_clean`;
  `the_agent_and_the_watchdog_are_the_oom_killer_s_last_pick`;
  `a_role_taken_after_its_holder_exited_is_high`;
  `a_role_left_by_its_holder_is_high_outside_a_window_and_low_inside`;
  `a_role_its_holder_left_outside_a_window_is_recorded_high`;
  `the_witness_signs_the_vacancy_and_the_successor_in_one_chain`;
  `witness_rows_are_imported_once_after_their_key_is_certified`;
  `the_witness_key_is_read_only_from_the_watchdog_s_own_sealed_file`;
  `a_tail_cut_while_the_watchdog_lives_is_detected_and_signed`;
  `the_witness_chain_is_the_watchdog_role_s_alone_and_never_opened_for_writing`;
  `a_preload_new_since_the_watchdog_s_start_holds_and_an_old_one_is_recorded`;
  `a_code_drop_in_new_since_the_watchdog_s_start_holds`;
  `the_gate_holds_nothing_inside_a_signed_window_and_adopts_the_host`;
  `systemd_s_copy_of_the_agent_s_unit_is_judged_before_a_start`;
  `a_library_the_preload_list_names_that_became_loadable_holds`;
  `a_succession_is_the_other_role_s_process_taken_while_this_role_was_vacant`;
  `a_successor_refused_by_an_earlier_holder_is_judged_again_at_the_next_start`;
  `a_watchdog_an_earlier_agent_refused_is_refused_again_at_the_next_agent_start`;
  `a_watchdog_successor_no_agent_judged_is_judged_at_the_next_agent_start`;
  `a_long_running_watchdog_given_at_an_agent_start_is_registered_with_nothing_signed`;
  `a_watchdog_refused_while_its_slot_was_vacated_is_judged_again_once_it_holds_the_slot`;
  `a_library_replaced_since_it_was_mapped_is_judged_by_identity`;
  `a_torn_append_of_the_watchdog_s_own_is_repaired_and_said_torn`;
  `inside_a_window_only_a_clean_stop_is_the_operator_s`;
  `a_vacancy_inside_a_signed_window_is_released_not_vacated`;
  `both_roles_released_by_the_operator_is_a_note_not_the_gap`;
  `a_watchdog_successor_is_registered_only_as_its_unit_s_clean_restart`;
  `a_foreign_successor_is_recorded_as_holding_the_role_never_as_refused`;
  `only_the_unit_s_restart_with_nothing_foreign_is_given_the_role`;
  `only_pid_1_in_the_unit_s_own_cgroup_is_its_restart`;
  `a_unit_restart_takes_the_vacated_role_under_enforce`;
  `both_roles_vacated_is_the_gap_and_nothing_else_is`;
  `every_unit_unsets_every_loader_variable`;
  `every_unit_denies_writable_and_executable_memory`;
  `memory_deny_write_execute_off_is_judged_as_systemd_parses_it`;
  `a_start_with_a_loader_variable_refuses_itself_before_the_load_and_signs_it`;
  `a_preloaded_library_anywhere_is_foreign`;
  `every_supported_library_layout_is_a_genuine_start`;
  `a_hold_keeps_the_role_armed_until_it_ends`;
  `a_failed_renewal_is_signed`; `a_panic_withdraws_the_arm`;
  `a_start_in_a_hold_the_gate_refused_is_high_outside_a_window`;
  `a_refused_rotation_never_takes_the_chain_past_what_is_read`;
  `a_manager_that_does_not_read_never_holds_the_sender`;
  `appends_on_a_path_that_does_not_answer_share_one_wait`;
  `a_pidfile_is_removed_only_when_it_names_the_exited_agent`;
  internal check Phase 3 §7.2.
- **Weakening variables from the service manager's environment are
  ignored, not refused.** A variable that weakens the agent, set in the
  service manager's environment rather than in the agent's unit, is
  removed at the agent's start and signed as a degradation
  (`weakening_env_ignored`). The agent tells the two apart by asking the
  service manager; when it cannot ask nothing is removed, and
  the variable is honoured and signed as `weakening_env`. One set in the
  unit (or a drop-in) is honoured and signed as `weakening_env`, as before.
  *Evidence:* `a_weakening_variable_from_the_service_manager_is_ignored`;
  lot 370.
- **The agent's CPU time.** Heavy CPU load from root processes can slow the
  agent. A long stall is a signed `agent_stalled` record. A
  confinement of the agent to fewer CPUs is not refused: it is detected
  and signed (`cpu_confined`, High), shown in `nn-admin status` (the
  `own_cpus` degradation), and withdrawn when it ends. Some limits on the
  agent's or the watchdog's CPUs are not recorded (one made before the
  agent's first round, CPUs taken offline). *Evidence:* `a_sibling_partition_confining_the_agent_is_a_confinement`;
  `a_cpu_taken_offline_is_no_confinement`; lot 349; internal check Phase 3
  §7.1 (residual R001).
- **The journal can be emptied.** Root can empty the system journal, the
  agent's lines included (the anti-tamper lab's known gap). The signed chains are not in the journal. *Evidence:* internal
  check Phase 3 §7.1 (C57c, as declared).
- **The kernel is the host's to protect.** A root that can write kernel
  memory can defeat any defence inside the kernel. Kernel lockdown, module
  signing, Secure Boot and disabled kexec are recommended, and
  `nn-admin host-check` reports each one
  ([INSTALL_UPGRADE_UNINSTALL.md](INSTALL_UPGRADE_UNINSTALL.md) §3.1).
  *Evidence:* internal check Phase 3 §7.1.
- **Root can read physical memory without lockdown `confidentiality`.** The
  agent keeps its signing key in a locked page that is never swapped or
  dumped, and refuses root's ptrace, `/proc/<pid>/mem`,
  `process_vm_readv` and core dumps of its processes. It cannot refuse a
  read of physical memory: without kernel lockdown at `confidentiality`,
  root can read it, the agent's signing key included; `integrity`, the
  level recommended, does not prevent it. On such a host the signing key and the
  agent's other in-memory secrets are not protected from root.
  `nn-admin host-check` warns when lockdown is off. *Evidence:* lot 367;
  internal check Phase 3b (F3b-4).
- **Reading the agent's memory on kernels from 6.16.** From 6.16 the
  kernel lets a process with `CAP_PERFMON` or `CAP_SYS_ADMIN` through its
  read-mode memory access check even when the agent's ptrace hook refuses
  it. The agent refuses the open of its memory views itself
  (`/proc/<pid>/environ`, `auxv`, `maps`, `smaps`, `smaps_rollup`,
  `numa_maps`, `pagemap`, its own or a thread's), whatever the open's
  access mode, recorded Low as
  `ptrace_read`, "denied in kernel (the open …)". The hook's other
  read-mode refusals (`exe`, `ns/*`, `fd/`) are recorded "the hook
  refused; the kernel's outcome not observed". Some memory hints on the
  agent's process are not refused: they read none of its content, but can
  reveal which address ranges are mapped. Without the kernel's proc offsets in its
  BTF the open refusal is not armed, a signed degradation. *Evidence:*
  `the_memory_views_are_refused_at_their_open_with_the_hooks_decisions`;
  lot 367; internal check Phase 3b (F3b-1).
- **A window member's memory, on kernels from 6.16.** While a
  trusted-installer window per process tree is open, the agent refuses a
  process outside the tree any access to the tree's members (the
  installer and what it runs). From 6.16 the kernel lets a process with
  `CAP_PERFMON` or `CAP_SYS_ADMIN` through a read-mode check the agent's
  hook refused, and the open of the memory views (`environ`, `maps`,
  `smaps`, `pagemap` and the like) is refused for the agent's own
  processes only: such a root process outside the tree can read a
  member's environment and memory map while the window is open. The
  attempt is recorded Low (`ptrace_read`, "the hook refused; the kernel's
  outcome not observed"), its target named as a process the agent
  protects. An attach-mode access of a member (`/proc/<pid>/mem`, a
  debugger, `process_vm_readv`), a signal, a limit or a move stays
  refused and High. *For you:* keep secrets out of an installer's
  environment, as you would outside a window. *Evidence:*
  `an_outsider_s_read_of_a_window_member_is_named_as_the_record_knows_it`;
  lots 367 and 2.8h (from the code, not measured in the lab).
- **A cgroup BPF program on the agent's cgroups can be found after the
  fact.** Outside a trusted-installer window, the kernel refuses a cgroup
  BPF program attached to `northnarrow.slice` or to the agent's unit
  cgroups, judged on the descriptor the attach names. The kernel reads that
  descriptor again after the check, and offers no later point where the
  attach could be refused, so a second thread that swaps the descriptor in
  between attaches past it. A program attached before the agent started,
  or inside a window, is not refused either. The agent asks the kernel
  what is attached to those cgroups and to the root cgroup at its start,
  every 10 seconds (a window's close included), and right after each
  cgroup attach the kernel lets through: each program that is not the
  agent's is a signed High `cgroup_bpf_foreign` finding, listed by
  `nn-admin status` (the advisories, and the role marks' line) while it
  stays. The agent never detaches it. A host whose root cgroup carries a
  container network's or runtime's own programs (Cilium attaches socket
  programs there) sees each of them listed: advisories, no sensor
  degraded. *For you:* identify the program
  (`bpftool cgroup tree`) and detach it if it is not your own. *Evidence:*
  `the_census_names_every_program_not_the_agent_s`;
  `the_cgroup_census_runs_after_each_attach_and_never_detaches`.
- **A preloaded library the kernel trusts keeps the role.** The agent and
  the watchdog hold their roles only with their own binary as their main
  image and trusted code in every other executable mapping, judged when
  it is mapped (a root-owned regular file nobody else can write, on a
  local filesystem). A library `/etc/ld.so.preload` names that passes that
  test (one the start's self-check lets through) keeps the role, and the
  agent signs a High `role_preloaded_library` advisory while it is
  mapped; one that fails it takes the role away, signed. A write of
  `/etc/ld.so.preload` outside a window is not refused yet (a later lot of
  stage S2). *Evidence:* `a_preloaded_library_is_found_among_the_role_s_mappings`;
  `an_untrusted_mapping_takes_the_role_away_by_its_first_reason`.
- **The loader's files are recorded, not refused (lot 2.7).** What the
  agent's next start would load before its `main` is compared with what the
  agent runs, at its start and every minute: a library replaced at its
  path, `ld.so.cache` resolving a release library to another file, an
  `ld.so.conf.d` directory holding a 64-bit library of such a name. Each is
  the `loader_next_start` degradation while it holds; no write of these
  files is refused and no start is stopped. Excused (no line raised): a
  file replaced before the last write of a package database or journal
  (dpkg's `status` and `updates/`, the rpm database and its journal, dnf's
  history) made after the agent's start, or while one was written in the
  last two minutes — so a replacement followed within the minute by such a
  write (a `touch` of dpkg's status) is taken for a package's; its
  content is not compared with the package's digest. A line once raised
  stays until what it says no longer holds, whatever is written since.
  What the judge cannot read — the cache past 16 MiB or not of glibc's
  format, a configuration file or directory on a file system not asked
  (FUSE, network, automount) — is a `loader_next_start` line saying it was
  not judged (unverifiable). A library of the
  release's names is told by its name or its versioned file's
  (`libgcc_s-<gcc>.so.1`); the loader's `glibc-hwcaps` choice follows the
  CPU's x86-64 level as `/proc/cpuinfo` shows it, and a `GLIBC_TUNABLES`
  mask of a level is not read. The watchdog's respawn gate resolves the
  preload list's bare names through the cache and `ld.so.conf.d`, but it
  does not yet compare the release's own libraries. PID 1's `system.conf`
  and `system.conf.d` are judged like a type-wide drop-in, a name in
  `/etc` masking the same name in `/run` and `/usr/lib`; `ManagerEnvironment=`
  is not passed to services and is not judged. A drop-in the agent signs
  is judged as any other until a later stage switches its recognition on.
  *Evidence:* `what_the_next_start_would_load_is_compared_with_what_runs`;
  `what_the_agent_s_next_start_would_load_is_a_degradation_while_it_differs`;
  `a_bare_preload_name_resolves_through_the_cache_and_ld_so_conf_d`;
  `a_name_on_a_file_system_that_may_not_answer_is_not_asked`;
  `a_manager_default_that_reaches_our_units_is_judged_like_a_drop_in`;
  `a_drop_in_the_agent_signed_is_recognised_only_once_switched_on`.
- **A guarded sysctl's value can be set past the hook.** The seven sysctls
  judged by value are refused on the bytes the write carries. A second
  thread that changes the bytes after the hook read them is not refused
  (closed only where a cgroup/sysctl program is attached), and a harmful
  value set at boot or inside a window stays until the integrity round
  puts it back, about 30 seconds later. The write is recorded either way.
  *For you:* keep windows short. *Evidence:* the lab case C106r measures
  the race, in `deploy/lab/adversarial/anti-tamper.sh`.
- **COMBAT's network isolation covers the host's network namespace only.**
  It is a set of iptables jumps in the host namespace's own chains. Traffic
  that does not cross them is not isolated: a container or any other
  network namespace with its own stack, a macvlan or ipvlan child, a NIC
  moved into another namespace, and a raw `AF_PACKET` sender. *For you:*
  on a host that runs containers or hands out NICs, treat COMBAT's
  isolation as covering the host's own traffic, and cut the other paths
  yourself. *Evidence:* `jump_bases_follow_the_ruleset`.
- **What the integrity round signs of the host, since lot 2.6.** Detected
  and signed, not refused: a directory of the agent's resolving to another
  inode than at its start (`protected_path_moved`, High; judged outside
  trusted-installer windows only, a new baseline after each), its file
  systems near full or full (`storage_low`, `storage_full`; an 8 MiB
  reserve is released to sign the second, and a writer that fills the
  freed room first can still take it), `fs.file-max` or `fs.nr_open` below
  the agent's need (until the sysctl judges refuse them), a boot on an
  older kernel (its record is the agent's own state file: a boot without
  the agent in between is compared with the last one it saw), a step of
  the wall clock past 2 s, a hybrid or legacy cgroup tree. The CPU watch
  judges the watchdog's CPUs, signs CPUs taken offline and back (no
  confinement: they narrow every set alike), and widens the agent's own
  narrowed threads back after two rounds; a limit made before the agent's
  first round is still its baseline. A read-only state directory is a line
  of `nn-admin status` at once; its row is signed by the first round that
  can write again, so a host read-only until the reboot keeps it in the
  journal only. *Evidence:*
  `a_directory_of_the_agent_s_that_resolves_elsewhere_is_signed_high`,
  `a_drift_whose_row_could_not_be_written_is_signed_by_the_next_round_that_can`,
  `cpus_taken_offline_and_back_are_recorded_once_per_change`; lot 2.6.
- **The integrity round's host signals have edges** (lot 2.6, the review
  of its PR). `clock_jump` is a step of more than 2 s between two rounds:
  smaller steps round after round, or a clock slewed or sped up by
  `adjtimex` (it moves the wall and boot clocks alike), move the wall
  clock without a row (root's `CAP_SYS_TIME` only). `protected_path_moved`
  samples the trusted-installer window at each round: a window opened and
  closed between two rounds (one about 2 s long) is not seen, and a change
  made inside it is a High held until the next start. The storage reserve
  is made with `fallocate`: a file system without it (ZFS before 2.2, NFS
  v3) never has one, so its 8 MiB count as used there (`storage_full`
  under 9 MiB) and the round tries again at every round. A file system
  that keeps no blocks for root (XFS, btrfs, ZFS, NFS) can be filled by
  any writer, and that is a real `storage_full`: the agent's records do
  fail there. The last-boot record and the reserve are the agent's own
  state files, not signed: root can write this boot's id into the record
  before the agent starts, and the comparison is then silent (an
  unreadable record is signed as unverifiable). *Evidence:*
  `steps_of_the_wall_clock_under_the_threshold_are_not_signed`,
  `a_window_takes_a_new_baseline_of_the_agent_s_directories`,
  `a_released_reserve_does_not_clear_a_full_state_file_system`,
  `the_agent_s_room_on_ext4_counts_the_blocks_kept_for_root`,
  `an_unreadable_kernel_record_is_signed_unverifiable_and_written_again`;
  lot 2.6.
- **A trusted-installer window has no command to close it early** (R084).
  A window ends at its deadline; a new grant of 1 s re-arms that deadline,
  so the window closes about 2 s later. *Evidence:* internal check Phase 3b
  (R084, three Ubuntu guests).

## Detection coverage

- **A program run through the dynamic loader.** The staging rules judge a
  program the dynamic loader runs (its operand, a library it preloads) as
  if the kernel had executed it, where the agent finds the file the loader
  maps (links followed as the kernel follows them), as it reads the
  process just after the exec. A program the agent cannot place where the
  loader maps it is recorded (R001, Medium) without a response, or judged
  by its name (which may draw no record); a descriptor's link it cannot place is judged as fileless
  code (R004). A loader that only lists or checks a program can still run
  code the program names (a library it names for auditing, `DT_AUDIT`/
  `DT_DEPAUDIT`), so the agent never takes such a listing as harmless:
  glibc's `--list` of a staged program (in `/tmp`, `/var/tmp`,
  `/dev/shm`, a memfd, a FUSE file and the like) is judged as run, for
  any user, whatever the agent read of the file (lot 2.8j, the re-check 1
  of #690: it was a Medium record). `--verify` and musl's `ldd` run
  nothing (Low); musl's loader runs a program it is asked only to list
  (judged as run). The options are taken only from the system's loader by
  its identity (the device and inode of the file at one of the loader
  paths the agent knows: the distributions' native loaders and their
  multilib ones, x32's and the 32-bit `lib32`/i386 ones included): a
  program named as the loader (`ld.so`, a copy, a file a user placed
  under `/nix/store` or `/opt`) is judged as running what it was given,
  and a staged or fileless one is judged as the staged exec it is
  (R002/R003/R004 judge the executed image first, as R001 did). An
  unlinked image R004 does not take as fileless (the parent's own image
  re-executed after an upgrade unlinked it, systemd's upgraded executor,
  a runtime's sealed copy) that is the loader still has its program
  judged (the re-check 2 of #690). After a C library upgrade the new
  loader is recorded at its first exec (at most once a second); in the
  exec sensor's tracepoint mode (a fallback, signed), a loader gone
  before the exec pump read `/proc/<pid>/exe` is not taken for the
  system's: dracut's short-lived `--verify` and trace are then judged as
  runs and killed in COMBAT (a false kill, not a miss). A loader is known
  by the name of the file the kernel executed, at the exec — glibc before
  2.34's `ld-2.NN.so` and musl's `libc.so` included, in a container or a
  chroot too (lot 2.8l) — or, whatever its file's name, by that file: the
  file at one of those loader paths on the host (Debian's optional musl
  loader, `/lib/ld-musl-x86_64.so.1`, is a link to musl's `libc.so`;
  recorded at the agent's start and every minute, so one installed since
  is known within a minute). A loader known by neither is judged as the
  image it is and what it runs is not judged: a copy under another name,
  in a container's image too (compared byte for byte only when its
  standard streams are a socket), and a loader a user brings. A container's
  or a chroot's loader is not the system's: its `--list` and `ldd` are
  judged as runs (an old-glibc build container's or a mock/sbuild chroot's
  `ldd` of a staged file: a record, a kill in COMBAT). A library `--audit`
  names runs in every mode and is judged. *Evidence:*
  `a_loader_known_by_its_identity_not_its_name_has_its_program_judged`;
  `the_dynamic_loader_runs_its_operand`;
  `a_staged_or_fileless_program_named_as_the_loader_is_judged_by_its_image`;
  `an_exempt_unlinked_loader_image_still_has_its_program_judged`;
  `the_multilib_loaders_are_recorded`;
  `the_pump_s_step_records_the_loaders_at_an_unknown_loader_s_exec`;
  `the_system_loader_s_list_mode_of_a_staged_file_is_judged_as_a_run`;
  `a_loader_not_known_yet_is_recorded_at_its_exec`;
  `a_program_run_through_the_dynamic_loader_is_judged_as_if_executed`;
  `a_loader_operand_through_a_proc_view_link_is_judged_as_a_direct_exec`;
  `a_loader_that_only_lists_is_recorded_low_and_one_that_runs_stays_judged`;
  `a_staged_program_glibc_lists_is_never_low_whatever_the_pump_read`;
  `a_header_with_a_wrong_program_header_size_or_count_is_not_known`;
  `no_buffer_of_the_reader_is_larger_than_its_fixed_bound`;
  `a_listed_program_s_auditing_libraries_are_read_from_the_file_it_maps`;
  `a_loader_operand_through_a_symbolic_link_is_placed_where_the_kernel_finds_it`;
  lot 370.
- **`ldd`'s trace of a staged file is told by the loader's environment
  at its exec (lot 2.8j).** glibc's `ldd` runs the dynamic loader in its
  trace mode (`LD_TRACE_LOADED_OBJECTS`), which maps the file and its
  libraries and runs none of their initialisers — but still loads and
  runs a library the traced file names for auditing (`DT_AUDIT`,
  `DT_DEPAUDIT`: glibc 2.34–2.43); dracut traces every file it stages in
  `/var/tmp/dracut.*` so. The eBPF exec program reads the environment of
  a process whose name is a loader's (`ld-*`) as the kernel laid it out,
  before its first instruction: the trace variable set, `ldd`'s own
  variables empty, no other `LD_` variable and no `GLIBC_TUNABLES`. The
  trace is taken only in dracut's own context: run as root, by `ldd`'s
  own command line (the loader and the one file, no loader option), the
  file in a dracut staging tree whose directory is root's and 0700, and
  the file naming no library for auditing as the agent reads its dynamic
  section from the host's file (one it cannot read or parse: no trace).
  Such an exec is recorded Medium, never killed; any other loader exec of
  a staged file is judged as run, whoever runs it — so a user's `ldd` of
  a file in `/tmp`, `/var/tmp` or `/dev/shm` (and root's outside a dracut
  tree, a traced file naming an auditing library, and any trace of a
  memfd) is killed where the posture kills: a false kill of a rare manual
  check, the price of the narrower exemption. What remains, for root
  only, inside a root-private dracut tree: a change of the loader's
  environment by `ptrace` or `/proc/<pid>/mem` between the exec and the
  loader's read of it (a race of microseconds; a process traced at its
  exec is refused), and a swap of the traced file between the loader's
  read and the agent's (or a file another mount namespace of root's
  shows at that name) — root can run its code in many other ways. An
  environment past 128 KiB or 512 reads (one per variable, one more for
  each further 4 KiB of a long one), or a loader run under another name,
  is never a trace (judged as run: a false kill, not a miss — an unread
  variable could be an `LD_AUDIT`). Measured on a real dracut build: the
  loader's environment in dracut's runs holds 92 reads (3.4 KiB) under
  `sudo` on AlmaLinux 9, 105 under `sudo -E` from a 26-variable ssh
  shell; on Ubuntu 24.04 `ldd`'s own environment held 85 reads under
  `sudo` and 91 under `sudo -E` from a 16-variable shell — dracut exports
  some 80 variables of its own, and a kernel package's `kernel-install`
  adds its own. What the caller keeps adds to that: `sudo -E`, `su`
  without `-` and `sudo --preserve-env` keep the session's environment
  (Ubuntu 26.04's sudo-rs ignores `-E`), and a desktop terminal's holds
  some 50 to 75 variables (a non-English locale's `LC_*` ten more). Up to
  lot 2.8j's re-check 2 the bound was 128 reads, which a session of about
  40 variables crossed through a kernel package; 512 now hold a session
  of some 400. Measured in COMBAT: `sudo -E dracut` from a 240-variable
  session (a locale's fourteen, a 1.8 KiB `LS_COLORS`, 200 more) gave the
  loader 317 reads (21 KiB) on AlmaLinux 9, the same variables through
  `sudo env` (as `su` without `-`) 305 — read whole, Log only, the image
  complete; on Debian 13 (dracut 106) 306 and 300; on Ubuntu 26.04 dracut-ng traces no staged file
  (its `ldd` read 325). A trace of 457 reads in dracut's context is
  taken; one of 607, or one whose last variable is an `LD_AUDIT`, is not.
  *Evidence:*
  `dracut_s_trace_of_a_file_naming_an_auditing_library_is_judged_as_a_run`;
  `a_host_file_s_auditing_libraries_are_read_from_its_dynamic_section`;
  `dracut_s_ldd_trace_is_told_by_the_kernel_s_read_of_its_environment`;
  `ldd_s_trace_is_taken_only_in_dracut_s_context`;
  `a_loader_exec_from_var_tmp_not_read_as_ldd_s_is_killed_whatever_its_lineage`;
  `a_loader_s_environment_not_ldd_s_alone_is_no_trace`;
  `only_ldd_s_own_environment_is_a_clean_trace`;
  `a_desktop_session_s_environment_kept_by_sudo_is_read_whole`;
  `ldd_s_trace_mode_is_the_kernel_s_read_at_the_exec_alone`; lot 2.8j.
- **A file of the FIM watch list absent at the start.** Its creation is an
  event with its writer, judged as a change of the file would be. Some ways
  a watched file first appears are reported later with no writer, or not
  at all; from then on the file is watched.
  *Evidence:* `ld_so_preload_created_after_the_start_is_fim_022_with_its_writer`;
  `root_authorized_keys_created_after_the_start_is_fim_004`; lot 370.
- **Files written in a package manager's lineage are recorded Low.** A
  write of a watched file by a process descending from a package manager
  root ran (dpkg, rpm, dnf, apt's lineage), while that package manager
  runs or just after, is recorded Low, not killed — killing a transaction
  would leave a half-installed package — and so is an account tool's change
  to the users database inside one. Unlike a kernel module's, such a write is not checked for a live transaction: a root process in a package manager's lineage has its writes of watched files recorded Low. `/etc/ld.so.preload`, root's `authorized_keys`, the bait files and
  the credential files keep their severity. *Evidence:*
  `package_manager_writes_are_logged_not_killed`;
  `account_tools_in_a_package_transaction_are_recorded_low`.
- **No adversarial campaign yet.** The rules have unit, end-to-end and lab
  tests; on the release candidate each rule was reproduced once, as its
  "How to test" says, on 5 kernels. No independent or adversarial campaign
  has measured them, and no coverage percentage is published. ATT&CK
  coverage means "at least one rule sees the technique", not every way of
  carrying it out. *Evidence:* internal check Phase 4 §4.2 and §7;
  internal check Phase 4b §7.
- **Two exploit-guard rules are not shown on a release build.**
  NN-L-EPG-001/002 fire on a real exploit's effect only (credentials or
  namespaces changed outside the lawful paths); a release build has no
  harmless trigger. Their proof is the end-to-end tests on a debug build.
  *Evidence:* internal check Phase 4 §7.
- **Partial telemetry.** Exec events only: no fork, exit or credential
  change events. DNS is read over UDP only: no DNS over TCP, DoT or DoH.
  *Evidence:* internal check Phase 0 §4.1.
- **Some rules recognise a program by what it is.** The netcat and miner
  rules (`R005_NetcatExec`, `R007_CryptoMiner`) go by the program's name,
  and a reverse shell is recognised by the installed shell the kernel ran,
  not by behaviour. A program the agent does not know is judged only by
  the other rules (where it runs from, what it opens, where it connects).
  *Evidence:* `fires_on_each_netcat_alias`; `fires_on_known_miner_comms`;
  `a_shell_on_an_outbound_socket_is_a_critical_reverse_shell`.
- **Ransomware detection looks for shapes.** It looks for mass rewrites,
  renames to new extensions and high-entropy writes, by one process or one
  unit within a time window. Encryption that does not show those shapes
  may be seen only by weaker signals, or not at all; on its own it raises the posture to
  ENGAGED, not COMBAT. *For you:* keep backups off the host; detection
  does not replace them. *Evidence:* internal check Phase 0, residuals R024,
  R025, R026.
- **Ancestry is followed to a limit.** The agent follows a process's
  ancestors to a fixed depth; a longer chain of wrappers is judged on what
  that depth shows. *Evidence:* internal check Phase 0, residuals R027, R053.
- **Security tools switched off.** The `NN-L-EVA-*` rules recognise only
  the commands in their table. Other ways to stop a security tool may leave
  no record. *For you:* also check from each tool's own status and logs
  that it still runs. *Evidence:* internal check Phase 0, residuals R028,
  R029.
- **Not watched by file integrity.** udev rule directories and initramfs
  hook directories are not watched: a new file there leaves no file
  integrity record. What such a file runs later is judged by the process
  rules. Nor are systemd's generator directories, `default.target`, or the
  boot loader's configuration and the kernel command line it gives
  (`/etc/default/grub`, `grub.d`, `grub.cfg`): what they change takes
  effect at the next boot, before the agent starts ("Root can keep the
  agent from starting at boot"). *Evidence:* internal check Phase 0,
  residuals R039, R040; pre-alpha Phase 3d.
- **Some exemptions are wider than they should be.** A few exemptions for
  package managers and developer tools (npm under a system prefix, go,
  database initialisation) trust the tool by identity. They are listed in
  [UPGRADE_NOTES_WAVE4.md](UPGRADE_NOTES_WAVE4.md) §34 and §39 and will be
  narrowed. *Evidence:* lots 346 and 347.
- **An AppImage's own program is judged as the image's.** The program an
  AppImage serves from its read-only mount is judged like the image file
  the user ran, so a desktop app does not draw a "run from `/tmp`" record
  at each launch. The tie is made from what the kernel shows of the mount
  and the image's daemon; a user who controls their own image's runtime
  can make files of their own be judged as the image's, which are
  programs they could run from their home anyway. What the program then
  does is judged as for any user program. *Evidence:*
  `an_appimage_program_is_its_image_s`; lot 355.
- **A file system that does not answer leaves exec facts not verified.**
  To judge a program it runs, the agent reads facts about the program's
  files, with a short deadline and fairly between users, never on the
  exec pumps themselves; a FUSE file system is never read. A fact not read
  in time is judged not verified, never trusted, and the exec sensor is
  signed degraded (`exec_reads_unanswered`; `exec_readers_held` while a
  share of the reader is held; `exec_reads_slow`, naming the user, when
  slow reads slowed the exec pump). A user's subordinate ids
  (`/etc/subuid`) count as that user. An id from 65536 up that the agent
  cannot give one known user is *unattributed*: every such id while the
  ranges are not published (before the first publish, and always with the
  file-open sensor on its tracepoint), or while `/etc/subuid` cannot be
  read; an id of a range whose owner `/etc/passwd` does not name (an sssd
  or LDAP user's), of overlapping ranges or of a gap; an id past every
  range (a range added since the agent last read the file, a domain account with a high
  uid). The unattributed ids have one share of the reader together, one
  read at a time: they can make each other's facts unverifiable, never an
  attributed user's, root's or the system accounts', and that share held
  is signed once while it lasts (`exec_readers_held`). One user cannot
  make another user's facts unverifiable; two users acting together can
  hold the users' share, and that is signed (`exec_readers_held`). *For
  you:* such a degradation in `nn-admin status` is worth a report, with
  the file systems mounted at the time
  (`findmnt -t fuse,fuseblk,nfs,nfs4,cifs`).
  *Evidence:* `one_uid_cannot_starve_root_s_reads`;
  `one_user_s_subordinate_ids_starve_no_other_user`;
  `unattributed_ids_none_published_starve_no_attributed_user`;
  `unattributed_ids_subuid_unreadable_starve_no_attributed_user`;
  `unattributed_ids_owner_not_in_passwd_starve_no_attributed_user`;
  `unattributed_ids_past_every_range_starve_no_attributed_user`;
  `the_slow_records_never_crowd_out_the_exec_signals`;
  `an_exec_step_that_never_answers_is_not_waited_for`; lot 366.
- **After a long suspend, a record can name an earlier program.** A
  process id reused after the host spent a long time suspended can be
  taken for a process that held it before the agent started (a laptop
  whose agent restarted since). The record then names that earlier
  process's program, while what ran is still judged by its own exec.
  *For you:* a record whose program does not match what you ran, on a
  host that was suspended, is worth a report. *Evidence:* lot 360.
- **Children that only fork.** A process that forks without running a new
  program is judged by its parent's image. A few fork-only children are
  judged by their path rather than their image, or on their parent's
  earlier image. A program name the kernel cut inside a multibyte
  character is not tied to its image.
  *Evidence:* `fork_only_connects` tests (lot 360); lot 360.
- **A TLS fingerprint is not an identity.** `NN-L-NET-003_BadJa3` records a
  listed JA3 or JA4 at Medium and never acts on it. *Evidence:* internal
  check Phase 4 §4.4.
- **Prevention is experimental and off.** The exec policy, the exec
  quarantine and the copy-on-first-write guard are off by default. Under
  `alpha` they would only observe anyway. *Evidence:*
  `every_enforcing_switch_takes_the_resolved_gate`; internal check Phase 4
  §7.
- **The exec quarantine after a crash of the agent.** With the quarantine
  on, a stop of the agent releases every process it held, also when its
  controller is busy (since the fix of #633). After the agent was killed
  (SIGKILL, the OOM killer) the processes it held stay stopped until the
  next start, which releases them only when the quarantine runs again; a
  start with it off or degraded, and `uninstall.sh` after such a crash,
  leave them stopped. *For you:* after a crash of an agent with the
  quarantine on, start it again before you uninstall it. *Evidence:*
  `the_next_start_releases_what_a_killed_agent_held`.
- **A held process can be resumed by its own session before the verdict.**
  The exec quarantine stops a process with `SIGSTOP` and resumes it with
  `SIGCONT` itself; nothing refuses a `SIGCONT` from the held process's own
  session (`kill -CONT`, `fg`) while it waits for its verdict, so "before
  its first instruction" holds against code in the image, not against the
  caller. *Evidence:* `the_kernel_stops_only_a_process_its_map_names`;
  `a_clean_new_binary_is_resumed_cached_and_recorded_once`.
- **A file system that does not answer on the way to a mount point.** A
  FUSE daemon, a hard NFS or CIFS mount whose server is down, an automount
  in progress: while it does not answer, the root of a mount beyond it is
  not read — that mount's files are reported without their path, and it is
  no guarded root of the exec quarantine meanwhile — signed
  (`mount_roots_unanswered`). With four such mount points at once, the
  other mount roots the kernel's path cache cannot give (all of them on a
  ZFS root) are not read either until one answers. An exec-quarantine
  candidate on such a file system is decided as not scannable (the
  default policy, `--exec-quarantine-on-expiry`), and so are its user's
  next candidates while that read is held (`exec_reads_unanswered`): one
  held read per user, at most 16 users at once, past them every user's
  (`exec_readers_held`); root's own share is two, so root running files
  from two such file systems makes its next candidates not scannable
  meanwhile. A credential file's owner under such a file system, or under
  any FUSE, is unknown: the credential rules only report. The package
  databases are asked about a candidate only through directories of
  root's that no one else may write (`rpm -qf` waited 500 ms): a packaged
  file elsewhere is scanned instead. Any stall of the quarantine's
  controller lets every exec run unheld and unreported: signed from the
  next heartbeat (30 s) while it lasts (`execq_stalled`) and with its
  count after (`exec quarantine fail-open … did not beat within 1500 ms
  for N`). *Evidence:*
  `a_root_behind_a_file_system_that_does_not_answer_is_not_waited_for`;
  `mount_roots_read_together_are_each_the_mount_s_own`;
  `a_guarded_point_a_silent_fuse_covers_is_read_without_waiting`;
  `a_candidate_on_a_file_system_that_does_not_answer_is_not_scannable`;
  `a_share_held_refuses_at_once_and_is_signed_once`;
  `a_credential_owner_under_a_fuse_that_does_not_answer_is_not_waited_for`;
  `a_package_lookup_is_only_for_a_path_no_user_can_mount_on`;
  `a_candidate_off_a_package_path_is_scanned_though_listed`;
  `a_late_beat_is_signed_with_its_count_after_the_first_beat`;
  `a_beat_names_a_controller_that_does_not_beat_until_it_beats`; lot 2.8q.
- **A user's FUSE over their own home mount point.** Where a home is a
  mount of its own (NFS or autofs homes, ZFS datasets, `systemd-homed`,
  `pam_mount`), its user may mount a FUSE over it, a directory they own:
  the exec quarantine then no longer publishes that home's root as a
  guarded root, and a file under the home reached through a working
  directory or a descriptor kept from before the cover runs neither held
  nor scanned, unsigned. The exec rules still see the exec. Homes on the
  root file system or on a mount at `/home` keep their guard (`/home` is a
  guarded point). *Evidence:* review of lot 2.8q.
- **`sudo` and `su` stay stopped after a held command is resumed
  (enforce mode).** A command the exec quarantine holds is in group stop.
  When it is `sudo`'s or `su`'s own command (`sudo ./install.sh`, `sudo
  /tmp/x.run`, Ansible `become` with the `script` module, a CI step
  `sudo ./setup.sh` in a build directory under `/home`), `sudo` and `su`
  see their command stop and stop themselves too (in `sudo`'s pty mode,
  the default on current Ubuntu and EL, its whole process group); the
  quarantine's resume continues the command, not them. At a terminal the
  shell prints `Stopped` and `fg` continues; a script or a CI job hangs
  until killed. Observe mode never stops, so it is not affected. *For
  you:* continue the stopped `sudo` or `su` and its process group
  (`kill -CONT -- -<pgid>`, or `fg` at the terminal), or keep the exec quarantine in observe mode where
  scripts run held files through `sudo` or `su`. *Evidence:* lab of lot
  2.8q (ubuntu2404 and alma9: a held file run through sudo stopped with
  it until its group was continued); review of lot 2.8q.

## False positives you may see

Under `alpha` a false positive is only a record. Its `response` field
reads `would have: <action>` when `enforcing` would have acted. The
[rule catalogue](https://github.com/northnarrow/northnarrow-new/blob/main/docs/detection/RULE_CATALOGUE.md)
lists the known false positives of each rule.

- **The system daemons are spared, by their executable (lot M19).**
  `systemd-journald`, `systemd-udevd` and a package manager proper are
  never killed or contained, and never make the ladder isolate the host
  (COMBAT_RECOVERY.md §3.6); what they attempt is still refused and signed.
  The package managers written in Python (`dnf`, `yum`,
  `unattended-upgrade`) run the interpreter's binary and are not
  recognised: the `dpkg` that `apt` and `unattended-upgrade` start is, and
  so is an `rpm` started on its own — on EL8/EL9 `dnf` starts none (it
  runs the transaction in-process through librpm). A power loss *during* an
  install or upgrade, before its sync, can still leave a half-installed
  tree (the transaction's rollback or a re-run repairs it); one after the
  sync no longer loses `admin.pub` or the install manifest. What made the
  agent contain `systemd-journald` once in the lab — on the boot after the
  whole development machine lost power during an install — was not found
  again: 14 power-offs of a guest (Ubuntu 24.04 on ext4, AlmaLinux 9
  on xfs, Debian 13), during an upgrade and right after a fresh install,
  each followed by journald replacing its uncleanly closed files, raised no
  COMBAT and no response. Should it recur, journald stays out of reach
  where the agent can read its image (it holds `CAP_SYS_PTRACE`, as
  shipped; without it journald can be contained again), and the signed
  record names the trigger.
  *Evidence:* `the_host_s_system_daemons_are_never_contained_or_killed`,
  `a_system_daemon_offender_is_never_contained_and_never_isolates`,
  `every_agent_start_of_the_installer_follows_a_durable_sync`; lot M19.
  No response state survives a reboot to be applied to the process that
  holds a PID next: the containment record is on tmpfs and only reported at
  start, the actions journal's unanswered intents are answered "not known",
  the exec quarantine's held processes and every BPF map die with the boot,
  and the state files that outlive it are bound to their boot's id.
- **What a spared system daemon runs in-process is spared with it** (lot
  M19). The guard spares the process — an RPM `<lua>`
  scriptlet inside `rpm` or `dnf5`, a `dnf5` plugin, a library root
  preloads into `dpkg` are that process. What they attempt against the
  agent is still refused by the kernel and signed; they are not killed. On
  EL8/EL9 `dnf` (Python, librpm
  in-process) is not recognised as a package manager at all, nor is one run
  from a service with a mount namespace of its own; without
  `CAP_SYS_PTRACE` no system daemon is spared (its image cannot be read).
  *Evidence:* `the_host_s_system_daemons_are_never_contained_or_killed`,
  `a_spared_daemon_does_not_use_up_the_episode_s_neutralize`,
  `a_spared_daemon_s_connects_drive_no_neutralize`; lot M19.
- **An SSH session is never spared, an administrator's included** (lot
  M19). The agent spares the SSH service's listener only — the host's sshd
  image, the MainPID of `ssh.service`/`sshd.service` — and judges every
  session's processes like any other: the connection's `sshd`/
  `sshd-session`, the shell, what it runs and its tunnels. A session cannot
  be told an administrator's from an intruder's (logind's record is a file
  root writes; before OpenSSH 9.8 a root login's shell is the session
  leader's own child). An operator whose session the ladder contains loses
  it: the way back in is the console and break-glass (COMBAT_RECOVERY.md
  §3.6). The listener's MainPID is asked of systemd (`systemctl show`, at
  most 2 s); if it cannot be asked, the listener is not spared either.
  *Evidence:* `the_ssh_listener_is_the_main_pid_of_the_ssh_unit`,
  `an_ssh_session_s_shell_is_not_spared`,
  `an_ssh_tunnel_child_is_not_spared`,
  `a_copied_sshd_binary_is_not_spared`; lot M19.
- **Do not switch a host that matters to `enforcing` yet.** The
  benign-workload harness (lot 2.8a; results in
  `docs/validation/results/benign-2026-11-30-*.md`) ran ordinary
  administration under `enforcing` on Ubuntu 24.04 and AlmaLinux 9. A
  backup of `/etc` with an rsync mirror, followed by a cron drop-in
  install, took the posture to COMBAT, and NEUTRALIZE signed attempted
  kills and quarantines of benign processes (the targets had already
  exited). The `utempter` helper of `script -qec` (the terminal
  `install.sh` needs) was a kill target too (`NN-L-FIM-019`) until lot
  2.8j, which spares the packaged helper's own append (the entry below).
  The `alpha` profile records instead of acting, by design
  ([`ALPHA_PROFILE.md`](ALPHA_PROFILE.md)); the harness itself ran only
  `enforcing`. The rest of the noise and COMBAT-safety work is planned
  right after `v0.1.2-alpha`. *Evidence:* lot 2.8a;
  `the_packaged_utempter_appending_login_records_is_no_tamper`.
- **The exemptions of lot 2.8j trust a process's own identity, and what
  it may still be made to do.** Each holds for one packaged program, by
  the file the kernel executed (its device and inode at its packaged
  path), as root where root runs it — never for a lineage or a name.
  What remains, each needing root (or, for wtmp, the `utmp` group):
  - `NN-L-FIM-019`: the packaged `utempter`'s append of whole records is
    spared when the kernel's record says it made every write since the
    file's last record; the marker is not atomic, so a write racing the
    helper's can be lost from it. A login's own write in the same record
    as a terminal's helper keeps the High (two writers). Other login
    writers (`sddm-helper`, `cockpit-session`, `xrdp-sesman`, `dropbear`,
    FTP and Samba sessions, `pppd`) are not yet known to the rule: under
    `enforcing`, each draws High and a kill.
  - `NN-L-FIM-025`: `dracut-install` (or the packaged `cp` it runs) copies
    a file with the capability the file already carries; nothing compares
    the copy's capability with the source's — a capability binary root
    placed where dracut picks it up is copied into the image unrecorded
    (the image is root's, in a 0700 directory). The `cp` is known by its
    file at `/usr/bin/cp` or `/bin/cp`: where `cp` is a link of a
    multi-call binary (uutils' coreutils, Ubuntu 26.04's default),
    `dracut-install`'s copy without a clone keeps the High and the strip.
    On Ubuntu 26.04 (lab of lot 2.8j) dracut's own build staged the
    capability binary without its capability, so it drew nothing; the
    helper run by hand into such a tree drew the strip.
  - `R009`: the packaged preconfigure judges no package of its own: root
    running it on a crafted package gets Low for the `config` script it
    names.
  - `NN-L-CHAIN-008`: code loaded into the package manager's own process
    (a dnf plugin; an apt method or configuration; a plugin or option
    the user running `sudo dnf` names with `-c`/`--setopt`, which is that
    user's configuration, not root's) or into `podman pull` (a registry
    of the caller's choosing) leaves the host unrecorded by this rule;
    `skopeo` and `buildah` under `sudo` still draw the Medium record.
    What identifies the transaction's own download is checked and what is
    not: the flow's process runs a file at a package manager's path
    (`PACKAGE_MANAGER_EXES`) or directly in `/usr/lib/apt/methods/`, the
    device and inode the kernel executed being the host's file at that
    path now (not a copy, not another mount namespace's file), inside a
    root package transaction — the file is NOT checked against the
    package database. `/usr/lib` is frozen only inside the agent's
    trusted-installer windows, not during an ordinary `apt` run, so a
    root shell escaped from `sudo apt-get` can add a file to
    `/usr/lib/apt/methods/` and its flows are spared (a creation there is
    not FIM-001's change of a file), or point apt's genuine methods at any
    address; such a shell has other ways out of the host anyway (a
    transient unit outside the sudo lineage).
  *Evidence:* `a_write_of_wtmp_that_is_not_the_packaged_utempter_s_append_keeps_the_kill`;
  `a_grant_that_is_not_dracut_s_own_copy_keeps_the_strip`;
  `a_root_exec_from_tmp_that_is_not_debconf_s_preconfigure_keeps_the_kill`;
  `chain008_spares_a_package_transaction_s_own_download_only`;
  `chain008_spares_only_the_packaged_podman_s_pull_and_the_transaction`;
  lot 2.8j.
- **Expected on a quiet host, at Low:** one `NN-L-BPF-002` at each start
  of the agent or the watchdog; records at boot for systemd's own BPF
  programs; logrotate's daily run; on Debian 13 and Ubuntu 26.04 cloud
  images, cloud-init's netcat at each boot (`R005_NetcatExec`); on Ubuntu
  26.04, systemd's own BPF feature probes, refused and recorded
  (`NN-L-AT-001`). *Evidence:* lots 340 and 344; internal check Phase 2b
  §4.2.
- **Container runtimes**: see "Containers" below.
- **Builds and tests that run from `/tmp`.** A build that runs what it
  unpacked in `/tmp` is `R001_ExecFromTmp` High (a person's; the kill held
  below COMBAT). A person's `go test` and `go run` with the packaged `go`
  (`/usr/lib/go-<version>`, `/usr/lib/go`, `/usr/local/go`, the snap) are
  recorded Low (lot 369; lot 372 for Go 1.21 and later, whose link command
  the sensor reads cut). Still High, by design:
  - a `go` outside those trees — one a `GOTOOLCHAIN` switch downloads into
    the module cache (`~/go/pkg/mod/golang.org/toolchain@…`), one unpacked
    in a home — and its build output: the agent knows the packaged
    toolchain only;
  - a link whose arguments pass 30 KiB (`go` then hands the linker a
    response file, `@file`, whose `-o` the agent does not read);
  - `go run` with `GOCACHE` under `/tmp` or `/var/tmp`: from Go 1.24 a
    program already in the build cache runs from the cache itself, not
    from the work directory, and is judged as any exec from there (with
    the default `GOCACHE`, in the home, it is no staging exec at all).
  - a CI runner account with a login shell and a regular uid counts as a person: its `go test` and `go run` are recorded Low, like a developer's.
    A service account with no login shell, and root, stay judged.
  What a person's own build flags or build cache make `go` produce is the user running their own code — Low by design, as a module of their own.
  *Evidence:* lots 346, 369 and 372.
- **npm installed with nvm or in a home directory.** It is not exempt:
  `npm ci` there can raise the posture to ENGAGED. *Evidence:* lot 346.
- **Desktop sessions.** Services started by a user's systemd manager are
  not vouched for, so a desktop draws more records than a server.
  *Evidence:* internal check Phase 0, residuals R052.
- **Heavy ordinary writes.** Database initialisation (`initdb`), container
  image unpacking (containerd, k3s), `rsync --inplace` and large builds can
  raise the posture to ENGAGED through the mass-write signal. An initramfs
  rebuilt by hand with dracut 106 or later (dracut-ng) strips each file
  it staged: the packaged strip run by root in dracut's root-private
  staging tree under `/tmp` or `/var/tmp` is not counted; with dracut's
  temporary directory set elsewhere the rebuild still raises ENGAGED.
  *Evidence:* lots 346 and 347; internal check Phase 0, residuals R055;
  `dracut_s_strip_of_its_staged_files_does_not_raise_the_posture`, lot
  2.8l.
- **Backups and searches.** A backup tool, `tar` or `grep -r` that reads a
  watched credential file or a canary is recorded like any other reader.
  *Evidence:* internal check Phase 0, residuals R056.
- **Admin tasks not measured yet.** `ssh-copy-id`
  (`NN-L-FIM-004_AuthorizedKeysModified`), a systemd timer installed outside
  a package (`NN-L-FIM-009_SystemdUnitDropped`), an installer run from
  `/tmp` that connects out (`NN-L-NET-008_OutboundFromTmpExec`): recorded
  High. *Evidence:* internal check Phase 0, residuals R054. A snap
  install's own units (the snap's mount and service units, written by the
  host's snapd, the process its systemd unit runs, in the unit's cgroup) are
  recorded Low. The agent trusts snapd's units as the snapd service's own,
  as it trusts a package transaction (the package-manager boundary above);
  root changing what a system service runs is the act to watch for. *Evidence:*
  `the_host_s_snapd_writing_its_own_units_is_low_and_nothing_else_is`,
  `snapds_identity_is_snapd_services_process_with_clean_marks`; lot
  367.
- **DNS resolvers outside the system trees**, or run in a unit with a name
  the agent does not know: judged as any process, so their DNS traffic can
  draw DNS records ([UPGRADE_NOTES_WAVE4.md](UPGRADE_NOTES_WAVE4.md) §34).
  *Evidence:* lot 344.
- **Purging another package that has systemd units.** The package tool
  tries to remove empty unit directories, the agent's own among them. The
  agent refuses that and records `NN-L-AT-001`. The purge completes.
  *Evidence:* internal check Phase 0, residuals R057.
- **Stopping the agent by hand.** `systemctl stop`, `kill` or `restart` of
  the agent outside a window is refused and recorded `NN-L-AT-001` High.
  Use a window ([INSTALL_UPGRADE_UNINSTALL.md](INSTALL_UPGRADE_UNINSTALL.md)
  §3.7). *Evidence:* `deploy/lab/adversarial/anti-tamper.sh` (C01).
- **The host's own boot, shutdown and package routine** (lot 373, the
  rc7 soak). Recorded Low or not at all now, each by identity:
  - the agent re-creating its `/run/northnarrow` control-surface files at
    every boot (no `NN-L-FIM-024`);
  - `sudo bpftool prog show` (or `map list`, `cgroup tree`) with the
    packaged bpftool: still refused, `NN-L-AT-001` Low, no posture; in
    observe mode, where the kernel lets the handles through, one
    `NN-L-BPF-002` Low record per bpftool process, no posture;
  - rsyslogd's last flush and `systemd-update-utmp`'s record at shutdown,
    judged by what the kernel recorded at the write;
  - a package's postinst running `setcap` with a narrow capability
    (`cap_net_raw`, `cap_net_admin`, `cap_net_bind_service`, `cap_sys_nice`,
    …: `ping`'s, `gst-ptp-helper`'s) on its own files in its transaction
    (`R012` Low);
  - systemd-timesyncd, chronyd or ntpd polling UDP 123 as their service
    account, in their unit's cgroup, started there and never injected (no
    `NN-L-NET-013`).

  Still recorded High: `sudo logrotate -f` by hand (by design, lot 340); a
  `setcap` from a session or on a file of no package; any grant in a
  package transaction beyond the narrow set — a capability equivalent to
  root (`cap_setuid`, `cap_sys_admin`, `cap_dac_override`, …), `=ep` — on
  `R012` and on `NN-L-FIM-025` (kept, not stripped); a bpftool `map dump`,
  `update`, `pin` or `detach`, or any other program's handle on the agent's
  objects; any other program beaconing to UDP 123. chronyd and ntpd keep a netflow allowlist entry by identity: their flows are not judged as beacons, whatever the port (a residual, named). 
  Expect on the RPM family: `NN-L-FIM-025` High (Log, kept, not stripped)
  at each install or upgrade of a package that ships a root-equivalent file
  capability (`shadow-utils`' `newuidmap` with `cap_setuid`, `newgidmap`
  with `cap_setgid`): a package transaction cannot vouch for such a grant.
  A capability number the text spells with a leading `0` (octal), in hex or
  with a sign is read as libcap reads it or not at all, and is then High.

  Residuals:
  - **A package's own files.** A file is taken as a package's from the
    package database, which a package's own root scripts can change; a
    malicious package can also ship a helper of its own. A
    narrow capability on such a file is Low: the trust boundary every package
    transaction already is (root installs what it likes through the real
    package manager). The narrow set includes `cap_net_admin`
    (`gst-ptp-helper`'s, `dumpcap`'s): a malicious package's helper with it
    lets whoever runs it change the network's configuration, the host
    firewall included.
  - **The packaged `systemd-update-utmp` itself.** Root that runs the packaged binary has its appends of whole records kept. A rewrite made
    before an exec of it, through an inherited descriptor, is another
    writer's and stays High; but a rewrite in place made under the packaged binary's own identity, by code root placed in it, is not recorded by `NN-L-FIM-019` (a residual, named); the same holds for a process that takes on that identity.
  - **bpftool listings.** A listing by root that is proven the packaged
    bpftool's has its refused handles recorded Low (`NN-L-AT-001`), and in observe mode its handles by id one Low record (`NN-L-BPF-002`, which does not say which object was asked for); the proof does not cover everything such a process can do with them. In enforce mode the refusal stands, and every other operation (a detach, a dump's or an update's
    handle) keeps its own High record.
  - A bait created with no kernel record of its writer that holds the bait's
    own content is High, not Critical (no writer to act on).

  *Evidence:* lot 373;
  `the_agent_s_own_runtime_bait_is_no_creation_by_an_unknown_writer`,
  `a_root_listing_by_the_packaged_bpftool_is_told_from_a_handle_grab`,
  `a_shutdown_record_of_the_packaged_utmp_is_kept_by_the_kernel_s_facts`,
  `an_exec_between_two_writes_is_another_writer`,
  `a_postinst_setcap_of_a_root_equivalent_capability_stays_high`,
  `fim025_a_root_equivalent_grant_in_a_package_transaction_stays_high`.
- **The host's rotations, boots and package installs** (lot 376, the rc9
  soak). Judged by identity now:
  - rsyslogd's appends to a log logrotate re-created, its last flush at the
    shutdown included: the new file is measured from the size it had when
    watched (no `NN-L-FIM-005`);
  - the first `sudo` of a session after a boot: its read of
    `/etc/sudoers` at the invoking user's uid is told by the image the
    kernel recorded at the open (no ALERTED posture);
  - a packaged program the user's own service manager starts (podman's
    quadlet user generator on Debian 13, whose `systemd-user` PAM stack
    sets no login uid) reading `/etc/passwd` for a name lookup;
  - `pg_createcluster`'s free-port probe in PostgreSQL's postinst:
    `NN-L-NET-019`/`-006` Low;
  - a package transaction's unit writes: one `NN-L-FIM-009` Low record per
    package-manager process within 15 minutes, the rest counted.

  Still recorded High: `sudo logrotate -f` by hand, now on logrotate at the
  rotation (`NN-L-FIM-005`; for `wtmp`/`btmp` also `NN-L-FIM-019`, with no
  kill when the packaged logrotate runs as root with root's configuration
  only and renames the file away — the review of #583); a truncation of a
  log by any other writer, which keeps `NN-L-FIM-019`'s kill;
  `cat /etc/login.defs` from a session (ALERTED).

  Residuals:
  - **A log moved away.** A watched log moved away is recorded as moved
    (the drift row `Renamed` and a line in the journal), not as a High:
    `NN-L-FIM-005` judges modifications only. A file that appears later at
    its path is checked as a creation by an unknown writer.
  - **`NN-L-AT-001`'s boot burst.** The BPF cross-view's baseline of
    systemd's programs (~30 Low records at each boot) is signed once per
    program, a sole trace by design (lot 356); not coalesced.
  - **A listener a package's own maintainer script starts.** It is
    recorded Low (`NN-L-NET-019`/`-006`), naming the package: the agent
    trusts that script as it trusts the package. A listener started from
    an APT or dpkg hook, or from an rpm scriptlet, stays Medium.
  - **A user's service manager launching a unit with no identity.** R004
    tells an exec with no identity (the agent's start, a lost handoff) of
    `/proc/self/fd/N` as systemd's executor only for PID 1's forks, by PID
    1's own descriptor `N`; a user manager's launch in that window stays
    Critical (a user may change its own manager's child before the exec).

  *Evidence:* lot 376;
  `a_rotated_log_is_judged_on_its_renamer_and_its_new_file_from_its_own_size`,
  `sudo_s_own_read_before_its_exec_is_known_is_told_by_its_image`,
  `a_user_manager_s_packaged_generator_reading_passwd_is_no_sensitive_access`,
  `net_019_a_package_transaction_s_own_program_binding_the_wildcard_is_low`,
  `fim_009_a_package_transaction_s_unit_writes_are_one_record_per_process_and_window`,
  `a_hand_rotation_by_the_packaged_logrotate_with_root_s_configuration_is_high_never_a_kill`,
  `net_019_an_apt_hook_s_packaged_relay_listener_is_no_package_s_own`,
  `pid_1_s_executor_launch_without_an_identity_is_told_by_pid_1_s_descriptor`.
- **A login's end, a FUSE mount, rootless Podman, a shutdown** (lot 378,
  the rc10 soak). Judged by identity now:
  - the user's service manager's `(sd-pam)` closing its PAM session when
    the manager stops (some seconds after a login ends): its reads of
    `/etc/login.defs` and `/etc/passwd` as the user, told by the kernel's
    record of its fork and the lineage of PID 1's launch of
    `user@<uid>.service`, or, for a manager older than the agent, by the
    start's scan and its cgroup (no ALERTED posture). Lot 385: that cgroup
    is the manager's scope by the id the start's scan read — systemd
    removes the scope a few milliseconds after `(sd-pam)` reads, and a
    judgement that came later found no scope and raised ALERTED (a login
    made before the install, then idle: seen by the external tester). On every systemd the
    alpha supports: 255 and later (`(sd-pam)` forked by the executor,
    Debian 13, Ubuntu 24.04 and 26.04) and before 255 (Ubuntu 22.04's 249,
    Debian 12's 252: no executor, `(sd-pam)` a fork of PID 1's own fork
    made before it executed the manager, running the packaged systemd);
  - podman's quadlet user generator as systemd runs it, under
    `(sd-exec-strv)` (a fork of the user's manager that never executes),
    told by the kernel's anchor of its fork;
  - the packaged setuid `fusermount3`/`fusermount` (and `newuidmap`/
    `newgidmap`) looking up its caller's name in `/etc/passwd` (an
    AppImage's runtime mounting its image);
  - rootless Podman's runc copy of itself under conmon (and rootless
    Docker's under its shim), the manager told by the file the kernel
    executed in the runtime's own mount namespace (no R004 Critical);
  - the exploit guard's degraded evidence while systemd stops the host:
    `NN-L-EPG-001` Medium ("unknown"), the posture not driven.

  Still recorded: `cat /etc/login.defs` or `cat /etc/passwd` without a
  login uid (ALERTED); a /tmp copy of the executor or of `fusermount3`; a
  foreign memfd exec, rootless or not (R004 Critical); a credential change
  the guard saw happen, at a shutdown too (`NN-L-EPG-001` Critical); the
  guard's degraded evidence while the host runs (High).

  Residuals:
  - **A manager older than the agent.** A manager that started before the
    agent (a login racing the agent's start at a boot, the agent restarted
    during a session) left no record of its launch: its `(sd-pam)` is told
    by the agent's start's scan (`(sd-pam)` running the packaged executor
    as the user — before systemd 255, the packaged systemd —, its parent
    the packaged systemd as the user, PID 1's child) and by its cgroup at
    the open, the manager's own `user@<uid>.service/init.scope` (its id as
    the scan read it, lot 385). A process
    of the user's running that packaged program since before the agent's
    start, moved by the user into that scope, reading `/etc/login.defs` or
    `/etc/passwd` is not told from it. A manager the agent saw launched whose fork record the
    kernel lost still raises ALERTED once at its stop.
  - **An exploit at a shutdown with a lost task record.** While systemd
    stops the host, a task the guard finds without its record and holding
    privilege is Medium, not High: the shutdown starts and stops every
    unit at once, and the evidence cannot tell a legitimate start from a
    write in place. A change the guard sees happen stays Critical.

  *Evidence:* lot 378;
  `the_user_manager_s_sd_pam_closing_its_session_is_no_sensitive_access`,
  `the_user_manager_s_sd_pam_is_known_from_the_sweep_and_the_start_s_scan`,
  `the_sd_pam_of_a_manager_older_than_the_agent_is_told_by_its_cgroup`,
  `the_sd_pam_of_systemd_before_255_is_known_by_its_fork_and_its_manager_s_first_exec`,
  `the_sd_pam_of_systemd_before_255_closing_its_session_is_no_sensitive_access`,
  `the_quadlet_generator_under_sd_exec_strv_is_its_manager_s_program`,
  `the_quadlet_generator_under_sd_exec_strv_reading_passwd_is_no_sensitive_access`,
  `the_packaged_fuse_mount_helper_looking_up_its_caller_is_no_sensitive_access`,
  `a_rootless_runtime_s_copy_under_a_manager_of_its_own_mount_namespace_is_not_fileless`,
  `degraded_evidence_at_the_host_s_shutdown_is_unknown_at_most_medium`,
  `the_guard_s_degraded_evidence_at_a_shutdown_is_unknown_and_drives_nothing`.
- **Rootless Podman's uidmap tools, name lookups, a user's `modprobe`,
  containerd's task bundles** (lot 380, the rc11 soak). Judged by identity
  now:
  - the packaged `newuidmap`/`newgidmap` reading `/etc/login.defs` as
    their caller;
  - a packaged program's read-only open of `/etc/passwd` (a name lookup:
    `id`, `whoami`, `ls -l`), by the file the kernel executed, unless the
    program is a file tool, a shell or an interpreter — that class is the
    executed file's, by its identity: a multi-call binary under any name
    (uutils, busybox) is a tool, an alias the tool it resolves to, the
    dynamic loader judged by its operand. On Ubuntu 26.04, whose `id`,
    `whoami`, `ls` and `stat` are uutils' one file, their read without a
    login uid stays ALERTED;
  - a user's `modprobe` gone before the exec pump read it, its credentials
    read from the process that forked it: Low when that process held no
    uid 0 and no capability in PID 1's user namespace (or ran in a user
    namespace of its own, rootless Podman) — within bounds: a forker of at
    most 32 threads, read at most twice a second for one forker and eight
    times for all; past them it is not read and the exec is judged as
    before (High for a user's, never Low);
  - containerd writing and removing its task bundles under
    `/run/containerd` (and dockerd under `/run/docker`), from its unit.

  Still recorded: `cat`, `cut`, `python3` or a shell reading `/etc/passwd`
  without a login uid, uutils' file under any name, the loader running
  `cat`, `nawk`, `pager`, and any reader but those named reading
  `/etc/login.defs` (ALERTED); a copy of a packaged program; a user's
  `modprobe` whose forker holds a uid 0 or a capability (High); another
  unit's burst under `/run/containerd`. A service account's read of
  `/etc/shadow`, `/etc/gshadow` or `/etc/sudoers` is now quiet only for
  the authentication stack and Exim, by the file the kernel executed
  (external audit POS-007): any other daemon in the `shadow` group, the
  loader, uutils' links, `getent shadow` raise ALERTED.

  Residuals:
  - **A file re-read after an exec.** Since lot 1.4 a read-only open
    that a process repeats after it executes another program is recorded
    again, under the new program. One narrower case is left: the same
    executable run again within the second, whose new memory map lands at
    the old one's address, is still taken for a repeat (that read is
    already recorded, under the same program). A write is always
    recorded.
  - **A forker that gave up its privilege** between the fork and the
    pump's read is taken for one that never held it (only root's own
    process can; R018 judges any module its fork loads). A `modprobe` a
    shell `exec`s in its own place is not read from its forker (High as
    before for a user's, when it exited first).
  - **Packaged readers off the tool list** (`getent passwd`, `sqlite3
    /etc/passwd`) read `/etc/passwd`, world-readable, without a sensitive
    access; so does a fork whose image at the open is another packaged
    program's. The list is best effort.
  - **dockerd's container setup in a burst** (a known false positive;
    Docker's own `overlay2` image store): twenty or more containers
    started and removed within a minute raise ENGAGED through the
    mass-write arm, a posture change only in the observe-only profile —
    dockerd writes each container's init files through the layer's overlay
    mount, which the kernel does not place under `/var/lib/docker`. A CI
    host running Docker builds may meet it.

  *Evidence:* lot 380;
  `the_uidmap_tools_reading_shadow_s_settings_is_no_sensitive_access`,
  `a_packaged_program_s_name_lookup_is_no_sensitive_access`,
  `a_tool_gone_before_the_read_is_judged_by_its_forker_s_credentials`,
  `a_user_s_modprobe_gone_before_the_read_is_judged_by_its_forker`,
  `a_passwd_reader_is_judged_by_the_file_that_runs_not_by_its_name`,
  `the_loader_is_judged_by_its_operand_and_an_alias_by_its_file`,
  `a_service_account_s_shadow_read_is_quiet_only_for_its_packaged_consumers`,
  `the_forker_route_is_bounded_per_forker_and_per_second`,
  `containerd_replacing_its_task_bundles_under_run_raises_nothing`,
  `a_unit_s_directories_share_one_tag`.
- **Package builders in a chroot** (pbuilder, mock) may draw new records:
  a recent change made the checks of sudo and su stricter. We are watching
  for them. *Evidence:* lot 351.
- **Many hashed DNS names under one domain.** A program that resolves many
  long, random-looking names under one domain in a short time (a security
  product's reputation lookups by hash, a client of many hashed
  sub-domains) draws `NN-L-NET-014_DnsTunnelEntropy` High (`would have:
  KillProcess`). *For you:* such a record for a tool you know is a known
  false positive; report the domain. *Evidence:*
  `net_014_kills_a_tunnel_of_distinct_labels_under_one_parent`; lot 291.
- **A program that runs its own file again after an upgrade.** A program
  that, in the same process, runs its own file again through
  `/proc/self/exe` after a package upgrade replaced that file runs a file
  that is no longer on disk: `R004_ExecFromProcSelfFd` Critical (`would
  have: KillProcessTree`). *For you:* such a record right after an
  upgrade of that program's package is a known false positive.
  *Evidence:* the residual of `docs/operator/UPGRADE_NOTES_WAVE4.md` §31
  (a program re-executing itself in place); lot 310.

## Kernels and distributions

- **Tested.** Ubuntu 22.04 (5.15), Debian 12 (6.1), Ubuntu 24.04 (6.8),
  Debian 13 (6.12) and Ubuntu 26.04 (7.0) for the alpha; since lot 1.10
  AlmaLinux 9 (5.14 el9) too. The six were verified again by the stage S1
  round on 2026-11-26
  ([KERNEL_COMPATIBILITY.md](KERNEL_COMPATIBILITY.md), "Verified matrix").
  Ubuntu 22.04 is supported degraded: DNS names are read through one kernel
  path only. *Evidence:* lot 1.5;
  the stage round,
  <https://github.com/northnarrow/northnarrow-new/blob/main/docs/validation/results/stage-s1-2026-11-26.md>; internal check Phase
  8 §4.1; internal check Phase 8b §4.1.
- **The verifier margin.** At the alpha two programs of the mount guard
  used about 92 % of the instruction budget the project allows itself on
  5.15 (`mount_guard_sb_mount`, 830,908 of the 900,000-instruction gate).
  Since lot 1.1 the guard's hooks are each an entry and the stages it
  tail-calls, and since lot 1.4 every program's deepest call chain is
  within 448 of the verifier's 512 bytes. Measured at the end of stage S1
  on six kernels (5.14 el9 to 7.0): no program refused but the documented
  optional ones; the highest, `module_read_file_observe`, at 53.3 % of the
  gate on 5.15 and 6.1, 33.9 % at most elsewhere; the mount guard's at
  49.0 % at most; every stack chain at most 448 bytes. A kernel the lab has
  not seen, whose verifier counts differently, could still refuse a
  program. Then the agent does not stop: it starts without that hook, the other
  hooks of the guard attached, and signs a degradation (`anti_tamper:
  mount guard: 4 of 5 hooks attached (sb_mount: verifier rejected LSM
  program …)`), listed by `nn-admin status` (`sensors: DEGRADED`) and in
  the signed capability manifest (`nn-admin capabilities`); the by-path
  defences and the signed mount watch remain. The agent's handling of the
  refusal is tested (an injected load error), the kernel's verifier itself
  is not exercised: a test build refuses the program at its load, and
  the privileged suite checks the signed row, the manifest and the status
  on a real agent; release builds cannot carry that fault injection. *For
  you:* on any kernel, a mount-guard degradation in `nn-admin status` is
  worth a report with `uname -r`. *Evidence:* lot 1.1; lot 1.5;
  the stage round,
  <https://github.com/northnarrow/northnarrow-new/blob/main/docs/validation/results/stage-s1-2026-11-26.md>;
  `no_program_s_stack_chain_is_over_448_bytes`; internal check Phase 8b
  §4.3 and §5 (F8b-1); `a_verifier_refusal_of_the_mount_guard_is_a_signed_degradation`
  (a privileged suite of the CI's KVM guests);
  `a_build_without_the_test_feature_injects_nothing`;
  `the_guard_is_not_attached_without_the_offsets_it_reads`; lot 379.
- **systemd-networkd's sysctl monitor (systemd 257 and later).** On a
  host that runs systemd-networkd from systemd 257 on (Debian 13, Ubuntu
  26.04), networkd attaches a small BPF program to the root cgroup at its
  start: a monitor that logs another process's write to a sysctl networkd
  manages, and refuses nothing. At boot it attaches before the agent
  starts and keeps running (recorded once, Low). When networkd restarts
  while the agent runs (an upgrade of systemd, a `systemctl restart
  systemd-networkd`), the agent refuses its new attach, like any program
  attached after the agent's own sysctl check. networkd keeps managing
  the network; only its monitor is missing, so its log no longer names
  another process's change of those sysctls, until the next boot. The
  record is `NN-L-AT-001` Low, `refused by the coexistence policy`, and
  raises no posture, when the agent proves it is the packaged networkd
  started by systemd in its own unit re-attaching the same program it
  attached at boot. Any other process attaching such a program, or
  networkd attaching another one, stays High. It is also High when the
  agent cannot compare the program with the one of the boot: after the
  agent itself restarted while networkd ran without its monitor, or
  after an upgrade that changed the monitor's program. *For you:* reboot,
  or restart networkd inside a trusted-installer window, to give networkd
  its monitor back. *Evidence:*
  `a_networkd_monitor_reattach_is_proven_by_its_identity_and_its_tag`;
  `a_proven_networkd_monitor_reattach_is_low_and_any_other_high`;
  `a_proven_monitor_reattach_raises_nothing_and_any_other_impairs`;
  lot 386.
- **RHEL family: AlmaLinux 9 only.** AlmaLinux 9.9 (5.14.0-741 el9_9,
  SELinux enforcing) was verified again by lot 1.10 and is in the nightly
  lab run since. RHEL itself, Rocky and Fedora are not re-verified. On
  AlmaLinux 9, R018 rates a module load from a tree outside the running
  kernel's High, not Critical: el9's kmod decompresses a `.ko.xz` itself
  and loads it with `init_module`, so the kernel sees no file (R011 still
  acts on the `modprobe`). The same image decompressed loads by its file
  and is rated Critical. *Evidence:* lot 1.10; lot M11
  (`r011_records_a_name_and_kills_a_moved_tree_or_modprobe_options`
  checks both on a kernel without module decompression, no longer an
  expected failure of the nightly); internal check Phase 8 §7 (residual
  R066).
- **AlmaLinux 9: a module the kernel asks for after the agent's start is
  refused, the isolation's own included.** For the same reason (kmod hands
  the kernel a buffer), the module-load judge's default mode refuses every
  module loaded on demand once the agent runs, outside a trusted-installer
  window (`RULE_POLICY.md` §2.4: an `init_module` buffer is never trusted).
  COMBAT's isolation needs netfilter modules that a host with no firewall
  running has not loaded since its boot — on 5.14 el9 `nf_tables` and
  `nft_counter` for IPv4 (iptables-nft gives each rule a counter),
  and `ip6_tables` and `nft_compat` too for IPv6 (the rules that keep NDP
  and MLD match `icmp6`) — and without them it fails: `isolation NOT in
  place`, the host not isolated, signed, the ladder retrying. *For you:* on
  such a host load the four at boot, before the agent starts (a file in
  `/etc/modules-load.d/` naming them; a running `firewalld` loads them
  too). *Evidence:* lot M9 (the AlmaLinux 9 lab: after a cold boot with
  only nf_tables loaded, `e2e_force_combat_then_unlock_via_cli` never
  reached ISOLATE, on the v0.1.1-alpha tree and on the lot's; with the
  modules loaded beforehand it passed; the four modules measured by
  applying the rules with no agent running, to a chain nothing jumps to).
- **AlmaLinux 9: COMBAT's soft egress needs its module at the agent's
  start.** The drop of the contained slice's outbound traffic matches by
  cgroup (`nft_socket`), a module the kernel asks for on demand, refused
  after the agent's start for the reason above: until lot 2.8j every
  COMBAT on such a host reported its soft egress failed (`nft` "No such
  file or directory") and `R018` signed the refused load as High. The
  agent now has `nft --check` its drop ruleset at its start, before its
  programs attach: the kernel loads what the rule needs while no judge
  runs, and nothing is applied. What remains: a rejection at the start
  (an `nft` too old for `socket cgroupv2`, a kernel without the module)
  is the boot's signed degradation `soft egress unavailable: …`, and each
  COMBAT reports its soft egress failed, as before; a module removed
  after the start (`modprobe -r nft_socket`) is refused again at the next
  COMBAT, until the agent restarts. The check loads `nft_socket` at every
  start, whether COMBAT ever comes or not. It is not run (signed `soft
  egress not checked at the agent's start: …`) when the kernel's module
  helper is not the system's `modprobe` or the modprobe configuration has
  an `install`, `softdep` or `alias` line on its modules — a hook
  elsewhere (`modules-load.d`, a helper a `.conf` file outside those
  directories names) is not looked for; `nft` is waited for 3 s; a module
  loaded while it ran beyond the drop rule's is signed by name (another
  process's load at the same moment is named too). ISOLATE's modules are
  not checked this way (the entry above). *Evidence:*
  `the_start_check_carries_the_drop_rulesets_expressions`;
  `the_soft_egress_is_checked_before_the_programs_attach`;
  `the_start_s_check_runs_no_hook_and_names_what_it_loaded`;
  `a_modprobe_hook_on_the_check_s_modules`; lot 2.8j.
- **Prerequisites.** Kernel BTF (`/sys/kernel/btf/vmlinux`), `bpf` in the
  active LSM list, bpffs at `/sys/fs/bpf`, systemd, `nft`. Without the BPF
  LSM the agent refuses to start. Only the override
  `NN_ANTI_TAMPER_ALLOW_DEGRADED=1` starts it then, at trust level L0 (no
  enforcement, signed): a lab mode, not supported for the alpha. *Evidence:*
  `install_sh_refuses_a_host_without_nft_unless_told`; lot 341.
- **A kernel update can stop the agent.** At each start the agent checks
  every kernel structure it reads. When a required one is missing, it
  refuses to start rather than run with wrong offsets; an optional one
  missing is a signed degradation. *For you:* after a kernel update, check
  `nn-admin status`, and report a kernel that is refused.
  `northnarrow-agent --btf-check <btf file>` gives a verdict for a
  kernel's BTF without starting anything. *Evidence:* internal check Phase
  8 §4.4 (a field removed: a signed degradation, not a wrong read).
- **Ubuntu 26.04 (7.0): syscall tracepoints run on CPU 0 only.** On that
  kernel a BPF program on a syscall tracepoint runs only for the calls
  made on CPU 0. The agent's normal start does not use those tracepoints.
  Only the fallbacks do (the exec and file-open sensors' tracepoint modes,
  and a start without the BPF LSM under the lab override above), and until
  lot 1.3 they missed what ran on the other CPUs. Now a boot
  self-test makes one harmless call on every online CPU, and where the
  tracepoint misses one the sensor moves to the raw `sys_enter`
  tracepoint, which runs on every CPU; the choice is a signed degradation
  that names the CPUs. Measured on 7.0: 10 of 10 execs recorded on each of
  4 CPUs. Its cost is a filter on every system call while it runs. What
  is left: the test runs at the boot only, so a CPU brought online later is
  not tested (where the tracepoint was kept, that CPU's calls are not
  observed until the agent restarts); and another tool's perf event on the
  same syscall event during the boot's test can make a CPU look covered
  (read from the kernel's code, not seen on a guest). *Evidence:* lot 1.3;
  `live_every_cpu_self_test`;
  the stage round,
  <https://github.com/northnarrow/northnarrow-new/blob/main/docs/validation/results/stage-s1-2026-11-26.md>; internal check Phase
  8 §7 (residual R060).
- **overlayfs, FUSE and NFS.** On these filesystems the kernel's identity of
  a file may not match what `stat()` reports, so a protected or watched
  file there may be neither protected nor watched. The agent signs a
  degradation (`inode_identity_unverified`) at each boot that has one.
  *Workaround:* keep the agent's directories and the watched files on ext4,
  xfs or btrfs. *Evidence:* `registration_on_overlay_is_attested`.

## Containers

The agent runs on the host and sees container processes through the host
kernel.

- **runc's copy of itself.** A container runtime runs itself again from a
  sealed in-memory copy at each container start. The agent recognises this
  for the runtimes it knows. It stays a Critical
  `R004_ExecFromProcSelfFd` for runtimes it does not record (k3s's bundled
  runc, a snap's Docker, rootless Docker), and on an agent in tracepoint
  mode. Under `alpha` that is a record with `would have: KillProcessTree`,
  and nothing is killed ([UPGRADE_NOTES_WAVE4.md](UPGRADE_NOTES_WAVE4.md)
  §41). *Evidence:* lot 347.
- **Many container starts in one second.** The agent compares each copy
  byte for byte with a budget per user, and a share kept for root's container starts; normal starts stay well inside it. Past it, root's copy whose every other fact holds is recorded High (`R004_ExecFromProcSelfFd`, "not compared (budget)"), never killed: its bytes were not compared. The first one of each episode names the uid whose share ran out and the second's
  biggest spender, and the spending is signed (`runtime_copy_compare`).
  Another uid's copy past its own share stays the Critical kill. Lot 378's
  lab measured it on Debian 13: 30 rootless Podman runs back to back (runc
  10.7 MB, about three compares a second in a user's share) gave 8 such
  Criticals, twice. Each user's share now holds a burst: four seconds of
  it may be spent at once, paid back at its rate, so a loop of that length
  is compared whole (the fix round's lab on Debian 13: 30 runs back to
  back at about two a second — 30 in 14 s, under the share's refill, so
  the burst was not drawn on — and 43 more, all compared, none "not
  compared"). With runc 1.1's copy, up to about three starts a second by
  one user are always compared; faster, the burst covers about
  fifty-four starts in a row at four a second, about thirty at five (the budget's
  model, not a lab run; fewer on a host whose runc is larger). Past it,
  some starts can still be reported Critical as not compared. The burst trusts nothing: a
  copy past it is not compared, and a foreign memfd is the Critical kill
  either way.
  *Evidence:* `an_uncompared_runtime_copy_is_recorded_never_killed`;
  `the_first_uncompared_copy_of_an_episode_names_who_spent_the_budget`;
  `a_spent_budget_is_one_episode_per_quiet_minute_and_names_its_spender`;
  `thirty_rootless_starts_in_a_row_are_all_compared_and_a_flood_still_runs_out`;
  `a_foreign_memfd_under_a_flood_is_never_kept_as_runc_s_clone`;
  lot 370; lot 378.
- **A runtime's copy gone before it was compared.** runc 1.1's copy of
  itself runs a few milliseconds; under a burst of container starts the
  agent may read it once that process has exited. It then reads the copy
  through a process still running it (runc's own stages, or a thread of
  the process whose main thread exited alone). When none is left, neither
  the copy's bytes nor its length can be read any more.
  - In runc 1.1's own shape — the process re-executed the installed
    runtime's file with no fork since, under that runtime's process — the
    copy is "not compared (gone)": root's is recorded High
    (`R004_ExecFromProcSelfFd`), never killed; another uid's is the
    Critical kill, as past the budget. Counted in `nn-admin status`
    (`runtime clones`, `gone`), whatever that memfd held: what it ran is
    not known, and the process is gone.
  - Any other shape keeps nothing and stays the Critical kill: runc 1.2's
    (`runc init`'s first exec since `runc create` forked it) and every OCI
    hook a runtime runs, a copy under a manager, a parent gone too, a
    process running another file, a process with a thread still running
    whose copy cannot be read. Counted `lost`. On a host with runc 1.2 or
    later a burst may therefore give a rare Critical at a container start
    the agent read too late (the lab's runc 1.1 burst: 400 starts, none
    gone).
  *Evidence:*
  `a_runc_clone_gone_before_the_read_is_compared_through_a_child_still_running_it`;
  `a_runc_clone_gone_before_the_read_is_high_for_root_and_critical_for_a_user`;
  `a_live_thread_group_whose_leader_exited_is_read_through_its_threads`;
  `a_runtime_clone_with_nothing_left_running_it_is_counted_not_compared`;
  lot 381.
- **k3s.** Its runc runs from a non-standard path: a
  `R013_NamespaceEscapeTooling` High record. Its installer writes
  `k3s.service`: an `NN-L-FIM-009_SystemdUnitDropped` High record. An
  overlay can silence the first; read its trade-off first
  ([CONTAINER_HOST_DEPLOY.md](CONTAINER_HOST_DEPLOY.md)). *Evidence:* lot
  347.
- **Docker CE** (Docker's own packages) has not been tested in our lab.
  *Evidence:* internal check Phase 0, residuals R050.
- **A container image as the root filesystem** (an overlay root) gets the
  `inode_identity_unverified` degradation at every boot (see "Kernels and
  distributions"). *Evidence:* `registration_on_overlay_is_attested`.
- **CoreDNS** is recognised as a resolver only as containerd, k3s's
  containerd or CRI-O start it. *Evidence:* lot 347.

## Performance

- **Narrow measurements.** The cost of one `exec` or one `open` of the
  release candidate (rc11) was measured in the lab on one QEMU guest only
  (QEMU under Windows (WHPX), Ubuntu 24.04, kernel 6.8, 2 vCPU, three
  complete runs, A/A at most 7 %): file-open-heavy work pays most, an
  `open` + `read` + `close` about 2.1–2.2 µs slower with the agent on
  (+55…+64 %), a `fork` + `exec` + `wait` about 0.08 ms slower (+9…+16 %).
  These are lower bounds: the reference with the agent off still ran three
  of the agent's LSM programs. `git status` about 24 % slower is the older
  committed baseline's (Ubuntu 24.04, a lab build), not measured again on
  this release. Its resources and its cost on real work were measured
  in the lab, on QEMU guests (Ubuntu 24.04 and Debian 13, kernels 6.8 and
  6.12, 2 and 4 vCPU): the agent's RSS about 65–95 MiB, the watchdog's
  about 5 MiB, a worker's about 5.5 MiB; about 3 % of one core at rest,
  14–25 % under exec-heavy work; an event recorded in about 0.5 ms (p50),
  3–5 ms (p99); a kernel build 4 to 17 % slower, the other workloads
  (package installs, container runs, `fio`, `pgbench`) within the lab's
  noise of about 5–25 %. A QEMU guest is noisier than a real host.
  *Evidence:* lot 273b (the git status figure, on Ubuntu 24.04);
  internal check Phase 6 (rc10); internal check Phase 6b (rc11: the
  per-operation figures).
- **Exec storm, FIM scale, memory.** Measured in the lab (internal check
  Phase 6b, rc11). The agent took up to 3.8k exec/s with no event lost; at
  2.6k exec/s on 4 vCPU it uses about 1.4 cores and process decisions
  arrive late (p99 0.72 s, counted and signed). The FIM watches about 4,000
  configured paths per overlay and 8,192 inodes in all; beyond that,
  watches are evicted or the overlay is refused, with a signed error. The
  agent's RSS reaches up to 113 MiB after a storm. *Evidence:*
  internal check Phase 6b (rc11); `deploy/lab/overhead/prog-cost.sh`.
- **Network.** UDP receives are about 20 % slower, TCP sends about 10 %
  (the TLS fingerprint sensor), connects about 6 %
  ([NETWORK_TELEMETRY.md](NETWORK_TELEMETRY.md) §6). *Evidence:*
  `docs/operator/NETWORK_TELEMETRY.md` (§6); `deploy/lab/overhead/prog-cost.sh`;
  lot 275.
- **Memory limits sized on a small lab.** The agent's unit sets
  `MemoryHigh=768M` and `MemoryMax=1G`, the watchdog's `MemoryMax=32M`
  (lot 381; they were 9G, 11G and 64M). They come from the lab's measure
  on QEMU guests of 2 and 4 vCPU: the agent's cgroup peaked at 316 MiB at a
  cold start, about 165 MiB of it the kernel's BPF maps, and at most
  264 MiB under the storms (thousands of execs a second, a full FIM set,
  200 container starts); 344 MiB, the highest yet, in lot 381's lab after
  400 container starts and a 2,500 fork/s storm, with no throttling event;
  the watchdog's RSS is about 5 MiB, its cgroup 2.2 MiB at most through
  an agent respawn (lot 381's fix round). On hosts of
  16 or more CPUs (per-CPU rings) and with larger FIM sets the kernel
  memory was not measured: there the cap may be closer to the use than on
  the lab's guests. Above `MemoryHigh` the kernel slows the agent down,
  which may then lose events (counted); a long slowdown is also a signed
  `agent_stalled` advisory (lot 383). *Evidence:* lot 381
  (`the_memory_limits_are_sized_from_the_measured_peaks`).
- **Events can be lost under load.** Under a burst, the kernel rings and
  the agent's queues drop new events rather than slow the host. Each loss
  is counted in `nn-admin status` (`ringbuf drops`, `loss by stage`) and
  `sensors` reads `DEGRADED`. Records can be missing for such a burst.
  *Evidence:* internal check Phase 0, residuals R022.
- **Long runs.** The long-run soaks are done: 48 hours on rc5, then
  confirmation soaks of 4 and 12 hours up to rc11. They show no
  regression of stability; a longer run on your own hosts may still
  find something we did not. *Evidence:* internal check Phase 0 §7.

## Export

The export of the signed records ([EXPORT.md](EXPORT.md)) is off by
default. It was checked end to end on the release candidate: to the JSONL
files and to a syslog receiver over TLS, our own and OpenSSL's, every row
of the chains arrived, every record verified with the agent's key, and
every record passed the OCSF 1.9.0 schema. Its limits are in
[EXPORT.md](EXPORT.md) §8; the ones a tester meets first:

- the configuration takes effect at the next start of the agent (no
  reload). *Evidence:* `deploy/lab/export/export-guest.sh` (its setup phase);
- syslog delivery has no application-level acknowledgement: a receiver
  that stops reading and then dies can lose what its kernel had accepted.
  *Evidence:* `deploy/lab/export/export-guest.sh` (its slow and stall phases);
- the receiver must speak TLS 1.3 with X25519, and there is no client
  certificate (mTLS); one record can be up to 256 KiB, so a receiver that
  cuts long messages (rsyslog's default is 8 KiB) must be told the larger
  size. *Evidence:* `the_provider_is_narrowed_as_the_advisories_require`
  (TLS 1.3 and X25519 only, no client key);
  `received_records_match_the_pinned_schema` (the lab's records, through
  OpenSSL 3.0's TLS 1.3 listener);
- the TLS provider is a young library that marks itself as not for
  production (rustls-rustcrypto 0.1.0-pre.0, a pre-release). Since lot
  398 one advisory remains in its dependencies (paste, unmaintained, a
  compile-time macro), recorded with why it is not reached
  ([EXPORT.md](EXPORT.md) §7). *Evidence:* internal check Phase 1 §4.3;
  `one_rustls_webpki_and_only_rustls_own`, `.cargo/audit.toml`;
- the export's own connections are judged by the network rules: a
  receiver on your LAN draws `NN-L-NET-007` records, one at a public
  address `NN-L-NET-028` records unless you list it in the signed
  `nodns-allow.local`. *Evidence:* `deploy/lab/export/export-guest.sh`;
- the audit log, the status events, the heartbeat, the listener log and
  the file integrity baseline are not exported. *Evidence:*
  `deploy/lab/export/export-guest.sh` (its arrive phase: the five
  chains exported, none other).

## Operator tools

The `nn-admin` commands and their exit codes are in
[NN_ADMIN.md](NN_ADMIN.md).

- **The glibc baseline.** The release is built on Ubuntu 22.04 (glibc
  2.35), and the release workflow checks that no shipped file needs a glibc
  newer than 2.34 (AlmaLinux/RHEL 9, the oldest supported), weakly or not. Earlier builds, made on Ubuntu 24.04, printed
  `weak version 'GLIBC_2.39' not found` at every `nn-admin` command on
  Ubuntu 22.04 and Debian 12 (harmless); a release that still does is one of
  those. *Evidence:* lot 365, `deploy/release/glibc-baseline.sh`.
- **Use `nn-admin` from the same release as the agent.** An `nn-admin` of
  another release may not read the agent's answers correctly.
  *Evidence:* lot 354 (the protocol version).
- **The install key does not carry every role.** The key `install.sh`
  writes can unlock, read the audit log and the records, open a window and
  sign overlays. Canary commands (`canary-manage`), `fim baseline`
  (`fim-manage`) and `response release|restore` (`response-manage`) are
  refused with an authorisation error. *Workaround:* add the role, or a
  dedicated key, as [COMBAT_RECOVERY.md](COMBAT_RECOVERY.md) §1.1
  describes. *Evidence:* lot 354.
- **A Process canary does not create its decoy.** `nn-admin canary deploy`
  of a Process canary registers the path only. Place an executable there
  yourself. A Network canary opens no listener. *Evidence:* lot 354.
- **`nn-admin status` without `--key` shows the posture only.** The
  profile, sensors, records, trust level and degradations need a key with
  `audit-read` or `telemetry-read`. *Evidence:* `sock.status.observing`.
- **`nn-admin` needs root.** The admin socket and the key file are root's:
  run it with `sudo`. Without it, a command that talks to the agent fails
  with a permission error: that does not mean the agent is stopped.
  *Evidence:* lot 354.
