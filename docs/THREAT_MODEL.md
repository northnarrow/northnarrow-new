# NorthNarrow threat model

What NorthNarrow defends, against whom, what holds even against root, what the host must provide
for it, and what is out of scope. It describes the code on `main` as it is today. Each invariant names the strongest test or lab case
that shows it; a sub-claim marked "(no dedicated case)" is stated from the hook's code and from
`KNOWN_LIMITATIONS.md`, not from a test of its own. The residuals are listed for testers in
[`KNOWN_LIMITATIONS.md`](operator/KNOWN_LIMITATIONS.md), and the design behind them is in the
[anti-tamper trust model](design/ANTITAMPER_TRUST_MODEL.md). This page links to both and does not
repeat them.

**Hardened against root, not root-proof.** The agent's protection is a set of BPF-LSM programs
in the running kernel. It is as strong as that kernel's integrity, and section 3 lists what the
host must do to keep the kernel intact.

How to read the evidence: a name in `snake_case` is a test (`cargo test <name>` in the source
tree finds it); `Cnn` is a case of the anti-tamper lab,
[`deploy/lab/adversarial/anti-tamper.sh`](../deploy/lab/adversarial/anti-tamper.sh) (run by
`deploy/lab/nn-lab.sh tamper-check`, each case with its expected outcome and the signed record
it must leave); `Fn` is a case of
[`deploy/lab/malsim/foreign-bpf-check.sh`](../deploy/lab/malsim/foreign-bpf-check.sh).

## 1. What is defended, and against whom

**The assets.**

- **The agent and its watchdog, running.** Not stopped, killed, frozen, starved, traced or
  confined in secret, and not replaced by another binary that takes their role.
- **What they run and read.** Their binaries, units, configuration (`/etc/northnarrow`), their
  BPF programs, maps, links and pins, and the kernel interfaces their sensors depend on.
- **The keys.** The agent's signing key, and `admin.pub`, the list of operator keys and their
  roles.
- **The evidence.** The signed, hash-chained logs (detections, actions, file integrity, network,
  the audit log, the heartbeat): what the agent saw cannot be changed without the signing key (a stolen key rewrites the past, section 5).
- **The host's kernel, where the agent can judge it.** Kernel modules, kexec images and foreign
  BPF programs, which can reach everything above.

**The adversaries.**

| Adversary | In scope | What it can try |
|---|---|---|
| A local **root** after the initial access | **yes: the main adversary** | stop, blind, freeze, trace or replace the agent, rewrite its evidence, get code into the kernel |
| A local user without privileges | yes | flood the agent's records, so that older ones leave the host (section 5); the admin socket and the agent's files are root's |
| A **remote** attacker | yes | the agent keeps no network listener open. What reaches it from the network is data its sensors parse (DNS answers, TLS ClientHellos) and the export's TLS session to the operator's own receiver; those parsers are fuzz targets (`fuzz/`) |
| An **insider holding the operator's admin key** | **no** | a key with the `trusted-installer` or `config-manage` role opens windows and changes the policy by design: that is the operator's will, signed and recorded, not a breach |
| Root **before the agent starts** at boot | in part | keep it from starting; the witness is off the host (section 5) |

**The trust boundaries.**

| Boundary | What crosses it | What checks it |
|---|---|---|
| Root's processes → the agent, its files, cgroups and BPF objects | signals, ptrace, file operations, cgroup writes, BPF handles, mounts | the deny hooks in the kernel; each refusal is a signed record (section 2) |
| The operator → the agent | commands on the root-only admin socket | an Ed25519 signature by a key listed in `admin.pub` with the role the command needs, bound to this agent ([`NN_ADMIN.md` §1](operator/NN_ADMIN.md#1-keys-and-roles)) |
| An installer or a package manager → the protected files | an upgrade, an uninstall, a package's scriptlet | a signed trusted-installer window, for one process tree ([`NN_ADMIN.md`](operator/NN_ADMIN.md#the-window-per-process-tree)); the deprecated host-wide window, for every process (section 5) |
| A package transaction → the kernel's module tree | module files written since boot | trusted only when the package database or DKMS vouches for the content and a live package transaction, holding its lock, wrote it; every trusted load recorded, Low, with why |
| The host → whoever reads its evidence | the chains, the heartbeat, the export | the agent's public key alone verifies them; a head kept off the host shows a cut or a rollback |
| The kernel's boot → the agent | the kernel, its command line (`lsm=`), the unit files | the host's own boot chain (section 3); the agent checks what it can at its start |

## 2. Invariants that hold against root

These hold **while the agent runs** with its deny hooks attached and its boot's deny self-test
passed (trust level L3 or L2, [`BOOT_INTEGRITY.md` §5](operator/BOOT_INTEGRITY.md#5-trust-levels)),
on a host that meets section 3, **outside a trusted-installer window**, against every process
outside the agent's own family (the agent, its watchdog and its workers), root included. Each
refusal is a signed `NN-L-AT-001` record (rate-limited, repeats coalesced). They hold under the
observe-only `alpha` profile too: the self-protection is not a response
([`ALPHA_PROFILE.md` §1.1](operator/ALPHA_PROFILE.md#11-the-kernels-denies-enforced-under-every-profile)).
The residuals of each are in [`KNOWN_LIMITATIONS.md`](operator/KNOWN_LIMITATIONS.md#self-protection-against-root),
"Self-protection against root".

| # | Invariant | Shown by |
|---|---|---|
| I1 | **No signal stops, kills or freezes the agent or the watchdog.** Every signal a process sends them is refused, except signal 0, a signal to oneself and the agent ↔ watchdog pair. Tested: `kill`, `systemctl kill`, a signal through a file's owner (`F_SETOWN`, `F_SETSIG`), and the same after a restart. `pidfd_send_signal`, `tgkill` and `sigqueue` pass the same `task_kill` hook (no dedicated case) | C01, C02, C28, C31, C32, C65; C112–C112d |
| I2 | **A stop nobody requested is not a clean stop.** A SIGTERM or SIGINT that reaches them anyway with no signed window in force, outside the host's shutdown, is signed `unrequested_stop` (High), and the watchdog exits non-zero, so systemd restarts the unit (the tests show the exit reason, the non-zero exit and the record; the lab does not test the restart). SIGKILL and SIGSTOP are I1 and "Kills nothing can refuse" (section 5) | `an_unrequested_stop_signal_is_no_clean_stop`, `an_unrequested_stop_signal_is_a_failure_systemd_restarts` |
| I3 | **No process reads or traces their memory through the kernel's process interfaces.** ptrace and `/proc/<pid>/mem` are refused, and the memory views (`environ`, `maps`, `pagemap`, …) are refused at their open, on kernels from 6.16 too. `process_vm_readv` and core dumps are refused by the hooks' code (no dedicated case). Not covered: physical memory (section 3), and some address-range hints are not refused and reveal the mapped ranges ([`KNOWN_LIMITATIONS.md`](operator/KNOWN_LIMITATIONS.md#self-protection-against-root)) | C03, C04b–C04d, C29, C34; `the_memory_views_are_refused_at_their_open_with_the_hooks_decisions` |
| I4 | **Their files stay as installed.** The binaries, units, configuration and chains are not removed, renamed, rewritten, truncated, re-moded or given attributes, and no new entry appears in the agent's directories, through `io_uring` too. Re-mode (`chown`, `chmod`) has no dedicated case. ACL changes are refused from kernel 6.2; on 5.15 and 6.1 there is no ACL hook (section 3) | C04, C05, C06, C19, C44–C53, C56a, C56b, C57a, C57b, C59a–C59c |
| I5 | **The signing key and `admin.pub` are kept by every window.** No process outside the family reads the signing key, or writes, renames or removes it or `admin.pub`, a window's members included; their directories are not renamed or mounted over | C41, C04; `the_key_files_are_kept_by_any_window`, `a_key_file_is_kept_and_every_record_carries_its_class` |
| I6 | **Their cgroups are not killed, frozen, moved or starved.** `cgroup.kill`, a freeze (v2, or a mounted v1 `freezer`), a move out, a child cgroup, `memory.max`, `pids.max`, `cpu.max`, `oom_score_adj`, `prlimit`, the scheduling class, nice and the I/O priority are refused (PID 1 may write back a file's registered value) | C15, C18, C20, C66–C75, C79–C81, C83, C84, C89–C92, C94 |
| I7 | **Their BPF objects stay theirs.** A handle on the agent's maps or programs, a map write and a link's detach or update are refused in a release build. The lab's test build observes unless told to enforce, so the lab cases show the observed decision and the signed record, not the refusal itself; the refusal is shown by unit and xtask tests. From kernel 6.9 the later use of a BPF program loaded before the agent started is not judged (section 5) | C08, C09, C39, C40, C43; F4 |
| I8 | **No kexec, and no module outside the four classes below.** Every kexec image load is refused (C17). A module that is a file outside the running kernel's module tree is refused (C58b shows the copy outside the tree); so are an `init_module` buffer and a module file changed since boot outside a package transaction (no dedicated case for these two, nor for `module-allow`), unless a signed `module-allow` line names it (by default a registered DKMS build is let through, recorded High: [`RULE_POLICY.md` §2.4](operator/RULE_POLICY.md#24-kernel-module-loads-judged-in-the-kernel-lot-285)). Without lockdown an unsigned module in the running tree loads (C27, section 3) | C17, C58b, C27 |
| I9 | **No foreign BPF program that can kill, blind or replace the hooks.** The tracing types, `lsm`, `struct_ops`, `ext` and `raw_tracepoint_writable` are refused unless a signed per-loader opt-out names the loader; a program that calls `bpf_send_signal`, `bpf_probe_write_user`, `bpf_override_return` or a signalling kfunc, and an `fmod_ret` program, are refused whoever loads them | F2, F3; `an_allowed_loader_cannot_load_what_kills_or_blinds_the_agent` |
| I10 | **The switches that blind or starve the hooks stay set.** A write of `kernel.ftrace_enabled`, of the kprobes switch, of the lockdown file or of `/proc/sysrq-trigger` is refused by name (the kprobes and lockdown writes have no dedicated case). The seven sysctls judged by value (`kernel.pid_max`, `vm.max_map_count`, `kernel.sched_rt_*`, …) are refused on the bytes the write carries, unless a signed per-sysctl opt-out names them ([`RULE_POLICY.md` §2.2](operator/RULE_POLICY.md#22-the-signed-per-sysctl-opt-out-lot-280a)). **Residual:** a racing second thread can change those bytes after the hook read them (closed only where a cgroup/sysctl program is attached), and a harmful value set at boot or inside a window is put back by the integrity round, about 30 s later, not refused; C106r measures it (section 5). The overcommit settings have no dedicated case | C104, C104b, C106a, C107, C106r |
| I11 | **No mount hides or replaces what the agent depends on.** A mount on, over or below its directories, binaries, units, `/proc`, `/sys`, the cgroup root or the bpffs, in the host's mount namespace is refused. A mount in a namespace that propagates into it is not shown by a case (C14 and C26 are direct mounts) | C14, C26; `a_mount_over_protected_is_signed_high` (the signing of the record, not the refusal) |
| I12 | **SysRq does not stop processes behind the hooks.** A write of `/proc/sysrq-trigger`, through any procfs mount, is refused, and so is a `kernel.sysrq` mask that lets the keyboard signal processes | C113, C113b, C113k, C113m |
| I13 | **A window per process tree lifts for its tree only.** Inside a window opened by `nn-admin window-run`, `install.sh`, `uninstall.sh` or the package hooks, a process outside the tree gets none of the lifts (refused, signed High, `NN-L-AT-002`), and PID 1 gets none but the single-use lease a member gives it for an enablement link. Lot 2.8h: an outsider's read-mode access of a process the agent protects — its own, which no window lifts that read for, or a member of the tree, which the window guards while open and which process monitors (`ps`, `top`, `lsof`) read — is refused and signed Low, as `NN-L-AT-001` signs every one; the record names its target as either, and says the hook refused (from 6.16 the kernel may let a `CAP_PERFMON` or `CAP_SYS_ADMIN` caller's read through: a member's memory views are not refused at their open, KNOWN_LIMITATIONS "A window member's memory"). An attach-mode access, a signal and every other refusal stay High. **Residual:** under a `v0.1.1-alpha` agent that is being upgraded, the window is host-wide (section 5). Evidence is partial: the tests are unit and host-side, and C95b is one facet (a ptrace `SEIZE` of PID 1 refused in a window); the lab cases C120–C127 (lots 2.8d, 2.8e) have an outsider act inside a per-tree window. While it is open, the system's code is frozen against every process outside the tree — by its path, and since lot 2.8e by its inode where the path cannot tell (a handle, a second name, a shared writable mapping); since lot 2.8g so is the configuration the rebuild of the boot image and the boot menu reads inside the window (initramfs-tools', dracut's, grub's, the kernel's hook directories; since its fix round Debian 13's `/usr/share/kernel`, update-initramfs' post-update hooks, cryptsetup-initramfs', ucf's and needrestart's configuration, EL's SELinux `config` and `semanage.conf`, kernel-install's `/run/kernel`, and what the lab's inventory of a real boot-chain upgrade, C131, found the members read as code or naming code: debconf's and the kernel's configuration, OpenSSL's and EL's crypto policies, the `/etc/default` files only their package writes, dpkg's maintainer scripts before they are installed, EL's `/etc/sysconfig/kernel` and `kdump`; since its re-check what the programs members run apply as instructions: systemd-tmpfiles' configuration, the PAM stacks `su` and `runuser` load with what they include, `pam_env`'s files, their `PATH` settings, a login shell's system start-up, sudo's plugins; since its second re-check the name service's configuration, `/etc/nsswitch.conf` with EL's authselect copies, which names the modules every program that resolves an account loads, and ldconfig's temporary cache) — what runs with the window's lifts, not the boot image the tree builds in `/boot` —; since that fix round each inode mark holds its own inode only (a number the file system frees and hands to a new object inside the window is another object; the generation it is checked by cannot be changed by a process outside the tree), and the directories an accepted link passes through are held for the window; since its second re-check a regular file a member renames or links into the frozen code from a place not frozen whole, or makes code where it is, is frozen by its inode with every other name of it (a temporary renamed into place: a second name, a descriptor an outsider took before), and the member's change is refused, signed as an impairment (`freeze_move`), while the file is mapped shared and writable (since its third re-check the record names the operation and the file, and the window's record the place); since its third re-check a package manager's temporary of a frozen name (dpkg's `.dpkg-new` and `.dpkg-tmp`, rpm's `;<transaction id>`) is judged as the frozen name, and one of a name of code below a prefix of code as code; an outsider's refused change of a file names the frozen place it met and the window's root (`NN-L-AT-002`) — and what root prepared before the window that would reach the code (a mount covering it, an overlay writing to it, a writable shared mapping of it — counted by the kernel for each frozen file, not read from the processes — a frozen directory replaced while the window is armed, since lot 2.8g a symbolic link in a checked directory that leads out of the frozen code) refuses the window. **Residual** (KNOWN_LIMITATIONS, "Some routes root prepares before a window"): a descriptor opened through an overlay before the window, mapped inside it; directories below `/opt` or `/usr/share` renamed or covered; content-changing `ioctl`s; inputs of the boot image's rebuild that are not its own configuration (dkms's, `/etc/default/keyboard`); what the members read as data (the accounts and hosts databases, the package managers' sources and keys, the SELinux policy store) and rpm's scriptlet copies in `/var/tmp`; configuration other programs a member runs read that can make them load or run code (p11-kit's and Kerberos' module configuration, sudo's policy, an account's shell and home start-up files, the kernel settings files `sysctl --system` applies, Lmod's and environment-modules' shell files below `/usr/share`, the shell libraries of packages the lab did not exercise that their maintainer scripts source); a directory a member renames into the frozen code (the second names of its files); a temporary with any other name (`sed -i`'s, an editor's, another tool's) or of an executable whose name is not code, written by a process outside the tree before a member renames it into the frozen code or sets its mode; a shared writable mapping the kernel records microseconds after a member's change | `the_window_lifts_for_the_caller_and_the_host_wide_grant_only_without_a_tree_grant`, `a_cover_or_an_overlay_writing_to_the_frozen_code_refuses_the_grant`, `a_census_is_whole_only_when_the_kernel_saw_every_file_unmapped`, `the_freeze_judges_the_inode_the_shared_mappings_and_the_mounts_that_hold_the_code`, `an_outsider_or_a_stale_entry_is_not_lifted_nor_evicted`, `an_outsider_s_read_of_a_window_member_is_named_as_the_record_knows_it`, `the_boot_chain_s_configuration_is_frozen_whole`, `the_check_names_a_link_that_leads_out_of_the_frozen_code`, `the_configuration_members_programs_apply_is_frozen`, `the_links_of_the_configuration_members_programs_apply_are_judged`, `the_members_hook_directories_and_sourced_configuration_are_frozen_whole`, `a_mark_never_freezes_a_new_object_on_its_freed_number`, `a_member_s_move_into_the_frozen_code_marks_the_file_or_is_refused`, `an_outsider_s_file_refusal_is_named_and_a_process_refusal_is_not`, `a_package_manager_s_temporary_is_judged_by_its_stem`, `a_frozen_name_s_temporary_is_named_with_the_frozen_name`, `a_member_s_refused_move_names_its_operation_the_file_and_the_place`; C95b; C120–C126g, C129–C134 |
| I14 | **Only a signed request changes the agent.** The signature must be a key's with the command's role, over a challenge the agent issued; a replay is refused | `dispatch_trusted_installer_grant_replayed_nonce_rejected`, `dispatch_trusted_installer_grant_role_denied_without_role` |
| I15 | **The agent does not run as protected when it is not.** Without `bpf` in the active LSMs it refuses to start (exit 78); the boot's deny self-test checks that a deny hook really refuses; anything less is a lower, signed trust level | `a_missing_bpf_lsm_refuses_unless_opted_in`, `without_the_bpf_lsm_the_manifest_says_which_hooks_do_not_run` |
| I16 | **Changed evidence does not verify.** Every row is signed and chained to the one before; a changed row or signature fails `nn-admin chain verify`, which needs the public key only; an off-host verifier sees a replay, a rollback or a changed beat | `verify_chain_detects_payload_tamper`, `verify_chain_detects_signature_tamper`, C42; `a_replay_or_a_rollback_alerts`, `a_tampered_beat_alerts` |

What they do **not** cover: inside a window its tree gets the lifts (I13), and the deprecated
host-wide window gives them to every process (section 5); the key files stay kept either way
(I5). What was in the kernel before the agent started is beyond its reach.

## 3. What the host must provide

`nn-admin host-check` reports each setting
([`INSTALL_UPGRADE_UNINSTALL.md` §3.1](operator/INSTALL_UPGRADE_UNINSTALL.md#31-host-hardening-checks-nn-admin-host-check));
`install.sh` points to `nn-admin host-check`.
Only the BPF LSM is part of the agent's trust level; the host's hardening is listed next to it,
in the signed capability manifest.

| Prerequisite | What NorthNarrow does about it | Without it |
|---|---|---|
| **`bpf` in the active LSM list**, added to the distribution's own list | `install.sh` reads `/sys/kernel/security/lsm` and, on an install that enables the units (not on `--upgrade`, which checks nothing), refuses a host without `bpf`; it never edits the kernel command line. The agent refuses to start there (exit 78) | no deny hook runs. The agent does not start; only `NN_ANTI_TAMPER_ALLOW_DEGRADED=1` starts it, at trust level L0 with no enforcement, a lab mode |
| **Kernel lockdown** `integrity` or stronger, and **module signing** | reported; the agent runs unchanged under `integrity` (`confidentiality` is not verified: it restricts the kernel reads the sensors use) | root keeps ways into the kernel that no hook of the agent sees, and every invariant of section 2 can fall with the kernel (C27, an unsigned module, is the lab's declared gap without lockdown). Below `confidentiality`, root can read physical memory, the agent's signing key included, unless the signed policy's opt-in line `kernel-read-refuse` (off by default) refuses that read to foreign callers (`the_kernel_read_option_refuses_what_it_names`) |
| **UEFI Secure Boot** | reported | the boot chain is not anchored: root can install an unsigned kernel or boot loader for the next boot. On most distributions it is also what turns lockdown and module signing on. It does not protect a GRUB boot's command line (`lsm=` without `bpf`, `systemd.mask=`): there the witness is the off-host verifier |
| **`kernel.kexec_load_disabled=1`** | reported; the running agent refuses every kexec image load itself (I8) | a kexec image can be loaded before the agent starts; the agent refuses only the loads it sees |
| **An off-host log sink:** the heartbeat verifier on another host, and the signed export or the journal forwarded | `nn-admin heartbeat watch` runs on another host ([`HEARTBEAT.md`](operator/HEARTBEAT.md)); the export is off until an overlay the operator signs turns it on ([`EXPORT.md`](operator/EXPORT.md)) | the evidence lives on the host only: a root who reads the disk offline or stops the agent inside a window can remove or roll it back, the journal can be emptied, a flood pushes older archives off, and a stolen key rewrites the history. Only a head kept elsewhere tells; a host where the agent never starts again is seen only from off the host (`NOT_BACK`) |
| **The admin key off the host** | `install.sh` writes it to `/root/northnarrow-admin.key`, to be moved; while it stays, the agent signs an `admin_key_on_host` advisory (`nn-admin status --key`) | a root on the host signs its own window or policy with it |
| **A supported kernel**, x86_64 | the verified matrix: Ubuntu 22.04 (5.15), Debian 12 (6.1), Ubuntu 24.04 (6.8), Debian 13 (6.12), Ubuntu 26.04 (7.0), AlmaLinux 9 (5.14 el9) ([`KERNEL_COMPATIBILITY.md`](operator/KERNEL_COMPATIBILITY.md)). `install.sh` refuses a kernel the agent's BTF check rejects; at every start the agent refuses to run without a kernel structure it needs | outside the matrix nothing is verified. On the matrix the kernels differ: 5.15 reads DNS names through one kernel path only, 5.15 and 6.1 have no ACL deny hooks (below 6.2), and from 6.9 the later use of a BPF program loaded before the agent is not judged (section 5) |

**`lsm=`: keep the distribution's modules, add `bpf`.** `lsm=` replaces the kernel's built-in
list as a whole, so a list copied from another host can switch SELinux or AppArmor off at the
next boot. `install.sh` only checks; the steps in
[`KERNEL_COMPATIBILITY.md`](operator/KERNEL_COMPATIBILITY.md#enabling-the-bpf-lsm-kernel-command-line)
build the new list from the one the kernel booted with (its `lsm=`, or `CONFIG_LSM`), append
`bpf`, and check after the reboot that only `bpf` was added (`getenforce` still `Enforcing`,
AppArmor still enabled). A repository test refuses an operator-facing text that hands out a
fixed list.

Other host settings that close a door before the agent starts are in the same table:
`kernel.unprivileged_bpf_disabled`, a single bpffs, no `/etc/ld.so.preload` that loads a library,
and `cgroup_no_v1=all`.

## 4. Out of scope

- **Kernel 0-days, and any privilege escalation into the kernel.** Code that runs in the kernel
  can undo every hook. The agent judges the documented ways in (modules, kexec, BPF); a kernel
  bug is not one of them.
- **Below the operating system:** firmware, the BMC, the hypervisor of a virtual machine. They
  can read and change the host's memory and disks without the kernel.
- **A compromised operator key.** A key with the right role is the operator, for the agent.
  Keep it off the host, and give each person the roles they need
  ([`COMBAT_RECOVERY.md` §1.1](operator/COMBAT_RECOVERY.md#11-what-the-install-key-can-do-roles)).
- **Physical access.** A disk read on another system, a boot from other media, a cold-boot
  attack. The evidence is safe from them only once it has left the host.
- **Root before the agent's first start.** Install on a fresh system: what was in the kernel
  before is beyond the agent's reach.

## 5. Known gaps

Each is described, with what to do and the evidence, in
[`KNOWN_LIMITATIONS.md`](operator/KNOWN_LIMITATIONS.md); the item's title is quoted.

- **The upgrade's gap** ("Install and upgrade": "The upgrade has a short window with partial
  protection"). During an upgrade, inside its signed window, not all of the agent's kernel
  programs are attached for some seconds. Upgrades with no such gap are the work in progress.
- **The host-wide window** ("Self-protection against root": "A trusted-installer window opens
  the whole host"). `nn-admin trusted-installer-grant` is deprecated but still opens a window
  for every root process. `window-run`, and on `main` `install.sh`, `uninstall.sh` and the
  package hooks, open one per process tree (I13); an upgrade from `v0.1.1-alpha` runs under the
  old agent's host-wide window.
- **Guarded sysctls: the race and the boot value** ("Self-protection against root": "A guarded
  sysctl's value can be set past the hook"). The seven value-judged sysctls are refused on the
  bytes the write carries; a racing second thread, or a value set at boot or inside a window,
  lasts until the integrity round puts it back (about 30 s).
- **The read verbs read no snapshot** ("Signed evidence": "A read verb's answer during a
  rotation"). `fim report`, `net flows`, `net listeners` and `canary list` can miss or repeat
  rows during a rotation; `nn-admin chain verify` and the files hold every row.
- **The evidence's key** ("Signed evidence": "The signing is not forward-secure", "A signature
  proves the key, not the host"). A stolen key rewrites the past, and before the agent starts
  the key is a file root can read.
- **What the evidence keeps** ("Signed evidence": "The evidence lives on the host", "A flood of
  records can push older ones off the host"; "Self-protection against root": "The journal can
  be emptied").
- **Before the agent runs** ("Self-protection against root": "What was loaded before the agent
  started", "Root can keep the agent from starting at boot").
- **What is detected, not refused** ("Self-protection against root": "The agent's CPU time",
  "A cgroup BPF program on the agent's cgroups can be found after the fact", "Mounts"): the
  agent confined to fewer CPUs, a cgroup BPF program attached past the check, a mount's
  attributes changed, the keyboard's emergency remount; each is signed.
- **What an opt-out or a trusted path lets through** ("Self-protection against root": "An
  allowed tracing tool can read everything", "A module installed by a package transaction is
  trusted", "Some BPF paths are not judged").
- **Kills nothing can refuse** ("Self-protection against root": "Kills nothing can refuse"):
  the kernel's OOM killer, a crash, a power cut.
- **Detection and response** ("Detection coverage": "Partial telemetry", "No adversarial
  campaign yet"; "Self-protection against root": "COMBAT's network isolation covers the host's
  network namespace only"; and the "Containers" section).

## 6. Reporting

A way around an invariant of section 2, on a host that meets section 3, is a vulnerability:
report it privately, as [`SECURITY.md`](../SECURITY.md#reporting-a-vulnerability) says, not in a
public issue. A gap of section 5 is known; a report that shows it with a working reproduction or
a different impact is still useful, through the same channel.
