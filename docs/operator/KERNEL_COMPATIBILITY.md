# Kernel / distribution compatibility

NorthNarrow's kernel half (eBPF LSM hooks and sensors) reads kernel
structures through byte offsets. Since multi-kernel level 1 those offsets
are **resolved at boot from the running kernel's BTF**
(`/sys/kernel/btf/vmlinux`) and handed to the eBPF programs through the
`BTF_OFFSETS` map before anything attaches; the values compiled into the
object are only the fallback for an unarmed map. Fields that moved
between kernel versions have alternative paths (`iov_iter` on ≤ 6.3 vs
6.4+), and enumerators that changed value are resolved by name too
(`ITER_UBUF`). LSM hook arguments are read by position, so the agent also
reads each hook's prototype from the BTF (lab PR 164): an argument that
moved between kernel versions is resolved there (`inode_setattr` from
6.9, the xattr hooks before 5.12), and every other one is checked where
the program reads it. The agent still **refuses to start** when a field,
an enumerator or a checked hook argument does not exist at all on the
running kernel (BUG-036 fail-closed gate, exit 78) — so the support status
stays binary and verifiable: either every read resolves, or the agent does
not run.

## Verified matrix (lab, `deploy/lab/nn-lab.sh`)

Each row is a measurement at the date in its last column: counts in a row
(offsets, programs, suites) are those of the build verified that day. The
offset table has grown since; `northnarrow-agent --btf-check` reports
today's counts on a host.

| Distribution | Kernel | BPF LSM | BTF | Status | Verified |
|---|---|---|---|---|---|
| Ubuntu 24.04 LTS | 6.8.0-151-generic | needs `lsm=…,bpf` (grub) | yes | **supported** — stage S1 round: `verifier-check` 127 of 130 OK, 3 not counted (optional), 0 failing, the highest `execmap_check` at 29.1% of the 900k gate, every stack chain within 448; the installed agent at trust level L3 with no degradation, 55 LSM links, `--btf-check` SUPPORTED (164 slots, 22 differing from the build kernel); prog-cost within 5% of lot 1.4's or within the run's own spread. Earlier (2026-10-09, `6.8.0-142`): full nightly green (e2e, ignored suites, install, upgrade, uninstall, respawn); offsets match the build (41/41 then, 0 drift) | 2026-11-26 (stage S1, lot 1.5) |
| Debian 12 (bookworm) | 6.1.0-56-cloud-amd64 | yes (default list includes `bpf`) | yes | **supported** — stage S1 round: `verifier-check` 124 of 130 OK, 6 not counted (optional), 0 failing, the highest `module_read_file_observe` at 53.3% of the 900k gate, every stack chain within 448; L3, no degradation, 53 LSM links, `--btf-check` SUPPORTED (164 slots, 58 differing from the build kernel). Under the systemd unit the agent needs `CAP_SYS_ADMIN` (Debian's `perf_event_paranoid=3` patch); `install.sh` adds it through a drop-in on Debian-family hosts. Earlier (2026-10-09, `6.1.0-53`): full suites green (e2e, detection, canary, net, honeypot, FIM, map pinning), `iov_iter` via alternative paths, `ITER_UBUF` = 6, QNAME via `ITER_IOVEC` | 2026-11-26 (stage S1, lot 1.5) |
| Ubuntu 22.04 LTS | 5.15.0-204-generic | needs `lsm=…,bpf` (grub) | yes | **supported (degraded)** — 5.15 has no `ITER_UBUF` / `iov_iter.ubuf`, so the DNS QNAME is decoded through the `ITER_IOVEC` path only (`--btf-check` says `SUPPORTED (degraded)`, the 2 optional `ubuf` slots absent). Stage S1 round: `verifier-check` 123 of 130 OK, 7 not counted (optional), 0 failing, the highest `module_read_file_observe` at 53.3% of the 900k gate (the count read by the kprobe, see "Verifier headroom"), every stack chain within 448; privileged suites 186 passed, 0 failed (5 of 5 runs); L3, no degradation, 53 LSM links; prog-cost within 5% of lot 1.4's, or faster. The older verifier's rules are below ("Older verifiers") | 2026-11-26 (stage S1, lot 1.5) |
| AlmaLinux 9 (RHEL / Rocky 9 family) | 5.14.0-741.22.1 el9_9 (AlmaLinux 9.9) | yes (default list includes `bpf`; the lab template also sets `lsm=` with `grubby`, naming every module of `CONFIG_LSM`) | yes | **supported**, SELinux **enforcing**, in the nightly since lot 1.10. Stage S1 round: `verifier-check` 128 of 130 OK, 2 not counted (no `bpf_override_return` on el9: optional), 0 failing, the highest `execmap_check` at 33.9% of the 900k gate (el9's verifier gives 6.12's counts), every stack chain within 448; `nn-lab.sh pkg-check` 30 of 30, then a cold boot with both units active (107 pins, 55 LSM links); 28 of 28 deny hooks (el9 backports the ACL hooks), L3, no degradation. Lot 1.10: privileged suites 179 passed and 5 failed in 165 suites — a canary test's daemon that SELinux kept from its fifo (the test fixed), R018 rating a module load from a staged tree High where kmod loads the `.ko.xz` through `init_module` (an expected failure on this guest), and the exec quarantine's stop leaving about a thousand processes of a burst stopped (fixed by lot M4: 25 of 25 cases); `nn-lab.sh rpm-release-check`: the alpha's signed `.rpm` installed, a build of `main` over it in place, a cold boot, removed and purged with nothing left, 0 AVC denials. Earlier (2026-10-10, lab PR 20, 5.14.0-687): e2e agent 6/6, FIM 4/4, watchdog 4/4, `--btf-check` SUPPORTED, 0 absent (RHEL backports `iov_iter.ubuf`); the vendor tracepoint header (`common_preempt_lazy_count`) is handled by resolving tracepoint field offsets from tracefs at boot (see below) | 2026-11-26 (stage S1, lots 1.10 and 1.5) |
| Ubuntu 26.04 LTS | 7.0.0-43-generic | needs `lsm=…,bpf` (the lab template sets it) | yes | **verified in the lab**, the hosted CI runners' release, with uutils coreutils and sudo-rs. Stage S1 round: `verifier-check` 125 of 130 OK, 5 not counted (optional), 0 failing, the highest `execmap_check` at 30.8% of the 900k gate, every stack chain within 448; privileged suites 186 passed, 0 failed (5 of 5 runs; a second run, since sudo-rs ignores `sudo -E`); the exec fallback recorded 10 of 10 execs on each of the 4 CPUs (see "Syscall tracepoints on Ubuntu 26.04's 7.0"); `sensor-feasibility` 18 of 18 with the runner's fix for `/usr/bin/true` as a symlink; L3, no degradation, 55 LSM links. Earlier (2026-10-22, lab PR 229, `7.0.0-38`): `install.sh --upgrade` needed the immutable state directory unlocked before `install -d` (fixed); `malsim/exec-check.sh` passed except its two NN-L-EXECENV-002 cases (`HISTFILE=/dev/null bash`, `GLIBC_TUNABLES` at su), which drew no record — a follow-up | 2026-11-26 (stage S1, lot 1.5) |
| Debian 13 (trixie) | 6.12.118+deb13-cloud-amd64 | `lsm=…,bpf` set by the lab template | yes | **verified in the lab** — stage S1 round: `verifier-check` 126 of 130 OK, 4 not counted (optional), 0 failing, the highest `execmap_check` at 33.9% of the 900k gate, every stack chain within 448; L3, no degradation, 55 LSM links. The first guest from 6.9: `inode_setattr`'s dentry is argument 1, read from the prototype (see "Kernels from 6.9" below). Earlier (2026-10-16, lab PR 164): chmod, chown and touch of a protected file refused (allowed on `main` then), the FIM setattr observer records; privileged suites 81 of 82 — DNS attribution failed under `nss-resolve` (fixed by lab PR 229) | 2026-11-26 (stage S1, lot 1.5) |

The stage S1 round (2026-11-26, `main` at `7f4834ce`, the eBPF object of
that commit's CI run, sha256 `4a410ff354ab4c32…`, on every guest) is
written up in
<https://github.com/northnarrow/northnarrow-new/blob/main/docs/validation/results/stage-s1-2026-11-26.md>;
its margins are below in "Verifier headroom", its kernel census in "The
kernel census (stage S1)". "Not counted" are the documented optional
programs: the variants built for another kernel's signature of the same
function (`dns_answer_*_ret4/5/6`, `inbound_accept_ret2/4`), the hooks a
kernel lacks (`inode_set_acl` and `inode_remove_acl` before 6.2,
`bpf_prog_load` before 6.9 except el9, the `bpf_link` iterator on 5.15),
and `nn_calib_override` where the kernel has no `bpf_override_return`.

Prerequisites common to every row: `CONFIG_DEBUG_INFO_BTF=y` (the
`/sys/kernel/btf/vmlinux` file), `bpf` in `/sys/kernel/security/lsm`,
bpffs mounted at `/sys/fs/bpf` (the unit checks it with
`/usr/bin/mountpoint`, util-linux), `iptables-restore` (nft backend is
fine), x86_64. Ubuntu needs `bpf` added to the kernel command line; see
[Enabling the `bpf` LSM](#enabling-the-bpf-lsm-kernel-command-line) below.

`nft` (the nftables CLI) is needed too, for the per-process egress block:
the `BlockOutbound` response and the COMBAT soft egress block of
INVESTIGATE are nftables rules. The lab's Debian 12 cloud image ships
without it: there the block fails, the failure is recorded, INVESTIGATE is
shortened to 10 s, and `nn-admin host-check` reports the host (external
audit CMB-014, lab PR 119). Since lab PR 165 the install paths ask for it:
the packages depend on `nftables`, `install.sh` refuses a host without
`nft` unless `--without-nftables` (recorded in the install manifest), and
the agent records a signed `subsystem_degraded` at boot when there is no
`nft` it may run ("block_outbound unavailable: nft missing"): since
external audit ATP-014 (lab PR 176) that is one in `/usr/sbin`,
`/usr/bin`, `/sbin` or `/bin`, owned by root and writable by nobody else —
never `PATH`, never `/usr/local`. The lab guests
install it. See the Prerequisites of
[`INSTALL_UPGRADE_UNINSTALL.md`](INSTALL_UPGRADE_UNINSTALL.md).

**Kernels from 6.9.** The `inode_setattr` hook gained an argument there;
since lab PR 164 the agent reads its position from the running kernel.
Verified on Debian 13 (6.12) on 2026-10-16: the setattr deny and the FIM
observer act there (`main` let chmod, chown and touch of a protected file
through). See "Kernels from 6.9:
`inode_setattr`" below.

## Enabling the `bpf` LSM (kernel command line)

The anti-tamper hooks are BPF LSM programs: `bpf` must be in
`/sys/kernel/security/lsm`. Debian 12 and AlmaLinux 9 have it in their
default list (matrix above); Ubuntu 22.04 and 24.04 do not, nor does a host
whose command line already sets an `lsm=` without it.

Without it the hooks attach and the kernel never runs them. Since lab PR
218 the agent refuses to start there (exit 78, before anything attaches,
with a signed `subsystem_degraded` and a refused `agent_boot`), unless
`NN_ANTI_TAMPER_ALLOW_DEGRADED=1`, which starts it at trust level L0 (no
enforcement). After the attach a deny self-test checks that a deny hook
really refuses; hooks attached but not run refuse the start the same way.
See `BOOT_INTEGRITY.md`.

**Add `bpf` to the list the kernel runs; never write a fixed list.** `lsm=`
replaces the kernel's built-in list (`CONFIG_LSM`) as a whole: a module it
does not name is not started (`capability` always is). A list copied from another host can therefore
switch SELinux (RHEL family) or AppArmor (Debian, Ubuntu) off at the next
boot. Two `lsm=` on one command line are no better: edit the one that is
there. Keep a console (serial console, IPMI, the cloud provider's) for the
reboot.

1. Check, and keep the current list for step 5:

   ```sh
   cat /sys/kernel/security/lsm                      # bpf listed: nothing to do
   grep CONFIG_BPF_LSM= "/boot/config-$(uname -r)"   # must be =y: no command line adds a module the kernel lacks
   cat /sys/kernel/security/lsm > ~/lsm.before
   ```

2. Build the new list from the one `lsm=` replaces: the `lsm=` the kernel
   was booted with, if there is one, otherwise `CONFIG_LSM`.
   `/sys/kernel/security/lsm` is the fallback only: it lists the modules
   that registered hooks and can miss one the kernel starts without any
   (`integrity` on Ubuntu, for example).

   ```sh
   cur=$(tr ' ' '\n' </proc/cmdline | sed -n 's/^lsm=//p' | tail -n 1)
   [ -n "$cur" ] || cur=$(sed -n 's/^CONFIG_LSM="\(.*\)"$/\1/p' "/boot/config-$(uname -r)")
   [ -n "$cur" ] || cur=$(cat /sys/kernel/security/lsm)
   new="$cur,bpf"
   echo "$new"
   # every module running now must still be in it (capability always runs)
   for m in $(tr ',' ' ' <~/lsm.before); do
       case ",$new," in *",$m,"*) ;; *) [ "$m" = capability ] || echo "MISSING $m: stop here" ;; esac
   done
   ```

   For example, Ubuntu 24.04 (`CONFIG_LSM="landlock,lockdown,yama,integrity,apparmor"`)
   gives `landlock,lockdown,yama,integrity,apparmor,bpf`.

3. Debian and Ubuntu (`update-grub`):

   ```sh
   sudo cp /etc/default/grub /etc/default/grub.bak
   grep -rn 'lsm=' /etc/default/grub /etc/default/grub.d/ 2>/dev/null
   ```

   If that finds a line, change the value of its `lsm=` to `$new` in that
   file, and add nothing. If it finds none, add a drop-in:

   ```sh
   sudo mkdir -p /etc/default/grub.d
   printf 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX lsm=%s"\n' "$new" \
       | sudo tee /etc/default/grub.d/99-northnarrow-bpf-lsm.cfg
   sudo update-grub
   grep -o 'lsm=[^ ]*' /boot/grub/grub.cfg | sort | uniq -c    # one value, $new, on every entry
   ```

4. RHEL family (AlmaLinux, Rocky, RHEL 9: `grubby`; there is no
   `update-grub`):

   ```sh
   sudo grubby --info=ALL | grep -E '^(kernel|args)='
   sudo grubby --update-kernel=ALL --args="lsm=$new"
   sudo grubby --info=ALL | grep -o 'lsm=[^ "]*' | sort | uniq -c   # one value, $new, once per entry
   grep -n 'lsm=' /etc/default/grub
   ```

   If `/etc/default/grub` names an `lsm=`, give it the same value: a later
   `grub2-mkconfig` would bring the old list back. After a kernel update,
   run the `grubby --info=ALL` check again.

5. Reboot, then check that `bpf` was added and nothing was lost:

   ```sh
   cat /sys/kernel/security/lsm                     # ends with bpf
   diff <(tr ',' '\n' <~/lsm.before | sort) <(tr ',' '\n' </sys/kernel/security/lsm | sort)   # only "> bpf"
   getenforce                                       # SELinux hosts: Enforcing, as before
   cat /sys/module/apparmor/parameters/enabled      # AppArmor hosts: Y, as before
   sudo nn-admin host-check                         # bpf_lsm: OK
   ```

To undo it: on Debian and Ubuntu, remove the drop-in (or put
`/etc/default/grub.bak` back if you edited a line), `update-grub`, reboot;
on the RHEL family, `grubby --update-kernel=ALL --remove-args="lsm=$new"`
when there was no `lsm=` before, `--args="lsm=<previous list>"` otherwise.

Status: written in lab PR 209 (external audit DEP-013). Run as written on
the RHEL family by lot 1.10, on AlmaLinux 9.9 (5.14.0-741.22.1 el9_9,
SELinux enforcing): the guest given an `lsm=` list without `bpf`
(`lockdown,capability,yama,integrity,selinux`) booted without `bpf` in its list; steps 1, 2 and 4 gave
`$new=lockdown,capability,yama,integrity,selinux,bpf` with every running
module kept and one value on every boot entry. `grubby --update-kernel=ALL`
writes the same `lsm=` into `/etc/default/grub`'s `GRUB_CMDLINE_LINUX`
itself there, so the `grep` of step 4 shows `$new`. After the reboot,
step 5: the list ends with `bpf`, the `diff` shows only `> bpf`, and
`getenforce` still says Enforcing. Not yet run as written on the Ubuntu
24.04 and 22.04 guests. The lab templates set the same kind of list
(`deploy/lab/user-data*.tmpl`: a grub drop-in on Ubuntu and Debian,
`grubby` on AlmaLinux 9, SELinux enforcing); el9's built-in list
(`CONFIG_LSM`, `landlock,lockdown,yama,integrity,selinux,bpf` on 9.9)
already ends with `bpf`, and since lot 1.10 the AlmaLinux template's list
names `landlock` too (it was missing, so the guest ran without it).

## Computed matrix (`northnarrow-agent --btf-check <btf>`)

`northnarrow-agent --btf-check <btf>` gives the compatibility verdict for
any kernel BTF (the live `/sys/kernel/btf/vmlinux`, a blob from another
host, one extracted from a kernel package, a BTFHub archive entry)
without root and without loading any eBPF program. Exit 0 = SUPPORTED
(also when degraded), 2 = NOT SUPPORTED, 3 = unreadable or unparseable.

`deploy/btf-matrix/run.sh` computes the matrix below over the BTFHub
archive (newest non-cloud kernel per distro/version) and compares it with
`deploy/btf-matrix/expected.tsv`; the `BTF matrix` workflow runs it on
every PR touching the offset tables or the resolver, weekly, and on
demand, and fails on a verdict worse than the baseline, on a BTF the
parser cannot read, or on a distro/version of the baseline left without
a blob (external audit SUP-013). The blobs are pinned (SUP-014):
`deploy/btf-matrix/blobs.sha256` names the archive commit and the sha256
of each archive; the run downloads them at that commit, refuses one that
does not match (a cached copy included) or that holds anything but
`<kernel>.btf`, and calls no GitHub API, so it needs no token (SUP-021).
The trade-off: a kernel archived after the pin reaches the weekly run
through a bump PR — `deploy/btf-matrix/run.sh --refresh` lists the
archive at its current head, checks the new blobs and prints the new
`blobs.sha256` — not by itself. The pin of 2026-10-20 is
`aquasecurity/btfhub-archive@ed9772c5dd12`, and gives the BTFHub rows
below. `deploy/btf-matrix/run-test.sh` tests the script offline. BTFHub
archives only kernels shipped **without**
native BTF, so the lab guests (table above) cover 5.14, 5.15, 6.1, 6.8
and, with the Debian 13 guest, 6.12.

| Source | Kernel | BPF LSM | Verdict | Notes |
|---|---|---|---|---|
| WSL2 (host) | 6.18 | — | SUPPORTED | 28 of 82 slots differ from the build kernel — handled at runtime, `inode_setattr`'s dentry among them (argument 1); 28 of 28 fixed hook arguments where the programs read them (lab PR 164), 29 of 29 with `file_ioctl_compat`'s (lab PR 174); the three optional deny hooks present |
| lab guest | 6.8 (Ubuntu 24.04) | yes | SUPPORTED | 0 drift (build kernel) |
| lab guest | 6.1 (Debian 12) | yes | SUPPORTED | 20 drift, `ubuf`/`count`, `ITER_UBUF` = 6, QNAME via `ITER_IOVEC` |
| lab guest | 5.15 (Ubuntu 22.04) | yes | SUPPORTED (degraded) | 20 drift, 2 absent; no `iov_iter.ubuf` and no `ITER_UBUF` enumerator (both optional) → QNAME via `ITER_IOVEC` only |
| BTFHub | 5.8 (Ubuntu 20.04) | yes | SUPPORTED (degraded) | 21 drift, 3 absent: no `iov_iter.iter_type` / `ubuf` / `ITER_UBUF` → no DNS QNAME; **the distro kernel config must enable BPF LSM — untested on a guest** |
| BTFHub | 5.4 (Ubuntu 18.04 HWE, CentOS 7 ELRepo) | no (needs 5.7+) | SUPPORTED (degraded) | same 3 absent fields; informational — no BPF LSM before 5.7 |
| BTFHub | 5.4 UEK (Oracle Linux 8) | no | SUPPORTED (degraded) | same |
| BTFHub | 5.3 (Fedora 31, SLES 15.3) | no | SUPPORTED (degraded) | same |
| BTFHub | 4.18 (RHEL / CentOS 8) | no | NOT SUPPORTED | `tcp_sock.bytes_sent` absent; no BPF LSM on 4.18 anyway |
| BTFHub | 4.14 (Amazon Linux 2) | no | NOT SUPPORTED | same field; no BPF LSM |

Reading it: every kernel from 5.3 up resolves all required fields, and
the only degradation before 6.0 is DNS QNAME decoding. The practical
floor is therefore **BPF LSM (5.7+) plus a distro kernel built with
`CONFIG_BPF_LSM`**, not the struct layout. `tcp_sock.bytes_sent` (4.18 /
4.14) could become optional too, but no 4.x kernel can run the
anti-tamper hooks, so it is not worth a variant.

## Kernels from 6.9: `inode_setattr` (lab PR 164)

An LSM program reads its hook's arguments by position, and a kernel that
inserts an argument moves every later one. From 6.9 the `inode_setattr`
hook receives `struct mnt_idmap *` first, `(idmap, dentry, attr)`, where
6.8 and older pass `(dentry, attr)`. The anti-tamper setattr deny
(`agent-ebpf/src/inode_protect.rs::try_inode_setattr`) and the FIM setattr
observer (`agent-ebpf/src/fim_watch.rs::fim_setattr_observe`) read
argument 0 as the dentry until lab PR 164: on 6.9 and later `truncate`,
`chmod` and `chown` of a protected file were not refused, and FIM did not
see them on a watched file.

The agent now reads the prototype of `bpf_lsm_inode_setattr` from the
running kernel's BTF at boot, takes the position of its only `struct
dentry *` argument (which must be followed by the `struct iattr *`), and
writes it into the `BTF_OFFSETS` map (`INODE_SETATTR_DENTRY_ARG`, slot
114 since lab PR 238) before anything attaches; both programs read the dentry at that
position. The same check found a second case: on 5.7 to 5.11 (5.10 LTS
included) `inode_setxattr` and `inode_removexattr` start with the dentry,
where the xattr deny read argument 1 (the attribute name); their
positions are resolved the same way (slots 115 and 116, the name taken
right after the dentry).

Hook prototypes per kernel, for the arguments the programs read
(`lsm_hook_defs.h` of each version; the BTF of the WSL2 6.18 host):

| Hook | 5.7–5.11 | 5.15, 6.1, 6.8 | 6.9, 6.12, 6.18 |
|---|---|---|---|
| `inode_setattr` | `(dentry, attr)` | `(dentry, attr)` | `(idmap, dentry, attr)` |
| `inode_setxattr` | `(dentry, name, …)` | `(userns or idmap, dentry, name, …)` | `(idmap, dentry, name, …)` |
| `inode_removexattr` | `(dentry, name)` | `(userns or idmap, dentry, name)` | `(idmap, dentry, name)` |
| `inode_set_acl`, `inode_remove_acl` | — | from 6.2: `(idmap, dentry, acl_name, …)` | same |
| `file_ioctl_compat` | — (5.10.210 and later: as below) | 6.8, and 5.15.149, 6.1.76 and later: `(file, cmd, arg)`, as `file_ioctl` | same |
| `inode_file_setattr` | — | — | from 6.17 (the WSL2 6.18 host, Ubuntu 26.04's 7.0): `(dentry, fa)` |
| the other inode, file, task, module and BPF hooks | as on 5.15 for the arguments read | unchanged | unchanged (`bpf` gains a fourth argument, not read) |

What the agent does with a prototype:

- **Resolved positions** (the three hooks above): a prototype of another
  shape (no `struct dentry *`, two of them, or not followed by what the
  program reads next) is never guessed. The slot is written absent, the
  eBPF program reads nothing, and the agent does not attach the programs
  on that hook: a missing deny hook refuses the start unless
  `NN_ANTI_TAMPER_ALLOW_DEGRADED=1`, the FIM observer counts as a FIM
  coverage shortfall, and a signed `subsystem_degraded` names the hook
  and what is lost. An unarmed map (no BTF) gives the programs no
  position at all: a hook argument has no compiled fallback.
- **Fixed positions** (29 pointer arguments of the other hooks,
  `HOOK_ARG_CHECKS` in `common/src/btf_offsets.rs`; 28 before lab PR 174
  added `file_ioctl_compat`'s): checked against the running kernel's
  prototypes. A moved one refuses the start (exit 78), like a missing
  field; a hook the kernel does not have (`inode_set_acl` before 6.2,
  `file_ioctl_compat` before 6.8 and its stable backports,
  `inode_file_setattr` before 6.17) is not checked, its program does not
  attach. Lot 2.8f added `inode_file_setattr`'s dentry: 41 checked
  positions in all, each where its hook is.

`--btf-check` reads the prototypes too: its summary counts the hook
arguments checked, a resolved position that differs from the build kernel
is a `drift` line (`INODE_SETATTR_DENTRY_ARG … compiled=0 runtime=1` on
6.9 and later), an unresolved one an `absent` line, and a moved fixed one
a `missing` line (NOT SUPPORTED). Verified on Debian 13 (6.12): `28 hook
arguments checked` and the `INODE_SETATTR_DENTRY_ARG` drift line (29 from
lab PR 174 on a kernel with `file_ioctl_compat`).

## 32-bit ioctls: `file_ioctl_compat` (lab PR 174)

Upstream commit f1bb47a31dff ("lsm: new security_file_ioctl_compat()
hook", merged for 6.8 and marked for stable) gave the compat `ioctl`
syscall — the one a 32-bit process on a 64-bit kernel calls — its own LSM
hook: `compat_sys_ioctl` (`fs/ioctl.c`) calls
`security_file_ioctl_compat(file, cmd, arg)` where it called
`security_file_ioctl`. A BPF LSM program on `file_ioctl` no longer sees
those calls. Until lab PR 174 the agent had no program on the new hook,
so on such a kernel a 32-bit `chattr` (`FS_IOC32_SETFLAGS`; or
`FS_IOC_FSSETXATTR`, the same number in 32 and 64 bits) of a protected
file was not refused, where the same `chattr` built 64-bit was.

Which kernels have the hook (`include/linux/lsm_hook_defs.h` and
`fs/ioctl.c` of each tag, git.kernel.org stable tree, read on
2026-10-16):

| Series | Without the hook | With the hook |
|---|---|---|
| mainline | 6.7 | 6.8 and later (6.9, 6.12, the WSL2 6.18 host) |
| 6.7.y | 6.7.2 | 6.7.3 |
| 6.6.y | 6.6.14 | 6.6.15 |
| 6.1.y | 6.1.75 | 6.1.76 (Debian 12 ships later 6.1 releases) |
| 5.15.y | 5.15.148 | 5.15.149 |
| 5.10.y | 5.10.209 | 5.10.210 |

A vendor kernel (Ubuntu 22.04's 5.15.0-*, RHEL 9's 5.14.0-*) has it if
its maintainers took the patch: the agent does not go by version
numbers. The hook passes the `cmd` as the caller gave it (the
`FS_IOC32_*` to `FS_IOC_*` translation comes after), with the same
prototype as `file_ioctl`, so `protected_ioctl_compat_deny`
(`agent-ebpf/src/inode_protect.rs`) is the `file_ioctl` deny on another
hook: the same three commands, the same `PROTECTED_INODES` lookup, the
same agent-family and trusted-installer-window exemptions, the same
`ANTI-TAMPER DENIAL op=ioctl` record. 411 BPF instructions in the
object, the `file_ioctl` deny's count; no loop of its own.

It is an **optional deny hook**, like the ACL hooks of 6.2: the agent
attaches it where the running kernel's BTF has
`bpf_lsm_file_ioctl_compat`, and then counts it among the expected deny
hooks — a kernel that has it but does not attach it is a deny-hook
shortfall, which refuses the start unless
`NN_ANTI_TAMPER_ALLOW_DEGRADED=1`. Where the BTF does not have it, nothing
is attached and nothing more is expected: the compat syscall still goes
through `file_ioctl` there. The healthy boot line therefore reads
`deny_attached=N deny_expected=N` with N = 16 required, plus 2 for the
ACL hooks (6.2+), plus 1 for `file_ioctl_compat`:

| Kernel | `deny_expected` |
|---|---|
| 6.8 and later (6.12), 6.7.3+, 6.6.15+ | 19 |
| 6.2 to 6.7 without it (6.6.14, 6.7.2 and older) | 18 |
| 6.1.76+, 5.15.149+ (and a vendor 5.14 / 5.15 with the patch) | 17 |
| 6.1.75 and older, 5.15.148 and older | 16 |

`--btf-check` prints one `optional` line per optional deny hook, present
or absent in the BTF given to it (`optional file_ioctl_compat … present`
on the WSL2 6.18 host, `absent` on the BTFHub Ubuntu 20.04 5.8 kernel), and
its summary counts the hook's `struct file *` argument among the hook
arguments checked where the kernel has it (29 on the 6.18 host).

## Inode flags by `file_setattr(2)`: `inode_file_setattr` (lot 2.8f)

Kernel 6.17 added `file_getattr(2)` and `file_setattr(2)`: an inode's
flags (immutable, append-only and the other `fsxattr` fields) read and
changed by a path (a directory descriptor and a name, `AT_EMPTY_PATH` on
a descriptor), with no open file and no `ioctl`. The two chattr ioctls
(`FS_IOC_SETFLAGS`, `FS_IOC_FSSETXATTR`) have changed the flags through
`vfs_fileattr_set` since 5.13; 6.17 added the system calls on the same
function (moved to `fs/file_attr.c`) and gave it an LSM hook,
`security_inode_file_setattr(dentry, fa)`, called after the change is
validated and before the file system applies it — for the new system
call and for the ioctls alike. A BPF LSM program on `file_ioctl` does not
see the system call: until lot 2.8f a root process changed the flags of
the agent's files through it, unrefused and unsigned (Ubuntu 26.04's 7.0,
measured by lot 2.8d).

`protected_file_setattr_deny` (`agent-ebpf/src/inode_protect.rs`) judges
that hook with the `file_ioctl` deny's decision and record: the inode
behind the dentry, the same `PROTECTED_INODES` lookup, the same
agent-family and trusted-installer-window exemptions, the same
`ANTI-TAMPER DENIAL op=ioctl` record. An ioctl is refused at `file_ioctl`
first, before `vfs_fileattr_set`: one record per attempt. The new hook
runs after the kernel's own checks (the owner, `CAP_LINUX_IMMUTABLE`, the
flags' validation) where `file_ioctl` runs before them, so an attempt the
kernel refuses itself is refused without a record by the system call,
with one by the ioctl; root with its capabilities, the threat model, is
judged by both. Its fail-open count is a slot of its own
(`inode_file_setattr`), and the deny self-test proves it every round with
a `file_setattr(2)` of a protected file of its own (the attributes it
has). The self-test's `file_ioctl` step passes an argument the kernel
cannot read: `file_ioctl` refuses it before any read, and where that
program does not run the kernel answers `EFAULT` before
`vfs_fileattr_set`, so the new hook can never answer for it (a missed
step, signed). `security_inode_file_getattr` needs nothing: the flags are
read through `FS_IOC_GETFLAGS` unjudged too.

It is an **optional deny hook**: attached where the running kernel's BTF
has `bpf_lsm_inode_file_setattr` (6.17 and later; a kernel before it has
no such system call, and the ioctls go through `file_ioctl`), and then
counted among the expected deny hooks, so a kernel that has it but does
not attach it is a deny-hook shortfall. `--btf-check` prints its
`optional inode_file_setattr … present` or `absent` line.

## Debian-family kernels and `perf_event_paranoid`

Every tracepoint and kprobe sensor attaches through `perf_event_open`.
Upstream (and Ubuntu's own patch, default value 4) accept `CAP_PERFMON`
for that, which is what the hardened unit grants. Debian's kernel patch
makes its default `kernel.perf_event_paranoid=3` demand `CAP_SYS_ADMIN`
instead, so the bounded unit fails with `Permission denied` while the
same binary works as plain root. `install.sh` detects a Debian-family
host (`/etc/os-release`, not Ubuntu) and installs
`northnarrow-agent.service.d/10-debian-perf-paranoid.conf` adding
`CAP_SYS_ADMIN` to the bounding set; the agent's attach error names the
condition and the two remedies (drop-in, or `perf_event_paranoid=2`
system-wide plus removing the drop-in to keep the narrower set). The
agent protects the drop-in like its unit files — removing it takes a
trusted-installer window, and `install.sh` puts it back on a
Debian-family host — and reports one whose content differs from the
shipped file (`integrity_drift`, kind `unit_dropin`).

## How it works, and what still stops a kernel

1. **Resolution.** `common::btf_offsets::REVALIDATE` lists every offset as
   `(struct, field path, alternatives)`; `ENUM_VALUES` lists enumerators.
   `agent::anti_tamper::btf_revalidate::resolve_offsets` parses the live
   BTF (own parser, no `unsafe`, fail-closed on unknown BTF kinds) and
   produces `(slot, value)` pairs; drift from the compiled values is
   logged at INFO (`offset resolved … compiled=… runtime=…`).
2. **Publication.** Right after `EbpfLoader::load` and before any attach,
   the agent writes the values into `BTF_OFFSETS` and arms slot 0 with a
   magic. The eBPF programs read offsets through `off!(NAME)`.
3. **Refusal.** A field or enumerator absent on the running kernel (no
   path and no alternative resolves), or a fixed-position hook argument
   that moved → exit 78 with the field or the hook named. The fix is a
   new alternative path in `REVALIDATE`, or a runtime position in
   `HOOK_ARGS` (level 2 work), never a guess.
4. **Hook prototypes** (lab PR 164). The positions in `HOOK_ARGS` are
   published in the same map, after the tracepoint slots; the programs
   read them with `hook_arg(slot)` (`agent-ebpf/src/btf_offsets.rs`),
   which has no compiled fallback. The argument is read with
   `bpf_probe_read_kernel` from the context (a context load needs a
   constant offset), at a position bounded below 6 first.

Level 2 so far: optional fields (degrade instead of refuse), the
`--btf-check` verdict, the computed BTFHub matrix in CI with a baseline,
a third lab guest (Ubuntu 22.04 / 5.15), a fourth (AlmaLinux 9 / 5.14,
SELinux enforcing) with tracepoint layouts resolved from tracefs.

### Kernel BTF is a hard prerequisite

The BPF LSM programs (the anti-tamper deny hooks, the FIM observers), the
`tcp_close` fexit and every other BTF-typed program attach through the
**kernel's own** BTF object: the kernel resolves their `attach_btf_id`
against `btf_vmlinux`, which exists only when the kernel was built with
`CONFIG_DEBUG_INFO_BTF=y`. Without `/sys/kernel/btf/vmlinux` the agent
refuses to start (review 53). The anti-tamper attach reports it as a
deny-hook shortfall, and only `NN_ANTI_TAMPER_ALLOW_DEGRADED=1` starts a
degraded agent. A mount that hides `/sys/kernel/btf` while the agent runs
is refused by the mount guard and signed (`tamper-check` C26; lot 367: the
suite expects the refusal), and reported as `integrity_drift` where the
guard is not attached.

**External BTF (BTFHub) — assessed 2026-10-11, not pursued without a
decision.** A BTF file from outside the kernel can feed the userland
offset resolution (`--btf-check` already reads one), but it cannot give
the kernel a `btf_vmlinux`. On a kernel shipped without BTF, no LSM,
fentry/fexit or `tp_btf` program can load, whatever file the agent reads.
External BTF would only serve a **sensor-only** mode: tracepoint and
kprobe telemetry with userland rules, and no anti-tamper. The fail-closed
policy refuses that mode today. The kernels it would add are the BTFHub
entries, kernels shipped without BTF that are mostly older than BPF LSM
(5.7) anyway; every BPF-LSM kernel in the lab matrix ships BTF. If
telemetry from such legacy kernels is ever needed, it should be an
explicit, separately named mode with its own guarantees, not a quiet
fallback.

## btrfs: inode identity follows `stat()` (review 55)

FIM watches files and the anti-tamper protects them by `(dev, ino)`.
Userland computes the key with `stat()`, and the eBPF hooks look it up
from the kernel's inode. On every filesystem but btrfs, `stat()` reports
the superblock's `s_dev`. On btrfs it reports the device of the inode's
subvolume (`btrfs_getattr`), and inode numbers restart in every
subvolume. Until review 55 the eBPF side used `s_dev` everywhere, so on a
host whose files live on btrfs no key ever matched and nothing warned:
FIM missed every file, the deny hooks protected none, and the
executable-inode exemption of the BPF guard never applied.

The eBPF side now computes the key as `stat()` does
(`agent-ebpf/src/inode_dev.rs`). For an inode whose superblock magic is
`BTRFS_SUPER_MAGIC`, it reads `BTRFS_I(inode)->root->anon_dev`. The three
btrfs offsets (`btrfs_inode.root`, `btrfs_inode.vfs_inode`,
`btrfs_root.anon_dev`) come from vmlinux when btrfs is built in (Debian's
cloud kernel). Otherwise they come from the module's split BTF,
`/sys/kernel/btf/btrfs` (Ubuntu), which the resolver reads on top of
vmlinux. When the module is not loaded, nothing
on the host is btrfs: the offsets stay unset, and the verdict is not
degraded (`--btf-check` prints a `module` line).

`deploy/lab/nn-lab.sh btrfs-check` is the regression check. It reads a
watched credential file twice, once on the root filesystem as a control
and once on a btrfs subvolume, and requires NN-L-FIM-011 both times.
Limit: a btrfs filesystem first mounted after the agent started
(module loaded later) keeps the old keys until the agent restarts.

## memfd seals at the exec (lot 347, the review of #556)

R004 exempts an OCI runtime's sealed memfd copy of itself (runc's
`runc_cloned:/proc/self/exe`) only when the memfd was sealed against
writing, shrinking and growing when the kernel executed it. The exec
sensor's LSM program (`bprm_check_security`) reads the seals from the
memfd's shmem inode, `SHMEM_I(inode)->seals`, through two optional offsets,
`shmem_inode_info.seals` and `shmem_inode_info.vfs_inode` (slots 137 and
138, after lot 345's `bpf_prog` pair; 6.8: bytes 4 and 152, 6.18: 4 and
128), and sets `exe_flags::MEMFD_SEALED`. A hugetlbfs memfd carries no flag. Without the
offsets (no `shmem_inode_info` in the BTF), or in tracepoint mode, no exec
carries the flag: every memfd exec stays R004's Critical, runc's copies
included. The verdict of `--btf-check` does not change.

## overlayfs, FUSE and NFS: inode identity unverified (lab PR 189)

btrfs is the only filesystem whose `stat()` the eBPF side reproduces
(`inode_dev::stat_dev`); everywhere else it takes the superblock's `s_dev`
and `i_ino`. On three filesystems that is not known to be the pair
`stat()` gives:

- **overlayfs** (`0x794c7630`): `stat()` reports the device and inode of
  the layer that holds the file (`ovl_getattr`), the hooks see the overlay
  inode;
- **FUSE** (`0x65735546`) and **NFS** (`0x6969`): inode numbers come from
  a daemon or a server, and the file a hook sees can be another inode than
  the one `stat()` named.

A key that does not match fails silently both ways: a protected file is
not denied, a watched one draws no FIM record. The agent does not try to
prove the match in the kernel (a hook writing back what it sees costs
verifier budget on 5.15 for an informational answer). It says where it
cannot vouch: every path it keys by `(dev, ino)` — `PROTECTED_INODES`
entries, FIM watches at boot and enrolled later — is checked with
`statfs()`, and a boot that registered any on one of these filesystems
logs one WARN `inode identity unverified …` and writes one signed
`subsystem_degraded` with `reason: inode_identity_unverified`, the
filesystems, their counts and the first five paths of each (external
audit EBPF-016, NN-AUD-267). A path enrolled after that record, on a
filesystem it did not name, is a WARN. A host with an overlay root (a
container image, a live system) gets this record at every boot: put the
agent's directories and the watched files on a filesystem the hooks key
the same way (ext4, xfs, btrfs), or accept the limit.

`deploy/lab/nn-lab.sh overlay-check` is the regression check, modelled on
`btrfs-check`: a watched credential file on an overlay mount
bind-mounted on `/root/.aws`, an agent restart, one read. NN-L-FIM-011 or
the boot's signed record naming the file must be there; silence fails.

## Tracepoint layouts on vendor kernels (RHEL 9)

Tracepoint programs read their arguments at fixed byte offsets inside the
`TracePointContext`, and those offsets come from tracefs
(`/sys/kernel/tracing/events/<category>/<event>/format`), not from BTF.
The common header is not stable across vendor kernels: RHEL 9 (5.14 el9)
inserts `common_preempt_lazy_count` at offset 8, which moves
`sched_process_exec.filename` from 8 to 12 (syscall tracepoints keep their
argument offsets thanks to 8-byte alignment). With a compiled-in 8 the exec
sensor reported an **empty filename for every exec**, and R017 ("shell
from a non-standard path") killed every `sh` on AlmaLinux 9.

Since lab PR 20 the agent resolves the tracepoint fields it reads
(`TRACEPOINT_FIELDS` in `common/src/btf_offsets.rs`) from tracefs at boot
and publishes them in the same `BTF_OFFSETS` map (slots after the enum
values); drift is logged at INFO (`tracepoint field offset resolved from
tracefs — differs from the build kernel`). If tracefs is unreadable the
compiled value stays and a WARN names the field. Independently, the rules
that match on "not under a standard prefix" (R017, R013) treat an empty
filename as unknown and never fire on it.

## io_uring tracepoints per kernel

The io_uring sensor attaches `io_uring/io_uring_create` and the submit
tracepoint, whose name and layout changed across kernels — resolved at
boot like every other tracepoint field (`TRACEPOINT_FIELDS`, alternative
event name):

| Kernel | submit event | `opcode` offset | `sq_thread` offset |
|---|---|---|---|
| Ubuntu 22.04 / 5.15 | `io_uring_submit_sqe` | 24 | 45 |
| Debian 12 / 6.1 | `io_uring_submit_sqe` | 32 | 41 |
| Ubuntu 24.04 / 6.8 | `io_uring_submit_req` | 32 | 48 |
| AlmaLinux 9 / 5.14 el9 | `io_uring_submit_req` (backported) | 40 | 56 |

A kernel built without `CONFIG_IO_URING` has no such tracepoints: the
agent logs a WARN and runs without the sensor (nothing to observe there).

## Exploit post-condition guard (lab PR 219)

Lite, the default, runs on every kernel of the matrix (BPF LSM, fentry,
`tp_btf`, an LRU task map, `bpf_task_pt_regs`: 5.15 and later). Strict
needs 6.1: its task map is not preallocated, which a raw tracepoint can
use safely only with the BPF memory allocator of 6.1. Before 6.1 the
verifier refuses such a map only on a PREEMPT_RT kernel and loads it
elsewhere with a kernel `WARN`, so the agent checks the version itself:
`--exploit-guard strict` on 5.15 (or on RHEL 9's 5.14, whose backports it
does not detect) leaves the guard `unavailable` with a signed
`subsystem_degraded`; the agent starts. Design:
https://github.com/northnarrow/northnarrow-new/blob/main/docs/design/EXPLOIT_POSTCONDITION_GUARD.md

## Exec quarantine at first sight (lab PR 223)

Off by default (`--exec-quarantine`). What it needs, per kernel of the
matrix — 5.14 (RHEL 9), 5.15 (Ubuntu 22.04), 6.1 (Debian 12), 6.8 (Ubuntu
24.04), 6.12 (Debian 13):

| Piece | Kernel interface | 5.14 | 5.15 | 6.1 | 6.8 | 6.12 | Without it |
|---|---|---|---|---|---|---|---|
| class of each binfmt pass | LSM `bprm_check_security` (the exec sensor on LSM) | yes | yes | yes | yes | yes | the guard is off, a signed degradation |
| the hold | tracepoint `sched_process_exec`, `bpf_send_signal(SIGSTOP)` | yes | yes | yes | yes | yes | — |
| identity cache | inode ctime (`INODE_I_CTIME_SEC/NSEC_OFFSET`, optional) | `i_ctime` | `i_ctime` | `i_ctime` | `__i_ctime` | `i_ctime_sec` / `i_ctime_nsec` | nothing cached: every exec of a guarded file is held |

The ctime field moved twice (`__i_ctime` from 6.6, `i_ctime_sec` and
`i_ctime_nsec` from 6.11); the agent resolves it from BTF at boot. Design:
https://github.com/northnarrow/northnarrow-new/blob/main/docs/design/EXEC_QUARANTINE.md

## DNS sensor: two static kernel functions (Tappa 10.9 step 3)

The DNS sensor hooks `udp_send_skb` and `udp_v6_send_skb`, where the kernel
sends the socket buffer holding its copy of the query. Both are `static`. A
compiler may inline them, or emit a renamed copy (`.isra.0`,
`.constprop.0`) whose arguments differ, so the agent attaches only the
plain names.

Both plain names are present on 5.15, 6.1 and 6.8. To check a kernel:
`grep -E ' udp(_v6)?_send_skb$' /proc/kallsyms`.

- **No `udp_send_skb`:** the agent falls back to the `udp_sendmsg`
  program. That one reads user memory, sees IPv4 only, and is the same as
  `--dns-sensor sendmsg`. The fallback is logged at WARN.
- **No `udp_v6_send_skb`:** IPv4 stays on the socket buffer. Queries to
  IPv6 resolvers are not observed, and a WARN says so.

## DNS names asked through systemd-resolved's NSS module (lab PR 229)

Where `/etc/nsswitch.conf` puts `resolve` before `dns` (Debian 13, Fedora,
Arch), glibc's lookups go through `libnss_resolve.so.2`, which asks
systemd-resolved over varlink: the process sends no datagram to port 53,
and the DNS sensor sees only systemd-resolved's own upstream query. For the
DNS attribution of the process's flows (`resolved_hostname`), the agent
attaches a uprobe (`dns_nss_resolve`) to the module's
`_nss_resolve_gethostbyname4_r` and `_nss_resolve_gethostbyname3_r` (the
other entry points are systemd's fallbacks onto `…3_r`), in each root-owned
copy of the module in the system library directories. It reads the name the
process passed, under the DNS sensor's budgets; the name feeds the
attribution only (the DNS rules judge the queries on the wire).

- **Optional.** No module, or a probe that does not attach, is logged and
  named in the boot manifest (`dns_nss`); those processes' flows carry no
  name, as before. Uprobes need `CONFIG_UPROBES` (set on every supported
  distribution kernel).
- **A module replaced after boot** (an upgrade of systemd) is a new file:
  the probe stays on the old one until the agent restarts.
- **Not seen:** a program that asks systemd-resolved itself (varlink or
  D-Bus, not through glibc), a statically linked resolver.

## Inbound connections, DNS responses, TLS ClientHellos (lot 275)

Three sources of network telemetry ([NETWORK_TELEMETRY.md](NETWORK_TELEMETRY.md)),
each optional: one that does not attach is a signed degradation and the
agent runs without it.

- **`net_inbound`**: fexit on `inet_csk_accept` and the existing fexit on
  `tcp_close`. `inet_csk_accept` takes four parameters up to 6.9 (`sk,
  flags, err, kern`) and two from 6.10 (`sk, arg`); its return value is the
  slot after the last parameter, so the object carries one program per
  count (`inbound_accept_ret4`, `inbound_accept_ret2`) and the agent loads
  the one this kernel's BTF names (`PARAM_COUNT_FUNCS` in
  `common/src/btf_offsets.rs`; `verifier-check` lists the other as built
  for another kernel's count, not a failure).
- **`dns_answer`**: fexit on `udp_recvmsg` and `udpv6_recvmsg`, six
  parameters up to 5.18 (`noblock` among them), five from 5.19 and four
  from 7.1 (`addr_len` went; Ubuntu 26.04's 7.0 carries that change, lot
  303) (`dns_answer_v4_ret6`/`_ret5`/`_ret4`,
  `dns_answer_v6_ret6`/`_ret5`/`_ret4`), chosen the same way. Without `udpv6_recvmsg` the source is `partial` (IPv6
  responses not seen). The response is read from the receiver's buffer
  through the iterator's base (`ITER_UBUF` from 6.0, a one-segment
  `ITER_IOVEC` before), the offsets of the DNS query sensor.
- **`tls_hello`**: fentry on `tcp_sendmsg` (`sk, msg, size` on every
  supported kernel), the sender's buffer read the same way.

The variable-size reads (`bpf_probe_read_user` of a length masked below its
destination's size) are the constructs of "Older verifiers" below.

## Standard streams at exec and the connect deny (lab PR 224)

`sched_process_exec` reads the new image's fds 0..2 and its parent's
(`agent-ebpf/src/stdio.rs`, a global function: `task->files->fdt->fd[i]`,
`file->private_data`, `socket->sk`) for R020. All its offsets are optional:
`task_struct.files`, `files_struct.fdt`, `fdtable.max_fds` / `fd`,
`file.private_data` and the new `socket.sk` (`SOCKET_SK_OFFSET`, byte 24 on
5.3 and later). Without one of them the record says "not read" and R020
cannot fire; the `--btf-check` report lists the absent slot. The optional
`--net-connect-deny` attaches `socket_connect_deny` on LSM `socket_connect`
(`(sock, address, addrlen)`, a fixed prototype checked at boot with the
other `HOOK_ARG_CHECKS`). Both load on 5.15, 6.1, 6.8 and 6.12
(`deploy/lab/nn-lab.sh verifier-check`; end to end:
`deploy/lab/malsim/net-check.sh`). Should a kernel's verifier refuse the
standard-stream probes, the agent loads `sched_process_exec_nostdio`, the
same program without them: the exec records keep flowing, their streams
say "not read", and R020's loss is a signed degradation (`stdio_probe`,
in `nn-admin status`) — never the process-spawn sensor's.

## Exec policy, exec environment and executable mappings (lab PR 226)

Off by default (`--exec-policy`). Each piece turns its part off with a
signed degradation when its kernel interface is missing; none stops the
agent:

| Piece | Kernel interface | 5.14 | 5.15 | 6.1 | 6.8 | 6.12 | Without it |
|---|---|---|---|---|---|---|---|
| exec policy (the verdict) | LSM `bprm_check_security`: the exec sensor's program returns `-EACCES` | yes | yes | yes | yes | yes | nothing refused (the exec sensor not on LSM) |
| exec environment (lot 322) | the exec's registers at `bprm_check_security`: `bpf_task_pt_regs` (5.15+), BTF `pt_regs.orig_ax`, `dx`, `r10`, `si` (optional slots 109, 108, 129, 107; x86-64) | 5.15+ | yes | yes | yes | yes | no environment check |
| executable mappings | LSM `mmap_file` `(file, reqprot, prot, flags)`, argument 0 checked at boot (`HOOK_ARG_CHECKS`) | yes | yes | yes | yes | yes | no mapping check |
| admin tier | BTF `task_struct.signal`, `signal_struct.tty` (optional slots 98, 99) | yes | yes | yes | yes | yes | no `admin` tier |
| session tier | `task_struct.loginuid` (`CONFIG_AUDIT`) | yes | yes | yes | yes | yes | a login session is `unknown` |
| another user's home | `inode.i_uid` | yes | yes | yes | yes | yes | no `other_home` class |
| service and session tiers | cgroup v2 ids of `system.slice` and `user.slice` | systemd | systemd | systemd | systemd | systemd | every caller `unknown` |

"yes" is the kernel interface; whether each program passes the verifier
on a kernel is the lab's `nn-lab.sh verifier-check`, recorded in the
design note. Design:
https://github.com/northnarrow/northnarrow-new/blob/main/docs/design/EXEC_POLICY.md

### Syscall tracepoints on Ubuntu 26.04's 7.0 (lot 322)

On `7.0.0-43-generic` (Ubuntu 26.04, 4 vCPU, preemption `full (lazy)`) a
BPF program on a **syscall** tracepoint ran only for the calls made on
CPU 0. Such a program is attached as aya and libbpf attach it: one perf
event, opened for every process on CPU 0. The lab measured it with the
kernel alone, using `bpftrace` and no agent:

- with an exec loop pinned to CPU 1, 2 or 3, `syscalls:sys_enter_execve`
  never fired (0 of 77, 86 and 90 execs);
- pinned to CPU 0, it fired for every exec;
- `sched:sched_process_exec` (not a syscall's tracepoint) and the
  `security_bprm_check` hook fired on every CPU.

Upstream reworked that path in 2026: 57918341dd19 (first in 7.2) runs the
program before the perf list check, and 2c2b322acdcc (7.2, marked for the
stable trees) is the stale-head fix. Which patch Ubuntu's kernel carries
was not identified, and a kernel's version does not say, so the agent asks
the kernel at boot (below).

What it meant here:

- **Exec environment check.** It read `envp` on those tracepoints until lot
  322, so it refused 0 of 11 staging preloads. It now reads it at
  `bprm_check_security`.
- **Exec sensor, tracepoint mode** (`sys_enter_execve`, when the LSM program
  cannot run) and **file-open sensor fallback** (`sys_enter_openat`). On
  such a kernel they saw only the calls made on CPU 0. Both are fallbacks
  of a degraded start. Lot 322 did not change them; lot 1.3 (lot 324) did:
  when a sensor starts on its syscall tracepoint, a boot self-test makes
  one harmless call on every online CPU, and where the tracepoint misses
  one the sensor moves to the raw `sys_enter` tracepoint, which runs on
  every CPU, signed as a degradation that names the CPUs
  ([`SENSOR_CONTRACT.md`](SENSOR_CONTRACT.md) §5c). Measured on
  `7.0.0-43-generic` (4 vCPU) in the stage S1 round, 10 calls per CPU with
  `taskset`: the `sys_enter_execve` and `sys_enter_openat` tracepoints
  10 / 0 / 0 / 0, the raw `sys_enter` 10 / 10 / 10 / 10; the installed
  agent, its sensors set to their tracepoints, signed the gap ("seen on
  CPUs 0, missed on CPUs 1-3"), took the fallback and recorded 10 of 10
  execs on each CPU. The test runs once, at the boot: a CPU brought online
  later is not tested.

A program on a non-syscall tracepoint, a raw tracepoint (the exploit
guard's `sys_enter` / `sys_exit`), a BTF tracepoint, a kprobe or an LSM hook
is not affected.

The same lot moved the exec guards' and the FIM sensor's per-CPU buffers
to per-task entries (plain hashes, one entry per run in flight). On a
`full` or `lazy` preemption kernel an LSM program can be preempted, and
another task's run on that CPU could rewrite the buffer. This is Ubuntu
26.04's default: `/sys/kernel/debug/sched/preempt` reads `full (lazy)`.
The default Ubuntu 22.04 and 24.04 kernels preempt voluntarily (no
preemption inside a program), unless booted with `preempt=full` or a
low-latency flavour.

The environment check reads the 32-bit (`int $0x80`) and x32 execs as
well; x32 calls exist only where the kernel has `CONFIG_X86_X32_ABI`.

## Where a deny decides: kernel objects and kernel copies

A deny program decides what it lets through on the kernel's own objects —
an inode by its device and number, a mount and its peer group, a task's
credentials and cgroup, a BPF object, a program's type and instructions —
or on the kernel's own copy of what the caller passed, never on the
caller's memory or on a name the caller chose. Memory the caller still
shares can change between a read of it and the kernel's copy (a second
thread rewrites it), so a check of it can judge something other than what
the kernel acts on. Where a hook can only read the caller's memory, that
read may refuse early, as a first layer; what it lets through is judged
again on the kernel's copy, or the operation is observed and recorded,
not decided. A new deny program keeps to this rule. The precedents:

- **sysctl writes** (lot 280a). The write deny on `file_permission` reads
  the writer's bytes and stays the first layer; the `cgroup/sysctl` judge
  decides on the kernel's copy (`bpf_sysctl_get_new_value`), after the
  kernel duplicated the buffer and before the handler parses it. Where the
  judge cannot be linked, the write deny judges alone and the start signs
  that degradation.
- **The exec environment** (lots 322 and 325). Its check no longer reads
  `envp` on the syscall tracepoints. The first pass at
  `bprm_check_security` reads the caller's memory and can refuse a staging
  preload; `execpol_env_commit` judges the kernel's copy in the new image
  after the point of no return, which no other task shares, and kills
  before the image's first instruction what the first pass missed
  ([the exec policy's design](https://github.com/northnarrow/northnarrow-new/blob/main/docs/design/EXEC_POLICY.md)).
- **BPF loads** (lot 345). The `bpf` hook reads `expected_attach_type`
  from the kernel's copy of the attr, and from 6.9 `bpf_prog_load_guard`
  reads the kernel's copy of the instructions (see "The BPF content
  judge").
- **`mount_setattr(2)`** (lot 1.1). It has no LSM hook; an `fmod_ret`
  program on the syscall would read the caller's memory. The guard counts
  the change at `change_mnt_propagation`, a kernel function that receives
  the mount the kernel resolved, and the integrity round signs it.

What the fallback modes read from the caller's memory (the exec sensor's
`sys_enter_execve` filename, the file-open fallback's, the io_uring
tracepoints) is recorded, never the ground of a refusal.

## Older verifiers (5.15): constructs the eBPF code avoids

The 5.15 verifier rejected the constructs below, which 6.1 and 6.8 accept. All
are now avoided everywhere, and any new eBPF program must keep to the
same rules or the 22.04 guest will refuse to load it:

1. **No BPF-to-BPF subprogram call with a ring-buffer or ctx pointer
   argument.** `core::ptr::write_bytes` on a reserved ring-buffer entry
   compiles to a `memset` subprogram; 5.15 cannot track the pointer type
   across the call and fails with `R1 type=ctx expected=fp`. Entries are
   zeroed inline (`agent-ebpf/src/zero.rs`, volatile stores,
   `#[inline(always)]`).
2. **No variable-length helper read into uninitialised stack.**
   `bpf_probe_read_kernel_buf` with a runtime length into a `MaybeUninit`
   stack buffer fails with `invalid indirect read from stack`. Such reads
   go straight into the ring-buffer entry (the `sched_process_exec`
   filename) or into stack that was zeroed first.
3. **No stack slot that may be read before it is written.** An
   `Option<struct>` argument to an inlined helper was spilled to the
   stack and its payload loads hoisted above the discriminant check;
   5.15 rejects the `None` path with `invalid read from stack` (newer
   verifiers tolerate the read for privileged loaders). `fim_rename_observe`
   now passes an always-initialised `InodeKey` (dev 0 / ino 0 = no
   destination). Prefer plain values over `Option` across inlined calls.
   A tuple of `Option`s matched at once is spilled the same way:
   `inode_dev::stat_dev` read its three btrfs offsets as one tuple, which
   the larger file-open sensor (Tappa 10.9) turned into the same error.
   Consume each optional value with its own `match` and an early return.
4. **No large stack array, even zero-initialised.** `[0u8; 256]` lowers to
   the same `memset` subprogram as rule 1 (`R1 type=ctx expected=fp` from
   a `frame1` that only stores zeroes). String scratch lives in a
   `PerCpuArray<[u8; N]>` map (no zeroing needed: only the bytes a helper
   wrote are read); a small key that must be zero is written with
   volatile stores into a `MaybeUninit` (`bpf_defense::obj_get_names_own_link`).
5. **No subtraction on a value that then indexes map memory.** `n - 32`
   with `n` from a helper gives `R4 min value is negative` even behind an
   `if n > 32` (the compiler emits a select, the verifier keeps the
   unconditional range). Index with loop counters bounded by constants and
   move the arithmetic to a user pointer (a second `bpf_probe_read_user_str`
   from `ptr + n - 32` is a plain scalar add).
6. **Mind the state budget.** A loop of 17 helper reads accumulating a
   length, followed by two 32-step loops, exceeded the 1M-instruction
   verification limit on 5.15 (`BPF program is too large`, 29k states) where
   6.8 converges; and a 256-step byte scan over a stack buffer kept the 5.15
   verifier busy for minutes (the agent looked hung at boot). Keep loops
   short, constant-bounded and few per program. Test builds write a
   rejected program's verifier log to `/run/northnarrow/verifier-<program>.log`.
   When a loop must stay, move it into a global BPF function: an
   `#[no_mangle] #[inline(never)] pub extern "C" fn` with integer
   arguments only, which bpf-linker keeps as `linkage=global` in the BTF.
   The verifier checks it once, on its own, and the caller sees one
   unknown return value. The file-open sensor's eight-level ancestor walk
   (`open_sensor::nn_open_walk`, sixteen levels since lab PR 137) took
   `fim_file_open_sensor` from over 1M instructions to loading on 5.15.
   Since lab PR 137 its write-open counts (`nn_open_count_write`) and its
   record writer (`nn_open_emit`, whose sixteen-slot path walk inline was
   verified once per state reaching it) are global functions too: 834,000
   processed instructions on 5.15 became 463,000. A global function takes
   no BTF-typed hook argument ("R4 is not a scalar"): pass a value read
   through `bpf_probe_read_kernel`. Rule 1 still applies: kernel
   addresses go in as `u64`, never as pointers.
7. **Keep map-derived and helper-derived values out of a scalar that a
   later branch tests.** On 5.15 a branch whose outcome the verifier knows
   marks the tested register precise back to its sources; a class bit
   from `DIR_CLASS` folded into the open sensor's `reason`, before a test
   of another `reason` bit, made the class bits precise and the states
   stopped merging: over 1M instructions from one line (lab PR 137). An
   unknown folded into it (a global function's result) keeps alive the
   paths that would have returned at `reason == 0`. Count such values
   elsewhere (a map, a separate record) or store them only. The budget is
   cumulative across the program and its global functions; `verifier-check`
   measures it on every kernel, 5.15 included (lot 332, "Verifier
   headroom" below) — aya's own log stops at 16 MB, before the verdict.
8. **Bound any offset added to or subtracted from a hook argument** (all
   kernels, 6.8 included). An LSM hook's `struct inode *` argument is a
   BTF-typed pointer. `inode - off` with `off` read from `BTF_OFFSETS` (a
   full `u32`) fails with `value -4294967295 makes trusted_ptr_ pointer be
   out of bounds`. Mask the offset first (`off & 0xffff`, as
   `inode_dev::stat_dev` does for btrfs' `container_of`) or work on a
   pointer obtained through `bpf_probe_read_kernel`, which is a plain
   scalar.
9. **No BPF-to-BPF call that a precision mark can reach (5.15 and 6.1).**
   Up to 6.3 the verifier cannot follow a precision mark back across a
   subprogram call: the first branch whose outcome it knows past such a
   call marks every scalar of every state precise, and states stop
   merging. The calls nobody wrote count too. `bpf_get_current_comm()`
   zero-initialises a 16-byte stack array, which compiles to the `memset`
   subprogram: lab PR 219's exploit guard went from a few thousand
   instructions on 6.8 to the 1M-instruction limit on 6.1 that way. Read
   `comm` with `agent-ebpf/src/comm.rs` (`comm_into` writes it straight
   into a ring record zeroed before: 6.1's helper leaves the bytes after
   the name's NUL unwritten). Check an object with `llvm-objdump -dr
   --disassemble-symbols=<program>`: no `R_BPF_64_32 memset`.
   Two adjacent zero stores are merged by the compiler into the same
   `memset` (`fim_watch`'s `dest_dev` and `dest_ino`, lab PR 225): write
   them with `write_volatile`.
   A program body the compiler leaves outlined is a static subprogram
   called with the hook's context: the exec LSM program, grown by lab PRs
   223 and 226, was refused on 5.15 and 6.1 until `#[inline(always)]` on
   its function put the body back in the program's entry.
10. **Fewer ways through the program (5.15 and 6.1).** Every branch the
    verifier cannot prove one-sided doubles the paths after it until they
    merge again, and these verifiers merge fewer. In the exploit guard:
    a read whose failure means 0 anyway uses the helper's own zeroing
    (`epg::peek`, no branch on its result); a task's record is looked up
    once per run, not again inside a shared helper; a finding goes
    straight into the ring record (`epg::emit_change`), with no struct
    of 160 bytes on the stack, its words copied with volatile stores (an
    assignment between two raw places compiles to rule 9's `memmove`
    subprogram): lite's `commit_creds` program was at 512 of 512 bytes
    and 802,000 instructions, 384 bytes and 5,400 after, and its use
    points took 113,000 with that `memmove`, 2,800 without; the
    allowed-transition verdict is one load from a table built
    at compile time (`epg::ALLOWED_TABLE`), not a `match` whose arms the
    verifier walked one by one. Measure with `deploy/lab/nn-lab.sh
    verifier-check` (every program through the guest's verifier with the
    agent's own loader setup: OK or REFUSED, instructions processed on
    every kernel — 5.15's through a kprobe, lot 332 —, stack per frame
    and per call chain); keep every program under 900,000 on every
    kernel (the gate, "Verifier headroom" below).
11. **A loop whose state is data, in a global function of its own, its
    result in map memory.** The ransomware rename counter (lab PR 225)
    scanned both names' last 16 bytes for an extension and compared their
    first 31 inline: each scan's dot position is a constant per path,
    which the next comparison makes precise, and the products of the
    scans and comparisons took `nn_rename_burst` past 1M instructions on
    5.15 and 6.1. Each extension scan (`nn_rename_ext`) and the shape
    (`nn_rename_shape`) are now global functions, verified once each,
    whose results the caller reads from a per-CPU array: values loaded
    from map memory carry no precision back. The decision itself stays
    the shared `common::wire::open_sensor::rename_shape_with`.

12. **What a hook does past its first test is a global function** (lot
    332). A program's own body is verified again for every state that
    reaches each of its instructions; a global function once, on its own.
    `fim_file_open_sensor` read the file and its inode, judged the FIM
    watch, then ran the file-open sensor inline: 5.15 processed 821,228
    instructions for it, 765k in the program's body. The sensor is now
    three global functions called in turn from `on_open_in` —
    `nn_open_class` (the directory's class, the walk under it),
    `nn_open_count_write` (the mass-write windows), `nn_open_observe`
    (the names, the reason, the record) —, the class, the parent dentry
    and its inode number passed through the task's own buffer: 144,600
    on 5.15. They are called in turn, never one inside another, because
    the verifier also holds the deepest call chain's stack to 512 bytes
    (the sensor's is 480: the program, `nn_open_class`, the walk, the
    buffer's share, the share's key). Every global function takes and
    returns `u64`s only (`xtask/tests/verifier_headroom.rs`): 5.15
    refuses a BTF pointer argument, and a pointer argument is memory
    there, not a map key. A bounded walk reads branch-free
    (`bpf_probe_read_kernel` zeroes its destination on a fault): the
    shares' walk up a task's user namespaces, first written with a
    branch on each read's result, took its global function past the
    million on 5.15 by itself.

13. **A bound the verifier needs is tested on the register the value is
    used from** (lot 1.2, LLVM 22). LLVM 22 moved three such tests — onto
    the whole source word, onto a copy, or out as redundant — and folded an
    LSM verdict into arithmetic: 5.15 and 6.12 refused
    `sched_process_exec`, 5.15 `exec_check_lsm` and `execmap_check`, and
    6.12 `exec_check_lsm` again, for its return value. The value now goes through `opaque::opaque` (a
    volatile read of a local, which the compiler cannot see through) before
    its clamp or mask, and `exec_check_lsm`'s verdict through
    `opaque::lsm_ret`, which brings it into `[-4095, 0]` on the register
    returned and fails closed (a positive value is `-EACCES`).
    `xtask/tests/ebpf_barriers.rs` keeps each barrier before its test.

Lab notes for 22.04-era userland:

- sudo 1.9.9 does not relay a signal sent by a process in its own process
  group, so the e2e fixtures signal every pid of the sudo subtree
  themselves (`agent/tests/common/mod.rs::quit_agent`, the watchdog
  `E2eFixture`) instead of relying on the relay sudo 1.9.15 (24.04) does.
- the 5.15 bpftool (`linux-tools-$(uname -r)`) prints the 15-byte kernel
  program name (`ptrace_access_c`), not the full BTF function name; tests
  that look programs up by name accept both.
- never probe signal behaviour with `cmd &` in a non-interactive shell:
  bash starts background jobs with SIGINT and SIGQUIT ignored.
- systemd 249 (22.04) knows `systemctl kill --kill-who=`, not the newer
  `--kill-whom=` spelling; the lab uses the old one, accepted by both.
- RHEL-family sudo sets `HOME=/root` (`always_set_home`), so the root `cargo test`
  of the lab's privileged suites resolved root's own rustup, downloaded a
  second toolchain and rebuilt the workspace beside the lab user's build.
  Since lot 1.10 nn-lab.sh names the lab user's `CARGO_HOME` and
  `RUSTUP_HOME` for every cargo run in the guest, which `sudo -E` keeps.

## Verifier headroom (lot 332)

The kernel's verifier processes at most a million instructions to accept
one program (`BPF_COMPLEXITY_LIMIT_INSNS`, the same from 5.2 to 7.0). A
program near it on the lab's kernels can be refused on a kernel the lab has
not seen — RHEL and Alma 5.14, Fedora, Arch, an older 5.15 build — and the
agent then runs without it. `deploy/lab/nn-lab.sh verifier-check`
(`northnarrow-agent --verifier-check`, lab builds) measures every program
the agent needs and fails the kernel when one processed more than 900,000
(90%), or could not be measured:

- the count is the kernel's own, `bpf_prog_info.verified_insns`, from 5.16;
- on 5.15 the program info has no count and aya keeps no verifier log of a
  program it loaded, so the same counter (`bpf_verifier_env.insn_processed`)
  is read by a kprobe event on `check_max_stack_depth`, the verifier's last
  pass over an accepted program: created for the run, enabled only in a
  tracing instance of its own (`instances/nn_verifier_check`, the system's
  trace buffer untouched, `kprobe_events` only appended to), the offsets
  from the running kernel's BTF, removed at the end. Its pid filter is this
  process's, or there is no probe (a filter that cannot be set fails it);
  a load's line is the one with its program's tag (the program info's
  `tag`, computed before the verifier runs), not only its name, whose 15
  bytes several of the agent's programs share (the review of #551, F3).
  `nn-lab.sh` removes the instance and the event before every run, in the
  run's ssh session as soon as the agent returns, and after it: an agent
  killed or panicking (release builds abort) never ran its own removal
  (F2). Where the program info
  has a count too, the report compares the two (the "kprobe cross-check"
  line); a kernel where neither is available fails the gate, unmeasured;
- the report ends with the ten programs with the highest count and the
  verdict line, `== verifier headroom <kernel>: OK|FAIL — …`;
  `NN_VERIFIER_CHECK_BUDGET=<n>` lowers the budget for a run, never raises
  it.

The nightly `lab-vm.yml` runs it on its five guests (5.15, 6.1, 6.8, 6.12,
7.0) after the build, before the install: a failure is that step's, with
the verdict line as its error and the ten highest in the job summary; the
privileged suites still run, and the gate summary fails the job.

Measured by lot 332 (our guests; the program info's count, 5.15's by the
kprobe — equal there to `bpftrace`'s on the same counter for the five
programs compared), the programs above 200,000 on one kernel at least,
before (`main` fd22fe5f) and after the lot:

| program | 5.15 before | 5.15 after | 6.8 before | 6.8 after | 6.12 before | 6.12 after | 7.0 before | 7.0 after |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `fim_file_open_sensor` | 821,228 | 144,600 | 149,234 | 135,781 | 171,964 | 155,416 | 275,019 | 263,368 |
| `module_read_file_observe` | 551,900 | 551,900 | 83,784 | 83,784 | 84,080 | 84,080 | 68,066 | 68,066 |
| `fim_rename_observe` | 109,649 | 110,703 | 215,948 | 217,002 | 250,663 | 251,703 | 359,636 | 360,701 |
| `execpol_env_commit` | 323,155 | 323,155 | 273,029 | 273,029 | 274,217 | 274,217 | 335,293 | 335,293 |
| `exec_env_lsm` | 292,123 | 292,170 | 268,903 | 268,931 | 269,131 | 269,159 | 330,221 | 330,261 |
| `execmap_check` | 326,070 | 326,070 | 262,103 | 262,103 | 304,715 | 304,715 | 277,483 | 277,483 |
| `fim_unlink_observe` | 53,110 | 54,164 | 104,192 | 105,246 | 138,326 | 139,366 | 244,065 | 245,130 |
| `cgroup_join_mark` | 207,446 | 207,446 | 40,778 | 40,778 | 25,555 | 25,555 | 49,426 | 49,426 |

`fim_file_open_sensor` was 82% of the limit on 5.15; it is 26.3% (263,368 on 7.0)
at most on these four kernels (5.15 rule 12 above). The highest after the
lot is `module_read_file_observe`, 551,900 on 5.15 (55.2%; 68,066 to 84,080 elsewhere). The kprobe's method is checked against the kernel's
own field where both exist: on 7.0 the two agreed for 100 of 100 programs
(`kprobe cross-check`); on 6.8 and 6.12 `check_max_stack_depth` is not a
kprobe target (the program info counts there, so nothing is unmeasured).

### At the end of stage S1 (2026-11-26)

The gates are those above, plus two from lot 1.3: `verifier-check` fails a
kernel where a program's deepest call chain is over 448 of the verifier's
512 bytes of stack, or could not be read back, and its report gives each
program's share of the 900,000-instruction gate. The stage's own exit
criterion was every program at most 80% of the gate on 5.15 and 6.1, the
two kernels whose verifiers count the most. The stage S1 round measured it
on six kernels: no program is refused but the documented optional ones
(see "Verified matrix"), the highest is `module_read_file_observe` at
479,498 on 5.15 and 6.1 (53.3%), at most 33.9% on the other four, and
every chain is at most 448 bytes (`bpf_syscall_observe`,
`fim_file_open_sensor`), with no debt left
(`no_program_s_stack_chain_is_over_448_bytes`). The el9 kernel's verifier gives the
same count as 6.12's for every program.

The programs above 100,000 on one kernel at least (processed
instructions; the share of the gate on 5.15 and 6.1; the deepest chain
over the six kernels, in bytes):

| program | 5.14 el9 | 5.15 | 6.1 | 6.8 | 6.12 | 7.0 | of the gate 5.15 / 6.1 | chain |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `module_read_file_observe` | 75,761 | 479,498 | 479,498 | 76,440 | 75,761 | 66,161 | 53.3% / 53.3% | 96 |
| `mount_guard_move_mount_point` | 99,243 | 441,309 | 372,416 | 111,027 | 99,243 | 100,993 | 49.0% / 41.4% | 416 |
| `mount_guard_sb_mount_point` | 65,976 | 380,618 | 334,375 | 63,222 | 65,976 | 64,015 | 42.3% / 37.2% | 384 |
| `mount_guard_sb_umount` | 244,167 | 329,045 | 328,988 | 246,756 | 244,167 | 242,681 | 36.6% / 36.6% | 352 |
| `execmap_check` | 304,741 | 327,746 | 293,718 | 261,797 | 304,741 | 277,196 | 36.4% / 32.6% | 416 |
| `execpol_env_commit` | 233,115 | 316,015 | 311,741 | 225,174 | 233,115 | 227,378 | 35.1% / 34.6% | 320 |
| `fim_file_open_sensor` | 61,592 | 233,493 | 137,097 | 70,997 | 61,592 | 61,054 | 25.9% / 15.2% | 448 |
| `exec_env_lsm` | 221,130 | 227,623 | 223,337 | 221,182 | 221,130 | 215,515 | 25.3% / 24.8% | 352 |
| `mount_guard_sb_mount_propagate` | 110,202 | 206,308 | 112,061 | 111,130 | 110,202 | 169,553 | 22.9% / 12.5% | 288 |
| `fim_rename_observe` | 159,060 | 106,641 | 101,200 | 157,441 | 159,060 | 157,273 | 11.8% / 11.2% | 416 |
| `exec_check_lsm` | 106,388 | 153,358 | 115,199 | 99,583 | 106,388 | 100,453 | 17.0% / 12.8% | 384 |
| `probe_file_open` (the lab's probe) | 12,890 | 120,951 | 77,362 | 12,889 | 12,890 | 14,324 | 13.4% / 8.6% | 160 |

Every other program is below 100,000 on every kernel. The full table, one
row per program, is in the stage's results file (above, "Verified
matrix").

The DNS response program (lot 1.4) reads the socket's peer port and the
message's address with plain loads from the hook's BTF-typed arguments
(`struct sock *`, `struct msghdr *`), at the compiled offsets, which the
verifier checks against the running kernel's BTF; where the offset
resolved at load differs from the compiled one, the probe helper reads it.

## The kernel census (stage S1)

The stage S1 round also took a census of the kernel facts the agent
relies on, on each guest before the agent was installed (the BTF,
tracefs, kallsyms, `bpftool feature probe`, the sysctls and the kernel's
configuration), then the installed agent's own view. On all six kernels
the installed agent ran at trust level L3 with no degradation and no event
lost, its sensor self-tests seen for its 16 sources.

| | 5.14 el9 | 5.15 | 6.1 | 6.8 | 6.12 | 7.0 |
|---|---:|---:|---:|---:|---:|---:|
| the object's LSM hooks present in the BTF | 46 / 46 | 43 / 46 | 43 / 46 | 45 / 46 | 46 / 46 | 46 / 46 |
| LSM links of the installed agent | 55 | 53 | 53 | 55 | 55 | 55 |
| all links of the installed agent | 101 | 96 | 97 | 99 | 101 | 99 |
| `--btf-check` | SUPPORTED | SUPPORTED (degraded) | SUPPORTED | SUPPORTED | SUPPORTED | SUPPORTED |
| BTF slots resolved / differing from the build kernel / absent | 164 / 66 / 0 | 164 / 64 / 2 | 164 / 58 / 0 | 164 / 22 / 0 | 164 / 45 / 0 | 164 / 65 / 0 |
| hook arguments checked | 40 | 38 | 38 | 40 | 40 | 40 |

The hooks absent on 5.15 and 6.1 are the optional `bpf_prog_load`,
`inode_set_acl` and `inode_remove_acl`; 6.8 lacks only `bpf_prog_load`.
The two slots absent on 5.15 are the optional `iov_iter` `ubuf` fields.
The mount guard's three stage programs are loaded with no link of their
own: they run through their hook's program array.

The `fentry` of lot 1.1 on `change_mnt_propagation` is in the BTF,
traceable and in kallsyms on all six kernels, and the installed agent
attached it everywhere; `do_mount_setattr` is not traceable under its name
on any of them (inlined, or only an `.isra` copy). `--btf-check` does not
check that target yet: on a kernel without the function the agent starts
with a signed degradation (a propagation change then followed at the
guard's next refresh, not at once). The raw `sys_enter` fallbacks of lot
1.3 loaded on all six and were taken only on 7.0.

Kernel facts the agent's code paths depend on:

| fact | 5.14 el9 | 5.15 | 6.1 | 6.8 | 6.12 | 7.0 |
|---|---|---|---|---|---|---|
| `fexit` with more than 6 arguments (`ip_make_skb`) | yes | no | no | yes | yes | yes |
| `bpf_override_return` (`CONFIG_BPF_KPROBE_OVERRIDE`) | no | yes | no | yes | no | yes |
| `cgroup/sysctl` programs: `bpf_get_current_pid_tgid`, `bpf_get_current_comm` | yes | **no** | yes | yes | yes | yes |
| `bpf_find_vma` | yes | no | yes | yes | yes | yes |
| the `bpf_link` iterator | yes | no | yes | yes | yes | yes |
| verifier count in `bpf_prog_info` (else the kprobe above) | yes | no | yes | yes | yes | yes |
| io_uring submit tracepoint | `io_uring_submit_req` | `io_uring_submit_sqe` | `io_uring_submit_sqe` | `io_uring_submit_req` | `io_uring_submit_req` | `io_uring_submit_req` |
| `kernel.io_uring_disabled` | **2** (io_uring off for everyone) | 0 | absent | 0 | 0 | 0 |
| tracepoint common header | + `common_preempt_lazy_count` | standard | standard | standard | standard | standard |
| `memfd_create(MFD_EXEC / MFD_NOEXEC_SEAL)` | yes | no (`EINVAL`) | no (`EINVAL`) | yes | yes | yes |
| Landlock ABI | 6 | 1 | 2 | 4 | 6 | 8 |

The el9 tracepoint header and the two io_uring tracepoint names are
handled already (the offsets read from tracefs at boot; both names
tried); 5.15's missing `cgroup/sysctl` helpers are the limit of the
sysctl judge there. On AlmaLinux 9 io_uring is disabled by default, so the
io_uring sensor has nothing to see there unless an operator enables it.

## Kernel fix level (lot 277)

`nn-admin host-check` (and the capability manifest's `host_hardening`,
signed at every boot) compares the kernel's version with the fixes the
workers' sandbox and the anti-tamper rely on — check `kernel_fixes`. The
versions are the first release of each stable branch that carries the
fix, as the kernel's CVE records or the stable changelogs publish them
(read on 2026-11-03; `crates/nn-linux/src/host_hardening.rs`,
`KERNEL_FIXES`):

| CVE | What it gives against the agent | Affected from | Fixed in (stable) | Fixed in (mainline) | Source |
|---|---|---|---|---|---|
| CVE-2022-0847 (Dirty Pipe) | a write into the page cache of any readable file — the agent's binaries, its configuration | 5.8 (commit f6dd975583bd) | 5.10.102, 5.15.25, 5.16.11 | 5.17 (commit 9d2231c5d74e) | https://dirtypipe.cm4all.com/; cdn.kernel.org `ChangeLog-5.10.102`, `-5.15.25`, `-5.16.11`, `-5.17` |
| CVE-2022-30594 | `PTRACE_SEIZE` sets `PTRACE_O_SUSPEND_SECCOMP` without the capability: a tracer suspends a seccomp filter (the workers' last layer) | 4.3 (commit 13c4a90119d2) | 4.19.238, 5.4.189, 5.10.110, 5.15.33, 5.16.19, 5.17.2 | 5.18 (commit ee1fee900537) | the CVE record, https://www.cve.org/CVERecord?id=CVE-2022-30594 ("before 5.17.2"); cdn.kernel.org `ChangeLog-4.19.238`, `-5.4.189`, `-5.10.110`, `-5.15.33`, `-5.16.19`, `-5.17.2`, `-5.18` |
| CVE-2024-42318 | `keyctl(KEYCTL_SESSION_TO_PARENT)` drops a Landlock domain (`cred_transfer`); the workers' seccomp filter refuses `keyctl` | 5.13 | 5.15.165, 6.1.103, 6.6.44, 6.10.3 | 6.11 | the kernel CNA's record, https://git.kernel.org/pub/scm/linux/security/vulns.git/plain/cve/published/2024/CVE-2024-42318.json |
| CVE-2025-68736 | Landlock rights reached through a disconnected directory of a bind mount; the workers hold no filesystem right at all | 5.13 | 6.1.189, 6.6.143, 6.12.80, 6.18.2 (no 5.15 fix listed) | 6.19 | the kernel CNA's record, https://git.kernel.org/pub/scm/linux/security/vulns.git/plain/cve/published/2025/CVE-2025-68736.json |

The upstream version is read from Ubuntu's `/proc/version_signature`
(its last field: the stable version the kernel is based on), from Debian's
`Debian <version>` in `/proc/version`, else from `osrelease`. A
distribution **backports fixes without changing the version**, so the
check says:

- `ok` — every fix is in the version (its branch's, or mainline's), or the
  kernel predates the bug — assuming a distribution did not backport the
  buggy feature itself into an older kernel (the check cannot see that);
- `warn` — a kernel taken for upstream whose version lacks a fix: the CVE
  is named `MISSING`. "Upstream" is what the check cannot tell from a
  distribution's: no Ubuntu signature, no Debian banner, no `.el`, SUSE or
  `-generic` release, and a real sublevel. Fedora, Arch and Amazon Linux
  (`6.1.112-122.…amzn2023`) are among them: a missing fix there is `warn`,
  not `unknown`, though such a kernel may carry it backported — the
  conservative side, never a false `ok` (the review of #494, N7);
- `unknown` — a distribution's kernel whose version is below a fix
  (Ubuntu, Debian, the Red Hat family's frozen `5.14.0-…el9`, SUSE): it may
  carry the fix backported. The version cannot say; the distribution's
  security tracker does. The check never says `ok` for it.

As measured in the lab (lot 277, the note in
https://github.com/northnarrow/northnarrow-new/blob/main/docs/roadmap/CAPABILITY_PROGRAM.md):
the Ubuntu 22.04 guest (`5.15.0-202-generic`, its signature based on
5.15.222) is `unknown` — CVE-2022-0847, CVE-2022-30594 and CVE-2024-42318
fixed in the version, CVE-2025-68736 not (no 5.15 fix is listed upstream;
Ubuntu's tracker says whether it carries one). The Debian 13 guest
(`6.12.113+deb13-cloud-amd64`, Debian 6.12.113-1) is `ok`: the four fixes
are in the version (6.12.80 carries CVE-2025-68736's).

**`lockdown=integrity` is recommended on every host** (`host-check`'s
`lockdown`): without it root can rewrite the running kernel (an unsigned
module, `/dev/mem`, `kexec` of an unsigned kernel, a kprobe's write) and
remove the agent's hooks with it, which no hook of the agent can refuse.
`kexec_load_disabled` counts its load limits (6.6+: both
`kexec_load_limit_reboot` and `_panic` at 0 refuse every load); under
lockdown alone a signed kernel still boots with another command line, so
the check still warns. `module_sig_enforce` counts `lockdown=integrity`
and `kernel.modules_disabled=1`.

## The start-in-cgroup tracker (lot 277)

The per-rule policy's exemptions by cgroup or unit hold for processes
started in their cgroup only (`RULE_POLICY.md` §2.1), and (lot 281) no
exemption by executable, cgroup or unit holds for a process code was
injected into (§2.3). The kernel's half is
five programs (seven since lot 281, below), attached together where the kernel's BTF has their
targets in the shapes they read (`northnarrow-agent --btf-check` prints
`tracker cgroup_join`): the BTF tracepoints `cgroup_attach_task` (with
its `path` argument), `sched_process_fork` and `sched_process_exit`,
`fentry` on `cgroup_post_fork(task_struct *, kernel_clone_args *)`, and
`fexit` on `cgroup_procs_write_start` in the move guard's shape — plus
the optional offsets `signal_struct.live`, `kernel_clone_args.flags` and
`task_struct.signal`. Checked on the BTF of 6.8 (Ubuntu 24.04) and 6.18
(WSL2), and in the lab on 5.15 and 6.12 (`verifier-check`: the five
programs load, `cgroup_join_mark` 876 and 908 instructions; lot 277's
note); the review of #494's code on 6.8: lot 277's note in
https://github.com/northnarrow/northnarrow-new/blob/main/docs/roadmap/CAPABILITY_PROGRAM.md. A kernel without them
starts with a signed `subsystem_degraded` "cgroup exemptions", and every
exemption by cgroup or unit (lot 281: or executable) is refused there. An optional offset absent
makes the tracker absent (`btf_revalidate`), never a tracker reading a
sentinel. The programs' links and the four maps are pinned beside the pin root, in
`/sys/fs/bpf/northnarrow-cgroup-join-v<schema>_<generation>` (recorded in
`/run/northnarrow/cgroup-join-pins`): they go on marking while the agent
is stopped and through `install.sh --upgrade`, which purges the pin root
only. The marks' map is sized when it is made to `kernel.pid_max` capped
by `kernel.threads-max` and allocated as it fills; the "not known" map is
a byte for each possible tgid, 4 MiB, preallocated; `CGROUP_JOIN_EPOCH`
holds the last reset's instant. A start checks each map it adopts with
`BPF_OBJ_GET_INFO_BY_FD` (4.13+).
On 6.18+ with cgroup2's `favordynmods` (a remount by root; not systemd's
default) a move no longer waits for a fork: see the trust model's
residuals.

Lot 281 adds two BPF LSM programs to the tracker, attached and pinned with
the five: `cgroup_join_inject` on `ptrace_access_check` and
`cgroup_join_traceme` on `ptrace_traceme` (both hooks in every kernel with
the BPF LSM, which the agent needs anyway; they never refuse). The first
reads the caller's system call from its own registers
(`bpf_get_current_task_btf`, `bpf_task_pt_regs`: 5.11 and 5.15, the
x86-64 `pt_regs` offsets the write deny reads; on another architecture,
or for an io_uring worker or a kernel thread, every attach-mode access is
an injection — fail closed). All four pinned maps are frozen
(`BPF_MAP_FREEZE`, 5.2+); `CGROUP_JOIN_EPOCH_RT`, per load, carries a
reset's request. The marks' schema is 2. `verifier-check` on 5.15 and
6.8: lot 281's note.

**The sysctl judge (lot 280a)** is a `cgroup/sysctl` program (5.2+) linked
to the root cgroup with `BPF_LINK_CREATE` (cgroup links: 5.7+), which needs
a cgroup v2 mount of the hierarchy's root (`/sys/fs/cgroup` on a unified
host, `/sys/fs/cgroup/unified` on a hybrid one; inode 1). Its helpers on
5.15 include neither `bpf_get_current_pid_tgid` nor `bpf_get_current_comm`
(`bpftool feature probe`, Ubuntu 22.04's 5.15.0-202: they came to this
program type in 6.1): the writer's tgid and comm are read from its task
(`bpf_get_current_task`, `bpf_probe_read_kernel`, both there). Without the
mount, or where the kernel refuses the program or the root's mode, the
agent starts with lot 273d's write deny alone, a signed degradation.

## Lockdown, ftrace and the kprobes' switches (lot 280b)

**Lockdown.** In `confidentiality` mode the kernel takes from every BPF
program loaded after the raise the helpers that read kernel memory
(`LOCKDOWN_BPF_READ_KERNEL`: `bpf_probe_read`, `bpf_probe_read_str`,
`bpf_probe_read_kernel`, `bpf_probe_read_kernel_str` are "unknown" to the
verifier) and refuses new kprobes (`LOCKDOWN_KPROBES`). Programs already
loaded keep theirs (5.13+ resolves the helper at load). Measured on our
Ubuntu 24.04 guest (6.8.0-147, `/sys/kernel/security/lockdown` raised to
`confidentiality` inside a window, lot 280b's lab): `verifier-check` loaded
**7 of the agent's 98 programs** (83 refused, 8 not counted — the first
refusal named in the logs is `unknown func bpf_probe_read#4` in 440 lines,
`bpf_probe_read_str#45` in 5; the 7 that load read no kernel memory:
`role_exit`, `epg_task_exit`, `epg_lite_task_exit`, `epg_chroot_fs_refs`,
`cgroup_move_clear` and two feasibility probes), and **the agent restarted
under it does not start** (the unit `failed`: its deny hooks cannot load).
So the agent does not run under `lockdown=confidentiality`; `integrity`
keeps every protection against rewriting the kernel and costs it nothing.
The host check warns on `[confidentiality]` with that fix, and a write of
`/sys/kernel/security/lockdown` outside a window is refused (NN-L-AT-001
`lockdown`): a raise while the agent runs would blind its next start.

**`kernel.ftrace_enabled=0`** (6.0 to 7.2; 5.15 to 5.19 `EBUSY` while a
trampoline is attached): the fentry/fexit and BPF-LSM programs stop, the
tracepoints go on (lot 273d's measure). The start-in-cgroup tracker's fork
tracepoint counts the births its fentry missed and makes each one "not
known" (`CGROUP_JOIN_SILENT`); the marks' epoch is reset once ftrace runs
again. Measured on Ubuntu 24.04: with the switch on, 0 births missed over
the lab's forks; at `0` inside a window, 63 counted within 5 s and 77 by
the next read, the degradation `cgroup_join_marks` signed, and 6 s after
the switch was back at `1` the reset signed with the period. On Ubuntu 22.04
(5.15.0-202) the write is `EBUSY`: nothing stops, nothing is lost.

**The kprobes' switches.** `/sys/kernel/debug/kprobes/enabled` (debugfs,
mounted at `/sys/kernel/debug`) and `debug.kprobes-optimization` (absent
without `CONFIG_OPTPROBES`): every write refused outside a window, a `0`
put back to `1`. A host that does not mount debugfs has no such file to
write until it mounts it; the write deny finds the file on any mount of
debugfs (by its filesystem and its names).

## Foreign BPF and the cross-view (lot 290)

**What it needs.** The `bpf` and `bpf_prog` LSM hooks (5.7+, `bpf` in the
active LSM list), and for the cross-view the BPF iterators: `iter/bpf_prog`
(5.10+) and, where the kernel has it, `iter/bpf_link` (`bpf_iter_bpf_link`,
5.19+). The agent's unit has no `CAP_SYS_ADMIN`, which
`BPF_PROG_GET_NEXT_ID` and `BPF_LINK_GET_NEXT_ID` need: it enumerates with
its own iterators, which `CAP_BPF` and `CAP_PERFMON` load. Seven optional
BTF offsets (`bpf_prog.expected_attach_type`, `.tag`, `bpf_prog_aux.name`,
`.attach_func_name`, `.load_time`, `bpf_link.type`, `.prog`): one absent
leaves that field of the record empty, nothing else. Without the program
iterator the cross-view does not run (signed degraded `bpf_crossview`); the
refusals do not depend on it.

**As measured** (our lab guests, lot 290):
- **Ubuntu 24.04** (`6.8.0-147-generic`): `verifier-check` 104 programs,
  102 OK, 2 not counted, 0 failing — `bpf_syscall_observe` 4,330
  instructions (2,272 before the lot), `bpf_prog_guard` 1,097, `bpf_map_guard`
  1,017, `census_progs` 514, `census_links` 255 (the iterators, measured under their first names `nn_iter_*`; renamed: a `nn_*` symbol is a subprogram). Both iterators run.
  `bpf_prog_aux`'s offsets on that kernel: `attach_func_name` 200,
  `load_time` 928, `name` 960. The kernel loads one program of its own,
  HID-BPF's `hid_tail_call` (a `tracing` program on `__hid_bpf_tail_call`,
  prog id 2), when udev loads `hid` in the initramfs — after PID 1 started:
  the cross-view tells it by its name and attach function (Low).
- **Ubuntu 22.04** (`5.15.0-202-generic`): `verifier-check` 104 programs,
  98 OK, 6 not counted, 0 failing — `census_links` absent (no
  `bpf_iter_bpf_link`: the programs are enumerated alone), the rest as on
  6.8. `bpf_prog_aux` there: `attach_func_name` 168, `load_time` 504,
  `name` 528 (resolved at boot). No HID-BPF program; systemd 249 loads its
  cgroup programs unnamed.

## The BPF content judge (lot 345)

A loader the signed per-loader opt-out names (`install.sh
--allow-bpf-tools`) is still refused an fmod_ret and a program that calls
`bpf_send_signal`, `bpf_send_signal_thread`, `bpf_probe_write_user`,
`bpf_override_return` or the `bpf_send_signal_task` kfunc
([`ALPHA_PROFILE.md`](ALPHA_PROFILE.md) §1.2). Where each kernel judges it:

- **fmod_ret**, on every kernel: the `bpf` hook reads `expected_attach_type`
  from the kernel's copy of the attr.
- **6.9 and later** (`bpf_lsm_bpf_prog_load` in the BTF): the
  `bpf_prog_load_guard` program reads the kernel's copy of the
  instructions before the verifier runs. It compares helper ids, and each
  kfunc by its vmlinux BTF id where the kernel has it
  (`bpf_send_signal_task` 6.13+; `bpf_task_work_schedule_signal` /
  `_resume` 6.18+, `_impl` on 6.18). The review of #553: the kfuncs in a
  foreign load of EVERY type (`syscall`, XDP, tc, …), the helpers in the
  types refused by default only; with no such kfunc (6.9 to 6.12) a type
  let through by default is not read.
- A judge not armed (a failed calibration, a configuration not written)
  suspends every `bpf-loader-allow` line until a start arms it; the
  `locked_down` guard is attached first, whatever the calibration does.
- **5.15 to 6.8**: the `bpf_prog` hook judges every foreign handle once the
  program is verified.
  - The targets are calibrated at the agent's start: two programs of its
    own, `nn_calib_signals` and `nn_calib_override` (kprobes, never
    attached, then unloaded). `kallsyms` is not used: the unit has no
    `CAP_SYSLOG`.
  - `bpf_probe_write_user` is refused instead by the `bpf_write_user_guard`
    program on `locked_down`, using this kernel's `LOCKDOWN_BPF_WRITE_USER`
    from its BTF.
- Two optional BTF offsets: `bpf_prog.len` and `.insnsi`. Without them the
  judge refuses every program it would read.
- A kernel built without `CONFIG_BPF_KPROBE_OVERRIDE` refuses
  `nn_calib_override` (Debian's cloud 6.12: "program of this type cannot
  use helper bpf_override_return#58"). `verifier-check` does not count it:
  there is no such helper to refuse.
- A start that could not calibrate the signals, or whose calibration read
  other calls than its programs make (exactly two distinct signal calls,
  one override call), reports `bpf content judge` (an observe failure,
  signed) and honours no opt-out.

**As measured** (our lab guests, lease k345, the shape of the PR's final
commits). Each kernel was installed with `--allow-bpf-tools` (python3 and
bpftrace named), then cold-booted. On every kernel `nn-lab.sh
bpf-content-check` found the plain kprobe, the fentry, bpftrace and BCC's
`opensnoop-bpfcc` still loading (except on Debian 13, which has no
kheaders), and each refusal signed with the helper named:

| Kernel | Stage | Refused | `bpf_prog_guard` processed | `verifier-check` | After cold boot |
|---|---|---|---|---|---|
| Ubuntu 22.04 (`5.15.0-202`) | at the handle, calibrated | three helpers `EPERM`, `bpf_probe_write_user` `EINVAL` (lockdown), fmod_ret `EPERM`, bpftrace `signal()` | 12,328 (kprobe count) | 116 programs, 0 failing; highest `module_read_file_observe` 551,900 | 73 pins, 47 LSM programs |
| Ubuntu 24.04 (`6.8.0-149`) | at the handle, calibrated | same as 22.04 | 8,461 | 0 failing; highest `execpol_env_commit` 273,029 | 77 pins, 49 LSM programs |
| Debian 13 (`6.12.116`) | at the load (`bpf_prog_load_guard` 3,444) | four helpers and fmod_ret `EPERM`, bpftrace `signal()` | 8,461 | 0 failing (`nn_calib_override` not counted: no `bpf_override_return` in that build); highest `execmap_check` 304,715 | 77 pins, 50 LSM programs |
| Ubuntu 26.04 (`7.0.0-43`) | at the load (`bpf_prog_load_guard` 3,373) | same as Debian 13 | 7,642 | 0 failing; highest `fim_rename_observe` 360,991 | 77 pins, 50 LSM programs |

After the cold boot, every kernel had the agent and watchdog active right
after and 30 s later, the judge armed again, and `bpf_send_signal`
refused again.

The review of #553, Ubuntu 26.04 (`7.0.0-43`) again: its BTF has all five
kfunc names (`bpf_send_signal_task`, `bpf_task_work_schedule_signal` /
`_resume`, and the `_impl` FUNCs of 6.18), so the judge armed five kfunc
keys. A `syscall`, XDP or tc program calling `bpf_send_signal_task` on the
agent was refused `EPERM` at the load (from a root process no line names
and from python3), signed; without the signal it loaded. With no agent the
same `syscall` program killed a `sleep`. `bpf_prog_load_guard` processed
5,613 instructions, `bpf_prog_guard` 9,808; 0 failing.

**What the lab found along the way:**
- **The verifier refused `bpf_prog_guard` on 6.8** ("R1 is not a scalar"). A
  hook's `struct bpf_prog *` is a BTF pointer, which a global function does
  not take. Its address is now passed as a plain number.
- **5.15's verifier needed 950,584 instructions for `bpf_prog_guard`**
  (above the 900,000 gate) with a first shape: one level of 256
  instructions and two of 64, each instruction seven compares. With four
  levels of 32 and one key-map lookup an instruction, it needs 12,328.

## A signal through a file's owner (lot 293)

**What it needs.** The `file_send_sigiotask` LSM hook (in the BPF LSM since
5.7; its arguments `(task_struct *, fown_struct *, int)` unchanged since —
the task is checked at boot, `HOOK_ARG_CHECKS`). The program reads the
target's `tgid` only; the `fown_struct`, whose place in `struct file`
changed in recent kernels (allocated on demand), is not read. A deny hook: where it cannot attach, the start is refused
unless `NN_ANTI_TAMPER_ALLOW_DEGRADED=1`.

**As measured** (our lab guests, lot 293):
- **Ubuntu 24.04** (`6.8.0-147-generic`): `verifier-check` 105 programs,
  103 OK, 2 not counted, 0 failing — `file_send_sigiotask_deny` 331
  instructions (431 processed, stack 48 bytes); 28 of 28 deny hooks; the
  refusals of tamper cases C112–C112x as expected (below); the hook pinned
  and attached again after a cold boot.
- **Ubuntu 22.04** (`5.15.0-202-generic`): `verifier-check` 105 programs,
  99 OK, 6 not counted, 0 failing — the program the same 331 instructions;
  26 of 26 deny hooks; C112–C112x as on 6.8. The per-attempt budget (lot
  293, BUG37): a loop of refused creates in `/etc/northnarrow` on one CPU
  for 2 s — 324,273 records held back (`denial_rate`), 0 lost by the ring
  (`fs_protect`), 0 by the task denials' budget; a refused ptrace of the
  agent in the middle of it recorded.
- **Debian 13** (`6.12.115+deb13.1-cloud-amd64`): `verifier-check` 105
  programs, 102 OK, 3 not counted, 0 failing — the program 363
  instructions (431 processed); 28 of 28 deny hooks; C112–C112x as on 6.8;
  the same loop of refused creates: 264,890 records held back, 0 lost by
  the ring or the task denials' budget, the ptrace's recorded.

## The mount guard (lot 357)

**What it needs.** The LSM hooks `sb_mount`, `move_mount` (5.2+),
`sb_umount`, `sb_pivotroot` and `sb_remount` (the review of #567: called
by `reconfigure_super()`, so by `mount(2)`'s remount and by
`fsconfig(FSCONFIG_CMD_RECONFIGURE)` alike, on every supported kernel), in
the BPF LSM since 5.7, their arguments checked at boot
(`HOOK_ARG_CHECKS`); the optional offsets resolved from the kernel's BTF
(`path.mnt`, `vfsmount.mnt_root`, `mount.mnt`, `mount.mnt_parent`,
`mount.mnt_mountpoint`, the propagation's four, and `mount.mnt_id` and
`mount.mnt_group_id`: 5.15.0-203 bytes 292 and 296, 6.8.0-149 300 and 312, 6.18 308 and
320), and the namespace and credential offsets the agent already
resolves. The agent's and the watchdog's own namespaces are guarded only
with the BPF self-defence's liveness watch (`role_exit`), which drops
them at their exit. Not a deny hook of the
count: where a hook is absent, an offset unknown or a program refused by
the verifier, that part of the guard is not attached, the boot signs the
degradation and the start goes on (the by-path defences and the signed
mount watch remain).

**The verifier.** A first shape — every offset read through the runtime
map inside the walks — needed more than the 5.15 verifier's million
instructions for `mount_guard_sb_mount` and `mount_guard_move_mount`
(both refused on 5.15.0-202; the agent started, signed the two hooks
missing and kept `sb_umount` and `sb_pivotroot`: the fail-safe, measured).
Then the propagation walk took the hooks' frames past 5.15's 512 bytes
across their calls. Now: the offsets are read once per run into a map
slot (not the stack), the dentry and mount reads are branch-free, the
names are compared by length and hash, a bind and a move made elsewhere
take the same decision shape as a mount of an unknown type, and the reach
is one boolean with early returns.

**`mount_setattr(2)`.** No LSM hook, and `do_mount_setattr` (the one
function with the resolved path) is inlined on 5.15.0-203 and 6.18 (absent
from their BTF and kallsyms): no `fentry` either. The integrity round
signs its effect instead (`mount_attrs_changed`). Lot 384 (pre-alpha
Phase 3c): on Debian 13 the system's `mount` (util-linux 2.41,
`fd-based-mount`) changes propagation and bind flags through
`mount_setattr(2)` every time, so those changes are signed there, never
refused; on Ubuntu 22.04 and 26.04 the same command uses `mount(2)` and is
refused (KNOWN_LIMITATIONS.md, "On Debian 13 the system's `mount` changes
mount flags without a refusal").

**As measured, the fix round of #567** (the same guests and setup): the
six programs (the five hooks and the `reconfigure_super` fentry) pass the
verifier on 5.15.0-203 (`mount_guard_move_mount` 567,031, 56.7 %, the
highest; 123 programs, 116 OK, 0 failing), 6.8.0-149 (180,428; 120 OK) and
7.0.0-43 (291,642; 118 OK); every refused case `EPERM` with its record,
every allowed one silent, on the three (`UPGRADE_NOTES_WAVE4.md` §51.1).

**As measured, re-check 1 of #567** (the same guests and setup, the final
tree): the propagation walk (`common::mount_guard::spread`, a
group the map does not hold; `struct mount`'s `mnt_slave_list` and
`mnt_slave` an `hlist` on 6.18 and 7.0, a `list_head` before: read alike)
and the unmount's walk by parent mount keep the six programs under the
900k gate — 5.15.0-203: `mount_guard_sb_mount` 556,211 (55.6 %, the
object's highest), `sb_umount` 502,902, `move_mount` 452,190 (116 OK, 0
failing; the verifier headroom gate OK); 6.8.0-149: `mount_guard_move_mount`
184,743, `sb_mount` 119,516, `sb_umount` 64,755 (120 OK, 0 failing);
7.0.0-43: `move_mount` 295,848, `sb_mount` 173,694, `sb_umount` 61,986
(118 OK, 0 failing). The regrouped guarded mount's cases (§51.2) refused
on each, the chroot cases let through.

**As measured** (our lab guests, lot 357, the lot's tree, the agent
installed as an operator with the alpha profile):
- **Ubuntu 26.04** (`7.0.0-43-generic`, util-linux 2.41): `verifier-check`
  121 programs, 116 OK, 5 not counted, 0 failing — `mount_guard_move_mount`
  476,453 processed (47.6 %, the object's highest), `mount_guard_sb_mount`
  141,252, `sb_umount` 7,426, `sb_pivotroot` 3,647; stack 384 of 512. The
  probe: 40 refused cases in the host's namespace and 5 from another one
  (`unshare -m --propagation unchanged`, a raw `CLONE_NEWNS` over
  `/etc/northnarrow`, `/proc` and below `/var/lib/northnarrow`, a child
  whose mounts the host was made a slave of by `mount_setattr`) — each
  `EPERM`, no mount, one High record; the 20 allowed cases without a record
  (the kernel's fusectl, configfs and binfmt_misc mounted again,
  `unshare -m`, a unit's sandbox, `systemd-nspawn`, `podman run` with and
  without a network, snapd, an unprivileged call, a mount below
  `/run/northnarrow` in a private namespace); the window's mount let
  through with one Low record; a read-only bpffs and a `/` made a slave by
  `mount_setattr` each a `mount_attrs_changed` High; the agent active
  throughout. A cold boot: agent and watchdog active, the guard's four
  links pinned, no guard record since the boot, both at once and 30 s
  later.
- **Ubuntu 22.04** (`5.15.0-203-generic`, util-linux 2.37: `mount` uses
  `mount(2)`; the new-API cases by syscall): `verifier-check` 121 programs,
  114 OK, 7 not counted, 0 failing — `mount_guard_move_mount` 523,420
  processed (52.3 %), `mount_guard_sb_mount` 323,812, `sb_umount` 9,671,
  `sb_pivotroot` 4,711; stack 384 of 512; the object's highest
  `module_read_file_observe` 551,900 (55.2 %). The same probe: 40 refused
  in the host's namespace and 5 from another one, each `EPERM`, no mount,
  one High; the 20 allowed cases without a record (`systemd-nspawn` and
  `podman` installed for the round and purged after it); the window's
  mount Low; `mount_attrs_changed` High for the read-only bpffs and the
  slave `/`; a cold boot without a guard record, the four links pinned.
- **Ubuntu 24.04** (`6.8.0-149-generic`, util-linux 2.39: `mount` uses the
  new API, `move_mount`): `verifier-check` 121 programs, 118 OK, 3 not
  counted, 0 failing — `mount_guard_move_mount` 286,061 (28.6 %, the
  object's highest), `mount_guard_sb_mount` 89,771, `sb_umount` 8,019,
  `sb_pivotroot` 3,982. The probe with #563's re-check 4 cases added (a
  tmpfs over `/proc/<pid>/fd` and over `/proc/self`, a FUSE over
  `/sys/fs/cgroup/system.slice`; tracefs unmounted and mounted again): 43
  refused in the host's namespace and 5 from another one, each `EPERM`, no
  mount, one High; the 22 allowed cases without a record (the window's
  mount Low); `mount_attrs_changed` High for the read-only bpffs and the
  slave `/`.

## Adding a distro to the lab

`NN_LAB_DISTRO=<name> deploy/lab/nn-lab.sh up` boots a separate guest
(own disk, seed, ssh port, reports under `~/.cache/nn-lab/<name>/`);
every sub-command honours the variable. Each distro has a cloud-init
template (`deploy/lab/user-data.<name>.tmpl`) and an entry in the
`case "$DISTRO"` block of `nn-lab.sh` (image URL, default port). Run
`check` first: it prints kernel, LSM list, bpffs, iptables, bpftool and
cargo, and exits non-zero on a missing prerequisite.
