# Install, upgrade, uninstall

NorthNarrow's anti-tamper layer makes the host actively resist changes to
the agent: the binaries, the units and `/etc/northnarrow` are in
`PROTECTED_INODES` (write/unlink/rename and extended attributes denied by
LSM hooks, and no new file, link or directory in the agent's own
directories), the agent
and watchdog pids are in `PROTECTED_PIDS` (every userspace signal
denied), and `/var/lib/northnarrow` carries `chattr +i`. That is the
point of the product — and it means the three lifecycle operations must
follow a precise order. The scripts below encode it; do not improvise
with `rm -f` or `kill -9`, they are denied by design.

| Operation | Command | Keeps keys / audit chain / state |
|---|---|---|
| Fresh install | `sudo ./deploy/install.sh` (lot 341: the observe-only `alpha` profile, both units started and enabled at boot; `--no-enable`, `--profile enforcing`; `--allow-bpf-tools` / `--allow-bpf-loader <path>` for a tester's bpftrace and BCC, ALPHA_PROFILE.md §1.2) | n/a (bootstraps them) |
| Upgrade in place | `sudo ./deploy/install.sh --upgrade --grant-key <admin.key>` | **yes** |
| Uninstall | `sudo ./deploy/uninstall.sh` | **yes** (`/etc/northnarrow`, `/var/lib/northnarrow`) |
| Retire the host | `sudo ./deploy/uninstall.sh --purge --grant-key <admin.key>` | no — everything removed |

All three assume `cargo xtask build --release` (or the release tarball)
produced `target/release/{northnarrow-agent,northnarrow-watchdog,nn-admin,northnarrow-scan}`.
`northnarrow-scan` is the confined scanner of the EXPERIMENTAL exec quarantine
(lab PR 223, off unless the agent runs with `--exec-quarantine`): installed
next to the agent, recorded in `install-manifest.json`, run by the agent as
the system account `northnarrow-scan` that `install.sh` creates (no home, no
shell) and `uninstall.sh` removes; see
<https://github.com/northnarrow/northnarrow-new/blob/main/docs/design/EXEC_QUARANTINE.md>.
A release tree installs only when its tarball's provenance attestation
verifies or, on a host with no attestation verifier, when the tarball
matches a `SHA256SUMS` signed by the release key (section 5.1). A tree built from source has no `MANIFEST.sha256`:
`install.sh` installs it only with `--source-tree` (or `--allow-unverified`),
e.g. `sudo ./deploy/install.sh --source-tree --upgrade --grant-key <admin.key>`.
The `.deb` / `.rpm` packages wrap the same steps for the package manager:
see section 6.

**Prerequisites.** The host requirements of the agent itself (BTF, `bpf`
in the LSM list, bpffs, `iptables-restore`, `/usr/bin/mountpoint`) are in
[`KERNEL_COMPATIBILITY.md`](KERNEL_COMPATIBILITY.md). One more is checked
by the install paths (lab PR 165): **nftables** (`nft`). The per-process
outbound block — a BlockOutbound verdict, the COMBAT soft egress block of
INVESTIGATE — is an nftables rule, and some cloud images (Debian 12) ship
without the tool. The packages declare it (section 6). `install.sh` installs
no system package: without `nft` it refuses before it changes anything —
an `--upgrade` too, before the units are stopped — and names the command
(`apt-get install nftables`, `dnf install nftables`). `--without-nftables`
installs anyway; the flag is recorded in `install-manifest.json`
(`prerequisite_overrides`) and named by `nn-admin host-check` (§3.1), and
the agent records a signed `subsystem_degraded` at every boot while `nft`
is missing ("block_outbound unavailable: nft missing"). Installing
nftables adds the tool only: Debian's package does not enable or start
`nftables.service`, RHEL's is disabled by preset, so no ruleset is
loaded.

Upgrading across the remediation of the external audit of `16f7563`
(anything newer than `v0.0.1-tappa9.0`)? Read
[`UPGRADE_NOTES_AUDIT_16f7563.md`](UPGRADE_NOTES_AUDIT_16f7563.md) first:
the changes of behaviour and the regressions it brings, grouped by what an
operator touches, each with its finding and lab PR. Upgrading to a Wave 4
build (the on-host LLM advisor removed)? Read
[`UPGRADE_NOTES_WAVE4.md`](UPGRADE_NOTES_WAVE4.md) too.

## 1. Fresh install

`install.sh` copies binaries, units, the journald namespace config, the
rule and allowlist files, the canary templates and the ten inert
control-surface bait files; bootstraps an admin keypair if
`admin.pub` is absent — the private half goes to
`/root/northnarrow-admin.key` (`--admin-key-out PATH`; never under
`/etc/northnarrow` or `/var/lib/northnarrow`): move it off the host, see
`COMBAT_RECOVERY.md` §1. If a file already exists at the key path
and `admin.pub` does not (a package removal leaves `/root` alone;
`uninstall.sh --purge` removes the bootstrap key with the rest), lot M19:
`install.sh` leaves that file untouched and does not trust it, and writes
the new key to the first free `<path>.<n>`, which it names. An install
never ends without an `admin.pub`: when none can be made (`nn-admin init`
failing, an empty one) it stops before starting anything — an agent with
no admin socket can be neither unlocked, upgraded nor removed
(`COMBAT_RECOVERY.md` §1.2). Before any unit starts, `install.sh` syncs
the installed files to disk: a power loss right after an install no longer
brings `admin.pub` or the install manifest back empty.

**Lot 341 (alpha 2/4): a fresh install starts the agent.** Before it
changes anything `install.sh` refuses a host it cannot run on, each reason
with what to do (not x86_64, systemd not the init system, no kernel BTF, a
kernel the agent's `--btf-check` does not support, and — when it is to
start the units — the BPF LSM off or bpffs not mounted); a distribution
outside the verified matrix is named, not refused. It records the response
profile in `install-manifest.json` — **`alpha`, observe-only**, unless
`--profile enforcing` ([`ALPHA_PROFILE.md`](ALPHA_PROFILE.md)) — then starts
the agent, then the watchdog, and enables both at boot (`systemctl enable
--now`), and checks their health as an upgrade does (both active, every
deny hook attached, the admin socket answering, the watchdog registered):
a start that does not pass is named and the run fails. `--no-enable` leaves
both stopped and not enabled (`systemctl enable --now northnarrow-agent
northnarrow-watchdog` later). The run ends with a short summary: the
profile, whether the agent runs, whether bpftrace and BCC may load
(`--allow-bpf-tools`, `--allow-bpf-loader <path>`: signed `bpf-loader-allow`
lines applied through the started agent, [`ALPHA_PROFILE.md`](ALPHA_PROFILE.md)
§1.2), how to see the status and the records, how to uninstall, and the
admin key to move off the host. Every later run of
`install.sh` (an upgrade, a reinstall over a kept `/etc/northnarrow`) keeps
the profile the manifest has; a `--profile` that would switch it is refused
— switching an installed agent is a signed `nn-admin config overlay set
profile`. The bootstrap key's `admin.pub` line also carries
`telemetry-read`, for `nn-admin detections`. A package's configure step
records the profile the same way and leaves the start to the package
manager.

If the units are already active, `install.sh` refuses with
`Re-run with --upgrade`: with the hooks up every copy below would fail
with `Operation not permitted` halfway through.

**A library preload list.** Before it changes anything, `install.sh` (a
fresh install, a reinstall, `--upgrade`) reads `/etc/ld.so.preload` the
way the dynamic loader does. When the list names a file that exists — a
library every program on the host would load, the agent and the watchdog
included (a command logger, another vendor's agent) — it refuses with
exit status **5**, says that nothing was changed and names the files: the
agent and the watchdog refuse to start with a library the release does not
link (their start check: exit 78 and 16, signed). Remove the entry or the
file, or install on a host without one. A list that cannot be read as a
regular file (a FIFO, a device, larger than 64 KiB) is refused the same
way. An empty list, one with comments only, or one whose entries name no
existing file is reported on a `NOTE` line and the install goes on; each
start's own check still refuses a library that becomes loadable later.
The packages (section 6) do not run this check: on such a host their start
is refused by the agent's own start check. `nn-admin host-check` fails the
same list (§3.1).

**Copy on first write** (lab PR 222, experimental, off by default).
`install.sh --cow-guard` installs the drop-in
`northnarrow-agent.service.d/20-cow-guard.conf`, which adds
`CAP_SYS_ADMIN` (fanotify permission events), `CAP_CHOWN` and `CAP_FOWNER`
(the restore's owner and mode) to the agent's unit; the guard runs only
when a signed `cow-guard.local` enables it as well
([the design](https://github.com/northnarrow/northnarrow-new/blob/main/docs/design/COPY_ON_FIRST_WRITE.md)).
`--no-cow-guard` removes the
drop-in; without either flag a run keeps the drop-in as it is. The guard's
journals (`<scope>/.northnarrow-cow` by default) are not under
`/etc/northnarrow` or `/var/lib/northnarrow`: `uninstall.sh`, `--purge`
included, leaves them where they are.

**Both units stopped, the pin root still there** (external audit DEP-020,
lab PR 194). The deny hooks outlive the agent through their pins: after a
stop inside a window that has since closed, the binaries, the units and
`/sys/fs/bpf/northnarrow` stay protected, and the trusted-installer window
opens only through a running agent's socket. A pin root nothing protects
any more is removed. A protected one: with `--grant-key`, `install.sh`
(and `uninstall.sh`, below) starts the installed agent — its unit only,
the watchdog stays as it was — waits for its admin socket (30 s), opens
the window, stops it again and goes on; the units end as they were (not
restarted; the audit chain carries that agent's `agent_boot` and
`agent_stop`). Without a key nothing is started or changed and the script
names the two ways out: `--grant-key`, or one boot with both units masked
on the kernel command line (§4, "The exit with the hooks pinned"),
the script run again in that boot (`install.sh` with `--no-enable`: the
units stay enabled), then a normal reboot. Before, `--grant-key` was ignored
in this state and the run ended in `PROTECTED`. An agent that does not
start, a refused grant (the agent then keeps running: its stop needs the
window) or a socket that does not come up is an explicit failure.

The five `.v1` lists (`fim-paths`, `netflow-blocklist`,
`netflow-ja3-blocklist`, `process-comm-allowlist`,
`netflow-comm-allowlist`) are the shipped defaults, not configuration:
every run of `install.sh` — fresh install, `--upgrade`, the packages'
configure step — installs the release's copy (external audit LLMR-015,
lab PR 168). Tune a list through its signed `.local` overlay (§3.6). A
`.v1` that is no list NorthNarrow shipped (edited by hand) is kept as
`<list>.v1.operator` next to it, the shipped one is installed, and
`install.sh` prints a WARNING with the difference (first 40 lines; `+`
your additions, `-` shipped entries you removed — the overlay's own
syntax) and the `nn-admin config overlay set <list>` command. The agent
applies the list it was built with in any case: one left over from an
earlier release is a WARN at boot, an edited one an ERROR and a signed
`integrity_drift` (`default_list_modified`) at every boot, and neither is
applied. `security-tools.v1` (lab PR 225, the security tools whose
switch-off NN-L-EVA-001..004 record) is installed the same way but has no
signed overlay yet: it is pinned to the agent's built-in copy, and an
edited file is never applied — not even under `NN_OVERLAY_ALLOW_UNSIGNED=1`.
`daemon-data.v1` (lot 283c: the data directories of root daemons —
containerd, Docker, the kubelet, etcd, k3s — whose own writes there do not
raise the posture's mass-write arm) is installed the same way; its
directories are added in the signed mass-write overlay (§3.6), not in an
overlay of its own.

## 2. Upgrade in place

```sh
sudo ./deploy/install.sh --upgrade --grant-key /path/to/admin.key
```

From `v0.0.1-tappa9.0` or an earlier `main`, see
[`UPGRADE_NOTES_AUDIT_16f7563.md`](UPGRADE_NOTES_AUDIT_16f7563.md) for what
changes (its "Before you upgrade" list first).

The key must carry the `trusted-installer` role (the one `install.sh`
bootstraps does; see `COMBAT_RECOVERY.md` §1.1 for older keys). Over running
units `--upgrade` refuses to start without `--grant-key`, before anything is
stopped (lab PR 220): the window opened with the key stops the running
units, and a rollback needs the *new* agent's window too — a window you
opened by hand before the run covers the stop, not that.

The upgrade is a transaction (lab PR 220; static review of `baf4c25` P0
C-45 / G-07 / TD-09). It used to stop the units, drop the pins and overwrite
binaries, units and configuration with no copy and no trap: a failure
halfway — the binaries replaced and not the units, a new agent that does not
start — left the host without a working agent. What it does now, in order:

1. checks the release (§5.1), the tree and `nft` — nothing on the host has
   changed when one of them refuses;
2. **backs up** every file the run may create or replace into
   `/var/lib/northnarrow-upgrade/<time>-<pid>/` (`cp -a`: bytes, mode,
   owner, times, extended attributes; mode `0700`, outside the agent's own
   directories), and lists the ones that do not exist yet. That is the two
   binaries, `nn-admin` and the scanner (`northnarrow-scan`, lab PR 223),
   the three units (the agent's, the watchdog's
   and its `OnFailure=` handler, lab PR 216), the Debian drop-in and the
   copy-on-first-write one (lab PR 222),
   `journald@northnarrow.conf`, `install-manifest.json`, the seven `.v1`
   lists (`security-tools.v1` since lab PR 225, `daemon-data.v1` since lot
   283c), the overlay template, the ten control-surface files, the five
   canary templates, the overlay signatures the run may add and, when
   missing, `admin.pub`, the bootstrap key and the COMBAT files. The eBPF
   object travels inside the agent binary; its pins are re-created by
   whichever agent starts. A backup that fails (a full disk) is a refusal,
   with nothing stopped;
3. records which units are active, opens the **trusted-installer window**
   through the running agent's socket with `--grant-key` — a signed,
   audited grant that lets the next steps touch what the anti-tamper
   protects (binaries, units, `/etc/northnarrow`, the pin root), granted
   to the script's own process tree (§2.1, "The window per process tree")
   — and only then executes anything from the tree it installs (the new
   agent's `--version`, for the installed → new line it prints, from a
   root-owned copy staged for the run); then stops both units — with an
   agent that knows the window per process tree, by the agent's own
   controlled stop (`nn-admin window-stop`: both roles stand down);
   with an older one, the **watchdog first** (stopping the agent alone
   makes the watchdog respawn it), then the agent — and checks that
   neither still runs;
4. removes `/sys/fs/bpf/northnarrow`: the LSM programs survive agent
   restarts only through their pinned links, so dropping the pin root
   detaches them; the pin root is in the protected-inode set, so this
   needs the window of step 3 (or a reboot). Lot 359: the pin root is a
   mount point — its lock, bound onto itself, private and unbindable — so
   the lock is unmounted first, inside the same window (`rm_pin_root`;
   the mount guard refuses it outside one), and no lock is left behind;
   waits until the agent's own
   BPF programs are unloaded (30 s budget, `LSM_DRAIN_TIMEOUT`; fails
   loudly, naming the ids, otherwise). The agent lists their ids in
   `/run/northnarrow/bpf-own-ids` at every boot and the script reads the
   file before the stop. Another product's BPF-LSM programs (Cilium,
   Tetragon, another EDR) are not waited for — the old gate counted every
   LSM program on the host and, on such a host, gave up with the units
   already stopped (external audit DEP-006). Upgrading from an agent that
   predates the list falls back to that count and names what is left;
   without `bpftool` the script checks that the units' processes and the
   pin root are gone and says the unload itself is not confirmed. The
   start-in-cgroup tracker's pins are not in the pin root
   (`/sys/fs/bpf/northnarrow-cgroup-join-v*`, lot 277): the upgrade leaves
   them, its programs go on marking, and the script does not wait for
   them (`kept` in `bpf-own-ids`); the new agent swaps them for its own,
   or — when the recorded pins are gone or not as recorded, or of an older
   schema — builds new ones, a signed "marks reset", after which every
   process started before it is not known: restart the exempt services
   (`UPGRADE_NOTES_WAVE4.md` §8). The sysctl judge's pins are beside it too
   (`/sys/fs/bpf/northnarrow-sysctl`, lot 280a): the judge goes on refusing
   the guarded sysctls' harmful writes through the upgrade, `kept` in
   `bpf-own-ids`, and the new agent swaps it for its own
   (`UPGRADE_NOTES_WAVE4.md` §10). So are the module files' write
   history's (`/sys/fs/bpf/northnarrow-module-writes`, lot 285): its
   observer goes on through the upgrade and the new agent adopts the
   history of the boot's package transactions (`UPGRADE_NOTES_WAVE4.md`
   §13);
5. **switches** the binaries and units: each new file is staged next to
   the installed one (`<path>.nn-new`, same directory, same file system),
   compared with its source, then renamed over it (`rename(2)`): every path
   is the old file or the new one, never half of either, and the seven
   change together. `install-manifest.json` is written the same way. Then
   the rest of the install (configs — the shipped `.v1` lists replaced by
   the release's, an edited one kept as `<list>.v1.operator` (§1);
   `chattr +i` on the state dir is lifted and re-applied by the new agent
   at boot), and the adoption of the `*.local` overlays already present:
   each one without a valid signature is signed with `--grant-key`
   (`nn-admin config overlay sign`); one that cannot be — the key lacks
   `config-manage` — is listed with the command to sign it, and the new
   agent boots on the shipped defaults for that list until it is (§3.6);
6. starts the agent, waits 3 s, starts the watchdog;
7. runs the **health check** (up to 60 s, `HEALTH_TIMEOUT`): every unit
   that ran before is `active` (both are `Type=notify`: active means the
   process sent `READY=1`); the agent's own journal event `anti-tamper: all
   LSM hooks attached` with `deny_attached` equal to `deny_expected`, read as
   an event of the unit's main process (`_SYSTEMD_UNIT`, `_PID`,
   `_TRANSPORT=stdout`, fields journald sets, and the whole line matched — a
   file named like the line, logged in another event, is not it); the pid
   file names that process and it answers `nn-admin status` on its admin
   socket; the watchdog's own event `watchdog PID registered in
   PROTECTED_PIDS` with its main pid. A deny-hook shortfall
   (`NN_ANTI_TAMPER_ALLOW_DEGRADED=1` included) fails the check; every deny
   hook with an observe hook missing passes with a WARNING (the agent signs
   the missing telemetry as `subsystem_degraded`). Lot 273d: running is not
   enough — both units must be **enabled** (`systemctl is-enabled`:
   `enabled`; a runtime-only enablement does not survive a reboot) and
   pulled in by the boot's default target (`systemctl get-default`, its
   `list-dependencies`); a unit the next boot would not start fails the
   check ("the next boot would start no agent") and the upgrade rolls back.
   Passed: the backup is removed and the run ends `UPGRADE complete —
   health check passed`.

**An upgrade of units the boot would not start is refused** (lot 273d, the
lab's round 13: units started by hand and never enabled were upgraded, every
check passed, and the next reboot left the host without an agent). Before
anything is stopped or a window asked for, `--upgrade` checks the running
units the same way and, if one is not enabled or not pulled in by the
default target, ends with `REFUSED — <unit> is disabled …: the next boot
would start no agent`, the command to run first — `systemctl enable
northnarrow-agent northnarrow-watchdog` — and "Nothing was changed". A
rollback (below) enables again the units that were enabled before the
upgrade: the enablement links are not among the files it restores.

**Drop-ins of the agent's own units that the new agent would quarantine
are listed first** (lot 273d, the re-review of #497). Once the window is
open (or, with no agent running, before anything is copied), the script
asks the new agent which drop-ins of `northnarrow-agent.service.d`,
`northnarrow-watchdog.service.d`, `northnarrow-.service.d` and
`northnarrow.slice.d` it judges harmful (`northnarrow-agent --own-dropins
check`, read-only), prints each with the reason and ends with `REFUSED`
and "Nothing was changed" (the window it opened ends at its deadline).
Remove them, or re-run with `--accept-dropin-quarantine`: the new agent
moves them to `/var/lib/northnarrow/quarantine/dropins/` (each move
printed) and the upgrade goes on. After the install the agent's integrity
round never moves a drop-in that was there before it
(`UPGRADE_NOTES_WAVE4.md` §9).

**Any failure after step 3 rolls back** (an EXIT trap; Ctrl-C included).
The new units, if they ran, are stopped through the new agent's own window
(the same key; refused for the agent's lost-mapping count — a mapping call
in flight at the handover, signed — the window is asked once more, said;
refused again or for any other reason, the rollback stops, exit 4) and its
pin root dropped — inside that window, before the new agent stands down,
the rollback takes its gate on both units (below): a watchdog that does
not start is restarted for ever (every 2 s where systemd is older than 254
and ignores `RestartSteps=`), and each of its starts pulls the agent's; no
start runs before the files are back (the lab's alma9, lots 2.8e, 2.8i).
Every backed-up file is copied beside its path and renamed over it, so the
previous files are back byte for byte (mode, owner, times too) — checked
against the record taken at the backup, before the take-down and again
before anything is placed, a copy changed in the meantime is named and
stops the rollback (exit 4); what the run created (a new list's
`.operator` copy, a new signature, a staged `.nn-new`) is removed; the units
that ran are started again and pass the same health check. Before that
start the script leaves `/run/northnarrow/upgrade-rolled-back.json` (what
failed, at which stage, both versions, the transaction): the restored agent
signs it at its boot as an `upgrade_rolled_back` row of the audit chain
(`extra`: `stage`, `reason`, `failed_version`, `restored_version`, `txn`,
`at`, `reported_by: install.sh` — root's installer reported it, the agent
did not see it — and `agent_version`) and removes it. A marker that is a
link, not root's, writable by others, larger than 4 KiB or not one JSON
object of strings is recorded as `failure: marker refused (…)` and removed.
The script then reads the row back and names it; an agent older than lab
PR 220 does not read the marker — the script says so and removes it. The
evidence is not rolled back: what the new agent appended to the audit chain,
its head anchor and the chain logs stays (`nn-admin audit verify`), and so
does what it migrated at its boot, if a release ever does. The run ends with
exit status **3**:

```
install.sh: UPGRADE FAILED — health_check: the agent (pid 4242) logged no 'anti-tamper: all LSM hooks attached'
install.sh: rolling back to northnarrow-agent 0.0.1 from /var/lib/northnarrow-upgrade/20261020T100000Z-1234
…
install.sh: UPGRADE ROLLED BACK — northnarrow-agent 0.0.2 failed (health_check: …).
install.sh:   running again: northnarrow-agent 0.0.1 (northnarrow-watchdog northnarrow-agent: health check passed)
install.sh:   signed record: upgrade_rolled_back, signed by the restored agent in /etc/northnarrow/audit.log
```

and the same in the system log (`auth.err`, tag `northnarrow-install`). The
stages are `stop` (step 3–4), `switch` (step 5), `start` and `health_check`
(steps 6–7). The start step does not check what it started: a unit that
does not start is found, and reported, at `health_check`.

**Killed, or the power lost, between the switch and the manifest's
rewrite (lot 2.4d).** No trap runs then: the binaries in place are the
new ones while the install manifest still names the previous ones, and
the next boot refused the new agent. Just before its switch the upgrade
now writes a **pending install manifest**
(`/etc/northnarrow/install-manifest.pending.json`): the digests of the
very files it staged and of the eBPF object, with its provenance, bound
to the manifest it supersedes. The next boot verifies the binaries in
place against it and starts the agent, protected
(`binary_integrity: verified-pending` in its `agent_boot` entry); run the
upgrade again with the key to finish it. The manifest's rewrite and a
rollback remove the pending manifest.

**When the rollback cannot finish: exit 4.** A new agent that pinned its
hooks and then died (a boot refused after its attach — its deny hooks or
its deny self-test —, exit 78; a refusal before the load pins nothing since
lab PR 262, `BOOT_INTEGRITY.md` §7) or that runs without answering on its
socket keeps the files protected, and its window opens only through that
socket; the script starts it once more for the window (as in §1) and,
when that fails too, stops with `ROLLBACK INCOMPLETE` (on the terminal and
at `auth.crit`) and leaves `rollback.sh` in the transaction directory: the
functions that restore the previous files and the record of each one
(type, link target, mode, owner, SHA-256), taken from the installed files
at the backup; the copies stay beside it. The message gives the SHA-256 of
the `rollback.sh` the run wrote. That directory is not protected:
prefer reinstalling the previous release from its verified package or
release tarball; otherwise compare the digest first, then:

```sh
sudo sha256sum /var/lib/northnarrow-upgrade/<time>-<pid>/rollback.sh   # the digest exit 4 gave
# boot once with both units masked: at the boot menu, add to the kernel
# command line
#   systemd.mask=northnarrow-agent.service systemd.mask=northnarrow-watchdog.service
sudo bash -p /var/lib/northnarrow-upgrade/<time>-<pid>/rollback.sh
sudo reboot                                      # a normal boot: the masks end
```

`systemctl disable` is no way out there: since lot 2.3a the units'
enablement links are protected while the hooks are pinned, with both units
stopped too (lot 2.4c corrected the scripts' messages, which named it).
In the masked boot neither unit starts, so no hook is pinned (bpffs does
not survive a reboot). `rollback.sh` refuses while a unit runs or the pin
root exists, then restores the previous files and enables the units that
were enabled; in that masked boot it stops there (the previous version
starts at the normal reboot). In a boot where the units are not masked it
also starts the ones that ran (the previous agent signs
`upgrade_rolled_back`) and runs the health
check. When the new agent was refused for its install manifest (exit 78),
"Recovering from a refused boot" in §5.1 opens its window without a reboot:
start it once with the override, then re-run `install.sh --upgrade` from the
previous release's tree. Exit 4 is also the answer when the previous version, restored, does
not pass the health check itself; the copies stay for inspection. A
later `install.sh` run warns while a `rollback.sh` is pending;
`uninstall.sh --purge` removes `/var/lib/northnarrow-upgrade`.

**What a rollback trusts, and a rollback cut short (lot 2.8i).**

- **Only bytes from the transaction directory.** What a rollback restores
  is recorded in the installer's memory at the backup, from the installed
  files the agent protects: each file's type, link target, mode, owner and
  SHA-256, and the lists of what the run created. Before it takes the new
  version down, and again before it places anything, every source —
  each copy, and a role binary or a package file kept by its own inode
  (`.nn-prev` for the two role binaries, `.nn-keep` for the package's own
  files) — must be the recorded file (a FIFO is never opened, a link never
  followed); a link is made again from the record. A source that is not
  is refused before anything is placed: exit 4 names the sources, and
  when the new version was running it keeps running. A copy changed after
  that check is placed, then caught by a last check of every restored
  file against the whole record (exit 4). Each refusal is kept in
  `/var/lib/northnarrow-upgrade/rollback-refused`, and the agent's round
  signs it High (`upgrade_rollback_refused`), held in `nn-admin status`
  until you acknowledge it: read the record, then remove it (a later
  start signs it again while it is there). A file the restore could not
  place (no space, a read-only file system, a refused rename) is no
  changed copy: it is kept apart, in `rollback-unplaced`, and signed as
  such. `install.sh` runs as root with
  `PATH=/usr/sbin:/usr/bin:/sbin:/bin`. A package upgrade's record is
  read by its configure step from what its pre-unpack step wrote
  (`KNOWN_LIMITATIONS.md`).
- **The gate.** From before the new units stop until the previous files
  are back and loaded, the rollback holds an empty directory,
  `/run/northnarrow/upgrade-rollback.lock`: both units' first command
  after bpffs's check (`ExecStartPre=+/usr/bin/test ! -e …`) refuses
  every start in between — the watchdog's restarts too. An upgrade holds
  it as well (a package's configure step that takes the agent's hooks
  over too — from its pre-unpack step when the watchdog is not running),
  from before the running units stop until the new units are loaded (lot 2.8m: an installed watchdog restarting for ever, on a
  systemd older than 254, pulls no agent back into the stop). A rollback
  stopped at exit 4 lifts it when the agent runs; a run killed between the
  gate and the units' stop leaves it beside the agent, and one found there
  outside a window is reported by the agent's round
  (`upgrade_rollback_lock`). `/run` is a tmpfs: a full reboot lifts it
  (`systemctl soft-reboot` keeps `/run`). An `install.sh` run, or a package's
  pre-unpack step, removes one an earlier run left beside a running agent;
  with no agent running `install.sh` refuses (a rollback may still hold it): wait for it, or reboot — after
  an `install.sh` killed outright (`SIGKILL`) once the units stopped, too.
- **Cut short.** A rollback killed or cut by a power loss is not resumed:
  no file the installer writes runs at boot. The next boot starts the
  files in place — the new version's, the previous version's, or a mix.
  The restore puts nn-admin, the scanner, the install manifest and the
  other files back first, then the role binaries, then the agent's unit,
  then the watchdog's, each on disk before its rename: a mix is an install
  manifest that does not name the binaries beside it, which the agent's
  own check refuses at its start (signed, the unit failed). In that boot
  the units refuse a manual stop and `install.sh` needs either a running
  agent (`--upgrade`) or stopped units: boot once with both units masked
  (as above: nothing is pinned then), run the previous release's
  `install.sh --no-enable` (the units stay enabled), then reboot normally.

Measured (lot 2.8i, our own lab guests: Ubuntu 24.04 with systemd 255,
AlmaLinux 9 with systemd 252), with the guests' periodic flushes held off
and the guest's power cut from the host while `install.sh` was frozen at
a step of a failed upgrade's rollback: with the gate taken (the new agent
still running), after its stop and after its pins' removal the disk held
the new version's files, and the next boot ran the new version; in the
units' phase it held the previous version's, which ran. Right after the
role binaries' renames, before their directory reached the disk, the
next boot found the previous install manifest beside the new watchdog:
the agent refused at each start, signed (`agent_boot` `refused`,
`install_manifest`), its unit failed.
A rollback killed after the pins' removal, with the previous watchdog then
planted beside the new install manifest, was refused the same way on
both. One boot with both units masked, the previous release's
`install.sh --no-enable` in it, then a normal boot, brought the previous
version back on both. A gate made beside the running agent was signed
(`upgrade_rollback_lock`) within seconds, and the next `install.sh`
removed it.

Preserved across the upgrade: `admin.pub`, `agent.sig.key`, `agent_id`,
`audit.log` (the new agent appends a signed `agent_boot` entry — review
it with `nn-admin audit verify`), every chain log under
`/var/lib/northnarrow`, and every `*.local` overlay (the `.v1` lists are
the release's, §1). Their modes are
closed on the way (external audit EVD-019): `audit.log` and
`chain_heads.json` become `0640` (root and the file's group), the chain
logs under `/var/lib/northnarrow` `0600`. A log shipper that reads
`audit.log` without root needs a group: `--audit-group GROUP` (an
existing group; `NN_AUDIT_GROUP` too) gives both files that group, and
every later upgrade keeps it. On a package install, open a
trusted-installer window and `chgrp GROUP` the two files yourself. The window with no
hooks attached runs from step 4 to the new agent's boot; it is the same
window a reboot has, and it is open only inside the signed trusted-installer
window `--grant-key` opens. Measured (pre-alpha checks, November 2026, on
6.8 and 6.12 guests): the pin root absent for about 6 s, the agent's LSM
programs incomplete or absent for about 6 to 15 s, the watchdog absent for
about 18 s; the start-in-cgroup tracker, the sysctl judge and the module
files' write history stay attached throughout (their pins are beside the pin
root). A make-before-break upgrade, which keeps the old programs until the
new ones are attached, is planned after the alpha.

The lab verifies this path on every nightly (`nn-lab.sh upgrade-check`):
refusal without the flag, pid change, new audit entry, identity files
unchanged, the new agent's own health line (`anti-tamper: all LSM hooks
attached`, every deny hook of the kernel — at least the 16 of every
supported kernel — read as that agent's own journal event, lab PR 206), no
fewer of its own LSM programs than before the upgrade and none of the old
ones, no anti-tamper `subsystem_degraded` signed at the upgraded boot, no
foreign LSM program lost, `PROTECTED_PIDS` re-pinned afterwards, and the
five `.v1` lists equal to the release's with no edited or left-over list
reported by the new agent. The rollback paths are exercised by
`xtask/tests/install_scripts.rs` against stub `systemctl`, journal and
agents that keep the anti-tamper's rules (a failure at each stage, a forged
health line, a deny-hook shortfall, the pinned-and-dead agent finished by
`rollback.sh`); on a guest, with a deliberately broken new build, the check
is owed (lab PR 220).

### 2.1 Automated upgrades, a checkout in a home or a tree in `/tmp` (lot 278)

`install.sh`, `install.sh --upgrade` and `uninstall.sh` are run by root from
wherever the tree is: a checkout in a home, a release unpacked in `/tmp`, by
an administrator at a terminal or by automation without one (Ansible
`become`, cloud-init, a CI job). Each of those is a root exec from a
user-writable path, R009's match. What the running agent does with them:

- **The script's own exec** comes before any window it can open. Below
  COMBAT, R009 records it (High) and does not kill it (RULE_POLICY.md §1);
  run by an administrator's `sudo` at a terminal, the record is Low (an
  administrator's session). Lot 350: the race below is closed (High 3 runs
  in 7 in the pre-alpha's lab, 0 in 15 since); an exec record lost to a
  full ring buffer or an evicted lineage entry can still make one High. A shell that runs `sudo` as its last command
  (`ssh -t host 'cd tree && sudo ./deploy/uninstall.sh'`, `script -c`)
  executes sudo in place of itself, and sudo's monitor, forked in the same
  10 ms clock tick, was not known as sudo's: the session was lost. And
  sudo-rs (Ubuntu 26.04's `sudo`, `/usr/lib/cargo/bin/sudo`; Debian's
  `sudo-rs`, `su-rs`) is an elevation binary as sudo is. Without a terminal
  (`ssh host sudo …`, automation) the record stays High; when it does, the
  agent's journal says which part of the session check failed (`not an
  administrator's sudo/su session at a terminal: …`). Lot 351: the sudo or
  su vouches only through the process it ran **as root after
  authenticating** — the first exec of its child's process, forked by it
  (the kernel's fork record), as root, no PAM helper (`unix_chkpwd`). What
  sudo runs as the user (`sudo -A`'s askpass helper, before any
  authentication; `sudoedit`'s editor), `sudo -u`/`su` to another user, and
  anything below those — even a process that became root there and
  executed its payload in place — is no administrator's session, unless a
  sudo or su further up elevated it (P3: an administrator's `sudo -i`, then
  `su bob`, covers a root payload bob's program runs below): R009 High, the
  journal saying "ran nothing as root after authenticating". `sudo env …
  ./x` and `sudo bash -c './x'` (an exec in place of the command) stay the
  administrator's. The review of #560: a sudo or su that a process already
  root ran vouches for nothing — root's ask for no credential, so after a
  local privilege escalation that keeps its real uid 0, `sudo ~/payload` is
  R009 High, the journal saying "was run by a process already root"; the
  walk goes on to an elevation further up (`sudo -i` then root's own
  `sudo`, `sudo su -`, `su -` then `sudo`: the administrator's). Its
  re-check 1: nor does a sudo or su not executed as the host's binary — the
  one that vouches must have its image (a root-only directory, PID 1's
  mount namespace and root directory): a fake `/usr/bin/sudo` in a chroot
  or a mount namespace is R009 High, the journal saying "was not executed
  from the host's root-only directory". **Residual (P2):** a process that reaches root and hands its payload to an administrator's sudo can be judged as that administrator's session: Low, no kill; closing it is planned after the alpha
  (`UPGRADE_NOTES_WAVE4.md` §45). The operator's `sudo
  ./deploy/uninstall.sh` from a user's terminal, and `sudo -i` then the
  script, stay Low.
- **What the script executes from its tree afterwards** (the new agent's
  `--version`) runs after it opened its window: asked for an installer
  (`nn-admin trusted-installer-grant --for-installer`, which the scripts
  pass when the installed nn-admin knows it — not at the first upgrade from
  an older release, `UPGRADE_NOTES_WAVE4.md`), the agent grants the window
  to that installer — the process that ran `nn-admin`, by its pid and
  its start — and R009 records, at Low, what that process's own tree
  executes after the grant while the window is open, naming the key, the
  deadline and the installer's pid. A grant asked for by hand without the
  flag names no installer. The
  tree is found by lineage, never by a name or a path: a sibling of the
  installer, a process that took its pid later, or the same exec after the
  window closed is judged as any other; so is an exec of the tree judged
  after the installer exited (the installer must show its recorded start in
  `/proc` when its tree's exec is judged). `install.sh` opens its window
  before it executes anything from its tree; a refused run (no `--upgrade`
  over running units) opens none and executes nothing from it.
- **In COMBAT** R009 kills the script's own exec, as before this lot. To
  upgrade a host in COMBAT from a tree in a home or `/tmp`, open the window
  first around the script: `sudo nn-admin window-run --key <key> -- bash
  ./deploy/install.sh --upgrade --grant-key <key>` (an installed release
  older than the window per process tree: `sudo -s`, then `nn-admin
  trusted-installer-grant --for-installer --key <key> --window-secs 300`,
  then the script). Or install the release where root owns the tree (`/opt`,
  `/usr/local/src`), or release COMBAT first (`COMBAT_RECOVERY.md`).
- `enforce R009` in the per-rule policy kills R009's matches in every
  posture: automation must then run the scripts at a terminal under `sudo`
  or from a root-owned tree.

#### The window per process tree (lot 2.4a)

With a running agent that gives the window per process tree (every
release after v0.1.1-alpha; the scripts read it from the agent's pin root,
the installed nn-admin's help only names the verbs) the scripts never ask
for the host-wide window: the window lifts the
protections for the script's own process tree only, and PID 1 gets
nothing from it. Which window, by who runs the script:

| Run | Window |
|---|---|
| the package's hooks (`--package-stop` in the `.deb` preinst/prerm, the `.rpm` `%pre`/`%preun`) | `nn-admin installer-window --for-package`: rooted at the package manager's process (dpkg, rpm, dnf), our scriptlet on the line |
| the package's own copy run by hand (`/usr/share/northnarrow/deploy/*.sh`) | `nn-admin installer-window --script <its path>` |
| a release tarball's or a source tree's copy (no package vouches for it) | the script runs itself again under `nn-admin window-run --key <key> -- …`, its settings handed on, before anything is stopped |
| already inside `nn-admin window-run` (`NN_WINDOW_GENERATION` set) | that window: the script asks none of its own |
| a running agent that provably predates the window per tree (an upgrade **from** v0.1.1-alpha: its pin root has no `TREE_MEMBERS`) | its deprecated host-wide grant, said on one line (the old agent signs it) |
| which window the running agent gives cannot be told (`nn-admin --help` fails or is empty, the pin root cannot be read, a newer agent beside an older `nn-admin`) | none: the script stops and says why |

The path taken is recorded in the system log (`auth.notice`, tag
`northnarrow-install`). Inside a window per tree the units stop through
`nn-admin window-stop`; `uninstall.sh` disables the units first, each
enablement link PID 1 itself names for the unit (`systemctl show -p
WantedBy,RequiredBy,Names`: its `WantedBy=`, `RequiredBy=` and `Alias=`
links; never systemd's `--dry-run disable`, which on systemd 255 removes
the links) leased just
before its `systemctl disable` (`nn-admin window-lease`, armed by the
running agent for the asking member), then stops them. A lease the agent
refuses keeps that unit enabled and fails the run before anything is
stopped; a stop the agent refuses, a failure or a signal before the stop
enables the units again (read back); a run that finds the units running
but not enabled (one killed in between) says so and finishes the removal. A rollback after the new agent started
takes it down inside a `window-run` of the new `nn-admin` (the first
window was the replaced agent's). A root login shell's environment (RHEL's
exported `BASH_FUNC_which%%`) would take every process of the window out
of it at its first exec: the script runs itself again with a clean
environment before its grant.

The window ends with the agent that granted it: the new agent of an upgrade
starts with none (it zeroes the grants at every start), and opens it again
only for a rollback; nothing after the restart executes from the tree. At
the handover the new agent counts its predecessor's mapping calls still in
flight (KNOWN_LIMITATIONS): when one was, its next grant (your next package
operation, or the rollback's window, which install.sh asks once more) is
refused once, named; the count is signed in the handover record
(`mapping_intents`).

#### The handover: no instant without the LSM programs (lot 2.4b)

An `install.sh --upgrade` of a release tree (one that carries its
`MANIFEST.sha256`) inside the window per process tree hands the running
agent's BPF-LSM set over to the new agent instead of removing it first.
Both sets are attached for a few seconds; there is no instant with
neither.

1. Before the stop, the script stages the new agent and watchdog beside
   the installed ones (`<name>.nn-new`), keeps the installed ones by
   their own inodes (`.<name>.nn-prev`, for a rollback) and names the
   staged files to the running agent (`nn-admin window-successor`, run by
   the script's own shell). The agent opens each one (never blocking: a
   FIFO there is refused) and, in this order: writes its inode (device,
   inode number and `i_generation`, resolved from the kernel's BTF) into
   the running set with no role yet — from then on that set refuses to
   every caller, root, the window's members and the agent included, a
   write-open of it, each write to it (a descriptor opened before
   included), its truncation, a new mode or owner, and a shared mapping
   of it, an ioctl that changes its content or its generation (while any
   successor is registered, an extent swap or move naming a file in its
   argument is refused whatever descriptor it runs on), and to every
   caller outside the window its rename, removal and a new link to it;
   refuses the registration when a process already maps it shared, or
   when any writable descriptor of it exists (one opened before the
   registration: an extent swap through it would rewrite the file after
   its hash — the upgrade then takes the purge path, said and signed);
   hashes it through the same descriptor against the line of
   the tree's `MANIFEST.sha256` (the manifest of the tree whose script
   runs the window: root's and not writable by others, not signed); and
   only then registers it for its role — one per role, bound to the
   window, dropped when the window closes. A mismatch drops the entry.
   The refusals hold for that inode only (its number and its
   `i_generation`): once the staged binary is removed (a rollback removes
   it), the file system may hand its number to a new file, and that file
   is not refused (the fix round's lab: the rollback's copy of `nn-admin`
   was, and the rollback ended incomplete).
   Only the window root's script may ask; each refusal is signed
   (rate-limited).
2. The controlled stop: the old agent pins its event rings, makes its
   successor's pin root itself (`/sys/fs/bpf/northnarrow-next`, created
   exclusively and kept by its own set: outside the window only the
   agent's family may make entries there, nobody may rename or remove it;
   found empty once protected, else the stop is refused and the agent runs
   on — a populated one is set aside at the next stop, never reused; lot
   2.4e: registered in its own mount guard as the place of its successor's
   pin lock, so the new agent's unit step makes the lock there while this
   set still judges it — the step's two operations only, by the agent's
   binary as the unit's step; anyone else's mount there stays refused)
   and writes a signed handover manifest
   (`/var/lib/northnarrow/handover.manifest`: its pins by kind and id, the
   boot, the next root's device and inode), then stops. Its links stay. The state directory
   is `chattr +i` while an agent runs: the manifest is written, and later
   removed, with that flag lifted for the moment it takes, as the rotating
   logs are (any other writer is still refused by the deny hooks).
3. The pin root is moved aside to `/sys/fs/bpf/northnarrow-handover` (its
   lock unmounted first): the old set keeps enforcing. The next root takes
   the name at once. The name is free for an instant between the two
   renames: a directory another root made there is set aside
   (`/sys/fs/bpf/northnarrow-planted-<n>`, kept whole, never reused nor
   removed; the new agent signs its entries as foreign pins) and the rename
   tried again, 3 times at most. When it still cannot take the name the
   upgrade fails at its stop and rolls back: the next root is given the
   name back the same way, and the restored agent adopts its own set again
   by its manifest (its links never left: no gap), then signs
   `upgrade_rolled_back`.
4. The new agent starts on that next root and only on it: it verifies the
   manifest with the agent key (another boot's is none) and requires the
   pin root to be the directory the manifest names, by device and inode.
   Another directory at that name (made while the root was moved aside,
   empty or holding maps) is never reused: it is set aside
   (`northnarrow-taken-<n>`, its entries kept and each signed as a foreign
   pin), the name is made again — protected in the old set and found
   empty before anything is pinned there, and the place of its lock in
   that set (lot 2.4e) — and the start goes on alone
   (the `upgrade_handover_leftover` finding says so). When the manifest
   verified, a root so proven is as fresh as the old agent's: the old set
   is adopted and released on the proof as in a normal handover (an
   upgrade's rollback whose give-back lost the name; signed High,
   `upgrade_handover_root_taken`). A start that cannot make such a root
   (another root keeps filling it, 3 tries) is never refused for it: it
   sets aside what the last try found at the name too (never loaded on),
   loads at the name as a plain start does, signs High
   `upgrade_handover_root_unproven`, and never releases the old set; a map
   pinned at the name in the seconds of that load could still be reused
   (a unique root swapped into the name is lot 2.4c's). A later
   restart keeps the root the earlier start made (a protected directory of
   the old set). While a set of the handover stays attached beside the
   agent's own, the watchdog the agent's set admits is made family there
   too, and evicted there once it no longer holds its role (signed,
   `upgrade_handover_family`: `admitted`, `refused`, `evicted`): such a set
   never locks out the agent's watchdog. It adopts only the pins
   the manifest names (anything else there is foreign, and reported), renews the old window's heartbeat while it
   loads (never its 600 s deadline), attaches its own set and runs its
   deny self-test. The proof is every program attached and the self-test's
   signal refused **and read from the new set's own ring**: with both sets
   attached the newest program runs first and a refusal stops the rest,
   so a refusal only the old set recorded means the new set did not
   refuse. The refusal is read where the new agent's own denials' ring is
   pumped, before its event bus (a flood of tamper events cannot drop it
   there); the new agent waits up to 30 s for it, and while it is unread
   makes the self-test again every 5 s (at most 4 more times, every
   attempt must be refused). A late or missing proof says in the journal
   (and in the refusal's record) what the tamper queue and the denials'
   kernel ring dropped meanwhile.
5. With the proof it releases the old set (links first), drains and signs
   the old set's ring records up to the release — the first 256 of each
   ring one by one, the rest coalesced in one signed
   `upgrade_handover_predecessor_summary` record per (actor, object,
   hook), up to 64 keys per ring, then per hook, then one count: a flood of
   one trivial refusal, or of one ring's records, cannot hide another —
   and signs one `upgrade_handover` record: the span (old stop → new
   attach → release), the time both sets were attached, what was
   released, how many of the old set's records were drained. Two of
   the old set's refusals meet every handover and are harmless; their
   signed record carries a `note` that says so (lot 2.8i): journald's read
   of the state of the agent's processes (`ptrace_read`, the metadata of
   their log lines), and a directory's removal (`rmdir`) by systemd or a
   timer's cleanup on an inode number that one of the files the installer
   has just replaced held (an old set from a build before lot 2.8n still
   holds those numbers until its release, the directory left in place; a
   later one drops each entry when the file system frees its file). Any
   other reader, or a directory of the agent's, is not that. Its word
   `released <window>` goes into `/run/northnarrow/handover.state`, and
   the script goes on (the watchdog, the health check).

The new agent's word (`attached`, `releasing`, `released`, `kept <why>`,
`alone <why>`) is signed with the agent key and names the window and the
boot. The script reads it only through `nn-admin handover-state`, which
prints it only when the signature verifies with `agent.sig.pub` and it is
this window's and this boot's; anything else is `unknown <why>` (exit 3).
On `unknown` the script removes nothing and commits nothing: it waits,
says so, and at the end of the wait rolls back with the old set kept — or,
when the old set is gone (only the new agent's release removes it) and the
new agent runs, goes on.

When it cannot hand over:

| Case | What happens |
|---|---|
| the installed `nn-admin` predates the handover (v0.1.1-alpha and older), a tree without `MANIFEST.sha256` (a source tree), the agent refuses the successors (signed), a `-handover` directory already there | the purge path, as before: the old set is removed before the new agent loads — a gap until it attaches, said on one line (KNOWN_LIMITATIONS) |
| no proof (a self-test refused, inconclusive or timed out) | the new agent keeps the old set enforcing, signs why (`upgrade_handover`, result `refused`), drops its own pins and exits (78); the script rolls back — the role binaries come back by their own inodes, and the old agent adopts its own set again |
| the new agent dies after its attach, before the release | the script starts it once more; it adopts the old set again per the manifest |
| a state file that is not the new agent's signed word of this window and boot (written by another root, another upgrade's, another boot's) | `unknown`: never acted on — no leftover removed, no commit; the old set stays until the new agent's own word, or the rollback |
| a leftover `-handover` (an earlier upgrade's, a manifest that does not verify) | it never blocks a start: the agent runs alone on its own set and signs a High `upgrade_handover_leftover`; its pins are foreign; `install.sh`'s purge path and `uninstall.sh` remove it inside their window |

A package upgrade (`apt`, `dnf`) still stops the agent before the unpack:
it keeps the gap (KNOWN_LIMITATIONS, "Install and upgrade").

### 2.2 From `v0.1.0-alpha` to `v0.1.1-alpha`

Nothing to prepare beyond a key with the `trusted-installer` role: the
upgrade is the one above, or the package command of §6 with the newer
package. The packages' version, `0.1.1~alpha-1`, sorts after the first
alpha's `0.1.0~alpha-1`, so dpkg and rpm take it as an upgrade (no
`--replacepkgs`):

```sh
sudo ./deploy/install.sh --upgrade --grant-key /path/to/admin.key                          # the tarball
sudo NN_GRANT_KEY=/path/to/admin.key apt-get install ./northnarrow_0.1.1-alpha-1_amd64.deb  # the .deb
sudo NN_GRANT_KEY=/path/to/admin.key dnf install ./northnarrow-0.1.1-alpha-1.x86_64.rpm     # the .rpm
```

Verify the release first (§5, §6.1). What to expect:

- **The agent and the watchdog restart once**, on the new version
  (`northnarrow-agent --version` prints `northnarrow-agent 0.1.1-alpha`).
  That stop is made inside the upgrade's own trusted-installer window, so
  it is a requested stop: no `unrequested_stop` finding follows it. Keys,
  `agent_id` and the chains are kept, as in any upgrade.
- **A new advisory, `sysrq_keyboard_signals`,** is listed by
  `nn-admin status` when the host's `kernel.sysrq` lets a keyboard signal
  processes (`1`, every SysRq function, or a mask that includes that
  function). It degrades no sensor, and the agent never rewrites the
  mask. The distributions' defaults do not raise it (Ubuntu 176, Debian
  438, RHEL and AlmaLinux 16). To end it, set a narrower mask (in
  `/etc/sysctl.d/` too, so that it holds after a reboot): a narrower mask
  is never refused.
- **Writes of `/proc/sysrq-trigger` are refused outside a window** (EPERM,
  signed High, NN-L-AT-001), root's included. A script that uses the
  trigger on purpose (a crash-dump test, an emergency reboot) runs inside
  a trusted-installer window, where the write goes through and is
  recorded (Low). Widening `kernel.sysrq` so that the keyboard can signal
  processes is refused outside a window the same way.
- **A stop signal the agent or the watchdog did not request** (no signed
  window in force at its delivery, not the host's shutdown) is signed
  `unrequested_stop` (High, naming the signal and its sender) and held in
  `nn-admin status` until you acknowledge it with the command the status
  prints; the role it stopped is started again. The watchdog then exits
  with the new status 21 (§3.9). The supported ways to stop the agent are
  unchanged (§3.7).

Measured in our lab (lot R1, 2026-11-27, §6): the published
`v0.1.0-alpha` `.deb` on Ubuntu 22.04 and `.rpm` on AlmaLinux 9.9,
upgraded to packages of the release branch; the restart on the new
version, no `unrequested_stop`, the anti-tamper signal cases and the
SysRq cases passing after the upgrade, a cold boot, and a clean removal.

`UPGRADE_NOTES_0.2.md` has everything else that changed since
`v0.1.0-alpha` (stage S1 of the roadmap and the maintenance after the
alpha). Its "Before you upgrade" list asks for no step for a release
upgrade either: the new toolchains it names are for building from
source.

## 3. Uninstall

```sh
sudo ./deploy/uninstall.sh --grant-key /path/to/admin.key            # keep /etc/northnarrow + /var/lib/northnarrow
sudo ./deploy/uninstall.sh --purge --grant-key /path/to/admin.key    # remove them too (and the namespace journal)
```

Order: with both units stopped and a protected pin root left, start the
installed agent for the window (§1, "Both units stopped") → open the
trusted-installer window (`--grant-key`, same key and
role as the upgrade) → stop watchdog then agent, then disable both — a
unit whose stop is refused (no window on a protected host) stops the
script before anything is disabled or removed (lab PR 194; the units used
to be disabled first and left running) → drop the pin root and the
start-in-cgroup tracker's directories beside it
(`/sys/fs/bpf/northnarrow-cgroup-join-v*`) and the sysctl judge's
(`/sys/fs/bpf/northnarrow-sysctl`, lot 280a: its link's last reference, so
the judge leaves the root cgroup) and the module files' write history's
(`/sys/fs/bpf/northnarrow-module-writes`, lot 285) and wait for
the agent's own BPF programs to unload (the ids in
`/run/northnarrow/bpf-own-ids`, read before the stop, as in the upgrade;
other products' LSM programs are left alone) → `chattr -R -i` on state and
config → remove
binaries, units, `journald@northnarrow.conf`, `/run/northnarrow` and the
ten bait files → `daemon-reload` → the agent's containment cgroups under
the slice (lot 351: `blocked.scope` and `throttled.scope`, which the agent
makes itself, no units) removed when empty → stop `northnarrow.slice` (lot
350: its file is gone at the reload, and with it its `RefuseManualStop=`;
it stayed loaded and active, its cgroup there, until the next boot; once
stopped, `systemctl status northnarrow.slice` reads `loaded`, `inactive
(dead)` like any slice systemd knows no file of) and remove the empty
`system.control` directories the agent's unit made the parents of: /run's
(this boot's; systemd makes it again when it needs one), and /etc's only
when the first install recorded that the host had none
(`/etc/northnarrow/made-dirs`; an install older than lot 351 recorded
nothing, and its empty one goes as before) — one that holds anything
stays. **A process the agent contained** (a profile other than `alpha`)
still in one of those scopes is neither killed nor released by the
uninstall — releasing is the operator's decision (`nn-admin`, before the
uninstall): it hands a process the agent judged back its unit and its
network, with nothing left to watch it. The uninstall names those
processes and prints the agent's containment record (where each came
from), leaves the scope and the slice in place, and the processes stay
there, outside any unit, until they exit or the next boot: a throttled one
under the scope's limits, a blocked one no longer blocked (the agent's
nftables table is gone). To release one by hand: `echo <pid> >
/sys/fs/cgroup<its origin>/cgroup.procs`. A kill cgroup an agent stopped in
the middle of a kill left (`blocked.scope/neutralize-*`, the tree in it
frozen; the agent's next start finishes such a kill, and none starts after
an uninstall) is removed when empty, and **thawed** when it holds processes
— they run again, unwatched. Each process left is named by its pid and its
command; the run says them again after its summary and exits **4** (the
removal is otherwise complete; with `--package`, a package's hook, it says
them and exits 0): decide on each — kill it, or release it as above. Every directory the uninstall
removes from systemd's trees (drop-in directories, the journal namespace's
runtime directory and journals) is never a mount point there — one is left
and said — and its removal does not cross into another file system
(lot 351). Without `--purge` the admin key, the
signed audit chain and the chain logs stay on disk: they are evidence and
identity, and a later reinstall picks them up (`install.sh` leaves an
existing `admin.pub` untouched). The summary names every private admin
key left on the host: `/root/northnarrow-admin.key`, and
`/etc/northnarrow/admin.key` that installs before external audit DEP-001
(lab PR 96) wrote (external audit DEP-012, lab PR 194); move them offline,
or `--purge` removes both. `--yes` skips the confirmation prompt.

If an unrelated NorthNarrow process (an e2e test, a manual
`northnarrow-agent` run) still holds the LSM programs, the script stops
and names the condition instead of leaving a half-removed host.

The two lines in that order — an uninstall that keeps the state, then
`--purge` later to retire the host — work (lot 350). The second run finds
no list of the agent's programs (it went with `/run/northnarrow`) and used
to wait for every LSM program on the host: systemd's own
(`RestrictFileSystems=`, Debian 13) never detach, and the purge failed after
30 s with everything left. When nothing of NorthNarrow can hold one — no pin
root and no unit process when the run starts, no process running a
NorthNarrow binary — other products' programs are not waited for; any of
them, and the wait is as before, except for the programs PID 1 holds
(lot 377): none of them is NorthNarrow's and none detaches while PID 1
runs, so they are never waited for — by the uninstall nor by the upgrade.
That is what lets the uninstall of a half-install finish on Debian 13 (a
start refused by its own check, before it loaded anything: its unit's
pin-lock step had made an empty pin root first). A pin root that a unit
restart makes again during the uninstall (the watchdog's `Restart=` after
a refused start) is removed once the units are gone.

Every uninstall also stops the journal namespace's varlink socket and
removes its runtime directory (`/run/systemd/journal.northnarrow`);
`--purge` removes `/var/log/northnarrow` when nothing else is in it, and
(lot 387) the `.dpkg-new` and `.dpkg-tmp` files dpkg leaves beside one of
our own paths (the binaries, the units, the slice, the journald
configuration) when the agent refused a package's rename over it — by
their exact names, nothing else in those directories.

**A wedged agent** (lot 341): its unit active but `nn-admin status` not
answered within 10 s (`ANSWER_TIMEOUT`), or, with stale protected pins, an
installed agent that does not come up for the window. No window can open,
and its hooks refuse the stop until the next boot (bpffs does not survive
one). The script tries to disable both units, then copies itself to
`/var/lib/northnarrow-uninstall/`, installs and enables
`northnarrow-uninstall.service` — a one-shot ordered before the agent's
unit that runs that copy with the same options and `--at-boot`, then
removes itself — and exits **3**: reboot to finish. No key is needed on
that path; nothing else is removed before the reboot. **With the hooks
pinned the disable is refused** (lot 2.4c corrected this line, which said
the enablement links were not protected: since lot 2.3a they are, with
the agent stopped too): the script then stops (exit 1) with the exit that
works today — one boot with both units masked on the kernel command line
(`systemd.mask=northnarrow-agent.service
systemd.mask=northnarrow-watchdog.service`, from the boot menu, that boot
only), in which no hook is pinned and the script, run again, removes
everything with no key. An agent that
answers keeps the rule above: without the window, nothing is disabled.

The lab verifies `uninstall.sh --purge --yes` leaves no binary, unit, pin,
NorthNarrow program, config, state or bait behind — and every foreign LSM
program in place — then reinstalls (`nn-lab.sh uninstall-check`).

**Exit codes**: 0 removed; 1 refused or failed; 2 an unknown argument; 3
reboot to finish (a wedged agent, below); 4 removed, with processes the agent
had contained left thawed and listed (below) — the table of every exit code
is in [`NN_ADMIN.md`](NN_ADMIN.md) §4.

**What remains after `--purge`** (lot 350; the pre-alpha's state diff on
five distributions, before and after): nothing of NorthNarrow on disk, in
systemd or in the kernel's BPF objects — no file, unit, slice, account,
pin, program, nftables table or bpffs entry. What stays until the next
boot, and is not NorthNarrow's to remove:

- **Kernel modules the kernel loaded on demand** for the agent: `nf_tables`
  (and its dependencies `nfnetlink`, `libcrc32c` where nothing else had
  loaded them), loaded by `nft` for the agent's table, and `unix_diag`
  (Ubuntu 26.04), loaded by the socket inventory. They are not unloaded: the host's own firewall
  (nftables, `iptables-nft`, a container runtime) may use them, and
  removing one in use breaks it.
- **The host's own logs** of the agent's life: systemd's lines about the
  units in the system journal (and `/var/log/syslog` where rsyslog runs).
  `--purge` removes the agent's journal namespace, not the host's journal.

The volatile kernel values a cold boot changes (`kernel.threads-max`,
`net.ipv4.tcp_fastopen_key`, …) are no residue.

### 3.1 Host hardening checks (`nn-admin host-check`)

The agent's anti-tamper (signals, ptrace, inode mutations denied to root
by BPF LSM) holds only while root cannot rewrite the kernel at runtime.
Those doors are closed by the host, not by the agent, so the installer,
the agent at boot and `nn-admin` read the same settings and say what is
missing and how to fix it:

| Check | Expected | Why |
|---|---|---|
| BPF LSM in the LSM list | `bpf` present | otherwise the deny hooks attach and never run: the agent refuses to start (exit 78) unless `NN_ANTI_TAMPER_ALLOW_DEGRADED=1`, which starts it at trust level L0 (lab PR 218, `BOOT_INTEGRITY.md`) |
| Kernel lockdown | `[integrity]` or stronger | blocks unsigned modules, kexec of unsigned kernels, `/dev/mem`; only `[confidentiality]` also closes root's reads of kernel and physical memory (`/proc/kcore`): under `[integrity]` or none, root can read the agent's signing key in memory ([KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md), lot 367) |
| Unprivileged BPF | `kernel.unprivileged_bpf_disabled` = 1 or 2 | only privileged processes load BPF |
| Module signature | `module.sig_enforce` = Y, or lockdown `[integrity]`/`[confidentiality]` (refuses unsigned modules whatever the parameter says) | an unsigned module is the classic way to blind a kernel sensor |
| UEFI Secure Boot | enabled | anchors the boot chain; turns on lockdown and module signing on most distros |
| IMA | measurements > 0 | a replaced binary fails before it runs (appraise) or is at least measured |
| kexec | `kernel.kexec_load_disabled` = 1 | no kernel swap without a reboot; lockdown alone still lets a signed vendor kernel in through `kexec_file_load`, with any command line (one without `bpf` in `lsm=`, for instance). Since review 82 the running agent refuses every kexec image load itself (below); the setting still covers the time before the agent starts |
| bpffs | mounted once at `/sys/fs/bpf` | a second bpffs can hide pinned objects from the inventory |
| Library preload list | `/etc/ld.so.preload` absent (`OK`), or loading nothing: empty, comments only, or no entry naming an existing file (`OK`, "present, loads nothing") | a file it names that exists is a library every program loads; the agent and the watchdog refuse to start with a library the release does not link (exit 78 and 16, signed). Such a list is a **FAIL** that names the files: remove the entry or the file (section 1) |
| nftables | `nft` installed in `/usr/sbin`, `/usr/bin`, `/sbin` or `/bin`, root's and writable by nobody else — the one the agent runs; a copy in `/usr/local` is not used (external audit ATP-014, lab PR 176) | a BlockOutbound verdict and the COMBAT soft egress block (INVESTIGATE) are nftables rules: without `nft` the offender is not contained while the agent analyses it — the agent records a signed `subsystem_degraded` at boot, and each episode records the failure and shortens INVESTIGATE to 10 s. Reported with `--without-nftables` when the install manifest records it (lab PR 165). A WARN like the other rows: the refusal is the installer's (Prerequisites, above) |
| cgroup v1 controllers | `cgroup_no_v1=all` on the kernel command line (or no `freezer`, `devices`, `net_cls`, `net_prio`, `perf_event` enabled) | lot 273b: on a host whose systemd runs the unified hierarchy, root can still mount a v1 hierarchy of these controllers and freeze the agent through a v1 `freezer`. The running agent refuses every write to a v1 hierarchy outside a window there (section 3.7); the boot option refuses the mount itself, before the agent runs |
| Release verified at install | `provenance` `attested`, or `signed-checksums` accepted with no flag, in `install-manifest.json` | only these say the release is the project's (section 5.1); `checksums`, `manifest`, `source-tree`, `unverified` and `package`, and `signed-checksums` accepted with a flag, are a WARN, reported with the flag that accepted them. The agent boots at every level, so the lab and developer hosts keep working (external audit DEP-007) |

The agent runs unchanged under `lockdown=integrity` (verified on Ubuntu
22.04 / 5.15: every deny hook attached, and `tamper-check` saw kexec and
an unsigned module refused by the kernel; the lab's lockdown guest,
`NN_LAB_LOCKDOWN=integrity nn-lab.sh up`, repeats it, lab PR 206). `confidentiality` mode is not
verified: it restricts BPF reads of kernel memory, which the sensors rely
on.

**kexec and kdump (review 82).** While it runs, the agent refuses every
kexec kernel image load (`kexec -l`, `kexec -p`, `systemctl kexec`; both
`kexec_load` and `kexec_file_load`) outside the trusted-installer window,
and records it as an anti-tamper denial (NN-L-AT-001). A loaded image let
root reboot at once into a kernel without the agent. Lot 341: the same
under the observe-only `alpha` profile — the host's integrity, not a
response ([`ALPHA_PROFILE.md`](ALPHA_PROFILE.md) §1.1). kdump is not affected
at boot: the agent's unit starts after `kdump.service`, so the crash kernel
is already loaded. To reload it later (`kdumpctl restart`, a crashkernel
change), open the window first:

```
sudo nn-admin trusted-installer-grant --key <admin key> --window-secs 120
sudo kdumpctl restart
```

`install.sh` prints the table after installing; the agent logs one WARN
per missing setting at boot; `nn-admin status` shows the count and
`nn-admin host-check [--json]` the full table (exit 2 when something is
missing, 3 when the agent cannot run on this host: a row that is `FAIL`,
`fail` in `--json`). A check that cannot be determined (no EFI, IMA not compiled in)
is reported as `n/a`, not as a warning. Run it as root (`sudo nn-admin
host-check`): a file this user cannot read (the admin key under `/root`,
IMA's securityfs files, a library the preload list names in a directory
this user cannot search) makes its row `n/a` with `cannot check: run as
root`, never `OK` or "not present", and the table ends by counting them. The lab guests show the expected
gaps of a cloud image (no Secure Boot, lockdown off, kexec allowed); a
production host should clear them — the Scout Tappa will automate the
fixes, this is the measurement.

### 3.2 Lost events are visible (`ringbuf drops`)

Every kernel sensor hands events to the agent through a ring buffer; when
the agent falls behind the producer cannot reserve an entry and the event
is lost. Each of the eleven rings now counts its own losses; the agent
reads the counters every 10 s, logs every increase at WARN naming the
ring, and `nn-admin status --key <admin key>` prints the running total with
the per-ring breakdown (`ringbuf drops : 0` is the healthy line; signed
since external audit ASK-009, lab PR 213 — without a key the agent withholds
its telemetry). A non-zero counter
is a coverage gap, not a cosmetic number: the lab soak treats it as a
note and a production host should alert on it.

The same signed status prints `deny fail-open : 0` (lab PR 215): the
operations an anti-tamper deny hook let through because a kernel read it
needed failed, per hook (§3.5). `(not counted …)` there means the agent
reads no counters (an eBPF object without `DENY_FAIL_OPEN`). The two fields
are appended to the status reply: an `nn-admin` of this release cannot read
the status of an older agent (exit 5), so upgrade the binaries together, as
for the fields before them.

### 3.3 The agent's BPF objects are guarded (`bpf_map`)

Root with `bpftool` could rewrite the maps the anti-tamper reads
(`PROTECTED_PIDS`, the override tokens) and unprotect the agent without
touching a file. Since lab PR 28 the `bpf_map` LSM hook denies any
**write** handle on one of the agent's own maps to a process that is not
the agent or the watchdog: `bpftool map update/delete` fails with
`Operation not permitted`, and the attempt is an anti-tamper denial
(`operation=bpf_map`, map id as the target) in the audit chain and the
posture ladder, like an unlink attempt on `/etc/northnarrow`. Read-only
handles are allowed in principle, but `bpftool` opens every map read-write,
so `bpftool map dump` on the agent's maps fails too: use `nn-admin status
--key <admin key>` and the agent's own telemetry instead. Running one of the agent's binaries
is not an exemption (external audit EBPF-002: root could preload its own
library into one). Only the successor of an agent or a watchdog that
exited may take write handles before it is a protected pid — while no live
process holds that role, and only one that has just started — and
no process gets a handle on the agent's links (by id or through a pin; a
symlink to a pin still yields one, which can neither detach nor replace the
hook: since external audit EBPF-010 `BPF_LINK_DETACH` / `BPF_LINK_UPDATE` on
one of the agent's links is denied whatever the handle). `nn-admin` talks to
the agent over its socket and needs none. The `bpf` hook also records who
drives BPF on the host — program loads, attaches, link create/detach,
handles-by-id on the agent's maps — as `NN-L-BPF-001/002` alerts (Log).

**Operator visibility trade-off.** `bpftool` takes read-write handles even
when it only reads (`map show`, `map dump`, `map show pinned …`), so in
enforce mode `bpftool map show` fails at the first NorthNarrow map it
enumerates (bpftool stops at the first error) and each attempt is an
anti-tamper denial → posture COMBAT (INVESTIGATE stage, no isolation).
Read the agent's state with `nn-admin status` / `nn-admin host-check`;
inspect foreign maps with `bpftool map show id <n>`; for a debugging
session set `NN_BPF_DEFENSE_OBSERVE=1` (restart required). Lot 290: a
read-only handle is refused too (outside a window), and so are a handle on
one of the agent's programs (`bpftool prog show` stops at the first
NorthNarrow program) and `BPF_OBJ_GET` of anything under
`/sys/fs/bpf/northnarrow*`; these refusals are NN-L-AT-001 `bpf_handle`
and raise the posture to ENGAGED only (an administrator's listing, never the
decisive tamper). bpftool's `pids` column needs a `tracing` program, refused
outside a window. `/run/northnarrow/bpf-own-ids` lists the agent's programs,
`/run/northnarrow/bpf-foreign` the host's other BPF objects (the cross-view,
https://github.com/northnarrow/northnarrow-new/blob/main/docs/design/ANTITAMPER_TRUST_MODEL.md, "Lot 290").

**Links (second half).** The only object that can *detach* one of the
agent's LSM hooks is a handle to its BPF link, and there are two ways to
get one: `LINK_GET_FD_BY_ID` (`bpftool link show id N`, `bpftool link
detach id N`) and `OBJ_GET` on the link's pin (`bpftool link detach pinned
/sys/fs/bpf/northnarrow/link_*`). In enforce mode the `bpf` hook refuses
both to a foreign process (`EPERM`, anti-tamper denial
`operation=bpf_link`, link id as the target or 0 for the pinned route); in
observe mode it grants them and records an `NN-L-BPF-002` alert. The ids
of maps, programs and links are kept with their kind, since the kernel
numbers the three spaces independently. Program handles stay allowed
(`bpftool prog show` keeps working; a program fd cannot detach anything).
The enumeration of link ids (`LINK_GET_NEXT_ID`) gives no handle: it is
neither refused nor recorded. `bpftool link list` (`bpftool link show`
without an argument) enumerates the ids and takes a handle by id on each
link to print it, so in enforce mode it prints the host's other links and
stops at the first NorthNarrow link, with one anti-tamper denial (posture
COMBAT, INVESTIGATE stage), like `map show` above. Until lab PR 215 the
hook had its own copy of the `bpf` command numbers, with
`LINK_GET_FD_BY_ID` at 31, which is `LINK_GET_NEXT_ID`: a handle by id on
one of our links was granted and not recorded, while `bpftool link list`
printed the first NorthNarrow link and was then refused at the next
enumeration step, which was recorded as an anti-tamper denial although it
asks for no handle. The pin route and the detach/update deny (above) did
not depend on that number. The numbers now come from one module
(`common/src/bpf_cmd.rs`), checked against the uapi header and the running
kernel's BTF. (For the record: the kernel refuses `LINK_DETACH` on
LSM and tracepoint links anyway — `bpftool link detach` answers "Operation
not supported" — so the handle deny is defence in depth; the route that
actually dropped the hooks was the pin, below.) The pin-name check is
name-based on purpose (no path walk in the kernel): a path longer than
255 bytes or a symlink elsewhere that points at a pin is not recognised —
acceptable for a handle that cannot detach or update anything, while the
pin files themselves are protected by inode. Lot 301: the links
registered are those the agent holds and every link pinned in any of its
pin directories that runs one of its programs — the pin root and every
directory beside it named after it (`/sys/fs/bpf/northnarrow*`: the
start-in-cgroup tracker's, the sysctl judge's, the module files' write
history's) — so the tracker's seven links are refused by id too; any other
entry there is a signed `foreign_pin` at the start, never registered or
removed. Independently of the mode,
the agent re-checks every registered link every 10 s through its own fd or
its pin (no `CAP_SYS_ADMIN` needed: the unit has it only with the
copy-on-first-write drop-in) and, if one
is gone or has no program any more, logs an ERROR and appends a signed
audit entry (`op=bpf_link_missing`): a detached hook is an alert even when
the deny path is off (observe mode, tests).

**The pin root is protected (review entry 39).** The hooks survive the
agent's death only through their pins, and `systemctl stop` of both units
was allowed (the PID-1 carve-out, since limited to the same window — §3.7),
so `rm -rf /sys/fs/bpf/northnarrow`
afterwards used to drop every hook — the two-command disable. The agent
now registers the pin root and every pin in the protected-inode set:
unlink, rmdir, rename and setattr — and a new pin or directory in the
root (external audit EBPF-015) — are denied to any process that is not
the agent or the watchdog, unless the **trusted-installer window** is open.
That window is the authorised way to purge: `nn-admin window-run --key
<key with the trusted-installer role> -- <the commands>` while the agent
runs (the grant is signed, single-use and audited, and lives in a pinned
map, so it outlasts the agent's stop): inside it, `nn-admin window-stop`,
then remove the pin root. `install.sh --upgrade
--grant-key` and `uninstall.sh --grant-key` do exactly this. A reboot also
clears bpffs. The key `install.sh` bootstraps carries the role; a key
created earlier needs `trusted-installer` added to its `admin.pub` line
(the file is itself protected: edit it with the units disabled across a
reboot, or through `rotate-keys add`).

Like every anti-tamper hook the guard is pinned and **outlives the agent**:
stopping the unit does not lift it, and a replacement agent binary (another
inode) would be denied its own registration — which is why `install.sh
--upgrade` purges the pin root (inside the window) and waits for the LSM
programs to detach before copying binaries.

Diagnosis mode: `NN_BPF_DEFENSE_OBSERVE=1` in the unit environment turns
the guard of the agent's own objects into an observer (nothing of them
denied, a `foreign_map_write` record instead; lot 290: the refusal of a
`kprobe`, `tracepoint`, `perf_event`, `raw_tracepoint`,
`raw_tracepoint_writable`, `tracing`, `struct_ops`, `ext` or `lsm` load and
of a `cgroup/sysctl` attach to the root cgroup outside a window hold in
every mode); test builds (`debug-trigger`) run in that mode because the e2e
fixtures unprotect pids with `bpftool`; `NN_BPF_DEFENSE_ENFORCE=1` forces
the deny in a test build (lab checks of the deny path; the privileged e2e
`bpf_guard_enforce_refuses_protected_pids_write` asserts it). The guard counts in the LSM
health: if it does not attach the agent refuses to start like for any
other deny hook (`NN_ANTI_TAMPER_ALLOW_DEGRADED=1` to override).

### 3.4 The agent proves its own coverage (the sensor self-test)

A sensor that stops delivering is worse than one that was never there:
the host looks quiet. Every 60 s the agent runs a child of its own binary
(`northnarrow-agent --telemetry-probe <nonce>`, hidden flag) that makes one
known, harmless event for each source of the sensor contract (lot 280c) —
its own exec, a read of `/run/northnarrow/probe/<nonce>`, a DNS datagram
naming `<nonce>.probe.northnarrow.invalid` sent from and to loopback
(`127.0.0.1:53`; the sensor hooks the send, no resolver needed), a listen,
connect, accept and TLS ClientHello on a loopback port, an io_uring and a
BPF map made and closed, a file created in the probe directory, and a
signal to the agent and a file created in `/etc/northnarrow` that the deny
hooks must refuse — and checks that each one reaches its own pipeline
within 5 s; three sources (module loads, the exploit guard, the DNS
responses) have their attach checked instead. The nonce is random, and the
datagram is flagged as a DNS *response* (`QR` set, no recursion asked): a
resolver listening on `127.0.0.1:53` drops it instead of answering or
forwarding it upstream (external audit EVD-015). A source missed is a
signed degradation at once (`subsystem_degraded`, source
`sensor_selftest`, the sensor and the step named; `nn-admin status --key`
lists it), missed in two rounds in a row an **alert** (`ERROR SENSOR
SELF-TEST ALERT` in the journal, `op=sensor_selftest_alert`), and
`op=sensor_selftest_restored` when it delivers again — they replace the
`telemetry_gap` and `telemetry_restored` rows of earlier versions. The
child's events are taken before the rules, the posture and the signed logs:
none trips a rule or reaches the export (`SENSOR_CONTRACT.md` §5a).
`NN_TELEMETRY_PROBE_SECS` in the unit environment changes the period; `0`
disables the self-test.

Lot 302: the same round makes one harmless attempt per **deny hook**, on
targets of its own (a protected target process, `/run/northnarrow/selftest`,
the BPF guard's objects), never the agent; each must be refused and its
refusal must arrive. A hook that does not deny, or does not report, is a
signed degradation (source `deny_selftest`, the hook named), two rounds in a
row an alert (`ERROR DENY SELF-TEST ALERT`, `op=deny_selftest_alert`),
`op=deny_selftest_restored` when it refuses again (`SENSOR_CONTRACT.md`
§5b).

At boot the agent also proves its deny hooks run (lab PR 218): right
after they attach, a child of its binary (`--deny-self-test`, hidden flag)
signals the agent and must be refused. Every degradation of the run (a
sensor on its fallback, a hook missing, a log not persisted) is signed
within 60 s and listed by `nn-admin status --key`, with the **trust level**
(L0 no enforcement … L3 every mandatory deny hook attached and self-tested,
nothing degraded); `nn-admin capabilities --key` reads the capability
manifest the agent signs at every boot. See `BOOT_INTEGRITY.md`.

### 3.5 What root can still change, and how the agent proves it

Some things root can do to the agent cannot be denied without breaking
systemd: write a drop-in for the unit (`ExecStart=`, `Environment=`) where
the agent's drop-in directory does not exist, `systemctl set-property`
(MemoryMax, TasksMax, CPUQuota), raise the agent's `oom_score_adj`,
bind-mount something over `/etc/northnarrow`, mount a second bpffs, change
an existing `.local` overlay in place, freeze the agent's cgroup. (A new
file, link or directory in `/etc/northnarrow`, the state directory, the
pin root or the Debian drop-in directory — a new overlay, a new drop-in,
`systemctl edit` — is refused outside a trusted-installer window since
external audit EBPF-015, like an extended attribute set on a protected
file: see §3.8.) Every 30 s (±20 %) the agent
compares these with what it saw at boot and with what `install.sh` laid
down, and every new finding is an `INTEGRITY DRIFT` ERROR and a signed
audit entry:

```sh
sudo nn-admin audit verify && sudo grep '"op":"integrity_drift"' /etc/northnarrow/audit.log
```

| `kind` | Meaning |
|---|---|
| `unit_dropin` | a `.conf` drop-in for one of the units (the agent's, the watchdog's and, since lab PR 216, the watchdog's `OnFailure=` handler `northnarrow-watchdog-failed.service`) that `install.sh` did not create, in any directory of systemd's unit search path (`/etc`, `/run` and `/usr/lib/systemd/system`, `system.control`, `transient`, `system.attached`, the generator directories; also `northnarrow-.service.d` and `service.d`), or its own Debian drop-in with content other than the shipped `deploy/systemd/10-debian-perf-paranoid.conf` (lab PR 180) |
| `limit_changed` | `oom_score_adj`, `memory.max`, `pids.max`, `cpu.max` or `cgroup.freeze` differs from boot; since R14c (lot 272) also the process's `no_new_privs`, its seccomp mode (`Seccomp:` 2, the unit's `SystemCallFilter=`/`SystemCallArchitectures=`/`LockPersonality=`) and its core size limit (`limit_unexpected` when, at boot, any differs from what the unit sets: 1, 2, 0) |
| `mount_over_protected` | a mount over the config, state, runtime, pin, unit or binary paths (host view), or — laid after the agent started — over a directory above them (a tmpfs over `/var/lib`, a bind over `/etc` or `/usr/local/bin`, a second bpffs on `/sys/fs/bpf`: the detail says what it hides; lab PR 180); lot 353: a mount over the kernel's views the agent reads — at `/proc`, `/sys` or `/sys/fs/cgroup` of another file system than theirs (a FUSE over the cgroup2 root), or below `/proc` or `/sys` of a file system not the kernel's (a tmpfs over `/proc/sys/kernel`) — naming the mount, its file system and its source. Signed High (lot 353) |
| `protected_mount_gone` | a mount those paths resolved through when the agent started is no longer mounted (a lazy unmount of a separate `/var`, of `/sys/fs/bpf`): they now resolve through the mount below (lab PR 180) |
| `mountinfo_unreadable` | neither `/proc/1/mountinfo` nor the agent's own `/proc/self/mountinfo` can be read: the mount checks above are not running (lab PR 180; with only the first unreadable the agent checks its own namespace) |
| `combat_reconcile` | at start, a `NORTHNARROW_COMBAT` chain left by a run killed or crashed in COMBAT was torn down (`result` `repaired`, with `rules_torn_down`), or could not be checked or torn down (`failed`: the host may still be isolated, [COMBAT_RECOVERY.md](COMBAT_RECOVERY.md)) (lab PR 180) |
| `bpffs_mount` | a bpffs outside `/sys/fs/bpf` (WARN: Cilium does this legitimately) |
| `tracefs_mount` | a mount at `/sys/kernel/tracing` or `/sys/kernel/debug/tracing` that is not a whole tracefs, or any mount below them: the tracepoint sensors take their field offsets from there at the next start (external audit NN-AUD-098) |
| `config_overlay` | a `*.local` overlay in `/etc/northnarrow`, with size and hash |
| `weakening_env` | the agent started with a variable that turns a protection off or cuts the evidence it keeps (`NN_ANTI_TAMPER_ALLOW_DEGRADED`, `NN_BPF_DEFENSE_OBSERVE=1`, `NN_DETECT_ONLY=1/true/yes`, a `NN_TELEMETRY_PROBE_SECS` of 0 or above 60, any `NN_*_CAP_BYTES` override, …) |
| `agent_stalled` | the agent did not run for a long time past a check (cgroup freeze, stopped VM, starvation, the kernel's throttling of the agent above its unit's `MemoryHigh`) |
| `watchdog_hold` | while the agent was down the watchdog stopped respawning it: a start that brought no agent back within 30 s (the unit failed — its `ExecStartPre=/usr/bin/mountpoint -q /sys/fs/bpf` without bpffs — or was stopped or skipped; the record carries systemd's `ActiveState`/`SubState`/`Result`/`ConditionResult`/`AssertResult`), a failed `systemctl start`, or the restart ceiling. Signed at the agent's next start (external audit DEP-004). Since lab PR 216 also each bounded retry of a hold (`hold_retry`) and its end, with its length (`hold_ended`) |
| `watchdog_exit` | the watchdog exited on a failure, with its exit status and reason (§3.9); systemd restarts it, as often as it fails (one record per run). Written by the watchdog just before it exits (lab PR 216) |
| `watchdog_failed` | systemd put `northnarrow-watchdog.service` in the failed state — a start or stop job of the unit failed (a death of the process is restarted, without limit) — and no longer restarts it: the agent runs without a supervisor until the unit is started. Written by the unit's `OnFailure=` handler with systemd's `service_result`, `exit_code` and `exit_status` (lab PR 216, §3.9) |
| `watchdog_gone` | the watchdog the agent had verified no longer runs (a crash, a kill, a stop), and what the agent finds in its place. Signed by the agent itself, within 30 s (lab PR 216); a death, held in `nn-admin status` until acknowledged (lot 379). Lot 388: not for the watchdog's own clean stop (its pidfile removed) in the host's shutdown (PID 1 is `systemd-shutdown`, which signals both roles at once at every reboot), inside a signed trusted-installer window, or during the agent's own stop — that is a `watchdog_stopped` note (op `witness`, not held). A kill, an OOM or a crash (its pidfile left) stays a death in every case |
| `stuck_recovery_failed` | the agent stopped answering (or its event loop stood still) and the watchdog's SIGINT then SIGKILL could not end it: the agent kept its `PROTECTED_PIDS` entry and its pidfile and stays supervised (lab PR 216). Signed High (lot 353) |
| `event_loop_stalled` | the agent's admin socket answered three STATUS pings in a row while its event loop made no round (90 s or more); the watchdog recovers it like a hang (lab PR 216) |
| `stuck_unresponsive` | the watchdog's stuck recovery stopped the agent: which ping failed, how many in a row and for how long (lot 353). The stop the recovery's SIGINT starts is `stuck_unresponsive` too — its `agent_stop` row and its heartbeat stop beat — never a clean `sigint` |
| `fuse_aborted` | the stuck recovery's SIGKILL could not end the agent — a thread of it held in a FUSE request its daemon never answered — and the watchdog aborted that FUSE connection: only a FUSE over `/proc`, `/sys` (the cgroup tree) or the agent's own directories with requests waiting, never a user's FUSE elsewhere. The detail names the mount, its source, the connection and whether the abort took. Signed High (lot 353) |
| `agent_restart_loop` | three stuck recoveries within 10 minutes: the agent is restarted again and again and blind meanwhile (a mount over a path it reads held for long, a starved host). Signed High; a degradation of `nn-admin status` for that run; the watchdog's unit status reads `DEGRADED: … (a restart loop)` (lot 353) |

The memory limits are absolute (`MemoryHigh=768M`, `MemoryMax=1G` for the
agent, `MemoryMax=32M` for the watchdog: lot 381,
[`UPGRADE_NOTES_WAVE4.md`](UPGRADE_NOTES_WAVE4.md) §67), sized from the
lab's measure: the agent's cgroup peaked at 316 MiB at a cold start (about
165 MiB of it the kernel's BPF maps), at most 264 MiB under the storms, and
344 MiB after 400 container starts and a 2,500 fork/s storm (lot 381); the
watchdog's RSS is about 5 MiB. They were 9G and 11G, sized for the
model of the LLM advisor removed in Wave 4, and 64M. The agent and the
watchdog run with `oom_score_adj` -999 on every host (lot 370), which the
self-integrity check expects; on a host with no more memory than
`MemoryMax` the cap cannot bind, and the host's OOM killer then picks every
other process first.

Both units set `OOMPolicy=continue` (lot 374, fix round 6). The OOM killer's
first pick is an agent worker (`oom_score_adj` 1000), which the agent
respawns. Under systemd's default (`stop`), that kill made systemd stop the
whole unit, a stop the task_kill hook refuses outside a window. The unit was
left `failed` with the agent still running and no main PID, and every start
failed with `Result=resources`. An OOM kill of the agent itself is recorded
as its exit (`signal 9`). When the agent died of SIGKILL and
`northnarrow.slice`'s `oom_kill` count rose during its life, the watchdog's
vacancy row notes the count and says the cause is not known: the count is
the slice's, so it counts the workers too, and a SIGKILL after a worker's
OOM kill (a write to `cgroup.kill`) is not the OOM killer's. A
drop-in that sets `OOMPolicy=stop` or `kill` for every service is judged
harmful (`unit_dropin_harmful`).

**How the previous run ended.** Some kills cannot be refused at all: a write
to the unit's `cgroup.kill`, the OOM killer — and a crash or a power loss look
the same. The watchdog brings the agent back; the evidence is in the chain:
every run writes `agent_stop` (with the reason it left its event loop:
`sigterm`, `system_shutdown`, `sigint`, `sighup`, `admin_shutdown`,
`sensor_pump_exited`) and every `agent_boot` carries `previous_run`:

```sh
sudo grep '"op":"agent_boot"' /etc/northnarrow/audit.log | tail -1 | grep -o '"previous_run":{[^}]*}'
# {"ended":"abrupt","booted_at":"…","last_entry_at":"…"}   ← killed, OOM, crash
```

An abrupt end is also a `PREVIOUS RUN ENDED ABRUPTLY` WARN at boot.

**Boots without the agent** (lot 387). Every `agent_boot` carries its
`boot_id`, and `previous_run.boots_since` says what passed between the last
run and this start: `same_boot` (a restart), `next_boot` (the journal has
no boot in between: the boot right before this one is the last run's —
lot 389: asked one at a time from this boot backwards, then the journal's
boot list), `boots_without_agent` (boots in between, with no run of the
agent) or
`unknown` (the journal does not keep the last run's boot — volatile,
rotated — or did not answer). Only the first two keep `"ended":"clean"`
after a clean stop; otherwise `ended` is the judgement's word and
`run_ended` says how the run itself ended. A gap is also a High
`integrity_drift` row `boots_without_agent` (the count, the boot ids, the
sources read and who can rewrite them), held in `nn-admin status` until
acknowledged; `unknown` is an advisory `boot_continuity_unknown`. Lot 388:
the row names the causes the facts show — a start refused in that boot
(`refused_starts`: its gate and its own `agent_boot` row, which names its
boot since lot 388), a rescue or emergency boot (`rescue_boots`, PID 1's
records of those targets in the journal, the first four boots looked at) —
and otherwise every cause such a boot can have: its units kept from
starting (masked, not wanted by the default target, disabled), a start
refused, a rescue boot, or a boot interrupted before the agent's start.
Look at each boot with `journalctl -b <id>`. A row the start could not
write (a full disk) is tried again every 30 s while the agent runs, until
it is signed (once):

```sh
sudo grep '"kind":"boots_without_agent"' /etc/northnarrow/audit.log | tail -1
```

A planned stop of the agent across reboots is such a gap too, and so is an
uninstall that kept the records followed by a reinstall, when a whole boot
passed in between: acknowledge it after checking (`nn-admin integrity
acknowledge --through <row>`).

Refused attempts — signals to the agent or the watchdog, a ptrace attach,
writes to protected files and pins, BPF map writes and link handles — are
recorded as detection `NN-L-AT-001_AntiTamperDenial` in
`detections.jsonl`, and every ring buffer that loses events is a
`ringbuf_drop` audit entry. A deny hook that lets an operation through
because a kernel read it needed failed (it cannot decide, and an LSM
program cannot wait or retry) is counted too, per hook, since lab PR 215:
a WARN `deny hook FAILED OPEN` per sample, a signed `deny_fail_open` audit
entry (`hook`, `fail_open_since_last_entry`, `total`; at the first one of
a hook, then at most one per hook every 10 minutes carrying every
fail-open since the previous entry), and the `deny fail-open` line of
`nn-admin status --key` (`deny_fail_open_total` and `deny_fail_open` in
`--json`). It should stay at 0; any other value names the hook to report.
The posture is not raised by it. A NULL the kernel holds where the hook
looks (the new name of a rename) is not a fail-open. The lab exercises all of this with
`nn-lab.sh tamper-check`.

### 3.6 Overlays are signed (`nn-admin config overlay`)

The `*.local` overlays in `/etc/northnarrow` change what the agent detects
— an allowlist overlay exempts a comm, a FIM overlay stops watching a
path, a posture overlay carves writers out of the mass-write arm — and
used to be read at boot as plain files: root could add `+evil-implant` and
the next restart applied it. Since Tappa 10.8 the agent loads an overlay
only if `<overlay>.sig` proves that a key with the **`config-manage`**
role signed its exact content (SHA-256 and length), for this agent
(`agent_id`), and not earlier than the last signature the audit chain
accepted for that list (no rollback to a retired exemption). Otherwise it
boots on the shipped defaults for that list, logs `UNAUTHORIZED
OVERLAY` and records a signed `integrity_drift` (`unauthorized_overlay`).

The shipped defaults are the copy built into the agent. The `.v1` file is
applied only when it is that copy byte for byte; the copy of an earlier
release gives way to it (WARN), anything else too (ERROR and a signed
`integrity_drift`, `default_list_modified`, with both SHA-256, at every
boot), and so does a `.v1` that is a symbolic link, a FIFO or larger than
4 MiB (`default_list_unavailable`). A change to a list belongs in its
`.local` overlay; `install.sh` replaces the `.v1` files (§1).

That floor is read from the chain the agent verifies at boot (links,
hashes and signatures after the last `overlay_floor_anchor`). When the
chain's history is gone — `audit.log` missing or emptied while the agent's
signing key exists, an entry edited or removed, the key unreadable — the
floor is reset: no overlay signed before that boot is loaded, then or
later, the agent logs `OVERLAY ROLLBACK FLOOR RESET` and records an
`integrity_drift` (`overlay_rollback_floor_unavailable`, the new floor in
`not_before`). Sign the overlays again (`config overlay set`, then a
restart) to bring them back. `audit.log` is evidence: do not delete or
truncate it to reclaim space. `config overlay status` shows a reset to
come (`rollback-floor`).

| Command | Use |
|---|---|
| `nn-admin config overlay set <kind> --file F --key K` | sign over the agent's challenge and store through the running agent (it writes the overlay and its `.sig`); applies at its next start |
| `nn-admin config overlay sign <kind> --file F --key K` | sign offline and write `F.sig` next to `F`, or `--out` (upgrades: install.sh runs it with the pins purged; a new `.sig` in `/etc/northnarrow` needs a trusted-installer window while hooks are attached, even with the agent stopped) |
| `nn-admin config overlay status` | which overlays are present and whether the next start loads them (exit 1 if one does not) |

Kinds: `fim-paths`, `process-comm-allowlist`, `netflow-comm-allowlist`,
`netflow-blocklist`, `netflow-ja3-blocklist`, `mass-write-carveout`,
`escalation-allow`, and since lot 341 `profile` (`profile = alpha` or
`profile = enforcing`: the response profile, [`ALPHA_PROFILE.md`](ALPHA_PROFILE.md)). Content is checked with the loader's own rules before
it is signed or stored (a malformed line is refused, not silently dropped).
Lot 283c: a line `+<unit>.service <directory>/` in `mass-write-carveout`
is no carve-out — it adds a daemon's data directory to the shipped
`daemon-data.v1`: the unit's own writes there do not raise the mass-write
arm (a crossing of its process's window counts whole when one file lay
elsewhere, and every write still reaches the ransomware tracker,
NN-L-IMP-001). The directory obeys the carve-outs' limits (not `/`, a
top-level directory, a user's tree, `/var/tmp`, `/dev/shm`, `/run/user`)
and may not lie inside another listed directory or hold one. A service
account's own data (PostgreSQL, MySQL, Redis: files it owns, in a directory
it owns, under `/var/lib` or its home, and its own segments in `/dev/shm`)
and a person's `~/.cache` need no line. What this lets through is in the [posture design, §10.5](https://github.com/northnarrow/northnarrow-new/blob/main/docs/design/POSTURE_FSM_V2_REDESIGN.md).

Every accepted new content is a `config_overlay_accepted` audit entry,
every stored one a `config_overlay_set` entry. The two posture overlays and
every `.sig` are now protected against unlink and rename like the other
overlays. Escape hatch for a migration: `NN_OVERLAY_ALLOW_UNSIGNED=1` loads
unsigned overlays and edited `.v1` lists anyway, still reported, and is
itself reported as a weakening environment variable.

### 3.7 Stopping and restarting the agent

The units refuse a manual stop (`RefuseManualStop=yes`: `systemctl stop`,
`restart`, `isolate` of the unit alone fail at once with "may be requested
by dependency only"), and the task_kill hook refuses systemd's signals to
the agent and the watchdog unless a trusted-installer window is open
(external audit EBPF-001): systemd only relays root's request, and root is
the adversary this agent is built against. Outside a window `systemctl
kill` fails with "Access denied"; the attempt is a signed detection
(NN-L-AT-001, "on behalf of a `systemctl stop` / `kill` / `restart`") and
raises the posture to ENGAGED — never COMBAT: systemd is the relay, not the
offender, and the requester is not known. On systemd 257 and later
`systemctl kill -s SIGKILL` then writes the unit's `cgroup.kill` (the
kernel's kill of the whole cgroup, which no signal hook sees): that write
is refused too and signed `cgroup_kill` (lot 273), as are `systemctl
freeze` (`cgroup.freeze`, signed `cgroup_freeze`; since lot 273b systemd's
thaw, a write of `0`, goes through: systemd 254 and 255 thaw every unit's
slices at each start and stop), a
child cgroup, an `rmdir` or a `chown` of the unit's cgroup, and moving the
agent or the watchdog to another cgroup (`cgroup_move`) — by any process,
root's shell as well as systemd. Inside a window all of it works: the
maintenance below, and `install.sh`/`uninstall.sh`'s SIGKILL fallback,
are unchanged. A unit frozen inside a window must be thawed inside one.

Lot 273b: the units' and their slices' resource limits are part of the
unit. `systemctl set-property` of `northnarrow-agent`, `northnarrow-watchdog`
or their slice (`system.slice`) that changes `MemoryMax=`, `MemoryHigh=`,
`TasksMax=`, `CPUQuota=`, `CPUWeight=`, `IOWriteBandwidthMax=` and the like
— lowering or raising — is refused outside a window: the cgroup write
(`cgroup_limit`, PID 1 may only write back the value the unit started
with, as it does at a reload) and the drop-in `set-property` writes in the
unit's `system.control` directory (`create`; the agent's unit makes the
four directories of the two units, empty, before every start, and
`uninstall.sh` removes them). Inside a window it works, and the change
stays: when the window closes the agent registers the values the files
hold then, which systemd may write back from then on; a persistent one
(without `--runtime`) stays for the next starts too — take it back inside
a window. A refused `set-property` still sets systemd's own copy of the
property, in memory: `systemctl show` reports the new value, and the
unit's next start would apply it to its fresh cgroup. After a refused
attempt (a signed `cgroup_limit` or `create`), run `sudo systemctl
daemon-reload` (no window needed) before restarting either unit: it takes
systemd's copy back to the unit's files. (A unit that already restarted
with the refused value keeps it on systemd 257, whose reload rewrites no
cgroup attribute: restart it again inside a window after the reload.) A write of a protected process's `oom_score_adj` is refused
outside a window (`oom_adj`), and, where systemd runs the unified cgroup
hierarchy, any write to a cgroup v1 hierarchy (`cgroup_v1`). The units
carry `IgnoreOnIsolate=yes`: `systemctl isolate` of another target (a
rescue target) leaves them running. A stop systemd propagates from another
unit (one with `Conflicts=northnarrow-agent.service`) is not a manual stop:
its signals and its cgroup kill are refused and the agent keeps running,
but systemd then records the unit as stopped (tamper case C78a; the trust
model's "Lot 273b" residual).

To restart, for example after `nn-admin config overlay set`:

```sh
sudo nn-admin trusted-installer-grant --key <trusted-installer key> --window-secs 120
sudo systemctl kill -s SIGTERM northnarrow-agent       # the watchdog starts it again
```

To stop for good, `nn-admin shutdown` (2-of-N quorum; the watchdog stands
down). For maintenance, the window, then `sudo systemctl kill -s SIGTERM
northnarrow-watchdog` and the same for `northnarrow-agent` (watchdog first,
or it starts the agent again). `install.sh --upgrade` and `uninstall.sh` do
exactly this.

A shutdown or reboot needs no window and waits at most the units' 5-s stop
timeout: their stop jobs end with the processes still running, the agent
keeps detecting through the rest of the shutdown, and both end with
`systemd-shutdown`'s final SIGTERM, which the hook allows only to that
program, verified by its executable (`agent_stop` reason
`system_shutdown`). The refused SIGTERM of the stop job is not reported as
an attempt while systemd reports the host as `stopping`.

Lot 273c (the review of #490): `prlimit`, `renice`, `chrt`, `taskset` and
`ionice` of the agent, the watchdog or a worker are refused outside a
window (`rlimit`, `nice`, `sched`, `ioprio`), as is attaching a debugger
to PID 1 or opening `/proc/1/mem` (`ptrace`). A tuning daemon that applies
a host-wide profile (`tuned`, `numad`) meets the refusals too: they raise
the posture to ENGAGED, never COMBAT. A refused `set-property` no longer
needs the operator's `daemon-reload`: the agent asks systemd for one (a
SIGHUP to PID 1; at most one every 30 s, a later refusal kept for after the
interval; signed `systemd_reload`), and again when a window opens. The host's drop-ins in `service.d`, `slice.d` and `system.slice.d`
reach the units too; the agent never moves or changes them (they are the
host's configuration for every other service): a directive whose value
harms our units — a resource limit below their floors, a finite CPU or
memory limit, fewer than 1024 open files, a raised nice value, an idle
class, another kill or OOM semantics, a failing condition, an exec line,
an `NN_` / `LD_` variable, a mount over our paths — is signed
`unit_dropin_harmful` at every integrity round while it is there, and any
other drop-in there is an alert (`unit_dropin`). A global `LimitNOFILE`, a
node's `system.slice` reservation above the slice's floors or a hardening
`SystemCallFilter` is left alone. A harmful one reaches our units' next
start: remove it, or scope it to the services it is for (their own
`<unit>.d/`) — before any trusted-installer window: inside one, a
`daemon-reload` applies it to the units' cgroups (PID 1's writes are let
through there), and the agent withholds its own reloads while it is on
disk (signed `systemd_reload` `withheld`). Debugging PID 1 (`gdb -p 1`, `strace -p 1`, `gcore 1`,
`/proc/1/mem`) takes a window.

Lot 273d (the review of #492): the units run in a slice of their own,
`northnarrow.slice`, which `install.sh` installs, switches and rolls back
with them (an upgrade moves both units there at their restart; a
`system.slice.d` reservation no longer applies to them). `systemctl stop
northnarrow.slice` is refused like a stop of the units. `nn-admin
trusted-installer-grant` warns when a harmful host drop-in is on disk —
remove it before the maintenance: a `daemon-reload` inside the window
kills the agent, the watchdog and journald. A window ends with the agent
that opened it (fail-closed): a maintenance that restarts the agent asks
for a new grant before its next protected step (`install.sh --upgrade`'s
rollback does). Tuning `vm.overcommit_*`, `vm.max_map_count`,
`kernel.pid_max`, `kernel.threads-max` or `kernel.sched_rt_runtime_us` to
a value that would abort or starve the agent needs a window; a value that
harms nothing (a raised limit, overcommit 0 or 1) does not. The integrity
round puts back such a value set at boot (`sysctl.d`), and leaves strict
overcommit (`vm.overcommit_memory=2`) with a ratio of 50 or more to the
operator (signed `sysctl_strict`).

### 3.8 No new entries in the agent's directories (external audit EBPF-015)

The deny hooks used to refuse removing or changing an entry of a protected
directory, not adding one. Root could drop a decoy overlay or a second key
file next to the protected ones, plant a name the agent was about to
create, add a drop-in to the agent's unit, or set extended attributes on
the agent's files. Now, outside a trusted-installer window, a process that
is neither the agent nor the watchdog gets `EPERM` for:

- a new file (`open(O_CREAT)`, `creat`), subdirectory, symlink, hard link,
  device node or FIFO in `/etc/northnarrow`, `/var/lib/northnarrow` and
  its `detections/` directory, the agent's drop-in directory
  `/etc/systemd/system/northnarrow-agent.service.d` (Debian family, where
  install.sh makes it), its runtime drop-in directory
  `/run/systemd/system/northnarrow-agent.service.d` (lab PR 265: the unit
  makes it, empty, before every start), the units' `system.control`
  directories (lot 273b), the watchdog's drop-in directories under
  `/etc/systemd/system` and `/run/systemd/system` and the
  `northnarrow-.service.d` prefix ones, which apply to both units (the
  review of #490; the agent's unit makes them, empty, before every start;
  `uninstall.sh` removes them), and the bpffs pin root —
  `op=create`, `mkdir`, `symlink`, `link`, `mknod`;
- an extended attribute set or removed on any protected inode (`setfattr`,
  `setcap`, `evmctl`, and `setfacl`, which 6.2+ kernels send through their
  own ACL hooks) — `op=xattr`. `security.selinux` is not refused:
  `restorecon` relabels the agent's files on SELinux hosts.

Each refusal is an `ANTI-TAMPER DENIAL`, an `NN-L-AT-001` detection and a
decisive tamper signal (COMBAT), like a refused unlink. What changes for an
operator: overlays go through `nn-admin config overlay set` (the agent
writes them); `systemctl edit northnarrow-agent` (and, since lab PR 265,
`systemctl edit --runtime` and `systemctl revert`), `nn-admin config overlay
sign` into `/etc/northnarrow`, `nn-admin init` creating a missing
`admin.pub` and an editor's swap file need a window
(`nn-admin trusted-installer-grant`) — editing those files in place was
already refused (the rename or truncate). install.sh, the packages and
uninstall.sh are unchanged: they open the window and purge the pins
before writing.

The agent registers itself in the pinned `PROTECTED_PIDS` before its boot
creates anything, so a restarted agent is not refused the files and map
pins it recreates by its predecessor's hooks.

### 3.9 When the watchdog fails (lab PR 216)

The watchdog supervises the agent; its own failures are visible too.

**Exit statuses.** The watchdog exits 0 only for a stop it was told to
make: SIGTERM or SIGINT inside a signed trusted-installer window (a
maintenance stop) or in the host's shutdown, or a shutdown signed by the
admin quorum; a stop signal it did not request is a failure (21, lot 2.0).
Every failure
has its own status, logged as `watchdog EXITING on a failure` on
`watchdog.tamper` and recorded for the agent to sign (`watchdog_exit`):

| status | reason |
|---|---|
| 0 | stopped (signal, or an admin-signed shutdown) |
| 1 | an error without a status of its own (none is known) |
| 2 | the command line was refused |
| 10 | process hardening (`prctl`) failed |
| 11 | no verified agent within 30 s of the start |
| 12 | the watchdog's pidfile could not be written |
| 13 | the respawn backend could not be set up |
| 14 | `READY=1` could not be sent to systemd |
| 15 | the signal handlers could not be installed |
| 16 | the start refused itself: a loader variable in its environment, or a mapped file that is neither its binary nor a library the release links (a host whose `/etc/ld.so.preload` makes every program load a library, section 1); recorded for the live agent to sign (`watchdog_start_refused`) |
| 20 | the wait on the agent's pidfd failed (it used to exit 0, and was never restarted) |
| 21 | a stop signal (SIGTERM, SIGINT) it did not request — no signed trusted-installer window in force at its delivery, not the host's shutdown (lot 2.0): restarted like any failure, and recorded for the agent to sign as `unrequested_stop` (with the signal and its sender), not `watchdog_exit` |
| 30 | `--record-unit-failure`: the record could not be written |

**Restarts.** The watchdog never stays down.
`northnarrow-watchdog.service` has `Restart=always` with
`RestartPreventExitStatus=0` and no start limit (`StartLimitIntervalSec=0`):
every failure and every death by a signal (SIGKILL, SIGHUP, an abort) is
restarted, for as long as it fails; a stop is not. The delay grows from 2 s
to 60 s and stays there (`RestartSteps=5`, `RestartMaxDelaySec=60s`;
systemd 254+, an older systemd restarts every 2 s and logs the two keys as
unknown). Each failed run is visible on its own: the watchdog's
`watchdog_exit` record (its status and why), the agent's `watchdog_gone`
(the watchdog it had verified no longer runs, whatever ended it), both
signed within about 30 s, and the unit's restart counter:

```sh
systemctl show -p NRestarts,ExecMainStatus,StatusText northnarrow-watchdog
journalctl --namespace=northnarrow -u northnarrow-watchdog -p err
sudo grep '"op":"integrity_drift"' /etc/northnarrow/audit.log | grep -E 'watchdog_(exit|gone)'
```

A watchdog that keeps failing is restarted every minute and leaves one
record per run: fix the cause the records name. `OnFailure=` still covers
what leaves the unit itself `failed` — a start or stop job systemd fails,
not a death of the process: `northnarrow-watchdog-failed.service` records
`watchdog_failed` with systemd's result, the agent signs it, and
`systemctl start northnarrow-watchdog` brings the watchdog back.

**Liveness.** The STATUS ping is answered by the agent's admin socket,
which runs beside its event loop: a loop stuck behind one event answered
every ping. Each ping now also asks for the loop's round count (`LoopProgress`,
unsigned; the loop goes round at least every 5 s). Three answers in a row with
the count unchanged since the answer before them — 90 s or more without a
round — are a stuck agent (`event_loop_stalled`, then the SIGINT / SIGKILL
recovery). An agent older than lab PR 216 closes the
connection at that request; the watchdog then counts its STATUS answer
alone, as before, and logs it once.

**A stuck recovery names its cause** (lot 353). Before its SIGINT the
watchdog records what failed — the STATUS pings the agent did not answer,
how many in a row and for how long (or its event loop that stood still) —
in a hold record the agent signs (`stuck_unresponsive`) and in a marker
(`/run/northnarrow/watchdog.stuck`) the agent reads at that SIGINT: its
stop is then `stuck_unresponsive`, a failure (`heartbeat watch` says
`DEGRADED`, naming the stuck recovery), not an operator's clean `sigint`.
Three stuck recoveries within 10 minutes are a restart loop
(`agent_restart_loop`, High, a degradation of the status). A recovery whose
SIGKILL cannot end the agent is `stuck_recovery_failed` (High, signed by the
next agent: the watchdog holds no key); when a FUSE over `/proc`, `/sys` or
the agent's directories holds it, the watchdog aborts that FUSE connection
(`fuse_aborted`, High) and the agent comes back (self-protection, under
every profile).

**A mount over the kernel's views does not hold the agent** (lot 353). The
agent reads `/proc`, `/sys` and the cgroup2 hierarchy beneath descriptors
of their roots taken at its start: a mount laid over them since (a FUSE over
`/sys/fs/cgroup` that never answers) is not walked; one below them is read
only when it is the kernel's own file system, within a deadline. A root
already covered when the agent starts is not read at all, and that is a
signed degradation (`kernel_views`). The mount itself is
`mount_over_protected` (High). The integrity and kernel-state rounds also
run off the runtime's worker threads, so a read that blocks never holds the
admin socket.

**A recovery that fails does not unprotect.** The watchdog evicts the
agent's pid from `PROTECTED_PIDS` only after its pidfd reports the exit.
When the SIGINT or the SIGKILL is refused, or the agent has not exited 10 s
after the SIGKILL, the agent keeps its entry and its pidfile, the watchdog
keeps watching it and tries again at the next stuck signal; the unit's
status reads `DEGRADED: agent pid … unresponsive and could not be stopped`
and the agent signs `stuck_recovery_failed`.

**The hold is bounded.** After the restart ceiling (5 restarts in 60 s) or
a respawn that brings no agent back, the watchdog still holds — alive,
protected, no respawn loop — but its `STATUS=` line says for how long and
when it retries, an ERROR repeats every 10 minutes, and it starts the agent
once more after 10 minutes, then 20, 40 and at most every hour
(`hold_retry`). Starting the agent yourself ends the hold at once, as
before (`hold_ended` records its length).

**No core dumps.** The agent and the watchdog are not dumpable
(`PR_SET_DUMPABLE` 0 at their start; the agent also sets `RLIMIT_CORE` 0)
and the units set `LimitCORE=0`: a crash writes no memory to disk, and
`/proc/<pid>/mem`, `environ` and `maps` are closed to a process without
`CAP_SYS_PTRACE`. `/run/northnarrow` is 0700 whoever creates it (both units
and the handler declare `RuntimeDirectoryMode=0700`; `install.sh` and the
watchdog create it 0700). Each unit bounds its start: `TimeoutStartSec=180s`
for the agent (its `READY=1` follows the eBPF attach),
`60s` for the watchdog (its own 30-s deadline for a verified agent fires
first).

### 3.10 Re-keying the agent (lab PR 265)

The agent's signing key (`/etc/northnarrow/agent.sig.key`) signs every
chain the install keeps; its public half (`agent.sig.pub`) is what
`nn-admin audit verify` and an off-host auditor check them with. A start
does not mint a key where it finds an earlier identity — the public half,
`agent_id`, a written head anchor, a signed row of the audit chain or of
another chain — nor, while the previous agent's pins are there, when it is
that agent's restart (in a release build whatever binary it runs), whose
key, id and audit log must be where that agent protected them; it refuses
(exit 78, `start refused gate=signing_identity`). A start whose directories
are mounted over or are not the ones the previous agent protected refuses
too (`gate=agent_mounts`; `BOOT_INTEGRITY.md` §1.1, which also lists what
these checks do not cover). The key is decided once, in the preflight, and
loaded once: a key gone or swapped between the check and its load is not
minted, nor replaced (lab PR 268). Before lab PR 265 such a start minted a new key
with one INFO line, and the chains went on under another identity. A new
key is a new install's identity, made on purpose, in one of two ways.

**0. Archive first, whichever way.** The refusals of these two gates are
unsigned: the agent's journal namespace holds them alone, and `--purge`
deletes it. Keep the journal, the refused starts' fallback chains (on the
runtime tmpfs: a reboot empties them) and the old identity's evidence with
the public half that verifies it, then check the evidence off the host:

```sh
A=/root/northnarrow-identity-$(date +%F)    # anywhere but /etc/northnarrow, /var/lib/northnarrow
sudo mkdir -p "$A"
sudo journalctl --namespace=northnarrow -o export > "$A/journal.export"
sudo cp -a /run/northnarrow/boot-refusals "$A/" 2>/dev/null
sudo tar -C / -czf "$A/state.tgz" \
    etc/northnarrow/agent.sig.pub etc/northnarrow/agent_id \
    etc/northnarrow/audit.log etc/northnarrow/chain_heads.json \
    var/lib/northnarrow
# off the host, in the extracted state.tgz:
nn-admin audit verify --from etc/northnarrow/audit.log \
    --agent-pubkey "$(cat etc/northnarrow/agent.sig.pub)"
nn-admin chain verify --state-dir var/lib/northnarrow \
    --audit-log etc/northnarrow/audit.log \
    --agent-pubkey "$(cat etc/northnarrow/agent.sig.pub)"
```

**A. The agent runs (a planned rotation).**

1. Archive (step 0).
2. Retire the identity with the signed uninstall:
   `sudo ./deploy/uninstall.sh --purge --grant-key <trusted-installer key>`
   (the window, both units stopped, the pins dropped; `/etc/northnarrow`
   and `/var/lib/northnarrow` removed — the bootstrap admin key and the
   namespace journal too).
3. Install again (`sudo ./deploy/install.sh …`, §1): the first start mints
   the new key, its public half and a new `agent_id`, and begins new
   chains. Record the new `agent.sig.pub` where the old one is kept.

**B. The agent refuses to start (the key lost or corrupted).** Its
previous agent's pins are still there, and they keep protecting the files:
no trusted-installer window can be opened (only a running agent opens one),
so `uninstall.sh --grant-key` cannot stop the units or drop the pins. The
pins do not survive a reboot:

1. Archive (step 0) — before the reboot, for the fallback chains.
2. Reboot once with both units masked: at the boot menu, add
   `systemd.mask=northnarrow-agent.service
   systemd.mask=northnarrow-watchdog.service` to the kernel command line
   (that boot only). `systemctl disable` does not work here: the units'
   enablement links are protected while the hooks are pinned.
3. `sudo ./deploy/uninstall.sh --purge` (no pins and both units inactive:
   no window is needed, and none is asked for).
4. Reboot normally, then install again (A.3); the units are enabled by
   the install.

To keep the administrators' keys either way, copy `admin.pub` aside before
the purge and put it back in a new `/etc/northnarrow` (0755, the file
0600) before the install: `install.sh` leaves an existing `admin.pub`
untouched, and it is not an identity of the agent. Signed overlays bind
the old `agent_id` and must be signed again.

Removing `agent.sig.key` alone, or hiding it, does not re-key: the start
refuses and says what it found. Put the key back (or remove the mount or
the drop-in, then `systemctl daemon-reload`) and `systemctl start
northnarrow-agent`. Layouts: a separate `/var` or `/var/lib` filesystem is
fine; `/etc/northnarrow` and `/var/lib/northnarrow` (and any directory a
`--…-file` flag points the agent's state to) must not be mount points of
their own — a bind of the directory onto itself, as the unit's
`ReadWritePaths=` makes, is the one mount there the start accepts. The key,
`agent_id` and the audit log must stay in `/etc/northnarrow` (the
installed layout): with the previous agent's pins there, a release build
refuses every restart whose key, id or audit log the command line puts in
another directory (`--signing-key-file`, `--agent-id-file`,
`--audit-log-file`), since a restart keeps its identity where the previous
agent protected it (`BOOT_INTEGRITY.md` §1.1). Such a layout is not
supported.

## 4. What still needs a reboot

- Enabling the `bpf` LSM (`bpf` added to the kernel's `lsm=` list) the
  first time — see
  [`KERNEL_COMPATIBILITY.md`](KERNEL_COMPATIBILITY.md#enabling-the-bpf-lsm-kernel-command-line):
  the list is extended, never replaced by a fixed one.
- A kernel upgrade: the agent revalidates BTF offsets at boot and refuses
  to start on a mismatch rather than run with wrong offsets; the
  supported-kernel matrix is the next item on the reliability list. From
  6.9 the `inode_setattr` hook gained an argument; the agent reads its
  position from the running kernel (lab PR 164), and refuses to start when
  a hook argument it reads at a fixed position has moved
  (`KERNEL_COMPATIBILITY.md`, "Kernels from 6.9"). Verified on Debian 13
  (6.12) on 2026-10-16 (lab PR 164).
- **The exit with the hooks pinned** (no agent answers, no key, or a
  rollback the scripts could not finish). The deny hooks outlive their
  agent on purpose, and since lot 2.3a they protect the units' enablement
  links too, with both units stopped: `systemctl disable` is refused,
  root's included. The exit that works today is one
  boot with both units masked on the kernel command line — at the boot
  menu add

  ```
  systemd.mask=northnarrow-agent.service systemd.mask=northnarrow-watchdog.service
  ```

  for that boot only. Neither unit starts, so no hook is pinned (bpffs does
  not survive a reboot); run what the script named (`uninstall.sh`, the
  upgrade's `rollback.sh`, `install.sh --no-enable`), then reboot normally:
  the masks end with that boot. It needs a change of the boot command
  line: at the console or the boot menu, or — by any root, remotely —
  through the boot loader's configuration (`grubby --args`,
  `/etc/default/grub` and `update-grub`, `grub-reboot`, `bootctl
  set-oneshot`), which the agent does not watch: a root with no key can
  take this exit too (KNOWN_LIMITATIONS, "Root can keep the agent from
  starting at boot"). That boot is told: the off-host heartbeat verifier
  says `NOT_BACK`, and the next start signs `boots_without_agent`. `install.sh`,
  `uninstall.sh` and `rollback.sh` print this exit (lot 2.4c; they named
  `systemctl disable` before). A way out that needs no boot menu, for a
  host whose agent and watchdog are both gone for long, is planned.

## 5. Release artefacts and how to verify them

Every tag `v*` runs `.github/workflows/release.yml`, which builds with a
locked lockfile and pinned toolchains, and attaches to the GitHub release:

| File | What it is |
|---|---|
| `northnarrow-<ver>-x86_64-linux.tar.gz` | the release tree: binaries, eBPF object + provenance stamp, `deploy/` (install/uninstall/units), `configs/`, operator docs, licences. Extract and run `sudo ./deploy/install.sh` (or `--upgrade`) unchanged — every preflight still applies. |
| `northnarrow_<ver>-<rel>_amd64.deb`, `northnarrow-<ver>-<rel>.x86_64.rpm` | the same binaries as distribution packages (section 6); the `.rpm` is signed (section 6.1) |
| `RPM-GPG-KEY-northnarrow.asc` | the public key the `.rpm` is signed with (a copy of `deploy/release/RPM-GPG-KEY-northnarrow.asc` at the tag) |
| `northnarrow-<ver>-x86_64-linux.{agent,watchdog,scan}.sbom.cdx.json` | CycloneDX SBOMs, three files: the agent (it covers `nn-admin` too), the watchdog, the scanner. They do not cover the eBPF object's own crates (`agent-ebpf`, aya-ebpf among them), built from a lockfile of their own (`agent-ebpf/Cargo.lock`) and embedded in the agent |
| `SHA256SUMS` | checksums of the files above |
| `SHA256SUMS.asc` | a detached OpenPGP signature of `SHA256SUMS` by the same release key as the `.rpm` (releases from `v0.1.0-alpha` on): the check without `gh` below, and the one `install.sh` makes itself on a host without `gh attestation` (§5.1) |

**The version (lot 383).** `<ver>` is the workspace version of the tagged
tree, and the tag is `v<ver>`: the release workflow's `verify-tag` job
refuses a tag of another version (`verify-release-tag.sh version`), and
one whose `CHANGELOG.md` does not open with that version's dated section.
For the second alpha, `<ver>` is `0.1.1-alpha` and `<rel>` is `1`:
`northnarrow-0.1.1-alpha-x86_64-linux.tar.gz`,
`northnarrow_0.1.1-alpha-1_amd64.deb`,
`northnarrow-0.1.1-alpha-1.x86_64.rpm`. Inside, the packages carry the
pre-release as their managers order it, `0.1.1~alpha-1` (`dpkg -l
northnarrow`, `rpm -q northnarrow`): `~` sorts before the release, so a
final `0.1.1` upgrades it, and after every earlier version, the first
alpha's `0.1.0~alpha-1` included (§2.2). Every binary's `--version`
prints `0.1.1-alpha` (`northnarrow-agent 0.1.1-alpha`).

The tarball, the packages and the SBOMs carry a SLSA build-provenance
attestation signed by GitHub's OIDC identity for this repository and
workflow (`SHA256SUMS` and the key file do not: their files are listed in
`SHA256SUMS`, which is signed from `v0.1.0-alpha` on, `SHA256SUMS.asc`).
Verify before installing, one of two ways.

**With `gh` (the attestation).** `gh attestation` needs gh **2.49 or newer**:
the gh of Ubuntu 24.04 is 2.45 and has no `attestation` command (install gh
from GitHub's own packages, or verify without it, below):

```sh
sha256sum -c SHA256SUMS
gh attestation verify northnarrow-<ver>-x86_64-linux.tar.gz --repo northnarrow/northnarrow-new \
  --cert-identity-regex '^https://github\.com/northnarrow/northnarrow-new/\.github/workflows/release\.yml@refs/tags/v' \
  --deny-self-hosted-runners
```

**Without `gh` (the signed tag and the signed checksums).** The release tag
is signed with the maintainer's SSH key listed in `.github/allowed_signers`,
and `SHA256SUMS` with the release's OpenPGP key committed at the tag
(`deploy/release/RPM-GPG-KEY-northnarrow.asc`). Take both from the
repository at the tag — never from the release page, whose copy could be
swapped together with the files — then check the files against the
checksums:

```sh
git clone https://github.com/northnarrow/northnarrow-new && cd northnarrow-new
git -c gpg.ssh.allowedSignersFile=.github/allowed_signers verify-tag v<ver>   # "Good \"git\" signature"
git show v<ver>:deploy/release/RPM-GPG-KEY-northnarrow.asc > ../nn-release-key.asc
cd .. && gpg --show-keys nn-release-key.asc                  # the key's fingerprint: compare it with §6.1 and the README
gpg --dearmor < nn-release-key.asc > nn-release-key.gpg
gpgv --keyring ./nn-release-key.gpg SHA256SUMS.asc SHA256SUMS   # "Good signature"
sha256sum -c --ignore-missing SHA256SUMS                       # the files you downloaded: OK
```

The fingerprint must be `BBBB EB6F 5566 A1CE 99AE  8379 C66A E018 C172 7C8D`,
the one §6.1 and the README publish. With `--ignore-missing`, check that
the tarball's own line says `OK`: a file you did not download is skipped,
not checked.

This proves the files are the ones the release workflow signed for that tag
(the key lives only in the tag-restricted `release-signing` environment); the
attestation also names the runner and the workflow run. `install.sh` makes
the same check itself (§5.1): with `SHA256SUMS` and `SHA256SUMS.asc` next to
the tarball, and no attestation verifier on the host, it installs with no
flag, recorded as `signed-checksums`.
`install.sh`'s checks run from the tree they verify: they catch a corrupted
or partly swapped download, not a tarball swapped whole, which brings its own
`install.sh`, key and fingerprint. Only the check above, with the key and
fingerprint taken from the repository at the signed tag (on GitHub, not the
tarball's copy of these docs), covers that.

The attestation binds the file digest to the exact commit, workflow and
runner that produced it; a tarball rebuilt elsewhere, or modified after
the fact, fails the check. The identity regex is what makes the check
mean "a release" (external audit SUP-001): `--repo` alone, or
`--signer-workflow`, also accepts the attestation of a `workflow_dispatch`
run of the same workflow on any branch, whose certificate names that
branch instead of a `v*` tag. `--deny-self-hosted-runners` refuses an
attestation made on a runner outside GitHub's hosted fleet. With cosign
and a bundle from `gh attestation download`, use the same regex:

```sh
cosign verify-blob-attestation --new-bundle-format --bundle <bundle.jsonl> \
  --certificate-identity-regexp '^https://github\.com/northnarrow/northnarrow-new/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <file>
```

Pull requests that touch `deploy/`, `xtask/` or the workflow run the same
job as a dry run (artefacts on the workflow run only). Every action the
workflows use is pinned by commit SHA, and every tool installed with
`cargo install` (bpf-linker, cargo-cyclonedx, cargo-fuzz, cargo-audit,
kani) by version with `--locked` (external audit SUP-002, SUP-005).

### 5.1 `install.sh` verifies the release itself

`install.sh`'s checks run from the tree they verify: they catch a corrupted
or partly swapped download, not a tarball swapped whole, which brings its own
`install.sh`, key and fingerprint. Only the check above, with the key and
fingerprint taken from the repository at the signed tag (on GitHub, not the
tarball's copy of these docs), covers that.

The manual commands above stay valid, but since lab PR 21 the installer
performs the checks and refuses to touch the host when one fails — and
since lab PR 220 (static review of `baf4c25` P0 C-45 / G-07) a release
tree installs only when step 4 verifies:

1. **Tree manifest** — the tarball ships `MANIFEST.sha256` (every file
   hashed by `mk-tarball`); `install.sh` runs `sha256sum -c` on the
   extracted tree. A corrupted or edited tree is refused.
2. **SHA256SUMS** — if the tarball is next to the tree (`../<tree>.tar.gz`,
   or `--tarball FILE`) and `SHA256SUMS` is next to it (or `--sums FILE`),
   the tarball hash is checked against it. When `SHA256SUMS.asc` is next to
   `SHA256SUMS` (lot 354), its signature is checked first, with `gpgv`,
   against the tree's copy of the committed release key
   (`deploy/release/RPM-GPG-KEY-northnarrow.asc`), and only a signature by
   the key whose fingerprint `install.sh` pins counts (the one §6.1
   publishes): a key file swapped in the tree does not make another key's
   signature pass. A bad signature, a signature by another key, or a
   release key missing from the tree is a **refusal whatever the flags**,
   like a tarball that does not match. The hash is then read from the
   signed copy. `gpgv` comes with apt on Debian and Ubuntu; without it the
   signature is not checked, and the level stays `checksums`. The line is found by the
   tarball's exact name (a leading `*`, binary mode, allowed); a file that
   lists the name with two different checksums is refused (external audit
   DEP-016, lab PR 194: the name used to be a regular expression, so a
   line for a look-alike name listed first was taken for it).
3. **The tree is the tarball's** (lab PR 220) — its `MANIFEST.sha256` must
   be the one inside the tarball, byte for byte (the tarball's one
   top-level directory). The checks of steps 2 and 4 vouch for the
   tarball, step 1 binds the tree to its own manifest; a tree edited after
   extraction with its manifest rewritten, next to a genuine tarball, used
   to pass both. Refused whatever the flags.
4. **SLSA attestation** — with `gh` 2.49+ (online, or offline with
   `--attestation BUNDLE` from `gh attestation download`) or `cosign`
   plus a bundle, the tarball's provenance is verified and bound to this
   repository's release workflow run for a `v*` tag (the identity regex
   above, and `--deny-self-hosted-runners` with gh). An artefact of a
   dispatch run on a branch fails this step. A failed verification, no
   tarball next to the tree, or no verifier at all is a **refusal**
   (it used to be a line and a lower level): the message says why — the
   verifier's own last lines included — and how to get there. A host
   without network access verifies offline: download the bundle on a
   machine that has it (`gh attestation download <tarball> --repo
   northnarrow/northnarrow-new`) and pass `--attestation <bundle.jsonl>`
   (gh, or cosign: cosign is used only with that bundle, and its path has
   no automated test yet). `--require-attestation` is accepted and is the
   default. **On a host with no attestation verifier** (no gh 2.49+, no
   cosign with a bundle: Ubuntu 24.04's gh 2.45), a tarball that matched a
   `SHA256SUMS` whose signature verified in step 2 installs with no flag,
   at `signed-checksums`. A verifier that ran and refused is not overruled
   by the signature: that is still a refusal.

The strongest level reached — `attested`, `signed-checksums`, `checksums`,
`manifest`, `source-tree` or `unverified` — is written with the SHA-256 of every
installed binary and of the eBPF object to
`/etc/northnarrow/install-manifest.json`, which the anti-tamper hook
protects like the rest of `/etc/northnarrow`.

**No silent downgrade (external audit DEP-007, lab PR 220).** The checks
used to step down on their own: a tree without `MANIFEST.sha256` installed
as a "source tree", so removing that one file from an altered release
turned every check off; and an unsigned `SHA256SUMS` next to the tarball
was enough for `checksums` — whoever swaps the tarball swaps it too. A level
below `attested` and `signed-checksums` now needs an explicit flag. The
flag is **logged**: a WARNING on the terminal and a line in the system log
(`auth.warning`, tag
`northnarrow-install`: `journalctl -t northnarrow-install`); it is
**recorded** in the manifest (`verify_override`, and `attestation.failure`
says why the attestation did not verify) and **reported** by `nn-admin
host-check` (§3.1: anything below `attested` is a WARN, `checksums`
included; `signed-checksums` reached with no flag is OK):

| Situation | Without a flag | Flag that accepts it | Recorded as |
|---|---|---|---|
| No attestation verifier, the tarball matched a `SHA256SUMS` whose `SHA256SUMS.asc` verified | **installed** | — | `signed-checksums` |
| The attestation verifier ran and refused, the tarball matched a signed `SHA256SUMS` | refused | `--allow-unverified` | `signed-checksums` |
| The attestation did not verify (or no verifier), the tarball matched an unsigned `SHA256SUMS` (no `SHA256SUMS.asc`, or no `gpgv`) | refused | `--allow-unverified` | `checksums` |
| `SHA256SUMS.asc` is not a good signature by the pinned release key, or the key is missing from the tree; or the tarball does not match `SHA256SUMS` | refused | none | — |
| Only the tree's own `MANIFEST.sha256` checked (no tarball next to it) — it travels inside the tree it vouches for | refused | `--allow-unverified` (`--allow-manifest-only`, its former name, still accepted) | `manifest` |
| No `MANIFEST.sha256` (a build from source, the lab, a developer) | refused | `--source-tree` or `--allow-unverified` | `source-tree` |
| Every release check skipped | — | `--no-verify` (development only) | `unverified` |

**What `--allow-unverified` means.** Nothing proved that the tree is the
project's release: the flag accepts it anyway, and says so in the terminal,
the system log, the install manifest and `nn-admin host-check`. Use it only
for a tree you built yourself, for the lab, or for a download you verified
by hand on a host where `install.sh` cannot check it (no `gpgv`, no
`SHA256SUMS.asc`). Do **not** use it to get past a
refusal of a download you have not verified: a refusal of the attestation or
of the checksums is exactly what a swapped or corrupted release looks like.

`--allow-unverified` is for the lab and for development, where nothing
attested exists: the lab installs its synced source tree with
`--source-tree` (`nn-lab.sh install`, `upgrade-check`), and its
`release-check` installs a CI run's tarball — attested, if at all, for a
branch, not a `v*` tag — with `--allow-unverified` after checking that
it is refused without. `--source-tree` only permits a missing
`MANIFEST.sha256`: on a tree that has one, it is ignored and the tree is
verified as a release. Keep the tarball next to the extracted tree (or
pass `--tarball`), with `SHA256SUMS` and `SHA256SUMS.asc` beside it, or
with `gh` or an offline bundle, and a release installs with no flag. `--require-attestation` with `--allow-unverified` or
`--no-verify` is a usage error (exit 2).

**At every boot the agent closes the loop**: it hashes its own executable,
the watchdog and `nn-admin` under the recorded `bin_dir` and compares the
embedded eBPF object hash with the manifest. The result is written in the
signed `agent_boot` audit entry (`binary_integrity`, `install_provenance`).
A mismatch — the running file is not the one the installer verified — or
an unreadable manifest refuses the boot (exit 78). A release build has no
override: the code that reads `NN_ALLOW_UNVERIFIED_BINARY=1` is compiled only
into a development build (cargo feature `dev-unverified`, which
`--build-features` names and the release check refuses), and if the variable
is set on a release build the agent ignores it and records it in the signed
audit chain as a weakening variable. A binary started from
outside `bin_dir` (a test fixture) is not compared.

**A removed manifest refuses the boot too (external audit DEP-009).**
`install.sh` writes the manifest on every install, source trees and
packages included, so once the signed audit chain holds an `agent_boot`
with `binary_integrity` `verified`, a missing manifest means it was removed
(in a trusted-installer window, from an offline disk) — it no longer
switches the check off. The agent refuses to start (exit 78) and records
`agent_boot` with result `refused`, `binary_integrity` `no-manifest`;
re-run `install.sh` to write it again (on a development build,
`NN_ALLOW_UNVERIFIED_BINARY=1` is the override). A chain that cannot
be read counts the same way. A host whose chain has no verified boot (a
developer run, an install older than the manifest) still starts, with an
INFO. A host restored from a backup without the manifest is refused until
`install.sh` runs again; `uninstall.sh --purge` resets the chain. Limit:
deleting the audit chain as well makes the install look new — that shows
as a chain restarting from genesis in `nn-admin audit verify`.

**A start refused for missing deny hooks** (exit 78, "refusing to start:
the deny hooks did not attach … missing: …", on a kernel whose hook has an
unexpected shape) is fail-closed the other way: the deny hooks that did
attach **stay attached and pinned** — the agent's files stay protected — but
no agent runs to open a window, so they stay until the next boot or until a
start succeeds. On that kernel the start succeeds only with
`NN_ANTI_TAMPER_ALLOW_DEGRADED=1` in the service manager's environment (the
same way as below; the agent records it as a weakening variable and runs
without the missing hook), or after a reboot into a supported kernel
([`KERNEL_COMPATIBILITY.md`](KERNEL_COMPATIBILITY.md)).

**Recovering from a refused boot** (mismatch, unreadable or removed
manifest). The refused agent loaded and pinned nothing (lab PR 262; its
refusal is the signed `agent_boot` row, `refused_by: install_manifest`), but
the hooks of the agent that ran before it are still pinned, so
`/etc/northnarrow` stays protected, and a trusted-installer window needs a
running agent. On a **release** build there is no override to start it with: stop the
agent, reboot (the pins of the earlier run do not survive a boot), then run
`install.sh` as below. On a **development build** (feature
`dev-unverified`) start it once with the override taken from the
service manager's environment (the agent records it as a weakening
variable), drop the override, then reinstall — `install.sh` restarts the
agent without it:

```sh
sudo systemctl set-environment NN_ALLOW_UNVERIFIED_BINARY=1
sudo systemctl start northnarrow-agent
sudo systemctl unset-environment NN_ALLOW_UNVERIFIED_BINARY
sudo ./deploy/install.sh --upgrade --grant-key /path/to/admin.key   # + --source-tree for a source build
```

```sh
tar xzf northnarrow-<ver>-x86_64-linux.tar.gz && cd northnarrow-<ver>-x86_64-linux
sudo ./deploy/install.sh                                # tarball + SHA256SUMS found in .., gh online
sudo ./deploy/install.sh --upgrade --tarball /path/to/northnarrow-<ver>-x86_64-linux.tar.gz \
    --sums /path/to/SHA256SUMS --attestation /path/to/bundle.jsonl
nn-admin audit verify --from /etc/northnarrow/audit.log --agent-sig-key /etc/northnarrow/agent.sig.key
```

Known limits: one architecture (x86_64). The tarball itself is not
byte-reproducible (file mtimes are preserved because the staleness guard
needs them); the provenance attestation is the integrity anchor instead.

### Install layout

`install.sh` defaults to the local-software layout: binaries in
`/usr/local/bin`, units in `/etc/systemd/system`. The distribution-package
layout is the same install with two overrides, and `uninstall.sh` takes
the same ones:

```sh
sudo BIN_DIR=/usr/bin UNIT_DIR=/usr/lib/systemd/system ./deploy/install.sh
sudo BIN_DIR=/usr/bin UNIT_DIR=/usr/lib/systemd/system ./deploy/uninstall.sh --grant-key <admin.key>
```

The units are rewritten for `BIN_DIR` (`ExecStart=`, the watchdog's
`--agent-bin`). Operator drop-ins, including the Debian
`perf_event_paranoid` one, always go to `/etc/systemd/system/<unit>.d/`.
The agent protects both layouts' binaries and units and finds the watchdog
next to its own executable, so neither layout needs extra flags. A copy of
a unit anywhere earlier in systemd's load path — `/etc/systemd/system`
over a package's unit, or the tmpfs `/run/systemd/transient` and
`system.control` over either — would replace it at the next
`daemon-reload`; the agent reports it as an `integrity_drift` audit entry
of kind `unit_shadowed`, `systemctl mask` included.

## 6. Distribution packages (`.deb` / `.rpm`)

The `.deb` is tested in our lab (Ubuntu 24.04, Debian 13: install, remove
and purge). The `.rpm` is built and signed by the release workflow, its
signature checked by a self-test there, and since lot 1.10 tested in our
lab on AlmaLinux 9.9 (5.14.0-741 el9_9, SELinux enforcing; 2026-11-26).
The signed `v0.1.0-alpha` package was checked against the published key
(§6.1: `rpm -K` "digests signatures OK", an altered copy refused) and
installed with `dnf --setopt=localpkg_gpgcheck=1`; nothing started until
the units were enabled, then both ran. A later build of the same version
was installed over it with `rpm -U --replacepkgs` (the same
version-release until the next release): refused without `NN_GRANT_KEY`,
with it the units were restarted, the `%posttrans` health check passed,
the keys and `agent_id` were kept and the binaries checked against the
package manifest. Both units came back after a cold boot. `rpm -e` was
refused without the key and, with it, stopped and detached everything and
kept `/etc/northnarrow`; `uninstall.sh --package --purge` then left no file,
unit, pin, BPF program, nft table or iptables chain of NorthNarrow's. No
SELinux denial was logged. Lot R1 (2026-11-27) ran the upgrade from the
published `v0.1.0-alpha` packages to packages of the `v0.1.1-alpha`
release branch (§2.2): the `.deb` on Ubuntu 22.04 (5.15.0-204) with
`apt-get`, the `.rpm` on AlmaLinux 9.9 with `rpm -U`, each built on the
guest from the branch (a lab build, packed on purpose with
`NN_PKG_LAB_FEATURES=1`; the release workflow builds the tag's). Both
were refused without `NN_GRANT_KEY` (the first alpha kept running); with
it the units restarted on `0.1.1-alpha`, the keys and `agent_id` were
kept, the binaries matched the new package and its manifest, and no
`unrequested_stop` followed. Both units, the pins and the agent's BPF
programs were back after a cold boot, and removing and purging left
nothing of NorthNarrow's. Not tested yet: Fedora, Rocky and RHEL itself,
an upgrade between two packages both built by the release workflow, and
the attestation check on the host (§5). Report what you see on those.

The packages install the package layout: binaries in `/usr/bin`, units in
`/usr/lib/systemd/system`, and in `/usr/share/northnarrow` the data tree
`install.sh` needs (configs, unit sources, the eBPF object). Nothing under
`/etc` belongs to the package. The first install seeds `/etc/northnarrow`
exactly as `install.sh` does, and operator configuration is never
overwritten; the shipped `.v1` lists are refreshed at every configure, an
edited one kept as `<list>.v1.operator` (§1).
The package scripts run `install.sh` / `uninstall.sh` in their package
modes, so every step and every refusal is the one described above.

| Operation | Debian / Ubuntu | RHEL / AlmaLinux | Keeps keys / audit chain / state |
|---|---|---|---|
| Install | `sudo apt-get install ./northnarrow_<ver>-<rel>_amd64.deb` (or `dpkg -i` with `nftables` installed) | `sudo dnf install ./northnarrow-<ver>-<rel>.x86_64.rpm` (or `rpm -U` with `nftables` installed) | n/a (bootstraps them) |
| Upgrade | the same command with the newer package | the same | **yes** |
| Remove | `sudo dpkg -r northnarrow` | `sudo rpm -e northnarrow` | **yes** |
| Retire the host | `sudo dpkg -P northnarrow` | `rpm -e`, then `uninstall.sh --package --purge` from the tree | no |

**Dependencies (lab PR 165).** Besides libc and systemd, the packages
need `nftables` (`nft`, the per-process outbound block). The `.deb`
declares it as `Pre-Depends`, the `.rpm` as `Requires`: `apt-get` and
`dnf` install it with the package, while a bare `dpkg -i` or `rpm -U` on a
host without it refuses before any package script runs — the running
agent keeps running. A plain `Depends` would only fail after the unpack,
with the agent already stopped by the pre-unpack hook and the package left
unconfigured.

A first install starts nothing: enable the units as in section 1. An
installation made with `install.sh` is migrated when the package is
installed over it. The running units are stopped and restarted, the
`/usr/local/bin` binaries and the `/etc/systemd/system` units are
removed, and units that were enabled stay enabled. Keys, `agent_id`, the
audit chain and the chain logs are kept. The install manifest records
`"provenance": "package"`: `install.sh` runs inside the package's own
scripts and cannot tell where the package came from, so check it before
the package command (section 6.1). `dpkg --verify northnarrow` and
`rpm -V northnarrow` only compare the installed files with what the
package database recorded at install time; they say nothing about the
package's origin.

**Upgrade and removal need the trusted-installer window.** The running
agent protects its binaries, units and pin root, so the package's hooks
stop it the way `install.sh --upgrade` does. They open the window with the
key in `NN_GRANT_KEY` — never with a key they find on the host (external
audit DEP-001: a bootstrap key left there made every package operation
open the window with whatever key root could read). Without a usable key,
or a window you opened first, the operation stops before any file
changes, the running version keeps running, and the package stays at its
current version:

```sh
sudo NN_GRANT_KEY=/path/to/admin.key apt-get install ./northnarrow_<ver>-<rel>_amd64.deb
# or run the package command inside a window
sudo nn-admin window-run --key /path/to/admin.key -- apt-get install ./northnarrow_<ver>-<rel>_amd64.deb
```

With `NN_GRANT_KEY` the hooks ask the window for the package manager's
process tree (`installer-window --for-package`, lot 2.4a); a running
v0.1.1-alpha agent knows only its host-wide window, which the hooks then
ask for (said on one line). Under `apt-get`, `apt` or `aptitude` the agent
lets through the front end that holds dpkg's front-end lock above the
window's root — only that dpkg's own parent, a packaged apt front end,
with `DPKG_FRONTEND_LOCKED` set by apt, untraced (named in the window's
signed open record; it is not a member): `NN_GRANT_KEY=… apt-get install
| --reinstall | upgrade | remove | purge` works as on `dpkg`, `dnf` and
`rpm`. Any other process holding a package lock (an `unattended-upgrade`
or a PackageKit run in the background) refuses the window: wait for it to
end, then run the command again.

The hooks' window is the package manager's whole process tree, so the
later scriptlets of other packages in the same transaction would be its
members: our scriptlet closes it when its work ends, on every exit path —
it goes with the agent's controlled stop on success, and a run that fails
with the agent still running closes it through the agent's controlled
restart (said, and recorded in the system log). One exception (lot 2.4c):
the pre-unpack hook of an upgrade that hands over (§6, "A package upgrade
with no gap") leaves its window open through the unpack, until the
configure step's controlled stop or the package manager's exit — the
scriptlets of other packages in the same run are members until then; they
can name no successor while the package's manifest is the unpack's (a
member — or, under apt, any root between its two `dpkg` runs — that
rewrites the manifest together with the files it names is not told apart:
KNOWN_LIMITATIONS, "The package flow trusts the package's files on
disk"). `RPM_PACKAGE_NAME`, which
the `.rpm` hooks export for the `install.sh` they run (rpm 4.16 sets no
`RPM_*` variable), is a hint for the script's choice of window only; the
agent admits the window by the signed grant, the package manager's
packaged program as the root and only system shells between it and
`nn-admin`, never by that variable.

**A hook or loader file no package vouches for** (your own
`DPkg::Post-Invoke` in `/etc/apt/apt.conf.d`, a configuration management
hook) refuses the window, named with its SHA-256. Once you have checked
the file, accept it by that digest for the run, through the hooks or the
scripts alike:

```sh
sudo NN_GRANT_KEY=/path/to/admin.key NN_ACCEPT_FOREIGN="<sha256> <sha256>" apt-get install ./northnarrow_<ver>-<rel>_amd64.deb
sudo NN_ACCEPT_FOREIGN="<sha256>" ./deploy/install.sh --upgrade --grant-key /path/to/admin.key
```

Each accepted digest is named on the terminal, in the system log and in
the window's signed record (`accepted_foreign`); a value that is not a
SHA-256 refuses the window. A symbolic link in those directories (or in
the boot chain's: `/etc/kernel`, `/etc/grub.d`, `/etc/initramfs-tools` …)
that leads out of the code the window freezes is refused with no digest to
accept (since lot 2.8g): replace it with the file it names, or remove it
(`NN_ADMIN.md`, "The window per process tree", what is checked first).
`nn-admin window-run --accept-foreign <sha256>` does the same around a
command.

**A refusal says what to do**: the key's role (`COMBAT_RECOVERY.md`
section 1.1), another package transaction (wait for it), a foreign file
(`NN_ACCEPT_FOREIGN`), or the agent's own reason. When a hook fails after
it stopped the units, it starts them again itself (rpm runs no abort hook
after `%pre`/`%preun`), and the pre-removal hook keeps the restart list
until the agent's pins are confirmed gone. The scripts never fall back to
the host-wide window when they cannot tell which window the running agent
gives (an `nn-admin --help` that fails or is empty, a pin root they cannot
read, a newer agent beside an older `nn-admin`): they stop and say so.

This applies to unattended upgrades too: without the key they fail
cleanly and leave the agent running. Neither an attacker nor an
automatic job can replace or remove the agent through the package manager
without a key that carries the `trusted-installer` role.

**A failed operation restarts what it stopped (external audit DEP-010).**
When a `.deb` operation fails after the pre-unpack hook stopped the units
(a file conflict in the unpack, a full disk), dpkg's rollback starts them
again, agent first. A unit that is not active afterwards is named on the
terminal (`northnarrow: rollback failed: not running after the restart:
northnarrow-agent.service (failed) - this host is without NorthNarrow`)
and in the system log (`auth.err`, tag `northnarrow-pkg`), and the hook
fails: dpkg reports the rollback as failed and leaves the package
half-installed instead of "installed" with no agent running. Find the
cause (`systemctl status northnarrow-agent`), start the agent, then the
watchdog, and run the package command again. `rpm` has no rollback
scripts; what it reports instead, and what each package manager can and
cannot roll back, is in §6.2.

**An upgrade that does not pass its health check fails (lab PR 220).** The
package's configure step restarts the units the pre-unpack hook stopped and
runs `install.sh`'s health check on them (§2, step 7: active, every deny hook
attached, the admin socket answering, the watchdog registered in
`PROTECTED_PIDS`). On the `.deb` it runs in the `postinst`: an upgrade that
does not pass fails the hook — the reason on the terminal and in the system
log (`auth.err`, tag `northnarrow-pkg`) — and dpkg reports the package
half-configured instead of installed. The `.rpm` restarts the units in
`%post` and checks them in a `%posttrans` (`install.sh --package-verify`),
once its whole transaction is over, the old package's `%preun` and
`%postun` included: an upgrade that does not pass fails that scriptlet. In
both, the restart list stays in `/run/northnarrow-pkg-restart`, so running
the configure step again (`dpkg --configure -a`) starts and checks the units
again. A first install restarts and checks nothing.

**A package upgrade with no gap (lot 2.4c).** When the running agent
knows the handover (`nn-admin window-successor`: every release after
v0.1.1-alpha), a package upgrade hands its hooks over as `install.sh
--upgrade` does (§2.1, "The handover"), and the agent runs on through the
unpack:

1. The pre-unpack hook (`preinst upgrade`, `%pre` 2; `install.sh
   --package-prepare`) opens the window for the package manager's process
   tree and does **not** stop the agent. It copies every file the upgrade
   may replace into a root-owned transaction directory under
   `/var/lib/northnarrow-upgrade`, as `install.sh --upgrade` does, and
   keeps the original inodes of the role binaries (`.<name>.nn-prev`) and
   of every regular file of the installed package (`.<name>.nn-keep`) as
   hard links beside them. The running set protects files by inode, and
   ext4 hands a freed inode number to the next file created: without the
   links, a file the package manager creates after the unpack (dpkg's own
   database under `/var/lib/dpkg/updates`, in our lab) inherited a
   protected number and was refused. The transaction's state, with the
   boot's id, is in `/var/lib/northnarrow-upgrade/package-handover`.
2. The configure step (`postinst configure`, `%post`; `install.sh
   --package-configure`) runs in the pre-unpack hook's window when the
   same package manager process runs both (`rpm`, `dnf`, `dpkg -i`), and
   opens a new one with `NN_GRANT_KEY` otherwise (`apt-get` runs the
   configure step in a second `dpkg`). It names the **installed**
   binaries as the running agent's successors by their SHA-256 in the
   package's `/usr/share/northnarrow/MANIFEST.sha256`, stops the agent
   (its set stays attached), moves its pin root aside and starts the new
   agent, which attaches its own set beside the old one, verifies it and
   only then releases the old one. Then the health check, and the
   transaction is committed: the copies and the links go.
3. Only our package's configure hook, as the package's manifest names
   it, may name the successors. The agent reads the scriptlet the package
   manager runs and `install.sh` through one descriptor each, compares
   their SHA-256 with the package's manifest (it lists the `.deb`'s
   `postinst` and the `.rpm`'s `%post` as rpm stores it), and requires
   each shell to hold that same content open (the file it reads from:
   another file put at the path is refused; a rewrite of that same file
   in place is not told apart); the environment the hook sets is
   necessary, never enough. The manifest itself is the package's file on
   disk, root's, and signed by nothing the agent checks (the `.rpm`'s
   signature covers the package file): a root that rewrites it together
   with the scripts and the binaries between the unpack and the configure
   step is not told apart (KNOWN_LIMITATIONS). Another package's scriptlet in the same transaction, or our
   hook as `rpm -vv` runs it (rpm writes `set -x` before it), names no
   successor: refused and signed (`trusted_installer_tree_member_refused`),
   and the upgrade takes the purge path (said; the gap of the purge path).
4. A new agent that fails (its proof, its start or the health check) rolls
   the files back from the copies, by their original inodes; the previous
   agent starts and adopts its own set again, and signs
   `upgrade_rolled_back` (the new agent's window, refused for its
   lost-mapping count, is asked once more, as in §2). The package manager still records the new
   version: the `.deb` is half-configured, the `.rpm` installed with a
   failed `%post`, and its `%posttrans` fails. Until the package is
   installed again, the configure step and the `%posttrans` refuse and say
   so (`/var/lib/northnarrow-upgrade/package-rolled-back`). Retry with
   `NN_GRANT_KEY=… apt-get install --reinstall` / `dnf reinstall`, or
   install the previous package (§6.2).

A running agent of v0.1.1-alpha or older knows no successors: its package
upgrade stops it before the unpack and keeps the gap it had (KNOWN_LIMITATIONS,
"Upgrades that still leave a gap in the LSM hooks"). The upgrade after it
hands over.

**A package upgrade interrupted (lot 2.4c).** The successors a configure
step names live as long as its window, which ends with the package
manager's run: they never outlive it.

- **Who can end the configure step.** Not root from outside its window:
  `kill -9` to it, a write to its scope's `cgroup.kill` and SysRq
  (`/proc/sysrq-trigger`) are refused (`Operation not permitted`; the
  window tree's signal guard since 2.3a, and the SysRq guard). What is
  left is a power loss or a crash, and a process inside the window's own
  tree: under apt or `dpkg -i`, another package's scriptlet of the same
  dpkg run (KNOWN_LIMITATIONS).
- Ended **before the stop**, in the same boot (the unpack, or the
  configure step before the agent's controlled stop): the previous agent
  runs on, enforcing (if it died meanwhile, its set stays pinned at the
  canonical root and the configure step treats it as the case below). The
  package is unconfigured;
  `NN_GRANT_KEY=… dpkg --configure -a` (rpm: install the package again
  with the key, below) hands the hooks over.
- Ended **after the stop** and the move of its pin root, in the same
  boot: the previous agent's set stays attached and enforcing in
  `/sys/fs/bpf/northnarrow-handover`, but no agent runs — no detection, no
  response — and nothing restarts it by itself. **Run the configure step
  again** (`dpkg --configure -a`; rpm: install the package again, with
  the key — without it the old set keeps enforcing alone until the next
  boot). Since lot 2.4d the deb's configure step starts the installed
  agent first: the running set named it
  the agent's successor before the stop, and its start verifies it against
  the pending install manifest (below). The new agent adopts the old set
  and releases it once its own set is attached and proven; then the
  watchdog starts. No key is needed for those two starts. Without the key
  the step then stops (`needs its window`): the agent and the watchdog
  run, the package stays unconfigured. With the key it rewrites the
  install manifest and checks the units' health. If the installed agent
  does not take over, the old set stays enforcing. The step then says `no
  agent can start in this boot`, keeps the original inodes that set
  protects, and fails: **reboot**, then run the configure step (below).
  The same holds when the step was ended between the stop and the move
  (an instant): the set is then still at the canonical root, and nothing
  is started beside it.
- **The power lost** (or a crash, or a reboot): what the next boot starts
  depends on the install manifest. Lost once the configure step rewrote
  it (while the new agent starts, during its health check), the boot
  starts the new agent by itself. Lost before (after the unpack — under
  apt the whole gap between its two `dpkg` runs —, after the stop and the
  move), the boot checks the new binaries against the **pending install
  manifest** (lot 2.4d). The pre-unpack hook writes it beside the
  manifest (`/etc/northnarrow/install-manifest.pending.json`), with the
  digests of the binaries the package brings, and binds it to the
  manifest it supersedes. The boot starts the new agent, protected; its
  `agent_boot` entry says `binary_integrity: verified-pending`, and its
  journal names the step to run; `nn-admin status` lists a
  `binary_integrity` degradation until that step runs. While the
  previous agent runs on through the unpack, the hook hands the pending
  manifest to it (`nn-admin window-pending`): the agent puts its own copy
  in place, protected like the manifest — no process outside a window can
  write, replace or remove it while an agent runs — and if it refuses,
  the hook leaves none (said). The agent never replaces a name it finds
  there: a name the hook could not remove (another name of a protected
  file, such as a hard link to `admin.pub`) is refused, the hook says so,
  and no pending manifest is put in place until the operator removes that
  name in one boot with both units masked. A pending manifest that does not match
  every binary in place, or that names another manifest, is refused: the
  manifest's own verdict stands, and the signed refusal names why. An
  unpack that fails removes it. A pre-unpack hook of an older release
  writes none: that boot refuses the new agent until the configure step
  runs (no agent runs until then). The package stays unconfigured — the
  `.deb` half-configured, the `.rpm` recorded twice (`rpm -q northnarrow`
  lists both versions) — until the configure step runs.

The action with the key, after the boot: `sudo NN_GRANT_KEY=/path/to/admin.key
dpkg --configure -a`, or on the `.rpm` `sudo NN_GRANT_KEY=/path/to/admin.key
rpm -U --replacepkgs --oldpackage northnarrow-<ver>.x86_64.rpm` with the
newer of the two packages (it removes both records). The key is needed
only when an agent runs after the boot. The step drops the links of the
other boot's transaction; it rewrites the install manifest; when no agent
runs and the units are enabled, it starts them and runs the health check
— it fails, naming what is missing, if the agent does not come up. After
a power loss, a crash or a reboot it keeps that transaction's copies of
the previous version (in `/var/lib/northnarrow-upgrade/<transaction>/backup`)
until a configure step passes; a configure step that ended after the stop
and was run again in the same boot (`no agent can start in this boot`)
has removed them already, and the way back is then the previous package
(§6.2). With an agent running it goes on as a plain configure step in
its window (a controlled restart of the agent). A later release lets the watchdog
restart the agent on its own after a configure step ended after the stop,
with no step run again.

### 6.1 Verify a package before installing it

The package's maintainer scripts run as root as soon as the package
manager unpacks it, so its origin is checked before the package command
(external audit DEP-008). Nothing inside the package can do it: a swapped
package brings its own scripts.

**`.rpm` (RHEL, AlmaLinux).** The release `.rpm` carries an RPM signature
made in the release workflow, on a `v*` tag only, with the key whose
public half is committed at `deploy/release/RPM-GPG-KEY-northnarrow.asc`
(also attached to each release): `NorthNarrow RPM signing`, RSA 4096,
signing only, created 2026-10-17, expires 2028-10-16, fingerprint

```
BBBB EB6F 5566 A1CE 99AE  8379 C66A E018 C172 7C8D
```

Import that key once, from the repository at the release tag, and compare
its fingerprint with the one above (the same is in the README); then let
rpm or dnf check every package:

```sh
curl -fsSLo RPM-GPG-KEY-northnarrow.asc \
  https://raw.githubusercontent.com/northnarrow/northnarrow-new/v<ver>/deploy/release/RPM-GPG-KEY-northnarrow.asc
gpg --show-keys RPM-GPG-KEY-northnarrow.asc         # compare the fingerprint
sudo rpm --import RPM-GPG-KEY-northnarrow.asc
rpm -K northnarrow-<ver>-<rel>.x86_64.rpm           # must print: digests signatures OK
sudo dnf install --setopt=localpkg_gpgcheck=1 ./northnarrow-<ver>-<rel>.x86_64.rpm
```

`rpm -K` prints `digests OK` (no `signatures`) for an unsigned package
and `NOT OK` for a package signed by another key or altered after
signing; dnf with `localpkg_gpgcheck=1`, or a repository with
`gpgcheck=1`, refuses both. `rpm -U` on its own refuses them only with
`%_pkgverify_level signature`. The tag-bound attestation (section 5)
verifies the signed `.rpm` as well.

**`.deb` (Debian, Ubuntu).** dpkg and apt do not check a signature on a
single package file; apt authenticates the signed metadata of a
repository, and NorthNarrow has no apt repository yet. Verify the
attestation, bound to a release tag, before `dpkg -i` or `apt-get
install ./…`:

```sh
gh attestation verify northnarrow_<ver>-<rel>_amd64.deb --repo northnarrow/northnarrow-new \
  --cert-identity-regex '^https://github\.com/northnarrow/northnarrow-new/\.github/workflows/release\.yml@refs/tags/v' \
  --deny-self-hosted-runners
```

A package copied through an internal mirror or a configuration-management
cache is checked the same way on the host that installs it, or the mirror
re-serves it from a repository signed with a key the hosts trust.

### 6.2 What each package manager can roll back (lab PR 220)

`install.sh --upgrade` rolls back on its own (§2): it keeps the copies. A
package manager owns the files of a package upgrade; since lot 2.4c the
package's scripts keep copies too, when the running agent knows the
handover (§6, "A package upgrade with no gap"), and put the previous
files back when the new agent fails — the package manager still records
the new version. What each one does when a NorthNarrow upgrade fails:

| Failure | dpkg / apt (`.deb`) | rpm / dnf (`.rpm`) |
|---|---|---|
| No usable `NN_GRANT_KEY` (the pre-unpack hook cannot stop the agent) | refused before any file changes; the previous version keeps running | the same (`%pre` fails, the package is not installed) |
| The unpack fails (a file conflict, a full disk) | dpkg restores the previous files itself and its abort hooks start the stopped units again, failing loudly if one does not come back (DEP-010) | no rollback: check the units yourself (`systemctl is-active northnarrow-agent northnarrow-watchdog`) |
| The new units do not pass the health check, from a running agent that knows the handover (lot 2.4c, §6) | **restored by the configure step**: the previous files back from the copies, the previous agent running and protected, `upgrade_rolled_back` signed; the `postinst` fails and the package is half-configured | **restored by `%post`** the same way; rpm records the new package, `%post` and `%posttrans` fail |
| The same, from v0.1.1-alpha or older (the pre-unpack hook stopped the agent) | **not restored**: the new files stay, the `postinst` fails, the package is half-configured; the units are as the failed start left them | **not restored**: the new package stays installed, the `%posttrans` fails |
| Putting the previous version back | `sudo NN_GRANT_KEY=<key> dpkg -i northnarrow_<previous>_amd64.deb` (or `sudo NN_GRANT_KEY=<key> apt-get install northnarrow=<previous>` from a repository that has it) | `sudo NN_GRANT_KEY=<key> rpm -Uvh --oldpackage northnarrow-<previous>.x86_64.rpm`, or `dnf history undo` / `dnf downgrade northnarrow` when the previous package is still in a repository or dnf's cache |

Keep the previous release's package until the upgraded host has passed its
health check. The previous version's own scripts stop the failed one through
its window (the same key), so a downgrade is an upgrade in the other
direction. Where a host must roll back on its own, install it from the
release tarball (`install.sh`, §1) and upgrade it with `install.sh
--upgrade` (§2).
