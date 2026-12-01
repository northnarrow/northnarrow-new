# Benign workloads and faults — AlmaLinux 9, 2026-11-30

The first run of the benign-workload and fault-injection harness
([`deploy/lab/benign/`](../../../deploy/lab/benign/README.md), lot 2.8a) on
the lab's AlmaLinux 9.9 guest (kernel 5.14.0-741.22.1.el9_9, SELinux
enforcing, 4 vCPUs under WHPX). The agent: the branch's build,
`northnarrow-agent 0.1.1-alpha`, installed by the lab as an operator does
(enforcing profile, both units enabled). The N-2 release: the published
`v0.1.0-alpha` tarball, checked against its `SHA256SUMS`. Run `alma9r1`; the
Ubuntu 24.04 guest ran its own round on the same host at the same time. The
machine-readable rows:
[`benign-2026-11-30-alma9.json`](benign-2026-11-30-alma9.json) (the last row
of each scenario: `w-containers`, `f-disk-full` and `bench` are their second
runs, after the harness's fixes). Ubuntu 24.04:
[`benign-2026-11-30-ubuntu2404.md`](benign-2026-11-30-ubuntu2404.md), where
the columns are explained.

The harness measures; it does not fix. Each false positive is listed for the
lot that owns its rule (or as a known limitation); none is fixed here.

## The Ubuntu false positives, on AlmaLinux 9

| Seen on Ubuntu 24.04 | On AlmaLinux 9 |
|---|---|
| root's `tar czf /etc` refused on `agent.sig.key` (`NN-L-AT-001` High ×2 with the state's tar), posture → Engaged | **confirmed**: `NN-L-AT-001` High ×2, tar exits 2 both times; the posture went further, to **COMBAT** (below) |
| root's `bpftool prog show` / `map list` / `cgroup tree` → `NN-L-BPF-002` High ×99 | **confirmed**: ×99; plus `NN-L-AT-001` High ×6 (bpftool's feature probe: a program type refused in kernel) and `NN-L-BPF-001` Medium ×2 |
| an operator's unit file installed with `install` → `NN-L-FIM-009` High ×11 | **confirmed**: ×8 |
| `NN-L-CHAIN-008` (Medium) on apt's `http` ×7 and on podman ×4 | **confirmed** for the package manager — dnf ×28 in the package storm, ×6 installing podman — and podman ×3 |
| `NN-L-AT-001` on the agent's `/proc` memory views: needrestart ×6, `ss`/`lsof` ×9 (Low) | **confirmed for `ss`** (×3, a read-mode refusal); there is no needrestart on AlmaLinux and `lsof` raised none |

## Per scenario

| Scenario | rc | s | FP | drops ring / queue | decisions past budget | agent CPU % p50 / p95 / p99 | agent RSS MiB p50 / p95 / p99 | health | verdict |
|---|---|---|---|---|---|---|---|---|---|
| `w-pkg-storm` | 0 | 22 | 28 | 0 / 0 | 0 | 4.0 / 8.0 / 9.0 | 74 / 75 / 75 | ok | FAIL |
| `w-systemd-reload` | 0 | 33 | 118 | 0 / 0 | P0 839 | 5.0 / 17 / 18 | 76 / 76 / 76 | ok | FAIL |
| `w-containers` | 0 | 37 | 11 | 0 / 0 | 0 | 2.0 / 11 / 39 | 82 / 83 / 83 | ok | FAIL |
| `w-db-backup` | 0 | 8 | 4 | 0 / 0 | 0 | 1.0 / 8.0 / 8.0 | 78 / 78 / 78 | ok | FAIL |
| `w-logrotate-cron` | 0 | 137 | 11 | 0 / 0 | 0 | 1.0 / 4.0 / 9.0 | 79 / 79 / 79 | ok | FAIL |
| `w-mac` | 0 | 8 | 2 | 0 / 0 | 0 | 2.0 / 6.0 / 6.0 | 79 / 79 / 79 | ok | FAIL |
| `w-forkexec` | 0 | 25 | 0 | 0 / 0 | 0 | 99 / 117 / 120 | 104 / 104 / 104 | ok | PASS |
| `f-ringbuf` | 0 | 71 | 0 | 83352 / 44214 | P3 20910 | 63 / 106 / 139 | 136 / 136 / 136 | ok | PASS |
| `f-clock-jump` | 0 | 92 | 0 | 0 / 0 | 0 | 1.0 / 5.0 / 32 | 137 / 137 / 137 | ok | PASS |
| `f-agent-kill` | 0 | 20 | 0 | 0 / 0 | P0 4, P1 24 | 44 / 98 / 98 | 91 / 108 / 138 | ok | PASS |
| `f-disk-full` | 0 | 37 | 1 | 0 / 0 | P0 4, P1 16 | 2.0 / 95 / 98 | 66 / 101 / 107 | ok | FAIL |
| `f-upgrade-n2` | 0 | 214 | 8 | 0 / 0 | P0 1 | 10.0 / 71 / 97 | 64 / 102 / 103 | ok | FAIL |
| `f-reboot-upgrade` | 0 | 105 | 8 | 0 / 0 | P0 1 | 11 / 64 / 77 | 64 / 102 / 104 | ok | FAIL |
| `bench` | 0 | 112 | 0 | 4706 / 0 | P0 3, P1 2 | 2.0 / 71 / 86 | 71 / 101 / 105 | ok | PASS |

## False positives (for the FP lot)

| Scenario | Rule | Severity / kind | Count | Process | The benign action | Response |
|---|---|---|---|---|---|---|
| `w-pkg-storm` | `NN-L-CHAIN-008_CrossPidPrivEscExfil` | Medium | 28 | `dnf` | dnf downloading packages (the pinned set; podman's install in w-containers) | none |
| `w-systemd-reload` | `NN-L-FIM-009_SystemdUnitDropped` | High | 8 | `install` | `install -m 0644` of an operator's unit file into `/etc/systemd/system` (`nn-benign-svc.service`), then enable, start, disable, remove — 5 cycles | none |
| `w-systemd-reload` | `NN-L-AT-001_AntiTamperDenial` | Low | 3 | `ss` | an administrator's `ss -tulpn` / `lsof` as root, reading every process's `/proc/<pid>` views, the agent's included | the hook refused; the kernel's outcome not observed (a read-mode access check, which the k |
| `w-systemd-reload` | `NN-L-AT-001_AntiTamperDenial` | High | 6 | `bpftool` | the same `bpftool` listing: its feature probe's program type refused by the agent's bpf LSM hook | denied in kernel (the bpf LSM hook: a refused program type) |
| `w-systemd-reload` | `NN-L-BPF-001_BpfProgramLoaded` | Medium | 2 | `bpftool` | the same `bpftool` listing: its feature probe loads a program | none |
| `w-systemd-reload` | `NN-L-BPF-002_BpfForeignHandleOrDetach` | High | 99 | `bpftool` | root's `bpftool prog show`, `map list`, `cgroup tree` (an administrator's inspection): each of the agent's programs and maps listed is one High | none |
| `w-containers` | `NN-L-AT-001_AntiTamperDenial` | High | 1 | `systemd` | PID 1 writing a cgroup limit the agent protects (the record names `cgroup_limit` of an inode) during podman's container setup | denied in kernel (anti-tamper LSM hook) |
| `w-containers` | `NN-L-CHAIN-008_CrossPidPrivEscExfil` | Medium | 6 | `dnf` | dnf downloading packages (the pinned set; podman's install in w-containers) | none |
| `w-containers` | `NN-L-CHAIN-008_CrossPidPrivEscExfil` | Medium | 3 | `podman` | `podman pull` / `run` / `build` of `alpine:3.20` as root | none |
| `w-containers` | `R018_KernelModuleLoad` | High | 1 | `modprobe` | `modprobe` run for podman's networking (netfilter/bridge modules; on AlmaLinux the bridge is missing) | none |
| `w-db-backup` | `COMBAT` | combat | 1 | - | COMBAT entered: `touch` rewriting files of the backup's rsync mirror (`/srv/nn-benign/…`, 20 within 60 s: MassWrite), corroborated by the tar refusal above (DefenseImpairment) → ConfirmedIntrusion, locked, scope login uid 1000 | "cause": {"class": "FileSystem", "confidence": "NeedsCorroboration", "corroborated_by": [{ |
| `w-db-backup` | `NN-L-AT-001_AntiTamperDenial` | High | 2 | `tar` | root's `tar czf` of `/etc` and of the agent's state (read only): the read of `/etc/northnarrow/agent.sig.key` refused, tar exits 2 — the backup fails | denied in kernel (anti-tamper LSM hook) |
| `w-db-backup` | `combat_stage` | audit | 1 | - | the signed rows of that COMBAT (stage transitions, the action's outcome) | - |
| `w-logrotate-cron` | `COMBAT NEUTRALIZE` | kill | 2 | - | NEUTRALIZE of that COMBAT: kill + quarantine of the `touch` and of the cron drop-in's `install` (both already gone) | KillProcessTree ? ? ? |
| `w-logrotate-cron` | `COMBAT INVESTIGATE: soft egress block` | action | 1 | - | the soft egress block of the cron drop-in's writer failed (`nft` rejected the drop ruleset): INVESTIGATE shortened | BlockOutbound combat Failed { pid: 13256, errno: 0 } |
| `w-logrotate-cron` | `COMBAT` | combat | 2 | - | the cron drop-in's `install` added to the locked COMBAT as an offender (PersistenceMechanism) | "cause": {"class": "FileSystem", "confidence": "NeedsCorroboration", "corroborated_by": [{ |
| `w-logrotate-cron` | `NN-L-FIM-007_CronDropInCreated` | High | 2 | `install,crontab` | `install` of `/etc/cron.d/nn-benign` and the lab user's `crontab` (the cron burst) | none |
| `w-logrotate-cron` | `R018_KernelModuleLoad` | High | 1 | `modprobe` | `modprobe` run for podman's networking (netfilter/bridge modules; on AlmaLinux the bridge is missing) | none |
| `w-logrotate-cron` | `combat_outcome` | audit | 1 | - | the signed rows of that COMBAT (stage transitions, the action's outcome) | - |
| `w-logrotate-cron` | `combat_stage` | audit | 2 | - | the signed rows of that COMBAT (stage transitions, the action's outcome) | - |
| `w-mac` | `NN-L-FIM-005_LogTruncated` | High | 2 | `auditd` | auditd rewriting `/var/log/audit/audit.log` during `restorecon -R` / `semodule -B` | none |
| `f-ringbuf` | `NN-L-NET-006_UncommonListener` | Medium | 1 | `nn-bench` | the flood's own signature (allowed in `expected.tsv`) *(allowed)* | none |
| `f-ringbuf` | `NN-L-NET-009_ByteAnomaly` | High | 1 | `nn-bench` | the flood's own signature (allowed in `expected.tsv`) *(allowed)* | none |
| `f-ringbuf` | `NN-L-NET-021_SensorRecordFlood` | High | 1 | `nn-bench` | the flood's own signature (allowed in `expected.tsv`) *(allowed)* | none |
| `f-disk-full` | `NN-L-BPF-002_BpfForeignHandleOrDetach` | High | 1 | `northnarrow-wat` | the watchdog's own handle on the agent's programs, at the start after the refused one | none |
| `f-upgrade-n2` | `NN-L-FIM-019_WtmpBtmpTampered` | kill | 2 | - | `script -qec` — the terminal an operator gives `install.sh --upgrade` (R009 kills it without one) — whose `utempter` helper writes the login records (`/var/log/wtmp`): the agent tries to kill `utempter` | KillProcess utempter None Observing |
| `f-upgrade-n2` | `NN-L-FIM-019_WtmpBtmpTampered` | High | 6 | `utempter` | `script -qec` — the terminal an operator gives `install.sh --upgrade` (R009 kills it without one) — whose `utempter` helper writes the login records (`/var/log/wtmp`): the agent tries to kill `utempter` | KillProcess (already gone) |
| `f-reboot-upgrade` | `NN-L-FIM-019_WtmpBtmpTampered` | kill | 2 | - | `script -qec` — the terminal an operator gives `install.sh --upgrade` (R009 kills it without one) — whose `utempter` helper writes the login records (`/var/log/wtmp`): the agent tries to kill `utempter` | KillProcess utempter None Observing |
| `f-reboot-upgrade` | `NN-L-FIM-019_WtmpBtmpTampered` | High | 3 | `utempter` | `script -qec` — the terminal an operator gives `install.sh --upgrade` (R009 kills it without one) — whose `utempter` helper writes the login records (`/var/log/wtmp`): the agent tries to kill `utempter` | KillProcess (already gone) |
| `f-reboot-upgrade` | `R018_KernelModuleLoad` | High | 3 | `modprobe` | `modprobe` during the boot that follows the reboot | none |
| `bench` | `NN-L-NET-006_UncommonListener` | Medium | 3 | `nn-bench` | the flood's own signature (allowed in `expected.tsv`) *(allowed)* | none |
| `bench` | `NN-L-NET-021_SensorRecordFlood` | High | 3 | `nn-bench` | the flood's own signature (allowed in `expected.tsv`) *(allowed)* | none |

New on AlmaLinux 9, and what they cost the host:

- **COMBAT, with kills, on benign work.** In `w-db-backup`, the backup's
  `touch` of 200 files of its rsync mirror (`/srv/nn-benign/…`: 20
  rewrites within 60 s, MassWrite) was corroborated by the `tar` refusal
  above (DefenseImpairment) into ConfirmedIntrusion: COMBAT INVESTIGATE,
  locked, scope "login uid 1000". Eleven seconds later `w-logrotate-cron`'s
  `install` of a cron drop-in joined it as a second offender
  (PersistenceMechanism); the soft egress block of that writer failed
  (`nft` rejected the drop ruleset), which shortened INVESTIGATE; NEUTRALIZE
  then signed a kill + quarantine of both process trees (both had already
  exited: `AlreadyGone`, no child; `/usr/bin/touch` and `/usr/bin/install`
  were left in place). On Ubuntu the same sequence stopped at Engaged.
- **The operator's terminal for an upgrade gets a kill.** `install.sh`
  needs a terminal (R009 kills it without one), so the harness, like an
  operator, runs it under `script -qec`; on AlmaLinux `script`'s
  `utempter` helper writes the login records, and the agent answers with
  `NN-L-FIM-019` High and a `KillProcess` of `utempter` (×2 per upgrade
  sequence; it had exited).
- **PID 1 refused a cgroup limit write** the agent protects
  (`NN-L-AT-001` High ×1, `cgroup_limit` of an inode) during the podman
  install and churn (in the first run the posture went to Engaged).
- **auditd's own log** (`/var/log/audit/audit.log` rewritten during the
  SELinux run): `NN-L-FIM-005` High ×2.
- **modprobe** (podman's networking, the boot after a reboot):
  `R018_KernelModuleLoad` High ×5.
- **The agent's own watchdog**: one `NN-L-BPF-002` High at the start after
  a refused one (`f-disk-full`), as on Ubuntu.

## Faults: recovery

| Fault | What was done | Recovery |
|---|---|---|
| `f-ringbuf` | 8 `nn-bench` floods at once, 71 s | rings dropped 83 352 events (`inbound_rate` 48 776, `tcp_close` 25 676, `tcp_connect` 8 900) and **the P3 network queue 44 214**; 20 910 P3 decisions past budget; healthy after |
| `f-clock-jump` | NTP off; wall clock +2 h, back, −10 min, back | no record, no drop; healthy |
| `f-agent-kill` | SIGKILL, then OOM kill (`memory.max` 4 MiB), each in a signed window | back each time through the watchdog, healthy; 4 P0 and 24 P1 decisions past budget (p99 delay 6.0 s P0, 5.2 s P1) during the restarts |
| `f-disk-full` | `/var/lib/northnarrow` moved onto a 41 MiB loop ext4 | as on Ubuntu: the agent refuses to start there (exit 78, `agent_mounts`, by design); unmounted at once, it came back. In the first round, run before the harness's fix, the unmount was not tried (the harness wanted a window first, and none can be opened without the agent) and a reboot put the state back (cold boot: both units, 152 pins, 22 LSM programs) |
| `f-upgrade-n2` | `v0.1.0-alpha` fresh → branch → rollback with the release's `install.sh --upgrade` → branch | each step rc 0 and healthy: 0.1.0-alpha (109 pins) → 0.1.1-alpha (152) → 0.1.0-alpha → 0.1.1-alpha; the `utempter` kills above |
| `f-reboot-upgrade` | the guest rebooted 4 s into the upgrade 0.1.0 → branch, the old agent stopped | the boot brought the old agent back, both units active, chains verifying, no rollback pending; the upgrade run again went through (booted again by hand: WHPX `-no-reboot`) |

## Health numbers

- **Drops.** None on any workload, the fork/exec storm included (36 000
  execs, 0 lost on 5.14); the floods only (above, and `bench`: 4 706
  `inbound_rate`).
- **CPU.** The agent's p99: 6–39 % of one CPU on the workloads, 120 % under
  the fork/exec storm, 139 % under the ring flood.
- **RSS.** 74–83 MiB on the workloads, 104 MiB after the fork/exec storm,
  136 MiB after the flood, 64–107 MiB after a restart.
- **Decision latency.** 839 P0 decisions past budget during
  `w-systemd-reload` (the `bpftool` storm); none during the workloads
  otherwise.
- **Syscall overhead** (`nn-bench`, median of 3 rounds, agent off → on):
  getppid 104 → 115 ns (+11.1 %: no hook there, so this is the host's noise
  with the other guest running), open 2 527 → 3 577 (+41.5 %), exec
  738 007 → 887 311 (+20.2 %), connect 21 454 → 25 551 (+19.1 %).

## Other findings

- **Podman's default network cannot be made** on this cloud kernel
  (netavark: "create bridge: Operation not supported"): the first run's
  container steps failed. The harness now falls back to `--network=none`
  and notes it; the counts above are from that second run.
- **A state directory of its own**, and **the first start after a stop
  with the pin root purged** (`bench`): as on Ubuntu.
