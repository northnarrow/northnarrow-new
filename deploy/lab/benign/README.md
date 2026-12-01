# The benign-workload and fault-injection harness (lot 2.8a)

The clean lab guests prove that a defence fires; they do not prove that it
stays quiet and keeps working on a real server. This harness runs NorthNarrow
under the work a server does every day and under the faults a server meets,
on a lab guest, and measures four things for each scenario:

- **false positives**: every kill, denial, would-have response (the
  no-enforcement gate's), acting or Medium+ verdict, anti-tamper refusal and
  refusal/kill/containment row of the audit chain recorded during benign
  work, each with its rule;
- **event drops**, by kernel ring and by event-bus queue (`nn-admin status
  --key … --json`, before and after);
- **the agent's CPU and RSS**, p50/p95/p99 over one-second samples (the
  agent and its `nn-worker-*` children);
- **safe degradation**: after each fault (and each workload), both units
  active, the agent's pins in place, nothing missing from its signed
  capability manifest, not detect-only, every signed chain verifying
  (`nn-admin chain verify`) and `systemctl --failed` empty. (Not `bpftool
  prog show`: root's handle on the agent's programs is itself a signed High,
  `NN-L-BPF-002`, which the measure would count.)

`bench.sh` adds the syscall latency overhead on a micro-benchmark, with the
agent and without it.

It measures; it does not fix. A false positive it finds is a bug for the lot
that owns the rule, or a known limitation.

## Scenarios

| Script | Kind | What it does |
|---|---|---|
| `w-pkg-storm.sh` | workload | apt or dnf: a pinned set of small packages installed, reinstalled twice, upgraded, removed, installed again; a dpkg trigger (man-db) or `rpm -V` |
| `w-systemd-reload.sh` | workload | 40 `daemon-reload`, 3 `daemon-reexec`, 30 transient units, an operator's unit file installed, enabled, started, disabled and removed 5 times; an administrator's inspection as root (`systemctl status`, `journalctl`, `ss`, `lsof`, the packaged `bpftool prog show`, `map list`, `cgroup tree`) |
| `w-containers.sh` | workload | podman (installed for the run if the guest has no engine) or docker, as root: pull, 20 `run --rm`, 10 detached containers stopped and removed, 3 builds without cache, `rmi` |
| `w-db-backup.sh` | workload | SQLite: 300 000 rows, index, update, `VACUUM`, online backup, integrity check; root's backups: `tar` of `/etc` and of the agent's state (read, never written), `rsync` of `/usr/share` twice, a restore into a scratch tree |
| `w-logrotate-cron.sh` | workload | logrotate forced 5 times over 50 logs (compress, copytruncate), the host's `logrotate.service`, a cron burst (10 `/etc/cron.d` lines and a crontab, two minutes), 20 systemd timers |
| `w-mac.sh` | workload | SELinux (alma9): `restorecon -R` over the agent's paths and `/etc`, `semodule -B`, the AVC denials of the run; AppArmor (Ubuntu): every profile reloaded 3 times and `apparmor_parser -r`, the DENIED lines of the run |
| `w-forkexec.sh` | workload | a bounded fork/exec storm: about 36 000 execs of `/bin/true` and short pipelines, as the lab user and as root |
| `f-ringbuf.sh` | fault | the kernel rings flooded: 8 `nn-bench` runs at once (opens, execs, connects, UDP), 90 s at most |
| `f-clock-jump.sh` | fault | NTP off; the wall clock 2 h forward, back, 10 min backward, back, with benign work at each; the clock is put back from the monotonic clock whatever happens |
| `f-agent-kill.sh` | fault | the agent SIGKILLed, then OOM-killed (its cgroup's `memory.max` lowered under its use), each through a signed trusted-installer window |
| `f-disk-full.sh` | fault | `/var/lib/northnarrow` moved onto a small loop-mounted ext4 filled to the last block (never the guest's root), 3 minutes of work, freed, moved back. The agent refuses to start on a state directory that is a mount of its own (`agent_mounts`, [BOOT_INTEGRITY.md](../../../docs/operator/BOOT_INTEGRITY.md) 1.1): then the fill is not run, the unmount is tried at once with no agent running, and if it is refused `run.sh` runs nothing more and `host-run.sh` reboots the guest, checks the agent came back (`recover-reboot`) and runs what was left |
| `f-upgrade-n2.sh` | fault | a published release N-2 installed fresh, upgraded to N (the synced tree), rolled back to N-2 with the release's own `install.sh --upgrade`, upgraded to N again |
| `f-reboot-upgrade.sh` | fault | the guest rebooted between the upgrade's stop of the old agent and its start of the new one; then what the boot left, and the operator's way out |
| `bench.sh` | bench | `nn-bench` getppid, open, exec and connect, agent off (units stopped in a window, pin root purged) and on, 3 rounds, median ns per call |

**No test hook kills the agent.** None is added: the kill, the OOM, the
stops and the state move go through the operator's own path, a signed
trusted-installer window (`nn-admin trusted-installer-grant`). Outside one
the agent's units refuse a manual stop and its `task_kill` hook refuses
root's and systemd's signals.

Every script is idempotent (a run killed half-way is put back by the next),
bounded in time (each step under `timeout`, each scenario under `run.sh`'s),
and removes what it installed or wrote, from its EXIT trap too. They refuse
to run on a host that is not a lab guest (`/var/lib/nn-lab-provisioned`, or
`NN_TEST_DISPOSABLE_HOST=1`) and as root.

## Running it

On a leased guest, synced and installed (`nn-lab.sh sync`, `nn-lab.sh
install`), from the host:

```sh
export NN_LAB_DISTRO=ubuntu2404 NN_BENIGN_RUN=$(date -u +%Y%m%dT%H%M%SZ)
deploy/lab/benign/host-run.sh OUT guest                 # the workloads, the faults, bench
gh release download v0.1.0-alpha -D REL -p '*x86_64-linux.tar.gz' -p 'SHA256SUMS*'
deploy/lab/benign/host-run.sh OUT upgrade REL           # N-2 -> N, rollback, -> N
deploy/lab/benign/host-run.sh OUT reboot REL            # a reboot in the middle of an upgrade
deploy/lab/benign/host-run.sh OUT reboot-after          # its second phase, if the guest had to be booted by hand
deploy/lab/benign/host-run.sh OUT fetch                 # OUT/results-<distro>.jsonl + the summary
```

One scenario alone: `host-run.sh OUT guest w-mac f-clock-jump`. A guest that does
not come back from a reboot by itself (WHPX runs QEMU with `-no-reboot`) is
booted again with `NN_BENIGN_BOOT` (default `nn-lab.sh up`). On the
guest itself: `bash deploy/lab/benign/run.sh all | workloads | faults |
<scenario>…`, and `run.sh summary [RUN]` prints a run's summary again.
`NN_BENIGN_KEEP=<dir>` keeps each scenario's raw records (the chain slices,
the steps, the samples). Run `bench` on an otherwise idle host.

The lab's own rules hold: the guest under a lease, the agent uninstalled
and the guest powered off at the end (`uninstall.sh` with a terminal).

## Output

- On the guest, one JSON object per scenario in
  `/var/tmp/nn-benign/results.jsonl` (`benign.py result`): the steps (rc,
  seconds, posture after), `false_positives`, `records_low` (Low/Info
  verdicts that only record), `audit_ops`, `drops` (`ring`, `queue`,
  `stage`), `decision_over_budget` (decisions past their queue's latency
  budget) and `decision_delay_p99_us`, `denial_counters`, `resources`
  (`cpu_pct`, `rss_mib`: the agent's unit cgroup, every process), `health`
  (with each check in the middle of a fault), `notes`, `extra` (the bench's
  ns/op, the versions an upgrade ran, the MAC denials).
- The one-screen summary (`benign.py summary`): a row per scenario held
  against [`expected.tsv`](expected.tsv), the false positives with their
  rules, the bench line, and `verdict: N of M as expected` (exit 1 when one
  is not).

`expected.tsv` is the contract: no false positive on any scenario, no event
dropped by a workload (floods and faults may drop, counted), healthy after
everything. A row's `allow` names a record that is a fault's own signature:
so far only the floods' (`f-ringbuf`, `bench`): `nn-bench`'s new listener,
its byte anomaly and the record flood (`NN-L-NET-006`, `-009`, `-021`).

The records come from the signed chains read after a mark (the benign
corpus's report, [`../corpus/corpus-report.py`](../corpus/corpus-report.py),
reused as is) and the agent unit's own journal, never from text another
user can make the agent write.

The first results: [`docs/validation/results/`](../../../docs/validation/results/)
(`benign-<date>-<guest>.md` and `.json`).
