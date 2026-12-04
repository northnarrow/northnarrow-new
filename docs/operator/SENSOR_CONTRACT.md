# The sensor contract and the capability manifest

*Wave 4 restructure, R13 (lab PR 271; plan §3.6, report 06 INI-09 and
R4-01, EXP-37). Code: `crates/nn-core/src/contract/` (the types, the class
contracts, the manifest's portable half), `crates/nn-linux/src/sensors/contract.rs`
(the Linux values: `SOURCES`), `agent/src/boot/manifest.rs` (the signed
manifest and its revisions). Related: `BOOT_INTEGRITY.md` (the boot's
phases, the trust level, the manifest's older fields), `HEARTBEAT.md` (the
verifier off the host), [the event bus](https://github.com/northnarrow/northnarrow-new/blob/main/docs/architecture/EVENT_BUS.md)
(the classes, the queues, the loss stages).*

## 1. What the contract is

Every event the agent judges comes from a **source** of its event bus — a
ring's pump or a drain. For each source the contract declares:

- **where its events come from** — its attach point, and each fallback it
  can take, with when and what the fallback costs;
- **the synchronous verdict** — what decides on an event *before* the
  operation it reports completes: nothing (the event reports what
  happened), a **kernel deny** on a hook, or a **user-space deadline** (the
  operation held until it is judged); and the verdict an operator's opt-in
  adds;
- **the failure semantics** — what a failure of the source means:
  **fail-open** (the operations go on unchecked), **fail-closed** (they are
  refused, or the agent does not run without it), **blind** (nothing of it
  is seen until it is back) — and what the agent does then;
- **the kernel's budgets** that hold its records back before its ring, and
  the counter that counts what they hold (stage 2);
- **the truncations** — each field its records cut, with the bytes kept and
  how a reader knows (a flag, or nothing);
- **its loss counters** — the `RING_DROPS` slots of its rings (stage 1),
  its budgets (stage 2), the decoder (stage 3) and, for each class of its
  events, the bus's queue (stage 4) and the decision's delay (stage 5).

Each **class** of events (tamper, process, file, network, health) has the
contract its sources make, with the bus's own terms: its queue, the
queue's capacity, what a full queue does, the decision's budget.

The contract is code, not this page: a test fails when a kind of event or a
class has no source in it, when the code starts a pump or a drain, or notes
an attach point, that the contract does not name, when a truncation is not
the wire's bound or a budget not the eBPF program's constant. This page is
held to it too (a test reads it for every source and class).

## 2. The classes

| Class | Queue | When the queue is full | Decision's budget | Sources | Strongest verdict | Worst failure | Loss stages |
|---|---|---|---|---|---|---|---|
| tamper | P0, 1,024 events | the source waits 50 ms, then the event is dropped (counted and signed); the rare tamper events wait for room | 100 ms | `fs_protect`, `module_load`, `io_uring` (its `SensorFlood`), `bpf_syscall`, `exploit_guard`, `open_sensor` (its `DefenderSignal`), `net_drain`, `net_inbound`, `dns_answer`, `tls_hello` (their `SensorFlood`) | kernel deny (the deny hooks) | blind | 1, 2, 3, 4, 5 |
| process | P1, 4,096 events | waits 10 ms, then dropped and counted | 250 ms | `process_spawn`, `exec_check`, `io_uring` | none (opt-in: the exec quarantine's deadline, the exec policy's deny) | blind | 1, 2, 3, 4, 5 |
| file | P2, 8,192 events | a new `FileOpen` dropped and counted; every other file event waits | 1 s | `file_open`, `open_sensor`, `fim_drain` | none | blind | 1, 2, 3, 4, 5 |
| network | P3, 8,192 events | the new event dropped and counted | 500 ms | `tcp_connect`, `dns_query`, `net_drain`, `net_inbound`, `dns_answer`, `tls_hello` (lot 275) | none (opt-in: the connect deny) | blind | 1, 2, 3, 4, 5 |
| health | P0's | — | — | none yet | — | — | — |

The health class has no event yet: the sensors' health is the capability
manifest's (below), the sensor self-test's (lot 280c, §5a: every round, each
source's own event or, for three, a check of its attach; a miss signed at
once, two in a row an alert) and the heartbeat's.

## 3. The sources

| Source | Events | Attach point; fallbacks | Synchronous verdict | Failure | Kernel budget (counter) | Truncations | Rings |
|---|---|---|---|---|---|---|---|
| `process_spawn` | ProcessSpawn | `tracepoint:sched/sched_process_exec`; without its standard-stream probes when the verifier refuses them (R020 off) | none; opt-in: the exec quarantine holds the process up to 2,000 ms (100 to 10,000) until its exec is judged | blind: its attach failing refuses the start; its pump ending stops the agent within 5 s | — | argv 511 B (`ARGV`), filename 255 B (`FILENAME`), exe path 31 B per component (`DEEP`), comm 15 B | `exec` |
| `file_open` | FileOpen | `tracepoint:syscalls/sys_enter_openat` — attached at every start, inert while `open_sensor` runs: its fallback; lot 324: where the boot's every-CPU self-test does not see it run on every online CPU, `raw_tp:sys_enter (openat, user memory)` (§5c) | none | blind | — | filename 255 B (read from the caller's memory, not marked), comm 15 B | `file_open` |
| `exec_check` | ExecCheck | `lsm:bprm_check_security`; `tracepoint:syscalls/sys_enter_execve` with `--exec-sensor tracepoint`, a `linux_binprm` offset missing, the LSM program refused, or `bpf` not in the active LSM list (the path read from the caller's memory, no executable identity, no exec guards); lot 324: that tracepoint not seen on every online CPU by the boot's self-test, `raw_tp:sys_enter (execve, user memory)` (§5c) | none; opt-in: the exec policy refuses with `EACCES` | blind | — | filename 255 B, exe path 31 B per component, comm 15 B | `exec_check` |
| `tcp_connect` | TcpConnect, NetFlow | `kprobe:tcp_v4_connect+tcp_v6_connect` | none; opt-in (`--net-connect-deny`): `socket_connect` refuses a blocklisted destination | blind; the opt-in deny lets a connect through when it cannot read the destination, uncounted | — | comm 15 B | `tcp_connect` |
| `dns_query` | DnsQuery, DnsFlood | `kprobe:udp_send_skb+udp_v6_send_skb` (and `dns_nss`, a uprobe on `libnss_resolve`); `kprobe:udp_sendmsg` with `--dns-sensor sendmsg` or without what the socket-buffer programs need (the name read from the sender's memory, IPv4 only) | none | blind | 64 queries at once then 128 a second per process, 2,048 then 1,024 per user (`dns_rate`) | query 288 B wire form (`qname_partial`, `NONLINEAR`), 252 B on the fallback, comm 15 B | `dns` |
| `fs_protect` | FsProtectDenial, WindowRecord (lot 2.3a: the trusted-installer window per process tree's own ring — an outsider refused, a member evicted, the kernel's close) | `lsm:` the 22 deny hooks (lot 273b: `file_permission`, the write deny, the seventeenth; lot 273c: `task_setrlimit`, `task_setscheduler`, `task_setnice`, `task_setioprio`, another process's limits and priorities of a protected one; lot 293: `file_send_sigiotask`, a signal through a file's owner — `F_SETOWN`/`O_ASYNC`, SIGIO or the `F_SETSIG` signal; and `inode_set_acl`, `inode_remove_acl`, `file_ioctl_compat`, (lot 2.8f) `inode_file_setattr` — `file_setattr(2)`, 6.17+ — where the kernel has them; lot 273: the cgroup move guard, `inode_permission`, `fexit:cgroup_procs_write_start` and (lot 273b) `fentry:cgroup_procs_write_finish`, where the kernel's BTF has the functions in the shape they read); lot 277: the start-in-cgroup tracker — `tp_btf:cgroup_attach_task`, `sched_process_fork`, `sched_process_exit`, `fentry:cgroup_post_fork`, `fexit:cgroup_procs_write_start`, their links and maps pinned beside the pin root so the marks go on while no agent runs and through an upgrade (`docs/operator/RULE_POLICY.md` §2.1); lot 280a: the sysctl judge — `cgroup/sysctl` linked to the root cgroup (the kernel's multi mode), its program and link pinned beside the pin root, which judges a guarded sysctl's write on the kernel's copy (attach point `sysctl_judge`; where it cannot be linked the write deny judges alone: `lsm:file_permission`, the fallback, signed); lot 357: the mount guard — `lsm:sb_mount`, `lsm:move_mount`, `lsm:sb_umount`, `lsm:sb_pivotroot`, a mount on, over or below the agent's paths refused in PID 1's mount namespace (not a deny hook of the count: where it cannot attach its absence is signed degraded and the start goes on) | **kernel deny** (the tracker refuses nothing: it marks a process not started in its cgroup, and the agent applies no exemption by cgroup or unit to it) | **fail-open**: a hook that cannot read what it needs lets the operation through, counted per hook and signed (`deny_fail_open`); a missing hook, `bpf` not in the LSM list or a delivered self-test signal refuses the start unless `NN_ANTI_TAMPER_ALLOW_DEGRADED=1`; the move guard absent from the kernel is signed degraded; (lot 277) the tracker not attached is signed degraded and no exemption by cgroup or unit applies, a process whose mark could not be kept is *not known* (no such exemption for it and its forks until its thread group ends) | refused signals (lot 293: through a file's owner too, `sigio`), ptraces (lot 273c: PID 1 in attach mode), kexecs, cgroup moves, `oom_score_adj` writes, (lot 273b) writes through a descriptor and (lot 273c) `prlimit` / `sched_set*` / `setpriority` / `ioprio_set` of a protected process, (lot 273d) a harmful write of a critical sysctl (lot 280a: or one refused on the kernel's copy, `sysctl_value`), and (lot 277) a move into a cgroup an exemption names (`cgroup_join`, recorded, not refused), (lot 281) the first code-injection access to a process (`exempt_injection`, the tracker's `lsm:ptrace_access_check` and `lsm:ptrace_traceme`, never refusing; signed when an exemption covered the process): one record per caller and operation a second, 50 a second per CPU (`task_denial_rate`); (lot 293) a refused open or other operation of a protected file or directory, or a refused open of a protected cgroup file: every attempt recorded, 50 a second per CPU in a budget of their own (`denial_rate`), never the signals' and ptraces' room; lot 318: the decisive ones only (one held back is a telemetry loss at once, as for the task denials, also the decisive ones only since the re-check of #545), every non-decisive record — a refused read of the agent's key, a handle on its BPF objects, a refused program type or root `cgroup/sysctl` attach, a refused write of the kprobes or lockdown switch, a refused renice or sysctl write, a signal through a file's owner, an opt-out's record, a move into an exempt cgroup, a code-injection record — in a budget of theirs (`minor_denial_rate`, counted and signed, no telemetry loss: a `bpftool map list` meets it), never the decisive ones' room; (lot 356) a trusted-installer window's held BPF load (`bpf_held_load`) in none — one record per held program, and a load whose record the ring has no room for is refused (`held_load_unsigned`, counted and signed, not a loss); (lot 280a) a write the signed per-sysctl opt-out lets through (`sysctl_opt_out`, recorded, not refused): every one, within the 50 a second per CPU; cost (lot 273c, signed in the manifest's `overhead`; Ubuntu 24.04, the BPF stats off, medians of three A/B rounds): the move guard about 62 ns a call — `git status` ×10 +13 %, `find /usr` +2 % — and the write deny about 96 ns a write to a regular file — a 2,000-file package installed and removed +4 %; a socket, a pipe, a tty leave at its `i_mode`; the tracker (lot 277) runs at every fork (a new group's state cleared, a map lookup, a byte of the "not known" map, the reset's epoch) and at the exit of a marked group, and walks at most 255 bytes of path at a migration while an exemption by cgroup or unit is in force — about 0.93 µs a fork and its exit on Ubuntu 24.04 (6.8: `cgroup_post_fork` 469 ns, `sched_process_fork` 192 ns, `sched_process_exit` 272 ns a call) and 0.6 µs on 22.04 (5.15: 269, 139, 187 ns), `run_time_ns / run_cnt` over 100,024 calls with the BPF stats' own clock reads; a fork + exit + wait (about 140 µs on the 24.04 guest, 55 µs on the 22.04 one) the same with its links detached within the rounds' spread (lot 277, the third review of #494's lab); the sysctl judge (lot 280a) runs at every access to a `/proc/sys` file — about 56 ns a read, 455 ns a judged write of a guarded sysctl on Ubuntu 24.04 (6.8, `run_time_ns / run_cnt` over 20,009 calls each) | comm 15 B | `fs_protect` |
| `module_load` | ModuleLoad | `lsm:kernel_read_file+kernel_load_data` (lot 303: `READING_MODULE` and 7.0's `READING_MODULE_COMPRESSED`, the ids checked against the kernel's BTF; lot 285: and `lsm:file_open`, the module files' write history; lot 370: and `lsm:file_lock`, the package managers' write locks the history reads at a write; the exec tracepoint notes a package manager's `#!` script, dnf or yum, for its lineage) | kernel deny (lot 285): a module file the agent does not vouch for and an `init_module` buffer, outside a signed window, in the deny mode; a registered DKMS or akmods build written since boot outside a package transaction let through and recorded unless `enforce R018` (`RULE_POLICY.md` §2.4) | blind | — | module path 31 B per component (`path_truncated`), comm 15 B | `module_load` |
| `io_uring` | IoUring, SensorFlood | `tracepoint:io_uring/io_uring_create+io_uring_submit_req` (or `_sqe`); without a submit tracepoint `partial`; lot 318: and `tracepoint:sched/sched_process_exit` (`io_uring_exit`), which drops a process's aggregation state at its last thread's exit — a pid reused by another process inherited its classes (not attached: signed `io_uring_sensor`) | none | blind | ring creations 64 then 128 a second per process, 512 then 256 per user; submissions one record a second per process (`io_uring_rate`) | comm 15 B | `io_uring` |
| `bpf_syscall` | BpfSyscall | `lsm:bpf`; lot 290: `lsm:bpf_prog` (a program handle: the agent's refused, a load's new program recorded as seen) and the cross-view's iterators (`iter/bpf_prog`, `iter/bpf_link` where the kernel has it), run by the kernel-state round every 5 s | none (the same hooks' refusals are `fs_protect`'s: the agent's links, lot 290 its maps' and programs' handles and the paths under its pin directories outside a window, and a load of a `kprobe`, `tracing`, `lsm`, `ext` or `struct_ops` program outside the family and a window without the signed per-loader opt-out, in every mode — `bpf_handle`, `bpf_prog_type`, `bpf_prog_opt_out`; the cross-view's findings `bpf_baseline`, `bpf_unseen`) | blind; lot 290: without the iterators the cross-view does not run (signed degraded `bpf_crossview`) | one record per process and command a second, a load per process and program type (not counted); a program that lives less than a round is not enumerated | comm 15 B | `bpf` |
| `exploit_guard` | ExploitPostcondition | lite: `lsm:capable+bprm_check_security+file_open` with `fentry` and `tp_btf` hooks; strict (`--exploit-guard strict`, an equivalent fallback): `fentry` and raw tracepoints | none; enforce: SIGKILL before the call returns | blind | 4 reports per task (the rest counted by the kernel) | comm 15 B | `exploit_guard` |
| `open_sensor` | FileOpen, Fim, MassWrite, FileBurst, DefenderSignal | `lsm:file_open` (the FIM observer); its fallback is the `file_open` source's tracepoint (`--file-open-sensor tracepoint`, a failure to arm, or `bpf` not in the active LSM list): every open reaches userland, no mass writes, bursts, security-tool signals or FIM `Opened` records; lot 324: the same on `raw_tp:sys_enter (openat, user memory)` where that tracepoint misses a CPU (§5c) | none | blind | a read-only open repeated within 1 s is not recorded (by design) | path 31 B per component, 16 components (`path_truncated`), a renamed name's first 31 B, comm 15 B | `open_sensor` |
| `fim_drain` | Fim | `lsm:` the FIM observe programs | none | blind | 8,192 inodes with a write pending (`fim_dirty_full`) | child name 63 B (`FIM_CHILD_TRUNCATED`), comm 15 B | `fim` |
| `net_drain` | NetFlow, NetListener, SensorFlood | `kprobe:inet_csk_listen_start, fexit:tcp_close, kprobe:udp_sendmsg(+udpv6_sendmsg)` | none | blind | `listen()` 64 then 128 a second per process, 512 then 256 per user; UDP one row a second per destination (`listen_rate`) | comm 15 B | `tcp_close`, `listen`, `udp` |
| `net_inbound` | NetInbound, SensorFlood | `fexit:inet_csk_accept` (the program built for this kernel's parameter count: 4 up to 6.9, 2 from 6.10, read from its BTF), `fexit:tcp_close` (an accepted socket the accept recorded) — lot 275 | none | blind: its attach failing is signed (`net_inbound`) and the agent runs without it; its drain ending stops the agent within 5 s | accepts 256 at once then 512 a second per accepting process, 2,048 then 1,024 per user; a held accept's close is not recorded either (`inbound_rate`); cost (lot 275, signed in the manifest's `overhead`; Ubuntu 24.04, `run_time_ns / run_cnt`): about 666 ns an accept — a connect/accept/close loop +5.9 % with the agent on | comm 15 B | `inbound` |
| `dns_answer` | DnsAnswer, SensorFlood | `fexit:udp_recvmsg+udpv6_recvmsg` (6 parameters up to 5.18, 5 from 5.19), the response read from the receiver's buffer; `udp_recvmsg` alone: partial — lot 275 | none | blind: its attach failing is signed (`dns_answer`), NN-L-NET-028 then judges every connect unknown; its pump ending stops the agent within 5 s | 64 responses at once then 128 a second per process, 2,048 then 1,024 per user, the resolvers' users exempt (`dns_answer_rate`); cost (lot 275, signed in the manifest's `overhead`): about 128 ns a UDP receive from another port than 53 (the family and port read first, the address only for 53) — a receive loop +20.6 % | response 512 B (`truncated`: the records past the cut are not read), comm 15 B | `dns_answer` |
| `tls_hello` | TlsClientHello, SensorFlood | `fentry:tcp_sendmsg` on an outbound flow's first send (marked by the connect kprobes), a ClientHello copied from the sender's buffer — lot 275 | none | blind: its attach failing is signed (`tls_hello`), NN-L-NET-003 cannot match; its pump ending stops the agent within 5 s | 64 hellos at once then 32 a second per process, 512 then 256 per user (`tls_rate`); cost (lot 275, signed in the manifest's `overhead`): about 121 ns a TCP send (a lookup that misses past a flow's first send) — a send loop +9.9 % | ClientHello 4096 B (`truncated`: a longer hello is `incomplete`, no fingerprint), comm 15 B | `tls` |

`CanaryTripped` is no source's: the canary detector makes it inside the
decision from the event it replaces, which has that event's source and
class.

Lot 275: a `dns_answer` record is decoded, and a `tls_hello` record
fingerprinted, by the same parse worker; while it is down a response binds
nothing and NN-L-NET-028 judges unknown (no detection) every connect no
earlier binding covers, for five minutes after the last record it could not
decode; a hello's event says `undecoded`. The sender's
buffer a ClientHello is read from is user memory, read when the send
begins: a sender can rewrite it meanwhile, as it can shape its hello like
another client's. A ClientHello sent with the connect (TCP Fast Open) is not
seen.

Lot 311 (the mini-hunt of the third bug hunt's BUG-98): the `open_sensor`
and the exec sensor place a record's path through the agent's mount table
(`mountinfo`: the filesystem root the kernel names, the mount point it is
at). The table is read as bytes now. Read as text, one mount whose point or
source is not UTF-8 — an unprivileged user's FUSE mount (`fusermount3`,
setuid on Ubuntu 24.04) at `~/\xff` — emptied it while the mount stood:
every opened file was unplaced (`mnt[<major>:<minor>:<inode>]…`), and the
credential-read rules' owner check, made on the placed path, could not run
(lab, Ubuntu 24.04: NN-L-FIM-011 on another account's `~/.aws/credentials`
was recorded with no response, killed once the mount was gone). A table that
cannot be read at all keeps the roots last read, with a degradation
(`mount_table`) while it fails. The review of #538: a FUSE mount places its
files by its device alone (its daemon names its root's inode, and root may
not `stat` it), any other root is read without following a link and only
while it shows its line's device; a mount point that is not UTF-8 leaves its
files unplaced (`mnt[…]`) instead of under a path no file has; a line not in
the kernel's shape is a degradation (`mount_table_rows`) while it lasts.

R14b: a `dns_query` event's name is decoded by the agent's parse worker
(`WORKERS.md`), not by the agent's core. While the worker is down or
disabled the events still come, with no name (`qname_partial`), and the
core does not decode them itself: the DNS rules that match on a name are
silent, the connects that follow are not attributed to a name, and the
sensor self-test's DNS step finds a miss (`dns_query`'s word `missed`, then
`gap`), which the manifest signs as any other.

## 4. The capability manifest

At every boot, before `READY=1`, the agent signs what it runs with against
this contract: the audit row `capability_manifest` (revision 0; its fields
of lab PR 218 are in `BOOT_INTEGRITY.md` §6). While the agent runs it builds
the manifest again every 5 s, and from the status and each heartbeat; when
anything in it changed it signs a **`capability_manifest_change`** row —
the next revision, whole, with what changed. Read the newest one with
`sudo nn-admin capabilities --key <key>` (`--json` for all of it); `sudo
nn-admin status --key <key>` prints its summary. The key needs
`audit-read` or `telemetry-read`.

What R13 adds to the row (`manifest_version` 2):

| Field | Content |
|---|---|
| `sensors[].took` | how the attach code took each attach point: `whole`, `partial` (with what did not attach), `fallback`, `off`, `absent` |
| `contract_version`, `contract_hash` | the contract's version (1), and the hash of its terms, the agent's version and the kernel's release |
| `sources` | one entry per source: `source`, `classes`, `attach` (as the boot noted it, `not attached` without), `on` (`primary`, `fallback`, `none`), `state`, `why` (the boot's reasons and the degradations recorded about it), `probe` (the sensor self-test's word, lot 280c — every source has one: `pending` before its first round, `seen`, `missed` (the last round missed it), `gap` (two rounds or more in a row), `stale` (no round ended for 149 s), `not_exercised` (its step cannot run here: io_uring switched off, a trusted-installer window, its source not running); §5a), `evidence` (what its `ok` rests on: `probe` (its own event in the last round), `attach_check` (its programs found linked in the last round: the three sources no live event exercises), `self_test` (`fs_protect` before its first round: the boot's deny self-test, one hook), `attach_only`), `terms` (its contract, as in §3: in the boot's row; a change's row names them by `contract_hash`) |
| `classes` | one entry per class: its queue, capacity, full-queue policy, decision budget, sources, strongest verdict, worst failure, loss stages, and `state`, the worst of its sources' |
| `fallbacks` | each source on a fallback, with its attach point |
| `missing` | each deny or observe hook not attached, and each source not `ok` (with its first reason) |
| `content` | the shipped lists not in force from their file: the copy built into the agent took over, or the file was edited by hand (the overlay gate's `default_list_*` rows say when) |
| `telemetry_probe`, `settled` | the self-test's period (`off`), and whether its first round has ended (before it, every source is `pending`) |
| `degradations`, `trust_level`, `trust_reasons` | as before, now of this revision — the status shows these |
| `revision`, `hash`, `previous_hash`, `change`, `changes` | the revision (0 at the boot), its capabilities hash, the hash of the revision before it, what changed (one line each) and how many changes the row folds; the running view (`status`, `capabilities`) adds `unsigned_changes`, the changes not signed yet |
| `workers` | R14a (`WORKERS.md`): each worker kind, its `state` (`ready`, `restarting`, `disabled`, `unavailable`, `stopped`), `why`, `kernel_landlock_abi`, and the `sandbox` its worker declared (the Landlock ABI and what it enforced, the seccomp filter, `no_new_privs`, the account, the capability sets). A worse state — a kind disabled, unavailable, gone, or a worker sandboxed less than before — is signed at once like a source's; a worker's restart that ends within the 5 s between two builds changes nothing |

The **states** of a source:

| State | Meaning |
|---|---|
| `ok` | its attach code took the contract's attach point whole — that note exactly, never a prefix of it — or an equivalent fallback; its pump runs; its BPF LSM programs run when it has some; the probe saw it or does not exercise it |
| `standby` | attached and inert by design: the fallback of a source that runs on its own (the `file_open` tracepoint while `open_sensor` runs) |
| `disabled_by_admin` | switched off by the operator (`--exploit-guard off`) |
| `partial` | part of it runs: a hook of it not attached (12 of 16 deny hooks; the DNS sensor without `udp_v6_send_skb`), a fallback that covers less (`open_sensor` on the tracepoint: no `MassWrite`, `FileBurst`, `DefenderSignal`, no FIM `Opened` records, the path read from the caller's memory; `exec_check` on `sys_enter_execve`: no executable identity, no exec guards), part of it an LSM program that does not run (the lite exploit guard without `bpf`), an opt-in configured that cannot run (`--exec-policy enforce`, `--exec-quarantine enforce`, `--net-connect-deny` without `bpf`) — what is missing in `why` |
| `unknown` | not known: an attach note the contract does not know, or one that does not say how it attached; the self-test's word `stale` (no round ended for two of its longest intervals and its deadline: 149 s at 60 s); lot 280c: its word `missed` (the last round's event did not come, or its attach check failed: not known whether it sees) |
| `attached_not_invoked` | attached, and not running: its BPF LSM programs do not run (`bpf` not in the active LSM list, or the deny self-test's signal was delivered), or (lot 280c) the self-test's event did not reach the pipeline in two rounds in a row (`gap`) |
| `unavailable` | nothing attached on this host (with why), or attached with no pump or drain started to read it |
| `adapter_terminated` | its pump or drain ended: the agent stops for the watchdog's restart, and signs this revision first |

A source's **losses** are not a state of the manifest: they are counted by
stage, signed in `telemetry_loss` rows and carried by every beat
([the event bus, §5](https://github.com/northnarrow/northnarrow-new/blob/main/docs/architecture/EVENT_BUS.md)). A manifest that changed at every lost record would say
nothing about what is attached.

**Two hashes.** `hash` is the SHA-256 of the capabilities: the manifest
without its revision fields, without the contract's terms, without what an
upgrade or a new kernel changes by itself (the agent's version, the
kernel's release, the offsets counted, the host checks' values), its
unordered lists sorted. Two starts that attach the same way have the same
hash; the self-test's first round changes it once (`pending` to
`seen`); a change of a capability changes it, an upgrade alone does not.
`contract_hash` covers the terms, the contract's and the agent's versions
and the kernel's release: what an upgrade changes.

**What signs a revision**: a degradation recorded after the boot (a drain
that ended, a fallback, a stream not persisted — every `subsystem_degraded`,
its own row kept), the self-test's first round, a miss (lot 280c), a gap,
its end, its word going stale, an adapter that ended, a shipped list given way to its
built-in copy. The running agent builds the manifest every 5 s (and for
each status and each beat): a change shows at once in the status and the
beats. Its `capability_manifest_change` row is signed **at once** when the
state is worse — a source in a worse state or gone, a probe's word turned
`gap` or `stale`, a line new in `missing`, `fallbacks`, the degradations,
the content or the deny hooks' missing ones, fewer deny hooks, a lower
trust level — unless the same state was signed within the minute (an
oscillation): a real loss's row does not wait, nor die with a crash in the
minute. A better state's row, and an oscillation's, is signed at most once
a minute — the changes in between folded into it, counted (`changes`) and
named, even those undone before the row —; an adapter that ended and the
stop sign at once.

## 5. Off the host

Every heartbeat carries the newest view as `capabilities`: its `hash`, the
last `revision` signed, `settled`, `contract`, `contract_version` and
`kernel` (`HEARTBEAT.md`). `nn-admin heartbeat watch` remembers the last
settled hash it saw and says
**`DEGRADED`** when a settled hash differs from it — "the capability
manifest changed" (within a run) or "… changed across a restart" (a new run
that attaches otherwise: an LSM list without `bpf`, a sensor on its
fallback, a probe gone silent or stale) — naming both hashes and the
revision. A change of `contract` alone — an upgrade, a new kernel — is a
**`NOTICE`** line, no alert: a fleet's upgrade does not page anyone. The
beat carries the contract's version and the kernel's release beside it, and
the verifier checks that they and the agent's version each advanced or
stayed: one going backwards (a downgrade to an older agent, whose terms may
be weaker; a boot on an older kernel) or one not known to be newer (a
kernel's other flavour, a pre-release tag) is **`DEGRADED`** "the sensor
contract changed backwards", naming it. Two builds that carry the same
versions are told apart by the hash alone: a `NOTICE`. A run
whose manifest has not settled 120 s after its start, and a beat without
the field after beats that had it, are `DEGRADED` too. The first check
anchors what it sees. On the host, `nn-admin capabilities --key` names the
change; the audit log holds each revision.

## 5a. What the self-test proves, and what it does not

Lot 280c (Wave 1): the telemetry probe became the **sensor self-test**.
Every round (60 s, ±20 %; `NN_TELEMETRY_PROBE_SECS`) a child of the
agent's own binary (`--telemetry-probe <nonce>`) makes one known, harmless
event for each source, and each must reach its pipeline within 5 s. Three
sources have no such event and get a check of their attach instead —
stated as such (`evidence: attach_check`):

| Source | The round's step | Word |
|---|---|---|
| `process_spawn` | the child's exec (`sched_process_exec`) | live |
| `exec_check` | the same exec (`bprm_check_security`; `sys_enter_execve` on the fallback) | live |
| `open_sensor`, `file_open` | a read of `/run/northnarrow/probe/<nonce>` | live |
| `dns_query` | a datagram naming `<nonce>.probe.northnarrow.invalid` sent to `127.0.0.1:53` (a response: no resolver answers or forwards it, external audit EVD-015) | live |
| `tcp_connect` | a connect to the child's own listener on a loopback port | live |
| `net_drain` | that listener's `listen()` (the listen kprobe) | live |
| `net_inbound` | the connection's accept | live |
| `tls_hello` | a ClientHello for the nonce's name as the connection's first send | live |
| `io_uring` | a ring of one entry made and closed | live (not exercised where io_uring is switched off) |
| `bpf_syscall` | a one-entry array map made and closed (`BPF_MAP_CREATE`) | live |
| `fim_drain` | a file created in the probe directory, which the FIM watches | live |
| `fs_protect` | lot 302: one attempt per deny hook on the self-test's own targets (§5b) — the source's word is the round's refusals reaching the pipeline (missed: attempts refused and none arrived); each hook has a word of its own (§5b); not exercised in a trusted-installer window, where nothing is refused by design | live |
| `module_load` | each of its programs still linked, and a load reported for each module new in `/proc/modules` since the last round | attach check |
| `exploit_guard` | each of its loaded programs still linked | attach check |
| `dns_answer` | each of its programs still linked | attach check |

The three attach checks, and why: loading a module is neither cheap nor
harmless; the exploit guard's event is an exploit's post-condition; a DNS
response comes from port 53, which the unit cannot bind (no
`CAP_NET_BIND_SERVICE`), and a query to the host's resolver is what
EVD-015 removed. An attach check reads the agent's own links: the ones it
holds and the `link_*` pins of its pin root. A program pinned in a
directory of its own beside the root — `module_load`'s write history
(`module_write_observe`, lot 285) — has its link held by the agent as
well (lot 300): before, its link was dropped once pinned, and
`module_load` was `missed` in every round on every host (an alert at the
second round) while its programs ran. The state directory is `chattr +i`: a create there is
refused by the kernel before any LSM hook runs, so the deny step creates in
`/etc/northnarrow` (registered `NOCREATE`, not immutable); since lot 302
the deny steps use targets of their own, never the agent (§5b).

**A source missed** — its event did not come, its attach check failed, a
deny step was let through: at the round's end a signed degradation
(`subsystem_degraded`, source `sensor_selftest`, its detail naming the
sensor, its source and the step), the manifest's word `missed` and the
source `unknown` (a worse state: the revision signed at the next build),
the trust level counting it; **missed in two rounds in a row**, an alert
(`sensor_selftest_alert`, ERROR in the journal), the word `gap` and the
source `attached_not_invoked`; later rounds the journal only; **seen
again**, `sensor_selftest_restored` and the degradation withdrawn. A step
that cannot run is `not_exercised` (a WARN once): its round says nothing
of the source.

**The self-test's events are never judged.** The decision thread offers
every event to the self-test's tap first: an event of the child — its pid
within its lifetime (the agent reaps the child itself, so its pid is not
reused before) —, of its steps' shape (the round's nonce, a loopback
address, the expected target) and within the number its steps make, is
taken there and never reaches the rules, the posture, the detection store
or a response; anything else the child did is judged as any process's. The
network and FIM drains do not write the child's rows to the signed
netflow, listener and FIM drift logs, which the export reads (counted:
the journal's `rows_skipped`); before this lot the probe's DNS datagram left
one netflow row a minute.

**Its cost** is measured every round — the child's CPU time (its
`rusage`) and the agent's own checks — against a budget of 50 ms of CPU a
round; a round over it is a signed degradation until a round is back
under. The journal's summary every ten rounds gives the maxima
(`sensor self-test: the rounds' cost`). The lab measured, over ten rounds,
at most 3.9 ms of the child's CPU and 6.5 ms of the agent's checks a round
on Ubuntu 24.04 (6.8), 2.6 and 3.1 ms on 22.04 (5.15), every event within
5 ms of the round's start
([the capability programme, lot 280c](https://github.com/northnarrow/northnarrow-new/blob/main/docs/roadmap/CAPABILITY_PROGRAM.md)).

It finds a sensor blinded **naively or by accident** — a hook detached, a
ring no longer read, a kprobe disarmed for all, a layout broken by a kernel
update, its own rounds stopped (`stale`). It does not hold against **an
adaptive root**: the child is the agent's own binary run with
`--telemetry-probe`, which a root watching the execs can recognise and
serve, re-arming what it disarmed for the child's few milliseconds; kprobes
can be switched off as a whole through debugfs
(`/sys/kernel/debug/kprobes/enabled`: refused outside a window since lot
280b, below); an attach check proves a program linked, not that the kernel
runs it (a BPF LSM program without `bpf` in the active LSM list is the
manifest's other word, §6); and (since lot 302) the deny steps prove each
deny hook on the self-test's own targets — a root that serves the child
can let its attempts be refused and still detach the hook for every other
process. Against a root on the host the deny hooks (the
agent's own files, maps and processes) and the heartbeat's verifier off the
host are the defence: the manifest says what the agent can see, not what
it cannot.

**`kernel.ftrace_enabled`, the switch under the deny hooks** (lot 273d, R1
of the external review of 04/11). On 6.0 to 7.2 a write of `0` turns every
call site ftrace manages back into a NOP, with no error, and the BPF
trampolines on them stop firing: the fentry/fexit sensors (`cgroup_guard`,
`epg`, `epg_lite`, `tcp_close`, `sensor_probe`; since the merge with lots
277 and 275 also the start-in-cgroup tracker's `fexit:cgroup_procs_write_start`
and `fentry:cgroup_post_fork`, and the network telemetry's
`fexit:udp_recvmsg` / `udpv6_recvmsg` and `inet_csk_accept`), the kprobes
ftrace carries (`tcp_connect`'s among them) and, by the kernel's code, the
BPF-LSM programs — every deny hook. With the switch at `0` (possible only
inside a window) the tracker misses a birth by `CLONE_INTO_CGROUP` into an
exempt cgroup (`cgroup_post_fork` silenced), and NN-L-NET-028 loses half
its evidence. Since lot 280b (the short re-check of #497, NB1) the tracker
treats that period as marks lost: its fork tracepoint (`tp_btf`, which goes
on) checks every new thread group against what its fentry saw — a birth
the fentry missed is "not known" at once (that process tree, fail closed)
and counted, the check channel that tells "silent because ftrace is off"
from "silent because nothing happened"; at every build of the manifest the
switch at `0` (or unknown) or a birth missed opens a signed
`cgroup_join_marks` degradation naming when the loss began, and once the
switch is back at `1` with no birth missed since the last read the marks'
epoch is reset (every process started before is not known until it exits)
and the period is signed, the reset's line kept.
The lab measured it on our own guests (lot 273d, C106c: the run counts of
the agent's programs under the same load, the switch written `0` inside a
window, then `1`): on 6.1, 6.8, 6.12 and 7.0 the BPF-LSM programs ran
10,535 to 13,333 times with the switch on and **0 times at 0**, the kprobe
programs 5 and 0, the fentry programs (`epg_lite`'s `commit_creds` and
`switch_task_namespaces`, `tcp_close`) 5 to 57 and 0; the programs on
tracepoints (`tp_btf`: fork, exit) kept running, and everything ran again
at `1`. On 5.15 the write was `EBUSY` and nothing stopped. On 5.15 to 5.19 the write is `EBUSY` while a trampoline is
attached; from 7.3 it is refused. So the deny hooks defend against a root
only while the switch is on, and the agent holds it there three ways:

- every write of it outside a trusted-installer window is refused by the
  write deny itself, whatever it carries (`sysctl`, signed, ENGAGED): no
  legitimate use is known, and with no value to judge the hook reads no
  byte a second thread of the writer could change before the kernel
  copies it. The agent's own restore passes by its identity, as every
  guarded write of its does;
- the switch is read at every build of the capability manifest (5 s): `0`,
  or a value that cannot be read, is a signed `ftrace_enabled`
  degradation while it holds — a worse state, so its revision is signed at
  once and the beat's hash changes: `DEGRADED` off the host within the
  bound below;
- a `0` set inside a window, or before the agent's start, is put back to
  `1` at the window's close and by the integrity round (`sysctl_restored`,
  signed).

**The kprobes' switches** (lot 280b). `/sys/kernel/debug/kprobes/enabled`
at `0` disarms every kprobe on the host, the agent's among them (they stay
registered, silent); `debug.kprobes-optimization` at `0` turns every
optimised kprobe back into a breakpoint trap (a cost on each probed call,
not a blindness). Every write of either is refused outside a window,
whatever it carries — the debugfs file by the write deny's debugfs branch
(found by its filesystem and its names, `kprobes`), the sysctl by the write
deny and the `cgroup/sysctl` judge (`sysctl`), never opted out — and a `0`
set before the start or inside a window is put back to `1` at the window's
close and by the integrity round, signed as blinding. The lockdown file
(`/sys/kernel/security/lockdown`, `lockdown`) is refused the same way: a
raise to `confidentiality` takes the helpers that read kernel memory from
every BPF program loaded after it (`KERNEL_COMPATIBILITY.md`, "Lockdown").

The sysctl judge of lot 280a is a `cgroup/sysctl` program, which the
sysctl handler calls directly, not a trampoline: by the kernel's code
`ftrace_enabled=0` does not stop it (not measured in the lab).

What `0` silenced in between stays silenced: the verifier is told that it
happened, not that the hooks held. On 5.15 a `0` set before the agent's
start makes the trampolines' attach fail (`EBUSY`, by the kernel's code;
not measured here): the start's own degradations name the hooks.

**Worst-case delays** for a source blinded at random: its next round
within 72 s (60 s, +20 % jitter), its deadline 5 s — about **77 s to the
signed degradation**, the next build 5 s later the manifest's revision (a
worse state is signed at that build, whatever row came before it; an
oscillation already signed in the minute waits for the next row); the
alert one round later (at most 72 s more); then the next beat (30 s) and
the verifier's next check (its timer, 30 s in the example of
`HEARTBEAT.md`) — about **2.4 minutes to `DEGRADED`** off the host. A
self-test whose rounds stop is `stale` after 149 s. For the three sources
with an attach check the bound holds for a detach; their blinding by a root
that leaves the attach in place is not seen.

## 5b. The deny self-test: every deny hook proves it denies (lot 302)

The sensor self-test's child (§5a) makes, each round, ONE harmless attempt
per deny hook — against targets of the self-test's own, never the agent:

- **a target process**: a child of the agent's binary started for the
  round (`--move-guard-self-test-target`, the boot's move-guard target),
  registered in `PROTECTED_PIDS` as a worker (protected, never exempt),
  killed, reaped and evicted at the round's end;
- **a target directory**, `/run/northnarrow/selftest` (the unit's runtime
  directory: a tmpfs; the state directory is `chattr +i`, where the kernel
  refuses before any hook), registered `MUTATE | NOCREATE`, and its files,
  registered `MUTATE | WRITE` — made again when an attempt on them went
  through;
- **the BPF guard's own objects**: a pin of the pin root reached by a
  relative path (the `bpf` hook judges the absolute ones first), and a
  program type the guard refuses outside the family.

Each attempt must be refused (`EPERM`; `EACCES` for the ptrace access,
which the kernel returns for a refused one) **and** its refusal must reach
the agent as the self-test's: the child's pid within its lifetime, the
hook's operation, its own target. The kernel records the child's refusals
outside the denials' budgets and the per-caller dedup (lot 293's
`denial_rate`, the task denials' `task_denial_rate`): the agent names the
child to the kernel for the round (`SELFTEST_TGID`, per boot), which
changes no verdict — the self-test never takes the room of a real attempt's
record, and a flood that spent the budgets hides none of its refusals.
Like the sensor self-test's events, they are taken before the decision
engine: never the rules, the posture or the export.

| Hook | The round's attempt (on the self-test's targets) | Record |
|---|---|---|
| `task_kill` | `kill(SIGURG)` of the target process | `signal` |
| `ptrace_access_check` | a read-only open of the target's `/proc/<pid>/mem` (attach mode: the hook records those; it refuses a read-mode access — `environ`, what `ps` makes all day — without a record; the unit's seccomp filter refuses the `ptrace` syscall itself) | `ptrace` |
| `inode_unlink`, `inode_rmdir`, `inode_rename` | an unlink, an rmdir of an empty directory, a rename in the self-test directory | `unlink`, `rmdir`, `rename` |
| `inode_create`, `inode_mkdir`, `inode_mknod`, `inode_symlink`, `inode_link` | a file, a directory, a FIFO, a symlink, a hard link made in it | `create` … `link` |
| `inode_setattr`, `file_ioctl` | a protected file's mode set to its own, its inode flags set to their own (`FS_IOC_SETFLAGS`) | `setattr`, `ioctl` |
| `inode_setxattr`, `inode_removexattr` | a `user.` attribute set on one protected file, removed from another | `xattr` |
| `inode_set_acl`, `inode_remove_acl` (6.2+) | a POSIX ACL equal to the file's mode set on one, removed from another | `xattr` |
| `inode_file_setattr` (6.17+, lot 2.8f) | `file_setattr(2)` of another protected file, by its path, with the attributes `file_getattr(2)` reads | `ioctl` |
| `file_open` | a write-open of a protected file | `write` |
| `file_permission` | a write of 0 bytes through a descriptor of a protected file the agent opened and handed to the child (fd 3) | `write` |
| `task_setrlimit`, `task_setscheduler`, `task_setnice`, `task_setioprio` | the target's core limit set to 0, its policy to the one it has, its nice value to 19, its I/O priority to best effort 7 | `rlimit`, `sched`, `nice`, `ioprio` |
| `file_send_sigiotask` | `SIGURG` through a pipe whose owner is the target (`F_SETOWN`, `F_SETSIG`, `O_ASYNC`): the kernel drops the signal silently, the record is the proof | `sigio` |
| the move guard (`inode_permission`, where the kernel has it) | the target's pid written to the `cgroup.procs` of a throwaway cgroup (`/sys/fs/cgroup/northnarrow-deny-selftest`, removed after the round) | `cgroup_move` |
| `bpf` | a load of a two-instruction kprobe program (a type refused outside the family in every mode) | `bpf_prog_type` |
| `bpf_map` | a read-only handle on one of the agent's maps (`ROLE_TGIDS`) by a relative path — where the guard enforces | `bpf_handle` |
| `bpf_prog` | a handle on one of the agent's programs (`prog_task_kill`) by a relative path — where the guard enforces | `bpf_handle` |

Declared **attach check only** — no safe attempt; their programs must be
linked:

| Hook | Why no attempt |
|---|---|
| `file_ioctl_compat` | only a 32-bit process's `ioctl` reaches it, and the agent is a 64-bit binary |
| `cgroup_procs_write_start` (fexit), `cgroup_file_write` (fexit; lot 303, `cgroup_procs_write_finish` before) | the move guard's lookup half and its third program refuse nothing themselves: the move's refusal reads what the first stashed |
| the sysctl judge (`cgroup/sysctl` on the root cgroup) | every write it would refuse is refused before it by the write deny (`file_permission` runs in `rw_verify_area`, before `proc_sys_call_handler`): reaching it alone takes a race on the writer's buffer, the race it closes |
| `kernel_read_file`, `kernel_load_data` (the module judge) | a module or a kexec image read: the self-test never loads one, and `finit_module`, `init_module` and `kexec_file_load` are refused by the unit's seccomp filter (nor has it `CAP_SYS_MODULE` or `CAP_SYS_BOOT`); `kernel_load_data` is checked with `module_load`'s attach check |

The opt-in policy denies (the exec policy's and the exec quarantine's
`bprm_check_security` and `mmap_file`, the connect deny's
`socket_connect`) refuse by an operator's policy, not on the agent's own
objects: they are not in the self-test.

**Not exercised** (a WARN once, the round says nothing of the hook): a
trusted-installer window open; the BPF guard observing (a debug build, or
`NN_BPF_DEFENSE_OBSERVE=1`) for `bpf_map` and `bpf_prog`; a hook the
kernel does not have (its program not loaded); no target process or no
protected directory this round (no bpffs pin root).

**Inside a window per process tree** (`nn-admin window-run`, the package
hooks; lot 2.8h) the round runs and proves the hooks as outside one: the
child is outside the window's tree, so its attempts are refused. The
kernel also writes each of those refusals to the window's ring, as an
outsider's; the agent takes those records as the round's own — the child
named by its pid and its start (read right after its spawn), an attempt
the round planned on one of its own targets, compared as the refusal's own
record is (the inode number and its device, the target's pid and the
signal, a BPF object's kind: the plan cannot name a map's or program's id),
one record per planned attempt — and signs none of them (`NN-L-AT-002`
signs any other process's, any other attempt of the child, and a second
record of one attempt). The window's ring carries the refused target's
device for this (the low 32 bits of the refusal's `target_dev`, in four
bytes of the record's padding). The journal line `deny self-test: its
refusals while a trusted-installer window was open ... taken as its own`
counts them.

**An outsider's read-mode access during a window** (lot 2.8h): the
window's ring's copy of a refused `ptrace_read` (`ps -eLf`, `top`, `lsof`
outside the tree) names its target as "a process the agent protects": the
agent's own (the agent, the watchdog, a process that runs their binary) or
a member of the window's tree, which the window guards while it is open.
The record does not tell which, and is signed Low for both, as
`NN-L-AT-001` signs every read-mode refusal: no window lifts that read of
the agent's processes, and process monitors read every process, the
installer's too. Its response is the hook's verdict ("the hook refused;
the kernel's outcome not observed"): from 6.16 the kernel lets a caller
with `CAP_PERFMON` or `CAP_SYS_ADMIN` through some read-mode checks the
hook refused. An attach-mode access, a signal and every other refusal of
an outsider during a window stay High.

**A deny that does not deny, or does not report**: its attempt went
through, or its refusal did not arrive within 5 s — a signed degradation
(`subsystem_degraded`, source `deny_selftest`, the hook and the step
named); two rounds in a row an alert (`deny_selftest_alert`, ERROR in the
journal); refused again, `deny_selftest_restored` and the degradation
withdrawn. An attach check whose program is loaded and not linked is a
miss the same way. The journal's summary every ten rounds counts the rounds
whose every attempt was refused and reported (`deny_all_refused`) and the
most hooks a round attempted (`deny_attempted_max`).

**Its cost** is the round's (§5a): the child's CPU now includes its deny
attempts and the target process's start and end; the lab's measurement is
in [the capability programme, lot 302](https://github.com/northnarrow/northnarrow-new/blob/main/docs/roadmap/CAPABILITY_PROGRAM.md).

**The bpf() guard pinned** (lot 302): the BPF guard's three LSM hooks —
`bpf_map` (since Tappa 10.8), `bpf` and `bpf_prog` — are pinned under the
pin root (`prog_<hook>`, `link_<hook>`) and re-attached fresh at each
start, the previous start's kept until this start's runs — `bpf` and
`bpf_prog` where the guard enforces (production builds; an observing guard,
a `debug-trigger` build or `NN_BPF_DEFENSE_OBSERVE=1`, lives with the
agent: its type refusals, which hold in every mode, would otherwise outlive
a stopped lab or test agent, and it retires an enforcing start's pins).
Through a
restart's or an upgrade's gap the previous start's guard still refuses a
handle by id on one of the agent's links (the start-in-cgroup tracker's,
pinned beside the root and running all along: lot 301's residual), its
maps and programs, and a load of a refused program type; a new agent is an
exempt caller of it from its first program load (it registers in
`PROTECTED_PIDS` right after its object's load).

`debug-trigger` builds only, for the lab: `/run/northnarrow/debug-deny-detach`
names hooks whose `link_<hook>` each round unpins (the hook really
detached until the next start); `/run/northnarrow/debug-deny-budget-spent`
spends both budgets on every CPU before each round.

## 5c. The syscall tracepoints, on every CPU (lot 324)

The exec sensor's fallback (`exec_check` on `sys_enter_execve`) and the
file-open sensor's (`file_open` on `sys_enter_openat`) sit on **syscall**
tracepoints. Attached as aya and libbpf attach them, one perf event on CPU
0, such a program ran on Ubuntu 26.04's 7.0 for the calls made on CPU 0
only (lot 322's lab, the kernel alone). Upstream, the syscall events read
the call's user memory before anything else from 6.19 on;
`57918341dd19` (first in 7.2) runs the BPF programs before that path and
before the per-CPU list check, `2c2b322acdcc` (7.2, marked for the stable
trees) fixes a stale list head after a migration in it. A kernel's version
does not say which of them it carries, so the boot asks it.

Once the start has chosen its attach points, for each of the two sensors
still on its syscall tracepoint:

1. a thread of the agent, pinned to each online CPU in turn
   (`/sys/devices/system/cpu/online`), makes the sensor's call once with an
   empty path — `execve("")`, `openat(AT_FDCWD, "")` — which the kernel
   refuses with `ENOENT` before it looks anything up. The program marks the
   CPU for that thread's calls, in a row of its own attach point, and
   records nothing for them;
2. every online CPU marked, two of them at least: the tracepoint stays (it
   costs the host's other calls nothing). Every online CPU marked but one
   CPU only (a host booted with CPU 0 alone online): the test cannot tell
   a kernel that runs the tracepoint on CPU 0 alone from another — CPU 0 is
   the perf event's own — so the tracepoint stays (it runs on CPU 0) and
   the degradation says "not proven";
3. otherwise the fallback on the **raw** `sys_enter` tracepoint (no perf
   event: it runs on every CPU, for every call of the host, and keeps the
   native `execve` or `openat` by its number, a 32-bit call skipped as the
   tracepoint skips it; the arguments read from the call's registers,
   `pt_regs.di`, `si`, `dx`, resolved from the kernel's BTF — x86-64) is
   attached **muted**: the tracepoint still records the host's calls, the
   fallback only marks the test's, in its own row, so the tracepoint's
   marks never count for it. It is kept when it saw every CPU the
   tracepoint saw, and one at least. Then one map write
   (`SYSCALL_TP_EMIT`) makes the fallback record and the tracepoint stop —
   no call of the host is recorded by both — and the tracepoint's link is
   retired and unloaded; the boot manifest notes
   `raw_tp:sys_enter (execve, user memory)` or `(openat, …)` as the
   fallback, and the degradation (`exec_sensor`, `file_open_sensor`) names
   the CPUs each attach point was seen and missed on. A fallback that
   cannot be armed (an offset not resolved, the verifier), is seen on no
   CPU, covers less, or cannot be switched on leaves the tracepoint
   recording, and the degradation names the CPUs whose calls are not
   observed. A tracepoint or fallback that cannot be unloaded stays
   attached and records nothing, and the degradation says so. A test that
   cannot run is signed as such.

A CPU the agent's CPU set leaves out is not tested ("not tested on CPUs
…"): nothing proves the tracepoint there, and the fallback is taken. The
same holds for the CPUs the probing thread has not reached when the test's
5-second deadline passes (a CPU that never schedules it): the results so
far are kept, the rest are "not tested (the self-test's deadline passed
first)", and the thread makes no further call. The fallback's records are
the tracepoint's (the same ring, the same fields, the path read from the
caller's memory); its cost is a filter on the number of every system call
of the host. In LSM mode (the default) neither sensor is on its tracepoint
and nothing is tested. The sensor self-test's exec and open steps (§5a)
then see every CPU's calls again.

Both attach points keep the native `execve` and `openat` only, as on
`main`: `execveat`, `openat2`, the legacy `open` and `creat`, and the ia32
and x32 calls are outside them. An LSM sensor sees those only where `bpf`
is in the kernel's active LSM list (`lsm=`): in the degraded mode of §6
(no `bpf` there) the opens through `openat2`, `open` and `creat` are not
observed, and an exec through `execveat` is seen by `process_spawn` alone
(`sched_process_exec`, once the exec succeeded).

**Residuals** (behaviour, not yet closed):

- The test runs once, at the boot. A CPU brought online later (a vCPU
  hot-added, `chcpu -e`, a boot with `maxcpus=`) is not tested: where the
  fallback was taken it runs there too; where the tracepoint was kept on an
  affected kernel, the calls made there are not observed, and nothing is
  signed beyond the boot's degradation ("not proven" when the boot saw one
  CPU) until the agent restarts. Re-running the test when the online CPUs
  grow belongs to the kernel-state round, which already reads them
  (`own_cpus`), not to this sensor's code.
- On an affected kernel the BPF program runs only on the CPUs whose perf
  list for that syscall event is not empty (lot 324's mechanism, read from
  the upstream code, not reproduced in the lab). Another per-CPU perf
  event open on the same event during the boot's test (`perf trace`,
  `perf record -a -e syscalls:sys_enter_execve`, a root process holding
  one) can make CPUs 1..N look covered: the tracepoint is kept, and those
  CPUs go silent when that event closes.
- The 6.1 and 6.12 kernels are checked in the stage round (S1, after lots
  1.3 and 1.4), not in this lot's lab (7.0 and 5.15; 6.8 through CI's
  privileged suite).

## 6. A kernel without `bpf` in `lsm=` (EXP-37)

On a kernel built with `CONFIG_BPF_LSM=y` whose active LSM list does not
name `bpf`, the BPF LSM programs attach and the kernel never runs them. The
start is refused (exit 78, signed `refused_by: bpf_lsm`) unless
`NN_ANTI_TAMPER_ALLOW_DEGRADED=1`: then the agent runs in its **degraded
mode**, trust level L0, and

- takes the tracepoints its sensors have instead (R13): the exec sensor on
  `sys_enter_execve` (`exec_check` on a fallback) and the file opens on
  `sys_enter_openat` (`open_sensor` on its fallback, `file_open` running),
  each signed (`exec_sensor`, `file_open_sensor`: "bpf is not in the active
  LSM list");
- states in the manifest every source whose programs are LSM programs and
  have no fallback as `attached_not_invoked` with why: `fs_protect` (no
  deny runs: no self-defence), `module_load`, `bpf_syscall`, `fim_drain`;
  the lite exploit guard as `partial` (its `fentry` and `tp_btf` hooks run,
  its LSM use points do not); `exec_check` and `open_sensor` as `partial` on
  their fallbacks (what each loses named); an opt-in configured that needs
  an LSM program (`--exec-policy enforce`, `--exec-quarantine enforce`,
  `--net-connect-deny`) as inert, its source `partial`;
- signs the boot's `subsystem_degraded` (`source: bpf_lsm`) and its manifest,
  and every beat carries a manifest hash that is not the one a verifier saw
  while the host ran `bpf`: `DEGRADED` off the host.

Enable `bpf` as `KERNEL_COMPATIBILITY.md` describes ("Enabling the bpf
LSM").
