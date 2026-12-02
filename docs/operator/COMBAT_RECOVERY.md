# Recovering from COMBAT

*Beta Step 4 — COMBAT reconcile, management carve-out, and admin-key
bootstrap.*

When NorthNarrow confirms an intrusion it escalates posture to
**COMBAT** and runs the active-response ladder: INVESTIGATE (network up,
the offender's own egress blocked), NEUTRALIZE (the offending process tree
killed and its binary quarantined), and only if that cannot contain the
threat, ISOLATE — `iptables-restore` / `ip6tables-restore` install the
`NORTHNARROW_COMBAT` chain, which drops every non-loopback packet of both
families. External audit POS-001: ISOLATE runs only in a **locked** COMBAT
(kernel-adjudicated evidence, root changing a system file outside an
administrator's session, or an administrator's order); a COMBAT reached on
heuristics alone is unlocked — it never isolates and decays once quiet. A
locked COMBAT has **no automatic exit** — that is by design (a confirmed
compromise should stay contained). This page covers how to get a host
back, and the safety nets that keep you from being locked out.

> **Under the `alpha` profile** (every fresh install, [`ALPHA_PROFILE.md`](ALPHA_PROFILE.md) §1)
> COMBAT is entered and recorded, and no step of the ladder is carried out:
> nothing is killed, quarantined or isolated, and each `combat_outcome` reads
> `would_have: …` (§3.3). What this page says about kills, quarantine and
> isolation is the `enforcing` profile's.

"Quiet" (lot 314, BUG-94 of the third external bug hunt): an unlocked COMBAT
decays to ENGAGED 30 minutes after the **last escalation signal** recorded
(an ENGAGED-tier or stronger trigger: an offensive tool, an exfiltration
pattern, a persistence change), or after its entry when none came since. The
time of that last signal is kept apart from the corroboration ledger, whose
entries age out after 15 minutes: before, any event with a hit — a scan by
any user — pruned the ledger, and a COMBAT whose last signal was more than
15 minutes old decayed at the next tick, up to 15 minutes early.

`nn-admin force-posture` toward the state the posture is already in
changes nothing (lot 314, BUG-84): an ALERTED or ENGAGED posture keeps its
decay deadline (one hour, one day from its last trigger), and no transition
or admin action is recorded. The one exception is an **unlocked** COMBAT
forced to COMBAT: the order locks it — a transition COMBAT → COMBAT that
names the lock ("COMBAT locked by the administrator's order") and the admin
action in `nn-admin status`; the ladder, already engaged, is not engaged
again, and now may isolate. Before, every force rewrote the state: the
decay restarted, and an unlocked COMBAT was locked without a trace. A lock
acquired by a later signal (kernel-adjudicated evidence in an unlocked
COMBAT) is a transition row of its own too.

---

## 1. The admin key (do this at install time)

Releasing COMBAT requires an **Ed25519 admin key**. On a fresh install
`install.sh` bootstraps one (`nn-admin init`) if `/etc/northnarrow/admin.pub`
is absent, and prints a loud warning: the **private** half is written
to `/root/northnarrow-admin.key` (`--admin-key-out PATH` to choose another
place — never under `/etc/northnarrow` or `/var/lib/northnarrow`, which
`install.sh` refuses) and you **must move it off the host**:

```sh
mv /root/northnarrow-admin.key  <secure-offline-location>
```

Leaving the private key on the host means anyone with root on that host
can release COMBAT, open a trusted-installer window (the anti-tamper
suspended) and sign overlays — defeating containment. Keep only
`admin.pub` on the host. While a key sits at `/root/northnarrow-admin.key`
or `/etc/northnarrow/admin.key` (where installs before external audit
DEP-001 wrote it), the agent records it at every start and while it stays
(`integrity_drift`, kind `admin_key_on_host`, signed) and
`nn-admin host-check` reports `WARN admin_key`. Nothing on the host uses
that key on its own: upgrades and removals take it only when you pass it
(`--grant-key`, `NN_GRANT_KEY`).

> If `admin.pub` does not exist, COMBAT is **unrecoverable** except by
> reboot. Always provision an admin key.

### 1.1 What the install key can do (roles)

`admin.pub` holds one line per key: `<hex64-pubkey> [role,role,...]`.
A line **without** a role list — which is what `nn-admin init` writes —
gets the default allowlist **`unlock,audit-read`** only. `install.sh`
appends an explicit list to the line it bootstraps,
`unlock,audit-read,telemetry-read,trusted-installer,config-manage` (lot 341:
`telemetry-read` reads the records, `nn-admin detections`): `trusted-installer` is
what `install.sh --upgrade --grant-key` and `uninstall.sh --grant-key` use
to open the window that lets them purge the protected pin root (review
entry 39); `config-manage` signs the `*.local` overlays the agent loads
(Tappa 10.8). A key bootstrapped before those changes lacks them; add
them to its line before the next upgrade. The key releases COMBAT, reads
the audit log, opens the installer window and signs overlays, and nothing
else: `nn-admin canary deploy|burn|refresh` (`canary-manage`),
`fim baseline` (`fim-manage`), `response release|restore`
(`response-manage`, §6), `force-posture`, `shutdown` and `rotate-keys` are
refused with an authorisation error.

`response-manage` undoes what the response layer did: it releases a
contained process and writes a quarantined file back out of the vault
(§6). A restore can put malware back on disk, so the role is never in a
default allowlist and `install.sh` does not grant it: give it to a
dedicated key, the way the canary example below does.

Grant extra roles either by editing the line in `admin.pub` (the agent
re-reads it at start; the file is write-protected by the agent's
inode guard, so do it from a root shell **before** starting the unit,
or through `rotate-keys add`), or by adding a dedicated key:

```sh
# dedicated canary-operator key, generated offline
nn-admin init --priv-out canary-ops.key --pub-append /dev/null
nn-admin rotate-keys add --new-pubkey <hex> --new-roles canary-manage,audit-read \
    --key admin.key [--cosign-key ...]
```

`rotate-keys add` delegates, it does not mint (external audit NN-AUD-084):
each role of the new key must be held by one of the signing keys — `all`
only by a key that holds `all` — and an omitted role list stands for
`unlock,audit-read`. The signers of the example above therefore need
`canary-manage` and `audit-read` besides `rotate-keys`. A "custodian" key
holding only `rotate-keys` can no longer add an `unlock` or `all` key: give
it the roles it is meant to delegate. The bootstrap 1-of-N add follows the
same rule. Likewise `force-posture` out of COMBAT releases the containment
like `unlock`, so it needs a key that also holds `unlock` (NN-AUD-083); a
`force-posture`-only key can force COMBAT but not leave it — use
`nn-admin unlock`.

Keep the principle of least privilege: the key that releases COMBAT
does not need `canary-manage`, and a canary operator does not need
`unlock`. The lab runbook's test fixtures grant the roles each suite
needs explicitly, which is why `canary deploy` works there and not
with an untouched install key.

### 1.2 No admin socket (admin.pub or the COMBAT ruleset missing, empty or invalid)

An agent whose `/etc/northnarrow/admin.pub` is missing, empty or holds no
valid key — or whose COMBAT ruleset (`/etc/northnarrow/combat-rules.v4`)
is missing or does not parse — runs on, protecting the host, but opens
**no admin socket**: no
`unlock`, no trusted-installer window, so no upgrade and no `uninstall.sh`
(the units refuse a manual stop, and with the hooks pinned their
enablement links are protected). Since lot M19 it is never silent:

- `systemctl status northnarrow-agent` shows
  `Status: "DEGRADED: no admin socket — /etc/northnarrow/admin.pub missing, empty or invalid; …"`;
- the agent's journal has the ERROR line `admin pub key file missing or
  invalid; admin socket disabled`, and the signed audit log the
  `integrity_drift` row of kind `subsystem_degraded`, detail `admin socket
  disabled: …`;
- for the ruleset: `Status: "DEGRADED: no admin socket — the COMBAT ruleset
  /etc/northnarrow/combat-rules.v4 missing or invalid; …"`, the ERROR line
  `admin socket NOT started: no NetworkIsolator …` and the same signed row
  (`admin socket disabled: the COMBAT ruleset … is missing or invalid`).
  The recovery below applies, with step 2 replaced by copying
  `configs/combat-rules.v4` (and `.v6`) of the release you installed to
  `/etc/northnarrow/` (mode 0644, root's).

`install.sh` no longer ends an install that way (lot M19): when a key file
is already at the bootstrap key's name (`/root/northnarrow-admin.key`, an
earlier install's: a package removal leaves `/root` alone) it leaves that
file untouched, does not trust it, and writes the new
key to the first free `/root/northnarrow-admin.key.<n>`; when no admin.pub
can be made at all it stops (`REFUSED … admin.pub is missing or empty`)
before starting anything. It also syncs every file the agent needs at start
to disk before starting it: a power loss right after an install no longer
brings `admin.pub` (or the install manifest) back empty.

**Recovery** — one boot with both units masked, in which no hook is pinned
(the same exit as `INSTALL_UPGRADE_UNINSTALL.md` §2 and §3):

```sh
# 1. reboot; at the boot menu add to the kernel command line (that boot only):
#      systemd.mask=northnarrow-agent.service systemd.mask=northnarrow-watchdog.service
#    (or, before the reboot: grubby --update-kernel=ALL --args="…" on RHEL-likes;
#     then run grubby --update-kernel=ALL --remove-args="…" in that boot,
#     BEFORE the reboot of step 3, or step 3 boots masked again)
# 2. in that boot, a new admin key — the private half offline, as in §1:
sudo nn-admin init --priv-out /root/northnarrow-admin.key.new \
    --pub-append /etc/northnarrow/admin.pub
sudo sed -i '$ s/[[:space:]]*$/ unlock,audit-read,telemetry-read,trusted-installer,config-manage/' \
    /etc/northnarrow/admin.pub
sync
# 3. a normal reboot: the agent starts with its admin socket
sudo reboot
```

Or remove the agent in that masked boot: `sudo ./deploy/uninstall.sh
--purge` needs no key there. A signed chain that already holds a second
admin key (`rotate-keys add`) keeps the one-key bootstrap closed: re-create
the line of a key you still hold rather than a new one when you can.

---

## 2. Avoiding lockout: the management carve-out

If you administer hosts remotely, full isolation can lock you out before
you can run the unlock. The **opt-in** management carve-out keeps an SSH
path open from a network you declare.

Write your management network (one IPv4 or IPv6 address or CIDR per line)
into a file, and store it as `/etc/northnarrow/combat-allow.cidrs` with an admin
signature — a key whose `admin.pub` line carries `config-manage`:

```
# management jump host / admin subnet
198.51.100.7
10.0.10.0/24
```

```
nn-admin config overlay set combat-allow --file mgmt.cidrs --key <config-manage key>
```

The agent applies the carve-out only as shipped (empty) or with a valid
signature for its exact content (external audit ATP-001): a carve-out
written by hand — or by an intruder adding their own network — is not
applied, COMBAT isolates without it, and the refusal is an ERROR plus a
signed `integrity_drift` entry. The same holds for `combat-rules.v4` and
`combat-rules.v6` (`combat-rules-v4`, `combat-rules-v6`): an unsigned
change, or a deleted file, makes COMBAT apply the rulesets the agent was
built with. `nn-admin config overlay status` shows what the next COMBAT
will use; `install.sh --upgrade` signs a carve-out edited by hand under an
earlier release with the grant key.

- **Default is empty** = full isolation (no carve-out).
- Each entry is allowed **both inbound and outbound**, so an SSH session
  to/from it survives COMBAT.
- The file is **re-read at every COMBAT engage** (never cached) — you can
  store an emergency CIDR from a local console (`config overlay set`, the
  key on removable media) and it applies the next time isolation engages.
- **Fail-secure**: a malformed line is skipped (and logged), never
  widened; an unreadable file applies no carve-out.
- **At most a /8 (IPv4) or a /48 (IPv6)** per line, and never the
  unspecified (`0.0.0.0`, `::`) or a multicast address (external audit
  NN-AUD-095): a typo such as `10.0.0.0/0` would carve out every address
  and COMBAT would isolate nothing. `config overlay set` refuses such a
  line. In a carve-out signed before this rule it stays signed but is
  skipped at every engage with a WARN, and `nn-admin config overlay
  status` shows it ("N lines skipped at COMBAT engage") — sign the file
  again without it.
- It is protected against deletion and replacement, and its content is
  vouched for by the signature, not by file permissions.

> Security note: anything you carve out is **not** contained during an
> incident. Only list networks you trust to reach a possibly-compromised
> host. COMBAT isolates IPv4 and IPv6 (BUG-031): IPv4 entries become
> iptables ACCEPT rules, IPv6 entries ip6tables ones.

When a carve-out is active, the COMBAT engage logs at **WARN** and lists
the CIDRs — they are conspicuous in the audit trail on purpose.

---

## 3. Releasing COMBAT (the normal path)

From a host that has the **private** key and a route to the agent's
admin socket:

```sh
# Check current posture + isolation state first:
nn-admin status

# Release COMBAT (preferred path — signs an `unlock` payload over a
# server-issued challenge, bound to this install's agent_id):
nn-admin unlock --key /path/to/admin.key [--agent-id-file /etc/northnarrow/agent_id]
```

`unlock` stands the ladder down (the per-process egress blocks lifted),
tears down the `NORTHNARROW_COMBAT` chain in both tables and reads them back
(`iptables -S`, `ip6tables -S`); **only once both read back clear** does the
posture leave COMBAT (to ALERTED) and `unlock` print `success`, with what was
released and the isolation per IP family. (`nn-admin force-posture` exists
too but `unlock` is the preferred COMBAT-release path; out of COMBAT it
releases the same way.)

### 3.1 When the release does not take (lab PR 217)

Before lab PR 217 a teardown that failed — `iptables -X` refused, an
`ip6tables` that errored — was answered `success` and recorded as one, and
the posture went to ALERTED with the host still isolated (NN-AUD-243
residue). Now:

- the reply is a failure, **exit 9**: `unlock: verified, but the isolation
  was NOT released — the posture stays COMBAT`, followed by the agent's
  reason per family (`IPv4: FAILED (… read back: the NORTHNARROW_COMBAT chain
  is still listed)`) and its state (`network isolation: IPv4 isolated, IPv6
  clear`);
- the posture **stays COMBAT** (locked); the ladder's episode is closed
  (its egress blocks lifted), so nothing is re-isolated behind you;
- the audit row is `op` `unlock`, `result` `failure: release_failed (…)`,
  with the signer's `key_fp` and `extra.released: false`;
- `nn-admin status` says, per family, whether the table still drops:
  `network isolation : ENGAGED (IPv4 isolated, IPv6 clear)` when the jumps
  could not be removed; a chain left listed without its jumps (an
  `iptables -X` refused) no longer drops and reads `clear`, but the release
  is still a failure until the table reads back without it.

Run `unlock` again (each attempt retries the teardown and the read-back). If
it keeps failing, remove the chain by hand from the console — `iptables -D
INPUT -j NORTHNARROW_COMBAT` (and `OUTPUT`, `FORWARD`, until it fails), then
`iptables -F NORTHNARROW_COMBAT; iptables -X NORTHNARROW_COMBAT`, the same
with `ip6tables` — and `unlock` once more: it then reads the tables back
clear and the posture leaves COMBAT. A `force-posture` out of COMBAT whose
release fails is the same failure (exit 9, `failure: release_failed`, COMBAT
stays). An `unlock` outside COMBAT succeeds when there is nothing to release;
when a stale chain is still in place (a boot teardown that failed, §4) it
tears that down and answers from the read-back.

### 3.2 Signed unlock only; compatibility

`unlock` signs a `SignedPayload` with `op = Unlock` (the challenge, the
time, the install's `agent_id`), 1-of-N, role `unlock`, like every other
admin operation; the audit row names the signer (`key_fp`). The older
signature over the bare challenge (no operation, install or time bound to
it, no signer in the row) is **refused** by the agent whatever it carries:
reply `LegacyProtocolRefused`, an ERROR in the journal, the row `failure:
legacy_protocol_refused` (`extra.protocol: legacy`). There is deliberately
no switch to accept it again — it would be a downgrade of the one
operation that lifts the isolation, and the `nn-admin` that signs the
payload ships in the same release as the agent.

- An **older `nn-admin`** against this agent: it cannot decode the refusal
  and exits 5 (a protocol error); it never reads a success. Use the
  `nn-admin` of the agent's release.
- **This `nn-admin`** against an agent older than lab PR 217: the agent does
  not know the signed unlock and closes the connection; `unlock` exits 5
  saying so. Use the `nn-admin` of that agent's release (or restart the
  agent on the new release: the stale chain is torn down at boot, §4).
- `nn-admin status` against an agent older than lab PR 217 fails to decode
  (the status reply gained two fields, as with every field appended since
  lab PR 193): upgrade the agent with `nn-admin`. The watchdog's ping is
  unaffected (it reads the two leading fields only).

### 3.3 What ISOLATE reports (lab PR 217)

- **Per IP family.** The isolation state is kept per family: a family is
  isolated only once its table was read back holding the COMBAT chain, its
  catch-all DROP and every jump into it; it is clear only once a release
  read it back without them. `nn-admin status` shows both (`--json`:
  `network_isolation_v4`, `network_isolation_v6`; `network_isolation_engaged`
  is either). An `ip6tables` that fails no longer hides behind "ENGAGED".
- **Bounded.** Every `iptables`, `ip6tables` and `nft` invocation is waited
  for at most 10 s, then killed; the step fails with the timeout as its
  reason instead of holding the ladder (and the stand-down of an unlock).
- **Signed and retried.** The ladder records the decision to isolate before
  it acts (`combat_stage` → ISOLATE) and, after each attempt, what the tables
  hold (`combat_outcome`, `stage` ISOLATE, per family, `result` `success`
  only when both families are isolated, else `failure: …` — a family this
  host cannot isolate, e.g. without `ip6tables`, is named there as a hole). The stage reads ISOLATE only once IPv4 is isolated; an
  attempt that left a family not isolated is retried after 5 s, then 10 s —
  three attempts per episode — each one signed. `nn-admin audit read --json
  | grep combat_outcome` lists them.
- **NEUTRALIZE** handles every offender — one it cannot contain no longer
  stops the kill of the others — and signs one `combat_outcome` row (`stage`
  NEUTRALIZE) with each offender's kill and quarantine outcome and the
  host-critical ones spared.
- **Under the `alpha` profile (and `--detect-only`)** nothing is killed,
  quarantined or isolated: the `combat_outcome` rows read `result`
  `would_have: …` ("would have contained N offender(s) …; none contained"),
  each offender `contained: false`, `would_have: true` — never `success`
  (lot 370).

### 3.4 Why the ladder engaged, and against whom (lab PR 245)

Every `combat_stage` row says why the episode opened and whom it acts
against, the INVESTIGATE row included (before this release a COMBAT the
posture reached was recorded with `"trigger": null`, and its INVESTIGATE
row named no offender):

- `trigger` — the posture trigger that moved the posture to COMBAT
  (`AntiTamperDenial`, `ConfirmedIntrusion`, …); `null` only for a forced
  COMBAT. The `combat_outcome` rows carry it too.
- `cause` — the same, with the evidence it cites: `kind`
  `posture_trigger`; every trigger the event raised (`raised`), the kind of
  evidence (`class`), `Decisive` or `NeedsCorroboration`, the earlier
  signals of the actor's scope that corroborated a heuristic
  (`corroborated_by`), whether COMBAT is `locked`, the actor's `scope`, and
  the `event` (its kind, the process it names, its time). A COMBAT forced
  by a signed `force-posture` is `admin_force_posture` with the signing
  keys' fingerprints (`signers`; the `force_posture` row next to it is the
  request itself); `debug_force_posture` in a `debug-trigger` build.
- `offenders` — the PIDs, as before; `offender_details` — each of them, in
  the same order, as the ladder captured it when it attributed it: `pid`,
  its start (`start_ticks` from `/proc`, `start_ns` from its exec event,
  `seen_ns` the time of the event that named it), `exe` (`/proc/<pid>/exe`,
  ` (deleted)` kept) and `cgroup` read at that moment, and `via`: `entry`
  (named by the event that opened the episode), `spread` (spawned by an
  offender: `parent`), `later_entry`. After a NEUTRALIZE nothing of the
  process is left in `/proc`: the row is the record. A path longer than 512
  bytes keeps its last 512, after `…`.
- `added` — on the row a later COMBAT entry writes when it names another
  process while the episode runs (from and to the current stage): that
  process and the later entry's `cause`. The episode's `trigger` and
  `cause` stay the first entry's.

```sh
sudo nn-admin audit read --json | jq -c 'select(.op == "combat_stage") | .extra
  | {to, trigger, offenders, why: .cause.kind, exe: [.offender_details[]?.exe]}'
```

Rows written before the upgrade keep their bytes and their `null`s and
still verify (`nn-admin audit verify`); a reader takes a missing `cause` or
`offender_details` as unknown.

### 3.5 What a response reports: what the host holds, read back (lot 312)

A response's signed row says what the host holds after the action, read
back — for the quarantine, the soft egress block, the throttle and their
release. Where the read-back does not show the effect asked for, the row
is a failure with the reason (`not in effect: …`; the detection record's
`response` says `(not in effect: …)`), or partial with what holds, never a
success. Not read back yet: the nft ruleset once applied in an episode
(re-applied when the scope is another cgroup, not re-read), and
`StripFileCapability` (its removal by path).

- **Quarantine.** Whether an offender's binary is gone is decided on the
  file the agent holds open (no name left anywhere: `st_nlink` 0, as for a
  memfd or a binary unlinked while it ran — vaulted then as evidence, up
  to 16 MiB), never on the ` (deleted)` the kernel appends to
  `/proc/<pid>/exe`: a payload named `x (deleted)` is quarantined like any
  other. The quarantine does to the file only what the offender could have
  done itself:
  - never the system's own files, recognized by identity (device and
    inode), whatever name leads to them: the dynamic loaders, the shells,
    init and systemd, sshd, the agent's own binaries (`refused: a
    protected system file`); a verified name under the protected prefixes
    is refused too, as before. An `/etc/shells` that exists and cannot be
    read leaves the shells unknown: every quarantine is then refused
    (`/etc/shells could not be read …`), the offender's own file too, and
    nothing is changed. It is read as the agent reads a configuration
    file: a regular file only, at most 1 MiB — a FIFO, a device or a
    larger file there is refused at once, and NEUTRALIZE goes on;
  - a non-root offender, only a file it owns; a root offender, any file
    under a VERIFIED name (the payload a user dropped and root ran); never
    a root-owned file reached through a name the agent cannot verify (a
    mount namespace's bind of the host's binaries). Otherwise: `refused`,
    the owner named, nothing touched;
  - a name is removed — the content left to the vault — when it is the
    file's only name. Otherwise the file is neutralized where it is, its
    names kept: emptied when it has no other link (its name not verified,
    or not removed), or when it is a non-root offender's own file whatever
    its links (a second hard link the offender made, `ln x .x2`, or its own
    environment store: every name emptied, the detail saying how many),
    read back empty (`success`); a shared file root or another user owns (a
    package store's binary hard-linked into environments, as conda, pnpm or
    uv do) is never emptied — made mode 000 under every name where the agent may
    change its mode, its content kept, the row `partial` with the owner and
    the link count; where the mode cannot be changed (the unit has no
    `CAP_FOWNER`) nothing changed but the vault, and the row is a
    `failure`.
  `nn-admin response restore` of an entry neutralized in place puts the
  content and the mode back into that same file (checked by device, inode
  and birth time), so every name of it comes back; it creates no name.
  Without a verified name, give `--to` any current name of the file. A
  binary NEUTRALIZE could not open is said so (`NOT quarantined: its
  binary could not be opened (…)`); `binary not quarantined: the process
  exited before NEUTRALIZE could open it` replaces the earlier "no binary
  on disk".
- **Soft egress block (BlockOutbound).** The agent's scope is
  `/<slice>/blocked.scope` from the cgroup root, compared by components: a
  cgroup a user names `northnarrow.slice/blocked.scope` in the subtree
  systemd delegates to it (`user@<uid>.service`) is not it, and a process
  there is moved into the agent's scope like any other. After the move
  `/proc/<pid>/cgroup` is read again; the drop rule is loaded again when
  the scope is a different cgroup (another id) than the one it was loaded
  for. The drop matches sockets by the cgroup they were created in: the
  inet sockets the process held before the move, and sockets passed to it
  later from outside the scope (`SCM_RIGHTS`), keep sending. A process
  holding any is blocked in part — the row is `partial`, "new connections
  blocked; N inet socket(s) opened before the move are not …" — and the
  ladder shortens its INVESTIGATE window as for a failed block;
  NEUTRALIZE's kill and ISOLATE are what end such a connection.
- **Throttle.** A limit counts only where it reads back as the value asked
  for (`io.weight` 10, `cpu.max` 10 %, `memory.high` 100 MiB): a default
  read back is no limit, and the row is partial. A second throttle of a
  process already in the scope keeps the cgroup it really came from.
- **Release** (`nn-admin response release`, COMBAT's stand-down) answers
  `released` only once `/proc/<pid>/cgroup` shows the process back in the
  cgroup it came from; a record whose origin is the agent's own scope (an
  earlier agent's) is not released into it (`the recorded origin is the
  scope itself`).
- **The host-critical guard** spares the SSH service only in the system
  manager's own SSH unit: `/system.slice/[<sub>.slice/]ssh.service` (or
  `sshd.service`, `sshd@…`), one unit, the last component. A
  `ssh.service` nested in a container's scope or in a service's own
  subtree is not it. A cgroup with no unit at all spares a root sshd only
  on a host whose PID 1 is not systemd. On a cgroup v1 host where cgroup2
  is mounted too, systemd's own hierarchy places a process, never the
  unified root.
- **A tree kill's spared processes.** A host-critical process the ladder
  attributes (the SSH service) is refused, its tree untouched. A protected
  process (the agent, its watchdog, init) is spared with its whole tree; a
  host-critical one found below an offender is spared alone. Below a
  spared host-critical root only the offending lineage can be killed —
  the chain from the root down to the attributed offender, and the
  offender's own subtree — never the root's other processes (the other
  sessions under an sshd listener). Each spared pid is in the outcome
  with its reason (`in the tree of a protected process` for the ones
  below a protected pid), next to each killed one.
- **NEUTRALIZE with every offender host-critical** says so, not "no
  offending process attributed".

### 3.6 What the agent never kills or contains (lot M19)

The one comma rule: the product must never break the host it protects. A
dirty boot once had the agent cut the network of the host's own journal
daemon. Besides PID 1, the agent, its watchdog and the SSH service's
listener, these processes are never killed, soft-egress-blocked, throttled or quarantined
by any response — a rule's verdict or the COMBAT ladder:

| Process | Recognised by (`/proc/<pid>/exe` — the host's own file at that path, its `(dev, ino)`: root's, written by no one else, not disowned by the package database — real uid 0, unit of the system manager) |
|---|---|
| `systemd-journald` | `/usr/lib/systemd/systemd-journald`, `/lib/systemd/systemd-journald`; `systemd-journald.service`, `systemd-journald@<namespace>.service` |
| `systemd-udevd` | `/usr/lib/systemd/systemd-udevd`, `/lib/systemd/systemd-udevd`, `/usr/bin/udevadm`, `/bin/udevadm`, `/usr/sbin/udevadm`, `/sbin/udevadm`; `systemd-udevd.service` (and the subtree it delegates) |
| a package manager while it runs | `/usr/bin/dpkg`, `/usr/bin/apt`, `/usr/bin/apt-get`, `/usr/bin/aptitude`, `/usr/bin/rpm`, `/usr/bin/dnf5`, `/usr/bin/zypper`, `/usr/bin/pacman`, `/sbin/apk`; any unit (an administrator's session runs it), in PID 1's mount, PID and cgroup namespaces — never a container's |
| the SSH service's listener (never a session) | `/usr/sbin/sshd`, `/usr/libexec/openssh/sshd`; in PID 1's mount, PID and cgroup namespaces, the **MainPID** systemd records for `ssh.service` or `sshd.service` (on a host without systemd: the daemon init adopted, parent PID 1) |

- **An SSH session is not spared.** Only the listener — the daemon that
  keeps the host reachable — is. A connection's `sshd` or `sshd-session`
  processes (before authentication in the unit, after it in the session's
  scope, a socket-activated `sshd@…` instance), the session's shell, what
  it runs and its tunnels (`ssh -N -D/-L/-R`) get the full ladder: the agent
  cannot tell an administrator's session from an intruder's with a stolen
  key, and logind's record of a session is a file root can write. If the
  ladder kills or contains the session you are logged in with, **the way
  back in is the console and break-glass**: log in on the host's console
  (the hypervisor's or the BMC's for a remote machine) and release COMBAT
  with the offline admin key (§3; with no admin socket, §1.2). A new SSH
  connection reaches the listener too, unless ISOLATE cut the host off
  outside the management carve-out (§2).

- **The response stays at the deny and its record.** What such a process
  attempts against the agent is still refused by the kernel's hooks and
  signed (`NN-L-AT-001`, the posture's triggers); only the kill and the
  containment are not applied. The spared process is in the signed outcome
  with its reason (`system-daemon(systemd-journald)`, …).
- **No ISOLATE for them.** Unlike the SSH service, a spared system daemon
  does not make the ladder isolate the host: a NEUTRALIZE whose offenders
  are all system daemons kills nothing; one beside other offenders kills
  those and stops there.
- **They do not use up the episode.** A NEUTRALIZE that spared only them
  goes back to INVESTIGATE, signed (a `combat_stage` row NEUTRALIZE →
  INVESTIGATE): the next process attributed to the episode gets the full
  ladder (an episode opened as `dpkg` still kills the ordinary process that
  acts next). Their own outbound connects and spawns drive no jump-ahead:
  a spared daemon gets INVESTIGATE at most.
- **Only an episode a trigger opened, and only when every offender is one
  of them.** An episode with no attributed offender — a forced COMBAT, or
  a trigger whose event named no process — keeps the full ladder: at the
  window's end a NEUTRALIZE finds no one to contain and the host is
  isolated. In a COMBAT an operator forced (`nn-admin force-posture`), a
  system daemon attributed later is still never killed, but it escalates
  as any host-critical process does: the operator's order is not held at
  INVESTIGATE by the daemon it happened to name.
- **Only the process itself — and the code it runs in-process.** A
  maintainer script, a udev `RUN+=` program or anything else below them
  is judged as before: attributed to the episode, soft-blocked during
  INVESTIGATE and killed by the NEUTRALIZE at the window's end if it still
  runs — never at once on its lineage alone. Code loaded into the spared process is spared with
  it: an RPM `<lua>` scriptlet runs inside `rpm` (and inside `dnf5`
  through librpm), `dnf5` loads its plugins into itself, and root can
  preload a library into any of them. What that code attempts against the
  agent is still refused by the kernel and signed; it is not killed.
- A copy of the binary run from a shell or shown at the path by a bind
  mount in a mount namespace of its own, as another user, in a container (its own mount namespace, its
  own files), or another binary in their unit is not spared. Python front
  ends (`dnf`, `yum`, `unattended-upgrade`) run the interpreter's binary
  and are not recognised by it; the `dpkg` that `apt` and
  `unattended-upgrade` start is. On EL8/EL9 `dnf` runs the transaction
  in-process through librpm's Python bindings and starts no `/usr/bin/rpm`:
  an ordinary `dnf upgrade` is not spared there. A package manager run
  from a service with its own mount namespace (`PrivateTmp=`, …) is not
  the host's either. A bind or a replacement by root in the host's own
  mount namespace *is* the host's file at that path (root's power, see
  KNOWN_LIMITATIONS).
- Without `CAP_SYS_PTRACE` the kernel refuses the `exe` link and the
  image's `(dev, ino)` with it: no system daemon is spared then on its unit
  alone. The SSH listener still is, as uid 0 and the MainPID of its unit.
- On a host without systemd the host's image and uid 0 decide (and the
  host's namespaces for a package manager); the SSH listener must also be
  the daemon init adopted.

---

## 4. Recovering from an agent crash mid-COMBAT

If the agent dies while in COMBAT, the `NORTHNARROW_COMBAT` iptables
chain would otherwise be left behind, isolating the host with no live
posture state behind it (the "split-brain"). NorthNarrow handles this
**automatically**:

- On startup the agent boots into `OBSERVING`. If it finds a stale
  `NORTHNARROW_COMBAT` chain, it tears it down and logs at **WARN**:
  `"stale COMBAT chain detected at boot — torn down …"`.
- The teardown is signed in the audit chain once it opens (lab PR 180,
  external audit MAIN-013): an `integrity_drift` row of kind
  `combat_reconcile`, `result` `repaired` with `rules_torn_down` — or
  `failed` when the chain could not be checked or torn down, in which case
  the host may still be isolated — `nn-admin status` then says which family
  (lab PR 217: the boot state follows the table read back), and a signed
  `unlock` retries the teardown (§3.1) — or by hand, from the console:
  `iptables -D INPUT -j NORTHNARROW_COMBAT` — and `OUTPUT`, `FORWARD`,
  until it fails — then `iptables -F NORTHNARROW_COMBAT; iptables -X
  NORTHNARROW_COMBAT`, the same with `ip6tables`. Check it with
  `sudo nn-admin audit verify && sudo grep '"kind":"combat_reconcile"'
  /etc/northnarrow/audit.log`.
- For compatibility a line is also appended to
  `/var/lib/northnarrow/combat-audit.jsonl`
  (`{"event":"combat_reconcile","reason":"stale_reconcile",
  "rules_torn_down":N,…}`), unsigned; a missing file is created
  `0600`, the state directory's `chattr +i` lifted for that moment and
  put back (lab PR 188 — before, the line was refused with EPERM when the
  file did not exist).

So after a crash + restart the host comes back on the network on its own.

> **If the threat is still active**, the posture machine will re-confirm
> the intrusion and re-engage COMBAT within seconds. You can also force
> it immediately:
>
> ```sh
> nn-admin force-posture combat --key /path/to/admin.key
> ```
>
> On a COMBAT reached on heuristics (unlocked), the same command locks it
> (lot 314): no decay, and the ladder may isolate.

### A stop in COMBAT (lot 288, #125)

A stop — inside a signed trusted-installer window, `systemctl kill -s
SIGTERM northnarrow-agent.service` then `systemctl start` (what install.sh and
uninstall.sh do: `systemctl stop` and `restart` by hand are refused by the
unit, `RefuseManualStop=yes`), the host's shutdown, the signed admin
shutdown, a sensor pump that ended — never touches the isolation: the stop runs no `iptables`, and the `NORTHNARROW_COMBAT`
chain stays as the run left it. The next start finds it and tears it down
as above (signed `combat_reconcile`); until then the host stays isolated.
An agent that dies in COMBAT leaves the host isolated the same way.

The stop ends in bounded time, in COMBAT or not. Within the unit's
`TimeoutStopSec=5s` (with `SendSIGKILL=no`, a stop job — the host's
shutdown — leaves a process that outlives it running, and install.sh's and
uninstall.sh's stop sends SIGKILL after 10 s, the signed `agent_stop` lost)
the process must end *and* the kernel must release its BPF programs and
links, which took 2.1 to 2.4 s on ubuntu2404 (lot 288's lab: a stop in
COMBAT seen ending by systemd at 2.72 s, one whose decision thread was
stalled at 3.59 s). So the stop has 2 s
from the end of the event loop: each stage that waits — the queued
responses and the canary trips (at most 1 s), the export's thread, the
runtime's blocking tasks — gets at most what is left; a stage that blocks
anyway (a decision thread that does not come back, a lock held, a drop that
waits) is cut by the stop's deadline at 1.5 s:

- before the stop's own signed rows are written, the agent writes, if the
  audit log is free within 250 ms, a signed `subsystem_degraded` row
  (`"source":"stop_deadline"`) that names the stage, the time and whether
  the run leaves the host isolated, and the run's `agent_stop` (its reason)
  when the stop had not signed it yet; then it exits with status 75
  (`EX_TEMPFAIL`; systemd logs `status=75/TEMPFAIL`), at 2 s at the latest
  whatever the note does;
- after them (the `agent_stop`, the heads anchored, the pid file removed),
  what is left is releasing what the process holds, which its exit does in
  the kernel: it exits with the stop's own status, no note.

A stop cut this way: `sudo grep '"source":"stop_deadline"'
/etc/northnarrow/audit.log`. Without the row (the audit log was held by the
stage that blocked), the next start reports the run as ended without
`agent_stop`, as for a crash.

### A second isolation, before CMB-006

Agents before external audit CMB-006 could also isolate the host outside
COMBAT: an `Isolate` verdict of the LLM advisor (itself removed in Wave 4)
installed two nftables chains,
`isolation_input` and `isolation_output` (policy drop), in the
`inet northnarrow` table. That isolation had no management carve-out (an
open SSH session died too), no `unlock` and no `status` line. It no longer
exists — host-wide isolation is the COMBAT ladder's alone — and the agent removes
the chains at start (WARN, and a `legacy_isolation_removed` entry in the
signed audit log). By hand, from the console:

```sh
nft flush chain inet northnarrow isolation_input;  nft delete chain inet northnarrow isolation_input
nft flush chain inet northnarrow isolation_output; nft delete chain inet northnarrow isolation_output
rm -f /var/lib/northnarrow/isolated
```

The rest of the `northnarrow` table holds the per-process outbound
blocks; leave it.

### Known limitation (documented for V1.0+)

This reconcile is restart-scoped only — there is no persistent posture
state across reboots yet, so an attacker who can crash the agent causes
the chain to be torn down on restart, effectively lifting COMBAT. This
is mitigated by the anti-tamper LSM hooks (the agent and watchdog PIDs
are in `PROTECTED_PIDS`; SIGKILL/ptrace against them is denied), and a
successful kill implies kernel-level compromise (the attacker has
already won). Crash-resilient persistent COMBAT is on the V1.0+ roadmap.

---

## 5. Quick reference

| Situation | Action |
|-----------|--------|
| Provision admin key | `install.sh` auto-bootstraps; **move `/root/northnarrow-admin.key` offline** |
| Avoid remote lockout | `nn-admin config overlay set combat-allow --file <cidrs> --key <config-manage key>` |
| Check state | `nn-admin status` (isolation per IP family) |
| Release COMBAT | `nn-admin unlock --key <admin.key>` — exit 0 only once the tables read back clear |
| Release failed (exit 9) | COMBAT stays; retry `unlock`, or remove the chain by hand and `unlock` (§3.1) |
| An older `nn-admin` | refused (exit 5): use the `nn-admin` of the agent's release (§3.2) |
| Re-engage after crash | `nn-admin force-posture combat --key <admin.key>` |
| Lock a heuristic (unlocked) COMBAT | `nn-admin force-posture combat --key <admin.key>` (a transition row names the lock) |
| Crash mid-COMBAT | automatic stale-chain reconcile on restart (see §4) |
| Host cut off by an older agent's nftables isolation | agent restart removes it; by hand see §4 |
| See what the response layer holds | `nn-admin response status --key <audit-read key>` (§6) |
| Release a contained process | `nn-admin response release --pid <pid> --key <response-manage key>` |
| Get a quarantined file back | `nn-admin response restore --vault-id <id> [--to <path>] --key <response-manage key>` |
| Undo what ransomware rewrote (copy on first write, experimental) | `nn-admin remediate ransomware --pid <pid> [--since <time>] [--dry-run] --key <response-manage key>` (§7) |

---

## 6. Undoing a response

A response is not always right: a throttled build server, a blocked
backup agent, a quarantined in-house tool. Three signed verbs undo one,
run by the agent itself over the admin socket (it holds the record of
what it did, and the privileges), each recorded in the signed audit log
with the key that signed it (`response_status`, `response_release`,
`response_restore`):

```sh
# what the agent holds: contained processes (scope, the cgroup each came
# from, whether the pid still names that process), the vault, the stage
nn-admin response status --key <audit-read key>

# a process blocked or throttled by the agent, back to its own cgroup
nn-admin response release --pid 4242 --key <response-manage key>

# a quarantined file, back where it was taken from ...
nn-admin response restore --vault-id <vault id, 32 hex> --key <response-manage key>
# ... or somewhere else, to inspect it first
nn-admin response restore --vault-id <vault id> --to /root/inspect/sample.bin \
    --key <response-manage key>
```

`response status` needs `audit-read`; `release` and `restore` need
`response-manage` (§1.1). `nn-admin status` also shows the COMBAT stage
and whether COMBAT is locked.

What the verbs will and will not do:

- **Release** works from the containment record
  (`/run/northnarrow/containment.json`): a pid the agent did not contain is
  answered `not contained by this agent`. The process goes back to the
  cgroup it came from, never to the root cgroup, and only while the pid
  still names the process that was moved (same start time); otherwise it
  stays where it is and the reply says why (exit 9). During an open COMBAT
  episode the ladder may contain it again: release COMBAT first (§3) when
  the episode itself was the mistake.
- **Restore** writes a **new** file, mode 0600 owned by root: it never
  replaces an existing file and never follows a symlink, and the directory
  must exist (it is not created). The destination defaults to the path the
  file was taken from; `--to` takes an absolute path. Paths under the
  prefixes the quarantine never touches (`/etc`, `/usr/bin`, `/usr/lib`,
  `/boot`, `/var/lib/northnarrow`, `/run/northnarrow`, the agent's
  binaries, …) are refused, also when a directory of the path is a link
  that leads there. The content is checked against the SHA-256 recorded at
  capture before anything is written. The vault keeps the entry: restore
  again elsewhere if needed.
- **A restored file may be malware.** Restore it to inspect it, or after
  you have established it is not; it comes back non-executable (0600) on
  purpose. The agent detects it again if it runs and is still malicious.

Exit codes: 0 done, 9 verified but nothing done (the reason is printed),
7 role denied, 2 bad signature, 5 transport or an agent without the verbs.

## 7. Rolling back ransomware (copy on first write, EXPERIMENTAL)

On a host where the copy-on-first-write guard runs (`install.sh
--cow-guard` and a signed `cow-guard.local`; off by default, lab PR 222,
[the design](https://github.com/northnarrow/northnarrow-new/blob/main/docs/design/COPY_ON_FIRST_WRITE.md)), the agent keeps a copy of each file a
process it does not trust opened for writing in a protected scope, taken
before the first write. Once the process tree is stopped (COMBAT NEUTRALIZE,
a rule's kill, or by hand) — with `auto_restore = true` in `cow-guard.local`
(off by default) the guard restores on its own after NEUTRALIZE or
NN-L-FIM-010's kill, no COMBAT needed for the latter; otherwise:

```sh
# what would be restored (nothing is written)
nn-admin remediate ransomware --pid 4242 --dry-run --key <response-manage key>
# restore the files the tree rewrote (renamed .locked copies go to the
# journal's evidence/ directory)
nn-admin remediate ransomware --pid 4242 --key <response-manage key>
# or, for every writer, each file's earliest copy taken since a time (Unix
# seconds or RFC 3339): the content before the attack only if the attack
# began after it. With --pid too, an entry must meet both.
nn-admin remediate ransomware --since 2026-10-20T14:00:00Z --key <response-manage key>
```

A file someone else changed after the attack, as far as the guard saw, is
not overwritten: the original is written beside it
(`<name>.nn-restored-<entry>`) and both are reported. What the guard saw:
the write-opens after the copy (kept in memory, the last 8 per file, lost
when the agent restarts — then only a newer mtime counts), another file or
a reused inode at the path; a 0-byte file is never copied. A file whose writer still runs is skipped. Every file is a signed
`cow_restore` row; `nn-admin status --key` shows the guard, its copies and
what it could not protect. Exit codes as §6.

Related: `configs/combat-rules.v4`,
`crates/nn-linux/src/anti_tamper/network_isolate.rs`,
`crates/nn-core/src/anti_tamper/combat_allow.rs`.
