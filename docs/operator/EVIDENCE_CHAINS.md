# Evidence chains: verification and what to do when it fails

The agent keeps its evidence in signed, hash-chained files: the audit log
(`/etc/northnarrow/audit.log`), the canary registry and access log, and the
rotating detection, triage-status, netflow and FIM drift logs under
`/var/lib/northnarrow` (each with numbered archives and a
`.manifest.jsonl`). From lab PR 160 the agent also proves that rows were
not removed: rows carry their position (`seq`), the head of every chain is
anchored in `/etc/northnarrow/chain_heads.json`, and the rotating logs
checkpoint their active file in their manifest. Design (source
repository, not shipped with the release):
<https://github.com/northnarrow/northnarrow-new/blob/main/docs/design/EVIDENCE_CHAIN_COMPLETENESS_DESIGN.md>.

## What runs, and where to look

| When | What | Where the result goes |
|---|---|---|
| every start, before anything opens | anchored heads and checkpoints compared with the files | ERROR `chain integrity: evidence missing or altered` + signed `integrity_drift` |
| every 5 minutes while the agent runs, and at its stop (the head anchor; lot 295) | every anchored head that moved: is it still in its file? | a head cut, emptied, rewritten or deleted while the agent ran: ERROR + signed `integrity_drift` with `at_boot: false`, before the anchor takes the head as it is now |
| every start, at open | canary registry rows (all), canary access rows (last 256), audit row numbers | same |
| every start, after the canary chains open | the access log's first-trip rows of the canaries the registry holds armed (lab PR 260) | a trip the registry does not record: ERROR `canary: a trip the registry did not record` + signed `canary_trip_recovered` + a `trip` row; the canary stays tripped |
| a start refused while the audit log cannot take the refusal (it is the gate: not writable, its chain broken) | the refusal signed with the agent's key in a chain of its own, a new file in `boot-refusals/` beside the pid file (`/run/northnarrow/boot-refusals/refusal-<random>.jsonl`), its first row `boot_refusal_fallback` naming the audit log's head (lab PR 262, review #466; `BOOT_INTEGRITY.md` §7) | ERROR `refused boot recorded in the fallback chain`; `sudo nn-admin audit verify --from <that file>` |
| every start, once the audit log is open | each fallback chain, read once, verified with the agent's key and bound to the audit log (its first row a fallback chain's, this agent's id, the head it names this log's, not recorded before) | a signed `boot_refusals_recovered` per file (`recorded`, or `refused` with why for anything else, none of its content) before the boot's `agent_boot`; the file removed |
| after the start, in the background | last 4 MiB of each rotating log's active file | signed `chain_verify` (`ok`/`broken`, each broken log with its `class`) + `integrity_drift` `chain_verify_failed`, at every start while the lines are there |
| every `nn-admin detections` | the rows served | rows that do not verify are left out; ERROR + `chain_lines_unverified` |
| on demand | `sudo nn-admin chain verify` | `OK`/`BROKEN` per chain, exit 8 on any problem |

`chain verify` may run while the agent writes and rotates: each pass takes
the archives' names before and after it, and a pass during which they
changed is done again (lot M13): it never says `OK` over two states — a
check that read the archives before a rotation and the active file after it
verified only a prefix. A rare false `BROKEN` remains possible while the
retention runs (the manifest's `Evicted` rows follow the removal of the
archives): run it again. Four passes
that all saw a rotation give `BROKEN` ("rotated during each of 4 passes"):
run it again. An archive whose `Rotated` row the signed manifest holds, past
the newest archive on disk and with no `Evicted` row, is `BROKEN` too: the
newest archives were removed.

Signed findings: `sudo nn-admin audit read | grep integrity_drift`. The
journal: `journalctl --namespace=northnarrow -u northnarrow-agent`.

Forward the journal off the host: each anchored head is an INFO line
(`chain head anchored`, with `chain`, `seq`, `bytes`, `entry_hash`). With
one of those kept elsewhere, `sudo nn-admin audit verify --from
/etc/northnarrow/audit.log --expect-head <entry_hash>` (or `--min-seq N`)
exits 8 if the audit chain no longer reaches it — the check that still
works when every file on the host was rolled back together.

The agent's unit lets journald keep up to 50000 of its lines per 30 s
(`LogRateLimitBurst=`, external audit DEP-017; journald's default is 10000
and drops the rest of a burst, head lines included). A line journald did
drop shows as `Suppressed N messages from northnarrow-agent.service` in
the same journal. Sealing (optional): `sudo journalctl --setup-keys` writes
the host's sealing key (`/var/log/journal/<machine-id>/fss`); journald,
the `northnarrow` namespace's instance included, then seals each persistent
file it opens afterwards — the next one after `sudo journalctl
--namespace=northnarrow --rotate` (`Seal=` is on by default and does
nothing without a key). Keep the verification key it prints off the host,
and check with `journalctl --namespace=northnarrow --verify
--verify-key=<key>`. Sealing shows a file changed after the fact; it does
not stop root from removing the files, which is what the forwarded copy is
for.

### The read verbs' answers (`fim report`, `net flows`, `net listeners`, `canary list`)

They read a log's active file, then its archives newest first, unverified
(`chain verify` is the check), within the frame's budget; `truncated: true`
says older matching rows may exist that are not in the answer. Lot 298
(external bug hunt BUG04, BUG06, BUG07): the answer is the newest rows,
contiguous — a row is never returned when a newer one was left out for the
budget; an archive that is there and cannot be read (not a regular file,
its open refused) ends the answer with `truncated` (a missing one is
skipped silently, as an archive evicted meanwhile); with `--since`, a row
stamped before it that follows rows at or after it (the clock stepped back)
no longer stops the read before the archives: they are read on, and the
answer says `truncated` (the order the stop relies on does not hold). A
row stamped before `--since` at the very head of a file stops it only when
the next, older file's last row is before `--since` too — rows in order
(lot 319, third bug hunt, BUG06's partial: the archives were left unread,
untruncated, also when the clock had stepped back before a file's first
row). That row at or after `--since` reads on, with `truncated`. One case
is left (the review of #544): a clock step-back that lasted across a
rotation — the older file's last row and the newer file's head both stamped
before `--since` — still stops the descent, untruncated, and rows of the
older files at or after `--since` are not in the answer; `nn-admin chain
verify` and the files themselves still hold them. A
`--since` past what a row's time can say (beyond year 9999, or 2^63
seconds and more) keeps no row: it kept every row (lot 319). A row longer
than the whole frame is skipped with `truncated`, as before.

### The actions chain (R12c, lab PR 270)

`/var/lib/northnarrow/detections/actions.jsonl` (`--actions-file`; its
archives and manifest beside it, 16 MiB × 8 archives, `NN_ACTIONS_CAP_BYTES`
overrides the cap, never below 1 MiB, reported as weakening by the
self-integrity check) holds the record of every action the agent carries
out on its own decision — a rule's response, a step of the COMBAT ladder
(the soft egress block and its release, a kill tree, a quarantine, the
isolation), an exec quarantine's kill or quarantine, the copy-on-write
guard's automatic restore. **No action without a signed record** (without
an attempt at one: below): each action's `intent` row is written before it
acts — synced before it when the action outlives a restart of the host (a
quarantine, a capability strip, a restore), with the outcome otherwise (a
kill, a block, a throttle, the isolation) — and its `outcome` row after (`success`, `failure`, `partial`, `would_execute`
in detect-only, `not_run`, `abandoned` when the code holding it panicked).
The two share `run` (the agent run, 16 hex digits, named in the start's
journal: `actions journal: this run's id`) and `action` (its number in the
run). An `interrupted` row, written by a later start, answers an intent of
an earlier run that has no outcome — the agent stopped, crashed or was
killed between the two: whether that action took effect is not known; it
carries the intent it answers (`intent`, as the intent row said it; lot
298 — an older agent's has none, and the export maps it from the intent it
kept, `EXPORT.md` §6); the
same start signs a `response_interrupted` audit row naming them and
`nn-admin status --key` counts them (`intents of an earlier run without an
outcome`). R12c-3: a `stalled` row names an action still running past the stall
bound (10 s; its intent's number, how long so far — its outcome row still
comes when it ends); a `run_started` row opens each run (after the start
answered the earlier runs' open intents) and a `run_ended` row closes a
clean stop: a run without its `run_ended` crashed, and the next start reads
back to its `run_started`. An `overflow` row names the responses decided and never run —
displaced or refused by the full response queue (a Critical kill is never
refused: it goes past the capacity), or still queued at the stop (stage
6). `sudo nn-admin chain verify --log actions` verifies it;
the record budget never limits it. A row the chain could not take (the
log not open: no key, a write refused) is logged whole at ERROR (`an
action's row is NOT in the signed actions chain — this line is its
record`) and counted (`rows not in the chain`); the action still runs.

Its rotation (lot 296): the rows are written by the response threads, which
may not lift the state directory's `+i` (they hold no
`CAP_LINUX_IMMUTABLE`). Before lot 296 their rotation sealed the active
file, failed the rename, and every later row was lost (the ERROR above,
one per row) until the next start. Now such a thread seals nothing: its row
goes on in the active file past the cap (WARN `this thread may not rotate
the log`, once), and the chain's rotation thread `nn-actions-rotate` (the
writer's role) rotates it within moments (INFO `the actions chain rotated
on its rotation thread`). If even that thread cannot (ERROR `could not
rotate on its rotation thread`, once), the rows still go on past the cap,
none lost; the heartbeat's signed head shows the file's size.

### The heartbeat chain (R12c-2, lab PR 270)

`/var/lib/northnarrow/heartbeat.jsonl` (`--heartbeat-file`; 4 MiB × 4
archives) holds a signed beat every 30 s (`NN_HEARTBEAT_SECS`): numbered
across runs, with the loss of every stage, the actions chain's counts and
the heads of the audit and actions chains. It is verified with the others
(`sudo nn-admin chain verify --log heartbeat`) and read from another host
by `nn-admin heartbeat watch` — `HEARTBEAT.md`.

### The watchdog's witness chain (lot 374)

`/var/lib/northnarrow/witness/witness.chain` is the watchdog's own record
of the agent's role, so that the agent's vacancy and the process that took
it are never recorded only by that process. One JSON row per line: `v`
(the row's format, now 1), `seq` (from 0), `prev` (the SHA-256, hex, of the line before it; empty for
the first), `at`, the watchdog's `tgid`, its `key`, `kind`, `detail`,
`sig`. The key is an Ed25519 key the watchdog makes at its start and keeps
in its memory for its life; its public half is published in a sealed
memory file of the watchdog's, never on disk.

| Kind | Written when |
|---|---|
| `witness_opened` | a watchdog life's first row: its key, the row it continues or why the previous chain was set aside, and the host as that start read it (`/etc/ld.so.preload` by size and digest, the count of drop-in directives that change our units' code) |
| `role_vacated` | the agent exited outside a signed window: its pid, the cause as systemd recorded it for that process (an OOM kill in its unit, a signal, an exit status; "not known" when systemd has not recorded it in time; with a SIGKILL, the slice's `oom_kill` count when it rose during the agent's life, the cause then not known), what the shutdown marker said, what the host would give a successor |
| `role_released` | the agent stopped by a shutdown the admin quorum signed: no successor follows |
| `role_released_in_window` | the agent stopped cleanly (exit status 0 or SIGTERM, or its stop cut at its deadline: exit status 75, `stop_deadline`, named in the row) inside a signed trusted-installer window, as the kernel marked its exit (the operator's restart or stop): as `role_vacated`; another exit inside a window is `role_vacated` |
| `role_succeeded` | the agent's unit's clean restart took the role: its pid, parent and cgroup, nothing foreign in its environment and executable mappings; the host before its start |
| `role_successor_foreign` | a process that is not that took the role: it holds the role the kernel gave it, and the watchdog does not re-register it; its pid, parent and cgroup, the loader variables and executable mappings not expected that it shows (names only) |
| `role_successor_unconfirmed` | the agent's unit's clean restart took the role, but a library it maps was replaced on disk since it mapped it and is not the watchdog's own copy (its identity not confirmed; re-registered all the same) |
| `role_taken_by_another_start` | the role taken by a start the watchdog did not make: the process had started before the watchdog judged the host, outside a signed window; what it shows, and the host as read after its start |
| `role_respawn_held` | the watchdog held a start of the agent: `/etc/ld.so.preload` or a library it names, a drop-in that changes our units' code, or systemd's copy of the agent's unit, new or changed since its start (named; never a file's contents or a value) |
| `respawn_gate_reference_moved` | the host as a signed trusted-installer window left it became the reference of the watchdog's later judgements (the same counts as `witness_opened`) |
| `witness_chain_cut` | the first row of a new chain: the previous one no longer ended at the watchdog's last row (what it expected, what it found; set aside as `witness.chain.cut.<time>`) |
| `witness_chain_torn` | an append of the watchdog's failed part-way (a full disk, an I/O error): its partial row removed, the chain ends at its last whole row again |
| `role_found_vacant` | a watchdog start found the agent's role already vacated |

- At each of its rounds the agent certifies the verified watchdog's key,
  read from the watchdog's own descriptor table — one
  `witness_key_certified` entry per key, op `witness` — and imports the
  rows after the last one it imported into the audit log: `role_vacated`,
  `role_found_vacant`, `role_successor_foreign`,
  `role_successor_unconfirmed`, `role_taken_by_another_start`,
  `role_respawn_held` and `witness_chain_cut` as `witness_row`
  (`integrity_drift`, High); the others as `witness_note` (op `witness`);
  a row whose key it never certified as `witness_row_uncertified` (High).
  A watchdog the agent does not register — not its unit's clean restart
  (`watchdog_successor_foreign`) — has no key certified: each of its rows
  is `witness_row_uncertified`.
- Only the watchdog writes the chain: the kernel refuses the agent, a
  worker and every other process a write, truncation, rename or removal
  of it outside a trusted-installer window, through any of its names
  (`ROLE_WRITE_INODES`, the watchdog's role: the refusals follow the
  file), and a new name for it in the witness directory. A hard link to
  it made outside the agent's directories is neither refused nor recorded
  (the source of a hard link is not checked); writing, truncating,
  renaming or removing through it is refused and signed, and the extra
  name stays until it is removed inside a window (lot 384). The watchdog checks that it still ends at its last
  row before each row and at a regular interval.
  Its position is `witness.imported`, beside the chain. A row changed or
  removed, a line that is not a row, or a chain that no longer holds the
  last row imported is `witness_chain_broken` (High).
- A chain that does not verify at a watchdog's start is kept as
  `witness.chain.1` and a new one is opened; past 512 KiB too, at its
  start or within its life, its first row naming the old one's last (the
  agent's import continues in `witness.chain.1`).
- A watchdog that cannot open its witness records it, and the agent signs
  `witness_unavailable` (High); it tries again at each witness tick (30 s).
  At a start inside a signed window the record waits for the first tick,
  and is made only when that tick still cannot open it.
- `nn-admin chain verify` does not read `witness.chain`: the agent checks
  each row against the key it certified when it imports it, and the
  imported rows are verified with the audit log.
- Each row is also an INFO line of the watchdog's journal (`witness row
  signed`): `journalctl --namespace=northnarrow -u northnarrow-watchdog`.
  To check a row by hand: `sig` is the Ed25519 signature, by `key`, of the
  row's JSON with `sig` empty (the fields in the order above), and `key` is
  the one a `witness_key_certified` entry of the audit log names.

## Exit codes of the verifiers

Stable (scripts may rely on them; external audit MAIN-014, EVD-017, lab
PR 190):

| Command | 0 | 1 | 8 | 17 |
|---|---|---|---|---|
| `nn-admin chain verify` | every chain verifies (and the anchor, when there is one) | the agent public key could not be loaded | at least one `BROKEN` line; every chain is still reported, one damaged chain does not hide the others | without root: a chain's file or directory is not readable (permission, not damage); nothing is verified: run it with `sudo` |
| `nn-admin audit verify --from F` | the chain is intact (a missing or empty file is 0 rows) | `F` or the key cannot be read (I/O, permissions) | the first row that does not verify, or the first line that is not a row, with its line number and the rows verified before it; or `--expect-head`/`--min-seq` not reached | (not used) |
| `nn-admin audit read` | every line was a row | the log cannot be read, or stdout was closed | some lines are not audit rows: each is named on stderr (`audit: line N of F skipped: …`, the first 100, then the count), and every row before and after them was printed | (not used) |

What the verifiers report instead of stopping (before lab PR 190 they
aborted or stopped at the first bad line):

- **A line that is not a row** — cut short (`the last line, cut short (no
  newline)`), not JSON, not UTF-8, or longer than 16 MiB (`… bytes, longer
  than 16777216 bytes: not read`; no row the agent writes comes near it,
  and such a line is never read into memory). `audit verify` and `chain
  verify` report a broken chain at that line (`line N: not an audit row
  (…); K row(s) verified before it` for the audit chain, `malformed line
  N` for the rotating logs and their manifests, N counted from 0 there);
  `audit read` skips it and prints the rest — read the rows after it,
  they may be the ones that matter.
- **A sealed archive without its terminator** (`archive N (…) has no
  terminator: it is empty or was cut before its last line`): that rotating
  log is `BROKEN`; the next chains are verified and reported as usual.
- **A line after a file's terminator** (`file F: entry N: a line after the
  file's terminator (…)`; lot 298, external bug hunt BUG29): a sealed file
  ends at its terminator, and the writer appends nothing after it. Genuine
  lines replayed there from the next file (which roots at that terminator)
  used to verify and be counted twice; a second terminator, or a line
  after the terminator of an active file whose rotation was interrupted,
  is the same finding. That rotating log is `BROKEN`.
- **Archives past seq 999,999** are named with seven or more digits
  (`detections.jsonl.1000000`) and are listed, rotated out and verified
  like the others. Any other spelling of a number (`.00099`, `.0123456`)
  is not an archive of the log.

The verifiers read one line at a time: a large chain costs the memory of
its longest line, not of the file. `audit read` does not verify signatures;
use `audit verify` or `chain verify` for that.

Signatures are checked strictly (Ed25519 `verify_strict`; external audit
FIMP-013, lab PR 197) by every verifier of these chains — `nn-admin audit
verify` and `chain verify`, the agent's checks at open and in the
background, the head anchor, the FIM baseline: a public key or a signature
`R` of small order is refused. Every row the agent signed passes; the rows
and their pre-images did not change. A `--agent-pubkey` of small order makes
the first row fail (`agent_sig invalid`): check that the key given is the
agent's (`agent.sig.pub`, or the hex kept off the host).

## Line formats: what a signature covers (lab PR 204)

One agent key signs every chain. What its signature binds, per chain (external
audit EVD-007, EVD-008, EVD-023):

| Lines | Pre-image signed | The bytes on disk |
|---|---|---|
| rotating logs (detections, status events, netflow, FIM drift, actions, heartbeat): data lines, terminators and manifest rows with `fmt_ver` 3 — every line this version writes | `SHA-256("northnarrow/chainlog/<log>/<line type>/v3\0" ‖ prev_hash ‖ line)`, `<log>` one of `detections`, `status_events`, `netflow`, `fim_drift`, `actions`, `heartbeat`, `<line type>` `data`, `terminator` or `manifest` | must be the canonical serialisation of the line |
| the same logs, lines without `fmt_ver` or with `fmt_ver` 2 (written before this version) | `SHA-256(prev_hash ‖ line)`, the same for every log and line type | not checked; counted |
| `audit.log`, `canaries.jsonl`, `canary_access.jsonl`, numbered rows (`seq`, lab PR 160 on) | `SHA-256("northnarrow/audit/v2\0"` (or `canary-registry`, `canary-access`) `‖ prev_hash ‖ row)` | must be the canonical serialisation of the row |
| the same files, rows without `seq` | `SHA-256(prev_hash ‖ row)` | not checked; counted |
| FIM baseline, `netflow_listeners.jsonl` | `SHA-256(prev_hash ‖ row)` | not checked |

*Canonical* means: the verifier decodes the line, serialises it again (hash and
signature included) and finds the same bytes. The hash is computed over the
decoded line, so before this version a line with a key the agent never writes
(`"injected":"x"`), its keys in another order, spaces, or a value spelled with an
escape (`\u0072ecord`) decoded to the same line and verified. Such a v3 line or
numbered row is now refused; an older line still verifies as it always did and is
named in the summary.

What `nn-admin chain verify` / `audit verify` print for it (exit 8):

- `file F: entry N: a v3 line not in its canonical form (the bytes on disk are
  not what the agent wrote: a key added, reordered or re-spelled)` — a rotating
  log, its archives or manifest (N counted from 0, empty lines included).
- `entry N: a numbered row not in its canonical form (…)` — the audit chain or a
  canary chain (N counted from 0 over the rows). A `\r` before a row's
  newline is a byte the agent did not write: the canary chains' rows are
  split on the newline alone (lot 298, BUG09: `\r\n` passed), so a numbered
  row ending in `\r` is refused here and an old-format one is counted.
- `file F: entry N: a line in the old format (v1/v2, untagged pre-image) after v3
  lines` — the agent writes v3 only; an old-format line after the first v3 line
  of a log (or of its manifest) was put there.
- `file F: malformed line N: fmt_ver K: a format this reader does not know (it
  reads up to 3)` — a line from a newer agent, or a forged version.
- `entry_hash mismatch` at a line that decodes fine: a line signed for another
  log or another line type (a manifest copied from another log, a line moved
  between logs) recomputes to another hash.

On a host upgraded from an earlier build the `OK` lines say what is still in
the old format: `…, 12 line(s) in the old format (untagged pre-image) before the
v3 ones` for a rotating log, `…, 3 old-format row(s) not in canonical form
(bytes the signature does not cover)` when some of those were rewritten. The
old lines leave with retention (the rotating logs) or stay (the flat chains,
which are not rotated); they are the residual: an old line can still be moved
between two logs of the same shape, or rewritten in bytes, without breaking its
signature. The agent's checks at open (the tail of a rotating log, the canary
chains, the head anchor) apply the same rules: a v3 line not in canonical form
is not a head, is cut from a torn tail like a line whose hash fails, and a
canary row in that state is not applied.

**Readers older than the agent.** Upgrade `nn-admin` with the agent
(`install.sh --upgrade` and the packages do). An `nn-admin` built before this
version reports every rotating log that holds a v3 line `BROKEN` (`entry_hash
mismatch` at its first v3 line or manifest row, exit 8); the flat chains are
unaffected. `nn-admin` 0.0.1 has no reader of the rotating logs (its `audit
verify` already needs the newer `nn-admin` since lab PR 160). An agent older
than this version, put back over v3 files, does not verify v3 lines: at its
start it cuts up to 16 trailing v3 lines of an active file or manifest that
still ends in old-format lines (attested as `torn_tail_repaired` in the
manifest), or keeps the tail as `tail_unverified`; its background check reports
`chain_verify_failed`; its read verbs leave v3 rows out. Downgrading the agent
after this version has written is not supported.

## When a check fails

1. **Keep the evidence first.** Do not reinstall, restore or delete
   anything yet. Copy off the host: `/etc/northnarrow/audit.log`,
   `/etc/northnarrow/agent.sig.pub`, `/etc/northnarrow/chain_heads.json`,
   `/var/lib/northnarrow/*.jsonl*`, `/var/lib/northnarrow/detections/`
   and the journal (`journalctl --namespace=northnarrow -o export`).
2. **See the whole picture.** `sudo nn-admin chain verify`; note every
   `BROKEN` line. Off the host, the same command on the copies with
   `--state-dir`, `--audit-log`, `--heads` and `--agent-pubkey <hex of
   agent.sig.pub>`.
3. **Read the kind** (the `kind` of the `integrity_drift`, or the text of
   the `BROKEN` line):

   | Kind | Meaning |
   |---|---|
   | `chain_truncated` | the file is shorter than its anchored head or checkpoint: rows were cut from its end (an emptied file too) |
   | `chain_missing` | the file is gone — or an archive that held an anchored head or checkpoint is gone and no signed `Evicted` row of its manifest says retention dropped it (lot 295) |
   | `chain_rewritten` | long enough, but the anchored line is not where it was: the file was rewritten |
   | `chain_archives_missing` | a rotating log has fewer archives than when it was anchored |
   | `active_file_missing` | a rotating log's active file was deleted after a rotation |
   | `chain_sequence_broken` | a row is missing or was inserted before the end (`seq` out of place, or a link broken) |
   | `chain_lines_unverified` | rows whose hash or signature does not verify (forged or altered); they are not applied or served |
   | `chain_verify_failed` | the background check of a rotating log failed; the detail names the class and where (below) |
   | `chain_heads_unverified` | the anchor file holds no genuine snapshot (replaced or altered) |
   | `chain_heads_missing` | the anchor file was removed after anchoring had started |
   | `agent_id_changed` | the agent signs as another `agent_id` than the chain's last row (`from`, `to`): `/etc/northnarrow/agent_id` was removed, replaced or unusable while the agent was stopped (`source`: `minted`, `loaded`, `unavailable`) |

4. **Find the window.** These files can only be changed with the
   anti-tamper hooks out of the way: look in the audit chain, just before
   the finding, for a `trusted_installer_grant`, an `agent_boot` whose
   `previous_run` says `abrupt` (a start refused by a gate is not a run: it
   neither ends the run before it nor makes the next one say `abrupt`; lot
   298, BUG16) or `boots_without_agent` (lot 387: whole boots without the
   agent before this start — a window with no hook at all), other
   `integrity_drift` entries, and for
   the time the rows went missing (the anchored head's `seq` and the
   `chain.head` journal lines say what was there).
5. **Treat it as an incident.** Missing evidence means someone with root
   and a degraded window wanted it gone. Investigate the host as
   compromised; the rows that remain still verify and are still evidence.
6. **Acknowledge it, once investigated** (lot 379). `nn-admin status --key`
   keeps listing the finding as an `integrity:` degradation, with the
   audit row that signed it, until you do: `sudo nn-admin integrity
   acknowledge --through <row> --note "<what you found>" --key <key>`
   ([below](#what-nn-admin-status-holds)). The chain stays broken for
   `chain verify`; the acknowledgement is a signed row of its own.

### What `chain_verify_failed` says (lab PR 256)

The detail starts with `the last 4194304 bytes do not verify:` and names
the file, then one of these classes (the `class` of the log's entry in the
signed `chain_verify`):

| `class` | The detail | Meaning |
|---|---|---|
| `signed_by_another_key` | `K of the M lines checked are signed by another key, from <first> to <last>: each one's entry_hash recomputes and its link to the line before it is intact, but its signature does not verify with this agent's key (agent.sig.pub <8 hex>…)` | the lines are as they were written and in their place, but this agent's key did not sign them: a regenerated agent key, another agent process with its own key writing this file — or forged lines. Every such line of the window is counted |
| `content_altered` | `<line>: its entry_hash does not recompute (…)` | the line was changed after it was written |
| `link_broken` | `<line>: its prev_hash … is not the entry_hash … of the line before it` | a line was removed, inserted or moved |
| `malformed`, `not_canonical`, `legacy_after_v3` | `<line>: a malformed line (…)`, … | not a line this agent writes there (see the line formats above) |
| `unreadable` | `cannot be read: …` | the file could not be read |

A line is placed as `line N (byte B, ts T)`: `B` is the offset of its first
byte in the active file, `N` its line number (from 1) when the file is
shorter than the window, `T` its `ts` when that is a plain timestamp. In a
longer file the window starts inside it and only the offset is given (`the
line at byte B`): earlier versions counted `entry N` from the window's first
line, which was not the line's place in the file. The classes other than
`signed_by_another_key` stop the check at the first line, as before, and
add how many lines another key signed before it. Each class is a
`chain_verify_failed`; the file's truncation, removal or rewrite are the
start's own findings (`chain_truncated`, …) and are reported apart.

**Lines signed by another key.** What to do:

1. `sudo nn-admin chain verify`: every chain, the manifests included (the
   first failing line of each, `signature invalid (its entry_hash
   recomputes: …)`), exit 8.
2. Compare the key: `head -c 8 /etc/northnarrow/agent.sig.pub` against the
   `agent.sig.pub` the detail names; a regenerated key is the case below
   ("Expected once"): every older line fails, from the first line of the
   file.
3. Find the writer: a writer that met this agent's tail recorded a
   `tail_unverified` row, signed by its own key, in the log's
   `.manifest.jsonl` (`sudo grep tail_unverified
   /var/lib/northnarrow/detections/detections.jsonl.manifest.jsonl`); the
   `ts` of the first and last line give the window. Look in the audit chain
   and the journal of that window for what ran as root.
4. On a lab or CI host, the privileged e2e suites ran as root before lab PR
   256 with agents of their own key that wrote the installed agent's logs
   (lot 255): rows in that window from the suites' rules and fixtures
   (`bpftool`, `fim_child_…`) are theirs. Any other case is an incident
   (step 5 above).

## What `nn-admin status` holds

Lot 379 (pre-alpha Phase 7, F7-1; Phase 3-bis, F3b-6). Every signed
integrity finding is a degradation of the agent's status as well:
`nn-admin status --key` lists each as an `integrity:` line — its kind,
what it is about (the chain, else its detail), when its row was signed and
the row's position in the audit chain (`audit row N`) —, `sensors` says
`DEGRADED`, the trust level is at most L2, and the capability manifest and
the heartbeat carry it. Until then a cut chain, an unauthorized overlay or
a modified default list left `sensors: OK — no degradation`: only the
journal's ERROR and `nn-admin chain verify` said them.

The rule. The audit log keeps it from its own rows, at each append and at
each open (a restart reads the chain again: it clears nothing):

- **The evidence findings** — the kinds of the table above (a chain cut,
  rewritten, missing or unverifiable, its rows unreadable), the watchdog's
  witness chain broken (`witness_chain_broken`), `agent_id_changed` and the
  overlays' rollback floor reset (`overlay_rollback_floor_unavailable`) —
  are held until a signed acknowledgement covers them. No later state is
  clean: the alteration stays in the evidence for good.
- **The deaths of the agent's and the watchdog's roles** (pre-alpha Phase
  7b, F7-6) — the agent's crash, kill or OOM (the witness's row, signed by
  the start that follows it: `witness_row`), the watchdog gone
  (`watchdog_gone`, `witness_row_uncertified`: a row only the new
  watchdog's own claim vouches for), both roles found vacated, a successor
  not confirmed or foreign — are held until acknowledged too: the restart
  the death caused is no clean state. The witness records the agent's
  release inside a signed window (maintenance) as a note, not held; the
  agent's round names a verified watchdog it no longer finds
  (`watchdog_gone`), held. Lot 388: not when the watchdog's own clean stop
  (its pidfile removed) came with the host's shutdown (PID 1 is
  `systemd-shutdown`: at every reboot it signals the agent and the
  watchdog at once, and a round that landed between the two stops signed a
  death, so `nn-admin status` said `DEGRADED` after a normal reboot now and
  then), inside a signed window, or during the agent's own stop: a
  `watchdog_stopped` note (op `witness`), never held. A kill, an OOM or a
  crash (its pidfile left, or a successor's pidfile) stays the death in
  every case; a restart of the watchdog alone in a window that the round
  sees only once the successor runs is one too (acknowledge it then). A
  worker's death (`worker_parse`) is a degradation of the run, as before —
  but not its end by the stop's `SIGTERM` in the host's shutdown, a signed
  window or the agent's own stop (lot 388, `WORKERS.md`).
- **The witness rows of a key not certified yet** (the review of #586,
  P2-2). A restart of both units (`install.sh`'s upgrade, the documented
  restart) can let the agent read the new watchdog's first row before it
  verified that watchdog. Such a row waits, at most four rounds of 30 s,
  while the watchdog it names still runs and publishes the key that signed
  it; the agent certifies that key at its next round and imports the row
  as a note. A key no live watchdog vouches for is imported by the row's
  declared kind: a vacancy or a successor as `witness_row_uncertified`
  (held until acknowledged, a death), a bookkeeping row (a life opened, a
  release, a clean succession) as `witness_note_uncertified` (held while
  found). A watchdog the agent does not register (a successor that is not
  its unit's restart, `watchdog_successor_foreign`) still publishes its
  key, which the agent never certifies: its rows are imported by their
  declared kind once the four rounds are over — about two minutes after the
  agent's start, never lost, never as a certified `witness_row` or
  `witness_note`.
- **The attack-class events of the run** (the review of #586, P3-2) — a
  shutdown marker the watchdog refused (`shutdown_marker_rejected`), the
  admin socket removed (`admin_socket_removed`) or reached by a peer it
  refused (`admin_socket_foreign_peer`), a remount of `/run` noted as the
  host's shutdown whose shutdown did not come (`run_exec_without_shutdown`,
  the review of #597) — are held until acknowledged: nothing checks an
  event again at a start, and a host reboot is a start.
- **The degradations** — an unauthorized overlay, a modified or
  unavailable default list, the integrity round's drifts (a drop-in, a
  mount over the agent's paths, a foreign pin…), the watchdog's holds —
  are held **while found**: until the check that signed it signs its end
  (`integrity_drift_cleared`, the same kind and detail), or until the next
  start, which checks again and signs it again if it still holds — or
  until an acknowledgement covers it. Removing the unsigned overlay, or
  signing it (`nn-admin config overlay set`), and restoring the shipped
  list are clean states: the next start no longer finds them.
- **The advisories** (the review of #586, P2-1) — a state of the host or a
  choice of the operator that degrades no sensor: an admin private key
  left on the host (`admin_key_on_host`), strict overcommit with a high
  ratio (`sysctl_strict`), the operator's signed opt-out of a guarded
  sysctl (`sysctl_opted_out`), a stall of the agent's loop
  (`agent_stalled`: a paused machine, or the agent's own memory
  throttling, the kernel holding it back above its unit's `MemoryHigh`),
  the quarantine's index rebuilt
  (`quarantine_index_rebuilt`) — are kept as the degradations are, and
  listed on their own (`advisories`, each with its signed row). They are
  never counted in `sensors`, the trust level or the capability manifest:
  a default install with the key left on the host says `sensors: OK`.
- **One fact, one line.** An overlay the start refused
  (`unauthorized_overlay`) and the round found again on disk
  (`config_overlay`) is one line naming both rows (the hint acknowledges
  through the newer); a harmful host drop-in is the `host_dropins`
  degradation's, not held twice.
- **Every kind has its class.** Each kind of `integrity_drift` row the
  agent signs is in one table of `nn_evidence::held` (evidence, death,
  event, degradation, advisory, not held); `xtask/tests/integrity_kinds.rs`
  fails on a kind signed and in none. A kind of another build is held as a
  degradation.
- **Not held**: the degradations the status shows already, which their
  finder withdraws when they end (`subsystem_degraded`, the pin lock, the
  profile downgrade, a restart loop, the host's harmful drop-ins), and rows
  that are no finding (a note,
  a repair, an end) — a torn tail's repair among them
  (`chain_tail_repaired`, below: a crash's normal end, its cut signed and
  verifiable), and lot 389's `run_exec_at_shutdown` (Ubuntu's `finalrd`
  making `/run` executable while the host goes down, `recorded`; the same
  change otherwise is the held `mount_attrs_changed`, and a note whose
  shutdown did not come is the held event `run_exec_without_shutdown`).
- A row that ends a hold — an acknowledgement, a `cleared`, a start's
  `agent_boot` — counts only when its signature verifies with the agent's
  key: a line written into the file by hand ends nothing.
- `nn-admin integrity acknowledge --through <row> [--note …] --key <key>`
  (`triage` or `config-manage`) signs the acknowledgement
  (`integrity_acknowledged`: the row, the note, the key's fingerprint, how
  many it covered), written under the lock it was judged under: a row that
  could not be written acknowledges nothing (exit 9). It covers the
  findings whose newest row is at or before `<row>`, advisories included;
  a row not signed yet is refused (exit 9), and a finding
  signed after it — the same chain found broken at the next start — is
  held again. The status prints the command with the newest held row,
  listed or counted, advisories included: that one acknowledgement covers
  everything the status shows.
- At most 16 findings are listed; the rows of the others are counted (`…
  and N more held integrity row(s) in the signed audit log, the newest
  (audit row M)`, `… and N more advisory row(s) …, the newest (audit row
  M)`) and acknowledged the same way: an acknowledgement through a row
  ends every finding at or before it, listed or counted, and none after
  it. Lot 384 (pre-alpha Phase 3c, F3c-1): the counted rows were one
  counter that kept only its newest row, and the status named the newest
  *listed* row — when the counted ones were newer (deaths and cuts signed
  past the cap, or a reimport after a cut chain), the acknowledgement the
  status printed left them all held, and the status then showed `… and 2
  more held integrity row(s)` with no row and no command. Each counted
  row now keeps its own row (up to 1024 entries a class; past that the two
  oldest are kept as one under the newer row, which only an
  acknowledgement through that row ends), and the line that counts them
  names the newest. A degradation counted (not listed) keeps no kind:
  its check's `cleared` row does not end it; the next start or an
  acknowledgement does. A finding held until acknowledged is listed
  before one a start ends: past the cap, the newest of those is counted in
  its stead, so its kind, row and command stay shown. With an agent older
  than lot 384, whose counting line names no row, `nn-admin status` still
  prints the command and asks for the audit log's newest row.
- Residual: the integrity round reports a finding that ended and came back
  within 10 minutes only at the end of its back-off (external audit
  NN-AUD-114); until then it is not held. The `cleared` row and the
  journal's ERRORs say it.

## What the agent did about it

- A start's own findings (`chain_truncated`, `chain_missing`,
  `chain_rewritten`, …) are written once, at the start that found them;
  the anchor then records the files as they are, so the next start is
  quiet. The signed `integrity_drift` stays in the audit chain.
- A head that went back while the agent ran (lot 295) is the same finding
  with `at_boot: false`, written once, before the anchor takes the head as
  it is now (and the snapshot written then anchors the audit chain past
  that row). When it cannot be signed (the audit log not writable), the
  anchor keeps the old head — the ERROR comes back every 5 minutes — and
  the next start reports the loss. An archive older than the newest that
  is gone while the agent runs, without its `Evicted` row, is left to the
  next start (retention writes that row just after the unlink). A head
  the agent cannot read again — more than 64 lines shaped like the chain's
  that do not verify after it, or 16 MiB of lines that are not the
  chain's — stays anchored while it is still in its file (WARN `chain
  head: not known`, once): lines appended after the head no longer take
  the chain out of the anchor.
- `chain_verify_failed` is written at every start while the failing lines
  are in the last 4 MiB of the active file — the evidence is still bad —
  and `nn-admin chain verify` keeps failing until their generation leaves
  retention. The agent removes nothing: do not edit or cut the files (that
  is a rewrite, and evidence lost). Moving the state directory aside (kept
  for the investigation) is a rollback: the next start reports it once
  (below).
- `chain_lines_unverified` is written each time a read verb leaves out
  another number of rows of a file than the last time; the ERROR is in the
  journal every time. One read tries at most 1000 rows that fail; the rows
  it already verified are still served once those are spent (lot 297,
  external bug hunt BUG59: an archive read next dropped them, and
  `nn-admin detections` came back empty).
- A write the disk stopped part-way (full: the first `write` takes what
  fits, the next fails) or whose `fsync` failed (lot 296): before its next
  row the writer reads the file's tail again, as a start does. The start
  of a row left at the end is cut, and the cut attested with the length and
  SHA-256 of what was cut — `chain_tail_repaired` in the audit chain for
  `audit.log`; `torn_tail_repaired` in a rotating log's manifest, role
  `active` (written before the cut) or `manifest` (the attesting row takes
  the fragment's place in one write). A row the failure wrote whole stays,
  and the chain goes on from it; a seal written whole finishes its rotation
  (never a second seal). The row whose append failed is not in the chain
  unless it was written whole (a rotating log's journal says which: WARN
  `chainlog: tail read again after a failed write`, with what was cut and
  what kept). While the tail cannot be read again, or the cut not
  attested, every append of that chain fails and writes nothing. The repair
  is made at that chain's next row, or at the next start: until then a
  chain idle since the failure ends in the fragment, and `nn-admin chain
  verify` reports it `BROKEN` (`malformed line N: … EOF while parsing`, its
  last line) — the lab's netflow log for 50 s after the disk had room
  again. A rotating log's manifest exists from its first start, empty until
  its first row, so a writer that may not create a name in the protected
  state directory (the actions chain's response threads) can still write
  the attestation there. Before lot
  296 the next row was glued to the fragment, or chained off the row before
  the one written whole: an audit log the next start refused (the agent did
  not start in enforce mode), a rotating log `BROKEN` in `nn-admin chain
  verify` for as long as that generation was kept.
- Retention (lot 296): a pass that cannot remove an archive keeps the
  `Evicted` rows of those it removed before it, and stops there (removing
  newer ones past it would leave a gap); the ERROR `archive eviction failed
  post-rotate` names it. An entry at an archive's name that is not a
  regular file (a directory, a link) is not the log's: it is left in place
  (ERROR `a foreign entry holds an archive name past the retention`, and
  `nn-admin chain verify` names it) and the eviction goes on past it — it
  used to stop every later pass.
- A stalled retention is a degradation (lot 319, BUG10's partial): a
  regular archive past the budget that cannot be removed (`chattr +i`, a
  read-only filesystem) stops every pass by design, and the disk use grows.
  It was an ERROR at each rotation alone. Now `nn-admin status` lists
  `chain_retention: <log>: the retention stopped at archive N: it cannot be
  removed (<error>); …`, the trust level counts it, and it is signed once in
  the audit chain (`subsystem_degraded`, source `chain_retention`, within
  the next flush). It leaves the status at the first pass that runs again
  (the archive removable: `chattr -i` it, or move it aside for the
  investigation). A start knows of it from its first rotation.
- Foreign entries at archive names (NN-AUD-115, lot 298's BUG28; lot 319):
  every one the writer passes is attested once in the manifest
  (`ForeignArchive`, with an ERROR) — the slot a rotation found taken, each
  name it jumped over to the next free slot, those below the slot of a
  rotation a crash interrupted (the open that finishes it sounds them again
  from the last `Rotated` row; the probe's list died with the process), and
  those planted while the log was closed above the last rotation the
  manifest records (found at the open). Below that row, a name planted in
  the slot of an evicted or removed archive gets no row: `nn-admin chain
  verify` reports it. "Once" holds while the earlier `ForeignArchive` row is
  in the manifest's last 256 KiB; one pass writes at most 64 rows. An
  archive of the log itself — a regular file ending in its own terminator
  for that number — is never one, even when its `Rotated` row is missing;
  one whose terminator another key signed is the log's only when the
  manifest holds no `Rotated` row this key verifies (a regenerated key),
  and never in the slots a rotation probes: there a forged terminator (its
  hash recomputes) is a foreign entry (the review of #544).
- The flat chains — the canary registry and access log, the FIM baseline,
  the listener log — write the way the audit log does since lot 296 (lot
  319): after a write the disk stopped part-way or a failed `fsync`, the
  next row reads the file's tail again; the start of a row left at the end
  is cut and the cut signed in the audit chain (`chain_tail_repaired`, the
  file, the length and SHA-256 of what was cut — at once, or within the
  next flush when the audit log is busy), and a row written whole is the
  chain's tail. Before, the next row was glued to the fragment: the
  registry and the access log skipped that line at the next start and
  reported their chains broken there, and the listener log no longer opened
  (the drain wrote no listener that boot). As at the open, the cut comes
  before its record, which waits in memory while the audit log cannot take
  it (a full disk often stops both): a restart before it is signed loses
  the record, not the chain; a cut whose fsync failed is still signed (the
  review of #544); past 64 waiting, a repair is not signed and the count of
  those dropped is signed in its place (`subsystem_degraded`, source
  `chain_repairs`).
- A file of the detection or status-event set that cannot be read — a
  directory at its path, a disk error — ends that file's part of the read;
  the other files are still read, and a line that is not UTF-8 is skipped
  (lot 297, BUG69, BUG74: the read looped for ever and `nn-admin
  detections` hung).
- A rotating log whose checkpoint is unreachable keeps failing
  `nn-admin chain verify` until that generation leaves retention (the
  evidence is still missing; that is the point).
- Audit chain cut or anchor replaced: the overlay rollback floor was reset
  (`nn-admin config overlay status` shows it); an overlay signed before the reset
  is not loaded — re-sign it with `nn-admin config overlay set|sign`.
- Audit history lost (cut, row-number break, anchor removed): the one-key
  admin bootstrap is closed for good; key changes need the usual two
  signatures.
- A canary registry row that does not verify is not applied: a forged
  `Burn` leaves the canary armed. A canary access row that does not
  verify (or a copy of one, out of the place it was signed with) trips
  nothing at the next start (lab PR 260).

## Expected once, not an attack

- Restoring the state directory or the audit log from a backup, or wiping
  `/var/lib/northnarrow`, is a rollback: the next start reports it
  (`chain_truncated`, `chain_missing` or `chain_heads_missing`). Record why.
- A deliberately regenerated agent key (the old `agent.sig.key` removed)
  makes every earlier signature unverifiable, the anchor's included:
  `chain_heads_unverified` once, and `chain verify` fails on the old rows;
  the background check reports `signed_by_another_key` from the first line
  of each rotating log at every start until those lines leave the last
  4 MiB of its active file. Archive the old chains with the old public key
  before reusing the host.
- A deliberately removed or restored `agent_id` (a re-mint, a backup put
  back) is `agent_id_changed` once; the first start of an install signs
  `agent_id_minted` only. Overlays and admin signatures made for the old
  id no longer verify: sign them again for the new one.
- After an upgrade from a version before lab PR 160 the audit chain gets a
  `chain_numbering_started` entry; older rows keep verifying as before.
- Use the `nn-admin` shipped with the agent: an older one reports numbered
  rows, and the rotating logs' v3 lines (lab PR 204), as broken. Downgrading
  the agent is not supported.
