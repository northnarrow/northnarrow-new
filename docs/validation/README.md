# Adversarial Validation — evidence & report workspace

Artifacts produced by the Tappa 10.7 adversarial validation campaign.
Design of record: [`../design/TAPPA10_7_ADVERSARIAL_VALIDATION_DESIGN.md`](../design/TAPPA10_7_ADVERSARIAL_VALIDATION_DESIGN.md).
Range setup + run procedure: [`../../RANGE_SETUP.md`](../../RANGE_SETUP.md).

| Path | What it is | Filled by |
|---|---|---|
| `matrix.md` | the per-rule test matrix (§4.1 row schema) | V2–V4 (one row per executed test) |
| `v2-rules.tsv`, `v2-techniques.tsv`, `v2-controls.tsv` | the frozen denominator: rules, ATT&CK technique rows, evasion and benign controls (versions and hashes in `matrix.md`) | fixed before V2; changed only as a new version |
| `templates/result.md` | the per-result capture template (§6.2) | copied per test into `evidence/<run-id>/` |
| `REPORT.md` | the assembled validation report skeleton (§8) | V6 (metrics), V8 (publication) |
| `evidence/<run-id>/` | logs, screencaps, PCAP, hashes per run | every executed test |
| `results/perf-<date>-<guest>-<commit>.json` + `.md` | performance baselines: every raw sample with the host, the tree and the method — the only source of a performance figure ([`../PERFORMANCE.md`](../PERFORMANCE.md) §2); `-aa` the A/A run the thresholds rest on ([`PERF_BASELINE.md`](PERF_BASELINE.md)) | `nn-lab.sh perf`, committed after the A/A check (lab PR 228) |
| `results/verifier-<date>-<change>.md` | a change to the eBPF object's generated code run through each lab kernel's verifier: per program the result, the instructions processed and the stack, `main`'s object against the change's, with the static check of the "Older verifiers" rules | the lot that changes the generated code (lab PR 233) |
| `PERF_BASELINE.md` | how to read the committed baseline, its A/A check and the regression thresholds of `deploy/lab/perf/thresholds.tsv` | the lot that commits a baseline |
| `BENIGN_CORPUS.md` | the benign corpus (lot 283a): four reproducible workloads — workstation, CI runner, container host, database server — and the report of every kill, verdict and COMBAT entry by step (`deploy/lab/corpus/`) | `nn-lab.sh corpus NAME` |
| [`../../deploy/lab/benign/`](../../deploy/lab/benign/README.md) + `results/benign-<date>-<guest>.{md,json}` | the benign-workload and fault-injection harness (lot 2.8a): package storms, systemd reloads, container churn, DB and backup I/O, logrotate and cron, SELinux/AppArmor, a fork/exec storm; the agent SIGKILLed and OOM-killed, a full state disk, a clock jump, flooded rings, an N-2 upgrade with a rollback and a reboot mid-upgrade — per scenario the false positives with their rules, the drops by ring and queue, the agent's CPU/RSS p50/p95/p99, the syscall overhead, and the health after each fault, held against its `expected.tsv` | `host-run.sh` on a leased guest; the first results committed by the lot |
| `GOLDEN_REPLAY.md` | the golden replays of the decision engine and (lab PR 243) of the posture and the COMBAT ladder: recorded streams (`agent/tests/golden/`, `agent/tests/golden/posture/`), how to read and update the golden files | the lot that moves a verdict, a transition or a ladder step (`cargo xtask golden --update`, reviewed) |

**Scope note (§7 / §13):** the matrix is the *progressive product* of
V2–V4 — it ships empty here (schema + headers only) and grows one row per
executed test. The denominator does not: it is fixed before V2 runs, in
`v2-rules.tsv` (external audit NN-AUD-217) — every rule the agent can
record, 77 in versions 1 and 2 (the 76 rules of the production engine
and NN-L-AT-001). A miss counts as a FAIL whatever its triage class, a sensor
gap included, and a rule never run counts against the headline. ATT&CK
technique coverage is measured on the rows of `v2-techniques.tsv` and
reported apart (NN-AUD-218). `matrix.md` holds the gate formulas and,
for the 100 % Critical sub-gate, where each rule's proof lives today
(NN-AUD-235). `agent/src/decision/validation_registry.rs` checks all of
this against the code.

**Before V2 runs:** the Critical sub-gate holds 25 rules (`v2-rules.tsv`
version 2, lab PR 163). Two of the 26 of version 1 could not fire on the
agent as built:

- NN-L-NET-003 left the sub-gate, inactive until BUG-025 (no sensor
  captures a TLS fingerprint). It stays in the denominator: a miss of it
  counts against the headline. It comes back with the registry version
  that follows BUG-025.
- NN-L-CANARY-003 stays in it and can fire: a local process connecting to
  a network canary's address and port trips it (the connect kprobe; the
  agent opens no listener, a connection from another host is not seen —
  [`crates/nn-linux/src/canary/network.rs`](../../crates/nn-linux/src/canary/network.rs)),
  with a privileged e2e (`canary_privileged_e2e.rs`).

The 100 % sub-gate can now pass if every one of the 25 has a PASS row in
the matrix with its evidence directory, on one build. The e2e and unit
tests of `matrix.md` are pre-campaign proof and do not count; the
NN-L-CANARY-003 row needs a connect from the target host itself to a
deployed network canary. Both decisions are recorded with the follow-ups
of [`../audit/EXTERNAL_AUDIT_16f7563.md`](../audit/EXTERNAL_AUDIT_16f7563.md).
