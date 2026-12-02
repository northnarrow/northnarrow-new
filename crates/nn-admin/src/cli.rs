//! `nn-admin` — administrative client for the northnarrow-agent.
//!
//! Thin clap dispatcher over the per-subcommand functions in
//! [`crate::admin_cli`] (R10, lab PR 259: the agent's `bin/nn_admin.rs`,
//! whose shim runs [`crate::cli::run`] on the agent's host). All real logic, including the
//! sync Unix-socket transport and the keypair file format, lives there.
//!
//! Exit codes (stable contract; do not renumber):
//! - 0  success
//! - 1  generic startup failure (bad args, file I/O, missing keys)
//! - 2  unlock/shutdown: server rejected the signature
//! - 3  unlock/shutdown: server reports no pending challenge
//! - 4  unlock/shutdown: rate-limited (retry_after_secs printed)
//! - 5  unlock/shutdown/status: transport / protocol failure
//!   (Tappa 8 A9 also folds TimestampSkew, AgentIdMismatch,
//!   UnknownOperation, ProtocolVersionUnsupported here — all
//!   "operator must investigate environment / config / version
//!   mismatch before retrying" failures)
//! - 6  shutdown: quorum not met (too few distinct valid sigs)
//!   (NEW in Tappa 8 A9 per design §5.3)
//! - 7  shutdown: role check failed (key valid but lacks `shutdown`)
//!   (NEW in Tappa 8 A9 per design §5.3); unlock: the key lacks `unlock`
//!   (lab PR 217, the signed unlock)
//! - 8  evidence missing or altered: `audit verify` (a row that does not
//!   verify, a line that is not a row, a head not reached), `chain verify`
//!   (any BROKEN line; every chain is still reported), `audit read` (lines
//!   that are not audit rows were skipped and named; every row was
//!   printed; external audit MAIN-014, lab PR 190). See
//!   docs/operator/EVIDENCE_CHAINS.md, "Exit codes of the verifiers".
//! - 9  canary burn/refresh: no such canary; response release/restore:
//!   the agent verified the request and did nothing (reason printed);
//!   unlock, force-posture out of COMBAT: the agent verified the request
//!   and could not release the isolation — the tables read back still hold
//!   the COMBAT chain, the posture stays COMBAT (lab PR 217; reason printed)
//! - 17 the host refused this user the agent's admin socket, a key or the
//!   agent id (`EACCES`/`EPERM`): run it with sudo — never "the agent is
//!   not running", which is 5 (lot 365, `exit_from_request_error`)
//! - 141 stdout (or stderr) closed before everything was written —
//!   `nn-admin status | head -1` (128 + SIGPIPE, lab PR 188)
//!
//! Air-gapped split flow (`unlock --request-only` writing a
//! challenge file, plus a separate `nn-admin sign` offline) is on
//! the V1.1 roadmap. Today only the inline `unlock --key <PATH>`
//! shape is supported; see the --help text on the unlock subcommand.
//! Since lab PR 217 it signs an `OperationCode::Unlock` payload (the agent
//! refuses the older signature over the bare nonce): this `nn-admin`
//! cannot unlock an agent older than lab PR 217 — use that agent's own.

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::admin_cli::{
    AUDIT_READ_SKIPS_LISTED, AuditVerifyOutcome, CanaryBurnOutcome, CanaryDeployOutcome,
    CanaryDeploySpec, CanaryListOutcome, CanaryRefreshOutcome, DetectionSetStatusOutcome,
    ExpectedHead, FimBaselineOutcome, FimReportOutcome, FimStatusOutcome, ForcePostureOutcome,
    NetJsonlOutcome, NetResolveOutcome, RotateKeysOutcome, ShutdownOutcome, StatusOutcome,
    TrustedInstallerGrantOutcome, UnlockOutcome, VerifyKeysOutcome, load_audit_pubkey,
    run_audit_read, run_audit_verify_expecting, run_canary_burn, run_canary_deploy,
    run_canary_list, run_canary_refresh, run_chain_verify, run_fim_baseline, run_fim_report,
    run_fim_status, run_force_posture, run_init, run_rotate_keys_add, run_rotate_keys_revoke,
    run_shutdown, run_status, run_trusted_installer_grant,
    run_trusted_installer_grant_for_installer, run_unlock, run_verify_keys,
};
use crate::host::{AdminHost, HostChecks as _, OverlayGate as _, RollbackFloor as _};

/// Lab follow-up (lab PR 188): the exit status when stdout (or stderr) was
/// closed before nn-admin wrote everything — `nn-admin status | head -1`,
/// `| grep -m1 …`. 128 + SIGPIPE, what a shell reports for a tool the
/// signal ends; never 0, so `set -o pipefail` does not take a cut-short
/// `audit verify` for a pass.
const EXIT_CLOSED_PIPE: u8 = 141;

/// Lab follow-up (lab PR 188): every line nn-admin prints goes through here
/// (the `println!` family below is shadowed for this crate). Rust ignores
/// SIGPIPE, so a write to a pipe whose reader has gone fails with EPIPE, and
/// std's `println!` panics on it — `panic = "abort"` in the release profile:
/// `nn-admin status | grep -m1 …` exited 134 with a panic message. A closed
/// pipe now ends the command quietly with [`EXIT_CLOSED_PIPE`]; another
/// error writing stdout is reported on stderr and exits 1; one writing
/// stderr has nowhere to be reported and is dropped.
fn emit(to_stderr: bool, args: std::fmt::Arguments<'_>, newline: bool) {
    let written = if to_stderr {
        write_out(&mut std::io::stderr().lock(), args, newline)
    } else {
        write_out(&mut std::io::stdout().lock(), args, newline)
    };
    match written {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
            std::process::exit(EXIT_CLOSED_PIPE.into())
        }
        Err(_) if to_stderr => {}
        Err(e) => {
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "nn-admin: writing stdout: {e}");
            std::process::exit(1)
        }
    }
}

/// One `print!` / `println!` to `w`, flushed so a closed pipe surfaces at
/// the write that met it (see [`emit`]).
fn write_out(
    w: &mut impl std::io::Write,
    args: std::fmt::Arguments<'_>,
    newline: bool,
) -> std::io::Result<()> {
    w.write_fmt(args)?;
    if newline {
        w.write_all(b"\n")?;
    }
    w.flush()
}

/// Lab follow-up (lab PR 188): the error of a write to a closed pipe — what
/// [`run_audit_read`] returns when its reader goes — wherever it sits in the
/// chain.
fn is_closed_pipe(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe)
    })
}

// Lab follow-up (lab PR 188): std's printing macros panic on a write error;
// these shadow them in this crate and write through `emit`.
macro_rules! println {
    () => {
        $crate::cli::emit(false, format_args!(""), true)
    };
    ($($arg:tt)*) => {
        $crate::cli::emit(false, format_args!($($arg)*), true)
    };
}
macro_rules! print {
    ($($arg:tt)*) => {
        $crate::cli::emit(false, format_args!($($arg)*), false)
    };
}
macro_rules! eprintln {
    () => {
        $crate::cli::emit(true, format_args!(""), true)
    };
    ($($arg:tt)*) => {
        $crate::cli::emit(true, format_args!($($arg)*), true)
    };
}

const DEFAULT_SOCKET: &str = "/run/northnarrow/admin.sock";
const DEFAULT_PUB_PATH: &str = "/etc/northnarrow/admin.pub";
const DEFAULT_AUDIT_LOG_PATH: &str = "/etc/northnarrow/audit.log";
/// Lot 2.4b (the fix round of #662, F4): where the new agent writes its
/// signed word on an upgrade's handover.
const DEFAULT_HANDOVER_STATE_PATH: &str = "/run/northnarrow/handover.state";
const DEFAULT_SIGNING_KEY_PATH: &str = "/etc/northnarrow/agent.sig.key";
/// Default path of the per-install agent UUID. Must match
/// `Cli::agent_id_file` in `agent/src/main.rs` so nn-admin and the
/// agent read the same on-disk source of truth (design §6.5).
const DEFAULT_AGENT_ID_PATH: &str = "/etc/northnarrow/agent_id";
/// Operator-chosen default per design §10.2 — 30 s is the typical
/// "drain in-flight work" window before the watchdog deadline.
const DEFAULT_GRACE_SECS: u32 = 30;
/// FIM-009 self-upgrade (§15.1) default override window — short by
/// design (just enough to run install.sh + `systemctl restart`).
/// Clamped client-side to the agent's
/// `MAX_TRUSTED_INSTALLER_WINDOW_SECS` (600 s) ceiling.
const DEFAULT_TRUSTED_INSTALLER_WINDOW_SECS: u32 = 120;

#[derive(Parser, Debug)]
#[command(name = "nn-admin", version, about = "NorthNarrow admin CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Generate a fresh Ed25519 keypair, install the public half
    /// into the agent's admin.pub, and write the private half to
    /// disk for the admin to safeguard. There is no offline signing
    /// flow yet: keep the private key on a hardware token or
    /// removable medium and use `nn-admin unlock --key` only on
    /// machines you trust.
    Init {
        /// Where to write the private key (mode 0600). Refuses to
        /// overwrite an existing file unless --force is also given.
        #[arg(long = "priv-out")]
        priv_out: PathBuf,
        /// Public key file to append to. Created mode 0644 if
        /// missing; left untouched if already present (the new key
        /// is appended).
        #[arg(long = "pub-append", default_value = DEFAULT_PUB_PATH)]
        pub_append: PathBuf,
        /// Overwrite an existing private-key file. Off by default
        /// so a typo can't silently shred the operator's only key.
        #[arg(long)]
        force: bool,
    },

    /// Release COMBAT: sign an `unlock` payload over a server-issued
    /// challenge (with this install's agent_id and the time) and submit it.
    /// Succeeds only when the agent tore the isolation down and read the
    /// tables back clear; otherwise exit 9 with what is still in place (the
    /// posture stays COMBAT).
    ///
    /// This command must run on a host with both the private key and
    /// a route to the agent's admin socket (an offline signing flow is
    /// planned). Use the nn-admin of the agent's own release.
    // An agent older than lab PR 217 needs the nn-admin of its release.
    Unlock {
        /// Path to the hex-encoded private key file written by
        /// `nn-admin init`. Its admin.pub line needs the `unlock` role.
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    /// Print current posture + network isolation state. Add --json
    /// to get a machine-readable response for scripting. Without --key the
    /// agent answers the posture, the isolation, the last admin action and
    /// the COMBAT stage and lock; --key signs the
    /// request and adds the telemetry: ring drops and rejected records, the
    /// response mode (detect-only), the COMBAT evidence gaps. Run it as root
    /// (sudo): exit 17 when this user may not open the admin socket, exit 5
    /// when the agent cannot be reached (not running).
    Status {
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
        #[arg(long)]
        json: bool,
        /// A key with `audit-read` or `telemetry-read`: the signed read,
        /// telemetry included (one audit row per request).
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
    },

    // Lab PR 218.
    /// This boot's signed capability manifest — kernel, BTF,
    /// active LSMs, deny hooks and their self-test, each sensor's attach
    /// point, host hardening, degradations, the trust level — with the row
    /// of the audit chain that signs it. A key with `audit-read` or
    /// `telemetry-read` (the signed telemetry read). Exit 1 when the agent
    /// has not signed one yet.
    Capabilities {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    // Tappa 10.8.
    /// Host hardening checks: kernel lockdown, module
    /// signature enforcement, Secure Boot, unprivileged BPF, kexec, IMA,
    /// BPF LSM, single bpffs mount — the settings that keep root from
    /// rewriting the kernel at runtime, which is the only way around the
    /// agent's anti-tamper; and whether the agent can run here at all (a
    /// library preload list it would refuse at its start: FAIL). Reads the
    /// host's files only; no socket needed. Exit 0 with no warnings, 2 with
    /// warnings, 3 when a check FAILs (`--json` for scripting).
    HostCheck {
        #[arg(long)]
        json: bool,
    },

    // Tappa 9.0.b.
    /// Read the last N persisted detections
    /// (newest-first) over the admin socket. Requires a key carrying
    /// the low-privilege `telemetry-read` role — read-only telemetry,
    /// no COMBAT/control authority. The records stream as JSONL on
    /// stdout (so `| jq` works); a summary goes to stderr.
    Detections {
        /// Path to the operator's `telemetry-read`-role admin private
        /// key.
        #[arg(long)]
        key: PathBuf,
        /// Maximum records to return — the bounded "last N". The agent
        /// caps this server-side and may further truncate to fit the
        /// wire frame.
        #[arg(long, default_value_t = nn_proto::admin_signed_payload::DEFAULT_DETECTIONS_LIMIT as u32)]
        limit: u32,
        /// Inclusive lower time bound (UNIX seconds): keep detections
        /// recorded at or after this instant.
        #[arg(long)]
        since: Option<u64>,
        /// Inclusive upper time bound (UNIX seconds): keep detections
        /// recorded at or before this instant.
        #[arg(long)]
        until: Option<u64>,
        /// Keep detections at or above this severity rung.
        #[arg(long = "min-severity", value_enum)]
        min_severity: Option<SeverityArg>,
        /// Exact-match the triage status.
        #[arg(long, value_enum)]
        status: Option<StatusArg>,
        /// Exact-match the originating sensor.
        #[arg(long, value_enum)]
        sensor: Option<SensorArg>,
        /// Substring filter on what a detection names: its executable
        /// (exec sensors), its file (file sensors) or the acting
        /// process's name (`comm`, every sensor). A record is kept when
        /// any of them contains the text, e.g. `--path /usr/bin/curl`,
        /// `--path /etc/cron.d/` or `--path curl`.
        #[arg(long)]
        path: Option<String>,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    // Tappa 9.0.c.
    /// Change a persisted detection's triage status over
    /// the admin socket. Requires a key carrying the `triage` role
    /// (which also subsumes `telemetry-read`, so a triage key can both
    /// read detections and re-status them). Event-sourced: the agent
    /// appends a signed status-change event to a separate chain and
    /// never mutates the detection log; the new status surfaces on the
    /// next `nn-admin detections` read.
    DetectionSetStatus {
        /// Path to the operator's `triage`-role admin private key.
        #[arg(long)]
        key: PathBuf,
        /// The detection id to re-status (from a prior `detections`
        /// read). Must reference an existing detection.
        #[arg(long)]
        id: u64,
        /// The new triage status. `open` is not a valid target (it is
        /// the initial state); the lifecycle only moves forward.
        #[arg(long, value_enum)]
        status: StatusTargetArg,
        /// Optional free-text triage note recorded on the event.
        #[arg(long)]
        note: Option<String>,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    /// Parse the installed admin.pub, count valid keys, print
    /// fingerprints. Local-only — does not touch the agent socket.
    VerifyKeys {
        /// The admin.pub file to read.
        #[arg(long, default_value = DEFAULT_PUB_PATH)]
        path: PathBuf,
    },

    // Tappa 8 A9 (design §10).
    /// Stop the agent with a signed request (two keys).
    ///
    /// Submits a 2-of-N quorum-signed shutdown request. The agent
    /// verifies it (the challenge, the time, this install's agent id,
    /// the signatures, two distinct keys, the role), atomically writes the
    /// watchdog's shutdown-authorisation marker, replies Success,
    /// then exits cleanly. The watchdog (when present) reads the
    /// marker on the agent's pidfd POLLIN and stands down rather
    /// than respawning.
    ///
    /// BOTH keys are required — the quorum requires two distinct
    /// admin keys installed in admin.pub, at least one of them with
    /// the `shutdown` role; the other may be any installed key,
    /// whatever its roles, so every installed key is a
    /// control credential. The same key for both is refused by the agent
    /// ("quorum not met": it counts distinct fingerprints). The
    /// `--agent-id-file` path defaults to the installed location; override
    /// only if `nn-admin` is run on a host where the file lives
    /// elsewhere (e.g., SSH-forwarded socket with a separate
    /// copy of the file).
    Shutdown {
        /// Path to the operator's primary admin private key.
        #[arg(long)]
        key: PathBuf,
        /// Path to a second, DISTINCT admin private key
        /// (co-signer): any key installed in admin.pub. The quorum
        /// verify requires distinct fingerprints — passing the same
        /// key as both arms will be rejected by the agent.
        #[arg(long = "cosign-key")]
        cosign_key: PathBuf,
        /// Path to the agent's per-install UUID file.
        /// nn-admin reads this to bind the signed payload to the
        /// specific agent install — a captured signature from
        /// agent-A cannot be replayed against agent-B.
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        /// Grace period (seconds) the operator gives the agent
        /// to drain in-flight work before the watchdog's
        /// stand-down deadline expires. Capped at 300 s.
        #[arg(long = "grace-secs", default_value_t = DEFAULT_GRACE_SECS)]
        grace_secs: u32,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    // Tappa 8 A10 (design §4, §12.2).
    /// Set the agent's posture with a signed request.
    ///
    /// Drives the agent's posture state machine to `target` once the
    /// agent verified the request (the challenge, the time, this
    /// install's agent id, the signature, the role).
    /// 1-of-N quorum — only `--key` is required. The admin.pub
    /// line for that key MUST include the `force-posture` role, and
    /// also `unlock` to leave COMBAT.
    ///
    /// NOT the preferred path out of COMBAT. `nn-admin unlock`
    /// carries clearer audit semantics ("admin acknowledged
    /// COMBAT release") than a force-posture COMBAT → anything;
    /// use unlock when releasing COMBAT.
    ///
    // Distinct from `nn-admin debug force-posture` (the
    // integration-test path gated by the `debug-trigger` Cargo
    // feature). Both subcommands stay; production uses this one.
    ForcePosture {
        /// Target posture state.
        #[arg(value_enum)]
        target: ForcePostureTargetArg,
        /// Path to the operator's admin private key (role
        /// `force-posture` required in admin.pub).
        #[arg(long)]
        key: PathBuf,
        /// Path to the agent's per-install UUID file.
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    // Tappa 8 A13 (design §7.2, §7.3).
    /// Atomically add or revoke an admin key in
    /// `/etc/northnarrow/admin.pub`. Both
    /// `add` and `revoke` need a 2-of-N quorum signed by two
    /// distinct installed admin keys, at least one of them carrying
    /// the `rotate-keys` role; the other may be any installed key,
    /// whatever its roles — custody every installed
    /// key as a control credential. `add` grants only roles one of
    /// the two signers holds. On
    /// success the agent rewrites the file via tmpfile +
    /// `rename(2)` and reloads its in-memory key set so the next
    /// challenge already sees the change.
    ///
    /// Adding a key:
    ///   1. `nn-admin init --priv-out new.key --bootstrap-only`
    ///      on a trusted host.
    ///   2. Transfer the **public** key (out-of-band).
    ///   3. `nn-admin rotate-keys add --new-pubkey <hex>
    ///      --new-roles unlock,audit-read --key … --cosign-key …`
    RotateKeys {
        #[command(subcommand)]
        sub: RotateKeysCmd,
    },

    // Tappa 8 A12 (design §9).
    /// Read or verify the tamper-evident audit log. Two subcommands:
    /// `read` streams entries from the on-disk JSONL log, `verify`
    /// recomputes its SHA-256 hash chain and every entry's Ed25519
    /// signature.
    ///
    /// `audit verify` exits 8 on a broken chain,
    /// 0 on success — distinct from the other admin commands so
    /// CI can act on chain integrity specifically. An empty /
    /// missing log file is "0 entries, success" (not an error).
    Audit {
        #[command(subcommand)]
        sub: AuditCmd,
    },

    // External audit NN-AUD-112 (lab PR 160).
    /// Verify every signed chain in full, offline: the audit log and the
    /// canary chains (hashes,
    /// signatures, links, row numbers), the rotating logs with their
    /// archives, manifest and checkpoints, then the files against the
    /// signed head anchor. Exits 8 when a chain is broken or shorter than
    /// its anchored head, 0 when everything verifies. Reads the files
    /// directly (root: they are 0600 or under 0700 directories).
    Chain {
        #[command(subcommand)]
        sub: ChainCmd,
    },

    // R12c-2.
    /// The agent's signed heartbeat (a beat every 30 s). `heartbeat
    /// export` prints the newest lines of its chain as on disk (for an SSH
    /// forced command on the agent's host); `heartbeat watch`, run on
    /// ANOTHER host, verifies them with the agent's public key and alerts
    /// on silence, a broken chain, a replay, a tampered beat, loss, a stop
    /// or degraded health (docs/operator/HEARTBEAT.md).
    Heartbeat {
        #[command(subcommand)]
        sub: HeartbeatCmd,
    },

    // Tappa 9 C6 (§13 Q6).
    /// File integrity monitoring. `fim baseline` queues
    /// a re-compute of the watched-paths SHA-256 baseline
    /// (a key with the `fim-manage` role), `fim status` prints the
    /// watched paths and the baseline's state, and
    /// `fim report [--since <unix-ts>]` reads the chained drift
    /// log (a key with the `fim-read` role).
    Fim {
        #[command(subcommand)]
        sub: FimCmd,
    },

    // Tappa 9.5 K6 (§12 Q7).
    /// Deception canaries. `canary deploy` installs a new canary (File / Process /
    /// Network / Credential variants), `canary list` streams the
    /// chained registry log, `canary burn` permanently retires a
    /// canary, `canary refresh` re-renders the on-disk artefact.
    /// Authorisation: `canary-read` for `list`; `canary-manage`
    /// for `deploy` / `burn` / `refresh`. The key `install.sh` writes
    /// has neither role (docs/operator/COMBAT_RECOVERY.md §1.1 adds one
    /// that has).
    Canary {
        #[command(subcommand)]
        sub: CanaryCmd,
    },

    // Tappa 10 N7 (§13 Q6).
    /// Network observation. `net flows` reads the chained netflow log,
    /// `net listeners` snapshots active listeners,
    /// `net resolve <ip>` looks up DNS attribution,
    /// `net fingerprint --flow-id <hex>` dumps JA3/JA4.
    /// All four need a key with the `net-read` role.
    Net {
        #[command(subcommand)]
        sub: NetCmd,
    },

    // Lot 276.
    /// The export of the signed chains as OCSF 1.9.0 records (a
    /// JSONL file, syslog over TLS), turned on by a signed `export.local`
    /// (docs/operator/EXPORT.md). `export status` shows it (signed: give
    /// --key); `export verify`, run where the records arrive, checks each
    /// one's row against the agent's public key and each chain's
    /// continuity.
    Export {
        #[command(subcommand)]
        sub: ExportCmd,
    },

    // FIM-009 self-upgrade (§15.1). Lot 2.3b: deprecated, kept for the
    // installer flows that have not moved to the window per process tree
    // (lot 2.4 moves them).
    /// Deprecated: open the host-wide trusted-installer window. Use
    /// `nn-admin window-run -- <command>` instead, whose window is for that
    /// command's processes only. Kept for the install, upgrade and removal
    /// scripts that still ask for it. Submits a grant signed by one key;
    /// the admin.pub line for `--key` MUST carry the `trusted-installer`
    /// role. While the window is open the agent's file protection is
    /// suspended for every process of the host, the units may be stopped,
    /// and a write to the agent's own systemd units is recorded, not
    /// answered with a kill. The window is bounded by --window-secs
    /// (clamped to the agent's 600 s ceiling) and by the next agent
    /// restart.
    TrustedInstallerGrant {
        /// Path to the operator's `trusted-installer`-role admin
        /// private key.
        #[arg(long)]
        key: PathBuf,
        /// Override window in seconds. Clamped to the agent's 600 s
        /// ceiling. Keep it short — just long enough to run install.sh
        /// and restart the unit.
        #[arg(long = "window-secs", default_value_t = DEFAULT_TRUSTED_INSTALLER_WINDOW_SECS)]
        window_secs: u32,
        /// Path to the agent's per-install UUID file —
        /// binds the signed grant to this specific agent install.
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
        /// The grant is for this command's parent, an installer
        /// (`install.sh`, `uninstall.sh`, a root shell that will run one):
        /// the agent names it as the window's installer, and R009 records
        /// at Low what its own process tree executes from a home or `/tmp`
        /// after the grant, while the window is open. Without it the window
        /// names no installer. install.sh and uninstall.sh pass it.
        #[arg(long = "for-installer")]
        for_installer: bool,
    },

    // Lot 2.3b (D2): the manual window, for one command's process tree.
    /// Run a command inside a trusted-installer window for its own process
    /// tree: the agent's protections are lifted for this command and every
    /// process it starts, and for nothing else on the host. The grant is
    /// signed by --key (its admin.pub line MUST carry the
    /// `trusted-installer` role). The command reads /dev/null as its input
    /// and gets a minimal environment: the system PATH, the locale, the
    /// terminal, HOME, USER, LOGNAME, NN_GRANT_KEY, the package tools'
    /// non-interactive switches, and NN_WINDOW_GENERATION (the window's
    /// number, for `window-stop` and `window-lease`). While the window is
    /// open, a process outside it cannot change the system's programs,
    /// libraries, the loader's configuration or the package managers'
    /// hooks. The window is refused when such a hook is owned by no package
    /// or differs from the package database (the refusal names each with
    /// its SHA-256); a modified configuration file is only reported. It is
    /// refused while another process runs a package transaction. The
    /// command runs in its own session; a terminal hang-up does not stop
    /// it, and SIGTERM or SIGINT is passed on to it. The window is renewed
    /// while the command runs, up to 600 s from its opening; it ends when
    /// the command exits, at that limit (said, and recorded), or at the
    /// agent's next start. The exit status is the command's.
    WindowRun {
        /// Path to the operator's `trusted-installer`-role admin private key.
        #[arg(long)]
        key: PathBuf,
        /// How long each step of the window lasts, in seconds: it is
        /// renewed while the command runs, up to 600 s in all.
        #[arg(long = "window-secs", default_value_t = DEFAULT_TRUSTED_INSTALLER_WINDOW_SECS)]
        window_secs: u32,
        /// Path to the agent's per-install UUID file.
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
        /// Give the command this terminal as its input. Refused where any
        /// process may type into a terminal (dev.tty.legacy_tiocsti is 1,
        /// or a kernel without it); elsewhere the window is recorded as
        /// degraded, since the terminal's other end is outside the window.
        #[arg(long)]
        interactive: bool,
        /// Accept a hook or loader configuration file no package vouches
        /// for, by the SHA-256 the refusal printed for it, once you have
        /// checked it (repeatable).
        #[arg(long = "accept-foreign", value_name = "SHA256")]
        accept_foreign: Vec<String>,
        /// The program to run and its arguments, after `--`.
        #[arg(last = true, required = true, value_name = "PROGRAM")]
        command: Vec<String>,
    },

    // Lot 2.3b (D3): the window for our install.sh or a package scriptlet.
    /// Open a trusted-installer window for the process tree of the script
    /// that runs this command (`--script`, the script's own path: the
    /// agent checks the script is what this command's parent runs), or of
    /// the package manager that runs this package's maintainer script
    /// (`--for-package`). The install and removal scripts call it; an
    /// operator uses `window-run`. Prints NN_WINDOW_GENERATION=<number> on
    /// success. A refusal is final: the host-wide window is not asked for
    /// instead.
    InstallerWindow {
        /// Path to the `trusted-installer`-role admin private key.
        #[arg(long)]
        key: PathBuf,
        /// The window's longest span, in seconds (600 at most).
        #[arg(long = "window-secs", default_value_t = DEFAULT_TRUSTED_INSTALLER_WINDOW_SECS)]
        window_secs: u32,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
        /// The script this command's parent runs.
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with = "for_package",
            required_unless_present = "for_package"
        )]
        script: Option<PathBuf>,
        /// The window is for the package manager's process that runs this
        /// package's maintainer script.
        #[arg(long = "for-package")]
        for_package: bool,
        /// Accept a hook or loader configuration file no package vouches
        /// for, by its SHA-256 (repeatable).
        #[arg(long = "accept-foreign", value_name = "SHA256")]
        accept_foreign: Vec<String>,
    },

    // Lot 2.3b (D1): the controlled stop, asked by a member of the window.
    /// Inside a trusted-installer window for a process tree: stop the agent
    /// and the watchdog (they stand down and are not restarted), or with
    /// --restart restart the agent (the watchdog starts it again). Only a
    /// process inside the window may ask; systemd's stop signals stay
    /// refused. The agent signs the request's record before it stops.
    WindowStop {
        /// Restart the agent instead of stopping both.
        #[arg(long)]
        restart: bool,
        /// The window's number (default: NN_WINDOW_GENERATION).
        #[arg(long)]
        generation: Option<u64>,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    // Lot 2.4b: the handover — an upgrade's staged successors.
    /// Inside a trusted-installer window for a process tree, from the
    /// installer's script only, before `window-stop`: name the new agent and
    /// watchdog binaries an upgrade staged beside the installed ones. The
    /// agent hashes each against the tree's MANIFEST.sha256 and registers
    /// it, so its deny hooks stay attached through the upgrade and take the
    /// new binaries for their successors. An agent that refuses (or does
    /// not know it: an older release) leaves the upgrade to drop the hooks
    /// first. Each registration and each refusal is signed.
    WindowSuccessor {
        /// The staged agent binary (absolute, beside the installed one).
        #[arg(long, value_name = "PATH")]
        agent: PathBuf,
        /// The staged watchdog binary (absolute, beside the installed one).
        #[arg(long, value_name = "PATH")]
        watchdog: PathBuf,
        /// The window's number (default: NN_WINDOW_GENERATION).
        #[arg(long)]
        generation: Option<u64>,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    // Lot 2.4d (the review of #677, F1): the pending install manifest.
    /// Inside a trusted-installer window for a process tree, from a package
    /// upgrade's pre-unpack hook: hand the running agent the pending install
    /// manifest the hook staged beside the install manifest
    /// (install-manifest.pending.json.nn-new), with the SHA-256 of the
    /// bytes it wrote. The agent checks both, puts its own protected copy in
    /// place, and signs it: no process outside a window can change it while
    /// the agent runs. An agent that refuses (or does not know it: an older
    /// release) leaves the hook to write none.
    WindowPending {
        /// The SHA-256 (hex) of the bytes the hook wrote.
        #[arg(long, value_name = "HEX")]
        sha256: String,
        /// The window's number (default: NN_WINDOW_GENERATION).
        #[arg(long)]
        generation: Option<u64>,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    // Lot 2.4b (the fix round of #662, F4).
    /// For the installer's script during an upgrade: the new agent's word on
    /// the handover (`attached`, `releasing`, `released`, `kept <why>`,
    /// `alone <why>`), printed only when its signature verifies with the
    /// agent's key and it is this window's and this boot's — otherwise
    /// `unknown <why>` (exit 3), on which the installer never removes the
    /// old set.
    HandoverState {
        /// The state file the new agent writes.
        #[arg(long, value_name = "PATH", default_value = DEFAULT_HANDOVER_STATE_PATH)]
        state: PathBuf,
        /// The window's number (default: NN_WINDOW_GENERATION).
        #[arg(long)]
        generation: Option<u64>,
        /// Signing-key file whose published `agent.sig.pub` (next to it)
        /// verifies the state.
        #[arg(long = "agent-sig-key", default_value = DEFAULT_SIGNING_KEY_PATH)]
        agent_sig_key: PathBuf,
    },

    // Lot 2.3b: the single-use leases for PID 1's link removals.
    /// Inside a trusted-installer window for a process tree: let systemd
    /// remove one of the units' enablement links (`--link`, its path in a
    /// `*.wants` or `*.requires` directory), once, within a few seconds —
    /// what `systemctl disable` needs while the agent's protection is
    /// live. Run it just before the `systemctl disable`, once per link.
    /// Only a process inside the window may ask; each use is signed.
    WindowLease {
        /// The enablement link's path.
        #[arg(long, value_name = "PATH")]
        link: PathBuf,
        /// The link's creation instead (never refused: nothing is armed).
        #[arg(long)]
        create: bool,
        /// The window's number (default: NN_WINDOW_GENERATION).
        #[arg(long)]
        generation: Option<u64>,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    // External audit CMB-016.
    /// Undo what the response layer did:
    /// `response status` lists the processes the agent holds in its
    /// containment scopes, the quarantine vault and the COMBAT stage
    /// (`audit-read`); `response release` returns a
    /// contained process to the cgroup it came from and `response restore`
    /// writes a quarantined file back out of the vault (`response-manage`).
    /// The agent does the work and records it in the signed audit log.
    Response {
        #[command(subcommand)]
        sub: ResponseCmd,
    },

    // Lab PR 222.
    /// Undo what ransomware rewrote, from the copy-on-first-write
    /// journal (`remediate ransomware`, `response-manage`). The agent
    /// restores and signs one `cow_restore` row per file.
    Remediate {
        #[command(subcommand)]
        sub: RemediateCmd,
    },

    // Lot 379 (pre-alpha F7-1).
    /// The signed integrity findings `nn-admin status` holds (a cut or
    /// rewritten chain, an unauthorized overlay, a modified default list, a
    /// drift of the host): `integrity acknowledge --through <row>` signs
    /// the operator's acknowledgement (`triage` or `config-manage`), and the
    /// findings whose newest audit row is at or before it leave the status.
    Integrity {
        #[command(subcommand)]
        sub: IntegrityCmd,
    },

    // Tappa 10.8.
    /// Operator configuration the agent loads only when an
    /// admin key signed it (`config overlay set|sign|status`).
    Config {
        #[command(subcommand)]
        sub: ConfigCmd,
    },

    // Lab PR 236.
    /// The signed per-rule response policy
    /// (`rule-policy.local`): which rules enforce, alert, audit or are off,
    /// their exemptions. `show` the policy in force, `set` a new one
    /// (signed, applied at once), `test` a candidate on sample events.
    Policy {
        #[command(subcommand)]
        sub: PolicyCmd,
    },

    /// Write an anonymous feedback report to a file: numbers about how
    /// NorthNarrow behaves on this kind of system (its version and modes,
    /// the kind of host, how often each rule fired and for which class of
    /// program, its own health), with no personal data: no user names, host
    /// names, IP addresses, file paths of yours or command lines. Nothing is
    /// sent: read the file, then share it by hand if you wish. Run it as root
    /// (sudo) to read the agent's records. `--stop-asking` hides the weekly
    /// invitation under `nn-admin status`; `--ask-again` shows it again.
    FeedbackReport {
        /// The last N days, 1 to 30.
        #[arg(long, default_value_t = crate::feedback_report::DEFAULT_DAYS,
              value_parser = clap::value_parser!(u32).range(1..=i64::from(crate::feedback_report::MAX_DAYS)))]
        days: u32,
        /// The file to write; never overwritten (default:
        /// northnarrow-feedback-<date>.txt, or .json, in the current
        /// directory).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Write JSON, with the same fields, instead of text.
        #[arg(long)]
        json: bool,
        /// Also print the report on the screen.
        #[arg(long)]
        show: bool,
        /// Stop the invitation under `nn-admin status`.
        #[arg(long = "stop-asking", conflicts_with_all = ["ask_again", "out", "json", "show"])]
        stop_asking: bool,
        /// Show the invitation under `nn-admin status` again.
        #[arg(long = "ask-again", conflicts_with_all = ["out", "json", "show"])]
        ask_again: bool,
        /// The agent's state directory (its detections and heartbeat).
        #[arg(long = "state-dir", default_value = "/var/lib/northnarrow")]
        state_dir: PathBuf,
        /// The agent's audit log.
        #[arg(long = "audit-log", default_value = DEFAULT_AUDIT_LOG_PATH)]
        audit_log: PathBuf,
    },

    /// Debug-only: force the agent's posture state machine into a
    /// chosen state. Only compiled when the `debug-trigger` Cargo
    /// feature is on.
    #[cfg(feature = "debug-trigger")]
    Debug {
        #[command(subcommand)]
        sub: DebugCmd,
    },
}

#[derive(Subcommand, Debug)]
enum RemediateCmd {
    /// Restore the files a process tree rewrote (`--pid`: the process and
    /// everything it started), and/or the files copied since a time
    /// (`--since`, Unix seconds or RFC 3339: alone, every writer's earliest
    /// copy since then; with `--pid`, both must hold), from the copies the
    /// guard took before each first write. A file someone else changed
    /// after the attack, as far as the guard saw, is not overwritten: the
    /// original is written beside it (`<name>.nn-restored-<entry>`).
    /// `--dry-run` only reports the plan.
    Ransomware {
        /// The process whose tree's writes are undone.
        #[arg(long)]
        pid: Option<u32>,
        /// Undo the copies taken since this time (Unix seconds or RFC 3339).
        #[arg(long)]
        since: Option<String>,
        /// Only report what would be restored; change nothing.
        #[arg(long = "dry-run", default_value_t = false)]
        dry_run: bool,
        /// A key with `response-manage`.
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum IntegrityCmd {
    /// Acknowledge the held integrity findings through one audit row (the
    /// row `nn-admin status --key` names for each). The agent signs the
    /// acknowledgement with the key's fingerprint and your note; the
    /// findings whose newest row is at or before it leave the status, the
    /// trust level and the capability manifest. Their rows stay in the
    /// chain (`nn-admin chain verify` still fails on a cut chain), and a
    /// finding signed after that row is held again. A row not signed yet
    /// is refused.
    Acknowledge {
        /// The newest audit row acknowledged (`nn-admin status --key`).
        #[arg(long)]
        through: u64,
        /// What you found, recorded in the signed row (at most 512 bytes).
        #[arg(long, default_value = "")]
        note: String,
        /// A key with `triage` or `config-manage`.
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum ResponseCmd {
    /// What the response layer holds on this host: contained processes
    /// (scope, the cgroup each came from, whether the pid still names that
    /// process), quarantined files, the COMBAT stage. Read-only.
    Status {
        /// A key with `audit-read`.
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Release a process the agent blocked or throttled back to the cgroup
    /// it came from (never the root cgroup; only while the pid still names
    /// the process that was moved). During an open COMBAT episode the
    /// ladder may contain it again.
    Release {
        /// The contained process (`nn-admin response status` lists them).
        #[arg(long)]
        pid: u32,
        /// A key with `response-manage`.
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Write a quarantined file back out of the vault, to the path it was
    /// taken from unless --to says otherwise. A new file only (never over
    /// an existing one, never through a link), mode 0600, outside the
    /// protected prefixes; the vault keeps the entry. The file may be
    /// malware: restore it to inspect it, not to run it.
    Restore {
        /// The 32-hex vault id (`nn-admin response status`).
        #[arg(long = "vault-id")]
        vault_id: String,
        /// Absolute destination; the directory must exist.
        #[arg(long)]
        to: Option<String>,
        /// A key with `response-manage`.
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum ConfigCmd {
    /// Operator overlays (`/etc/northnarrow/*.local`): allowlists,
    /// blocklists, FIM paths, posture carve-outs. The agent loads one only
    /// if a key with the `config-manage` role signed its exact content
    /// (`<overlay>.sig`); otherwise it boots on the shipped defaults for
    /// that list and records the refusal.
    Overlay {
        #[command(subcommand)]
        sub: OverlayCmd,
    },
}

#[derive(Subcommand, Debug)]
enum OverlayCmd {
    /// Sign an overlay and store it through the running agent (role
    /// `config-manage`). The agent writes the overlay and its signature;
    /// it takes effect at the next agent start.
    Set {
        /// fim-paths, process-comm-allowlist, netflow-comm-allowlist,
        /// netflow-blocklist, netflow-ja3-blocklist, mass-write-carveout,
        /// escalation-allow, canary-readers, cow-guard,
        /// execq-hashes, exec-policy, rule-policy, export.
        kind: String,
        /// The overlay content to store.
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        key: PathBuf,
        /// Optional second signer.
        #[arg(long = "cosign-key")]
        cosign_key: Option<PathBuf>,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Sign an overlay offline and write `<file>.sig` (or `--out`). For
    /// upgrades and hosts where the agent is stopped; with the agent
    /// running, use `set`.
    Sign {
        /// The overlay's kind (the list `config overlay set --help` gives).
        kind: String,
        /// The overlay content to sign.
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        key: PathBuf,
        /// Optional second signer.
        #[arg(long = "cosign-key")]
        cosign_key: Option<PathBuf>,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        /// Where to write the signature (default: `<file>.sig`).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Which overlays are present and whether each one would be loaded at
    /// the next agent start (exit 1 if any present overlay is not).
    Status {
        /// The directory that holds the overlays.
        #[arg(long, default_value = "/etc/northnarrow")]
        dir: PathBuf,
        #[arg(long = "admin-pub", default_value = DEFAULT_PUB_PATH)]
        admin_pub: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long = "audit-log", default_value = DEFAULT_AUDIT_LOG_PATH)]
        audit_log: PathBuf,
        /// The agent's audit signing key the chain is verified with (its
        /// public half `agent.sig.pub` when the key is closed to readers).
        #[arg(long = "agent-sig-key", default_value = DEFAULT_SIGNING_KEY_PATH)]
        agent_sig_key: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum PolicyCmd {
    /// The policy the agent applies: the signed file's (if its signature
    /// holds), else the built-in defaults, and the held responses (exit 1
    /// when a present file would not be loaded).
    Show {
        /// The signed policy file.
        #[arg(long, default_value = nn_core::decision::rule_policy::DEFAULT_LOCAL)]
        file: PathBuf,
        #[arg(long = "admin-pub", default_value = DEFAULT_PUB_PATH)]
        admin_pub: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long = "audit-log", default_value = DEFAULT_AUDIT_LOG_PATH)]
        audit_log: PathBuf,
        #[arg(long = "agent-sig-key", default_value = DEFAULT_SIGNING_KEY_PATH)]
        agent_sig_key: PathBuf,
    },
    /// Validate, sign (role `config-manage`) and store a policy through the
    /// running agent, which applies it at once (a signed audit row). A bad
    /// line refuses the file; the policy in force stays.
    Set {
        /// The new policy (`rule-policy.local` text).
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        key: PathBuf,
        /// Optional second signer.
        #[arg(long = "cosign-key")]
        cosign_key: Option<PathBuf>,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Replay sample events through an offline engine (the shipped lists,
    /// an empty /proc) under a candidate policy and print each decision.
    /// Nothing is signed, stored, applied or executed.
    Test {
        /// The candidate (`rule-policy.local` text); none = the built-in
        /// defaults.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// One `nn_model::Event` JSON per line, `{"event": …}` per line, or a
        /// golden case (`agent/tests/golden/cases/*.json`).
        #[arg(long)]
        events: PathBuf,
        /// Where the shipped lists (`*.v1`) are read; a missing one is the
        /// copy built into nn-admin.
        #[arg(long = "config-dir", default_value = "/etc/northnarrow")]
        config_dir: PathBuf,
        /// One JSON decision per line instead of the table.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum RotateKeysCmd {
    /// Install a new admin key. Requires --new-pubkey (64 hex
    /// chars) and --new-roles (CSV of role keywords, the same the
    /// agent accepts in admin.pub: unlock, shutdown, force-posture,
    /// rotate-keys, audit-read, fim-manage, fim-read, canary-read,
    /// canary-manage, net-read, net-manage, trusted-installer,
    /// telemetry-read, triage, all).
    Add {
        /// 64-hex-char Ed25519 verifying key to install.
        #[arg(long = "new-pubkey")]
        new_pubkey: String,
        /// Comma-separated role allowlist for the new key. At
        /// least one role required. Each
        /// role must be held by one of the signing keys (`all` only
        /// by a key holding `all`).
        #[arg(long = "new-roles", default_value = "unlock,audit-read")]
        new_roles: String,
        /// Path to the operator's primary admin private key. This
        /// key or the co-signer must carry the `rotate-keys` role.
        #[arg(long)]
        key: PathBuf,
        /// Path to a SECOND, DISTINCT admin private key (co-signer):
        /// any key installed in admin.pub, whatever its roles.
        #[arg(long = "cosign-key")]
        cosign_key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Remove the admin.pub line whose pubkey 8-hex-char
    /// fingerprint matches `--fingerprint` (the same value
    /// `nn-admin verify-keys` prints). Refuses to revoke the
    /// last remaining key.
    Revoke {
        /// 8-hex-char fingerprint of the key to revoke.
        #[arg(long)]
        fingerprint: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "cosign-key")]
        cosign_key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum AuditCmd {
    /// Stream the audit log to stdout, optionally filtered by
    /// timestamp. Default output is a compact human-readable
    /// summary; `--json` emits one canonical JSON object per line
    /// (matches the on-disk JSONL exactly).
    ///
    /// Who acted: the key fingerprint (`key_fp`, `cosigner_fps`) is the
    /// operator's identity. `client_pid`/`client_uid` come from the
    /// kernel (SO_PEERCRED); `client_comm` is the name the connecting
    /// process gave itself, which any process chooses; `client_exe`
    /// (in rows of recent releases) is the program the kernel says it ran.
    ///
    /// A line that is not an audit row (cut, not JSON, not UTF-8, over
    /// 16 MiB) is skipped and named on stderr with its line number; every
    /// row before and after it is printed, and the exit code is 8. The
    /// rows are not verified here: `audit verify` does that.
    Read {
        /// Path to the audit log file (default
        /// /etc/northnarrow/audit.log).
        #[arg(long, default_value = DEFAULT_AUDIT_LOG_PATH)]
        path: PathBuf,
        /// Optional ISO-8601 / RFC-3339 timestamp threshold;
        /// entries whose `ts` is lexicographically `>=` this
        /// value are kept (the field's fixed-width format makes
        /// string comparison equivalent to instant comparison).
        #[arg(long)]
        since: Option<String>,
        /// Emit one canonical JSON object per line instead of
        /// the human summary.
        #[arg(long)]
        json: bool,
    },

    // Through `northnarrow_agent::audit::verify_chain_file`.
    /// Verify the chain in `--from <path>` (default: the agent's audit log,
    /// /etc/northnarrow/audit.log): every row's hash link and
    /// signature. Loads the verifying key either from `--agent-pubkey <hex>` (off-host
    /// verification with the pubkey conveyed out-of-band) or from
    /// the local `--agent-sig-key <path>` (default
    /// /etc/northnarrow/agent.sig.key — zero-config on the agent
    /// host, requires sudo to read the mode-0400 file).
    ///
    /// Exit 8 at the first row that does not verify or the first line
    /// that is not a row, named with its line number and the rows
    /// verified before it; one pass, one line in memory at a time.
    Verify {
        /// Path to a JSONL chain file (export from `audit read
        /// --json` or the on-disk log itself). Without it, the agent's
        /// audit log, /etc/northnarrow/audit.log, which must then exist
        /// (the agent writes it at every start): a missing one is exit 1,
        /// never "0 entries".
        #[arg(long)]
        from: Option<PathBuf>,
        /// Explicit 64-hex-char Ed25519 pubkey of the agent's
        /// audit signing key. Set this when running off-host
        /// (the auditor doesn't have access to the agent's
        /// `agent.sig.key`).
        #[arg(long = "agent-pubkey")]
        agent_pubkey: Option<String>,
        /// Local signing-key file the verifier derives the
        /// pubkey from when `--agent-pubkey` is not given. Mode
        /// 0400 — usually requires sudo.
        #[arg(long = "agent-sig-key", default_value = DEFAULT_SIGNING_KEY_PATH)]
        agent_sig_key: PathBuf,
        // External audit NN-AUD-108.
        /// An `entry_hash` the chain must still
        /// hold (a head recorded earlier: a `chain.head` journal line
        /// forwarded off the host, or `chain verify` output kept there).
        /// Exit 8 when it is gone: rows were cut from the end.
        #[arg(long = "expect-head")]
        expect_head: Option<String>,
        /// The chain must hold a row numbered at least this (`seq`).
        #[arg(long = "min-seq")]
        min_seq: Option<u64>,
    },
}

#[derive(Subcommand, Debug)]
enum HeartbeatCmd {
    /// Print the newest lines of the heartbeat chain, exactly as on disk
    /// (the verifier's input).
    Export {
        /// The chain's active file.
        #[arg(long = "file", default_value = "/var/lib/northnarrow/heartbeat.jsonl")]
        file: PathBuf,
        /// Lines to print.
        #[arg(long = "count", default_value_t = crate::heartbeat::DEFAULT_EXPORT_LINES)]
        count: usize,
    },
    /// Verify the agent's heartbeat from another host: fetch the newest
    /// lines (`--from-cmd`, run with `sh -c`, e.g. an SSH pull through a
    /// forced command; or `--from-file`), check signatures, chain, numbers
    /// and freshness against the last check (`--state`), print `OK …` or
    /// one `ALERT <KIND> …` line per alert. Once: exit 0, or the most
    /// severe alert's code (10 silent, 11 broken, 12 replay, 13 tampered,
    /// 14 loss, 15 stopped, 16 degraded, 18 not back); with `--every` until
    /// stopped.
    Watch {
        /// The agent's public key, 64 hex characters (its `agent.sig.pub`).
        #[arg(long = "agent-pubkey", conflicts_with = "agent_pubkey_file")]
        agent_pubkey: Option<String>,
        /// A file holding it (a copy of the agent's `agent.sig.pub`).
        #[arg(long = "agent-pubkey-file")]
        agent_pubkey_file: Option<PathBuf>,
        /// A command printing the newest lines (`nn-admin heartbeat export`
        /// on the agent's host), run with `sh -c`, killed after 30 s.
        #[arg(long = "from-cmd", conflicts_with = "from_file")]
        from_cmd: Option<String>,
        /// An exported file instead.
        #[arg(long = "from-file")]
        from_file: Option<PathBuf>,
        /// What the last check verified (default
        /// `$HOME/.local/state/nn-heartbeat/<key>.json`).
        #[arg(long = "state")]
        state: Option<PathBuf>,
        /// Check every this many seconds, until stopped (default: once).
        #[arg(long = "every")]
        every: Option<u64>,
        /// No newer beat for this long is silence (default: two of the
        /// beats' intervals plus 15 s).
        #[arg(long = "max-silence-secs")]
        max_silence_secs: Option<u64>,
        /// A beat stamped further ahead of this host's clock is DEGRADED
        /// (the agent's clock ahead).
        #[arg(long = "max-skew-secs", default_value_t = 30)]
        max_skew_secs: u64,
        /// The grace of a maintenance stop: a stop beat with no newer beat
        /// for longer is NOT_BACK (18), no longer STOPPED (15).
        #[arg(
            long = "max-stopped-secs",
            default_value_t = nn_evidence::heartbeat::DEFAULT_MAX_STOPPED_SECS
        )]
        max_stopped_secs: u64,
        /// Start again from the newest beat when the state file cannot be
        /// read (without it, an unreadable state is an error: exit 3).
        #[arg(long = "reanchor")]
        reanchor: bool,
    },
}

/// The chains `nn-admin chain verify --log` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum ChainName {
    Audit,
    CanaryRegistry,
    CanaryAccess,
    Detections,
    StatusEvents,
    Netflow,
    FimDrift,
    // R12c (lab PR 270): the agent's actions, intent and outcome (a plain
    // comment: a doc comment would make clap's help of every value long).
    Actions,
    // R12c-2: the signed heartbeat.
    Heartbeat,
    All,
}

impl ChainName {
    fn key(self) -> Option<&'static str> {
        Some(match self {
            ChainName::Audit => "audit",
            ChainName::CanaryRegistry => "canary_registry",
            ChainName::CanaryAccess => "canary_access",
            ChainName::Detections => "detections",
            ChainName::StatusEvents => "status_events",
            ChainName::Netflow => "netflow",
            ChainName::FimDrift => "fim_drift",
            ChainName::Actions => "actions",
            ChainName::Heartbeat => "heartbeat",
            ChainName::All => return None,
        })
    }
}

#[derive(Subcommand, Debug)]
enum ChainCmd {
    /// Verify the chains in full (default: all of them).
    Verify {
        /// A chain to verify; repeat for several. Default: all.
        #[arg(long = "log", value_enum)]
        log: Vec<ChainName>,
        /// The state directory holding the canary chains and the rotating
        /// logs (`detections/` below it).
        #[arg(long = "state-dir", default_value = "/var/lib/northnarrow")]
        state_dir: PathBuf,
        /// The audit log.
        #[arg(long = "audit-log", default_value = DEFAULT_AUDIT_LOG_PATH)]
        audit_log: PathBuf,
        /// The head anchor (default: `chain_heads.json` next to
        /// `--audit-log`).
        #[arg(long = "heads")]
        heads: Option<PathBuf>,
        /// Explicit 64-hex-char agent pubkey (off-host verification).
        #[arg(long = "agent-pubkey")]
        agent_pubkey: Option<String>,
        /// Signing-key file whose published `agent.sig.pub` (next to it)
        /// gives the pubkey when `--agent-pubkey` is not set.
        #[arg(long = "agent-sig-key", default_value = DEFAULT_SIGNING_KEY_PATH)]
        agent_sig_key: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum FimCmd {
    /// Queue a baseline (re)compute: a signed request, a key with the
    /// `fim-manage` role. Success schedules the recompute for the next
    /// agent restart (a baseline is a "snapshot of trust", not a
    /// security gate).
    Baseline {
        /// Path to the operator's `fim-manage`-role admin
        /// private key.
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    /// Stream the chained drift log to stdout, newest rows first
    /// (rotated archives included). Signed payload, single-sig
    /// `fim-read` role. `--since <unix-ts>` filters server-side;
    /// the reply holds the newest rows that fit half
    /// MAX_FRAME_BODY — exit prints a truncation hint when older
    /// rows were left out.
    Report {
        /// Path to the operator's `fim-read`-role admin
        /// private key.
        #[arg(long)]
        key: PathBuf,
        /// Unix-timestamp lower bound. Entries with `ts >=
        /// since` are returned.
        #[arg(long)]
        since: Option<u64>,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    /// Print the in-process FIM status snapshot: watched-paths
    /// summary (effective / added / disabled-default counts),
    /// baseline + drift chain row counts, last baseline ts,
    /// the rate limiter's state (`high_remaining/cap` +
    /// `medium_remaining/cap`). Read-only: a signed request, a key with
    /// the `fim-read` role.
    Status {
        /// Path to the operator's `fim-read`-role admin
        /// private key.
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum CanaryCmd {
    /// Install a new canary (`canary-manage` role). One of four
    /// variants — `file`, `process`, `network`, `credential`. The
    /// server renders the on-disk artefact (for file + credential
    /// canaries) and prints the per-canary stable id on success.
    Deploy {
        /// Operator-chosen human label (e.g. "honeypot-aws-creds").
        /// Free-form; appears in audit + alerts.
        #[arg(long)]
        name: String,
        #[command(subcommand)]
        kind: CanaryDeployKindCmd,
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    /// Stream the chained canary registry log, newest rows first
    /// (`canary-read` role). Output mirrors `fim report`: JSONL on
    /// stdout, a 1-line summary on stderr.
    List {
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    /// Permanently retire a canary by id (`canary-manage` role).
    /// The agent stops watching it and the canary rules stop firing
    /// for the burned id at once. A decoy file stays on disk: remove
    /// it yourself.
    Burn {
        /// The per-canary stable id printed by `canary deploy`
        /// or `canary list`.
        #[arg(long = "canary-id")]
        canary_id: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    /// Re-render a canary's on-disk artefact (`canary-manage`
    /// role). Nothing refreshes a canary on its own: run this
    /// when a canary's bytes would otherwise grow stale.
    Refresh {
        /// The canary's id, printed by `canary deploy` or `canary list`.
        #[arg(long = "canary-id")]
        canary_id: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

/// `nn-admin canary deploy <kind> ...` — distinct subcommand per
/// canary type so clap can enforce the per-type required flags
/// (e.g. `process` needs `--fake-arg0`, `network` needs
/// `--bind-addr/--bind-port`) at parse time, not at server-side
/// validation time.
#[derive(Subcommand, Debug)]
enum CanaryDeployKindCmd {
    /// Plain file canary. The server creates a placeholder file
    /// at `--path` (sentinel bytes).
    File {
        /// Absolute on-disk path the canary file should occupy.
        #[arg(long)]
        path: String,
    },
    /// Process canary: an executable no one should run. The agent
    /// registers `--path` and `--fake-arg0` and creates no file: place
    /// the decoy binary at `--path` yourself (a copy of `/bin/true` is
    /// enough); its exec trips NN-L-CANARY-002.
    Process {
        /// Absolute path of the decoy executable (placed by the operator).
        #[arg(long)]
        path: String,
        /// What the canary binary should report as argv[0]
        /// (mirrors what `ps` shows).
        #[arg(long = "fake-arg0")]
        fake_arg0: String,
    },
    /// Network canary: a decoy destination. A local process that
    /// connects to `--bind-addr:--bind-port` trips it (NN-L-CANARY-003);
    /// `0.0.0.0` / `::` is the port at any address of this host. The
    /// agent opens no listener, and a connection from another host is
    /// not seen. Refused when a listener on this host serves the port.
    Network {
        /// The decoy address (`0.0.0.0` or `::`: any address of this host).
        #[arg(long = "bind-addr")]
        bind_addr: String,
        /// The decoy port.
        #[arg(long = "bind-port")]
        bind_port: u16,
    },
    /// Credential canary. Same shape as `file` plus a required
    /// `--cred-family` selecting which template renders the
    /// fake credential bytes (e.g. "aws", "docker", "kube").
    Credential {
        /// Absolute on-disk path the fake credential file should occupy.
        #[arg(long)]
        path: String,
        /// The kind of credential the file imitates.
        #[arg(long = "cred-family")]
        cred_family: String,
    },
}

impl From<CanaryDeployKindCmd> for CanaryDeploySpec {
    fn from(k: CanaryDeployKindCmd) -> Self {
        match k {
            CanaryDeployKindCmd::File { path } => CanaryDeploySpec::File { path },
            CanaryDeployKindCmd::Process { path, fake_arg0 } => {
                CanaryDeploySpec::Process { path, fake_arg0 }
            }
            CanaryDeployKindCmd::Network {
                bind_addr,
                bind_port,
            } => CanaryDeploySpec::Network {
                bind_addr,
                bind_port,
            },
            CanaryDeployKindCmd::Credential { path, cred_family } => {
                CanaryDeploySpec::Credential { path, cred_family }
            }
        }
    }
}

/// Lot 276 — the export's subcommands.
#[derive(Subcommand, Debug)]
enum ExportCmd {
    /// The export's configuration, its worker, each sink's state and each
    /// chain's cursor, and stage 8 (rows it can no longer deliver). Signed
    /// telemetry: give --key (without it the agent withholds it).
    Status {
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
        #[arg(long)]
        json: bool,
        /// A key with `audit-read` or `telemetry-read` (one audit row per
        /// request).
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
    },
    /// Check exported records (the JSONL file's lines, or a syslog
    /// receiver's messages, one a line) against the agent's public key:
    /// each record's row signed and named, each record its row's mapping
    /// (an action's outcome with its intent's signed row), each chain's
    /// rows linked. Exit 0, 13 a record that does not verify, 11 a chain
    /// that does not follow, 2 lines that are no record.
    Verify {
        /// The agent's public key, 64 hex characters (its `agent.sig.pub`).
        #[arg(long = "agent-pubkey", conflicts_with = "agent_pubkey_file")]
        agent_pubkey: Option<String>,
        /// A file holding it.
        #[arg(long = "agent-pubkey-file")]
        agent_pubkey_file: Option<PathBuf>,
        /// The records (default: standard input).
        #[arg(long = "file")]
        file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Tappa 10 N7 — net subcommand surface (mirrors FimCmd shape).
#[derive(Subcommand, Debug)]
enum NetCmd {
    /// What the network observation covers now: netflow rows held back
    /// from the rules by the per-uid pacing, pending connects evicted,
    /// the network rings' drops, the network rules that cannot fire in
    /// this build or are blind (a resolver on DNS over TLS), and the rows
    /// no DNS or TLS reader sees into (DoT, QUIC). A signed read: give
    /// --key (without it the agent withholds them).
    Status {
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
        #[arg(long)]
        json: bool,
        /// A key with `audit-read` or `telemetry-read` (one audit row per
        /// request).
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
    },

    /// Stream the chained netflow log, newest rows first (rotated
    /// archives included). `--since-unix <ts>` filters server-side;
    /// the reply holds the newest rows that fit one frame.
    Flows {
        /// Path to the operator's `net-read`-role admin
        /// private key.
        #[arg(long)]
        key: PathBuf,
        /// UNIX-timestamp lower bound; entries with `ts >=
        /// since` are returned.
        #[arg(long = "since-unix")]
        since_unix: Option<u64>,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    /// Stream the listener log, newest rows first: one row per
    /// `listen()` the agent observed. Listen events, not a snapshot
    /// of the sockets open now (a closed listener stays listed).
    Listeners {
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    /// The hostname the agent attributed to the newest retained
    /// flow to this destination IP (netflow log), and when that
    /// flow was recorded. Nothing printed when no retained flow to
    /// it carries a name.
    Resolve {
        /// Target IP address (v4 or v6, string form).
        #[arg(long)]
        ip: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },

    /// The netflow rows of a flow_id, with their `ja3` / `ja4` /
    /// `sni` (null: not captured — the ClientHello capture is not
    /// wired yet). No row: the flow is not in the retained log.
    Fingerprint {
        /// 32-hex-char per-flow stable ID from a prior
        /// `net flows` row.
        #[arg(long = "flow-id")]
        flow_id: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent-id-file", default_value = DEFAULT_AGENT_ID_PATH)]
        agent_id_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

/// Tappa 9.0.b — `--min-severity` filter for `nn-admin detections`.
/// The wire string is the canonical lowercase form the agent parses.
#[derive(clap::ValueEnum, Clone, Debug)]
enum SeverityArg {
    Low,
    Medium,
    High,
    Critical,
}

impl SeverityArg {
    fn as_wire(&self) -> &'static str {
        match self {
            SeverityArg::Low => "low",
            SeverityArg::Medium => "medium",
            SeverityArg::High => "high",
            SeverityArg::Critical => "critical",
        }
    }
}

/// Tappa 9.0.b — `--status` triage-state filter for `detections`.
/// Tappa 9.0.c reshaped the lifecycle: the old `closed` rung was
/// replaced by the richer `investigating` / `resolved` /
/// `false-positive` triage states. All five are filterable.
#[derive(clap::ValueEnum, Clone, Debug)]
enum StatusArg {
    Open,
    Acknowledged,
    Investigating,
    Resolved,
    FalsePositive,
}

impl StatusArg {
    fn as_wire(&self) -> &'static str {
        match self {
            StatusArg::Open => "open",
            StatusArg::Acknowledged => "acknowledged",
            StatusArg::Investigating => "investigating",
            StatusArg::Resolved => "resolved",
            StatusArg::FalsePositive => "false-positive",
        }
    }
}

/// Tappa 9.0.c — settable triage TARGET for `detection-set-status`.
/// Distinct from [`StatusArg`]: `open` is the initial state a detection
/// is recorded in, NOT a target an operator transitions TO, so it is
/// deliberately absent here (the lifecycle only moves forward).
#[derive(clap::ValueEnum, Clone, Debug)]
enum StatusTargetArg {
    Acknowledged,
    Investigating,
    Resolved,
    FalsePositive,
}

impl StatusTargetArg {
    fn as_wire(&self) -> &'static str {
        match self {
            StatusTargetArg::Acknowledged => "acknowledged",
            StatusTargetArg::Investigating => "investigating",
            StatusTargetArg::Resolved => "resolved",
            StatusTargetArg::FalsePositive => "false-positive",
        }
    }
}

/// Tappa 9.0.b — `--sensor` filter for `detections`. Mirrors the
/// agent-side `Sensor` taxonomy.
#[derive(clap::ValueEnum, Clone, Debug)]
enum SensorArg {
    Exec,
    File,
    ModuleLoad,
    Network,
    AntiTamper,
    Canary,
}

impl SensorArg {
    fn as_wire(&self) -> &'static str {
        match self {
            SensorArg::Exec => "exec",
            SensorArg::File => "file",
            SensorArg::ModuleLoad => "module-load",
            SensorArg::Network => "network",
            SensorArg::AntiTamper => "anti-tamper",
            SensorArg::Canary => "canary",
        }
    }
}

#[cfg(feature = "debug-trigger")]
#[derive(Subcommand, Debug)]
enum DebugCmd {
    ForcePosture {
        #[arg(value_enum)]
        state: DebugStateArg,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

#[cfg(feature = "debug-trigger")]
#[derive(clap::ValueEnum, Clone, Debug)]
enum DebugStateArg {
    Observing,
    Alerted,
    Engaged,
    Combat,
}

#[cfg(feature = "debug-trigger")]
impl From<DebugStateArg> for nn_proto::admin_protocol::DebugForcePosture {
    fn from(s: DebugStateArg) -> Self {
        use nn_proto::admin_protocol::DebugForcePosture::*;
        match s {
            DebugStateArg::Observing => Observing,
            DebugStateArg::Alerted => Alerted,
            DebugStateArg::Engaged => Engaged,
            DebugStateArg::Combat => Combat,
        }
    }
}

/// Production force-posture target enum (Tappa 8 A10). Always
/// compiled (NOT feature-gated like [`DebugStateArg`]) because
/// production force-posture is a first-class operator command.
#[derive(clap::ValueEnum, Clone, Copy, Debug)]
enum ForcePostureTargetArg {
    Observing,
    Alerted,
    Engaged,
    Combat,
}

impl From<ForcePostureTargetArg> for nn_model::posture_types::PostureKind {
    fn from(t: ForcePostureTargetArg) -> Self {
        use nn_model::posture_types::PostureKind::*;
        match t {
            ForcePostureTargetArg::Observing => Observing,
            ForcePostureTargetArg::Alerted => Alerted,
            ForcePostureTargetArg::Engaged => Engaged,
            ForcePostureTargetArg::Combat => Combat,
        }
    }
}

/// Lot 354: the help of the options many commands share, in one place. An
/// option with one of these ids that declares no help of its own gets
/// this one (`every_option_and_command_has_help`).
const COMMON_OPTION_HELP: [(&str, &str); 8] = [
    ("socket", "Path of the agent's admin socket"),
    (
        "agent_id_file",
        "Path of this install's agent id, which binds a signed request to this agent",
    ),
    (
        "json",
        "Print JSON instead of text (one object per line where the command streams records)",
    ),
    (
        "key",
        "Path of the admin private key that signs the request; its admin.pub line needs the \
         role this command names",
    ),
    (
        "cosign_key",
        "Path of a second, distinct admin private key that co-signs the request",
    ),
    (
        "admin_pub",
        "Path of the installed admin public keys (admin.pub)",
    ),
    (
        "audit_log",
        "Path of the agent's signed audit log, read to check what it loaded",
    ),
    (
        "agent_sig_key",
        "Path of the agent's audit signing key (or its public half), to verify the audit log",
    ),
];

fn with_common_help(cmd: clap::Command) -> clap::Command {
    cmd.mut_args(|a| {
        if a.get_help().is_some() || a.get_long_help().is_some() {
            return a;
        }
        match COMMON_OPTION_HELP.iter().find(|(id, _)| a.get_id() == *id) {
            Some((_, help)) => a.help(*help),
            None => a,
        }
    })
    .mut_subcommands(with_common_help)
}

/// nn-admin's command line, the shared options' help applied.
fn command() -> clap::Command {
    with_common_help(<Cli as clap::CommandFactory>::command())
}

/// [`Cli::parse`], over [`command`].
fn parse_cli() -> Cli {
    let mut cmd = command();
    let mut matches = cmd.clone().get_matches();
    <Cli as clap::FromArgMatches>::from_arg_matches_mut(&mut matches)
        .unwrap_or_else(|e| e.format(&mut cmd).exit())
}

/// The command line, on `host`: what nn-admin reads of the host it runs on
/// and of the agent it administers (R10, lab PR 259: the agent's
/// [`AdminHost`], which the `nn-admin` binary passes to [`crate::main`]).
pub fn run<H: AdminHost>(host: &H) -> ExitCode {
    let cli = parse_cli();
    match cli.cmd {
        Cmd::Init {
            priv_out,
            pub_append,
            force,
        } => exit_from_anyhow(handle_init(&priv_out, &pub_append, force)),
        Cmd::Unlock {
            key,
            agent_id_file,
            socket,
        } => match run_unlock(&socket, &key, &agent_id_file) {
            Ok(outcome) => exit_from_unlock(outcome),
            Err(e) => exit_from_request_error("unlock", &e),
        },
        Cmd::Detections {
            key,
            limit,
            since,
            until,
            min_severity,
            status,
            sensor,
            path,
            agent_id_file,
            socket,
        } => match crate::admin_cli::run_detections(
            &socket,
            &key,
            &agent_id_file,
            limit,
            since,
            until,
            min_severity.map(|s| s.as_wire().to_string()),
            status.map(|s| s.as_wire().to_string()),
            sensor.map(|s| s.as_wire().to_string()),
            path,
        ) {
            Ok(outcome) => exit_from_detections(outcome),
            Err(e) => exit_from_request_error("detections", &e),
        },
        Cmd::DetectionSetStatus {
            key,
            id,
            status,
            note,
            agent_id_file,
            socket,
        } => match crate::admin_cli::run_detection_set_status(
            &socket,
            &key,
            &agent_id_file,
            id,
            status.as_wire().to_string(),
            note,
        ) {
            Ok(outcome) => exit_from_detection_set_status(outcome),
            Err(e) => exit_from_request_error("detection-set-status", &e),
        },
        Cmd::HostCheck { json } => {
            let checks = host.host_checks();
            if json {
                println!(
                    "{}",
                    checks.to_json_pretty().unwrap_or_else(|_| "[]".to_string())
                );
            } else {
                print!("{}", checks.render_table());
            }
            ExitCode::from(host_check_exit(checks.fail_count(), checks.warn_count()))
        }
        Cmd::Status {
            socket,
            json,
            key,
            agent_id_file,
        } => match read_status(&socket, key.as_deref(), &agent_id_file, "status") {
            Ok(out) => {
                print_status(&out, json);
                if !json {
                    let checks = host.host_checks();
                    let warns = checks.warn_count();
                    println!(
                        "host hardening : {} check(s), {warns} warning(s){}",
                        checks.count(),
                        if warns > 0 {
                            " — see `nn-admin host-check`"
                        } else {
                            ""
                        }
                    );
                }
                // the feedback invitation: a terminal only, at most weekly
                let files = crate::feedback_report::invite::Files::from_env();
                let today = crate::feedback_report::collect::today();
                // a terminal's decorated output only (not with NO_COLOR)
                let tty = colour_on(std::io::stdout().is_terminal());
                if let Ok(Some(line)) =
                    crate::feedback_report::invite::take(&files, json, tty, today)
                {
                    println!("\n{line}");
                }
                ExitCode::SUCCESS
            }
            Err(code) => {
                // lot 367 (pre-alpha Phase 3-bis, F3b-7): the agent not
                // reached — the cause of its last refused start, signed in
                // its audit log, not only in the journal
                if code == ExitCode::from(5) {
                    let key = load_audit_pubkey(
                        host,
                        None,
                        std::path::Path::new(DEFAULT_SIGNING_KEY_PATH),
                    )
                    .ok();
                    if let Some(line) = crate::admin_cli::last_refused_start(
                        std::path::Path::new(DEFAULT_AUDIT_LOG_PATH),
                        key.as_ref(),
                    ) {
                        eprintln!("status: {line}");
                    }
                }
                code
            }
        },
        Cmd::FeedbackReport {
            days,
            out,
            json,
            show,
            stop_asking,
            ask_again,
            state_dir,
            audit_log,
        } => {
            if stop_asking || ask_again {
                feedback_invite_switch(ask_again)
            } else {
                feedback_report_cmd(host, days, out, json, show, &state_dir, audit_log)
            }
        }
        Cmd::Capabilities {
            key,
            json,
            agent_id_file,
            socket,
        } => match read_status(&socket, Some(&key), &agent_id_file, "capabilities") {
            Ok(out) => print_capabilities(&out, json),
            Err(code) => code,
        },
        Cmd::VerifyKeys { path } => match run_verify_keys(&path) {
            Ok(out) => print_verify_keys(&out),
            Err(e) => {
                eprintln!("verify-keys: {e:#}");
                ExitCode::from(1)
            }
        },
        Cmd::Shutdown {
            key,
            cosign_key,
            agent_id_file,
            grace_secs,
            socket,
        } => match run_shutdown(&socket, &key, &cosign_key, &agent_id_file, grace_secs) {
            Ok(outcome) => exit_from_shutdown(outcome, grace_secs),
            Err(e) => {
                // Startup-class failures (file I/O on key/agent_id,
                // grace_secs over cap, transport failure) all land
                // here from `run_shutdown`'s anyhow Err. Map to
                // exit 5 (transport) since that's the "operator
                // must investigate" exit — `1` is reserved for
                // generic startup failure and we want shutdown
                // failures to be distinguishable from "couldn't
                // even launch nn-admin."
                exit_from_request_error("shutdown", &e)
            }
        },
        Cmd::ForcePosture {
            target,
            key,
            agent_id_file,
            socket,
        } => {
            let target_kind = target.into();
            match run_force_posture(&socket, &key, &agent_id_file, target_kind) {
                Ok(outcome) => exit_from_force_posture(outcome, target_kind),
                Err(e) => {
                    // Same exit-5 rationale as Shutdown: startup-
                    // class errors are operator-investigation,
                    // distinguishable from exit 1 (clap parse
                    // failure / didn't even launch).
                    exit_from_request_error("force-posture", &e)
                }
            }
        }
        Cmd::RotateKeys {
            sub:
                RotateKeysCmd::Add {
                    new_pubkey,
                    new_roles,
                    key,
                    cosign_key,
                    agent_id_file,
                    socket,
                },
        } => {
            let roles = match parse_roles_csv(&new_roles) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("rotate-keys add: {e:#}");
                    return ExitCode::from(1);
                }
            };
            match run_rotate_keys_add(
                &socket,
                &key,
                &cosign_key,
                &agent_id_file,
                &new_pubkey,
                &roles,
            ) {
                Ok(out) => exit_from_rotate_keys(out, "rotate-keys add"),
                Err(e) => exit_from_request_error("rotate-keys add", &e),
            }
        }
        Cmd::RotateKeys {
            sub:
                RotateKeysCmd::Revoke {
                    fingerprint,
                    key,
                    cosign_key,
                    agent_id_file,
                    socket,
                },
        } => match run_rotate_keys_revoke(&socket, &key, &cosign_key, &agent_id_file, &fingerprint)
        {
            Ok(out) => exit_from_rotate_keys(out, "rotate-keys revoke"),
            Err(e) => exit_from_request_error("rotate-keys revoke", &e),
        },
        Cmd::Audit {
            sub: AuditCmd::Read { path, since, json },
        } => match run_audit_read(&path, since.as_deref(), json) {
            Ok(r) => {
                // Summary goes to stderr so `audit read --json |
                // jq` keeps a clean JSONL stream on stdout. Match
                // the `audit: ...` prefix convention from §5.3.
                eprintln!("audit: {} entries read from {}", r.rows, path.display());
                if r.skipped > 0 {
                    // External audit MAIN-014 (NN-AUD-256, lab PR 190):
                    // every row was printed; the lines that are not rows
                    // were named above. Exit 8: the file is not an intact
                    // chain.
                    if r.skipped > AUDIT_READ_SKIPS_LISTED {
                        eprintln!(
                            "audit: {} more skipped line(s) not listed",
                            r.skipped - AUDIT_READ_SKIPS_LISTED
                        );
                    }
                    eprintln!(
                        "audit: {} line(s) skipped: not audit rows — the log is damaged; run \
                         `nn-admin audit verify` and see docs/operator/EVIDENCE_CHAINS.md",
                        r.skipped
                    );
                    ExitCode::from(8)
                } else {
                    ExitCode::SUCCESS
                }
            }
            // Lab PR 188: `audit read | head` — the reader went.
            Err(e) if is_closed_pipe(&e) => ExitCode::from(EXIT_CLOSED_PIPE),
            Err(e) => {
                eprintln!("audit: {e:#}");
                ExitCode::from(1)
            }
        },
        Cmd::Audit {
            sub:
                AuditCmd::Verify {
                    from,
                    agent_pubkey,
                    agent_sig_key,
                    expect_head,
                    min_seq,
                },
        } => match audit_verify_source(from).and_then(|from| {
            Ok((
                from,
                load_audit_pubkey(host, agent_pubkey.as_deref(), &agent_sig_key)?,
            ))
        }) {
            Ok((from, pubkey)) => match run_audit_verify_expecting(
                &from,
                &pubkey,
                &ExpectedHead {
                    entry_hash: expect_head,
                    min_seq,
                },
            ) {
                Ok(AuditVerifyOutcome::Success { entries }) => {
                    println!("audit: {entries} entries, hash chain intact, all sigs valid");
                    ExitCode::SUCCESS
                }
                Ok(AuditVerifyOutcome::ChainBroken(err)) => {
                    eprintln!("audit: chain broken — {err}");
                    // Exit code 8 per design §5.3: "audit
                    // verification failed (hash chain broken)".
                    ExitCode::from(8)
                }
                Ok(AuditVerifyOutcome::HeadNotReached(why)) => {
                    eprintln!("audit: chain cut — {why}");
                    ExitCode::from(8)
                }
                Err(e) => {
                    eprintln!("audit: {e:#}");
                    ExitCode::from(1)
                }
            },
            Err(e) => {
                eprintln!("audit: {e:#}");
                ExitCode::from(1)
            }
        },
        Cmd::Chain {
            sub:
                ChainCmd::Verify {
                    log,
                    state_dir,
                    audit_log,
                    heads,
                    agent_pubkey,
                    agent_sig_key,
                },
        } => match load_audit_pubkey(host, agent_pubkey.as_deref(), &agent_sig_key) {
            Ok(pubkey) => {
                let only: Vec<String> = if log.contains(&ChainName::All) {
                    Vec::new()
                } else {
                    log.iter()
                        .filter_map(|l| l.key())
                        .map(str::to_string)
                        .collect()
                };
                // R10 (lab PR 259): where the agent keeps its chains under
                // its state directory is the agent's (`AdminHost::chains`).
                let heads = heads.unwrap_or_else(|| {
                    audit_log
                        .parent()
                        .unwrap_or_else(|| std::path::Path::new("."))
                        .join(nn_evidence::chain_anchor::HEADS_FILE_NAME)
                });
                let paths = host.chains(audit_log, &state_dir);
                if let Some(e) = refused_without_root(&paths, &only) {
                    return exit_from_request_error("chain verify", &e);
                }
                let lines = run_chain_verify(&paths, &heads, &only, &pubkey);
                let mut broken = 0;
                for l in &lines {
                    if l.ok {
                        println!("OK      {:<16} {}: {}", l.chain, l.file, l.detail);
                    } else {
                        broken += 1;
                        println!("BROKEN  {:<16} {}: {}", l.chain, l.file, l.detail);
                    }
                }
                if broken > 0 {
                    eprintln!(
                        "chain: {broken} problem(s) — evidence missing or altered; see the \
                         operator runbook (docs/operator/EVIDENCE_CHAINS.md)"
                    );
                    ExitCode::from(8)
                } else {
                    ExitCode::SUCCESS
                }
            }
            Err(e) => {
                eprintln!("chain: {e:#}");
                ExitCode::from(1)
            }
        },
        Cmd::Heartbeat {
            sub: HeartbeatCmd::Export { file, count },
        } => crate::heartbeat::export(&file, count),
        Cmd::Heartbeat {
            sub:
                HeartbeatCmd::Watch {
                    agent_pubkey,
                    agent_pubkey_file,
                    from_cmd,
                    from_file,
                    state,
                    every,
                    max_silence_secs,
                    max_skew_secs,
                    max_stopped_secs,
                    reanchor,
                },
        } => {
            let hex = match (agent_pubkey, agent_pubkey_file) {
                (Some(h), _) => Ok(h),
                (None, Some(f)) => std::fs::read_to_string(&f)
                    .map(|t| t.trim().to_string())
                    .map_err(|e| format!("{}: {e}", f.display())),
                (None, None) => Err("--agent-pubkey or --agent-pubkey-file is required".into()),
            };
            let pubkey = hex.and_then(|h| {
                crate::admin_cli::load_audit_pubkey(host, Some(&h), std::path::Path::new(""))
                    .map_err(|e| format!("{e:#}"))
            });
            let source = match (from_cmd, from_file) {
                (Some(c), _) => Ok(crate::heartbeat::Source::Command(c)),
                (None, Some(f)) => Ok(crate::heartbeat::Source::File(f)),
                (None, None) => Err("--from-cmd or --from-file is required".to_string()),
            };
            match (pubkey, source) {
                (Ok(pubkey), Ok(source)) => {
                    let state = state.unwrap_or_else(|| crate::heartbeat::default_state(&pubkey));
                    crate::heartbeat::watch(&crate::heartbeat::Watch {
                        pubkey,
                        source,
                        state,
                        every: every.map(|s| std::time::Duration::from_secs(s.max(1))),
                        cfg: nn_evidence::heartbeat::WatchConfig {
                            max_silence_secs,
                            max_skew_secs,
                            max_stopped_secs,
                            ..nn_evidence::heartbeat::WatchConfig::default()
                        },
                        reanchor,
                    })
                }
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("heartbeat watch: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Cmd::Fim {
            sub:
                FimCmd::Baseline {
                    key,
                    agent_id_file,
                    socket,
                },
        } => match run_fim_baseline(&socket, &key, &agent_id_file) {
            Ok(outcome) => exit_from_fim_baseline(outcome),
            Err(e) => exit_from_request_error("fim baseline", &e),
        },
        Cmd::Fim {
            sub:
                FimCmd::Report {
                    key,
                    since,
                    agent_id_file,
                    socket,
                },
        } => match run_fim_report(&socket, &key, &agent_id_file, since) {
            Ok(outcome) => exit_from_fim_report(outcome),
            Err(e) => exit_from_request_error("fim report", &e),
        },
        Cmd::Fim {
            sub:
                FimCmd::Status {
                    key,
                    agent_id_file,
                    socket,
                },
        } => match run_fim_status(&socket, &key, &agent_id_file) {
            Ok(outcome) => exit_from_fim_status(outcome),
            Err(e) => exit_from_request_error("fim status", &e),
        },
        Cmd::Canary {
            sub:
                CanaryCmd::Deploy {
                    name,
                    kind,
                    key,
                    agent_id_file,
                    socket,
                },
        } => {
            let spec: CanaryDeploySpec = kind.into();
            match run_canary_deploy(&socket, &key, &agent_id_file, name, spec) {
                Ok(outcome) => exit_from_canary_deploy(outcome),
                Err(e) => exit_from_request_error("canary deploy", &e),
            }
        }
        Cmd::Canary {
            sub:
                CanaryCmd::List {
                    key,
                    agent_id_file,
                    socket,
                },
        } => match run_canary_list(&socket, &key, &agent_id_file) {
            Ok(outcome) => exit_from_canary_list(outcome),
            Err(e) => exit_from_request_error("canary list", &e),
        },
        Cmd::Canary {
            sub:
                CanaryCmd::Burn {
                    canary_id,
                    key,
                    agent_id_file,
                    socket,
                },
        } => match run_canary_burn(&socket, &key, &agent_id_file, canary_id) {
            Ok(outcome) => exit_from_canary_burn(outcome),
            Err(e) => exit_from_request_error("canary burn", &e),
        },
        Cmd::Canary {
            sub:
                CanaryCmd::Refresh {
                    canary_id,
                    key,
                    agent_id_file,
                    socket,
                },
        } => match run_canary_refresh(&socket, &key, &agent_id_file, canary_id) {
            Ok(outcome) => exit_from_canary_refresh(outcome),
            Err(e) => exit_from_request_error("canary refresh", &e),
        },

        // ── Lot 276 — the export ───────────────────────────────────
        Cmd::Export {
            sub:
                ExportCmd::Status {
                    socket,
                    json,
                    key,
                    agent_id_file,
                },
        } => match read_status(&socket, key.as_deref(), &agent_id_file, "export status") {
            Ok(out) => {
                print_export_status(&out, json);
                ExitCode::SUCCESS
            }
            Err(code) => code,
        },
        Cmd::Export {
            sub:
                ExportCmd::Verify {
                    agent_pubkey,
                    agent_pubkey_file,
                    file,
                    json,
                },
        } => {
            let hex = match (agent_pubkey, agent_pubkey_file) {
                (Some(h), _) => Ok(h),
                (None, Some(f)) => std::fs::read_to_string(&f)
                    .map(|t| t.trim().to_string())
                    .map_err(|e| format!("{}: {e}", f.display())),
                (None, None) => Err("--agent-pubkey or --agent-pubkey-file is required".into()),
            };
            let pubkey = hex.and_then(|h| {
                crate::admin_cli::load_audit_pubkey(host, Some(&h), std::path::Path::new(""))
                    .map_err(|e| format!("{e:#}"))
            });
            let pubkey = match pubkey {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("export verify: {e}");
                    return ExitCode::from(1);
                }
            };
            let report = match &file {
                Some(f) => std::fs::File::open(f)
                    .and_then(|r| crate::export::verify(std::io::BufReader::new(r), &pubkey))
                    .map_err(|e| format!("{}: {e}", f.display())),
                None => crate::export::verify(std::io::stdin().lock(), &pubkey)
                    .map_err(|e| format!("standard input: {e}")),
            };
            match report {
                Ok(r) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string(&r).unwrap_or_else(|_| "null".into())
                        );
                    } else {
                        for l in crate::export::report_lines(&r) {
                            println!("{}", clean(&l));
                        }
                    }
                    ExitCode::from(r.exit_code())
                }
                Err(e) => {
                    eprintln!("export verify: {e}");
                    ExitCode::from(1)
                }
            }
        }

        // ── Tappa 10 N7 — net subcommands ─────────────────────────
        Cmd::Net {
            sub:
                NetCmd::Status {
                    socket,
                    json,
                    key,
                    agent_id_file,
                },
        } => match read_status(&socket, key.as_deref(), &agent_id_file, "net status") {
            Ok(out) => {
                print_net_status(&out, json);
                ExitCode::SUCCESS
            }
            Err(code) => code,
        },
        Cmd::Net {
            sub:
                NetCmd::Flows {
                    key,
                    since_unix,
                    agent_id_file,
                    socket,
                },
        } => match crate::admin_cli::run_net_flows(&socket, &key, &agent_id_file, since_unix) {
            Ok(outcome) => exit_from_net_jsonl(outcome, "net flows"),
            Err(e) => exit_from_request_error("net flows", &e),
        },
        Cmd::Net {
            sub:
                NetCmd::Listeners {
                    key,
                    agent_id_file,
                    socket,
                },
        } => match crate::admin_cli::run_net_listeners(&socket, &key, &agent_id_file) {
            Ok(outcome) => exit_from_net_jsonl(outcome, "net listeners"),
            Err(e) => exit_from_request_error("net listeners", &e),
        },
        Cmd::Net {
            sub:
                NetCmd::Resolve {
                    ip,
                    key,
                    agent_id_file,
                    socket,
                },
        } => match crate::admin_cli::run_net_resolve(&socket, &key, &agent_id_file, ip) {
            Ok(outcome) => exit_from_net_resolve(outcome),
            Err(e) => exit_from_request_error("net resolve", &e),
        },
        Cmd::Net {
            sub:
                NetCmd::Fingerprint {
                    flow_id,
                    key,
                    agent_id_file,
                    socket,
                },
        } => match crate::admin_cli::run_net_fingerprint(&socket, &key, &agent_id_file, flow_id) {
            Ok(outcome) => exit_from_net_jsonl(outcome, "net fingerprint"),
            Err(e) => exit_from_request_error("net fingerprint", &e),
        },

        Cmd::Response { sub } => run_response_cmd(sub),
        Cmd::Integrity { sub } => run_integrity_cmd(sub),
        Cmd::Remediate { sub } => run_remediate_cmd(sub),
        Cmd::Config {
            sub: ConfigCmd::Overlay { sub },
        } => run_overlay_cmd(host, sub),
        Cmd::Policy { sub } => run_policy_cmd(host, sub),
        Cmd::TrustedInstallerGrant {
            key,
            window_secs,
            agent_id_file,
            socket,
            for_installer,
        } => {
            // lot 2.3b: the host-wide window is deprecated
            eprintln!(
                "trusted-installer-grant: deprecated — this opens the host-wide window; use \
                 `nn-admin window-run -- <command>`, whose window is for that command only"
            );
            // Clamp client-side to the agent's ceiling (the agent also
            // clamps; this gives the operator a clear message instead
            // of a silent server-side reduction).
            let max = nn_core::anti_tamper::trusted_installer::MAX_TRUSTED_INSTALLER_WINDOW_SECS;
            let clamped = window_secs.clamp(1, max);
            if clamped != window_secs {
                eprintln!(
                    "trusted-installer-grant: --window-secs {window_secs} clamped to {clamped} \
                     (agent ceiling)"
                );
            }
            let run = if for_installer {
                run_trusted_installer_grant_for_installer
            } else {
                run_trusted_installer_grant
            };
            match run(&socket, &key, &agent_id_file, clamped) {
                Ok(outcome) => {
                    let ok = matches!(outcome, TrustedInstallerGrantOutcome::Success);
                    let code = exit_from_trusted_installer_grant(outcome, clamped);
                    if ok {
                        warn_harmful_dropins(&socket, &key, &agent_id_file);
                    }
                    code
                }
                Err(e) => exit_from_request_error("trusted-installer-grant", &e),
            }
        }

        Cmd::WindowRun {
            key,
            window_secs,
            agent_id_file,
            socket,
            interactive,
            accept_foreign,
            command,
        } => run_window_run_cmd(
            host,
            &socket,
            &key,
            &agent_id_file,
            window_secs,
            interactive,
            &accept_foreign,
            &command,
        ),
        Cmd::InstallerWindow {
            key,
            window_secs,
            agent_id_file,
            socket,
            script,
            for_package,
            accept_foreign,
        } => run_installer_window_cmd(
            &socket,
            &key,
            &agent_id_file,
            window_secs,
            script.as_deref().filter(|_| !for_package),
            &accept_foreign,
        ),
        Cmd::WindowStop {
            restart,
            generation,
            socket,
        } => match window_generation(generation) {
            Ok(g) => window_member_reply(
                "window-stop",
                crate::admin_cli::run_window_control(&socket, g, restart),
            ),
            Err(code) => code,
        },
        Cmd::WindowSuccessor {
            agent,
            watchdog,
            generation,
            socket,
        } => match window_generation(generation) {
            Ok(g) => window_member_reply(
                "window-successor",
                crate::admin_cli::run_window_successor(
                    &socket,
                    g,
                    &agent.to_string_lossy(),
                    &watchdog.to_string_lossy(),
                ),
            ),
            Err(code) => code,
        },
        Cmd::WindowPending {
            sha256,
            generation,
            socket,
        } => match window_generation(generation) {
            Ok(g) => window_member_reply(
                "window-pending",
                crate::admin_cli::run_window_pending(&socket, g, &sha256),
            ),
            Err(code) => code,
        },
        Cmd::HandoverState {
            state,
            generation,
            agent_sig_key,
        } => match window_generation(generation) {
            Ok(g) => {
                let judged = load_audit_pubkey(host, None, &agent_sig_key)
                    .map_err(|e| format!("the agent's key: {e:#}"))
                    .and_then(|k| crate::admin_cli::handover_state(&state, &k, g));
                match judged {
                    Ok(st) => {
                        println!("{}", st.line());
                        ExitCode::SUCCESS
                    }
                    Err(why) => {
                        println!("unknown {}", why.replace('\n', " "));
                        ExitCode::from(3)
                    }
                }
            }
            Err(code) => code,
        },
        Cmd::WindowLease {
            link,
            create,
            generation,
            socket,
        } => match window_generation(generation) {
            Ok(g) => window_member_reply(
                "window-lease",
                crate::admin_cli::run_window_lease(&socket, g, &link.to_string_lossy(), create),
            ),
            Err(code) => code,
        },

        #[cfg(feature = "debug-trigger")]
        Cmd::Debug {
            sub: DebugCmd::ForcePosture { state, socket },
        } => match crate::admin_cli::run_debug_force_posture(&socket, state.into()) {
            Ok(()) => {
                println!("debug: posture forced.");
                ExitCode::SUCCESS
            }
            Err(e) => exit_from_request_error("debug", &e),
        },
    }
}

fn handle_init(
    priv_out: &std::path::Path,
    pub_append: &std::path::Path,
    force: bool,
) -> anyhow::Result<()> {
    let out = run_init(priv_out, pub_append, force)?;
    println!(
        "init: keypair generated.\n\
         private key : {}\n\
         appended to : {}\n\
         fingerprint : {}\n\
         \n\
         Record the fingerprint above — it is the short identifier the\n\
         agent prints in logs whenever this key is used.",
        out.priv_path.display(),
        out.pub_path.display(),
        out.fingerprint
    );
    Ok(())
}

fn exit_from_anyhow(r: anyhow::Result<()>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e:#}");
            ExitCode::from(1)
        }
    }
}

fn exit_from_force_posture(
    outcome: ForcePostureOutcome,
    target: nn_model::posture_types::PostureKind,
) -> ExitCode {
    let tty = colour_on(std::io::stdout().is_terminal());
    match outcome {
        ForcePostureOutcome::Success => {
            println!(
                "{}",
                colorize(
                    &format!("force-posture: agent posture set to {target:?}"),
                    "32",
                    tty
                )
            );
            ExitCode::SUCCESS
        }
        ForcePostureOutcome::InvalidSignature => {
            eprintln!(
                "{}",
                colorize(
                    "force-posture: invalid signature (key not in admin.pub, or wrong bytes)",
                    "31",
                    tty
                )
            );
            ExitCode::from(2)
        }
        ForcePostureOutcome::NoPendingChallenge => {
            eprintln!(
                "{}",
                colorize(
                    "force-posture: no pending challenge (server state out of sync — retry)",
                    "31",
                    tty
                )
            );
            ExitCode::from(3)
        }
        ForcePostureOutcome::RateLimited { retry_after_secs } => {
            eprintln!(
                "{}",
                colorize(
                    &format!("force-posture: rate limited; retry after {retry_after_secs}s"),
                    "33",
                    tty
                )
            );
            ExitCode::from(4)
        }
        ForcePostureOutcome::QuorumNotMet { required, provided } => {
            // For force-posture, required is always 1 (1-of-N
            // quorum). Hitting QuorumNotMet here means the single
            // sig didn't verify under any pubkey — same operator
            // hint as InvalidSignature, but distinct exit code so
            // automation can tell them apart.
            eprintln!(
                "{}",
                colorize(
                    &format!(
                        "force-posture: quorum not met ({provided}/{required}). \
                         The submitted key doesn't match any line in admin.pub."
                    ),
                    "31",
                    tty
                )
            );
            ExitCode::from(6)
        }
        ForcePostureOutcome::RoleDenied => {
            eprintln!(
                "{}",
                colorize(
                    "force-posture: role denied (key verified but lacks the \
                     `force-posture` role in admin.pub, or the target leaves \
                     COMBAT and the key lacks `unlock` — add the role to the \
                     line's role list, e.g. `<hex>  force-posture,unlock`, or \
                     use `nn-admin unlock`)",
                    "31",
                    tty
                )
            );
            ExitCode::from(7)
        }
        ForcePostureOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!(
                "{}",
                colorize(
                    &format!(
                        "force-posture: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s). \
                         NTP-sync this host and the agent host, then retry."
                    ),
                    "31",
                    tty
                )
            );
            ExitCode::from(5)
        }
        ForcePostureOutcome::AgentIdMismatch => {
            eprintln!(
                "{}",
                colorize(
                    "force-posture: agent_id mismatch (the --agent-id-file \
                     content doesn't match the agent's bootstrapped UUID).",
                    "31",
                    tty
                )
            );
            ExitCode::from(5)
        }
        ForcePostureOutcome::UnknownOperation => {
            eprintln!(
                "{}",
                colorize(
                    "force-posture: unknown operation (protocol misuse — \
                     likely a version mismatch between nn-admin and the agent)",
                    "31",
                    tty
                )
            );
            ExitCode::from(5)
        }
        ForcePostureOutcome::ActionFailed => {
            // Lab PR 217 (NN-AUD-243 residue).
            eprintln!(
                "{}",
                colorize(
                    "force-posture: verified, but leaving COMBAT failed — the isolation was NOT \
                     released (read back) and the posture stays COMBAT; see `nn-admin status` \
                     and the agent journal, then retry or use `nn-admin unlock`",
                    "31",
                    tty
                )
            );
            ExitCode::from(9)
        }
        ForcePostureOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!(
                "{}",
                colorize(
                    &format!(
                        "force-posture: protocol version unsupported (server \
                         speaks up to v{server_version}; nn-admin is newer)"
                    ),
                    "31",
                    tty
                )
            );
            ExitCode::from(5)
        }
    }
}

fn exit_from_shutdown(outcome: ShutdownOutcome, grace_secs: u32) -> ExitCode {
    let tty = colour_on(std::io::stdout().is_terminal());
    match outcome {
        ShutdownOutcome::Success => {
            // Two-line UX per design §10.5: collect-confirmation
            // then ack-confirmation. The fingerprint roll-up
            // ("8a1c2f3e+7b5d4ce0") shown in the design is the
            // agent's audit-log job (A11+) — we don't have the
            // matched fingerprints client-side here.
            println!(
                "{}",
                colorize("shutdown: 2 signatures collected; quorum met", "32", tty)
            );
            println!(
                "{}",
                colorize(
                    &format!(
                        "shutdown: agent acknowledged (grace {grace_secs}s); \
                         watchdog will stand down on next pidfd POLLIN"
                    ),
                    "32",
                    tty
                )
            );
            ExitCode::SUCCESS
        }
        ShutdownOutcome::InvalidSignature => {
            eprintln!(
                "{}",
                colorize(
                    "shutdown: invalid signature (key not in admin.pub, or wrong bytes)",
                    "31",
                    tty
                )
            );
            ExitCode::from(2)
        }
        ShutdownOutcome::NoPendingChallenge => {
            eprintln!(
                "{}",
                colorize(
                    "shutdown: no pending challenge (server state out of sync — retry)",
                    "31",
                    tty
                )
            );
            ExitCode::from(3)
        }
        ShutdownOutcome::RateLimited { retry_after_secs } => {
            eprintln!(
                "{}",
                colorize(
                    &format!("shutdown: rate limited; retry after {retry_after_secs}s"),
                    "33",
                    tty
                )
            );
            ExitCode::from(4)
        }
        ShutdownOutcome::QuorumNotMet { required, provided } => {
            eprintln!(
                "{}",
                colorize(
                    &format!(
                        "shutdown: quorum not met ({provided}/{required} distinct \
                         valid signatures). Co-signer key may be wrong, the same \
                         key may have been passed to --key and --cosign-key, or \
                         the second sig may not verify."
                    ),
                    "31",
                    tty
                )
            );
            ExitCode::from(6)
        }
        ShutdownOutcome::RoleDenied => {
            eprintln!(
                "{}",
                colorize(
                    "shutdown: role denied (one of the keys verified but lacks \
                     the `shutdown` role in admin.pub — check the line's role list)",
                    "31",
                    tty
                )
            );
            ExitCode::from(7)
        }
        ShutdownOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!(
                "{}",
                colorize(
                    &format!(
                        "shutdown: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s). \
                         NTP-sync this host and the agent host, then retry."
                    ),
                    "31",
                    tty
                )
            );
            ExitCode::from(5)
        }
        ShutdownOutcome::AgentIdMismatch => {
            eprintln!(
                "{}",
                colorize(
                    "shutdown: agent_id mismatch (the --agent-id-file content \
                     doesn't match the agent's bootstrapped UUID — check the \
                     path, or copy the file from the agent host).",
                    "31",
                    tty
                )
            );
            ExitCode::from(5)
        }
        ShutdownOutcome::UnknownOperation => {
            eprintln!(
                "{}",
                colorize(
                    "shutdown: unknown operation (protocol misuse — likely a \
                     version mismatch between nn-admin and the agent)",
                    "31",
                    tty
                )
            );
            ExitCode::from(5)
        }
        ShutdownOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!(
                "{}",
                colorize(
                    &format!(
                        "shutdown: protocol version unsupported (server speaks \
                         up to v{server_version}; nn-admin is newer — downgrade \
                         nn-admin or upgrade the agent)"
                    ),
                    "31",
                    tty
                )
            );
            ExitCode::from(5)
        }
    }
}

/// `IPv4 isolated, IPv6 clear` — the agent's per-family state (lab PR 217).
fn families_line(v4: bool, v6: bool) -> String {
    let one = |isolated: bool| if isolated { "isolated" } else { "clear" };
    format!("IPv4 {}, IPv6 {}", one(v4), one(v6))
}

fn exit_from_unlock(outcome: UnlockOutcome) -> ExitCode {
    let tty = colour_on(std::io::stdout().is_terminal());
    match outcome {
        UnlockOutcome::Success {
            message,
            isolation_v4,
            isolation_v6,
        } => {
            println!("{}", colorize("unlock: success", "32", tty));
            println!("  {message}");
            println!(
                "  network isolation: {}",
                families_line(isolation_v4, isolation_v6)
            );
            ExitCode::SUCCESS
        }
        UnlockOutcome::ReleaseFailed {
            message,
            isolation_v4,
            isolation_v6,
        } => {
            // Lab PR 217 (NN-AUD-243 residue): verified, not carried out.
            eprintln!(
                "{}",
                colorize(
                    "unlock: verified, but the isolation was NOT released — the posture stays \
                     COMBAT",
                    "31",
                    tty
                )
            );
            eprintln!("  {message}");
            eprintln!(
                "  network isolation: {}",
                families_line(isolation_v4, isolation_v6)
            );
            eprintln!(
                "  retry the unlock; if the teardown keeps failing, remove the \
                 NORTHNARROW_COMBAT chain by hand (docs/operator/COMBAT_RECOVERY.md) and unlock \
                 again"
            );
            ExitCode::from(9)
        }
        UnlockOutcome::InvalidSignature => {
            eprintln!("{}", colorize("unlock: invalid signature", "31", tty));
            ExitCode::from(2)
        }
        UnlockOutcome::NoPendingChallenge => {
            eprintln!(
                "{}",
                colorize(
                    "unlock: no pending challenge (server state out of sync?)",
                    "31",
                    tty
                )
            );
            ExitCode::from(3)
        }
        UnlockOutcome::RateLimited { retry_after_secs } => {
            eprintln!(
                "{}",
                colorize(
                    &format!("unlock: rate limited; retry after {retry_after_secs}s"),
                    "33",
                    tty
                )
            );
            ExitCode::from(4)
        }
        UnlockOutcome::RoleDenied => {
            eprintln!(
                "{}",
                colorize(
                    "unlock: role denied — the key's admin.pub line does not carry `unlock`",
                    "31",
                    tty
                )
            );
            ExitCode::from(7)
        }
        UnlockOutcome::Refused(result) => {
            eprintln!(
                "{}",
                colorize(
                    &format!(
                        "unlock: refused ({result:?}) — check the host clock and that \
                         --agent-id-file is this agent's"
                    ),
                    "31",
                    tty
                )
            );
            ExitCode::from(5)
        }
    }
}

/// External audit ASK-009 (lab PR 213): the unsigned `status`, or with
/// `key` the signed telemetry verb. `Err` is the exit code, the reason
/// already printed: 5 transport, 7 a key with neither read role, the
/// usual codes of a refused signed request otherwise.
fn read_status(
    socket: &std::path::Path,
    key: Option<&std::path::Path>,
    agent_id_file: &std::path::Path,
    op: &str,
) -> Result<StatusOutcome, ExitCode> {
    use nn_proto::admin_protocol::AdminResult;
    let Some(key) = key else {
        return run_status(socket).map_err(|e| exit_from_request_error(op, &e));
    };
    match crate::admin_cli::run_telemetry_status(socket, key, agent_id_file) {
        Ok(Ok(out)) => Ok(out),
        Ok(Err(AdminResult::RoleDenied)) => {
            eprintln!(
                "{op}: role denied (the key holds neither `audit-read` nor `telemetry-read`)"
            );
            Err(ExitCode::from(7))
        }
        Ok(Err(refused)) => Err(exit_from_admin_result(op, refused)),
        Err(e) => Err(exit_from_request_error(op, &e)),
    }
}

/// External audit ASK-009 (lab PR 213): an unsigned reply whose telemetry
/// the agent withheld (an agent older than lab PR 213 still fills it in).
fn telemetry_withheld(out: &StatusOutcome) -> bool {
    !out.telemetry_signed
        && out.ringbuf_drops_total.is_none()
        && out.ringbuf_rejected_total.is_none()
        && out.netflow_rows_skipped_total.is_none()
        && out.netflow_pending_evicted_total.is_none()
        && out.net_inactive_rules.is_none()
        && out.flow_sock_pending.is_none()
        && out.flow_sock_capacity.is_none()
        && out.flow_sock_forgotten_min.is_none()
        && out.detect_only.is_none()
        && out.detect_only_source.is_none()
        && out.combat_evidence_unrecorded.is_none()
        && out.net_dot_rows_total.is_none()
        && out.net_quic_rows_total.is_none()
        && out.deny_fail_open_total.is_none()
        && out.trust_level.is_none()
        && out.degradations.is_none()
        && out.exploit_guard.is_none()
        && out.execq_state.is_none()
        && out.net_connect_verdicts_total.is_none()
        && out.net_flow_snapshots_total.is_none()
        && out.ransomware_decisive_total.is_none()
        && out.defense_tamper_total.is_none()
        && out.execpol_state.is_none()
        && out.event_bus.is_none()
        && out.event_bus_decision.is_none()
        && out.response_dispatch.is_none()
        && out.profile.is_none()
        && out.records_today.is_none()
}

/// The line that replaces the telemetry in an unsigned reply.
fn withheld_line(label: &str, what: &str, cmd: &str) -> String {
    format!(
        "{label}: withheld from the unsigned status ({what}) — `nn-admin {cmd} --key <key>` \
         with `audit-read` or `telemetry-read` reads them, signed"
    )
}

/// External audit NET-019 / NET-012 / NET-009: `nn-admin net status`.
/// Lot 276: `export status`.
fn print_export_status(out: &StatusOutcome, json: bool) {
    if json {
        println!(
            "{{\"export\":{},\"telemetry_signed\":{}}}",
            serde_json::to_string(&out.export).unwrap_or_else(|_| "null".to_string()),
            out.telemetry_signed
        );
        return;
    }
    if telemetry_withheld(out) {
        println!(
            "{}",
            withheld_line("export", "the export's state", "export status")
        );
        return;
    }
    for l in crate::export::status_lines(out.export.as_ref()) {
        println!("{}", clean(&l));
    }
}

fn print_net_status(out: &StatusOutcome, json: bool) {
    let net_ring = |name: &str| {
        matches!(
            name,
            "tcp_connect" | "tcp_close" | "udp" | "listen" | "listen_rate" | "dns" | "dns_rate"
        )
    };
    let drops: Vec<&(String, u64)> = out
        .ringbuf_drops
        .iter()
        .filter(|(n, _)| net_ring(n))
        .collect();
    let opt = |v: Option<u64>| v.map_or_else(|| "null".to_string(), |v| v.to_string());
    if json {
        let drops: Vec<String> = drops
            .iter()
            .map(|(n, c)| format!("\"{}\":{c}", n.replace('"', "")))
            .collect();
        println!(
            "{{\"netflow_rows_skipped_total\":{},\"netflow_pending_evicted_total\":{},\"ringbuf_drops\":{{{}}},\"net_inactive_rules\":{},\"flow_sock_pending\":{},\"flow_sock_capacity\":{},\"flow_sock_forgotten_min\":{},\"net_dot_rows_total\":{},\"net_dot_rows_resolver\":{},\"net_quic_rows_total\":{},\"net_connect_verdicts_total\":{},\"net_flow_snapshots_total\":{},\"net_flow_snapshots_deferred_total\":{},\"net_connect_denied_total\":{},\"telemetry_signed\":{}}}",
            opt(out.netflow_rows_skipped_total),
            opt(out.netflow_pending_evicted_total),
            drops.join(","),
            // Lab PR 207: every control character escaped too (an entry can
            // name a configuration file).
            serde_json::to_string(&out.net_inactive_rules).unwrap_or_else(|_| "null".to_string()),
            opt(out.flow_sock_pending),
            opt(out.flow_sock_capacity),
            opt(out.flow_sock_forgotten_min),
            opt(out.net_dot_rows_total),
            opt(out.net_dot_rows_resolver),
            opt(out.net_quic_rows_total),
            opt(out.net_connect_verdicts_total),
            opt(out.net_flow_snapshots_total),
            opt(out.net_flow_snapshots_deferred_total),
            opt(out.net_connect_denied_total),
            out.telemetry_signed,
        );
        return;
    }
    if telemetry_withheld(out) {
        println!(
            "{}",
            withheld_line(
                "network telemetry                     ",
                "netflow pacing and evictions, FLOW_SOCK_MAP, network ring drops, inactive \
                 network rules, DNS over TLS and QUIC rows",
                "net status"
            )
        );
        return;
    }
    match out.netflow_rows_skipped_total {
        Some(n) => println!(
            "netflow rows held back from the rules : {n} (written with decision_engine_skipped; \
             per-uid pacing)"
        ),
        None => println!("netflow rows held back from the rules : (agent predates the counter)"),
    }
    match out.netflow_pending_evicted_total {
        Some(n) => println!("pending connects evicted at capacity  : {n}"),
        None => println!("pending connects evicted at capacity  : (agent predates the counter)"),
    }
    println!("{}", flow_sock_line(out));
    if drops.is_empty() {
        println!("network ring drops                    : none");
    } else {
        for (n, c) in drops {
            println!("network ring drops                    : {n} {c}");
        }
    }
    match &out.net_inactive_rules {
        Some(rules) if rules.is_empty() => {
            println!("inactive network rules                : none")
        }
        Some(rules) => {
            for r in rules {
                println!("inactive network rule                 : {r}");
            }
        }
        None => println!("inactive network rules                : (agent predates the field)"),
    }
    for line in encrypted_flow_lines(out) {
        println!("{line}");
    }
    for line in open_flow_lines(out) {
        println!("{line}");
    }
}

/// Lab PR 224 (CM-02): the verdicts given while a flow was open, the
/// snapshots of long-lived flows and the kernel connect deny, for
/// `net status`.
fn open_flow_lines(out: &StatusOutcome) -> Vec<String> {
    let label = |l: &str| format!("{l:<38}: ");
    let count = |v: Option<u64>, what: &str| match v {
        Some(n) => format!("{n} since boot{what}"),
        None => "(agent predates the counter)".to_string(),
    };
    let mut lines = vec![
        format!(
            "{}{}",
            label("verdicts at connect (flow open)"),
            count(out.net_connect_verdicts_total, "")
        ),
        format!(
            "{}{}",
            label("open-flow snapshots judged"),
            count(
                out.net_flow_snapshots_total,
                &match out.net_flow_snapshots_deferred_total {
                    Some(d) if d > 0 =>
                        format!(" ({d} deferred to a later tick by the per-tick bound)"),
                    _ => String::new(),
                }
            )
        ),
    ];
    lines.push(match out.net_connect_denied_total {
        Some(n) => format!(
            "{}{n} since boot (socket_connect deny, operator blocklist)",
            label("connects refused in the kernel")
        ),
        None => format!(
            "{}off (`--net-connect-deny` not set, or an older agent)",
            label("connects refused in the kernel")
        ),
    });
    lines
}

/// External audit NET-017 (lab PR 207): the traffic whose names and
/// handshakes no rule reads, for `net status`.
fn encrypted_flow_lines(out: &StatusOutcome) -> Vec<String> {
    let label = |l: &str| format!("{l:<38}: ");
    let mut lines = Vec::new();
    match (out.net_dot_rows_total, out.net_dot_rows_resolver) {
        (Some(0), _) => lines.push(format!(
            "{}0 since boot",
            label("DNS over TLS rows (TCP/853)")
        )),
        (Some(total), resolver) => {
            let resolver = resolver.unwrap_or(0).min(total);
            lines.push(format!(
                "{}{total} since boot — {resolver} by the local resolver (its upstream), {} by \
                 other processes (they resolve names past the resolver); no DNS rule reads \
                 the names they carry",
                label("DNS over TLS rows (TCP/853)"),
                total - resolver
            ));
        }
        (None, _) => lines.push(format!(
            "{}(agent predates the counter)",
            label("DNS over TLS rows (TCP/853)")
        )),
    }
    match out.net_quic_rows_total {
        Some(0) => lines.push(format!("{}0 since boot", label("QUIC rows (UDP/443)"))),
        Some(n) => lines.push(format!(
            "{}{n} since boot — HTTP/3: no TLS handshake (JA3, JA4, SNI) can be read from \
             them; addresses, ports and bytes are recorded",
            label("QUIC rows (UDP/443)")
        )),
        None => lines.push(format!(
            "{}(agent predates the counter)",
            label("QUIC rows (UDP/443)")
        )),
    }
    lines.push(format!(
        "{}not counted — HTTPS to a resolver on TCP/443 looks like any web traffic",
        label("DNS over HTTPS")
    ));
    lines
}

/// Lab PR 164: the kernel's connect→close socket map, for `net status`.
fn flow_sock_line(out: &StatusOutcome) -> String {
    match (out.flow_sock_pending, out.flow_sock_capacity) {
        (Some(p), Some(c)) if c > 0 => {
            let mut line = format!(
                "kernel FLOW_SOCK_MAP                  : {p} sockets without their close yet, \
                 of {c} ({} %)",
                p.min(c) * 100 / c
            );
            match out.flow_sock_forgotten_min {
                Some(f) if f > 0 => line.push_str(&format!(
                    "; at least {f} forgotten (their closes are not recorded)"
                )),
                _ => {}
            }
            line
        }
        _ => "kernel FLOW_SOCK_MAP                  : (unknown: agent predates the counters)"
            .to_string(),
    }
}

/// Lot 341 (alpha 2/4): the human summary at the top of `nn-admin status`
/// — the posture and the response profile, the sensors' health, today's
/// records by severity and the responses that would have run — before the
/// details. Without `--key` the agent withholds all but the posture.
fn summary_lines(out: &StatusOutcome, tty: bool) -> Vec<String> {
    let mut lines = vec!["── summary ──────────────────────────────────────────────".to_string()];
    let posture = format!("{:?}", out.posture);
    if telemetry_withheld(out) {
        lines.push(format!("posture           : {posture}"));
        lines.push(
            "profile, sensors, records: withheld — `nn-admin status --key <key>` (a key with \
             audit-read or telemetry-read) shows them"
                .to_string(),
        );
        lines.push("─────────────────────────────────────────────────────────".to_string());
        return lines;
    }
    let observe = out.detect_only == Some(true);
    let mode = match (&out.profile, observe) {
        (Some(p), true) if p.starts_with("alpha") => format!(
            "{} — profile {p}: nothing is killed, blocked or quarantined; every verdict is \
             recorded with what it would have done",
            colorize("OBSERVE-ONLY", "33", tty)
        ),
        (_, true) => format!(
            "{} ({}) — no response action runs",
            colorize("OBSERVE-ONLY", "33", tty),
            out.detect_only_source
                .as_deref()
                .unwrap_or("source not reported")
        ),
        (Some(p), false) => format!("{} — profile {p}", colorize("ENFORCING", "32", tty)),
        (None, false) if out.detect_only == Some(false) => {
            colorize("ENFORCING", "32", tty).to_string()
        }
        (None, _) => "(not reported: the agent predates the profile)".to_string(),
    };
    lines.push(format!("posture           : {posture}, {mode}"));
    let lost = out.ringbuf_drops_total.unwrap_or(0);
    let sensors = match &out.degradations {
        None => "(not reported: the agent predates it)".to_string(),
        Some(d) if d.is_empty() && lost == 0 => format!(
            "{} — no degradation, no event lost",
            colorize("OK", "32", tty)
        ),
        Some(d) => {
            let mut why = Vec::new();
            if !d.is_empty() {
                why.push(format!("{} degradation(s), listed below", d.len()));
            }
            if lost > 0 {
                why.push(format!("{lost} event(s) lost since the start"));
            }
            format!("{} — {}", colorize("DEGRADED", "31", tty), why.join(", "))
        }
    };
    lines.push(format!("sensors           : {sensors}"));
    // lot 379 (the review of #586, P2-1): what is signed but degrades no
    // sensor, apart — never in `sensors`
    if let Some(a) = out.advisories.as_ref().filter(|a| !a.is_empty()) {
        lines.push(format!(
            "advisories        : {} — signed, no sensor degraded; listed below",
            a.len()
        ));
    }
    match &out.records_today {
        None => lines.push("records today     : (not reported: the agent predates it)".to_string()),
        Some(r) => {
            let total: u64 = r.by_severity.iter().map(|(_, n)| n).sum();
            let by = if r.by_severity.is_empty() {
                "none".to_string()
            } else {
                r.by_severity
                    .iter()
                    .map(|(sev, n)| format!("{n} {sev}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            lines.push(format!(
                "records today     : {total} ({by}) — UTC day {}, counted since {}; \
                 `nn-admin detections` lists them",
                r.day, r.since
            ));
            let would = if r.would_have.is_empty() {
                "none".to_string()
            } else {
                r.would_have
                    .iter()
                    .map(|(a, n)| format!("{a} x{n}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            lines.push(format!("would have        : {would}"));
            // lot M18 (the review of #676, F1): the records that say what
            // they could not verify, apart from the ones read clean
            if !r.unverified.is_empty() {
                let what = r
                    .unverified
                    .iter()
                    .map(|(w, n)| format!("{n} {w}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(format!(
                    "unverified        : {what} — records whose rule could not verify it (R011: \
                     a module tool's environment not read, its process gone first); \
                     `nn-admin detections` shows their \"unverified\""
                ));
            }
        }
    }
    lines.push("─────────────────────────────────────────────────────────".to_string());
    lines
}

/// External audit CMB-018 (lab PR 193): whether the agent enforces, and
/// what set detect-only. The signed `agent_boot` entry records the same.
/// Lot 370 (F10-1): what `status` adds to the COMBAT stage under the
/// no-enforcement gate — the stage was decided, its actions not carried out.
const COMBAT_STAGE_DETECT_ONLY: &str =
    " — detect-only: decided, not carried out (nothing killed, quarantined or isolated)";

fn response_mode_line(out: &StatusOutcome, tty: bool) -> String {
    match (out.detect_only, &out.detect_only_source) {
        (Some(true), source) => format!(
            "response mode     : {} ({}) — no response action and no COMBAT isolation touch the system",
            colorize("DETECT-ONLY", "33", tty),
            source.as_deref().unwrap_or("source not reported")
        ),
        (Some(false), _) => format!("response mode     : {}", colorize("enforcing", "32", tty)),
        (None, _) => {
            "response mode     : (not reported: the agent has no response executor)".to_string()
        }
    }
}

/// External audit CMB-027 (lab PR 193): the COMBAT stage transitions the
/// signed audit log did not get when they happened.
fn combat_evidence_line(out: &StatusOutcome, tty: bool) -> String {
    match (
        out.combat_evidence_unrecorded,
        out.combat_evidence_pending,
        out.combat_evidence_dropped,
    ) {
        (None, _, _) => {
            "combat evidence   : (not reported: the agent has no COMBAT ladder)".to_string()
        }
        (Some(0), _, _) => format!(
            "combat evidence   : {} — every COMBAT stage transition is in the signed audit log",
            colorize("complete", "32", tty)
        ),
        (Some(n), pending, dropped) => format!(
            "combat evidence   : {} stage transition(s) not written to the signed audit log when they \
             happened — {} queued for a late write, {} dropped (never written); see the agent ERRORs",
            colorize(&n.to_string(), "31", tty),
            pending.unwrap_or(0),
            dropped.unwrap_or(0)
        ),
    }
}

/// Lab PR 215: operations the anti-tamper deny hooks let through
/// undecided (a kernel read a hook needed failed), for `status`.
fn deny_fail_open_line(out: &StatusOutcome, tty: bool) -> String {
    match out.deny_fail_open_total {
        None => "deny fail-open    : (not counted: the agent reads no DENY_FAIL_OPEN counters)"
            .to_string(),
        Some(0) => format!("deny fail-open    : {}", colorize("0", "32", tty)),
        Some(t) => {
            let per: Vec<String> = out
                .deny_fail_open
                .iter()
                .map(|(n, c)| format!("{n} {c}"))
                .collect();
            format!(
                "deny fail-open    : {} ({}) — operations a deny hook let through undecided \
                 since boot (a kernel read it needed failed); see the agent WARNs and the signed \
                 deny_fail_open entries",
                colorize(&t.to_string(), "31", tty),
                per.join(", ")
            )
        }
    }
}

/// A string from the agent as one terminal line: the control, line and bidi
/// characters written as `\u{..}` (a degradation can carry a path or a
/// verifier message).
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control()
                || matches!(
                    c,
                    '\u{2028}' | '\u{2029}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                )
            {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Lab PR 218: the trust level line of `status --key`.
fn trust_line(out: &StatusOutcome, tty: bool) -> String {
    let Some(level) = out.trust_level else {
        return "trust level       : (not reported: the agent predates it, or its boot has not \
                measured it yet)"
            .to_string();
    };
    let meaning = match level {
        0 => "no enforcement",
        1 => "enforcement partial or not verified",
        2 => "enforcing and verified, degraded",
        _ => "enforcing and verified",
    };
    let colour = match level {
        0 | 1 => "31",
        2 => "33",
        _ => "32",
    };
    let mut line = format!(
        "trust level       : {} ({meaning})",
        colorize(&format!("L{level}"), colour, tty)
    );
    if !out.trust_reasons.is_empty() {
        line.push_str(&format!(" — {}", out.trust_reasons.join("; ")));
    }
    line
}

/// Lab PR 219: the exploit post-condition guard — its mode, what it
/// judged, what it found and killed, and whether its task map is full.
fn exploit_guard_line(out: &StatusOutcome, tty: bool) -> String {
    let Some(g) = &out.exploit_guard else {
        return "exploit guard     : (agent predates the guard)".to_string();
    };
    let m = g.mode.as_str();
    let mode = if m.ends_with(" enforce") {
        colorize(m, "32", tty)
    } else if m.ends_with(" detect") {
        colorize(m, "33", tty)
    } else {
        colorize(m, "31", tty)
    };
    let work = if m.starts_with("strict") {
        format!(
            "{} calls judged, {} skipped (fully privileged)",
            g.checked_total, g.skipped_privileged_total
        )
    } else {
        format!(
            "{} privilege uses judged, {} refused",
            g.use_checks_total, g.denied_total
        )
    };
    let mut line = format!(
        "exploit guard     : {mode} (experimental) — {work}, {} anomalies, {} killed",
        g.anomalies_total, g.kills_total
    );
    if g.untracked_total > 0 && m.starts_with("lite") {
        line.push_str(&format!(
            "; {} task record(s) {} (task map full: re-taken at the next hook, degraded \
             evidence — raise --exploit-guard-tasks)",
            g.untracked_total,
            colorize("lost", "31", tty)
        ));
    } else if g.untracked_total > 0 {
        line.push_str(&format!(
            "; {} task(s) {} (task map full: their calls are not judged)",
            g.untracked_total,
            colorize("untracked", "31", tty)
        ));
    }
    line
}

/// Lab PR 218: every degradation of this run, each also signed in the audit
/// chain (`subsystem_degraded`). Lot 379 (pre-alpha F7-1): and the signed
/// integrity findings the audit log holds (`integrity:` lines, from this
/// run or an earlier one), with the command that acknowledges them.
fn degradation_lines(out: &StatusOutcome) -> Vec<String> {
    match &out.degradations {
        None => vec!["degradations      : (not reported: the agent predates them)".to_string()],
        Some(d) if d.is_empty() => vec!["degradations      : none".to_string()],
        Some(d) => {
            let mut lines = vec![format!(
                "degradations      : {} (each signed in the audit log)",
                d.len()
            )];
            lines.extend(d.iter().map(|l| format!("  - {}", clean(l))));
            if !d.iter().any(|l| l.starts_with(HELD_PREFIX)) {
                return lines;
            }
            // lot 384 (F3c-1): the newest row of every held line — the
            // advisories' too, so one acknowledgement covers all it shows
            let advisories = out.advisories.as_deref().unwrap_or_default();
            match newest_held_row(d.iter().chain(advisories)) {
                Some(row) => lines.push(format!(
                    "  integrity findings are held until their rule ends them; once \
                     investigated: nn-admin integrity acknowledge --through {row} --key <key \
                     with triage or config-manage>"
                )),
                // an agent older than lot 384 names no row for the findings
                // it only counts: the command all the same
                None => lines.push(
                    "  integrity findings are held until their rule ends them; once \
                     investigated: nn-admin integrity acknowledge --through <the audit log's \
                     newest row: this agent does not name it> --key <key with triage or \
                     config-manage>"
                        .to_string(),
                ),
            }
            lines
        }
    }
}

/// Lot 379 (the review of #586, P2-1): the advisories — signed findings of
/// the host's state or the operator's choice (an admin key left on the
/// host, a signed sysctl opt-out, a stall of the agent's loop) that
/// degrade no sensor: listed on their own, never counted in `sensors`.
/// Nothing when there is none (or the agent predates them).
fn advisory_lines(out: &StatusOutcome) -> Vec<String> {
    match &out.advisories {
        Some(a) if !a.is_empty() => {
            let mut lines = vec![format!(
                "advisories        : {} (each signed in the audit log; not degradations — \
                 shown while found)",
                a.len()
            )];
            lines.extend(a.iter().map(|l| format!("  - {}", clean(l))));
            lines
        }
        _ => Vec::new(),
    }
}

/// Lot 2.2 (the review of #644, F3, F4, F8): the role marks — the main
/// images marked, the role processes that lost their role, the preloaded
/// libraries mapped into one, the foreign cgroup programs on the agent's
/// cgroups at the last census (each signed High, listed with the
/// advisories) — and the kernel-read option's classes. Nothing from an
/// agent that predates them.
fn role_marks_line(out: &StatusOutcome) -> Option<String> {
    let m = out.role_marks?;
    let census = m
        .cgroup_bpf_foreign
        .map_or("no census yet".to_string(), |n| n.to_string());
    let classes = match out.kernel_read_refused.as_deref() {
        Some([]) | None => "off".to_string(),
        Some(c) => c.join(", "),
    };
    Some(format!(
        "role marks        : {} main images marked, {} role process(es) without their role, {} \
         preloaded librar(ies) in a role process; foreign cgroup BPF programs on the agent's \
         cgroups: {census}; kernel-read refused: {classes}",
        m.marked, m.unmarked_refused, m.preloaded
    ))
}

/// The prefix of the lines of the held integrity findings
/// (`nn_evidence::held::SOURCE`, as the degradation registry shows it).
const HELD_PREFIX: &str = "integrity: ";

/// Lot 379: the newest audit row a held integrity finding names (`(audit
/// row N)` in its `integrity:` line — every one a line names: an overlay
/// the start refused names the round's row of the same file too), if any
/// is held. Lot 384 (pre-alpha Phase 3c, F3c-1): the line that counts the
/// findings past the cap names the newest of them, read by the same rule
/// that writes it (`nn_evidence::held::rows_named`): on main this read only
/// the listed lines, and the counted rows newer than them were never
/// covered by the command it printed.
fn newest_held_row<'a>(lines: impl Iterator<Item = &'a String>) -> Option<u64> {
    lines
        .filter(|l| l.starts_with(HELD_PREFIX))
        .flat_map(|l| nn_evidence::held::rows_named(l))
        .max()
}

/// Lab PR 218: `nn-admin capabilities` — the boot's signed capability
/// manifest. `Err` with the exit code when there is none to print.
fn print_capabilities(out: &StatusOutcome, json: bool) -> ExitCode {
    let Some(text) = out.capability_manifest.as_deref() else {
        eprintln!(
            "capabilities: no capability manifest (the agent predates it, or its boot has not \
             signed it yet)"
        );
        return ExitCode::from(1);
    };
    if json {
        println!("{text}");
        return ExitCode::SUCCESS;
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        eprintln!("capabilities: the agent sent a manifest that is not JSON");
        return ExitCode::from(1);
    };
    for line in capability_lines(&v) {
        println!("{line}");
    }
    ExitCode::SUCCESS
}

/// The manifest as `nn-admin capabilities` prints it.
fn capability_lines(v: &serde_json::Value) -> Vec<String> {
    let m = &v["manifest"];
    let s = |k: &str| match &m[k] {
        serde_json::Value::String(t) => clean(t),
        serde_json::Value::Null => "(none)".to_string(),
        other => other.to_string(),
    };
    let list = |k: &str| -> Vec<String> {
        m[k].as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str().map(clean)).collect())
            .unwrap_or_default()
    };
    let mut lines = vec![
        format!(
            "signed row        : {} (audit chain, op {})",
            v["entry_hash"]
                .as_str()
                .unwrap_or("(not signed: no audit log)"),
            // R13: a revision signed while the agent runs is a change's row
            if m["revision"].as_u64().unwrap_or(0) > 0 {
                "capability_manifest_change"
            } else {
                "capability_manifest"
            }
        ),
        format!("trust level       : L{}", s("trust_level")),
    ];
    for r in list("trust_reasons") {
        lines.push(format!("  - {r}"));
    }
    lines.push(format!(
        "agent / kernel    : {} / {}",
        s("agent_version"),
        s("kernel")
    ));
    lines.push(format!(
        "BTF               : {} — {} offsets resolved, {} drifted, absent: [{}]",
        if m["btf"] == true {
            "vmlinux"
        } else {
            "absent"
        },
        s("btf_offsets_resolved"),
        s("btf_offsets_drifted"),
        list("btf_offsets_absent").join(", ")
    ));
    lines.push(format!(
        "active LSMs       : {} (bpf {})",
        s("active_lsms"),
        s("bpf_lsm")
    ));
    let deny = &m["deny_hooks"];
    lines.push(format!(
        "deny hooks        : {} of {} attached; self-test {}; BPF guard {}",
        deny["attached"],
        deny["expected"],
        s("deny_self_test"),
        s("bpf_guard")
    ));
    for k in ["missing", "observe_missing"] {
        for x in deny[k].as_array().into_iter().flatten() {
            if let Some(t) = x.as_str() {
                lines.push(format!("  - {k}: {}", clean(t)));
            }
        }
    }
    lines.push(format!("detect-only       : {}", s("detect_only")));
    for e in m["sensors"].as_array().into_iter().flatten() {
        lines.push(format!(
            "sensor            : {:<14} {}",
            e["sensor"].as_str().unwrap_or("?"),
            clean(e["attach"].as_str().unwrap_or("?"))
        ));
    }
    for c in m["host_hardening"].as_array().into_iter().flatten() {
        if c["status"] == "warn" {
            lines.push(format!(
                "host hardening    : {} WARN ({})",
                c["id"].as_str().unwrap_or("?"),
                clean(c["value"].as_str().unwrap_or(""))
            ));
        }
    }
    // Lot 280b: the kernel's taint flags and livepatches (a manifest from
    // before the lot has none)
    let k = &m["kernel_code"];
    if k.is_object() {
        let lp: Vec<String> = k["livepatches"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str().map(clean)).collect())
            .unwrap_or_default();
        lines.push(format!(
            "kernel code       : {}; livepatches: {}",
            match k["tainted"].as_u64() {
                Some(0) => "not tainted".to_string(),
                Some(t) => format!("tainted {t} ({})", clean(k["taint"].as_str().unwrap_or(""))),
                None => format!(
                    "taint not read ({})",
                    clean(k["taint"].as_str().unwrap_or(""))
                ),
            },
            if lp.is_empty() {
                "none".to_string()
            } else {
                lp.join(", ")
            }
        ));
    }
    let d = list("degradations");
    lines.push(format!("degradations      : {}", d.len()));
    lines.extend(d.into_iter().map(|l| format!("  - {l}")));
    lines.extend(contract_lines(m));
    lines
}

/// R13 (lab PR 271): the manifest's revision, each source and class
/// against the sensor contract, the fallbacks, what is missing, the shipped
/// lists not in force from their file. Nothing for a manifest older than
/// the contract.
fn contract_lines(m: &serde_json::Value) -> Vec<String> {
    let Some(sources) = m["sources"].as_array() else {
        return vec![
            "contract          : (none: an agent older than the sensor contract)".to_string(),
        ];
    };
    let text = |v: &serde_json::Value| clean(v.as_str().unwrap_or("?"));
    let count = |k: &str| m[k].as_u64().unwrap_or(0);
    let mut lines = vec![format!(
        "revision          : {} — hash {}{}{}{}; telemetry probe {}{}",
        m["revision"],
        text(&m["hash"]),
        m["previous_hash"]
            .as_str()
            .map(|p| format!(", the one before {}", clean(p)))
            .unwrap_or_default(),
        match count("changes") {
            0 => String::new(),
            n => format!(", {n} change(s) in its row"),
        },
        match count("unsigned_changes") {
            0 => String::new(),
            n => format!(", {n} change(s) since, signed within a minute"),
        },
        text(&m["telemetry_probe"]),
        if m["settled"] == true {
            ""
        } else {
            " (first round pending)"
        }
    )];
    for c in m["change"].as_array().into_iter().flatten() {
        lines.push(format!("  - changed: {}", text(c)));
    }
    lines.push(format!(
        "contract          : version {}{}",
        m["contract_version"],
        m["contract_hash"]
            .as_str()
            .filter(|h| !h.is_empty())
            .map(|h| format!(", hash {}", clean(h)))
            .unwrap_or_default()
    ));
    for s in sources {
        let probe = s["probe"]
            .as_str()
            .map(|p| format!(" [probe {p}]"))
            .unwrap_or_default();
        // the review of #479: what its `ok` rests on
        let evidence = s["evidence"]
            .as_str()
            .map(|e| format!(" [rests on: {}]", e.replace('_', " ")))
            .unwrap_or_default();
        lines.push(format!(
            "source            : {:<14} {:<22} {}{probe}{evidence}",
            text(&s["source"]),
            text(&s["state"]).replace('_', " "),
            text(&s["attach"])
        ));
        for w in s["why"].as_array().into_iter().flatten() {
            lines.push(format!("  - {}", text(w)));
        }
    }
    for c in m["classes"].as_array().into_iter().flatten() {
        let srcs: Vec<String> = c["sources"]
            .as_array()
            .into_iter()
            .flatten()
            .map(text)
            .collect();
        let stages: Vec<String> = c["loss_counters"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|n| n.to_string())
            .collect();
        lines.push(format!(
            "class             : {} — {} {} events ({}), decision within {} ms; {}; sync \
             verdict {}; failure {}; losses counted at stages {}",
            text(&c["class"]),
            text(&c["queue"]),
            c["queue_capacity"],
            text(&c["when_full"]),
            c["decision_budget_ms"],
            if srcs.is_empty() {
                "no source".to_string()
            } else {
                format!(
                    "sources {} ({})",
                    srcs.join(", "),
                    c["state"].as_str().unwrap_or("-").replace('_', " ")
                )
            },
            text(&c["sync_verdict"]),
            c["on_failure"].as_str().unwrap_or("-").replace('_', "-"),
            if stages.is_empty() {
                "-".to_string()
            } else {
                stages.join(", ")
            }
        ));
    }
    for (k, label) in [
        ("fallbacks", "fallback          : "),
        ("missing", "missing           : "),
        ("content", "content           : "),
    ] {
        for x in m[k].as_array().into_iter().flatten() {
            lines.push(format!("{label}{}", text(x)));
        }
    }
    lines
}

/// R13 (lab PR 271): `status --json`'s `capabilities`: the newest
/// revision's number, hash and row, whether it settled, the fallbacks and
/// what is missing (`null` without a manifest or before the contract).
fn manifest_status_json(out: &StatusOutcome) -> String {
    let v = out
        .capability_manifest
        .as_deref()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok());
    let Some(v) = v.filter(|v| v["manifest"]["sources"].is_array()) else {
        return "null".to_string();
    };
    let m = &v["manifest"];
    serde_json::json!({
        "revision": m["revision"],
        "hash": m["hash"],
        "entry_hash": v["entry_hash"],
        "settled": m["settled"],
        "unsigned_changes": m["unsigned_changes"].as_u64().unwrap_or(0),
        "contract_hash": m["contract_hash"],
        "fallbacks": m["fallbacks"],
        "missing": m["missing"],
    })
    .to_string()
}

/// R13 (lab PR 271): `status --key`'s lines of the signed capability
/// manifest: its newest revision, the sources on a fallback and what is
/// missing (`nn-admin capabilities --key` prints it whole).
fn manifest_status_lines(out: &StatusOutcome, tty: bool) -> Vec<String> {
    let Some(text) = out.capability_manifest.as_deref() else {
        return vec![
            "capabilities      : (not reported: the agent predates the manifest, or its boot has \
             not signed it yet)"
                .to_string(),
        ];
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return vec![
            "capabilities      : (the agent sent a manifest that is not JSON)".to_string(),
        ];
    };
    let m = &v["manifest"];
    let Some(sources) = m["sources"].as_array() else {
        return vec![
            "capabilities      : the boot's manifest, older than the sensor contract — nn-admin \
             capabilities --key"
                .to_string(),
        ];
    };
    let count = |state: &str| sources.iter().filter(|s| s["state"] == state).count();
    let ok = count("ok") + count("standby");
    let fallbacks = m["fallbacks"].as_array().map_or(0, Vec::len);
    let missing = m["missing"].as_array().map_or(0, Vec::len);
    let hash = m["hash"].as_str().unwrap_or("");
    let summary = format!(
        "{ok} of {} sources ok, {fallbacks} on a fallback, {missing} missing, partial, not known \
         or not invoked",
        sources.len()
    );
    let pending = m["unsigned_changes"].as_u64().unwrap_or(0);
    let mut lines = vec![format!(
        "capabilities      : revision {} (hash {}{}{}, signed row {}) — {}; nn-admin \
         capabilities --key lists them",
        m["revision"],
        clean(&hash[..hash.len().min(16)]),
        if pending > 0 {
            format!(", {pending} change(s) not signed yet")
        } else {
            String::new()
        },
        if m["settled"] == true {
            ""
        } else {
            ", telemetry probe pending"
        },
        v["entry_hash"]
            .as_str()
            .map(|h| clean(&h[..h.len().min(16)]))
            .unwrap_or_else(|| "none: no audit log".to_string()),
        if fallbacks + missing > 0 {
            colorize(&summary, "33", tty)
        } else {
            summary
        }
    )];
    for (k, label) in [("fallbacks", "fallback"), ("missing", "missing")] {
        for x in m[k].as_array().into_iter().flatten() {
            lines.push(format!("  - {label}: {}", clean(x.as_str().unwrap_or("?"))));
        }
    }
    for c in m["change"].as_array().into_iter().flatten() {
        lines.push(format!(
            "  - changed {}: {}",
            if pending > 0 {
                "since".to_string()
            } else {
                format!("in revision {}", m["revision"])
            },
            clean(c.as_str().unwrap_or("?"))
        ));
    }
    lines
}

/// Lab PR 223 (EXPERIMENTAL): the exec quarantine's state and counts.
fn execq_line(out: &StatusOutcome, tty: bool) -> String {
    let Some(state) = &out.execq_state else {
        return "exec quarantine   : (not reported: the agent predates the guard)".to_string();
    };
    let n = |v: Option<u64>| v.unwrap_or(0);
    let shown = if state.starts_with("degraded") {
        colorize(state, "31", tty)
    } else {
        state.clone()
    };
    if state == "off" {
        return format!("exec quarantine   : {shown}");
    }
    format!(
        "exec quarantine   : {shown} — held {}, resumed {}, killed {} ({} quarantined), default policy {}, known identity {}, known content {}, not held {}, scanner deaths {}, scripts refused {}",
        n(out.execq_held_total),
        n(out.execq_resumed_total),
        n(out.execq_killed_total),
        n(out.execq_quarantined_total),
        n(out.execq_defaulted_total),
        n(out.execq_known_identity_total),
        n(out.execq_known_hash_total),
        n(out.execq_not_held_total),
        n(out.execq_scanner_deaths_total),
        n(out.execq_script_refused_total),
    )
}

/// The exec quarantine's fields as a JSON object (`null` when absent).
fn execq_json(out: &StatusOutcome) -> String {
    let Some(state) = &out.execq_state else {
        return "null".to_string();
    };
    let n = |v: Option<u64>| v.map_or_else(|| "null".to_string(), |v| v.to_string());
    format!(
        "{{\"state\":{},\"held\":{},\"resumed\":{},\"killed\":{},\"quarantined\":{},\"defaulted\":{},\"known_identity\":{},\"known_hash\":{},\"not_held\":{},\"scanner_deaths\":{},\"script_refused\":{}}}",
        serde_json::to_string(state).unwrap_or_else(|_| "null".to_string()),
        n(out.execq_held_total),
        n(out.execq_resumed_total),
        n(out.execq_killed_total),
        n(out.execq_quarantined_total),
        n(out.execq_defaulted_total),
        n(out.execq_known_identity_total),
        n(out.execq_known_hash_total),
        n(out.execq_not_held_total),
        n(out.execq_scanner_deaths_total),
        n(out.execq_script_refused_total),
    )
}

/// Lab PR 226 (EXPERIMENTAL): the exec policy's state and counts.
fn execpol_line(out: &StatusOutcome, tty: bool) -> String {
    let Some(state) = &out.execpol_state else {
        return "exec policy       : (not reported: the agent predates the policy)".to_string();
    };
    let n = |v: Option<u64>| v.unwrap_or(0);
    let shown = if state.starts_with("degraded") || state.contains("partial") {
        colorize(state, "31", tty)
    } else {
        state.clone()
    };
    if state == "off" {
        return format!("exec policy       : {shown}");
    }
    let mut line = format!(
        "exec policy       : {shown} — denied {}, would deny {}, quarantine {} ({} inactive), \
         environment denied {} / reported {}, mappings denied {} / reported {}",
        n(out.execpol_denied_total),
        n(out.execpol_would_deny_total),
        n(out.execpol_quarantine_total),
        n(out.execpol_quarantine_inactive_total),
        n(out.execpol_env_denied_total),
        n(out.execpol_env_recorded_total),
        n(out.execpol_map_denied_total),
        n(out.execpol_map_recorded_total),
    );
    // Lot 322: what the kernel could not read or judge, when there was any
    // (an agent before lot 322 reports neither).
    let unread = n(out.execpol_env_unread_total);
    let lost = n(out.execpol_lost_total);
    if unread > 0 || lost > 0 {
        line.push_str(&colorize(
            &format!(", environments not read {unread}, runs without their buffer {lost}"),
            "31",
            tty,
        ));
    }
    // Lot 325: environments the scan could not finish, environments changed
    // after the kernel's copy, execs let through without their walk (an
    // agent before lot 325 reports none).
    let truncated = n(out.execpol_env_truncated_total);
    let changed = n(out.execpol_env_changed_total);
    let open = n(out.execpol_lost_open_total);
    if truncated > 0 || changed > 0 || open > 0 {
        line.push_str(&colorize(
            &format!(
                ", environments not finished {truncated}, changed after the kernel's copy \
                 {changed}, execs let through without their walk {open}"
            ),
            "31",
            tty,
        ));
    }
    line
}

/// The exec policy's fields as a JSON object (`null` when absent).
fn execpol_json(out: &StatusOutcome) -> String {
    let Some(state) = &out.execpol_state else {
        return "null".to_string();
    };
    let n = |v: Option<u64>| v.map_or_else(|| "null".to_string(), |v| v.to_string());
    format!(
        "{{\"state\":{},\"denied\":{},\"would_deny\":{},\"quarantine\":{},\"quarantine_inactive\":{},\"env_denied\":{},\"env_recorded\":{},\"map_denied\":{},\"map_recorded\":{},\"env_unread\":{},\"lost\":{},\"env_truncated\":{},\"env_changed\":{},\"lost_open\":{}}}",
        serde_json::to_string(state).unwrap_or_else(|_| "null".to_string()),
        n(out.execpol_denied_total),
        n(out.execpol_would_deny_total),
        n(out.execpol_quarantine_total),
        n(out.execpol_quarantine_inactive_total),
        n(out.execpol_env_denied_total),
        n(out.execpol_env_recorded_total),
        n(out.execpol_map_denied_total),
        n(out.execpol_map_recorded_total),
        n(out.execpol_env_unread_total),
        n(out.execpol_lost_total),
        n(out.execpol_env_truncated_total),
        n(out.execpol_env_changed_total),
        n(out.execpol_lost_open_total),
    )
}

/// Lot 313 (the review of #549, F1): the exec pump's content check of a
/// running image against the installed shells and interpreters (R020) —
/// `None` from an agent before the counters.
fn program_copies_line(out: &StatusOutcome, tty: bool) -> Option<String> {
    let compared = out.program_copy_compared_total?;
    let skipped = out.program_copy_skipped_total.unwrap_or(0);
    Some(format!(
        "shell copies      : {compared} running images compared with the installed shells, {} \
         execs not compared (the second's budget spent: judged by their name)",
        if skipped == 0 {
            colorize("0", "32", tty)
        } else {
            colorize(&skipped.to_string(), "31", tty)
        }
    ))
}

/// The review of #565 (F2): the kernel-state round's findings its quota
/// held back since the agent's start — `None` when none was (or from an
/// agent before the field).
fn kernel_state_held_back_line(out: &StatusOutcome, tty: bool) -> Option<String> {
    let held = out
        .kernel_state_held_back
        .as_ref()
        .filter(|h| !h.is_empty())?;
    let kinds: Vec<String> = held.iter().map(|(k, n)| format!("{k} {n}")).collect();
    Some(format!(
        "kernel-state quota: {} findings held back since the start ({}) — past the round's \
         quota per kind, each counted in a signed sole_trace_summary record, the BPF objects \
         listed in /run/northnarrow/bpf-foreign",
        colorize(
            &held.iter().map(|(_, n)| n).sum::<u64>().to_string(),
            "31",
            tty
        ),
        kinds.join(", ")
    ))
}

/// [`kernel_state_held_back_line`]'s counts as a JSON object (`null` when
/// absent).
fn kernel_state_held_back_json(out: &StatusOutcome) -> String {
    match &out.kernel_state_held_back {
        Some(h) => format!(
            "{{{}}}",
            h.iter()
                .map(|(k, n)| format!("\"{}\":{n}", k.replace('"', "")))
                .collect::<Vec<_>>()
                .join(",")
        ),
        None => "null".to_string(),
    }
}

/// Lot 369: the container runtimes' sealed clones of themselves the exec
/// pump judged — compared with an installed runtime, kept as its clone
/// (R004's exemption), not compared for the budget, not read in time —
/// `None` from an agent before the field, and when none was seen. Lot 381:
/// and those compared through another process running the copy, not
/// compared because the copy was gone before the read, and the sealed
/// memfds that are no runtime's copy — every one in exactly one count,
/// once. The review of #588 (F4): the copies gone and kept unverified
/// apart from those of which nothing was kept (judged fileless), and
/// `no_runtime` named for what it counts (an installed runtime's parent
/// too, the memfd of no runtime's length or not sealed).
fn runtime_clones_line(out: &StatusOutcome, tty: bool) -> Option<String> {
    let c = out
        .runtime_clones
        .filter(|c| c.compared + c.unverified + c.not_read + c.gone + c.lost + c.no_runtime > 0)?;
    let red = |n: u64| {
        if n == 0 {
            colorize("0", "32", tty)
        } else {
            colorize(&n.to_string(), "31", tty)
        }
    };
    Some(format!(
        "runtime clones    : {} sealed memfds kept as an installed runtime's clone (R004 has no \
         verdict on them), of {} compared ({} through a process still running the copy); {} not \
         compared (the budget), {} not compared (gone before the read, kept unverified), {} not \
         compared (gone, replaced or unreadable: judged fileless), {} not read in time (judged \
         fileless), {} no runtime's copy (judged fileless)",
        c.kept,
        c.compared,
        c.through,
        red(c.unverified),
        red(c.gone),
        red(c.lost),
        red(c.not_read),
        red(c.no_runtime)
    ))
}

/// [`runtime_clones_line`]'s counts as a JSON object (`null` when absent).
fn runtime_clones_json(out: &StatusOutcome) -> String {
    match out.runtime_clones {
        Some(c) => format!(
            "{{\"compared\":{},\"kept\":{},\"unverified\":{},\"not_read\":{},\"through\":{},\
             \"gone\":{},\"no_runtime\":{},\"lost\":{}}}",
            c.compared, c.kept, c.unverified, c.not_read, c.through, c.gone, c.no_runtime, c.lost
        ),
        None => "null".to_string(),
    }
}

/// The content check's counters as a JSON object (`null` when absent).
fn program_copies_json(out: &StatusOutcome) -> String {
    match (
        out.program_copy_compared_total,
        out.program_copy_skipped_total,
    ) {
        (Some(c), s) => format!("{{\"compared\":{c},\"skipped\":{}}}", s.unwrap_or(0)),
        (None, _) => "null".to_string(),
    }
}

/// Lab PR 225 (CM-16): the ransomware signal since boot.
fn ransomware_line(out: &StatusOutcome, tty: bool) -> String {
    match out.ransomware_decisive_total {
        None => "ransomware        : (agent predates the counters)".to_string(),
        Some(d) => format!(
            "ransomware        : {} decisive (NN-L-IMP-001), {} shapes counted, {} trusted \
             bursts not counted, {} entropy samplings",
            if d == 0 {
                colorize("0", "32", tty)
            } else {
                colorize(&d.to_string(), "31", tty)
            },
            out.ransomware_signals_total.unwrap_or(0),
            out.ransomware_trusted_total.unwrap_or(0),
            out.ransomware_samplings_total.unwrap_or(0)
        ),
    }
}

/// Lab PR 225 (CM-18): security tools switched off since boot.
fn defense_line(out: &StatusOutcome, tty: bool) -> String {
    match out.defense_tamper_total {
        None => "security tools    : (agent predates the counters)".to_string(),
        Some(n) => format!(
            "security tools    : {} switched off (NN-L-EVA-*), {} sanctioned (package, admin \
             session); {} tool processes watched for signals",
            if n == 0 {
                colorize("0", "32", tty)
            } else {
                colorize(&n.to_string(), "31", tty)
            },
            out.defense_tamper_sanctioned_total.unwrap_or(0),
            out.defense_tools_watched.unwrap_or(0)
        ),
    }
}

fn print_status(out: &StatusOutcome, json: bool) {
    if json {
        // Hand-rolled JSON to avoid a serde_json dep at the binary
        // surface; the fields are stable and trivially escapable.
        let drops: Vec<String> = out
            .ringbuf_drops
            .iter()
            .map(|(n, c)| format!("\"{}\":{c}", n.replace('"', "")))
            .collect();
        let rejected: Vec<String> = out
            .ringbuf_rejected
            .iter()
            .map(|(n, c)| format!("\"{}\":{c}", n.replace('"', "")))
            .collect();
        let fail_open: Vec<String> = out
            .deny_fail_open
            .iter()
            .map(|(n, c)| format!("\"{}\":{c}", n.replace('"', "")))
            .collect();
        let opt = |v: Option<u64>| v.map_or_else(|| "null".to_string(), |n| n.to_string());
        println!(
            "{{\"posture\":\"{:?}\",\"network_isolation_engaged\":{},\"network_isolation_v4\":{},\"network_isolation_v6\":{},\"last_admin_action_secs_ago\":{},\"ringbuf_drops_total\":{},\"ringbuf_drops\":{{{}}},\"combat_stage\":{},\"combat_locked\":{},\"ringbuf_rejected_total\":{},\"ringbuf_rejected\":{{{}}},\"detect_only\":{},\"detect_only_source\":{},\"combat_evidence_unrecorded\":{},\"combat_evidence_pending\":{},\"combat_evidence_dropped\":{},\"deny_fail_open_total\":{},\"deny_fail_open\":{{{}}},\"trust_level\":{},\"trust_reasons\":{},\"degradations\":{},\"exploit_guard\":{},\"cow_guard\":{},\"execq\":{},\"execpol\":{},\"open_sensor_per_call_total\":{},\"event_bus\":{},\"event_bus_decision\":{},\"response_dispatch\":{},\"capabilities\":{},\"profile\":{},\"records_today\":{},\"telemetry_signed\":{},\"program_copies\":{},\"kernel_state_held_back\":{},\"runtime_clones\":{},\"advisories\":{},\"role_marks\":{},\"kernel_read_refused\":{}}}",
            out.posture,
            out.network_isolation_engaged,
            // Lab PR 217 (capability C18).
            out.network_isolation_v4
                .map_or_else(|| "null".to_string(), |b| b.to_string()),
            out.network_isolation_v6
                .map_or_else(|| "null".to_string(), |b| b.to_string()),
            match out.last_admin_action_secs_ago {
                Some(s) => s.to_string(),
                None => "null".to_string(),
            },
            match out.ringbuf_drops_total {
                Some(t) => t.to_string(),
                None => "null".to_string(),
            },
            drops.join(","),
            match &out.combat_stage {
                Some(st) => format!("\"{}\"", st.replace('"', "")),
                None => "null".to_string(),
            },
            match out.combat_locked {
                Some(l) => l.to_string(),
                None => "null".to_string(),
            },
            match out.ringbuf_rejected_total {
                Some(t) => t.to_string(),
                None => "null".to_string(),
            },
            rejected.join(","),
            // External audit CMB-018 / CMB-027 (lab PR 193).
            out.detect_only
                .map_or_else(|| "null".to_string(), |d| d.to_string()),
            serde_json::to_string(&out.detect_only_source).unwrap_or_else(|_| "null".to_string()),
            opt(out.combat_evidence_unrecorded),
            opt(out.combat_evidence_pending),
            opt(out.combat_evidence_dropped),
            // Lab PR 215.
            opt(out.deny_fail_open_total),
            fail_open.join(","),
            // Lab PR 218.
            out.trust_level
                .map_or_else(|| "null".to_string(), |l| l.to_string()),
            serde_json::to_string(&out.trust_reasons).unwrap_or_else(|_| "[]".to_string()),
            serde_json::to_string(&out.degradations).unwrap_or_else(|_| "null".to_string()),
            // Lab PR 219.
            serde_json::to_string(&out.exploit_guard).unwrap_or_else(|_| "null".to_string()),
            serde_json::to_string(&out.cow_guard).unwrap_or_else(|_| "null".to_string()),
            execq_json(out),
            execpol_json(out),
            // Lot 325 (the review of #547, F6).
            opt(out.open_sensor_per_call_total),
            // Lab PR 267 (R12a).
            serde_json::to_string(&out.event_bus).unwrap_or_else(|_| "null".to_string()),
            serde_json::to_string(&out.event_bus_decision).unwrap_or_else(|_| "null".to_string()),
            serde_json::to_string(&out.response_dispatch).unwrap_or_else(|_| "null".to_string()),
            // R13 (lab PR 271).
            manifest_status_json(out),
            // Lot 341 (alpha 2/4).
            serde_json::to_string(&out.profile).unwrap_or_else(|_| "null".to_string()),
            serde_json::to_string(&out.records_today).unwrap_or_else(|_| "null".to_string()),
            out.telemetry_signed,
            // lot 313 (the review of #549, F1)
            program_copies_json(out),
            // the review of #565 (F2)
            kernel_state_held_back_json(out),
            // lot 369
            runtime_clones_json(out),
            // lot 379
            serde_json::to_string(&out.advisories).unwrap_or_else(|_| "null".to_string()),
            // lot 2.2 (the review of #644, F8)
            serde_json::to_string(&out.role_marks).unwrap_or_else(|_| "null".to_string()),
            serde_json::to_string(&out.kernel_read_refused).unwrap_or_else(|_| "null".to_string()),
        );
        return;
    }
    let tty = colour_on(std::io::stdout().is_terminal());
    // Lot 341 (alpha 2/4): the human summary first, then the details.
    for line in summary_lines(out, tty) {
        println!("{line}");
    }
    println!("posture           : {:?}", out.posture);
    let iso = if out.network_isolation_engaged {
        colorize("ENGAGED", "31", tty)
    } else {
        colorize("clear", "32", tty)
    };
    // Lab PR 217 (capability C18): per IP family, as read back — an IPv6
    // hole no longer hides behind "ENGAGED".
    match (out.network_isolation_v4, out.network_isolation_v6) {
        (Some(v4), Some(v6)) => {
            println!("network isolation : {iso} ({})", families_line(v4, v6))
        }
        _ => println!("network isolation : {iso}"),
    }
    // External audit CMB-016: where the COMBAT ladder stands. Lot 370
    // (F10-1): under the gate, that its actions were not carried out.
    match (&out.combat_stage, out.combat_locked) {
        (Some(st), locked) => println!(
            "combat stage      : {}{}{}",
            colorize(st, "31", tty),
            if locked == Some(true) {
                " (locked: `nn-admin unlock` to release)"
            } else {
                ""
            },
            if out.detect_only == Some(true) {
                COMBAT_STAGE_DETECT_ONLY
            } else {
                ""
            }
        ),
        (None, Some(true)) => println!("combat stage      : (none) — COMBAT locked"),
        (None, Some(false)) => println!("combat stage      : (no episode)"),
        (None, None) => println!("combat stage      : (agent predates the field)"),
    }
    let withheld = telemetry_withheld(out);
    if !withheld {
        println!("{}", response_mode_line(out, tty));
        println!("{}", combat_evidence_line(out, tty));
        // Lab PR 218: how far the protection is measured, and what is
        // degraded.
        println!("{}", trust_line(out, tty));
        for line in degradation_lines(out) {
            println!("{line}");
        }
        for line in advisory_lines(out) {
            println!("{line}");
        }
        // Lot 2.2 (the review of #644, F8)
        if let Some(line) = role_marks_line(out) {
            println!("{line}");
        }
        // R13 (lab PR 271): the signed capability manifest's newest revision.
        for line in manifest_status_lines(out, tty) {
            println!("{line}");
        }
        println!("{}", exploit_guard_line(out, tty));
        println!("{}", execq_line(out, tty));
        println!("{}", ransomware_line(out, tty));
        if let Some(line) = program_copies_line(out, tty) {
            println!("{line}");
        }
        // the review of #565 (F2): shown when the quota held some back
        if let Some(line) = kernel_state_held_back_line(out, tty) {
            println!("{line}");
        }
        // lot 369: shown once a runtime's sealed clone was seen
        if let Some(line) = runtime_clones_line(out, tty) {
            println!("{line}");
        }
        println!("{}", defense_line(out, tty));
        println!("{}", execpol_line(out, tty));
        // Lot 325 (the review of #547, F6): shown when not zero.
        if let Some(n) = out.open_sensor_per_call_total.filter(|n| *n > 0) {
            println!(
                "file-open sensor  : {n} opens judged in a run's own buffer (the task's could \
                 not be kept: its map full, or its uid's share taken)"
            );
        }
    }
    match out.last_admin_action_secs_ago {
        Some(s) => println!("last admin action : {s}s ago"),
        None => println!("last admin action : (none since agent start)"),
    }
    if withheld {
        // External audit ASK-009 (lab PR 213).
        println!(
            "{}",
            withheld_line(
                "telemetry         ",
                "response mode, COMBAT evidence, ring drops and rejected records, deny \
                 fail-opens, trust level, degradations",
                "status"
            )
        );
        return;
    }
    match out.ringbuf_drops_total {
        None => println!("ringbuf drops     : (agent predates the counter)"),
        Some(0) => println!("ringbuf drops     : {}", colorize("0", "32", tty)),
        Some(t) => {
            let per: Vec<String> = out
                .ringbuf_drops
                .iter()
                .map(|(n, c)| format!("{n} {c}"))
                .collect();
            println!(
                "ringbuf drops     : {} ({}) — events lost since boot, see the agent WARNs",
                colorize(&t.to_string(), "31", tty),
                per.join(", ")
            );
        }
    }
    // External audit SNS-008: records a pump could not decode.
    match out.ringbuf_rejected_total {
        None => println!("ringbuf rejected  : (agent predates the counter)"),
        Some(0) => println!("ringbuf rejected  : {}", colorize("0", "32", tty)),
        Some(t) => {
            let per: Vec<String> = out
                .ringbuf_rejected
                .iter()
                .map(|(n, c)| format!("{n} {c}"))
                .collect();
            println!(
                "ringbuf rejected  : {} ({}) — malformed records since boot (a desynced ring), see the agent WARNs",
                colorize(&t.to_string(), "31", tty),
                per.join(", ")
            );
        }
    }
    // Lab PR 267 (R12a): the event bus's queues, and the losses by stage.
    for line in event_bus_lines(out.event_bus.as_ref(), tty) {
        println!("{line}");
    }
    // R12b (lab PR 269): stage 5 per queue, the floods of P0 capped per uid.
    for line in event_bus_decision_lines(out.event_bus_decision.as_ref(), tty) {
        println!("{line}");
    }
    // R12c (lab PR 270): stage 6 (the response dispatcher, the actions
    // chain) and stage 7 (the evidence writer's queue).
    for line in response_dispatch_lines(out.response_dispatch.as_ref(), tty) {
        println!("{line}");
    }
    println!("{}", deny_fail_open_line(out, tty));
    // Lab PR 222: the copy-on-first-write guard.
    for line in cow_guard_lines(out.cow_guard.as_ref()) {
        println!("{line}");
    }
}

/// Lab PR 267 (R12a): the event bus's lines of `status --key` — a queue per
/// class (its capacity and what a full queue does, the events queued and
/// dropped, the depth, the longest wait, the sends that waited for room,
/// the takes by aging, the latency from queue to decision), then the loss
/// counters of every stage of an event's path.
fn event_bus_lines(
    bus: Option<&nn_proto::admin_protocol::EventBusStatus>,
    tty: bool,
) -> Vec<String> {
    let Some(bus) = bus else {
        return vec!["event bus         : (agent predates the bus)".to_string()];
    };
    let us = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |v| format!("{v} µs"));
    let mut out = Vec::new();
    for (i, q) in bus.queues.iter().enumerate() {
        let label = if i == 0 {
            "event bus         : "
        } else {
            "                    "
        };
        let dropped = if q.dropped == 0 {
            colorize("0", "32", tty)
        } else {
            colorize(&q.dropped.to_string(), "31", tty)
        };
        out.push(format!(
            "{label}{} {:<7} {} slots ({}): {} queued, {dropped} dropped, depth {} (max {}), \
             longest wait {} µs (recent {} µs), {} waited for room (longest {} µs), \
             {} taken ahead by share, {} coalesced; decided {}, p50 {} p99 {} max {}",
            q.priority,
            q.class,
            q.capacity,
            q.when_full,
            q.enqueued,
            q.depth,
            q.max_depth,
            q.max_wait_us,
            q.recent_max_wait_us,
            q.waited,
            q.send_wait_max_us,
            q.ahead,
            q.coalesced,
            q.decided,
            us(q.latency_p50_us),
            us(q.latency_p99_us),
            us(q.latency_max_us),
        ));
    }
    for (i, st) in bus.stages.iter().enumerate() {
        let label = if i == 0 {
            "loss by stage     : "
        } else {
            "                    "
        };
        let total = match st.total {
            Some(0) => colorize("0", "32", tty),
            Some(n) => colorize(&n.to_string(), "31", tty),
            None => "-".to_string(),
        };
        out.push(format!(
            "{label}{} {:<21} {total} ({})",
            st.stage, st.name, st.source
        ));
    }
    out
}

/// R12b (lab PR 269): the decision's delay per queue (stage 5) — the
/// class's budget, the decisions timed from their record's kernel time (and
/// those with no time), p50/p99/max, those over the budget — and P0's
/// floods capped per uid. Nothing from an agent older than the field (the
/// event bus's own line says so for an agent older than the bus).
fn event_bus_decision_lines(
    d: Option<&nn_proto::admin_protocol::EventBusDecisionStatus>,
    tty: bool,
) -> Vec<String> {
    let Some(d) = d else {
        return Vec::new();
    };
    let us = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |v| format!("{v} µs"));
    let mut out = Vec::new();
    for (i, q) in d.queues.iter().enumerate() {
        let label = if i == 0 {
            "decision delay    : "
        } else {
            "                    "
        };
        let late = if q.over_budget == 0 {
            colorize("0", "32", tty)
        } else {
            colorize(&q.over_budget.to_string(), "31", tty)
        };
        let capped = if q.priority == "P0" {
            format!(
                "; {} capped (past {} per uid a second)",
                q.capped, d.cap_per_uid
            )
        } else {
            String::new()
        };
        out.push(format!(
            "{label}{} budget {} ms: {} timed from the kernel's record ({} untimed), p50 {} p99 {} \
             max {}, {late} over budget{capped}",
            q.priority,
            q.budget_us / 1_000,
            q.timed,
            q.untimed,
            us(q.delay_p50_us),
            us(q.delay_p99_us),
            us(q.delay_max_us),
        ));
    }
    out
}

/// R12c (lab PR 270): the response dispatcher's lines of `status --key` —
/// its queue by severity, what it ran and did not (stage 6), the `actions`
/// chain's rows (every action's signed intent and outcome; intents of an
/// earlier run found without an outcome), and the evidence writer's queue
/// (stage 7). Nothing from an agent older than the field.
fn response_dispatch_lines(
    d: Option<&nn_proto::admin_protocol::ResponseDispatchStatus>,
    tty: bool,
) -> Vec<String> {
    let Some(d) = d else {
        return Vec::new();
    };
    let us = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |v| format!("{v} µs"));
    let red = |n: u64| {
        if n == 0 {
            colorize("0", "32", tty)
        } else {
            colorize(&n.to_string(), "31", tty)
        }
    };
    let lanes = |v: &[u64]| v.iter().map(u64::to_string).collect::<Vec<_>>().join("/");
    vec![
        format!(
            "response dispatch : {}; {} workers ({} spares), {} actions running, {} stalled now \
             ({} since the start); {} slots, depth {} (low/medium/high/critical; max {}); {} \
             submitted, {} queued ({} Critical kills past the capacity), {} merged, {} \
             superseded by a kill; taken {} ({} in their process's order, {} by age), wait p50 {} \
             p99 {} max {}; {} run (longest {} µs)",
            if d.running {
                "running".to_string()
            } else {
                colorize("NOT running", "31", tty)
            },
            d.workers,
            d.spares,
            d.active,
            red(d.stalled_now),
            d.stalled,
            d.capacity,
            lanes(&d.depth),
            d.max_depth,
            d.submitted,
            d.queued,
            d.over_cap,
            d.merged,
            d.superseded,
            d.taken,
            d.inherited,
            d.aged,
            us(d.wait_p50_us),
            us(d.wait_p99_us),
            us(d.wait_max_us),
            d.executed,
            d.execution_max_us,
        ),
        format!(
            "  not run         : {} (displaced {}, refused {}, stop or down {}) — each signed in an \
             overflow row ({} rows)",
            red(d.stage6()),
            lanes(&d.displaced),
            lanes(&d.refused),
            d.not_run_other,
            d.overflow_rows,
        ),
        format!(
            "  actions chain   : {} intents, {} outcomes, {} in flight; {} rows not in the chain \
             (logged at ERROR); {} intents of an earlier run without an outcome (interrupted); {} \
             abandoned; {} syncs failed",
            d.intents,
            d.outcomes,
            d.in_flight,
            red(d.unwritten),
            red(d.interrupted_at_boot),
            red(d.abandoned),
            red(d.sync_failed),
        ),
        format!(
            "evidence writer   : {} slots, depth {} (max {}), {} records of actions past the \
             capacity; {} dropped ({} of actions), {} appends refused, longest wait {} µs, {} \
             written; canary rows unwritten {}; ransomware bursts prepared off the decision \
             thread {}, judged on it {}",
            d.evidence_capacity,
            d.evidence_depth,
            d.evidence_max_depth,
            d.evidence_over_cap,
            red(d.evidence_dropped),
            d.evidence_dropped_acted,
            red(d.evidence_append_failed),
            d.evidence_wait_max_us,
            d.evidence_written,
            red(d.canary_unwritten),
            d.ransomware_prepared,
            red(d.ransomware_inline),
        ),
    ]
}

/// Lab PR 222: the guard's lines of `status --key`.
fn cow_guard_lines(g: Option<&nn_proto::admin_protocol::CowGuardStatus>) -> Vec<String> {
    let Some(g) = g else {
        return vec!["copy on write     : (agent predates the guard)".to_string()];
    };
    let mut out = vec![format!("copy on write     : {}", g.state)];
    if g.state != "running" && g.scopes.is_empty() {
        return out;
    }
    out.push(format!(
        "  open flags from : {}; auto-restore {}",
        g.flags_source,
        if g.auto_restore { "on" } else { "off" }
    ));
    for s in &g.scopes {
        out.push(format!(
            "  scope {} (mark={}, {} mark(s), {}): {} of {} bytes, {} file copies in {} objects, journal {}",
            s.path, s.mark, s.marks, s.copy_method, s.used_bytes, s.budget_bytes, s.entries, s.objects, s.journal
        ));
    }
    let get = |n: &str| {
        g.counters
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    };
    out.push(format!(
        "  copies          : {} reflink, {} copied ({} bytes), {} shared",
        get("copies_reflink"),
        get("copies_plain"),
        get("copied_bytes"),
        get("copies_linked")
    ));
    let skipped: Vec<String> = g
        .counters
        .iter()
        .filter(|(k, v)| {
            (k.starts_with("skipped_") || k.starts_with("late_") || k == "queue_overflows")
                && *v > 0
        })
        .map(|(k, v)| format!("{} {v}", k.trim_start_matches("skipped_")))
        .collect();
    out.push(format!(
        "  not protected   : {}",
        if skipped.is_empty() {
            "none".to_string()
        } else {
            skipped.join(", ")
        }
    ));
    let avg = |n: &str, t: &str| match get(n) {
        0 => "-".to_string(),
        c => format!("{} µs", get(t) / c),
    };
    out.push(format!(
        "  open latency    : fast path avg {} max {} µs ({}), copy path avg {} max {} µs ({})",
        avg("answer_fast_count", "answer_fast_us_total"),
        get("answer_fast_us_max"),
        get("answer_fast_count"),
        avg("answer_copy_count", "answer_copy_us_total"),
        get("answer_copy_us_max"),
        get("answer_copy_count")
    ));
    out.push(format!(
        "  restores        : {} run, {} files restored, {} kept both, {} refused",
        get("restores"),
        get("restored_files"),
        get("restore_conflicts"),
        get("restore_refused")
    ));
    out
}

fn print_verify_keys(out: &VerifyKeysOutcome) -> ExitCode {
    for (line, why) in &out.skipped {
        eprintln!("verify-keys: line {line} is not a key (the agent skips it): {why}");
    }
    if out.fingerprints.is_empty() {
        eprintln!("verify-keys: no valid pub keys installed");
        return ExitCode::from(1);
    }
    println!("verify-keys: {} valid key(s)", out.fingerprints.len());
    for (fp, roles) in out.fingerprints.iter().zip(&out.roles) {
        println!("  {fp}  {roles}");
    }
    // A checker: a skipped line is a failure even when other keys load.
    if out.skipped.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// `feedback-report --stop-asking` / `--ask-again`.
fn feedback_invite_switch(on: bool) -> ExitCode {
    let files = crate::feedback_report::invite::Files::from_env();
    match crate::feedback_report::invite::set_asking(&files, on) {
        Ok(path) if on => {
            println!("The feedback invitation is on again ({}).", path.display());
            ExitCode::SUCCESS
        }
        Ok(path) => {
            println!(
                "The feedback invitation is off ({}). Thank you all the same!",
                path.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("feedback-report: cannot save the setting: {e}");
            ExitCode::from(1)
        }
    }
}

/// `feedback-report`: read the host's files (no socket), verify the chains
/// on disk, write the report to a new file, show the notice. The
/// `no_socket_in_the_feedback_code` test reads this function too.
fn feedback_report_cmd<H: AdminHost>(
    host: &H,
    days: u32,
    out: Option<PathBuf>,
    json: bool,
    show: bool,
    state_dir: &std::path::Path,
    audit_log: PathBuf,
) -> ExitCode {
    use crate::feedback_report::{self as fr, collect};
    use crate::host::Chains as _;
    use std::os::unix::fs::OpenOptionsExt;
    let chains = host.chains(audit_log.clone(), state_dir);
    let path_of = |name: &str| {
        chains
            .targets()
            .into_iter()
            .find(|t| t.chain == name)
            .map(|t| t.path)
            .unwrap_or_else(|| state_dir.join(name))
    };
    let paths = collect::Paths {
        detections: path_of("detections"),
        heartbeat: path_of("heartbeat"),
        audit_log: audit_log.clone(),
        rule_policy: PathBuf::from(nn_core::decision::rule_policy::DEFAULT_LOCAL),
    };
    let today = collect::today();
    let files = host.host_files();
    let mut inputs = collect::collect(
        files.as_ref(),
        &paths,
        today,
        days,
        10,
        std::time::Duration::from_millis(300),
    );
    if let Ok(pk) = load_audit_pubkey(host, None, std::path::Path::new(DEFAULT_SIGNING_KEY_PATH)) {
        let heads = audit_log
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join(nn_evidence::chain_anchor::HEADS_FILE_NAME);
        let lines = crate::admin_cli::run_chain_verify(&chains, &heads, &[], &pk);
        inputs.chain_lines = Some(lines.into_iter().map(|l| (l.chain, l.ok)).collect());
    }
    let report = fr::build(&inputs, days);
    let text = if json {
        fr::render_json(&report)
    } else {
        fr::render_text(&report)
    };
    let out = out.unwrap_or_else(|| {
        PathBuf::from(format!(
            "northnarrow-feedback-{}.{}",
            report.generated_on.as_str(),
            if json { "json" } else { "txt" }
        ))
    });
    // a new file only: never through a link, never over a file
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&out)
        .and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes()));
    if let Err(e) = written {
        eprintln!(
            "feedback-report: cannot write {}: {e} (choose another --out, or remove it)",
            out.display()
        );
        return ExitCode::from(1);
    }
    let tty = colour_on(std::io::stdout().is_terminal());
    for line in fr::notice_box().lines() {
        println!("{}", colorize(line, "1;33", tty));
    }
    println!("\nThe report is in {}.", out.display());
    if !rustix::process::geteuid().is_root() {
        println!(
            "(Without sudo the agent's records could not be read: the report has fewer numbers.)"
        );
    }
    if show {
        println!("\n{text}");
    }
    ExitCode::SUCCESS
}

/// Lot 354: colour only on a terminal, and never with `NO_COLOR` set to a
/// non-empty value (https://no-color.org). Every colour decision of
/// nn-admin goes through here (`colour_decisions_go_through_colour_on`).
fn colour_on(is_terminal: bool) -> bool {
    colour_on_with(is_terminal, std::env::var_os("NO_COLOR").as_deref())
}

fn colour_on_with(is_terminal: bool, no_color: Option<&std::ffi::OsStr>) -> bool {
    is_terminal && no_color.is_none_or(|v| v.is_empty())
}

/// Wrap `s` in an ANSI SGR colour code when `tty` (from [`colour_on`]),
/// otherwise return it unchanged. Keeping this inline avoids a
/// `colored` / `owo-colors` dependency for one call site. The colour only
/// decorates: `s` carries the whole message either way.
fn colorize(s: &str, sgr: &str, tty: bool) -> String {
    if tty {
        format!("\x1b[{sgr}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

/// Parse a CSV role list (`unlock,audit-read`, …) into the wire
/// [`nn_proto::admin_signed_payload::Role`] enum. Empty input
/// is rejected — A13's `add` flow requires at least one role.
///
/// External audit AUT-013: the list is checked by the agent's own
/// admin.pub parser, so an empty entry (`unlock,,audit-read`,
/// `unlock,`) is refused with the agent's words instead of being
/// skipped; spaces around an entry are still trimmed (a convenience
/// of the command line, the agent writes the list without them).
fn parse_roles_csv(s: &str) -> anyhow::Result<Vec<nn_proto::admin_signed_payload::Role>> {
    use anyhow::bail;
    if s.trim().is_empty() {
        bail!("--new-roles must list at least one role keyword");
    }
    // Review `admin-cli-roles-1`: delegate to the agent's admin.pub
    // keyword table so `rotate-keys add --new-roles` can grant EVERY
    // role the agent understands (fim-*, canary-*, net-*, triage, …),
    // not the five-keyword subset this CLI used to hard-code — which
    // made canary-manage / fim-manage ungrantable from the CLI. R10 (lab
    // PR 259): nn-proto's `admin_quorum`, the parser the agent's
    // `admin_auth` reads admin.pub with (its `parse_role_list` wraps it).
    let tight: Vec<&str> = s.split(',').map(str::trim).collect();
    nn_proto::admin_quorum::parse_role_list(&tight.join(","))
        .map_err(|e| anyhow::anyhow!("--new-roles: {e}"))
}

/// Map a [`RotateKeysOutcome`] to a stable exit code (mirrors
/// `exit_from_shutdown`'s contract: Success=0, transport/
/// timestamp/agentid/unknown-op all under exit 5, distinct
/// security failures get 2/4/6/7 per design §5.3).
fn exit_from_rotate_keys(outcome: RotateKeysOutcome, op_label: &str) -> ExitCode {
    let tty = colour_on(std::io::stdout().is_terminal());
    match outcome {
        RotateKeysOutcome::Success => {
            println!("{}", colorize(&format!("{op_label}: success"), "32", tty));
            ExitCode::SUCCESS
        }
        RotateKeysOutcome::InvalidSignature => {
            eprintln!(
                "{}",
                colorize(
                    &format!(
                        "{op_label}: refused — invalid signature, key already present, \
                         fingerprint already held by another key, key not found, fingerprint \
                         matching several keys, or last-key guard (the agent's journal says \
                         which)"
                    ),
                    "31",
                    tty
                )
            );
            ExitCode::from(2)
        }
        RotateKeysOutcome::NoPendingChallenge => {
            eprintln!("{op_label}: no pending challenge (retry)");
            ExitCode::from(3)
        }
        RotateKeysOutcome::RateLimited { retry_after_secs } => {
            eprintln!("{op_label}: rate limited; retry after {retry_after_secs}s");
            ExitCode::from(4)
        }
        RotateKeysOutcome::QuorumNotMet { required, provided } => {
            eprintln!("{op_label}: quorum not met ({provided}/{required})");
            ExitCode::from(6)
        }
        RotateKeysOutcome::RoleDenied => {
            eprintln!(
                "{op_label}: role denied (no submitted key holds the `rotate-keys` \
                 role in admin.pub, or the new key asks for a role no signer holds)"
            );
            ExitCode::from(7)
        }
        RotateKeysOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!(
                "{op_label}: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s); NTP-sync and retry"
            );
            ExitCode::from(5)
        }
        RotateKeysOutcome::AgentIdMismatch => {
            eprintln!("{op_label}: agent_id mismatch (--agent-id-file points at the wrong agent)");
            ExitCode::from(5)
        }
        RotateKeysOutcome::UnknownOperation => {
            eprintln!(
                "{op_label}: server rejected operation (op_extra mismatch or no config path)"
            );
            ExitCode::from(5)
        }
        RotateKeysOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!(
                "{op_label}: server speaks protocol v{server_version}; this nn-admin is newer"
            );
            ExitCode::from(5)
        }
    }
}

/// C6: map [`FimBaselineOutcome`] to a stable exit code.
/// Mirrors the rotate-keys mapping (0=success, 2=invalid-sig,
/// 4=rate-limited, 5=transport/clock/agent-id/unknown-op,
/// 6=quorum, 7=role).
fn exit_from_fim_baseline(outcome: FimBaselineOutcome) -> ExitCode {
    let tty = colour_on(std::io::stdout().is_terminal());
    match outcome {
        FimBaselineOutcome::Success => {
            println!("{}", colorize("fim baseline: success", "32", tty));
            ExitCode::SUCCESS
        }
        FimBaselineOutcome::InvalidSignature => {
            eprintln!("fim baseline: invalid signature");
            ExitCode::from(2)
        }
        FimBaselineOutcome::NoPendingChallenge => {
            eprintln!("fim baseline: no pending challenge (retry)");
            ExitCode::from(3)
        }
        FimBaselineOutcome::RateLimited { retry_after_secs } => {
            eprintln!("fim baseline: rate limited; retry after {retry_after_secs}s");
            ExitCode::from(4)
        }
        FimBaselineOutcome::QuorumNotMet { required, provided } => {
            eprintln!("fim baseline: quorum not met ({provided}/{required})");
            ExitCode::from(6)
        }
        FimBaselineOutcome::RoleDenied => {
            eprintln!(
                "fim baseline: role denied (the submitted key lacks `fim-manage` in admin.pub)"
            );
            ExitCode::from(7)
        }
        FimBaselineOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!(
                "fim baseline: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s); NTP-sync and retry"
            );
            ExitCode::from(5)
        }
        FimBaselineOutcome::AgentIdMismatch => {
            eprintln!("fim baseline: agent_id mismatch");
            ExitCode::from(5)
        }
        FimBaselineOutcome::UnknownOperation => {
            eprintln!("fim baseline: server rejected operation");
            ExitCode::from(5)
        }
        FimBaselineOutcome::ActionFailed => {
            // Lab PR 263: verified, not carried out (exit 5, as before).
            eprintln!(
                "fim baseline: nothing was recorded: the agent verified the request but has no \
                 baseline recompute task this boot (it found no baseline database: see the \
                 agent's journal)"
            );
            ExitCode::from(5)
        }
        FimBaselineOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!("fim baseline: server speaks protocol v{server_version}");
            ExitCode::from(5)
        }
    }
}

/// FIM-009 self-upgrade (§15.1): map [`TrustedInstallerGrantOutcome`]
/// to a stable exit code — same contract as [`exit_from_fim_baseline`]
/// (0 success; 2 bad-sig; 3 no-challenge; 4 rate-limited; 5 transport/
/// skew/agent-id/unknown-op/version; 6 quorum; 7 role-denied).
fn overlay_kind_arg(kind: &str) -> Option<nn_proto::admin_signed_payload::OverlayKind> {
    let k = nn_proto::admin_signed_payload::OverlayKind::from_keyword(kind);
    if k.is_none() {
        let all: Vec<&str> = nn_proto::admin_signed_payload::OverlayKind::ALL
            .iter()
            .map(|k| k.keyword())
            .collect();
        eprintln!(
            "config overlay: unknown overlay `{kind}` — one of: {}",
            all.join(", ")
        );
    }
    k
}

/// Lot 365: the exit status of a command this user may not run here: the
/// host refused it the agent's admin socket, its key or the agent id file
/// (`EACCES`, `EPERM`). Under exit 5 ("the agent could not be reached") a
/// user without root, with the agent running, read that the agent was
/// down. 17 is free in every table of nn-admin (11 to 16 are `heartbeat
/// watch`'s and `export verify`'s alerts).
const EXIT_PERMISSION_DENIED: u8 = 17;

/// An `EACCES` or `EPERM` anywhere in `e`'s chain — the host refused this
/// process a file or the socket, whatever wrapped it on the way up — said
/// as the step that met it (`connecting to /run/northnarrow/admin.sock:
/// Permission denied`), without the wrappers' guesses about why the request
/// failed (unlock's "got no reply").
fn permission_denied(e: &anyhow::Error) -> Option<String> {
    let chain: Vec<&(dyn std::error::Error + 'static)> = e.chain().collect();
    let at = chain.iter().position(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
    })?;
    Some(match at.checked_sub(1).map(|i| chain[i]) {
        Some(step) => format!("{step}: {}", chain[at]),
        None => chain[at].to_string(),
    })
}

/// Lot 365's mini-hunt: without root, `chain verify` reported each chain it
/// may not read (the state directory is root's) as `BROKEN`, exit 8 —
/// "evidence missing or altered", a false alarm. Without root, a chain this
/// user may not open is a permission ([`EXIT_PERMISSION_DENIED`]). As root a
/// refused read stays `BROKEN`: no mode refuses root, so it is evidence.
/// Lot 385 (the external tester's F9b-1): the chain `audit verify` reads —
/// `--from`, or the agent's audit log ([`DEFAULT_AUDIT_LOG_PATH`]) when it
/// is not given, as `audit read` and `chain verify` default to it. The
/// default must exist: the agent writes it at every start, so a host where
/// it is missing is said so (exit 1), never verified as "0 entries, hash
/// chain intact" (a file given with `--from` keeps its contract: missing is
/// an empty chain).
fn audit_verify_source(from: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    audit_verify_source_in(from, std::path::Path::new(DEFAULT_AUDIT_LOG_PATH))
}

/// [`audit_verify_source`] with the default `default` (tests).
fn audit_verify_source_in(
    from: Option<PathBuf>,
    default: &std::path::Path,
) -> anyhow::Result<PathBuf> {
    if let Some(from) = from {
        return Ok(from);
    }
    match std::fs::symlink_metadata(default) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => anyhow::bail!(
            "no audit log at {} (the agent writes it at every start: is it installed?); \
             pass --from <file> to verify another chain",
            default.display()
        ),
        _ => Ok(default.to_path_buf()),
    }
}

fn refused_without_root<C: crate::host::Chains>(
    paths: &C,
    only: &[String],
) -> Option<anyhow::Error> {
    if rustix::process::geteuid().is_root() {
        return None;
    }
    paths
        .targets()
        .into_iter()
        .filter(|t| only.is_empty() || only.iter().any(|o| o == t.chain))
        .find_map(|t| match std::fs::File::open(&t.path) {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                Some(anyhow::Error::new(e).context(format!("reading {}", t.path.display())))
            }
            _ => None,
        })
}

/// Lot 365: how a command that talks to the agent ends when it failed
/// before or around its request — the one place that tells "you may not"
/// (exit [`EXIT_PERMISSION_DENIED`], and what to do, in plain words) from
/// "the agent could not be reached or answered something else" (exit 5).
fn exit_from_request_error(op: &str, e: &anyhow::Error) -> ExitCode {
    let Some(denied) = permission_denied(e) else {
        eprintln!("{op}: {e:#}");
        return ExitCode::from(5);
    };
    eprintln!("{op}: {denied}");
    if rustix::process::geteuid().is_root() {
        eprintln!(
            "{op}: permission denied even as root: a security module (SELinux, AppArmor) or the \
             agent's own protection refused it. This does not mean the agent is stopped: check \
             `systemctl status northnarrow-agent`"
        );
    } else {
        eprintln!(
            "{op}: permission denied: only root may use the agent's admin socket, keys and files. \
             Run it with sudo: `sudo nn-admin {op} …`. This does not mean the agent is stopped"
        );
    }
    ExitCode::from(EXIT_PERMISSION_DENIED)
}

/// Exit code of a signed verb that the agent refused before doing
/// anything (authentication, role, version).
fn exit_from_admin_result(op: &str, r: nn_proto::admin_protocol::AdminResult) -> ExitCode {
    use nn_proto::admin_protocol::AdminResult;
    let (code, why) = match r {
        AdminResult::Success => (0, String::new()),
        AdminResult::InvalidSignature => (2, "invalid signature".to_string()),
        AdminResult::NoPendingChallenge => (3, "no pending challenge (retry)".to_string()),
        AdminResult::RateLimited { retry_after_secs } => {
            (4, format!("rate limited; retry after {retry_after_secs}s"))
        }
        AdminResult::QuorumNotMet { required, provided } => {
            (6, format!("quorum not met ({provided}/{required})"))
        }
        AdminResult::RoleDenied => (7, "role denied".to_string()),
        AdminResult::UnknownOperation => (
            5,
            "the agent does not run this verb (older agent, or the response layer is not wired)"
                .to_string(),
        ),
        other => (5, format!("{other:?}")),
    };
    if code != 0 {
        eprintln!("{op}: {why}");
    }
    ExitCode::from(code)
}

/// External audit CMB-016: `nn-admin response status|release|restore`.
/// Exit 0 when done, 9 when the agent verified the request and did nothing
/// (not contained, refused destination: the reason is printed), the usual
/// codes otherwise (2 signature, 3 challenge, 4 rate limit, 5 transport /
/// version, 7 role).
fn run_response_cmd(sub: ResponseCmd) -> ExitCode {
    use crate::admin_cli::{
        ResponseActionOutcome, run_response_release, run_response_restore, run_response_status,
    };
    use nn_proto::admin_protocol::AdminResult;
    let finish = |op: &str, r: anyhow::Result<ResponseActionOutcome>| match r {
        Ok(o) if o.done => {
            println!("{op}: {}", o.message);
            ExitCode::SUCCESS
        }
        Ok(o) if o.result == AdminResult::Success => {
            eprintln!("{op}: not done: {}", o.message);
            ExitCode::from(9)
        }
        Ok(o) => exit_from_admin_result(op, o.result),
        Err(e) => exit_from_request_error(op, &e),
    };
    match sub {
        ResponseCmd::Status {
            key,
            agent_id_file,
            socket,
        } => match run_response_status(&socket, &key, &agent_id_file) {
            Ok(r) if r.result == AdminResult::Success => {
                println!(
                    "combat stage      : {}{}",
                    r.combat_stage.as_deref().unwrap_or("(no episode)"),
                    match r.combat_locked {
                        Some(true) => " (locked)",
                        _ => "",
                    }
                );
                println!("contained         : {}", r.contained_total);
                for c in &r.contained {
                    println!(
                        "  pid {:<8} {:<9} from {}  since {}  {}",
                        c.pid,
                        c.scope,
                        if c.origin.is_empty() { "?" } else { &c.origin },
                        c.since,
                        if c.running {
                            "running"
                        } else {
                            "gone (or another process)"
                        }
                    );
                }
                if r.contained.len() < r.contained_total as usize {
                    println!(
                        "  … {} older not shown",
                        r.contained_total as usize - r.contained.len()
                    );
                }
                println!("quarantined       : {}", r.quarantined_total);
                for q in &r.quarantined {
                    println!(
                        "  {}  {} bytes  at {}  from {}",
                        q.vault_id, q.size_bytes, q.captured_at, q.original_path
                    );
                }
                if r.quarantined.len() < r.quarantined_total as usize {
                    println!(
                        "  … {} older not shown",
                        r.quarantined_total as usize - r.quarantined.len()
                    );
                }
                ExitCode::SUCCESS
            }
            Ok(r) => exit_from_admin_result("response status", r.result),
            Err(e) => exit_from_request_error("response status", &e),
        },
        ResponseCmd::Release {
            pid,
            key,
            agent_id_file,
            socket,
        } => finish(
            "response release",
            run_response_release(&socket, &key, &agent_id_file, pid),
        ),
        ResponseCmd::Restore {
            vault_id,
            to,
            key,
            agent_id_file,
            socket,
        } => finish(
            "response restore",
            run_response_restore(&socket, &key, &agent_id_file, vault_id, to),
        ),
    }
}

/// Lot 379 (pre-alpha F7-1): `nn-admin integrity acknowledge`. Exit 0 when
/// the findings were acknowledged, 9 when the agent verified the request
/// and refused it (a row not signed yet, nothing held at or before it: the
/// reason is printed), the usual codes otherwise (2 signature, 3
/// challenge, 4 rate limit, 5 transport / version, 7 role).
fn run_integrity_cmd(sub: IntegrityCmd) -> ExitCode {
    use nn_proto::admin_protocol::AdminResult;
    match sub {
        IntegrityCmd::Acknowledge {
            through,
            note,
            key,
            agent_id_file,
            socket,
        } => {
            let op = "integrity acknowledge";
            if note.len() > nn_proto::admin_signed_payload::INTEGRITY_ACK_NOTE_MAX {
                eprintln!(
                    "{op}: --note is longer than {} bytes",
                    nn_proto::admin_signed_payload::INTEGRITY_ACK_NOTE_MAX
                );
                return ExitCode::from(1);
            }
            match crate::admin_cli::run_integrity_acknowledge(
                &socket,
                &key,
                &agent_id_file,
                through,
                note,
            ) {
                Ok(o) if o.done => {
                    println!("{op}: {}", clean(&o.message));
                    ExitCode::SUCCESS
                }
                Ok(o) if o.result == AdminResult::Success => {
                    eprintln!("{op}: not done: {}", clean(&o.message));
                    ExitCode::from(9)
                }
                Ok(o) => exit_from_admin_result(op, o.result),
                Err(e) => exit_from_request_error(op, &e),
            }
        }
    }
}

/// `--since`: Unix seconds, or an RFC 3339 time.
fn parse_since(s: &str) -> Option<u64> {
    if let Ok(n) = s.trim().parse::<u64>() {
        return Some(n);
    }
    nn_evidence::time::parse_rfc3339(s.trim()).and_then(|t| u64::try_from(t.unix_seconds()).ok())
}

fn run_remediate_cmd(sub: RemediateCmd) -> ExitCode {
    use crate::admin_cli::run_remediate_ransomware;
    match sub {
        RemediateCmd::Ransomware {
            pid,
            since,
            dry_run,
            key,
            agent_id_file,
            socket,
            json,
        } => {
            let since = match since.as_deref().map(parse_since) {
                Some(None) => {
                    eprintln!(
                        "remediate ransomware: --since takes Unix seconds or an RFC 3339 time"
                    );
                    return ExitCode::from(2);
                }
                Some(Some(t)) => Some(t),
                None => None,
            };
            if pid.is_none() && since.is_none() {
                eprintln!("remediate ransomware: name a process (--pid) or a time (--since)");
                return ExitCode::from(2);
            }
            match run_remediate_ransomware(&socket, &key, &agent_id_file, pid, since, dry_run) {
                Ok(r) if r.result == nn_proto::admin_protocol::AdminResult::Success => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string(&r).unwrap_or_else(|_| "null".into())
                        );
                    } else {
                        println!("remediate ransomware: {}", r.message);
                        for row in &r.rows {
                            println!("  {:<22} {}  ({})", row.action, row.path, row.detail);
                            if let Some(b) = &row.beside {
                                println!("  {:<22} original written beside: {b}", "");
                            }
                            if let Some(e) = &row.evidence {
                                println!("  {:<22} encrypted copy moved to: {e}", "");
                            }
                        }
                    }
                    // As the response verbs: 9 = verified, nothing done.
                    if r.done || (r.rows_total > 0 && r.refused == 0) {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(9)
                    }
                }
                Ok(r) => exit_from_admin_result("remediate ransomware", r.result),
                Err(e) => exit_from_request_error("remediate ransomware", &e),
            }
        }
    }
}

fn run_overlay_cmd<H: AdminHost>(host: &H, sub: OverlayCmd) -> ExitCode {
    use crate::admin_cli::{run_config_overlay_set, run_config_overlay_sign};
    use nn_core::config::overlay_auth::Decision;
    match sub {
        OverlayCmd::Set {
            kind,
            file,
            key,
            cosign_key,
            agent_id_file,
            socket,
        } => {
            let Some(kind) = overlay_kind_arg(&kind) else {
                return ExitCode::from(2);
            };
            match run_config_overlay_set(
                host,
                &socket,
                &key,
                cosign_key.as_deref(),
                &agent_id_file,
                kind,
                &file,
            ) {
                Ok(o) if o.stored => {
                    println!("config overlay set: {}", o.message);
                    ExitCode::SUCCESS
                }
                Ok(o) if o.result == nn_proto::admin_protocol::AdminResult::Success => {
                    eprintln!("config overlay set: refused by the agent: {}", o.message);
                    ExitCode::from(6)
                }
                Ok(o) => {
                    eprintln!("config overlay set: {:?} ({})", o.result, o.message);
                    ExitCode::from(match o.result {
                        nn_proto::admin_protocol::AdminResult::RoleDenied => 7,
                        nn_proto::admin_protocol::AdminResult::InvalidSignature => 2,
                        _ => 5,
                    })
                }
                Err(e) => exit_from_request_error("config overlay set", &e),
            }
        }
        OverlayCmd::Sign {
            kind,
            file,
            key,
            cosign_key,
            agent_id_file,
            out,
        } => {
            let Some(kind) = overlay_kind_arg(&kind) else {
                return ExitCode::from(2);
            };
            match run_config_overlay_sign(
                host,
                &key,
                cosign_key.as_deref(),
                &agent_id_file,
                kind,
                &file,
                out.as_deref(),
            ) {
                Ok(p) => {
                    println!(
                        "config overlay sign: {} written (the agent verifies it at its next start)",
                        p.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => exit_from_request_error("config overlay sign", &e),
            }
        }
        OverlayCmd::Status {
            dir,
            admin_pub,
            agent_id_file,
            audit_log,
            agent_sig_key,
        } => {
            let agent_id = match crate::agent_id::load_existing(&agent_id_file) {
                Ok(a) => a,
                Err(e) => return exit_from_request_error("config overlay status", &e),
            };
            // External audit LLMR-014: the floor the verified chain proves.
            let floor = host.rollback_floor(&audit_log, &agent_sig_key);
            if let Some(why) = floor.reset() {
                println!(
                    "{:<24} reset at the next start: {why} — an overlay signed before it is not loaded",
                    "rollback-floor"
                );
            } else if let Some(not_before) = floor.not_before() {
                println!(
                    "{:<24} reset at {not_before} (audit chain found gone or broken): an overlay signed before it is not loaded",
                    "rollback-floor"
                );
            }
            let gate = host.overlay_gate(&admin_pub, agent_id, floor);
            let mut unsigned = 0;
            for kind in nn_proto::admin_signed_payload::OverlayKind::ALL {
                let path = dir.join(kind.file_name());
                match gate.check(kind, &path) {
                    Decision::Absent => println!(
                        "{:<24} {}",
                        kind.keyword(),
                        if path.exists() {
                            "shipped default"
                        } else {
                            "absent"
                        }
                    ),
                    Decision::Accepted {
                        signed_ts, key_fps, ..
                    } => {
                        println!(
                            "{:<24} signed (ts {signed_ts}, keys {}){}",
                            kind.keyword(),
                            key_fps.join(","),
                            carveout_lines_dropped(kind, &path)
                        )
                    }
                    Decision::Refused { reason, .. } => {
                        unsigned += 1;
                        println!(
                            "{:<24} NOT LOADED at the next start: {reason}{}",
                            kind.keyword(),
                            if host.shipped_default(kind).is_some() {
                                " — COMBAT applies the built-in content"
                            } else {
                                ""
                            }
                        )
                    }
                }
            }
            if unsigned > 0 {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
    }
}

/// Lab PR 236: `nn-admin policy show|set|test`.
fn run_policy_cmd<H: AdminHost>(host: &H, sub: PolicyCmd) -> ExitCode {
    use nn_core::config::overlay_auth::Decision;
    use nn_core::decision::{replay, rule_policy};
    use nn_proto::admin_signed_payload::OverlayKind;
    match sub {
        PolicyCmd::Show {
            file,
            admin_pub,
            agent_id_file,
            audit_log,
            agent_sig_key,
        } => {
            let agent_id = match crate::agent_id::load_existing(&agent_id_file) {
                Ok(a) => a,
                Err(e) => return exit_from_request_error("policy show", &e),
            };
            let floor = host.rollback_floor(&audit_log, &agent_sig_key);
            let gate = host.overlay_gate(&admin_pub, agent_id, floor);
            let (policy, refused) = match gate.check(OverlayKind::RulePolicy, &file) {
                Decision::Absent => {
                    println!("{}: absent — the built-in defaults apply", file.display());
                    (rule_policy::RulePolicy::builtin(), false)
                }
                Decision::Refused { reason, .. } => {
                    println!(
                        "{}: NOT LOADED ({reason}) — the built-in defaults apply",
                        file.display()
                    );
                    (rule_policy::RulePolicy::builtin(), true)
                }
                Decision::Accepted {
                    signed_ts, key_fps, ..
                } => {
                    let text = std::fs::read_to_string(&file).unwrap_or_default();
                    let boot = rule_policy::boot_policy(Some((&file, &text)));
                    match &boot.degraded {
                        Some(d) => println!("signed, but refused: {d}"),
                        None => println!(
                            "{}: signed (ts {signed_ts}, keys {})",
                            file.display(),
                            key_fps.join(",")
                        ),
                    }
                    let bad = boot.degraded.is_some();
                    (boot.policy, bad)
                }
            };
            print!("{}", rule_policy::show(&policy));
            if refused {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        PolicyCmd::Set {
            file,
            key,
            cosign_key,
            agent_id_file,
            socket,
        } => {
            let text = match std::fs::read_to_string(&file) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("policy set: {}: {e}", file.display());
                    return ExitCode::from(2);
                }
            };
            match rule_policy::parse(&text) {
                Ok(p) => println!("policy set: {}", p.summary()),
                Err(e) => {
                    eprintln!("policy set: {}: {e} — nothing sent", file.display());
                    return ExitCode::from(2);
                }
            }
            run_overlay_cmd(
                host,
                OverlayCmd::Set {
                    kind: OverlayKind::RulePolicy.keyword().to_string(),
                    file,
                    key,
                    cosign_key,
                    agent_id_file,
                    socket,
                },
            )
        }
        PolicyCmd::Test {
            policy,
            events,
            config_dir,
            json,
        } => {
            let candidate = match &policy {
                None => rule_policy::RulePolicy::builtin(),
                Some(path) => {
                    let parsed = std::fs::read_to_string(path)
                        .map_err(|e| e.to_string())
                        .and_then(|t| rule_policy::parse(&t).map_err(|e| e.to_string()));
                    match parsed {
                        Ok(mut p) => {
                            p.source = format!("{} (candidate, not signed)", path.display());
                            p
                        }
                        Err(e) => {
                            eprintln!("policy test: {}: {e}", path.display());
                            return ExitCode::from(2);
                        }
                    }
                }
            };
            let text = match std::fs::read_to_string(&events) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("policy test: {}: {e}", events.display());
                    return ExitCode::from(2);
                }
            };
            let (list, skipped) = match replay::sample_events(&text) {
                Ok(x) => x,
                Err(e) => {
                    eprintln!("policy test: {}: {e:#}", events.display());
                    return ExitCode::from(2);
                }
            };
            // An empty /proc of our own: nothing of this host's processes.
            let proc_root = std::env::temp_dir().join(format!(
                "nn-policy-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            if let Err(e) = std::fs::create_dir(&proc_root) {
                eprintln!("policy test: {}: {e}", proc_root.display());
                return ExitCode::from(5);
            }
            if !json {
                println!("policy: {}", candidate.source);
                if skipped > 0 {
                    println!("({skipped} non-event items of the case skipped)");
                }
            }
            let lines = host.policy_test(candidate, &list, &config_dir, &proc_root);
            let _ = std::fs::remove_dir(&proc_root);
            for (i, l) in lines.iter().enumerate() {
                if json {
                    println!("{}", serde_json::json!({"seq": i, "decision": l}));
                    continue;
                }
                if l.is_null() {
                    println!("{i:>4}  -");
                    continue;
                }
                let modes: Vec<String> = l["matches"]
                    .as_array()
                    .map(|ms| {
                        ms.iter()
                            .map(|m| {
                                format!(
                                    "{} {} {}{}",
                                    m["rule"].as_str().unwrap_or(""),
                                    m["mode"].as_str().unwrap_or(""),
                                    m["action"].as_str().unwrap_or(""),
                                    if m.get("held").is_some() {
                                        " (held)"
                                    } else {
                                        ""
                                    }
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                println!(
                    "{i:>4}  {} {} {} pid {}{}",
                    l["rule"].as_str().unwrap_or(""),
                    l["action"].as_str().unwrap_or(""),
                    l["severity"].as_str().unwrap_or(""),
                    l["pid"],
                    if modes.is_empty() {
                        if l["reasoning"]
                            .as_str()
                            .unwrap_or("")
                            .contains("[held back: ")
                        {
                            "  (held)".to_string()
                        } else {
                            String::new()
                        }
                    } else {
                        format!("  [{}]", modes.join("; "))
                    }
                );
            }
            ExitCode::SUCCESS
        }
    }
}

/// External audit NN-AUD-095: a carve-out signed before the prefix floor
/// keeps its signature, but COMBAT skips each line the floor refuses —
/// said here, on the same status line (install.sh reads its first two
/// words).
fn carveout_lines_dropped(
    kind: nn_proto::admin_signed_payload::OverlayKind,
    path: &std::path::Path,
) -> String {
    if kind != nn_proto::admin_signed_payload::OverlayKind::CombatAllow {
        return String::new();
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let load = nn_core::anti_tamper::combat_allow::parse_allow_text(&text);
    match load.warnings.as_slice() {
        [] => String::new(),
        [only] => format!(" — 1 line skipped at COMBAT engage: {only}"),
        [first, rest @ ..] => format!(
            " — {} lines skipped at COMBAT engage: {first} (and {} more)",
            rest.len() + 1,
            rest.len()
        ),
    }
}

/// Lot 273d (the review of #492): right after a grant, the agent's own
/// verdict on the host's drop-ins (the `host_dropins` degradations of its
/// signed status, refreshed at the grant): one on disk is applied to the
/// agent's units by a `daemon-reload` inside this window — the agent, the
/// watchdog and journald die (lot 273c's lab, round 7). Said before the
/// operator works; a key without `telemetry-read` / `audit-read` gets a
/// hint instead.
fn warn_harmful_dropins(
    socket: &std::path::Path,
    key: &std::path::Path,
    agent_id_file: &std::path::Path,
) {
    let tty = colour_on(std::io::stderr().is_terminal());
    match crate::admin_cli::run_telemetry_status(socket, key, agent_id_file) {
        Ok(Ok(status)) => {
            let lines = harmful_dropin_lines(status.degradations.as_deref().unwrap_or_default());
            if !lines.is_empty() {
                eprintln!(
                    "{}",
                    colorize(
                        "trusted-installer-grant: WARNING — a host drop-in harmful to the \
                         agent's units is on disk. A `systemctl daemon-reload` (or a restart of \
                         the units) inside this window applies it: the agent, the watchdog and \
                         journald die. Remove it before you work:",
                        "31",
                        tty
                    )
                );
                for l in lines {
                    eprintln!("  {l}");
                }
            }
        }
        Ok(Err(_)) | Err(_) => eprintln!(
            "trusted-installer-grant: the host's drop-ins were not checked (this key reads no \
             status): run `nn-admin status --key …` and look for `host_dropins` before a \
             `daemon-reload` inside the window"
        ),
    }
}

/// Lot 2.3b: the window's number a member names — `--generation`, or
/// `NN_WINDOW_GENERATION` (what `window-run` gives its command and
/// `installer-window` prints).
fn window_generation(given: Option<u64>) -> std::result::Result<u64, ExitCode> {
    if let Some(g) = given {
        return Ok(g);
    }
    match std::env::var("NN_WINDOW_GENERATION")
        .ok()
        .and_then(|v| v.trim().parse().ok())
    {
        Some(g) => Ok(g),
        None => {
            eprintln!(
                "nn-admin: no window number: give --generation, or run inside `nn-admin \
                 window-run` (NN_WINDOW_GENERATION)"
            );
            Err(ExitCode::from(1))
        }
    }
}

/// Lot 2.3b: a window member's request answered: its detail, and exit 0 on
/// `Success`, 9 when refused (verified, nothing done: the agent's reason
/// printed).
fn window_member_reply(
    what: &str,
    reply: anyhow::Result<nn_proto::admin_protocol::WindowReply>,
) -> ExitCode {
    match reply {
        Ok(r) if matches!(r.result, nn_proto::admin_protocol::AdminResult::Success) => {
            println!("{what}: {}", r.detail);
            ExitCode::SUCCESS
        }
        Ok(r) => {
            eprintln!("{what}: refused ({:?}): {}", r.result, r.detail);
            ExitCode::from(9)
        }
        Err(e) => exit_from_request_error(what, &e),
    }
}

/// Lot 2.3b: the digests `--accept-foreign` gives, each 64 hex characters.
fn accepted_digests(what: &str, given: &[String]) -> std::result::Result<Vec<[u8; 32]>, ExitCode> {
    let max = nn_proto::admin_signed_payload::MAX_ACCEPTED_FOREIGN;
    if given.len() > max {
        eprintln!("{what}: at most {max} --accept-foreign digests");
        return Err(ExitCode::from(1));
    }
    given
        .iter()
        .map(|h| crate::admin_cli::parse_sha256(h))
        .collect::<anyhow::Result<Vec<_>>>()
        .map_err(|e| {
            eprintln!("{what}: {e:#}");
            ExitCode::from(1)
        })
}

/// Lot 2.3b: a tree grant asked: the agent's reply printed — its detail on
/// success, its reason on a refusal (exit 9: verified, nothing armed; a
/// signature, role or protocol failure keeps its own code) — and the
/// window's number.
fn tree_grant_reply(
    what: &str,
    socket: &std::path::Path,
    key: &std::path::Path,
    agent_id_file: &std::path::Path,
    extra: nn_proto::admin_signed_payload::TrustedInstallerTreeGrantExtra,
) -> std::result::Result<u64, ExitCode> {
    match crate::admin_cli::run_trusted_installer_tree_grant(socket, key, agent_id_file, extra) {
        Ok(r) if matches!(r.result, nn_proto::admin_protocol::AdminResult::Success) => {
            eprintln!("{what}: {}", r.detail);
            Ok(r.generation)
        }
        Ok(r) => {
            eprintln!(
                "{what}: the agent refused the window ({:?}), nothing armed: {}",
                r.result, r.detail
            );
            Err(window_refusal_code(&r.result))
        }
        Err(e) => Err(exit_from_request_error(what, &e)),
    }
}

/// Lot 2.3b: the exit status of a refused tree grant, by the agent's
/// result — the shared table's (NN_ADMIN.md, "Exit codes"): 9 when it
/// verified the grant and armed nothing.
fn window_refusal_code(r: &nn_proto::admin_protocol::AdminResult) -> ExitCode {
    use nn_proto::admin_protocol::AdminResult as R;
    ExitCode::from(match r {
        R::InvalidSignature => 2,
        R::NoPendingChallenge => 3,
        R::RateLimited { .. } => 4,
        R::QuorumNotMet { .. } => 6,
        R::RoleDenied => 7,
        R::ActionFailed => 9,
        _ => 5,
    })
}

/// Lot 2.3b (D2): `nn-admin window-run -- <command>` — this process is the
/// window's root: the grant for its own tree (signed, with its pid and its
/// start), then the command run as its child with a sanitised environment
/// (`nn_core`'s `window_run_env` and `NN_WINDOW_GENERATION`), stdin from
/// `/dev/null` unless `--interactive`; this process waits for it and exits
/// with its status, which ends the window.
///
/// The fix round of #654 (decision 2), its lifecycle:
/// - the command runs in its own session (no terminal hang-up reaches it,
///   and it opens no controlling terminal); this process ignores `SIGHUP`;
/// - `SIGTERM`, `SIGINT` and `SIGQUIT` are forwarded to the command's
///   process group, and this process goes on waiting for it;
/// - while the command runs, the window is renewed in steps of
///   `--window-secs`, signed, up to its 600 s cap; at the cap the window
///   closes — the agent signs a High finding naming the command — and this
///   process says so in plain words, then waits for the command still;
/// - a message that cannot be written (a terminal gone) is dropped, never
///   a reason to exit: the window lives as long as this process.
#[allow(clippy::too_many_arguments)]
fn run_window_run_cmd<H: AdminHost>(
    host: &H,
    socket: &std::path::Path,
    key: &std::path::Path,
    agent_id_file: &std::path::Path,
    window_secs: u32,
    interactive: bool,
    accept_foreign: &[String],
    command: &[String],
) -> ExitCode {
    use nn_proto::admin_signed_payload::{TreeRootKind, TrustedInstallerTreeGrantExtra};
    let Some((program, args)) = command.split_first() else {
        eprintln!("window-run: no command given after `--`");
        return ExitCode::from(1);
    };
    let accepted = match accepted_digests("window-run", accept_foreign) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let (root_pid, root_start_ticks) = match crate::admin_cli::self_root() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("window-run: this process's start: {e:#}");
            return ExitCode::from(1);
        }
    };
    let max = nn_core::anti_tamper::trusted_installer::MAX_TRUSTED_INSTALLER_WINDOW_SECS;
    let step = window_secs.clamp(1, max);
    let extra = TrustedInstallerTreeGrantExtra {
        window_secs: step,
        root_pid,
        root_start_ticks,
        root_kind: TreeRootKind::WindowRun,
        interactive,
        script_sha256: [0; 32],
        accepted_foreign: accepted,
        renew_generation: 0,
    };
    // the signals this process waits on, blocked before the window opens
    // (the child's mask is reset by the spawn)
    let mut sup = host.supervisor();
    sup.hold_signals();
    let opened = std::time::Instant::now();
    let generation = match tree_grant_reply("window-run", socket, key, agent_id_file, extra.clone())
    {
        Ok(g) => g,
        Err(code) => return code,
    };
    let env = nn_core::anti_tamper::trusted_installer::window_run_env(
        std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))),
    );
    let mut cmd = std::process::Command::new(program);
    cmd.args(args)
        .env_clear()
        .envs(env)
        .env("NN_WINDOW_GENERATION", generation.to_string());
    if !interactive {
        cmd.stdin(std::process::Stdio::null());
        // the review of #654 (P3-2): debconf asks nothing it cannot read
        if std::env::var_os("DEBIAN_FRONTEND").is_none() {
            cmd.env("DEBIAN_FRONTEND", "noninteractive");
        }
    }
    // its own session: no hang-up of this terminal reaches it
    sup.own_session(&mut cmd);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            say(&format!("window-run: running {program}: {e}"));
            return ExitCode::from(if e.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                126
            });
        }
    };
    let shown = command.join(" ");
    let mut renew = WindowRenewal::new(opened, step);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(e) => {
                say(&format!("window-run: waiting for {program}: {e}"));
                break None;
            }
        }
        let now = std::time::Instant::now();
        if renew.due(now) {
            let mut r = extra.clone();
            r.renew_generation = generation;
            match crate::admin_cli::run_trusted_installer_tree_grant(socket, key, agent_id_file, r)
            {
                Ok(reply)
                    if matches!(reply.result, nn_proto::admin_protocol::AdminResult::Success) =>
                {
                    renew.renewed(now);
                }
                Ok(reply) => {
                    renew.refused();
                    say(&format!(
                        "window-run: the agent refused to renew the window ({:?}): {}",
                        reply.result, reply.detail
                    ));
                }
                Err(e) => {
                    renew.refused();
                    say(&format!("window-run: the window's renewal failed: {e:#}"));
                }
            }
        }
        if renew.expired_now(now) {
            say(&format!(
                "window-run: the window has closed while `{shown}` is still running: its \
                 {} s limit is over. The agent's protections are back on for it, so its \
                 remaining changes to protected files will be refused. Let it finish, check \
                 what it did, and run what is left in a new window-run. The agent recorded this \
                 as a High finding.",
                renew.cap_secs()
            ));
        }
        match sup.wait_signal(renew.wait_for(now)) {
            Some(sig @ (libc::SIGTERM | libc::SIGINT | libc::SIGQUIT)) => {
                // its own process group (its session's leader)
                if let Err(e) = sup.signal_group(child.id(), sig) {
                    say(&format!(
                        "window-run: {} not forwarded: {e}",
                        signal_name(sig)
                    ));
                }
                say(&format!(
                    "window-run: {} forwarded to `{shown}`; waiting for it to end",
                    signal_name(sig)
                ));
            }
            Some(libc::SIGHUP) => {
                say("window-run: the terminal hung up; the command goes on in its own session");
            }
            _ => {}
        }
    };
    match status {
        Some(status) => {
            use std::os::unix::process::ExitStatusExt;
            match (status.code(), status.signal()) {
                (Some(c), _) => ExitCode::from(u8::try_from(c).unwrap_or(1)),
                (None, Some(sig)) => ExitCode::from(u8::try_from(128 + sig).unwrap_or(1)),
                (None, None) => ExitCode::from(1),
            }
        }
        None => ExitCode::from(1),
    }
}

/// The fix round of #654: a message on stderr that may not be written (a
/// terminal gone, a closed pipe) — dropped then; never a panic, never an
/// exit of the window's root.
fn say(msg: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{msg}");
}

fn signal_name(sig: i32) -> &'static str {
    match sig {
        libc::SIGTERM => "SIGTERM",
        libc::SIGINT => "SIGINT",
        libc::SIGQUIT => "SIGQUIT",
        libc::SIGHUP => "SIGHUP",
        _ => "a signal",
    }
}

/// The fix round of #654 (D6, decision 2): when `window-run` renews its
/// window — `step` seconds a renewal, asked once less than
/// [`WindowRenewal::lead`] is left, up to the cap (600 s from the
/// opening, the agent's `WINDOW_MAX_NS`) — and when it tells the operator
/// the cap is over. The times are this process's own (`Instant`), a little
/// later than the agent's: never past its deadline.
#[derive(Debug)]
pub(crate) struct WindowRenewal {
    opened: std::time::Instant,
    step: std::time::Duration,
    deadline: std::time::Instant,
    cap: std::time::Instant,
    /// The agent refused a renewal: no further one is asked.
    stopped: bool,
    told: bool,
}

impl WindowRenewal {
    pub(crate) fn new(opened: std::time::Instant, step_secs: u32) -> Self {
        let step = std::time::Duration::from_secs(u64::from(step_secs.max(1)));
        let cap = opened
            + std::time::Duration::from_secs(u64::from(
                nn_core::anti_tamper::trusted_installer::MAX_TRUSTED_INSTALLER_WINDOW_SECS,
            ));
        Self {
            opened,
            step,
            deadline: (opened + step).min(cap),
            cap,
            stopped: false,
            told: false,
        }
    }

    /// How long before the deadline a renewal is asked: half a step, at
    /// most 30 s.
    fn lead(&self) -> std::time::Duration {
        (self.step / 2).min(std::time::Duration::from_secs(30))
    }

    /// A renewal is due at `now`.
    pub(crate) fn due(&self, now: std::time::Instant) -> bool {
        !self.stopped
            && self.deadline < self.cap
            && now + self.lead() >= self.deadline
            && now < self.deadline
    }

    /// The agent renewed at `now`.
    pub(crate) fn renewed(&mut self, now: std::time::Instant) {
        self.deadline = (now + self.step).min(self.cap).max(self.deadline);
    }

    /// The agent refused: the window ends at its deadline.
    pub(crate) fn refused(&mut self) {
        self.stopped = true;
    }

    /// The window's deadline has passed at `now` — said once.
    pub(crate) fn expired_now(&mut self, now: std::time::Instant) -> bool {
        if self.told || now < self.deadline {
            return false;
        }
        self.told = true;
        true
    }

    /// The window's longest span, in seconds, from its opening to `now`'s
    /// deadline.
    pub(crate) fn cap_secs(&self) -> u64 {
        self.deadline
            .saturating_duration_since(self.opened)
            .as_secs()
    }

    /// How long to wait for a signal before looking again: until the next
    /// renewal point or the deadline, at most 5 s.
    pub(crate) fn wait_for(&self, now: std::time::Instant) -> std::time::Duration {
        let next = if self.due(now) || self.told {
            self.deadline.max(now + std::time::Duration::from_secs(5))
        } else if now + self.lead() < self.deadline {
            self.deadline - self.lead()
        } else {
            self.deadline
        };
        next.saturating_duration_since(now).clamp(
            std::time::Duration::from_millis(50),
            std::time::Duration::from_secs(5),
        )
    }
}

/// Lot 2.3b (D3): `nn-admin installer-window` — the window for the script
/// that runs this command (`script`: its path, whose SHA-256 is signed) or
/// for the package manager running our scriptlet (`script` `None`). Prints
/// `NN_WINDOW_GENERATION=<n>` on success.
fn run_installer_window_cmd(
    socket: &std::path::Path,
    key: &std::path::Path,
    agent_id_file: &std::path::Path,
    window_secs: u32,
    script: Option<&std::path::Path>,
    accept_foreign: &[String],
) -> ExitCode {
    use nn_proto::admin_signed_payload::{TreeRootKind, TrustedInstallerTreeGrantExtra};
    let accepted = match accepted_digests("installer-window", accept_foreign) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let (root, kind, digest) = match script {
        Some(path) => {
            let digest = match crate::admin_cli::script_digest(path) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("installer-window: {e:#}");
                    return ExitCode::from(1);
                }
            };
            (
                crate::admin_cli::parent_root(),
                TreeRootKind::InstallScript,
                digest,
            )
        }
        None => (
            crate::admin_cli::package_manager_root(),
            TreeRootKind::PackageManager,
            [0; 32],
        ),
    };
    let (root_pid, root_start_ticks) = match root {
        Ok(r) => r,
        Err(e) => {
            eprintln!("installer-window: the window's root: {e:#}");
            return ExitCode::from(1);
        }
    };
    let max = nn_core::anti_tamper::trusted_installer::MAX_TRUSTED_INSTALLER_WINDOW_SECS;
    let extra = TrustedInstallerTreeGrantExtra {
        window_secs: window_secs.clamp(1, max),
        root_pid,
        root_start_ticks,
        root_kind: kind,
        interactive: false,
        script_sha256: digest,
        accepted_foreign: accepted,
        renew_generation: 0,
    };
    match tree_grant_reply("installer-window", socket, key, agent_id_file, extra) {
        Ok(g) => {
            println!("NN_WINDOW_GENERATION={g}");
            ExitCode::SUCCESS
        }
        Err(code) => code,
    }
}

/// The `host_dropins` lines of a status's degradations, their prefix cut.
fn harmful_dropin_lines(degradations: &[String]) -> Vec<&str> {
    degradations
        .iter()
        .filter_map(|d| d.strip_prefix("host_dropins: "))
        .collect()
}

fn exit_from_trusted_installer_grant(
    outcome: TrustedInstallerGrantOutcome,
    window_secs: u32,
) -> ExitCode {
    let tty = colour_on(std::io::stdout().is_terminal());
    match outcome {
        TrustedInstallerGrantOutcome::Success => {
            println!(
                "{}",
                colorize(
                    &format!(
                        "trusted-installer-grant: override armed for {window_secs}s — FS pin \
                         suspended; the agent's own systemd-unit writes are downgraded to an \
                         audit Log. Run install.sh + `systemctl restart` now; the window closes \
                         at the deadline or on restart, whichever comes first."
                    ),
                    "32",
                    tty
                )
            );
            ExitCode::SUCCESS
        }
        TrustedInstallerGrantOutcome::InvalidSignature => {
            eprintln!(
                "trusted-installer-grant: invalid signature (key not in admin.pub, or wrong bytes)"
            );
            ExitCode::from(2)
        }
        TrustedInstallerGrantOutcome::NoPendingChallenge => {
            eprintln!("trusted-installer-grant: no pending challenge (retry)");
            ExitCode::from(3)
        }
        TrustedInstallerGrantOutcome::RateLimited { retry_after_secs } => {
            eprintln!("trusted-installer-grant: rate limited; retry after {retry_after_secs}s");
            ExitCode::from(4)
        }
        TrustedInstallerGrantOutcome::QuorumNotMet { required, provided } => {
            eprintln!("trusted-installer-grant: quorum not met ({provided}/{required})");
            ExitCode::from(6)
        }
        TrustedInstallerGrantOutcome::RoleDenied => {
            eprintln!(
                "trusted-installer-grant: role denied (the submitted key lacks the \
                 `trusted-installer` role in admin.pub — add it to the line's role list)"
            );
            ExitCode::from(7)
        }
        TrustedInstallerGrantOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!(
                "trusted-installer-grant: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s); \
                 NTP-sync this host and the agent host, then retry"
            );
            ExitCode::from(5)
        }
        TrustedInstallerGrantOutcome::AgentIdMismatch => {
            eprintln!(
                "trusted-installer-grant: agent_id mismatch (the --agent-id-file content doesn't \
                 match the agent's bootstrapped UUID)"
            );
            ExitCode::from(5)
        }
        TrustedInstallerGrantOutcome::UnknownOperation => {
            eprintln!("trusted-installer-grant: server rejected operation");
            ExitCode::from(5)
        }
        TrustedInstallerGrantOutcome::Refused => {
            eprintln!(
                "trusted-installer-grant: the agent verified the grant and refused it, nothing \
                 armed (a window is already open, or the agent could not open this one: its \
                 journal says why)"
            );
            ExitCode::from(5)
        }
        TrustedInstallerGrantOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!("trusted-installer-grant: server speaks protocol v{server_version}");
            ExitCode::from(5)
        }
    }
}

/// C6: map [`FimReportOutcome`] to an exit code AND stream
/// the JSONL body to stdout on success. The summary line goes
/// to STDERR so `nn-admin fim report | jq` keeps a clean
/// JSONL stream on stdout (mirrors `nn-admin audit read
/// --json | jq`).
fn exit_from_fim_report(outcome: FimReportOutcome) -> ExitCode {
    match outcome {
        FimReportOutcome::Success {
            entries_jsonl,
            entries_count,
            entries_truncated,
        } => {
            // Stream verbatim — the body is already \n-terminated
            // JSONL from the server (the dispatch appends \n per
            // entry in read_fim_drift_jsonl).
            print!("{entries_jsonl}");
            if entries_truncated {
                eprintln!(
                    "fim report: {entries_count} entries (truncated; pass --since <unix-ts> to narrow)"
                );
            } else {
                eprintln!("fim report: {entries_count} entries");
            }
            ExitCode::SUCCESS
        }
        FimReportOutcome::InvalidSignature => {
            eprintln!("fim report: invalid signature");
            ExitCode::from(2)
        }
        FimReportOutcome::NoPendingChallenge => {
            eprintln!("fim report: no pending challenge (retry)");
            ExitCode::from(3)
        }
        FimReportOutcome::RateLimited { retry_after_secs } => {
            eprintln!("fim report: rate limited; retry after {retry_after_secs}s");
            ExitCode::from(4)
        }
        FimReportOutcome::RoleDenied => {
            eprintln!("fim report: role denied (the submitted key lacks `fim-read`)");
            ExitCode::from(7)
        }
        FimReportOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!("fim report: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s)");
            ExitCode::from(5)
        }
        FimReportOutcome::AgentIdMismatch => {
            eprintln!("fim report: agent_id mismatch");
            ExitCode::from(5)
        }
        FimReportOutcome::UnknownOperation => {
            eprintln!("fim report: server rejected operation");
            ExitCode::from(5)
        }
        FimReportOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!("fim report: server speaks protocol v{server_version}");
            ExitCode::from(5)
        }
        FimReportOutcome::Transport => {
            eprintln!("fim report: unexpected server reply");
            ExitCode::from(5)
        }
    }
}

/// C7: map [`FimStatusOutcome`] to an exit code AND print the
/// snapshot to stdout on success. Stable exit shape mirrors
/// [`exit_from_fim_baseline`] / [`exit_from_fim_report`] so
/// operator scripts can branch on `$?` without parsing text.
fn exit_from_fim_status(outcome: FimStatusOutcome) -> ExitCode {
    match outcome {
        FimStatusOutcome::Success {
            watched_paths_count,
            disabled_default_count,
            added_path_count,
            last_baseline_ts,
            baseline_entries_total,
            drift_entries_total,
            high_remaining,
            high_cap_per_min,
            medium_remaining,
            medium_cap_per_min,
            bucket_window_resets_in_secs,
        } => {
            println!("fim status:");
            println!(
                "  paths-watched: {watched_paths_count} \
                 (added {added_path_count}, disabled-default {disabled_default_count})"
            );
            if last_baseline_ts.is_empty() {
                println!(
                    "  baseline: 0 entries (no chain yet — first-boot TOFU pending or no \
                     paths configured)"
                );
            } else {
                println!(
                    "  baseline: {baseline_entries_total} entries (last ts: {last_baseline_ts})"
                );
            }
            println!("  drift:    {drift_entries_total} entries");
            println!(
                "  rate-limit (Q4): high {high_remaining}/{high_cap_per_min}, \
                 medium {medium_remaining}/{medium_cap_per_min}, \
                 window resets in {bucket_window_resets_in_secs}s \
                 (Critical: uncapped — §13 Q4 lock-in)"
            );
            ExitCode::SUCCESS
        }
        FimStatusOutcome::InvalidSignature => {
            eprintln!("fim status: invalid signature");
            ExitCode::from(2)
        }
        FimStatusOutcome::NoPendingChallenge => {
            eprintln!("fim status: no pending challenge (retry)");
            ExitCode::from(3)
        }
        FimStatusOutcome::RateLimited { retry_after_secs } => {
            eprintln!("fim status: rate limited; retry after {retry_after_secs}s");
            ExitCode::from(4)
        }
        FimStatusOutcome::RoleDenied => {
            eprintln!("fim status: role denied (the submitted key lacks `fim-read`)");
            ExitCode::from(7)
        }
        FimStatusOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!("fim status: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s)");
            ExitCode::from(5)
        }
        FimStatusOutcome::AgentIdMismatch => {
            eprintln!("fim status: agent_id mismatch");
            ExitCode::from(5)
        }
        FimStatusOutcome::UnknownOperation => {
            eprintln!("fim status: server rejected operation");
            ExitCode::from(5)
        }
        FimStatusOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!("fim status: server speaks protocol v{server_version}");
            ExitCode::from(5)
        }
        FimStatusOutcome::Transport => {
            eprintln!("fim status: unexpected server reply");
            ExitCode::from(5)
        }
    }
}

/// K6: map [`CanaryDeployOutcome`] to a stable exit code.
/// Mirrors the FIM exit-code shape (0=success, 2=invalid-sig,
/// 4=rate-limited, 5=transport/clock/agent-id/unknown-op,
/// 6=quorum, 7=role) so operator scripts can branch on `$?`
/// across the FIM + canary surfaces.
fn exit_from_canary_deploy(outcome: CanaryDeployOutcome) -> ExitCode {
    let tty = colour_on(std::io::stdout().is_terminal());
    match outcome {
        CanaryDeployOutcome::Success { canary_id } => {
            println!(
                "{}",
                colorize(&format!("canary deploy: success ({canary_id})"), "32", tty)
            );
            ExitCode::SUCCESS
        }
        CanaryDeployOutcome::InvalidSignature => {
            eprintln!("canary deploy: invalid signature");
            ExitCode::from(2)
        }
        CanaryDeployOutcome::NoPendingChallenge => {
            eprintln!("canary deploy: no pending challenge (retry)");
            ExitCode::from(3)
        }
        CanaryDeployOutcome::RateLimited { retry_after_secs } => {
            eprintln!("canary deploy: rate limited; retry after {retry_after_secs}s");
            ExitCode::from(4)
        }
        CanaryDeployOutcome::QuorumNotMet { required, provided } => {
            eprintln!("canary deploy: quorum not met ({provided}/{required})");
            ExitCode::from(6)
        }
        CanaryDeployOutcome::RoleDenied => {
            eprintln!(
                "canary deploy: role denied (the submitted key lacks `canary-manage` in admin.pub)"
            );
            ExitCode::from(7)
        }
        CanaryDeployOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!(
                "canary deploy: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s); NTP-sync and retry"
            );
            ExitCode::from(5)
        }
        CanaryDeployOutcome::AgentIdMismatch => {
            eprintln!("canary deploy: agent_id mismatch");
            ExitCode::from(5)
        }
        CanaryDeployOutcome::UnknownOperation => {
            eprintln!("canary deploy: server rejected operation");
            ExitCode::from(5)
        }
        CanaryDeployOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!("canary deploy: server speaks protocol v{server_version}");
            ExitCode::from(5)
        }
        CanaryDeployOutcome::Transport => {
            eprintln!("canary deploy: unexpected server reply");
            ExitCode::from(5)
        }
    }
}

/// K6: map [`CanaryListOutcome`] to an exit code AND stream the
/// JSONL body to stdout on success. Summary line goes to stderr
/// (matches `fim report`) so `nn-admin canary list | jq` works.
fn exit_from_canary_list(outcome: CanaryListOutcome) -> ExitCode {
    match outcome {
        CanaryListOutcome::Success {
            entries_jsonl,
            entries_count,
            entries_truncated,
        } => {
            print!("{entries_jsonl}");
            if entries_truncated {
                eprintln!("canary list: {entries_count} entries (truncated)");
            } else {
                eprintln!("canary list: {entries_count} entries");
            }
            ExitCode::SUCCESS
        }
        CanaryListOutcome::InvalidSignature => {
            eprintln!("canary list: invalid signature");
            ExitCode::from(2)
        }
        CanaryListOutcome::NoPendingChallenge => {
            eprintln!("canary list: no pending challenge (retry)");
            ExitCode::from(3)
        }
        CanaryListOutcome::RateLimited { retry_after_secs } => {
            eprintln!("canary list: rate limited; retry after {retry_after_secs}s");
            ExitCode::from(4)
        }
        CanaryListOutcome::RoleDenied => {
            eprintln!("canary list: role denied (the submitted key lacks `canary-read`)");
            ExitCode::from(7)
        }
        CanaryListOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!("canary list: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s)");
            ExitCode::from(5)
        }
        CanaryListOutcome::AgentIdMismatch => {
            eprintln!("canary list: agent_id mismatch");
            ExitCode::from(5)
        }
        CanaryListOutcome::UnknownOperation => {
            eprintln!("canary list: server rejected operation");
            ExitCode::from(5)
        }
        CanaryListOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!("canary list: server speaks protocol v{server_version}");
            ExitCode::from(5)
        }
        CanaryListOutcome::Transport => {
            eprintln!("canary list: unexpected server reply");
            ExitCode::from(5)
        }
    }
}

/// K6: map [`CanaryBurnOutcome`] to an exit code. Adds a new
/// shared exit-code 9 for "canary id not found" — distinct from
/// the FIM family because the canary surface is the only one
/// where the operator-supplied id can validly be missing
/// server-side (deploys go via the server; burns reference an
/// id the operator typed).
fn exit_from_canary_burn(outcome: CanaryBurnOutcome) -> ExitCode {
    let tty = colour_on(std::io::stdout().is_terminal());
    match outcome {
        CanaryBurnOutcome::Success => {
            println!("{}", colorize("canary burn: success", "32", tty));
            ExitCode::SUCCESS
        }
        CanaryBurnOutcome::InvalidSignature => {
            eprintln!("canary burn: invalid signature");
            ExitCode::from(2)
        }
        CanaryBurnOutcome::NoPendingChallenge => {
            eprintln!("canary burn: no pending challenge (retry)");
            ExitCode::from(3)
        }
        CanaryBurnOutcome::RateLimited { retry_after_secs } => {
            eprintln!("canary burn: rate limited; retry after {retry_after_secs}s");
            ExitCode::from(4)
        }
        CanaryBurnOutcome::QuorumNotMet { required, provided } => {
            eprintln!("canary burn: quorum not met ({provided}/{required})");
            ExitCode::from(6)
        }
        CanaryBurnOutcome::RoleDenied => {
            eprintln!("canary burn: role denied (key lacks `canary-manage`)");
            ExitCode::from(7)
        }
        CanaryBurnOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!("canary burn: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s)");
            ExitCode::from(5)
        }
        CanaryBurnOutcome::AgentIdMismatch => {
            eprintln!("canary burn: agent_id mismatch");
            ExitCode::from(5)
        }
        CanaryBurnOutcome::UnknownOperation => {
            eprintln!("canary burn: server rejected operation");
            ExitCode::from(5)
        }
        CanaryBurnOutcome::NotFound => {
            eprintln!("canary burn: no canary with that id (check `nn-admin canary list`)");
            ExitCode::from(9)
        }
        CanaryBurnOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!("canary burn: server speaks protocol v{server_version}");
            ExitCode::from(5)
        }
        CanaryBurnOutcome::Transport => {
            eprintln!("canary burn: unexpected server reply");
            ExitCode::from(5)
        }
    }
}

/// K6: map [`CanaryRefreshOutcome`] to an exit code. Same shape
/// as [`exit_from_canary_burn`] (both ops are
/// `canary-manage`-role mutations keyed by canary_id).
fn exit_from_canary_refresh(outcome: CanaryRefreshOutcome) -> ExitCode {
    let tty = colour_on(std::io::stdout().is_terminal());
    match outcome {
        CanaryRefreshOutcome::Success => {
            println!("{}", colorize("canary refresh: success", "32", tty));
            ExitCode::SUCCESS
        }
        CanaryRefreshOutcome::InvalidSignature => {
            eprintln!("canary refresh: invalid signature");
            ExitCode::from(2)
        }
        CanaryRefreshOutcome::NoPendingChallenge => {
            eprintln!("canary refresh: no pending challenge (retry)");
            ExitCode::from(3)
        }
        CanaryRefreshOutcome::RateLimited { retry_after_secs } => {
            eprintln!("canary refresh: rate limited; retry after {retry_after_secs}s");
            ExitCode::from(4)
        }
        CanaryRefreshOutcome::QuorumNotMet { required, provided } => {
            eprintln!("canary refresh: quorum not met ({provided}/{required})");
            ExitCode::from(6)
        }
        CanaryRefreshOutcome::RoleDenied => {
            eprintln!("canary refresh: role denied (key lacks `canary-manage`)");
            ExitCode::from(7)
        }
        CanaryRefreshOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!("canary refresh: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s)");
            ExitCode::from(5)
        }
        CanaryRefreshOutcome::AgentIdMismatch => {
            eprintln!("canary refresh: agent_id mismatch");
            ExitCode::from(5)
        }
        CanaryRefreshOutcome::UnknownOperation => {
            eprintln!("canary refresh: server rejected operation");
            ExitCode::from(5)
        }
        CanaryRefreshOutcome::NotFound => {
            eprintln!("canary refresh: no canary with that id (check `nn-admin canary list`)");
            ExitCode::from(9)
        }
        CanaryRefreshOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!("canary refresh: server speaks protocol v{server_version}");
            ExitCode::from(5)
        }
        CanaryRefreshOutcome::Transport => {
            eprintln!("canary refresh: unexpected server reply");
            ExitCode::from(5)
        }
    }
}

/// Tappa 10 N7 — shared exit handler for net subcommands that
/// return JSONL bodies (flows / listeners / fingerprint). Stable
/// exit shape mirrors [`exit_from_fim_report`].
fn exit_from_net_jsonl(outcome: NetJsonlOutcome, op: &str) -> ExitCode {
    match outcome {
        NetJsonlOutcome::Success {
            entries_jsonl,
            entries_count,
            entries_truncated,
        } => {
            print!("{entries_jsonl}");
            if entries_truncated {
                eprintln!(
                    "{op}: {entries_count} entries (truncated; pass --since-unix <ts> to narrow)"
                );
            } else {
                eprintln!("{op}: {entries_count} entries");
            }
            ExitCode::SUCCESS
        }
        NetJsonlOutcome::InvalidSignature => {
            eprintln!("{op}: invalid signature");
            ExitCode::from(2)
        }
        NetJsonlOutcome::NoPendingChallenge => {
            eprintln!("{op}: no pending challenge (retry)");
            ExitCode::from(3)
        }
        NetJsonlOutcome::RateLimited { retry_after_secs } => {
            eprintln!("{op}: rate limited; retry after {retry_after_secs}s");
            ExitCode::from(4)
        }
        NetJsonlOutcome::RoleDenied => {
            eprintln!("{op}: role denied (the submitted key lacks `net-read`)");
            ExitCode::from(7)
        }
        NetJsonlOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!("{op}: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s)");
            ExitCode::from(5)
        }
        NetJsonlOutcome::AgentIdMismatch => {
            eprintln!("{op}: agent_id mismatch");
            ExitCode::from(5)
        }
        NetJsonlOutcome::UnknownOperation => {
            eprintln!("{op}: server rejected operation");
            ExitCode::from(5)
        }
        NetJsonlOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!("{op}: server speaks protocol v{server_version}");
            ExitCode::from(5)
        }
        NetJsonlOutcome::Transport => {
            eprintln!("{op}: unexpected server reply");
            ExitCode::from(5)
        }
    }
}

/// Tappa 9.0.b — exit handler for `nn-admin detections`. Reuses the
/// shared [`NetJsonlOutcome`] (the reply shape is identical to the
/// chain-style net reads), but prints detection-specific summary +
/// role-denied wording. JSONL records → stdout, summary → stderr.
fn exit_from_detections(outcome: NetJsonlOutcome) -> ExitCode {
    let op = "detections";
    match outcome {
        NetJsonlOutcome::Success {
            entries_jsonl,
            entries_count,
            entries_truncated,
        } => {
            print!("{entries_jsonl}");
            if entries_truncated {
                eprintln!(
                    "{op}: {entries_count} records \
                     (truncated to fit the wire frame; narrow with \
                     --limit / --since / --min-severity / a filter)"
                );
            } else {
                eprintln!("{op}: {entries_count} records");
            }
            ExitCode::SUCCESS
        }
        NetJsonlOutcome::InvalidSignature => {
            eprintln!("{op}: invalid signature");
            ExitCode::from(2)
        }
        NetJsonlOutcome::NoPendingChallenge => {
            eprintln!("{op}: no pending challenge (retry)");
            ExitCode::from(3)
        }
        NetJsonlOutcome::RateLimited { retry_after_secs } => {
            eprintln!("{op}: rate limited; retry after {retry_after_secs}s");
            ExitCode::from(4)
        }
        NetJsonlOutcome::RoleDenied => {
            eprintln!("{op}: role denied (the submitted key lacks `telemetry-read`)");
            ExitCode::from(7)
        }
        NetJsonlOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!("{op}: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s)");
            ExitCode::from(5)
        }
        NetJsonlOutcome::AgentIdMismatch => {
            eprintln!("{op}: agent_id mismatch");
            ExitCode::from(5)
        }
        NetJsonlOutcome::UnknownOperation => {
            eprintln!("{op}: server rejected operation");
            ExitCode::from(5)
        }
        NetJsonlOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!("{op}: server speaks protocol v{server_version}");
            ExitCode::from(5)
        }
        NetJsonlOutcome::Transport => {
            eprintln!("{op}: unexpected server reply");
            ExitCode::from(5)
        }
    }
}

/// Tappa 9.0.c — exit handler for `nn-admin detection-set-status`.
/// Success prints the id + new status; `NotFound` gets a precise hint.
/// `host-check`'s exit status: 3 when a check fails (lot 377: the agent
/// cannot run on this host as it is) — before any warning —, 2 with
/// warnings, 0 otherwise.
fn host_check_exit(fails: usize, warns: usize) -> u8 {
    if fails > 0 {
        3
    } else if warns > 0 {
        2
    } else {
        0
    }
}

fn exit_from_detection_set_status(outcome: DetectionSetStatusOutcome) -> ExitCode {
    let op = "detection-set-status";
    let tty = colour_on(std::io::stdout().is_terminal());
    match outcome {
        DetectionSetStatusOutcome::Success { id, new_status } => {
            println!(
                "{}",
                colorize(&format!("{op}: detection {id} → {new_status}"), "32", tty)
            );
            ExitCode::SUCCESS
        }
        DetectionSetStatusOutcome::InvalidSignature => {
            eprintln!("{op}: invalid signature");
            ExitCode::from(2)
        }
        DetectionSetStatusOutcome::NoPendingChallenge => {
            eprintln!("{op}: no pending challenge (retry)");
            ExitCode::from(3)
        }
        DetectionSetStatusOutcome::RateLimited { retry_after_secs } => {
            eprintln!("{op}: rate limited; retry after {retry_after_secs}s");
            ExitCode::from(4)
        }
        DetectionSetStatusOutcome::QuorumNotMet { required, provided } => {
            eprintln!("{op}: quorum not met ({provided}/{required})");
            ExitCode::from(6)
        }
        DetectionSetStatusOutcome::RoleDenied => {
            eprintln!("{op}: role denied (the submitted key lacks `triage`)");
            ExitCode::from(7)
        }
        DetectionSetStatusOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!("{op}: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s)");
            ExitCode::from(5)
        }
        DetectionSetStatusOutcome::AgentIdMismatch => {
            eprintln!("{op}: agent_id mismatch");
            ExitCode::from(5)
        }
        DetectionSetStatusOutcome::NotFound => {
            // The agent folds several non-auth rejections into this one
            // signal (UnknownOperation): an out-of-range id, AND a
            // server-side persistence failure (e.g. disk full / I/O
            // error appending the status-event chain). Word it so the
            // operator is NOT falsely told the detection is gone and
            // knows the change was NOT applied — check the store + the
            // agent log, then retry.
            eprintln!(
                "{op}: change not applied — no detection with that id (check `nn-admin detections`)"
            );
            ExitCode::from(9)
        }
        DetectionSetStatusOutcome::PersistFailed { id } => {
            // chain-persist-1: machine-distinguishable from NotFound —
            // the id exists and the request was authorised, but the
            // status-event chain append failed on the agent.
            eprintln!(
                "{op}: change NOT recorded for detection {id} — the agent could not append the \
                 status-event chain (disk full / I/O error?); see the agent log, then retry"
            );
            ExitCode::from(10)
        }
        DetectionSetStatusOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!("{op}: server speaks protocol v{server_version}");
            ExitCode::from(5)
        }
        DetectionSetStatusOutcome::Transport => {
            eprintln!("{op}: unexpected server reply");
            ExitCode::from(5)
        }
    }
}

/// Tappa 10 N7 — exit handler for `nn-admin net resolve`.
/// Single-record reply, distinct shape from the JSONL ops.
fn exit_from_net_resolve(outcome: NetResolveOutcome) -> ExitCode {
    match outcome {
        NetResolveOutcome::Success {
            qname,
            queried_at_unix_ts,
        } => {
            match qname {
                Some(name) => {
                    println!("{name}");
                    if let Some(ts) = queried_at_unix_ts {
                        eprintln!("net resolve: queried_at_unix_ts={ts}");
                    } else {
                        eprintln!("net resolve: queried_at_unix_ts=unknown");
                    }
                }
                None => {
                    eprintln!("net resolve: no retained flow to that address carries a hostname");
                }
            }
            ExitCode::SUCCESS
        }
        NetResolveOutcome::InvalidSignature => {
            eprintln!("net resolve: invalid signature");
            ExitCode::from(2)
        }
        NetResolveOutcome::NoPendingChallenge => {
            eprintln!("net resolve: no pending challenge (retry)");
            ExitCode::from(3)
        }
        NetResolveOutcome::RateLimited { retry_after_secs } => {
            eprintln!("net resolve: rate limited; retry after {retry_after_secs}s");
            ExitCode::from(4)
        }
        NetResolveOutcome::RoleDenied => {
            eprintln!("net resolve: role denied (key lacks `net-read`)");
            ExitCode::from(7)
        }
        NetResolveOutcome::TimestampSkew {
            server_ts,
            max_skew_secs,
        } => {
            eprintln!("net resolve: clock skew (server_ts={server_ts}, max ±{max_skew_secs}s)");
            ExitCode::from(5)
        }
        NetResolveOutcome::AgentIdMismatch => {
            eprintln!("net resolve: agent_id mismatch");
            ExitCode::from(5)
        }
        NetResolveOutcome::UnknownOperation => {
            eprintln!("net resolve: server rejected operation (not an IP address?)");
            ExitCode::from(5)
        }
        NetResolveOutcome::ProtocolVersionUnsupported { server_version } => {
            eprintln!("net resolve: server speaks protocol v{server_version}");
            ExitCode::from(5)
        }
        NetResolveOutcome::Transport => {
            eprintln!("net resolve: unexpected server reply");
            ExitCode::from(5)
        }
    }
}

#[cfg(test)]
mod roles_csv_tests {
    use super::parse_roles_csv;
    use nn_proto::admin_signed_payload::Role;

    /// Review `admin-cli-roles-1`: every keyword the agent accepts in
    /// admin.pub is grantable from the CLI, not just the legacy five.
    #[test]
    fn grants_every_agent_role_keyword() {
        let roles = parse_roles_csv("canary-manage, fim-manage,net-read,triage").unwrap();
        assert_eq!(
            roles,
            vec![
                Role::CanaryManage,
                Role::FimManage,
                Role::NetRead,
                Role::Triage
            ]
        );
        assert_eq!(
            parse_roles_csv("unlock,audit-read").unwrap(),
            vec![Role::Unlock, Role::AuditRead]
        );
        assert_eq!(parse_roles_csv("all").unwrap(), vec![Role::All]);
    }

    #[test]
    fn rejects_unknown_empty_and_dedupes() {
        assert!(parse_roles_csv("canary-admin").is_err());
        assert!(parse_roles_csv(" , ").is_err());
        assert!(parse_roles_csv("").is_err());
        assert_eq!(
            parse_roles_csv("unlock,unlock").unwrap(),
            vec![Role::Unlock]
        );
    }

    /// External audit AUT-013: an empty entry is refused, as the agent
    /// refuses it in admin.pub, with the agent's words; it was skipped.
    #[test]
    fn rejects_an_empty_entry_like_the_agent() {
        for list in [
            "unlock,,audit-read",
            "unlock,",
            ",unlock",
            "unlock, ,audit-read",
        ] {
            let e = parse_roles_csv(list).expect_err(list).to_string();
            assert!(
                e.contains("role list has empty entry (leading/trailing/double comma)"),
                "{list}: {e}"
            );
            let agent =
                nn_proto::admin_quorum::parse_role_list(&list.replace(' ', "")).expect_err(list);
            assert!(e.ends_with(&agent), "{list}: {e} / {agent}");
        }
        assert_eq!(
            parse_roles_csv(" unlock , audit-read ").unwrap(),
            vec![Role::Unlock, Role::AuditRead],
            "spaces around an entry are trimmed"
        );
    }
}

/// Lot 377 (named): a failed check (the agent cannot run on this host)
/// is exit 3 whatever the warnings; warnings alone 2; none 0.
#[cfg(test)]
mod host_check_exit_tests {
    #[test]
    fn host_check_exits_3_on_a_failure_before_its_warnings() {
        use super::host_check_exit;
        assert_eq!(host_check_exit(0, 0), 0);
        assert_eq!(host_check_exit(0, 4), 2);
        assert_eq!(host_check_exit(1, 0), 3);
        assert_eq!(host_check_exit(1, 4), 3);
    }
}

/// External audit AUT-007: the quorum help says what the agent checks —
/// one signer holds the role, the co-signer may be any installed key.
#[cfg(test)]
mod quorum_help_tests {
    use super::Cli;
    use clap::CommandFactory;

    fn long_help(path: &[&str]) -> String {
        let mut cmd = Cli::command();
        let mut sub = &mut cmd;
        for name in path {
            sub = sub.find_subcommand_mut(name).expect(name);
        }
        let text = sub.render_long_help().to_string();
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn co_signer_help_matches_the_quorum_rule() {
        let add = long_help(&["rotate-keys", "add"]);
        assert!(!add.contains("also `rotate-keys` role"), "{add}");
        assert!(
            !add.contains("(must carry the `rotate-keys` role)"),
            "{add}"
        );
        assert!(
            add.contains("any key installed in admin.pub, whatever its roles"),
            "{add}"
        );
        let rotate = long_help(&["rotate-keys"]);
        assert!(
            rotate.contains("at least one of them carrying the `rotate-keys` role"),
            "{rotate}"
        );
        let shutdown = long_help(&["shutdown"]);
        assert!(
            !shutdown.contains("each with the `shutdown` role"),
            "{shutdown}"
        );
        assert!(
            shutdown.contains("at least one of them with the `shutdown` role"),
            "{shutdown}"
        );
    }
}

#[cfg(test)]
mod flow_sock_line_tests {
    use super::{
        capability_lines, combat_evidence_line, degradation_lines, deny_fail_open_line,
        encrypted_flow_lines, exploit_guard_line, flow_sock_line, manifest_status_json,
        manifest_status_lines, open_flow_lines, response_mode_line, summary_lines,
        telemetry_withheld, trust_line, withheld_line,
    };
    use crate::admin_cli::StatusOutcome;

    /// Lab PR 223: the exec quarantine's line and JSON object.
    #[test]
    fn the_exec_quarantine_line() {
        let mut o = outcome(None, None, None);
        assert!(super::execq_line(&o, false).contains("predates the guard"));
        assert_eq!(super::execq_json(&o), "null");
        o.execq_state = Some("off".into());
        assert_eq!(super::execq_line(&o, false), "exec quarantine   : off");
        o.execq_state = Some("enforce".into());
        o.execq_held_total = Some(3);
        o.execq_killed_total = Some(1);
        o.execq_quarantined_total = Some(1);
        let l = super::execq_line(&o, false);
        assert!(
            l.contains("enforce — held 3") && l.contains("killed 1 (1 quarantined)"),
            "{l}"
        );
        assert!(l.contains("quarantined), default policy 0, known"), "{l}");
        let j: serde_json::Value = serde_json::from_str(&super::execq_json(&o)).unwrap();
        assert_eq!(j["state"], "enforce");
        assert_eq!(j["held"], 3);
        assert!(j["resumed"].is_null());
    }

    /// Lab PR 226: the exec policy's line and JSON object.
    #[test]
    fn the_exec_policy_line() {
        let mut o = outcome(None, None, None);
        assert!(super::execpol_line(&o, false).contains("predates the policy"));
        assert_eq!(super::execpol_json(&o), "null");
        o.execpol_state = Some("off".into());
        assert_eq!(super::execpol_line(&o, false), "exec policy       : off");
        o.execpol_state = Some("enforce".into());
        o.execpol_denied_total = Some(2);
        o.execpol_quarantine_inactive_total = Some(4);
        let l = super::execpol_line(&o, false);
        assert!(
            l.contains("enforce — denied 2") && l.contains("(4 inactive)"),
            "{l}"
        );
        let j: serde_json::Value = serde_json::from_str(&super::execpol_json(&o)).unwrap();
        assert_eq!(j["state"], "enforce");
        assert_eq!(j["denied"], 2);
        assert!(j["map_denied"].is_null());
    }

    fn outcome(
        pending: Option<u64>,
        capacity: Option<u64>,
        forgotten: Option<u64>,
    ) -> StatusOutcome {
        StatusOutcome {
            posture: nn_model::posture_types::PostureKind::Observing,
            network_isolation_engaged: false,
            last_admin_action_secs_ago: None,
            ringbuf_drops_total: None,
            ringbuf_drops: Vec::new(),
            combat_stage: None,
            combat_locked: None,
            ringbuf_rejected_total: None,
            ringbuf_rejected: Vec::new(),
            netflow_rows_skipped_total: None,
            netflow_pending_evicted_total: None,
            net_inactive_rules: None,
            flow_sock_pending: pending,
            flow_sock_capacity: capacity,
            flow_sock_forgotten_min: forgotten,
            detect_only: None,
            detect_only_source: None,
            combat_evidence_unrecorded: None,
            combat_evidence_pending: None,
            combat_evidence_dropped: None,
            net_dot_rows_total: None,
            net_dot_rows_resolver: None,
            net_quic_rows_total: None,
            deny_fail_open_total: None,
            deny_fail_open: Vec::new(),
            network_isolation_v4: None,
            network_isolation_v6: None,
            trust_level: None,
            trust_reasons: Vec::new(),
            degradations: None,
            capability_manifest: None,
            exploit_guard: None,
            cow_guard: None,
            execq_state: None,
            execq_held_total: None,
            execq_resumed_total: None,
            execq_killed_total: None,
            execq_quarantined_total: None,
            execq_defaulted_total: None,
            execq_known_identity_total: None,
            execq_known_hash_total: None,
            execq_not_held_total: None,
            execq_scanner_deaths_total: None,
            net_connect_verdicts_total: None,
            net_flow_snapshots_total: None,
            net_flow_snapshots_deferred_total: None,
            net_connect_denied_total: None,
            ransomware_decisive_total: None,
            ransomware_signals_total: None,
            ransomware_trusted_total: None,
            ransomware_samplings_total: None,
            defense_tamper_total: None,
            defense_tamper_sanctioned_total: None,
            defense_tools_watched: None,
            execpol_state: None,
            execpol_denied_total: None,
            execpol_would_deny_total: None,
            execpol_quarantine_total: None,
            execpol_quarantine_inactive_total: None,
            execpol_env_denied_total: None,
            execpol_env_recorded_total: None,
            execpol_map_denied_total: None,
            execpol_map_recorded_total: None,
            execpol_env_unread_total: None,
            execpol_lost_total: None,
            execpol_env_truncated_total: None,
            execpol_env_changed_total: None,
            execpol_lost_open_total: None,
            open_sensor_per_call_total: None,
            program_copy_compared_total: None,
            program_copy_skipped_total: None,
            kernel_state_held_back: None,
            runtime_clones: None,
            advisories: None,
            role_marks: None,
            kernel_read_refused: None,
            execq_script_refused_total: None,
            event_bus: None,
            event_bus_decision: None,
            response_dispatch: None,
            export: None,
            profile: None,
            records_today: None,
            telemetry_signed: true,
        }
    }

    /// Lot 369: the runtimes' sealed clones are in the status — a line once
    /// one was seen (none from an older agent, none before any), and the
    /// JSON object (`null` from an older agent).
    #[test]
    fn the_runtime_clones_are_in_the_status() {
        let mut o = outcome(None, None, None);
        assert!(super::runtime_clones_line(&o, false).is_none());
        assert_eq!(super::runtime_clones_json(&o), "null");
        o.runtime_clones = Some(nn_proto::admin_protocol::RuntimeClones::default());
        assert!(super::runtime_clones_line(&o, false).is_none(), "none seen");
        o.runtime_clones = Some(nn_proto::admin_protocol::RuntimeClones {
            compared: 6,
            kept: 6,
            unverified: 0,
            not_read: 1,
            ..Default::default()
        });
        let l = super::runtime_clones_line(&o, false).unwrap();
        assert!(l.contains("6 sealed memfds kept"), "{l}");
        assert!(l.contains("1 not read in time"), "{l}");
        assert_eq!(
            super::runtime_clones_json(&o),
            "{\"compared\":6,\"kept\":6,\"unverified\":0,\"not_read\":1,\"through\":0,\"gone\":0,\
             \"no_runtime\":0,\"lost\":0}"
        );
        // lot 381: a copy gone before the read, or under no runtime, is
        // counted and said — the line shows even with nothing compared
        o.runtime_clones = Some(nn_proto::admin_protocol::RuntimeClones {
            gone: 1,
            ..Default::default()
        });
        let l = super::runtime_clones_line(&o, false).unwrap();
        assert!(
            l.contains("1 not compared (gone before the read, kept unverified)"),
            "{l}"
        );
        // the review of #588 (F4): a copy of which nothing was kept is said
        // apart, judged fileless — the line shows for it alone too
        o.runtime_clones = Some(nn_proto::admin_protocol::RuntimeClones {
            lost: 1,
            ..Default::default()
        });
        let l = super::runtime_clones_line(&o, false).unwrap();
        assert!(
            l.contains("0 not compared (gone before the read, kept unverified), 1 not compared (gone, replaced or unreadable: judged fileless)"),
            "{l}"
        );
        o.runtime_clones = Some(nn_proto::admin_protocol::RuntimeClones {
            compared: 300,
            kept: 300,
            through: 2,
            no_runtime: 1,
            ..Default::default()
        });
        let l = super::runtime_clones_line(&o, false).unwrap();
        assert!(
            l.contains("of 300 compared (2 through a process still running the copy)"),
            "{l}"
        );
        assert!(l.contains("1 no runtime's copy (judged fileless)"), "{l}");
    }

    /// The review of #565 (F2): the kernel-state round's findings its quota
    /// held back are in the status — a line with the total and each kind
    /// when some were, none when none were (or from an older agent), and
    /// the JSON object of the counts (`null` from an older agent).
    #[test]
    fn the_kernel_state_quota_s_held_back_findings_are_in_the_status() {
        let mut o = outcome(None, None, None);
        assert!(super::kernel_state_held_back_line(&o, false).is_none());
        assert_eq!(super::kernel_state_held_back_json(&o), "null");
        o.kernel_state_held_back = Some(vec![]);
        assert!(super::kernel_state_held_back_line(&o, false).is_none());
        assert_eq!(super::kernel_state_held_back_json(&o), "{}");
        o.kernel_state_held_back = Some(vec![
            ("bpf_unseen".to_string(), 12_000),
            ("bpf_baseline".to_string(), 3),
        ]);
        let l = super::kernel_state_held_back_line(&o, false).unwrap();
        assert!(l.contains("12003 findings held back"), "{l}");
        assert!(l.contains("bpf_unseen 12000, bpf_baseline 3"), "{l}");
        assert!(l.contains("sole_trace_summary"), "{l}");
        let j: serde_json::Value =
            serde_json::from_str(&super::kernel_state_held_back_json(&o)).unwrap();
        assert_eq!(j["bpf_unseen"], 12_000);
        assert_eq!(j["bpf_baseline"], 3);
    }

    /// Lot 2.2 (the review of #644, F3, F4, F8): the role marks' line —
    /// the preloaded libraries and the census's foreign programs counted,
    /// the kernel-read classes named; nothing from an older agent.
    #[test]
    fn status_shows_the_role_marks_the_preloads_and_the_census() {
        let mut o = outcome(None, None, None);
        assert_eq!(super::role_marks_line(&o), None);
        o.role_marks = Some(nn_proto::admin_protocol::RoleMarks {
            marked: 2,
            unmarked_refused: 0,
            preloaded: 1,
            cgroup_bpf_foreign: Some(3),
        });
        o.kernel_read_refused = Some(vec!["physical-memory".into(), "perf".into()]);
        let l = super::role_marks_line(&o).unwrap();
        assert!(
            l.starts_with("role marks        : 2 main images marked, 0 role"),
            "{l}"
        );
        assert!(l.contains("1 preloaded librar(ies)"), "{l}");
        assert!(l.contains("cgroups: 3;"), "{l}");
        assert!(
            l.ends_with("kernel-read refused: physical-memory, perf"),
            "{l}"
        );
        o.role_marks = o.role_marks.map(|m| nn_proto::admin_protocol::RoleMarks {
            cgroup_bpf_foreign: None,
            ..m
        });
        o.kernel_read_refused = Some(vec![]);
        let l = super::role_marks_line(&o).unwrap();
        assert!(l.contains("cgroups: no census yet;"), "{l}");
        assert!(l.ends_with("kernel-read refused: off"), "{l}");
    }

    /// Lot 379 (the review of #586, P2-1): the advisories — signed findings
    /// that degrade no sensor (the admin key left on the host of a default
    /// install) — are listed apart, with their row: `sensors` stays OK. On
    /// the PR's head the agent sent them as degradations: `sensors:
    /// DEGRADED` on every default install.
    #[test]
    fn status_lists_the_advisories_apart_and_sensors_stay_ok() {
        let mut o = outcome(None, None, None);
        o.degradations = Some(vec![]);
        o.ringbuf_drops_total = Some(0);
        o.advisories = Some(vec![
            "integrity: admin_key_on_host — signed t (audit row 7) — an advisory, not a \
             degradation: shown while found: /root/northnarrow-admin.key"
                .to_string(),
        ]);
        let l = summary_lines(&o, false);
        assert!(
            l.contains(&"sensors           : OK — no degradation, no event lost".to_string()),
            "{l:?}"
        );
        assert!(
            l.contains(
                &"advisories        : 1 — signed, no sensor degraded; listed below".to_string()
            ),
            "{l:?}"
        );
        let a = super::advisory_lines(&o);
        assert_eq!(a.len(), 2, "{a:?}");
        assert!(
            a[0].starts_with("advisories        : 1 (each signed"),
            "{a:?}"
        );
        assert!(
            a[1].starts_with("  - integrity: admin_key_on_host"),
            "{a:?}"
        );
        assert!(a[1].contains("(audit row 7)"), "{a:?}");
        assert_eq!(degradation_lines(&o), ["degradations      : none"]);
        // none, or an agent that predates them: no line
        for none in [Some(vec![]), None] {
            o.advisories = none;
            assert!(super::advisory_lines(&o).is_empty());
            assert!(
                !summary_lines(&o, false)
                    .iter()
                    .any(|l| l.starts_with("advisories"))
            );
        }
    }

    /// Lot 379 (the review of #586, P2-1): an overlay the start refused and
    /// the round signed again is one line naming both rows; the hint
    /// acknowledges through the newer, so one acknowledgement covers both.
    #[test]
    fn the_acknowledgement_hint_names_the_newest_row_a_line_names() {
        let mut o = outcome(None, None, None);
        o.degradations = Some(vec![
            "integrity: unauthorized_overlay — signed t (audit row 20) — held while found: \
             x (/etc/northnarrow/x.local): no signature file — the integrity round signs the \
             same file as config_overlay (audit row 25)"
                .to_string(),
        ]);
        let d = degradation_lines(&o);
        assert!(
            d.last()
                .unwrap()
                .contains("nn-admin integrity acknowledge --through 25 --key"),
            "{d:?}"
        );
    }

    /// Lot 384 (pre-alpha Phase 3c, F3c-1): past the 16 findings listed,
    /// the line that counts the others names the newest of them, and the
    /// hint acknowledges through it — also when only counted rows are left
    /// (on main: no row, so no command), and through an advisory's row when
    /// that is the newest held. An agent older than the lot names no row for
    /// the counted ones: the command all the same.
    #[test]
    fn the_acknowledgement_hint_names_the_newest_row_counted_past_the_cap() {
        let hint = |d: &[String]| d.last().unwrap().clone();
        let mut o = outcome(None, None, None);
        o.degradations = Some(vec![
            "integrity: witness_row — signed t (audit row 15) — held until acknowledged \
             (`nn-admin integrity acknowledge --through <row>`): role_vacated"
                .to_string(),
            "integrity: … and 2 more held integrity row(s) in the signed audit log, the \
             newest (audit row 17)"
                .to_string(),
        ]);
        let d = degradation_lines(&o);
        assert!(
            hint(&d).contains("nn-admin integrity acknowledge --through 17 --key"),
            "{d:?}"
        );
        // only the counted rows left (the listed ones acknowledged)
        o.degradations = Some(vec![
            "integrity: … and 2 more held integrity row(s) in the signed audit log, the \
             newest (audit row 17)"
                .to_string(),
        ]);
        let d = degradation_lines(&o);
        assert_eq!(d.len(), 3, "{d:?}");
        assert!(
            hint(&d).contains("nn-admin integrity acknowledge --through 17 --key"),
            "{d:?}"
        );
        // an advisory counted after them: one acknowledgement covers all
        o.advisories = Some(vec![
            "integrity: … and 1 more advisory row(s) in the signed audit log, the newest \
             (audit row 18)"
                .to_string(),
            "net_drain: a reader said (audit row 999)".to_string(),
        ]);
        assert!(
            hint(&degradation_lines(&o)).contains("--through 18 --key"),
            "{:?}",
            degradation_lines(&o)
        );
        // a degradation of another source beside an advisory: no command
        // (only a held integrity line asks for one)
        o.degradations = Some(vec!["net_drain: a reader said (audit row 999)".to_string()]);
        assert_eq!(
            degradation_lines(&o).len(),
            2,
            "{:?}",
            degradation_lines(&o)
        );
        // an advisory alone: no degradation, no command
        o.degradations = Some(Vec::new());
        assert_eq!(degradation_lines(&o), ["degradations      : none"]);
        // an agent older than lot 384: the counted line names no row
        o.advisories = None;
        o.degradations = Some(vec![
            "integrity: … and 2 more held integrity row(s) (in the signed audit log)".to_string(),
        ]);
        let d = degradation_lines(&o);
        assert!(
            hint(&d).contains(
                "nn-admin integrity acknowledge --through <the audit log's newest row: this \
                 agent does not name it> --key"
            ),
            "{d:?}"
        );
    }

    /// Named (lot 341, alpha 2/4): `status` starts with a human summary —
    /// the posture and the profile, the sensors' health, today's records by
    /// severity and what would have run — and without `--key` withholds
    /// all but the posture.
    #[test]
    fn status_starts_with_a_human_summary() {
        let mut o = outcome(None, None, None);
        o.detect_only = Some(true);
        o.detect_only_source = Some("profile alpha (install manifest)".to_string());
        o.profile = Some("alpha (install manifest)".to_string());
        o.degradations = Some(vec![]);
        o.ringbuf_drops_total = Some(0);
        o.records_today = Some(nn_proto::admin_protocol::RecordsToday {
            day: "2026-11-13".to_string(),
            since: "2026-11-13T09:30:00Z".to_string(),
            by_severity: vec![("High".to_string(), 2), ("Low".to_string(), 7)],
            would_have: vec![("KillProcessTree".to_string(), 2)],
            unverified: vec![],
        });
        let l = summary_lines(&o, false);
        assert!(l[0].starts_with("── summary"), "{l:?}");
        assert!(
            l[1].starts_with("posture           : Observing, OBSERVE-ONLY — profile alpha (install manifest): nothing is killed"),
            "{l:?}"
        );
        assert_eq!(
            l[2],
            "sensors           : OK — no degradation, no event lost"
        );
        assert!(
            l[3].starts_with("records today     : 9 (2 High, 7 Low) — UTC day 2026-11-13, counted since 2026-11-13T09:30:00Z"),
            "{l:?}"
        );
        assert_eq!(l[4], "would have        : KillProcessTree x2");
        assert!(l[5].starts_with("────"), "{l:?}");
        // lot M18 (the review of #676, F1): the records that could not
        // verify their environment, said apart from the ones read clean
        if let Some(r) = o.records_today.as_mut() {
            r.unverified = vec![("environment".to_string(), 3)];
        }
        let l = summary_lines(&o, false);
        assert!(
            l[5].starts_with(
                "unverified        : 3 environment — records whose rule could not verify it (R011"
            ),
            "{l:?}"
        );
        assert!(l[6].starts_with("────"), "{l:?}");
        if let Some(r) = o.records_today.as_mut() {
            r.unverified = vec![];
        }
        // degraded: the count, and the events lost
        o.degradations = Some(vec!["module_load: x".to_string()]);
        o.ringbuf_drops_total = Some(4);
        assert_eq!(
            summary_lines(&o, false)[2],
            "sensors           : DEGRADED — 1 degradation(s), listed below, 4 event(s) lost since the start"
        );
        // no degradation, events lost: degraded too
        o.degradations = Some(vec![]);
        assert_eq!(
            summary_lines(&o, false)[2],
            "sensors           : DEGRADED — 4 event(s) lost since the start"
        );
        // enforcing, nothing today
        o.detect_only = Some(false);
        o.detect_only_source = None;
        o.profile = Some("enforcing (signed profile.local)".to_string());
        o.records_today = Some(nn_proto::admin_protocol::RecordsToday::default());
        let l = summary_lines(&o, false);
        assert_eq!(
            l[1],
            "posture           : Observing, ENFORCING — profile enforcing (signed profile.local)"
        );
        assert!(l[3].starts_with("records today     : 0 (none)"), "{l:?}");
        assert_eq!(l[4], "would have        : none");
        // detect-only by the flag, not the profile
        o.detect_only = Some(true);
        o.detect_only_source = Some("--detect-only".to_string());
        assert!(
            summary_lines(&o, false)[1]
                .contains("OBSERVE-ONLY (--detect-only) — no response action runs"),
            "{:?}",
            summary_lines(&o, false)
        );
        // the unsigned reply: the posture only
        let mut public = outcome(None, None, None);
        public.telemetry_signed = false;
        let l = summary_lines(&public, false);
        assert_eq!(l[1], "posture           : Observing");
        assert!(l[2].contains("withheld") && l[2].contains("--key"), "{l:?}");
    }

    /// Lab PR 215: `status` reports the operations the deny hooks let
    /// through undecided, per hook, and says when the agent counts none.
    #[test]
    fn status_reports_the_deny_fail_opens() {
        let mut o = outcome(None, None, None);
        assert!(
            deny_fail_open_line(&o, false).contains("not counted"),
            "{}",
            deny_fail_open_line(&o, false)
        );
        o.deny_fail_open_total = Some(0);
        assert_eq!(deny_fail_open_line(&o, false), "deny fail-open    : 0");
        o.deny_fail_open_total = Some(3);
        o.deny_fail_open = vec![("file_open".to_string(), 2), ("bpf".to_string(), 1)];
        let l = deny_fail_open_line(&o, false);
        assert!(
            l.starts_with("deny fail-open    : 3 (file_open 2, bpf 1) — operations a deny hook")
                && l.contains("deny_fail_open entries"),
            "{l}"
        );
        // the unsigned reply of an agent older than lab PR 213 fills it in
        o.telemetry_signed = false;
        assert!(!telemetry_withheld(&o));
    }

    /// External audit ASK-009 (lab PR 213): an unsigned reply of this agent
    /// carries no telemetry — said as withheld, with the command that reads
    /// it, not as "agent predates the counter". A signed reply, or an older
    /// agent's unsigned one that still fills the counters, is printed as
    /// before.
    #[test]
    fn an_unsigned_reply_says_the_telemetry_is_withheld() {
        let mut o = outcome(None, None, None);
        o.telemetry_signed = false;
        assert!(telemetry_withheld(&o));
        let l = withheld_line("telemetry         ", "ring drops", "status");
        assert!(
            l.starts_with("telemetry         : withheld from the unsigned status (ring drops)")
                && l.contains("`nn-admin status --key <key>`")
                && l.contains("`audit-read` or `telemetry-read`"),
            "{l}"
        );
        // signed: printed as the agent sent it, even with fields unset
        o.telemetry_signed = true;
        assert!(!telemetry_withheld(&o));
        // an agent older than lab PR 213 answers the unsigned status in full
        o.telemetry_signed = false;
        o.ringbuf_drops_total = Some(0);
        assert!(!telemetry_withheld(&o));
    }

    /// External audit NET-017 (lab PR 207): `net status` says what the DoT
    /// and QUIC rows mean, splits the resolver's DoT from the others', and
    /// says DoH is not counted.
    #[test]
    fn net_status_reports_the_encrypted_flows() {
        let mut o = outcome(None, None, None);
        let l = encrypted_flow_lines(&o);
        assert_eq!(l.len(), 3);
        assert!(l[0].starts_with("DNS over TLS rows (TCP/853)           : (agent predates"));
        assert!(l[1].contains("(agent predates the counter)"));
        assert!(l[2].starts_with("DNS over HTTPS") && l[2].contains("not counted"));
        o.net_dot_rows_total = Some(12);
        o.net_dot_rows_resolver = Some(10);
        o.net_quic_rows_total = Some(40);
        let l = encrypted_flow_lines(&o);
        assert!(
            l[0].contains(": 12 since boot — 10 by the local resolver")
                && l[0].contains("2 by other processes")
                && l[0].contains("no DNS rule reads"),
            "{}",
            l[0]
        );
        assert!(l[1].contains(": 40 since boot — HTTP/3"), "{}", l[1]);
        o.net_dot_rows_total = Some(0);
        o.net_quic_rows_total = Some(0);
        let l = encrypted_flow_lines(&o);
        assert!(l[0].ends_with(": 0 since boot") && l[1].ends_with(": 0 since boot"));
        // A resolver count above the total (never sent) does not underflow.
        o.net_dot_rows_total = Some(1);
        o.net_dot_rows_resolver = Some(5);
        assert!(encrypted_flow_lines(&o)[0].contains("1 by the local resolver"));
    }

    /// Lab PR 224 (CM-02): `net status` reports the verdicts given while a
    /// flow was open, the open-flow snapshots (the deferred ones said), and
    /// the kernel connect deny as off unless the agent sends its count.
    #[test]
    fn net_status_reports_the_open_flow_counters() {
        let mut o = outcome(None, None, None);
        let l = open_flow_lines(&o);
        assert_eq!(l.len(), 3);
        assert!(l[0].ends_with("(agent predates the counter)"), "{}", l[0]);
        assert!(
            l[2].contains(": off (`--net-connect-deny` not set"),
            "{}",
            l[2]
        );
        o.net_connect_verdicts_total = Some(3);
        o.net_flow_snapshots_total = Some(14);
        o.net_flow_snapshots_deferred_total = Some(2);
        o.net_connect_denied_total = Some(1);
        let l = open_flow_lines(&o);
        assert!(
            l[0].starts_with("verdicts at connect (flow open)       : 3 since boot"),
            "{}",
            l[0]
        );
        assert!(
            l[1].contains(": 14 since boot (2 deferred to a later tick"),
            "{}",
            l[1]
        );
        assert!(
            l[2].contains(": 1 since boot (socket_connect deny"),
            "{}",
            l[2]
        );
        o.net_flow_snapshots_deferred_total = Some(0);
        assert!(open_flow_lines(&o)[1].ends_with(": 14 since boot"));
    }

    /// Lab PR 164: occupancy, and the forgotten sockets once beyond capacity.
    #[test]
    fn net_status_reports_the_kernel_socket_map() {
        let l = flow_sock_line(&outcome(Some(6_553), Some(65_536), Some(0)));
        assert!(
            l.contains("6553 sockets without their close yet, of 65536 (9 %)"),
            "{l}"
        );
        assert!(!l.contains("forgotten"));
        let l = flow_sock_line(&outcome(Some(70_000), Some(65_536), Some(4_464)));
        assert!(
            l.contains("(100 %)") && l.contains("at least 4464 forgotten"),
            "{l}"
        );
        let l = flow_sock_line(&outcome(None, None, None));
        assert!(l.contains("unknown"), "{l}");
    }

    /// External audit CMB-018 (lab PR 193): `nn-admin status` tells an
    /// enforcing agent from a detect-only one and names the source.
    #[test]
    fn status_shows_the_response_mode_and_its_source() {
        let mut o = outcome(None, None, None);
        o.detect_only = Some(true);
        o.detect_only_source = Some("NN_DETECT_ONLY=1".to_string());
        let l = response_mode_line(&o, false);
        assert!(
            l.contains("DETECT-ONLY (NN_DETECT_ONLY=1)") && l.contains("no response action"),
            "{l}"
        );
        o.detect_only = Some(false);
        o.detect_only_source = None;
        assert!(response_mode_line(&o, false).ends_with(": enforcing"));
        o.detect_only = None;
        assert!(response_mode_line(&o, false).contains("not reported"));
    }

    /// External audit CMB-027 (lab PR 193): what the signed audit log lacks.
    #[test]
    fn status_shows_the_unrecorded_combat_transitions() {
        let mut o = outcome(None, None, None);
        assert!(combat_evidence_line(&o, false).contains("not reported"));
        o.combat_evidence_unrecorded = Some(0);
        o.combat_evidence_pending = Some(0);
        o.combat_evidence_dropped = Some(0);
        assert!(combat_evidence_line(&o, false).contains("complete"));
        o.combat_evidence_unrecorded = Some(3);
        o.combat_evidence_pending = Some(1);
        let l = combat_evidence_line(&o, false);
        assert!(
            l.contains("3 stage transition(s)")
                && l.contains("1 queued for a late write, 0 dropped"),
            "{l}"
        );
    }

    /// Lab PR 218: `status --key` says the trust level with its meaning and
    /// reasons, and lists every degradation; an unsigned reply withholds
    /// both.
    #[test]
    fn status_shows_the_trust_level_and_the_degradations() {
        let mut o = outcome(None, None, None);
        assert!(trust_line(&o, false).contains("not reported"));
        assert!(degradation_lines(&o)[0].contains("not reported"));
        o.trust_level = Some(3);
        assert_eq!(
            trust_line(&o, false),
            "trust level       : L3 (enforcing and verified)"
        );
        o.trust_level = Some(0);
        o.trust_reasons = vec!["`bpf` is not in the active LSM list (capability,apparmor)".into()];
        let l = trust_line(&o, false);
        assert!(
            l.contains("L0 (no enforcement)") && l.contains("apparmor"),
            "{l}"
        );
        o.degradations = Some(Vec::new());
        assert_eq!(degradation_lines(&o), ["degradations      : none"]);
        o.degradations = Some(vec![
            "exec_sensor: on sys_enter_execve".to_string(),
            "net_drain: netflow log not persisted\n".to_string(),
        ]);
        let d = degradation_lines(&o);
        assert_eq!(d.len(), 3);
        // lot 379: a held integrity finding can be an earlier run's, so the
        // count no longer says "this run"
        assert_eq!(d[0], "degradations      : 2 (each signed in the audit log)");
        assert!(!d[2].contains('\n'), "escaped: {d:?}");
        // lot 379: held integrity findings add the acknowledgement's line,
        // naming the newest row an `integrity:` line holds — never a row
        // another degradation's text happens to name
        o.degradations = Some(vec![
            "integrity: chain_truncated (detections) — signed t (audit row 5) — held until \
             acknowledged: cut"
                .to_string(),
            "net_drain: a reader said (audit row 999)".to_string(),
            "integrity: unauthorized_overlay — signed t (audit row 7) — held while found: x"
                .to_string(),
        ]);
        let d = degradation_lines(&o);
        assert_eq!(d.len(), 5, "{d:?}");
        assert!(
            d[4].contains("nn-admin integrity acknowledge --through 7 --key"),
            "{d:?}"
        );
        o.degradations = Some(vec!["net_drain: a reader said (audit row 999)".to_string()]);
        assert_eq!(degradation_lines(&o).len(), 2, "no held finding, no line");
        // withheld only when every telemetry field is
        let mut unsigned = outcome(None, None, None);
        unsigned.telemetry_signed = false;
        assert!(telemetry_withheld(&unsigned));
        unsigned.trust_level = Some(2);
        assert!(!telemetry_withheld(&unsigned));
    }

    /// Lab PR 218: `nn-admin capabilities` prints the signed row, the level,
    /// the deny side, each sensor, the host hardening warnings and the
    /// degradations.
    #[test]
    fn capabilities_prints_the_signed_manifest() {
        let v: serde_json::Value = serde_json::json!({
            "entry_hash": "abcd",
            "manifest": {
                "manifest_version": 1, "agent_version": "0.0.1", "kernel": "6.8.0",
                "btf": true, "btf_offsets_resolved": 41, "btf_offsets_drifted": 0,
                "btf_offsets_absent": [],
                "active_lsms": "lockdown,capability,landlock,yama,apparmor",
                "bpf_lsm": "absent",
                "deny_hooks": {"expected": 18, "attached": 18, "missing": [], "observe_missing": []},
                "deny_self_test": "not_denied", "bpf_guard": "enforce",
                "sensors": [{"sensor": "exec", "attach": "lsm:bprm_check_security"}],
                "host_hardening": [
                    {"id": "lockdown", "status": "warn", "value": "[none]"},
                    {"id": "bpffs", "status": "ok", "value": "1"}
                ],
                "detect_only": false,
                "degradations": ["bpf_lsm: anti-tamper: no enforcement"],
                "trust_level": 0,
                "trust_reasons": ["deny self-test: the signal was delivered"]
            }
        });
        let lines = capability_lines(&v);
        let text = lines.join("\n");
        for want in [
            "signed row        : abcd",
            "trust level       : L0",
            "  - deny self-test: the signal was delivered",
            "(bpf absent)",
            "deny hooks        : 18 of 18 attached; self-test not_denied; BPF guard enforce",
            "sensor            : exec",
            "host hardening    : lockdown WARN ([none])",
            "degradations      : 1",
        ] {
            assert!(text.contains(want), "missing `{want}` in:\n{text}");
        }
        assert!(!text.contains("bpffs"), "only the warnings: {text}");
        assert!(
            text.contains("contract          : (none: an agent older than the sensor contract)"),
            "{text}"
        );
        // lot 280b: no kernel_code (an older agent's manifest), no line
        assert!(!text.contains("kernel code"), "{text}");
    }

    /// Lot 280b (named): the manifest's kernel code — the taint mask and
    /// its letters, the livepatches — on a line of its own.
    #[test]
    fn capabilities_print_the_kernel_code() {
        let line = |k: serde_json::Value| {
            capability_lines(&serde_json::json!({ "manifest": { "kernel_code": k } }))
                .into_iter()
                .find(|l| l.starts_with("kernel code"))
                .unwrap_or_default()
        };
        assert_eq!(
            line(serde_json::json!({"tainted": 12288, "taint": "OE", "livepatches": ["lp_cve"]})),
            "kernel code       : tainted 12288 (OE); livepatches: lp_cve"
        );
        assert_eq!(
            line(serde_json::json!({"tainted": 0, "taint": ""})),
            "kernel code       : not tainted; livepatches: none"
        );
        assert_eq!(
            line(serde_json::json!({"tainted": null, "taint": "/proc/sys/kernel/tainted: gone"})),
            "kernel code       : taint not read (/proc/sys/kernel/tainted: gone); livepatches: none"
        );
    }

    /// R13 (lab PR 271): the manifest of a boot without `bpf` in its LSM
    /// list, after a change — its revision, sources, classes, fallbacks and
    /// what is missing in `capabilities`; the summary in `status --key` and
    /// `status --json`.
    #[test]
    fn capabilities_and_status_print_the_contract_and_the_revision() {
        let manifest = serde_json::json!({
            "manifest_version": 2, "agent_version": "0.0.1", "kernel": "6.8.0",
            "btf": true, "btf_offsets_resolved": 41, "btf_offsets_drifted": 0,
            "btf_offsets_absent": [], "active_lsms": "capability,apparmor",
            "bpf_lsm": "absent",
            "deny_hooks": {"expected": 19, "attached": 19, "missing": [], "observe_missing": []},
            "deny_self_test": "not_denied", "bpf_guard": "enforce",
            "sensors": [], "host_hardening": [], "detect_only": false,
            "degradations": [], "trust_level": 0, "trust_reasons": [],
            "contract_version": 1,
            "sources": [
                {"source": "fs_protect", "classes": ["tamper"], "attach": "lsm: 19 of 19 deny hooks",
                 "on": "primary", "state": "attached_not_invoked",
                 "why": ["bpf is not in the active LSM list (capability,apparmor)"],
                 "terms": {}},
                {"source": "exec_check", "classes": ["process"],
                 "attach": "tracepoint:syscalls/sys_enter_execve (user memory)",
                 "on": "fallback", "state": "ok", "probe": "seen", "evidence": "probe", "terms": {}}
            ],
            "classes": [
                {"class": "tamper", "queue": "P0", "queue_capacity": 1024,
                 "when_full": "wait 50 ms, then drop", "decision_budget_ms": 100,
                 "sources": ["fs_protect"], "sync_verdict": "kernel deny on LSM task_kill",
                 "on_failure": "fail_open", "loss_counters": [1, 2, 3, 4, 5],
                 "state": "attached_not_invoked"},
                {"class": "health", "queue": "P0", "queue_capacity": 1024,
                 "when_full": "wait 50 ms, then drop", "decision_budget_ms": 100,
                 "sources": [], "sync_verdict": "none", "loss_counters": []}
            ],
            "fallbacks": ["exec_check: tracepoint:syscalls/sys_enter_execve (user memory)"],
            "missing": ["fs_protect: attached, not invoked (lsm: 19 of 19 deny hooks)"],
            "content": ["netflow-blocklist (/x.v1): unavailable"],
            "telemetry_probe": "every 60 s", "settled": true,
            "revision": 2, "hash": "0123456789abcdef0123", "previous_hash": "fedc",
            "contract_hash": "c0ffee", "changes": 3,
            "change": ["source dns_query: telemetry probe seen → gap"]
        });
        let v = serde_json::json!({"entry_hash": "abcdef0123456789ff", "manifest": manifest});
        let text = capability_lines(&v).join("\n");
        for want in [
            "signed row        : abcdef0123456789ff (audit chain, op capability_manifest_change)",
            "revision          : 2 — hash 0123456789abcdef0123, the one before fedc, 3 change(s) in its row; telemetry probe every 60 s",
            "  - changed: source dns_query: telemetry probe seen → gap",
            "contract          : version 1, hash c0ffee",
            "source            : fs_protect     attached not invoked   lsm: 19 of 19 deny hooks",
            "  - bpf is not in the active LSM list (capability,apparmor)",
            "exec_check     ok                     tracepoint:syscalls/sys_enter_execve (user memory) [probe seen] [rests on: probe]",
            "class             : tamper — P0 1024 events (wait 50 ms, then drop), decision within 100 ms; sources fs_protect (attached not invoked); sync verdict kernel deny on LSM task_kill; failure fail-open; losses counted at stages 1, 2, 3, 4, 5",
            "class             : health — P0 1024 events (wait 50 ms, then drop), decision within 100 ms; no source; sync verdict none; failure -; losses counted at stages -",
            "fallback          : exec_check: tracepoint:syscalls/sys_enter_execve (user memory)",
            "missing           : fs_protect: attached, not invoked (lsm: 19 of 19 deny hooks)",
            "content           : netflow-blocklist (/x.v1): unavailable",
        ] {
            assert!(text.contains(want), "missing `{want}` in:\n{text}");
        }
        let mut o = outcome(None, None, None);
        assert!(manifest_status_lines(&o, false)[0].contains("not reported"));
        assert_eq!(manifest_status_json(&o), "null");
        o.capability_manifest = Some(v.to_string());
        let l = manifest_status_lines(&o, false);
        assert_eq!(
            l,
            [
                "capabilities      : revision 2 (hash 0123456789abcdef, signed row abcdef0123456789) — 1 of 2 sources ok, 1 on a fallback, 1 missing, partial, not known or not invoked; nn-admin capabilities --key lists them",
                "  - fallback: exec_check: tracepoint:syscalls/sys_enter_execve (user memory)",
                "  - missing: fs_protect: attached, not invoked (lsm: 19 of 19 deny hooks)",
                "  - changed in revision 2: source dns_query: telemetry probe seen → gap",
            ]
        );
        let j: serde_json::Value = serde_json::from_str(&manifest_status_json(&o)).unwrap();
        assert_eq!(j["revision"], 2);
        assert_eq!(j["entry_hash"], "abcdef0123456789ff");
        assert_eq!(
            j["missing"][0],
            "fs_protect: attached, not invoked (lsm: 19 of 19 deny hooks)"
        );
        let mut pending = v.clone();
        pending["manifest"]["settled"] = false.into();
        pending["entry_hash"] = serde_json::Value::Null;
        o.capability_manifest = Some(pending.to_string());
        let l = manifest_status_lines(&o, false);
        assert!(
            l[0].contains("telemetry probe pending, signed row none: no audit log"),
            "{l:?}"
        );
        // a change not signed yet (at most one row a minute)
        let mut pending = v.clone();
        pending["manifest"]["unsigned_changes"] = 2.into();
        o.capability_manifest = Some(pending.to_string());
        let l = manifest_status_lines(&o, false);
        assert!(
            l[0].contains("hash 0123456789abcdef, 2 change(s) not signed yet, signed row"),
            "{l:?}"
        );
        assert!(
            l.last().unwrap().starts_with("  - changed since: "),
            "{l:?}"
        );
        let j: serde_json::Value = serde_json::from_str(&manifest_status_json(&o)).unwrap();
        assert_eq!(
            (j["unsigned_changes"].as_u64(), j["contract_hash"].as_str()),
            (Some(2), Some("c0ffee"))
        );
        let text = capability_lines(&pending).join("\n");
        assert!(
            text.contains(", 3 change(s) in its row, 2 change(s) since, signed within a minute;"),
            "{text}"
        );
        let mut old = v.clone();
        old["manifest"].as_object_mut().unwrap().remove("sources");
        o.capability_manifest = Some(old.to_string());
        assert!(manifest_status_lines(&o, false)[0].contains("older than the sensor contract"));
        assert_eq!(manifest_status_json(&o), "null");
        o.capability_manifest = Some("{".to_string());
        assert!(manifest_status_lines(&o, false)[0].contains("not JSON"));
    }

    /// Lab PR 219: the exploit guard's line, a full task map said loudly.
    #[test]
    fn status_shows_the_exploit_guard() {
        let mut o = outcome(None, None, None);
        assert!(exploit_guard_line(&o, false).contains("predates"));
        o.exploit_guard = Some(nn_proto::admin_protocol::ExploitGuardStatus {
            mode: "strict detect".to_string(),
            checked_total: 12,
            skipped_privileged_total: 30,
            anomalies_total: 1,
            kills_total: 0,
            untracked_total: 0,
            use_checks_total: 0,
            denied_total: 0,
        });
        let l = exploit_guard_line(&o, false);
        assert!(
            l.contains("strict detect (experimental)") && l.contains("12 calls judged"),
            "{l}"
        );
        assert!(l.contains("1 anomalies") && !l.contains("untracked"), "{l}");
        if let Some(g) = o.exploit_guard.as_mut() {
            g.untracked_total = 5;
            g.mode = "unavailable: cred.uid not resolved".to_string();
        }
        let l = exploit_guard_line(&o, false);
        assert!(
            l.contains("5 task(s) untracked") && l.contains("unavailable"),
            "{l}"
        );
        if let Some(g) = o.exploit_guard.as_mut() {
            g.mode = "lite enforce".to_string();
            g.untracked_total = 0;
            g.use_checks_total = 40;
            g.denied_total = 1;
        }
        let l = exploit_guard_line(&o, false);
        assert!(
            l.contains("lite enforce") && l.contains("40 privilege uses judged, 1 refused"),
            "{l}"
        );
        assert!(!l.contains("lost") && !l.contains("untracked"), "{l}");
        // lite's map evicts rather than refuses: its records are lost
        if let Some(g) = o.exploit_guard.as_mut() {
            g.untracked_total = 3;
        }
        let l = exploit_guard_line(&o, false);
        assert!(
            l.contains("3 task record(s) lost") && l.contains("degraded evidence"),
            "{l}"
        );
        assert!(!l.contains("untracked"), "{l}");
        if let Some(g) = o.exploit_guard.as_mut() {
            g.untracked_total = 0;
        }
        // an unsigned reply withholds it with the rest of the telemetry
        let mut u = outcome(None, None, None);
        u.telemetry_signed = false;
        assert!(telemetry_withheld(&u));
        u.exploit_guard = o.exploit_guard.clone();
        assert!(!telemetry_withheld(&u));
    }
}

/// Lab PR 222: the guard's `status --key` lines and `--since`.
#[cfg(test)]
mod cow_guard_line_tests {
    use super::{cow_guard_lines, parse_since};
    use nn_proto::admin_protocol::{CowGuardStatus, CowScopeStatus};

    #[test]
    fn the_guard_is_shown_with_its_scopes_skips_and_latencies() {
        assert_eq!(
            cow_guard_lines(None),
            vec!["copy on write     : (agent predates the guard)".to_string()]
        );
        let off = CowGuardStatus {
            state: "off".into(),
            flags_source: String::new(),
            auto_restore: false,
            scopes: vec![],
            counters: vec![],
        };
        assert_eq!(
            cow_guard_lines(Some(&off)),
            vec!["copy on write     : off".to_string()]
        );
        let on = CowGuardStatus {
            state: "running".into(),
            flags_source: "proc_syscall".into(),
            auto_restore: true,
            scopes: vec![CowScopeStatus {
                path: "/srv/nn-cow-test".into(),
                mark: "dirs".into(),
                journal: "/srv/nn-cow-test/.northnarrow-cow".into(),
                copy_method: "copy".into(),
                marks: 4,
                budget_bytes: 1 << 30,
                used_bytes: 409_600,
                entries: 50,
                objects: 50,
            }],
            counters: vec![
                ("copies_plain".into(), 50),
                ("copied_bytes".into(), 409_600),
                ("skipped_over_cap".into(), 1),
                ("skipped_deadline".into(), 0),
                ("answer_copy_count".into(), 50),
                ("answer_copy_us_total".into(), 5000),
                ("answer_copy_us_max".into(), 300),
                ("restored_files".into(), 50),
            ],
        };
        let lines = cow_guard_lines(Some(&on)).join("\n");
        assert!(lines.contains("copy on write     : running"), "{lines}");
        assert!(lines.contains("proc_syscall; auto-restore on"), "{lines}");
        assert!(
            lines.contains("scope /srv/nn-cow-test (mark=dirs, 4 mark(s), copy)"),
            "{lines}"
        );
        assert!(lines.contains("not protected   : over_cap 1"), "{lines}");
        assert!(
            !lines.contains("deadline"),
            "zero counters are not listed: {lines}"
        );
        assert!(
            lines.contains("copy path avg 100 µs max 300 µs (50)"),
            "{lines}"
        );
        assert!(lines.contains("50 files restored"), "{lines}");
    }

    #[test]
    fn since_takes_seconds_or_rfc3339() {
        assert_eq!(parse_since("1760000000"), Some(1_760_000_000));
        assert_eq!(parse_since("2026-10-20T14:00:00Z"), Some(1_792_504_800));
        assert_eq!(parse_since("yesterday"), None);
    }
}

#[cfg(test)]
mod grant_warning_tests {
    /// Lot 273d: the grant's warning is the status's `host_dropins` lines.
    #[test]
    fn the_grant_warns_with_the_host_dropin_degradations() {
        let d = vec![
            "host_dropins: /etc/systemd/system/system.slice.d/99-x.conf sets MemoryMax=4K"
                .to_string(),
            "dns_sensor: IPv6 resolvers not observed".to_string(),
        ];
        assert_eq!(
            super::harmful_dropin_lines(&d),
            vec!["/etc/systemd/system/system.slice.d/99-x.conf sets MemoryMax=4K"]
        );
        assert!(super::harmful_dropin_lines(&[]).is_empty());
    }
}

/// Lot 354 (pre-alpha, the operator's help): every command and every option
/// of nn-admin says what it is, and nn-admin's colours obey `NO_COLOR`.
#[cfg(test)]
mod help_text_tests {
    use super::{colorize, colour_on_with, command};
    use std::ffi::OsStr;

    /// `(path, what is missing)` for every command and argument under `cmd`.
    fn missing_help(cmd: &clap::Command, path: &str, out: &mut Vec<String>) {
        if !path.is_empty() && cmd.get_about().is_none() && cmd.get_long_about().is_none() {
            out.push(format!("{path}: no about"));
        }
        for arg in cmd.get_arguments() {
            let id = arg.get_id().as_str();
            if matches!(id, "help" | "version") {
                continue;
            }
            if arg.get_help().is_none() && arg.get_long_help().is_none() {
                out.push(format!("{path} {id}: no help"));
            }
        }
        for sub in cmd.get_subcommands() {
            let name = sub.get_name();
            if name == "help" {
                continue;
            }
            missing_help(sub, format!("{path} {name}").trim(), out);
        }
    }

    #[test]
    fn every_option_and_command_has_help() {
        let mut missing = Vec::new();
        missing_help(&command(), "", &mut missing);
        assert!(
            missing.is_empty(),
            "nn-admin options or commands without help:\n  {}",
            missing.join("\n  ")
        );
        // the shared help reaches an option that declared none
        let mut cmd = command();
        let status = cmd.find_subcommand_mut("status").expect("status");
        let socket = status
            .get_arguments()
            .find(|a| a.get_id() == "socket")
            .expect("--socket");
        assert_eq!(
            socket.get_help().map(ToString::to_string).as_deref(),
            Some("Path of the agent's admin socket")
        );
    }

    #[test]
    fn colour_obeys_no_color_and_a_terminal() {
        assert!(colour_on_with(true, None));
        assert!(colour_on_with(true, Some(OsStr::new(""))));
        assert!(!colour_on_with(true, Some(OsStr::new("1"))));
        assert!(!colour_on_with(true, Some(OsStr::new("yes"))));
        assert!(!colour_on_with(false, None));
        // the colour only decorates: the text is the message either way
        assert_eq!(colorize("unlock: success", "32", false), "unlock: success");
        assert!(colorize("unlock: success", "32", true).contains("unlock: success"));
    }

    /// Every colour decision goes through `colour_on`: no other
    /// `is_terminal()` call in nn-admin's sources decides a colour.
    #[test]
    fn colour_decisions_go_through_colour_on() {
        for (name, text) in [
            ("cli.rs", include_str!("cli.rs")),
            ("admin_cli.rs", include_str!("admin_cli.rs")),
        ] {
            for (n, line) in text.lines().enumerate() {
                let needle = concat!("()", ".is_terminal()");
                if line.contains(needle) && !line.trim_start().starts_with("//") {
                    assert!(
                        line.contains("colour_on(std::io::std"),
                        "{name}:{}: a colour decided without colour_on (NO_COLOR): {line}",
                        n + 1
                    );
                }
            }
        }
    }
}

/// Lot 365: a permission the host refused is told from an agent that cannot
/// be reached, wherever in the chain the refusal sits.
#[cfg(test)]
mod permission_tests {
    use super::{EXIT_PERMISSION_DENIED, exit_from_request_error, permission_denied};
    use anyhow::Context as _;
    use std::process::ExitCode;

    fn io(errno: i32, context: &str) -> anyhow::Error {
        Err::<(), _>(std::io::Error::from_raw_os_error(errno))
            .context(context.to_string())
            .unwrap_err()
    }

    #[test]
    fn a_refused_socket_key_or_agent_id_is_a_permission_error() {
        for (errno, what) in [
            (libc::EACCES, "connecting to /run/northnarrow/admin.sock"),
            (libc::EPERM, "connecting to /run/northnarrow/admin.sock"),
            (
                libc::EACCES,
                "reading private key /root/northnarrow-admin.key",
            ),
            (libc::EACCES, "reading /etc/northnarrow/agent_id"),
        ] {
            let e = io(errno, what);
            let said = permission_denied(&e).expect("a permission error");
            assert!(said.starts_with(&format!("{what}: ")), "{said}");
            // wrapped again on the way up (unlock's context): said as the
            // step that met it, without the wrapper's guess
            let e = e.context("the signed unlock got no reply");
            assert_eq!(permission_denied(&e).as_deref(), Some(said.as_str()));
            assert_eq!(
                exit_from_request_error("status", &e),
                ExitCode::from(EXIT_PERMISSION_DENIED)
            );
        }
    }

    #[test]
    fn an_agent_that_cannot_be_reached_stays_exit_5() {
        for errno in [
            libc::ENOENT,
            libc::ECONNREFUSED,
            libc::ETIMEDOUT,
            libc::EPIPE,
        ] {
            let e = io(errno, "connecting to /run/northnarrow/admin.sock");
            assert!(permission_denied(&e).is_none(), "{e:#}");
            assert_eq!(exit_from_request_error("status", &e), ExitCode::from(5));
        }
        let e = anyhow::anyhow!("decode_frame: truncated");
        assert_eq!(exit_from_request_error("status", &e), ExitCode::from(5));
    }

    /// 17 means one thing in every table: neither a general code (0 to 10,
    /// 141) nor an alert of `heartbeat watch` (10 to 16, and lot 387's 18)
    /// or `export verify` (xtask/tests/operator_docs.rs holds NN_ADMIN.md's
    /// table to it).
    #[test]
    fn exit_17_is_free_in_every_table() {
        assert_eq!(EXIT_PERMISSION_DENIED, 17);
        // the alerts: 10 to 16, then 18 — `heartbeat watch`'s help, and
        // every alert's own code (`export verify` uses 2, 11 and 13)
        assert!(include_str!("cli.rs").contains("15 stopped, 16 degraded, 18 not back)"));
        for code in nn_evidence::heartbeat::ALERT_EXIT_CODES {
            assert_ne!(code, i32::from(EXIT_PERMISSION_DENIED));
        }
    }
}

/// Lot 385 (the external tester's F9b-1): `audit verify` as the guides give
/// it (the commands of every guide are checked against nn-admin's help in
/// `xtask/tests/documented_commands.rs`).
#[cfg(test)]
mod audit_verify_source_tests {
    use super::{Cli, audit_verify_source_in};
    use clap::Parser as _;

    /// `audit verify` without `--from` reads the agent's audit log; a
    /// missing one is said, never verified as an empty chain.
    #[test]
    fn audit_verify_defaults_to_the_audit_log_which_must_exist() {
        let cli = Cli::try_parse_from(["nn-admin", "audit", "verify"]).expect("parses");
        assert!(format!("{cli:?}").contains("from: None"), "{cli:?}");
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("audit.log");
        let e = audit_verify_source_in(None, &log).unwrap_err().to_string();
        assert!(e.contains("no audit log at") && e.contains("--from"), "{e}");
        std::fs::write(&log, b"").unwrap();
        assert_eq!(audit_verify_source_in(None, &log).unwrap(), log);
        // a file given keeps its contract (a missing one is an empty chain)
        let given = dir.path().join("export.jsonl");
        assert_eq!(
            audit_verify_source_in(Some(given.clone()), &log).unwrap(),
            given
        );
    }
}

/// The fix round of #654 (D6, decision 2): `window-run` renews its window
/// half a step (30 s at most) before each deadline, in steps of the signed
/// span, up to 600 s from the opening; it stops renewing once the agent
/// refuses; it says once that the window is over.
#[test]
fn window_run_renews_in_steps_up_to_the_cap_and_says_when_it_is_over() {
    use std::time::{Duration, Instant};
    let t0 = Instant::now();
    let s = Duration::from_secs;
    let mut r = WindowRenewal::new(t0, 120);
    assert!(!r.due(t0) && !r.due(t0 + s(89)));
    assert!(r.due(t0 + s(90)) && r.due(t0 + s(119)));
    assert!(!r.due(t0 + s(120)), "past the deadline: too late");
    r.renewed(t0 + s(95));
    assert!(!r.due(t0 + s(184)) && r.due(t0 + s(185)));
    // up to the cap, never past it
    for at in [190, 290, 390, 490] {
        r.renewed(t0 + s(at));
    }
    assert_eq!(r.cap_secs(), 600);
    assert!(!r.due(t0 + s(590)), "the cap: no renewal past it");
    assert!(!r.expired_now(t0 + s(599)));
    assert!(r.expired_now(t0 + s(600)));
    assert!(!r.expired_now(t0 + s(601)), "said once");
    // a refusal stops the renewals
    let mut r = WindowRenewal::new(t0, 60);
    assert!(r.due(t0 + s(30)));
    r.refused();
    assert!(!r.due(t0 + s(31)));
    assert!(r.expired_now(t0 + s(60)));
    // the waits: at most 5 s, at least 50 ms, up to the next renewal point
    let r = WindowRenewal::new(t0, 120);
    assert_eq!(r.wait_for(t0), s(5));
    assert_eq!(r.wait_for(t0 + s(89)), s(1));
    assert!(r.wait_for(t0 + s(95)) >= Duration::from_millis(50));
    // a short step: half of it ahead
    let r = WindowRenewal::new(t0, 10);
    assert!(!r.due(t0 + s(4)) && r.due(t0 + s(5)));
}

/// Lot 2.3b: the window verbs parse as documented — `window-run` needs its
/// command after `--`, `installer-window` exactly one of `--script` and
/// `--for-package`, the member verbs a window's number — and the host-wide
/// grant no longer takes 2.3a's hidden `--tree` (its path is `window-run`'s).
#[cfg(test)]
mod window_verb_tests {
    use super::{Cli, Cmd};
    use clap::Parser as _;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("nn-admin").chain(args.iter().copied()))
    }

    #[test]
    fn the_window_verbs_parse_as_documented() {
        let cli = parse(&[
            "window-run",
            "--key",
            "/k",
            "--accept-foreign",
            &"ab".repeat(32),
            "--",
            "/usr/bin/apt-get",
            "-y",
            "upgrade",
        ])
        .expect("parses");
        match cli.cmd {
            Cmd::WindowRun {
                command,
                interactive,
                accept_foreign,
                ..
            } => {
                assert_eq!(command, ["/usr/bin/apt-get", "-y", "upgrade"]);
                assert!(!interactive);
                assert_eq!(accept_foreign.len(), 1);
            }
            other => panic!("{other:?}"),
        }
        assert!(parse(&["window-run", "--key", "/k"]).is_err(), "no command");
        assert!(
            parse(&["installer-window", "--key", "/k"]).is_err(),
            "neither root"
        );
        assert!(
            parse(&[
                "installer-window",
                "--key",
                "/k",
                "--script",
                "/s",
                "--for-package"
            ])
            .is_err(),
            "both roots"
        );
        assert!(parse(&["installer-window", "--key", "/k", "--for-package"]).is_ok());
        assert!(parse(&["window-stop", "--restart", "--generation", "3"]).is_ok());
        assert!(parse(&["window-lease", "--link", "/x", "--generation", "3"]).is_ok());
        assert!(parse(&["window-lease"]).is_err(), "no link");
        // lot 2.4d (the review of #677, F1)
        assert!(parse(&["window-pending", "--sha256", "ab", "--generation", "3"]).is_ok());
        assert!(parse(&["window-pending"]).is_err(), "no digest");
        assert!(
            parse(&[
                "window-successor",
                "--agent",
                "/a",
                "--watchdog",
                "/w",
                "--generation",
                "3"
            ])
            .is_ok()
        );
        assert!(
            parse(&["window-successor", "--agent", "/a"]).is_err(),
            "both successors"
        );
        assert!(
            parse(&["trusted-installer-grant", "--key", "/k", "--tree"]).is_err(),
            "the hidden --tree is gone"
        );
    }

    #[test]
    fn a_digest_to_accept_is_64_hex_characters() {
        assert_eq!(
            crate::admin_cli::parse_sha256(&"0f".repeat(32)).unwrap(),
            [0x0f; 32]
        );
        assert!(crate::admin_cli::parse_sha256("0f").is_err());
        assert!(crate::admin_cli::parse_sha256(&"zz".repeat(32)).is_err());
    }
}
