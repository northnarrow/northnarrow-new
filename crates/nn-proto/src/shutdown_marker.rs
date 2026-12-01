//! The shutdown-authorisation marker (Tappa 8 A7, design §10.3) and its
//! verification by the watchdog (external audit WDG-001, EVD-021,
//! TST-003).
//!
//! When an admin quorum authorises a shutdown, the agent writes
//! `/run/northnarrow/agent.shutdown_authorised` and exits; the watchdog,
//! woken by the agent's pidfd, reads it to tell an authorised exit (stand
//! down, no respawn) from a death (respawn). The marker used to carry an
//! opaque hash and a deadline, and the watchdog checked only their shape:
//! any root process could write one and switch the agent off for good.
//!
//! The marker now carries what the admins signed — the payload's
//! canonical CBOR and the signatures — and [`verify`] checks it the way
//! the agent did, against `admin.pub`, whose private keys are not on the
//! host. A marker is honoured only when it is:
//!
//! - a shutdown for this install (`agent_id`), signed by
//!   [`SHUTDOWN_QUORUM`] distinct admin keys, one carrying `shutdown`,
//!   with no more than [`admin_quorum::MAX_SUBMITTED_SIGNATURES`]
//!   signatures (external audit AUT-005; the agent refuses more);
//! - recent: signed no later than [`MAX_SKEW_SECS`] ahead of the
//!   watchdog's clock, and acted on within the skew plus the requested
//!   grace (at most [`MAX_GRACE_SECS`]) after it was signed;
//! - signed while the agent that died was running (its start time);
//! - written by the agent that died (`agent_pid`);
//! - not honoured before: the watchdog keeps the nonces it honoured
//!   ([`honoured_line`], [`was_honoured`]).
//!
//! Anything else is a forgery or a replay: the watchdog respawns the agent
//! and reports it.
//!
//! Lot 2.3b (the controlled stop, the design's "Trusted-installer window
//! per process tree", section 2): a member of a window per process tree
//! stands both roles down through the agent. The agent then writes, as the
//! marker, the window's own signed grant — what the operator signed to
//! open it, `OperationCode::TrustedInstallerTreeGrant`, one key carrying
//! `trusted-installer` ([`STAND_DOWN_QUORUM`]) — and the watchdog honours
//! it like a shutdown's, within the span the grant signed (its
//! `window_secs`; the fix round of #654: a renewal's, the latest, once
//! renewed — never past [`MAX_STAND_DOWN_SECS`]) after it was signed. A
//! window's grant is honoured once (its nonce, as a shutdown's).

use alloc::{format, string::String, vec::Vec};
use core::fmt;

use serde::{Deserialize, Serialize};

use crate::admin_quorum::{self, AdminKey, QuorumDecision};
use crate::wire::admin_signed_payload::{
    OperationCode, OperationExtra, Role, SignedPayload, SignedPayloadError, decode_cbor,
    encode_cbor, signing_digest,
};

/// Where the agent leaves the marker (`RuntimeDirectory=northnarrow`,
/// mode 0700: root only).
pub const MARKER_PATH: &str = "/run/northnarrow/agent.shutdown_authorised";

/// Where the watchdog records the markers it refused, one JSON line each
/// ([`RejectedRecord`]), for the agent's signed audit chain at its next
/// start.
pub const REJECTED_PATH: &str = "/run/northnarrow/agent.shutdown_rejected";

/// The watchdog's record of the authorisations it honoured
/// ([`honoured_line`]).
pub const HONOURED_PATH: &str = "/run/northnarrow/watchdog.honoured";

/// Marker format written by this version of the agent.
pub const MARKER_VERSION: u32 = 2;

/// Distinct admin keys a shutdown needs (design §3.3, 2-of-N).
pub const SHUTDOWN_QUORUM: u8 = 2;

/// The agent accepts a signed payload within ±60 s of its clock
/// (`MAX_TIMESTAMP_SKEW_SECS`, design §6.4 layer 2).
pub const MAX_SKEW_SECS: u64 = 60;

/// Longest grace the watchdog grants between the signature and the
/// agent's exit, whatever the request asked for: the agent exits right
/// after it replies.
pub const MAX_GRACE_SECS: u64 = 300;

/// Lot 2.3b: distinct admin keys a controlled stop's stand-down needs —
/// the window's grant's, 1-of-N carrying `trusted-installer`.
pub const STAND_DOWN_QUORUM: u8 = 1;
/// Lot 2.3b: the longest a window's grant stands the roles down after it
/// was signed (the window's ceiling, 600 s): its signed span, clamped.
pub const MAX_STAND_DOWN_SECS: u64 = 600;

/// Lot 2.5: what a window's controlled stop asks of the watchdog
/// ([`StandDown`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandDownVerb {
    /// Both roles stand down (an uninstall, an operator's stop): the
    /// watchdog exits, as for a marker without a stand-down.
    Stop,
    /// The agent alone stands down (an upgrade): the watchdog keeps
    /// watching. It lets the agent's vacated role be taken by the start the
    /// window makes, and starts the agent again itself when none has come
    /// back by the end of the span the grant signed, or when the window
    /// with this generation is no longer in force in the kernel.
    Upgrade,
}

impl StandDownVerb {
    /// The verb's name, as the records print it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Upgrade => "upgrade",
        }
    }
}

/// Lot 2.5: the stand-down a window's controlled stop writes beside the
/// window's signed grant: the verb, and the window's generation (the
/// kernel's number for that grant this boot), which the watchdog follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandDown {
    pub verb: StandDownVerb,
    pub generation: u64,
}

/// What the agent leaves for the watchdog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShutdownMarker {
    /// [`MARKER_VERSION`].
    pub version: u32,
    /// Hex of the signed payload's canonical CBOR.
    pub payload: String,
    /// Hex of each 64-byte signature, as submitted.
    pub signatures: Vec<String>,
    /// The pid of the agent that verified the request and is exiting.
    pub agent_pid: u32,
    /// Lot 2.5: a window's stand-down (only beside a window's grant);
    /// absent, a window's grant stands both roles down, as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stand_down: Option<StandDown>,
}

impl ShutdownMarker {
    pub fn new(
        payload: &SignedPayload,
        signatures: &[[u8; 64]],
        agent_pid: u32,
    ) -> Result<Self, SignedPayloadError> {
        Ok(Self {
            version: MARKER_VERSION,
            payload: hex::encode(encode_cbor(payload)?),
            signatures: signatures.iter().map(hex::encode).collect(),
            agent_pid,
            stand_down: None,
        })
    }

    /// Lot 2.5: the marker with a window's stand-down (`verb`, the window's
    /// `generation`).
    #[must_use]
    pub fn with_stand_down(mut self, verb: StandDownVerb, generation: u64) -> Self {
        self.stand_down = Some(StandDown { verb, generation });
        self
    }

    /// The marker as the single JSON line the agent writes.
    pub fn to_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Parse the marker file's content.
    pub fn parse(raw: &str) -> Result<Self, Rejection> {
        serde_json::from_str(raw.trim())
            .map_err(|e| Rejection::Malformed(format!("not a v{MARKER_VERSION} marker: {e}")))
    }
}

/// What the watchdog knows about the agent that died.
#[derive(Debug, Clone)]
pub struct Expectation<'a> {
    /// `admin.pub`.
    pub keys: &'a [AdminKey],
    /// `/etc/northnarrow/agent_id`.
    pub agent_id: [u8; 16],
    /// The pid the watchdog saw exit.
    pub agent_pid: u32,
    /// When that process started (unix seconds), when known.
    pub agent_started: Option<u64>,
    /// The watchdog's clock (unix seconds).
    pub now: u64,
}

/// A verified authorisation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorised {
    pub nonce: [u8; 32],
    pub ts: u64,
    pub grace_secs: u64,
    /// Indices into the key set of the keys that signed.
    pub signers: Vec<usize>,
    /// Lot 2.5: a window's stand-down, as the marker named it (only beside
    /// a window's grant; [`verify`] refuses one beside a shutdown).
    pub stand_down: Option<StandDown>,
}

impl Authorised {
    /// Lot 2.5: the end of what the signature allows (unix seconds): the
    /// signed time plus the span it signed (a shutdown's grace, a window's
    /// span), never more. A stand-down never lasts past it.
    pub const fn signed_until(&self) -> u64 {
        self.ts.saturating_add(self.grace_secs)
    }

    /// Lot 2.5: the watchdog keeps watching (an upgrade's stand-down).
    pub fn keeps_watching(&self) -> bool {
        matches!(
            self.stand_down,
            Some(StandDown {
                verb: StandDownVerb::Upgrade,
                ..
            })
        )
    }
}

/// Why a marker was not honoured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    Malformed(String),
    UnsupportedVersion(u32),
    NotAShutdown,
    OtherAgent,
    WrongPid {
        marker: u32,
        died: u32,
    },
    SignedBeforeAgentStarted {
        ts: u64,
        started: u64,
    },
    FromTheFuture {
        ts: u64,
        now: u64,
    },
    Expired {
        ts: u64,
        now: u64,
        grace_secs: u64,
    },
    Quorum(QuorumDecision),
    /// External audit AUT-005: this many signatures, more than
    /// [`admin_quorum::MAX_SUBMITTED_SIGNATURES`]; none was checked.
    TooManySignatures(usize),
    Replayed,
    /// Lot 2.5: a stand-down beside a payload that is no window's grant (a
    /// shutdown stands both roles down, always).
    StandDownWithoutWindow,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rejection::Malformed(m) => write!(f, "malformed marker: {m}"),
            Rejection::UnsupportedVersion(v) => write!(f, "marker version {v} is not supported"),
            Rejection::NotAShutdown => write!(f, "the signed payload is not a shutdown"),
            Rejection::OtherAgent => write!(f, "the shutdown was signed for another install"),
            Rejection::WrongPid { marker, died } => write!(
                f,
                "the marker names agent pid {marker}, but pid {died} is the one that exited"
            ),
            Rejection::SignedBeforeAgentStarted { ts, started } => write!(
                f,
                "signed at {ts}, before the agent that exited started ({started})"
            ),
            Rejection::FromTheFuture { ts, now } => {
                write!(f, "signed at {ts}, ahead of the watchdog's clock ({now})")
            }
            Rejection::Expired {
                ts,
                now,
                grace_secs,
            } => write!(
                f,
                "signed at {ts}, too long before the exit ({now}; skew {MAX_SKEW_SECS} s + grace {grace_secs} s)"
            ),
            Rejection::Quorum(d) => write!(f, "the admin signatures do not authorise it ({d:?})"),
            Rejection::TooManySignatures(submitted) => write!(
                f,
                "the marker carries {submitted} signatures, at most {} are accepted",
                admin_quorum::MAX_SUBMITTED_SIGNATURES
            ),
            Rejection::Replayed => write!(f, "this authorisation was already honoured (replay)"),
            Rejection::StandDownWithoutWindow => write!(
                f,
                "a stand-down beside a payload that is not a window's signed grant"
            ),
        }
    }
}

/// Verify `marker` against `exp`. `honoured` answers whether a nonce was
/// honoured before ([`was_honoured`] over the watchdog's record).
pub fn verify(
    marker: &ShutdownMarker,
    exp: &Expectation<'_>,
    honoured: impl Fn(&[u8; 32]) -> bool,
) -> Result<Authorised, Rejection> {
    if marker.version != MARKER_VERSION {
        return Err(Rejection::UnsupportedVersion(marker.version));
    }
    // External audit AUT-005: bounded before anything is decoded or checked.
    admin_quorum::check_submission_size(marker.signatures.len())
        .map_err(|e| Rejection::TooManySignatures(e.submitted))?;
    let cbor = hex::decode(&marker.payload)
        .map_err(|e| Rejection::Malformed(format!("payload is not hex: {e}")))?;
    let payload =
        decode_cbor(&cbor).map_err(|e| Rejection::Malformed(format!("payload: {e:?}")))?;
    let mut signatures: Vec<[u8; 64]> = Vec::with_capacity(marker.signatures.len());
    for s in &marker.signatures {
        let raw = hex::decode(s).map_err(|e| Rejection::Malformed(format!("signature: {e}")))?;
        let sig: [u8; 64] = raw
            .try_into()
            .map_err(|_| Rejection::Malformed(String::from("signature is not 64 bytes")))?;
        signatures.push(sig);
    }
    // lot 2.3b: a window's grant stands the roles down (the controlled
    // stop), 1-of-N `trusted-installer`, within the window's span
    let (grace_secs, quorum, role) = match (&payload.op, &payload.extra) {
        (OperationCode::Shutdown, OperationExtra::Shutdown(s)) => (
            u64::from(s.grace_secs).min(MAX_GRACE_SECS),
            SHUTDOWN_QUORUM,
            Role::Shutdown,
        ),
        // the fix round of #654 (decision 7): within the span the grant
        // signed (a renewal's, the latest), never past the ceiling
        (
            OperationCode::TrustedInstallerTreeGrant,
            OperationExtra::TrustedInstallerTreeGrant(t),
        ) => (
            u64::from(t.window_secs).min(MAX_STAND_DOWN_SECS),
            STAND_DOWN_QUORUM,
            Role::TrustedInstaller,
        ),
        _ => return Err(Rejection::NotAShutdown),
    };
    // lot 2.5: a stand-down only beside a window's grant
    if marker.stand_down.is_some() && role != Role::TrustedInstaller {
        return Err(Rejection::StandDownWithoutWindow);
    }
    if payload.agent_id != exp.agent_id {
        return Err(Rejection::OtherAgent);
    }
    if marker.agent_pid != exp.agent_pid {
        return Err(Rejection::WrongPid {
            marker: marker.agent_pid,
            died: exp.agent_pid,
        });
    }
    let ts = payload.ts;
    if ts > exp.now.saturating_add(MAX_SKEW_SECS) {
        return Err(Rejection::FromTheFuture { ts, now: exp.now });
    }
    if exp.now > ts.saturating_add(MAX_SKEW_SECS + grace_secs) {
        return Err(Rejection::Expired {
            ts,
            now: exp.now,
            grace_secs,
        });
    }
    if let Some(started) = exp.agent_started {
        if ts.saturating_add(MAX_SKEW_SECS) < started {
            return Err(Rejection::SignedBeforeAgentStarted { ts, started });
        }
    }
    // The signatures cover the digest of the payload's canonical encoding,
    // recomputed from the decoded values: no byte of the marker's own
    // encoding is trusted.
    let digest =
        signing_digest(&payload).map_err(|e| Rejection::Malformed(format!("digest: {e:?}")))?;
    let per_signature = admin_quorum::match_signatures(exp.keys, &digest, &signatures)
        .map_err(|e| Rejection::TooManySignatures(e.submitted))?;
    match admin_quorum::quorum_decision(
        &per_signature,
        |idx, role| exp.keys[idx].authorizes(role),
        quorum,
        &[role],
    ) {
        QuorumDecision::Accept => {}
        other => return Err(Rejection::Quorum(other)),
    }
    if honoured(&payload.nonce) {
        return Err(Rejection::Replayed);
    }
    Ok(Authorised {
        nonce: payload.nonce,
        ts,
        grace_secs,
        signers: admin_quorum::distinct_matches(&per_signature),
        stand_down: marker.stand_down,
    })
}

/// One marker the watchdog refused, as it records it at [`REJECTED_PATH`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedRecord {
    /// Unix seconds of the refusal.
    pub at: u64,
    /// The pid of the agent that exited.
    pub agent_pid: u32,
    /// [`Rejection`]'s text.
    pub reason: String,
    /// SHA-256 of the marker file as found (hex).
    pub sha256: String,
}

/// SHA-256 (hex) of a marker file as found, for [`RejectedRecord`].
pub fn marker_sha256(raw: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(raw))
}

/// Parse `/etc/northnarrow/agent_id`: 32 hex characters and an
/// optional single trailing newline (the format `agent_id.rs` writes).
pub fn parse_agent_id(raw: &str) -> Result<[u8; 16], String> {
    let trimmed = raw.strip_suffix('\n').unwrap_or(raw);
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(String::from(
            "agent_id file has embedded newline — expected single-line hex",
        ));
    }
    if trimmed.len() != 32 {
        return Err(format!(
            "agent_id has {} hex chars (expected 32)",
            trimmed.len()
        ));
    }
    let bytes = hex::decode(trimmed).map_err(|e| format!("agent_id is not valid hex: {e}"))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// An install's id from `/etc/northnarrow/agent_id` ([`parse_agent_id`]),
/// the all-zero id refused: what the agent's reads of its file take
/// (nn-linux's `agent_id`) and nn-admin's (its `agent_id::load_existing`).
/// Wave 4 restructure, R10 (lab PR 259): cut from nn-linux's
/// `agent_id::parse` when nn-admin's read left it; the error is this
/// module's `String`, the text the same.
pub fn parse_minted_agent_id(raw: &str) -> Result<[u8; 16], String> {
    let id = parse_agent_id(raw)?;
    // External audit MAIN-009: zero is the identity the test fixtures sign
    // with and the old fallback used; OsRng does not mint it (2^-128).
    if id == [0u8; 16] {
        return Err(String::from(
            "agent_id is all zeros — the test fixtures' identity, never minted",
        ));
    }
    Ok(id)
}

/// The line the watchdog appends to its record of honoured shutdowns.
pub fn honoured_line(a: &Authorised) -> String {
    format!("{} {}\n", hex::encode(a.nonce), a.ts)
}

/// Whether `record` (lines of [`honoured_line`]) holds `nonce`.
pub fn was_honoured(record: &str, nonce: &[u8; 32]) -> bool {
    let hex_nonce = hex::encode(nonce);
    record
        .lines()
        .any(|l| l.split_whitespace().next() == Some(hex_nonce.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::admin_signed_payload::sign;
    use ed25519_dalek::SigningKey;

    const AGENT: [u8; 16] = [7; 16];
    const NOW: u64 = 1_800_000_000;

    struct Admins {
        sks: Vec<SigningKey>,
        keys: Vec<AdminKey>,
    }

    fn admins() -> Admins {
        let roles = [
            alloc::vec![Role::Shutdown],
            alloc::vec![Role::Unlock],
            alloc::vec![Role::Unlock],
        ];
        let sks: Vec<SigningKey> = (1..=3u8)
            .map(|s| SigningKey::from_bytes(&[s; 32]))
            .collect();
        let keys = sks
            .iter()
            .zip(roles)
            .map(|(sk, roles)| AdminKey {
                key: sk.verifying_key(),
                roles,
            })
            .collect();
        Admins { sks, keys }
    }

    fn signed(payload: &SignedPayload, by: &[&SigningKey], pid: u32) -> ShutdownMarker {
        let sigs: Vec<[u8; 64]> = by.iter().map(|sk| sign(payload, sk).unwrap()).collect();
        ShutdownMarker::new(payload, &sigs, pid).unwrap()
    }

    fn exp(keys: &[AdminKey]) -> Expectation<'_> {
        Expectation {
            keys,
            agent_id: AGENT,
            agent_pid: 4242,
            agent_started: Some(NOW - 3600),
            now: NOW,
        }
    }

    fn shutdown(ts: u64, grace: u32) -> SignedPayload {
        SignedPayload::new_shutdown([9; 32], ts, AGENT, grace)
    }

    #[test]
    fn agent_id_parses_as_the_agent_writes_it() {
        assert_eq!(parse_agent_id(&format!("{}\n", "07".repeat(16))), Ok(AGENT));
        assert!(parse_agent_id(&"07".repeat(16)).is_ok());
        assert!(parse_agent_id(&format!("{}\n\n", "07".repeat(16))).is_err());
        assert!(parse_agent_id("zz").is_err());
        assert_eq!(marker_sha256(b"").len(), 64);
    }

    #[test]
    fn a_quorum_signed_shutdown_by_the_agent_that_died_is_honoured() {
        let a = admins();
        let m = signed(&shutdown(NOW - 5, 30), &[&a.sks[0], &a.sks[1]], 4242);
        let m = ShutdownMarker::parse(&m.to_line()).unwrap();
        let ok = verify(&m, &exp(&a.keys), |_| false).unwrap();
        assert_eq!(ok.nonce, [9; 32]);
        assert_eq!(ok.signers, alloc::vec![0, 1]);
        let line = honoured_line(&ok);
        assert!(was_honoured(&line, &[9; 32]));
        assert!(!was_honoured(&line, &[8; 32]));
    }

    #[test]
    fn what_a_root_process_can_write_is_refused() {
        let a = admins();
        let e = exp(&a.keys);
        // the old marker shape
        assert!(matches!(
            ShutdownMarker::parse(r#"{"entry_hash":"00","grace_deadline_unix_ts":99999999999}"#),
            Err(Rejection::Malformed(_))
        ));
        // signed by keys that are not admins
        let strangers: Vec<SigningKey> = (8..=9u8)
            .map(|s| SigningKey::from_bytes(&[s; 32]))
            .collect();
        let m = signed(&shutdown(NOW, 30), &[&strangers[0], &strangers[1]], 4242);
        assert_eq!(
            verify(&m, &e, |_| false),
            Err(Rejection::Quorum(QuorumDecision::NoValidSignature))
        );
        // one admin twice, and two admins without the shutdown role
        let m = signed(&shutdown(NOW, 30), &[&a.sks[0], &a.sks[0]], 4242);
        assert!(matches!(
            verify(&m, &e, |_| false),
            Err(Rejection::Quorum(QuorumDecision::QuorumNotMet { .. }))
        ));
        let m = signed(&shutdown(NOW, 30), &[&a.sks[1], &a.sks[2]], 4242);
        assert!(matches!(
            verify(&m, &e, |_| false),
            Err(Rejection::Quorum(QuorumDecision::RoleDenied { .. }))
        ));
        // a genuine marker with its payload edited (longer grace)
        let mut m = signed(&shutdown(NOW, 30), &[&a.sks[0], &a.sks[1]], 4242);
        m.payload = hex::encode(encode_cbor(&shutdown(NOW, 300)).unwrap());
        assert!(matches!(
            verify(&m, &e, |_| false),
            Err(Rejection::Quorum(QuorumDecision::NoValidSignature))
        ));
    }

    #[test]
    fn a_genuine_authorisation_cannot_be_reused() {
        let a = admins();
        let e = exp(&a.keys);
        let by = [&a.sks[0], &a.sks[1]];
        // honoured once already
        let m = signed(&shutdown(NOW, 30), &by, 4242);
        assert_eq!(verify(&m, &e, |_| true), Err(Rejection::Replayed));
        // moved onto another agent's pid
        let m = signed(&shutdown(NOW, 30), &by, 777);
        assert!(matches!(
            verify(&m, &e, |_| false),
            Err(Rejection::WrongPid { .. })
        ));
        // signed before the agent that died started
        let m = signed(&shutdown(NOW - 7200, 300), &by, 4242);
        let late = Expectation {
            now: NOW - 7000,
            ..exp(&a.keys)
        };
        assert!(matches!(
            verify(&m, &late, |_| false),
            Err(Rejection::SignedBeforeAgentStarted { .. })
        ));
        // too old, and the grace is capped whatever was signed
        let m = signed(&shutdown(NOW - 3600, u32::MAX), &by, 4242);
        assert!(matches!(
            verify(&m, &e, |_| false),
            Err(Rejection::Expired { .. })
        ));
        let m = signed(&shutdown(NOW - (MAX_SKEW_SECS + 31), 30), &by, 4242);
        assert!(matches!(
            verify(&m, &e, |_| false),
            Err(Rejection::Expired { .. })
        ));
        let m = signed(&shutdown(NOW - (MAX_SKEW_SECS + 29), 30), &by, 4242);
        assert!(verify(&m, &e, |_| false).is_ok(), "inside skew + grace");
        // from the future, for another install, not a shutdown
        let m = signed(&shutdown(NOW + 600, 30), &by, 4242);
        assert!(matches!(
            verify(&m, &e, |_| false),
            Err(Rejection::FromTheFuture { .. })
        ));
        let other = SignedPayload::new_shutdown([9; 32], NOW, [1; 16], 30);
        let m = signed(&other, &by, 4242);
        assert_eq!(verify(&m, &e, |_| false), Err(Rejection::OtherAgent));
        let unlock = SignedPayload::new_unlock([9; 32], NOW, AGENT);
        let m = signed(&unlock, &by, 4242);
        assert_eq!(verify(&m, &e, |_| false), Err(Rejection::NotAShutdown));
    }

    /// Lot 2.3b (the controlled stop): the window's own grant, one
    /// `trusted-installer` key, stands the roles down within the window's
    /// span — once; a tree grant of a key without that role, of another
    /// install, a plain (host-wide) grant, or one older than the span is
    /// refused.
    #[test]
    fn a_window_s_grant_stands_the_roles_down_within_its_span_once() {
        // a key and a nonce no literal names (CodeQL
        // `rust/hard-coded-cryptographic-value`, as lot 379's `test_nonce`)
        let seed = std::process::id().to_le_bytes();
        let installer =
            SigningKey::from_bytes(&core::array::from_fn(|i| seed[i % 4] ^ (i as u8) ^ 0x5a));
        let window_nonce: [u8; 32] = core::array::from_fn(|i| seed[i % 4] ^ (i as u8) ^ 0xa5);
        let mut a = admins();
        a.keys.push(AdminKey {
            key: installer.verifying_key(),
            roles: alloc::vec![Role::TrustedInstaller],
        });
        let e = exp(&a.keys);
        let tree = |ts| {
            SignedPayload::new_trusted_installer_tree_grant(
                window_nonce,
                ts,
                AGENT,
                300,
                700,
                7_000,
            )
        };
        let m = signed(&tree(NOW - 200), &[&installer], 4242);
        let ok = verify(&m, &e, |_| false).expect("honoured");
        assert_eq!(MAX_STAND_DOWN_SECS, 600, "the window's ceiling");
        // the fix round of #654 (decision 7): the span the grant signed
        assert_eq!((ok.nonce, ok.grace_secs), (window_nonce, 300));
        assert_eq!(verify(&m, &e, |_| true), Err(Rejection::Replayed));
        // past the signed span (300 s), not the ceiling
        let m = signed(&tree(NOW - (MAX_SKEW_SECS + 301)), &[&installer], 4242);
        assert!(matches!(
            verify(&m, &e, |_| false),
            Err(Rejection::Expired { .. })
        ));
        let m = signed(&tree(NOW - (MAX_SKEW_SECS + 299)), &[&installer], 4242);
        assert!(verify(&m, &e, |_| false).is_ok(), "within the span");
        // a span past the ceiling is the ceiling
        let long = SignedPayload::new_trusted_installer_tree_grant(
            window_nonce,
            NOW - (MAX_SKEW_SECS + 599),
            AGENT,
            9_999,
            700,
            7_000,
        );
        let ok = verify(&signed(&long, &[&installer], 4242), &e, |_| false).expect("within 600 s");
        assert_eq!(ok.grace_secs, MAX_STAND_DOWN_SECS);
        let long = SignedPayload::new_trusted_installer_tree_grant(
            window_nonce,
            NOW - (MAX_SKEW_SECS + 601),
            AGENT,
            9_999,
            700,
            7_000,
        );
        assert!(verify(&signed(&long, &[&installer], 4242), &e, |_| false).is_err());
        // a key without the role (the shutdown key alone)
        let m = signed(&tree(NOW), &[&a.sks[0]], 4242);
        assert!(matches!(
            verify(&m, &e, |_| false),
            Err(Rejection::Quorum(QuorumDecision::RoleDenied { .. }))
        ));
        // the host-wide grant is no stand-down
        let plain = SignedPayload::new_trusted_installer_grant(window_nonce, NOW, AGENT, 300);
        let m = signed(&plain, &[&installer], 4242);
        assert_eq!(verify(&m, &e, |_| false), Err(Rejection::NotAShutdown));
        // another install, another agent's pid
        let other = SignedPayload::new_trusted_installer_tree_grant(
            window_nonce,
            NOW,
            [1; 16],
            300,
            700,
            7_000,
        );
        assert_eq!(
            verify(&signed(&other, &[&installer], 4242), &e, |_| false),
            Err(Rejection::OtherAgent)
        );
        assert!(matches!(
            verify(&signed(&tree(NOW), &[&installer], 9), &e, |_| false),
            Err(Rejection::WrongPid { .. })
        ));
    }

    /// Lot 2.5: a window's stand-down — the verb and the window's
    /// generation beside its grant — is honoured with the grant and bounded
    /// by the span it signed; beside a shutdown it is refused; a marker
    /// without one reads as before (both roles stand down), in both
    /// directions of the format.
    #[test]
    fn a_stand_down_follows_the_window_s_grant_and_its_signed_span() {
        let seed = std::process::id().to_le_bytes();
        let installer =
            SigningKey::from_bytes(&core::array::from_fn(|i| seed[i % 4] ^ (i as u8) ^ 0x3c));
        let window_nonce: [u8; 32] = core::array::from_fn(|i| seed[i % 4] ^ (i as u8) ^ 0xc3);
        let mut a = admins();
        a.keys.push(AdminKey {
            key: installer.verifying_key(),
            roles: alloc::vec![Role::TrustedInstaller],
        });
        let e = exp(&a.keys);
        let tree = SignedPayload::new_trusted_installer_tree_grant(
            window_nonce,
            NOW - 20,
            AGENT,
            120,
            700,
            7_000,
        );
        let m = signed(&tree, &[&installer], 4242).with_stand_down(StandDownVerb::Upgrade, 9);
        let ok = verify(&m, &e, |_| false).expect("honoured");
        assert_eq!(
            ok.stand_down,
            Some(StandDown {
                verb: StandDownVerb::Upgrade,
                generation: 9
            })
        );
        assert!(ok.keeps_watching());
        assert_eq!(
            ok.signed_until(),
            NOW - 20 + 120,
            "the span the grant signed"
        );
        // the line round-trips; the verb is spelled as the records print it
        let line = m.to_line();
        assert!(
            line.contains("\"verb\":\"upgrade\"") && line.contains("\"generation\":9"),
            "{line}"
        );
        assert_eq!(ShutdownMarker::parse(&line).unwrap(), m);
        let stop = signed(&tree, &[&installer], 4242).with_stand_down(StandDownVerb::Stop, 9);
        let ok = verify(&stop, &e, |_| false).expect("honoured");
        assert!(!ok.keeps_watching());
        assert_eq!(StandDownVerb::Stop.as_str(), "stop");
        // no stand-down: both roles stand down, and the line carries none
        let plain = signed(&tree, &[&installer], 4242);
        assert!(!plain.to_line().contains("stand_down"));
        let ok = verify(&plain, &e, |_| false).expect("honoured");
        assert!(ok.stand_down.is_none() && !ok.keeps_watching());
        // a marker written before the field parses, with none
        let old = r#"{"version":2,"payload":"00","signatures":[],"agent_pid":7}"#;
        assert_eq!(ShutdownMarker::parse(old).unwrap().stand_down, None);
        // a verb no agent writes is no marker (refused, the agent started again)
        let bogus = r#"{"version":2,"payload":"00","signatures":[],"agent_pid":7,"stand_down":{"verb":"pause","generation":1}}"#;
        assert!(matches!(
            ShutdownMarker::parse(bogus),
            Err(Rejection::Malformed(_))
        ));
        // beside a shutdown, refused: a shutdown stands both roles down
        let sd = signed(&shutdown(NOW, 30), &[&a.sks[0], &a.sks[1]], 4242)
            .with_stand_down(StandDownVerb::Upgrade, 1);
        assert_eq!(
            verify(&sd, &e, |_| false),
            Err(Rejection::StandDownWithoutWindow)
        );
        let sd = signed(&shutdown(NOW, 30), &[&a.sks[0], &a.sks[1]], 4242)
            .with_stand_down(StandDownVerb::Stop, 1);
        assert_eq!(
            verify(&sd, &e, |_| false),
            Err(Rejection::StandDownWithoutWindow)
        );
        // a shutdown's own bound is its grace
        let ok = verify(
            &signed(&shutdown(NOW - 5, 30), &[&a.sks[0], &a.sks[1]], 4242),
            &e,
            |_| false,
        )
        .expect("honoured");
        assert_eq!(ok.signed_until(), NOW - 5 + 30);
    }

    /// External audit AUT-005 / AUT-001: a marker is judged as the agent
    /// judges the request — at most `MAX_SUBMITTED_SIGNATURES` signatures,
    /// refused before any is decoded, and a shutdown `op` carrying another
    /// operation's `extra` is not a shutdown.
    #[test]
    fn oversized_or_mismatched_markers_are_refused() {
        use crate::wire::admin_signed_payload::{OperationExtra, UnlockExtra};
        let a = admins();
        let e = exp(&a.keys);
        let payload = shutdown(NOW, 30);
        let two = [
            sign(&payload, &a.sks[0]).unwrap(),
            sign(&payload, &a.sks[1]).unwrap(),
        ];
        let at_cap: Vec<[u8; 64]> = two
            .iter()
            .cycle()
            .take(admin_quorum::MAX_SUBMITTED_SIGNATURES)
            .copied()
            .collect();
        let m = ShutdownMarker::new(&payload, &at_cap, 4242).unwrap();
        assert!(
            verify(&m, &e, |_| false).is_ok(),
            "the cap itself is accepted"
        );
        let mut over = at_cap.clone();
        over.push(two[0]);
        let m = ShutdownMarker::new(&payload, &over, 4242).unwrap();
        assert_eq!(
            verify(&m, &e, |_| false),
            Err(Rejection::TooManySignatures(
                admin_quorum::MAX_SUBMITTED_SIGNATURES + 1
            ))
        );
        let mut garbage = m.clone();
        garbage.signatures = alloc::vec![String::from("zz"); 1000];
        assert_eq!(
            verify(&garbage, &e, |_| false),
            Err(Rejection::TooManySignatures(1000))
        );
        assert!(
            Rejection::TooManySignatures(17)
                .to_string()
                .contains("at most 8")
        );
        let mismatched = SignedPayload {
            extra: OperationExtra::Unlock(UnlockExtra {}),
            ..payload
        };
        let m = signed(&mismatched, &[&a.sks[0], &a.sks[1]], 4242);
        assert_eq!(verify(&m, &e, |_| false), Err(Rejection::NotAShutdown));
    }
}
