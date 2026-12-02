//! nn-admin ↔ agent wire protocol (Tappa 7 task 7 / Tappa 8).
//!
//! Carried over a length-delimited postcard stream on
//! `/run/northnarrow/admin.sock`. The frame layout is:
//!
//! ```text
//! ┌─────────────┬──────────────────────────┐
//! │ length: u32 │ postcard-encoded message │
//! │ (big-endian)│                          │
//! └─────────────┴──────────────────────────┘
//! ```
//!
//! [`encode_frame`] / [`decode_frame`] hide that layout from callers
//! so the agent's tokio socket reader and the CLI client can share
//! one implementation.
//!
//! Why postcard: small (~50 KB compiled), no_std-friendly (this
//! module is std-only today, but if any future protocol type needs
//! to flow into the kernel half it stays workable), deterministic
//! encoding (varint-based, but stable across versions of the crate).
//!
//! ## Protocol versioning (Tappa 8 commit A1)
//!
//! The wire body has historically been a bare postcard-encoded
//! [`AdminMessage`]; adding a variant is a hard breaking change for
//! every peer that doesn't yet know about it. To allow staged
//! rollouts (newer agent vs older `nn-admin`, or the reverse) the
//! Tappa 8 design (`docs/design/TAPPA8_ED25519_ADMIN_OVERRIDE_DESIGN.md`
//! §6.2) wraps the body in a [`VersionedAdminMessage`] envelope:
//!
//! ```text
//! ┌─────────────┬─────────────────┬───────────────────────────┐
//! │ length: u32 │ version: u16    │ postcard(AdminMessage)    │
//! │ (big-endian)│ (postcard varint│                           │
//! │             │  inside body)   │                           │
//! └─────────────┴─────────────────┴───────────────────────────┘
//! ```
//!
//! [`PROTOCOL_VERSION`] is the highest version this build understands,
//! [`OLDEST_PROTOCOL_VERSION`] the oldest. A peer that decodes a frame
//! whose `version` is outside that range returns
//! [`FrameError::ProtocolVersionUnsupported`] and closes the connection:
//! a newer peer may send what this build cannot decode, and an older
//! version named a format this build would misread.
//!
//! Lot 354: the version moves with the pinned frames. The frames pinned
//! byte for byte by `encoded_frames_are_pinned` are recorded per version in
//! the tests' `PINNED_FRAMES_AT_VERSION`, and
//! `a_pinned_frame_changes_only_with_a_new_protocol_version` fails when a
//! pinned frame changes while `PROTOCOL_VERSION` stays; a copy of the table
//! in `xtask/tests/protocol_history.rs` fails when one of its rows is
//! edited in place. A change the six pinned frames do not show (a field
//! appended inside a telemetry struct the pinned status reply leaves
//! `None`) does not move the version. Version 2 marks the formats that
//! changed since version 1 was set (the status reply has grown by appended
//! fields since the frames were first pinned). The live admin socket speaks
//! bare frames ([`encode_frame`]): the version has no effect on it today.
//!
//! The decoder [`decode_versioned_frame`] rejects anything that is not a
//! well-formed v1 envelope, and reads the `version` before the message: a
//! newer peer's envelope is [`FrameError::ProtocolVersionUnsupported`]
//! even when its message is a variant this build cannot decode.
//!
//! Lot 299 (external bug hunt, edition 1.2: BUG-36): the v0 fallback
//! (`decode_versioned_or_legacy_frame`, a bare `AdminMessage` body tried
//! when the envelope did not decode) is retired, as this section planned
//! once the tolerance window closed. It guessed from bytes that can be
//! both: a v2 envelope with a variant unknown here decoded as a v0
//! `Status`. It had no production caller. A migration of the live wire to
//! the envelope tells the two shapes apart by something only one of them
//! can hold, never by trying one and then the other.
//!
//! ### Why this commit doesn't switch existing call sites
//!
//! [`encode_frame`] / [`decode_frame`] continue to work and remain the
//! production wire format. Commit A1 adds the v1 envelope types and
//! framing helpers but does not rewire `admin_socket.rs` or
//! `admin_cli.rs`; that integration is part of later A-series commits
//! (notably A7 when `ShutdownRequest` lands and the v1 envelope
//! becomes the only sensible way to express the new variants). This
//! keeps A1 a pure additive change with zero behavioural impact on
//! the existing unlock/status/challenge paths.

use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use serde_big_array::BigArray;

use crate::posture_types::PostureKind;
use crate::wire::admin_signed_payload::SignedPayload;

/// Cryptographic-quality random nonce minted by the server and
/// returned to the client. The client must sign exactly these 32
/// bytes (no domain-separation prefix in V1; see `admin_auth.rs`
/// when it lands).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    pub nonce: [u8; 32],
}

/// Ed25519 detached signature over the most recently issued
/// [`Challenge::nonce`]. Pure-Ed25519 sigs are 64 bytes regardless
/// of message length; the `BigArray` helper exists because stable
/// serde's auto-derive only covers `[T; N]` up to N=32.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockRequest {
    #[serde(with = "BigArray")]
    pub signature: [u8; 64],
}

/// Outcome of [`UnlockRequest`] verification.
///
/// `Success` mints an [`UnlockToken`](../../nn-linux/src/anti_tamper/network_isolate.rs)
/// inside the agent and calls `NetworkIsolator::release` plus
/// `PostureMachine::admin_release_combat_with_token`. Every other
/// variant leaves the lockdown in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnlockResult {
    Success,
    InvalidSignature,
    NoPendingChallenge,
    RateLimited {
        retry_after_secs: u32,
    },
    /// Lab PR 217 (NN-AUD-243 residue, capability C17): the agent no longer
    /// releases COMBAT on a signature over the bare nonce — no operation,
    /// install or time is bound to it, and its audit row could not name the
    /// signer. The release is [`AdminMessage::SignedUnlockRequest`]. An
    /// `nn-admin` older than the variant cannot decode this reply and reports
    /// a protocol error (exit 5); it never reads a success.
    LegacyProtocolRefused,
}

/// Tappa 8 commit A7 — superset reply enum for the new wire
/// operations (Shutdown today; ForcePosture / RotateKeys /
/// AuditRead in subsequent sprints). The legacy
/// [`UnlockResult`] is preserved unchanged so existing unlock
/// callers stay byte-identical.
///
/// Variant set mirrors design §6.6 verbatim. Add new variants by
/// APPENDING to preserve postcard discriminants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdminResult {
    Success,
    InvalidSignature,
    NoPendingChallenge,
    RateLimited {
        retry_after_secs: u32,
    },
    /// Signature verifies but the matched key's allowlist does
    /// not include the operation's required role (A5).
    RoleDenied,
    /// Multi-signature quorum was short of `required` distinct
    /// valid signatures (A6).
    QuorumNotMet {
        required: u8,
        provided: u8,
    },
    /// `payload.ts` was outside the server's ±skew window (A4).
    TimestampSkew {
        server_ts: u64,
        max_skew_secs: u32,
    },
    /// `payload.agent_id` did not match the agent's bootstrapped
    /// install UUID (A3).
    AgentIdMismatch,
    /// `payload.op` was not the operation expected on this wire
    /// variant (e.g., a `ShutdownRequest` carrying `op=Unlock`).
    UnknownOperation,
    /// `version > PROTOCOL_VERSION` on the envelope (A1).
    ProtocolVersionUnsupported {
        server_version: u16,
    },
    /// Lab PR 217: the request verified, and the agent could not carry it
    /// out — a release whose iptables teardown did not leave the tables
    /// clear, read back. Nothing was reported done. An `nn-admin` older than
    /// the variant cannot decode the reply (a protocol error, exit 5).
    ActionFailed,
}

/// One signature in a multi-sig quorum submission. Wrapped in a
/// named struct so `Vec<KeyedSignature>` serialises via serde's
/// auto-derive (a bare `Vec<[u8; 64]>` would need a custom
/// `with = "BigArray"`-equivalent at the Vec level). The struct
/// is also a forward extension point — a future hardening tappa
/// may add a `fingerprint_hint: [u8; 4]` field to let the agent
/// route the per-signature verify faster on large key sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyedSignature {
    #[serde(with = "BigArray")]
    pub signature: [u8; 64],
}

impl From<[u8; 64]> for KeyedSignature {
    fn from(signature: [u8; 64]) -> Self {
        Self { signature }
    }
}

/// Tappa 8 commit A7 — signed shutdown request (design §10.2).
/// Carries the full [`SignedPayload`] (with `op = Shutdown`) plus
/// the multi-signature quorum (min 2-of-N, ≥1 carrying
/// `Role::Shutdown` per §3.3). Signatures are Ed25519 over
/// `signing_digest(payload)` — not over the raw nonce, unlike
/// the legacy [`UnlockRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShutdownRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 8 commit A10 — signed production force-posture request
/// (design §4 + §12.2). Carries the full [`SignedPayload`] (with
/// `op = ForcePosture` and `extra = ForcePosture { target }`) plus
/// a single signature — force-posture is 1-of-N per §3.3, unlike
/// shutdown's 2-of-N. `Vec<KeyedSignature>` is reused for shape
/// consistency with `ShutdownRequest`; the agent's quorum verify
/// enforces `min_distinct=1` so a single signature is sufficient.
///
/// **Distinct from `DebugForcePosture`** (the existing
/// `cfg(feature = "debug-trigger")` test variant): that path
/// bypasses every authentication layer for integration testing,
/// while this variant runs the full Tappa-8 verify path (nonce
/// binding, timestamp skew, agent_id binding, signature verify,
/// role check). Both variants stay; production callers use this
/// one, test infrastructure keeps using the debug one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForcePostureRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 8 commit A13 — signed key-rotation **add** request
/// (design §7.2). Carries the full [`SignedPayload`] with
/// `op = RotateKeysAdd` and `extra = RotateKeysAdd { new_pubkey,
/// roles }`, plus a 2-of-N quorum (≥1 carrying
/// [`crate::admin_signed_payload::Role::RotateKeys`] per
/// §3.3). On verify, the agent atomically appends a new line to
/// `/etc/northnarrow/admin.pub` (tmpfile + fsync + `rename(2)`)
/// and reloads its in-memory key set so the next challenge
/// already sees the new key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateKeysAddRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 8 commit A13 — signed key-rotation **revoke** request
/// (design §7.2 + §7.3). Same quorum requirements as
/// [`RotateKeysAddRequest`]; the agent removes the line whose
/// pubkey fingerprint matches the carried `fingerprint` from
/// `admin.pub` (atomic rewrite) and reloads. Revoking the last
/// remaining key is rejected at dispatch with
/// [`AdminResult::InvalidSignature`] — losing the last key would
/// soft-brick the agent (no one can unlock or shutdown
/// thereafter), so the operator must `add` a replacement first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateKeysRevokeRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 9 commit C6 — signed FIM baseline (re)compute request
/// (design §6.1 + §13 Q6). Carries the full [`SignedPayload`]
/// (with `op = FimBaseline` and `extra = FimBaseline {}`) plus
/// a single signature — 1-of-N per §13 Q6 ("baseline is a
/// workflow op, not a security gate"). Required role:
/// [`crate::admin_signed_payload::Role::FimManage`].
/// `Vec<KeyedSignature>` is reused for shape consistency with
/// the other Tappa-8 ops; the agent's quorum verify enforces
/// `min_distinct=1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimBaselineRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 9 commit C6 — signed FIM drift-log read request
/// (design §6.3 + §13 Q6). Carries `op = FimReport` with the
/// optional `since_unix_ts` filter in
/// [`crate::admin_signed_payload::FimReportExtra`].
/// 1-of-N quorum (single-sig, `Role::FimRead` — the
/// lower-privilege FIM role). Reply on the success path is a
/// [`FimReportResponse`] carrying the JSONL-encoded chain
/// rather than the bare [`AdminResult`] superset — the chain
/// IS the response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimReportRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 9 commit C7 — signed FIM in-process status request
/// (C6 deferral). 1-of-N quorum (single-sig, `Role::FimRead`).
/// Read-only: surfaces token-bucket counts, watched-path count,
/// last baseline ts. No on-disk side effects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimStatusRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 9 commit C7 — `FimStatus` reply payload. On success
/// carries the live in-process snapshot. On failure, `result`
/// carries the auth/quorum/role error and the other fields are
/// zero/empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimStatusResponse {
    /// Auth result — `Success` when the snapshot fields follow.
    pub result: AdminResult,
    /// Effective watched-paths set size (after `fim-paths.local`
    /// add+disable merge per §13 Q7). The headline operator
    /// summary line.
    pub watched_paths_count: u32,
    /// Default-list paths the operator overlay disabled. Surfaces
    /// the §13 Q7 lock-in ("no silent hiding") to the CLI.
    pub disabled_default_count: u32,
    /// Operator-added paths (overlay `+` lines or bare-path lines).
    pub added_path_count: u32,
    /// ISO-8601 `ts` of the most recent `BaselineEntry` row, or
    /// empty when the baseline DB is empty (pre-TOFU first boot,
    /// or pre-C7 deploy).
    pub last_baseline_ts: String,
    /// Total `BaselineEntry` rows the chain currently holds.
    pub baseline_entries_total: u32,
    /// Total `FimDriftEntry` rows the chain currently holds.
    pub drift_entries_total: u32,
    /// Current token-bucket state for the §6.5 hierarchical
    /// rate-limiter. `Critical` is always uncapped per §13 Q4
    /// lock-in; the snapshot reports `high_remaining` and
    /// `medium_remaining` against the configured caps.
    pub high_remaining: u32,
    pub high_cap_per_min: u32,
    pub medium_remaining: u32,
    pub medium_cap_per_min: u32,
    /// Seconds until the current 60-second token-bucket window
    /// rolls over. `0` immediately after a roll. Helps the
    /// operator decide whether observed throttling is about to
    /// release on its own.
    pub bucket_window_resets_in_secs: u32,
}

/// Tappa 9 commit C6 — `FimReport` reply payload. On success
/// carries the chain entries the operator's `nn-admin fim
/// report` reads + the count for the summary line. On
/// failure, `result` carries the auth/quorum/role error
/// shape consistent with the other Tappa-8 ops; `entries_jsonl`
/// is then empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimReportResponse {
    /// Auth result — `Success` when the chain follows.
    pub result: AdminResult,
    /// Chained drift-log entries in their canonical on-disk
    /// JSONL form (one entry per line, `\n`-separated).
    /// Empty on auth failure. Bounded by
    /// [`MAX_FRAME_BODY`] minus a few bytes of envelope; the
    /// agent's dispatch caps the export length and surfaces
    /// truncation in `entries_truncated`.
    pub entries_jsonl: String,
    /// Number of entries returned. Lets the CLI print a
    /// summary line without re-parsing the JSONL body.
    pub entries_count: u32,
    /// `true` if the agent's dispatch truncated the body
    /// because the full chain exceeded the wire-frame
    /// budget. CLI surfaces this as
    /// `"... (truncated; pass --since <ts> to narrow)"`.
    pub entries_truncated: bool,
}

/// Tappa 9.0.b — signed detections read request. Carries
/// `op = Detections` with the bounded "last N" cap + optional
/// filters (since/until time bounds, min_severity, status, sensor,
/// path) in
/// [`crate::admin_signed_payload::DetectionsExtra`].
/// 1-of-N quorum (single-sig, `Role::TelemetryRead` — the
/// lowest-privilege read-only role). Reply on the success path is a
/// [`DetectionsResponse`] carrying the JSONL-encoded detection
/// records rather than the bare [`AdminResult`] superset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionsRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 9.0.b — `Detections` reply payload. On success carries the
/// persisted detection records (one per line, `\n`-separated JSONL),
/// **newest-first**, plus the count for the CLI summary line. The
/// records are the `DetectionRecord` payloads (the agent unwraps the
/// chain envelope before serialising), so the `nn-admin` client
/// deserialises them directly without seeing the chain framing — and
/// the wire/`common` layer never has to depend on the agent-side
/// `DetectionRecord` type. On failure, `result` carries the
/// auth/quorum/role error and `entries_jsonl` is empty. Mirrors the
/// [`FimReportResponse`] / net-read truncation contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionsResponse {
    /// Auth result — `Success` when the records follow.
    pub result: AdminResult,
    /// Detection records, newest-first, in JSONL form. Empty on auth
    /// failure (and legitimately empty when nothing matches / the
    /// store has no records yet). Bounded by [`MAX_FRAME_BODY`] / 2;
    /// the agent stops appending and sets `entries_truncated` if the
    /// matching set would overflow the frame.
    pub entries_jsonl: String,
    /// Number of records in `entries_jsonl`.
    pub entries_count: u32,
    /// `true` if the agent truncated the body to fit the wire frame.
    /// CLI surfaces this as `"... (truncated; narrow with --limit /
    /// --since / a filter)"`.
    pub entries_truncated: bool,
}

/// Tappa 9.0.c — signed detection triage status-change request.
/// Carries `op = DetectionSetStatus` with the target detection id +
/// new status (lowercase string) + optional note in
/// [`crate::admin_signed_payload::DetectionSetStatusExtra`].
/// 1-of-N quorum (single-sig, `Role::Triage`). On verify the agent
/// appends a `StatusEvent` to the SEPARATE `status_events.jsonl`
/// signed chain (event-sourced; `detections.jsonl` is never mutated)
/// and replies with a [`DetectionSetStatusResponse`] ack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionSetStatusRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 9.0.c — `DetectionSetStatus` reply ack. On success carries
/// the detection id that was updated and the new status as a lowercase
/// string (echoing what the agent persisted). On failure, `result`
/// carries the auth/quorum/role error; `id` echoes the requested id
/// and `new_status` is empty. A `result` of
/// [`AdminResult::UnknownOperation`] doubles as the "detection not
/// found" (id out of range) signal — the CLI maps it back to a
/// dedicated not-found message (mirrors the K6 canary-burn contract).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionSetStatusResponse {
    /// Auth/validation result — `Success` when the event was persisted.
    pub result: AdminResult,
    /// The detection id the request targeted (echoed on both paths).
    pub id: u64,
    /// The new status as a lowercase string on success; empty on
    /// failure.
    pub new_status: String,
    /// Audit `chain-persist-1`: `true` when the request was valid and
    /// authorised but the status-event APPEND failed (disk full, I/O
    /// error, chain fsync) — the change was NOT recorded. Distinguishes
    /// that case from "detection not found" on the wire, which both
    /// report `result = UnknownOperation`. Additive: older agents omit
    /// it (`false`).
    #[serde(default)]
    pub persist_failed: bool,
}

/// Tappa 9.5 commit K6 — signed canary deploy request. Carries
/// `op = CanaryDeploy` with the operator's chosen canary name +
/// type + deployment payload in
/// [`crate::admin_signed_payload::CanaryDeployExtra`].
/// 1-of-N quorum, `Role::CanaryManage` (§12 Q7 split-role
/// lock-in).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryDeployRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 9.5 commit K6 — `CanaryDeploy` reply payload. Success
/// carries the freshly-allocated `canary_id` so the operator can
/// reference the deployment in future burn / refresh ops; on
/// failure, `result` carries the auth/quorum/role error and
/// `canary_id` is empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryDeployResponse {
    pub result: AdminResult,
    /// 32-hex-char per-canary stable ID from the K2 registry.
    /// Empty on auth failure.
    pub canary_id: String,
}

/// Tappa 9.5 commit K6 — signed canary list request. 1-of-N
/// quorum, `Role::CanaryRead` (read-only lower-privilege role
/// per §12 Q7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryListRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 9.5 commit K6 — `CanaryList` reply payload. Same
/// truncation-aware shape as `FimReportResponse` — the chained
/// registry rows go in `entries_jsonl` (one row per line);
/// `entries_count` lets the CLI render a summary line without
/// re-parsing; `entries_truncated` surfaces when the body
/// exceeded the wire-frame budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryListResponse {
    pub result: AdminResult,
    pub entries_jsonl: String,
    pub entries_count: u32,
    pub entries_truncated: bool,
}

/// Tappa 9.5 commit K6 — signed canary burn request. 1-of-N
/// quorum, `Role::CanaryManage`. The `canary_id` field rides
/// in [`crate::admin_signed_payload::CanaryBurnExtra`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryBurnRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 9.5 commit K6 — signed canary refresh request. 1-of-N
/// quorum, `Role::CanaryManage`. Per §12 Q2 MANUAL-ONLY lock-in
/// — only operator action clears the `tripped` flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryRefreshRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

// ── Tappa 10 N7 — network observability admin ops ─────────────────
//
// Four operator-facing admin ops mirroring the Tappa 9 C6 FIM CLI
// shape + the Tappa 9.5 K6 canary CLI shape. All four are 1-of-N
// quorum (workflow gates, not security gates) authorised by
// `Role::NetRead` per design §9 + §13 Q6 lock-in (single-sig
// admin reads remain the operator-ergonomics standard).
//
// V1.0 dispatch semantics:
//   * `NetFlowsRequest` reads `/var/lib/northnarrow/netflow.jsonl`
//     when present (returns empty if the chain doesn't exist yet);
//     the N7 commit ships the wire shape + auth surface, the
//     drain that populates the chain is N8/follow-up.
//   * `NetListenersRequest` returns the in-process listener
//     snapshot. V1.0 ships the wire shape + empty stub; the
//     userland listener cache wiring is a future commit.
//   * `NetResolveRequest` carries the IP the operator wants the
//     DNS attribution for. V1.0 returns `qname: None` because
//     the back-correlation cache doesn't store resolved IPs
//     (V1.1 DNS-response observer fills this in).
//   * `NetFingerprintRequest` returns recent JA3/JA4 fingerprints
//     observed by the agent. V1.0 stub returns empty; persistence
//     wiring is a future commit.
//
// Every response shares the FimReport-style `entries_jsonl` +
// `entries_count` + `entries_truncated` triple (except NetResolve
// which is a single-record reply).

/// Tappa 10 (N7) — signed NetFlow chain read request (design §9 +
/// §13 Q6). Carries `op = NetFlows` with the optional
/// `since_unix_ts` filter in
/// [`crate::wire::admin_signed_payload::NetFlowsExtra`]. 1-of-N,
/// `Role::NetRead`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetFlowsRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 10 (N7) — `NetFlows` reply payload. Same truncation-aware
/// shape as `FimReportResponse` — the chained `netflow.jsonl` rows
/// go in `entries_jsonl` (one row per line); `entries_count` for
/// the summary line; `entries_truncated` signals overflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetFlowsResponse {
    pub result: AdminResult,
    pub entries_jsonl: String,
    pub entries_count: u32,
    pub entries_truncated: bool,
}

/// Tappa 10 (N7) — signed listener-snapshot request. 1-of-N,
/// `Role::NetRead`. Carries `op = NetListeners` with the empty
/// [`crate::wire::admin_signed_payload::NetListenersExtra`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetListenersRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 10 (N7) — `NetListeners` reply payload. Same truncation
/// triple as `NetFlowsResponse`. Each row is one [`crate::wire::
/// NetListenerEvent`] in its canonical JSONL form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetListenersResponse {
    pub result: AdminResult,
    pub entries_jsonl: String,
    pub entries_count: u32,
    pub entries_truncated: bool,
}

/// Tappa 10 (N7) — signed DNS-attribution lookup request. Carries
/// `op = NetResolve` with the target IP in
/// [`crate::wire::admin_signed_payload::NetResolveExtra::ip`].
/// 1-of-N, `Role::NetRead`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetResolveRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 10 (N7) — `NetResolve` reply payload. Single-shot reply
/// (not chain-shaped). `qname` is `None` when the DNS cache has
/// no attribution for the requested IP, OR when V1.1's DNS-response
/// observer hasn't shipped yet (V1.0 always returns `None`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetResolveResponse {
    pub result: AdminResult,
    /// Resolved hostname (V1.1+) or `None` (V1.0 always, AND
    /// V1.1+ on cache miss).
    pub qname: Option<String>,
    /// UNIX timestamp when the resolution was observed. `None`
    /// when `qname` is None.
    pub queried_at_unix_ts: Option<u64>,
}

/// Tappa 10 (N7) — signed TLS fingerprint dump request. 1-of-N,
/// `Role::NetRead`. Carries `op = NetFingerprint` with the
/// optional `flow_id` filter in
/// [`crate::wire::admin_signed_payload::NetFingerprintExtra`]
/// (V1.0 returns the recent fingerprints regardless of the
/// filter; V1.1 will honor it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetFingerprintRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Tappa 10 (N7) — `NetFingerprint` reply payload. Same shape as
/// `NetFlowsResponse` — each row is one [`crate::wire::TlsFingerprint`]
/// observation alongside the flow_id it was extracted from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetFingerprintResponse {
    pub result: AdminResult,
    pub entries_jsonl: String,
    pub entries_count: u32,
    pub entries_truncated: bool,
}

/// Trigger payload for "issue me a fresh challenge nonce". Empty
/// today; reserved as a struct so future fields (client version,
/// requested key fingerprint) can be added without an AdminMessage
/// variant bump.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChallengeRequest {}

/// `status` query payload. Empty today; reserved as a struct (not a
/// unit variant) so future read-only fields can be added without an
/// AdminMessage variant bump.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StatusRequest {}

/// `status` reply payload — posture + network state + a rough
/// "last admin action" timer for the operator. `None` means no
/// admin action has been observed since the agent started.
///
/// External audit ASK-009 (lab PR 213): the unsigned `status` carries only
/// what the watchdog and COMBAT recovery need — `posture`,
/// `network_isolation_engaged`, `last_admin_action_secs_ago`,
/// `combat_stage`, `combat_locked` ([`StatusResponse::public`]), and since
/// lab PR 217 `network_isolation_v4` / `network_isolation_v6`. Every
/// other field (the ring drops and rejected records, the netflow pacing and
/// evictions, `FLOW_SOCK_MAP`, the inactive network rules, detect-only, the
/// COMBAT evidence gaps, the encrypted-flow counts) is `None` there and is
/// served by the signed [`TelemetryStatusRequest`] (`audit-read` or
/// `telemetry-read`): a local root without an admin key no longer reads how
/// much the agent is losing. The shape is unchanged; a field appended later
/// is telemetry unless decided otherwise.
///
/// Compatibility (lab PR 193, pinned by the tests
/// `an_older_nn_admin_reads_a_newer_status_reply` and
/// `a_newer_nn_admin_cannot_read_an_older_status_reply`): fields are only
/// appended. An `nn-admin` older than the agent reads the fields it knows
/// (postcard ignores the bytes after them). The reverse does not hold:
/// postcard carries no field count, so `#[serde(default)]` never fills a
/// trailing field an older agent did not send — the reply fails to
/// decode (the watchdog's ping decodes it too, and then fails). The
/// "`None` from an agent older than the field" notes below describe a
/// self-describing decoder; over the admin socket, upgrade the agent with
/// (or before) `nn-admin` and the watchdog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusResponse {
    pub posture: PostureKind,
    pub network_isolation_engaged: bool,
    pub last_admin_action_secs_ago: Option<u64>,
    /// Ring-buffer events dropped since boot, all rings (Tappa 10.8).
    /// `None` from an agent older than the field.
    #[serde(default)]
    pub ringbuf_drops_total: Option<u64>,
    /// `(ring name, dropped)` for the rings that dropped something.
    #[serde(default)]
    pub ringbuf_drops: Option<Vec<(String, u64)>>,
    /// External audit CMB-016: the COMBAT ladder's stage (`INVESTIGATE` /
    /// `NEUTRALIZE` / `ISOLATE`) while an episode is open, else `None`.
    /// `None` also from an agent older than the field.
    #[serde(default)]
    pub combat_stage: Option<String>,
    /// External audit CMB-016: whether the COMBAT is locked (it then needs
    /// a signed `unlock`; an unlocked one decays on its own). `None` from
    /// an agent older than the field.
    #[serde(default)]
    pub combat_locked: Option<bool>,
    /// External audit SNS-008: malformed ring records the agent rejected
    /// since boot (a desynced ring), all rings. `None` from an agent older
    /// than the field.
    #[serde(default)]
    pub ringbuf_rejected_total: Option<u64>,
    /// `(ring, rejected)` for the rings that rejected a record.
    #[serde(default)]
    pub ringbuf_rejected: Option<Vec<(String, u64)>>,
    /// External audit NET-019: netflow rows held back from the rules by
    /// the per-uid pacing since boot (written with
    /// `decision_engine_skipped`). `None` from an agent older than the
    /// field.
    #[serde(default)]
    pub netflow_rows_skipped_total: Option<u64>,
    /// External audit NET-012: pending connects the flow tracker evicted
    /// at capacity since boot. `None` from an agent older than the field.
    #[serde(default)]
    pub netflow_pending_evicted_total: Option<u64>,
    /// External audit NET-009: the network rules that cannot fire in this
    /// build, each with the reason. `None` from an agent older than the
    /// field.
    #[serde(default)]
    pub net_inactive_rules: Option<Vec<String>>,
    /// Lab PR 164: outbound sockets the kernel's `FLOW_SOCK_MAP` holds
    /// without their close seen yet (open sessions and forgotten ones),
    /// its capacity, and the sockets it forgot at least (beyond the
    /// capacity: their closes are not recorded). `None` from an agent
    /// older than the fields, or without the counters.
    #[serde(default)]
    pub flow_sock_pending: Option<u64>,
    #[serde(default)]
    pub flow_sock_capacity: Option<u64>,
    #[serde(default)]
    pub flow_sock_forgotten_min: Option<u64>,
    /// External audit CMB-018 (lab PR 193): whether the agent runs
    /// detect-only — no response action and no COMBAT isolation touches
    /// the system — and what set it (`--detect-only` or `NAME=value` of the
    /// environment variable), as its signed `agent_boot` entry records.
    /// `None` when the agent has no response state (no executor).
    #[serde(default)]
    pub detect_only: Option<bool>,
    #[serde(default)]
    pub detect_only_source: Option<String>,
    /// External audit CMB-027 (lab PR 193): COMBAT stage transitions the
    /// signed audit log did not get when they happened, since boot; of
    /// those, the ones still queued for a late write, and the ones dropped
    /// from the full queue (never written). `None` without a COMBAT ladder.
    #[serde(default)]
    pub combat_evidence_unrecorded: Option<u64>,
    #[serde(default)]
    pub combat_evidence_pending: Option<u64>,
    #[serde(default)]
    pub combat_evidence_dropped: Option<u64>,
    /// External audit NET-017 (lab PR 207): netflow rows recorded since
    /// boot to TCP/853 (DNS over TLS: the names they carry reach no DNS
    /// rule), of those the rows of a known local resolver program (by
    /// image: its upstream), and rows to UDP/443 (QUIC: no TLS handshake
    /// can be read from them). Appended after lab PR 193's fields; `None`
    /// from an agent older than the fields (see the compatibility note
    /// above: a newer `nn-admin` cannot decode an older agent's reply).
    #[serde(default)]
    pub net_dot_rows_total: Option<u64>,
    #[serde(default)]
    pub net_dot_rows_resolver: Option<u64>,
    #[serde(default)]
    pub net_quic_rows_total: Option<u64>,
    /// Lab PR 215: operations the anti-tamper deny hooks let through
    /// undecided since boot (a kernel read a hook needed failed), all
    /// hooks; `None` when the agent does not read the counters (an eBPF
    /// object without `DENY_FAIL_OPEN`) and from an agent older than the
    /// field. Appended after lab PR 207's fields (see the compatibility
    /// note above).
    #[serde(default)]
    pub deny_fail_open_total: Option<u64>,
    /// `(hook, fail-opens)` for the hooks that failed open.
    #[serde(default)]
    pub deny_fail_open: Option<Vec<(String, u64)>>,
    /// Lab PR 217 (capability C18): the COMBAT isolation per IP family, as
    /// the agent's state holds it — set only after the table was read back
    /// (`iptables -S` / `ip6tables -S`) following an engage, cleared only
    /// after a release read back clear. `network_isolation_engaged` is
    /// either of them. Public, like the isolation flag: COMBAT recovery
    /// needs to know an IPv6 hole. `None` from an agent older than the
    /// fields (see the compatibility note above).
    #[serde(default)]
    pub network_isolation_v4: Option<bool>,
    #[serde(default)]
    pub network_isolation_v6: Option<bool>,
    /// Lab PR 218 (external review G-12): the trust level, 0 to 3 (L0 no
    /// enforcement … L3 every mandatory deny hook attached and
    /// self-tested, nothing degraded), recomputed with the degradations
    /// recorded since the boot, and why it is below L3. `None` before the
    /// boot measured it. Appended after lab PR 215's and 217's fields
    /// (which follow lab PR 207's); telemetry (the signed verb only).
    #[serde(default)]
    pub trust_level: Option<u8>,
    #[serde(default)]
    pub trust_reasons: Option<Vec<String>>,
    /// Lab PR 218 (external review P0 C-13 / G-11): every degradation of
    /// this run (a sensor on its fallback, a hook not attached, a stream not
    /// persisted…), each also signed in the audit chain.
    #[serde(default)]
    pub degradations: Option<Vec<String>>,
    /// Lab PR 218: this boot's signed capability manifest, one JSON object
    /// `{"entry_hash": …, "manifest": {…}}` (`nn-admin capabilities`).
    /// `None` before the boot signed it.
    #[serde(default)]
    pub capability_manifest: Option<String>,
    /// Lab PR 219: the exploit post-condition guard — its mode and its
    /// kernel counters since boot. Appended after lab PR 218's fields
    /// (which follow lab PR 215's, 217's and 207's); `None` from an older
    /// agent, and in the unsigned `status` (telemetry).
    #[serde(default)]
    pub exploit_guard: Option<ExploitGuardStatus>,
    /// Lab PR 222: the copy-on-first-write guard (its state, scopes, copies
    /// and skips). Appended after lab PR 219's `exploit_guard` (which
    /// follows lab PR 218's, 217's, 215's and 207's fields); telemetry
    /// (`None` in the unsigned reply, and from an agent without the guard's
    /// code).
    #[serde(default)]
    pub cow_guard: Option<CowGuardStatus>,
    /// Lab PR 223 (EXPERIMENTAL): the exec quarantine — `off`, `enforce`,
    /// `observe`, or `degraded: <why>` — and its counts since boot:
    /// processes the kernel held; resumed, killed, files quarantined;
    /// decided by the default policy (budget expired, file not scannable);
    /// execs the kernel let through on an identity already judged; resumed
    /// on content judged clean earlier; candidates not held (observe mode,
    /// a stale heartbeat, a full ring, a refused signal); scanner deaths.
    /// Appended after lab PR 222's `cow_guard` (lab PR 219's
    /// `exploit_guard`, 218's, 217's, 215's and 207's fields before it);
    /// telemetry (`None` in the unsigned reply).
    #[serde(default)]
    pub execq_state: Option<String>,
    #[serde(default)]
    pub execq_held_total: Option<u64>,
    #[serde(default)]
    pub execq_resumed_total: Option<u64>,
    #[serde(default)]
    pub execq_killed_total: Option<u64>,
    #[serde(default)]
    pub execq_quarantined_total: Option<u64>,
    #[serde(default)]
    pub execq_defaulted_total: Option<u64>,
    #[serde(default)]
    pub execq_known_identity_total: Option<u64>,
    #[serde(default)]
    pub execq_known_hash_total: Option<u64>,
    #[serde(default)]
    pub execq_not_held_total: Option<u64>,
    #[serde(default)]
    pub execq_scanner_deaths_total: Option<u64>,
    /// Lab PR 224 (CM-02): verdicts given to a TCP flow at its connect,
    /// while it was open, since boot; open-flow snapshots the rules
    /// re-judged (long-lived flows, every snapshot interval), and those
    /// due but deferred to a later tick by the per-tick bound; connects
    /// the optional `socket_connect` deny refused in the kernel (`None`
    /// when the deny is off). Appended after lab PR 223's `execq_*` (the
    /// fields of lab PRs 215 to 223 before them, after lab PR 207's); `None`
    /// from an agent older than the fields.
    #[serde(default)]
    pub net_connect_verdicts_total: Option<u64>,
    #[serde(default)]
    pub net_flow_snapshots_total: Option<u64>,
    #[serde(default)]
    pub net_flow_snapshots_deferred_total: Option<u64>,
    #[serde(default)]
    pub net_connect_denied_total: Option<u64>,
    /// Lab PR 225 (CM-16): the ransomware signal since boot — decisive
    /// assessments (NN-L-IMP-001; one per actor and window), shapes counted
    /// toward an actor, bursts of trusted writers not counted, entropy
    /// samplings run. Appended after lab PR 224's counters (lab PRs 215 to
    /// 224 append after lab PR 207's fields); `None` from an agent older
    /// than the fields.
    #[serde(default)]
    pub ransomware_decisive_total: Option<u64>,
    #[serde(default)]
    pub ransomware_signals_total: Option<u64>,
    #[serde(default)]
    pub ransomware_trusted_total: Option<u64>,
    #[serde(default)]
    pub ransomware_samplings_total: Option<u64>,
    /// Lab PR 225 (CM-18): security tools switched off since boot
    /// (NN-L-EVA-001..004) outside a package transaction or an
    /// administrator's session, the sanctioned ones, and the tools'
    /// processes `task_kill` watches now. `None` from an older agent.
    #[serde(default)]
    pub defense_tamper_total: Option<u64>,
    #[serde(default)]
    pub defense_tamper_sanctioned_total: Option<u64>,
    #[serde(default)]
    pub defense_tools_watched: Option<u64>,
    /// Lab PR 226 (EXPERIMENTAL): the exec policy — `off`, `audit`,
    /// `enforce` (with `; N partial` when part of it could not start), or
    /// `degraded: <why>` — and the kernel's counts since boot: execs
    /// refused; execs a deny cell named and allowed ("would deny": audit
    /// mode, an audit cell, a class in audit mode); execs handed to the
    /// exec quarantine; quarantine cells while the quarantine is off;
    /// execs refused on their environment; environment findings reported;
    /// executable mappings refused; mappings reported. Appended after lab
    /// PR 225's fields (the fields of lab PRs 215 to 225 before them, after
    /// lab PR 207's); telemetry (`None` in the unsigned reply).
    #[serde(default)]
    pub execpol_state: Option<String>,
    #[serde(default)]
    pub execpol_denied_total: Option<u64>,
    #[serde(default)]
    pub execpol_would_deny_total: Option<u64>,
    #[serde(default)]
    pub execpol_quarantine_total: Option<u64>,
    #[serde(default)]
    pub execpol_quarantine_inactive_total: Option<u64>,
    #[serde(default)]
    pub execpol_env_denied_total: Option<u64>,
    #[serde(default)]
    pub execpol_env_recorded_total: Option<u64>,
    #[serde(default)]
    pub execpol_map_denied_total: Option<u64>,
    #[serde(default)]
    pub execpol_map_recorded_total: Option<u64>,
    /// Lab PR 226: scripts the exec quarantine refused at exec (enforce
    /// mode: the interpreter would re-read the file after the scan).
    #[serde(default)]
    pub execq_script_refused_total: Option<u64>,
    /// Lab PR 267 (R12a): the priority event bus — each class's queue and
    /// its counts since boot — and the loss counters by stage of an event's
    /// path. Appended after lab PR 226's fields; telemetry (`None` in the
    /// unsigned reply, one byte); `None` from an agent older than the field.
    #[serde(default)]
    pub event_bus: Option<EventBusStatus>,
    /// R12b (lab PR 269): stage 5 per queue — each class's decisions timed
    /// from their record's kernel time against the class's budget — and
    /// the floods of P0 capped per uid (the third review of #471's C3).
    /// Appended after `event_bus` (whose queue rows an older `nn-admin`
    /// decodes unchanged); telemetry (`None` in the unsigned reply, one
    /// byte); `None` from an agent older than the field.
    #[serde(default)]
    pub event_bus_decision: Option<EventBusDecisionStatus>,
    /// R12c (lab PR 270): stage 6 — the response dispatcher's queue, what
    /// it ran and what it did not, the `actions` chain's rows (every
    /// action's signed intent and outcome) — and stage 7, the evidence
    /// writer's queue. Appended after `event_bus_decision`; telemetry
    /// (`None` in the unsigned reply, one byte); `None` from an agent older
    /// than the field.
    #[serde(default)]
    pub response_dispatch: Option<ResponseDispatchStatus>,
    /// Lot 276: the export (`nn-admin export status --key`) — its signed
    /// configuration, its worker, each sink's state and each chain's place,
    /// and stage 8 (rows the export can no longer deliver). Appended after
    /// `response_dispatch`; telemetry (`None` in the unsigned reply, one
    /// byte); `None` from an agent older than the field.
    #[serde(default)]
    pub export: Option<ExportStatus>,
    /// Lot 322: exec environments not read whole (a string or the array
    /// unreadable at the exec's first pass, an unknown call); each one is
    /// also recorded (`NN-L-EXECENV-002`), none refused. With the next
    /// field, appended after `export` (postcard is positional: an older
    /// `nn-admin` reads every byte before them); telemetry (`None` in the
    /// unsigned reply, one byte); `None` from an agent older than the
    /// field.
    #[serde(default)]
    pub execpol_env_unread_total: Option<u64>,
    /// Lot 322: exec-guard runs whose per-task buffer could not be made
    /// (the map full): judged fail-closed. Lot 325 (R5): the execs refused
    /// then (protected targets).
    #[serde(default)]
    pub execpol_lost_total: Option<u64>,
    /// Lot 325 (R2): exec environments the scan could not finish (more
    /// variables than any the kernel accepts: the array grew after the
    /// kernel's count); each recorded (`NN-L-EXECENV-002`, High), refused
    /// at a protected or set-id target. With the next two, appended after
    /// `execpol_lost_total`; telemetry; `None` from an older agent.
    #[serde(default)]
    pub execpol_env_truncated_total: Option<u64>,
    /// Lot 325 (TOCTOU): new images whose environment — the kernel's own
    /// copy — held a staging loader entry the exec's first pass did not
    /// see (killed before their first instruction where the tier refuses
    /// it).
    #[serde(default)]
    pub execpol_env_changed_total: Option<u64>,
    /// Lot 325 (R5): execs let through without their walk (the exec
    /// guards' per-task buffers full; no protected target), each recorded.
    #[serde(default)]
    pub execpol_lost_open_total: Option<u64>,
    /// Lot 325 (the review of #547, F6): file opens the file-open sensor
    /// judged in a run's own buffer because the task's could not be kept
    /// (its map full, or its uid's share taken) — correct, slower. Appended
    /// after `execpol_lost_open_total`; telemetry; `None` from an older
    /// agent.
    #[serde(default)]
    pub open_sensor_per_call_total: Option<u64>,
    /// Lot 341 (alpha 2/4): the response profile in force and where it came
    /// from (`alpha (install manifest)`, `enforcing (signed profile.local)`,
    /// `enforcing (built-in default)`). With the next field, appended after
    /// `open_sensor_per_call_total`; telemetry (`None` in the unsigned
    /// reply, as detect-only); `None` from an older agent.
    #[serde(default)]
    pub profile: Option<String>,
    /// Lot 341: today's records (UTC day) by severity and the responses
    /// they would have run — the summary at the top of `nn-admin status`.
    #[serde(default)]
    pub records_today: Option<RecordsToday>,
    /// Lot 313 (the review of #549, F1): the exec pump's content check of a
    /// running image against the installed shells and interpreters (R020)
    /// — images compared, and execs not compared because the second's
    /// budget was spent (judged by their name); `None` from an agent older
    /// than the fields. Appended after lot 341's `records_today`.
    #[serde(default)]
    pub program_copy_compared_total: Option<u64>,
    #[serde(default)]
    pub program_copy_skipped_total: Option<u64>,
    /// The review of #565 (F2): the kernel-state round's findings its quota
    /// held back since the agent's start, each counted once (counted in one
    /// signed `sole_trace_summary` record per round, and carried into the
    /// next rounds until named), `(kind, count)` for the kinds that held
    /// some back — `bpf_unseen`, `bpf_baseline`, `sysctl_root_prog`,
    /// `kernel_taint`, `cpu_confined` (a held program's records are never
    /// held back). Telemetry; `None` from an agent older than the field.
    /// Appended after lot 313's counters.
    #[serde(default)]
    pub kernel_state_held_back: Option<Vec<(String, u64)>>,
    /// Lot 369: the container runtimes' sealed clones of themselves the
    /// exec pump judged since the agent's start (R004's exemption, lot
    /// 347); `None` from an agent older than the field. Appended after the
    /// review of #565's `kernel_state_held_back`.
    #[serde(default)]
    pub runtime_clones: Option<RuntimeClones>,
    /// Lot 379 (the review of #586, P2-1): the advisories — signed integrity
    /// findings of a kind that degrades no sensor (an admin key left on the
    /// host, the operator's signed sysctl opt-out, a stall of the agent's loop: a paused
    /// machine, or its own memory throttling), each line naming its signed row: listed by `nn-admin
    /// status` on their own, never among `degradations`, in `sensors` or the
    /// trust level. Appended after lot 369's `runtime_clones`; telemetry;
    /// `None` from an older agent.
    #[serde(default)]
    pub advisories: Option<Vec<String>>,
    /// Lot 2.1 (S2 scaffold, the per-tree window): the open trusted-installer window's
    /// process tree — its root, its members, the refusals it kept for the
    /// processes outside it. `None` from an agent older than the field, or
    /// with no window open; filled by lot 2.3. Appended after lot 379's
    /// `advisories`; telemetry.
    #[serde(default)]
    pub installer_window_tree: Option<InstallerWindowTree>,
    /// Lot 2.1 (S2 scaffold, the role marks): the role marks of the executable
    /// images (`common::exec_marks`). `None` from an older agent; filled
    /// by lot 2.2. Telemetry.
    #[serde(default)]
    pub role_marks: Option<RoleMarks>,
    /// Lot 2.1 (S2 scaffold, the kernel-read option): the classes of the kernel-read
    /// option in force (`common::wire::KERNEL_READ_CLASSES`' names), from
    /// the signed rule policy. `None` from an older agent; filled by lot
    /// 2.2. Telemetry.
    #[serde(default)]
    pub kernel_read_refused: Option<Vec<String>>,
}

/// Lot 2.1 (S2 scaffold): [`StatusResponse::installer_window_tree`] — the
/// root (its pid, and its start in clock ticks since boot, as
/// `/proc/<pid>/stat` gives it), how many processes the tree holds and may
/// hold, the refusals the window kept for callers outside the tree
/// (`outsiders_refused`), and the children of members left outside it by a
/// full member map (`left_outside_full`, fail closed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallerWindowTree {
    pub root_pid: u32,
    pub root_start_ticks: u64,
    pub members: u32,
    pub members_max: u32,
    pub outsiders_refused: u64,
    pub left_outside_full: u64,
}

/// Lot 2.1 (S2 scaffold): [`StatusResponse::role_marks`] — the images the
/// agent marked as its roles' (`marked`: the main images, lot 2.2's
/// decision D10), and the role processes alive that lost their role for an
/// executable mapping that was not trusted code (`unmarked_refused`). Lot
/// 2.2 (the review of #644, before any release carried the struct): the
/// preloaded libraries mapped into a role process (`preloaded`, each a
/// signed High advisory), and the cgroup BPF programs not the agent's on
/// its cgroups at the last census (`cgroup_bpf_foreign`, each signed High;
/// `None` before the first census).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleMarks {
    pub marked: u32,
    pub unmarked_refused: u64,
    pub preloaded: u32,
    pub cgroup_bpf_foreign: Option<u32>,
}

/// Lot 369: [`StatusResponse::runtime_clones`] — sealed memfd execs
/// compared whole with an installed runtime (`compared`), kept as its
/// clone (`kept`: R004 has no verdict on them), not compared for the
/// budget (`unverified`), and those whose reads the exec pump did not wait
/// for (`not_read`: R004 judges them fileless). A container host whose
/// containers start while `kept` stays 0 has lost the exemption. Lot 381
/// (appended): of `compared`, those read through another process running
/// the copy (`through`: the exec's own gone); not compared because the copy
/// was gone before the read in runc 1.1's re-exec under an installed
/// runtime (`gone`: kept unverified — R004: root's High, any other uid's
/// Critical); no runtime's copy (`no_runtime`: under no installed runtime
/// or manager, no runtime's length, not sealed — R004 judges them
/// fileless); the review of #588 (F4, appended): not compared and nothing
/// kept (`lost`: the copy gone in any other shape, the parent gone, the
/// process running another file, a thread of it running whose copy was not
/// read — R004 judges them fileless). Every sealed memfd exec is in exactly
/// one of `compared`, `unverified`, `gone`, `lost`, `no_runtime`,
/// `not_read`, once (the review of #588, F3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeClones {
    pub compared: u64,
    pub kept: u64,
    pub unverified: u64,
    pub not_read: u64,
    #[serde(default)]
    pub through: u64,
    #[serde(default)]
    pub gone: u64,
    #[serde(default)]
    pub no_runtime: u64,
    #[serde(default)]
    pub lost: u64,
}

/// Lot 341 (alpha 2/4): the detection records of the current UTC day this
/// agent wrote ([`StatusResponse::records_today`]), counted as they are
/// recorded (a restart starts the count again: `since` says from when).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordsToday {
    /// The UTC day counted (`2026-11-13`).
    pub day: String,
    /// When the count started: 00:00 UTC, or the agent's start that day
    /// (RFC 3339).
    pub since: String,
    /// `(severity, records)`, highest first; severities with none left out.
    pub by_severity: Vec<(String, u64)>,
    /// `(action, records)` of the responses the no-enforcement gate
    /// suppressed (`would have: <action>`), most first.
    pub would_have: Vec<(String, u64)>,
    /// Lot M18 (the review of #676, F1): `(what, records)` of the records
    /// that say what their rule could not verify (the detection record's
    /// `unverified`: `environment`, an R011 record of a module tool whose
    /// environment the exec pump did not read), by what. Appended last,
    /// inside the status's `records_today` (which the pinned status frame
    /// leaves absent): empty from an agent older than the field.
    #[serde(default)]
    pub unverified: Vec<(String, u64)>,
}

/// Lot 276: the export's state ([`StatusResponse::export`];
/// `docs/operator/EXPORT.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportStatus {
    /// `off` (no signed configuration, or `enabled = false`), `on`,
    /// `refused` (its signature did not verify), `failed` (it does not
    /// parse, or its CA file is not the one it pins).
    pub state: String,
    /// Why it is off, refused or failed.
    pub why: Option<String>,
    /// The configuration in one line, and the SHA-256 of its signed text.
    pub config: Option<String>,
    pub config_sha256: Option<String>,
    /// The OCSF version of every record.
    pub ocsf_version: String,
    /// The export worker's state (`ready`, `restarting`, `disabled`,
    /// `unavailable`, `stopped`), as the supervisor says it.
    pub worker: String,
    /// The worker's connects pinned to the receiver's port by Landlock
    /// (measured; `None` before a setup, or without a syslog sink).
    pub port_pinned: Option<bool>,
    pub sinks: Vec<ExportSinkStatus>,
    /// Stage 8: rows the export can no longer deliver (evicted before it
    /// read them, longer than a request carries), every sink together.
    pub lost: u64,
    /// The cursors were last written (RFC 3339), and how many times.
    pub cursors_saved: Option<String>,
    pub cursor_saves: u64,
}

/// One sink of the export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSinkStatus {
    /// `file` or `syslog`.
    pub sink: String,
    /// Where: the file's directory, or `<ip>:<port> (<name>)`.
    pub target: String,
    /// `up`, `connecting`, `down`, `failed`, or `waiting` (no answer yet).
    pub state: String,
    /// Why it is not up (the worker's closed set, in words).
    pub fault: Option<String>,
    /// Rows delivered (written and synced; acknowledged by the receiver's
    /// TCP and settled) and their OCSF records, since the start.
    pub rows: u64,
    pub records: u64,
    /// Of the rows delivered, those whose signature did not verify.
    pub unverified: u64,
    /// Requests that failed, the worker's faults, since the start.
    pub faults: u64,
    /// Stage 8 for this sink.
    pub lost: u64,
    /// The last delivery (RFC 3339).
    pub last_delivery: Option<String>,
    pub chains: Vec<ExportChainStatus>,
}

/// One chain on one sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportChainStatus {
    pub chain: String,
    /// The last row delivered: its file and line (`None`: none yet).
    pub cursor: Option<(u64, u64)>,
    /// Rows sent and not delivered yet.
    pub in_flight: u64,
    /// The chain's bytes after the cursor: how far the sink is behind.
    pub behind_bytes: u64,
    pub lost: u64,
}

/// R12c (lab PR 270): stages 6 and 7 in `nn-admin status --key`
/// ([`StatusResponse::response_dispatch`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseDispatchStatus {
    /// The dispatcher's thread runs.
    pub running: bool,
    /// Responses the queue holds at most, and holds now per severity
    /// (low, medium, high, critical); the most it held.
    pub capacity: u64,
    pub depth: Vec<u64>,
    pub max_depth: u64,
    /// Responses submitted, queued, merged into a queued one of the same
    /// process and action.
    pub submitted: u64,
    pub queued: u64,
    pub merged: u64,
    /// Critical kills the full queue took past its capacity (never
    /// refused); throttles and blocks a kill of their process superseded
    /// (answered so, not a loss).
    pub over_cap: u64,
    pub superseded: u64,
    /// Not run (stage 6), per severity: displaced by a more severe one
    /// from the full queue, refused by it; and not run because the agent
    /// stopped or the dispatcher was down.
    pub displaced: Vec<u64>,
    pub refused: Vec<u64>,
    pub not_run_other: u64,
    /// Taken; of them, run before a more severe one of the same process
    /// (its order kept), and taken by age.
    pub taken: u64,
    pub inherited: u64,
    pub aged: u64,
    /// Queue to start of the action (µs): p50, p99, the largest.
    pub wait_p50_us: Option<u64>,
    pub wait_p99_us: Option<u64>,
    pub wait_max_us: Option<u64>,
    /// Responses run, and the longest run (µs).
    pub executed: u64,
    pub execution_max_us: u64,
    /// The `actions` chain: intent and outcome rows written, rows it could
    /// not take (logged at ERROR instead), intents of an earlier run found
    /// without an outcome at the start, intents a panic left unanswered,
    /// overflow rows, actions between their intent and their outcome now.
    pub intents: u64,
    pub outcomes: u64,
    pub unwritten: u64,
    pub interrupted_at_boot: u64,
    pub abandoned: u64,
    pub overflow_rows: u64,
    pub in_flight: u64,
    /// fsyncs of the actions chain that failed (its rows written; whether
    /// on the disk not known).
    pub sync_failed: u64,
    /// R12c-3: the response workers, the spares started for stalled
    /// actions, the actions running now, the actions stalled now (past the
    /// stall bound) and since the start.
    pub workers: u64,
    pub spares: u64,
    pub active: u64,
    pub stalled_now: u64,
    pub stalled: u64,
    /// Stage 7, the detection writer's queue: its capacity, depth and the
    /// most it held, records of actions taken past the capacity, records
    /// dropped (of them, of actions), the longest wait queue to chain (µs),
    /// records written, appends refused.
    pub evidence_capacity: u64,
    pub evidence_depth: u64,
    pub evidence_max_depth: u64,
    pub evidence_over_cap: u64,
    pub evidence_dropped: u64,
    pub evidence_dropped_acted: u64,
    pub evidence_wait_max_us: u64,
    pub evidence_written: u64,
    pub evidence_append_failed: u64,
    /// Canary access rows the canary writer's full queue did not take.
    pub canary_unwritten: u64,
    /// The dispatcher of slow work: ransomware bursts whose assessment was
    /// prepared off the decision thread, and judged with their I/O where
    /// they were asked (its queue full, or the stop).
    pub ransomware_prepared: u64,
    pub ransomware_inline: u64,
}

impl ResponseDispatchStatus {
    /// Stage 6's count: responses decided and not run.
    pub fn stage6(&self) -> u64 {
        self.displaced.iter().sum::<u64>() + self.refused.iter().sum::<u64>() + self.not_run_other
    }

    /// Stage 7's count: evidence the writers lost — detection records
    /// dropped or refused by the chain, action rows not in their chain,
    /// canary rows not written.
    pub fn stage7(&self) -> u64 {
        self.evidence_dropped + self.evidence_append_failed + self.unwritten + self.canary_unwritten
    }
}

/// Lab PR 267 (R12a): the priority event bus in `nn-admin status --key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventBusStatus {
    /// The queues, P0 first.
    pub queues: Vec<BusQueueStatus>,
    /// Every stage of an event's path where it can be lost (plan §3.4: the
    /// kernel ring, the kernel's budget, the decoder, the bus, the decision,
    /// the response, the evidence writer, the export), with its count since
    /// boot — `None` for a stage no lot counts yet — and where it is counted.
    pub stages: Vec<LossStageCount>,
}

/// One queue of the bus ([`EventBusStatus::queues`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusQueueStatus {
    /// `P0` … `P3`.
    pub priority: String,
    /// `tamper`, `process`, `file`, `network`.
    pub class: String,
    pub capacity: u64,
    /// What a full queue does with a new event.
    pub when_full: String,
    /// Events queued, and dropped because the queue was full.
    pub enqueued: u64,
    pub dropped: u64,
    /// Events in it now, and the most it held.
    pub depth: u64,
    pub max_depth: u64,
    /// The longest an event waited in it, microseconds: since boot, and in
    /// the last sample or two (review #471 B2: the boot's backlog is not
    /// the queue's state).
    pub max_wait_us: u64,
    pub recent_max_wait_us: u64,
    /// Sends that waited for room, and the longest such wait (µs).
    pub waited: u64,
    pub send_wait_max_us: u64,
    /// Events taken by their share ahead of a higher class that held
    /// events (review #471 A2).
    pub ahead: u64,
    /// Repeated denials counted into the one queued (P0; 0 elsewhere —
    /// second review of #471).
    pub coalesced: u64,
    /// Decisions timed, and their latency from queue to decision,
    /// microseconds (`None` before the first).
    pub decided: u64,
    pub latency_p50_us: Option<u64>,
    pub latency_p99_us: Option<u64>,
    pub latency_max_us: Option<u64>,
}

/// R12b (lab PR 269): stage 5 and the per-uid cap of P0's floods in
/// `nn-admin status --key` ([`StatusResponse::event_bus_decision`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventBusDecisionStatus {
    /// The queues, P0 first.
    pub queues: Vec<BusDecisionDelay>,
    /// The floods of P0 (refused operations, `bpf()` calls) queued per uid
    /// and kind each second; the rest are counted (`capped`), not queued.
    pub cap_per_uid: u32,
}

/// One queue's decisions, timed from their record's kernel time
/// ([`EventBusDecisionStatus::queues`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusDecisionDelay {
    /// `P0` … `P3`.
    pub priority: String,
    /// The class's budget: a decision later than this after the kernel
    /// recorded the event is counted late (microseconds).
    pub budget_us: u64,
    /// Decisions timed, and those whose event had no record time to time
    /// them from (a UDP flow's row).
    pub timed: u64,
    pub untimed: u64,
    /// The delay, record to the end of its decision (µs): p50, p99, the
    /// largest; `None` before the first.
    pub delay_p50_us: Option<u64>,
    pub delay_p99_us: Option<u64>,
    pub delay_max_us: Option<u64>,
    /// Decisions later than the budget (stage 5's count).
    pub over_budget: u64,
    /// P0: the floods counted past their uid's cap, not queued; 0
    /// elsewhere.
    pub capped: u64,
}

/// One stage of an event's path ([`EventBusStatus::stages`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LossStageCount {
    /// 1 to 8, the plan's order.
    pub stage: u8,
    pub name: String,
    /// Events lost there since boot; `None`: not counted yet.
    pub total: Option<u64>,
    /// Where it is counted, or the lot that will count it.
    pub source: String,
}

/// Lab PR 219: the exploit post-condition guard in `nn-admin status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploitGuardStatus {
    /// `detect`, `enforce`, `off`, `unavailable: <reason>`, `not started`.
    pub mode: String,
    /// Calls judged at `sys_exit`.
    pub checked_total: u64,
    /// `sys_enter`s of fully privileged tasks (not judged).
    pub skipped_privileged_total: u64,
    /// Anomalies found (recorded or over a task's record budget).
    pub anomalies_total: u64,
    /// Tasks sent `SIGKILL` (enforce).
    pub kills_total: u64,
    /// Tasks the task map could not keep: strict's new tasks a full map
    /// left untracked, or lite's records its LRU map evicted (re-taken at
    /// the next hook: degraded evidence). One variant runs at a time.
    pub untracked_total: u64,
    /// Lite: privilege uses judged (`capable`, exec, guarded `file_open`).
    pub use_checks_total: u64,
    /// Lite enforce: uses refused (`-EPERM`).
    pub denied_total: u64,
}

impl StatusResponse {
    /// Lab PR 217: [`Self::public`] with the isolation per IP family (and
    /// `network_isolation_engaged` set to either of them).
    pub fn with_isolation_families(mut self, v4: bool, v6: bool) -> Self {
        self.network_isolation_engaged = v4 || v6;
        self.network_isolation_v4 = Some(v4);
        self.network_isolation_v6 = Some(v6);
        self
    }

    /// External audit ASK-009 (lab PR 213): the reply to the unsigned
    /// `status` — the posture, the isolation, the last admin action and the
    /// COMBAT stage and lock, the telemetry withheld (`None`; the signed
    /// [`TelemetryStatusRequest`] serves it). Every field is named here, so
    /// a field appended to the struct must be placed on one side or the
    /// other.
    pub fn public(
        posture: PostureKind,
        network_isolation_engaged: bool,
        last_admin_action_secs_ago: Option<u64>,
        combat_stage: Option<String>,
        combat_locked: Option<bool>,
    ) -> Self {
        Self {
            posture,
            network_isolation_engaged,
            last_admin_action_secs_ago,
            combat_stage,
            combat_locked,
            ringbuf_drops_total: None,
            ringbuf_drops: None,
            ringbuf_rejected_total: None,
            ringbuf_rejected: None,
            netflow_rows_skipped_total: None,
            netflow_pending_evicted_total: None,
            net_inactive_rules: None,
            flow_sock_pending: None,
            flow_sock_capacity: None,
            flow_sock_forgotten_min: None,
            detect_only: None,
            detect_only_source: None,
            combat_evidence_unrecorded: None,
            combat_evidence_pending: None,
            combat_evidence_dropped: None,
            net_dot_rows_total: None,
            net_dot_rows_resolver: None,
            net_quic_rows_total: None,
            deny_fail_open_total: None,
            deny_fail_open: None,
            network_isolation_v4: None,
            network_isolation_v6: None,
            trust_level: None,
            trust_reasons: None,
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
            installer_window_tree: None,
            role_marks: None,
            kernel_read_refused: None,
            execq_script_refused_total: None,
            event_bus: None,
            event_bus_decision: None,
            response_dispatch: None,
            export: None,
            profile: None,
            records_today: None,
        }
    }

    /// The fields [`Self::public`] withholds are all `None` (an unsigned
    /// reply of this build, or of an agent older than all of them).
    pub fn telemetry_withheld(&self) -> bool {
        let mut public = Self::public(
            self.posture,
            self.network_isolation_engaged,
            self.last_admin_action_secs_ago,
            self.combat_stage.clone(),
            self.combat_locked,
        );
        // Lab PR 217: public fields, passed through.
        public.network_isolation_v4 = self.network_isolation_v4;
        public.network_isolation_v6 = self.network_isolation_v6;
        *self == public
    }
}

/// External audit ASK-009 (lab PR 213): the postcard index of
/// [`AdminMessage::StatusResponse`], the first byte of its frame body. The
/// same with and without `debug-trigger` (pinned by
/// `production_discriminants_do_not_depend_on_debug_trigger`).
pub const STATUS_RESPONSE_INDEX: u32 = 5;

/// The two leading fields of a [`StatusResponse`]: every agent has sent
/// them first and always will (fields are only appended).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusLiveness {
    pub posture: PostureKind,
    pub network_isolation_engaged: bool,
}

/// Why a reply body is not a status reply ([`decode_status_liveness`]).
#[derive(Debug)]
pub enum StatusLivenessError {
    /// The body does not start with a variant index and the two leading
    /// fields.
    Postcard(postcard::Error),
    /// Another variant than [`AdminMessage::StatusResponse`].
    NotAStatusResponse { index: u32 },
}

impl core::fmt::Display for StatusLivenessError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Postcard(e) => write!(f, "not a status reply: {e}"),
            Self::NotAStatusResponse { index } => write!(
                f,
                "unexpected reply variant {index} (wanted StatusResponse, {STATUS_RESPONSE_INDEX})"
            ),
        }
    }
}

impl std::error::Error for StatusLivenessError {}

/// External audit ASK-009 (lab PR 213): the watchdog's view of a `status`
/// reply — its variant index and its two leading fields, the rest ignored.
/// A ping then does not depend on the fields appended to [`StatusResponse`]
/// since the agent was built: a watchdog newer than the agent reads an
/// older agent's reply (a full decode fails on the fields the older agent
/// did not send: postcard has no field count), and one older reads a newer
/// agent's. `body` is the frame body, after the 4-byte length.
pub fn decode_status_liveness(body: &[u8]) -> Result<StatusLiveness, StatusLivenessError> {
    let (index, rest) =
        postcard::take_from_bytes::<u32>(body).map_err(StatusLivenessError::Postcard)?;
    if index != STATUS_RESPONSE_INDEX {
        return Err(StatusLivenessError::NotAStatusResponse { index });
    }
    postcard::take_from_bytes::<StatusLiveness>(rest)
        .map(|(liveness, _)| liveness)
        .map_err(StatusLivenessError::Postcard)
}

/// Lab PR 216: the postcard index of [`AdminMessage::LoopProgressResponse`]
/// (pinned by `production_discriminants_do_not_depend_on_debug_trigger`).
pub const LOOP_PROGRESS_RESPONSE_INDEX: u32 = 53;

/// Lab PR 216: the watchdog's read of a [`LoopProgressResponse`] frame
/// body — the variant index, then the fields it knows; fields a newer agent
/// appends are trailing bytes, ignored. Another variant is
/// [`StatusLivenessError::NotAStatusResponse`] with its index.
pub fn decode_loop_progress(body: &[u8]) -> Result<LoopProgressResponse, StatusLivenessError> {
    let (index, rest) =
        postcard::take_from_bytes::<u32>(body).map_err(StatusLivenessError::Postcard)?;
    if index != LOOP_PROGRESS_RESPONSE_INDEX {
        return Err(StatusLivenessError::NotAStatusResponse { index });
    }
    postcard::take_from_bytes::<LoopProgressResponse>(rest)
        .map(|(progress, _)| progress)
        .or_else(|_| {
            // an agent older than the field (lot 353): its two
            postcard::take_from_bytes::<LoopProgressV1>(rest).map(|(v1, _)| LoopProgressResponse {
                iterations: v1.iterations,
                since_last_ms: v1.since_last_ms,
                unsigned_ms: 0,
            })
        })
        .map_err(StatusLivenessError::Postcard)
}

/// Debug-only escape hatch: forces the agent's posture state machine
/// into the named state. Used by the integration test harness; never
/// available in production builds. Gated by the `debug-trigger`
/// Cargo feature on both this crate and the agent.
#[cfg(feature = "debug-trigger")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DebugForcePosture {
    Observing,
    Alerted,
    Engaged,
    Combat,
}

/// One side's complete protocol surface. Client requests and server
/// responses are unified into a single enum so the framing helpers
/// can serialize either with no duplication.
///
/// Wire ordering note: the postcard discriminant is a varint over
/// the variant index. We never reorder variants — appending only.
///
/// `Copy` is intentionally NOT derived: Tappa 8 A7's
/// [`ShutdownRequest`] variant carries a `Vec<KeyedSignature>` for
/// the quorum payload, which is heap-backed and therefore not
/// `Copy`. Existing callers all consume `AdminMessage` by move
/// (encoder/decoder paths) or by `&` (test exhaustiveness checks),
/// so dropping `Copy` is source-compatible.
/// FIM-009 self-upgrade (§15.1) — signed trusted-installer grant
/// request. Carries the full [`SignedPayload`] (`op =
/// TrustedInstallerGrant`, `extra = TrustedInstallerGrant { window_secs
/// }`) plus the signature quorum. Verified 1-of-N (M=1) today — like
/// COMBAT reactivation — but expressed through the quorum path so M can
/// be raised without re-architecting. Required role:
/// [`crate::admin_signed_payload::Role::TrustedInstaller`]. On
/// verify the agent arms the TTL'd FS-pin override and downgrades
/// NN-L-FIM-009 for its OWN units for the (clamped) window's duration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedInstallerGrantRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Lot 2.1 (S2 scaffold, the per-tree window) — the signed trusted-installer grant for
/// one process tree: `payload` is an `OperationCode::TrustedInstallerTreeGrant`
/// (its extra names the root), verified like
/// [`TrustedInstallerGrantRequest`] (1-of-N,
/// [`crate::admin_signed_payload::Role::TrustedInstaller`]). Replied to
/// with [`AdminMessage::TrustedInstallerGrantResult`]. Declared by the
/// scaffold: an agent before lot 2.3 answers `UnknownOperation`, an agent
/// older than the variant closes the connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedInstallerTreeGrantRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Lot 2.3b (the design's section 2): what a member asks of the agent
/// inside its window ([`WindowControlRequest`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WindowAction {
    /// Both roles stand down: the agent signs the record, writes the
    /// watchdog's stand-down and exits; nothing restarts them.
    Stop,
    /// The agent exits with the controlled-restart reason, and the
    /// watchdog starts it again at once.
    Restart,
}

/// Lot 2.3b — the controlled stop or restart of the agent, asked by a
/// member of the open window per process tree. Not signed: the agent
/// authenticates the asker by its pidfd (the socket's peer, its start),
/// its member entry and the window's `generation`. Replied to with
/// [`AdminMessage::WindowReply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowControlRequest {
    pub generation: u64,
    pub action: WindowAction,
}

/// Lot 2.3b: the action a lease lets PID 1 perform on one of our units'
/// enablement links ([`WindowLeaseRequest`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseAction {
    /// The link's removal (`systemctl disable`).
    Remove,
    /// The link's creation (`systemctl enable`): never refused, so no lease
    /// is armed for it (the reply says so).
    Create,
}

/// Lot 2.3b — a single-use lease for PID 1's action on one of our units'
/// enablement links (`link`: its absolute path, in a `*.wants` or
/// `*.requires` directory), asked by a member of the open window and
/// authenticated as [`WindowControlRequest`]. Bound to that link, that
/// action and `generation`, consumed by its first use, void after a few
/// seconds. Replied to with [`AdminMessage::WindowReply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowLeaseRequest {
    pub generation: u64,
    pub link: String,
    pub action: LeaseAction,
}

/// Lot 2.4b — an upgrade's successors, named by the window's root (our
/// installer: `install.sh --upgrade`) just before it asks the controlled
/// stop: `agent` and `watchdog` are the absolute paths of the new role
/// binaries it staged beside the installed ones. The agent opens each,
/// hashes it through that descriptor against the tree's `MANIFEST.sha256`
/// and registers that descriptor's inode, so the deny hooks it leaves
/// pinned through the upgrade take the new binaries for the roles'
/// successors (the handover). Authenticated as [`WindowControlRequest`],
/// and only from the window's root's own request line. Replied to with
/// [`AdminMessage::WindowReply`]; an agent that does not know it (an older
/// release) leaves the upgrade to drop the hooks first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSuccessorRequest {
    pub generation: u64,
    pub agent: String,
    pub watchdog: String,
}

/// Lot 2.4d (the review of #677, F1) — the pending install manifest a
/// package upgrade's pre-unpack hook staged beside the install manifest
/// (`install-manifest.pending.json.nn-new`), handed to the running agent
/// with the SHA-256 of the bytes the hook wrote. The agent checks the
/// digest and the manifest it binds to, copies it into a file of its own
/// whose inode it protects before the file has a name, and puts it in
/// place: no process outside a window can write, replace or remove it
/// while the agent runs. Authenticated as [`WindowControlRequest`].
/// Replied to with [`AdminMessage::WindowReply`]; an agent that does not
/// know it (an older release) leaves the hook to write none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowPendingRequest {
    pub generation: u64,
    pub sha256: String,
}

/// Lot 2.3b: the longest [`WindowReply::detail`] the agent sends.
pub const MAX_WINDOW_DETAIL: usize = 4096;

/// Lot 2.3b — the agent's reply to a tree grant, a controlled stop or
/// restart, and a lease: the result, the window's generation (0: none),
/// and what the agent found (a refusal's reason, the files the pre-grant
/// check named), at most [`MAX_WINDOW_DETAIL`] bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowReply {
    pub result: AdminResult,
    pub generation: u64,
    pub detail: String,
}

impl WindowReply {
    /// A reply whose `detail` is cut to [`MAX_WINDOW_DETAIL`] bytes, at a
    /// character's boundary.
    pub fn new(result: AdminResult, generation: u64, detail: &str) -> Self {
        let mut end = detail.len().min(MAX_WINDOW_DETAIL);
        while !detail.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            result,
            generation,
            detail: detail[..end].to_string(),
        }
    }
}

/// Largest overlay `nn-admin config overlay set` carries (fits the frame
/// with the payload and two signatures). Overlays are short lists.
pub const MAX_OVERLAY_BYTES: usize = 32 * 1024;

/// Tappa 10.8 — store a signed operator overlay. `payload` is a
/// `ConfigOverlaySet` payload (kind + SHA-256 + length of `content`) signed
/// over the server challenge; `content` is the overlay text. The agent
/// verifies the quorum (role `config-manage`, 1-of-N), checks that
/// `content` matches the signed hash and parses as that overlay kind, then
/// writes the overlay and its signature file itself. It takes effect at the
/// next agent start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigOverlaySetRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
    pub content: String,
}

/// Reply to [`ConfigOverlaySetRequest`]. `result` is the authentication
/// outcome; `stored` says whether the overlay and its signature were
/// written (a verified request can still be refused: content that does not
/// match the signed hash or does not parse as that overlay kind);
/// `message` names the files written, or why nothing was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigOverlaySetResponse {
    pub result: AdminResult,
    pub stored: bool,
    pub message: String,
}

// ── External audit CMB-016 — undoing a response ───────────────────
//
// Three signed verbs, 1-of-N: `response status` (read-only, `audit-read`),
// `response release` and `response restore` (`response-manage`). The agent runs them; nothing is done by the CLI.

/// Most rows of each list a [`ResponseStatusResponse`] carries (the
/// newest); the totals say how many there are.
pub const MAX_RESPONSE_STATUS_ROWS: usize = 100;

/// Signed `response status` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseStatusRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// One process the agent moved into its `blocked` or `throttled` scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainedProcessWire {
    pub pid: u32,
    /// `blocked` or `throttled`.
    pub scope: String,
    /// The cgroup it came from (`/system.slice/foo.service`).
    pub origin: String,
    /// Unix time of the move.
    pub since: u64,
    /// The pid still names the process that was moved (same start time).
    pub running: bool,
}

/// One entry of the quarantine vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedFileWire {
    pub vault_id: String,
    pub original_path: String,
    pub size_bytes: u64,
    pub captured_at: u64,
}

/// Reply to [`ResponseStatusRequest`]. The lists are empty unless
/// `result` is `Success`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseStatusResponse {
    pub result: AdminResult,
    pub contained: Vec<ContainedProcessWire>,
    pub contained_total: u32,
    pub quarantined: Vec<QuarantinedFileWire>,
    pub quarantined_total: u32,
    /// As in [`StatusResponse::combat_stage`].
    pub combat_stage: Option<String>,
    /// As in [`StatusResponse::combat_locked`].
    pub combat_locked: Option<bool>,
}

/// Lot 379 (pre-alpha F7-1): signed `integrity acknowledge` request
/// (`IntegrityAcknowledgeExtra { through_row, note }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityAcknowledgeRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Reply to [`IntegrityAcknowledgeRequest`]: `acknowledged` held findings
/// the acknowledgement covers (0: refused, `message` says why), the ones
/// `still_held` after it (signed after its row), and what was done.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityAcknowledgeResponse {
    pub result: AdminResult,
    pub acknowledged: u64,
    pub still_held: u64,
    pub message: String,
}

/// Signed `response release` request (`ResponseReleaseExtra { pid }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseReleaseRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Reply to [`ResponseReleaseRequest`]. `released` is true when the
/// process went back to the cgroup it came from; `message` says what was
/// done, or why not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseReleaseResponse {
    pub result: AdminResult,
    pub released: bool,
    pub message: String,
}

/// Signed `response restore` request (`ResponseRestoreExtra { vault_id,
/// to }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseRestoreRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Reply to [`ResponseRestoreRequest`]. `path` is where the file was
/// written when `restored`; `message` says why not otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseRestoreResponse {
    pub result: AdminResult,
    pub restored: bool,
    pub path: String,
    pub message: String,
}

/// External audit ASK-009 (lab PR 213) — signed `status --key` /
/// `net status --key`: the telemetry the unsigned `status` withholds.
/// 1-of-N, `audit-read` or `telemetry-read`; one audit row per request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryStatusRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Reply to [`TelemetryStatusRequest`]: `status` is the whole
/// [`StatusResponse`], the telemetry filled in, when `result` is
/// `Success`, else `None`. Last field, so the fields later appended to
/// [`StatusResponse`] stay at the end of the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryStatusResponse {
    pub result: AdminResult,
    pub status: Option<StatusResponse>,
}

/// Lab PR 216 (capability C23): the watchdog's event-loop progress query.
/// Unsigned, read-only, sent on the connection of its STATUS ping right
/// after the status reply. The STATUS reply proves only that the admin
/// socket's task answers; it runs beside the agent's event loop on the
/// multi-thread runtime, so a loop that stands still behind a blocked
/// `process_event` answered every ping. Empty, like [`StatusRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LoopProgressRequest {}

/// Reply to [`LoopProgressRequest`]: how many times the agent's event loop
/// has gone round since the agent started (0 until it is entered: the agent
/// is still starting), and how long ago (milliseconds) the last round
/// began — since the agent started while `iterations` is 0. The loop goes
/// round at least every 5 s on an idle host (its telemetry-task check), so
/// a counter that does not move over three pings 30 s apart is a loop
/// that stands still. Fields are only appended.
///
/// Lot 353 (the review of #563, F1): `unsigned_ms`, how long the agent's
/// signed records have been failing (its oldest failing log's first failed
/// append; 0 when every signed log takes its rows) — a signing failure is
/// never silent, the watchdog records it. An older agent's reply has no
/// such field ([`decode_loop_progress`]: 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LoopProgressResponse {
    pub iterations: u64,
    pub since_last_ms: u64,
    #[serde(default)]
    pub unsigned_ms: u64,
}

/// The reply of an agent before lot 353 (two fields).
#[derive(Deserialize)]
struct LoopProgressV1 {
    iterations: u64,
    since_last_ms: u64,
}

/// Lab PR 217 (NN-AUD-243 residue, capability C17) — signed `unlock`: the
/// release of COMBAT, signed over a [`SignedPayload`] with
/// `op = Unlock` (`extra = Unlock {}`) like every other admin operation —
/// the challenge, the time, the install and the operation inside the signed
/// scope — 1-of-N, `Role::Unlock`. Replaces [`UnlockRequest`] (a signature
/// over the bare nonce), which the agent now refuses
/// ([`UnlockResult::LegacyProtocolRefused`]). The audit row of the release
/// names the signer's fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedUnlockRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Lab PR 222 — the copy-on-first-write guard, as `status --key` shows it
/// ([`StatusResponse::cow_guard`]). Telemetry: withheld by the unsigned
/// `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CowGuardStatus {
    /// `off` (no signed `cow-guard.local`, or `enabled = false`),
    /// `running`, `failed: <why>` (configured, could not start), `stopped:
    /// <why>` (it stopped after the start: the group was closed).
    pub state: String,
    /// Where the writers' open flags come from (`proc_syscall`, or why
    /// they cannot be read: every open is then treated as a write).
    pub flags_source: String,
    /// Restores run on their own when COMBAT neutralizes ransomware.
    pub auto_restore: bool,
    pub scopes: Vec<CowScopeStatus>,
    /// Counters since the start, by name (copies, skips by reason, answer
    /// latencies in microseconds, restores) — named, so a counter added
    /// later needs no new field.
    pub counters: Vec<(String, u64)>,
}

/// One protected scope of [`CowGuardStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CowScopeStatus {
    pub path: String,
    /// `dirs`, `mount` or `filesystem`.
    pub mark: String,
    pub journal: String,
    /// `reflink` when the journal's filesystem shares extents (`FICLONE`
    /// worked at the start), else `copy` (files up to the copy cap).
    pub copy_method: String,
    /// Directories marked (`dirs`), else 1.
    pub marks: u64,
    pub budget_bytes: u64,
    pub used_bytes: u64,
    pub entries: u64,
    pub objects: u64,
}

/// Signed `remediate ransomware` request (`RemediateRansomwareExtra`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediateRansomwareRequest {
    pub payload: SignedPayload,
    pub signatures: Vec<KeyedSignature>,
}

/// Reply to [`SignedUnlockRequest`]. `result` is `Success` only when the
/// release was carried out and read back — the COMBAT chain gone from both
/// tables (`iptables -S` / `ip6tables -S`) — and [`AdminResult::ActionFailed`]
/// when the request verified but the teardown did not leave the tables
/// clear (the posture then stays COMBAT); any other value is the
/// authentication refusal. `released` repeats it; `isolation_v4` /
/// `isolation_v6` are what the agent's per-family isolation state says after
/// the call; `message` names what was done, or why not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedUnlockResponse {
    pub result: AdminResult,
    pub released: bool,
    pub isolation_v4: bool,
    pub isolation_v6: bool,
    pub message: String,
}

/// One file of a restore: what was done with it and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CowRestoreRow {
    pub path: String,
    /// `restored_in_place`, `recreated`, `kept_both`, `unchanged`,
    /// `refused`, `skipped` (a dry run says what it would do, prefixed
    /// `would_`).
    pub action: String,
    /// The journal entry restored from.
    pub entry: u64,
    pub detail: String,
    /// Where the original was written when both were kept.
    pub beside: Option<String>,
    /// Where an encrypted copy the attack left (renamed) was moved.
    pub evidence: Option<String>,
    pub sha256_original: String,
    /// SHA-256 of the file after the restore (`None`: not written).
    pub sha256_after: Option<String>,
}

/// Reply to [`RemediateRansomwareRequest`]. `rows` lists the first files
/// (at most [`REMEDIATE_ROWS_MAX`]); every file has its own signed audit
/// row (`cow_restore`) whatever the list shows. `done`: something was
/// restored (or, in a dry run, would be).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediateRansomwareResponse {
    pub result: AdminResult,
    pub done: bool,
    pub message: String,
    pub rows: Vec<CowRestoreRow>,
    pub rows_total: u32,
    pub restored: u32,
    pub recreated: u32,
    pub kept_both: u32,
    pub unchanged: u32,
    pub refused: u32,
    pub skipped: u32,
}

/// Files listed in a [`RemediateRansomwareResponse`] (the frame body is
/// 64 KiB at most).
pub const REMEDIATE_ROWS_MAX: usize = 120;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdminMessage {
    // ── client → server ────────────────────────────────────────
    /// "Mint me a fresh nonce." Triggers [`Challenge`] reply.
    ChallengeRequest(ChallengeRequest),
    /// "Here is my Ed25519 sig over the last nonce." Triggers
    /// [`UnlockResult`] reply.
    Unlock(UnlockRequest),
    /// "Tell me the agent's posture + network state." Triggers
    /// [`StatusResponse`] reply.
    Status(StatusRequest),

    // ── server → client ────────────────────────────────────────
    Challenge(Challenge),
    UnlockResult(UnlockResult),
    StatusResponse(StatusResponse),

    // ── Tappa 8 commit A7 — appended last to preserve every
    //    prior variant's postcard discriminant. New variants in
    //    future Tappa-8 commits (force-posture production,
    //    rotate-keys, audit-read) likewise append below.
    /// Signed shutdown request (design §10.2). Triggers
    /// [`AdminMessage::ShutdownResult`] reply.
    ShutdownRequest(ShutdownRequest),
    /// Reply to [`AdminMessage::ShutdownRequest`]. Uses the
    /// superset [`AdminResult`] so future Tappa 8 wire variants
    /// can be added without bumping the wire schema.
    ShutdownResult(AdminResult),
    /// Tappa 8 commit A10 — signed production force-posture
    /// request (design §4 + §12.2). Triggers
    /// [`AdminMessage::ForcePostureResult`] reply. Distinct from
    /// the existing `cfg(debug-trigger)` `DebugForcePosture`
    /// variant; both stay.
    ForcePostureRequest(ForcePostureRequest),
    /// Reply to [`AdminMessage::ForcePostureRequest`].
    ForcePostureResult(AdminResult),
    /// Tappa 8 commit A13 — signed key-rotation add request.
    /// Triggers [`AdminMessage::RotateKeysAddResult`].
    RotateKeysAddRequest(RotateKeysAddRequest),
    /// Reply to [`AdminMessage::RotateKeysAddRequest`].
    RotateKeysAddResult(AdminResult),
    /// Tappa 8 commit A13 — signed key-rotation revoke request.
    /// Triggers [`AdminMessage::RotateKeysRevokeResult`].
    RotateKeysRevokeRequest(RotateKeysRevokeRequest),
    /// Reply to [`AdminMessage::RotateKeysRevokeRequest`].
    RotateKeysRevokeResult(AdminResult),
    /// Tappa 9 commit C6 — signed FIM baseline (re)compute
    /// request. Triggers [`AdminMessage::FimBaselineResult`].
    FimBaselineRequest(FimBaselineRequest),
    /// Reply to [`AdminMessage::FimBaselineRequest`].
    FimBaselineResult(AdminResult),
    /// Tappa 9 commit C6 — signed FIM drift-log read request.
    /// Triggers [`AdminMessage::FimReportResponse`].
    FimReportRequest(FimReportRequest),
    /// Reply to [`AdminMessage::FimReportRequest`] — carries
    /// the chained JSONL body on success.
    FimReportResponse(FimReportResponse),
    /// Tappa 9 commit C7 — signed FIM in-process status request
    /// (C6 deferral). Triggers [`AdminMessage::FimStatusResponse`].
    FimStatusRequest(FimStatusRequest),
    /// Reply to [`AdminMessage::FimStatusRequest`] — carries the
    /// live status snapshot.
    FimStatusResponse(FimStatusResponse),
    /// Tappa 9.5 commit K6 — signed canary deploy request.
    /// Triggers [`AdminMessage::CanaryDeployResponse`].
    CanaryDeployRequest(CanaryDeployRequest),
    /// Reply to [`AdminMessage::CanaryDeployRequest`] — carries
    /// the freshly-allocated `canary_id` on success.
    CanaryDeployResponse(CanaryDeployResponse),
    /// Tappa 9.5 commit K6 — signed canary list request.
    /// Triggers [`AdminMessage::CanaryListResponse`].
    CanaryListRequest(CanaryListRequest),
    /// Reply to [`AdminMessage::CanaryListRequest`] — carries
    /// the chained registry JSONL body on success.
    CanaryListResponse(CanaryListResponse),
    /// Tappa 9.5 commit K6 — signed canary burn request.
    /// Triggers [`AdminMessage::CanaryBurnResult`].
    CanaryBurnRequest(CanaryBurnRequest),
    /// Reply to [`AdminMessage::CanaryBurnRequest`]. Uses the
    /// bare `AdminResult` superset; no per-op state to surface
    /// beyond success/failure.
    CanaryBurnResult(AdminResult),
    /// Tappa 9.5 commit K6 — signed canary refresh request.
    /// Triggers [`AdminMessage::CanaryRefreshResult`].
    CanaryRefreshRequest(CanaryRefreshRequest),
    /// Reply to [`AdminMessage::CanaryRefreshRequest`]. Bare
    /// `AdminResult` — same rationale as `CanaryBurnResult`.
    CanaryRefreshResult(AdminResult),
    /// Tappa 10 (N7) — signed NetFlows chain read request.
    /// Triggers [`AdminMessage::NetFlowsResponse`].
    NetFlowsRequest(NetFlowsRequest),
    /// Reply to [`AdminMessage::NetFlowsRequest`] — carries the
    /// chained JSONL body + truncation flag.
    NetFlowsResponse(NetFlowsResponse),
    /// Tappa 10 (N7) — signed listener snapshot request.
    /// Triggers [`AdminMessage::NetListenersResponse`].
    NetListenersRequest(NetListenersRequest),
    /// Reply to [`AdminMessage::NetListenersRequest`] —
    /// listener-snapshot JSONL body.
    NetListenersResponse(NetListenersResponse),
    /// Tappa 10 (N7) — signed DNS-attribution lookup request.
    /// Triggers [`AdminMessage::NetResolveResponse`].
    NetResolveRequest(NetResolveRequest),
    /// Reply to [`AdminMessage::NetResolveRequest`] — single-
    /// shot reply carrying the resolved qname or `None`.
    NetResolveResponse(NetResolveResponse),
    /// Tappa 10 (N7) — signed TLS fingerprint dump request.
    /// Triggers [`AdminMessage::NetFingerprintResponse`].
    NetFingerprintRequest(NetFingerprintRequest),
    /// Reply to [`AdminMessage::NetFingerprintRequest`] —
    /// fingerprint-observation JSONL body.
    NetFingerprintResponse(NetFingerprintResponse),
    /// FIM-009 self-upgrade (§15.1) — signed trusted-installer grant
    /// request. Triggers [`AdminMessage::TrustedInstallerGrantResult`].
    TrustedInstallerGrantRequest(TrustedInstallerGrantRequest),
    /// Reply to [`AdminMessage::TrustedInstallerGrantRequest`]. Bare
    /// [`AdminResult`] superset (success / verify-failure variants).
    TrustedInstallerGrantResult(AdminResult),
    /// Tappa 9.0.b — signed detections read request. Triggers
    /// [`AdminMessage::DetectionsResponse`].
    DetectionsRequest(DetectionsRequest),
    /// Reply to [`AdminMessage::DetectionsRequest`] — the persisted
    /// detection records (newest-first JSONL body) on success.
    DetectionsResponse(DetectionsResponse),
    /// Tappa 9.0.c — signed detection triage status-change request.
    /// Triggers [`AdminMessage::DetectionSetStatusResponse`].
    DetectionSetStatusRequest(DetectionSetStatusRequest),
    /// Reply to [`AdminMessage::DetectionSetStatusRequest`] — the ack
    /// (id + new status) on success.
    DetectionSetStatusResponse(DetectionSetStatusResponse),
    /// Tappa 10.8 — signed overlay store request. Triggers
    /// [`AdminMessage::ConfigOverlaySetResult`].
    ConfigOverlaySetRequest(ConfigOverlaySetRequest),
    /// Reply to [`AdminMessage::ConfigOverlaySetRequest`].
    ConfigOverlaySetResponse(ConfigOverlaySetResponse),
    /// External audit CMB-016 — signed read of what the response layer
    /// holds. Triggers [`AdminMessage::ResponseStatusResponse`].
    ResponseStatusRequest(ResponseStatusRequest),
    /// Reply to [`AdminMessage::ResponseStatusRequest`].
    ResponseStatusResponse(ResponseStatusResponse),
    /// External audit CMB-016 — signed release of a contained process.
    /// Triggers [`AdminMessage::ResponseReleaseResponse`].
    ResponseReleaseRequest(ResponseReleaseRequest),
    /// Reply to [`AdminMessage::ResponseReleaseRequest`].
    ResponseReleaseResponse(ResponseReleaseResponse),
    /// External audit CMB-016 — signed restore of a quarantined file.
    /// Triggers [`AdminMessage::ResponseRestoreResponse`].
    ResponseRestoreRequest(ResponseRestoreRequest),
    /// Reply to [`AdminMessage::ResponseRestoreRequest`].
    ResponseRestoreResponse(ResponseRestoreResponse),
    /// External audit ASK-009 (lab PR 213) — signed read of the telemetry
    /// the unsigned `status` withholds. Triggers
    /// [`AdminMessage::TelemetryStatusResponse`].
    TelemetryStatusRequest(TelemetryStatusRequest),
    /// Reply to [`AdminMessage::TelemetryStatusRequest`].
    TelemetryStatusResponse(TelemetryStatusResponse),
    /// Lab PR 216 — unsigned event-loop progress query (the watchdog's,
    /// after its STATUS ping). Triggers
    /// [`AdminMessage::LoopProgressResponse`]. An agent older than the
    /// variant cannot decode it and closes the connection; the watchdog
    /// then relies on the STATUS answer alone, as before.
    LoopProgress(LoopProgressRequest),
    /// Reply to [`AdminMessage::LoopProgress`].
    LoopProgressResponse(LoopProgressResponse),
    /// Lab PR 217 — signed release of COMBAT (`OperationCode::Unlock`).
    /// Triggers [`AdminMessage::SignedUnlockResponse`]. An agent older than
    /// the variant cannot decode it and closes the connection.
    SignedUnlockRequest(SignedUnlockRequest),
    /// Reply to [`AdminMessage::SignedUnlockRequest`].
    SignedUnlockResponse(SignedUnlockResponse),
    /// Lab PR 222 — signed restore from the copy-on-first-write journal.
    /// Triggers [`AdminMessage::RemediateRansomwareResponse`].
    RemediateRansomwareRequest(RemediateRansomwareRequest),
    /// Reply to [`AdminMessage::RemediateRansomwareRequest`].
    RemediateRansomwareResponse(RemediateRansomwareResponse),
    /// Lot 278 (review of #493, note a): the signed trusted-installer grant
    /// of [`AdminMessage::TrustedInstallerGrantRequest`], asked for by an
    /// installer for its own process tree (`nn-admin
    /// trusted-installer-grant --for-installer`, what `install.sh` and
    /// `uninstall.sh` pass): the agent also names the requester's parent as
    /// the window's installer, whose tree R009 records at Low. The plain
    /// request names none. Replied to with
    /// [`AdminMessage::TrustedInstallerGrantResult`]. An agent older than
    /// the variant cannot decode it and closes the connection (`nn-admin`
    /// then asks for the plain grant).
    TrustedInstallerGrantForInstallerRequest(TrustedInstallerGrantRequest),
    /// Lot 379 (pre-alpha F7-1) — signed acknowledgement of the integrity
    /// findings the status holds. Triggers
    /// [`AdminMessage::IntegrityAcknowledgeResponse`]. An agent older than
    /// the variant cannot decode it and closes the connection.
    IntegrityAcknowledgeRequest(IntegrityAcknowledgeRequest),
    /// Reply to [`AdminMessage::IntegrityAcknowledgeRequest`].
    IntegrityAcknowledgeResponse(IntegrityAcknowledgeResponse),
    /// Lot 2.1 (S2 scaffold, the per-tree window) — the signed trusted-installer grant
    /// for one process tree. Replied to with
    /// [`AdminMessage::TrustedInstallerGrantResult`].
    TrustedInstallerTreeGrantRequest(TrustedInstallerTreeGrantRequest),
    /// Lot 2.3b — a member's controlled stop or restart of the agent.
    /// Replied to with [`AdminMessage::WindowReply`].
    WindowControlRequest(WindowControlRequest),
    /// Lot 2.3b — a member's single-use lease for PID 1's action on one of
    /// our units' enablement links. Replied to with
    /// [`AdminMessage::WindowReply`].
    WindowLeaseRequest(WindowLeaseRequest),
    /// Lot 2.3b — the reply to a tree grant, a controlled stop or restart,
    /// and a lease.
    WindowReply(WindowReply),
    /// Lot 2.4b — the window's root names an upgrade's staged successors
    /// (the handover). Replied to with [`AdminMessage::WindowReply`].
    WindowSuccessorRequest(WindowSuccessorRequest),
    /// Lot 2.4d (the review of #677, F1) — a member hands the running agent
    /// the pending install manifest it staged. Replied to with
    /// [`AdminMessage::WindowReply`].
    WindowPendingRequest(WindowPendingRequest),

    // ── debug-only, LAST (external audit ASK-016, lab PR 170) ─────
    // A `cfg` variant shifts the postcard discriminant of every variant
    // after it: in the middle of the enum, a `debug-trigger` build (the
    // lab's) read a production peer's `StatusResponse` as another variant
    // — a lab agent's watchdog built without the feature never saw a ping
    // answered. New production variants go ABOVE this block.
    /// Debug-only: force a posture transition. Triggers an empty
    /// [`AdminMessage::DebugForcePostureAck`] reply on success.
    #[cfg(feature = "debug-trigger")]
    DebugForcePosture(DebugForcePosture),
    /// Debug-only reply to [`AdminMessage::DebugForcePosture`].
    #[cfg(feature = "debug-trigger")]
    DebugForcePostureAck,
}

/// Hard ceiling on a single frame's body length. Defends the
/// receiver against a malicious peer that advertises a 4 GB length
/// to make us allocate. 64 KiB is several orders of magnitude over
/// any legitimate AdminMessage today.
pub const MAX_FRAME_BODY: usize = 64 * 1024;

/// Highest wire-protocol version this build understands. See the
/// module doc-comment "Protocol versioning" section for the envelope
/// shape; see the design doc §6.2 for the migration policy.
///
/// Incrementing this is a coordinated change: the new value MUST
/// only be set once every reachable peer (agent + every shipped
/// `nn-admin`) has been updated to *decode* it. Encoders may
/// continue to emit the older value indefinitely.
///
/// Lot 354: it moves whenever a frame pinned by the tests changes (the
/// ratchet `a_pinned_frame_changes_only_with_a_new_protocol_version`). 2
/// marks the formats that changed incompatibly since 1. The live admin
/// socket still speaks bare frames ([`encode_frame`]), so `nn-admin` and
/// the agent must come from the same release. 3 (the review of #565, F2):
/// the status reply grew by `kernel_state_held_back`. 4 (lot 369): by
/// `runtime_clones`. 5 (lot 379, the review of #586): by `advisories`.
/// Lot 381 grew `RuntimeClones` itself by four counters, inside a field
/// version 4 already had: the number does not see that nested growth (the
/// pinned frames leave `runtime_clones` empty). That is harmless, because
/// the live socket speaks bare frames and the version has no effect on
/// it: an older `nn-admin` reads the counters it knows, a newer one
/// refuses an older reply with an error, never a status. Lot M18 grew
/// `RecordsToday` by `unverified` the same way (the pinned frames leave
/// `records_today` absent). 6 (lot 2.1, the S2
/// scaffold — its one bump for the stage): by `installer_window_tree`,
/// `role_marks` and `kernel_read_refused`, with the tree grant's request
/// appended to the messages.
pub const PROTOCOL_VERSION: u16 = 6;

/// The oldest envelope version this build decodes. Version 1 named
/// formats this build would misread (fields appended to the status reply
/// since), so a version 1 envelope is
/// [`FrameError::ProtocolVersionUnsupported`], not a guess. Raise it with
/// [`PROTOCOL_VERSION`] whenever the older format can no longer be decoded.
/// 3 (the review of #565, F2): a version 2 status reply lacks the appended
/// `kernel_state_held_back`, which this build would read past its end. 4
/// (lot 369): a version 3 one lacks `runtime_clones`. 5 (lot 379): a
/// version 4 one lacks `advisories`. (A version 4 reply that carries
/// `runtime_clones` also lacks the four counters lot 381 added to it;
/// the number does not track that nested growth.) 6 (lot 2.1): a version 5
/// one lacks the S2 scaffold's three fields.
pub const OLDEST_PROTOCOL_VERSION: u16 = 6;

/// Errors that can occur when encoding or decoding a frame.
#[derive(Debug)]
pub enum FrameError {
    /// `decode_frame` saw a length header larger than
    /// [`MAX_FRAME_BODY`]. We never trust an attacker-controlled
    /// length blindly.
    BodyTooLarge { advertised: usize, limit: usize },
    /// The postcard payload failed to deserialize. Either the bytes
    /// were truncated mid-encode or the peer is speaking a
    /// different schema version.
    Postcard(postcard::Error),
    /// The frame body was larger than [`MAX_FRAME_BODY`] at encode
    /// time. Should never happen with real AdminMessages.
    EncodedBodyTooLarge { size: usize, limit: usize },
    /// A [`VersionedAdminMessage`] carried a `version` greater than
    /// [`PROTOCOL_VERSION`] — read before its message, which may be a
    /// variant this build cannot decode (lot 299, BUG-36) — or 0, which no
    /// envelope carries. The peer is from
    /// a newer release than this build can speak; we close the
    /// connection rather than guess at the payload semantics. The
    /// server-side error mapping turns this into the
    /// `ProtocolVersionUnsupported` `AdminResult` variant for the
    /// client (design §6.6).
    ProtocolVersionUnsupported { received: u16, supported: u16 },
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FrameError::BodyTooLarge { advertised, limit } => {
                write!(f, "advertised frame body {advertised} > limit {limit}")
            }
            FrameError::EncodedBodyTooLarge { size, limit } => {
                write!(f, "encoded frame body {size} > limit {limit}")
            }
            FrameError::Postcard(e) => write!(f, "postcard decode failed: {e}"),
            FrameError::ProtocolVersionUnsupported {
                received,
                supported,
            } => write!(
                f,
                "protocol version {received} unsupported (this build speaks {OLDEST_PROTOCOL_VERSION} to {supported})"
            ),
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FrameError::Postcard(e) => Some(e),
            _ => None,
        }
    }
}

impl From<postcard::Error> for FrameError {
    fn from(e: postcard::Error) -> Self {
        FrameError::Postcard(e)
    }
}

/// Serialize `msg` as a length-prefixed frame ready to be written to
/// a stream socket.
pub fn encode_frame(msg: &AdminMessage) -> Result<Vec<u8>, FrameError> {
    let body = postcard::to_allocvec(msg)?;
    if body.len() > MAX_FRAME_BODY {
        return Err(FrameError::EncodedBodyTooLarge {
            size: body.len(),
            limit: MAX_FRAME_BODY,
        });
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Try to decode one frame from the head of `buf`.
///
/// Returns:
/// - `Ok(Some((msg, n)))` if a complete frame was parsed, where `n`
///   is the number of bytes consumed (caller should drop the first
///   `n` bytes from its buffer).
/// - `Ok(None)` if `buf` is too short — caller should read more
///   bytes from the socket and call again with the extended buffer.
/// - `Err(FrameError)` for fatal protocol violations (oversized
///   advertised body, postcard decode failure).
pub fn decode_frame(buf: &[u8]) -> Result<Option<(AdminMessage, usize)>, FrameError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_FRAME_BODY {
        return Err(FrameError::BodyTooLarge {
            advertised: len,
            limit: MAX_FRAME_BODY,
        });
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let body = &buf[4..4 + len];
    let msg: AdminMessage = postcard::from_bytes(body)?;
    Ok(Some((msg, 4 + len)))
}

/// V1 envelope around any [`AdminMessage`]. Carried as the body of a
/// length-prefixed frame, exactly like a bare `AdminMessage` body was
/// in v0 (see the module doc-comment "Protocol versioning" section).
///
/// Encoders set `version` to [`PROTOCOL_VERSION`]; decoders accept
/// any `version` in `OLDEST_PROTOCOL_VERSION..=PROTOCOL_VERSION` (the v0 wire shape — a
/// bare `AdminMessage` body — is [`decode_frame`]'s, never an
/// envelope's). A peer that receives a `version` outside that range
/// returns [`FrameError::ProtocolVersionUnsupported`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedAdminMessage {
    pub version: u16,
    pub message: AdminMessage,
}

impl VersionedAdminMessage {
    /// Build a fresh v1 envelope at the current [`PROTOCOL_VERSION`].
    /// The single recommended constructor for encoders so callers
    /// can't accidentally hard-code an older version constant.
    pub fn current(message: AdminMessage) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            message,
        }
    }
}

/// Serialize `msg` as a length-prefixed v1 envelope. Mirror of
/// [`encode_frame`] for the new envelope type.
pub fn encode_versioned_frame(msg: &VersionedAdminMessage) -> Result<Vec<u8>, FrameError> {
    let body = postcard::to_allocvec(msg)?;
    if body.len() > MAX_FRAME_BODY {
        return Err(FrameError::EncodedBodyTooLarge {
            size: body.len(),
            limit: MAX_FRAME_BODY,
        });
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Strict v1 decode: returns `Ok(Some((envelope, consumed)))` only
/// for a well-formed [`VersionedAdminMessage`] whose `version` is
/// `OLDEST_PROTOCOL_VERSION..=PROTOCOL_VERSION` AND whose body postcard-decodes with no
/// trailing bytes.
///
/// Lot 299 (external bug hunt, edition 1.2: BUG-36): the `version` is
/// read and judged first — the envelope's first field, postcard's encoding
/// of a struct being its fields one after the other — so a newer peer's
/// envelope is [`FrameError::ProtocolVersionUnsupported`] whatever its
/// message. It was judged after the whole envelope decoded: a message
/// variant unknown here made it a postcard error, which the retired v0
/// fallback then took for a bare `Status`.
pub fn decode_versioned_frame(
    buf: &[u8],
) -> Result<Option<(VersionedAdminMessage, usize)>, FrameError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_FRAME_BODY {
        return Err(FrameError::BodyTooLarge {
            advertised: len,
            limit: MAX_FRAME_BODY,
        });
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let body = &buf[4..4 + len];
    let (version, rest) = postcard::take_from_bytes::<u16>(body)?;
    if !(OLDEST_PROTOCOL_VERSION..=PROTOCOL_VERSION).contains(&version) {
        return Err(FrameError::ProtocolVersionUnsupported {
            received: version,
            supported: PROTOCOL_VERSION,
        });
    }
    // take_from_bytes returns the parsed value plus the unused tail;
    // we require the tail to be empty so a v0 frame with happenstance
    // bytes can't slip through as a "valid v1 envelope plus garbage."
    let (message, tail) = postcard::take_from_bytes::<AdminMessage>(rest)?;
    if !tail.is_empty() {
        return Err(FrameError::Postcard(
            postcard::Error::DeserializeUnexpectedEnd,
        ));
    }
    Ok(Some((VersionedAdminMessage { version, message }, 4 + len)))
}

/// Compile-time assertion that an Ed25519 signature is exactly 64
/// bytes — if dalek ever changes its sig encoding (it won't), this
/// const evaluation fails the build before any runtime test fires.
const _: () = {
    if core::mem::size_of::<UnlockRequest>() != 64 {
        panic!("UnlockRequest must be exactly 64 bytes — Ed25519 sig size");
    }
};

#[cfg(test)]
mod tests {
    use super::*;

    /// External audit ASK-016 (lab PR 170): the postcard discriminant of
    /// the production variants is the same with and without
    /// `debug-trigger` (the first byte of the encoding is the variant
    /// index); the debug-only variants come last. Run in both feature sets
    /// (CI: `cargo test -p northnarrow-common --features debug-trigger`).
    #[test]
    fn production_discriminants_do_not_depend_on_debug_trigger() {
        let first = |m: &AdminMessage| postcard::to_allocvec(m).unwrap()[0];
        assert_eq!(first(&AdminMessage::Status(StatusRequest {})), 2);
        // after both debug-only variants in the old order: it moved by 2
        // there (StatusResponse, the watchdog's, by 1)
        assert_eq!(
            first(&AdminMessage::ShutdownResult(AdminResult::RoleDenied)),
            7,
            "ShutdownResult"
        );
        let restore = AdminMessage::ResponseRestoreResponse(ResponseRestoreResponse {
            result: AdminResult::RoleDenied,
            restored: false,
            path: String::new(),
            message: String::new(),
        });
        assert_eq!(first(&restore), 49, "ResponseRestoreResponse");
        // External audit ASK-009 (lab PR 213): the signed telemetry verb,
        // appended after it.
        let telemetry = AdminMessage::TelemetryStatusResponse(TelemetryStatusResponse {
            result: AdminResult::RoleDenied,
            status: None,
        });
        assert_eq!(first(&telemetry), 51, "TelemetryStatusResponse");
        // Lab PR 216: the watchdog's event-loop progress query, appended.
        assert_eq!(
            first(&AdminMessage::LoopProgress(LoopProgressRequest {})),
            52,
            "LoopProgress"
        );
        assert_eq!(
            first(&AdminMessage::LoopProgressResponse(
                LoopProgressResponse::default()
            )) as u32,
            LOOP_PROGRESS_RESPONSE_INDEX,
            "LoopProgressResponse, the watchdog's progress decode"
        );
        // Lab PR 217: the signed unlock, appended after lab PR 216's pair.
        let unlock_request = AdminMessage::SignedUnlockRequest(SignedUnlockRequest {
            payload: SignedPayload::new_unlock([0; 32], 0, [0; 16]),
            signatures: Vec::new(),
        });
        assert_eq!(first(&unlock_request), 54, "SignedUnlockRequest");
        let unlock = AdminMessage::SignedUnlockResponse(SignedUnlockResponse {
            result: AdminResult::ActionFailed,
            released: false,
            isolation_v4: true,
            isolation_v6: false,
            message: String::new(),
        });
        assert_eq!(first(&unlock), 55, "SignedUnlockResponse");
        // Lab PR 222: the signed restore of the copy-on-first-write
        // journal, appended after lab PR 217's pair.
        let remediate = AdminMessage::RemediateRansomwareRequest(RemediateRansomwareRequest {
            payload: SignedPayload::new_remediate_ransomware(
                [0; 32],
                0,
                [0; 16],
                Some(1),
                None,
                true,
            ),
            signatures: Vec::new(),
        });
        assert_eq!(first(&remediate), 56, "RemediateRansomwareRequest");
        let remediated = AdminMessage::RemediateRansomwareResponse(RemediateRansomwareResponse {
            result: AdminResult::RoleDenied,
            done: false,
            message: String::new(),
            rows: Vec::new(),
            rows_total: 0,
            restored: 0,
            recreated: 0,
            kept_both: 0,
            unchanged: 0,
            refused: 0,
            skipped: 0,
        });
        assert_eq!(first(&remediated), 57, "RemediateRansomwareResponse");
        // Lot 278 (review of #493): the grant asked for an installer,
        // appended after lab PR 222's pair
        let for_installer =
            AdminMessage::TrustedInstallerGrantForInstallerRequest(TrustedInstallerGrantRequest {
                payload: SignedPayload::new_trusted_installer_grant([0; 32], 0, [0; 16], 1),
                signatures: Vec::new(),
            });
        assert_eq!(
            first(&for_installer),
            58,
            "TrustedInstallerGrantForInstallerRequest"
        );
        // Lot 379: the integrity acknowledgement, appended after lot 278's
        // variant — the last production pair
        let acknowledge = AdminMessage::IntegrityAcknowledgeRequest(IntegrityAcknowledgeRequest {
            payload: SignedPayload::new_integrity_acknowledge(
                test_nonce(),
                0,
                [0; 16],
                7,
                String::new(),
            ),
            signatures: Vec::new(),
        });
        assert_eq!(first(&acknowledge), 59, "IntegrityAcknowledgeRequest");
        let acknowledged =
            AdminMessage::IntegrityAcknowledgeResponse(IntegrityAcknowledgeResponse {
                result: AdminResult::Success,
                acknowledged: 1,
                still_held: 0,
                message: String::new(),
            });
        assert_eq!(first(&acknowledged), 60, "IntegrityAcknowledgeResponse");
        // Lot 2.1 (the S2 scaffold): the tree grant, appended after lot
        // 379's pair — the last production variant
        let tree =
            AdminMessage::TrustedInstallerTreeGrantRequest(TrustedInstallerTreeGrantRequest {
                payload: SignedPayload::new_trusted_installer_tree_grant(
                    test_nonce(),
                    0,
                    [0; 16],
                    1,
                    2,
                    3,
                ),
                signatures: Vec::new(),
            });
        assert_eq!(first(&tree), 61, "TrustedInstallerTreeGrantRequest");
        // Lot 2.3b: the window's member requests and their reply, appended
        // after the tree grant — the last production variant
        let control = AdminMessage::WindowControlRequest(WindowControlRequest {
            generation: 1,
            action: WindowAction::Stop,
        });
        assert_eq!(first(&control), 62, "WindowControlRequest");
        let lease = AdminMessage::WindowLeaseRequest(WindowLeaseRequest {
            generation: 1,
            link: String::new(),
            action: LeaseAction::Remove,
        });
        assert_eq!(first(&lease), 63, "WindowLeaseRequest");
        let reply = AdminMessage::WindowReply(WindowReply::new(AdminResult::Success, 1, ""));
        assert_eq!(first(&reply), 64, "WindowReply");
        // Lot 2.4b: the successors' request, appended after the reply
        let successor = AdminMessage::WindowSuccessorRequest(WindowSuccessorRequest {
            generation: 1,
            agent: String::new(),
            watchdog: String::new(),
        });
        assert_eq!(first(&successor), 65, "WindowSuccessorRequest");
        // Lot 2.4d (the review of #677, F1): the pending manifest's request
        let pending = AdminMessage::WindowPendingRequest(WindowPendingRequest {
            generation: 1,
            sha256: String::new(),
        });
        assert_eq!(first(&pending), 66, "the last production variant");
        assert_eq!(
            first(&AdminMessage::StatusResponse(StatusResponse::public(
                PostureKind::Observing,
                false,
                None,
                None,
                None
            ))) as u32,
            STATUS_RESPONSE_INDEX,
            "the watchdog's liveness decode"
        );
        #[cfg(feature = "debug-trigger")]
        {
            // lot 2.3b: after the window's three appended variants; lot
            // 2.4b: and after the successors' request (65); lot 2.4d: and
            // after the pending manifest's request (66) — the debug
            // variants stay LAST, so the production ones never move
            assert_eq!(
                first(&AdminMessage::DebugForcePosture(DebugForcePosture::Combat)),
                67
            );
            assert_eq!(first(&AdminMessage::DebugForcePostureAck), 68);
        }
    }

    /// Lot 379: a test frame's nonce that no literal names (CodeQL
    /// `rust/hard-coded-cryptographic-value`: these frames need no
    /// particular bytes, only a nonce of the right length).
    fn test_nonce() -> [u8; 32] {
        let seed = std::process::id().to_le_bytes();
        std::array::from_fn(|i| seed[i % seed.len()] ^ i as u8)
    }

    fn roundtrip(msg: AdminMessage) {
        let bytes = encode_frame(&msg).expect("encode");
        let (decoded, consumed) = decode_frame(&bytes)
            .expect("decode")
            .expect("complete frame");
        assert_eq!(decoded, msg);
        assert_eq!(consumed, bytes.len());
    }

    #[test]
    fn roundtrip_challenge_request() {
        roundtrip(AdminMessage::ChallengeRequest(ChallengeRequest {}));
    }

    #[test]
    fn roundtrip_challenge() {
        roundtrip(AdminMessage::Challenge(Challenge { nonce: [0xAB; 32] }));
    }

    #[test]
    fn roundtrip_unlock_request() {
        roundtrip(AdminMessage::Unlock(UnlockRequest {
            signature: [0xCD; 64],
        }));
    }

    #[test]
    fn roundtrip_unlock_result_success() {
        roundtrip(AdminMessage::UnlockResult(UnlockResult::Success));
    }

    #[test]
    fn roundtrip_unlock_result_rate_limited() {
        roundtrip(AdminMessage::UnlockResult(UnlockResult::RateLimited {
            retry_after_secs: 300,
        }));
    }

    #[test]
    fn roundtrip_unlock_result_invalid_signature() {
        roundtrip(AdminMessage::UnlockResult(UnlockResult::InvalidSignature));
    }

    #[test]
    fn roundtrip_unlock_result_no_pending_challenge() {
        roundtrip(AdminMessage::UnlockResult(UnlockResult::NoPendingChallenge));
    }

    #[test]
    fn roundtrip_status_request() {
        roundtrip(AdminMessage::Status(StatusRequest {}));
    }

    #[test]
    fn roundtrip_status_response_with_recent_action() {
        roundtrip(AdminMessage::StatusResponse(StatusResponse {
            posture: PostureKind::Combat,
            network_isolation_engaged: true,
            last_admin_action_secs_ago: Some(42),
            ringbuf_drops_total: None,
            ringbuf_drops: None,
            combat_stage: None,
            combat_locked: None,
            ringbuf_rejected_total: None,
            ringbuf_rejected: None,
            netflow_rows_skipped_total: None,
            netflow_pending_evicted_total: None,
            net_inactive_rules: None,
            flow_sock_pending: None,
            flow_sock_capacity: None,
            flow_sock_forgotten_min: None,
            detect_only: None,
            detect_only_source: None,
            combat_evidence_unrecorded: None,
            combat_evidence_pending: None,
            combat_evidence_dropped: None,
            net_dot_rows_total: None,
            net_dot_rows_resolver: None,
            net_quic_rows_total: None,
            deny_fail_open_total: None,
            deny_fail_open: None,
            network_isolation_v4: None,
            network_isolation_v6: None,
            trust_level: None,
            trust_reasons: None,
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
            installer_window_tree: None,
            role_marks: None,
            kernel_read_refused: None,
            execq_script_refused_total: None,
            event_bus: None,
            event_bus_decision: None,
            response_dispatch: None,
            export: None,
            profile: Some("alpha (install manifest)".to_string()),
            records_today: Some(RecordsToday {
                day: "2026-11-13".to_string(),
                since: "2026-11-13T00:00:00Z".to_string(),
                by_severity: vec![("High".to_string(), 2), ("Low".to_string(), 7)],
                would_have: vec![("KillProcess".to_string(), 2)],
                unverified: vec![("environment".to_string(), 1)],
            }),
        }));
    }

    #[test]
    fn roundtrip_status_response_no_admin_action() {
        roundtrip(AdminMessage::StatusResponse(StatusResponse {
            posture: PostureKind::Observing,
            network_isolation_engaged: false,
            last_admin_action_secs_ago: None,
            ringbuf_drops_total: None,
            ringbuf_drops: None,
            combat_stage: None,
            combat_locked: None,
            ringbuf_rejected_total: None,
            ringbuf_rejected: None,
            netflow_rows_skipped_total: None,
            netflow_pending_evicted_total: None,
            net_inactive_rules: None,
            flow_sock_pending: None,
            flow_sock_capacity: None,
            flow_sock_forgotten_min: None,
            detect_only: None,
            detect_only_source: None,
            combat_evidence_unrecorded: None,
            combat_evidence_pending: None,
            combat_evidence_dropped: None,
            net_dot_rows_total: None,
            net_dot_rows_resolver: None,
            net_quic_rows_total: None,
            deny_fail_open_total: None,
            deny_fail_open: None,
            network_isolation_v4: None,
            network_isolation_v6: None,
            trust_level: None,
            trust_reasons: None,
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
            installer_window_tree: None,
            role_marks: None,
            kernel_read_refused: None,
            execq_script_refused_total: None,
            event_bus: None,
            event_bus_decision: None,
            response_dispatch: None,
            export: None,
            profile: None,
            records_today: None,
        }));
    }

    #[test]
    fn decode_returns_none_on_short_header() {
        // Less than 4 bytes — even the length header isn't complete.
        for n in 0..4 {
            let buf = vec![0u8; n];
            let res = decode_frame(&buf).expect("no fatal error on short header");
            assert!(res.is_none(), "expected None for {n}-byte buffer");
        }
    }

    #[test]
    fn decode_returns_none_on_partial_body() {
        // Encode a full frame, then feed every prefix of it shorter
        // than the full length to decode_frame. Every prefix must
        // return Ok(None) — never an error, never a spurious decode.
        let full = encode_frame(&AdminMessage::Challenge(Challenge { nonce: [0xEF; 32] })).unwrap();
        for n in 4..full.len() {
            let res = decode_frame(&full[..n]).expect("no fatal error on partial body");
            assert!(
                res.is_none(),
                "expected None for {n}-byte prefix of {}-byte frame",
                full.len()
            );
        }
        // The full frame decodes.
        let (msg, consumed) = decode_frame(&full).unwrap().unwrap();
        assert_eq!(consumed, full.len());
        assert!(matches!(msg, AdminMessage::Challenge(_)));
    }

    #[test]
    fn decode_rejects_oversized_advertised_body() {
        // Hand-craft a length header that exceeds MAX_FRAME_BODY.
        let mut buf = vec![0u8; 4];
        let bad_len = (MAX_FRAME_BODY as u32) + 1;
        buf[..4].copy_from_slice(&bad_len.to_be_bytes());
        // We never even reach reading the body — the size check fires.
        let err = decode_frame(&buf).unwrap_err();
        match err {
            FrameError::BodyTooLarge { advertised, limit } => {
                assert_eq!(advertised, MAX_FRAME_BODY + 1);
                assert_eq!(limit, MAX_FRAME_BODY);
            }
            other => panic!("expected BodyTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn decode_consumes_exactly_one_frame_when_buffer_has_extra() {
        // Concat two frames in one buffer; decode_frame must return
        // only the first and report the right consumed-bytes count.
        let a = encode_frame(&AdminMessage::ChallengeRequest(ChallengeRequest {})).unwrap();
        let b = encode_frame(&AdminMessage::Status(StatusRequest {})).unwrap();
        let mut joined = Vec::new();
        joined.extend_from_slice(&a);
        joined.extend_from_slice(&b);

        let (first, n1) = decode_frame(&joined).unwrap().unwrap();
        assert_eq!(first, AdminMessage::ChallengeRequest(ChallengeRequest {}));
        assert_eq!(n1, a.len());

        let (second, n2) = decode_frame(&joined[n1..]).unwrap().unwrap();
        assert_eq!(second, AdminMessage::Status(StatusRequest {}));
        assert_eq!(n2, b.len());
    }

    #[test]
    fn unlock_request_is_exactly_64_bytes() {
        // The const_ assertion at the top of the file already guards
        // this at compile time; this runtime test exists so that a
        // regression shows up immediately as a unit-test failure
        // rather than a less-obvious build error.
        assert_eq!(core::mem::size_of::<UnlockRequest>(), 64);
    }

    #[test]
    fn challenge_nonce_is_exactly_32_bytes() {
        assert_eq!(core::mem::size_of::<Challenge>(), 32);
    }

    #[cfg(not(feature = "debug-trigger"))]
    #[test]
    fn debug_variant_absent_when_feature_off() {
        // Pure compile-test: enumerate every AdminMessage variant
        // exhaustively in a match. If the debug variant slipped in
        // without the feature gate, the match would lose its
        // exhaustiveness and the test would fail to compile.
        fn _exhaust(m: AdminMessage) {
            match m {
                AdminMessage::ChallengeRequest(_)
                | AdminMessage::Unlock(_)
                | AdminMessage::Status(_)
                | AdminMessage::Challenge(_)
                | AdminMessage::UnlockResult(_)
                | AdminMessage::StatusResponse(_)
                | AdminMessage::ShutdownRequest(_)
                | AdminMessage::ShutdownResult(_)
                | AdminMessage::ForcePostureRequest(_)
                | AdminMessage::ForcePostureResult(_)
                | AdminMessage::RotateKeysAddRequest(_)
                | AdminMessage::RotateKeysAddResult(_)
                | AdminMessage::RotateKeysRevokeRequest(_)
                | AdminMessage::RotateKeysRevokeResult(_)
                | AdminMessage::FimBaselineRequest(_)
                | AdminMessage::FimBaselineResult(_)
                | AdminMessage::FimReportRequest(_)
                | AdminMessage::FimReportResponse(_)
                | AdminMessage::FimStatusRequest(_)
                | AdminMessage::FimStatusResponse(_)
                | AdminMessage::CanaryDeployRequest(_)
                | AdminMessage::CanaryDeployResponse(_)
                | AdminMessage::CanaryListRequest(_)
                | AdminMessage::CanaryListResponse(_)
                | AdminMessage::CanaryBurnRequest(_)
                | AdminMessage::CanaryBurnResult(_)
                | AdminMessage::CanaryRefreshRequest(_)
                | AdminMessage::CanaryRefreshResult(_)
                | AdminMessage::NetFlowsRequest(_)
                | AdminMessage::NetFlowsResponse(_)
                | AdminMessage::NetListenersRequest(_)
                | AdminMessage::NetListenersResponse(_)
                | AdminMessage::NetResolveRequest(_)
                | AdminMessage::NetResolveResponse(_)
                | AdminMessage::NetFingerprintRequest(_)
                | AdminMessage::NetFingerprintResponse(_)
                | AdminMessage::TrustedInstallerGrantRequest(_)
                | AdminMessage::TrustedInstallerGrantForInstallerRequest(_)
                | AdminMessage::TrustedInstallerGrantResult(_)
                | AdminMessage::DetectionsRequest(_)
                | AdminMessage::DetectionsResponse(_)
                | AdminMessage::DetectionSetStatusRequest(_)
                | AdminMessage::DetectionSetStatusResponse(_)
                | AdminMessage::ConfigOverlaySetRequest(_)
                | AdminMessage::ConfigOverlaySetResponse(_)
                | AdminMessage::ResponseStatusRequest(_)
                | AdminMessage::ResponseStatusResponse(_)
                | AdminMessage::ResponseReleaseRequest(_)
                | AdminMessage::ResponseReleaseResponse(_)
                | AdminMessage::ResponseRestoreRequest(_)
                | AdminMessage::ResponseRestoreResponse(_)
                | AdminMessage::TelemetryStatusRequest(_)
                | AdminMessage::TelemetryStatusResponse(_)
                | AdminMessage::LoopProgress(_)
                | AdminMessage::LoopProgressResponse(_)
                | AdminMessage::SignedUnlockRequest(_)
                | AdminMessage::SignedUnlockResponse(_)
                | AdminMessage::RemediateRansomwareRequest(_)
                | AdminMessage::RemediateRansomwareResponse(_)
                | AdminMessage::IntegrityAcknowledgeRequest(_)
                | AdminMessage::IntegrityAcknowledgeResponse(_)
                | AdminMessage::TrustedInstallerTreeGrantRequest(_)
                | AdminMessage::WindowControlRequest(_)
                | AdminMessage::WindowLeaseRequest(_)
                | AdminMessage::WindowReply(_)
                | AdminMessage::WindowSuccessorRequest(_)
                | AdminMessage::WindowPendingRequest(_) => {}
            }
        }
    }

    /// FIM-009 self-upgrade (§15.1): the trusted-installer grant request
    /// survives a wire round-trip. The signed pre-image is re-serialised
    /// before verify, so a field-order drift would silently break
    /// signature verification — this anchors the CBOR/postcard shape.
    /// External audit CMB-016: the COMBAT fields survive the wire.
    #[test]
    fn roundtrip_status_response_with_combat_stage() {
        roundtrip(AdminMessage::StatusResponse(StatusResponse {
            posture: PostureKind::Combat,
            network_isolation_engaged: false,
            last_admin_action_secs_ago: None,
            ringbuf_drops_total: Some(0),
            ringbuf_drops: Some(Vec::new()),
            combat_stage: Some("NEUTRALIZE".to_string()),
            combat_locked: Some(true),
            ringbuf_rejected_total: Some(3),
            ringbuf_rejected: Some(vec![("open_sensor".to_string(), 3)]),
            netflow_rows_skipped_total: Some(5),
            netflow_pending_evicted_total: Some(2),
            net_inactive_rules: Some(vec!["NN-L-NET-003 (JA3)".to_string()]),
            flow_sock_pending: Some(70_000),
            flow_sock_capacity: Some(65_536),
            flow_sock_forgotten_min: Some(4_464),
            detect_only: Some(true),
            detect_only_source: Some("NN_DETECT_ONLY=1".to_string()),
            combat_evidence_unrecorded: Some(3),
            combat_evidence_pending: Some(1),
            combat_evidence_dropped: Some(0),
            net_dot_rows_total: Some(12),
            net_dot_rows_resolver: Some(10),
            net_quic_rows_total: Some(40),
            deny_fail_open_total: Some(3),
            deny_fail_open: Some(vec![("file_open".to_string(), 3)]),
            network_isolation_v4: None,
            network_isolation_v6: None,
            trust_level: None,
            trust_reasons: None,
            degradations: None,
            capability_manifest: None,
            exploit_guard: Some(ExploitGuardStatus {
                mode: "lite enforce".to_string(),
                checked_total: 1_000,
                skipped_privileged_total: 400,
                anomalies_total: 1,
                kills_total: 1,
                untracked_total: 0,
                use_checks_total: 0,
                denied_total: 0,
            }),
            cow_guard: Some(CowGuardStatus {
                state: "running".to_string(),
                flags_source: "proc_syscall".to_string(),
                auto_restore: false,
                scopes: vec![CowScopeStatus {
                    path: "/srv".to_string(),
                    mark: "dirs".to_string(),
                    journal: "/srv/.northnarrow-cow".to_string(),
                    copy_method: "copy".to_string(),
                    marks: 12,
                    budget_bytes: 1 << 30,
                    used_bytes: 4096,
                    entries: 3,
                    objects: 2,
                }],
                counters: vec![("copies_reflink".to_string(), 2)],
            }),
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
            net_connect_verdicts_total: Some(4),
            net_flow_snapshots_total: Some(120),
            net_flow_snapshots_deferred_total: Some(0),
            net_connect_denied_total: Some(2),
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
            installer_window_tree: None,
            role_marks: None,
            kernel_read_refused: None,
            execq_script_refused_total: None,
            event_bus: None,
            event_bus_decision: None,
            response_dispatch: None,
            export: None,
            profile: None,
            records_today: None,
        }));
    }

    /// The status reply as it was before lab PR 193 (lab PR 164's last
    /// field), for the compatibility pins.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct StatusResponseLabPr164 {
        posture: PostureKind,
        network_isolation_engaged: bool,
        last_admin_action_secs_ago: Option<u64>,
        ringbuf_drops_total: Option<u64>,
        ringbuf_drops: Option<Vec<(String, u64)>>,
        combat_stage: Option<String>,
        combat_locked: Option<bool>,
        ringbuf_rejected_total: Option<u64>,
        ringbuf_rejected: Option<Vec<(String, u64)>>,
        netflow_rows_skipped_total: Option<u64>,
        netflow_pending_evicted_total: Option<u64>,
        net_inactive_rules: Option<Vec<String>>,
        flow_sock_pending: Option<u64>,
        flow_sock_capacity: Option<u64>,
        flow_sock_forgotten_min: Option<u64>,
    }

    fn status_with_lab193_fields() -> StatusResponse {
        StatusResponse {
            posture: PostureKind::Combat,
            network_isolation_engaged: false,
            last_admin_action_secs_ago: Some(7),
            ringbuf_drops_total: Some(0),
            ringbuf_drops: Some(Vec::new()),
            combat_stage: Some("ISOLATE".to_string()),
            combat_locked: Some(true),
            ringbuf_rejected_total: Some(0),
            ringbuf_rejected: Some(Vec::new()),
            netflow_rows_skipped_total: Some(0),
            netflow_pending_evicted_total: Some(0),
            net_inactive_rules: Some(Vec::new()),
            flow_sock_pending: None,
            flow_sock_capacity: None,
            flow_sock_forgotten_min: None,
            detect_only: Some(true),
            detect_only_source: Some("--detect-only".to_string()),
            combat_evidence_unrecorded: Some(2),
            combat_evidence_pending: Some(2),
            combat_evidence_dropped: Some(0),
            net_dot_rows_total: Some(3),
            net_dot_rows_resolver: Some(2),
            net_quic_rows_total: Some(5),
            deny_fail_open_total: Some(1),
            deny_fail_open: Some(vec![("bpf".to_string(), 1)]),
            network_isolation_v4: None,
            network_isolation_v6: None,
            trust_level: Some(2),
            trust_reasons: Some(vec!["1 degradation(s) recorded".to_string()]),
            degradations: Some(vec!["dns_sensor: IPv6 resolvers not observed".to_string()]),
            capability_manifest: Some("{\"entry_hash\":\"ab\",\"manifest\":{}}".to_string()),
            exploit_guard: Some(ExploitGuardStatus {
                mode: "lite enforce".to_string(),
                checked_total: 1_000,
                skipped_privileged_total: 400,
                anomalies_total: 1,
                kills_total: 1,
                untracked_total: 0,
                use_checks_total: 0,
                denied_total: 0,
            }),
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
            installer_window_tree: None,
            role_marks: None,
            kernel_read_refused: None,
            execq_script_refused_total: None,
            event_bus: None,
            event_bus_decision: None,
            response_dispatch: None,
            export: None,
            profile: None,
            records_today: None,
        }
    }

    /// Lab PR 218: the trust level, its reasons, the degradations and the
    /// capability manifest are appended after lab PR 215's and 217's
    /// fields, which follow lab PR 207's — an
    /// `nn-admin` or watchdog of lab PR 207 reads every field it knows from
    /// a newer agent's reply, and the new fields are its last bytes.
    #[test]
    fn a_lab207_nn_admin_reads_a_lab218_status_reply() {
        let new = status_with_lab193_fields();
        let body = postcard::to_allocvec(&new).unwrap();
        let old: StatusResponseLabPr207 = postcard::from_bytes(&body).unwrap();
        assert_eq!(old.net_quic_rows_total, Some(5));
        assert_eq!(old.detect_only_source.as_deref(), Some("--detect-only"));
        let prefix = postcard::to_allocvec(&old).unwrap();
        assert!(body.starts_with(&prefix) && body.len() > prefix.len());
        let back: StatusResponse = postcard::from_bytes(&body).unwrap();
        assert_eq!(back.trust_level, Some(2));
        assert_eq!(back.degradations, new.degradations);
        assert_eq!(back.capability_manifest, new.capability_manifest);
    }

    /// The limit, pinned for these fields too: an `nn-admin` of lab PR 218
    /// cannot decode a lab PR 207 agent's reply (upgrade the agent first).
    #[test]
    fn a_lab218_nn_admin_cannot_read_a_lab207_status_reply() {
        let new = status_with_lab193_fields();
        let old = StatusResponseLabPr207 {
            posture: new.posture,
            network_isolation_engaged: new.network_isolation_engaged,
            last_admin_action_secs_ago: new.last_admin_action_secs_ago,
            ringbuf_drops_total: new.ringbuf_drops_total,
            ringbuf_drops: new.ringbuf_drops.clone(),
            combat_stage: new.combat_stage.clone(),
            combat_locked: new.combat_locked,
            ringbuf_rejected_total: new.ringbuf_rejected_total,
            ringbuf_rejected: new.ringbuf_rejected.clone(),
            netflow_rows_skipped_total: new.netflow_rows_skipped_total,
            netflow_pending_evicted_total: new.netflow_pending_evicted_total,
            net_inactive_rules: new.net_inactive_rules.clone(),
            flow_sock_pending: new.flow_sock_pending,
            flow_sock_capacity: new.flow_sock_capacity,
            flow_sock_forgotten_min: new.flow_sock_forgotten_min,
            detect_only: new.detect_only,
            detect_only_source: new.detect_only_source.clone(),
            combat_evidence_unrecorded: new.combat_evidence_unrecorded,
            combat_evidence_pending: new.combat_evidence_pending,
            combat_evidence_dropped: new.combat_evidence_dropped,
            net_dot_rows_total: new.net_dot_rows_total,
            net_dot_rows_resolver: new.net_dot_rows_resolver,
            net_quic_rows_total: new.net_quic_rows_total,
        };
        let body = postcard::to_allocvec(&old).unwrap();
        assert!(postcard::from_bytes::<StatusResponse>(&body).is_err());
    }

    /// Lab PR 267 (R12a): the event bus is appended last — the reply of an
    /// agent that fills it is the reply without it up to its last byte (the
    /// absent field's tag), so an `nn-admin` or watchdog that predates it
    /// reads every field it knows — and it is telemetry, withheld from the
    /// unsigned reply.
    #[test]
    fn the_event_bus_is_appended_and_withheld() {
        let without = status_with_lab193_fields();
        let mut with = without.clone();
        with.event_bus = Some(EventBusStatus {
            queues: vec![BusQueueStatus {
                priority: "P0".to_string(),
                class: "tamper".to_string(),
                capacity: 1024,
                when_full: "wait 50 ms, then drop".to_string(),
                enqueued: 3,
                dropped: 0,
                depth: 0,
                max_depth: 2,
                max_wait_us: 40,
                recent_max_wait_us: 12,
                waited: 0,
                send_wait_max_us: 0,
                ahead: 0,
                coalesced: 0,
                decided: 3,
                latency_p50_us: Some(120),
                latency_p99_us: Some(900),
                latency_max_us: Some(950),
            }],
            stages: vec![LossStageCount {
                stage: 5,
                name: "decision delay".to_string(),
                total: None,
                source: "R12b".to_string(),
            }],
        });
        let a = postcard::to_allocvec(&without).unwrap();
        let b = postcard::to_allocvec(&with).unwrap();
        // the seventeen appended fields' tags: R12a's bus, R12b's decision
        // delay, R12c's response dispatch (lab PR 270), lot 276's export,
        // lot 322's two exec-guard counters, lot 325's four, lot 341's two,
        // lot 313's two content-check counters, the review of #565's
        // `kernel_state_held_back`, lot 369's `runtime_clones`, lot 379's
        // `advisories` and lot 2.1's three
        assert!(a.ends_with(&[0; 20]), "the absent fields' tags");
        assert!(b.starts_with(&a[..a.len() - 20]) && b.len() > a.len());
        assert!(
            b.ends_with(&[0; 19]),
            "R12b's, R12c's, lot 276's, lot 322's, lot 325's, lot 341's, lot 313's, the review \
             of #565's, lot 369's, lot 379's and lot 2.1's fields, absent"
        );
        assert_eq!(postcard::from_bytes::<StatusResponse>(&b).unwrap(), with);
        let public = StatusResponse::public(PostureKind::Observing, false, None, None, None);
        assert_eq!(public.event_bus, None);
        let mut only_bus = public.clone();
        only_bus.event_bus = with.event_bus.clone();
        assert!(!only_bus.telemetry_withheld(), "the bus is telemetry");
        // R12b (lab PR 269): stage 5 and the cap, appended after the bus —
        // every byte before it as R12a sent them (an R12a `nn-admin` reads
        // the queues unchanged and ignores the rest)
        let mut with_delay = with.clone();
        with_delay.event_bus_decision = Some(EventBusDecisionStatus {
            queues: vec![BusDecisionDelay {
                priority: "P0".to_string(),
                budget_us: 100_000,
                timed: 3,
                untimed: 0,
                delay_p50_us: Some(150),
                delay_p99_us: Some(1_100),
                delay_max_us: Some(1_200),
                over_budget: 1,
                capped: 13,
            }],
            cap_per_uid: 256,
        });
        let c = postcard::to_allocvec(&with_delay).unwrap();
        // (b's last sixteen: the decision's delay, the dispatch, lot 276's
        // export, lot 322's two counters, lot 325's four, lot 341's two,
        // lot 313's two, the review of #565's one, lot 369's one, lot 379's
        // one — all absent)
        assert!(c.starts_with(&b[..b.len() - 19]) && c.len() > b.len());
        assert_eq!(
            postcard::from_bytes::<StatusResponse>(&c).unwrap(),
            with_delay
        );
        assert_eq!(public.event_bus_decision, None);
        let mut only_delay = public.clone();
        only_delay.event_bus_decision = with_delay.event_bus_decision.clone();
        assert!(!only_delay.telemetry_withheld(), "stage 5 is telemetry");
        // R12c (lab PR 270): stages 6 and 7, appended after the decision's
        // delay — every byte before it as R12b sent them
        let mut with_dispatch = with_delay.clone();
        with_dispatch.response_dispatch = Some(ResponseDispatchStatus {
            running: true,
            capacity: 1024,
            depth: vec![0, 0, 1, 0],
            max_depth: 9,
            submitted: 12,
            queued: 11,
            merged: 1,
            over_cap: 0,
            superseded: 0,
            displaced: vec![0, 0, 0, 0],
            refused: vec![0, 0, 0, 0],
            not_run_other: 0,
            taken: 10,
            inherited: 1,
            aged: 0,
            wait_p50_us: Some(80),
            wait_p99_us: Some(700),
            wait_max_us: Some(750),
            executed: 10,
            execution_max_us: 4_200,
            intents: 10,
            outcomes: 10,
            unwritten: 0,
            interrupted_at_boot: 1,
            abandoned: 0,
            overflow_rows: 0,
            in_flight: 0,
            sync_failed: 0,
            workers: 8,
            spares: 0,
            active: 0,
            stalled_now: 0,
            stalled: 0,
            evidence_capacity: 1024,
            evidence_depth: 0,
            evidence_max_depth: 3,
            evidence_over_cap: 0,
            evidence_dropped: 2,
            evidence_dropped_acted: 0,
            evidence_wait_max_us: 900,
            evidence_written: 40,
            evidence_append_failed: 0,
            canary_unwritten: 1,
            ransomware_prepared: 4,
            ransomware_inline: 0,
        });
        let d = postcard::to_allocvec(&with_dispatch).unwrap();
        // (c's last fifteen: the dispatch, lot 276's export, lot 322's two
        // counters, lot 325's four, lot 341's two, lot 313's two, the
        // review of #565's one, lot 369's one and lot 379's one, absent)
        assert!(d.starts_with(&c[..c.len() - 18]) && d.len() > c.len());
        assert_eq!(
            postcard::from_bytes::<StatusResponse>(&d).unwrap(),
            with_dispatch
        );
        let r = with_dispatch.response_dispatch.as_ref().unwrap();
        assert_eq!((r.stage6(), r.stage7()), (0, 3));
        assert_eq!(public.response_dispatch, None);
        let mut only_dispatch = public.clone();
        only_dispatch.response_dispatch = with_dispatch.response_dispatch.clone();
        assert!(
            !only_dispatch.telemetry_withheld(),
            "stages 6 and 7 are telemetry"
        );
    }

    /// Lab PR 218: the new fields are telemetry — the unsigned reply sends
    /// none of them.
    #[test]
    fn the_trust_level_and_degradations_are_withheld_from_the_public_status() {
        let public = StatusResponse::public(PostureKind::Observing, false, None, None, Some(false));
        assert_eq!(public.trust_level, None);
        assert_eq!(public.degradations, None);
        assert_eq!(public.capability_manifest, None);
        assert!(public.telemetry_withheld());
        let mut full = status_with_lab193_fields();
        assert!(!full.telemetry_withheld());
        full = StatusResponse {
            trust_level: Some(3),
            ..StatusResponse::public(full.posture, false, None, None, Some(false))
        };
        assert!(!full.telemetry_withheld(), "a trust level is telemetry");
    }

    /// External audit CMB-018 / CMB-027 (lab PR 193): an `nn-admin` older
    /// than the agent decodes the reply — the new fields are trailing bytes
    /// it ignores — inside the frame too.
    #[test]
    fn an_older_nn_admin_reads_a_newer_status_reply() {
        let new = status_with_lab193_fields();
        let body = postcard::to_allocvec(&new).unwrap();
        let old: StatusResponseLabPr164 = postcard::from_bytes(&body).unwrap();
        assert_eq!(old.combat_stage.as_deref(), Some("ISOLATE"));
        assert_eq!(old.combat_locked, Some(true));
        assert_eq!(old.last_admin_action_secs_ago, Some(7));
        assert_eq!(old.flow_sock_forgotten_min, None);
        // The frame an older client reads: same variant index, same prefix.
        let frame = encode_frame(&AdminMessage::StatusResponse(new)).unwrap();
        assert_eq!(&frame[5..], &body[..], "variant byte, then the struct");
    }

    /// The limit, pinned: postcard has no field count, so an `nn-admin`
    /// newer than the agent cannot decode an older agent's reply —
    /// `serde(default)` does not apply to a missing trailing field.
    #[test]
    fn a_newer_nn_admin_cannot_read_an_older_status_reply() {
        let old = StatusResponseLabPr164 {
            posture: PostureKind::Observing,
            network_isolation_engaged: false,
            last_admin_action_secs_ago: None,
            ringbuf_drops_total: Some(0),
            ringbuf_drops: Some(Vec::new()),
            combat_stage: None,
            combat_locked: Some(false),
            ringbuf_rejected_total: Some(0),
            ringbuf_rejected: Some(Vec::new()),
            netflow_rows_skipped_total: Some(0),
            netflow_pending_evicted_total: Some(0),
            net_inactive_rules: Some(Vec::new()),
            flow_sock_pending: None,
            flow_sock_capacity: None,
            flow_sock_forgotten_min: None,
        };
        let body = postcard::to_allocvec(&old).unwrap();
        assert!(postcard::from_bytes::<StatusResponse>(&body).is_err());
    }

    /// The status reply as lab PR 193 left it (its last field
    /// `combat_evidence_dropped`), for the lab PR 207 pins.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct StatusResponseLabPr193 {
        posture: PostureKind,
        network_isolation_engaged: bool,
        last_admin_action_secs_ago: Option<u64>,
        ringbuf_drops_total: Option<u64>,
        ringbuf_drops: Option<Vec<(String, u64)>>,
        combat_stage: Option<String>,
        combat_locked: Option<bool>,
        ringbuf_rejected_total: Option<u64>,
        ringbuf_rejected: Option<Vec<(String, u64)>>,
        netflow_rows_skipped_total: Option<u64>,
        netflow_pending_evicted_total: Option<u64>,
        net_inactive_rules: Option<Vec<String>>,
        flow_sock_pending: Option<u64>,
        flow_sock_capacity: Option<u64>,
        flow_sock_forgotten_min: Option<u64>,
        detect_only: Option<bool>,
        detect_only_source: Option<String>,
        combat_evidence_unrecorded: Option<u64>,
        combat_evidence_pending: Option<u64>,
        combat_evidence_dropped: Option<u64>,
    }

    /// External audit NET-017 (lab PR 207): the three counters are appended
    /// after lab PR 193's fields — an `nn-admin` or watchdog of lab PR 193
    /// reads every field it knows from a newer agent's reply, the DNS
    /// blind-spot entry of `net_inactive_rules` included (no new field).
    #[test]
    fn a_lab193_nn_admin_reads_a_lab207_status_reply() {
        let mut new = status_with_lab193_fields();
        new.net_inactive_rules = Some(vec![
            "NN-L-NET-002/004/005/014 (DNS): blind to the local resolver's upstream".to_string(),
        ]);
        let body = postcard::to_allocvec(&new).unwrap();
        let old: StatusResponseLabPr193 = postcard::from_bytes(&body).unwrap();
        assert_eq!(old.combat_evidence_dropped, Some(0));
        assert_eq!(old.detect_only_source.as_deref(), Some("--detect-only"));
        assert_eq!(old.net_inactive_rules, new.net_inactive_rules);
        // The new fields are the reply's last bytes.
        let prefix = postcard::to_allocvec(&old).unwrap();
        assert!(body.starts_with(&prefix) && body.len() > prefix.len());
    }

    /// The limit, pinned for these fields too: an `nn-admin` (or watchdog)
    /// of lab PR 207 cannot decode a lab PR 193 agent's reply.
    #[test]
    fn a_lab207_nn_admin_cannot_read_a_lab193_status_reply() {
        let new = status_with_lab193_fields();
        let old = StatusResponseLabPr193 {
            posture: new.posture,
            network_isolation_engaged: new.network_isolation_engaged,
            last_admin_action_secs_ago: new.last_admin_action_secs_ago,
            ringbuf_drops_total: new.ringbuf_drops_total,
            ringbuf_drops: new.ringbuf_drops.clone(),
            combat_stage: new.combat_stage.clone(),
            combat_locked: new.combat_locked,
            ringbuf_rejected_total: new.ringbuf_rejected_total,
            ringbuf_rejected: new.ringbuf_rejected.clone(),
            netflow_rows_skipped_total: new.netflow_rows_skipped_total,
            netflow_pending_evicted_total: new.netflow_pending_evicted_total,
            net_inactive_rules: new.net_inactive_rules.clone(),
            flow_sock_pending: new.flow_sock_pending,
            flow_sock_capacity: new.flow_sock_capacity,
            flow_sock_forgotten_min: new.flow_sock_forgotten_min,
            detect_only: new.detect_only,
            detect_only_source: new.detect_only_source.clone(),
            combat_evidence_unrecorded: new.combat_evidence_unrecorded,
            combat_evidence_pending: new.combat_evidence_pending,
            combat_evidence_dropped: new.combat_evidence_dropped,
        };
        let body = postcard::to_allocvec(&old).unwrap();
        assert!(postcard::from_bytes::<StatusResponse>(&body).is_err());
    }

    /// The status reply as lab PR 207 left it (its last field
    /// `net_quic_rows_total`), for the lab PR 215, 218 and 224 pins.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct StatusResponseLabPr207 {
        posture: PostureKind,
        network_isolation_engaged: bool,
        last_admin_action_secs_ago: Option<u64>,
        ringbuf_drops_total: Option<u64>,
        ringbuf_drops: Option<Vec<(String, u64)>>,
        combat_stage: Option<String>,
        combat_locked: Option<bool>,
        ringbuf_rejected_total: Option<u64>,
        ringbuf_rejected: Option<Vec<(String, u64)>>,
        netflow_rows_skipped_total: Option<u64>,
        netflow_pending_evicted_total: Option<u64>,
        net_inactive_rules: Option<Vec<String>>,
        flow_sock_pending: Option<u64>,
        flow_sock_capacity: Option<u64>,
        flow_sock_forgotten_min: Option<u64>,
        detect_only: Option<bool>,
        detect_only_source: Option<String>,
        combat_evidence_unrecorded: Option<u64>,
        combat_evidence_pending: Option<u64>,
        combat_evidence_dropped: Option<u64>,
        net_dot_rows_total: Option<u64>,
        net_dot_rows_resolver: Option<u64>,
        net_quic_rows_total: Option<u64>,
    }

    /// Lab PR 215: the fail-open counters are appended after lab PR 207's
    /// fields — an `nn-admin` of lab PR 207 reads every field it knows
    /// from a newer agent's reply, and the new fields are the last bytes.
    #[test]
    fn a_lab207_nn_admin_reads_a_lab215_status_reply() {
        let new = status_with_lab193_fields();
        let body = postcard::to_allocvec(&new).unwrap();
        let old: StatusResponseLabPr207 = postcard::from_bytes(&body).unwrap();
        assert_eq!(old.net_quic_rows_total, Some(5));
        assert_eq!(old.combat_stage.as_deref(), Some("ISOLATE"));
        let prefix = postcard::to_allocvec(&old).unwrap();
        assert!(body.starts_with(&prefix) && body.len() > prefix.len());
    }

    /// The limit, pinned for these fields too: an `nn-admin` of lab PR 215
    /// cannot decode a lab PR 207 agent's reply (the watchdog's ping can:
    /// it reads the two leading fields only).
    #[test]
    fn a_lab215_nn_admin_cannot_read_a_lab207_status_reply() {
        let new = status_with_lab193_fields();
        let old = StatusResponseLabPr207 {
            posture: new.posture,
            network_isolation_engaged: new.network_isolation_engaged,
            last_admin_action_secs_ago: new.last_admin_action_secs_ago,
            ringbuf_drops_total: new.ringbuf_drops_total,
            ringbuf_drops: new.ringbuf_drops.clone(),
            combat_stage: new.combat_stage.clone(),
            combat_locked: new.combat_locked,
            ringbuf_rejected_total: new.ringbuf_rejected_total,
            ringbuf_rejected: new.ringbuf_rejected.clone(),
            netflow_rows_skipped_total: new.netflow_rows_skipped_total,
            netflow_pending_evicted_total: new.netflow_pending_evicted_total,
            net_inactive_rules: new.net_inactive_rules.clone(),
            flow_sock_pending: new.flow_sock_pending,
            flow_sock_capacity: new.flow_sock_capacity,
            flow_sock_forgotten_min: new.flow_sock_forgotten_min,
            detect_only: new.detect_only,
            detect_only_source: new.detect_only_source.clone(),
            combat_evidence_unrecorded: new.combat_evidence_unrecorded,
            combat_evidence_pending: new.combat_evidence_pending,
            combat_evidence_dropped: new.combat_evidence_dropped,
            net_dot_rows_total: new.net_dot_rows_total,
            net_dot_rows_resolver: new.net_dot_rows_resolver,
            net_quic_rows_total: new.net_quic_rows_total,
        };
        let body = postcard::to_allocvec(&old).unwrap();
        assert!(postcard::from_bytes::<StatusResponse>(&body).is_err());
        assert_eq!(
            decode_status_liveness(&status_body(&old)).unwrap().posture,
            PostureKind::Combat
        );
    }

    /// Lab PR 224: the connect-verdict, snapshot and connect-deny counters
    /// are appended after lab PR 223's fields (lab PRs 215 to 223 append
    /// after lab PR 207's) — an `nn-admin` or watchdog of lab PR 207 reads
    /// every field it knows from a newer reply, and the new counters are the
    /// reply's last bytes.
    #[test]
    fn a_lab207_nn_admin_reads_a_lab224_status_reply() {
        let mut new = status_with_lab193_fields();
        new.net_connect_verdicts_total = Some(3);
        new.net_flow_snapshots_total = Some(9);
        new.net_flow_snapshots_deferred_total = Some(1);
        new.net_connect_denied_total = None;
        let body = postcard::to_allocvec(&new).unwrap();
        let old: StatusResponseLabPr207 = postcard::from_bytes(&body).unwrap();
        assert_eq!(old.net_quic_rows_total, Some(5));
        assert_eq!(old.net_dot_rows_resolver, Some(2));
        let prefix = postcard::to_allocvec(&old).unwrap();
        assert!(body.starts_with(&prefix) && body.len() > prefix.len());
        let back: StatusResponse = postcard::from_bytes(&body).unwrap();
        assert_eq!(back, new);
    }

    /// The status reply of the first agents (Tappa 7): three fields.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct StatusResponseTappa7 {
        posture: PostureKind,
        network_isolation_engaged: bool,
        last_admin_action_secs_ago: Option<u64>,
    }

    /// A frame body as an agent of that shape sends it: the variant index,
    /// then the struct.
    fn status_body<T: Serialize>(status: &T) -> Vec<u8> {
        let mut body = vec![STATUS_RESPONSE_INDEX as u8];
        body.extend(postcard::to_allocvec(status).unwrap());
        body
    }

    /// External audit ASK-009 (lab PR 213): the watchdog's ping reads the
    /// variant and the two leading fields only, so it reads the reply of an
    /// agent older than the fields this build knows (where the full decode
    /// fails, `a_lab207_nn_admin_cannot_read_a_lab193_status_reply`), of
    /// this build (public or full) and of the first agents.
    #[test]
    fn the_watchdog_reads_every_status_reply_shape() {
        let full = status_with_lab193_fields();
        let current = encode_frame(&AdminMessage::StatusResponse(full.clone())).unwrap();
        let lab193 = StatusResponseLabPr193 {
            posture: PostureKind::Engaged,
            network_isolation_engaged: true,
            last_admin_action_secs_ago: None,
            ringbuf_drops_total: Some(4),
            ringbuf_drops: Some(vec![("exec".to_string(), 4)]),
            combat_stage: None,
            combat_locked: Some(false),
            ringbuf_rejected_total: Some(0),
            ringbuf_rejected: Some(Vec::new()),
            netflow_rows_skipped_total: Some(0),
            netflow_pending_evicted_total: Some(0),
            net_inactive_rules: Some(Vec::new()),
            flow_sock_pending: None,
            flow_sock_capacity: None,
            flow_sock_forgotten_min: None,
            detect_only: Some(false),
            detect_only_source: None,
            combat_evidence_unrecorded: Some(0),
            combat_evidence_pending: Some(0),
            combat_evidence_dropped: Some(0),
        };
        let first = StatusResponseTappa7 {
            posture: PostureKind::Alerted,
            network_isolation_engaged: false,
            last_admin_action_secs_ago: Some(3),
        };
        let public = encode_frame(&AdminMessage::StatusResponse(StatusResponse::public(
            PostureKind::Observing,
            false,
            None,
            None,
            Some(false),
        )))
        .unwrap();
        let read = |body: &[u8]| decode_status_liveness(body).expect("a status reply");
        assert_eq!(
            read(&current[4..]),
            StatusLiveness {
                posture: PostureKind::Combat,
                network_isolation_engaged: false
            }
        );
        assert_eq!(read(&public[4..]).posture, PostureKind::Observing);
        let old = read(&status_body(&lab193));
        assert_eq!(old.posture, PostureKind::Engaged);
        assert!(old.network_isolation_engaged);
        assert_eq!(read(&status_body(&first)).posture, PostureKind::Alerted);
        // Trailing bytes of fields appended after this build: ignored.
        let mut longer = current[4..].to_vec();
        longer.extend([1, 7, 1, 9]);
        assert_eq!(read(&longer).posture, PostureKind::Combat);
    }

    /// Anything else is not an answer to the ping: another variant (the
    /// signed telemetry reply included), an empty or cut body.
    #[test]
    fn the_watchdog_refuses_what_is_not_a_status_reply() {
        let other = encode_frame(&AdminMessage::UnlockResult(UnlockResult::Success)).unwrap();
        assert!(matches!(
            decode_status_liveness(&other[4..]),
            Err(StatusLivenessError::NotAStatusResponse { index: 4 })
        ));
        let telemetry = encode_frame(&AdminMessage::TelemetryStatusResponse(
            TelemetryStatusResponse {
                result: AdminResult::Success,
                status: Some(status_with_lab193_fields()),
            },
        ))
        .unwrap();
        assert!(matches!(
            decode_status_liveness(&telemetry[4..]),
            Err(StatusLivenessError::NotAStatusResponse { index: 51 })
        ));
        assert!(matches!(
            decode_status_liveness(&[]),
            Err(StatusLivenessError::Postcard(_))
        ));
        // the index and the posture, without the isolation flag
        assert!(matches!(
            decode_status_liveness(&[STATUS_RESPONSE_INDEX as u8, 0]),
            Err(StatusLivenessError::Postcard(_))
        ));
        // a posture index no build has
        assert!(decode_status_liveness(&[STATUS_RESPONSE_INDEX as u8, 9, 0]).is_err());
    }

    /// Lab PR 216: the watchdog reads the loop progress reply by its index
    /// and the fields it knows; a newer agent's appended fields are
    /// ignored, any other reply is refused.
    #[test]
    fn the_watchdog_reads_the_loop_progress() {
        let reply = encode_frame(&AdminMessage::LoopProgressResponse(LoopProgressResponse {
            iterations: 300,
            since_last_ms: 1_250,
            unsigned_ms: 4_000,
        }))
        .unwrap();
        let got = decode_loop_progress(&reply[4..]).expect("a progress reply");
        assert_eq!(got.iterations, 300);
        assert_eq!(got.since_last_ms, 1_250);
        assert_eq!(got.unsigned_ms, 4_000, "lot 353: the signing failure's age");
        // an agent before lot 353: two fields, no signing failure told
        let mut older = vec![LOOP_PROGRESS_RESPONSE_INDEX as u8];
        older.extend(postcard::to_allocvec(&(300u64, 1_250u64)).unwrap());
        assert_eq!(
            decode_loop_progress(&older).unwrap(),
            LoopProgressResponse {
                iterations: 300,
                since_last_ms: 1_250,
                unsigned_ms: 0
            }
        );
        let mut newer = reply[4..].to_vec();
        newer.extend([1, 9]);
        assert_eq!(decode_loop_progress(&newer).unwrap(), got);
        let status = encode_frame(&AdminMessage::StatusResponse(StatusResponse::public(
            PostureKind::Observing,
            false,
            None,
            None,
            None,
        )))
        .unwrap();
        assert!(matches!(
            decode_loop_progress(&status[4..]),
            Err(StatusLivenessError::NotAStatusResponse { index }) if index == STATUS_RESPONSE_INDEX
        ));
        assert!(decode_loop_progress(&[]).is_err());
        assert!(decode_loop_progress(&[LOOP_PROGRESS_RESPONSE_INDEX as u8, 1]).is_err());
        roundtrip(AdminMessage::LoopProgress(LoopProgressRequest {}));
        roundtrip(AdminMessage::LoopProgressResponse(LoopProgressResponse {
            iterations: u64::MAX,
            since_last_ms: 0,
            unsigned_ms: 1,
        }));
    }

    /// External audit ASK-009 (lab PR 213): the unsigned reply withholds
    /// every telemetry field; the public ones pass through.
    #[test]
    fn the_public_status_withholds_the_telemetry() {
        let public = StatusResponse::public(
            PostureKind::Combat,
            true,
            Some(12),
            Some("ISOLATE".to_string()),
            Some(true),
        );
        assert!(public.telemetry_withheld());
        assert_eq!(public.posture, PostureKind::Combat);
        assert!(public.network_isolation_engaged);
        assert_eq!(public.last_admin_action_secs_ago, Some(12));
        assert_eq!(public.combat_stage.as_deref(), Some("ISOLATE"));
        assert_eq!(public.combat_locked, Some(true));
        assert_eq!(public.ringbuf_drops_total, None);
        assert_eq!(public.ringbuf_rejected_total, None);
        assert_eq!(public.net_inactive_rules, None);
        assert_eq!(public.detect_only, None);
        assert_eq!(public.combat_evidence_unrecorded, None);
        assert_eq!(public.net_quic_rows_total, None);
        assert_eq!(public.deny_fail_open_total, None);
        assert_eq!(public.deny_fail_open, None);
        assert_eq!(public.exploit_guard, None);
        assert_eq!(public.execq_state, None);
        assert_eq!(public.execq_held_total, None);
        assert_eq!(public.net_connect_verdicts_total, None);
        assert_eq!(public.net_flow_snapshots_total, None);
        assert_eq!(public.net_flow_snapshots_deferred_total, None);
        assert_eq!(public.net_connect_denied_total, None);
        assert_eq!(public.execpol_state, None);
        assert_eq!(public.execpol_denied_total, None);
        assert!(!status_with_lab193_fields().telemetry_withheld());
        // Same shape: an older nn-admin or watchdog reads it.
        let body = postcard::to_allocvec(&public).unwrap();
        let old: StatusResponseLabPr164 = postcard::from_bytes(&body).unwrap();
        assert_eq!(old.ringbuf_drops_total, None);
        assert_eq!(old.combat_locked, Some(true));
    }

    /// External audit ASK-009 (lab PR 213): the signed telemetry verb and
    /// its reply survive a wire round-trip.
    #[test]
    fn roundtrip_telemetry_status_verb() {
        use crate::wire::admin_signed_payload::SignedPayload;
        roundtrip(AdminMessage::TelemetryStatusRequest(
            TelemetryStatusRequest {
                payload: SignedPayload::new_telemetry_status([0x44; 32], 1_700_000_000, [0x55; 16]),
                signatures: vec![KeyedSignature {
                    signature: [0x66; 64],
                }],
            },
        ));
        roundtrip(AdminMessage::TelemetryStatusResponse(
            TelemetryStatusResponse {
                result: AdminResult::Success,
                status: Some(status_with_lab193_fields()),
            },
        ));
        roundtrip(AdminMessage::TelemetryStatusResponse(
            TelemetryStatusResponse {
                result: AdminResult::RoleDenied,
                status: None,
            },
        ));
    }

    /// Lab PR 217: the signed unlock and its reply survive a wire round-trip;
    /// the appended reply variants keep every earlier discriminant
    /// (`UnlockResult::LegacyProtocolRefused` after `RateLimited`,
    /// `AdminResult::ActionFailed` after `ProtocolVersionUnsupported`).
    #[test]
    fn roundtrip_signed_unlock_verb() {
        use crate::wire::admin_signed_payload::SignedPayload;
        roundtrip(AdminMessage::SignedUnlockRequest(SignedUnlockRequest {
            payload: SignedPayload::new_unlock([0x44; 32], 1_700_000_000, [0x55; 16]),
            signatures: vec![KeyedSignature {
                signature: [0x66; 64],
            }],
        }));
        for (result, released) in [
            (AdminResult::Success, true),
            (AdminResult::ActionFailed, false),
            (AdminResult::RoleDenied, false),
        ] {
            roundtrip(AdminMessage::SignedUnlockResponse(SignedUnlockResponse {
                result,
                released,
                isolation_v4: !released,
                isolation_v6: false,
                message: "IPv4: chain gone; IPv6: chain still listed".to_string(),
            }));
        }
        roundtrip(AdminMessage::UnlockResult(
            UnlockResult::LegacyProtocolRefused,
        ));
        let tag = |r: UnlockResult| postcard::to_allocvec(&r).unwrap()[0];
        assert_eq!(tag(UnlockResult::Success), 0);
        assert_eq!(
            tag(UnlockResult::RateLimited {
                retry_after_secs: 1
            }),
            3
        );
        assert_eq!(tag(UnlockResult::LegacyProtocolRefused), 4);
        let tag = |r: AdminResult| postcard::to_allocvec(&r).unwrap()[0];
        assert_eq!(tag(AdminResult::UnknownOperation), 8);
        assert_eq!(
            tag(AdminResult::ProtocolVersionUnsupported { server_version: 1 }),
            9
        );
        assert_eq!(tag(AdminResult::ActionFailed), 10);
    }

    /// Lab PR 217: the isolation per IP family is appended to the status —
    /// public, passed through by the unsigned reply — and an `nn-admin` of
    /// lab PR 213 reads every byte before it (the two fields follow lab PR
    /// 215's; the fields appended after them — lab PR 218's four, 219's
    /// and 222's one each, 223's ten, 224's four, 225's seven, 226's ten,
    /// 267's and 269's one each — are `None` in a public reply).
    #[test]
    fn the_status_carries_the_isolation_per_family() {
        let public = StatusResponse::public(PostureKind::Combat, false, None, None, Some(true))
            .with_isolation_families(true, false);
        assert!(public.network_isolation_engaged, "either family");
        assert_eq!(public.network_isolation_v4, Some(true));
        assert_eq!(public.network_isolation_v6, Some(false));
        assert!(public.telemetry_withheld(), "public fields, not telemetry");
        let with = postcard::to_allocvec(&public).unwrap();
        let mut without = public.clone();
        without.network_isolation_v4 = None;
        without.network_isolation_v6 = None;
        let without = postcard::to_allocvec(&without).unwrap();
        // None is one byte each; Some(bool) two. The fields appended after
        // them (one `None` byte each here) are the last bytes of both: lab
        // PR 218's four, lab PR 219's `exploit_guard`, lab PR 222's
        // `cow_guard`, lab PR 223's ten `execq_*`, lab PR 224's four
        // counters, lab PR 225's seven, lab PR 226's ten, lab PR 267's
        // `event_bus`, lab PR 269's `event_bus_decision`, lab PR 270's
        // `response_dispatch`, lot 276's `export`, lot 322's
        // `execpol_env_unread_total` and `execpol_lost_total`, lot 325's
        // four, lot 341's `profile` and `records_today`, lot 313's
        // `program_copy_compared_total` and `program_copy_skipped_total`,
        // the review of #565's `kernel_state_held_back`, lot 369's
        // `runtime_clones`, lot 379's `advisories`, lot 2.1's three.
        let tail = 4 + 1 + 1 + 10 + 4 + 7 + 10 + 1 + 1 + 1 + 1 + 2 + 4 + 2 + 2 + 1 + 1 + 1 + 3;
        let prefix = without.len() - 2 - tail;
        assert_eq!(with.len(), without.len() + 2);
        assert_eq!(&with[..prefix], &without[..prefix]);
        assert_eq!(&with[with.len() - tail..], &without[without.len() - tail..]);
        let old: StatusResponseLabPr164 = postcard::from_bytes(&with).unwrap();
        assert!(old.network_isolation_engaged);
        roundtrip(AdminMessage::StatusResponse(public));
    }

    /// External audit CMB-016: the three response verbs and their replies
    /// survive a wire round-trip, signed extras included.
    /// Lot 322: the exec guards' two counters are the status's last
    /// fields. Postcard is positional: a reply with them is the reply
    /// without them, its fields before them unchanged, plus their bytes,
    /// so an older `nn-admin` reads every field it knows (a field placed
    /// before `execq_script_refused_total` shifted every later one).
    #[test]
    fn the_exec_guards_counters_are_appended_last() {
        let mut status = StatusResponse::public(PostureKind::Combat, true, Some(7), None, None);
        status.execpol_env_recorded_total = Some(2);
        status.execq_script_refused_total = Some(3);
        let without = postcard::to_allocvec(&status).unwrap();
        status.execpol_env_unread_total = Some(300);
        status.execpol_lost_total = Some(5);
        let with = postcard::to_allocvec(&status).unwrap();
        // lot 325's four fields, lot 341's two, lot 313's two, the review
        // of #565's one, lot 369's one, lot 379's one and lot 2.1's three
        // follow them, absent here
        let before = without.len() - 16;
        assert_eq!(&with[..before], &without[..before]);
        assert_eq!(&without[before..], &[0; 16]);
        // Some(300): tag 1, varint 0xac 0x02; Some(5): tag 1, 5.
        assert_eq!(
            &with[before..],
            &[
                1, 0xac, 0x02, 1, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
        roundtrip(AdminMessage::StatusResponse(status));
    }

    /// Lot 325: the environments the scan could not finish, the ones
    /// changed after the kernel's copy and the execs let through without
    /// their walk are the status's last fields, after lot 322's two: a
    /// reply with them is the reply without them plus their bytes, so an
    /// older `nn-admin` reads every field it knows.
    #[test]
    fn the_lot_325_exec_guard_counters_are_appended_last() {
        let mut status = StatusResponse::public(PostureKind::Combat, true, Some(7), None, None);
        status.execpol_env_unread_total = Some(1);
        status.execpol_lost_total = Some(2);
        let without = postcard::to_allocvec(&status).unwrap();
        status.execpol_env_truncated_total = Some(3);
        status.execpol_env_changed_total = Some(4);
        status.execpol_lost_open_total = Some(300);
        let with = postcard::to_allocvec(&status).unwrap();
        // the review of #547's field, lot 341's two, lot 313's two, the
        // review of #565's one, lot 369's one, lot 379's one and lot 2.1's
        // three follow them, absent here
        let before = without.len() - 14;
        assert_eq!(&with[..before], &without[..before]);
        assert_eq!(
            &without[before - 4..],
            &[1, 1, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            &with[before..],
            &[1, 3, 1, 4, 1, 0xac, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        roundtrip(AdminMessage::StatusResponse(status));
    }

    /// The review of #547 (F6): the file-open sensor's per-call opens are
    /// the status's last field, after lot 325's three.
    #[test]
    fn the_open_sensor_s_per_call_opens_are_appended_last() {
        let mut status = StatusResponse::public(PostureKind::Combat, true, Some(7), None, None);
        status.execpol_lost_open_total = Some(9);
        let without = postcard::to_allocvec(&status).unwrap();
        status.open_sensor_per_call_total = Some(6);
        let with = postcard::to_allocvec(&status).unwrap();
        // lot 341's two fields, lot 313's two counters, the review of
        // #565's field, lot 369's, lot 379's and lot 2.1's three follow it,
        // absent here
        let before = without.len() - 11;
        assert_eq!(&with[..before], &without[..before]);
        assert_eq!(
            &without[before - 2..],
            &[1, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(&with[before..], &[1, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        roundtrip(AdminMessage::StatusResponse(status));
    }

    /// Lot 313 (the review of #549, F1): the content check's two counters
    /// are the status's last fields, after lot 341's
    /// `records_today` — an older `nn-admin` reads every field
    /// it knows.
    #[test]
    fn the_content_check_counters_are_appended_last() {
        let mut status = StatusResponse::public(PostureKind::Combat, true, Some(7), None, None);
        status.open_sensor_per_call_total = Some(5);
        let without = postcard::to_allocvec(&status).unwrap();
        status.program_copy_compared_total = Some(3);
        status.program_copy_skipped_total = Some(300);
        let with = postcard::to_allocvec(&status).unwrap();
        // the review of #565's field, lot 369's, lot 379's and lot 2.1's
        // three follow them, absent
        let before = without.len() - 8;
        assert_eq!(&with[..before], &without[..before]);
        // lot 341's two fields, absent, between them
        assert_eq!(
            &without[before - 4..],
            &[1, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(&with[before..], &[1, 3, 1, 0xac, 0x02, 0, 0, 0, 0, 0, 0]);
        roundtrip(AdminMessage::StatusResponse(status));
    }

    /// The review of #565 (F2): the kernel-state round's held-back counts
    /// are the status's last field, after lot 313's two counters — an
    /// older `nn-admin` reads every field it knows.
    #[test]
    fn the_kernel_state_held_back_counts_are_appended_last() {
        let mut status = StatusResponse::public(PostureKind::Combat, true, Some(7), None, None);
        status.program_copy_skipped_total = Some(4);
        let without = postcard::to_allocvec(&status).unwrap();
        status.kernel_state_held_back = Some(vec![("bpf_unseen".to_string(), 300)]);
        let with = postcard::to_allocvec(&status).unwrap();
        // lot 369's, lot 379's and lot 2.1's three fields follow it, absent
        let before = without.len() - 6;
        assert_eq!(&with[..before], &without[..before]);
        assert_eq!(&without[before - 2..], &[1, 4, 0, 0, 0, 0, 0, 0]);
        // Some, one pair: the name's length and bytes, varint 300
        let mut tail = vec![1, 1, 10];
        tail.extend_from_slice(b"bpf_unseen");
        tail.extend_from_slice(&[0xac, 0x02, 0, 0, 0, 0, 0]);
        assert_eq!(&with[before..], tail.as_slice());
        assert!(!status.telemetry_withheld());
        roundtrip(AdminMessage::StatusResponse(status));
    }

    /// Lot 369: the runtimes' sealed clones follow the review of #565's
    /// held-back counts, and they are appended to the status — since lot
    /// 379 `advisories` comes after them, so they are no longer the last
    /// field. An older `nn-admin` reads every field it knows.
    #[test]
    fn the_runtime_clones_are_appended_last() {
        let mut status = StatusResponse::public(PostureKind::Combat, true, Some(7), None, None);
        status.kernel_state_held_back = Some(vec![]);
        let without = postcard::to_allocvec(&status).unwrap();
        status.runtime_clones = Some(RuntimeClones {
            compared: 6,
            kept: 5,
            unverified: 300,
            not_read: 1,
            ..Default::default()
        });
        let with = postcard::to_allocvec(&status).unwrap();
        // lot 379's field and lot 2.1's three follow it, absent
        let before = without.len() - 5;
        assert_eq!(&with[..before], &without[..before]);
        assert_eq!(&without[before - 2..], &[1, 0, 0, 0, 0, 0, 0]);
        // lot 381: its three counts follow lot 369's four, inside it; the
        // review of #588 (F4): `lost` after them; then lot 379's field and
        // lot 2.1's three, absent
        assert_eq!(
            &with[before..],
            &[1, 6, 5, 0xac, 0x02, 1, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert!(!status.telemetry_withheld());
        roundtrip(AdminMessage::StatusResponse(status));
    }

    /// Lot 379 (the review of #586, P2-1): the advisories are the status's
    /// last field, after lot 369's runtime clones — an older `nn-admin`
    /// reads every field it knows.
    #[test]
    fn the_advisories_are_appended_last() {
        let mut status = StatusResponse::public(PostureKind::Combat, true, Some(7), None, None);
        status.runtime_clones = Some(RuntimeClones {
            compared: 1,
            kept: 1,
            unverified: 0,
            not_read: 0,
            ..Default::default()
        });
        let without = postcard::to_allocvec(&status).unwrap();
        status.advisories = Some(vec!["integrity: admin_key_on_host".to_string()]);
        let with = postcard::to_allocvec(&status).unwrap();
        // lot 2.1's three fields follow it, absent
        let before = without.len() - 4;
        assert_eq!(&with[..before], &without[..before]);
        assert_eq!(&without[before..], &[0, 0, 0, 0], "absent");
        assert_eq!(&with[before..before + 3], &[1, 1, 28]);
        assert_eq!(
            &with[before + 3..with.len() - 3],
            b"integrity: admin_key_on_host"
        );
        assert_eq!(&with[with.len() - 3..], &[0, 0, 0]);
        assert!(!status.telemetry_withheld());
        roundtrip(AdminMessage::StatusResponse(status));
    }

    /// Lot 381: the runtime compare's counts of the copies read through
    /// another process, gone before the read and no runtime's are appended
    /// inside lot 369's object, the status's last field — an `nn-admin`
    /// that knows only lot 369's four reads them as before, and ignores the
    /// rest. The review of #588 (F4): the copies lost (nothing kept) after
    /// them.
    #[test]
    fn the_runtime_clones_lot_381_counts_are_appended_inside_it() {
        #[derive(Debug, Deserialize, PartialEq)]
        struct Lot369 {
            compared: u64,
            kept: u64,
            unverified: u64,
            not_read: u64,
        }
        let c = RuntimeClones {
            compared: 300,
            kept: 299,
            unverified: 0,
            not_read: 0,
            through: 2,
            gone: 1,
            no_runtime: 4,
            lost: 5,
        };
        let bytes = postcard::to_allocvec(&c).unwrap();
        assert_eq!(&bytes[bytes.len() - 4..], &[2, 1, 4, 5]);
        let (old, rest): (Lot369, &[u8]) = postcard::take_from_bytes(&bytes).unwrap();
        assert_eq!(
            old,
            Lot369 {
                compared: 300,
                kept: 299,
                unverified: 0,
                not_read: 0
            }
        );
        assert_eq!(rest, &[2, 1, 4, 5]);
        assert_eq!(postcard::from_bytes::<RuntimeClones>(&bytes).unwrap(), c);
    }

    /// Lot 341 (alpha 2/4): the response profile and today's records are
    /// the status's last fields, after the review of #547's: a reply with
    /// them is the reply without them plus their bytes, so an older
    /// `nn-admin` reads every field it knows.
    #[test]
    fn the_profile_and_today_s_records_are_appended_last() {
        let mut status = StatusResponse::public(PostureKind::Combat, true, Some(7), None, None);
        status.open_sensor_per_call_total = Some(9);
        let without = postcard::to_allocvec(&status).unwrap();
        status.profile = Some("alpha (install manifest)".to_string());
        status.records_today = Some(RecordsToday {
            day: "2026-11-13".to_string(),
            since: "2026-11-13T00:00:00Z".to_string(),
            by_severity: vec![("High".to_string(), 2)],
            would_have: vec![],
            unverified: vec![],
        });
        let with = postcard::to_allocvec(&status).unwrap();
        // lot 313's two counters, the review of #565's field, lot 369's,
        // lot 379's and lot 2.1's three follow them, absent here
        let before = without.len() - 10;
        assert_eq!(&with[..before], &without[..before]);
        assert_eq!(
            &without[before - 2..],
            &[1, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            &with[before..before + 2],
            &[1, 24],
            "Some, then the profile's length"
        );
        assert!(with.len() > without.len() + 24);
        roundtrip(AdminMessage::StatusResponse(status));
        assert!(
            StatusResponse::public(PostureKind::Observing, false, None, None, None)
                .telemetry_withheld()
        );
    }

    #[test]
    fn roundtrip_response_verbs() {
        use crate::wire::admin_signed_payload::SignedPayload;
        let sigs = vec![KeyedSignature {
            signature: [0x66; 64],
        }];
        roundtrip(AdminMessage::ResponseStatusRequest(ResponseStatusRequest {
            payload: SignedPayload::new_response_status([0x44; 32], 1_700_000_000, [0x55; 16]),
            signatures: sigs.clone(),
        }));
        roundtrip(AdminMessage::ResponseStatusResponse(
            ResponseStatusResponse {
                result: AdminResult::Success,
                contained: vec![ContainedProcessWire {
                    pid: 4242,
                    scope: "blocked".to_string(),
                    origin: "/system.slice/foo.service".to_string(),
                    since: 1_700_000_000,
                    running: true,
                }],
                contained_total: 1,
                quarantined: vec![QuarantinedFileWire {
                    vault_id: "0123456789abcdef0123456789abcdef".to_string(),
                    original_path: "/tmp/payload".to_string(),
                    size_bytes: 12,
                    captured_at: 1_700_000_001,
                }],
                quarantined_total: 1,
                combat_stage: Some("INVESTIGATE".to_string()),
                combat_locked: Some(false),
            },
        ));
        roundtrip(AdminMessage::ResponseReleaseRequest(
            ResponseReleaseRequest {
                payload: SignedPayload::new_response_release(
                    [0x44; 32],
                    1_700_000_000,
                    [0x55; 16],
                    4242,
                ),
                signatures: sigs.clone(),
            },
        ));
        roundtrip(AdminMessage::ResponseReleaseResponse(
            ResponseReleaseResponse {
                result: AdminResult::Success,
                released: false,
                message: "pid 4242 is not contained by this agent".to_string(),
            },
        ));
        roundtrip(AdminMessage::ResponseRestoreRequest(
            ResponseRestoreRequest {
                payload: SignedPayload::new_response_restore(
                    [0x44; 32],
                    1_700_000_000,
                    [0x55; 16],
                    "0123456789abcdef0123456789abcdef".to_string(),
                    None,
                ),
                signatures: sigs,
            },
        ));
        roundtrip(AdminMessage::ResponseRestoreResponse(
            ResponseRestoreResponse {
                result: AdminResult::RoleDenied,
                restored: false,
                path: String::new(),
                message: String::new(),
            },
        ));
    }

    /// Lot 379: the integrity acknowledgement survives the wire, its longest
    /// note included.
    #[test]
    fn roundtrip_integrity_acknowledge() {
        use crate::wire::admin_signed_payload::{INTEGRITY_ACK_NOTE_MAX, SignedPayload};
        roundtrip(AdminMessage::IntegrityAcknowledgeRequest(
            IntegrityAcknowledgeRequest {
                payload: SignedPayload::new_integrity_acknowledge(
                    test_nonce(),
                    1_700_000_000,
                    [0x55; 16],
                    412,
                    "n".repeat(INTEGRITY_ACK_NOTE_MAX),
                ),
                signatures: vec![KeyedSignature {
                    signature: [0x66; 64],
                }],
            },
        ));
        roundtrip(AdminMessage::IntegrityAcknowledgeResponse(
            IntegrityAcknowledgeResponse {
                result: AdminResult::Success,
                acknowledged: 2,
                still_held: 1,
                message: "2 held findings acknowledged through audit row 412".to_string(),
            },
        ));
    }

    /// Lab PR 222: the remediate verb survives the wire, and a full reply
    /// (the most rows it lists, long paths) fits a frame.
    #[test]
    fn roundtrip_remediate_ransomware_and_its_largest_reply_fits() {
        use crate::wire::admin_signed_payload::SignedPayload;
        roundtrip(AdminMessage::RemediateRansomwareRequest(
            RemediateRansomwareRequest {
                payload: SignedPayload::new_remediate_ransomware(
                    [0x44; 32],
                    1_700_000_000,
                    [0x55; 16],
                    Some(4242),
                    None,
                    true,
                ),
                signatures: vec![KeyedSignature {
                    signature: [0x66; 64],
                }],
            },
        ));
        let row = |i: usize| CowRestoreRow {
            path: format!("/home/alice/Documents/projects/a-fairly-long-name/file-{i:05}.docx"),
            action: "restored_in_place".to_string(),
            entry: i as u64,
            detail: "the attack's writes only".to_string(),
            beside: None,
            evidence: Some(format!(
                "/srv/.northnarrow-cow/evidence/{i}-file-{i:05}.docx.locked"
            )),
            sha256_original: "ab".repeat(32),
            sha256_after: Some("ab".repeat(32)),
        };
        let reply = AdminMessage::RemediateRansomwareResponse(RemediateRansomwareResponse {
            result: AdminResult::Success,
            done: true,
            message: "restored 120 of 5000 files".to_string(),
            rows: (0..REMEDIATE_ROWS_MAX).map(row).collect(),
            rows_total: 5000,
            restored: 4000,
            recreated: 900,
            kept_both: 50,
            unchanged: 40,
            refused: 5,
            skipped: 5,
        });
        roundtrip(reply.clone());
        let frame = encode_frame(&reply).expect("the largest reply encodes");
        assert!(frame.len() <= MAX_FRAME_BODY + 4, "{} bytes", frame.len());
    }

    #[test]
    fn roundtrip_trusted_installer_grant_request() {
        use crate::wire::admin_signed_payload::SignedPayload;
        let payload =
            SignedPayload::new_trusted_installer_grant([0x44; 32], 1_700_000_000, [0x55; 16], 120);
        roundtrip(AdminMessage::TrustedInstallerGrantRequest(
            TrustedInstallerGrantRequest {
                payload,
                signatures: vec![KeyedSignature {
                    signature: [0x66; 64],
                }],
            },
        ));
        roundtrip(AdminMessage::TrustedInstallerGrantResult(
            AdminResult::Success,
        ));
        let payload =
            SignedPayload::new_trusted_installer_grant([0x45; 32], 1_700_000_001, [0x55; 16], 300);
        roundtrip(AdminMessage::TrustedInstallerGrantForInstallerRequest(
            TrustedInstallerGrantRequest {
                payload,
                signatures: vec![KeyedSignature {
                    signature: [0x67; 64],
                }],
            },
        ));
        // lot 2.1 (the S2 scaffold): the grant for one tree, its root inside
        // the signed scope
        let payload = SignedPayload::new_trusted_installer_tree_grant(
            test_nonce(),
            1_700_000_002,
            [0x55; 16],
            300,
            4242,
            987_654,
        );
        roundtrip(AdminMessage::TrustedInstallerTreeGrantRequest(
            TrustedInstallerTreeGrantRequest {
                payload,
                signatures: vec![KeyedSignature {
                    signature: [0x68; 64],
                }],
            },
        ));
    }

    /// Lot 2.3b: the window's member requests and their reply go and come
    /// back; a reply's detail is cut to its bound at a character's
    /// boundary.
    #[test]
    fn the_window_requests_and_reply_round_trip_and_the_detail_is_bounded() {
        for action in [WindowAction::Stop, WindowAction::Restart] {
            roundtrip(AdminMessage::WindowControlRequest(WindowControlRequest {
                generation: 7,
                action,
            }));
        }
        for action in [LeaseAction::Remove, LeaseAction::Create] {
            roundtrip(AdminMessage::WindowLeaseRequest(WindowLeaseRequest {
                generation: 7,
                link: "/etc/systemd/system/multi-user.target.wants/northnarrow-agent.service"
                    .to_string(),
                action,
            }));
        }
        roundtrip(AdminMessage::WindowSuccessorRequest(
            WindowSuccessorRequest {
                generation: 7,
                agent: "/usr/local/bin/.northnarrow-agent.nn-new".to_string(),
                watchdog: "/usr/local/bin/.northnarrow-watchdog.nn-new".to_string(),
            },
        ));
        roundtrip(AdminMessage::WindowPendingRequest(WindowPendingRequest {
            generation: 7,
            sha256: "ab".repeat(32),
        }));
        roundtrip(AdminMessage::WindowReply(WindowReply::new(
            AdminResult::ActionFailed,
            3,
            "refused: why",
        )));
        let long = "é".repeat(MAX_WINDOW_DETAIL);
        let r = WindowReply::new(AdminResult::Success, 0, &long);
        assert!(r.detail.len() <= MAX_WINDOW_DETAIL && r.detail.len() >= MAX_WINDOW_DETAIL - 1);
        assert!(r.detail.chars().all(|c| c == 'é'));
        assert_eq!(WindowReply::new(AdminResult::Success, 0, "ok").detail, "ok");
    }

    /// Lot 2.1 (the S2 scaffold): the three status fields go and come back
    /// and are appended after lot 379's `advisories` — an absent field is
    /// one tag byte, so a reply that has none of them is the old reply
    /// with three zero bytes after it.
    #[test]
    fn the_s2_status_fields_are_appended_last() {
        let base = StatusResponse::public(PostureKind::Observing, false, None, None, None);
        let without = postcard::to_allocvec(&base).unwrap();
        assert!(
            without.ends_with(&[0, 0, 0, 0]),
            "advisories and the three, absent"
        );
        let mut with = base.clone();
        with.installer_window_tree = Some(InstallerWindowTree {
            root_pid: 4242,
            root_start_ticks: 77,
            members: 3,
            members_max: 4096,
            outsiders_refused: 2,
            left_outside_full: 0,
        });
        with.role_marks = Some(RoleMarks {
            marked: 2,
            unmarked_refused: 1,
            preloaded: 1,
            cgroup_bpf_foreign: Some(3),
        });
        with.kernel_read_refused = Some(vec!["physical-memory".into()]);
        let bytes = postcard::to_allocvec(&with).unwrap();
        assert_eq!(&bytes[..without.len() - 3], &without[..without.len() - 3]);
        assert_eq!(
            postcard::from_bytes::<StatusResponse>(&bytes).unwrap(),
            with
        );
        roundtrip(AdminMessage::StatusResponse(with));
    }

    /// Tappa 9.0.b: the `Detections` request + response survive a wire
    /// round-trip. The signed pre-image (with its optional string
    /// filters) is re-serialised before verify, so a field-order drift
    /// would silently break signature verification — this anchors the
    /// CBOR/postcard shape, including the `DetectionsExtra` filters.
    #[test]
    fn roundtrip_detections_request_and_response() {
        use crate::wire::admin_signed_payload::SignedPayload;
        let payload = SignedPayload::new_detections(
            [0x44; 32],
            1_700_000_000,
            [0x55; 16],
            25,
            Some(1_699_000_000),
            Some(1_700_000_000),
            Some("high".to_string()),
            Some("open".to_string()),
            Some("network".to_string()),
            Some("sshd".to_string()),
        );
        roundtrip(AdminMessage::DetectionsRequest(DetectionsRequest {
            payload,
            signatures: vec![KeyedSignature {
                signature: [0x66; 64],
            }],
        }));
        roundtrip(AdminMessage::DetectionsResponse(DetectionsResponse {
            result: AdminResult::Success,
            entries_jsonl: "{\"id\":2,\"ts\":\"2026-06-09T12:00:00.000000Z\"}\n".to_string(),
            entries_count: 1,
            entries_truncated: false,
        }));
    }

    /// Tappa 9.0.c: the `DetectionSetStatus` request + response survive
    /// a wire round-trip. The signed pre-image (id + status string +
    /// optional note) is re-serialised before verify, so a field-order
    /// drift would silently break signature verification — this anchors
    /// the CBOR/postcard shape, including the success ack + the
    /// auth-failure (empty new_status, non-Success result) variant.
    #[test]
    fn roundtrip_detection_set_status_request_and_response() {
        use crate::wire::admin_signed_payload::SignedPayload;
        let payload = SignedPayload::new_detection_set_status(
            [0x44; 32],
            1_700_000_000,
            [0x55; 16],
            42,
            "resolved".to_string(),
            Some("benign cron job".to_string()),
        );
        roundtrip(AdminMessage::DetectionSetStatusRequest(
            DetectionSetStatusRequest {
                payload,
                signatures: vec![KeyedSignature {
                    signature: [0x66; 64],
                }],
            },
        ));
        roundtrip(AdminMessage::DetectionSetStatusResponse(
            DetectionSetStatusResponse {
                result: AdminResult::Success,
                id: 42,
                new_status: "resolved".to_string(),
                persist_failed: false,
            },
        ));
        roundtrip(AdminMessage::DetectionSetStatusResponse(
            DetectionSetStatusResponse {
                result: AdminResult::RoleDenied,
                id: 42,
                new_status: String::new(),
                persist_failed: false,
            },
        ));
    }

    #[cfg(feature = "debug-trigger")]
    #[test]
    fn roundtrip_debug_force_posture() {
        roundtrip(AdminMessage::DebugForcePosture(DebugForcePosture::Combat));
        roundtrip(AdminMessage::DebugForcePostureAck);
    }

    // ── A13: RotateKeys{Add,Revoke}Request wire round-trip ──────────

    /// A13 wire test #1: encoding a `RotateKeysAddRequest` and
    /// decoding it back yields the exact same struct. Anchors the
    /// CBOR / postcard wire shape against accidental field
    /// reordering (which would silently break signature verify
    /// because the payload pre-image is re-serialised before
    /// hashing).
    #[test]
    fn roundtrip_rotate_keys_add_request() {
        use crate::wire::admin_signed_payload::{Role, SignedPayload};
        let payload = SignedPayload::new_rotate_keys_add(
            [0x11; 32],
            1_700_000_000,
            [0x22; 16],
            [0x33; 32],
            vec![Role::Unlock],
        );
        roundtrip(AdminMessage::RotateKeysAddRequest(RotateKeysAddRequest {
            payload,
            signatures: vec![
                KeyedSignature {
                    signature: [0x55; 64],
                },
                KeyedSignature {
                    signature: [0x77; 64],
                },
            ],
        }));
        roundtrip(AdminMessage::RotateKeysAddResult(AdminResult::Success));
    }

    /// A13 wire test #2: same for `RotateKeysRevokeRequest`.
    #[test]
    fn roundtrip_rotate_keys_revoke_request() {
        use crate::wire::admin_signed_payload::SignedPayload;
        let payload =
            SignedPayload::new_rotate_keys_revoke([0x88; 32], 1_700_000_000, [0x99; 16], [0xAA; 4]);
        roundtrip(AdminMessage::RotateKeysRevokeRequest(
            RotateKeysRevokeRequest {
                payload,
                signatures: vec![
                    KeyedSignature {
                        signature: [0xCC; 64],
                    },
                    KeyedSignature {
                        signature: [0xEE; 64],
                    },
                ],
            },
        ));
        roundtrip(AdminMessage::RotateKeysRevokeResult(AdminResult::Success));
    }

    // ── C6: FimBaseline / FimReport wire round-trip ─────────────

    /// C6 wire test #1: `FimBaselineRequest` encodes + decodes
    /// without bit-level drift. 1-of-N quorum so one signature.
    #[test]
    fn roundtrip_fim_baseline_request() {
        use crate::wire::admin_signed_payload::SignedPayload;
        let payload = SignedPayload::new_fim_baseline([0x11; 32], 1_700_000_000, [0x22; 16]);
        roundtrip(AdminMessage::FimBaselineRequest(FimBaselineRequest {
            payload,
            signatures: vec![KeyedSignature {
                signature: [0x55; 64],
            }],
        }));
        roundtrip(AdminMessage::FimBaselineResult(AdminResult::Success));
    }

    /// C6 wire test #2: `FimReportRequest` + `FimReportResponse`
    /// round-trip including the JSONL body + truncation flag.
    #[test]
    fn roundtrip_fim_report_request_and_response() {
        use crate::wire::admin_signed_payload::SignedPayload;
        let payload = SignedPayload::new_fim_report(
            [0x33; 32],
            1_700_000_000,
            [0x44; 16],
            Some(1_700_000_000),
        );
        roundtrip(AdminMessage::FimReportRequest(FimReportRequest {
            payload,
            signatures: vec![KeyedSignature {
                signature: [0x77; 64],
            }],
        }));
        roundtrip(AdminMessage::FimReportResponse(FimReportResponse {
            result: AdminResult::Success,
            entries_jsonl: r#"{"ts":"2026-05-20T00:00:00Z","path":"/etc/passwd"}"#.to_string(),
            entries_count: 1,
            entries_truncated: false,
        }));
        // Auth-failure variant: empty body + non-Success result.
        roundtrip(AdminMessage::FimReportResponse(FimReportResponse {
            result: AdminResult::RoleDenied,
            entries_jsonl: String::new(),
            entries_count: 0,
            entries_truncated: false,
        }));
    }

    // ── C7: FimStatus wire round-trip ──────────────────────────

    /// C7 wire test: `FimStatusRequest` + `FimStatusResponse`
    /// round-trip including the full snapshot fields. The
    /// auth-failure variant is also covered so dispatch's
    /// "result-carries-error, fields-zero" contract is anchored.
    #[test]
    fn roundtrip_fim_status_request_and_response() {
        use crate::wire::admin_signed_payload::SignedPayload;
        let payload = SignedPayload::new_fim_status([0xAA; 32], 1_700_000_000, [0xBB; 16]);
        roundtrip(AdminMessage::FimStatusRequest(FimStatusRequest {
            payload,
            signatures: vec![KeyedSignature {
                signature: [0xCC; 64],
            }],
        }));
        roundtrip(AdminMessage::FimStatusResponse(FimStatusResponse {
            result: AdminResult::Success,
            watched_paths_count: 142,
            disabled_default_count: 3,
            added_path_count: 5,
            last_baseline_ts: "2026-05-20T08:14:02.123456Z".to_string(),
            baseline_entries_total: 142,
            drift_entries_total: 17,
            high_remaining: 42,
            high_cap_per_min: 50,
            medium_remaining: 87,
            medium_cap_per_min: 100,
            bucket_window_resets_in_secs: 23,
        }));
        // Auth-failure variant: empty + zero fields.
        roundtrip(AdminMessage::FimStatusResponse(FimStatusResponse {
            result: AdminResult::RoleDenied,
            watched_paths_count: 0,
            disabled_default_count: 0,
            added_path_count: 0,
            last_baseline_ts: String::new(),
            baseline_entries_total: 0,
            drift_entries_total: 0,
            high_remaining: 0,
            high_cap_per_min: 0,
            medium_remaining: 0,
            medium_cap_per_min: 0,
            bucket_window_resets_in_secs: 0,
        }));
    }

    // ── K6: canary admin op wire round-trips ───────────────────

    /// K6 wire test #1: `CanaryDeployRequest` +
    /// `CanaryDeployResponse` round-trip including the
    /// canary_id surfaced on success + the auth-failure variant
    /// (empty canary_id when result != Success).
    #[test]
    fn roundtrip_canary_deploy_request_and_response() {
        use crate::wire::admin_signed_payload::{
            CanaryDeploymentWire, CanaryTypeWire, SignedPayload,
        };
        let payload = SignedPayload::new_canary_deploy(
            [0x10; 32],
            1_700_000_000,
            [0x20; 16],
            "test_canary".to_string(),
            CanaryTypeWire::File,
            CanaryDeploymentWire::File {
                path: "/tmp/decoy.txt".to_string(),
                template: None,
            },
        );
        roundtrip(AdminMessage::CanaryDeployRequest(CanaryDeployRequest {
            payload,
            signatures: vec![KeyedSignature {
                signature: [0x33; 64],
            }],
        }));
        roundtrip(AdminMessage::CanaryDeployResponse(CanaryDeployResponse {
            result: AdminResult::Success,
            canary_id: "9f3c8a01b2c3d4e5f6a7b8c9d0e1f2a3".to_string(),
        }));
        roundtrip(AdminMessage::CanaryDeployResponse(CanaryDeployResponse {
            result: AdminResult::RoleDenied,
            canary_id: String::new(),
        }));
    }

    /// K6 wire test #2: `CanaryListRequest` +
    /// `CanaryListResponse` round-trip including the truncation
    /// flag + the auth-failure variant (empty body).
    #[test]
    fn roundtrip_canary_list_request_and_response() {
        use crate::wire::admin_signed_payload::SignedPayload;
        let payload = SignedPayload::new_canary_list([0x44; 32], 1_700_000_000, [0x55; 16]);
        roundtrip(AdminMessage::CanaryListRequest(CanaryListRequest {
            payload,
            signatures: vec![KeyedSignature {
                signature: [0x77; 64],
            }],
        }));
        roundtrip(AdminMessage::CanaryListResponse(CanaryListResponse {
            result: AdminResult::Success,
            entries_jsonl: r#"{"ts":"2026-05-20T00:00:00Z","canary_id":"abc"}"#.to_string(),
            entries_count: 1,
            entries_truncated: true,
        }));
        roundtrip(AdminMessage::CanaryListResponse(CanaryListResponse {
            result: AdminResult::RoleDenied,
            entries_jsonl: String::new(),
            entries_count: 0,
            entries_truncated: false,
        }));
    }

    /// K6 wire test #3: `CanaryBurnRequest` + `CanaryBurnResult`
    /// round-trip. Both burn + refresh use the bare AdminResult
    /// superset for their reply — same shape, anchored together.
    #[test]
    fn roundtrip_canary_burn_and_refresh_request_response() {
        use crate::wire::admin_signed_payload::SignedPayload;
        let burn_payload = SignedPayload::new_canary_burn(
            [0xAA; 32],
            1_700_000_000,
            [0xBB; 16],
            "9f3c8a01b2c3d4e5f6a7b8c9d0e1f2a3".to_string(),
        );
        roundtrip(AdminMessage::CanaryBurnRequest(CanaryBurnRequest {
            payload: burn_payload,
            signatures: vec![KeyedSignature {
                signature: [0xCC; 64],
            }],
        }));
        roundtrip(AdminMessage::CanaryBurnResult(AdminResult::Success));

        let refresh_payload = SignedPayload::new_canary_refresh(
            [0xDD; 32],
            1_700_000_000,
            [0xEE; 16],
            "9f3c8a01b2c3d4e5f6a7b8c9d0e1f2a3".to_string(),
        );
        roundtrip(AdminMessage::CanaryRefreshRequest(CanaryRefreshRequest {
            payload: refresh_payload,
            signatures: vec![KeyedSignature {
                signature: [0xFF; 64],
            }],
        }));
        roundtrip(AdminMessage::CanaryRefreshResult(AdminResult::RoleDenied));
    }

    /// N7 wire test #1 — NetFlowsRequest + NetFlowsResponse
    /// round-trip via postcard.
    #[test]
    fn net_flows_round_trips() {
        let payload =
            SignedPayload::new_net_flows([0x11; 32], 1_700_000_000, [0x22; 16], Some(1_700_000));
        roundtrip(AdminMessage::NetFlowsRequest(NetFlowsRequest {
            payload,
            signatures: vec![KeyedSignature {
                signature: [0x33; 64],
            }],
        }));
        roundtrip(AdminMessage::NetFlowsResponse(NetFlowsResponse {
            result: AdminResult::Success,
            entries_jsonl: "{\"flow_id\":\"abc\"}\n".to_string(),
            entries_count: 1,
            entries_truncated: false,
        }));
        roundtrip(AdminMessage::NetFlowsResponse(NetFlowsResponse {
            result: AdminResult::RoleDenied,
            entries_jsonl: String::new(),
            entries_count: 0,
            entries_truncated: false,
        }));
    }

    /// N7 wire test #2 — NetListenersRequest + NetListenersResponse.
    #[test]
    fn net_listeners_round_trips() {
        let payload = SignedPayload::new_net_listeners([0x44; 32], 1_700_000_000, [0x55; 16]);
        roundtrip(AdminMessage::NetListenersRequest(NetListenersRequest {
            payload,
            signatures: vec![KeyedSignature {
                signature: [0x66; 64],
            }],
        }));
        roundtrip(AdminMessage::NetListenersResponse(NetListenersResponse {
            result: AdminResult::Success,
            entries_jsonl: String::new(),
            entries_count: 0,
            entries_truncated: false,
        }));
    }

    /// N7 wire test #3 — NetResolveRequest + NetResolveResponse.
    #[test]
    fn net_resolve_round_trips() {
        let payload = SignedPayload::new_net_resolve(
            [0x77; 32],
            1_700_000_000,
            [0x88; 16],
            "8.8.8.8".to_string(),
        );
        roundtrip(AdminMessage::NetResolveRequest(NetResolveRequest {
            payload,
            signatures: vec![KeyedSignature {
                signature: [0x99; 64],
            }],
        }));
        roundtrip(AdminMessage::NetResolveResponse(NetResolveResponse {
            result: AdminResult::Success,
            qname: Some("example.com".to_string()),
            queried_at_unix_ts: Some(1_700_000_000),
        }));
        roundtrip(AdminMessage::NetResolveResponse(NetResolveResponse {
            result: AdminResult::Success,
            qname: None,
            queried_at_unix_ts: None,
        }));
    }

    /// N7 wire test #4 — NetFingerprintRequest + NetFingerprintResponse.
    #[test]
    fn net_fingerprint_round_trips() {
        let payload = SignedPayload::new_net_fingerprint(
            [0xAA; 32],
            1_700_000_000,
            [0xBB; 16],
            "9f3c1a2b4d5e6f70a1b2c3d4e5f60718".to_string(),
        );
        roundtrip(AdminMessage::NetFingerprintRequest(NetFingerprintRequest {
            payload,
            signatures: vec![KeyedSignature {
                signature: [0xCC; 64],
            }],
        }));
        roundtrip(AdminMessage::NetFingerprintResponse(
            NetFingerprintResponse {
                result: AdminResult::Success,
                entries_jsonl: String::new(),
                entries_count: 0,
                entries_truncated: false,
            },
        ));
    }

    // ── A1: VersionedAdminMessage envelope (Tappa 8 design §6.2) ────

    /// Required A1 test 1: encode + strict-decode round-trip.
    /// Exercises every server-reachable client variant so the
    /// envelope is proven to wrap the same payloads the server
    /// already handles in the legacy path.
    #[test]
    fn versioned_envelope_round_trips_through_strict_decoder() {
        let payloads = [
            AdminMessage::ChallengeRequest(ChallengeRequest {}),
            AdminMessage::Unlock(UnlockRequest {
                signature: [0xAB; 64],
            }),
            AdminMessage::Status(StatusRequest {}),
        ];
        for msg in payloads {
            let envelope = VersionedAdminMessage::current(msg);
            assert_eq!(envelope.version, PROTOCOL_VERSION);
            let bytes = encode_versioned_frame(&envelope).expect("encode");
            let (decoded, consumed) = decode_versioned_frame(&bytes)
                .expect("decode")
                .expect("complete frame");
            assert_eq!(decoded, envelope);
            assert_eq!(consumed, bytes.len(), "must consume the full frame");
        }
    }

    /// Required A1 test 2, lot 299 (BUG-36: the v0 fallback retired): a
    /// legacy unframed `AdminMessage` body (produced by [`encode_frame`])
    /// of each of the three historical client variants is never an
    /// envelope — the strict decoder refuses it, neither a message nor a
    /// request for more bytes — and stays [`decode_frame`]'s, the live
    /// wire's. It used to decode through the fallback as `version: 0`.
    #[test]
    fn a_bare_v0_frame_is_never_an_envelope() {
        let payloads = [
            AdminMessage::ChallengeRequest(ChallengeRequest {}),
            AdminMessage::Unlock(UnlockRequest {
                signature: [0xCD; 64],
            }),
            AdminMessage::Status(StatusRequest {}),
        ];
        for msg in payloads {
            let v0_bytes = encode_frame(&msg).expect("encode v0");
            assert!(
                decode_versioned_frame(&v0_bytes).is_err(),
                "{msg:?}: {:?}",
                decode_versioned_frame(&v0_bytes)
            );
            let (back, consumed) = decode_frame(&v0_bytes)
                .expect("v0 decode")
                .expect("complete frame");
            assert_eq!(back, msg);
            assert_eq!(consumed, v0_bytes.len());
        }
    }

    /// Lot 299 (BUG-36): no envelope carries `version: 0` — v0 was the
    /// bare body — so one that says it is refused as a version this build
    /// does not speak, as the strict decoder's contract always said.
    #[test]
    fn an_envelope_at_version_zero_is_unsupported() {
        let zero = VersionedAdminMessage {
            version: 0,
            message: AdminMessage::Status(StatusRequest {}),
        };
        let bytes = encode_versioned_frame(&zero).expect("encode");
        assert!(
            matches!(
                decode_versioned_frame(&bytes),
                Err(FrameError::ProtocolVersionUnsupported {
                    received: 0,
                    supported: PROTOCOL_VERSION
                })
            ),
            "{:?}",
            decode_versioned_frame(&bytes)
        );
    }

    /// Required A1 test 3: future-version reject. An envelope whose
    /// `version` exceeds [`PROTOCOL_VERSION`] must produce
    /// [`FrameError::ProtocolVersionUnsupported`] — never a silent
    /// best-effort decode of the inner message.
    #[test]
    fn versioned_decoder_rejects_future_protocol_version() {
        // Build a future-version envelope by hand: postcard happily
        // encodes any u16 we put in the field, so we can simulate "a
        // peer one version ahead of us" without needing to redefine
        // PROTOCOL_VERSION.
        let future = VersionedAdminMessage {
            version: PROTOCOL_VERSION + 1,
            message: AdminMessage::Status(StatusRequest {}),
        };
        let bytes = encode_versioned_frame(&future).expect("encode");

        // Strict decoder rejects.
        match decode_versioned_frame(&bytes) {
            Err(FrameError::ProtocolVersionUnsupported {
                received,
                supported,
            }) => {
                assert_eq!(received, PROTOCOL_VERSION + 1);
                assert_eq!(supported, PROTOCOL_VERSION);
            }
            other => panic!("expected ProtocolVersionUnsupported, got {other:?}"),
        }
    }

    /// Required A1 test 4: malformed envelopes. Covers the three
    /// FrameError surfaces the new decoder can hit:
    /// (a) advertised body length exceeds MAX_FRAME_BODY,
    /// (b) buffer is shorter than the advertised length
    ///     (incremental-buffer case → Ok(None)),
    /// (c) body bytes do not postcard-decode as an envelope (a postcard
    ///     error; lot 299 retired the v0 fallback, which tried the bare
    ///     body next and surfaced its error).
    #[test]
    fn versioned_decoder_handles_malformed_envelope() {
        // (a) Oversized advertised length — same defence as
        // decode_frame; covered for the v1 path so a hostile peer
        // can't blow past it by sending a versioned frame instead.
        let mut bad = vec![0u8; 4];
        bad[..4].copy_from_slice(&((MAX_FRAME_BODY as u32) + 1).to_be_bytes());
        match decode_versioned_frame(&bad) {
            Err(FrameError::BodyTooLarge { advertised, limit }) => {
                assert_eq!(advertised, MAX_FRAME_BODY + 1);
                assert_eq!(limit, MAX_FRAME_BODY);
            }
            other => panic!("expected BodyTooLarge, got {other:?}"),
        }

        // (b) Partial frame: encode a real envelope and then feed
        // every too-short prefix to the decoder. Every prefix must
        // return Ok(None) — never a fatal error, never a spurious
        // decode (mirrors the v0 short-body contract).
        let full = encode_versioned_frame(&VersionedAdminMessage::current(AdminMessage::Status(
            StatusRequest {},
        )))
        .unwrap();
        for n in 0..full.len() {
            let res = decode_versioned_frame(&full[..n]).expect("partial is not fatal");
            assert!(res.is_none(), "partial {n}/{} must be None", full.len());
        }

        // (c) Body bytes are not decodable as an envelope. We
        // hand-build a frame whose body is junk no shape will accept
        // (top-bit set on the first varint byte without a continuation
        // byte, then random tail): its `version` does not decode.
        let mut junk_body = vec![0x80u8]; // varint continuation expected but absent
        junk_body.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        let mut junk_frame = Vec::with_capacity(4 + junk_body.len());
        junk_frame.extend_from_slice(&(junk_body.len() as u32).to_be_bytes());
        junk_frame.extend_from_slice(&junk_body);
        let err = decode_versioned_frame(&junk_frame).unwrap_err();
        assert!(
            matches!(err, FrameError::Postcard(_)),
            "expected Postcard error, got {err:?}"
        );
    }

    /// Supplementary: the strict decoder rejects a v0 frame outright.
    /// Documents the contract that the strict path is "v1 only" (lot 299
    /// retired the compat path).
    #[test]
    fn versioned_strict_decoder_does_not_accept_v0_unlock_as_v1() {
        let v0_unlock = encode_frame(&AdminMessage::Unlock(UnlockRequest {
            signature: [0u8; 64],
        }))
        .unwrap();
        // The exact error shape depends on how postcard parses the
        // signature bytes when re-interpreted as `version + message`;
        // what matters is that the decoder does NOT return Ok(Some(_))
        // — that would mean a silent misinterpretation.
        match decode_versioned_frame(&v0_unlock) {
            Ok(None) => {
                panic!("strict decoder claimed v0 frame is an incomplete v1 frame");
            }
            Ok(Some(_)) => {
                panic!("strict decoder silently accepted v0 frame as v1");
            }
            Err(_) => { /* expected: v0 bytes don't parse as a strict v1 envelope */ }
        }
    }

    /// Supplementary: `VersionedAdminMessage::current` always builds
    /// at the current `PROTOCOL_VERSION`. Guards against a future
    /// refactor that pins it to a stale constant.
    #[test]
    fn versioned_current_constructor_uses_protocol_version_constant() {
        let env = VersionedAdminMessage::current(AdminMessage::Status(StatusRequest {}));
        assert_eq!(env.version, PROTOCOL_VERSION);
    }

    // The frames `encoded_frames_are_pinned` holds, byte for byte; their
    // digest is recorded per PROTOCOL_VERSION in PINNED_FRAMES_AT_VERSION.
    const STATUS_REQUEST: &str = "0000000102";
    const CHALLENGE: &str =
        "00000021031111111111111111111111111111111111111111111111111111111111111111";
    // Lab PR 267 (R12a): one byte longer — the `None` of the appended
    // `event_bus` (telemetry, withheld here); every byte before it is
    // the lab PR 240 pin's. R12b (lab PR 269): one byte longer again —
    // the `None` of the appended `event_bus_decision` (telemetry,
    // withheld here); every byte before it is R12a's pin (the length
    // prefix 0x4c → 0x4d).
    // R12c (lab PR 270): one byte longer (0x4d -> 0x4e) — the absent
    // tag of `response_dispatch`, appended last.
    // Lot 276: one byte longer (0x4e -> 0x4f) — the absent tag of
    // `export`, appended last; every byte before it is R12c's pin.
    // Lot 322: two bytes longer (0x4f -> 0x51) — the absent tags of
    // `execpol_env_unread_total` and `execpol_lost_total`, appended
    // last; every byte before them is lot 276's pin.
    // Lot 325: three bytes longer (0x51 -> 0x54) — the absent tags of
    // `execpol_env_truncated_total`, `execpol_env_changed_total` and
    // `execpol_lost_open_total`; every byte before them is lot 322's.
    // The review of #547: one more (0x55), `open_sensor_per_call_total`.
    // Lot 341: two more (0x57), `profile` and `records_today`; every
    // byte before them is the review of #547's.
    // Lot 313: two more (0x59), the absent tags of
    // `program_copy_compared_total` and `program_copy_skipped_total`,
    // appended last; every byte before them is lot 341's pin.
    // The review of #565 (F2): one more (0x5a), the absent tag of
    // `kernel_state_held_back`, appended last; every byte before it is lot
    // 313's pin.
    // Lot 369: one more (0x5b), the absent tag of `runtime_clones`,
    // appended last; every byte before it is the review of #565's pin.
    // Lot 379 (the review of #586): one more (0x5c), the absent tag of
    // `advisories`, appended last; every byte before it is lot 369's pin.
    // Lot 2.1 (the S2 scaffold): three more (0x5f), the absent tags of
    // `installer_window_tree`, `role_marks` and `kernel_read_refused`;
    // every byte before them is lot 379's pin.
    const STATUS_RESPONSE: &str = concat!(
        "0000005f050301012a0000010749534f4c4154450101000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000",
    );
    const SHUTDOWN_REQUEST: &str = concat!(
        "0000007a0602abababababababababababababababababababababababababababababababab808f",
        "b2af06cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd011e015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
        "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
        "5a5a5a5a5a5a",
    );
    const FORCE_POSTURE_REQUEST: &str = concat!(
        "0000003a08030101010101010101010101010101010101010101010101010101010101010101818f",
        "b2af0602020202020202020202020202020202020200",
    );
    // Lot 354: the envelope at PROTOCOL_VERSION 2 (its second byte; it was
    // 01 before the version moved). The review of #565 (F2): at 3. Lot
    // 369: at 4. Lot 379: at 5. Lot 2.1: at 6.
    const QUORUM_NOT_MET_VERSIONED: &str = "000000050607050201";

    /// Wave 4 restructure, R03 (lab PR 240): whole frames pinned, byte for
    /// byte, as `main` 2e1438f encoded them before this module left
    /// `common` (the variant index alone is pinned above). postcard and
    /// serde are positional: a reordered or renamed variant or field, or a
    /// type that moved and changed shape, shows here. Covers the signed
    /// payload inside a frame and `PostureKind` (moved to nn-model by R02).
    #[test]
    fn encoded_frames_are_pinned() {
        let frame = |m: AdminMessage| hex::encode(encode_frame(&m).unwrap());
        assert_eq!(
            frame(AdminMessage::Status(StatusRequest {})),
            STATUS_REQUEST
        );
        let challenge = Challenge { nonce: [0x11; 32] };
        assert_eq!(frame(AdminMessage::Challenge(challenge)), CHALLENGE);
        let status = StatusResponse::public(
            PostureKind::Combat,
            true,
            Some(42),
            Some("ISOLATE".into()),
            Some(true),
        );
        assert_eq!(frame(AdminMessage::StatusResponse(status)), STATUS_RESPONSE);
        let shutdown = ShutdownRequest {
            payload: SignedPayload::new_shutdown([0xAB; 32], 1_710_000_000, [0xCD; 16], 30),
            signatures: vec![KeyedSignature::from([0x5A; 64])],
        };
        assert_eq!(
            frame(AdminMessage::ShutdownRequest(shutdown)),
            SHUTDOWN_REQUEST
        );
        let force = ForcePostureRequest {
            payload: SignedPayload::new_force_posture(
                [0x01; 32],
                1_710_000_001,
                [0x02; 16],
                PostureKind::Engaged,
            ),
            signatures: Vec::new(),
        };
        assert_eq!(
            frame(AdminMessage::ForcePostureRequest(force)),
            FORCE_POSTURE_REQUEST
        );
        let quorum = VersionedAdminMessage::current(AdminMessage::ShutdownResult(
            AdminResult::QuorumNotMet {
                required: 2,
                provided: 1,
            },
        ));
        let versioned = hex::encode(encode_versioned_frame(&quorum).unwrap());
        assert_eq!(versioned, QUORUM_NOT_MET_VERSIONED);
    }

    /// Lot 354: the digest of the pinned frames at every PROTOCOL_VERSION,
    /// oldest first. The rows are history: never edit one, append one (and
    /// its copy in `xtask/tests/protocol_history.rs`, which fails on a row
    /// edited in place). Row
    /// 1 is the frames as lab PR 240 first pinned them (the status reply was
    /// 0x4b bytes long then); row 2 the frames when the version moved to
    /// mark the formats changed since; row 3 (the review of #565, F2) the
    /// status reply with `kernel_state_held_back` appended; row 4 (lot 369)
    /// with `runtime_clones`; row 5 (lot 379) with `advisories`; row 6 (lot
    /// 2.1, the S2 scaffold) with its three fields.
    const _: () = assert!(
        OLDEST_PROTOCOL_VERSION >= 1 && OLDEST_PROTOCOL_VERSION <= PROTOCOL_VERSION,
        "the oldest version decoded is at most the current one"
    );

    const PINNED_FRAMES_AT_VERSION: [(u16, &str); 6] = [
        (
            1,
            "e9acc80ae2d89bd2a65f21b5a336c6e1ca2bd3edde7c43006a322b112e6f35f3",
        ),
        (
            2,
            "c503c86c903c2fa3257d9c1a318aa3fcb885b04a5b345ca325b992dff2fcadfb",
        ),
        (
            3,
            "9cf9c1dabab1d292d83d0c69661faf81ce3cb582d21044b0cc1e314ce4e29739",
        ),
        (
            4,
            "a8f06c633972b30f52b3d8e85cbcb1a7965f5f1c55ec06b79e958bc3da96f879",
        ),
        (
            5,
            "d0f4d78ca479b8719db4ea36ffb64088b2370eb8b731036b4fb0229bd02a940c",
        ),
        (
            6,
            "724055039a0b921a119bc2ed5eefa9ac0eeb4b858a8d7fc52832118b384caa9a",
        ),
    ];

    /// SHA-256 of the pinned frames' hex, one per line, in a fixed order.
    fn pinned_frames_digest() -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for frame in [
            STATUS_REQUEST,
            CHALLENGE,
            STATUS_RESPONSE,
            SHUTDOWN_REQUEST,
            FORCE_POSTURE_REQUEST,
            QUORUM_NOT_MET_VERSIONED,
        ] {
            h.update(frame.as_bytes());
            h.update(b"\n");
        }
        hex::encode(h.finalize())
    }

    /// Lot 354 (the protocol ratchet): a pinned frame that changes is a
    /// change of the wire format, so it comes with a new PROTOCOL_VERSION
    /// and a new row of PINNED_FRAMES_AT_VERSION. The versions in the table
    /// run 1, 2, … with no gap, the last one is PROTOCOL_VERSION, its
    /// digest is the frames' now, and no two versions record the same
    /// frames.
    #[test]
    fn a_pinned_frame_changes_only_with_a_new_protocol_version() {
        for (i, (version, _)) in PINNED_FRAMES_AT_VERSION.iter().enumerate() {
            assert_eq!(
                usize::from(*version),
                i + 1,
                "PINNED_FRAMES_AT_VERSION: the versions run 1, 2, … in order"
            );
        }
        let digests: alloc::collections::BTreeSet<&str> =
            PINNED_FRAMES_AT_VERSION.iter().map(|(_, d)| *d).collect();
        assert_eq!(
            digests.len(),
            PINNED_FRAMES_AT_VERSION.len(),
            "two protocol versions record the same frames"
        );
        let (last_version, last_digest) =
            PINNED_FRAMES_AT_VERSION[PINNED_FRAMES_AT_VERSION.len() - 1];
        let now = pinned_frames_digest();
        let recorded = PINNED_FRAMES_AT_VERSION
            .iter()
            .find(|(v, _)| *v == PROTOCOL_VERSION)
            .map(|(_, d)| *d);
        assert_eq!(
            recorded,
            Some(now.as_str()),
            "the pinned frames are not the ones recorded for PROTOCOL_VERSION {PROTOCOL_VERSION}: \
             a pinned frame changed, so the wire format changed. Raise PROTOCOL_VERSION to {} \
             (and OLDEST_PROTOCOL_VERSION if the old format can no longer be decoded), re-pin \
             the versioned frame, and append its row to PINNED_FRAMES_AT_VERSION",
            PROTOCOL_VERSION + 1
        );
        assert_eq!(
            last_version, PROTOCOL_VERSION,
            "PINNED_FRAMES_AT_VERSION ends at {last_version}, PROTOCOL_VERSION is {PROTOCOL_VERSION}"
        );
        assert_eq!(last_digest, now);
    }

    /// Lot 354: a version 1 envelope named a format this build would
    /// misread; it is refused as unsupported, not decoded.
    #[test]
    fn an_envelope_older_than_the_oldest_version_is_unsupported() {
        // version 1 in particular (named, not derived from the constant):
        // its formats are not this build's
        for version in [1].into_iter().chain(1..OLDEST_PROTOCOL_VERSION) {
            let old = VersionedAdminMessage {
                version,
                message: AdminMessage::Status(StatusRequest {}),
            };
            let frame = encode_versioned_frame(&old).unwrap();
            let strict = decode_versioned_frame(&frame);
            assert!(
                matches!(
                    strict,
                    Err(FrameError::ProtocolVersionUnsupported {
                        received,
                        supported: PROTOCOL_VERSION
                    }) if received == version
                ),
                "version {version}: {strict:?}"
            );
        }
        let current = encode_versioned_frame(&VersionedAdminMessage::current(
            AdminMessage::Status(StatusRequest {}),
        ))
        .unwrap();
        assert!(matches!(decode_versioned_frame(&current), Ok(Some(_))));
    }

    /// Lot 299 (external bug hunt, edition 1.2: BUG-36): a v2 envelope
    /// carrying a variant this build does not know surfaces as
    /// `ProtocolVersionUnsupported`, not as a postcard error (which the
    /// retired v0 fallback turned into a v0 `Status`).
    #[cfg(not(feature = "debug-trigger"))]
    #[test]
    fn future_version_unknown_variant_is_unsupported() {
        // Lot 354: the version after this build's (2 before PROTOCOL_VERSION
        // moved to 2); one byte as a postcard varint.
        let future = u8::try_from(PROTOCOL_VERSION + 1).expect("below 128: one varint byte");
        assert!(future < 0x80);
        let body: [u8; 4] = [future, 0x3B, 0xAA, 0xBB];
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(&body);
        let strict = decode_versioned_frame(&frame);
        assert!(
            matches!(
                strict,
                Err(FrameError::ProtocolVersionUnsupported {
                    received,
                    supported: PROTOCOL_VERSION
                }) if received == PROTOCOL_VERSION + 1
            ),
            "strict: {strict:?}"
        );
        // the envelope's message alone is not one this build decodes
        assert!(postcard::from_bytes::<AdminMessage>(&body[1..]).is_err());
    }
}
