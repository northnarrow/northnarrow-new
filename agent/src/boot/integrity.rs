//! `BootPhase::Preflight`, its checks before anything attaches, and the
//! integrity proof (R11a, lab PR 261: from `main.rs`; R11b, lab PR 262: the
//! checks record their steps, `verify_integrity` gives the proof).

use std::sync::Arc;

use anyhow::Result;
use northnarrow_agent::agent_id;
use northnarrow_agent::boot::{BootSequence, BootStep, checks};
use northnarrow_agent::response::ExecutorConfig;
use tracing::{debug, error, info, warn};

use super::cli::Cli;
use super::refusal::{self, Refusal};

/// What [`check`] decided: the no-enforcement gate, the checks'
/// results the attest phase and the capability manifest sign, and the
/// proof the attach takes.
pub(crate) struct Integrity {
    pub(crate) exec_cfg: ExecutorConfig,
    /// Lot 341: the ONE no-enforcement gate, resolved here from its every
    /// input ([`resolve_gate`]); every response path and deny switch takes
    /// this value.
    pub(crate) detect_only: bool,
    /// Where detect-only came from (MAIN-008), for `agent_boot`.
    pub(crate) detect_only_source: Option<String>,
    /// Lot 341 (alpha 2/4): the response profile in force and its source.
    pub(crate) profile: nn_core::response::profile::ResolvedProfile,
    /// The capabilities missing in enforcement, signed once the audit log
    /// is open.
    pub(crate) caps_degraded: Vec<String>,
    /// The install manifest's verdict, for `agent_boot`.
    pub(crate) integrity: northnarrow_agent::install_manifest::IntegrityOutcome,
    /// The host hardening table, for the capability manifest.
    pub(crate) host_checks: Vec<northnarrow_agent::host_hardening::Check>,
    /// `NN_ANTI_TAMPER_ALLOW_DEGRADED`, for the self-test.
    pub(crate) allow_degraded: bool,
    /// The active LSMs, for the self-test, the trust level and the
    /// capability manifest.
    pub(crate) bpf_lsm_state: northnarrow_agent::boot::lsm::BpfLsm,
    /// R11b (lab PR 262): the audit log, opened before the load (its chain
    /// read): the attest phase appends the boot's rows to it.
    pub(crate) audit: checks::AuditOpen,
    /// Lab PR 218: the only way into the kernel, given by
    /// `BootSequence::verify_integrity` once every preflight check has
    /// passed (R11b, lab PR 262: the load, the pins and the attaches take
    /// it).
    pub(crate) verified: northnarrow_agent::boot::IntegrityVerified,
}

/// `BootPhase::Preflight`, its checks before anything attaches (lab PR 218,
/// external review G-09 / Q11-03): the no-enforcement gate and the demo
/// rules' gate, the capability bounding set, the install manifest, the
/// audit log's writability, the host hardening, the BPF LSM. A refusal is
/// signed and the start stops with the host untouched (R11b, lab PR 262:
/// every refusal, `boot::refusal`; first the one the preflight kept,
/// `refused`, which waited for the identity). It ends in
/// `BootSequence::verify_integrity`, which hands out the integrity proof
/// only once every preflight check has passed (each recorded by its check,
/// `boot::checks`).
pub(crate) fn check(
    cli: &Cli,
    boot: &mut BootSequence,
    identity: &agent_id::AgentIdentity,
    overlay_gate: &Arc<northnarrow_agent::config::overlay_auth::OverlayGate>,
    early_registration_failed: bool,
    refused: Option<Refusal>,
    signing_key: &northnarrow_agent::keys::KeyStore,
) -> Result<Integrity> {
    // R11b (lab PR 262): what signs a refusal before the install manifest
    // is checked (after it, its verdict too); the review of #468, R4: with
    // the start's one key.
    let unchecked = refusal::Context {
        cli,
        identity,
        overlay_gate,
        integrity: refusal::UNCHECKED,
        key: signing_key,
    };
    // The eBPF object, the state directory or the BTF offsets refused the
    // start in the preflight: signed now that the identity is read and the
    // start registered, before anything is loaded.
    if let Some(r) = refused {
        unchecked.refuse(None, r);
    }
    // Lab PR 218: resolved before the attach — the capability gate below
    // depends on it.
    // BUG-033 detect-only: resolve the one no-enforcement gate from the
    // CLI flag OR-ed with the env inputs (`NN_DETECT_ONLY` / legacy
    // `NORTHNARROW_DRY_RUN`) and, since lot 341, the response profile
    // (`alpha`: observe-only). The resolved value drives the response
    // Executor (via the config), the COMBAT engage-hook, the capability
    // gate below, and the kernel's exec quarantine, exec policy, connect
    // deny and exploit guard (the attach takes it): exactly one switch.
    let (profile, gate) = resolve_gate(cli, overlay_gate);
    let detect_only = gate.on;
    let exec_cfg = executor_config(&gate);
    // External audit PROC-015 (NN-AUD-302): a demo-tappa5 build enforces
    // R901..R904 on a file-name suffix any user picks; it starts in
    // enforcement only with NN_ALLOW_DEMO_RULES=1 (a weakening variable,
    // recorded as a signed integrity_drift). Before any response runs.
    {
        use northnarrow_agent::decision::engine as eng;
        let allow = std::env::var(eng::ALLOW_DEMO_RULES_ENV).ok();
        if let Err(why) = eng::demo_rules_gate(eng::DEMO_RULES_BUILD, detect_only, allow.as_deref())
        {
            error!("refusing to start: {why}");
            unchecked.refuse(None, Refusal::new("demo_rules", why));
        }
        if eng::DEMO_RULES_BUILD {
            warn!(
                detect_only,
                allow = allow.as_deref().unwrap_or(""),
                "demo-tappa5 build: R901..R904 run ahead of every production rule — \
                 a lab binary, never a release"
            );
        }
    }
    // External audit MAIN-008: the signed agent_boot entry says where
    // detect-only came from (lot 341: the profile too).
    let detect_only_source: Option<String> = gate.source;
    // Capability preflight (before anything attaches since lab PR 218,
    // external review G-09 / Q11-03): the systemd CapabilityBoundingSet is the
    // hard ceiling on what this root process can do. Without CAP_KILL,
    // kill(2) only reaches uid-0 targets, so every KillProcess verdict
    // against a user-owned process would EPERM — in enforcement mode
    // that is a refuse-to-start, not a warning, and so is a set that
    // cannot be verified (external audit CMB-028). The other caps only
    // degrade a secondary surface: in enforcement an ERROR each here and
    // a signed `subsystem_degraded` each once the audit log is open
    // (below); in detect-only a WARN.
    let caps_degraded: Vec<String> = {
        use northnarrow_agent::response::caps_preflight as caps;
        // review #466 F3, lot 341: the gate the response reads, resolved
        // once above (the flag, the environment, the profile)
        let (reading, gate) = checks::capabilities(boot, detect_only)?;
        if let caps::CapsReading::Read {
            note: Some(note), ..
        } = &reading
        {
            warn!("capability preflight: {note}");
        }
        match gate {
            caps::BootGate::Refuse(why) => {
                error!("refusing to start: {why}");
                unchecked.refuse(None, Refusal::new("capabilities", why))
            }
            caps::BootGate::Start { degraded } if degraded.is_empty() => {
                debug!("capability preflight: all required caps present");
                Vec::new()
            }
            caps::BootGate::Start { degraded } if detect_only => {
                for d in &degraded {
                    warn!("capability preflight: {d}");
                }
                Vec::new()
            }
            caps::BootGate::Start { degraded } => {
                for d in &degraded {
                    error!("capability preflight: {d}");
                }
                degraded
            }
        }
    };

    // Supply chain, runtime half: the binaries running now must be the
    // ones install.sh verified and recorded. Checked before the audit
    // log opens so the agent_boot entry carries the result — and, since
    // lab PR 218 (external review G-09 / Q11-03), before anything attaches.
    let integrity = {
        use northnarrow_agent::install_manifest::{
            ALLOW_UNVERIFIED_ENV, BootHistory, IntegrityOutcome,
        };
        // External audit DEP-009: a missing manifest is a removal once a
        // boot of this install verified against it — the signed chain is
        // the sentinel, read (only in that case) before the decision.
        let checks::ManifestCheck {
            outcome,
            history,
            history_error,
            fatal,
        } = checks::install_manifest(boot, &cli.install_manifest, &cli.audit_log_file)?;
        if let Some(e) = &history_error {
            error!(
                error = %e,
                path = %cli.audit_log_file.display(),
                "audit chain unreadable — cannot show that this install never had a \
                 verified boot; the missing install manifest counts as removed"
            );
        }
        match &outcome {
            IntegrityOutcome::Verified {
                provenance,
                checked,
            } => info!(
                provenance,
                checked,
                manifest = %cli.install_manifest.display(),
                "binary integrity verified against the install manifest"
            ),
            // Lot 2.4d: an upgrade interrupted between its switch (a
            // package's unpack) and the manifest's rewrite — the binaries
            // it brought, as it recorded them beside the manifest
            IntegrityOutcome::VerifiedPending {
                provenance,
                checked,
                version,
                superseded,
            } => {
                warn!(
                    provenance,
                    checked,
                    version,
                    superseded = superseded.len(),
                    manifest = %cli.install_manifest.display(),
                    "binary integrity verified against the PENDING install manifest of an upgrade \
                     interrupted before it rewrote the manifest — run its last step again with the \
                     trusted-installer key (a package: dpkg --configure -a, rpm: install it again; \
                     install.sh --upgrade: run it again)"
                );
                // Lot 2.4d (the review of #677, F4): a degradation of this run
                // until that step — signed, and in `nn-admin status`
                nn_linux::boot::degradation::report(
                    nn_linux::install_manifest::PENDING_DEGRADATION,
                    &nn_linux::install_manifest::pending_degradation_detail(version),
                );
            }
            IntegrityOutcome::NoManifest { path } if history == BootHistory::NeverVerified => {
                info!(
                    path = %path.display(),
                    "no install manifest and no verified boot in the audit chain — not installed \
                     by install.sh (a developer run): binaries not re-verified at boot"
                )
            }
            IntegrityOutcome::NoManifest { path } => error!(
                path = %path.display(),
                "install manifest MISSING after a verified boot of this install — it was removed \
                 (install.sh writes it on every install, source trees included)"
            ),
            IntegrityOutcome::NotApplicable { own_exe, bin_dir } => info!(
                own_exe = %own_exe.display(),
                bin_dir,
                "install manifest describes another copy (this binary runs outside bin_dir) — \
                 not compared"
            ),
            IntegrityOutcome::Unreadable { path, reason } => error!(
                path = %path.display(),
                reason,
                "install manifest unreadable — it sits under inode_protect, a broken one is a signal"
            ),
            IntegrityOutcome::Mismatch {
                provenance,
                mismatches,
                pending_refused,
            } => {
                for m in mismatches {
                    error!(
                        file = %m.name,
                        expected = %m.expected,
                        actual = %m.actual,
                        provenance,
                        "binary integrity MISMATCH — the running file is not the one install.sh \
                         verified and recorded"
                    );
                }
                // Lot 2.4d (the review of #677, F1): a pending manifest there
                // and refused — said, and named in the signed refusal
                if let Some(why) = pending_refused {
                    error!(
                        reason = %why,
                        "the PENDING install manifest beside it is refused — the binaries in \
                         place are not the ones an interrupted upgrade recorded"
                    );
                }
            }
        }
        if fatal {
            // A release build has no override: the hint names only what
            // works there (the override exists in a dev-unverified
            // build only; the variable is still reported if set).
            if cfg!(feature = "dev-unverified") {
                error!(
                    "refusing to start: install-manifest check = {} (set {ALLOW_UNVERIFIED_ENV}=1 to \
                     override on a dev host; re-run install.sh to restore a verified install)",
                    outcome.label()
                );
            } else {
                error!(
                    "refusing to start: install-manifest check = {} (re-run install.sh to restore a \
                     verified install; this build has no override)",
                    outcome.label()
                );
            }
            // Leave the refusal in the signed audit chain before exiting.
            let detail = match &outcome {
                IntegrityOutcome::Mismatch { .. } => outcome.mismatch_detail(),
                IntegrityOutcome::Unreadable { reason, .. } => reason.clone(),
                IntegrityOutcome::NoManifest { path } => format!(
                    "{} missing ({}) — re-run install.sh",
                    path.display(),
                    if history == BootHistory::VerifiedBefore {
                        "removed after a verified boot of this install"
                    } else {
                        "audit chain unreadable"
                    }
                ),
                _ => String::new(),
            };
            refusal::Context {
                integrity: (outcome.label(), outcome.provenance()),
                ..unchecked
            }
            .refuse(None, Refusal::new("install_manifest", detail));
        } else if matches!(
            outcome,
            IntegrityOutcome::Mismatch { .. } | IntegrityOutcome::Unreadable { .. }
        ) || (matches!(outcome, IntegrityOutcome::NoManifest { .. })
            && history != BootHistory::NeverVerified)
        {
            warn!(
                "install-manifest check = {} but {ALLOW_UNVERIFIED_ENV}=1 — continuing (dev override)",
                outcome.label()
            );
        }
        outcome
    };

    // Lab PR 218 (external review G-09 / Q11-03): the audit log's
    // writability before anything attaches — a read-only mount or an
    // immutable file refuses the start while the host is untouched. The
    // signed `agent_boot` after the attach still proves it with a row.
    // R11b (lab PR 262): and its chain, opened here — a broken chain refuses
    // the start before anything is loaded (the attest phase opened it after
    // the attach until then), and the attest phase appends to this log.
    let audit = checks::audit_log(
        boot,
        &cli.audit_log_file,
        signing_key,
        identity.id,
        early_registration_failed,
    )?;
    let preflight_deferred = matches!(
        audit.preflight,
        northnarrow_agent::audit_preflight::AuditPreflight::Deferred(_)
    );
    match audit.preflight {
        northnarrow_agent::audit_preflight::AuditPreflight::Writable => {
            debug!(path = %cli.audit_log_file.display(), "audit log writable (preflight)")
        }
        northnarrow_agent::audit_preflight::AuditPreflight::Deferred(why) => info!(
            why,
            "audit log closed to this process until the attach registers it — the boot probe \
             decides"
        ),
        northnarrow_agent::audit_preflight::AuditPreflight::Unwritable(why) => {
            let fatal = audit.fatal;
            error!(
                why,
                fatal,
                "audit log NOT writable — found before anything attached (is the directory in \
                 the unit's ReadWritePaths?)"
            );
            if fatal {
                // R11b (lab PR 262): signed in the fallback chain, the log
                // cannot take it
                let ctx = refusal::Context {
                    integrity: (integrity.label(), integrity.provenance()),
                    ..unchecked
                };
                ctx.refuse(
                    None,
                    Refusal::new(
                        "audit_log",
                        format!(
                            "audit log {} is not writable: {why}. Refusing to run unaudited; set \
                             {}=1 to start anyway.",
                            cli.audit_log_file.display(),
                            northnarrow_agent::audit::AUDIT_ALLOW_UNWRITABLE_ENV
                        ),
                    ),
                );
            }
        }
    }
    let mut audit_open = match audit.open {
        checks::AuditOpen::Failed(why) => {
            let fatal = audit.fatal;
            error!(
                error = why,
                fatal,
                "audit log open failed — COMBAT stage transitions + admin ops would be UNAUDITED"
            );
            if fatal {
                // R11b (lab PR 262): a broken chain refuses the start before
                // the load, signed in the fallback chain
                let ctx = refusal::Context {
                    integrity: (integrity.label(), integrity.provenance()),
                    ..unchecked
                };
                ctx.refuse(
                    None,
                    Refusal::new(
                        "audit_log",
                        format!(
                            "audit log {} cannot be opened: {why}. Refusing to run unaudited; \
                             set {}=1 to start anyway.",
                            cli.audit_log_file.display(),
                            northnarrow_agent::audit::AUDIT_ALLOW_UNWRITABLE_ENV
                        ),
                    ),
                );
            }
            checks::AuditOpen::Failed(why)
        }
        checks::AuditOpen::NoKey(why) => {
            let fatal = audit.fatal;
            error!(
                error = why,
                fatal,
                path = %cli.signing_key_file.display(),
                "agent signing key cannot be loaded — no row of the audit chain could be signed"
            );
            if fatal {
                // Review #466 F4: a key that is there but is not one (or an
                // absent one that cannot be minted) is an audit log that
                // cannot be written: refused before the load. Nothing can
                // sign it: the journal holds it.
                let ctx = refusal::Context {
                    integrity: (integrity.label(), integrity.provenance()),
                    ..unchecked
                };
                ctx.refuse(
                    None,
                    Refusal::new(
                        "audit_log",
                        format!(
                            "the agent's signing key {} cannot be loaded: {why}. Refusing to run \
                             unaudited; set {}=1 to start anyway.",
                            cli.signing_key_file.display(),
                            northnarrow_agent::audit::AUDIT_ALLOW_UNWRITABLE_ENV
                        ),
                    ),
                );
            }
            warn!(
                "agent signing key unusable but {}=1 — COMBAT stage transitions + admin ops \
                 UNAUDITED this boot",
                northnarrow_agent::audit::AUDIT_ALLOW_UNWRITABLE_ENV
            );
            checks::AuditOpen::NoKey(why)
        }
        checks::AuditOpen::Deferred(why) if !preflight_deferred => {
            info!(
                why,
                "audit chain closed to this process until the attach registers it — opened after \
                 the attach"
            );
            checks::AuditOpen::Deferred(why)
        }
        other => other,
    };

    // Host hardening (Tappa 10.8): the anti-tamper holds only while root
    // cannot rewrite the kernel at runtime. One WARN per missing setting,
    // with the fix; `nn-admin host-check` prints the same table.
    // Lab PR 218: before the attach, and kept for the capability manifest
    // (signed at every boot, next to the trust level).
    let host_checks = {
        let checks = northnarrow_agent::host_hardening::run();
        let warns = northnarrow_agent::host_hardening::warn_count(&checks);
        for c in &checks {
            match c.status {
                northnarrow_agent::host_hardening::Status::Warn => {
                    warn!(check = c.id, value = %c.value, fix = c.fix, "host hardening: {}", c.name)
                }
                // lot 377: a list naming a file the loader did not load
                // (the start's own check passed)
                northnarrow_agent::host_hardening::Status::Fail => {
                    error!(check = c.id, value = %c.value, fix = c.fix, "host check: {}", c.name)
                }
                _ => {}
            }
        }
        info!(
            checks = checks.len(),
            warnings = warns,
            "host hardening checks done (nn-admin host-check for the table)"
        );
        checks
    };
    boot.done(BootStep::HostHardening)?;

    // Lab PR 218 (external review AR-09 / G-11): without `bpf` in the
    // active LSM list the deny hooks attach and never run. Refused before
    // anything attaches, unless NN_ANTI_TAMPER_ALLOW_DEGRADED=1; signed
    // either way (`northnarrow_agent::boot::lsm`).
    let allow_degraded = northnarrow_agent::boot::lsm::allow_degraded_from_env();
    let (bpf_lsm_state, lsm_gate) = checks::bpf_lsm(boot)?;
    match lsm_gate {
        northnarrow_agent::boot::lsm::LsmGate::Proceed => info!(
            lsms = bpf_lsm_state.list().unwrap_or(""),
            "BPF LSM active — the deny hooks will run"
        ),
        northnarrow_agent::boot::lsm::LsmGate::Degraded { detail } => {
            error!("{detail}");
            northnarrow_agent::boot::degradation::report("bpf_lsm", &detail);
        }
        northnarrow_agent::boot::lsm::LsmGate::Refuse { detail } => {
            error!("refusing to start: {detail}. Exiting 78.");
            // R11b (lab PR 262): into the audit log opened above
            let ctx = refusal::Context {
                integrity: (integrity.label(), integrity.provenance()),
                ..unchecked
            };
            ctx.refuse(
                audit_open.log_mut(),
                Refusal::new("bpf_lsm", detail).degraded("bpf_lsm"),
            );
        }
    }
    // Review #466 F6: what the deny hooks' attach needs and refused only
    // after the load — the pin root (ATP-007) and the kernel's BTF (review
    // 53) — checked before it, refused signed unless
    // NN_ANTI_TAMPER_ALLOW_DEGRADED=1 (the attach then records them degraded,
    // as before).
    for (what, verdict) in [
        ("pin root", checks::pin_root(boot)?),
        ("vmlinux BTF", checks::vmlinux_btf(boot)?),
    ] {
        if let checks::Verdict::Refused(why) = verdict {
            error!(what, "refusing to start: {why}");
            let ctx = refusal::Context {
                integrity: (integrity.label(), integrity.provenance()),
                ..unchecked
            };
            ctx.refuse(audit_open.log_mut(), Refusal::new("deny_hooks", why));
        }
    }
    let verified = boot.verify_integrity()?;
    Ok(Integrity {
        exec_cfg,
        detect_only,
        detect_only_source,
        profile,
        caps_degraded,
        integrity,
        host_checks,
        allow_degraded,
        bpf_lsm_state,
        audit: audit_open,
        verified,
    })
}

/// Lot 341 (alpha 2/4): the response profile and the no-enforcement gate,
/// resolved once from every input — the signed `profile.local` (through the
/// overlay gate), the install manifest's profile (for the installed binary
/// only), `--detect-only` and the detect-only variables. The only reader of
/// those inputs at the start (`xtask/tests/self_defense.rs` keeps it so).
pub(crate) fn resolve_gate(
    cli: &Cli,
    overlay_gate: &northnarrow_agent::config::overlay_auth::OverlayGate,
) -> (
    nn_core::response::profile::ResolvedProfile,
    nn_core::response::profile::DetectOnly,
) {
    // the running binary (an unreadable one: no install profile applies)
    let own_exe = antitamper_bpf::kernel_roots::current_exe().unwrap_or_default();
    resolve_gate_with(
        cli,
        overlay_gate,
        &own_exe,
        northnarrow_agent::response::config::detect_only_env(),
    )
}

/// [`resolve_gate`] for the running binary `own_exe` and the detect-only
/// variable `env` (the tests give theirs).
pub(crate) fn resolve_gate_with(
    cli: &Cli,
    overlay_gate: &northnarrow_agent::config::overlay_auth::OverlayGate,
    own_exe: &std::path::Path,
    env: Option<(&str, String)>,
) -> (
    nn_core::response::profile::ResolvedProfile,
    nn_core::response::profile::DetectOnly,
) {
    use nn_core::response::profile::{self as prof, Profile};
    use nn_proto::admin_signed_payload::OverlayKind;
    use northnarrow_agent::config::overlay_auth::Verified;
    use northnarrow_agent::install_manifest::{InstallProfile, install_profile};
    let overlay = match overlay_gate.verified(OverlayKind::Profile, &cli.profile_local) {
        Verified::Content { path, text } => match Profile::parse(&text) {
            Ok(p) => Some(p),
            // the gate's own check refuses such a file before it signs it;
            // one that reaches here (the escape hatch) changes nothing
            Err(why) => {
                let detail = format!("{}: {why}", path.display());
                error!(detail = %detail, "profile overlay unreadable — the install's profile applies");
                northnarrow_agent::boot::degradation::report("profile", &detail);
                None
            }
        },
        _ => None,
    };
    let manifest = match install_profile(&cli.install_manifest, own_exe) {
        InstallProfile::Named(p) => Some(p),
        InstallProfile::None => None,
        InstallProfile::Invalid(why) => {
            let detail = format!("{}: {why}", cli.install_manifest.display());
            error!(detail = %detail, "install manifest names no profile — the built-in default applies");
            northnarrow_agent::boot::degradation::report("profile", &detail);
            None
        }
    };
    let profile = prof::resolve(overlay, manifest);
    let gate = prof::detect_only_gate(cli.detect_only, env, &profile);
    info!(
        profile = %profile.describe(),
        detect_only = gate.on,
        source = gate.source.as_deref().unwrap_or("none"),
        "response profile"
    );
    (profile, gate)
}

/// The response executor's configuration for the start's gate: its
/// `dry_run` IS the gate (every action reports `WouldExecute`).
pub(crate) fn executor_config(gate: &nn_core::response::profile::DetectOnly) -> ExecutorConfig {
    ExecutorConfig {
        dry_run: gate.on,
        ..ExecutorConfig::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use northnarrow_agent::config::overlay_auth::OverlayGate;
    use northnarrow_agent::config::overlay_floor::RollbackFloor;

    /// An installed binary in `dir` (its manifest naming `profile`) and the
    /// command line an operator could give, every enforcement asked for.
    fn installed(dir: &std::path::Path, profile: Option<&str>) -> (Cli, std::path::PathBuf) {
        let exe = dir.join("northnarrow-agent");
        std::fs::write(&exe, b"installed").unwrap();
        let manifest = dir.join("install-manifest.json");
        let field = profile
            .map(|p| format!(",\"profile\":\"{p}\""))
            .unwrap_or_default();
        std::fs::write(
            &manifest,
            format!(
                "{{\"version\":\"0.0.1\",\"provenance\":\"source-tree\",\"bin_dir\":\"{}\",\"files\":{{}}{field}}}",
                dir.display()
            ),
        )
        .unwrap();
        // the flags read the process environment, which
        // `cli::tests::env_switches_read_1_and_0` sets (gates6: its
        // `NN_EXEC_POLICY_NO_ENV=maybe` met this parse)
        let _env = super::super::cli::TEST_ENV.lock();
        let cli = Cli::try_parse_from([
            "northnarrow-agent".to_string(),
            "--install-manifest".to_string(),
            manifest.display().to_string(),
            "--profile-local".to_string(),
            dir.join("profile.local").display().to_string(),
            "--exec-quarantine".to_string(),
            "enforce".to_string(),
            "--exec-policy".to_string(),
            "enforce".to_string(),
            "--net-connect-deny".to_string(),
            "--exploit-guard-response".to_string(),
            "enforce".to_string(),
        ])
        .expect("a test's command line");
        (cli, exe)
    }

    fn gate_without_keys(dir: &std::path::Path) -> OverlayGate {
        OverlayGate::new(&dir.join("admin.pub"), [3; 16], RollbackFloor::default())
    }

    /// A `profile.local` with `body` in `dir`, signed by a `config-manage`
    /// key for agent `[3; 16]`, and the gate that trusts that key.
    fn signed_profile(dir: &std::path::Path, body: &str) -> OverlayGate {
        use ed25519_dalek::SigningKey;
        use nn_proto::admin_signed_payload::{OverlayKind, SignedPayload, sign};
        use northnarrow_agent::config::overlay_auth::{OverlaySignature, content_sha256, sig_path};
        let key = SigningKey::generate(&mut northnarrow_agent::os_rng::OsRng);
        let admin_pub = dir.join("admin.pub");
        std::fs::write(
            &admin_pub,
            format!(
                "{} config-manage\n",
                hex::encode(key.verifying_key().as_bytes())
            ),
        )
        .unwrap();
        let p = dir.join("profile.local");
        std::fs::write(&p, body).unwrap();
        // the request's nonce, drawn from the OS (never a fixed value)
        let nonce: [u8; 32] = {
            use rand::RngExt;
            northnarrow_agent::os_rng::OsRng.random()
        };
        let payload = SignedPayload::new_config_overlay_set(
            nonce,
            100,
            [3; 16],
            OverlayKind::Profile,
            content_sha256(body.as_bytes()),
            body.len() as u32,
        );
        let s = sign(&payload, &key).unwrap();
        std::fs::write(
            sig_path(&p),
            OverlaySignature::new(payload, &[s])
                .unwrap()
                .to_json()
                .unwrap(),
        )
        .unwrap();
        OverlayGate::new(&admin_pub, [3; 16], RollbackFloor::default())
    }

    /// Named (lot 341): a signed `profile.local` is the switch of an
    /// installed agent — `enforcing` over the install's `alpha`, `alpha`
    /// over an enforcing install — and its source is said.
    #[test]
    fn a_signed_profile_local_switches_the_installed_agent() {
        let dir = tempfile::tempdir().unwrap();
        let (cli, exe) = installed(dir.path(), Some("alpha"));
        let gate = signed_profile(dir.path(), "# the operator's switch\nprofile = enforcing\n");
        let (profile, g) = resolve_gate_with(&cli, &gate, &exe, None);
        assert_eq!(profile.describe(), "enforcing (signed profile.local)");
        assert!(!g.on, "{g:?}");
        let dir = tempfile::tempdir().unwrap();
        let (cli, exe) = installed(dir.path(), Some("enforcing"));
        let gate = signed_profile(dir.path(), "profile = alpha\n");
        let (profile, g) = resolve_gate_with(&cli, &gate, &exe, None);
        assert_eq!(profile.describe(), "alpha (signed profile.local)");
        assert_eq!(
            g.source.as_deref(),
            Some("profile alpha (signed profile.local)")
        );
    }

    /// Named (lot 341, alpha 2/4): no response executes under `alpha`. The
    /// install's `alpha` profile switches the start's one gate on, and every
    /// response path and deny switch the start feeds from it stands down —
    /// even with every enforcement asked for on the command line: the
    /// executor (kill, tree kill, quarantine, egress block, throttle),
    /// the exec quarantine's holds, the exec policy's denies, the kernel
    /// connect deny, the exploit guard. The module-load judge does not stand
    /// down: it is the host's integrity and the agent's self-protection, and
    /// it refuses an untrusted module under `alpha` too (the review of #550,
    /// F2; lot 370, F10-7: this text said it stood down, which the test's
    /// last assertion contradicts).
    #[test]
    fn no_response_executes_under_alpha() {
        use nn_model::ResponseAction;
        use northnarrow_agent::response::journal::{ActionIntent, ActionJournal};
        use northnarrow_agent::response::{ExecutionOutcome, Executor};
        let dir = tempfile::tempdir().unwrap();
        let (cli, exe) = installed(dir.path(), Some("alpha"));
        let (profile, gate) = resolve_gate_with(&cli, &gate_without_keys(dir.path()), &exe, None);
        assert_eq!(profile.describe(), "alpha (install manifest)");
        assert!(gate.on, "{gate:?}");
        assert_eq!(
            gate.source.as_deref(),
            Some("profile alpha (install manifest)")
        );
        // the executor: every action reports what it would have done
        let exec = Executor::with_config(executor_config(&gate));
        let journal = ActionJournal::memory();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        for action in [
            ResponseAction::KillProcess,
            ResponseAction::KillProcessTree,
            ResponseAction::BlockOutbound,
            ResponseAction::Quarantine,
            ResponseAction::ThrottleProcess,
        ] {
            let ticket = journal.intent(ActionIntent::named("alpha", "test", 0));
            let report = exec.execute(action.clone(), pid, &ticket);
            assert_eq!(
                report.primary,
                ExecutionOutcome::WouldExecute { pid },
                "{action:?} ran under alpha"
            );
            assert_eq!(
                northnarrow_agent::detection_store::describe_response(&report),
                format!("would have: {action:?}")
            );
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "the target died under alpha"
        );
        let _ = child.kill();
        let _ = child.wait();
        // the kernel's switches the start writes from the same gate
        assert_eq!(
            cli.execq_config(gate.on).mode,
            northnarrow_agent::execq::Mode::Observe,
            "exec quarantine holds under alpha"
        );
        assert_eq!(
            super::super::attach::execpol_mode(cli.exec_policy, gate.on),
            northnarrow_agent::execpol::Mode::Audit,
            "exec policy denies under alpha"
        );
        assert_eq!(
            nn_linux::sensors::connect_deny::arming(cli.net_connect_deny, gate.on),
            nn_linux::sensors::connect_deny::Arming::DetectOnly,
            "connect deny armed under alpha"
        );
        assert_eq!(
            northnarrow_agent::sensors::epg::effective_response(
                cli.exploit_guard_response.response(),
                gate.on
            ),
            northnarrow_agent::sensors::epg::Response::Detect,
            "exploit guard kills under alpha"
        );
        // the review of #550 (F2): the host's integrity and the agent's
        // self-protection hold under alpha — an untrusted module refused
        assert_eq!(
            northnarrow_agent::module_trust::kernel_mode(
                northnarrow_agent::module_trust::DEFAULT_MODE,
                true
            ),
            common::module_judge::mode::DENY,
            "an untrusted module loads under alpha"
        );
    }

    /// The same command line on an `enforcing` install enforces: the test
    /// above would catch a gate that never opens, this one a gate stuck on.
    #[test]
    fn the_enforcing_install_enforces_and_a_signed_overlay_wins() {
        let dir = tempfile::tempdir().unwrap();
        let (cli, exe) = installed(dir.path(), Some("enforcing"));
        let (profile, gate) = resolve_gate_with(&cli, &gate_without_keys(dir.path()), &exe, None);
        assert_eq!(profile.describe(), "enforcing (install manifest)");
        assert!(!gate.on);
        assert_eq!(
            cli.execq_config(gate.on).mode,
            northnarrow_agent::execq::Mode::Enforce
        );
        // an install older than the profile: enforcing, as before
        let old = tempfile::tempdir().unwrap();
        let (cli, exe) = installed(old.path(), None);
        let (profile, gate) = resolve_gate_with(&cli, &gate_without_keys(old.path()), &exe, None);
        assert_eq!(profile.describe(), "enforcing (built-in default)");
        assert!(!gate.on);
        // an unsigned profile.local is refused: the install's alpha stays
        let alpha = tempfile::tempdir().unwrap();
        let (cli, exe) = installed(alpha.path(), Some("alpha"));
        std::fs::write(alpha.path().join("profile.local"), "profile = enforcing\n").unwrap();
        let (profile, gate) = resolve_gate_with(&cli, &gate_without_keys(alpha.path()), &exe, None);
        assert_eq!(profile.describe(), "alpha (install manifest)");
        assert!(gate.on, "an unsigned file switched alpha to enforcing");
        // the mini-hunt: an unsigned `alpha` dropped on an enforcing install
        // (root's file, no key) switches nothing off
        let enforcing = tempfile::tempdir().unwrap();
        let (cli_e, exe_e) = installed(enforcing.path(), Some("enforcing"));
        std::fs::write(enforcing.path().join("profile.local"), "profile = alpha\n").unwrap();
        let (profile, gate) =
            resolve_gate_with(&cli_e, &gate_without_keys(enforcing.path()), &exe_e, None);
        assert_eq!(profile.describe(), "enforcing (install manifest)");
        assert!(!gate.on, "an unsigned alpha disarmed an enforcing install");
        // a copy of the agent (the e2e fixtures') is no installed binary
        let copy = alpha.path().join("northnarrow-agent-e2etest-1");
        std::fs::write(&copy, b"fixture").unwrap();
        let (cli, _) = installed(alpha.path(), Some("alpha"));
        let (profile, _) = resolve_gate_with(&cli, &gate_without_keys(alpha.path()), &copy, None);
        assert_eq!(profile.describe(), "enforcing (built-in default)");
        // the flag and the variable keep their meaning on an enforcing install
        let (_, gate) = resolve_gate_with(
            &cli,
            &gate_without_keys(alpha.path()),
            &copy,
            Some(("NN_DETECT_ONLY", "1".to_string())),
        );
        assert_eq!(gate.source.as_deref(), Some("NN_DETECT_ONLY=1"));
    }
}
