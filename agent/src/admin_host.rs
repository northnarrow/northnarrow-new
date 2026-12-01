//! nn-admin on the agent's host: the agent's implementation of
//! [`nn_admin::host::AdminHost`], which the `nn-admin` binary (this
//! package's shim) passes to nn-admin (Wave 4 restructure, R10, lab PR
//! 259).
//!
//! nn-admin depends on neither nn-linux nor the agent; what it reads of
//! them is bound here, each method the call the operator client made
//! before R10: the hardening checks (nn-linux's `host_hardening`), the
//! agent key's files (`keys`, under the agent's `audit` path), the agent's
//! chains and where they lie under its state directory (`chains`), the
//! overlay gate and its rollback floor (`config::overlay_auth`,
//! `config::overlay_floor`), the loaders' checks of an overlay and the
//! content the agent was built with, the offline engine on the Linux host
//! (`decision::replay`).

use std::path::{Path, PathBuf};

use ed25519_dalek::VerifyingKey;
use nn_admin::host::AdminHost;
use nn_core::config::overlay_auth::Decision;
use nn_core::decision::rule_policy::RulePolicy;
use nn_evidence::chain_anchor::{BootCheck, ChainTarget};
use nn_model::Event;
use nn_proto::admin_signed_payload::OverlayKind;

use crate::chains::ChainPaths;
use crate::config::overlay_auth::OverlayGate;
use crate::config::overlay_floor::RollbackFloor;

/// The agent's host, as nn-admin sees it.
#[derive(Debug, Clone, Copy, Default)]
pub struct AgentAdminHost;

/// The host's hardening checks, as [`crate::host_hardening::run`] found
/// them.
#[derive(Debug, Clone)]
pub struct HostHardening(Vec<crate::host_hardening::Check>);

impl nn_admin::host::HostChecks for HostHardening {
    fn count(&self) -> usize {
        self.0.len()
    }

    fn warn_count(&self) -> usize {
        crate::host_hardening::warn_count(&self.0)
    }

    fn fail_count(&self) -> usize {
        crate::host_hardening::fail_count(&self.0)
    }

    fn render_table(&self) -> String {
        crate::host_hardening::render_table(&self.0)
    }

    fn to_json_pretty(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(&self.0)
    }
}

impl nn_admin::host::Chains for ChainPaths {
    fn targets(&self) -> Vec<ChainTarget> {
        ChainPaths::targets(self)
    }

    fn boot_check(&self, targets: &[ChainTarget], heads: &Path, pk: &VerifyingKey) -> BootCheck {
        crate::chains::boot_check(targets, heads, pk)
    }
}

impl nn_admin::host::RollbackFloor for RollbackFloor {
    fn reset(&self) -> Option<&str> {
        RollbackFloor::reset(self)
    }

    fn not_before(&self) -> Option<u64> {
        RollbackFloor::not_before(self)
    }
}

impl nn_admin::host::OverlayGate for OverlayGate {
    fn check(&self, kind: OverlayKind, path: &Path) -> Decision {
        OverlayGate::check(self, kind, path)
    }
}

/// The fix round of #654 (decision 2): `window-run`'s supervision of its
/// command through libc's signal calls ([`nn_admin::host::Supervisor`]).
#[derive(Debug)]
pub struct AgentSupervisor {
    held: libc::sigset_t,
}

/// The signals `window-run` holds.
const HELD: [libc::c_int; 5] = [
    libc::SIGCHLD,
    libc::SIGTERM,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGHUP,
];

impl AgentSupervisor {
    fn new() -> Self {
        // SAFETY: an all-zero set is filled by `sigemptyset` before any use.
        let mut held: libc::sigset_t = unsafe { std::mem::zeroed() };
        // SAFETY: `held` is a valid set; the calls write only into it.
        unsafe {
            libc::sigemptyset(&mut held);
            for sig in HELD {
                libc::sigaddset(&mut held, sig);
            }
        }
        Self { held }
    }
}

impl nn_admin::host::Supervisor for AgentSupervisor {
    fn hold_signals(&mut self) {
        // SAFETY: a valid set; the old mask is not asked for.
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &self.held, std::ptr::null_mut()) };
    }

    fn own_session(&self, cmd: &mut std::process::Command) {
        use std::os::unix::process::CommandExt;
        let held = self.held;
        // SAFETY: between fork and exec only async-signal-safe calls are
        // made (`setsid`, `signal`, `pthread_sigmask`).
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                for sig in HELD {
                    libc::signal(sig, libc::SIG_DFL);
                }
                // held in nn-admin, never in the command (the spawn resets
                // the mask too: said again, its own signals reach it)
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &held, std::ptr::null_mut());
                Ok(())
            });
        }
    }

    fn wait_signal(&mut self, wait: std::time::Duration) -> Option<i32> {
        let ts = libc::timespec {
            tv_sec: wait.as_secs().min(60) as libc::time_t,
            tv_nsec: libc::c_long::from(wait.subsec_nanos() as i32),
        };
        // SAFETY: a valid set and timespec; no siginfo asked for.
        let sig = unsafe { libc::sigtimedwait(&self.held, std::ptr::null_mut(), &ts) };
        (sig > 0).then_some(sig)
    }

    fn signal_group(&self, pgid: u32, sig: i32) -> std::io::Result<()> {
        let pgid = libc::pid_t::try_from(pgid)
            .ok()
            .filter(|p| *p > 1)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: a signal to a process group (`-pgid`), its number checked.
        if unsafe { libc::kill(-pgid, sig) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

/// `feedback-report`'s reads: the kernel's views beneath their anchored
/// roots, other paths by path (`antitamper_bpf::kernel_roots`).
pub struct AgentHostFiles;

impl nn_admin::host::HostFiles for AgentHostFiles {
    fn read_to_string(&self, path: &Path) -> std::io::Result<String> {
        antitamper_bpf::kernel_roots::read_to_string(path)
    }

    fn read_link(&self, path: &Path) -> std::io::Result<PathBuf> {
        antitamper_bpf::kernel_roots::read_link(path)
    }

    fn read_dir(&self, path: &Path) -> std::io::Result<Vec<String>> {
        antitamper_bpf::kernel_roots::read_dir(path).map(|names| {
            names
                .into_iter()
                .filter_map(|n| n.into_string().ok())
                .collect()
        })
    }

    fn exists(&self, path: &Path) -> std::io::Result<bool> {
        antitamper_bpf::kernel_roots::exists(path)
    }
}

impl AdminHost for AgentAdminHost {
    type HostChecks = HostHardening;
    type Chains = ChainPaths;
    type Floor = RollbackFloor;
    type Gate = OverlayGate;

    fn host_checks(&self) -> HostHardening {
        HostHardening(crate::host_hardening::run())
    }

    fn verifying_key_path(&self, key_path: &Path) -> PathBuf {
        crate::audit::verifying_key_path(key_path)
    }

    fn read_verifying_key(&self, path: &Path) -> anyhow::Result<VerifyingKey> {
        crate::audit::read_verifying_key(path)
    }

    fn verifying_key_of_signing_key(&self, path: &Path) -> anyhow::Result<VerifyingKey> {
        // R14c: the public half only
        // `None` is the key file's absence: said as the read said it before
        // (nn-admin's output, `agent/tests/golden/nn-admin`)
        crate::audit::public_half(path)
            .map_err(|e| anyhow::anyhow!(e))?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "reading {}: {}",
                    path.display(),
                    std::io::Error::from_raw_os_error(libc::ENOENT)
                )
            })
    }

    /// Where the agent keeps its chains under its state directory (was
    /// `nn-admin chain verify`'s own list).
    fn chains(&self, audit: PathBuf, state_dir: &Path) -> ChainPaths {
        let det = state_dir.join("detections");
        ChainPaths {
            audit,
            canary_registry: state_dir.join("canaries.jsonl"),
            canary_access: state_dir.join("canary_access.jsonl"),
            detections: det.join("detections.jsonl"),
            status_events: det.join("status_events.jsonl"),
            netflow: state_dir.join("netflow.jsonl"),
            fim_drift: state_dir.join("fim_drift.jsonl"),
            actions: det.join("actions.jsonl"),
            heartbeat: state_dir.join("heartbeat.jsonl"),
        }
    }

    fn validate_overlay(&self, kind: OverlayKind, text: &str) -> anyhow::Result<()> {
        crate::config::overlay_auth::validate_content(kind, text)
    }

    fn shipped_default(&self, kind: OverlayKind) -> Option<&'static str> {
        crate::config::overlay_auth::shipped_default(kind)
    }

    fn rollback_floor(&self, audit_log: &Path, signing_key_file: &Path) -> RollbackFloor {
        RollbackFloor::scan(audit_log, signing_key_file)
    }

    fn overlay_gate(
        &self,
        admin_pub: &Path,
        agent_id: [u8; 16],
        floor: RollbackFloor,
    ) -> OverlayGate {
        OverlayGate::new(admin_pub, agent_id, floor)
    }

    fn policy_test(
        &self,
        policy: RulePolicy,
        events: &[Event],
        configs: &Path,
        proc_root: &Path,
    ) -> Vec<serde_json::Value> {
        crate::decision::replay::policy_test(policy, events, configs, proc_root)
    }

    fn supervisor(&self) -> Box<dyn nn_admin::host::Supervisor> {
        Box::new(AgentSupervisor::new())
    }

    fn host_files(&self) -> Box<dyn nn_admin::host::HostFiles> {
        Box::new(AgentHostFiles)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// The review of #672 (F3): `docs/FEEDBACK.md` tells an administrator
    /// to switch the feedback invitation off for a host by creating
    /// nn-admin's host-wide setting file. They must be able to, with the
    /// agent running, and raise no alarm: the file and the directories it
    /// is made in lie outside every directory the agent's self-protection
    /// registers (a new file there is refused, and recorded as tampering)
    /// and outside every path the file-integrity monitor watches.
    #[test]
    fn the_feedback_host_setting_is_outside_every_protected_or_watched_path() {
        use nn_linux::anti_tamper::filesystem as fs;
        let setting = Path::new(nn_admin::feedback_report::invite::SYSTEM_CONFIG);
        let mut guarded: Vec<&str> = vec![fs::CONFIG_DIR, fs::STATE_DIR];
        guarded.extend(fs::NOCREATE_UNIT_DIRS);
        guarded.extend(fs::BINARY_AND_UNIT_PATHS);
        let fim = include_str!(concat!(env!("NN_REPO_ROOT"), "/configs/fim-paths.v1"));
        let watched: Vec<&str> = fim
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with('/'))
            .filter_map(|l| l.split_whitespace().next())
            .collect();
        assert!(watched.len() > 50, "the FIM list read: {}", watched.len());
        for p in guarded.iter().chain(&watched) {
            assert!(
                !setting.starts_with(p),
                "{} lies under {p}",
                setting.display()
            );
            // nor is a directory it is made in (`mkdir -p`) one of them
            assert!(
                setting.ancestors().all(|a| a != Path::new(p)),
                "{p} holds {}",
                setting.display()
            );
        }
    }
}
