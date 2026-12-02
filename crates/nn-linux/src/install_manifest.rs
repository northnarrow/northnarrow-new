//! Boot-time self-verification against the install manifest.
//!
//! `deploy/install.sh` verifies the release (tree manifest, `SHA256SUMS`,
//! SLSA attestation when a verifier is available) and then records what
//! it installed in `/etc/northnarrow/install-manifest.json`: the
//! provenance level it could establish and the SHA-256 of every binary
//! and of the eBPF object. That file lives under the anti-tamper
//! `inode_protect` hook like the rest of `/etc/northnarrow`.
//!
//! At every boot the agent closes the loop: it hashes its own executable
//! (`/proc/self/exe`), the watchdog, `nn-admin` and the scanner under the recorded
//! `bin_dir`, and compares the embedded eBPF object hash with the
//! manifest. Provenance verified at deploy time is worth little if the
//! binary that runs a month later is not the one that was verified —
//! this is the "binding runtime" half of the supply chain (ROADMAP,
//! Tappa 10.8). A mismatch is fatal in enforcement mode unless
//! [`ALLOW_UNVERIFIED_ENV`] is set in a `dev-unverified` build. `install.sh` writes the manifest on
//! every install, source trees included, so a missing one is fatal too
//! once the signed audit chain holds a boot that verified against it
//! (external audit DEP-009, [`BootHistory`]); before that (a developer run,
//! an install older than the manifest) it is reported, not punished.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Where `install.sh` writes the manifest.
pub const DEFAULT_INSTALL_MANIFEST_PATH: &str = "/etc/northnarrow/install-manifest.json";
/// Set to `1` to turn a binary mismatch from fatal into a WARN (a
/// deliberate dev override, never a default). Honoured only by a build with
/// the `dev-unverified` feature; a release build has no code that
/// reads it, and `self_integrity` reports it when set (`weakening_env`).
pub const ALLOW_UNVERIFIED_ENV: &str = "NN_ALLOW_UNVERIFIED_BINARY";
/// Manifest key of the eBPF object hash (`files` map).
pub const EBPF_OBJECT_KEY: &str = "ebpf_object";
/// The names `install.sh` records in the `files` map, the only ones
/// compared (external audit WDG-R05, NN-AUD-371).
pub const RECORDED_NAMES: [&str; 5] = [
    "northnarrow-agent",
    "northnarrow-watchdog",
    "nn-admin",
    // Lab PR 223: the exec quarantine's scanner (a manifest written before
    // it simply has no entry, and nothing is compared).
    "northnarrow-scan",
    EBPF_OBJECT_KEY,
];
/// [`Mismatch::actual`] of a name outside [`RECORDED_NAMES`]: refused, not
/// hashed.
pub const UNKNOWN_NAME: &str = "refused: not a recorded binary name";
/// Lot 2.4d: the pending manifest's file name, beside the manifest
/// (`install.sh`, `pkg_pending_manifest`).
pub const PENDING_FILE_NAME: &str = "install-manifest.pending.json";

/// Lot 2.4d: the pending manifest beside the manifest at `manifest`.
pub fn pending_path(manifest: &Path) -> PathBuf {
    manifest.with_file_name(PENDING_FILE_NAME)
}

/// `install-manifest.json` as written by `install.sh`.
#[derive(Debug, Clone, Deserialize)]
pub struct InstallManifest {
    pub version: String,
    #[serde(default)]
    pub installed_at: String,
    /// `attested` | `signed-checksums` (lot 354) | `checksums` | `manifest` |
    /// `source-tree` | `unverified` | `package`.
    pub provenance: String,
    /// External audit DEP-007: the `install.sh` flag that accepted a level
    /// below `attested` (lab PR 220: `--allow-unverified`, its former name
    /// `--allow-manifest-only`, `--source-tree`, `--no-verify`); absent when
    /// none was needed.
    #[serde(default)]
    pub verify_override: Option<String>,
    /// Lab follow-up (lab PR 165): the `install.sh` flags that accepted a
    /// host without one of the agent's prerequisites (`--without-nftables`);
    /// empty when none was needed, and in manifests written before it.
    #[serde(default)]
    pub prerequisite_overrides: Vec<String>,
    /// Directory the binaries were installed into.
    pub bin_dir: String,
    /// `name → sha256 hex`. Names: [`RECORDED_NAMES`] (the binaries and
    /// [`EBPF_OBJECT_KEY`]).
    pub files: BTreeMap<String, String>,
    #[serde(default)]
    pub tarball_sha256: Option<String>,
    #[serde(default)]
    pub attestation: Option<serde_json::Value>,
    /// Lot 341 (alpha 2/4): the install's response profile (`alpha` |
    /// `enforcing`): `install.sh` writes `alpha` on a fresh install unless
    /// `--profile enforcing`, and every upgrade keeps the one it found.
    /// Absent in manifests written before it (their agents enforce).
    #[serde(default)]
    pub profile: Option<String>,
    /// Lot 2.4d: in a pending manifest only, the SHA-256 (hex) of the
    /// manifest it supersedes — the one in place when the package's
    /// pre-unpack hook wrote it. Absent in a manifest.
    #[serde(default)]
    pub supersedes: Option<String>,
}

/// One file that did not match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub name: String,
    pub expected: String,
    /// Hash actually observed, or `missing` / an error text.
    pub actual: String,
}

/// Result of the boot-time check.
#[derive(Debug, Clone)]
pub enum IntegrityOutcome {
    /// No manifest at the path: a binary not installed by `install.sh` (a
    /// developer run), an install older than this check — or a manifest
    /// that was removed ([`BootHistory`] tells them apart).
    NoManifest { path: PathBuf },
    /// A manifest exists but this binary does not run from its `bin_dir`
    /// (a test fixture, a developer build started by hand): the recorded
    /// hashes describe another copy, so nothing is compared.
    NotApplicable { own_exe: PathBuf, bin_dir: String },
    /// The manifest exists but could not be read or parsed.
    Unreadable { path: PathBuf, reason: String },
    /// Every recorded file matches.
    Verified { provenance: String, checked: usize },
    /// Lot 2.4d: the manifest does not match, and a pending manifest that
    /// supersedes it does (a package upgrade interrupted between its
    /// unpack and its configure step): every file it records matches.
    VerifiedPending {
        provenance: String,
        checked: usize,
        /// The version the pending manifest records.
        version: String,
        /// What the manifest itself found (its mismatches).
        superseded: Vec<Mismatch>,
    },
    /// At least one recorded file differs from what runs.
    Mismatch {
        provenance: String,
        mismatches: Vec<Mismatch>,
    },
}

impl IntegrityOutcome {
    /// Short label for the audit `agent_boot` entry.
    pub fn label(&self) -> &'static str {
        match self {
            IntegrityOutcome::NoManifest { .. } => "no-manifest",
            IntegrityOutcome::NotApplicable { .. } => "not-applicable",
            IntegrityOutcome::Unreadable { .. } => "unreadable",
            IntegrityOutcome::Verified { .. } => "verified",
            IntegrityOutcome::VerifiedPending { .. } => "verified-pending",
            IntegrityOutcome::Mismatch { .. } => "mismatch",
        }
    }

    /// Provenance level recorded by the installer (`none` when unknown).
    pub fn provenance(&self) -> &str {
        match self {
            IntegrityOutcome::Verified { provenance, .. }
            | IntegrityOutcome::VerifiedPending { provenance, .. }
            | IntegrityOutcome::Mismatch { provenance, .. } => provenance,
            _ => "none",
        }
    }

    /// A mismatch is fatal unless the operator set [`ALLOW_UNVERIFIED_ENV`]
    /// to `1`. An unreadable manifest is fatal too: under `inode_protect`
    /// it cannot be corrupted by accident, so a broken one is a signal.
    /// External audit DEP-009: so is a missing one, unless the audit chain
    /// shows this install never had a verified boot — deleting the file
    /// used to switch the whole check off, where editing it refused the
    /// boot.
    pub fn is_fatal(&self, allow_env: Option<&str>, history: BootHistory) -> bool {
        let allowed = allow_env == Some("1");
        match self {
            IntegrityOutcome::Mismatch { .. } | IntegrityOutcome::Unreadable { .. } => !allowed,
            IntegrityOutcome::NoManifest { .. } => {
                history != BootHistory::NeverVerified && !allowed
            }
            _ => false,
        }
    }
}

/// External audit DEP-009: what the signed audit chain says about the
/// earlier boots of this install — the sentinel that tells a manifest that
/// never existed from one that was removed. Read only when the manifest is
/// missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootHistory {
    /// No earlier `agent_boot` verified the binaries against a manifest:
    /// a fresh chain, a developer run, an install older than the manifest.
    NeverVerified,
    /// An earlier `agent_boot` recorded `binary_integrity = verified`: the
    /// manifest existed, so its absence now means it was removed.
    VerifiedBefore,
    /// The chain could not be read: nothing shows the manifest never
    /// existed, so its absence counts as a removal.
    Unknown,
}

/// Hash a file with SHA-256 (hex, lowercase) in 64 KiB chunks.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Run the check against the manifest at `manifest_path`: `own_exe` is
/// the running agent binary, `ebpf_object_sha` the hash embedded at
/// build time (`NN_EBPF_OBJECT_SHA`).
pub fn check(manifest_path: &Path, own_exe: &Path, ebpf_object_sha: &str) -> IntegrityOutcome {
    let text = match antitamper_bpf::kernel_roots::read_to_string(manifest_path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return IntegrityOutcome::NoManifest {
                path: manifest_path.to_path_buf(),
            };
        }
        Err(e) => {
            return IntegrityOutcome::Unreadable {
                path: manifest_path.to_path_buf(),
                reason: e.to_string(),
            };
        }
    };
    let manifest = match parse_manifest(&text) {
        Ok(m) => m,
        Err(reason) => {
            return IntegrityOutcome::Unreadable {
                path: manifest_path.to_path_buf(),
                reason,
            };
        }
    };
    match check_with(&manifest, own_exe, ebpf_object_sha) {
        IntegrityOutcome::Mismatch {
            provenance,
            mismatches,
        } => match check_pending(
            &pending_path(manifest_path),
            &manifest,
            &text,
            own_exe,
            ebpf_object_sha,
        ) {
            Some((pending, checked)) => IntegrityOutcome::VerifiedPending {
                provenance: pending.provenance,
                checked,
                version: pending.version,
                superseded: mismatches,
            },
            None => IntegrityOutcome::Mismatch {
                provenance,
                mismatches,
            },
        },
        other => other,
    }
}

/// Lot 2.4d: the pending manifest at `pending`, when it supersedes the
/// manifest `manifest` (read as `text`) — its `supersedes` that text's
/// SHA-256, the same `bin_dir` — and every file it records matches what
/// is in place: it and the count of files checked. Anything else (none
/// there, unreadable, another manifest's, a file that differs) is `None`:
/// the manifest's own verdict stands.
fn check_pending(
    pending: &Path,
    manifest: &InstallManifest,
    text: &str,
    own_exe: &Path,
    ebpf_object_sha: &str,
) -> Option<(InstallManifest, usize)> {
    let p = parse_manifest(&antitamper_bpf::kernel_roots::read_to_string(pending).ok()?).ok()?;
    let want = hex::encode(Sha256::digest(text.as_bytes()));
    let binds = p
        .supersedes
        .as_deref()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case(&want));
    // every name the manifest records, the pending one records too
    let covers = manifest.files.keys().all(|k| p.files.contains_key(k));
    if !binds || !covers || p.bin_dir != manifest.bin_dir {
        return None;
    }
    match check_with(&p, own_exe, ebpf_object_sha) {
        IntegrityOutcome::Verified { checked, .. } if checked == p.files.len() => {
            Some((p, checked))
        }
        _ => None,
    }
}

/// Parse a manifest's text, as [`check`] does (the reason of an
/// [`IntegrityOutcome::Unreadable`] on failure).
pub fn parse_manifest(text: &str) -> Result<InstallManifest, String> {
    serde_json::from_str(text).map_err(|e| format!("parse: {e}"))
}

/// [`check`] on an already-parsed manifest.
pub fn check_with(
    manifest: &InstallManifest,
    own_exe: &Path,
    ebpf_object_sha: &str,
) -> IntegrityOutcome {
    let bin_dir = Path::new(&manifest.bin_dir);
    let own_canon = own_exe
        .canonicalize()
        .unwrap_or_else(|_| own_exe.to_path_buf());
    if !describes_canonical(manifest, &own_canon) {
        return IntegrityOutcome::NotApplicable {
            own_exe: own_exe.to_path_buf(),
            bin_dir: manifest.bin_dir.clone(),
        };
    }
    let mut mismatches = Vec::new();
    let mut checked = 0usize;
    for (name, expected) in &manifest.files {
        let expected = expected.trim().to_ascii_lowercase();
        // External audit WDG-R05 (NN-AUD-371): only the names install.sh
        // records. Any other key was hashed as `bin_dir.join(name)`, and a
        // join with an absolute name drops `bin_dir`: `/dev/zero` hung the
        // boot check, `../` reached any file. Refused, never opened.
        if !RECORDED_NAMES.contains(&name.as_str()) {
            mismatches.push(Mismatch {
                name: name.clone(),
                expected,
                actual: UNKNOWN_NAME.to_string(),
            });
            continue;
        }
        let actual = if name == EBPF_OBJECT_KEY {
            ebpf_object_sha.trim().to_ascii_lowercase()
        } else {
            let path = if name == "northnarrow-agent" {
                own_exe.to_path_buf()
            } else {
                bin_dir.join(name)
            };
            match sha256_file(&path) {
                Ok(h) => h,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => "missing".to_string(),
                Err(e) => format!("error: {e}"),
            }
        };
        checked += 1;
        if actual != expected {
            mismatches.push(Mismatch {
                name: name.clone(),
                expected,
                actual,
            });
        }
    }
    if mismatches.is_empty() {
        IntegrityOutcome::Verified {
            provenance: manifest.provenance.clone(),
            checked,
        }
    } else {
        IntegrityOutcome::Mismatch {
            provenance: manifest.provenance.clone(),
            mismatches,
        }
    }
}

/// Only the installed agent itself is described by the manifest: a copy
/// with another name — even inside bin_dir, like the e2e fixtures'
/// `northnarrow-agent-e2etest-<ts>-<pid>` — is a different build and must
/// not be judged (nor configured) by it. `own_canon`: the running binary,
/// canonical.
fn describes_canonical(manifest: &InstallManifest, own_canon: &Path) -> bool {
    let bin_dir = Path::new(&manifest.bin_dir);
    let bin_dir_canon = bin_dir
        .canonicalize()
        .unwrap_or_else(|_| bin_dir.to_path_buf());
    own_canon == bin_dir_canon.join("northnarrow-agent")
}

/// Lot 341: the install's profile, as [`install_profile`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallProfile {
    /// No manifest, a manifest of another binary, or no `profile` field: the
    /// install names none.
    None,
    /// The profile `install.sh` recorded.
    Named(nn_core::response::profile::Profile),
    /// A manifest for this binary whose `profile` (or whose text) no
    /// profile reads — only install.sh writes it, under `inode_protect`.
    Invalid(String),
}

/// Lot 341 (alpha 2/4): the response profile the install recorded for the
/// running binary (`own_exe`) in the manifest at `manifest_path`. A
/// developer run, an e2e copy outside the installed name, or an install
/// older than the field name none; the integrity verdict on the same file
/// is [`check`]'s.
pub fn install_profile(manifest_path: &Path, own_exe: &Path) -> InstallProfile {
    let text = match antitamper_bpf::kernel_roots::read_to_string(manifest_path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return InstallProfile::None,
        Err(e) => return InstallProfile::Invalid(format!("unreadable: {e}")),
    };
    let manifest = match parse_manifest(&text) {
        Ok(m) => m,
        Err(reason) => return InstallProfile::Invalid(reason),
    };
    let own_canon = own_exe
        .canonicalize()
        .unwrap_or_else(|_| own_exe.to_path_buf());
    if !describes_canonical(&manifest, &own_canon) {
        return InstallProfile::None;
    }
    match manifest.profile.as_deref() {
        None => InstallProfile::None,
        Some(name) => match nn_core::response::profile::Profile::from_name(name) {
            Some(p) => InstallProfile::Named(p),
            None => {
                InstallProfile::Invalid(format!("profile `{name}` is neither alpha nor enforcing"))
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    fn manifest_json(bin_dir: &Path, agent: &str, wd: &str, admin: &str, ebpf: &str) -> String {
        format!(
            r#"{{"version":"0.0.1","installed_at":"2026-10-10T00:00:00Z","provenance":"attested",
                "bin_dir":"{}","files":{{"northnarrow-agent":"{agent}","northnarrow-watchdog":"{wd}",
                "nn-admin":"{admin}","ebpf_object":"{ebpf}"}},"tarball_sha256":"ab"}}"#,
            bin_dir.display()
        )
    }

    #[test]
    fn verified_when_every_hash_matches() {
        let dir = tempfile::tempdir().unwrap();
        let agent = write(dir.path(), "northnarrow-agent", b"agent-bytes");
        write(dir.path(), "northnarrow-watchdog", b"wd-bytes");
        write(dir.path(), "nn-admin", b"admin-bytes");
        let m = manifest_json(
            dir.path(),
            &sha256_file(&agent).unwrap(),
            &sha256_file(&dir.path().join("northnarrow-watchdog")).unwrap(),
            &sha256_file(&dir.path().join("nn-admin")).unwrap(),
            "EBPFSHA",
        );
        let mp = write(dir.path(), "install-manifest.json", m.as_bytes());
        let out = check(&mp, &agent, "ebpfsha");
        match &out {
            IntegrityOutcome::Verified {
                provenance,
                checked,
            } => {
                assert_eq!(provenance, "attested");
                assert_eq!(*checked, 4);
            }
            other => panic!("expected Verified, got {other:?}"),
        }
        assert!(!out.is_fatal(None, BootHistory::VerifiedBefore));
        assert_eq!(out.label(), "verified");
    }

    #[test]
    fn mismatch_names_the_file_and_is_fatal_unless_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let agent = write(dir.path(), "northnarrow-agent", b"agent-bytes");
        write(dir.path(), "northnarrow-watchdog", b"wd-bytes");
        // nn-admin deliberately absent
        let m = manifest_json(
            dir.path(),
            &sha256_file(&agent).unwrap(),
            "0000",
            "1111",
            "ebpfsha",
        );
        let mp = write(dir.path(), "install-manifest.json", m.as_bytes());
        let out = check(&mp, &agent, "ebpfsha");
        match &out {
            IntegrityOutcome::Mismatch { mismatches, .. } => {
                let names: Vec<&str> = mismatches.iter().map(|m| m.name.as_str()).collect();
                assert_eq!(names, vec!["nn-admin", "northnarrow-watchdog"]);
                assert_eq!(mismatches[0].actual, "missing");
            }
            other => panic!("expected Mismatch, got {other:?}"),
        }
        assert!(out.is_fatal(None, BootHistory::NeverVerified));
        assert!(out.is_fatal(Some("0"), BootHistory::NeverVerified));
        assert!(!out.is_fatal(Some("1"), BootHistory::NeverVerified));
        assert_eq!(out.label(), "mismatch");
    }

    /// Lot 2.4d: a manifest (old digests) and the new binaries in place,
    /// with a pending manifest naming them and superseding that manifest.
    fn interrupted_upgrade(dir: &Path) -> (PathBuf, PathBuf, String) {
        let agent = write(dir, "northnarrow-agent", b"new-agent");
        write(dir, "northnarrow-watchdog", b"new-wd");
        write(dir, "nn-admin", b"new-admin");
        let main = manifest_json(dir, "0a", "0b", "0c", "oldebpf");
        let mp = write(dir, "install-manifest.json", main.as_bytes());
        let sha = |n: &str| sha256_file(&dir.join(n)).unwrap();
        let pending = manifest_json(
            dir,
            &sha("northnarrow-agent"),
            &sha("northnarrow-watchdog"),
            &sha("nn-admin"),
            "newebpf",
        )
        .replacen(
            "{",
            &format!(
                "{{\"supersedes\":\"{}\",",
                hex::encode(Sha256::digest(main.as_bytes()))
            ),
            1,
        );
        (mp, agent, pending)
    }

    /// Named test (lot 2.4d): a package upgrade interrupted between its
    /// unpack and its configure step — the new binaries in place, the
    /// manifest still the previous one's — starts verified against the
    /// pending manifest the pre-unpack hook wrote, which supersedes that
    /// manifest; the manifest's own mismatches are kept for the record.
    #[test]
    fn an_upgrade_interrupted_before_its_configure_step_verifies_against_the_pending_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let (mp, agent, pending) = interrupted_upgrade(dir.path());
        assert!(matches!(
            check(&mp, &agent, "newebpf"),
            IntegrityOutcome::Mismatch { .. }
        ));
        write(dir.path(), PENDING_FILE_NAME, pending.as_bytes());
        assert_eq!(pending_path(&mp), dir.path().join(PENDING_FILE_NAME));
        let out = check(&mp, &agent, "NEWEBPF");
        match &out {
            IntegrityOutcome::VerifiedPending {
                provenance,
                checked,
                version,
                superseded,
            } => {
                assert_eq!(provenance, "attested");
                assert_eq!(*checked, 4);
                assert_eq!(version, "0.0.1");
                assert_eq!(superseded.len(), 4, "{superseded:?}");
            }
            other => panic!("expected VerifiedPending, got {other:?}"),
        }
        assert_eq!(out.label(), "verified-pending");
        assert_eq!(out.provenance(), "attested");
        assert!(!out.is_fatal(None, BootHistory::VerifiedBefore));
    }

    /// Named test (lot 2.4d): the pending manifest binds to the manifest it
    /// supersedes and to nothing else — once the configure step rewrote
    /// the manifest, a pending one left behind verifies nothing; another
    /// `bin_dir`, a name the manifest records and it does not, or one file
    /// that differs, and the manifest's mismatch stands. While the
    /// manifest itself verifies, the pending one is not read.
    #[test]
    fn a_pending_manifest_binds_only_to_the_manifest_it_supersedes() {
        let dir = tempfile::tempdir().unwrap();
        let (mp, agent, pending) = interrupted_upgrade(dir.path());
        let mismatch = |text: &str, why: &str| {
            write(dir.path(), PENDING_FILE_NAME, text.as_bytes());
            let out = check(&mp, &agent, "newebpf");
            assert!(
                matches!(out, IntegrityOutcome::Mismatch { .. }),
                "{why}: {out:?}"
            );
        };
        let main_sha = hex::encode(Sha256::digest(fs_text(&mp).as_bytes()));
        mismatch(
            &pending.replace(&main_sha, &"0".repeat(64)),
            "another manifest's",
        );
        mismatch(&pending.replace("\"supersedes\"", "\"x\""), "no supersedes");
        mismatch(
            &pending.replace(
                &format!("\"bin_dir\":\"{}\"", dir.path().display()),
                "\"bin_dir\":\"/elsewhere\"",
            ),
            "another bin_dir",
        );
        // the same directory by another name (a merged /usr's `/bin`): the
        // pending manifest names the manifest's bin_dir, as written
        let alias = dir.path().with_extension("alias");
        let _ = std::fs::remove_file(&alias);
        std::os::unix::fs::symlink(dir.path(), &alias).unwrap();
        mismatch(
            &pending.replace(
                &format!("\"bin_dir\":\"{}\"", dir.path().display()),
                &format!("\"bin_dir\":\"{}\"", alias.display()),
            ),
            "the bin_dir by another name",
        );
        let _ = std::fs::remove_file(&alias);
        let wd = sha256_file(&dir.path().join("northnarrow-watchdog")).unwrap();
        mismatch(
            &pending.replace(&format!("\"northnarrow-watchdog\":\"{wd}\","), ""),
            "a recorded name missing",
        );
        mismatch(
            &pending.replace(&wd, &"1".repeat(64)),
            "a file that differs",
        );
        mismatch(
            &pending.replace("newebpf", "otherebpf"),
            "another eBPF object",
        );
        mismatch("{not json", "unparseable");
        // the manifest verifies: the pending one is not consulted
        write(dir.path(), PENDING_FILE_NAME, pending.as_bytes());
        let out = check(&mp, &agent, "newebpf");
        assert!(
            matches!(out, IntegrityOutcome::VerifiedPending { .. }),
            "{out:?}"
        );
        let sha = |n: &str| sha256_file(&dir.path().join(n)).unwrap();
        let now = manifest_json(
            dir.path(),
            &sha("northnarrow-agent"),
            &sha("northnarrow-watchdog"),
            &sha("nn-admin"),
            "newebpf",
        );
        write(dir.path(), "install-manifest.json", now.as_bytes());
        let out = check(&mp, &agent, "newebpf");
        assert!(matches!(out, IntegrityOutcome::Verified { .. }), "{out:?}");
        // and the rewritten manifest's mismatch is no longer superseded
        write(dir.path(), "nn-admin", b"tampered");
        let out = check(&mp, &agent, "newebpf");
        assert!(matches!(out, IntegrityOutcome::Mismatch { .. }), "{out:?}");
    }

    fn fs_text(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn binary_outside_bin_dir_is_not_applicable() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let agent = write(other.path(), "northnarrow-agent", b"test-fixture-copy");
        write(dir.path(), "northnarrow-agent", b"installed");
        let m = manifest_json(dir.path(), "00", "11", "22", "33");
        let mp = write(dir.path(), "install-manifest.json", m.as_bytes());
        let out = check(&mp, &agent, "33");
        assert!(
            matches!(out, IntegrityOutcome::NotApplicable { .. }),
            "{out:?}"
        );
        assert!(!out.is_fatal(None, BootHistory::VerifiedBefore));
        assert_eq!(out.label(), "not-applicable");
        // same directory, different name (an e2e fixture copy): not compared either
        let fixture = write(dir.path(), "northnarrow-agent-e2etest-1-2", b"fixture");
        let out = check(&mp, &fixture, "33");
        assert!(
            matches!(out, IntegrityOutcome::NotApplicable { .. }),
            "{out:?}"
        );
    }

    /// Lot 341 (alpha 2/4): the profile install.sh recorded applies to the
    /// installed binary only — an e2e copy, a developer run or a manifest
    /// older than the field take none; a value no profile names is said.
    #[test]
    fn the_install_profile_is_the_installed_binary_s_only() {
        use nn_core::response::profile::Profile;
        let dir = tempfile::tempdir().unwrap();
        let agent = write(dir.path(), "northnarrow-agent", b"installed");
        let with = |profile: Option<&str>| {
            let base = manifest_json(dir.path(), "00", "11", "22", "33");
            let text = match profile {
                Some(p) => base.replacen("{", &format!("{{\"profile\":\"{p}\","), 1),
                None => base,
            };
            write(dir.path(), "install-manifest.json", text.as_bytes())
        };
        let mp = with(Some("alpha"));
        assert_eq!(
            install_profile(&mp, &agent),
            InstallProfile::Named(Profile::Alpha)
        );
        let mp = with(Some("enforcing"));
        assert_eq!(
            install_profile(&mp, &agent),
            InstallProfile::Named(Profile::Enforcing)
        );
        // an install older than the field
        let mp = with(None);
        assert_eq!(install_profile(&mp, &agent), InstallProfile::None);
        // a copy of the agent (the e2e fixtures') is not the installed one
        let mp = with(Some("alpha"));
        let fixture = write(dir.path(), "northnarrow-agent-e2etest-1-2", b"fixture");
        assert_eq!(install_profile(&mp, &fixture), InstallProfile::None);
        // no manifest at all
        assert_eq!(
            install_profile(&dir.path().join("nope.json"), &agent),
            InstallProfile::None
        );
        // a value that is no profile
        let mp = with(Some("observe"));
        assert!(matches!(
            install_profile(&mp, &agent),
            InstallProfile::Invalid(why) if why.contains("observe")
        ));
        // a manifest that does not parse
        let mp = write(dir.path(), "install-manifest.json", b"{not json");
        assert!(matches!(
            install_profile(&mp, &agent),
            InstallProfile::Invalid(_)
        ));
    }

    /// External audit DEP-009: a binary that never ran against a manifest
    /// (a developer run, an install older than the manifest) still boots.
    #[test]
    fn missing_manifest_on_fresh_chain_is_not_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let out = check(&dir.path().join("nope.json"), Path::new("/bin/true"), "x");
        assert!(matches!(out, IntegrityOutcome::NoManifest { .. }));
        assert!(!out.is_fatal(None, BootHistory::NeverVerified));
        assert_eq!(out.provenance(), "none");
        assert_eq!(out.label(), "no-manifest");
    }

    /// External audit DEP-009: once a boot verified against the manifest,
    /// its absence is a removal — refused like an unreadable one, with the
    /// same development override. A chain that cannot be read proves
    /// nothing either way and refuses too.
    #[test]
    fn missing_manifest_after_verified_boot_is_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let out = check(&dir.path().join("nope.json"), Path::new("/bin/true"), "x");
        assert!(matches!(out, IntegrityOutcome::NoManifest { .. }));
        assert!(out.is_fatal(None, BootHistory::VerifiedBefore));
        assert!(out.is_fatal(Some("0"), BootHistory::VerifiedBefore));
        assert!(!out.is_fatal(Some("1"), BootHistory::VerifiedBefore));
        assert!(out.is_fatal(None, BootHistory::Unknown));
        assert!(!out.is_fatal(Some("1"), BootHistory::Unknown));
    }

    /// External audit DEP-007: the flag that accepted a weaker level is
    /// read back; manifests written before it have none.
    #[test]
    fn verify_override_is_optional() {
        let dir = tempfile::tempdir().unwrap();
        let m = manifest_json(dir.path(), "00", "11", "22", "33");
        let parsed: InstallManifest = serde_json::from_str(&m).unwrap();
        assert_eq!(parsed.verify_override, None);
        let with = m.replacen(
            r#""provenance":"attested","#,
            r#""provenance":"source-tree","verify_override":"--source-tree","#,
            1,
        );
        let parsed: InstallManifest = serde_json::from_str(&with).unwrap();
        assert_eq!(parsed.provenance, "source-tree");
        assert_eq!(parsed.verify_override.as_deref(), Some("--source-tree"));
    }

    /// Lab follow-up (lab PR 165): the flag that accepted a host without
    /// `nft` is read back; manifests written before it have none.
    #[test]
    fn prerequisite_overrides_are_optional() {
        let dir = tempfile::tempdir().unwrap();
        let m = manifest_json(dir.path(), "00", "11", "22", "33");
        let parsed: InstallManifest = serde_json::from_str(&m).unwrap();
        assert!(parsed.prerequisite_overrides.is_empty());
        let with = m.replacen(
            r#""provenance":"attested","#,
            r#""provenance":"attested","prerequisite_overrides":["--without-nftables"],"#,
            1,
        );
        let parsed: InstallManifest = serde_json::from_str(&with).unwrap();
        assert_eq!(parsed.prerequisite_overrides, vec!["--without-nftables"]);
        let empty = m.replacen(
            r#""provenance":"attested","#,
            r#""provenance":"attested","prerequisite_overrides":[],"#,
            1,
        );
        let parsed: InstallManifest = serde_json::from_str(&empty).unwrap();
        assert!(parsed.prerequisite_overrides.is_empty());
    }

    /// External audit WDG-R05 (NN-AUD-371): a name outside the ones
    /// install.sh records ([`RECORDED_NAMES`]) is a mismatch and is never
    /// opened — not an absolute path (a join drops `bin_dir`), not a
    /// relative one that leaves it or names a recorded binary another way.
    /// Before the check, each of these files was hashed and, its hash
    /// recorded, verified
    /// (`/dev/zero`, which hung the check, is the fuzz regression input
    /// `fuzz/regressions/install_manifest/absolute-dev-zero.json`).
    #[test]
    fn unknown_or_absolute_names_are_a_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let agent = write(dir.path(), "northnarrow-agent", b"agent-bytes");
        let secret = write(outside.path(), "secret", b"not a binary");
        let agent_sha = sha256_file(&agent).unwrap();
        let secret_sha = sha256_file(&secret).unwrap();
        let rel = format!(
            "../{}/secret",
            outside.path().file_name().unwrap().to_str().unwrap()
        );
        for (name, sha) in [
            (secret.display().to_string(), &secret_sha),
            (rel, &secret_sha),
            ("./northnarrow-agent".to_string(), &agent_sha),
        ] {
            let m = format!(
                r#"{{"version":"0.0.1","provenance":"attested","bin_dir":"{}",
                    "files":{{"northnarrow-agent":"{agent_sha}","{name}":"{sha}"}}}}"#,
                dir.path().display()
            );
            let mp = write(dir.path(), "install-manifest.json", m.as_bytes());
            match check(&mp, &agent, "x") {
                IntegrityOutcome::Mismatch { mismatches, .. } => {
                    assert_eq!(mismatches.len(), 1, "{name}: {mismatches:?}");
                    assert_eq!(mismatches[0].name, name);
                    assert_eq!(mismatches[0].actual, UNKNOWN_NAME);
                }
                other => panic!("{name}: expected Mismatch, got {other:?}"),
            }
        }
    }

    #[test]
    fn unparseable_manifest_is_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let mp = write(dir.path(), "install-manifest.json", b"{not json");
        let out = check(&mp, Path::new("/bin/true"), "x");
        assert!(matches!(out, IntegrityOutcome::Unreadable { .. }));
        assert!(out.is_fatal(None, BootHistory::NeverVerified));
        assert!(!out.is_fatal(Some("1"), BootHistory::NeverVerified));
    }

    /// Lab PR 230 (D0 of the dependency plan): SHA-256 as the boot check
    /// computes it today, pinned before the sha2 0.11 bump. `install.sh`
    /// records the hashes with coreutils' `sha256sum`, so these are also the
    /// values `sha256sum` prints.
    mod crypto_vectors {
        use super::*;

        const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        const MSG: &[u8] = b"NorthNarrow quarantine KAT v1\n";
        const MSG_SHA256: &str = "c40f026076e81e6e596843a2720c1e41b979956ccd86188de96cfd725c4e1f0f";
        /// One million `a` (FIPS 180-2): 15 full 64 KiB reads and a partial one.
        const MILLION_A: &str = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";

        fn million_a() -> Vec<u8> {
            vec![b'a'; 1_000_000]
        }

        /// Protects: the boot check hashes a binary as `install.sh` recorded it before the bump.
        #[test]
        fn sha256_file_is_pinned() {
            let dir = tempfile::tempdir().unwrap();
            for (name, bytes, want) in [
                ("empty", &b""[..], EMPTY),
                ("abc", &b"abc"[..], ABC),
                ("msg", MSG, MSG_SHA256),
                ("million", &million_a()[..], MILLION_A),
            ] {
                let p = write(dir.path(), name, bytes);
                assert_eq!(sha256_file(&p).unwrap(), want, "{name}");
            }
        }

        /// Protects: an install manifest written before the bump must verify after it.
        #[test]
        fn a_manifest_written_before_the_bump_verifies() {
            let dir = tempfile::tempdir().unwrap();
            let agent = write(dir.path(), "northnarrow-agent", b"abc");
            write(dir.path(), "northnarrow-watchdog", b"");
            write(dir.path(), "nn-admin", MSG);
            write(dir.path(), "northnarrow-scan", &million_a());
            let m = format!(
                r#"{{
  "version": "0.0.1",
  "installed_at": "2026-10-21T00:00:00Z",
  "provenance": "checksums",
  "verify_override": null,
  "prerequisite_overrides": [],
  "bin_dir": "{}",
  "files": {{
    "northnarrow-agent": "{ABC}",
    "northnarrow-watchdog": "{EMPTY}",
    "nn-admin": "{MSG_SHA256}",
    "northnarrow-scan": "{MILLION_A}",
    "ebpf_object": "{ABC}"
  }},
  "tarball_sha256": null,
  "attestation": {{"verified": false, "method": "none", "signer_workflow": "", "failure": null}}
}}
"#,
                dir.path().display()
            );
            let mp = write(dir.path(), "install-manifest.json", m.as_bytes());
            match check(&mp, &agent, ABC) {
                IntegrityOutcome::Verified {
                    provenance,
                    checked,
                } => {
                    assert_eq!(provenance, "checksums");
                    assert_eq!(checked, 5);
                }
                other => panic!("expected Verified, got {other:?}"),
            }
        }
    }
}
