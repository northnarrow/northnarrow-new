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

/// Lot 2.4d (the review of #677, F1): the name an installer stages the
/// pending manifest under, beside it, for the running agent to adopt
/// ([`adopt_pending`]).
pub const PENDING_STAGED_NAME: &str = "install-manifest.pending.json.nn-new";
/// Lot 2.4d (the review of #677, F1): the name the adopted copy is linked
/// at, protected, before it replaces the pending manifest.
pub const PENDING_ADOPT_NAME: &str = "install-manifest.pending.json.nn-adopt";
/// Lot 2.4d (the review of #677, F1): the most bytes a pending manifest
/// has (five digests and a few fields).
pub const PENDING_MAX_BYTES: u64 = 16 * 1024;
/// Lot 2.4d (the review of #677, F4): the degradation a start verified
/// against the pending manifest records (signed, in `nn-admin status`).
pub const PENDING_DEGRADATION: &str = "binary_integrity";

/// Lot 2.4d (the review of #677, F4): [`PENDING_DEGRADATION`]'s detail.
pub fn pending_degradation_detail(version: &str) -> String {
    format!(
        "verified-pending: the binaries in place are an interrupted upgrade's ({version}), \
         verified against its pending install manifest — run its last step again with the \
         trusted-installer key (a package: dpkg --configure -a)"
    )
}

/// Lot 2.4d (the review of #677, F1): what [`adopt_pending`] put in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptedPending {
    /// The kernel's device number and the inode of the pending manifest,
    /// protected before it had a name.
    pub key: (u64, u64),
    pub sha256: String,
    pub version: String,
    /// The staged copy could not be removed (why): it binds nothing, the
    /// next install removes it.
    pub staged_left: Option<String>,
}

/// Lot 2.4d (the review of #677, F1): the running agent adopts the pending
/// manifest an installer staged in `etc_dir` ([`PENDING_STAGED_NAME`]),
/// asked by a member of the open window with the SHA-256 of the bytes it
/// wrote (`want_sha256`). The staged file is read once (no link followed,
/// at most [`PENDING_MAX_BYTES`]); its digest must be the one asked — bytes
/// another process wrote before anything protected it are refused — and
/// it must bind to the manifest in place ([`pending_binding`]). The bytes
/// are then copied into a file of the agent's own with no name
/// (`O_TMPFILE`): `protect` registers its inode before anything is written
/// or any name points at it, so no process outside a window ever holds it
/// open; it is linked, compared with the copy, and renamed over the
/// pending manifest's name — which must be free: the installer removed
/// the pending manifest first, and a name still there (a link to a key
/// file, which no window removes) is refused, never replaced (the review
/// of #677, N1: an adoption never drops what a name points at). Both
/// files are read only when each is one regular file with one name. One
/// adoption at a time; once renamed, the name must hold the copy (N3).
/// `unprotect` drops the copy's registration when a later step fails, once
/// no name points at it. `Err(why)` leaves the pending manifest's name as
/// it was, the staged copy in place for the installer to remove.
pub fn adopt_pending(
    etc_dir: &Path,
    want_sha256: &str,
    protect: &mut dyn FnMut((u64, u64), Option<u32>) -> Result<(), String>,
    unprotect: &mut dyn FnMut((u64, u64)),
) -> Result<AdoptedPending, String> {
    use antitamper_bpf::kernel_roots;
    use std::ffi::CString;
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let want = want_sha256.trim().to_ascii_lowercase();
    if want.len() != 64 || !want.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the digest asked is not a SHA-256".to_string());
    }
    // the review of #677 (N3): one adoption at a time — two share the
    // `.nn-adopt` name, and one's failure would drop the other's entry
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let staged_path = etc_dir.join(PENDING_STAGED_NAME);
    let raw = read_one_named_file(&staged_path)?;
    let got = hex::encode(Sha256::digest(&raw));
    if got != want {
        return Err(format!(
            "{} is not what the installer wrote (SHA-256 {:.16}…, asked {:.16}…): another \
             process wrote it before it was protected",
            staged_path.display(),
            got,
            want
        ));
    }
    let text = std::str::from_utf8(&raw).map_err(|_| "the staged pending manifest is not text")?;
    let pending = parse_manifest(text)?;
    let main_path = etc_dir.join("install-manifest.json");
    // the review of #677 (N10): read as the staged file is — a regular
    // file, bounded, never blocking
    let main_raw = read_one_named_file(&main_path)?;
    let main_text =
        String::from_utf8(main_raw).map_err(|_| format!("{}: not text", main_path.display()))?;
    let main = parse_manifest(&main_text)?;
    pending_binding(&pending, &main, &main_text)?;
    let dir = kernel_roots::open(
        etc_dir,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )
    .map_err(|e| format!("{}: {e}", etc_dir.display()))?;
    let named = |n: &str| CString::new(n).map_err(|_| format!("{n}: not a name"));
    let target = named(PENDING_FILE_NAME)?;
    // The review of #677 (N1): the installer removed the pending manifest
    // before it staged this one, so a name still there is one it could not
    // remove — a link to another file (a key file's, whose name no window
    // removes) among them. Nothing is replaced: what a name points at never
    // loses its protection through an adoption.
    pending_name_absent(&dir, &target)?;
    // a file with no name: no process but this one holds it
    let copy = kernel_roots::tmpfile_in(&dir, 0o644)
        .map_err(|e| format!("a file of the agent's own in {}: {e}", etc_dir.display()))?;
    let m = copy.metadata().map_err(|e| format!("the copy: {e}"))?;
    let key = (
        crate::anti_tamper::filesystem::stat_dev_to_kernel_dev(m.dev()),
        m.ino(),
    );
    let igen = crate::anti_tamper::trusted_installer::generation_of(&copy);
    protect(key, igen.ok().flatten())?;
    let placed = (|| -> Result<(), String> {
        (&copy)
            .write_all(&raw)
            .and_then(|()| copy.set_permissions(std::fs::Permissions::from_mode(0o644)))
            .and_then(|()| copy.sync_all())
            .map_err(|e| format!("writing the copy: {e}"))?;
        let adopt = named(PENDING_ADOPT_NAME)?;
        // a name left by an earlier adoption that failed goes first
        let _ = kernel_roots::unlink_at(&dir, &adopt);
        kernel_roots::link_fd(&copy, &dir, &adopt)
            .map_err(|e| format!("linking the copy at {PENDING_ADOPT_NAME}: {e}"))?;
        let linked = kernel_roots::stat_at(&dir, &adopt)
            .map_err(|e| format!("{PENDING_ADOPT_NAME}: {e}"))?;
        if (linked.dev(), linked.ino()) != (m.dev(), m.ino()) {
            let _ = kernel_roots::unlink_at(&dir, &adopt);
            return Err(format!(
                "{PENDING_ADOPT_NAME} is not the copy once linked: not put in place"
            ));
        }
        // again at the last step (N1): a name made since is not replaced
        if let Err(why) = pending_name_absent(&dir, &target) {
            let _ = kernel_roots::unlink_at(&dir, &adopt);
            return Err(why);
        }
        kernel_roots::rename_at(&dir, &adopt, &target).map_err(|e| {
            let _ = kernel_roots::unlink_at(&dir, &adopt);
            format!("renaming the copy over {PENDING_FILE_NAME}: {e}")
        })?;
        let _ = dir.sync_all();
        // N3: what the name holds once renamed is the copy, or it is said
        let now = kernel_roots::stat_at(&dir, &target)
            .map_err(|e| format!("{PENDING_FILE_NAME} once renamed: {e}"))?;
        if (now.dev(), now.ino()) != (m.dev(), m.ino()) {
            return Err(format!(
                "{PENDING_FILE_NAME} is not the agent's copy once renamed (inode {}, the copy's \
                 {}): another process swapped the names — not adopted",
                now.ino(),
                m.ino()
            ));
        }
        Ok(())
    })();
    if let Err(why) = placed {
        let fate = drop_if_unnamed(&copy, key, unprotect);
        return Err(format!("{why} ({fate})"));
    }
    let staged_left = named(PENDING_STAGED_NAME)
        .and_then(|n| {
            kernel_roots::unlink_at(&dir, &n).map_err(|e| format!("{}: {e}", staged_path.display()))
        })
        .err();
    Ok(AdoptedPending {
        key,
        sha256: got,
        version: pending.version,
        staged_left,
    })
}

/// The review of #677 (N1, N10): the bytes of the file at `path` — no link
/// followed, never blocking, at most [`PENDING_MAX_BYTES`] — refused,
/// unread, unless it is one regular file with one name (a hard link to a
/// file the caller cannot read, a key file's, is never read nor its digest
/// echoed).
fn read_one_named_file(path: &Path) -> Result<Vec<u8>, String> {
    use antitamper_bpf::kernel_roots;
    use std::os::unix::fs::MetadataExt;
    let f = kernel_roots::open(path, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let m = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(format!(
            "{} is not one regular file with one name (inode {}, {} names): not read",
            path.display(),
            m.ino(),
            m.nlink()
        ));
    }
    kernel_roots::read_file_bounded(&f, PENDING_MAX_BYTES)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The review of #677 (N1): the pending manifest's `name` in `dir` is gone
/// (the installer removed it first); a name still there is refused, its
/// inode and its number of names said.
fn pending_name_absent(dir: &std::fs::File, name: &std::ffi::CStr) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    match antitamper_bpf::kernel_roots::stat_at(dir, name) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{PENDING_FILE_NAME}: {e}: not replaced")),
        Ok(m) => Err(format!(
            "{PENDING_FILE_NAME} is still there (inode {}, {} names), the installer could not \
             remove it: not replaced, nothing it points at loses its protection",
            m.ino(),
            m.nlink()
        )),
    }
}

/// The review of #677 (N1, N3): the copy's entry dropped only once no name
/// points at it (`held`, its descriptor, has no link left); a copy another
/// process gave a name keeps its protection. What was done, for the
/// signed refusal.
fn drop_if_unnamed(
    held: &std::fs::File,
    key: (u64, u64),
    unprotect: &mut dyn FnMut((u64, u64)),
) -> String {
    use std::os::unix::fs::MetadataExt;
    match held.metadata().map(|m| m.nlink()) {
        Ok(0) => {
            unprotect(key);
            format!(
                "the copy's entry {}:{} dropped: it has no name",
                key.0, key.1
            )
        }
        Ok(n) => format!(
            "the copy's entry {}:{} kept: it has {n} names",
            key.0, key.1
        ),
        Err(e) => format!("the copy's entry {}:{} kept: {e}", key.0, key.1),
    }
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
        /// Lot 2.4d (the review of #677, F1): a pending manifest beside the
        /// manifest, refused, and why (it supersedes another manifest,
        /// names another `bin_dir`, lacks a name the manifest records, a
        /// file it records differs, it is unreadable) — named in the
        /// signed refusal ([`IntegrityOutcome::mismatch_detail`]). `None`:
        /// there is none.
        pending_refused: Option<String>,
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

    /// Lot 2.4d (the review of #677, F1): a mismatch's detail for the
    /// signed refusal — each file that differs, then a pending manifest
    /// refused beside it and why. Empty for any other outcome.
    pub fn mismatch_detail(&self) -> String {
        let IntegrityOutcome::Mismatch {
            mismatches,
            pending_refused,
            ..
        } = self
        else {
            return String::new();
        };
        let mut d = mismatches
            .iter()
            .map(|m| format!("{}: expected {} got {}", m.name, m.expected, m.actual))
            .collect::<Vec<_>>()
            .join("; ");
        if let Some(why) = pending_refused {
            d.push_str(&format!(
                "; the pending manifest {PENDING_FILE_NAME} refused: {why}"
            ));
        }
        d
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
            ..
        } => match check_pending(
            &pending_path(manifest_path),
            &manifest,
            &text,
            own_exe,
            ebpf_object_sha,
        ) {
            Some(Ok((pending, checked))) => IntegrityOutcome::VerifiedPending {
                provenance: pending.provenance,
                checked,
                version: pending.version,
                superseded: mismatches,
            },
            refused => IntegrityOutcome::Mismatch {
                provenance,
                mismatches,
                pending_refused: refused.and_then(Result::err),
            },
        },
        other => other,
    }
}

/// Lot 2.4d: the pending manifest at `pending`, when it supersedes the
/// manifest `manifest` (read as `text`) — [`pending_binding`] — and every
/// file it records matches what is in place: it and the count of files
/// checked. `None` when there is none; `Err(why)` when one is there and
/// is refused (unreadable, another manifest's, a file that differs): the
/// manifest's own verdict stands, and the refusal names it (the review of
/// #677, F1).
fn check_pending(
    pending: &Path,
    manifest: &InstallManifest,
    text: &str,
    own_exe: &Path,
    ebpf_object_sha: &str,
) -> Option<Result<(InstallManifest, usize), String>> {
    let raw = match antitamper_bpf::kernel_roots::read_to_string(pending) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => return Some(Err(format!("unreadable: {e}"))),
    };
    Some((|| {
        let p = parse_manifest(&raw)?;
        pending_binding(&p, manifest, text)?;
        match check_with(&p, own_exe, ebpf_object_sha) {
            IntegrityOutcome::Verified { checked, .. } if checked == p.files.len() => {
                Ok((p, checked))
            }
            IntegrityOutcome::Mismatch { mismatches, .. } => Err(format!(
                "what is in place differs from it: {}",
                mismatches
                    .iter()
                    .map(|m| m.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            other => Err(format!("it verifies nothing ({})", other.label())),
        }
    })())
}

/// Lot 2.4d (the review of #677, F1): whether the pending manifest `p`
/// binds to the manifest `manifest` (read as `text`): its `supersedes` is
/// that text's SHA-256 (which includes `installed_at`: never another
/// install's), it names the same `bin_dir`, and it records every name the
/// manifest records. The boot's check and the running agent's adoption of
/// a staged one ([`adopt_pending`]) share it. `Err(why)` otherwise.
pub fn pending_binding(
    p: &InstallManifest,
    manifest: &InstallManifest,
    text: &str,
) -> Result<(), String> {
    let want = hex::encode(Sha256::digest(text.as_bytes()));
    match p.supersedes.as_deref().map(str::trim) {
        None => return Err("it names no manifest it supersedes".to_string()),
        Some(s) if !s.eq_ignore_ascii_case(&want) => {
            return Err(format!(
                "it supersedes another manifest ({:.16}…, the one in place is {:.16}…)",
                s, want
            ));
        }
        Some(_) => {}
    }
    // the review of #677 (N5): the version is echoed into signed records
    // and `nn-admin status` — the hook's own pattern, `[0-9A-Za-z.~+-]{1,64}`
    let v = p.version.as_bytes();
    if v.is_empty()
        || v.len() > 64
        || !v
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b".~+-".contains(b))
    {
        return Err("its version is not a package version".to_string());
    }
    if p.bin_dir != manifest.bin_dir {
        return Err(format!(
            "it names another bin_dir ({}, the manifest's is {})",
            p.bin_dir, manifest.bin_dir
        ));
    }
    if let Some(k) = manifest.files.keys().find(|k| !p.files.contains_key(*k)) {
        return Err(format!(
            "it does not record {k}, which the manifest records"
        ));
    }
    Ok(())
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
            pending_refused: None,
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

    /// Named test (lot 2.4d, the review of #677, F1): a pending manifest
    /// beside a manifest that does not match, and refused (a mismatched
    /// binding, a file that differs, unreadable), is named with why in the
    /// mismatch — and in the detail the signed refusal carries; with none
    /// there, nothing is said of it.
    #[test]
    fn a_refused_pending_manifest_is_named_in_the_signed_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let (mp, agent, pending) = interrupted_upgrade(dir.path());
        let refused = |text: Option<&str>| {
            let p = dir.path().join(PENDING_FILE_NAME);
            match text {
                Some(t) => {
                    write(dir.path(), PENDING_FILE_NAME, t.as_bytes());
                }
                None => {
                    let _ = std::fs::remove_file(&p);
                }
            }
            let out = check(&mp, &agent, "newebpf");
            match &out {
                IntegrityOutcome::Mismatch {
                    pending_refused, ..
                } => (pending_refused.clone(), out.mismatch_detail()),
                other => panic!("expected Mismatch, got {other:?}"),
            }
        };
        let (none, detail) = refused(None);
        assert_eq!(none, None);
        assert!(
            detail.contains("northnarrow-agent: expected 0a got "),
            "{detail}"
        );
        assert!(!detail.contains("pending"), "{detail}");
        let main_sha = hex::encode(Sha256::digest(fs_text(&mp).as_bytes()));
        for (text, why) in [
            (
                pending.replace(&main_sha, &"0".repeat(64)),
                "it supersedes another manifest",
            ),
            (
                pending.replace("\"supersedes\"", "\"x\""),
                "it names no manifest it supersedes",
            ),
            (
                pending.replace(
                    &format!("\"bin_dir\":\"{}\"", dir.path().display()),
                    "\"bin_dir\":\"/elsewhere\"",
                ),
                "it names another bin_dir (/elsewhere",
            ),
            (
                pending.replace("newebpf", "otherebpf"),
                "what is in place differs from it: ebpf_object",
            ),
            ("{not json".to_string(), "parse: "),
        ] {
            let (r, detail) = refused(Some(&text));
            let r = r.unwrap_or_else(|| panic!("{why}: not named"));
            assert!(r.contains(why), "{why}: {r}");
            assert!(
                detail.contains(&format!(
                    "; the pending manifest {PENDING_FILE_NAME} refused: {r}"
                )),
                "{why}: {detail}"
            );
        }
        // the other outcomes carry no mismatch detail
        let ok = IntegrityOutcome::Verified {
            provenance: "attested".into(),
            checked: 4,
        };
        assert_eq!(ok.mismatch_detail(), "");
    }

    /// Lot 2.4d (the review of #677, F1): `etc` with a manifest, and a
    /// pending manifest bound to it staged beside it; its digest.
    fn staged_pending(etc: &Path) -> String {
        let main = "{\"version\":\"0.1\",\"provenance\":\"package\",\"bin_dir\":\"/usr/bin\",\
                    \"files\":{\"nn-admin\":\"aa\"}}\n";
        write(etc, "install-manifest.json", main.as_bytes());
        let pending = format!(
            "{{\"version\":\"0.2\",\"provenance\":\"package\",\"bin_dir\":\"/usr/bin\",\
             \"supersedes\":\"{}\",\"files\":{{\"nn-admin\":\"bb\"}}}}\n",
            hex::encode(Sha256::digest(main.as_bytes()))
        );
        write(etc, PENDING_STAGED_NAME, pending.as_bytes());
        hex::encode(Sha256::digest(pending.as_bytes()))
    }

    fn key_of(p: &Path) -> Option<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(p).ok().map(|m| {
            (
                crate::anti_tamper::filesystem::stat_dev_to_kernel_dev(m.dev()),
                m.ino(),
            )
        })
    }

    /// Named test (lot 2.4d, the review of #677, F1): the running agent
    /// adopts the pending manifest a window's hook staged — the bytes it
    /// wrote (their digest), bound to the manifest in place — as a copy of
    /// its own whose inode is protected BEFORE any name points at it (no
    /// process outside a window ever held it open), then put in place over
    /// the pending manifest's free name; the staged file goes.
    #[test]
    fn the_running_agent_adopts_a_staged_pending_manifest_protected_before_it_has_a_name() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path();
        let want = staged_pending(etc);
        let staged_bytes = std::fs::read(etc.join(PENDING_STAGED_NAME)).unwrap();
        // the fix round 2 of #677 (N1): the installer removed the earlier
        // one first — a name still there is refused (the test below)
        let mut protected = Vec::new();
        let mut dropped = Vec::new();
        let a = adopt_pending(
            etc,
            &want.to_ascii_uppercase(),
            &mut |k, _| {
                // no name in the directory points at the copy yet
                for n in [PENDING_FILE_NAME, PENDING_ADOPT_NAME, PENDING_STAGED_NAME] {
                    assert_ne!(key_of(&etc.join(n)), Some(k), "{n}");
                }
                protected.push(k);
                Ok(())
            },
            &mut |k| dropped.push(k),
        )
        .unwrap();
        assert_eq!(protected, vec![a.key]);
        assert_eq!(key_of(&etc.join(PENDING_FILE_NAME)), Some(a.key));
        assert_eq!(
            std::fs::read(etc.join(PENDING_FILE_NAME)).unwrap(),
            staged_bytes
        );
        assert!(dropped.is_empty(), "nothing dropped: {dropped:?}");
        assert!(!etc.join(PENDING_STAGED_NAME).exists());
        assert!(!etc.join(PENDING_ADOPT_NAME).exists());
        assert_eq!(
            (a.sha256.as_str(), a.version.as_str()),
            (want.as_str(), "0.2")
        );
        assert_eq!(a.staged_left, None);
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(etc.join(PENDING_FILE_NAME))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
    }

    /// Named test (lot 2.4d, the review of #677, F1): the adoption refuses
    /// bytes that are not the ones the hook wrote (another process wrote
    /// the staged file before anything protected it), a pending manifest
    /// that does not bind to the manifest in place, a link where the staged
    /// file should be, a digest that is not one — protecting nothing and
    /// changing nothing; a protection that fails, and the copy is never
    /// put in place.
    #[test]
    fn the_adoption_refuses_what_the_hook_did_not_write() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path();
        let refuse = |want: &str, why: &str| {
            write(etc, PENDING_FILE_NAME, b"the one in place");
            let before = key_of(&etc.join(PENDING_FILE_NAME));
            let mut protected = 0;
            let r = adopt_pending(
                etc,
                want,
                &mut |_, _| {
                    protected += 1;
                    Ok(())
                },
                &mut |_| panic!("{why}: nothing to drop"),
            );
            let e = r.expect_err(why);
            assert_eq!(protected, 0, "{why}");
            assert_eq!(key_of(&etc.join(PENDING_FILE_NAME)), before, "{why}");
            assert!(!etc.join(PENDING_ADOPT_NAME).exists(), "{why}");
            e
        };
        let want = staged_pending(etc);
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(etc.join(PENDING_STAGED_NAME))
            .unwrap();
        std::io::Write::write_all(&mut f, b" ").unwrap();
        let e = refuse(&want, "another writer");
        assert!(e.contains("is not what the installer wrote"), "{e}");
        assert!(refuse("zz", "not a digest").contains("not a SHA-256"));
        // bound to another manifest
        let want = staged_pending(etc);
        write(
            etc,
            "install-manifest.json",
            b"{\"version\":\"0.1\",\"provenance\":\"x\",\"bin_dir\":\"/usr/bin\",\"files\":{}}",
        );
        let e = refuse(&want, "another manifest's");
        assert!(e.contains("it supersedes another manifest"), "{e}");
        // a link where the staged file should be
        let want = staged_pending(etc);
        std::fs::rename(etc.join(PENDING_STAGED_NAME), etc.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(etc.join("elsewhere"), etc.join(PENDING_STAGED_NAME)).unwrap();
        refuse(&want, "a link");
        std::fs::remove_file(etc.join(PENDING_STAGED_NAME)).unwrap();
        // the protection fails: the copy is never put in place (the fix
        // round 2 of #677: the pending manifest's name free first, as the
        // installer leaves it — a name there is refused, the test below)
        std::fs::remove_file(etc.join(PENDING_FILE_NAME)).unwrap();
        let want = staged_pending(etc);
        let before = key_of(&etc.join(PENDING_FILE_NAME));
        let mut dropped = 0;
        let e = adopt_pending(
            etc,
            &want,
            &mut |_, _| Err("the map is full".to_string()),
            &mut |_| dropped += 1,
        )
        .unwrap_err();
        assert_eq!(e, "the map is full");
        assert_eq!(dropped, 0);
        assert_eq!(key_of(&etc.join(PENDING_FILE_NAME)), before);
        assert!(
            etc.join(PENDING_STAGED_NAME).exists(),
            "left for the installer"
        );
        // a step after the protection fails (the fix round 2 of #677: a
        // directory where the copy is linked — a directory at the pending
        // manifest's name is now refused before anything is protected, the
        // test below): the copy's protection is dropped, no name left
        std::fs::create_dir(etc.join(PENDING_ADOPT_NAME)).unwrap();
        std::fs::write(etc.join(PENDING_ADOPT_NAME).join("x"), b"x").unwrap();
        let mut protected = Vec::new();
        let mut dropped = Vec::new();
        let e = adopt_pending(
            etc,
            &want,
            &mut |k, _| {
                protected.push(k);
                Ok(())
            },
            &mut |k| dropped.push(k),
        )
        .unwrap_err();
        assert!(e.contains("linking the copy at"), "{e}");
        assert_eq!(protected.len(), 1);
        assert_eq!(dropped, protected, "the copy's protection dropped");
        assert!(e.contains("dropped: it has no name"), "{e}");
        assert!(!etc.join(PENDING_FILE_NAME).exists());
        assert!(etc.join(PENDING_ADOPT_NAME).join("x").exists());
        assert!(etc.join(PENDING_STAGED_NAME).exists());
    }

    /// Named test (the fix round 2 of #677, N1): a name at the pending
    /// manifest's place that the installer could not remove — a hard link
    /// to a key file, whose names no window removes — is refused before
    /// anything is protected or replaced, its inode and its names said:
    /// the key file keeps its entry (nothing dropped), both names stay.
    /// On main the adoption renamed its copy over it and dropped the key
    /// file's entry, unprotecting `admin.pub` for every process.
    #[test]
    fn a_pending_name_linked_to_a_key_file_is_refused_and_the_key_keeps_its_entry() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path();
        let want = staged_pending(etc);
        for (key_file, other) in [("admin.pub", "a link"), ("agent.sig.key", "a lone file")] {
            write(etc, key_file, b"key bytes");
            let _ = std::fs::remove_file(etc.join(PENDING_FILE_NAME));
            if other == "a link" {
                std::fs::hard_link(etc.join(key_file), etc.join(PENDING_FILE_NAME)).unwrap();
            } else {
                write(etc, PENDING_FILE_NAME, b"one the hook could not remove");
            }
            let at_name = key_of(&etc.join(PENDING_FILE_NAME)).unwrap();
            let mut protected = Vec::new();
            let mut dropped = Vec::new();
            let e = adopt_pending(
                etc,
                &want,
                &mut |k, _| {
                    protected.push(k);
                    Ok(())
                },
                &mut |k| dropped.push(k),
            )
            .expect_err(other);
            assert!(e.contains("is still there"), "{other}: {e}");
            assert!(e.contains(&format!("inode {}", at_name.1)), "{other}: {e}");
            assert!(dropped.is_empty(), "{other}: nothing dropped, {dropped:?}");
            assert!(protected.is_empty(), "{other}: nothing protected");
            assert_eq!(
                key_of(&etc.join(PENDING_FILE_NAME)),
                Some(at_name),
                "{other}"
            );
            assert!(etc.join(key_file).exists(), "{other}");
            assert!(etc.join(PENDING_STAGED_NAME).exists(), "{other}");
            assert!(!etc.join(PENDING_ADOPT_NAME).exists(), "{other}");
        }
        // a directory there too
        std::fs::remove_file(etc.join(PENDING_FILE_NAME)).unwrap();
        std::fs::create_dir(etc.join(PENDING_FILE_NAME)).unwrap();
        let e = adopt_pending(etc, &want, &mut |_, _| panic!("protected"), &mut |_| {
            panic!("dropped")
        })
        .unwrap_err();
        assert!(e.contains("is still there"), "{e}");
    }

    /// Named test (the fix round 2 of #677, N1 and N10): the staged file
    /// and the manifest are read only when each is one regular file with
    /// one name — a hard link to the signing key at the staged name is
    /// never read nor any digest of it echoed; a FIFO at the manifest's
    /// name never blocks the request.
    #[test]
    fn the_adoption_reads_only_lone_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path();
        let want = staged_pending(etc);
        std::fs::remove_file(etc.join(PENDING_STAGED_NAME)).unwrap();
        write(etc, "agent.sig.key", b"the secret half");
        std::fs::hard_link(etc.join("agent.sig.key"), etc.join(PENDING_STAGED_NAME)).unwrap();
        let secret = hex::encode(Sha256::digest(b"the secret half"));
        let e = adopt_pending(etc, &want, &mut |_, _| panic!("protected"), &mut |_| {
            panic!("dropped")
        })
        .unwrap_err();
        assert!(e.contains("not one regular file with one name"), "{e}");
        assert!(e.contains("2 names"), "{e}");
        assert!(!e.contains(&secret[..16]), "no digest of the key echoed");
        // the manifest: a FIFO is refused at once, nothing blocks
        std::fs::remove_file(etc.join(PENDING_STAGED_NAME)).unwrap();
        let want = staged_pending(etc);
        std::fs::remove_file(etc.join("install-manifest.json")).unwrap();
        let fifo = std::ffi::CString::new(
            etc.join("install-manifest.json")
                .as_os_str()
                .as_encoded_bytes(),
        )
        .unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let e = adopt_pending(etc, &want, &mut |_, _| panic!("protected"), &mut |_| {
            panic!("dropped")
        })
        .unwrap_err();
        assert!(
            e.contains("install-manifest.json is not one regular file"),
            "{e}"
        );
    }

    /// Named test (the fix round 2 of #677, N1 and N3): a failed adoption
    /// drops its copy's entry only once no name points at the copy — a
    /// copy another process gave a name keeps its protection.
    #[test]
    fn the_copy_keeps_its_entry_while_a_name_points_at_it() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        std::fs::write(&a, b"x").unwrap();
        let held = std::fs::File::open(&a).unwrap();
        let mut dropped = Vec::new();
        let said = drop_if_unnamed(&held, (1, 2), &mut |k| dropped.push(k));
        assert!(
            dropped.is_empty() && said.contains("kept: it has 1 names"),
            "{said}"
        );
        std::fs::remove_file(&a).unwrap();
        let said = drop_if_unnamed(&held, (1, 2), &mut |k| dropped.push(k));
        assert_eq!(dropped, vec![(1, 2)], "{said}");
    }

    /// Named test (the fix round 2 of #677, N5): a pending manifest whose
    /// version is not a package version (it is echoed into signed records
    /// and `nn-admin status`) does not bind.
    #[test]
    fn a_pending_manifest_with_an_odd_version_does_not_bind() {
        let text =
            "{\"version\":\"0.1\",\"provenance\":\"p\",\"bin_dir\":\"/usr/bin\",\"files\":{}}";
        let main = parse_manifest(text).unwrap();
        let sup = hex::encode(Sha256::digest(text.as_bytes()));
        let with = |v: &str| {
            let p = format!(
                "{{\"version\":{},\"provenance\":\"p\",\"bin_dir\":\"/usr/bin\",\"supersedes\":\"{sup}\",\"files\":{{}}}}",
                serde_json::to_string(v).unwrap()
            );
            pending_binding(&parse_manifest(&p).unwrap(), &main, text)
        };
        assert_eq!(with("0.2.0-alpha+1~deb12"), Ok(()));
        for odd in ["", "0.2\nforged line", "0.2 x", &"9".repeat(65)] {
            assert!(
                with(odd).unwrap_err().contains("not a package version"),
                "{odd:?}"
            );
        }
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
