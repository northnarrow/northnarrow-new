//! The agent's keys, in one place (Wave 4 restructure, R14c — plan §3.3):
//! the Ed25519 key that signs every chain it writes, on disk
//! (`/etc/northnarrow/agent.sig.key`, 0400) and its public half next to it
//! (`agent.sig.pub`, 0444); the quarantine vault's master key
//! (`/etc/northnarrow/master.key`, 0600; [`vault`]).
//!
//! R14c: [`KeyStore`] (the start's key, decided by the preflight — lab PR
//! 268's `BootKey` — and the vault's) holds each key once, in memory of its
//! own ([`locked::Locked`]: `mlock`, `MADV_DONTDUMP`, zeroed when dropped),
//! in a process that is not dumpable (`PR_SET_DUMPABLE 0`) under a unit with
//! `LimitCORE=0`. It is not `Clone` and gives out handles only: an
//! [`AgentSigningKey`] (`Arc` of the one key: it signs, it never shows its
//! bytes; [`Signer`]) and a [`vault::Vault`] (it seals and opens records).
//! `xtask/tests/keys_in_one_place.rs` holds every other production source of
//! the core to naming neither the key types nor the key files' readers.
//!
//! Wave 4 restructure, R04a (lab PR 241): from `crate::audit`, unchanged
//! (plan R04a: "AgentSigningKey si separa dal formato"; it becomes nn-linux's
//! `keys` in R09a). The chain code signs through
//! [`crate::chain_host::ChainSigner`] and holds no key material of its own;
//! `crate::audit` re-exports these names until the shims go (R17).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use ed25519_dalek::{SECRET_KEY_LENGTH, Signature, Signer as _, SigningKey, VerifyingKey};
use rand::TryRng;
use rand::rngs::SysRng;
use tracing::{info, warn};

use crate::audit::PARENT_DIR_MODE;
use crate::boot::checks::{KeyDecision, KeyPresent};
use crate::chain_host::ChainSigner;

pub mod locked;
pub mod vault;

use locked::Locked;
pub use vault::Vault;

/// Review of #482 (R14c-3): a key's memory not locked in RAM (`mlock`
/// refused: `RLIMIT_MEMLOCK`) or not out of the core dumps (`MADV_DONTDUMP`
/// refused) — the signing key's or the vault's master key — is a signed
/// degradation (`key_memory`), said once per key and state. `true`: it was
/// reported.
pub(crate) fn report_memory(which: &str, locked: bool, dontdump: bool) -> bool {
    match memory_detail(which, locked, dontdump) {
        Some(detail) => {
            warn!(target: "audit.signing_key", locked, dontdump, "{detail}");
            crate::boot::degradation::report("key_memory", &detail);
            true
        }
        None => false,
    }
}

/// [`report_memory`]'s text, `None` when the memory is protected.
pub(crate) fn memory_detail(which: &str, locked: bool, dontdump: bool) -> Option<String> {
    if locked && dontdump {
        return None;
    }
    let mut not = Vec::new();
    if !locked {
        not.push("locked in RAM (mlock refused: RLIMIT_MEMLOCK?) — it may be swapped out");
    }
    if !dontdump {
        not.push("out of core dumps (MADV_DONTDUMP refused)");
    }
    Some(format!("{which}'s memory is not {}", not.join(", nor ")))
}

/// R14c: what a holder of the agent's key can do with it — sign, and say
/// its public half. No method gives the secret.
pub trait Signer: Send + Sync + std::fmt::Debug {
    fn sign(&self, msg: &[u8]) -> Signature;
    fn verifying_key(&self) -> VerifyingKey;
}

/// Default location of the agent's audit-log signing key. Stored
/// as exactly 32 lowercase-hex bytes + `\n` so an operator can
/// inspect it with `cat` (cf. the agent_id encoding) without the
/// risk of a base64 padding mismatch.
pub const DEFAULT_SIGNING_KEY_PATH: &str = "/etc/northnarrow/agent.sig.key";

/// Owner-read-only — only the boot user (root) loads or rotates
/// it. The file is the LSM-protected signing-key root-of-trust;
/// `0400` keeps a curious non-root admin tool from accidentally
/// reading it before the LSM widening lands.
const SIGNING_KEY_FILE_MODE: u32 = 0o400;

/// Strict pre-decode length check: an Ed25519 secret key is
/// exactly 32 bytes ⇒ exactly 64 hex chars on disk.
const SIGNING_KEY_HEX_LEN: usize = SECRET_KEY_LENGTH * 2;

/// Agent-owned Ed25519 keypair that signs audit-log entries. The
/// key is **internal** to the agent install — not an admin key,
/// not user-facing — and is rotated only by re-installing the
/// agent with its identity retired (lab PR 265: `uninstall.sh
/// --purge`, then a fresh install; an absent key is never minted where
/// an earlier identity is on record). Off-host verifiers consume the pubkey via
/// [`AgentSigningKey::verifying_key`] which the future
/// `nn-admin audit verify` command will accept on the CLI.
///
/// Wrapping `SigningKey` (not transparent newtype) so the
/// secret bytes never accidentally leak through `Debug` or
/// `Display` derives. `Drop` zeroisation is owned by
/// `ed25519-dalek`'s `zeroize` feature in its standard build.
///
/// R14c: a handle — the key itself is in the [`KeyStore`]'s locked memory,
/// once; a clone of this shares it (an `Arc`), it never copies it.
#[derive(Clone)]
pub struct AgentSigningKey {
    inner: Arc<Locked<SigningKey>>,
}

impl AgentSigningKey {
    /// The key moved into memory of its own (`mlock`, `MADV_DONTDUMP`). A
    /// lock the kernel refuses (`RLIMIT_MEMLOCK`) is not fatal: review of
    /// #482 (R14c-3) — a signed degradation (`key_memory`), not a journal
    /// line only.
    fn locked(key: SigningKey) -> Result<Self> {
        let inner = Locked::new(key).context("mapping the signing key's memory")?;
        report_memory("the agent's signing key", inner.locked(), inner.dontdump());
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// The key's memory is locked in RAM and out of the core dumps.
    pub fn protected(&self) -> (bool, bool) {
        (self.inner.locked(), self.inner.dontdump())
    }
}

impl Signer for AgentSigningKey {
    fn sign(&self, msg: &[u8]) -> Signature {
        AgentSigningKey::sign(self, msg)
    }
    fn verifying_key(&self) -> VerifyingKey {
        AgentSigningKey::verifying_key(self)
    }
}

// Manual Debug: never print the secret bytes. We expose the
// public verifying key's fingerprint instead so logs + test
// failure output stay informative without leaking secrets.
impl std::fmt::Debug for AgentSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let pk = self.inner.verifying_key().to_bytes();
        write!(f, "AgentSigningKey(pubkey_fp={})", hex::encode(&pk[..4]))
    }
}

impl AgentSigningKey {
    /// Open `path` if it exists, else mint a fresh keypair via
    /// `OsRng` and persist it atomically. Returns the loaded /
    /// minted key.
    ///
    /// The review of #468, R4: the tests' door — test builds only (`test`,
    /// and `test-util`, a dev-dependency feature: no build of the binaries
    /// has it). The start decides its key once, in its preflight, and loads
    /// it once ([`KeyStore`]: [`Self::load_existing`], or [`Self::mint_first`]
    /// on a first install); nothing else mints one.
    ///
    /// Errors are the same shape as
    /// [`crate::agent_id::load_or_bootstrap`]:
    /// - corrupted file (wrong length, non-hex) → hard error,
    ///   operator must investigate. Silent regeneration is
    ///   forbidden because a new key would silently invalidate
    ///   every signature in the existing audit log.
    /// - I/O refused (`EROFS`, `ENOSPC`, missing parent we
    ///   can't create) → propagated with context.
    ///
    /// R11b (lab PR 262, review #466 F4): the file must be a regular one,
    /// read to a bound ([`read_key_file`]) — a bind mount of `/dev/null`, a
    /// device or a FIFO over the name is an error (the start refuses), not
    /// an empty key —, and no error quotes its content.
    ///
    /// Lab PR 265 (review #466 F4-bis): an absent key whose public half is
    /// beside its name (`agent.sig.pub`) is not minted either: it was
    /// removed or is hidden, and a new key would publish its own half over
    /// the old one and restart every chain under another identity.
    #[cfg(any(test, feature = "test-util"))]
    pub fn load_or_bootstrap(path: &Path) -> Result<Self> {
        match read_key_file(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => mint_at(path),
            read => loaded(path, read, None),
        }
    }

    /// The review of #468, R4: the agent's signing key at the path the
    /// start's preflight decided on and found it at (`present`, from
    /// [`crate::boot::checks::signing_identity`]) — loaded, never minted.
    /// An absent key is an error: it was there when the start decided, so it
    /// was removed or hidden since (a mount laid during the start), and a new
    /// key would restart every chain under another identity. A file other
    /// than the one the check saw at the name (another device or inode: a
    /// key swapped, a mount over it) is an error too, and so is any file when
    /// the check could not look at the name (the review of #473, B2: a
    /// dangling link or a loop there; what appears at its end later is not
    /// the file the start decided on). Otherwise as the key always loaded: a
    /// file that is not a regular one, or not a key, is an error that quotes
    /// nothing of it (R11b, review #466 F4); the public half is published
    /// beside it ([`Self::publish_verifying_key`]).
    pub fn load_existing(present: &KeyPresent) -> Result<Self> {
        let path = present.path();
        let Some(seen) = present.seen() else {
            return Err(anyhow!(
                "agent signing key {}: the start's check could not look at what its name holds \
                 (a dangling link, a loop, a lookup refused), so no file can be shown to be the \
                 one it decided on — not loaded, and nothing is minted",
                path.display()
            ));
        };
        match read_key_file(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(anyhow!(
                "agent signing key {} is absent, but the start's check found it there: it was \
                 removed or is hidden since (a mount laid during the start?) — refusing to mint \
                 a new one, which would restart every chain under another identity",
                path.display()
            )),
            read => loaded(path, read, Some(seen)),
        }
    }

    /// The review of #468, R4: a first install's key, minted at the path the
    /// start's decision names — the one mint of the agent, which only that
    /// decision lets happen (`first`, from
    /// [`crate::boot::checks::signing_identity`]: no key and nothing that
    /// says this install had one; taken by value). The name is
    /// taken exclusively: the key is written to a file of its own
    /// (`O_CREAT | O_EXCL`), synced, then linked at `path` with `link(2)`,
    /// which — like `O_EXCL`, and unlike the `rename(2)` used before — never
    /// replaces what is there: a key (or anything) at the name since the
    /// check is an error, and so is its public half beside it (lab PR 265).
    pub fn mint_first(first: crate::boot::checks::FirstInstall) -> Result<Self> {
        mint_at(first.path())
    }

    /// Public verifying key for off-host auditors. Embeds in the
    /// agent binary at build time so `nn-admin audit verify`
    /// doesn't need a separate key distribution step.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.inner.verifying_key()
    }

    /// External audit EVD-001: write the public half next to the key
    /// (`agent.sig.key` → `agent.sig.pub`, 64 hex chars, mode 0444) unless
    /// it already says the same. The private key is closed to every reader
    /// outside the agent's family, root included; `nn-admin audit verify`
    /// and any auditor read this instead. Best effort: a failure is logged.
    pub fn publish_verifying_key(&self, key_path: &Path) {
        let pub_path = verifying_key_path(key_path);
        let want = format!("{}\n", hex::encode(self.verifying_key().to_bytes()));
        if fs::read_to_string(&pub_path).is_ok_and(|have| have == want) {
            return;
        }
        let tmp = pub_path.with_extension("pub.tmp");
        let written = (|| -> std::io::Result<()> {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let _ = fs::remove_file(&tmp);
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o444)
                .open(&tmp)?;
            f.write_all(want.as_bytes())?;
            f.sync_all()?;
            fs::rename(&tmp, &pub_path)?;
            // lot M19: the rename survives a power loss too
            sync_parent(&pub_path)
        })();
        match written {
            Ok(()) => info!(
                target: "audit.signing_key",
                path = %pub_path.display(),
                "agent signing key's public half published"
            ),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                warn!(
                    target: "audit.signing_key",
                    path = %pub_path.display(),
                    error = %e,
                    "could not publish the agent signing key's public half"
                );
            }
        }
    }

    /// Sign `msg` with the agent signing key. Used by
    /// [`AuditLog::append`] to sign `entry_hash`; exposed for
    /// tests + the future `audit verify` reader.
    pub fn sign(&self, msg: &[u8]) -> Signature {
        self.inner.sign(msg)
    }
}

fn mint_signing_key() -> Result<SigningKey> {
    let mut secret = zeroize::Zeroizing::new([0u8; SECRET_KEY_LENGTH]);
    SysRng.try_fill_bytes(&mut *secret).map_err(|e| {
        anyhow!("the OS random source failed to provide entropy for signing key: {e}")
    })?;
    Ok(SigningKey::from_bytes(&secret))
}

/// External audit EVD-001: where the public half of the signing key at
/// `key_path` lives (`agent.sig.key` → `agent.sig.pub`).
pub fn verifying_key_path(key_path: &Path) -> std::path::PathBuf {
    key_path.with_extension("pub")
}

/// The verifying key `publish_verifying_key` wrote at `path`.
pub fn read_verifying_key(path: &Path) -> Result<VerifyingKey> {
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let bytes = hex::decode(raw.trim()).map_err(|e| anyhow!("{}: not hex: {e}", path.display()))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("{}: not 32 bytes", path.display()))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| anyhow!("{}: not an Ed25519 key: {e}", path.display()))
}

/// R14c: the tests' doors of this module, which a glob re-exports where a
/// crate re-exports this module's names (empty outside the tests and the
/// `test-util` builds of the agent's tests: no build of the binaries has
/// them).
pub mod test_doors {
    #[cfg(any(test, feature = "test-util"))]
    pub use super::read_signing_key;
}

/// R14c: the public half of the signing key at `path`, for a reader that
/// verifies and never signs (the rollback floor's scan at boot, before the
/// key store exists; nn-admin's host, which has none). Review of #482
/// (R14c-2): the half published beside the key (`agent.sig.pub`) first —
/// the private key is not read; only a host without one (an install that
/// predates it) has the key read and parsed here, and dropped at once,
/// zeroized. A holder of the store asks it ([`KeyStore::verifying_half`]).
/// `Ok(None)`: there is no key.
pub fn public_half(path: &Path) -> Result<Option<VerifyingKey>, String> {
    let published = verifying_key_path(path);
    match fs::symlink_metadata(&published) {
        Ok(_) => {
            return read_verifying_key(&published)
                .map(Some)
                .map_err(|e| format!("the agent signing key's public half is unreadable ({e:#})"));
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!(
                "the agent signing key's public half is unreadable ({e})"
            ));
        }
        Err(_) => {}
    }
    // a legacy host: the key's own half
    match read_key_file(path) {
        Ok((raw, _)) => {
            let raw = zeroize::Zeroizing::new(raw);
            parse_signing_key(&raw)
                .map(|k| Some(k.verifying_key()))
                .map_err(|e| {
                    format!("the agent signing key is unreadable ({e:#}) and has no public half")
                })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            "the agent signing key is unreadable ({e}) and has no public half"
        )),
    }
}

/// The private key at `path`, read and parsed — never minted (legacy
/// verification on a host without `agent.sig.pub`). R14c: the tests' (the
/// fixed keys of the format pins); the start's key is the [`KeyStore`]'s,
/// and a reader that only verifies takes [`public_half`].
#[cfg(any(test, feature = "test-util"))]
pub fn read_signing_key(path: &Path) -> Result<AgentSigningKey> {
    let (raw, _) = read_key_file(path).with_context(|| format!("reading {}", path.display()))?;
    let raw = zeroize::Zeroizing::new(raw);
    AgentSigningKey::locked(parse_signing_key(&raw)?)
}

/// The longest key file read: the key is 64 hex characters and a newline.
const MAX_KEY_FILE_BYTES: u64 = 4096;

/// R11b (lab PR 262, review #466 F4): the text of the key file at `path`,
/// without waiting on a FIFO: a regular file, at most
/// [`MAX_KEY_FILE_BYTES`], UTF-8 — and the device and inode of the file
/// opened. Anything else at the name — a character
/// device (a bind mount of `/dev/null`), a FIFO, a socket, a directory — is
/// an `InvalidData` error naming what it is.
fn read_key_file(path: &Path) -> std::io::Result<(String, (u64, u64))> {
    use std::os::unix::fs::MetadataExt;
    let f = open_regular(path)?;
    let meta = f.metadata()?;
    let opened = (meta.dev(), meta.ino());
    let mut buf = read_bounded(f)?;
    if std::str::from_utf8(&buf).is_err() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not UTF-8 text",
        ));
    }
    // the bytes moved, not copied: the caller zeroes the text
    String::from_utf8(std::mem::take(&mut *buf))
        .map(|text| (text, opened))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8 text"))
}

/// A key file's bytes, at most [`MAX_KEY_FILE_BYTES`], read into a buffer
/// of that size made once (review of #482, R14c-2: no growth, so no copy of
/// the key left in a freed chunk) and zeroed when dropped.
fn read_bounded(f: std::fs::File) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_BYTES as usize + 1));
    f.take(MAX_KEY_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("larger than {MAX_KEY_FILE_BYTES} bytes"),
        ));
    }
    Ok(buf)
}

/// Review of #482 (R14c-7): a key file opened as the signing key's is —
/// never waiting on a FIFO (`O_NONBLOCK`), a regular file only, at most
/// [`MAX_KEY_FILE_BYTES`] — its bytes zeroed when dropped; the vault's
/// master key is read with it.
pub(crate) fn read_key_bytes(path: &Path) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let f = open_regular(path)?;
    read_bounded(f)
}

/// `path` opened for reading without waiting (`O_NONBLOCK`), refused
/// unless it is a regular file (`InvalidData`, naming what it is).
fn open_regular(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::FileTypeExt;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let t = f.metadata()?.file_type();
    if !t.is_file() {
        let what = if t.is_char_device() || t.is_block_device() {
            "a device (a mount over the key's name?)"
        } else if t.is_fifo() {
            "a FIFO"
        } else if t.is_socket() {
            "a socket"
        } else if t.is_dir() {
            "a directory"
        } else {
            "a special file"
        };
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("not a regular file: {what}"),
        ));
    }
    Ok(f)
}

fn parse_signing_key(raw: &str) -> Result<SigningKey> {
    let trimmed = raw.strip_suffix('\n').unwrap_or(raw);
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(anyhow!(
            "signing key file has embedded newline — expected single-line hex"
        ));
    }
    if trimmed.len() != SIGNING_KEY_HEX_LEN {
        return Err(anyhow!(
            "signing key has {} hex chars (expected {SIGNING_KEY_HEX_LEN})",
            trimmed.len()
        ));
    }
    // R11b (lab PR 262, review #466 F1/F4): where, never which character —
    // the error reaches the journal
    let bytes = hex::decode(trimmed).map_err(|e| match e {
        hex::FromHexError::InvalidHexCharacter { index, .. } => {
            anyhow!("signing key is not valid hex (character {index})")
        }
        _ => anyhow!("signing key is not valid hex"),
    })?;
    let bytes = zeroize::Zeroizing::new(bytes);
    let mut secret = zeroize::Zeroizing::new([0u8; SECRET_KEY_LENGTH]);
    secret.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&secret))
}

/// The key read at `path` (`read`, with the device and inode of the file it
/// opened), parsed, and its public half published; `seen`: the file the
/// start's check saw there, which it must be.
fn loaded(
    path: &Path,
    read: std::io::Result<(String, (u64, u64))>,
    seen: Option<(u64, u64)>,
) -> Result<AgentSigningKey> {
    let (content, opened) =
        read.map_err(|e| anyhow!(e).context(format!("reading {}", path.display())))?;
    let content = zeroize::Zeroizing::new(content);
    if let Some(seen) = seen.filter(|s| *s != opened) {
        return Err(anyhow!(
            "agent signing key {} is not the file the start's check found there (device {} \
             inode {} then, device {} inode {} now): it was replaced or a mount was laid over \
             it since — not loaded, and nothing is minted",
            path.display(),
            seen.0,
            seen.1,
            opened.0,
            opened.1
        ));
    }
    let key = parse_signing_key(&content).with_context(|| {
        format!(
            "agent signing key {} present but corrupted — refuse to \
             silently regenerate; to re-key on purpose, retire the \
             install's identity (docs/operator/INSTALL_UPGRADE_UNINSTALL.md, \
             \"Re-keying the agent\"): removing the file alone refuses \
             the start",
            path.display()
        )
    })?;
    info!(
        target: "audit.signing_key",
        path = %path.display(),
        "reusing existing agent signing key"
    );
    let key = AgentSigningKey::locked(key)?;
    key.publish_verifying_key(path);
    Ok(key)
}

/// A new key at `path` ([`AgentSigningKey::mint_first`]; the tests'
/// [`AgentSigningKey::load_or_bootstrap`]), unless its public half is there
/// — anything at its name, or a lookup that fails otherwise than "not
/// found" (lab PR 265; the review of #468, R8).
fn mint_at(path: &Path) -> Result<AgentSigningKey> {
    let public = verifying_key_path(path);
    if !matches!(fs::symlink_metadata(&public), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Err(anyhow!(
            "agent signing key {} is absent but its public half {} is there: the key \
             was removed or is hidden (a mount over its directory?) — refusing to mint \
             a new one, which would restart every chain under another identity",
            path.display(),
            public.display()
        ));
    }
    let key = mint_signing_key()?;
    persist_signing_key_exclusively(path, &key)?;
    info!(
        target: "audit.signing_key",
        path = %path.display(),
        "bootstrapped fresh agent signing key"
    );
    let key = AgentSigningKey::locked(key)?;
    key.publish_verifying_key(path);
    Ok(key)
}

/// The new key `key` at `path`, never over what is there (the review of
/// #468, R4): written to `<path>.tmp` (`O_CREAT | O_EXCL`, 0400), synced,
/// linked at `path` (`link(2)` fails with `EEXIST` on a name that holds
/// anything), the temporary name removed.
fn persist_signing_key_exclusively(path: &Path, key: &SigningKey) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::DirBuilder::new()
                .mode(PARENT_DIR_MODE)
                .recursive(true)
                .create(parent)
                .with_context(|| format!("creating signing-key parent dir {}", parent.display()))?;
        }
    }
    let tmp_path = tmp_path_for(path);
    // The review of #473, B3: a mint that died before its link left its
    // temporary file, and `O_EXCL` would refuse every first install after
    // it. A first install has no key and no previous agent's pins (nothing
    // protects the name): the leftover is removed — it never signed
    // anything, the key is signed with only once it is at its name. Anything
    // there that cannot be removed (a directory) is an error, as before.
    match fs::symlink_metadata(&tmp_path) {
        Ok(m) if !m.is_dir() => {
            fs::remove_file(&tmp_path).with_context(|| {
                format!(
                    "removing the leftover signing-key tmpfile {}",
                    tmp_path.display()
                )
            })?;
            warn!(
                target: "audit.signing_key",
                path = %tmp_path.display(),
                "a leftover temporary key file of an earlier mint that did not finish was removed"
            );
        }
        _ => {}
    }
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(SIGNING_KEY_FILE_MODE)
            .open(&tmp_path)
            .with_context(|| format!("creating signing-key tmpfile {}", tmp_path.display()))?;
        let mut line = hex::encode(key.to_bytes());
        line.push('\n');
        let written = f
            .write_all(line.as_bytes())
            .with_context(|| format!("writing signing-key bytes to {}", tmp_path.display()))
            .and_then(|()| {
                f.sync_all()
                    .with_context(|| format!("fsync {}", tmp_path.display()))
            });
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    }
    if let Err(e) = fs::hard_link(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        let why = if e.kind() == std::io::ErrorKind::AlreadyExists {
            "something is at the name now, and the start's check found nothing there (the view \
             changed during the start?): not replaced, nothing minted"
        } else {
            "taking the name for the new key"
        };
        return Err(anyhow!(e).context(format!(
            "linking {} → {}: {why}",
            tmp_path.display(),
            path.display()
        )));
    }
    if let Err(e) = fs::remove_file(&tmp_path) {
        warn!(
            target: "audit.signing_key",
            path = %tmp_path.display(),
            error = %e,
            "the new signing key is at its name, but its temporary name could not be removed"
        );
    }
    // Lot M19: the key's name on disk before anything is signed with it —
    // after a power loss the start found the key's data but not its name,
    // with chains already signed by it (the start then refuses).
    if let Err(e) = sync_parent(path) {
        warn!(
            target: "audit.signing_key",
            path = %path.display(),
            error = %e,
            "the new signing key's directory could not be synced: a power loss now could lose its name"
        );
    }
    Ok(())
}

fn tmp_path_for(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}

/// The chains sign with the agent's key.
impl ChainSigner for AgentSigningKey {
    type Host = crate::chain_host_linux::LinuxHost;
    fn sign(&self, msg: &[u8]) -> Signature {
        AgentSigningKey::sign(self, msg)
    }
    fn verifying_key(&self) -> VerifyingKey {
        AgentSigningKey::verifying_key(self)
    }
}

/// Load the verifying key the way the boot does before the attach: the
/// signing key if readable, else its published public half. (From
/// `crate::chain_anchor`, R04a, lab PR 241: it reads key files.)
pub fn boot_verifying_key(signing_key_file: &Path) -> Option<VerifyingKey> {
    public_half(signing_key_file).ok().flatten()
}

/// The review of #468, R4: the agent's signing key for one start — decided
/// once, by the preflight ([`crate::boot::checks::signing_identity`]: a
/// [`KeyDecision`]), loaded once, and given to every chain the start signs
/// as a copy of that one key ([`Self::signer`]): no subsystem reads, let
/// alone mints, a key of its own, so the chains of one boot are signed by
/// exactly one key.
///
/// - [`KeyDecision::KeyPresent`]: [`AgentSigningKey::load_existing`] —
///   never minted, and the file the check saw or an error. A load the
///   previous agent's deny hooks close to this process (`EACCES` while it
///   is not registered with them yet) keeps the decision and is tried again
///   at the next use, after the attach registered it; any other failure is
///   final: no key this start (the audit check refuses it unless
///   `NN_AUDIT_ALLOW_UNWRITABLE=1`), never another file, never a mint.
/// - [`KeyDecision::FirstInstall`]: [`AgentSigningKey::mint_first`], the
///   token taken by value — one mint, never tried again.
///
/// The load is the first use's: the state files' bootstrap
/// ([`Self::load`], right after the start registered with the previous
/// agent's hooks), or a refusal's signature when the preflight refused the
/// start (no state file is bootstrapped then, review #466 F8).
///
/// R14c: and the vault's master key — one store for the start's keys, not
/// `Clone`, handing out handles only ([`Self::signer`], [`Self::vault`]).
#[derive(Debug)]
pub struct KeyStore {
    path: PathBuf,
    slot: std::sync::Mutex<Slot>,
    vault: Vault,
}

#[derive(Debug)]
enum Slot {
    /// Decided by the preflight, not loaded yet.
    Decided(KeyDecision),
    /// The previous agent's hooks closed the key to this process: the
    /// decision kept, tried again at the next use; why.
    Closed(KeyPresent, String),
    /// The one key of this start.
    Loaded(AgentSigningKey),
    /// No key this start, and none is tried again: why.
    Failed(String),
}

/// Why [`KeyStore::signer`] gives no key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoKey {
    /// The key's file cannot be opened by this process (`EACCES`): the
    /// previous agent's hooks close it to a process not yet registered with
    /// them; tried again at the next use.
    Closed(String),
    /// No key this start: why (the decision is spent).
    Failed(String),
}

impl std::fmt::Display for NoKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoKey::Closed(why) | NoKey::Failed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for NoKey {}

impl KeyStore {
    /// The start's key, at the path the preflight decided on and as it
    /// decided it (nothing read yet; the review of #473, B1: the path is the
    /// decision's, not one the caller names).
    ///
    /// R14c: with the quarantine vault's key at its configured path
    /// (`nn_core`'s `ExecutorConfig`'s, `/etc/northnarrow/master.key`),
    /// loaded at its first use.
    pub fn decided(decision: KeyDecision) -> Self {
        KeyStore {
            path: decision.path().to_path_buf(),
            slot: std::sync::Mutex::new(Slot::Decided(decision)),
            vault: Vault::at(&nn_core::response::config::ExecutorConfig::default().master_key_file),
        }
    }

    /// A start's key loaded (or minted) at `path` without a decision, for the
    /// agent's tests (`test-util`: no build of the binaries has it).
    #[cfg(any(test, feature = "test-util"))]
    pub fn loaded_for_tests(path: &Path) -> Result<Self> {
        Ok(KeyStore {
            path: path.to_path_buf(),
            slot: std::sync::Mutex::new(Slot::Loaded(AgentSigningKey::load_or_bootstrap(path)?)),
            vault: Vault::at(&path.with_file_name("master.key")),
        })
    }

    /// The key's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The one load (or mint) of the start's key, when it has not happened
    /// yet — or the load the previous agent's hooks closed, tried again.
    /// What [`Self::signer`] then gives, without the key.
    pub fn load(&self) -> Result<(), NoKey> {
        self.with_loaded(|_| ())
    }

    /// A copy of the start's one key, for one chain (loaded at the first
    /// use, [`Self::load`]); or why there is none.
    pub fn signer(&self) -> Result<AgentSigningKey, NoKey> {
        self.with_loaded(AgentSigningKey::clone)
    }

    /// R14c: the same handle, as the trait object a holder that only signs
    /// takes.
    pub fn dyn_signer(&self) -> Result<Arc<dyn Signer>, NoKey> {
        self.with_loaded(|k| Arc::new(k.clone()) as Arc<dyn Signer>)
    }

    /// R14c: the quarantine vault's key (loaded at its first use, then held
    /// here; [`Vault`]).
    pub fn vault(&self) -> Vault {
        self.vault.clone()
    }

    /// Review of #482 (R14c-2): the start's key's public half — the loaded
    /// key's own, else the published half ([`public_half`]: the private key
    /// read only on a host without one).
    pub fn verifying_half(&self) -> Result<Option<VerifyingKey>, String> {
        match self.verifying_key() {
            Some(v) => Ok(Some(v)),
            None => public_half(&self.path),
        }
    }

    /// The verifying key of the start's key, once it is loaded (no load).
    pub fn verifying_key(&self) -> Option<VerifyingKey> {
        match &*self.lock() {
            Slot::Loaded(k) => Some(k.verifying_key()),
            _ => None,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn with_loaded<T>(&self, f: impl FnOnce(&AgentSigningKey) -> T) -> Result<T, NoKey> {
        let mut slot = self.lock();
        let pending = std::mem::replace(&mut *slot, Slot::Failed("being loaded".to_string()));
        *slot = match pending {
            Slot::Decided(KeyDecision::KeyPresent(present)) | Slot::Closed(present, _) => {
                match AgentSigningKey::load_existing(&present) {
                    Ok(key) => Slot::Loaded(key),
                    Err(e) => {
                        let why = format!("{e:#}");
                        let closed = e.chain().any(|c| {
                            c.downcast_ref::<std::io::Error>()
                                .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
                        });
                        if closed {
                            Slot::Closed(present, why)
                        } else {
                            Slot::Failed(why)
                        }
                    }
                }
            }
            Slot::Decided(KeyDecision::FirstInstall(first)) => {
                match AgentSigningKey::mint_first(first) {
                    Ok(key) => Slot::Loaded(key),
                    Err(e) => Slot::Failed(format!("{e:#}")),
                }
            }
            done @ (Slot::Loaded(_) | Slot::Failed(_)) => done,
        };
        match &*slot {
            Slot::Loaded(k) => Ok(f(k)),
            Slot::Closed(_, why) => Err(NoKey::Closed(why.clone())),
            Slot::Failed(why) => Err(NoKey::Failed(why.clone())),
            // never left in the slot by the match above
            Slot::Decided(_) => Err(NoKey::Failed("not loaded".to_string())),
        }
    }
}

/// Lot M19: `fsync` of the directory holding `path` — a name a rename or a
/// link just made is on disk only once its directory is (ext4, XFS).
pub(crate) fn sync_parent(path: &Path) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn fresh_paths() -> (TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().expect("create tempdir");
        let key_path = dir.path().join("agent.sig.key");
        let log_path = dir.path().join("audit.log");
        (dir, key_path, log_path)
    }

    /// R14c: a reader that verifies takes the key's public half — the
    /// key's own when it can be read, the published half when the key file
    /// cannot be (the hooks close it to a restarting instance; here a file
    /// that does not parse) — and no key is `None`, not an error.
    #[test]
    fn the_public_half_of_a_key_of_an_unreadable_key_and_of_none() {
        let dir = tempfile::TempDir::new().unwrap();
        let key_path = dir.path().join("agent.sig.key");
        assert_eq!(public_half(&key_path), Ok(None), "no key");
        let key = AgentSigningKey::load_or_bootstrap(&key_path).unwrap();
        let half = key.verifying_key();
        assert_eq!(public_half(&key_path), Ok(Some(half)));
        fs::remove_file(&key_path).unwrap();
        fs::write(&key_path, "not a key").unwrap();
        assert_eq!(public_half(&key_path), Ok(Some(half)), "the published half");
        fs::remove_file(verifying_key_path(&key_path)).unwrap();
        assert!(public_half(&key_path).is_err(), "neither readable");
        // review of #482 (R14c-2): a legacy host (no published half) has
        // the key's own; with one published, the key is not read at all
        // (here a key file nobody could parse)
        fs::remove_file(&key_path).unwrap();
        let key = AgentSigningKey::load_or_bootstrap(&key_path).unwrap();
        let half = key.verifying_key();
        fs::remove_file(verifying_key_path(&key_path)).unwrap();
        assert_eq!(public_half(&key_path), Ok(Some(half)), "legacy: its own");
        fs::write(verifying_key_path(&key_path), hex::encode(half.to_bytes())).unwrap();
        fs::remove_file(&key_path).unwrap();
        fs::write(&key_path, "z".repeat(64)).unwrap();
        assert_eq!(public_half(&key_path), Ok(Some(half)), "the key unread");
        // the store's: the published half before the load
        let store = KeyStore::loaded_for_tests(&dir.path().join("other.key")).unwrap();
        let own = store.signer().unwrap().verifying_key();
        assert_eq!(store.verifying_half(), Ok(Some(own)));
    }

    /// Review of #482 (R14c-3; the review's RC4): a key's memory not
    /// locked or not out of the dumps is said, and signed.
    #[test]
    fn a_key_s_unprotected_memory_is_a_signed_degradation() {
        // lot 345: the registry is one per process — the tests that write it
        // run one at a time (a report here was signed into another test's log)
        let _g = crate::boot::degradation::TEST_LOCK.lock();
        assert_eq!(memory_detail("k", true, true), None);
        let d = memory_detail("the agent's signing key", false, true).unwrap();
        assert!(d.contains("not locked in RAM"), "{d}");
        let d = memory_detail("k", true, false).unwrap();
        assert!(d.contains("out of core dumps"), "{d}");
        assert!(!report_memory("nn-rc4-protected", true, true));
        assert!(report_memory("nn-rc4-key", false, true));
        assert!(
            crate::boot::degradation::entries()
                .iter()
                .any(|e| e.source == "key_memory" && e.detail.contains("nn-rc4-key"))
        );
    }

    /// External audit EVD-001: the agent publishes the public half next to
    /// its key (0444), rewrites it when it says something else, and a
    /// reader gets the same verifying key from it.
    #[test]
    fn the_public_half_is_published_next_to_the_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let key_path = dir.path().join("agent.sig.key");
        let key = AgentSigningKey::load_or_bootstrap(&key_path).unwrap();
        let pub_path = verifying_key_path(&key_path);
        assert_eq!(pub_path, dir.path().join("agent.sig.pub"));
        assert_eq!(read_verifying_key(&pub_path).unwrap(), key.verifying_key());
        let mode = fs::metadata(&pub_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o444);
        // a wrong public half is replaced at the next load
        fs::remove_file(&pub_path).unwrap();
        fs::write(&pub_path, "00".repeat(32)).unwrap();
        let again = AgentSigningKey::load_or_bootstrap(&key_path).unwrap();
        assert_eq!(
            read_verifying_key(&pub_path).unwrap(),
            again.verifying_key()
        );
    }

    #[test]
    fn signing_key_fresh_gen_writes_mode_0400() {
        let (_dir, key_path, _) = fresh_paths();
        let _key = AgentSigningKey::load_or_bootstrap(&key_path)
            .expect("bootstrap should succeed on missing path");
        let meta = fs::metadata(&key_path).expect("file should exist");
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o400,
            "signing key file should be mode 0400"
        );
        let raw = fs::read_to_string(&key_path).unwrap();
        let trimmed = raw.strip_suffix('\n').unwrap_or(&raw);
        assert_eq!(trimmed.len(), SIGNING_KEY_HEX_LEN);
        assert!(trimmed.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn signing_key_reuses_existing_file() {
        let (_dir, key_path, _) = fresh_paths();
        let first = AgentSigningKey::load_or_bootstrap(&key_path).expect("first bootstrap");
        let second = AgentSigningKey::load_or_bootstrap(&key_path).expect("second load");
        assert_eq!(
            first.inner.to_bytes(),
            second.inner.to_bytes(),
            "second load must return the persisted key bytes"
        );
        // R14c: one copy of the key, in locked memory out of the dumps
        assert!(first.protected().1, "MADV_DONTDUMP");
        let a = first.clone();
        assert!(
            Arc::ptr_eq(&a.inner, &first.inner),
            "a clone shares the key"
        );
    }

    #[test]
    fn signing_key_corrupted_file_errors_without_regen() {
        let (_dir, key_path, _) = fresh_paths();
        fs::write(&key_path, "definitely not hex\n").unwrap();
        let err = AgentSigningKey::load_or_bootstrap(&key_path)
            .expect_err("corrupted file must hard-error");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("corrupted") || msg.contains("not valid hex") || msg.contains("hex chars"),
            "error must mention corruption / hex problem; got: {msg}"
        );
        // The corrupted file must remain untouched — no silent
        // regeneration that would invalidate the audit log.
        let after = fs::read_to_string(&key_path).unwrap();
        assert_eq!(after, "definitely not hex\n");
    }

    /// Lab PR 265 (review #466 F4-bis): an absent key beside its public half
    /// is an error, and nothing is written; without the public half it is
    /// minted (a first boot), and the public half published.
    #[test]
    fn an_absent_key_beside_its_public_half_is_not_minted() {
        let (dir, key_path, _) = fresh_paths();
        let first = AgentSigningKey::load_or_bootstrap(&key_path).expect("first boot");
        let public = verifying_key_path(&key_path);
        let published = fs::read(&public).unwrap();
        fs::remove_file(&key_path).unwrap();
        let err = AgentSigningKey::load_or_bootstrap(&key_path).expect_err("not minted");
        let msg = format!("{err:#}");
        assert!(msg.contains("refusing to mint"), "{msg}");
        assert!(!key_path.exists(), "a key was minted");
        assert_eq!(
            fs::read(&public).unwrap(),
            published,
            "the public half rewritten"
        );
        // an empty file at the public half's name counts the same
        fs::remove_file(&public).unwrap();
        fs::write(&public, "").unwrap();
        assert!(AgentSigningKey::load_or_bootstrap(&key_path).is_err());
        assert!(!key_path.exists());
        // both gone: a first boot again, a new key
        fs::remove_file(&public).unwrap();
        let again = AgentSigningKey::load_or_bootstrap(&key_path).expect("minted");
        assert_ne!(again.verifying_key(), first.verifying_key());
        assert_eq!(read_verifying_key(&public).unwrap(), again.verifying_key());
        drop(dir);
    }

    /// The review of #468, R4 (the ratchet): no code mints the agent's key
    /// but the start's one load. In every source of the workspace's crates,
    /// their tests left out (`tests/`, `tests.rs`, `*_tests.rs`, a
    /// `#[cfg(test)] mod` and what follows it, comments): `mint_first(` is
    /// named twice, both here — its definition and [`KeyStore`]'s one call —;
    /// a [`crate::boot::checks::FirstInstall`] is built only by the check
    /// that decides (and its test door); the key's writers are called from
    /// here alone; and the tests' minting door, `load_or_bootstrap`, is
    /// compiled into test builds only (a release build that called it would
    /// not compile).
    #[test]
    fn only_the_starts_one_load_mints_a_key() {
        let root = Path::new(env!("NN_REPO_ROOT"));
        let mut files = Vec::new();
        let mut dirs: Vec<PathBuf> = [
            "agent/src",
            "cli",
            "common/src",
            "crates",
            "scan/src",
            "watchdog/src",
            "xtask/src",
            "fuzz",
        ]
        .iter()
        .map(|d| root.join(d))
        .collect();
        while let Some(d) = dirs.pop() {
            let Ok(entries) = fs::read_dir(&d) else {
                continue;
            };
            for e in entries.flatten() {
                let p = e.path();
                let name = e.file_name().to_string_lossy().into_owned();
                if p.is_dir() {
                    if name != "tests" && name != "target" {
                        dirs.push(p);
                    }
                } else if name.ends_with(".rs")
                    && name != "tests.rs"
                    && !name.ends_with("_tests.rs")
                {
                    files.push(p);
                }
            }
        }
        assert!(files.len() > 300, "only {} sources found", files.len());
        // the files a `#[cfg(test)] mod name;` brings in are tests too
        let mut test_only: Vec<PathBuf> = Vec::new();
        for f in &files {
            let text = fs::read_to_string(f).unwrap();
            let dir = f.parent().unwrap();
            let stem = f.file_stem().unwrap().to_string_lossy();
            let here = if stem == "mod" || stem == "lib" || stem == "main" {
                dir.to_path_buf()
            } else {
                dir.join(&*stem)
            };
            for decl in text.split("#[cfg(test)]\n").skip(1) {
                let decl = decl
                    .trim_start_matches("pub(crate) ")
                    .trim_start_matches("pub ");
                if let Some(name) = decl.strip_prefix("mod ").and_then(|r| r.split_once(';')) {
                    if !name.0.contains(char::is_whitespace) {
                        test_only.push(here.join(format!("{}.rs", name.0)));
                        test_only.push(here.join(name.0).join("mod.rs"));
                    }
                }
            }
        }
        let mut found: Vec<(String, &str)> = Vec::new();
        for f in files.iter().filter(|f| !test_only.contains(f)) {
            let text = fs::read_to_string(f).unwrap();
            let code = text
                .find("\n#[cfg(test)]\nmod ")
                .map_or(text.as_str(), |end| &text[..end]);
            let rel = f.strip_prefix(root).unwrap().display().to_string();
            for line in code.lines().map(str::trim_start) {
                if line.starts_with("//") {
                    continue;
                }
                for needle in [
                    "mint_first(",
                    "FirstInstall(FirstInstall {",
                    "mint_signing_key(",
                    "persist_signing_key_exclusively(",
                    "AgentSigningKey::load_or_bootstrap(",
                ] {
                    if line.contains(needle) {
                        found.push((rel.clone(), needle));
                    }
                }
            }
        }
        found.sort();
        let keys = "crates/nn-linux/src/keys/mod.rs".to_string();
        let checks = "crates/nn-linux/src/boot/checks.rs".to_string();
        assert_eq!(
            found,
            vec![
                (checks.clone(), "FirstInstall(FirstInstall {"),
                (checks, "FirstInstall(FirstInstall {"),
                (keys.clone(), "AgentSigningKey::load_or_bootstrap("),
                (keys.clone(), "mint_first("),
                (keys.clone(), "mint_first("),
                (keys.clone(), "mint_signing_key("),
                (keys.clone(), "mint_signing_key("),
                (keys.clone(), "persist_signing_key_exclusively("),
                (keys, "persist_signing_key_exclusively("),
            ],
            "a caller that mints the agent's key (or builds the decision that lets it) other \
             than the start's one load"
        );
        let here = include_str!(concat!(
            env!("NN_REPO_ROOT"),
            "/crates/nn-linux/src/keys/mod.rs"
        ));
        let here = &here[..here.find("\n#[cfg(test)]\nmod tests {").unwrap()];
        assert!(here.contains(
            "    #[cfg(any(test, feature = \"test-util\"))]\n    pub fn load_or_bootstrap(path: &Path)"
        ));
        assert_eq!(here.matches("pub fn load_or_bootstrap(").count(), 1);
        // its one other caller here is the tests' door of the start's key
        let door = here
            .find("AgentSigningKey::load_or_bootstrap(path)?")
            .expect("the door");
        assert!(
            here[..door]
                .rfind("#[cfg(any(test, feature = \"test-util\"))]\n    pub fn loaded_for_tests(")
                .is_some_and(|at| !here[at..door].contains("\n    }\n"))
        );
        // the one call of the mint is the start's key's
        let boot_key = &here[here.find("impl KeyStore {").unwrap()..];
        assert!(boot_key.contains("AgentSigningKey::mint_first(first)"));
    }

    /// R11b (lab PR 262, review #466 F4): what sits at the key's name and is
    /// not a key is an error that says what it is — never an empty key, a
    /// wait on a FIFO, or a quote of the content: empty (what a bind mount
    /// of `/dev/null` reads), `/dev/null` itself (through a link here, as a
    /// mount would show it), a FIFO, a directory, a key with one character
    /// wrong.
    #[test]
    fn what_is_not_a_key_is_an_error_without_its_content() {
        let (dir, key_path, _) = fresh_paths();
        let err = |p: &Path| {
            let p = p.to_path_buf();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(
                    AgentSigningKey::load_or_bootstrap(&p)
                        .map(drop)
                        .map_err(|e| format!("{e:#}")),
                );
            });
            rx.recv_timeout(std::time::Duration::from_secs(5))
                .expect("blocked for 5 s")
                .expect_err("not a key")
        };
        fs::write(&key_path, "").unwrap();
        assert!(err(&key_path).contains("0 hex chars"), "{}", err(&key_path));
        let null = dir.path().join("null.key");
        std::os::unix::fs::symlink("/dev/null", &null).unwrap();
        assert!(err(&null).contains("a device"), "{}", err(&null));
        let fifo = dir.path().join("fifo.key");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(err(&fifo).contains("a FIFO"), "{}", err(&fifo));
        let d = dir.path().join("dir.key");
        fs::create_dir(&d).unwrap();
        assert!(err(&d).contains("a directory"), "{}", err(&d));
        let secret = format!("{}#{}\n", "ab".repeat(16), "cd".repeat(15) + "e");
        let wrong = dir.path().join("wrong.key");
        fs::write(&wrong, &secret).unwrap();
        let e = err(&wrong);
        assert!(e.contains("not valid hex (character 32)"), "{e}");
        assert!(!e.contains('#') && !e.contains(&"ab".repeat(16)), "{e}");
        // none of them was replaced by a fresh key
        assert_eq!(fs::read_to_string(&key_path).unwrap(), "");
        assert_eq!(fs::read_to_string(&wrong).unwrap(), secret);
    }
}
