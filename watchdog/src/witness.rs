//! Lot 374: the watchdog as the agent's witness.
//!
//! When the agent dies and a process takes its role, the record must not be
//! the successor's own: a successor running injected code writes what it
//! likes. The watchdog, the surviving role, signs it in a chain of its own
//! ([`nn_proto::witness`]): the vacancy and its cause, as systemd or the
//! wait on the agent reports it, then the successor — its pid, its parent,
//! its cgroup, whether it is its unit's restart, and what its environment
//! and executable mappings show (`antitamper_bpf::start_check`).
//!
//! The key is the watchdog's for its life: made from the kernel's random
//! bytes at its start, kept in its memory (the process is not dumpable and
//! its `ptrace` is refused), its public half in a sealed memory file of its
//! own that the agent certifies. The chain is in the agent's state
//! directory, which the deny hooks keep from every process outside the
//! family. Each row is also a journal line.

use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use nn_proto::witness::{
    CHAIN_FILE, CHAIN_MAX_BYTES, Judged, KEY_MEMFD_NAME, KIND_CHAIN_CUT, KIND_CHAIN_FULL,
    KIND_CHAIN_TORN, KIND_OPENED, ROW_VERSION, Row, WitnessKey, judge_chain, key_record, line_hash,
};
use tracing::{error, info, warn};

/// The chain is moved aside (`witness.chain.1`) and a new one opened past
/// this size; the new one's first row names the old one's head.
pub const ROTATE_BYTES: u64 = CHAIN_MAX_BYTES / 2;

/// The review of #669 (P3-2): the room a chain whose rotation is refused
/// keeps, below what is read ([`CHAIN_MAX_BYTES`]), for its last row
/// ([`KIND_CHAIN_FULL`]): a row that would take it ends the chain's growth
/// instead. Every row is bounded by its bytes against what is read, not by
/// a slack smaller than a row (1500 characters of up to 6 bytes each).
const FULL_ROW_ROOM: u64 = 1024;

/// Lot 2.5: the rows kept while a cut chain cannot be set
/// aside, at most (the later ones are the journal's only).
const MAX_PENDING: usize = 256;

/// Lot 2.5: the cut chains kept aside at most (each cut
/// is also a signed row of the new chain); the oldest beyond are removed,
/// said in the cut's row.
pub const MAX_CUT_FILES: usize = 16;

/// The cut chains beside `chain` (`witness.chain.cut.*`), oldest first.
fn cut_files_beside(chain: &Path) -> Vec<PathBuf> {
    let Some(dir) = chain.parent() else {
        return Vec::new();
    };
    let prefix = format!("{CHAIN_FILE}.cut.");
    let mut found: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
                .filter_map(|e| {
                    let m = std::fs::symlink_metadata(e.path()).ok()?;
                    m.is_file()
                        .then(|| (m.modified().unwrap_or(std::time::UNIX_EPOCH), e.path()))
                })
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    found.into_iter().map(|(_, p)| p).collect()
}

/// Remove the oldest cut chains beside `chain` past `keep`; their names.
fn prune_cut_files(chain: &Path, keep: usize) -> Vec<String> {
    let files = cut_files_beside(chain);
    let excess = files.len().saturating_sub(keep);
    files
        .into_iter()
        .take(excess)
        .filter(|p| std::fs::remove_file(p).is_ok())
        .map(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
        .collect()
}

/// The watchdog's witness: its key, its chain and where it is in it.
pub struct Witness {
    key: WitnessKey,
    path: PathBuf,
    seq: u64,
    prev: String,
    /// The re-check of #582 (N6): the chain's length after this life's last
    /// whole row (where a torn append is cut back to).
    len: u64,
    /// The re-check of #582 (N6): the text of an append that failed, and
    /// why — its partial row, if one was left, is this watchdog's own.
    tried: Option<(String, String)>,
    /// The re-check of #582 (N6): rows not written when they were due (a
    /// chain cut's, with the disk full), written before the next one.
    pending: Vec<(String, String)>,
    /// The re-check of #582 (N5): why the chain this life writes is not
    /// registered as the watchdog role's alone, said once in a row.
    unprotected: Option<String>,
    tgid: u32,
    /// The review of #582 (F2 c): the pin root each chain this life opens
    /// is registered under (the watchdog role's alone), once known.
    bpffs_root: Option<PathBuf>,
    /// Lot 2.5: this chain's rotation was refused (said
    /// once, in the next row: [`Witness::said`]).
    rotation_refused: bool,
    /// Lot 2.5: what the next row says once (a refused rotation).
    said: Option<String>,
    /// The review of #669 (P3-2): this chain's last row
    /// ([`KIND_CHAIN_FULL`]) written; no other until a new chain.
    full: bool,
    /// Lot 2.5: a cut chain that could not be set aside:
    /// no row is appended to it; the rows wait (bounded) until it can be.
    unsettled: bool,
    /// How a cut chain is renamed aside (`std::fs::rename`; the tests refuse
    /// it).
    rename: fn(&Path, &Path) -> std::io::Result<()>,
    /// The tests: the copy aside fails too.
    #[cfg(test)]
    copy_fails: bool,
    /// The sealed memory file with the key's public half, held for the
    /// watchdog's life (the agent reads it from this descriptor table).
    _published: Option<OwnedFd>,
}

/// 32 bytes from the kernel's random source (`getrandom(2)`, blocking
/// until it is seeded).
fn seed() -> Result<[u8; 32]> {
    let mut b = [0u8; 32];
    let mut got = 0usize;
    while got < b.len() {
        // SAFETY: writes at most the rest of `b`, which we own.
        let n = unsafe { libc::getrandom(b[got..].as_mut_ptr().cast(), b.len() - got, 0) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow!("getrandom: {e}"));
        }
        got += n as usize;
    }
    Ok(b)
}

/// The key's public half in a sealed memory file ([`KEY_MEMFD_NAME`]):
/// written once, then sealed against any write, resize or new seal.
fn publish(record: &str) -> Result<OwnedFd> {
    use std::io::Write;
    let name = std::ffi::CString::new(KEY_MEMFD_NAME).expect("no NUL");
    // SAFETY: a NUL-terminated name; the flags are memfd_create's.
    let fd =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(anyhow!("memfd_create: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: a new descriptor this call alone owns.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut f = std::fs::File::from(owned);
    f.write_all(record.as_bytes())
        .context("writing the key record")?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // SAFETY: fcntl on a descriptor we hold.
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } < 0 {
        return Err(anyhow!(
            "sealing the key record: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(OwnedFd::from(f))
}

/// Where an existing chain at `path` ends: `(next seq, its last line's
/// hash)`, or why it cannot be continued.
fn chain_end(text: &str) -> std::result::Result<(u64, String), String> {
    let mut end = (0u64, String::new());
    for j in judge_chain(text) {
        match j {
            Judged::Valid { row, hash } => end = (row.seq + 1, hash),
            Judged::Broken { line, why } => return Err(format!("line {line}: {why}")),
        }
    }
    Ok(end)
}

impl Witness {
    /// The witness of this watchdog (`tgid`) in `dir`: a new key, published,
    /// and the chain continued (or moved aside and opened anew when it is
    /// broken or full) with a [`KIND_OPENED`] row. `Err` when no row can be
    /// written there: the caller records that for the agent to sign.
    pub fn open(dir: &Path, tgid: u32) -> Result<Witness> {
        Self::open_noting(dir, tgid, "")
    }

    /// [`Witness::open`], `note` added to its first row (the review of #582,
    /// F2 d: the host the watchdog's later judgements compare with, signed
    /// before any vacancy it sees).
    pub fn open_noting(dir: &Path, tgid: u32, note: &str) -> Result<Witness> {
        let key = WitnessKey::from_seed(seed()?);
        // this process's own start (`tgid` is this process)
        let start = antitamper_bpf::start_check::own_start_ticks().unwrap_or(0);
        let published = match publish(&key_record(tgid, start, &key.public_hex())) {
            Ok(fd) => Some(fd),
            Err(e) => {
                warn!(target: "watchdog.witness", error = %e, "the witness key is not published: the agent cannot certify it");
                None
            }
        };
        let path = dir.join(CHAIN_FILE);
        let mut notes = Vec::new();
        let mut len = 0u64;
        let (seq, prev) = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (0, String::new()),
            Err(e) => return Err(anyhow!("{}: {e}", path.display())),
            Ok(m) if !m.is_file() => {
                return Err(anyhow!("{} is not a regular file", path.display()));
            }
            Ok(m) => {
                let text = antitamper_bpf::kernel_roots::read(&path, CHAIN_MAX_BYTES)
                    .map(|b| String::from_utf8_lossy(&b).into_owned());
                let end = match &text {
                    Ok(t) => chain_end(t),
                    Err(e) => Err(format!("unreadable: {e}")),
                };
                match end {
                    Ok((seq, prev)) if m.len() < ROTATE_BYTES => {
                        if seq > 0 {
                            notes.push(format!(
                                "continues row {} ({})",
                                seq - 1,
                                prev.get(..16).unwrap_or("")
                            ));
                        }
                        len = text.as_ref().map_or(m.len(), |t| t.len() as u64);
                        (seq, prev)
                    }
                    other => {
                        let aside = dir.join(format!("{CHAIN_FILE}.1"));
                        std::fs::rename(&path, &aside)
                            .with_context(|| format!("moving {} aside", path.display()))?;
                        match other {
                            Ok((seq, prev)) => notes.push(format!(
                                "the previous chain, full, ends at row {} ({}), kept as {}",
                                seq.saturating_sub(1),
                                prev.get(..16).unwrap_or(""),
                                aside.display()
                            )),
                            Err(why) => notes.push(format!(
                                "the previous chain is broken ({why}), kept as {}",
                                aside.display()
                            )),
                        }
                        (0, String::new())
                    }
                }
            }
        };
        let mut w = Witness {
            key,
            path,
            seq,
            prev,
            len,
            tried: None,
            pending: Vec::new(),
            unprotected: None,
            tgid,
            bpffs_root: None,
            rotation_refused: false,
            said: None,
            full: false,
            unsettled: false,
            rename: |from, to| std::fs::rename(from, to),
            #[cfg(test)]
            copy_fails: false,
            _published: published,
        };
        let mut detail = if notes.is_empty() {
            "a new chain".to_string()
        } else {
            notes.join("; ")
        };
        if !note.is_empty() {
            detail.push_str("; ");
            detail.push_str(note);
        }
        w.record(
            KIND_OPENED,
            &format!("watchdog {tgid} (start {start}) opened its witness: {detail}"),
        )?;
        Ok(w)
    }

    /// The key's public half (hex).
    pub fn key_hex(&self) -> String {
        self.key.public_hex()
    }

    /// The review of #582 (F2 c): the chain this life writes registered as
    /// the watchdog role's alone under `bpffs_root` (`ROLE_WRITE_INODES`:
    /// the agent and every other caller refused its write), now and for
    /// each chain opened after a cut. The re-check of #582 (N5): a failure
    /// is returned (the caller records it for the agent to sign) and said in
    /// the next row this life writes — the chain is then the family's, as
    /// before.
    pub fn protect_with(&mut self, bpffs_root: &Path) -> std::result::Result<(), String> {
        self.bpffs_root = Some(bpffs_root.to_path_buf());
        self.protect()
    }

    fn protect(&mut self) -> std::result::Result<(), String> {
        let Some(root) = &self.bpffs_root else {
            return Ok(());
        };
        match antitamper_bpf::protect_for_role(root, &self.path, antitamper_bpf::WATCHDOG_EXE_ROLE)
        {
            Ok(k) => {
                info!(target: "watchdog.witness", dev = k.dev, ino = k.ino, "witness chain registered as the watchdog role's alone");
                Ok(())
            }
            Err(e) => {
                let e = format!("{e:#}");
                warn!(target: "watchdog.witness", error = %e, "the witness chain is NOT registered as the watchdog role's alone");
                self.unprotected = Some(e.clone());
                Err(e)
            }
        }
    }

    /// The re-check of #582 (N6): what this watchdog's own failed append
    /// left at the chain's end. The bytes past its last whole row are the
    /// start of the text it tried to write: a partial row is cut back to
    /// that row (`Torn`, said in a row); the whole row (a write that went
    /// through, its sync failed) is taken as written (`Whole`). Anything
    /// else past that row is not this watchdog's (a cut,
    /// [`Witness::check_head`]).
    fn repair_torn(&mut self) -> Tail {
        let Some((text, why)) = self.tried.clone() else {
            return Tail::Clean;
        };
        let Ok(b) = antitamper_bpf::kernel_roots::read(&self.path, CHAIN_MAX_BYTES + 4096) else {
            return Tail::Foreign;
        };
        let Some(tail) = b.get(self.len as usize..) else {
            return Tail::Foreign;
        };
        let tail = tail.strip_prefix(b"\n").unwrap_or(tail);
        if tail.is_empty() {
            self.tried = None;
            return Tail::Clean;
        }
        if tail == text.as_bytes() {
            self.prev = line_hash(text.trim_end_matches('\n'));
            self.seq += 1;
            self.len = b.len() as u64;
            self.full = false;
            self.tried = None;
            return Tail::Whole;
        }
        if !text.as_bytes().starts_with(tail) {
            return Tail::Foreign;
        }
        let cut = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
            .and_then(|f| f.set_len(self.len));
        match cut {
            Ok(()) => {
                let what = format!(
                    "an append of watchdog {} failed part-way ({why}): its partial row ({} bytes) \
                     removed, the chain ends at row {} ({}) again",
                    self.tgid,
                    b.len() as u64 - self.len,
                    self.seq.saturating_sub(1),
                    self.prev.get(..16).unwrap_or("")
                );
                warn!(target: "watchdog.witness", what = %what, "witness chain torn and repaired");
                self.tried = None;
                self.pending.push((KIND_CHAIN_TORN.to_string(), what));
                Tail::Torn
            }
            Err(e) => {
                warn!(target: "watchdog.witness", error = %e, "the torn witness row could not be removed yet");
                Tail::Foreign
            }
        }
    }

    /// The review of #582 (F2 c): what the chain's file shows of its end
    /// when it no longer ends at this life's last row (`None`: it does).
    fn cut_since_last_row(&self) -> Option<String> {
        if self.seq == 0 {
            return None;
        }
        let text = match antitamper_bpf::kernel_roots::read(&self.path, CHAIN_MAX_BYTES) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Some("the file is gone".to_string());
            }
            Err(e) => return Some(format!("the file cannot be read: {e}")),
        };
        match chain_end(&text) {
            Ok((seq, prev)) if seq == self.seq && prev == self.prev => None,
            Ok((0, _)) => Some("the file holds no row".to_string()),
            Ok((seq, prev)) => Some(format!(
                "the file ends at row {} ({})",
                seq - 1,
                prev.get(..16).unwrap_or("")
            )),
            Err(why) => Some(format!("the file is broken ({why})")),
        }
    }

    /// The review of #582 (F2 c): the chain checked against this life's last
    /// row (the watchdog's memory, which nothing else writes); a chain cut,
    /// changed or replaced since is set aside and a new chain begins with a
    /// signed [`KIND_CHAIN_CUT`] row saying what was expected and found.
    /// `true` when it was.
    pub fn check_head(&mut self) -> bool {
        // the re-check of #582 (N6): this watchdog's own torn append, cut
        // back and said so — torn, not cut
        self.repair_torn();
        let Some(found) = self.cut_since_last_row() else {
            return false;
        };
        let expected = format!(
            "row {} ({})",
            self.seq - 1,
            self.prev.get(..16).unwrap_or("")
        );
        // the re-check of #582 (N6): a name of its own for each cut, so a
        // later cut never replaces an earlier one's evidence
        let aside = aside_name(&self.path, &format!("cut.{}", crate::unix_now()));
        // lot 2.5: a refused rename no longer leaves the
        // new chain's row 0 appended to the old file (a broken chain, cut
        // again every check): copied aside and emptied in place instead;
        // and the cut files are bounded
        let moved = match self.set_aside(&aside, &self.rename) {
            Ok(m) => m,
            Err(why) => {
                // neither: the chain is left as found, no row appended to
                // it; this cut is said once the chain can be set aside
                error!(target: "watchdog.witness", why = %why, "the cut chain could not be set aside");
                self.unsettled = true;
                return false;
            }
        };
        self.unsettled = false;
        let pruned = prune_cut_files(&self.path, MAX_CUT_FILES);
        let moved = if pruned.is_empty() {
            moved
        } else {
            format!(
                "{moved}; the oldest cut files removed (at most {MAX_CUT_FILES} kept): {}",
                pruned.join(", ")
            )
        };
        error!(
            target: "watchdog.witness",
            expected = %expected,
            found = %found,
            "the witness chain no longer ends at this watchdog's last row: a new chain begins"
        );
        self.seq = 0;
        self.prev = String::new();
        self.len = 0;
        self.full = false;
        self.tried = None;
        let detail = format!(
            "the chain watchdog {} writes no longer ended at its last row, {expected}: {found}; \
             {moved}; a new chain begins here",
            self.tgid
        );
        // the re-check of #582 (N6): a cut row not written now (a full
        // disk) is written before the next row, never lost
        self.pending.insert(0, (KIND_CHAIN_CUT.to_string(), detail));
        // not written now: kept, and written before the next row
        let _ = self.flush_pending();
        let _ = self.protect();
        true
    }

    /// Lot 2.5: the chain file moved aside as `aside` —
    /// renamed (`rename`), or, when the rename is refused, copied there
    /// (never through a link) and emptied in place (the inode the deny
    /// hooks protect stays). `Err` when neither can be done: the chain is
    /// left as it is.
    fn set_aside(
        &self,
        aside: &Path,
        rename: &dyn Fn(&Path, &Path) -> std::io::Result<()>,
    ) -> std::result::Result<String, String> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let refused = match rename(&self.path, aside) {
            Ok(()) => return Ok(format!("set aside as {}", aside.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok("nothing to set aside".to_string());
            }
            Err(e) => e,
        };
        #[cfg(test)]
        if self.copy_fails {
            return Err(format!(
                "its rename was refused ({refused}) and its copy failed (test)"
            ));
        }
        let copied =
            antitamper_bpf::kernel_roots::read(&self.path, CHAIN_MAX_BYTES).and_then(|body| {
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(aside)?;
                f.write_all(&body)?;
                f.sync_all()?;
                std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&self.path)
                    .map(|_| ())
            });
        match copied {
            Ok(()) => Ok(format!(
                "copied aside as {} and emptied in place (its rename was refused: {refused})",
                aside.display()
            )),
            Err(e) => Err(format!(
                "its rename was refused ({refused}) and its copy failed ({e})"
            )),
        }
    }

    /// The rows due and not written yet, in order; stops at the first that
    /// fails (kept for the next).
    fn flush_pending(&mut self) -> Result<()> {
        while let Some((kind, detail)) = self.pending.first().cloned() {
            self.append(&kind, &detail)?;
            self.pending.remove(0);
        }
        Ok(())
    }

    /// The re-check of #582 (N6): the chain moved aside within this life once
    /// it passes [`ROTATE_BYTES`] (as `open` does), so it never grows past
    /// what the agent and this watchdog read ([`CHAIN_MAX_BYTES`]): a new
    /// chain begins with a [`KIND_OPENED`] row naming the old one's last
    /// row, the old one kept as `witness.chain.1` (the agent continues its
    /// import there).
    fn rotate_if_full(&mut self) -> Result<()> {
        if self.len < ROTATE_BYTES || self.seq == 0 {
            return Ok(());
        }
        let aside = aside_name(&self.path, "1");
        let _ = std::fs::remove_file(&aside);
        // lot 2.5: an empty directory planted at the name
        // is no rotation's
        let _ = std::fs::remove_dir(&aside);
        if let Err(e) = std::fs::rename(&self.path, &aside) {
            // lot 2.5: a rotation refused (its name made a
            // directory, say) no longer fails every later row of this life:
            // the chain grows on, still within what is read ([`Self::append`]
            // bounds each row, the review of #669, P3-2), and the row says
            // why once
            if !self.rotation_refused {
                self.said = Some(format!(
                    "(this chain's rotation to {} was refused: {e}; it grows past its rotation \
                     size until it can rotate)",
                    aside.display()
                ));
            }
            self.rotation_refused = true;
            return Ok(());
        }
        self.rotation_refused = false;
        let detail = format!(
            "watchdog {} rotated its witness within its life: the previous chain, full, ends at \
             row {} ({}), kept as {}",
            self.tgid,
            self.seq - 1,
            self.prev.get(..16).unwrap_or(""),
            aside.display()
        );
        self.seq = 0;
        self.prev = String::new();
        self.len = 0;
        self.full = false;
        self.tried = None;
        self.append(KIND_OPENED, &detail)?;
        let _ = self.protect();
        Ok(())
    }

    /// One signed row of `kind` with `detail`, appended and logged — the
    /// chain checked first ([`Witness::check_head`]), rotated when full,
    /// the rows due before it written first.
    pub fn record(&mut self, kind: &str, detail: &str) -> Result<()> {
        self.check_head();
        if self.unsettled {
            // lot 2.5: kept for when the cut chain can be
            // set aside, never appended to it
            if self.pending.len() < MAX_PENDING {
                self.pending.push((kind.to_string(), detail.to_string()));
            }
            return Err(anyhow!(
                "the cut chain {} cannot be set aside: the row is kept for when it can",
                self.path.display()
            ));
        }
        self.rotate_if_full()?;
        self.flush_pending()?;
        let detail = match self.said.take() {
            Some(s) => format!("{detail}; {s}"),
            None => detail.to_string(),
        };
        let detail = detail.as_str();
        match self.unprotected.take() {
            Some(why) => self.append(
                kind,
                &format!(
                    "{detail}; (this chain is not registered as the watchdog role's alone: {why})"
                ),
            ),
            None => self.append(kind, detail),
        }
    }

    fn append(&mut self, kind: &str, detail: &str) -> Result<()> {
        let row = self.key.sign(Row {
            v: ROW_VERSION,
            seq: self.seq,
            prev: self.prev.clone(),
            at: crate::unix_now(),
            tgid: self.tgid,
            key: String::new(),
            kind: kind.to_string(),
            detail: detail.chars().take(1500).collect(),
            sig: String::new(),
        });
        let line = serde_json::to_string(&row).context("serialising the witness row")?;
        let text = format!("{line}\n");
        // the review of #669 (P3-2): never past what is read — a row that
        // would take the room kept for the chain's last row ends its growth
        // with that row (signed once); later ones are refused, the journal's
        // only, until a new chain
        let room = CHAIN_MAX_BYTES.saturating_sub(self.len);
        let keep = if kind == KIND_CHAIN_FULL {
            0
        } else {
            FULL_ROW_ROOM
        };
        if self.full || text.len() as u64 + keep > room {
            if !self.full && kind != KIND_CHAIN_FULL {
                let last = format!(
                    "watchdog {} witness chain {} is full ({} bytes, its rotation refused): the \
                     rows after this one are its journal's only until it rotates; the first \
                     refused: {kind}",
                    self.tgid,
                    self.path.display(),
                    self.len
                );
                self.append(KIND_CHAIN_FULL, &last)?;
                self.full = true;
            }
            return Err(anyhow!(
                "the witness chain {} is full ({} of {CHAIN_MAX_BYTES} bytes): the {kind} row is \
                 not written",
                self.path.display(),
                self.len
            ));
        }
        if let Err(e) = crate::append_line(&self.path, &text) {
            // the re-check of #582 (N6): what a partial write left is this
            // watchdog's own — cut back now, or at the next check
            self.tried = Some((text, e.to_string()));
            if self.repair_torn() == Tail::Whole {
                info!(target: "watchdog.witness", row = %line, "witness row signed (its sync failed, the row is whole)");
                return Ok(());
            }
            return Err(e).with_context(|| format!("appending to {}", self.path.display()));
        }
        info!(target: "watchdog.witness", row = %line, "witness row signed");
        self.prev = line_hash(&line);
        self.seq += 1;
        self.len += text.len() as u64;
        self.tried = None;
        Ok(())
    }

    /// [`Witness::record`], its failure an ERROR (and `false`): the row is
    /// then only the journal's.
    pub fn record_or_log(&mut self, kind: &str, detail: &str) -> bool {
        match self.record(kind, detail) {
            Ok(()) => true,
            Err(e) => {
                error!(
                    target: "watchdog.witness",
                    error = format!("{e:#}"),
                    kind,
                    detail,
                    "witness row NOT written"
                );
                false
            }
        }
    }
}

/// The re-check of #582 (N6): what the bytes past the last whole row of a
/// life are ([`Witness::repair_torn`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tail {
    /// Nothing past it, or no failed append to judge.
    Clean,
    /// The row a failed append tried to write, whole: written.
    Whole,
    /// Its partial row, removed.
    Torn,
    /// Not this watchdog's own (or not removable yet).
    Foreign,
}

/// The re-check of #582 (N6): `path` with `.{suffix}` added, and `.{n}`
/// after it when that name is taken (a cut never replaces another's
/// evidence; a rotation's `.1` is removed by its caller first).
fn aside_name(path: &Path, suffix: &str) -> PathBuf {
    let base = path.with_file_name(format!("{CHAIN_FILE}.{suffix}"));
    if suffix == "1" || std::fs::symlink_metadata(&base).is_err() {
        return base;
    }
    (2..1000)
        .map(|n| path.with_file_name(format!("{CHAIN_FILE}.{suffix}.{n}")))
        .find(|p| std::fs::symlink_metadata(p).is_err())
        .unwrap_or(base)
}

/// Why the agent exited, from `systemctl show`'s `Result=`, `ExecMainCode=`
/// and `ExecMainStatus=` (`None` when it says nothing yet).
pub fn cause_from_show(show: &str) -> Option<String> {
    let get = |k: &str| {
        show.lines()
            .find_map(|l| l.trim().strip_prefix(k).and_then(|v| v.strip_prefix('=')))
    };
    let result = get("Result")?;
    let code = get("ExecMainCode").unwrap_or("");
    let status = get("ExecMainStatus").unwrap_or("");
    let how = match code {
        "1" => format!("exit status {status}"),
        "2" => format!("signal {status}"),
        "3" => format!("signal {status}, core dumped"),
        _ => format!("exit code {code}, status {status}"),
    };
    // re-check 7 of #582 (the mini-hunt of G2): systemd's `oom-kill` is the
    // unit's — an OOM kill of any of its processes (a worker, the first
    // pick) or systemd-oomd's — not a fact of the main process
    Some(match result {
        "oom-kill" => format!(
            "the OOM killer in its unit (systemd Result=oom-kill, of the agent or of another \
             process of the unit, such as a worker; {how})"
        ),
        r => format!("{how} (systemd Result={r})"),
    })
}

/// The lab round 5 of #582: the `memory.events` of the slice both units run
/// in (`Slice=northnarrow.slice`). Its counters are hierarchical, so they
/// count the units' processes too. They outlive the agent's cgroup, which
/// systemd removes once the unit is dead.
pub const UNITS_SLICE_EVENTS: &str = "/sys/fs/cgroup/northnarrow.slice/memory.events";

/// The `oom_kill` count of a cgroup v2 `memory.events` body: the processes
/// the kernel's OOM killer (any of them: the host's, a cgroup's, a manual
/// one) killed in that cgroup and below it.
pub fn oom_kills_of(body: &str) -> Option<u64> {
    body.lines()
        .find_map(|l| l.trim().strip_prefix("oom_kill "))
        .and_then(|v| v.trim().parse().ok())
}

/// [`oom_kills_of`] of the units' slice now. Returns `None` when it cannot
/// be read: a cgroup v1 host, or no slice.
pub fn units_oom_kills() -> Option<u64> {
    antitamper_bpf::kernel_roots::read_text(UNITS_SLICE_EVENTS)
        .ok()
        .and_then(|b| oom_kills_of(&b))
}

/// The lab round 5 of #582: the vacancy's `cause` with the units' slice's
/// OOM kill count noted. It applies when the agent died of SIGKILL — the
/// wait's `signal 9`, or systemd's `Result=signal` one (under
/// `OOMPolicy=continue` systemd records an OOM kill of the main process
/// so) — and the slice's `oom_kill` count rose during its life: `before`
/// read at its registration, `after` now. Re-check 7 of #582 (G2): that
/// count is the slice's, hierarchical — the workers (the OOM killer's
/// first pick) and the watchdog's own children count in it — so it never
/// says the agent was the OOM killer's victim: a `cgroup.kill` of the
/// agent after a worker's OOM kill raises it too. The row says the cause
/// is not known and notes the count. systemd's own SIGKILL
/// (`Result=timeout`, `watchdog`) and every other cause are returned as
/// they are.
pub fn with_slice_oom_count(cause: &str, before: Option<u64>, after: Option<u64>) -> String {
    let sigkill = cause == "signal 9" || cause == "signal 9 (systemd Result=signal)";
    match (before, after) {
        (Some(b), Some(a)) if sigkill && a > b => format!(
            "{cause}, cause not known: an OOM kill was counted in northnarrow.slice during its \
             life (oom_kill from {b} to {a}), of the agent or of another process of the units, \
             such as a worker"
        ),
        _ => cause.to_string(),
    }
}

/// How long [`unit_exit_cause`] waits for systemd to have recorded the
/// agent's exit (the watchdog's pidfd can see it first).
pub const EXIT_CAUSE_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// What `systemctl show` says of the agent `pid`'s exit: `Some` once its
/// unit recorded that process's exit (`ExecMainPID=` is `pid`,
/// `ExecMainCode=` set) and left the active states — the cause
/// ([`cause_from_show`]) — or once its unit has started another process
/// since (then the cause is not known); `None` while neither holds yet.
pub fn exit_from_show(show: &str, pid: u32) -> Option<String> {
    let get = |k: &str| {
        show.lines()
            .find_map(|l| l.trim().strip_prefix(k).and_then(|v| v.strip_prefix('=')))
    };
    let main: u32 = get("ExecMainPID").and_then(|v| v.parse().ok()).unwrap_or(0);
    if main != 0 && main != pid {
        return Some(format!(
            "not known (systemd started another process of the unit since, pid {main})"
        ));
    }
    let code = get("ExecMainCode").unwrap_or("0");
    let settled = matches!(get("ActiveState"), Some("failed" | "inactive"));
    if main != pid || code == "0" || !settled {
        return None;
    }
    cause_from_show(show)
}

/// Why the agent `pid` of unit `unit` ended, as systemd recorded it
/// ([`exit_from_show`]), asked until it did or [`EXIT_CAUSE_WAIT`]
/// passed. Blocking: call off the runtime.
pub fn unit_exit_cause(unit: &str, pid: u32) -> Option<String> {
    let systemctl = crate::find_systemctl()?;
    let deadline = std::time::Instant::now() + EXIT_CAUSE_WAIT;
    loop {
        let out = std::process::Command::new(&systemctl)
            .arg("show")
            .arg("--property=ActiveState,ExecMainPID,Result,ExecMainCode,ExecMainStatus")
            .arg(unit)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        if let Some(c) = exit_from_show(&text, pid) {
            return Some(c);
        }
        if std::time::Instant::now() >= deadline {
            return Some(format!(
                "not known (systemd had not recorded the exit of pid {pid} within {} s)",
                EXIT_CAUSE_WAIT.as_secs()
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// The vacancy row's kind: the role released by a shutdown the admin
/// quorum signed, or inside a signed trusted-installer window (the review of
/// #582, F4: the operator's documented restart and stop — a note, as the
/// successor's NN-L-BPF-002 is Low inside one), vacated otherwise. The
/// re-check of #582 (N8): inside a window only a clean stop (`clean`,
/// [`clean_stop`]) is the operator's — an OOM kill or a crash during an
/// upgrade's window stays a vacancy (High).
pub fn vacancy_kind(
    verdict: &crate::ShutdownVerdict,
    in_window: bool,
    clean: bool,
) -> &'static str {
    match verdict {
        crate::ShutdownVerdict::Authorised(_) => nn_proto::witness::KIND_RELEASED,
        _ if in_window && clean => nn_proto::witness::KIND_RELEASED_IN_WINDOW,
        _ => nn_proto::witness::KIND_VACATED,
    }
}

/// Lot 2.5: what a row of `kind` ends with — for a
/// release ([`nn_proto::witness::KIND_RELEASED`]) the boot it is signed in
/// (`; this boot <boot_id>`), for the agent's "this boot's release"; for
/// any other kind, or the boot id not read, nothing.
pub fn release_boot(kind: &str) -> String {
    if kind != nn_proto::witness::KIND_RELEASED {
        return String::new();
    }
    match this_boot_id() {
        Ok(id) => format!("; {}", nn_proto::witness::boot_note(&id)),
        // no boot named: the agent judges the release by its time, as before
        Err(_) => String::new(),
    }
}

/// The kernel's id of this boot.
fn this_boot_id() -> std::io::Result<String> {
    Ok(
        antitamper_bpf::kernel_roots::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .to_string(),
    )
}

/// The re-check of #582 (N8): the exit `cause` ([`cause_from_show`],
/// [`cause_from_wait`]) is a clean stop — exit status 0 (the agent's
/// answer to `SIGTERM`) or the `SIGTERM` itself — or (re-check 7 of #582,
/// G1) the stop cut at its deadline ([`stop_cut`]). It counts only inside
/// a signed window ([`vacancy_kind`], [`found_vacant`]): outside one every
/// exit is the vacancy.
pub fn clean_stop(cause: &str) -> bool {
    stop_cut(cause)
        || ["exit status 0", "signal 15"]
            .iter()
            .any(|c| cause == *c || cause.starts_with(&format!("{c} ")))
}

/// Re-check 7 of #582 (G1): the exit `cause` is the agent's stop cut at
/// its deadline — exit status 75, lot 288's `stop_deadline` (the agent
/// signs it). It is the agent's own exit after its event loop ended, as
/// exit status 0 is: on a loaded host the operator's stop or restart in a
/// window can overrun its 2 s (the workers' stop alone waits up to 2 s).
pub fn stop_cut(cause: &str) -> bool {
    cause == STOP_CUT || cause.starts_with(&format!("{STOP_CUT} "))
}

/// Lot 288's exit of a stop cut at its deadline (sysexits' `EX_TEMPFAIL`),
/// as [`cause_from_show`] and [`cause_from_wait`] write it.
pub const STOP_CUT: &str = "exit status 75";

/// The re-check of #582 (the mini-hunt of N8): systemd's record of unit
/// `unit`'s last exit ([`cause_from_show`]); `None` when it has none (or
/// systemd cannot be asked). Blocking.
pub fn unit_last_exit(unit: &str) -> Option<String> {
    let systemctl = crate::find_systemctl()?;
    let out = std::process::Command::new(systemctl)
        .arg("show")
        .arg("--property=Result,ExecMainCode,ExecMainStatus")
        .arg(unit)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    cause_from_show(&String::from_utf8_lossy(&out.stdout))
}

/// The review of #582 (F4, the mini-hunt): the row of the agent's role
/// found vacated at this watchdog's start — `role_found_vacant` (High),
/// or a note (`role_released_in_window`) when the kernel marked its
/// holder's last exit inside a signed trusted-installer window (`marks`,
/// `ROLE_MARKS`' agent word; `None` unread: not known to be a window's) —
/// and (the re-check of #582, the mini-hunt of N8) a clean stop (`clean`,
/// [`clean_stop`] of systemd's record of the exit).
pub fn found_vacant(marks: Option<u32>, clean: bool) -> (&'static str, &'static str) {
    if clean && marks.is_some_and(|m| m & antitamper_bpf::ROLE_MARK_IN_WINDOW != 0) {
        (
            nn_proto::witness::KIND_RELEASED_IN_WINDOW,
            "the agent's role was found vacated at this watchdog's start: its holder's last \
             exit was inside a signed trusted-installer window (the operator's stop)",
        )
    } else {
        (
            nn_proto::witness::KIND_FOUND_VACANT,
            "the agent's role was found vacated at this watchdog's start: its holder exited \
             with no watchdog to see it",
        )
    }
}

/// The successor row's kind: the agent's unit's clean restart, or not
/// (`given`: [`successor_detail`]'s verdict) — and (the re-check of #582,
/// N4) a given one whose libraries' identity is not all confirmed
/// (`confirmed`: `Findings::confirmed`) is
/// [`nn_proto::witness::KIND_SUCCESSOR_UNCONFIRMED`] (High, still given).
pub fn successor_kind(given: bool, confirmed: bool) -> &'static str {
    match (given, confirmed) {
        (true, true) => nn_proto::witness::KIND_SUCCEEDED,
        (true, false) => nn_proto::witness::KIND_SUCCESSOR_UNCONFIRMED,
        (false, _) => nn_proto::witness::KIND_SUCCESSOR_FOREIGN,
    }
}

/// The review of #669 (P2-2): the row of the agent that ends a hold. A hold
/// keeps the role armed whatever held it (an operator's
/// `systemctl start` ends a hold, and a deny there would block the host's
/// own maintenance), so the respawn gate does not bind while it holds:
/// while the gate still refuses the host (`refused`: the hold's own
/// refusal, or its last retry's) a start outside a signed window takes the
/// role unjudged — signed as the role taken by a start the watchdog did not
/// make (High), naming the refusal. Otherwise the successor's own row
/// ([`successor_kind`]; `judged`: given, confirmed).
pub fn hold_successor_row(
    refused: Option<&str>,
    in_window: bool,
    judged: (bool, bool),
    detail: &str,
) -> (&'static str, String) {
    match refused {
        Some(why) if !in_window => (
            nn_proto::witness::KIND_UNMADE_START,
            format!(
                "the agent's role taken while the watchdog held, its respawn gate refusing the \
                 host ({why}), outside a signed trusted-installer window: a start the watchdog \
                 did not judge; {detail}"
            ),
        ),
        _ => (successor_kind(judged.0, judged.1), detail.to_string()),
    }
}

/// The vacancy row's detail: the agent `pid` gone, `cause` (the wait's or
/// systemd's), and what its shutdown marker said — an authorised stop is
/// one too, and says so.
pub fn vacancy_detail(
    pid: u32,
    cause: &str,
    verdict: &crate::ShutdownVerdict,
    in_window: bool,
) -> String {
    let clean = clean_stop(cause);
    let marker = match verdict {
        crate::ShutdownVerdict::Absent => "no shutdown marker".to_string(),
        crate::ShutdownVerdict::Authorised(h) => match h.stand_down {
            None => "a shutdown the admin quorum signed: no successor follows".to_string(),
            // lot 2.5: the window's stand-down, by its verb
            Some(sd) if h.keeps_watching() => format!(
                "the window's signed stand-down of the agent alone (`{}`, the window's generation \
                 {}): the watchdog keeps watching, the role armed for the start the window makes, \
                 and starts the agent again itself if none has come back by {} (unix) at the \
                 latest",
                sd.verb.as_str(),
                sd.generation,
                h.signed_until
            ),
            Some(sd) => format!(
                "the window's signed stand-down of both roles (`{}`, the window's generation {}): \
                 no successor follows",
                sd.verb.as_str(),
                sd.generation
            ),
        },
        crate::ShutdownVerdict::Refused(_) => {
            "a shutdown marker refused (not signed by the admin quorum for this agent)".to_string()
        }
    };
    let window = match (in_window, clean) {
        (true, true) if stop_cut(cause) => {
            "; inside a signed trusted-installer window (the operator's restart or stop, cut at \
             its deadline: the agent's stop_deadline)"
        }
        (true, true) => {
            "; inside a signed trusted-installer window (the operator's restart or stop)"
        }
        (true, false) => {
            "; inside a signed trusted-installer window, but not a clean stop (exit status 0, \
             SIGTERM, or exit status 75, the stop cut at its deadline): not taken as the \
             operator's"
        }
        (false, _) => "",
    };
    format!("the agent (pid {pid}) exited, its role vacated: {cause}; {marker}{window}")
}

/// Why the agent exited, from the wait on the exec backend's child
/// (`si_code`: `CLD_EXITED`, `CLD_KILLED`, `CLD_DUMPED`).
pub fn cause_from_wait(si_code: i32, code: i32) -> String {
    match si_code {
        libc::CLD_EXITED => format!("exit status {code}"),
        libc::CLD_KILLED => format!("signal {code}"),
        libc::CLD_DUMPED => format!("signal {code}, core dumped"),
        other => format!("si_code {other}, status {code}"),
    }
}

/// The successor's record: where it was started and what it shows, and
/// whether it is the restart of the agent's unit with nothing foreign
/// (the watchdog re-registers only that one). The review of #582 (F3): a
/// successor that is not is observed, never refused here — it holds the
/// role the kernel gave it, and the record says so.
pub fn successor_detail(
    old: u32,
    new: u32,
    id: &antitamper_bpf::start_check::Identity,
    found: &antitamper_bpf::start_check::Findings,
) -> (bool, String) {
    let in_unit = id.in_unit(antitamper_bpf::start_check::AGENT_UNIT);
    let ok = in_unit && found.clean();
    let verdict = match (in_unit, found.clean()) {
        (true, true) => "its unit's restart, nothing foreign in it",
        (false, _) => "NOT its unit's restart (not PID 1's child in the agent's own cgroup)",
        (true, false) => "its unit's restart, with something foreign in it",
    };
    let taken = if ok {
        ""
    } else {
        " — it holds the role the kernel gave it; the watchdog does not re-register it"
    };
    // old 0: found at this watchdog's start (the vacancy, if any, is the
    // kernel's mark, its holder not known here)
    let role = if old == 0 {
        "the agent's role".to_string()
    } else {
        format!("the agent's role, vacated by pid {old},")
    };
    (
        ok,
        format!(
            "{role} taken by pid {new}: {verdict}{taken}; {}; {}",
            id.describe(),
            found.describe()
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signed stop of both roles, as before lot 2.5's stand-downs.
    fn authorised() -> crate::ShutdownVerdict {
        crate::ShutdownVerdict::Authorised(crate::Honoured {
            stand_down: None,
            signed_until: 0,
        })
    }
    use antitamper_bpf::start_check::{Findings, Foreign, Identity};

    fn show(state: &str, main: u32, result: &str, code: u8, status: i32) -> String {
        format!(
            "ActiveState={state}\nExecMainPID={main}\nResult={result}\nExecMainCode={code}\nExecMainStatus={status}\n"
        )
    }

    #[test]
    fn the_cause_names_the_oom_killer_a_signal_or_an_exit() {
        let c = cause_from_show(&show("failed", 7, "oom-kill", 2, 9)).unwrap();
        assert!(
            c.starts_with("the OOM killer") && c.contains("signal 9"),
            "{c}"
        );
        assert_eq!(
            cause_from_show(&show("failed", 7, "signal", 2, 11)).unwrap(),
            "signal 11 (systemd Result=signal)"
        );
        assert_eq!(
            cause_from_show(&show("failed", 7, "exit-code", 1, 78)).unwrap(),
            "exit status 78 (systemd Result=exit-code)"
        );
        assert_eq!(cause_from_show("ActiveState=active\n"), None);
        assert_eq!(cause_from_wait(libc::CLD_KILLED, 9), "signal 9");
        assert_eq!(cause_from_wait(libc::CLD_EXITED, 0), "exit status 0");
        assert_eq!(
            cause_from_wait(libc::CLD_DUMPED, 6),
            "signal 6, core dumped"
        );
    }

    /// Lot 374: systemd's record is the dead agent's only once it names
    /// that process and the unit left the active states; a record of
    /// another process is never given as its cause.
    #[test]
    fn the_exit_is_read_only_from_systemd_s_record_of_that_process() {
        // not recorded yet: the unit still active, or the exit not seen
        assert_eq!(exit_from_show(&show("active", 7, "success", 0, 0), 7), None);
        assert_eq!(
            exit_from_show(&show("deactivating", 7, "signal", 2, 9), 7),
            None
        );
        assert_eq!(exit_from_show(&show("failed", 7, "success", 0, 0), 7), None);
        assert_eq!(exit_from_show(&show("failed", 0, "success", 0, 0), 7), None);
        // recorded
        let c = exit_from_show(&show("failed", 7, "oom-kill", 2, 9), 7).unwrap();
        assert!(c.starts_with("the OOM killer"), "{c}");
        let c = exit_from_show(&show("inactive", 7, "success", 1, 0), 7).unwrap();
        assert_eq!(c, "exit status 0 (systemd Result=success)");
        // another process of the unit since: its status is not the cause
        let c = exit_from_show(&show("active", 8, "success", 0, 0), 7).unwrap();
        assert!(c.starts_with("not known") && c.contains("pid 8"), "{c}");
        let c = exit_from_show(&show("failed", 8, "signal", 2, 9), 7).unwrap();
        assert!(!c.contains("signal 9"), "{c}");
    }

    /// The lab round 5 of #582: under `OOMPolicy=continue` systemd records
    /// the agent's OOM kill as its exit, `signal 9` (measured on systemd 249
    /// and 259: `Result=signal`, `ExecMainCode=2`, `ExecMainStatus=9`). The
    /// vacancy notes the units' slice's OOM kill count when it rose during
    /// the agent's life; never for another cause, nor without the count.
    /// Re-check 7 of #582 (G2): the note no longer names the OOM killer as
    /// the agent's ([`with_slice_oom_count`]; the count is the slice's).
    #[test]
    fn an_oom_kill_recorded_as_signal_9_notes_the_slice_s_count() {
        let recorded = exit_from_show(&show("failed", 7, "signal", 2, 9), 7).unwrap();
        assert_eq!(recorded, "signal 9 (systemd Result=signal)");
        let c = with_slice_oom_count(&recorded, Some(3), Some(4));
        assert!(
            c.starts_with("signal 9 (systemd Result=signal), cause not known: an OOM kill was")
                && c.contains("from 3 to 4")
                && !c.contains("OOM killer"),
            "{c}"
        );
        // the exec backend's wait
        assert!(with_slice_oom_count("signal 9", Some(0), Some(1)).contains("cause not known"));
        // no kill counted during its life, or a count not read: as recorded
        for (b, a) in [
            (Some(4), Some(4)),
            (None, Some(4)),
            (Some(3), None),
            (Some(5), Some(4)),
        ] {
            assert_eq!(
                with_slice_oom_count(&recorded, b, a),
                recorded,
                "{b:?} {a:?}"
            );
        }
        // another cause is never the OOM killer's, whatever the count
        for cause in [
            "signal 15 (systemd Result=signal)",
            "signal 6, core dumped",
            "signal 90",
            "exit status 9 (systemd Result=exit-code)",
            "not known (systemd had not recorded the exit of pid 7 within 3 s)",
        ] {
            assert_eq!(with_slice_oom_count(cause, Some(0), Some(1)), cause);
        }
        // the clean-stop rule is not changed by the naming
        assert!(!clean_stop(&c));
        assert_eq!(
            oom_kills_of("low 0\nhigh 0\nmax 2\noom 2\noom_kill 1\noom_group_kill 0\n"),
            Some(1)
        );
        assert_eq!(oom_kills_of("oom_group_kill 3\n"), None);
        assert_eq!(oom_kills_of(""), None);
    }

    #[test]
    fn the_vacancy_names_the_agent_its_cause_and_the_marker() {
        let d = vacancy_detail(
            41,
            "signal 9 (systemd Result=signal)",
            &crate::ShutdownVerdict::Absent,
            false,
        );
        assert_eq!(
            d,
            "the agent (pid 41) exited, its role vacated: signal 9 (systemd Result=signal); no shutdown marker"
        );
        let d = vacancy_detail(41, "exit status 0", &authorised(), false);
        assert!(
            d.ends_with("a shutdown the admin quorum signed: no successor follows"),
            "{d}"
        );
        let d = vacancy_detail(
            41,
            "exit status 0",
            &crate::ShutdownVerdict::Refused("x".into()),
            false,
        );
        assert!(d.contains("a shutdown marker refused"), "{d}");
        // only a signed shutdown releases the role; a refused marker vacates it
        use nn_proto::witness::{
            KIND_RELEASED, KIND_SUCCEEDED, KIND_SUCCESSOR_FOREIGN, KIND_VACATED,
        };
        assert_eq!(vacancy_kind(&authorised(), false, true), KIND_RELEASED);
        assert_eq!(
            vacancy_kind(&crate::ShutdownVerdict::Absent, false, true),
            KIND_VACATED
        );
        assert_eq!(
            vacancy_kind(&crate::ShutdownVerdict::Refused("x".into()), false, true),
            KIND_VACATED
        );
        assert_eq!(successor_kind(true, true), KIND_SUCCEEDED);
        assert_eq!(successor_kind(false, true), KIND_SUCCESSOR_FOREIGN);
    }

    /// The review of #582 (F4, the mini-hunt): a watchdog start that finds
    /// the agent's role vacated by the operator's stop inside a signed
    /// window (the maintenance stop, the watchdog started first) writes a
    /// note; any other vacancy, or marks not read, stays `role_found_vacant`.
    #[test]
    fn a_role_found_vacated_by_a_window_s_stop_is_a_note() {
        use antitamper_bpf::{ROLE_MARK_IN_WINDOW as W, ROLE_MARK_VACATED as M};
        use nn_proto::witness::{KIND_FOUND_VACANT, KIND_RELEASED_IN_WINDOW};
        assert_eq!(found_vacant(Some(M | W), true).0, KIND_RELEASED_IN_WINDOW);
        for m in [Some(M), Some(0), None] {
            assert_eq!(found_vacant(m, true).0, KIND_FOUND_VACANT, "{m:?}");
        }
        // the re-check of #582 (the mini-hunt of N8): an OOM kill or a crash
        // inside a window is not the operator's stop
        assert_eq!(found_vacant(Some(M | W), false).0, KIND_FOUND_VACANT);
    }

    /// The review of #582 (F4 a): the guide's restart — a window granted,
    /// the agent stopped, the watchdog starting it again — is the
    /// operator's: its vacancy is `role_released_in_window` (a note), never
    /// the High `role_vacated`; a signed shutdown stays `role_released`.
    /// Lot 2.5: the stand-down is signed in the vacancy row — its verb,
    /// the window's generation, and for an upgrade the end of the span the
    /// grant signed and that the watchdog keeps watching; a released role
    /// (a note) in both cases.
    #[test]
    fn the_vacancy_row_signs_the_window_s_stand_down() {
        use nn_proto::shutdown_marker::{StandDown, StandDownVerb};
        let verdict = |verb| {
            crate::ShutdownVerdict::Authorised(crate::Honoured {
                stand_down: Some(StandDown {
                    verb,
                    generation: 12,
                }),
                signed_until: 1_800_000_300,
            })
        };
        let up = vacancy_detail(
            4242,
            "exit status 0",
            &verdict(StandDownVerb::Upgrade),
            true,
        );
        assert!(
            up.contains("stand-down of the agent alone (`upgrade`, the window's generation 12)"),
            "{up}"
        );
        assert!(
            up.contains("keeps watching") && up.contains("1800000300"),
            "{up}"
        );
        let stop = vacancy_detail(4242, "exit status 0", &verdict(StandDownVerb::Stop), true);
        assert!(stop.contains("stand-down of both roles (`stop`, the window's generation 12): no successor follows"), "{stop}");
        assert!(!stop.contains("keeps watching"), "{stop}");
        for v in [StandDownVerb::Upgrade, StandDownVerb::Stop] {
            assert_eq!(
                vacancy_kind(&verdict(v), true, true),
                nn_proto::witness::KIND_RELEASED
            );
            assert_eq!(
                vacancy_kind(&verdict(v), false, false),
                nn_proto::witness::KIND_RELEASED
            );
        }
        let plain = vacancy_detail(1, "exit status 0", &authorised(), false);
        assert!(
            plain.contains("a shutdown the admin quorum signed: no successor follows"),
            "{plain}"
        );
    }

    #[test]
    fn a_vacancy_inside_a_signed_window_is_released_not_vacated() {
        use nn_proto::witness::{KIND_RELEASED, KIND_RELEASED_IN_WINDOW, KIND_VACATED};
        assert_eq!(
            vacancy_kind(&crate::ShutdownVerdict::Absent, true, true),
            KIND_RELEASED_IN_WINDOW
        );
        assert_eq!(
            vacancy_kind(&crate::ShutdownVerdict::Refused("x".into()), true, true),
            KIND_RELEASED_IN_WINDOW
        );
        assert_eq!(vacancy_kind(&authorised(), true, true), KIND_RELEASED);
        assert_ne!(
            vacancy_kind(&crate::ShutdownVerdict::Absent, true, true),
            KIND_VACATED
        );
        let d = vacancy_detail(41, "exit status 0", &crate::ShutdownVerdict::Absent, true);
        assert!(
            d.ends_with(
                "inside a signed trusted-installer window (the operator's restart or stop)"
            ),
            "{d}"
        );
    }

    /// The re-check of #582 (N8): inside a window only a clean stop — exit
    /// status 0 (the agent's answer to SIGTERM) or the SIGTERM itself — is
    /// the operator's; an OOM kill, a crash or a SIGKILL during an upgrade's
    /// window stays the High vacancy, and its row says it was inside one
    /// without claiming the operator.
    #[test]
    fn inside_a_window_only_a_clean_stop_is_the_operator_s() {
        use nn_proto::witness::{KIND_RELEASED_IN_WINDOW, KIND_VACATED};
        for c in [
            "exit status 0",
            "exit status 0 (systemd Result=success)",
            "signal 15",
            "signal 15 (systemd Result=signal)",
        ] {
            assert!(clean_stop(c), "{c}");
        }
        for c in [
            "the OOM killer (systemd Result=oom-kill; signal 9)",
            "signal 9 (systemd Result=signal)",
            "signal 11, core dumped (systemd Result=core-dump)",
            "exit status 1 (systemd Result=exit-code)",
            "exit status 01",
            "signal 150",
            "not known (systemd reported none)",
        ] {
            assert!(!clean_stop(c), "{c}");
            assert_eq!(
                vacancy_kind(&crate::ShutdownVerdict::Absent, true, clean_stop(c)),
                KIND_VACATED,
                "{c}"
            );
            let d = vacancy_detail(41, c, &crate::ShutdownVerdict::Absent, true);
            assert!(
                d.contains("not taken as the operator's") && !d.contains("(the operator's restart"),
                "{d}"
            );
        }
        assert_eq!(
            vacancy_kind(&crate::ShutdownVerdict::Absent, true, true),
            KIND_RELEASED_IN_WINDOW
        );
        assert_eq!(
            vacancy_kind(&crate::ShutdownVerdict::Absent, false, true),
            KIND_VACATED
        );
    }

    /// Re-check 7 of #582 (G1): the operator's stop inside a signed window
    /// whose stop is cut at its deadline (lot 288: exit status 75, the
    /// agent signs `stop_deadline`) is the operator's stop — a note, whose
    /// row names the cut. Outside a window nothing changes: still the High
    /// vacancy, its row as before. Only exit status 75 itself.
    #[test]
    fn a_stop_cut_at_its_deadline_inside_a_window_is_the_operator_s() {
        use antitamper_bpf::{ROLE_MARK_IN_WINDOW as W, ROLE_MARK_VACATED as M};
        use nn_proto::witness::{
            KIND_FOUND_VACANT, KIND_RELEASED, KIND_RELEASED_IN_WINDOW, KIND_VACATED,
        };
        let absent = crate::ShutdownVerdict::Absent;
        for c in [
            "exit status 75 (systemd Result=exit-code)",
            "exit status 75",
        ] {
            assert!(clean_stop(c), "{c}");
            assert_eq!(
                vacancy_kind(&absent, true, clean_stop(c)),
                KIND_RELEASED_IN_WINDOW,
                "{c}"
            );
            let d = vacancy_detail(41, c, &absent, true);
            assert!(
                d.contains("the operator's restart or stop, cut at its deadline")
                    && d.contains("stop_deadline")
                    && !d.contains("not taken as the operator's"),
                "{d}"
            );
            // outside a window: the High vacancy, its row as before
            assert_eq!(vacancy_kind(&absent, false, clean_stop(c)), KIND_VACATED);
            assert_eq!(
                vacancy_detail(41, c, &absent, false),
                format!("the agent (pid 41) exited, its role vacated: {c}; no shutdown marker")
            );
            assert_eq!(
                vacancy_kind(&authorised(), true, clean_stop(c)),
                KIND_RELEASED
            );
            // found at the watchdog's start: the kernel's window mark decides
            assert_eq!(
                found_vacant(Some(M | W), clean_stop(c)).0,
                KIND_RELEASED_IN_WINDOW
            );
            assert_eq!(found_vacant(Some(M), clean_stop(c)).0, KIND_FOUND_VACANT);
        }
        // the clean stops are still named as such, not as a cut
        let d = vacancy_detail(41, "exit status 0", &absent, true);
        assert!(!d.contains("cut at its deadline"), "{d}");
        // no other status near it
        for c in [
            "exit status 7",
            "exit status 750",
            "exit status 075",
            "exit status 76 (systemd Result=exit-code)",
            "signal 75",
            "exit code 75, status 0",
        ] {
            assert!(!clean_stop(c), "{c}");
            assert_eq!(vacancy_kind(&absent, true, clean_stop(c)), KIND_VACATED);
        }
    }

    /// Re-check 7 of #582 (G2): the slice's `oom_kill` count also counts
    /// the workers (the OOM killer's first pick) and the watchdog's own
    /// children, so a SIGKILL of the agent after a worker's OOM kill (a
    /// `cgroup.kill`) is not the OOM killer's. The vacancy keeps the cause
    /// as recorded, says its sender is not known and notes the count —
    /// never naming the OOM killer as the agent's. Only the wait's
    /// `signal 9` and systemd's `Result=signal` one: systemd's own SIGKILL
    /// (`Result=timeout`, `watchdog`) is left as recorded.
    #[test]
    fn a_slice_oom_count_never_names_the_oom_killer_as_the_agent_s() {
        let recorded = exit_from_show(&show("failed", 7, "signal", 2, 9), 7).unwrap();
        for cause in [recorded.as_str(), "signal 9"] {
            let c = with_slice_oom_count(cause, Some(3), Some(4));
            assert!(
                c.starts_with(&format!(
                    "{cause}, cause not known: an OOM kill was counted"
                )) && c.contains("northnarrow.slice")
                    && c.contains("from 3 to 4")
                    && c.contains("such as a worker"),
                "{c}"
            );
            assert!(!c.contains("OOM killer"), "{c}");
            assert!(!clean_stop(&c));
        }
        // the mini-hunt: systemd's `oom-kill` is the unit's, said so
        let u = exit_from_show(&show("failed", 7, "oom-kill", 2, 9), 7).unwrap();
        assert!(
            u.contains("of the agent or of another process of the unit, such as a worker")
                && u.ends_with("; signal 9)"),
            "{u}"
        );
        assert_eq!(with_slice_oom_count(&u, Some(0), Some(1)), u);
        for cause in [
            "signal 9 (systemd Result=timeout)",
            "signal 9 (systemd Result=watchdog)",
            "signal 9 (systemd Result=core-dump)",
            "signal 9, core dumped",
        ] {
            assert_eq!(with_slice_oom_count(cause, Some(0), Some(1)), cause);
        }
    }

    /// The re-check of #582 (N4): a given successor whose libraries'
    /// identity is not all confirmed is its own High kind — never foreign
    /// on that alone, and still given.
    #[test]
    fn a_successor_with_an_unconfirmed_library_is_given_and_high() {
        use nn_proto::witness::{
            KIND_SUCCEEDED, KIND_SUCCESSOR_FOREIGN, KIND_SUCCESSOR_UNCONFIRMED,
        };
        assert_eq!(successor_kind(true, true), KIND_SUCCEEDED);
        assert_eq!(successor_kind(true, false), KIND_SUCCESSOR_UNCONFIRMED);
        assert_eq!(successor_kind(false, false), KIND_SUCCESSOR_FOREIGN);
        let unit = Identity {
            ppid: Some(1),
            cgroup: Some("/northnarrow.slice/northnarrow-agent.service".into()),
        };
        let found = Findings {
            replaced: vec!["/usr/lib/x86_64-linux-gnu/libc.so.6".into()],
            ..Findings::default()
        };
        let (given, d) = successor_detail(10, 11, &unit, &found);
        assert!(given, "{d}");
        assert!(d.contains("identity not confirmed"), "{d}");
    }

    fn chain_text(dir: &Path) -> String {
        std::fs::read_to_string(dir.join(CHAIN_FILE)).unwrap()
    }

    /// Lot 374 (the witness record when the agent dies): the watchdog's
    /// own rows — the vacancy, then its successor — signed by its key and
    /// linked, so the agent imports them as the watchdog's, whatever the
    /// successor writes or leaves out.
    #[test]
    fn the_witness_signs_the_vacancy_and_the_successor_in_one_chain() {
        use nn_proto::witness::{Imported, KIND_SUCCEEDED, KIND_VACATED, to_import};
        let dir = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let mut w = Witness::open(dir.path(), me).unwrap();
        w.record(
            KIND_VACATED,
            "the agent (pid 10) exited, its role vacated: signal 9",
        )
        .unwrap();
        w.record(
            KIND_SUCCEEDED,
            "the agent's role, vacated by pid 10, taken by pid 11",
        )
        .unwrap();
        let text = chain_text(dir.path());
        let mut imp = Imported::default();
        imp.certify(&w.key_hex());
        let t = to_import(&text, &imp);
        assert!(t.broken.is_none() && !t.position_lost, "{t:?}");
        let kinds: Vec<&str> = t.rows.iter().map(|(r, _, _)| r.kind.as_str()).collect();
        assert_eq!(kinds, [KIND_OPENED, KIND_VACATED, KIND_SUCCEEDED]);
        assert!(
            t.rows
                .iter()
                .all(|(r, _, ok)| *ok && r.tgid == me && r.key == w.key_hex())
        );
        assert!(t.rows[1].0.detail.contains("signal 9"));
        // another key's rows are the claim of a key no agent certified
        let other = Imported::default();
        assert!(to_import(&text, &other).rows.iter().all(|(_, _, ok)| !ok));
    }

    /// Lot 374: a watchdog's next life continues the chain with a key of
    /// its own (never the last one's: it was never on disk).
    #[test]
    fn a_new_life_continues_the_chain_with_a_new_key() {
        let dir = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let first = Witness::open(dir.path(), me).unwrap().key_hex();
        let mut second = Witness::open(dir.path(), me).unwrap();
        second.record(nn_proto::witness::KIND_VACATED, "d").unwrap();
        assert_ne!(first, second.key_hex());
        let j = judge_chain(&chain_text(dir.path()));
        assert_eq!(j.len(), 3, "{j:?}");
        let Judged::Valid { row, .. } = &j[1] else {
            panic!("{j:?}")
        };
        assert_eq!((row.seq, row.kind.as_str()), (1, KIND_OPENED));
        assert!(row.detail.contains("continues row 0"), "{}", row.detail);
        assert!(j.iter().all(|x| matches!(x, Judged::Valid { .. })));
    }

    /// Lot 374: a chain changed under the watchdog is not continued (its
    /// next row would vouch for it): kept aside, said in the new chain's
    /// first row.
    #[test]
    fn a_broken_chain_is_kept_aside_and_a_new_one_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let mut w = Witness::open(dir.path(), me).unwrap();
        w.record(nn_proto::witness::KIND_VACATED, "row 1").unwrap();
        let text = chain_text(dir.path()).replace("row 1", "row X");
        std::fs::write(dir.path().join(CHAIN_FILE), &text).unwrap();
        Witness::open(dir.path(), me).unwrap();
        let aside = dir.path().join(format!("{CHAIN_FILE}.1"));
        assert_eq!(std::fs::read_to_string(aside).unwrap(), text);
        let j = judge_chain(&chain_text(dir.path()));
        assert_eq!(j.len(), 1, "{j:?}");
        let Judged::Valid { row, .. } = &j[0] else {
            panic!("{j:?}")
        };
        assert_eq!(row.seq, 0);
        assert!(
            row.detail.contains("the previous chain is broken (line 2"),
            "{}",
            row.detail
        );
        // a chain that is not a file is not written over
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(CHAIN_FILE)).unwrap();
        assert!(Witness::open(dir.path(), me).is_err());
    }

    /// The review of #582 (F2 c): a tail cut of rows not yet imported, made
    /// while this watchdog lives, is detected — the chain no longer ends at
    /// the last row in the watchdog's memory: set aside, and a new chain
    /// begins with a signed `witness_chain_cut` row naming what it expected
    /// and found (the agent imports it High), before the next row. A chain
    /// left as written is never cut.
    #[test]
    fn a_tail_cut_while_the_watchdog_lives_is_detected_and_signed() {
        use nn_proto::witness::{Imported, KIND_SUCCEEDED, KIND_VACATED, to_import};
        let dir = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let mut w = Witness::open(dir.path(), me).unwrap();
        w.record(KIND_VACATED, "the vacancy").unwrap();
        w.record(KIND_SUCCEEDED, "the successor").unwrap();
        assert!(!w.check_head(), "a chain as written is not cut");
        let text = chain_text(dir.path());
        // the successor's row and the vacancy's cut: a valid prefix is left
        let prefix: String = text.lines().take(1).map(|l| format!("{l}\n")).collect();
        std::fs::write(dir.path().join(CHAIN_FILE), &prefix).unwrap();
        assert!(w.check_head(), "the cut is detected");
        let aside = cut_files(dir.path());
        assert_eq!(aside.len(), 1, "{aside:?}");
        assert_eq!(std::fs::read_to_string(&aside[0]).unwrap(), prefix);
        w.record(KIND_SUCCEEDED, "after").unwrap();
        let mut imp = Imported::default();
        imp.certify(&w.key_hex());
        let t = to_import(&chain_text(dir.path()), &imp);
        assert!(t.broken.is_none(), "{t:?}");
        let kinds: Vec<&str> = t.rows.iter().map(|(r, _, _)| r.kind.as_str()).collect();
        assert_eq!(kinds, [KIND_CHAIN_CUT, KIND_SUCCEEDED]);
        let cut = &t.rows[0].0.detail;
        assert!(
            cut.contains("no longer ended at its last row, row 2")
                && cut.contains("the file ends at row 0"),
            "{cut}"
        );
        // a row appended by another writer, the file emptied or removed, or
        // replaced by another valid chain of as many rows (only its last
        // row's hash tells it): the same, at the next row the watchdog signs
        for damage in ["append", "empty", "remove", "replace"] {
            let dir = tempfile::tempdir().unwrap();
            let mut w = Witness::open(dir.path(), me).unwrap();
            w.record(KIND_VACATED, "v").unwrap();
            let p = dir.path().join(CHAIN_FILE);
            match damage {
                "append" => {
                    let t = chain_text(dir.path()) + "{\"not\":\"a row\"}\n";
                    std::fs::write(&p, t).unwrap();
                }
                "empty" => std::fs::write(&p, "").unwrap(),
                "replace" => {
                    let other = tempfile::tempdir().unwrap();
                    let mut o = Witness::open(other.path(), me).unwrap();
                    o.record(KIND_VACATED, "v").unwrap();
                    std::fs::copy(other.path().join(CHAIN_FILE), &p).unwrap();
                }
                _ => std::fs::remove_file(&p).unwrap(),
            }
            w.record(KIND_SUCCEEDED, "s").unwrap();
            let j = judge_chain(&chain_text(dir.path()));
            let Judged::Valid { row, .. } = &j[0] else {
                panic!("{damage}: {j:?}")
            };
            assert_eq!(row.kind, KIND_CHAIN_CUT, "{damage}");
            assert_eq!(j.len(), 2, "{damage}: {j:?}");
        }
    }

    /// The chain files set aside by cuts (`witness.chain.cut.*`), sorted.
    fn cut_files(dir: &Path) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name().is_some_and(|n| {
                    n.to_string_lossy()
                        .starts_with(&format!("{CHAIN_FILE}.cut."))
                })
            })
            .collect();
        v.sort();
        v
    }

    /// The re-check of #582 (N6): an append of this watchdog's that failed
    /// part-way (a full disk, an I/O error) leaves the start of its own row
    /// past the chain's last whole row: cut back to that row and said in a
    /// `witness_chain_torn` row (a note) — never a `witness_chain_cut`. A
    /// row written whole whose sync failed is taken as written. Anything
    /// else past the last row is still a cut.
    #[test]
    fn a_torn_append_of_the_watchdog_s_own_is_repaired_and_said_torn() {
        use nn_proto::witness::{KIND_SUCCEEDED, KIND_VACATED};
        let dir = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let p = dir.path().join(CHAIN_FILE);
        let mut w = Witness::open(dir.path(), me).unwrap();
        w.record(KIND_VACATED, "the vacancy").unwrap();
        let good = chain_text(dir.path());
        // the row it tried, a third of it on disk
        let tried =
            "{\"v\":1,\"seq\":2,\"kind\":\"role_succeeded\",\"detail\":\"x\"}\n".to_string();
        std::fs::write(&p, format!("{good}{}", &tried[..tried.len() / 3])).unwrap();
        w.tried = Some((
            tried.clone(),
            "No space left on device (os error 28)".into(),
        ));
        assert!(!w.check_head(), "torn is not cut");
        assert_eq!(chain_text(dir.path()), good, "the partial row removed");
        w.record(KIND_SUCCEEDED, "the successor").unwrap();
        let j = judge_chain(&chain_text(dir.path()));
        let kinds: Vec<String> = j
            .iter()
            .map(|x| match x {
                Judged::Valid { row, .. } => row.kind.clone(),
                Judged::Broken { why, .. } => format!("broken: {why}"),
            })
            .collect();
        assert_eq!(
            kinds,
            [KIND_OPENED, KIND_VACATED, KIND_CHAIN_TORN, KIND_SUCCEEDED]
        );
        let Judged::Valid { row, .. } = &j[2] else {
            panic!("{j:?}")
        };
        assert!(
            row.detail.contains("failed part-way (No space left"),
            "{}",
            row.detail
        );
        assert!(cut_files(dir.path()).is_empty());
        // a whole row whose sync failed: written, the chain continues
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(CHAIN_FILE);
        let mut w = Witness::open(dir.path(), me).unwrap();
        let row = w.key.sign(Row {
            v: ROW_VERSION,
            seq: w.seq,
            prev: w.prev.clone(),
            at: 1,
            tgid: me,
            key: String::new(),
            kind: KIND_VACATED.to_string(),
            detail: "whole".into(),
            sig: String::new(),
        });
        let whole = format!("{}\n", serde_json::to_string(&row).unwrap());
        std::fs::write(&p, format!("{}{whole}", chain_text(dir.path()))).unwrap();
        w.tried = Some((whole, "EIO at sync".into()));
        assert!(!w.check_head());
        w.record(KIND_SUCCEEDED, "next").unwrap();
        let j = judge_chain(&chain_text(dir.path()));
        let kinds: Vec<&str> = j
            .iter()
            .map(|x| match x {
                Judged::Valid { row, .. } => row.kind.as_str(),
                Judged::Broken { .. } => "broken",
            })
            .collect();
        assert_eq!(
            kinds,
            [KIND_OPENED, KIND_VACATED, KIND_SUCCEEDED],
            "the whole row kept"
        );
        // what is past the last row and not the row it tried: a cut
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(CHAIN_FILE);
        let mut w = Witness::open(dir.path(), me).unwrap();
        w.record(KIND_VACATED, "v").unwrap();
        std::fs::write(&p, chain_text(dir.path()) + "{\"not\":").unwrap();
        w.tried = Some(("{\"v\":1,\"seq\":2}\n".into(), "EIO".into()));
        assert!(w.check_head(), "another's bytes are a cut");
    }

    /// The re-check of #582 (N6): the chain rotated within a life once it
    /// passes `ROTATE_BYTES` (never grown past what is read: no false cut at
    /// 1 MiB) — the old one kept as `witness.chain.1`, the new one opened
    /// with a row naming the old one's last row; and a second cut never
    /// replaces the first one's evidence.
    #[test]
    fn a_full_chain_rotates_within_a_life_and_cuts_keep_their_own_names() {
        use nn_proto::witness::{KIND_SUCCEEDED, KIND_VACATED};
        let dir = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let mut w = Witness::open(dir.path(), me).unwrap();
        w.record(KIND_VACATED, "before").unwrap();
        let before = chain_text(dir.path());
        w.len = ROTATE_BYTES;
        w.record(KIND_SUCCEEDED, "after").unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join(format!("{CHAIN_FILE}.1"))).unwrap(),
            before
        );
        let j = judge_chain(&chain_text(dir.path()));
        assert_eq!(j.len(), 2, "{j:?}");
        let Judged::Valid { row, .. } = &j[0] else {
            panic!("{j:?}")
        };
        assert_eq!((row.seq, row.kind.as_str()), (0, KIND_OPENED));
        assert!(
            row.detail.contains("rotated its witness within its life")
                && row.detail.contains("ends at row 1"),
            "{}",
            row.detail
        );
        assert!(!w.check_head(), "a rotation is not a cut");
        // two cuts, two files
        for _ in 0..2 {
            std::fs::write(dir.path().join(CHAIN_FILE), "").unwrap();
            assert!(w.check_head());
            w.record(KIND_SUCCEEDED, "s").unwrap();
        }
        assert_eq!(cut_files(dir.path()).len(), 2);
    }

    /// Lot 2.5: a rotation refused — its name made a
    /// directory that holds something — no longer fails every later row of
    /// the life: the row is written, the chain stays whole, and the row
    /// says why once; an empty directory planted there is removed and the
    /// rotation made.
    #[test]
    fn a_refused_rotation_does_not_silence_the_chain() {
        use nn_proto::witness::{KIND_SUCCEEDED, KIND_VACATED};
        let dir = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let mut w = Witness::open(dir.path(), me).unwrap();
        w.record(KIND_VACATED, "before").unwrap();
        let planted = dir.path().join(format!("{CHAIN_FILE}.1"));
        std::fs::create_dir(&planted).unwrap();
        std::fs::write(planted.join("x"), "x").unwrap();
        w.len = ROTATE_BYTES;
        w.record(KIND_SUCCEEDED, "after")
            .expect("the row is written");
        w.record(KIND_SUCCEEDED, "again").expect("and the next");
        let j = judge_chain(&chain_text(dir.path()));
        assert_eq!(j.len(), 4, "the chain grows on, whole: {j:?}");
        let rows: Vec<_> = j
            .iter()
            .map(|r| match r {
                Judged::Valid { row, .. } => row.detail.clone(),
                other => panic!("{other:?}"),
            })
            .collect();
        assert!(
            rows[2].contains("rotation to") && rows[2].contains("was refused"),
            "{}",
            rows[2]
        );
        assert!(!rows[3].contains("was refused"), "said once: {}", rows[3]);
        // past what is read, the rows fail as before
        w.len = CHAIN_MAX_BYTES;
        assert!(w.record(KIND_SUCCEEDED, "full").is_err());
        // an empty directory at the name: removed, and the rotation made
        let dir = tempfile::tempdir().unwrap();
        let mut w = Witness::open(dir.path(), me).unwrap();
        w.record(KIND_VACATED, "before").unwrap();
        std::fs::create_dir(dir.path().join(format!("{CHAIN_FILE}.1"))).unwrap();
        w.len = ROTATE_BYTES;
        w.record(KIND_SUCCEEDED, "after").unwrap();
        assert!(dir.path().join(format!("{CHAIN_FILE}.1")).is_file());
        assert_eq!(judge_chain(&chain_text(dir.path())).len(), 2);
    }

    /// Lot 2.5: a cut chain whose rename is refused is
    /// copied aside and emptied in place — the new chain is whole (its row
    /// 0 was appended to the old file, and cut again at every check); when
    /// neither can be done no row is appended to it, the rows wait and are
    /// written, after the cut's row, once it can be set aside.
    #[test]
    fn a_refused_set_aside_never_breaks_the_new_chain() {
        use nn_proto::witness::{KIND_SUCCEEDED, KIND_VACATED};
        let dir = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let mut w = Witness::open(dir.path(), me).unwrap();
        w.record(KIND_VACATED, "v").unwrap();
        let p = dir.path().join(CHAIN_FILE);
        let damaged = chain_text(dir.path()) + "{\"not\":\"a row\"}\n";
        std::fs::write(&p, &damaged).unwrap();
        let aside = dir.path().join("aside");
        let refused = |_: &Path, _: &Path| Err(std::io::Error::from_raw_os_error(libc::EXDEV));
        let m = w.set_aside(&aside, &refused).expect("copied");
        assert!(m.contains("copied aside") && m.contains("refused"), "{m}");
        assert_eq!(std::fs::read_to_string(&aside).unwrap(), damaged);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "", "emptied in place");
        // through the check: a whole new chain, no second cut
        std::fs::write(&p, &damaged).unwrap();
        assert!(w.check_head());
        w.record(KIND_SUCCEEDED, "s").unwrap();
        assert!(!w.check_head(), "the new chain is whole");
        let j = judge_chain(&chain_text(dir.path()));
        assert!(j.iter().all(|r| matches!(r, Judged::Valid { .. })), "{j:?}");
        // a copy that cannot be made either (its name taken): left as found
        std::fs::write(&aside, "taken").unwrap();
        assert!(w.set_aside(&aside, &refused).is_err());
        // neither: unsettled — the rows kept, nothing appended to the cut
        // chain, at every row until it can be set aside
        w.rename = |_, _| Err(std::io::Error::from_raw_os_error(libc::EXDEV));
        w.copy_fails = true;
        std::fs::write(&p, &damaged).unwrap();
        assert!(w.record(KIND_SUCCEEDED, "kept").is_err());
        assert!(w.record(KIND_SUCCEEDED, "kept too").is_err());
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            damaged,
            "nothing appended"
        );
        assert!(w.unsettled);
        // then it can: copied aside, the cut's row first, then the kept rows
        w.copy_fails = false;
        w.record(KIND_SUCCEEDED, "next").unwrap();
        assert!(!w.unsettled);
        let j = judge_chain(&chain_text(dir.path()));
        let rows: Vec<(String, String)> = j
            .iter()
            .map(|r| match r {
                Judged::Valid { row, .. } => (row.kind.clone(), row.detail.clone()),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(rows.len(), 4, "{rows:?}");
        assert_eq!(rows[0].0, KIND_CHAIN_CUT);
        assert_eq!(
            rows[1..].iter().map(|r| r.1.as_str()).collect::<Vec<_>>(),
            ["kept", "kept too", "next"]
        );
    }

    /// Lot 2.5: a release row names the boot it is
    /// signed in, as the agent reads it; no other row does.
    #[test]
    fn a_release_row_names_its_boot() {
        let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        let r = release_boot(nn_proto::witness::KIND_RELEASED);
        assert_eq!(nn_proto::witness::boot_named(&r), Some(id.trim()), "{r}");
        assert!(r.starts_with("; this boot "));
        for k in [
            nn_proto::witness::KIND_VACATED,
            nn_proto::witness::KIND_RELEASED_IN_WINDOW,
        ] {
            assert_eq!(release_boot(k), "");
        }
    }

    /// Lot 2.5: the cut chains kept aside are bounded —
    /// the oldest past [`MAX_CUT_FILES`] removed and named in the cut's row.
    #[test]
    fn the_cut_files_are_bounded() {
        use nn_proto::witness::KIND_SUCCEEDED;
        let dir = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let mut w = Witness::open(dir.path(), me).unwrap();
        for _ in 0..(MAX_CUT_FILES + 4) {
            std::fs::write(dir.path().join(CHAIN_FILE), "").unwrap();
            assert!(w.check_head());
            w.record(KIND_SUCCEEDED, "s").unwrap();
        }
        assert_eq!(cut_files(dir.path()).len(), MAX_CUT_FILES);
        let j = judge_chain(&chain_text(dir.path()));
        let Judged::Valid { row, .. } = &j[0] else {
            panic!("{j:?}")
        };
        assert_eq!(row.kind, KIND_CHAIN_CUT);
        assert!(
            row.detail.contains("the oldest cut files removed"),
            "{}",
            row.detail
        );
    }

    /// Lot 374: the key's public half is published in a sealed memory file
    /// of this process's, naming this process and its start — what the
    /// agent reads from the watchdog's descriptor table.
    #[test]
    fn the_key_is_published_in_a_sealed_memory_file_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let w = Witness::open(dir.path(), me).unwrap();
        let want = format!("/memfd:{KEY_MEMFD_NAME}");
        let mut found = 0;
        for e in std::fs::read_dir("/proc/self/fd").unwrap() {
            let p = e.unwrap().path();
            let Ok(link) = std::fs::read_link(&p) else {
                continue;
            };
            if !link.to_string_lossy().starts_with(&want) {
                continue;
            }
            let f = std::fs::File::open(&p).unwrap();
            let seals =
                unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&f), libc::F_GET_SEALS) };
            let need =
                libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
            if seals & need != need {
                continue; // another test's witness, not sealed yet
            }
            let body = std::fs::read_to_string(&p).unwrap();
            let (tgid, start, key) = nn_proto::witness::parse_key_record(&body).unwrap();
            if key == w.key_hex() {
                assert_eq!(tgid, me);
                assert_eq!(Some(start), antitamper_bpf::start_check::start_ticks(me));
                found += 1;
            }
        }
        assert_eq!(found, 1);
    }

    /// The re-check 3 of #582 (R2-1): the agent a watchdog's start finds is
    /// judged at every start, its role not always vacated this boot — the
    /// detail names the process, and a vacancy only when it saw one.
    #[test]
    fn an_agent_found_at_a_watchdog_start_is_not_said_vacated() {
        let unit = Identity {
            ppid: Some(1),
            cgroup: Some("/northnarrow.slice/northnarrow-agent.service".into()),
        };
        let (ok, d) = successor_detail(0, 11, &unit, &Findings::default());
        assert!(ok, "{d}");
        assert!(
            d.starts_with("the agent's role taken by pid 11: ") && !d.contains("vacated"),
            "{d}"
        );
        let shell = Identity {
            ppid: Some(4242),
            cgroup: Some("/user.slice/session-1.scope".into()),
        };
        let (ok, d) = successor_detail(0, 11, &shell, &Findings::default());
        assert!(!ok && !d.contains("vacated"), "{d}");
    }

    #[test]
    fn only_the_unit_s_restart_with_nothing_foreign_is_given_the_role() {
        let unit = Identity {
            ppid: Some(1),
            cgroup: Some("/northnarrow.slice/northnarrow-agent.service".into()),
        };
        let (ok, d) = successor_detail(10, 11, &unit, &Findings::default());
        assert!(ok, "{d}");
        assert!(d.contains("vacated by pid 10, taken by pid 11"), "{d}");
        let shell = Identity {
            ppid: Some(4242),
            cgroup: Some("/user.slice/session-1.scope".into()),
        };
        let (ok, d) = successor_detail(10, 11, &shell, &Findings::default());
        assert!(!ok && d.contains("NOT its unit's restart"), "{d}");
        let preloaded = Findings {
            loader_vars: vec!["LD_PRELOAD".into()],
            foreign: vec![Foreign {
                path: "/tmp/x.so".into(),
                why: "not in a system library directory",
            }],
            unreadable: vec![],
            replaced: vec![],
        };
        let (ok, d) = successor_detail(10, 11, &unit, &preloaded);
        assert!(
            !ok && d.contains("something foreign") && d.contains("/tmp/x.so"),
            "{d}"
        );
        let unread = Findings {
            unreadable: vec!["maps: denied".into()],
            ..Findings::default()
        };
        assert!(
            !successor_detail(10, 11, &unit, &unread).0,
            "unread is never clean"
        );
    }

    /// The review of #582 (F3): a successor that is not its unit's clean
    /// restart is observed — it holds the role the kernel gave it — and its
    /// record says that, never that it was refused; the row's kind is
    /// `role_successor_foreign`.
    #[test]
    fn a_foreign_successor_is_recorded_as_holding_the_role_never_as_refused() {
        let unit = Identity {
            ppid: Some(1),
            cgroup: Some("/northnarrow.slice/northnarrow-agent.service".into()),
        };
        let preloaded = Findings {
            loader_vars: vec!["LD_PRELOAD".into()],
            ..Findings::default()
        };
        let (ok, d) = successor_detail(10, 11, &unit, &preloaded);
        assert!(!ok);
        assert!(
            d.contains("holds the role the kernel gave it")
                && d.contains("does not re-register it"),
            "{d}"
        );
        assert!(!d.to_lowercase().contains("refus"), "{d}");
        assert_eq!(successor_kind(false, true), "role_successor_foreign");
        assert_eq!(successor_kind(true, true), "role_succeeded");
        let (ok, d) = successor_detail(10, 11, &unit, &Findings::default());
        assert!(ok && !d.contains("holds the role"), "{d}");
    }

    #[test]
    fn a_chain_is_continued_where_it_ends_or_refused_where_it_breaks() {
        let k = WitnessKey::from_seed([9; 32]);
        let mut text = String::new();
        let mut prev = String::new();
        for seq in 0..3 {
            let r = k.sign(Row {
                v: ROW_VERSION,
                seq,
                prev: prev.clone(),
                at: 1,
                tgid: 5,
                key: String::new(),
                kind: KIND_OPENED.into(),
                detail: "d".into(),
                sig: String::new(),
            });
            let l = serde_json::to_string(&r).unwrap();
            prev = line_hash(&l);
            text.push_str(&l);
            text.push('\n');
        }
        assert_eq!(chain_end(&text), Ok((3, prev)));
        assert_eq!(chain_end(""), Ok((0, String::new())));
        assert!(
            chain_end(&format!("{text}garbage\n"))
                .unwrap_err()
                .contains("line 4")
        );
    }

    /// The review of #669 (P2-2): the agent that ends a hold while the
    /// respawn gate still refuses the host took the role unjudged outside a
    /// window: signed High (`role_taken_by_another_start`), naming the
    /// refusal; inside a window, or once the gate passes, the successor's
    /// own row.
    #[test]
    fn a_start_in_a_hold_the_gate_refused_is_high_outside_a_window() {
        use nn_proto::witness::{KIND_SUCCEEDED, KIND_SUCCESSOR_FOREIGN, KIND_UNMADE_START};
        let why = "/etc/ld.so.preload is new since the watchdog's start";
        let (k, d) =
            hold_successor_row(Some(why), false, (true, true), "pid 9: its unit's restart");
        assert_eq!(k, KIND_UNMADE_START);
        assert!(
            d.contains(why) && d.contains("pid 9: its unit's restart"),
            "{d}"
        );
        assert!(d.contains("outside a signed"), "{d}");
        // a foreign one too: High, the refusal named
        assert_eq!(
            hold_successor_row(Some(why), false, (false, false), "x").0,
            KIND_UNMADE_START
        );
        // inside a window: the window's start, the successor's own row
        let (k, d) = hold_successor_row(Some(why), true, (true, true), "pid 9");
        assert_eq!((k, d.as_str()), (KIND_SUCCEEDED, "pid 9"));
        // no refusal (a ceiling's hold, or the gate passed at a retry)
        assert_eq!(
            hold_successor_row(None, false, (true, true), "pid 9"),
            (KIND_SUCCEEDED, "pid 9".to_string())
        );
        assert_eq!(
            hold_successor_row(None, false, (false, true), "pid 9").0,
            KIND_SUCCESSOR_FOREIGN
        );
    }

    /// The review of #669 (P3-2): with its rotation refused the chain never
    /// grows past what is read, whatever a row's bytes (1500 characters of
    /// three bytes each): the row that would take the room kept ends it with
    /// a last row, signed once (`witness_chain_full`); later rows are
    /// refused, the chain whole.
    #[test]
    fn a_refused_rotation_never_takes_the_chain_past_what_is_read() {
        use nn_proto::witness::{KIND_SUCCEEDED, KIND_VACATED};
        let dir = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let mut w = Witness::open(dir.path(), me).unwrap();
        w.record(KIND_VACATED, "before").unwrap();
        let planted = dir.path().join(format!("{CHAIN_FILE}.1"));
        std::fs::create_dir(&planted).unwrap();
        std::fs::write(planted.join("x"), "x").unwrap();
        let wide: String = "\u{20ac}".repeat(1500);
        // the reviewer's probe: just past the old slack
        w.len = CHAIN_MAX_BYTES - 4097;
        let before = w.len;
        let e = w.record(KIND_SUCCEEDED, &wide).unwrap_err();
        assert!(format!("{e:#}").contains("is full"), "{e:#}");
        assert!(w.len <= CHAIN_MAX_BYTES, "{} past {CHAIN_MAX_BYTES}", w.len);
        assert!(w.len > before, "the last row written");
        let rows = judge_chain(&chain_text(dir.path()));
        let last = match rows.last() {
            Some(Judged::Valid { row, .. }) => row.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(last.kind, KIND_CHAIN_FULL);
        assert!(last.detail.contains(KIND_SUCCEEDED), "{}", last.detail);
        // later rows: refused, nothing appended, the last row once
        let n = rows.len();
        assert!(w.record(KIND_SUCCEEDED, "short").is_err());
        assert!(w.len <= CHAIN_MAX_BYTES);
        assert_eq!(judge_chain(&chain_text(dir.path())).len(), n);
        // the room kept holds the last row
        let text = chain_text(dir.path());
        let line = text.lines().last().unwrap();
        assert!((line.len() as u64) < FULL_ROW_ROOM, "{}", line.len());
        // a row that fits but would take the room kept: the last row
        // instead, never a chain left with no room to say it is full
        let dir = tempfile::tempdir().unwrap();
        let mut w = Witness::open(dir.path(), me).unwrap();
        w.record(KIND_VACATED, "before").unwrap();
        let planted = dir.path().join(format!("{CHAIN_FILE}.1"));
        std::fs::create_dir(&planted).unwrap();
        std::fs::write(planted.join("x"), "x").unwrap();
        w.len = CHAIN_MAX_BYTES - FULL_ROW_ROOM;
        assert!(w.record(KIND_SUCCEEDED, "short").is_err());
        match judge_chain(&chain_text(dir.path())).last() {
            Some(Judged::Valid { row, .. }) => assert_eq!(row.kind, KIND_CHAIN_FULL),
            other => panic!("{other:?}"),
        }
    }
}
