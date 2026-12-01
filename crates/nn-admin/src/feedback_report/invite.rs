//! The invitation to send a feedback report: one friendly line under
//! `nn-admin status`, at most once a week, only on a terminal, never with
//! `--json`. `nn-admin feedback-report --stop-asking` switches it off,
//! `--ask-again` back on.
//!
//! The switch is nn-admin's own setting: `feedback_invite = off` in
//! `$HOME/.config/nn-admin/nn-admin.conf` (or, for every user of the host,
//! in [`SYSTEM_CONFIG`]; the user's file wins). The agent never reads it
//! and it changes nothing the agent does, so it is not a signed operator
//! setting, and it lives outside the agent's own directories, which its
//! self-protection keeps (`/etc/northnarrow` refuses a new file outside a
//! trusted-installer window). When the invitation was last shown is kept in
//! `$HOME/.local/state/nn-admin/feedback-invite`; when that cannot be
//! written, the invitation is not shown (it must never show on every call).
//!
//! The setting and the state are the running user's: under `sudo` (the
//! only way `nn-admin status`, and so the invitation, runs on most hosts)
//! root's. So the line names `sudo nn-admin feedback-report --stop-asking`
//! when it shows to root: the command its reader must run to switch off
//! the line they saw.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Days between two invitations.
pub const EVERY_DAYS: i64 = 7;

/// The line, shown to a user other than root.
pub const LINE: &str = "Could you help? `sudo nn-admin feedback-report` writes an anonymous \
report on how NorthNarrow behaves here, for you to read and, if you like, share. \
(`nn-admin feedback-report --stop-asking` hides this line.)";

/// The line shown to root (`sudo nn-admin status`): the switch is root's
/// setting, so the command that hides it runs under `sudo` too.
pub const LINE_AS_ROOT: &str = "Could you help? `sudo nn-admin feedback-report` writes an \
anonymous report on how NorthNarrow behaves here, for you to read and, if you like, share. \
(`sudo nn-admin feedback-report --stop-asking` hides this line.)";

/// The line for a run as root or not.
pub fn line(root: bool) -> &'static str {
    if root { LINE_AS_ROOT } else { LINE }
}

/// The setting's key.
pub const KEY: &str = "feedback_invite";

/// The host-wide setting file: the system-wide place of the XDG base
/// directories (`$XDG_CONFIG_DIRS`' default `/etc/xdg`) beside the user's
/// `~/.config/nn-admin/nn-admin.conf` — outside `/etc/northnarrow`, where
/// the agent's self-protection refuses an administrator's new file.
pub const SYSTEM_CONFIG: &str = "/etc/xdg/nn-admin/nn-admin.conf";

/// Where the invitation's setting and state live.
#[derive(Debug, Clone)]
pub struct Files {
    /// The user's home (the files' writes stay below it).
    pub home: Option<PathBuf>,
    /// The host-wide setting file.
    pub system_config: PathBuf,
    /// Whether this run is root's (the line names `sudo`).
    pub root: bool,
}

impl Files {
    /// `$HOME`, the host-wide file, and whether this run is root's.
    pub fn from_env() -> Self {
        Files {
            home: std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|h| h.is_absolute()),
            system_config: PathBuf::from(SYSTEM_CONFIG),
            root: rustix::process::geteuid().is_root(),
        }
    }

    fn config(&self) -> Option<PathBuf> {
        Some(self.home.as_ref()?.join(".config/nn-admin/nn-admin.conf"))
    }

    fn state(&self) -> Option<PathBuf> {
        Some(
            self.home
                .as_ref()?
                .join(".local/state/nn-admin/feedback-invite"),
        )
    }
}

/// The setting in a config text: `Some(false)` for `feedback_invite = off`,
/// `Some(true)` for `on`, `None` when absent. The last line naming it wins.
pub fn setting(text: &str) -> Option<bool> {
    text.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once('=')?;
            (k.trim() == KEY).then(|| v.trim().trim_matches('"'))
        })
        .filter_map(|v| match v {
            "off" | "false" | "no" => Some(false),
            "on" | "true" | "yes" => Some(true),
            _ => None,
        })
        .next_back()
}

/// Whether the invitation is on: the user's setting, else the host's, else
/// on.
pub fn asking(files: &Files) -> std::io::Result<bool> {
    let user = match files.config() {
        Some(p) => setting(&text_or_empty(&p)?),
        None => None,
    };
    match user {
        Some(on) => Ok(on),
        None => Ok(setting(&text_or_empty(&files.system_config)?).unwrap_or(true)),
    }
}

/// A file's text; an absent file is empty (no setting, never shown), any
/// other failure an error.
fn text_or_empty(path: &Path) -> std::io::Result<String> {
    std::fs::read_to_string(path).or_else(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Ok(String::new())
        } else {
            Err(e)
        }
    })
}

/// Whether to show it now: on, not `--json`, stdout a terminal, and not
/// shown in the last [`EVERY_DAYS`] days.
pub fn due(asking: bool, json: bool, terminal: bool, last: Option<i64>, today: i64) -> bool {
    asking && !json && terminal && last.is_none_or(|l| today >= l + EVERY_DAYS || today < l)
}

/// The invitation line when it is due — recorded as shown first: when the
/// record cannot be written, an error (the caller shows nothing).
pub fn take(
    files: &Files,
    json: bool,
    terminal: bool,
    today: i64,
) -> std::io::Result<Option<&'static str>> {
    if json || !terminal || !asking(files)? {
        return Ok(None);
    }
    let state = files
        .state()
        .ok_or_else(|| std::io::Error::other("HOME is not set"))?;
    let last = text_or_empty(&state)?.trim().parse::<i64>().ok();
    if !due(true, json, terminal, last, today) {
        return Ok(None);
    }
    write_below_home(files, &state, &format!("{today}\n"))?;
    Ok(Some(line(files.root)))
}

/// Switch the invitation on or off in the user's config; the file written.
pub fn set_asking(files: &Files, on: bool) -> std::io::Result<PathBuf> {
    let config = files
        .config()
        .ok_or_else(|| std::io::Error::other("HOME is not set"))?;
    let old = text_or_empty(&config)?;
    let mut text: String = old
        .lines()
        .filter(|l| l.split_once('=').is_none_or(|(k, _)| k.trim() != KEY))
        .map(|l| format!("{l}\n"))
        .collect();
    text.push_str(&format!("{KEY} = {}\n", if on { "on" } else { "off" }));
    write_below_home(files, &config, &text)?;
    Ok(config)
}

/// Write `text` to `path` below the home: every directory from the home
/// down must be a real directory (not a link) owned by this user — `sudo`
/// keeping a user's `HOME` must never let root write through that user's
/// links — and the file is replaced by a rename, never written through.
fn write_below_home(files: &Files, path: &Path, text: &str) -> std::io::Result<()> {
    let home = files
        .home
        .as_ref()
        .ok_or_else(|| std::io::Error::other("HOME is not set"))?;
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("no directory"))?;
    let rel = dir
        .strip_prefix(home)
        .map_err(|_| std::io::Error::other("outside HOME"))?;
    let me = rustix::process::geteuid().as_raw();
    let mut at = home.clone();
    owned_dir(&at, me)?;
    for c in rel.components() {
        at.push(c);
        match std::fs::symlink_metadata(&at) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new().mode(0o700).create(&at)?;
            }
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        owned_dir(&at, me)?;
    }
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("no file name"))?;
    let tmp = dir.join(format!(
        ".{}.{}",
        name.to_string_lossy(),
        std::process::id()
    ));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let written = f.write_all(text.as_bytes()).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// `dir` is a directory, not a link, owned by `uid`.
fn owned_dir(dir: &Path, uid: u32) -> std::io::Result<()> {
    let m = std::fs::symlink_metadata(dir)?;
    if !m.file_type().is_dir() || m.uid() != uid {
        return Err(std::io::Error::other(format!(
            "{} is not a directory of this user",
            dir.display()
        )));
    }
    Ok(())
}
