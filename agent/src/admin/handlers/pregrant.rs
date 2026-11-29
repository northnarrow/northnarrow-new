//! Lot 2.3b (D5, the design's section 3, "Code planted before the
//! window"): before it arms a window per process tree, the agent compares
//! the package managers' hook and plugin directories and the loader's
//! configuration with the package database — dpkg's `md5sums` and the
//! conffiles' digests of its `status`, rpm's file digests (the agent's
//! [`PackageTrust`]). The check is only as strong as the database, which
//! root can also edit (declared until S12).
//!
//! The fix round of #654 (decision 4): a file the database does not vouch
//! for (owned by no package, or another content) is judged by what it is.
//! - **An executable hook** refuses the window, named with its SHA-256,
//!   unless the signed request accepts that digest (`nn-admin window-run
//!   --accept-foreign`): an apt directive whose value apt runs
//!   (`*::Pre-Invoke`, `*::Post-Invoke*`, `Pre-Install-Pkgs`,
//!   `APT::Update::*-Invoke*`, `Dir::Bin::*`, `Proxy-Auto-Detect`,
//!   `GPGVCommand`, a redirect of apt's configuration, `#include`), a dpkg
//!   hook option, a dnf or yum plugin's code (`.py`, `pluginpath`), an rpm
//!   macro that runs code (`%{lua:`, `%(`) or names rpm's plugins, an rpm
//!   file trigger, a library preloaded into
//!   every process (`/etc/ld.so.preload`).
//! - **A configuration file** (a modified `50unattended-upgrades`,
//!   cloud-init's `20auto-upgrades`, a custom `dnf.conf`, a vendor's
//!   `ld.so.conf.d` entry; the interpreters' start-up files and `.pth`
//!   files) is an advisory: named in the window's signed open record and
//!   in the reply, never a refusal.
//!
//! The check runs while the window is pending (its freeze in force, nobody
//! lifted yet: `nn_linux::anti_tamper::trusted_installer::ArmGate`), so
//! nothing it judged can change before the window lifts; each file is read
//! once, through one descriptor.

use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::Instant;

use md5::Md5;
use sha2::{Digest, Sha256};

use crate::execq::pkgtrust::{PackageTrust, PkgOutcome};

/// The directories whose every file is checked (relative to the root).
pub(in crate::admin) const CHECKED_DIRS: &[&str] = &[
    "etc/apt/apt.conf.d",
    "etc/dpkg/dpkg.cfg.d",
    "etc/ld.so.conf.d",
    "etc/dnf/plugins",
    "etc/yum/pluginconf.d",
    "etc/rpm",
    "usr/lib/rpm/macros.d",
    // the fix round of #654: rpm's file triggers (code each transaction runs)
    "var/lib/rpm/filetriggers",
    // the fix round of #654 (P2-4): the first entry of Perl's `@INC` on
    // Debian and Ubuntu (advisory: decision 4)
    "etc/perl",
];

/// The fix round of #654 (P2-4): the interpreters' start-up code, by
/// pattern (a `*` in the last directory's name): Python's `sitecustomize`
/// and `usercustomize` in `/etc/python3*` (what `/usr/lib/python3.X`'s
/// links name), and the `.pth` files of the site directories, executed
/// at every start. Advisory (decision 4).
pub(in crate::admin) const STARTUP_DIRS: &[(&str, &[&str])] = &[
    ("etc/python3*", &["sitecustomize.py", "usercustomize.py"]),
    ("usr/lib/python3/dist-packages", &[".pth"]),
    ("usr/local/lib/python3*/dist-packages", &[".pth"]),
    ("usr/lib/python3*/site-packages", &[".pth"]),
    ("usr/lib64/python3*/site-packages", &[".pth"]),
    ("usr/local/lib/python3*/site-packages", &[".pth"]),
    ("usr/local/lib64/python3*/site-packages", &[".pth"]),
];

/// How deep the check reads below a checked directory (`/etc/perl` has
/// `CPAN/`, `Net/`).
const CHECKED_DEPTH: usize = 3;

/// The single files checked when they exist.
pub(in crate::admin) const CHECKED_FILES: &[&str] = &[
    "etc/ld.so.preload",
    "etc/ld.so.conf",
    // the package managers' main configuration (a hook or a plugin path)
    "etc/apt/apt.conf",
    "etc/dpkg/dpkg.cfg",
    "etc/dnf/dnf.conf",
    "etc/yum.conf",
];

/// The most files the check reads (a directory flooded with entries is
/// itself foreign: the excess is named, not read).
pub(in crate::admin) const MAX_CHECKED: usize = 2048;

/// The largest file hashed; a larger one is foreign.
const MAX_BYTES: u64 = 1 << 20;

/// One file the database does not vouch for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::admin) struct Foreign {
    pub path: String,
    pub sha256: [u8; 32],
    pub why: &'static str,
    /// The fix round of #654 (decision 4): what it is.
    pub kind: Kind,
    /// What makes it a hook (the directive, the option, the macro).
    pub what: String,
}

/// The fix round of #654 (decision 4): a foreign file's class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::admin) enum Kind {
    /// Code the package tools run: refuses the window unless accepted.
    Hook,
    /// Configuration: a signed advisory.
    Config,
}

/// What the check found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::admin) struct PregrantReport {
    pub checked: usize,
    pub foreign: Vec<Foreign>,
    pub millis: u64,
}

/// How a file is judged: the package database's verdict on `path`, whose
/// content `file` holds.
pub(in crate::admin) trait Vouch {
    fn vouch(&self, path: &str, file: &File) -> PkgOutcome;
}

/// The host's package database: [`PackageTrust`] (dpkg's `md5sums`, rpm),
/// and dpkg's conffiles, which `md5sums` does not list (their digests are
/// in `/var/lib/dpkg/status`).
pub(in crate::admin) struct HostDatabase {
    trust: PackageTrust,
    conffiles: HashMap<String, [u8; 16]>,
}

impl HostDatabase {
    /// The database under `root` (a test's tree), the host's with `None`.
    /// A `status` that cannot be read lists no conffile: each is then
    /// judged owned by no package, and the window refused (fails closed).
    pub(in crate::admin) fn open(root: Option<&Path>) -> Self {
        let status = match std::fs::read(host_path(root, "var/lib/dpkg/status")) {
            Ok(s) => String::from_utf8_lossy(&s).into_owned(),
            Err(_) => String::new(),
        };
        Self {
            trust: match root {
                Some(r) => PackageTrust::new(r, true),
                None => PackageTrust::default(),
            },
            conffiles: dpkg_conffiles(&status),
        }
    }
}

/// `rel` under `root` (a test's tree), or the host's absolute path.
fn host_path(root: Option<&Path>, rel: &str) -> PathBuf {
    match root {
        Some(r) => r.join(rel),
        None => PathBuf::from(format!("/{rel}")),
    }
}

impl Vouch for HostDatabase {
    fn vouch(&self, path: &str, file: &File) -> PkgOutcome {
        match self.trust.check(path, file) {
            PkgOutcome::NotOwned => match self.conffiles.get(path) {
                Some(want) => match digest::<Md5>(file) {
                    Some(got) if got.as_slice() == want => PkgOutcome::Trusted { manager: "dpkg" },
                    _ => PkgOutcome::Modified { manager: "dpkg" },
                },
                None => PkgOutcome::NotOwned,
            },
            other => other,
        }
    }
}

/// dpkg's conffiles and their MD5, from `status`'s `Conffiles:` fields
/// (` <path> <md5>` lines; an `obsolete` or `remove-on-upgrade` one too).
pub(in crate::admin) fn dpkg_conffiles(status: &str) -> HashMap<String, [u8; 16]> {
    let mut out = HashMap::new();
    let mut inside = false;
    for line in status.lines() {
        if line.starts_with("Conffiles:") {
            inside = true;
            continue;
        }
        if !line.starts_with(' ') {
            inside = false;
            continue;
        }
        if !inside {
            continue;
        }
        let mut f = line.split_whitespace();
        let (Some(path), Some(sum)) = (f.next(), f.next()) else {
            continue;
        };
        let Ok(bytes) = hex::decode(sum) else {
            continue;
        };
        if let (true, Ok(md5)) = (
            path.starts_with('/'),
            <[u8; 16]>::try_from(bytes.as_slice()),
        ) {
            out.insert(path.to_string(), md5);
        }
    }
    out
}

fn digest<D: Digest>(file: &File) -> Option<Vec<u8>> {
    let buf = content(file)?;
    let mut h = D::new();
    h.update(&buf);
    Some(h.finalize().to_vec())
}

/// The fix round of #654: a file's content from its start (`pread`: the
/// descriptor's offset is left as it is), at most [`MAX_BYTES`]; `None`
/// when larger or unreadable.
fn content(file: &File) -> Option<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let mut buf = vec![0u8; 64 * 1024];
    let mut out = Vec::new();
    loop {
        let n = file.read_at(&mut buf, out.len() as u64).ok()?;
        if n == 0 {
            return Some(out);
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() as u64 > MAX_BYTES {
            return None;
        }
    }
}

/// The check under `root` (`/`), judged by `db`: every regular file of
/// [`CHECKED_DIRS`] (followed: an alternatives link is judged on its
/// target; [`CHECKED_DEPTH`] levels down), the start-up files of
/// [`STARTUP_DIRS`] and each of [`CHECKED_FILES`]; foreign are those the
/// database does not vouch for, and those not read (larger than the bound,
/// past [`MAX_CHECKED`]), each with its class ([`classify`]).
pub(in crate::admin) fn check(root: Option<&Path>, db: &dyn Vouch) -> PregrantReport {
    let started = Instant::now();
    let mut paths: Vec<PathBuf> = Vec::new();
    for d in CHECKED_DIRS {
        walk(&host_path(root, d), CHECKED_DEPTH, &mut paths);
    }
    for (pattern, names) in STARTUP_DIRS {
        for dir in expand(root, pattern) {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                let mut v: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                            names.iter().any(|w| {
                                if w.starts_with('.') {
                                    n.ends_with(w)
                                } else {
                                    n == *w
                                }
                            })
                        })
                    })
                    .collect();
                v.sort();
                paths.extend(v);
            }
        }
    }
    for f in CHECKED_FILES {
        let p = host_path(root, f);
        if std::fs::symlink_metadata(&p).is_ok() {
            paths.push(p);
        }
    }
    let shown_of = |p: &Path| match root {
        Some(r) => format!("/{}", p.strip_prefix(r).unwrap_or(p).display()),
        None => p.display().to_string(),
    };
    let mut report = PregrantReport::default();
    for (i, p) in paths.iter().enumerate() {
        let shown = shown_of(p);
        if i >= MAX_CHECKED {
            report.foreign.push(Foreign {
                path: shown,
                sha256: [0; 32],
                why: "past the check's bound",
                kind: Kind::Hook,
                what: String::new(),
            });
            continue;
        }
        // one open: the digest, the class and the database's verdict read
        // through the same descriptor
        let Ok(file) = File::open(p) else {
            continue;
        };
        match file.metadata() {
            Ok(m) if m.is_file() => {}
            // a directory inside a hook directory is not read by its tool
            _ => continue,
        }
        report.checked += 1;
        let Some(bytes) = content(&file) else {
            report.foreign.push(Foreign {
                path: shown,
                sha256: [0; 32],
                why: "larger than the check reads",
                kind: Kind::Hook,
                what: String::new(),
            });
            continue;
        };
        let sha: [u8; 32] = Sha256::digest(&bytes).into();
        // the database names the file by its own path: the link's target
        let real = std::fs::canonicalize(p)
            .ok()
            .map(|r| shown_of(&r))
            .unwrap_or_else(|| shown.clone());
        let why = match db.vouch(&real, &file) {
            PkgOutcome::Trusted { .. } => continue,
            PkgOutcome::Modified { .. } => "differs from the package database",
            PkgOutcome::NotOwned => "owned by no package",
            PkgOutcome::Skipped => "no package database to judge it",
        };
        let (kind, what) = classify(&shown, &String::from_utf8_lossy(&bytes));
        report.foreign.push(Foreign {
            path: shown,
            sha256: sha,
            why,
            kind,
            what,
        });
    }
    report.millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    report
}

/// The regular files below `dir`, `depth` levels down, sorted per
/// directory (links followed for the files, never for the directories).
fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut v: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    v.sort();
    for p in v {
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => {
                if depth > 1 {
                    walk(&p, depth - 1, out);
                }
            }
            Ok(_) => out.push(p),
            Err(_) => {}
        }
    }
}

/// The directories `pattern` (relative, a `*` allowed in its last
/// component only) names under `root`.
fn expand(root: Option<&Path>, pattern: &str) -> Vec<PathBuf> {
    let Some(star) = pattern.find('*') else {
        return vec![host_path(root, pattern)];
    };
    let (head, tail) = pattern.split_at(star);
    let tail = &tail[1..];
    let (parent, prefix) = head.rsplit_once('/').unwrap_or(("", head));
    let (mid, rest) = tail.split_once('/').map_or((tail, ""), |(m, r)| (m, r));
    let Ok(entries) = std::fs::read_dir(host_path(root, parent)) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| {
            e.file_name().to_str().is_some_and(|n| {
                n.starts_with(prefix) && n.ends_with(mid) && n.len() >= prefix.len() + mid.len()
            })
        })
        .map(|e| {
            if rest.is_empty() {
                e.path()
            } else {
                e.path().join(rest)
            }
        })
        .collect();
    out.sort();
    out
}

/// The fix round of #654 (decision 4): what a foreign file at `path` (as
/// shown, absolute) holding `text` is — an executable hook (with what
/// makes it one) or configuration.
pub(in crate::admin) fn classify(path: &str, text: &str) -> (Kind, String) {
    let hook = |what: Vec<String>| {
        if what.is_empty() {
            (Kind::Config, String::new())
        } else {
            (Kind::Hook, what.join(", "))
        }
    };
    let under = |d: &str| path.strip_prefix(d).is_some_and(|r| r.starts_with('/'));
    if under("/etc/apt/apt.conf.d") || path == "/etc/apt/apt.conf" {
        return match apt_hook_keys(text) {
            Ok(keys) => hook(keys),
            Err(e) => (
                Kind::Hook,
                format!("not readable as apt configuration ({e})"),
            ),
        };
    }
    if under("/etc/dpkg/dpkg.cfg.d") || path == "/etc/dpkg/dpkg.cfg" {
        return hook(dpkg_hook_options(text));
    }
    if path == "/etc/dnf/dnf.conf" || path == "/etc/yum.conf" {
        return hook(ini_keys(text, &["pluginpath"]));
    }
    if under("/etc/dnf/plugins") || under("/etc/yum/pluginconf.d") {
        return if path.ends_with(".py") {
            (Kind::Hook, "a plugin's code".to_string())
        } else {
            (Kind::Config, String::new())
        };
    }
    if under("/etc/rpm") || under("/usr/lib/rpm/macros.d") {
        let mut what = Vec::new();
        // the mini-hunt: a macro that names rpm's plugins (shared objects
        // every transaction loads) is code too
        for (needle, name) in [
            ("%{lua:", "%{lua:"),
            ("%{lua ", "%{lua"),
            ("%(", "%("),
            ("%__plugindir", "%__plugindir"),
            ("%__transaction_", "a transaction plugin"),
        ] {
            if text.contains(needle) {
                what.push(format!("a macro that runs code ({name})"));
            }
        }
        return hook(what);
    }
    if under("/var/lib/rpm/filetriggers") {
        return (Kind::Hook, "an rpm file trigger".to_string());
    }
    if path == "/etc/ld.so.preload" {
        let preloads = text
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").trim())
            .any(|l| !l.is_empty());
        return if preloads {
            (
                Kind::Hook,
                "a library preloaded into every process".to_string(),
            )
        } else {
            (Kind::Config, String::new())
        };
    }
    (Kind::Config, String::new())
}

/// dpkg's options that run a command: in `dpkg.cfg` and its directory one
/// option a line, its leading `--` left out (dpkg.cfg(5)).
const DPKG_HOOK_OPTIONS: &[&str] = &["pre-invoke", "post-invoke", "status-logger"];

/// The hook options of a dpkg configuration file.
pub(in crate::admin) fn dpkg_hook_options(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.starts_with('#') || l.is_empty() {
                return None;
            }
            let opt = l
                .trim_start_matches("--")
                .split(|c: char| c == '=' || c.is_whitespace())
                .next()?
                .to_ascii_lowercase();
            DPKG_HOOK_OPTIONS
                .contains(&opt.as_str())
                .then(|| format!("dpkg {opt}"))
        })
        .collect()
}

/// The keys of `wanted` (lowercase) set in an INI file (`dnf.conf`,
/// `yum.conf`), any section.
fn ini_keys(text: &str, wanted: &[&str]) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.starts_with('#') || l.starts_with(';') || l.starts_with('[') {
                return None;
            }
            let (k, _) = l.split_once('=')?;
            let k = k.trim().to_ascii_lowercase();
            wanted.contains(&k.as_str()).then(|| format!("{k}="))
        })
        .collect()
}

/// The fix round of #654 (decision 4): the keys of an apt configuration
/// (apt.conf(5): `a::b "v";`, scopes `a { b "v"; };`, lists `a:: "v";`,
/// comments `//` and `/* */`, `#include` and `#clear`) whose value apt
/// runs, or that make apt read configuration from elsewhere — each as its
/// full key; `Err` for a text apt would not read (an unterminated string
/// or comment, unbalanced scopes).
pub(in crate::admin) fn apt_hook_keys(text: &str) -> std::result::Result<Vec<String>, String> {
    let b = text.as_bytes();
    let mut i = 0;
    let mut scopes: Vec<String> = Vec::new();
    let mut key: Option<String> = None;
    let mut out = Vec::new();
    let full = |scopes: &[String], k: &str| {
        let mut v: Vec<&str> = scopes.iter().map(String::as_str).collect();
        v.push(k);
        v.join("::").to_ascii_lowercase()
    };
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if b[i..].starts_with(b"//") {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if b[i..].starts_with(b"/*") {
            match text[i + 2..].find("*/") {
                Some(n) => i += n + 4,
                None => return Err("an unterminated comment".to_string()),
            }
        } else if c == b'#' {
            let end = text[i..].find(['\n', ';']).map_or(b.len(), |n| i + n);
            let directive = text[i..end].split_whitespace().next().unwrap_or("");
            if directive.eq_ignore_ascii_case("#include") {
                out.push("#include".to_string());
            }
            i = end;
        } else if c == b'"' {
            match text[i + 1..].find('"') {
                Some(n) => i += n + 2,
                None => return Err("an unterminated string".to_string()),
            }
        } else if c == b'{' {
            let k = key.take().unwrap_or_default();
            let f = full(&scopes, &k);
            if apt_key_runs(&f) {
                out.push(f);
            }
            scopes.push(k);
            i += 1;
        } else if c == b'}' {
            if scopes.pop().is_none() {
                return Err("a `}` that closes no scope".to_string());
            }
            key = None;
            i += 1;
        } else if c == b';' {
            if let Some(k) = key.take() {
                let f = full(&scopes, &k);
                if apt_key_runs(&f) {
                    out.push(f);
                }
            }
            i += 1;
        } else {
            let start = i;
            while i < b.len() && !b[i].is_ascii_whitespace() && !b"{};\"".contains(&b[i]) {
                i += 1;
            }
            // the first word of a statement is its key, a second its value
            if key.is_none() {
                key = Some(text[start..i].to_string());
            }
        }
    }
    if !scopes.is_empty() {
        return Err("a scope left open".to_string());
    }
    if let Some(k) = key {
        let f = full(&scopes, &k);
        if apt_key_runs(&f) {
            out.push(f);
        }
    }
    out.dedup();
    Ok(out)
}

/// Whether apt runs the value of the full key `k` (lowercase), or reads
/// its configuration from elsewhere because of it.
fn apt_key_runs(k: &str) -> bool {
    let seg: Vec<&str> = k.split("::").collect();
    seg.iter().any(|s| s.contains("invoke"))
        || seg.contains(&"pre-install-pkgs")
        || seg.contains(&"proxy-auto-detect")
        // the mini-hunt: apt runs the gpgv it names to check every index
        || seg.contains(&"gpgvcommand")
        || seg.starts_with(&["dir", "bin"])
        || seg.starts_with(&["dir", "etc", "parts"])
        || seg.starts_with(&["dir", "etc", "main"])
        || seg.as_slice() == ["dir"]
        || seg.as_slice() == ["dir", "etc"]
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Db(HashMap<String, PkgOutcome>);

    impl Vouch for Db {
        fn vouch(&self, path: &str, _file: &File) -> PkgOutcome {
            self.0.get(path).cloned().unwrap_or(PkgOutcome::NotOwned)
        }
    }

    /// Lot 2.3b (D5): a hook the database vouches for passes; one owned by
    /// no package, one modified, and the loader's preload file are named
    /// with their digest.
    #[test]
    fn the_pre_grant_check_names_what_the_database_does_not_vouch_for() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let apt = root.join("etc/apt/apt.conf.d");
        std::fs::create_dir_all(&apt).unwrap();
        std::fs::write(apt.join("01autoremove"), b"APT::x;").unwrap();
        std::fs::write(apt.join("99planted"), b"DPkg::Post-Invoke {\"x\";};").unwrap();
        std::fs::write(apt.join("50edited"), b"edited").unwrap();
        std::fs::create_dir_all(apt.join("sub")).unwrap();
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(root.join("etc/ld.so.preload"), b"/tmp/x.so\n").unwrap();
        let db = Db(HashMap::from([
            (
                "/etc/apt/apt.conf.d/01autoremove".to_string(),
                PkgOutcome::Trusted { manager: "dpkg" },
            ),
            (
                "/etc/apt/apt.conf.d/50edited".to_string(),
                PkgOutcome::Modified { manager: "dpkg" },
            ),
        ]));
        let r = check(Some(root), &db);
        assert_eq!(r.checked, 4);
        let named: Vec<(&str, &str)> = r.foreign.iter().map(|f| (f.path.as_str(), f.why)).collect();
        assert_eq!(
            named,
            [
                (
                    "/etc/apt/apt.conf.d/50edited",
                    "differs from the package database"
                ),
                ("/etc/apt/apt.conf.d/99planted", "owned by no package"),
                ("/etc/ld.so.preload", "owned by no package"),
            ]
        );
        let want: [u8; 32] = Sha256::digest(b"/tmp/x.so\n").into();
        assert_eq!(r.foreign[2].sha256, want);
        // the fix round of #654: each judged by what it is
        let kinds: Vec<Kind> = r.foreign.iter().map(|f| f.kind).collect();
        assert_eq!(kinds, [Kind::Config, Kind::Hook, Kind::Hook]);
        assert_eq!(r.foreign[1].what, "dpkg::post-invoke");
    }

    /// Lot 2.3b (the mini-hunt): the package managers' main configuration
    /// files are checked, besides their hook directories (a hook or a plugin
    /// path set there runs as the window's code).
    #[test]
    fn the_package_managers_main_configuration_is_checked() {
        for f in [
            "etc/apt/apt.conf",
            "etc/dpkg/dpkg.cfg",
            "etc/dnf/dnf.conf",
            "etc/yum.conf",
            "etc/ld.so.preload",
        ] {
            assert!(CHECKED_FILES.contains(&f), "{f}");
        }
        for d in [
            "etc/apt/apt.conf.d",
            "etc/dpkg/dpkg.cfg.d",
            "etc/ld.so.conf.d",
            "etc/dnf/plugins",
        ] {
            assert!(CHECKED_DIRS.contains(&d), "{d}");
        }
    }

    /// The fix round of #654 (decision 4): what a foreign file is — the
    /// apt directives apt runs (in every spelling: a scope, a list, any
    /// case, after a comment), dpkg's hook options, dnf's plugin code and
    /// path, rpm's code-running macros and file triggers, a preload — are
    /// hooks; a stock-looking or modified configuration is not.
    #[test]
    fn a_foreign_file_is_a_hook_only_when_its_tool_runs_its_value() {
        let hook = |p: &str, t: &str| classify(p, t).0 == Kind::Hook;
        let apt = "/etc/apt/apt.conf.d/99x";
        for t in [
            "DPkg::Pre-Invoke {\"/root/x\";};",
            "DPkg { Pre-Invoke { \"/root/x\"; }; };",
            "dpkg::post-invoke:: \"/root/x\";",
            "APT::Update::Post-Invoke-Success {\"x\";};",
            "APT::Update::Pre-Invoke {\"x\";};",
            "DPkg::Pre-Install-Pkgs {\"x\";};",
            "Dir::Bin::dpkg \"/root/dpkg\";",
            "Acquire::http::Proxy-Auto-Detect \"/root/p\";",
            "Dir::Etc::Parts \"/root/conf.d\";",
            "APT::Key::GPGVCommand \"/root/gpgv\";",
            "Binary::apt::DPkg::Pre-Invoke {\"x\";};",
            "#include \"/root/more.conf\";",
            "// a comment\nAPT { Update { Pre-Invoke { \"x\"; }; }; };",
            "APT::Periodic::Update-Package-Lists \"1\"; DPkg::Post-Invoke { \"x\"; };",
        ] {
            assert!(hook(apt, t), "{t}");
        }
        // cloud-init's and unattended-upgrades' stock content, modified
        for t in [
            "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
            "Acquire::http::Pipeline-Depth \"0\";",
            "// Unattended-Upgrade::Mail \"root\";\nUnattended-Upgrade::Allowed-Origins {\n \
             \"${distro_id}:${distro_codename}-security\";\n};\n\
             Unattended-Upgrade::Automatic-Reboot \"false\"; /* Pre-Invoke in a comment */",
            "Acquire::http::Proxy \"http://proxy:3128/\";",
        ] {
            assert!(!hook(apt, t), "{t}");
        }
        // unreadable as apt configuration: fails closed
        for t in ["X \"unterminated;", "A { B \"1\";", "}", "/* open"] {
            let (k, what) = classify(apt, t);
            assert_eq!(k, Kind::Hook, "{t}");
            assert!(what.contains("not readable"), "{what}");
        }
        assert!(hook("/etc/dpkg/dpkg.cfg.d/x", "# c\npost-invoke=/root/x\n"));
        assert!(hook("/etc/dpkg/dpkg.cfg", "--pre-invoke /root/x"));
        assert!(hook("/etc/dpkg/dpkg.cfg.d/x", "status-logger=/x"));
        assert!(!hook(
            "/etc/dpkg/dpkg.cfg.d/excludes",
            "path-exclude=/usr/share/doc/*\nforce-unsafe-io\n"
        ));
        assert!(hook(
            "/etc/dnf/dnf.conf",
            "[main]\npluginpath=/root/plugins\n"
        ));
        assert!(!hook(
            "/etc/dnf/dnf.conf",
            "[main]\ngpgcheck=1\nmax_parallel_downloads=10\n"
        ));
        assert!(!hook("/etc/yum.conf", "[main]\nkeepcache=1\n"));
        assert!(hook("/etc/dnf/plugins/evil.py", "import os"));
        assert!(!hook("/etc/dnf/plugins/copr.conf", "[main]\nenabled=1\n"));
        assert!(hook("/etc/rpm/macros.x", "%x %{lua: os.execute('id')}"));
        assert!(hook("/usr/lib/rpm/macros.d/macros.x", "%x %(id)"));
        assert!(!hook(
            "/etc/rpm/macros.dist",
            "%dist .el9\n%_vendor redhat\n"
        ));
        assert!(hook(
            "/etc/rpm/macros.x",
            "%__transaction_x %{__plugindir}/x.so\n"
        ));
        assert!(hook("/etc/rpm/macros.y", "%__plugindir /root/plugins\n"));
        assert!(hook("/var/lib/rpm/filetriggers/x.script", "#!/bin/sh"));
        assert!(hook("/etc/ld.so.preload", "/tmp/x.so\n"));
        assert!(!hook("/etc/ld.so.preload", "# nothing\n\n"));
        assert!(!hook("/etc/ld.so.conf.d/vendor.conf", "/opt/vendor/lib\n"));
        assert!(
            !hook("/etc/python3.12/sitecustomize.py", "import x"),
            "advisory"
        );
        assert!(
            !hook("/usr/lib/python3/dist-packages/x.pth", "import os"),
            "advisory"
        );
    }

    /// The fix round of #654 (P2-4): Perl's `/etc/perl` (below its first
    /// level too), Python's start-up files and the `.pth` files of the site
    /// directories are read; their foreign files are advisories.
    #[test]
    fn the_interpreters_start_up_files_are_checked_as_advisories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for d in [
            "etc/perl/Net",
            "etc/python3.12",
            "usr/lib/python3/dist-packages",
            "usr/local/lib/python3.12/dist-packages",
            "usr/lib64/python3.9/site-packages",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("etc/perl/Net/libnet.cfg"), b"x").unwrap();
        std::fs::write(root.join("etc/python3.12/sitecustomize.py"), b"import x").unwrap();
        std::fs::write(root.join("etc/python3.12/other.py"), b"x").unwrap();
        std::fs::write(
            root.join("usr/lib/python3/dist-packages/a.pth"),
            b"import os",
        )
        .unwrap();
        std::fs::write(root.join("usr/lib/python3/dist-packages/b.py"), b"x").unwrap();
        std::fs::write(
            root.join("usr/local/lib/python3.12/dist-packages/distutils-precedence.pth"),
            b"import os",
        )
        .unwrap();
        std::fs::write(root.join("usr/lib64/python3.9/site-packages/c.pth"), b"x").unwrap();
        let r = check(Some(root), &Db(HashMap::new()));
        let named: Vec<(&str, Kind)> = r
            .foreign
            .iter()
            .map(|f| (f.path.as_str(), f.kind))
            .collect();
        for p in [
            "/etc/perl/Net/libnet.cfg",
            "/etc/python3.12/sitecustomize.py",
            "/usr/lib/python3/dist-packages/a.pth",
            "/usr/local/lib/python3.12/dist-packages/distutils-precedence.pth",
            "/usr/lib64/python3.9/site-packages/c.pth",
        ] {
            assert!(named.contains(&(p, Kind::Config)), "{p}: {named:?}");
        }
        assert!(
            !named
                .iter()
                .any(|(p, _)| p.ends_with("other.py") || p.ends_with("b.py")),
            "{named:?}"
        );
        assert_eq!(expand(Some(root), "etc/python3*").len(), 1);
    }

    /// Lot 2.3b: dpkg's conffiles are read from `status` (`md5sums` does
    /// not list them), each with its MD5; other fields are not.
    #[test]
    fn dpkg_s_conffiles_are_read_from_its_status() {
        let status = "Package: apt\nStatus: install ok installed\nConffiles:\n \
                      /etc/apt/apt.conf.d/01autoremove 2b3fe0d1d8bbd4de8a1cd03c4b1f84b3\n \
                      /etc/cron.daily/apt-compat 1400ab07a4a2905b04c33e3e93d42b7b obsolete\n\
                      Description: x\n /usr/share/doc/x d41d8cd98f00b204e9800998ecf8427e\n";
        let c = dpkg_conffiles(status);
        assert_eq!(c.len(), 2);
        assert_eq!(
            hex::encode(c["/etc/apt/apt.conf.d/01autoremove"]),
            "2b3fe0d1d8bbd4de8a1cd03c4b1f84b3"
        );
        assert!(c.contains_key("/etc/cron.daily/apt-compat"));
    }
}
