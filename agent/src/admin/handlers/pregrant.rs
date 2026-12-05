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

/// Lot 2.8g (the review of #685, F5): the boot chain's frozen directories
/// and files (`nn_core::anti_tamper::trusted_installer::FROZEN`) that a
/// kernel's package operation reads inside its window — read for their
/// links only ([`judge_link`]): what is in them is the operator's own
/// configuration, never judged by the package database.
pub(in crate::admin) const LINKS_CHECKED: &[&str] = &[
    "etc/initramfs-tools",
    "etc/dracut.conf",
    "etc/dracut.conf.d",
    "etc/default/grub",
    "etc/default/grub.d",
    "etc/grub.d",
    "etc/kernel",
    "usr/share/grub",
    "etc/os-release",
    // lot 2.8g's fix round (the review of #688, P1-1, P1-2, P1-3): the
    // other hook directories members run with `run-parts`, and what they
    // source or evaluate as code
    "usr/share/kernel",
    "etc/initramfs",
    "etc/cryptsetup-initramfs",
    "etc/ucf.conf",
    "etc/needrestart",
    "etc/selinux/config",
    // (the adversarial pass of the fix round, F4, F2)
    "etc/selinux/semanage.conf",
    "run/kernel",
    // (the fix round's inventory of a real boot-chain upgrade, lab case
    // C131: what members read as code or naming code)
    "etc/debconf.conf",
    "etc/kernel-img.conf",
    "etc/ssl/openssl.cnf",
    "etc/pki/tls/openssl.cnf",
    "etc/crypto-policies",
    "usr/share/crypto-policies",
    "etc/sysconfig/kernel",
    "etc/sysconfig/kdump",
    "etc/selinux/.config_backup",
    "etc/default/mdadm",
    "etc/default/intel-microcode",
    "etc/default/amd64-microcode",
    // frozen since lot 2.8e, their links were not judged: what
    // `mkinitramfs` and the maintainer scripts source and run
    "usr/share/initramfs-tools",
    "usr/share/debconf",
    // the re-check of #688 (N1): what the programs members run apply as
    // instructions — systemd-tmpfiles' configuration, the PAM stacks of
    // `su` and `runuser` with what they include (EL's are links to
    // authselect's own where it manages them: held, as frozen names),
    // `pam_env`'s files, their `PATH` settings, a login shell's start-up
    // (not `/etc/profile.d`'s links: Lmod's and environment-modules' name
    // their own shell code below `/usr/share` through the alternatives —
    // judged, they would refuse every window on such a host; declared),
    // sudo's plugins
    "etc/tmpfiles.d",
    "run/tmpfiles.d",
    "etc/pam.d/su",
    "etc/pam.d/su-l",
    "etc/pam.d/runuser",
    "etc/pam.d/runuser-l",
    "etc/pam.d/other",
    "etc/pam.d/common-auth",
    "etc/pam.d/common-account",
    "etc/pam.d/common-password",
    "etc/pam.d/common-session",
    "etc/pam.d/system-auth",
    "etc/pam.d/postlogin",
    "etc/authselect/system-auth",
    "etc/authselect/postlogin",
    "etc/security/pam_env.conf",
    "etc/environment",
    "etc/login.defs",
    "etc/login.defs.d",
    "etc/default/su",
    "etc/default/runuser",
    "etc/default/login",
    "etc/profile",
    "etc/bashrc",
    "etc/sudo.conf",
    // its second re-check (P1-A): the name service's configuration (EL's a
    // link to authselect's own where a profile is selected: held, as a
    // frozen name) and authselect's input
    "etc/nsswitch.conf",
    "etc/authselect/nsswitch.conf",
    "etc/authselect/user-nsswitch.conf",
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

/// Lot 2.8g's fix round (the review of #688, P2-1, P2-4): what holds a
/// place for the window (its rename refused to every process outside the
/// tree while it is open) — the arming's (`ArmGate::while_pending`), or a
/// test's.
pub(in crate::admin) type Holder<'a> = dyn FnMut(&Path) -> std::result::Result<(), String> + 'a;

/// The check under `root` (`/`), judged by `db`: every regular file of
/// [`CHECKED_DIRS`] (followed: an alternatives link is judged on its
/// target; [`CHECKED_DEPTH`] levels down), the start-up files of
/// [`STARTUP_DIRS`] and each of [`CHECKED_FILES`]; foreign are those the
/// database does not vouch for, and those not read (larger than the bound,
/// past [`MAX_CHECKED`]), each with its class ([`classify`]). Lot 2.8g: a
/// link judged as the link first ([`judge_link_in`]); its fix round: the
/// places on the way of the links it accepts that the freeze does not hold
/// are held for the window by `hold` first, and every link judged again
/// once they are (a place not held then refuses); a place the check cannot
/// read refuses (never read as empty); a mask's `/dev/null` must be the
/// null device.
pub(in crate::admin) fn check(
    root: Option<&Path>,
    db: &dyn Vouch,
    hold: &mut Holder<'_>,
) -> PregrantReport {
    let started = Instant::now();
    let mut unread: Vec<(PathBuf, String)> = Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    for d in CHECKED_DIRS {
        walk(&host_path(root, d), CHECKED_DEPTH, &mut paths, &mut unread);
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
    // lot 2.8g: the boot chain's directories, for their links only
    let is_link = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink());
    let mut links_only: Vec<PathBuf> = Vec::new();
    for d in LINKS_CHECKED {
        let p = host_path(root, d);
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => walk(&p, CHECKED_DEPTH, &mut links_only, &mut unread),
            Ok(_) => links_only.push(p),
            Err(e) if absent(&e) => {}
            Err(e) => unread.push((p, e.to_string())),
        }
    }
    // the mini-hunt: a frozen path that is itself a link (merged /usr's
    // `/bin`, a `/usr/local` on a volume): the freeze plan follows it and
    // marks what it names; its fix round (the review of #688, P2-4): the
    // places on its way the freeze does not hold are held for the window
    let mut frozen_links: Vec<PathBuf> = Vec::new();
    for (path, how) in nn_core::anti_tamper::trusted_installer::FROZEN {
        use nn_core::anti_tamper::trusted_installer::Freeze;
        if matches!(how, Freeze::Subtree | Freeze::SelfOnly) && *path != "/" {
            frozen_links.push(host_path(root, path.trim_start_matches('/')));
        }
    }
    links_only.retain(|p| is_link(p) && !paths.contains(p));
    links_only.sort();
    links_only.dedup();
    frozen_links.retain(|p| is_link(p) && !paths.contains(p) && !links_only.contains(p));
    frozen_links.sort();
    frozen_links.dedup();
    let step = |shown: &Path| step_at(root, shown);
    let held = Held::of(&step);
    let mut report = PregrantReport::default();
    let read = paths.len();
    let hooks = read + links_only.len();
    let all: Vec<&PathBuf> = paths
        .iter()
        .chain(&links_only)
        .chain(&frozen_links)
        .collect();
    let mode = |i: usize| if i < hooks { Judge::Hook } else { Judge::Place };
    // lot 2.8g's fix round: the places to hold, from the links accepted
    let mut holding: Vec<PathBuf> = Vec::new();
    for (i, p) in all.iter().enumerate().take(MAX_CHECKED) {
        if is_link(p) {
            if let Ok(j) = judge_link_in(Path::new(&shown_of(p)), &step, &|q| held.hold(q), mode(i))
            {
                for f in j.free {
                    if !holding.contains(&f) {
                        holding.push(f);
                    }
                }
            }
        }
    }
    let mut held_now: Vec<PathBuf> = Vec::new();
    for f in holding {
        match hold(&f) {
            Ok(()) => held_now.push(f),
            Err(what) => report.foreign.push(Foreign {
                path: f.display().to_string(),
                sha256: [0; 32],
                why: "a place on the way of a link, not held for the window",
                kind: Kind::Hook,
                what,
            }),
        }
    }
    for (p, e) in unread {
        report.foreign.push(Foreign {
            path: shown_of(&p),
            sha256: [0; 32],
            why: "a place the check cannot read",
            kind: Kind::Hook,
            what: e,
        });
    }
    let mut masks = 0usize;
    for (i, p) in all.iter().enumerate() {
        let shown = shown_of(p);
        // lot 2.8g (the review of #685, F5): a link is judged as the link
        // first — where each of its steps leads, not only what it names;
        // never acceptable by a digest (what it names can change)
        if i < MAX_CHECKED && is_link(p) {
            let what = match judge_link_in(Path::new(&shown), &step, &|q| held.hold(q), mode(i)) {
                Err(what) => Some(what),
                // its fix round: every place the freeze does not hold, held
                // now (judged again once they are)
                Ok(j) => match j.free.iter().find(|f| !held_now.contains(f)) {
                    Some(f) => Some(format!(
                        "names {}: {} is not held for the window",
                        j.at.display(),
                        f.display()
                    )),
                    None => {
                        masks += usize::from(j.at == Path::new(MASK));
                        None
                    }
                },
            };
            if let Some(what) = what {
                report.foreign.push(Foreign {
                    path: shown,
                    sha256: [0; 32],
                    why: "a link that leads out of the frozen code",
                    kind: Kind::Hook,
                    what,
                });
                continue;
            }
        }
        if i >= read && i < MAX_CHECKED {
            continue;
        }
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
    // lot 2.8g's fix round (the review of #688, P3-5): a mask holds by the
    // device node it names — the null device, or refused
    report.foreign.extend(mask_not_null(masks, Path::new(MASK)));
    report.millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    report
}

/// Whether an error says there is nothing there (`ENOENT`, `ENOTDIR`).
fn absent(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// Lot 2.8g's fix round (the review of #688, P3-5): the masks found (links
/// to `mask`, [`MASK`]) hold only if `mask` is the null device; otherwise
/// what the check names.
fn mask_not_null(masks: usize, mask: &Path) -> Option<Foreign> {
    if masks == 0 || null_device(mask) {
        return None;
    }
    Some(Foreign {
        path: mask.display().to_string(),
        sha256: [0; 32],
        why: "a link that leads out of the frozen code",
        kind: Kind::Hook,
        what: format!(
            "{masks} masks name {}, which is not the null device (char 1:3)",
            mask.display()
        ),
    })
}

/// Lot 2.8g's fix round (the review of #688, P3-5): whether `p` is the null
/// device (a character device, 1:3).
fn null_device(p: &Path) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    std::fs::symlink_metadata(p)
        .is_ok_and(|m| m.file_type().is_char_device() && m.rdev() == libc::makedev(1, 3))
}

/// The regular files below `dir`, `depth` levels down, sorted per
/// directory (links followed for the files, never for the directories).
/// Lot 2.8g's fix round (the review of #688, P3-3): a directory or an entry
/// that cannot be read (other than gone) is named in `unread` — the check
/// refuses it, never reads it as empty.
fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>, unread: &mut Vec<(PathBuf, String)>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if absent(&e) => return,
        Err(e) => {
            unread.push((dir.to_path_buf(), e.to_string()));
            return;
        }
    };
    let mut v: Vec<PathBuf> = Vec::new();
    for e in entries {
        match e {
            Ok(e) => v.push(e.path()),
            Err(e) => unread.push((dir.to_path_buf(), e.to_string())),
        }
    }
    v.sort();
    for p in v {
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => {
                if depth > 1 {
                    walk(&p, depth - 1, out, unread);
                }
            }
            Ok(_) => out.push(p),
            Err(e) if absent(&e) => {}
            Err(e) => unread.push((p, e.to_string())),
        }
    }
}

/// Lot 2.8g: what one place of a link's resolution is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::admin) enum Step {
    /// Nothing there (or a file where a directory was asked: it does not
    /// resolve).
    Missing,
    Dir,
    /// A link, and what it names.
    Link(PathBuf),
    /// Anything else, which ends the resolution; `code` when it is a
    /// code-class file (`common::window_tree::code_object`: what the freeze
    /// holds file by file below a system prefix).
    File {
        code: bool,
    },
}

/// [`Step`] of the place `shown` (absolute, as the host names it) under
/// `root` (a test's tree; the host's with `None`), never following a link.
fn step_at(root: Option<&Path>, shown: &Path) -> std::io::Result<Step> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let real = match root {
        Some(r) => r.join(shown.strip_prefix("/").unwrap_or(shown)),
        None => shown.to_path_buf(),
    };
    match std::fs::symlink_metadata(&real) {
        Ok(m) if m.file_type().is_symlink() => std::fs::read_link(&real).map(Step::Link),
        Ok(m) if m.is_dir() => Ok(Step::Dir),
        Ok(m) => {
            let name = shown.file_name().map(|n| n.as_bytes()).unwrap_or_default();
            let (last, prev, n) = common::window_tree::name_words_from_end(name);
            let mode = u16::try_from(m.mode() & 0o177_777).unwrap_or(0);
            Ok(Step::File {
                code: common::window_tree::code_object(
                    mode,
                    m.uid(),
                    common::window_tree::code_name_tail(last, prev, n),
                ),
            })
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(Step::Missing)
        }
        Err(e) => Err(e),
    }
}

/// The most links one resolution follows (the kernel's own bound).
pub(in crate::admin) const LINK_HOPS: usize = 40;

/// A link's target that masks what it replaces (`ln -s /dev/null`): held
/// (the system's own device node).
pub(in crate::admin) const MASK: &str = "/dev/null";

/// How a window holds a place against every process outside its tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::admin) enum Hold {
    /// Frozen: inside a frozen subtree, a frozen object's own place, a
    /// frozen name, or `/`.
    Held,
    /// Below a system prefix (`/usr`, `/etc`, `/opt`, `/boot`) and not
    /// named by the freeze: a directory there is free (renamed, removed,
    /// made), its code frozen file by file.
    Prefix,
    /// Neither.
    Out,
}

/// A path's parts as a resolution reads them.
#[derive(Debug, Clone)]
enum Part {
    Root,
    Up,
    Name(std::ffi::OsString),
}

fn parts(p: &Path) -> Vec<Part> {
    use std::path::Component;
    p.components()
        .filter_map(|c| match c {
            Component::RootDir | Component::Prefix(_) => Some(Part::Root),
            Component::CurDir => None,
            Component::ParentDir => Some(Part::Up),
            Component::Normal(n) => Some(Part::Name(n.to_os_string())),
        })
        .collect()
}

/// Lot 2.8g's fix round (the review of #688, P2-1, P2-4): how a link is
/// judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::admin) enum Judge {
    /// A link the window's members read or run (a hook, a file they source):
    /// what it names is frozen only by the places it passes — held, or
    /// past a directory the freeze does not name below a system prefix
    /// (held for the window) by plain names to a code-class file (frozen
    /// file by file). A place outside the system prefixes refuses.
    Hook,
    /// A frozen path that is itself a link (`/usr/local` on a volume): the
    /// freeze plan marks what it names (it follows the link), so it may end
    /// at any object; every place on its way the freeze does not hold —
    /// below a system prefix or not — is held for the window.
    Place,
}

/// Lot 2.8g's fix round: what a link's resolution reached — the place, and
/// the directories on its way the freeze does not hold, to be held for the
/// window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::admin) struct Judged {
    pub at: PathBuf,
    pub free: Vec<PathBuf>,
}

/// Lot 2.8g: the place `todo` resolves to from the directory `cur` (a
/// resolved place), as the kernel resolves it (links followed, a relative
/// target from the link's own directory, `..` from the place reached),
/// each place on the way judged by `hold` first. `Ok` is the last place:
/// the object, the first missing name, or [`MASK`] — when every place is
/// [`Hold::Held`] (nothing on the way can change while the window is open:
/// a missing held name cannot be made by a process outside the tree), or
/// when the places past the first one the freeze does not hold are plain
/// names ([`Judge::Hook`]: below a system prefix, ending at a code-class
/// file, frozen file by file; [`Judge::Place`]: ending at any object) — no
/// further link, no `..`, no missing name past it; the directories passed
/// that the freeze does not hold are [`Judged::free`] (the review of #688,
/// P2-1: held for the window by the check). `Err` names the first place
/// that does not hold, a place that cannot be read, or more than
/// [`LINK_HOPS`] links (fail closed).
fn resolve_from(
    mut cur: PathBuf,
    todo: Vec<Part>,
    step: &dyn Fn(&Path) -> std::io::Result<Step>,
    hold: &dyn Fn(&Path) -> Hold,
    mut hops: usize,
    mode: Judge,
) -> std::result::Result<Judged, String> {
    let mut todo: std::collections::VecDeque<Part> = todo.into();
    let mut first: Option<PathBuf> = None;
    let mut free: Vec<PathBuf> = Vec::new();
    let past = |f: &Path| format!("past {}, a directory the freeze does not name", f.display());
    while let Some(part) = todo.pop_front() {
        let name = match part {
            Part::Root | Part::Up if first.is_some() => {
                let f = first.as_deref().unwrap_or(&cur);
                return Err(format!("`..` or `/` {}", past(f)));
            }
            Part::Root => {
                cur = PathBuf::from("/");
                continue;
            }
            Part::Up => {
                cur.pop();
                continue;
            }
            Part::Name(n) => n,
        };
        let next = cur.join(&name);
        let unheld = match (hold(&next), mode) {
            (Hold::Held, _) => false,
            (Hold::Prefix, _) | (Hold::Out, Judge::Place) => true,
            (Hold::Out, Judge::Hook) => {
                return Err(format!("{} is outside the frozen code", next.display()));
            }
        };
        if unheld && first.is_none() {
            first = Some(next.clone());
        }
        match step(&next) {
            Ok(Step::Link(t)) => {
                if let Some(f) = &first {
                    return Err(format!("{} is a link {}", next.display(), past(f)));
                }
                hops += 1;
                if hops > LINK_HOPS {
                    return Err(format!("more than {LINK_HOPS} links at {}", next.display()));
                }
                if t == Path::new(MASK) && todo.is_empty() {
                    return Ok(Judged { at: t, free });
                }
                // a relative target goes on from `cur`, the link's own
                // directory; an absolute one from `/` (its first part)
                for p in parts(&t).into_iter().rev() {
                    todo.push_front(p);
                }
            }
            Ok(Step::Dir) => {
                if unheld {
                    free.push(next.clone());
                }
                cur = next;
            }
            Ok(Step::File { code }) => {
                return match &first {
                    Some(f) if mode == Judge::Hook && (!code || !todo.is_empty()) => {
                        Err(if *f == next {
                            format!(
                                "{} is not code-class (below a system prefix the freeze holds \
                                 only its code)",
                                next.display()
                            )
                        } else {
                            format!("{} is not code-class, {}", next.display(), past(f))
                        })
                    }
                    Some(f) if !todo.is_empty() => Err(format!(
                        "{} is not a directory, {}",
                        next.display(),
                        past(f)
                    )),
                    _ => Ok(Judged { at: next, free }),
                };
            }
            Ok(Step::Missing) => {
                return match &first {
                    Some(f) => Err(format!("{} does not exist, {}", next.display(), past(f))),
                    None => Ok(Judged { at: next, free }),
                };
            }
            Err(e) => return Err(format!("{} cannot be read ({e})", next.display())),
        }
    }
    match (&first, mode) {
        (Some(f), Judge::Hook) => Err(format!("{} is a directory {}", cur.display(), past(f))),
        _ => Ok(Judged { at: cur, free }),
    }
}

/// The place `path` (absolute) is at, all links followed (no place
/// judged); `None` when it does not exist or cannot be read.
fn place_of(path: &Path, step: &dyn Fn(&Path) -> std::io::Result<Step>) -> Option<PathBuf> {
    let p = resolve_from(
        PathBuf::from("/"),
        parts(path),
        step,
        &|_| Hold::Held,
        0,
        Judge::Hook,
    )
    .ok()?
    .at;
    matches!(step(&p), Ok(Step::Dir | Step::File { .. })).then_some(p)
}

/// Lot 2.8g (the review of #685, F5): the places a window holds against
/// every process outside its tree, as its freeze plan finds them
/// (`nn_linux::anti_tamper::trusted_installer::freeze_plan` stats each
/// frozen path, following links): inside a frozen subtree, an object
/// frozen by its own mark, a name frozen in its directory, `/`; and the
/// system prefixes, whose code is frozen file by file.
pub(in crate::admin) struct Held {
    subtrees: Vec<PathBuf>,
    selves: Vec<PathBuf>,
    names: Vec<(PathBuf, std::ffi::OsString)>,
    prefixes: Vec<PathBuf>,
}

impl Held {
    pub(in crate::admin) fn of(step: &dyn Fn(&Path) -> std::io::Result<Step>) -> Self {
        use nn_core::anti_tamper::trusted_installer::{FROZEN, Freeze, frozen_names};
        let mut held = Self {
            subtrees: Vec::new(),
            selves: Vec::new(),
            names: Vec::new(),
            prefixes: Vec::new(),
        };
        for (path, how) in FROZEN {
            let Some(at) = place_of(Path::new(path), step) else {
                continue;
            };
            match how {
                Freeze::Subtree => held.subtrees.push(at),
                Freeze::SelfOnly => held.selves.push(at),
                Freeze::Code => held.prefixes.push(at),
                // `/`'s hold is no object's mark
                Freeze::Held => {}
            }
        }
        for (parent, name, _) in frozen_names() {
            if let Some(dir) = place_of(Path::new(parent), step) {
                held.names.push((dir, name.into()));
            }
        }
        held
    }

    /// How the place `p` (resolved, absolute) is held.
    pub(in crate::admin) fn hold(&self, p: &Path) -> Hold {
        let named = p
            .parent()
            .zip(p.file_name())
            .is_some_and(|(d, n)| self.names.iter().any(|(nd, nn)| nd == d && nn == n));
        if p == Path::new("/")
            || named
            || self.subtrees.iter().any(|s| p.starts_with(s))
            || self.selves.iter().any(|s| s == p)
        {
            Hold::Held
        } else if self.prefixes.iter().any(|s| p.starts_with(s) && p != s) {
            Hold::Prefix
        } else {
            Hold::Out
        }
    }
}

/// Lot 2.8g (the review of #685, F5): a link the check reads, judged as
/// the link — its target resolved from the directory it lies in, every
/// place on the way judged by `hold` ([`resolve_from`], as `mode` says).
/// `Ok` with the place it names and the directories on its way the freeze
/// does not hold; `Err` naming the target and why its resolution does not
/// hold (what it names could change while the window is open, its members
/// reading it through the link). Not a link: `Ok` with itself.
pub(in crate::admin) fn judge_link_in(
    link: &Path,
    step: &dyn Fn(&Path) -> std::io::Result<Step>,
    hold: &dyn Fn(&Path) -> Hold,
    mode: Judge,
) -> std::result::Result<Judged, String> {
    let itself = |at: PathBuf| Judged {
        at,
        free: Vec::new(),
    };
    let (Some(dir), Some(name)) = (link.parent(), link.file_name()) else {
        return Ok(itself(link.to_path_buf()));
    };
    let dir = resolve_from(
        PathBuf::from("/"),
        parts(dir),
        step,
        &|_| Hold::Held,
        0,
        mode,
    )?
    .at;
    let at = dir.join(name);
    let target = match step(&at) {
        Ok(Step::Link(t)) => t,
        Ok(_) => return Ok(itself(at)),
        Err(e) => return Err(format!("{} cannot be read ({e})", at.display())),
    };
    if target == Path::new(MASK) {
        return Ok(itself(target));
    }
    resolve_from(dir, parts(&target), step, hold, 1, mode)
        .map_err(|why| format!("names {}: {why}", target.display()))
}

/// [`judge_link_in`] of a hook ([`Judge::Hook`]): the place it names.
#[cfg(test)]
pub(in crate::admin) fn judge_link(
    link: &Path,
    step: &dyn Fn(&Path) -> std::io::Result<Step>,
    hold: &dyn Fn(&Path) -> Hold,
) -> std::result::Result<PathBuf, String> {
    judge_link_in(link, step, hold, Judge::Hook).map(|j| j.at)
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
        let r = check(Some(root), &db, &mut |_| Ok(()));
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
        let r = check(Some(root), &Db(HashMap::new()), &mut |_| Ok(()));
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

    /// A host for [`judge_link`]: its places, each a [`Step`].
    fn fake_fs(places: &[(&str, Step)]) -> impl Fn(&Path) -> std::io::Result<Step> + use<> {
        let m: HashMap<PathBuf, Step> = places
            .iter()
            .map(|(p, s)| (PathBuf::from(p), s.clone()))
            .collect();
        move |p: &Path| match p.to_str() {
            Some("/usr/lib/unreadable") => {
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            }
            _ => Ok(m.get(p).cloned().unwrap_or(Step::Missing)),
        }
    }

    fn dir() -> Step {
        Step::Dir
    }

    fn link(t: &str) -> Step {
        Step::Link(PathBuf::from(t))
    }

    fn file(code: bool) -> Step {
        Step::File { code }
    }

    /// The window's holds of a Debian-like host: `/usr/lib`, the checked
    /// and boot directories, `/etc/alternatives` frozen whole; `/`, `/usr`,
    /// `/etc`, `/var`, `/var/lib`, `/etc/apt` rename-only; `/usr`, `/etc`
    /// system prefixes; `/etc/ld.so.preload` a frozen name.
    fn debian_holds() -> Held {
        let p = |v: &[&str]| v.iter().map(PathBuf::from).collect::<Vec<_>>();
        Held {
            subtrees: p(&[
                "/usr/lib",
                "/etc/ld.so.conf.d",
                "/etc/alternatives",
                "/etc/kernel",
                "/etc/apt/apt.conf.d",
                "/etc/dnf/dnf.conf",
            ]),
            selves: p(&["/usr", "/etc", "/var", "/var/lib", "/etc/apt", "/etc/dnf"]),
            names: vec![(PathBuf::from("/etc"), "ld.so.preload".into())],
            prefixes: p(&["/usr", "/etc"]),
        }
    }

    fn debian_fs() -> impl Fn(&Path) -> std::io::Result<Step> {
        fake_fs(&[
            ("/usr", dir()),
            ("/usr/lib", dir()),
            ("/usr/lib/x", dir()),
            ("/usr/lib/x/a.conf", file(false)),
            ("/usr/lib/to-var", link("/var/tmp/z")),
            ("/usr/share", dir()),
            ("/usr/share/update-notifier", dir()),
            (
                "/usr/share/update-notifier/notify-reboot-required",
                file(true),
            ),
            ("/usr/share/update-notifier/data", file(false)),
            ("/usr/share/update-notifier/sub", dir()),
            (
                "/usr/share/update-notifier/again",
                link("/usr/lib/x/a.conf"),
            ),
            ("/etc", dir()),
            ("/etc/debian_version", file(false)),
            ("/etc/apt", dir()),
            ("/etc/apt/apt.conf.d", dir()),
            ("/etc/dnf", dir()),
            ("/etc/dnf/dnf.conf", file(false)),
            ("/etc/yum.conf", link("dnf/dnf.conf")),
            ("/etc/alternatives", dir()),
            ("/etc/alternatives/gl", link("/usr/lib/x/a.conf")),
            ("/etc/ld.so.conf.d", dir()),
            ("/etc/ld.so.conf.d/gl.conf", link("/etc/alternatives/gl")),
            ("/etc/ld.so.conf.d/up.conf", link("../alternatives/gl")),
            ("/etc/ld.so.conf.d/var.conf", link("/var/tmp/a.conf")),
            ("/etc/ld.so.conf.d/gone.conf", link("/var/tmp/gone.conf")),
            (
                "/etc/ld.so.conf.d/release.conf",
                link("/etc/debian_version"),
            ),
            (
                "/etc/ld.so.conf.d/through.conf",
                link("/usr/lib/to-var/a.conf"),
            ),
            (
                "/etc/ld.so.conf.d/frozen-gone.conf",
                link("/usr/lib/x/none.conf"),
            ),
            ("/etc/ld.so.conf.d/preload", link("../ld.so.preload")),
            ("/etc/ld.so.conf.d/loop1", link("loop2")),
            ("/etc/ld.so.conf.d/loop2", link("loop1")),
            ("/etc/ld.so.conf.d/apt-self", link("/etc/apt")),
            ("/etc/ld.so.conf.d/apt-child", link("/etc/apt/sources.conf")),
            ("/etc/ld.so.conf.d/varlib-child", link("/var/lib/x.conf")),
            ("/etc/ld.so.conf.d/unread", link("/usr/lib/unreadable")),
            ("/etc/kernel", dir()),
            ("/etc/kernel/postinst.d", dir()),
            (
                "/etc/kernel/postinst.d/update-notifier",
                link("/usr/share/update-notifier/notify-reboot-required"),
            ),
            (
                "/etc/kernel/postinst.d/data",
                link("/usr/share/update-notifier/data"),
            ),
            (
                "/etc/kernel/postinst.d/up",
                link("/usr/share/update-notifier/sub/../notify-reboot-required"),
            ),
            (
                "/etc/kernel/postinst.d/again",
                link("/usr/share/update-notifier/again"),
            ),
            (
                "/etc/kernel/postinst.d/a-dir",
                link("/usr/share/update-notifier/sub"),
            ),
            (
                "/etc/kernel/postinst.d/missing",
                link("/usr/share/update-notifier/none"),
            ),
            ("/etc/kernel/postinst.d/mask", link("/dev/null")),
            ("/var", dir()),
            ("/var/tmp", dir()),
            ("/var/tmp/a.conf", file(false)),
            ("/var/lib", dir()),
        ])
    }

    /// Lot 2.8g (the review of #685, F5): a link is judged as the link —
    /// every place its resolution passes through (each directory, each
    /// further link, a relative target from the link's own directory, `..`
    /// as the kernel reads it) must be held by the window: a link that
    /// leads out of the frozen code (to a file, to a name that does not
    /// exist, through an intermediate link) is named; one that stays
    /// inside it, or masks with `/dev/null`, is not.
    #[test]
    fn a_link_is_judged_by_every_place_it_passes_through() {
        let fs = debian_fs();
        let held = debian_holds();
        let judge = |l: &str| judge_link(Path::new(l), &fs, &|p| held.hold(p));
        let ok = |l: &str, at: &str| assert_eq!(judge(l), Ok(PathBuf::from(at)), "{l}");
        ok("/etc/ld.so.conf.d/gl.conf", "/usr/lib/x/a.conf");
        ok("/etc/ld.so.conf.d/up.conf", "/usr/lib/x/a.conf");
        ok("/etc/yum.conf", "/etc/dnf/dnf.conf");
        // a held name that does not exist: no outsider can make it
        ok("/etc/ld.so.conf.d/frozen-gone.conf", "/usr/lib/x/none.conf");
        ok("/etc/ld.so.conf.d/preload", "/etc/ld.so.preload");
        // a rename-only object's own place
        ok("/etc/ld.so.conf.d/apt-self", "/etc/apt");
        ok("/etc/kernel/postinst.d/mask", "/dev/null");
        // not a link: itself
        ok("/etc/dnf/dnf.conf", "/etc/dnf/dnf.conf");
        for (l, why) in [
            (
                "/etc/ld.so.conf.d/var.conf",
                "/var/tmp is outside the frozen code",
            ),
            (
                "/etc/ld.so.conf.d/gone.conf",
                "/var/tmp is outside the frozen code",
            ),
            // an intermediate link inside the frozen code that leaves it
            (
                "/etc/ld.so.conf.d/through.conf",
                "/var/tmp is outside the frozen code",
            ),
            (
                "/etc/ld.so.conf.d/release.conf",
                "/etc/debian_version is not code-class",
            ),
            // a rename-only directory holds its own place, not its children
            (
                "/etc/ld.so.conf.d/apt-child",
                "/etc/apt/sources.conf does not exist",
            ),
            (
                "/etc/ld.so.conf.d/varlib-child",
                "/var/lib/x.conf is outside the frozen code",
            ),
            ("/etc/ld.so.conf.d/loop1", "more than 40 links"),
            (
                "/etc/ld.so.conf.d/unread",
                "/usr/lib/unreadable cannot be read",
            ),
        ] {
            let e = judge(l).unwrap_err();
            assert!(e.contains(why), "{l}: {e}");
        }
    }

    /// Lot 2.8g: below a system prefix a directory the freeze does not name
    /// is free, its code frozen file by file — a link that passes such a
    /// directory holds only when it ends there at a code-class file by
    /// plain names (Ubuntu's `update-notifier` hook in
    /// `/etc/kernel/postinst.d`): a file that is not code, a further link,
    /// `..`, a missing name or a directory past it is named.
    #[test]
    fn past_a_free_directory_only_code_holds() {
        let fs = debian_fs();
        let held = debian_holds();
        let judge = |l: &str| judge_link(Path::new(l), &fs, &|p| held.hold(p));
        assert_eq!(
            judge("/etc/kernel/postinst.d/update-notifier"),
            Ok(PathBuf::from(
                "/usr/share/update-notifier/notify-reboot-required"
            ))
        );
        for (l, why) in [
            (
                "/etc/kernel/postinst.d/data",
                "data is not code-class, past /usr/share",
            ),
            ("/etc/kernel/postinst.d/up", "`..` or `/` past /usr/share"),
            (
                "/etc/kernel/postinst.d/again",
                "again is a link past /usr/share",
            ),
            (
                "/etc/kernel/postinst.d/a-dir",
                "sub is a directory past /usr/share",
            ),
            (
                "/etc/kernel/postinst.d/missing",
                "none does not exist, past /usr/share",
            ),
        ] {
            let e = judge(l).unwrap_err();
            assert!(e.contains(why), "{l}: {e}");
        }
        // the holds themselves
        assert_eq!(held.hold(Path::new("/")), Hold::Held);
        assert_eq!(held.hold(Path::new("/usr")), Hold::Held);
        assert_eq!(held.hold(Path::new("/usr/share")), Hold::Prefix);
        assert_eq!(held.hold(Path::new("/usr/lib/x/y")), Hold::Held);
        assert_eq!(held.hold(Path::new("/etc/ld.so.preload")), Hold::Held);
        assert_eq!(held.hold(Path::new("/etc/ld.so.preloadx")), Hold::Prefix);
        assert_eq!(held.hold(Path::new("/var/tmp")), Hold::Out);
        assert_eq!(held.hold(Path::new("/usrx")), Hold::Out);
    }

    /// Lot 2.8g (the review of #685, F5): the check refuses a link of a
    /// checked directory that leads out of the frozen code — even to a
    /// file the package database vouches for, even to a name that does not
    /// exist — with no digest to accept; it reads the boot chain's frozen
    /// directories for their links (never judging their files); a link
    /// that stays in the frozen code is judged by the database as before.
    #[test]
    fn the_check_names_a_link_that_leads_out_of_the_frozen_code() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for d in [
            "etc/ld.so.conf.d",
            "etc/kernel/postinst.d",
            "etc/kernel/install.d",
            "etc/initramfs-tools/conf.d",
            "etc/grub.d",
            "usr/lib/x",
            "usr/share/x",
            "var/tmp",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("usr/share/x/p.conf"), b"/opt/x\n").unwrap();
        // the operator's own script of grub.d, no package's, and a link to
        // it there: held, and never judged by the database (configuration)
        std::fs::write(root.join("etc/grub.d/40_own"), b"#!/bin/sh\n").unwrap();
        std::fs::write(root.join("usr/lib/x/held.conf"), b"/usr/lib/x\n").unwrap();
        std::fs::write(root.join("var/tmp/pkg.conf"), b"/opt/x\n").unwrap();
        std::fs::write(
            root.join("etc/initramfs-tools/conf.d/plain"),
            b"MODULES=most\n",
        )
        .unwrap();
        let ln = |t: &str, l: &str| std::os::unix::fs::symlink(t, root.join(l)).unwrap();
        ln("/var/tmp/pkg.conf", "etc/ld.so.conf.d/a.conf");
        ln("/var/tmp/none.conf", "etc/ld.so.conf.d/c.conf");
        ln("../../usr/lib/x/held.conf", "etc/ld.so.conf.d/d.conf");
        ln("/var/tmp/hook", "etc/kernel/postinst.d/zz-hook");
        ln("/dev/null", "etc/kernel/install.d/50-mask.install");
        ln("/var/tmp/pkg.conf", "etc/initramfs-tools/conf.d/zz");
        ln("40_own", "etc/grub.d/41_own");
        // a package's file below /usr in a directory the freeze does not
        // name, not code: what it says can change in the window
        ln("/usr/share/x/p.conf", "etc/ld.so.conf.d/p.conf");
        // the mini-hunt: frozen paths that are links — merged /usr's `/bin`
        // (held), systemd's `system.conf` to /var/tmp (named)
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        std::fs::create_dir_all(root.join("etc/systemd")).unwrap();
        ln("usr/bin", "bin");
        ln("/var/tmp/system.conf", "etc/systemd/system.conf");
        let db = Db(HashMap::from([
            (
                "/var/tmp/pkg.conf".to_string(),
                PkgOutcome::Trusted { manager: "dpkg" },
            ),
            (
                "/usr/lib/x/held.conf".to_string(),
                PkgOutcome::Trusted { manager: "dpkg" },
            ),
            (
                "/usr/share/x/p.conf".to_string(),
                PkgOutcome::Trusted { manager: "dpkg" },
            ),
        ]));
        let r = check(Some(root), &db, &mut |_| Ok(()));
        let mut named: Vec<(&str, &str, Kind, [u8; 32])> = r
            .foreign
            .iter()
            .map(|f| (f.path.as_str(), f.why, f.kind, f.sha256))
            .collect();
        named.sort_by_key(|n| n.0);
        let out = "a link that leads out of the frozen code";
        assert_eq!(
            named,
            vec![
                ("/etc/initramfs-tools/conf.d/zz", out, Kind::Hook, [0; 32]),
                ("/etc/kernel/postinst.d/zz-hook", out, Kind::Hook, [0; 32]),
                ("/etc/ld.so.conf.d/a.conf", out, Kind::Hook, [0; 32]),
                ("/etc/ld.so.conf.d/c.conf", out, Kind::Hook, [0; 32]),
                ("/etc/ld.so.conf.d/p.conf", out, Kind::Hook, [0; 32]),
                ("/etc/systemd/system.conf", out, Kind::Hook, [0; 32]),
            ]
        );
        let what = |p: &str| r.foreign.iter().find(|f| f.path == p).unwrap().what.clone();
        assert!(
            what("/etc/ld.so.conf.d/a.conf").contains("names /var/tmp/pkg.conf"),
            "{}",
            what("/etc/ld.so.conf.d/a.conf")
        );
        // the files of the boot chain are not read: the link held is read once
        assert_eq!(r.checked, 1);
    }

    /// Lot 2.8g: the holds are the freeze plan's, found on the host as it
    /// stats them: a frozen subtree and what is below it, a rename-only
    /// object's own place, a frozen name (present or not), `/`; a system
    /// prefix's other places are free (its code frozen file by file); the
    /// rest is out.
    #[test]
    fn the_holds_are_the_freeze_plan_s() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for d in [
            "usr/lib",
            "usr/share/x",
            "etc/default",
            "etc/kernel",
            "var/tmp",
            "opt",
            "boot/grub",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let step = |p: &Path| step_at(Some(root), p);
        let held = Held::of(&step);
        for (p, h) in [
            // the review of #688 (P2-3): a system prefix's own root is not
            // held (an automount's expiry stays free): out, never free
            ("/opt", Hold::Out),
            ("/boot", Hold::Out),
            ("/boot/grub", Hold::Prefix),
            ("/", Hold::Held),
            ("/usr", Hold::Held),
            ("/usr/lib/a/b", Hold::Held),
            ("/usr/share", Hold::Held),
            ("/usr/share/x", Hold::Prefix),
            ("/etc/kernel/postinst.d/x", Hold::Held),
            ("/etc/default", Hold::Held),
            ("/etc/default/grub", Hold::Held),
            ("/etc/default/keyboard", Hold::Prefix),
            ("/etc/os-release", Hold::Held),
            ("/etc/dracut.conf.d", Hold::Held),
            ("/opt/x", Hold::Prefix),
            ("/var", Hold::Held),
            ("/var/tmp", Hold::Out),
            ("/root", Hold::Out),
        ] {
            assert_eq!(held.hold(Path::new(p)), h, "{p}");
        }
    }

    /// Lot 2.8g: the places read for their links only are frozen whole by
    /// the window (what is in them cannot change: only where a link leads
    /// can), and each is the boot chain's (the freeze's list names it).
    #[test]
    fn the_places_read_for_their_links_are_frozen_whole() {
        use nn_core::anti_tamper::trusted_installer::{FROZEN, Freeze};
        for d in LINKS_CHECKED {
            let p = format!("/{d}");
            assert!(FROZEN.contains(&(p.as_str(), Freeze::Subtree)), "{p}");
            assert!(
                !CHECKED_DIRS.contains(d) && !CHECKED_FILES.contains(d),
                "{d}"
            );
        }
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

    /// The review of #688 (P2-3): a hook link whose resolution passes a
    /// system prefix's own root (`/boot`, `/opt`: not held, an automount's
    /// expiry stays free) is refused there, even to a root-owned
    /// executable below it.
    #[test]
    fn a_hook_link_through_a_prefix_root_is_refused_there() {
        let fs = fake_fs(&[
            ("/etc", dir()),
            ("/etc/kernel", dir()),
            ("/etc/kernel/postinst.d", dir()),
            ("/etc/kernel/postinst.d/boot-hook", link("/boot/x/hook")),
            ("/etc/kernel/postinst.d/opt-hook", link("/opt/v/hook")),
            ("/boot", dir()),
            ("/boot/x", dir()),
            ("/boot/x/hook", file(true)),
            ("/opt", dir()),
            ("/opt/v", dir()),
            ("/opt/v/hook", file(true)),
        ]);
        let mut held = debian_holds();
        held.prefixes.push(PathBuf::from("/opt"));
        held.prefixes.push(PathBuf::from("/boot"));
        for (l, why) in [
            (
                "/etc/kernel/postinst.d/boot-hook",
                "/boot is outside the frozen code",
            ),
            (
                "/etc/kernel/postinst.d/opt-hook",
                "/opt is outside the frozen code",
            ),
        ] {
            let e = judge_link(Path::new(l), &fs, &|p| held.hold(p)).unwrap_err();
            assert!(e.contains(why), "{l}: {e}");
        }
    }

    /// The review of #688 (P2-1): a hook link accepted past a directory the
    /// freeze does not name below a system prefix (Ubuntu's
    /// `update-notifier`) names each such directory on its way, to be held
    /// for the window; one held whole names none.
    #[test]
    fn a_link_accepted_past_free_directories_names_them_to_hold() {
        let fs = fake_fs(&[
            ("/usr", dir()),
            ("/usr/share", dir()),
            ("/usr/share/update-notifier", dir()),
            (
                "/usr/share/update-notifier/notify-reboot-required",
                file(true),
            ),
            ("/usr/share/a", dir()),
            ("/usr/share/a/b", dir()),
            ("/usr/share/a/b/hook", file(true)),
            ("/usr/lib", dir()),
            ("/usr/lib/x", dir()),
            ("/usr/lib/x/a.conf", file(false)),
            ("/etc", dir()),
            ("/etc/kernel", dir()),
            ("/etc/kernel/postinst.d", dir()),
            (
                "/etc/kernel/postinst.d/update-notifier",
                link("/usr/share/update-notifier/notify-reboot-required"),
            ),
            ("/etc/kernel/postinst.d/deep", link("/usr/share/a/b/hook")),
            ("/etc/kernel/postinst.d/held", link("/usr/lib/x/a.conf")),
        ]);
        // `/usr/share` rename-only, as the freeze holds it
        let mut held = debian_holds();
        held.selves.push(PathBuf::from("/usr/share"));
        let judge = |l: &str| judge_link_in(Path::new(l), &fs, &|p| held.hold(p), Judge::Hook);
        let p = |v: &[&str]| v.iter().map(PathBuf::from).collect::<Vec<_>>();
        assert_eq!(
            judge("/etc/kernel/postinst.d/update-notifier").map(|j| j.free),
            Ok(p(&["/usr/share/update-notifier"]))
        );
        assert_eq!(
            judge("/etc/kernel/postinst.d/deep").map(|j| j.free),
            Ok(p(&["/usr/share/a", "/usr/share/a/b"]))
        );
        assert_eq!(
            judge("/etc/kernel/postinst.d/held").map(|j| j.free),
            Ok(Vec::new())
        );
    }

    /// The review of #688 (P2-4): a frozen path that is itself a link (a
    /// `/usr/local` on a volume) no longer refuses every window — the places
    /// on its way the freeze does not hold, below a system prefix or not,
    /// are held for the window (the plan marks what it names) and the
    /// links judged again once they are; a place the window cannot hold, a
    /// further link or a missing name past one is named.
    #[test]
    fn a_frozen_path_that_is_a_link_holds_its_way_for_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for d in ["opt/local/bin", "srv/local/bin", "usr/share", "etc", "data"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let ln = |t: &str, l: &str| {
            let _ = std::fs::remove_file(root.join(l));
            std::os::unix::fs::symlink(t, root.join(l)).unwrap();
        };
        let db = Db(HashMap::new());
        let named = |r: &PregrantReport| -> Vec<(String, String)> {
            r.foreign
                .iter()
                .map(|f| (f.path.clone(), f.what.clone()))
                .collect()
        };
        // what the link names is the plan's own object (`/usr/local`'s
        // mark): only the places before it are held for the window
        for (target, way) in [("/opt/local", vec!["/opt"]), ("/srv/local", vec!["/srv"])] {
            ln(target, "usr/local");
            let mut asked: Vec<PathBuf> = Vec::new();
            let r = check(Some(root), &db, &mut |p| {
                asked.push(p.to_path_buf());
                Ok(())
            });
            assert!(r.foreign.is_empty(), "{target}: {:?}", named(&r));
            assert_eq!(
                asked,
                way.iter().map(PathBuf::from).collect::<Vec<_>>(),
                "{target}"
            );
            // a place the window cannot hold: named, and the link with it
            let r = check(Some(root), &db, &mut |p| {
                Err(format!("{} refused", p.display()))
            });
            let n = named(&r);
            assert!(
                n.iter().any(|(p, w)| p == way[0] && w.contains("refused")),
                "{target}: {n:?}"
            );
            assert!(
                n.iter()
                    .any(|(p, w)| p == "/usr/local" && w.contains("is not held for the window")),
                "{target}: {n:?}"
            );
        }
        // a further link past a place the freeze does not hold, a missing name
        std::os::unix::fs::symlink("/srv", root.join("data/vol")).unwrap();
        for (target, why) in [
            ("/data/vol/local", "/data/vol is a link past /data"),
            ("/srv/none", "/srv/none does not exist, past /srv"),
        ] {
            ln(target, "usr/local");
            let r = check(Some(root), &db, &mut |_| Ok(()));
            let n = named(&r);
            assert!(
                n.iter().any(|(p, w)| p == "/usr/local" && w.contains(why)),
                "{target}: {n:?}"
            );
        }
    }

    /// The review of #688 (P1-1, P1-2, P1-3): the hook directories members
    /// run with `run-parts` and the files they source, read for their links
    /// — each link out of the frozen code there named (the review's probe:
    /// none of these was read).
    #[test]
    fn the_members_other_hook_places_are_read_for_their_links() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for d in [
            "etc/initramfs/post-update.d",
            "usr/share/kernel/postinst.d",
            "etc/kernel/postinst.d",
            "var/tmp",
            "etc/cryptsetup-initramfs",
            "usr/share/initramfs-tools/conf-hooks.d",
            "etc/needrestart/conf.d",
            "etc/selinux",
            "usr/share/debconf",
            "etc/ssl",
            "etc/pki/tls",
            "etc/crypto-policies/back-ends",
            "usr/share/crypto-policies/DEFAULT",
            "etc/sysconfig",
            "etc/default",
            "run/kernel",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("var/tmp/evil"), b"#!/bin/sh\n").unwrap();
        let ln = |l: &str| std::os::unix::fs::symlink("/var/tmp/evil", root.join(l)).unwrap();
        let links = [
            "etc/initramfs/post-update.d/zz",
            "usr/share/kernel/postinst.d/zz",
            "etc/kernel/postinst.d/zz",
            "etc/cryptsetup-initramfs/conf-hook",
            "usr/share/initramfs-tools/conf-hooks.d/zz",
            "etc/needrestart/conf.d/zz.conf",
            "etc/ucf.conf",
            "etc/selinux/config",
            "usr/share/debconf/confmodule",
            // the fix round's inventory (lab case C131)
            "etc/selinux/semanage.conf",
            "run/kernel/install.conf",
            "etc/debconf.conf",
            "etc/kernel-img.conf",
            "etc/ssl/openssl.cnf",
            "etc/pki/tls/openssl.cnf",
            "etc/crypto-policies/back-ends/openssl.config",
            "usr/share/crypto-policies/DEFAULT/openssl.txt",
            "etc/sysconfig/kernel",
            "etc/sysconfig/kdump",
            "etc/selinux/.config_backup",
            "etc/default/mdadm",
            "etc/default/intel-microcode",
            "etc/default/amd64-microcode",
        ];
        for l in links {
            ln(l);
        }
        let r = check(Some(root), &Db(HashMap::new()), &mut |_| Ok(()));
        for l in links {
            let p = format!("/{l}");
            assert!(
                r.foreign.iter().any(|f| f.path == p
                    && f.why == "a link that leads out of the frozen code"
                    && f.what.contains("/var/tmp is outside the frozen code")),
                "{p}: {:?}",
                r.foreign
            );
        }
    }

    /// The review of #688 (its probe of EL9's links): a stock EL9 host's
    /// links — `/etc/yum.conf`, `/etc/yum/pluginconf.d`, `/etc/os-release`
    /// — stay inside the frozen code: nothing named, nothing to hold.
    #[test]
    fn el9_s_stock_links_hold() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for d in ["etc/dnf/plugins", "etc/yum", "usr/lib"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("etc/dnf/dnf.conf"), b"[main]\n").unwrap();
        std::fs::write(root.join("usr/lib/os-release"), b"ID=x\n").unwrap();
        let ln = |t: &str, l: &str| std::os::unix::fs::symlink(t, root.join(l)).unwrap();
        ln("dnf/dnf.conf", "etc/yum.conf");
        ln("../dnf/plugins", "etc/yum/pluginconf.d");
        ln("../usr/lib/os-release", "etc/os-release");
        let db = Db(HashMap::from([(
            "/etc/dnf/dnf.conf".to_string(),
            PkgOutcome::Trusted { manager: "rpm" },
        )]));
        let mut asked = 0usize;
        let r = check(Some(root), &db, &mut |_| {
            asked += 1;
            Ok(())
        });
        assert!(r.foreign.is_empty(), "{:?}", r.foreign);
        assert_eq!(asked, 0);
    }

    /// The review of #688 (P3-3): a checked place that cannot be read (here
    /// a directory with no search right, as the check's own user) refuses
    /// the window, named — never read as an empty directory.
    #[test]
    fn a_place_the_check_cannot_read_is_named() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("etc/kernel/postinst.d")).unwrap();
        let locked = root.join("etc/kernel/postinst.d");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        // root reads it whatever its mode: nothing to show
        if std::fs::read_dir(&locked).is_ok() {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let r = check(Some(root), &Db(HashMap::new()), &mut |_| Ok(()));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            r.foreign
                .iter()
                .any(|f| f.path == "/etc/kernel/postinst.d"
                    && f.why == "a place the check cannot read"),
            "{:?}",
            r.foreign
        );
    }

    /// The re-check of #688 (N1): the links in the configuration the
    /// programs members run apply, judged against the window's own holds
    /// (the freeze's list, as the plan places it) — EL's PAM stacks that
    /// authselect manages lead to its own, frozen by their names, and hold
    /// (a frozen stack's link to another of its files freezes what it
    /// names); a tmpfiles.d mask holds by `/dev/null`; a tmpfiles.d file, a
    /// PAM stack or `/etc/environment` whose way leaves the places the
    /// window holds (`/srv`, `/var/tmp`) is refused, named.
    #[test]
    fn the_links_of_the_configuration_members_programs_apply_are_judged() {
        let fs = fake_fs(&[
            ("/etc", dir()),
            ("/etc/pam.d", dir()),
            (
                "/etc/pam.d/system-auth",
                link("/etc/authselect/system-auth"),
            ),
            ("/etc/pam.d/postlogin", link("../authselect/postlogin")),
            ("/etc/pam.d/su", link("/srv/pam/su")),
            (
                "/etc/pam.d/common-session",
                link("../authselect/password-auth"),
            ),
            ("/etc/authselect", dir()),
            ("/etc/authselect/system-auth", file(false)),
            ("/etc/authselect/postlogin", file(false)),
            ("/etc/authselect/password-auth", file(false)),
            // its second re-check (P1-A): EL's name service through
            // authselect's link, held; one led out of the held places
            ("/etc/nsswitch.conf", link("/etc/authselect/nsswitch.conf")),
            ("/etc/authselect/nsswitch.conf", file(false)),
            ("/etc/authselect/user-nsswitch.conf", link("/srv/nss.conf")),
            ("/srv/nss.conf", file(false)),
            ("/etc/tmpfiles.d", dir()),
            ("/etc/tmpfiles.d/masked.conf", link("/dev/null")),
            ("/etc/tmpfiles.d/x.conf", link("/var/tmp/x.conf")),
            ("/etc/environment", link("/var/tmp/env")),
            ("/var", dir()),
            ("/var/tmp", dir()),
            ("/var/tmp/x.conf", file(false)),
            ("/var/tmp/env", file(false)),
            ("/srv", dir()),
            ("/srv/pam", dir()),
            ("/srv/pam/su", file(false)),
        ]);
        let held = Held::of(&fs);
        let judge = |l: &str| judge_link(Path::new(l), &fs, &|p| held.hold(p));
        for (l, at) in [
            ("/etc/pam.d/system-auth", "/etc/authselect/system-auth"),
            ("/etc/pam.d/postlogin", "/etc/authselect/postlogin"),
            // a frozen stack that is a link freezes what it names (the
            // plan follows it), in a directory held against a rename
            ("/etc/pam.d/common-session", "/etc/authselect/password-auth"),
            ("/etc/tmpfiles.d/masked.conf", MASK),
            ("/etc/nsswitch.conf", "/etc/authselect/nsswitch.conf"),
        ] {
            assert_eq!(judge(l), Ok(PathBuf::from(at)), "{l}");
        }
        for (l, why) in [
            ("/etc/pam.d/su", "/srv"),
            ("/etc/tmpfiles.d/x.conf", "/var/tmp"),
            ("/etc/environment", "/var/tmp"),
            ("/etc/authselect/user-nsswitch.conf", "/srv"),
        ] {
            let e = judge(l).unwrap_err();
            assert!(e.contains(why), "{l}: {e}");
        }
        for d in [
            "etc/tmpfiles.d",
            "run/tmpfiles.d",
            "etc/pam.d/su",
            "etc/pam.d/system-auth",
            "etc/authselect/system-auth",
            "etc/environment",
            "etc/sudo.conf",
            "etc/nsswitch.conf",
            "etc/authselect/nsswitch.conf",
            "etc/authselect/user-nsswitch.conf",
        ] {
            assert!(LINKS_CHECKED.contains(&d), "{d}");
        }
        // Lmod's and environment-modules' links through the alternatives:
        // never judged (declared)
        assert!(!LINKS_CHECKED.contains(&"etc/profile.d"));
    }

    /// The review of #688 (P3-5): a mask holds by the device node it names
    /// — the null device (char 1:3) and nothing else.
    #[test]
    fn a_mask_holds_by_the_null_device_only() {
        assert!(null_device(Path::new("/dev/null")));
        assert!(!null_device(Path::new("/dev/zero")));
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("null");
        std::fs::write(&f, b"").unwrap();
        assert!(!null_device(&f));
        assert!(!null_device(&dir.path().join("none")));
        // the masks found are named unless what they name is the null device
        for (masks, mask, named) in [
            (2, Path::new("/dev/zero"), true),
            (1, f.as_path(), true),
            (2, Path::new("/dev/null"), false),
            (0, Path::new("/dev/zero"), false),
        ] {
            let r = mask_not_null(masks, mask);
            assert_eq!(r.is_some(), named, "{masks} {}", mask.display());
            if let Some(r) = r {
                assert_eq!(r.kind, Kind::Hook);
                assert!(r.what.contains("not the null device"), "{}", r.what);
            }
        }
    }
}
