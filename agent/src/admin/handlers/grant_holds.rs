//! Lot 2.8e (D5's alias model, A1): what holds the frozen system code at a
//! tree grant beyond the freeze's hooks, read while the grant is pending —
//! the freeze already in force for every outsider, so none can be made
//! anew in the meantime:
//!
//! * a mount whose mount point is on or below a frozen subtree or a path
//!   the pre-grant check reads ([`covers`]): the check reads by path and
//!   would read the cover, the window's marks would land on it (`stat`
//!   follows it), and what it hides could show through later;
//! * an overlay whose upper layer or work directory is in a held path
//!   ([`overlays_on_held`]) — PID 1's namespace's, and (best effort, not a
//!   proof: a namespace no process is in is not met) every other mount
//!   namespace a process of `/proc` is in ([`namespace_overlays`]).
//!
//! Either refuses the grant, signed with what was found
//! (`trusted_installer_tree_grant_refused`). The review of #685 (F2): the
//! writable shared mappings of the frozen code are no longer looked for in
//! the processes' `maps` (a list read once cannot prove one absent) — the
//! census counts them from the kernel's own count of each frozen file
//! (`nn_linux::anti_tamper::census`).

use nn_core::anti_tamper::trusted_installer::{FROZEN, Freeze};

/// One mount of a `mountinfo` (proc(5)): its id, its super block's device
/// (`major:minor`, as `/proc/<pid>/maps` gives a mapping's), its root in
/// its file system, its mount point, its type and its super block's
/// options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::admin) struct Mount {
    pub id: u32,
    pub dev: (u32, u32),
    pub root: String,
    pub point: String,
    pub fstype: String,
    pub superopts: String,
}

/// The octal escapes `mountinfo` and `maps` write (`\040`, `\012` …) undone.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let octal = b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c));
        let v = if octal {
            u16::from(b[i + 1] - b'0') * 64
                + u16::from(b[i + 2] - b'0') * 8
                + u16::from(b[i + 3] - b'0')
        } else {
            u16::MAX
        };
        if let Ok(byte) = u8::try_from(v) {
            out.push(byte);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The mounts of a `mountinfo`, in its order (a later mount at the same
/// point is above an earlier one). A line not understood is left out.
pub(in crate::admin) fn parse_mountinfo(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|l| {
            let (left, right) = l.split_once(" - ")?;
            let f: Vec<&str> = left.split(' ').collect();
            if f.len() < 6 {
                return None;
            }
            let (ma, mi) = f[2].split_once(':')?;
            let mut r = right.splitn(3, ' ');
            let fstype = r.next()?.to_string();
            let _source = r.next();
            Some(Mount {
                id: f[0].parse().ok()?,
                dev: (ma.parse().ok()?, mi.parse().ok()?),
                root: unescape(f[3]),
                point: unescape(f[4]),
                fstype,
                superopts: r.next().unwrap_or("").to_string(),
            })
        })
        .collect()
}

/// `path` is `base` or below it (absolute paths, no trailing `/`).
fn at_or_below(path: &str, base: &str) -> bool {
    base == "/" || path == base || path.strip_prefix(base).is_some_and(|r| r.starts_with('/'))
}

/// [`at_or_below`] for a `pattern` with a `*` in one or more of its
/// components (`/etc/python3*`: any name starting `python3`).
fn glob_at_or_below(path: &str, pattern: &str) -> bool {
    if !pattern.contains('*') {
        return at_or_below(path, pattern);
    }
    let mut p = path.split('/').filter(|c| !c.is_empty());
    for want in pattern.split('/').filter(|c| !c.is_empty()) {
        let Some(got) = p.next() else {
            return false;
        };
        let ok = match want.split_once('*') {
            Some((pre, post)) => {
                got.len() >= pre.len() + post.len() && got.starts_with(pre) && got.ends_with(post)
            }
            None => got == want,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// The paths a cover may not sit on or below at the grant: every frozen
/// subtree (and its canonical path: `/bin` is `/usr/bin` on a merged-`/usr`
/// host, `canon`), and every file and directory the pre-grant check reads.
pub(in crate::admin) fn held_paths(canon: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |p: String| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    let checked = super::pregrant::CHECKED_DIRS
        .iter()
        .chain(super::pregrant::CHECKED_FILES)
        .map(|d| format!("/{d}"));
    let subtrees = FROZEN
        .iter()
        .filter(|(_, h)| *h == Freeze::Subtree)
        .map(|(p, _)| (*p).to_string());
    for p in subtrees.chain(checked) {
        if let Some(c) = canon(&p) {
            push(c);
        }
        push(p);
    }
    for (d, _) in super::pregrant::STARTUP_DIRS {
        push(format!("/{d}"));
    }
    out
}

/// The mounts of PID 1's namespace (`mounts`) whose mount point is on or
/// below a path of `held` ([`held_paths`]), each named (its point, type
/// and id). A mount above them (`/usr`, `/var`, `/boot` on a file system
/// of their own) is a host's layout: it is held in the window by the
/// kernel (`tree_frz_umount`: by its id, and at its place whatever peer
/// group an unmount would reach it through — the re-check of #685, N1),
/// never refused here.
pub(in crate::admin) fn covers(mounts: &[Mount], held: &[String]) -> Vec<String> {
    mounts
        .iter()
        .filter(|m| held.iter().any(|h| glob_at_or_below(&m.point, h)))
        .map(|m| format!("{} ({}, mount {})", m.point, m.fstype, m.id))
        .collect()
}

/// The overlays of `mounts` whose upper layer (or work directory) is on or
/// below a path of `held` — a frozen subtree written through another name;
/// or is not an absolute path (where it is cannot be told). Each named.
pub(in crate::admin) fn overlays_on_held(mounts: &[Mount], held: &[String]) -> Vec<String> {
    mounts
        .iter()
        .filter(|m| m.fstype == "overlay")
        .filter_map(|m| {
            let layers: Vec<String> = m
                .superopts
                .split(',')
                .filter_map(|o| {
                    o.strip_prefix("upperdir=")
                        .or_else(|| o.strip_prefix("workdir="))
                })
                .map(unescape)
                .collect();
            let bad = layers
                .iter()
                .find(|l| !l.starts_with('/') || held.iter().any(|h| glob_at_or_below(l, h)))?;
            Some(format!(
                "the overlay at {} (mount {}) writes to {bad}",
                m.point, m.id
            ))
        })
        .collect()
}

/// The mount namespaces of the host's processes (`/proc`), or a test's.
pub(in crate::admin) trait Namespaces {
    /// The process ids, in `/proc`'s order.
    fn pids(&self) -> std::result::Result<Vec<u32>, String>;
    /// `pid`'s mount namespace (`/proc/<pid>/ns/mnt`'s link); `None`: the
    /// process is gone.
    fn mnt_ns(&self, pid: u32) -> std::result::Result<Option<String>, String>;
    /// `pid`'s `mountinfo`; `None`: the process is gone.
    fn mountinfo(&self, pid: u32) -> std::result::Result<Option<String>, String>;
}

/// The most findings named.
const FINDINGS_MAX: usize = 4;

/// The overlays writing to a path of `held` in every mount namespace a
/// process of `host` is in, PID 1's aside (the caller's): the namespaces
/// read, and each overlay found (or namespace that could not be read)
/// named, at most [`FINDINGS_MAX`]. The review of #685 (F6): a process
/// that ends while it is read is passed over, never a refusal — its
/// namespace is read through another process of it, or is gone with it.
pub(in crate::admin) fn namespace_overlays(
    host: &dyn Namespaces,
    held: &[String],
) -> (usize, Vec<String>) {
    let mut found = Vec::new();
    let pids = match host.pids() {
        Ok(p) => p,
        Err(e) => return (0, vec![format!("/proc not read: {e}")]),
    };
    let pid1 = match host.mnt_ns(1) {
        Ok(Some(n)) => n,
        Ok(None) => return (0, vec!["PID 1's mount namespace unread".to_string()]),
        Err(e) => return (0, vec![format!("PID 1's mount namespace: {e}")]),
    };
    let mut seen: std::collections::HashSet<String> = [pid1].into_iter().collect();
    for pid in pids {
        let ns = match host.mnt_ns(pid) {
            Ok(Some(n)) => n,
            Ok(None) => continue,
            Err(e) => {
                found.push(format!("pid {pid}'s mount namespace: {e}"));
                if found.len() >= FINDINGS_MAX {
                    break;
                }
                continue;
            }
        };
        if seen.contains(&ns) {
            continue;
        }
        match host.mountinfo(pid) {
            Ok(Some(t)) => {
                seen.insert(ns);
                for f in overlays_on_held(&parse_mountinfo(&t), held) {
                    found.push(format!("pid {pid}'s mount namespace: {f}"));
                }
            }
            // gone meanwhile: another process of its namespace, or none
            Ok(None) => {}
            Err(e) => found.push(format!("pid {pid}'s mount namespace: {e}")),
        }
        if found.len() >= FINDINGS_MAX {
            break;
        }
    }
    found.truncate(FINDINGS_MAX);
    (seen.len(), found)
}

/// The host's `/proc`, beneath the anchored view.
struct ProcNamespaces;

/// Gone: the process ended while it was read (`ENOENT`, `ESRCH`, or
/// `EINVAL` from a namespace link of an exiting task).
fn ended(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound
        || matches!(e.raw_os_error(), Some(libc::ESRCH | libc::EINVAL))
}

impl Namespaces for ProcNamespaces {
    fn pids(&self) -> std::result::Result<Vec<u32>, String> {
        let dir = antitamper_bpf::kernel_roots::read_dir("/proc").map_err(|e| e.to_string())?;
        Ok(dir
            .iter()
            .filter_map(|e| e.to_str()?.parse::<u32>().ok())
            .collect())
    }

    fn mnt_ns(&self, pid: u32) -> std::result::Result<Option<String>, String> {
        match antitamper_bpf::kernel_roots::read_link(format!("/proc/{pid}/ns/mnt")) {
            Ok(l) => Ok(Some(l.display().to_string())),
            Err(e) if ended(&e) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn mountinfo(&self, pid: u32) -> std::result::Result<Option<String>, String> {
        match antitamper_bpf::kernel_roots::read_all(format!("/proc/{pid}/mountinfo")) {
            Ok(b) => Ok(Some(String::from_utf8_lossy(&b).into_owned())),
            Err(e) if ended(&e) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// A text of a process's `/proc` entry, beneath the anchored view:
/// `Ok(None)` when the process is gone (`ENOENT`, `ESRCH`); any other
/// failure is the caller's to refuse on.
fn proc_text(path: &str) -> std::io::Result<Option<String>> {
    match antitamper_bpf::kernel_roots::read_all(path) {
        Ok(b) => Ok(Some(String::from_utf8_lossy(&b).into_owned())),
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                || e.raw_os_error() == Some(libc::ESRCH) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// What the grant reads of the host here.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(in crate::admin) struct HoldsReport {
    /// [`covers`]' findings, and PID 1's overlays on a held path.
    pub covers: Vec<String>,
    /// [`namespace_overlays`]' findings.
    pub overlays: Vec<String>,
    /// The mount namespaces read.
    pub namespaces: usize,
    /// How long it took.
    pub millis: u64,
}

/// The holds of the frozen code on this host ([`HoldsReport`]), read while
/// the grant is pending.
pub(in crate::admin) fn check() -> HoldsReport {
    let t0 = std::time::Instant::now();
    let millis =
        |t0: std::time::Instant| u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
    let canon = |p: &str| {
        std::fs::canonicalize(p)
            .ok()
            .map(|c| c.display().to_string())
    };
    let pid1 = match proc_text("/proc/1/mountinfo") {
        Ok(Some(t)) => parse_mountinfo(&t),
        unread => {
            let e = match unread {
                Err(e) => e.to_string(),
                _ => "gone".to_string(),
            };
            return HoldsReport {
                covers: vec![format!(
                    "PID 1's mounts unread ({e}): nothing beneath them can be checked"
                )],
                ..HoldsReport::default()
            };
        }
    };
    let held = held_paths(&canon);
    let mut covers = covers(&pid1, &held);
    covers.extend(overlays_on_held(&pid1, &held));
    if !covers.is_empty() {
        return HoldsReport {
            covers,
            millis: millis(t0),
            ..HoldsReport::default()
        };
    }
    let (namespaces, overlays) = namespace_overlays(&ProcNamespaces, &held);
    HoldsReport {
        covers: Vec::new(),
        overlays,
        namespaces,
        millis: millis(t0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PID1: &str = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 0:21 / /run rw,nosuid shared:5 - tmpfs tmpfs rw,mode=755
24 22 8:2 / /boot rw,relatime shared:6 - ext4 /dev/sda2 rw
25 22 8:3 / /var rw,relatime shared:7 - ext4 /dev/sda3 rw
";

    fn canon(p: &str) -> Option<String> {
        // a merged-/usr host: the /lib* and /*bin names are links
        Some(match p {
            "/bin" | "/sbin" | "/lib" | "/lib64" => format!("/usr{p}"),
            _ => p.to_string(),
        })
    }

    #[test]
    fn mountinfo_lines_are_read_with_their_escapes() {
        let m = parse_mountinfo(
            "40 22 0:50 /a\\040b /mnt/x\\040y rw shared:9 master:2 - overlay overlay rw,upperdir=/u,workdir=/w\n\
             bad line\n",
        );
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].point, "/mnt/x y");
        assert_eq!(m[0].root, "/a b");
        assert_eq!((m[0].id, m[0].dev), (40, (0, 50)));
        assert_eq!(m[0].fstype, "overlay");
        assert!(m[0].superopts.contains("upperdir=/u"));
    }

    /// Lot 2.8e (A1): a mount on or below a frozen subtree (by its
    /// canonical path too) or a path the pre-grant check reads is a cover;
    /// one above them (`/usr`, `/var`, `/boot` of their own) is a layout.    /// Lot 2.8e (A1): a mount on or below a frozen subtree (by its
    /// canonical path too) or a path the pre-grant check reads is a cover;
    /// one above them (`/usr`, `/var`, `/boot` of their own) is a layout.
    #[test]
    fn a_cover_on_or_below_a_frozen_or_checked_path_is_named_and_a_layout_is_not() {
        let held = held_paths(&canon);
        let at = |point: &str| Mount {
            id: 99,
            dev: (0, 77),
            root: "/".into(),
            point: point.into(),
            fstype: "tmpfs".into(),
            superopts: String::new(),
        };
        for p in [
            "/etc/apt/apt.conf.d",
            "/etc/apt/apt.conf.d/99x",
            "/usr/lib/x86_64-linux-gnu",
            "/usr/lib",
            "/usr/bin/x",
            "/etc/ld.so.preload",
            "/etc/perl",
            "/etc/python3.12",
            "/usr/lib/python3/dist-packages",
            "/usr/local/lib/python3.12/dist-packages",
            "/var/lib/dpkg/info",
            "/run/systemd/system.conf.d",
        ] {
            assert_eq!(covers(&[at(p)], &held).len(), 1, "{p}");
        }
        for p in [
            "/",
            "/usr",
            "/var",
            "/boot",
            "/boot/efi",
            "/opt",
            "/usr/local",
            "/etc",
            "/run",
            "/run/user/1000",
            "/var/lib/docker",
            "/home",
            "/etc/apt",
            "/snap/core/1",
            "/etc/perlx",
            "/etc/python2.7",
        ] {
            assert!(covers(&[at(p)], &held).is_empty(), "{p}");
        }
        let named = covers(&[at("/etc/apt/apt.conf.d")], &held);
        assert!(
            named[0].contains("tmpfs") && named[0].contains("mount 99"),
            "{named:?}"
        );
    }

    /// A read of a test's process: its text, gone (`None`), or an error.
    type Read = Result<Option<String>, String>;

    /// A test's processes: `(pid, its namespace, its mountinfo)`.
    struct Ns(Vec<(u32, Read, Read)>);

    impl Namespaces for Ns {
        fn pids(&self) -> std::result::Result<Vec<u32>, String> {
            Ok(self.0.iter().map(|(p, _, _)| *p).collect())
        }
        fn mnt_ns(&self, pid: u32) -> std::result::Result<Option<String>, String> {
            self.0
                .iter()
                .find(|(p, _, _)| *p == pid)
                .map_or(Ok(None), |(_, n, _)| n.clone())
        }
        fn mountinfo(&self, pid: u32) -> std::result::Result<Option<String>, String> {
            self.0
                .iter()
                .find(|(p, _, _)| *p == pid)
                .map_or(Ok(None), |(_, _, m)| m.clone())
        }
    }

    /// Lot 2.8e (the adversarial pass): an overlay whose upper layer or
    /// work directory is in the frozen code (or a checked directory) is
    /// named wherever it is mounted — PID 1's namespace (the caller) or
    /// any other a process is in; a container's, a read-only one over the
    /// code (its lower layer), are not.
    #[test]
    fn an_overlay_writing_to_the_frozen_code_is_named_in_any_mount_namespace() {
        let held = held_paths(&canon);
        let at = |opts: &str| {
            parse_mountinfo(&format!(
                "90 22 0:99 / /root/ovl rw - overlay overlay {opts}\n"
            ))
        };
        for bad in [
            "rw,lowerdir=/root/low,upperdir=/usr/lib/x/up,workdir=/root/w",
            "rw,lowerdir=/root/low,upperdir=/root/up,workdir=/etc/apt/apt.conf.d/w",
            "rw,lowerdir=/root/low,upperdir=up,workdir=w",
            "rw,lowerdir=/root/low,upperdir=/etc/alternatives/u,workdir=/root/w",
        ] {
            assert_eq!(overlays_on_held(&at(bad), &held).len(), 1, "{bad}");
        }
        for good in [
            "rw,lowerdir=/var/lib/docker/overlay2/l/A,upperdir=/var/lib/docker/overlay2/x/diff,workdir=/var/lib/docker/overlay2/x/work",
            "ro,lowerdir=/usr/lib:/root/ext",
        ] {
            assert!(overlays_on_held(&at(good), &held).is_empty(), "{good}");
        }
        // in another namespace, met through a process of it
        let ovl = format!(
            "{PID1}91 22 0:98 / /mnt/o rw - overlay overlay rw,lowerdir=/root/l,upperdir=/usr/lib/u,workdir=/usr/lib/w\n"
        );
        let host = Ns(vec![
            (1, Ok(Some("mnt:[1]".into())), Ok(Some(PID1.into()))),
            (900, Ok(Some("mnt:[9]".into())), Ok(Some(ovl))),
        ]);
        let (n, got) = namespace_overlays(&host, &held);
        assert_eq!(n, 2);
        assert!(
            got.len() == 1
                && got[0].starts_with("pid 900's mount namespace: the overlay at /mnt/o"),
            "{got:?}"
        );
    }

    /// The review of #685 (F6): a process that ends while it is read — its
    /// namespace link gone, or its `mountinfo` — is passed over, its
    /// namespace read through another process of it; a namespace that
    /// cannot be read for any other reason refuses, named.
    #[test]
    fn a_process_that_ends_while_read_is_passed_over_and_an_unreadable_namespace_is_named() {
        let held = held_paths(&canon);
        let ovl = format!(
            "{PID1}91 22 0:98 / /mnt/o rw - overlay overlay rw,lowerdir=/root/l,upperdir=/usr/lib/u,workdir=/usr/lib/w\n"
        );
        let host = Ns(vec![
            (1, Ok(Some("mnt:[1]".into())), Ok(Some(PID1.into()))),
            // ended between the list and its link, then between its link
            // and its mounts
            (700, Ok(None), Ok(None)),
            (800, Ok(Some("mnt:[9]".into())), Ok(None)),
            (801, Ok(Some("mnt:[9]".into())), Ok(Some(ovl))),
            (802, Ok(Some("mnt:[7]".into())), Ok(Some(PID1.into()))),
        ]);
        let (n, got) = namespace_overlays(&host, &held);
        assert_eq!(n, 3, "PID 1's, 801's, 802's");
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].starts_with("pid 801's"), "{got:?}");
        let host = Ns(vec![
            (1, Ok(Some("mnt:[1]".into())), Ok(Some(PID1.into()))),
            (900, Err("Permission denied".into()), Ok(None)),
            (
                901,
                Ok(Some("mnt:[5]".into())),
                Err("Permission denied".into()),
            ),
        ]);
        let (_, got) = namespace_overlays(&host, &held);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(
            got.iter().all(|g| g.contains("Permission denied")),
            "{got:?}"
        );
        // an exiting task's namespace link: EINVAL, passed over
        assert!(ended(&std::io::Error::from_raw_os_error(libc::EINVAL)));
        assert!(ended(&std::io::Error::from_raw_os_error(libc::ESRCH)));
        assert!(!ended(&std::io::Error::from_raw_os_error(libc::EACCES)));
    }
}
