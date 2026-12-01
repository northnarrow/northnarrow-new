//! What the feedback report reads of the host: files only. The kernel's
//! views (`/proc`, `/sys`) and `os-release` through the host's
//! [`HostFiles`] (the agent's anchored kernel roots; a test's fixture), the
//! agent's chains and policy by path. It opens no socket and runs no
//! program.
//!
//! The actor index is here too: the class of a detection's actor and, for a
//! well-known distro program in a standard system directory, its name.

use std::path::{Path, PathBuf};
use std::time::Duration;

use std::io::ErrorKind;

use super::{Inputs, Read, Sample};
pub use crate::host::HostFiles;

/// Where the report reads.
#[derive(Debug, Clone)]
pub struct Paths {
    /// The detections chain's active file (its archives beside it).
    pub detections: PathBuf,
    /// The heartbeat chain's active file.
    pub heartbeat: PathBuf,
    /// The audit chain.
    pub audit_log: PathBuf,
    /// The signed rule policy file.
    pub rule_policy: PathBuf,
}

/// The longest line read (a longer one is skipped).
const MAX_LINE: usize = 1 << 20;
/// The most bytes read of one chain, every file together.
const MAX_CHAIN_BYTES: u64 = 512 << 20;

/// Read the host (`files`, and the chains at `paths`) for a report of the
/// `days` days up to `today` (days since 1970-01-01): `samples` samples of
/// NorthNarrow's processes, `interval` apart.
pub fn collect(
    files: &dyn HostFiles,
    paths: &Paths,
    today: i64,
    days: u32,
    samples: u32,
    interval: Duration,
) -> Inputs {
    let from = super::window_start(today, days);
    let text = |p: &str| files.read_to_string(Path::new(p)).map_err(|e| e.kind());
    Inputs {
        today,
        os_release: text("/etc/os-release").or_else(|_| text("/usr/lib/os-release")),
        kernel_release: text("/proc/sys/kernel/osrelease"),
        arch: Some(std::env::consts::ARCH.to_string()),
        cpus: text("/sys/devices/system/cpu/online")
            .and_then(|t| cpu_count(&t).ok_or(ErrorKind::InvalidData)),
        mem_total_kib: text("/proc/meminfo")
            .and_then(|t| mem_total(&t).ok_or(ErrorKind::InvalidData)),
        lsm: text("/sys/kernel/security/lsm"),
        btf: files
            .exists(Path::new("/sys/kernel/btf/vmlinux"))
            .map_err(|e| e.kind()),
        detections: chain_lines(&paths.detections, from),
        heartbeats: chain_lines(&paths.heartbeat, from),
        manifest: newest_manifest(&paths.audit_log),
        rule_policy: std::fs::read_to_string(&paths.rule_policy).map_err(|e| e.kind()),
        samples: sample_processes(files, samples, interval),
        chain_lines: None,
    }
}

/// Today, in days since 1970-01-01 (UTC).
pub fn today() -> i64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    i64::try_from(secs / 86_400).unwrap_or(0)
}

/// The CPUs `/sys/devices/system/cpu/online` lists (`0-3,6`).
pub fn cpu_count(online: &str) -> Option<u32> {
    let mut n = 0u32;
    for part in online.trim().split(',').filter(|p| !p.is_empty()) {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let (a, b): (u32, u32) = (a.parse().ok()?, b.parse().ok()?);
        n = n.checked_add(b.checked_sub(a)? + 1)?;
    }
    (n > 0).then_some(n)
}

/// `MemTotal` of `/proc/meminfo`, in KiB.
pub fn mem_total(meminfo: &str) -> Option<u64> {
    meminfo.lines().find_map(|l| {
        let rest = l.strip_prefix("MemTotal:")?;
        rest.split_whitespace().next()?.parse().ok()
    })
}

/// The lines of the chain whose active file is `active` that a window
/// starting on day `from` can hold, oldest first: read from the active file
/// back through its archives (newest first), up to the first file that
/// begins before the window (the older ones are all before it). A file that
/// cannot be read makes the chain unread (its numbers unknown, never a part
/// of them), and so does a window not reached within [`MAX_CHAIN_BYTES`]:
/// what would be left out is the window's own start, silently.
pub fn chain_lines(active: &Path, from: i64) -> Read<Vec<String>> {
    chain_lines_within(active, from, MAX_CHAIN_BYTES)
}

/// [`chain_lines`] within `budget` bytes, every file together.
pub fn chain_lines_within(active: &Path, from: i64, budget: u64) -> Read<Vec<String>> {
    use std::io::Read as _;
    let mut files = vec![active.to_path_buf()];
    files.extend(nn_evidence::chainlog::archives_newest_first(active));
    let mut left = budget;
    let mut newest_first: Vec<Vec<String>> = Vec::new();
    for f in files {
        // never more than the budget in memory: one byte past it is enough
        // to know it ran out
        let mut text = Vec::new();
        std::fs::File::open(&f)
            .and_then(|file| file.take(left.saturating_add(1)).read_to_end(&mut text))
            .map_err(|e| e.kind())?;
        let len = text.len() as u64;
        if len > left {
            return Err(ErrorKind::FileTooLarge);
        }
        left -= len;
        let lines: Vec<String> = text
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty() && l.len() <= MAX_LINE)
            .filter_map(|l| std::str::from_utf8(l).ok())
            .map(str::to_string)
            .collect();
        let begins_before = lines
            .iter()
            .find_map(|l| line_day(l))
            .is_some_and(|d| d < from);
        newest_first.push(lines);
        if begins_before {
            break;
        }
    }
    Ok(newest_first.into_iter().rev().flatten().collect())
}

/// The day of a chain line's `ts`, when it has one.
fn line_day(line: &str) -> Option<i64> {
    let v = serde_json::from_str::<serde_json::Value>(line).ok()?;
    v.get("ts")
        .and_then(serde_json::Value::as_str)
        .and_then(super::day_of)
}

/// The `extra` of the audit chain's newest `capability_manifest` row (the
/// running boot's manifest; `NotFound` when it has none).
pub fn newest_manifest(audit_log: &Path) -> Read<String> {
    let text = std::fs::read(audit_log).map_err(|e| e.kind())?;
    text.split(|b| *b == b'\n')
        .filter(|l| l.len() <= MAX_LINE)
        .filter_map(|l| serde_json::from_slice::<serde_json::Value>(l).ok())
        .filter(|row| {
            row.get("op").and_then(serde_json::Value::as_str) == Some("capability_manifest")
        })
        .filter_map(|row| row.get("extra").map(serde_json::Value::to_string))
        .next_back()
        .ok_or(ErrorKind::NotFound)
}

/// The systemd units whose processes are NorthNarrow's own (the agent, its
/// workers, the watchdog). By cgroup, which systemd sets and no process of
/// another unit can join without root: not by `/proc/<pid>/exe`, which the
/// agent's self-protection keeps from other processes, root's included.
const OWN_UNITS: &[&str] = &["northnarrow-agent.service", "northnarrow-watchdog.service"];

/// Whether a `/proc/<pid>/cgroup` text puts the process in one of
/// [`OWN_UNITS`] or a cgroup below one (a component of a v2 or v1 line's
/// path).
pub fn in_own_unit(cgroup: &str) -> bool {
    cgroup.lines().any(|l| {
        l.rsplit(':')
            .next()
            .is_some_and(|path| path.split('/').any(|c| OWN_UNITS.contains(&c.trim())))
    })
}

/// The pids of NorthNarrow's processes.
pub fn own_pids(files: &dyn HostFiles) -> Vec<u32> {
    // a process gone since the listing is not one of ours
    let ours = |pid: u32| -> Read<bool> {
        let path = Path::new("/proc").join(pid.to_string()).join("cgroup");
        let text = files.read_to_string(&path).map_err(|e| e.kind())?;
        Ok(in_own_unit(&text))
    };
    let mut pids: Vec<u32> = files
        .read_dir(Path::new("/proc"))
        .unwrap_or_default()
        .into_iter()
        .filter_map(|name| name.parse::<u32>().ok())
        .filter(|pid| ours(*pid) == Ok(true))
        .collect();
    pids.sort_unstable();
    pids
}

/// `(utime + stime, VmRSS in KiB)` of `pid` (a process gone, or a file not
/// as stat(5) and proc_pid_status(5) say: an error).
fn read_process(files: &dyn HostFiles, pid: u32) -> Read<(u64, u64)> {
    let dir = Path::new("/proc").join(pid.to_string());
    let stat = files
        .read_to_string(&dir.join("stat"))
        .map_err(|e| e.kind())?;
    let bad = ErrorKind::InvalidData;
    let after = &stat[stat.rfind(')').ok_or(bad)? + 1..];
    let f: Vec<&str> = after.split_whitespace().collect();
    // fields 14 and 15 of stat(5); `after` starts at field 3
    let field = |i: usize| f.get(i).and_then(|v| v.parse::<u64>().ok()).ok_or(bad);
    let ticks = field(11)? + field(12)?;
    let status = files
        .read_to_string(&dir.join("status"))
        .map_err(|e| e.kind())?;
    let rss = status.lines().find_map(|l| {
        l.strip_prefix("VmRSS:")?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    });
    Ok((ticks, rss.ok_or(bad)?))
}

/// `count` samples of NorthNarrow's processes, `interval` apart: their CPU
/// time and RSS added up. None when no process of ours runs.
pub fn sample_processes(files: &dyn HostFiles, count: u32, interval: Duration) -> Vec<Sample> {
    let pids = own_pids(files);
    if pids.is_empty() {
        return Vec::new();
    }
    let start = std::time::Instant::now();
    let mut out = Vec::new();
    for i in 0..count {
        if i > 0 {
            std::thread::sleep(interval);
        }
        let read: Vec<(u64, u64)> = pids
            .iter()
            // a process gone between two samples is left out of the sum
            .filter_map(|p| read_process(files, *p).ok())
            .collect();
        if read.is_empty() {
            break;
        }
        out.push(Sample {
            at_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            cpu_ticks: read.iter().map(|r| r.0).sum(),
            rss_kib: read.iter().map(|r| r.1).sum(),
        });
    }
    out
}

// ---------------------------------------------------------------- actors

/// The standard system directories: an executable's name is reported only
/// from one of these.
pub const STANDARD_DIRS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/libexec",
    "/lib/systemd",
    "/usr/lib/systemd",
    "/usr/lib/apt",
    "/usr/lib/apt/methods",
    "/usr/lib/snapd",
];

pub const SYSTEM_SERVICE: &str = "system_service";
pub const PACKAGE_MANAGER: &str = "package_manager";
pub const SHELL: &str = "shell";
pub const INTERPRETER: &str = "interpreter";
pub const CONTAINER_RUNTIME: &str = "container_runtime";

/// Our index of well-known distro programs: `(name, class)`. A name here is
/// the same on every install of a distribution: it says nothing of who runs
/// it. `other` is a well-known tool of no class above.
pub const INDEX: &[(&str, &str)] = &[
    // package managers
    ("apk", PACKAGE_MANAGER),
    ("apt", PACKAGE_MANAGER),
    ("apt-cache", PACKAGE_MANAGER),
    ("apt-get", PACKAGE_MANAGER),
    ("apt-key", PACKAGE_MANAGER),
    ("aptitude", PACKAGE_MANAGER),
    ("dnf", PACKAGE_MANAGER),
    ("dnf-3", PACKAGE_MANAGER),
    ("dnf5", PACKAGE_MANAGER),
    ("dpkg", PACKAGE_MANAGER),
    ("dpkg-deb", PACKAGE_MANAGER),
    ("dpkg-divert", PACKAGE_MANAGER),
    ("dpkg-query", PACKAGE_MANAGER),
    ("dpkg-statoverride", PACKAGE_MANAGER),
    ("dpkg-trigger", PACKAGE_MANAGER),
    ("flatpak", PACKAGE_MANAGER),
    ("microdnf", PACKAGE_MANAGER),
    ("needrestart", PACKAGE_MANAGER),
    ("packagekitd", PACKAGE_MANAGER),
    ("pacman", PACKAGE_MANAGER),
    ("pkcon", PACKAGE_MANAGER),
    ("rpm", PACKAGE_MANAGER),
    ("rpmkeys", PACKAGE_MANAGER),
    ("snap", PACKAGE_MANAGER),
    ("snapd", PACKAGE_MANAGER),
    ("unattended-upgrade", PACKAGE_MANAGER),
    ("update-alternatives", PACKAGE_MANAGER),
    ("yum", PACKAGE_MANAGER),
    ("zypper", PACKAGE_MANAGER),
    // shells
    ("bash", SHELL),
    ("busybox", SHELL),
    ("csh", SHELL),
    ("dash", SHELL),
    ("fish", SHELL),
    ("ksh", SHELL),
    ("ksh93", SHELL),
    ("mksh", SHELL),
    ("rbash", SHELL),
    ("sh", SHELL),
    ("tcsh", SHELL),
    ("zsh", SHELL),
    // interpreters (a versioned name, `python3.12`, is its family's)
    ("awk", INTERPRETER),
    ("bun", INTERPRETER),
    ("deno", INTERPRETER),
    ("gawk", INTERPRETER),
    ("java", INTERPRETER),
    ("lua", INTERPRETER),
    ("luajit", INTERPRETER),
    ("mawk", INTERPRETER),
    ("node", INTERPRETER),
    ("nodejs", INTERPRETER),
    ("perl", INTERPRETER),
    ("php", INTERPRETER),
    ("python", INTERPRETER),
    ("python2", INTERPRETER),
    ("python3", INTERPRETER),
    ("Rscript", INTERPRETER),
    ("ruby", INTERPRETER),
    ("tclsh", INTERPRETER),
    // container runtimes
    ("buildah", CONTAINER_RUNTIME),
    ("catatonit", CONTAINER_RUNTIME),
    ("conmon", CONTAINER_RUNTIME),
    ("containerd", CONTAINER_RUNTIME),
    ("containerd-shim", CONTAINER_RUNTIME),
    ("containerd-shim-runc-v2", CONTAINER_RUNTIME),
    ("crictl", CONTAINER_RUNTIME),
    ("crio", CONTAINER_RUNTIME),
    ("crun", CONTAINER_RUNTIME),
    ("ctr", CONTAINER_RUNTIME),
    ("docker", CONTAINER_RUNTIME),
    ("docker-init", CONTAINER_RUNTIME),
    ("docker-proxy", CONTAINER_RUNTIME),
    ("dockerd", CONTAINER_RUNTIME),
    ("fuse-overlayfs", CONTAINER_RUNTIME),
    ("incus", CONTAINER_RUNTIME),
    ("k3s", CONTAINER_RUNTIME),
    ("kube-proxy", CONTAINER_RUNTIME),
    ("kubelet", CONTAINER_RUNTIME),
    ("lxc-start", CONTAINER_RUNTIME),
    ("lxd", CONTAINER_RUNTIME),
    ("nerdctl", CONTAINER_RUNTIME),
    ("pasta", CONTAINER_RUNTIME),
    ("podman", CONTAINER_RUNTIME),
    ("runc", CONTAINER_RUNTIME),
    ("slirp4netns", CONTAINER_RUNTIME),
    ("systemd-nspawn", CONTAINER_RUNTIME),
    ("tini", CONTAINER_RUNTIME),
    // packaged system services
    ("accounts-daemon", SYSTEM_SERVICE),
    ("agetty", SYSTEM_SERVICE),
    ("anacron", SYSTEM_SERVICE),
    ("atd", SYSTEM_SERVICE),
    ("auditd", SYSTEM_SERVICE),
    ("avahi-daemon", SYSTEM_SERVICE),
    ("chronyd", SYSTEM_SERVICE),
    ("cron", SYSTEM_SERVICE),
    ("crond", SYSTEM_SERVICE),
    ("cupsd", SYSTEM_SERVICE),
    ("dbus-broker", SYSTEM_SERVICE),
    ("dbus-daemon", SYSTEM_SERVICE),
    ("dmeventd", SYSTEM_SERVICE),
    ("firewalld", SYSTEM_SERVICE),
    ("fwupd", SYSTEM_SERVICE),
    ("gssproxy", SYSTEM_SERVICE),
    ("irqbalance", SYSTEM_SERVICE),
    ("iscsid", SYSTEM_SERVICE),
    ("journalctl", SYSTEM_SERVICE),
    ("ldconfig", SYSTEM_SERVICE),
    ("logrotate", SYSTEM_SERVICE),
    ("mandb", SYSTEM_SERVICE),
    ("ModemManager", SYSTEM_SERVICE),
    ("multipathd", SYSTEM_SERVICE),
    ("NetworkManager", SYSTEM_SERVICE),
    ("ntpd", SYSTEM_SERVICE),
    ("polkitd", SYSTEM_SERVICE),
    ("rpcbind", SYSTEM_SERVICE),
    ("rsyslogd", SYSTEM_SERVICE),
    ("sshd", SYSTEM_SERVICE),
    ("sshd-session", SYSTEM_SERVICE),
    ("syslog-ng", SYSTEM_SERVICE),
    ("systemctl", SYSTEM_SERVICE),
    ("systemd", SYSTEM_SERVICE),
    ("systemd-executor", SYSTEM_SERVICE),
    ("systemd-hostnamed", SYSTEM_SERVICE),
    ("systemd-journald", SYSTEM_SERVICE),
    ("systemd-localed", SYSTEM_SERVICE),
    ("systemd-logind", SYSTEM_SERVICE),
    ("systemd-machined", SYSTEM_SERVICE),
    ("systemd-networkd", SYSTEM_SERVICE),
    ("systemd-oomd", SYSTEM_SERVICE),
    ("systemd-resolved", SYSTEM_SERVICE),
    ("systemd-sysctl", SYSTEM_SERVICE),
    ("systemd-timedated", SYSTEM_SERVICE),
    ("systemd-timesyncd", SYSTEM_SERVICE),
    ("systemd-tmpfiles", SYSTEM_SERVICE),
    ("systemd-udevd", SYSTEM_SERVICE),
    ("systemd-userdbd", SYSTEM_SERVICE),
    ("thermald", SYSTEM_SERVICE),
    ("udevadm", SYSTEM_SERVICE),
    ("udisksd", SYSTEM_SERVICE),
    ("update-ca-certificates", SYSTEM_SERVICE),
    ("update-initramfs", SYSTEM_SERVICE),
    ("wpa_supplicant", SYSTEM_SERVICE),
    // well-known tools
    ("cat", super::OTHER),
    ("chmod", super::OTHER),
    ("chown", super::OTHER),
    ("cp", super::OTHER),
    ("curl", super::OTHER),
    ("dd", super::OTHER),
    ("find", super::OTHER),
    ("gpg", super::OTHER),
    ("insmod", super::OTHER),
    ("install", super::OTHER),
    ("ip", super::OTHER),
    ("iptables", super::OTHER),
    ("kmod", super::OTHER),
    ("ln", super::OTHER),
    ("modprobe", super::OTHER),
    ("mount", super::OTHER),
    ("mv", super::OTHER),
    ("nc", super::OTHER),
    ("nft", super::OTHER),
    ("rm", super::OTHER),
    ("rsync", super::OTHER),
    ("scp", super::OTHER),
    ("sed", super::OTHER),
    ("setcap", super::OTHER),
    ("ssh", super::OTHER),
    ("su", super::OTHER),
    ("sudo", super::OTHER),
    ("tar", super::OTHER),
    ("tee", super::OTHER),
    ("umount", super::OTHER),
    ("wget", super::OTHER),
];

/// The families whose versioned names (`python3.12`, `perl5.36.0`) are
/// theirs.
const VERSIONED: &[&str] = &["lua", "perl", "php", "python2", "python3", "ruby", "tclsh"];

/// The index entry of a program name: exact, or a versioned name of a
/// family (`python3.12` → `python3`).
fn indexed(name: &str) -> Option<(&'static str, &'static str)> {
    if let Some(e) = INDEX.iter().find(|(n, _)| *n == name) {
        return Some(*e);
    }
    let family = VERSIONED.iter().find(|f| {
        name.strip_prefix(**f)
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
    })?;
    INDEX.iter().find(|(n, _)| n == family).copied()
}

/// A detection's actor: its class and, for an executable of the index in a
/// standard system directory, its name. `exe` is the kernel's path of the
/// executable (exec sensors); `comm`, the process's own name, only gives a
/// class (any process can choose it), never a name.
pub fn actor(exe: Option<&str>, comm: Option<&str>) -> (&'static str, Option<&'static str>) {
    match exe {
        Some(exe) => {
            let p = Path::new(exe);
            let in_standard_dir = p
                .parent()
                .and_then(Path::to_str)
                .is_some_and(|d| STANDARD_DIRS.contains(&d))
                && !exe.split('/').any(|c| c == ".." || c == ".");
            match p.file_name().and_then(|n| n.to_str()).and_then(indexed) {
                Some((name, class)) if in_standard_dir => (class, Some(name)),
                _ => (super::OTHER, None),
            }
        }
        None => (
            comm.and_then(indexed)
                .map_or(super::OTHER, |(_, class)| class),
            None,
        ),
    }
}
