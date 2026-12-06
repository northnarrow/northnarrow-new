//! Lot 273c (the review of #490, and of #492's C1): the host's type- and
//! slice-wide drop-ins that reach our units, judged by what they do to
//! OUR units — never moved, never deleted.
//!
//! systemd applies `service.d/*.conf` to every service (ours included),
//! `slice.d/*.conf` to every slice and `system.slice.d/*.conf` to the slice
//! both units run in, from every directory of the unit search path. The
//! units' own drop-in directories refuse a new entry outside a window
//! (NOCREATE); these are the host's, and what they hold is the host's
//! configuration for every other service too: a global `LimitNOFILE`, a
//! Kubernetes node's `system.slice` reservation, a hardening
//! `SystemCallFilter`, an `LD_PRELOAD` of an allocator. The review of #492
//! found the first version of this module moving every drop-in that named
//! one of ~95 directives, whatever the value — stripping that
//! configuration from every service. Now nothing is moved:
//!
//! * a directive whose VALUE harms our units ([`harms`]) — a resource
//!   limit below their floors (`antitamper_bpf::cgroup_floors`, the same
//!   table the registrations restore), a finite CPU / address-space / data
//!   limit, a nice value above 0, an idle scheduling class, a kill or OOM
//!   semantics other than ours, a condition that fails, an exec line, an
//!   `NN_` / `LD_` variable, another slice or user, a mount over our paths
//!   — is a signed `unit_dropin_harmful` drift, each round it is there;
//!   our units' values are held by the deny hooks (PID 1's write of a
//!   value other than the registered one is refused) and restored to their
//!   floors at every registration (the agent's start, the watchdog's check
//!   of a respawned agent, a window's close);
//! * any other drop-in there is the signed `unit_dropin` finding, as
//!   before (`self_integrity::unit_dropins`): an alert, nothing more.
//!
//! A drop-in the host had before the install is judged the same and never
//! touched. Moving one would take a signed overlay listing what may be
//! quarantined — the only opt-in the design allows, not part of this lot.

use std::path::{Path, PathBuf};

use crate::cgroup_floors::{FloorRole, below_floor, floor_on};
use crate::config_read::{Config, read_config};
use common::cgroup_limits::limit_kind_of;

/// The unit search path, highest precedence first: where the drop-ins and
/// the copies of a unit are read from (the agent's integrity round, this
/// judge, the watchdog before a respawn).
pub const UNIT_SEARCH_PATH: &[&str] = &[
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/etc/systemd/system",
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.late",
];

/// The first harmful directive of `harms` — what withholds a reload (a
/// breaks-the-agent warning does not).
pub fn withholding(harms: &[Harm]) -> Option<&Harm> {
    harms.iter().find(|h| h.kind == Kind::Harmful)
}

/// The harmful drop-ins of this host (the unit search path under `/`).
pub fn harmful_here() -> Vec<Harm> {
    let roots: Vec<&Path> = UNIT_SEARCH_PATH.iter().map(Path::new).collect();
    harmful(&roots, &HostLimits::read())
}

/// The tree whose unit search path `roots` is, all of it in its order
/// (`/` for the agent's round, its reloads and the watchdog): where PID
/// 1's manager configuration is read from too ([`manager_harms`]). `None`
/// for any other list (a test's single directory).
fn manager_root(roots: &[&Path]) -> Option<PathBuf> {
    if roots.len() != UNIT_SEARCH_PATH.len() {
        return None;
    }
    let prefix = roots[0]
        .to_str()?
        .strip_suffix(UNIT_SEARCH_PATH[0])
        .map(|p| if p.is_empty() { "/" } else { p })?;
    let prefix = Path::new(prefix);
    roots
        .iter()
        .zip(UNIT_SEARCH_PATH)
        .all(|(r, d)| *r == prefix.join(d.trim_start_matches('/')))
        .then(|| prefix.to_path_buf())
}

/// The type- and slice-wide drop-in directories, under each directory of
/// the unit search path, and whom they reach.
pub const TYPE_DIRS: &[(&str, Reach)] =
    &[("service.d", Reach::Services), ("slice.d", Reach::Slices)];

/// Whom a drop-in directory reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Every service: our two units.
    Services,
    /// Every slice: `system.slice`, our units' slice.
    Slices,
    /// `northnarrow.slice`, the units' slice of their own (lot 273d; its
    /// drop-in directories are ours, judged at a window's close).
    OurSlice,
    /// Lot 273d: the agent's unit alone (its own drop-in directory).
    Agent,
    /// Lot 273d: the watchdog's unit alone.
    Watchdog,
}

impl Reach {
    fn who(self) -> &'static str {
        match self {
            Reach::Services => "northnarrow-agent.service and northnarrow-watchdog.service",
            Reach::Slices => "every slice, the units' northnarrow.slice among them",
            Reach::OurSlice => "northnarrow.slice, the units' slice",
            Reach::Agent => "northnarrow-agent.service",
            Reach::Watchdog => "northnarrow-watchdog.service",
        }
    }

    /// The floor roles a value is judged against: both units for a
    /// service drop-in (below either one's floor is harmful), the slice's
    /// for a slice drop-in.
    fn roles(self) -> &'static [FloorRole] {
        match self {
            Reach::Services => &[FloorRole::Agent, FloorRole::Watchdog],
            Reach::Slices | Reach::OurSlice => &[FloorRole::Slice],
            Reach::Agent => &[FloorRole::Agent],
            Reach::Watchdog => &[FloorRole::Watchdog],
        }
    }
}

/// What the host is: what a percentage is of, what a slice's floors follow
/// (`crate::cgroup_floors::Host`), its online CPUs, and what the
/// conditions read (lot 273d: evaluated on their merits).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostLimits {
    /// Bytes of physical memory (`MemTotal`).
    pub mem_total: u64,
    /// The system's maximum number of tasks (`min(pid_max, threads-max)`).
    pub tasks_max: u64,
    /// The online CPUs.
    pub cpus: Vec<u32>,
    /// systemd's `Virtualization` (empty: none), when it was read.
    pub virtualization: Option<String>,
    pub hostname: String,
    pub machine_id: String,
    /// `/proc/cmdline`'s words.
    pub cmdline: Vec<String>,
    /// systemd's name of the architecture (`x86-64`, `arm64`, …).
    pub architecture: String,
    /// The active LSMs (`/sys/kernel/security/lsm`).
    pub lsms: Vec<String>,
    /// The cgroup v2 controllers (`/sys/fs/cgroup/cgroup.controllers`).
    pub controllers: Vec<String>,
}

impl HostLimits {
    /// This host's (a value that cannot be read is taken as large: a
    /// percentage of it is then not judged harmful).
    pub fn read() -> Self {
        let f = crate::cgroup_floors::Host::read();
        // the kernel's files: a value that cannot be read is taken as large
        let read = |p: &str| read_config(Path::new(p)).text().unwrap_or_default();
        let words = |t: String| {
            t.split([',', ' ', '\n'])
                .filter(|w| !w.is_empty())
                .map(str::to_string)
                .collect()
        };
        let socket = Path::new(crate::systemd_bus::PRIVATE_SOCKET);
        let virtualization = crate::systemd_bus::manager_property(
            socket,
            std::time::Duration::from_secs(2),
            "Virtualization",
        )
        .ok()
        .and_then(|v| match v {
            crate::systemd_bus::Value::Str(s) => Some(s),
            _ => None,
        });
        // SAFETY: utsname is plain data; uname fills it.
        let mut u: libc::utsname = unsafe { std::mem::zeroed() };
        let machine = if unsafe { libc::uname(&mut u) } == 0 {
            unsafe { std::ffi::CStr::from_ptr(u.machine.as_ptr()) }
                .to_string_lossy()
                .into_owned()
        } else {
            String::new()
        };
        Self {
            mem_total: f.mem_total,
            tasks_max: f.tasks_max,
            cpus: crate::cgroup_floors::cpu_list(&read("/sys/devices/system/cpu/online")),
            virtualization,
            hostname: read("/proc/sys/kernel/hostname").trim().to_string(),
            machine_id: read("/etc/machine-id").trim().to_string(),
            cmdline: words(read("/proc/cmdline")),
            architecture: match machine.as_str() {
                "x86_64" => "x86-64".to_string(),
                "aarch64" => "arm64".to_string(),
                "i686" | "i586" | "i486" | "i386" => "x86".to_string(),
                other => other.to_string(),
            },
            lsms: words(read("/sys/kernel/security/lsm")),
            controllers: words(read("/sys/fs/cgroup/cgroup.controllers")),
        }
    }

    fn floors(&self) -> crate::cgroup_floors::Host {
        crate::cgroup_floors::Host {
            mem_total: self.mem_total,
            cpus: if self.cpus.is_empty() {
                u32::MAX
            } else {
                self.cpus.len() as u32
            },
            tasks_max: self.tasks_max,
        }
    }

    /// `true` when CPU list `v` leaves out an online CPU (an unknown host:
    /// not judged).
    fn narrower_cpus(&self, v: &str) -> bool {
        let set = crate::cgroup_floors::cpu_list(v);
        !self.cpus.is_empty() && !set.is_empty() && self.cpus.iter().any(|c| !set.contains(c))
    }
}

/// Our paths: what a mount directive must not cover.
pub const OUR_PATHS: &[&str] = &[
    "/usr/local/bin",
    "/etc/northnarrow",
    "/var/lib/northnarrow",
    "/run/northnarrow",
    "/sys/fs/bpf",
    "/sys/fs/cgroup",
];

/// The environment variables that change the agent: its own switches (a
/// prefix) and the dynamic loader's code injection (whole names). Lot 273d
/// (the review of #492): an allocator's or a runtime's tuning
/// (`MALLOC_ARENA_MAX`, `RUST_LOG`, `GLIBC_TUNABLES`) is not harmful — an
/// alert at most.
pub const DANGEROUS_ENV: &[&str] = &["NN_", "NORTHNARROW_"];
/// The loader's variables and (the last review of #497, RC1) those that
/// point a tool the agent runs elsewhere — the xtables modules, rpm's
/// configuration — or redirect systemd's notifications: harmful in any
/// drop-in that reaches our units, ours or the host's.
/// Lot 2.8i (the review of #689, F1): and bash's start-up variables
/// ([`crate::start_check::SHELL_ENV`]) — a file sourced as root before the
/// first command of a step of our units that runs bash (the watchdog's
/// boot-time step), or that step turned into a no-op: hostile in any
/// drop-in that reaches our units ([`sets_shell_env`]: signed high).
pub const DANGEROUS_ENV_NAMES: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "XTABLES_LIBDIR",
    "IPTABLES_LIB_DIR",
    "RPM_CONFIGDIR",
    "NOTIFY_SOCKET",
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "CDPATH",
    "GLOBIGNORE",
];

/// `var` changes the agent.
pub fn dangerous_env(var: &str) -> bool {
    DANGEROUS_ENV.iter().any(|p| var.starts_with(p)) || DANGEROUS_ENV_NAMES.contains(&var)
}

/// Lot 2.8i (the review of #689, F1): a harm that sets one of bash's
/// start-up variables ([`crate::start_check::SHELL_ENV`]) or the loader's
/// injection (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`) for our units —
/// in a drop-in's `Environment=` or `EnvironmentFile=`, or the manager's
/// `DefaultEnvironment=`: hostile, signed high (`unit_env_hostile`), not
/// only harmful. Our units unset them all the same.
pub fn sets_shell_env(h: &Harm) -> bool {
    h.kind == Kind::Harmful
        && matches!(h.directive.as_str(), "Environment" | "EnvironmentFile")
        && why_sets_hostile_env(&h.why)
}

/// Whether a harm's words name one of [`HOSTILE_ENV`] set for our units:
/// the reason [`harms`] gives, "<var> set in our units' environment"
/// (after "as PID 1's DefaultEnvironment=, " for the manager's) — also
/// inside the record of a drop-in of our own units' directories that the
/// round does not move (one from before the install).
pub fn why_sets_hostile_env(why: &str) -> bool {
    why.find(" set in our units' environment")
        .and_then(|i| why[..i].rsplit(' ').next())
        .is_some_and(|var| HOSTILE_ENV.contains(&var))
}

/// The names [`sets_shell_env`] and [`manager_env_hostile`] judge hostile.
pub const HOSTILE_ENV: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "CDPATH",
    "GLOBIGNORE",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
];

/// Lot 2.8i (the review of #689, F1): the [`HOSTILE_ENV`] names in the
/// service manager's own environment (`systemctl set-environment`,
/// `systemd.setenv=` on the kernel command line, `DefaultEnvironment=`
/// once loaded) — every unit started after gets them, ours included (which
/// unset them, and run bash with `-p`). One line each, in `env`'s order.
pub fn manager_env_hostile(env: &[String]) -> Vec<String> {
    env.iter()
        .filter_map(|e| {
            let var = e.split('=').next().unwrap_or("");
            HOSTILE_ENV.contains(&var).then(|| {
                format!(
                    "{var} set in the service manager's environment (`systemctl \
                     set-environment`): every unit started now gets it — ours unset it and \
                     run bash with -p"
                )
            })
        })
        .collect()
}

/// [`manager_env_hostile`] of the manager's `Environment` property, read
/// over its private socket (bounded). `None`: not read.
pub fn manager_env_findings(socket: &Path, timeout: std::time::Duration) -> Option<Vec<String>> {
    let v = crate::systemd_bus::manager_property(socket, timeout, "Environment").ok()?;
    Some(manager_env_hostile(&v.strings()?))
}

/// What a directive does to our units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Its value harms them — a limit below their floors, an idle class,
    /// another kill semantics… (`unit_dropin_harmful`; the agent's
    /// reloads withheld while it is on disk).
    Harmful,
    /// Lot 273d (the review of #492): a sandbox or capability setting that
    /// takes away what the agent uses — its next start fails or runs it
    /// blind (`unit_dropin_breaks_agent`, a warning; the reloads go on).
    BreaksAgent,
}

/// One directive of a drop-in, harmful to our units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Harm {
    pub path: PathBuf,
    pub directive: String,
    pub value: String,
    pub why: String,
    pub reach: Reach,
    pub kind: Kind,
}

impl Harm {
    /// One line for the journal and the signed drift.
    pub fn detail(&self) -> String {
        match self.kind {
            // the review of #538 (G1): a drop-in the judge cannot read
            Kind::Harmful if self.directive.is_empty() => format!(
                "{} reaches {}: {}; held for our units by the deny hooks and the floors \
                 at every registration; the drop-in is the host's (left in place)",
                self.path.display(),
                self.reach.who(),
                self.why
            ),
            Kind::Harmful => format!(
                "{} sets {}={} for {}: {}; held for our units by the deny hooks and the floors \
                 at every registration; the drop-in is the host's (left in place)",
                self.path.display(),
                self.directive,
                self.value,
                self.reach.who(),
                self.why
            ),
            Kind::BreaksAgent => format!(
                "{} sets {}={} for every service: {}; the agent's next start breaks (the \
                 drop-in is the host's, left in place)",
                self.path.display(),
                self.directive,
                self.value,
                self.why
            ),
        }
    }
}

/// `size` in bytes (`infinity` and an empty value: `None`, no limit): a
/// number with an optional base-1024 suffix, or a percentage of `total`.
fn bytes(v: &str, total: u64) -> Option<u128> {
    let v = v.trim();
    if v.is_empty() || v == "infinity" {
        return None;
    }
    if let Some(p) = v.strip_suffix('%') {
        let p: f64 = p.trim().parse().ok()?;
        return Some((total as f64 * p / 100.0) as u128);
    }
    let (num, mul) = match v.chars().last()? {
        'K' | 'k' => (&v[..v.len() - 1], 1u128 << 10),
        'M' | 'm' => (&v[..v.len() - 1], 1 << 20),
        'G' | 'g' => (&v[..v.len() - 1], 1 << 30),
        'T' | 't' => (&v[..v.len() - 1], 1 << 40),
        'P' | 'p' => (&v[..v.len() - 1], 1 << 50),
        'E' | 'e' => (&v[..v.len() - 1], 1 << 60),
        _ => (v, 1),
    };
    let n: f64 = num.trim().parse().ok()?;
    Some((n * mul as f64) as u128)
}

/// A resource limit's soft and hard values (`infinity` as `None`).
fn rlimit(v: &str) -> (Option<u128>, Option<u128>) {
    let one = |s: &str| bytes(s, u64::MAX);
    match v.split_once(':') {
        Some((s, h)) => (one(s), one(h)),
        None => (one(v), one(v)),
    }
}

/// `true` when `path` is one of ours, or inside one, or (`parent_too`)
/// above one.
fn touches_ours(path: &str, parent_too: bool) -> bool {
    let p = path
        .trim_start_matches(['-', '+', '!'])
        .trim_end_matches('/');
    if p.is_empty() {
        return parent_too;
    }
    OUR_PATHS.iter().any(|ours| {
        let inside = p == *ours || p.starts_with(&format!("{ours}/"));
        let above = ours.starts_with(&format!("{p}/"));
        inside || (parent_too && above)
    })
}

/// The cgroup file a resource directive sets, and its value as the file
/// would hold it (`None`: the directive sets no limit).
fn cgroup_value(key: &str, value: &str, host: &HostLimits) -> Option<(&'static str, String)> {
    let v = value.trim();
    Some(match key {
        "MemoryMax" | "MemoryLimit" => ("memory.max", bytes(v, host.mem_total)?.to_string()),
        "MemoryHigh" => ("memory.high", bytes(v, host.mem_total)?.to_string()),
        "TasksMax" => ("pids.max", bytes(v, host.tasks_max)?.to_string()),
        "CPUQuota" => {
            let p: f64 = v.strip_suffix('%')?.trim().parse().ok()?;
            ("cpu.max", format!("{} 100000", (p * 1000.0) as u64))
        }
        "CPUWeight" | "StartupCPUWeight" if v == "idle" => ("cpu.idle", "1".into()),
        "CPUWeight" | "StartupCPUWeight" => ("cpu.weight", v.to_string()),
        // the v1 shares, as systemd maps them to a weight (1024 = 100)
        "CPUShares" | "StartupCPUShares" => {
            let s: u64 = v.parse().ok()?;
            ("cpu.weight", (s * 100 / 1024).to_string())
        }
        "IOWeight" | "StartupIOWeight" => ("io.weight", format!("default {v}")),
        "IODeviceWeight" => {
            let w = v.split_whitespace().nth(1)?;
            ("io.weight", format!("default {w}"))
        }
        "IOReadBandwidthMax"
        | "IOWriteBandwidthMax"
        | "IOReadIOPSMax"
        | "IOWriteIOPSMax"
        | "BlockIOReadBandwidth"
        | "BlockIOWriteBandwidth" => {
            let mut it = v.split_whitespace();
            let dev = it.next()?;
            let limit = it.next()?;
            if limit == "infinity" || limit == "max" {
                return None;
            }
            ("io.max", format!("{dev} rbps={limit}"))
        }
        "AllowedCPUs" | "StartupAllowedCPUs" if !v.is_empty() => ("cpuset.cpus", v.to_string()),
        "AllowedMemoryNodes" | "StartupAllowedMemoryNodes" if !v.is_empty() => {
            ("cpuset.mems", v.to_string())
        }
        _ => return None,
    })
}

/// The condition `key=value` evaluated as systemd would for our units (run
/// as root, on this host); `None` for one not evaluated here.
fn condition(key: &str, value: &str, host: &HostLimits) -> Option<bool> {
    let base = key
        .strip_prefix("Condition")
        .or_else(|| key.strip_prefix("Assert"))?;
    let v = value.trim().trim_start_matches('|');
    let (neg, p) = match v.strip_prefix('!') {
        Some(p) => (true, p),
        None => (false, v),
    };
    if p.is_empty() {
        // an empty assignment resets the conditions
        return Some(true);
    }
    let holds = match base {
        "Virtualization" => {
            let virt = host.virtualization.as_deref()?;
            let vm = [
                "qemu",
                "kvm",
                "amazon",
                "zvm",
                "vmware",
                "microsoft",
                "oracle",
                "powervm",
                "xen",
                "bochs",
                "uml",
                "parallels",
                "bhyve",
                "qnx",
                "acrn",
                "apple",
                "sre",
                "google",
            ];
            let container = [
                "openvz",
                "lxc",
                "lxc-libvirt",
                "systemd-nspawn",
                "docker",
                "podman",
                "rkt",
                "wsl",
                "proot",
                "pouch",
            ];
            // the re-check of #582 (the mini-hunt of N0): a boolean as
            // systemd parses it, then a name
            match (systemd_bool(p), p) {
                (Some(true), _) => !virt.is_empty(),
                (Some(false), _) => virt.is_empty(),
                (None, "vm") => vm.contains(&virt),
                (None, "container") => container.contains(&virt),
                (None, name) => virt == name,
            }
        }
        "Host" => p == host.hostname || p == host.machine_id,
        "KernelCommandLine" => host
            .cmdline
            .iter()
            .any(|w| w == p || (!p.contains('=') && w.split('=').next() == Some(p))),
        "Architecture" => {
            p == host.architecture || (p == "native" && !host.architecture.is_empty())
        }
        "Security" => match p {
            "selinux" | "apparmor" | "smack" | "ima" | "tomoyo" | "landlock" | "bpf" => {
                host.lsms.iter().any(|l| l == p)
            }
            _ => return None,
        },
        "ControlGroupController" => p
            .split_whitespace()
            .all(|c| c == "v2" || host.controllers.iter().any(|x| x == c)),
        "User" => matches!(p, "root" | "0" | "@system"),
        "Group" => matches!(p, "root" | "0"),
        // root holds every capability
        "Capability" => true,
        "FirstBoot" => {
            let first = walked_exists("/run/systemd/first-boot")?;
            // the re-check of #582 (the mini-hunt of N0)
            match systemd_bool(p) {
                Some(true) => first,
                Some(false) => !first,
                None => return None,
            }
        }
        // the review of #666: every path a condition names is
        // reached by the judged walk — one on a file system not asked (a
        // FUSE daemon that never answers) is not evaluated (`None`), never
        // waited on
        "PathExists" => walked_exists(p)?,
        "PathIsDirectory" => walked_kind(p)? == Some(libc::S_IFDIR),
        "FileNotEmpty" => {
            walked_kind(p)? == Some(libc::S_IFREG)
                && crate::preload::found_walked(Path::new("/"), p)
                    .ok()?
                    .is_some_and(|w| w.file.metadata().is_ok_and(|m| m.len() > 0))
        }
        "DirectoryNotEmpty" => match crate::preload::list_walked(Path::new("/"), p, 1) {
            Ok((_, names)) => !names.is_empty(),
            Err(e) if not_there(&e) => false,
            Err(_) => return None,
        },
        "FileIsExecutable" => {
            walked_kind(p)? == Some(libc::S_IFREG)
                && crate::preload::found_walked(Path::new("/"), p)
                    .ok()?
                    .is_some_and(|w| w.cached.mode & 0o111 != 0)
        }
        "PathIsSymbolicLink" => crate::preload::is_link_walked(Path::new("/"), p).ok()?,
        _ => return None,
    };
    Some(holds != neg)
}

/// Lot 2.7 (the review of #666): what a file the judge cannot read
/// is — harmful as a whole (the review of #538, G1), except one on a file
/// system the judge does not ask ([`crate::preload::NOT_ASKED`]: a FUSE,
/// network or automounted one, which may never answer): that is a record
/// that it was not judged, never a reload withheld for it (an NFS-root
/// host's whole `/etc` is one).
fn unjudgeable_kind(why: &str) -> Kind {
    if why.starts_with(crate::preload::NOT_ASKED) {
        Kind::BreaksAgent
    } else {
        Kind::Harmful
    }
}

/// Lot 2.7 (the review of #666): something is at `p` (links
/// followed), by the judged walk; `None` when it cannot be told.
fn walked_exists(p: &str) -> Option<bool> {
    Some(walked_kind(p)?.is_some())
}

/// The kind (`S_IFMT` bits) of what is at `p`, links followed, by the
/// judged walk: `Some(None)` for nothing there, `None` when it cannot be
/// told (a file system not asked, a refusal).
fn walked_kind(p: &str) -> Option<Option<u32>> {
    match crate::preload::found_walked(Path::new("/"), p) {
        Ok(w) => Some(w.map(|w| w.cached.mode & libc::S_IFMT)),
        Err(e) if not_there(&e) => Some(None),
        Err(_) => None,
    }
}

/// A walk that ended because nothing is there for anyone (too many links,
/// a name too long).
fn not_there(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::ENAMETOOLONG)
    ) || (e.raw_os_error().is_none() && e.kind() == std::io::ErrorKind::InvalidInput)
}

/// The re-check of #582 (N0): a boolean as systemd's `parse_boolean`
/// reads it — case-insensitive `1`, `yes`, `y`, `true`, `t`, `on` and `0`,
/// `no`, `n`, `false`, `f`, `off`; `None` for anything else (an empty
/// value included, which resets the directive).
pub fn systemd_bool(v: &str) -> Option<bool> {
    let v = v.trim().to_ascii_lowercase();
    match v.as_str() {
        "1" | "yes" | "y" | "true" | "t" | "on" => Some(true),
        "0" | "no" | "n" | "false" | "f" | "off" => Some(false),
        _ => None,
    }
}

/// Why `key=value`, set for `reach`, harms our units; `None` when it does
/// not (the directive is the host's business, an alert at most).
pub fn harms(reach: Reach, key: &str, value: &str, host: &HostLimits) -> Option<String> {
    let v = value.trim();
    // A resource limit, judged against the floors of whom it reaches.
    if let Some((file, val)) = cgroup_value(key, v, host) {
        let kind = limit_kind_of(file);
        // a CPU set covering every online CPU narrows nothing
        if file == "cpuset.cpus" && !host.narrower_cpus(&val) {
            return None;
        }
        for role in reach.roles() {
            if let Some(floor) = floor_on(*role, file, &host.floors()) {
                if below_floor(kind, &val, &floor) {
                    return Some(format!(
                        "{file} {val:?} is below the {} floor {floor:?}",
                        match role {
                            FloorRole::Agent => "agent's",
                            FloorRole::Watchdog => "watchdog's",
                            FloorRole::Slice => "slice's",
                        }
                    ));
                }
            }
        }
        return None;
    }
    if key.starts_with("Condition") || key.starts_with("Assert") {
        // lot 273d: on their merits; one not evaluated here is an alert only
        return match condition(key, v, host) {
            Some(false) => Some("the condition fails here: our units would not start".into()),
            Some(true) | None => None,
        };
    }
    // The rest applies to processes: a service drop-in only.
    if matches!(reach, Reach::Slices | Reach::OurSlice) {
        return None;
    }
    // lot 370 (F10-4): both units hold -999
    let our_oom = crate::PINNED_OOM_SCORE_ADJ;
    match key {
        // any value but `infinity` (a number, a size, a time span) is finite
        "LimitCPU" | "LimitAS" | "LimitDATA" | "LimitRSS" | "LimitFSIZE" => v
            .split(':')
            .any(|part| !matches!(part.trim(), "" | "infinity"))
            .then(|| "a finite limit: the kernel ends or fails the agent at it".into()),
        "LimitNOFILE" => {
            let (s, h) = rlimit(v);
            (s.is_some_and(|n| n < 1024) || h.is_some_and(|n| n < 1024))
                .then(|| "below 1024 open files".into())
        }
        "LimitMEMLOCK" => {
            let (s, h) = rlimit(v);
            (s.is_some_and(|n| n < 64 << 10) || h.is_some_and(|n| n < 64 << 10))
                .then(|| "below 64 KiB of locked memory".into())
        }
        "LimitSTACK" => {
            let (s, _) = rlimit(v);
            s.is_some_and(|n| n < 1 << 20)
                .then(|| "below 1 MiB of stack".into())
        }
        "Nice" => v
            .parse::<i32>()
            .ok()
            .filter(|n| *n > 0)
            .map(|n| format!("nice {n}: a lower priority than every other service's")),
        "CPUSchedulingPolicy" => {
            matches!(v, "idle" | "batch").then(|| format!("the {v} scheduling class"))
        }
        "IOSchedulingClass" => matches!(v, "idle" | "3").then(|| "the idle I/O class".into()),
        // lot 273d: narrower than the online CPUs only
        "CPUAffinity" if !v.is_empty() && host.narrower_cpus(v) => {
            Some(format!("CPUs {v}, fewer than the host's online ones"))
        }
        "KillMode" => {
            (v != "control-group").then(|| format!("KillMode {v}, ours is control-group"))
        }
        "KillSignal" => (!matches!(v, "SIGTERM" | "TERM" | "15"))
            .then(|| format!("KillSignal {v}, ours is SIGTERM")),
        // the re-check of #582 (N0): a boolean as systemd parses it
        "SendSIGKILL" => {
            (systemd_bool(v) != Some(false)).then(|| "SendSIGKILL on, ours is off".into())
        }
        "FinalKillSignal" => {
            (!matches!(v, "SIGKILL" | "KILL" | "9")).then(|| format!("FinalKillSignal {v}"))
        }
        // the lab round 5 of #582: our units' own is `continue` — under
        // `stop` one worker's OOM kill makes systemd stop the unit, which
        // the task_kill hook refuses: the unit is left failed with its
        // daemon running and no start possible
        "OOMPolicy" => match v {
            "kill" => Some("OOMPolicy kill: one worker's OOM ends the unit".into()),
            "stop" => Some(
                "OOMPolicy stop: one worker's OOM stops the unit, a stop our hooks refuse — the \
                 unit is left failed with its daemon running, and no start succeeds"
                    .into(),
            ),
            _ => None,
        },
        "OOMScoreAdjust" => v
            .parse::<i32>()
            .ok()
            .filter(|n| *n > our_oom)
            .map(|n| format!("OOM score {n}, ours is -999 (the agent and the watchdog)")),
        "Restart" if reach != Reach::Agent => matches!(v, "no" | "on-success")
            .then(|| format!("Restart {v}: the watchdog's is always")),
        "Slice" => {
            (v != "northnarrow.slice").then(|| format!("another slice ({v}): our cgroups move"))
        }
        "User" => {
            (!matches!(v, "" | "root" | "0")).then(|| format!("user {v}: the agent needs root"))
        }
        "DynamicUser" => {
            (systemd_bool(v) != Some(false)).then(|| "a dynamic user: the agent needs root".into())
        }
        "RootDirectory"
        | "RootImage"
        | "MountImages"
        | "ExtensionImages"
        | "ExtensionDirectories"
            if !v.is_empty() =>
        {
            Some("another root or image: our binaries and files are not there".into())
        }
        "BindPaths" | "BindReadOnlyPaths" => v
            .split_whitespace()
            .filter_map(|b| b.split(':').nth(1).or(Some(b)))
            .find(|dst| touches_ours(dst, false))
            .map(|dst| format!("a bind mount over {dst}, one of our paths")),
        "ReadOnlyPaths" | "InaccessiblePaths" | "NoExecPaths" => v
            .split_whitespace()
            .find(|p| touches_ours(p, false))
            .map(|p| format!("{p} is one of our paths")),
        "TemporaryFileSystem" => v
            .split_whitespace()
            .map(|t| t.split(':').next().unwrap_or(t))
            .find(|p| touches_ours(p, true))
            .map(|p| format!("a tmpfs over {p}: our paths are not there")),
        "ExecStart" | "ExecStartPre" | "ExecStartPost" | "ExecCondition" => {
            Some("a command our units would run, or lose, at their start".into())
        }
        "Environment" => v.split_whitespace().find_map(|a| {
            let var = a.trim_matches('"').split('=').next().unwrap_or("");
            dangerous_env(var).then(|| format!("{var} set in our units' environment"))
        }),
        // Lot 374: an empty assignment clears our units' list of the
        // loader's variables they unset (`start_check::LOADER_ENV`).
        "UnsetEnvironment" if v.is_empty() => Some(
            "UnsetEnvironment= cleared: the loader's variables would reach our units again".into(),
        ),
        // The review of #582 (F2 b): our units deny memory both writable
        // and executable; turned off, a start can run code no file backs.
        // The re-check of #582 (N0): off is anything systemd does not parse
        // as true ([`systemd_bool`]: `n`, `No`, `FALSE`, an empty reset).
        "MemoryDenyWriteExecute" if systemd_bool(v) != Some(true) => Some(
            "MemoryDenyWriteExecute= turned off: code no file backs could run in our units".into(),
        ),
        "EnvironmentFile" => {
            let p = v.trim_start_matches('-');
            // lot 311 (F4): read as bytes — a byte that is not UTF-8 (a
            // Latin-1 comment) hid the whole file and its LD_PRELOAD; the
            // review of #538 (G1): what the judge cannot read — a FIFO
            // systemd reads from its writer, a socket, a device, a refused
            // file — is harmful, never an empty file
            match crate::preload::config_walked(Path::new(p)) {
                Config::Absent => None,
                Config::Unjudgeable(why) => Some(format!("EnvironmentFile={p}: {why}")),
                Config::Text(text) => text.lines().find_map(|l| {
                    let var = l
                        .trim()
                        .trim_start_matches("export ")
                        .split('=')
                        .next()
                        .unwrap_or("")
                        .trim();
                    dangerous_env(var)
                        .then(|| format!("{var} set in our units' environment (from {p})"))
                }),
            }
        }
        _ => None,
    }
}

/// The capabilities the agent's unit keeps (its `CapabilityBoundingSet=`).
const OUR_CAPS: &[&str] = &[
    "CAP_BPF",
    "CAP_PERFMON",
    "CAP_NET_ADMIN",
    "CAP_LINUX_IMMUTABLE",
    "CAP_SYS_PTRACE",
    "CAP_DAC_OVERRIDE",
    "CAP_KILL",
    "CAP_SETFCAP",
    "CAP_SETUID",
    "CAP_SETGID",
];

/// The system-call groups a deny list may hold without taking what the
/// agent uses (its own filter denies more).
const HARMLESS_DENY_GROUPS: &[&str] = &[
    "@obsolete",
    "@clock",
    "@cpu-emulation",
    "@swap",
    "@reboot",
    "@module",
    "@mount",
    "@raw-io",
    "@pkey",
];

/// Lot 273d (the review of #492): why `key=value`, in a service drop-in,
/// takes away what the agent uses (its next start fails, or it runs
/// blind); `None` when it does not. systemd merges these into the unit's
/// own: a `SystemCallFilter=` allow list after the agent's deny list is
/// read in the deny list's mode — its calls are denied to the agent.
pub fn breaks(key: &str, value: &str) -> Option<String> {
    let v = value.trim();
    let (invert, list) = match v.strip_prefix('~') {
        Some(l) => (true, l),
        None => (false, v),
    };
    let items: Vec<&str> = list.split_whitespace().collect();
    let yes = |x: &str| !matches!(x, "" | "no" | "false" | "0" | "off");
    match key {
        "SystemCallFilter" if v.is_empty() => None,
        "SystemCallFilter" if !invert => Some(
            "an allow list, merged into the agent's own deny list: its calls are denied to the \
             agent (bpf and perf_event_open among them for @system-service)"
                .into(),
        ),
        "SystemCallFilter" => items
            .iter()
            .find(|c| {
                matches!(**c, "bpf" | "perf_event_open")
                    || (c.starts_with('@') && !HARMLESS_DENY_GROUPS.contains(c))
            })
            .map(|c| format!("denies {c}, which the agent uses")),
        "CapabilityBoundingSet" if v.is_empty() => {
            Some("an empty bounding set: the agent keeps no capability".into())
        }
        "CapabilityBoundingSet" if invert => items
            .iter()
            .find(|c| OUR_CAPS.contains(c))
            .map(|c| format!("takes {c} from the agent's bounding set")),
        "ProtectControlGroups" if yes(v) => {
            Some("/sys/fs/cgroup read-only: the floors are not written".into())
        }
        "ProtectKernelTunables" if yes(v) => {
            Some("/sys read-only: the bpffs pins under /sys/fs/bpf".into())
        }
        "ProtectProc" if matches!(v, "invisible" | "noaccess" | "ptraceable") => {
            Some("the other processes' /proc hidden: the agent judges them there".into())
        }
        "ProcSubset" if v == "pid" => Some("/proc without its system files".into()),
        "PrivateNetwork" if yes(v) => Some("a network namespace of its own".into()),
        "PrivateUsers" if yes(v) => Some("a user namespace: no capability on the host".into()),
        "PrivatePIDs" if yes(v) => Some("a PID namespace of its own".into()),
        "RestrictAddressFamilies" if v == "none" => Some("no socket family".into()),
        "RestrictAddressFamilies" if !v.is_empty() => {
            let needed = ["AF_UNIX", "AF_NETLINK", "AF_INET", "AF_INET6"];
            if invert {
                items
                    .iter()
                    .find(|f| needed.contains(f))
                    .map(|f| format!("denies {f}, which the agent uses"))
            } else {
                needed
                    .iter()
                    .find(|f| !items.contains(f))
                    .map(|f| format!("an allow list without {f}, which the agent uses"))
            }
        }
        "IPAddressDeny"
            if items
                .iter()
                .any(|a| matches!(*a, "any" | "0.0.0.0/0" | "::/0")) =>
        {
            Some("every address denied to the agent".into())
        }
        _ => None,
    }
}

/// The keys whose assignments add to a list (an empty one resets it);
/// every other key's last assignment in a file is the one systemd keeps.
fn merges(key: &str) -> bool {
    key.starts_with("Exec")
        || key.starts_with("Condition")
        || key.starts_with("Assert")
        || matches!(
            key,
            "Environment"
                | "EnvironmentFile"
                | "BindPaths"
                | "BindReadOnlyPaths"
                | "ReadOnlyPaths"
                | "InaccessiblePaths"
                | "NoExecPaths"
                | "TemporaryFileSystem"
                | "SystemCallFilter"
                | "CapabilityBoundingSet"
                | "RestrictAddressFamilies"
                | "IODeviceWeight"
                | "IOReadBandwidthMax"
                | "IOWriteBandwidthMax"
                | "IOReadIOPSMax"
                | "IOWriteIOPSMax"
                | "IPAddressDeny"
        )
}

/// A file's directives as systemd keeps them: the last of a key that does
/// not merge, every one of a key that does (after its last reset), in
/// their order.
pub fn effective(directives: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in directives {
        if merges(&k) {
            if v.is_empty() {
                // the reset itself is judged (an empty ExecStart= loses
                // ours), what it reset is not
                out.retain(|(x, _)| *x != k);
            }
        } else {
            out.retain(|(x, _)| *x != k);
        }
        out.push((k, v));
    }
    out
}

/// The directives of a drop-in's text: `(key, value)`, comments and
/// section headers left out, continuation lines joined.
pub fn directives(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut pending = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if pending.is_empty()
            && (line.is_empty()
                || line.starts_with('#')
                || line.starts_with(';')
                || line.starts_with('['))
        {
            continue;
        }
        if let Some(cont) = line.strip_suffix('\\') {
            pending.push_str(cont);
            pending.push(' ');
            continue;
        }
        pending.push_str(line);
        let whole = std::mem::take(&mut pending);
        if let Some((k, v)) = whole.split_once('=') {
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

/// The harmful directives of the type- and slice-wide drop-ins under
/// `roots` (the unit search path). Reads only: nothing is moved, written
/// or deleted. Lot 2.7: a drop-in the agent signed is judged as any
/// other until S13 turns its recognition on ([`SIGNED_DROPINS_RECOGNISED`]).
pub fn harmful(roots: &[&Path], host: &HostLimits) -> Vec<Harm> {
    harmful_with(roots, host, signed_verifier())
}

/// [`harmful`], a drop-in that `signed` verifies as the agent's
/// ([`signed_by_agent`]) recognised and not judged; `None`: none is.
pub fn harmful_with(roots: &[&Path], host: &HostLimits, signed: Option<Verifier>) -> Vec<Harm> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for root in roots {
        for (name, reach) in TYPE_DIRS {
            let dir = root.join(name);
            // the review of #666: listed through the judged walk —
            // a directory on a file system not asked is never listed, and
            // is harmful as a whole (what PID 1 reads there is not known)
            let Some(at) = dir.to_str() else {
                continue;
            };
            let (canon, names) = match crate::preload::list_walked(
                Path::new("/"),
                at,
                crate::preload::DIR_NAMES_MAX,
            ) {
                Ok(l) => l,
                Err(e)
                    if e.raw_os_error().is_none()
                        && e.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    out.push(Harm {
                        path: dir.clone(),
                        directive: String::new(),
                        value: String::new(),
                        why: format!("the drop-in directory could not be listed ({e}): not judged"),
                        reach: *reach,
                        kind: Kind::BreaksAgent,
                    });
                    continue;
                }
                Err(_) => continue,
            };
            if !seen.insert(canon) {
                continue;
            }
            let mut files: Vec<PathBuf> = names.into_iter().map(|n| dir.join(n)).collect();
            files.sort();
            for path in files {
                if path.extension().and_then(|x| x.to_str()) != Some("conf") {
                    continue;
                }
                out.extend(judge_file_with(&path, *reach, host, signed));
            }
        }
    }
    // lot 2.7: PID 1's manager configuration, for the host's whole search
    // path (every caller of the agent and the watchdog: one rule)
    if let Some(root) = manager_root(roots) {
        out.extend(manager_harms(&root, host));
    }
    out
}

/// Lot 2.7 (the re-check of #582): the harmful directives of
/// ONE drop-in at `path` for whom `reach` names, by its lines — what the
/// watchdog's reading of systemd's loaded copy needs to tell a new drop-in
/// that changes the code our units run from one that does not. One the
/// judge cannot read is harmful as a whole (the review of #538, G1).
pub fn judge_file(path: &Path, reach: Reach, host: &HostLimits) -> Vec<Harm> {
    judge_file_with(path, reach, host, signed_verifier())
}

fn judge_file_with(
    path: &Path,
    reach: Reach,
    host: &HostLimits,
    signed: Option<Verifier>,
) -> Vec<Harm> {
    // lot 311 (F4): read as bytes — a drop-in with one byte that is not
    // UTF-8 (a Latin-1 comment) was skipped whole, its harmful directives
    // unseen; the review of #538 (G1): one the judge cannot read (a link to
    // a FIFO, a device, a refused file) is harmful as a whole
    let text = match crate::preload::config_walked(path) {
        Config::Absent => return Vec::new(),
        Config::Text(t) => t,
        Config::Unjudgeable(why) => {
            let kind = unjudgeable_kind(&why);
            return vec![Harm {
                path: path.to_path_buf(),
                directive: String::new(),
                value: String::new(),
                why,
                reach,
                kind,
            }];
        }
    };
    if signed.is_some_and(|v| signed_by_agent(&text, v)) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (key, value) in effective(directives(&text)) {
        let found = harms(reach, &key, &value, host)
            .map(|w| (w, Kind::Harmful))
            .or_else(|| {
                (reach == Reach::Services)
                    .then(|| breaks(&key, &value))
                    .flatten()
                    .map(|w| (w, Kind::BreaksAgent))
            });
        if let Some((why, kind)) = found {
            out.push(Harm {
                path: path.to_path_buf(),
                directive: key,
                value,
                why,
                reach,
                kind,
            });
        }
    }
    out
}

// ---- Lot 2.7: drop-ins the agent signed ----

/// Lot 2.7 (the preparation of S13): a drop-in the agent wrote
/// carries its signature on a comment line of its own, this mark followed
/// by the signature in hex; the signature covers the file's bytes without
/// that line.
pub const SIGNED_MARK: &str = "# northnarrow-signed: ";

/// Lot 2.7: whether the judge recognises a drop-in the agent signed.
/// OFF until S13 (the agent's own proposals): until then a signed drop-in
/// is judged as any other, whatever its signature says.
pub const SIGNED_DROPINS_RECOGNISED: bool = false;

/// What checks a signature: the signed bytes, the signature's bytes.
pub type Verifier = fn(&[u8], &[u8]) -> bool;

/// The check [`harmful`] and [`judge_file`] apply: none while the
/// recognition is off. S13 turns it on by giving the agent's own check
/// here (its key is the agent's); nothing else changes.
fn signed_verifier() -> Option<Verifier> {
    // S13: `SIGNED_DROPINS_RECOGNISED.then_some(<the agent's check>)`
    None
}

/// Lot 2.7: `text` is a drop-in the agent signed — exactly one line
/// is [`SIGNED_MARK`] and an even run of hex digits, and `verify` accepts
/// it over the text without that line. A second mark, a mark inside a
/// line, a signature that is not hex: not signed.
pub fn signed_by_agent(text: &str, verify: Verifier) -> bool {
    let mut sig = None;
    let mut body = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        match line
            .trim_end_matches(['\n', '\r'])
            .strip_prefix(SIGNED_MARK)
        {
            Some(hex) => {
                if sig.is_some() {
                    return false;
                }
                sig = Some(hex.to_string());
            }
            None => body.push_str(line),
        }
    }
    let Some(hex) = sig else {
        return false;
    };
    let Some(bytes) = unhex(&hex) else {
        return false;
    };
    !bytes.is_empty() && verify(body.as_bytes(), &bytes)
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

// ---- Lot 2.7: PID 1's manager configuration ----

/// Lot 2.7: where PID 1 reads its manager configuration
/// (`system.conf` and `system.conf.d/*.conf`), highest precedence first: a
/// drop-in's name in an earlier directory masks the same name in a later
/// one.
pub const MANAGER_CONF_DIRS: &[&str] = &[
    "/etc/systemd",
    "/run/systemd",
    "/usr/local/lib/systemd",
    "/usr/lib/systemd",
];

/// Lot 2.7: the unit directives a manager `Default…=` setting gives
/// every unit that does not set the directive itself (`DefaultLimitNOFILE=`
/// is `LimitNOFILE=` for such a unit).
pub const MANAGER_DEFAULTS: &[&str] = &[
    "TimeoutStartSec",
    "TimeoutStopSec",
    "TimeoutAbortSec",
    "DeviceTimeoutSec",
    "RestartSec",
    "StartLimitIntervalSec",
    "StartLimitBurst",
    "Environment",
    "CPUAccounting",
    "IOAccounting",
    "IPAccounting",
    "MemoryAccounting",
    "TasksAccounting",
    "TasksMax",
    "LimitCPU",
    "LimitFSIZE",
    "LimitDATA",
    "LimitSTACK",
    "LimitCORE",
    "LimitRSS",
    "LimitNOFILE",
    "LimitAS",
    "LimitNPROC",
    "LimitMEMLOCK",
    "LimitLOCKS",
    "LimitSIGPENDING",
    "LimitMSGQUEUE",
    "LimitNICE",
    "LimitRTPRIO",
    "LimitRTTIME",
    "OOMPolicy",
    "OOMScoreAdjust",
    "MemoryPressureWatch",
    "StandardOutput",
    "StandardError",
];

/// Lot 2.7: what PID 1 sets for itself that every service it starts
/// inherits, whatever the unit says: its CPU affinity and NUMA policy
/// (a unit that sets none keeps PID 1's), its capability bounding set (a
/// unit can only narrow it).
pub const MANAGER_INHERITED: &[&str] = &[
    "CPUAffinity",
    "NUMAPolicy",
    "NUMAMask",
    "CapabilityBoundingSet",
];

/// The directives of [`MANAGER_DEFAULTS`] and [`MANAGER_INHERITED`] the
/// agent's unit sets itself (its own value wins over a default). Kept equal
/// to the shipped unit by `our_units_set_what_the_manager_judge_says`.
pub const AGENT_SETS: &[&str] = &[
    "TimeoutStartSec",
    "TimeoutStopSec",
    "StartLimitIntervalSec",
    "LimitCORE",
    "TasksMax",
    "OOMPolicy",
    "OOMScoreAdjust",
    "CapabilityBoundingSet",
    "Environment",
];
/// [`AGENT_SETS`] for the watchdog's unit.
pub const WATCHDOG_SETS: &[&str] = &[
    "TimeoutStartSec",
    "TimeoutStopSec",
    "RestartSec",
    "StartLimitIntervalSec",
    "LimitCORE",
    "TasksMax",
    "OOMPolicy",
    "OOMScoreAdjust",
    "CapabilityBoundingSet",
    "Environment",
];

/// What a unit's own setting does not override: a default environment is
/// the base the unit's `Environment=` adds to, PID 1's bounding set is the
/// most a unit's can hold.
const NEVER_OVERRIDDEN: &[&str] = &["Environment", "CapabilityBoundingSet"];

/// Lot 2.7: the unit directive a manager setting `key` reaches our
/// units as, and whom: `None` for a setting of the manager alone, or one
/// both our units set themselves.
pub fn manager_reach(key: &str) -> Option<(&str, Reach)> {
    let directive = match key.strip_prefix("Default") {
        Some(d) if MANAGER_DEFAULTS.contains(&d) => d,
        _ if MANAGER_INHERITED.contains(&key) => key,
        _ => return None,
    };
    let fixed = NEVER_OVERRIDDEN.contains(&directive);
    let agent = !fixed && AGENT_SETS.contains(&directive);
    let watchdog = !fixed && WATCHDOG_SETS.contains(&directive);
    let reach = match (agent, watchdog) {
        (false, false) => Reach::Services,
        (true, false) => Reach::Watchdog,
        (false, true) => Reach::Agent,
        (true, true) => return None,
    };
    Some((directive, reach))
}

/// Lot 2.7: PID 1's manager
/// configuration below `root` judged by what its `Default…=` settings
/// and inherited ones do to OUR units ([`manager_reach`], [`harms`],
/// [`breaks`]) — `system.conf` and every `system.conf.d/*.conf` PID 1
/// reads (a name masked by an earlier directory skipped). Applied at the
/// next boot, daemon-reload or daemon-reexec: harmful, like a drop-in —
/// part of [`harmful`] for the host's whole search path (the agent's round,
/// its reloads' check, the watchdog's).
/// Each harm names the manager's file; its directive is the unit
/// directive it becomes (`Environment`, `LimitNOFILE`…), its reason names
/// the manager's setting.
pub fn manager_harms(root: &Path, host: &HostLimits) -> Vec<Harm> {
    let at = |p: &str| root.join(p.trim_start_matches('/'));
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut unlisted: Vec<(String, String)> = Vec::new();
    for dir in MANAGER_CONF_DIRS {
        let main = format!("{dir}/system.conf");
        // the review of #666: through the judged walk, as every read
        // below (a FUSE daemon that never answers is never asked)
        let there = crate::preload::found_walked(root, &main);
        if files.iter().all(|(n, _)| n != "system.conf") && !matches!(there, Ok(None)) {
            files.push(("system.conf".into(), PathBuf::from(main)));
        }
    }
    for dir in MANAGER_CONF_DIRS {
        let d = format!("{dir}/system.conf.d");
        let names = match crate::preload::list_walked(root, &d, crate::preload::DIR_NAMES_MAX) {
            Ok((_, n)) => n,
            Err(e) if not_there(&e) => continue,
            Err(e) => {
                unlisted.push((d, e.to_string()));
                continue;
            }
        };
        let mut names: Vec<String> = names
            .into_iter()
            .filter_map(|n| n.into_string().ok())
            .filter(|n| n.ends_with(".conf"))
            .collect();
        names.sort();
        for n in names {
            if files.iter().all(|(x, _)| *x != n) {
                files.push((n.clone(), PathBuf::from(format!("{d}/{n}"))));
            }
        }
    }
    // a directory not listed: what PID 1 reads there is not known — a
    // record that it was not judged, never a reload withheld for it
    let mut out: Vec<Harm> = unlisted
        .into_iter()
        .map(|(d, e)| Harm {
            path: PathBuf::from(d),
            directive: String::new(),
            value: String::new(),
            why: format!("PID 1's configuration directory could not be listed ({e}): not judged"),
            reach: Reach::Services,
            kind: Kind::BreaksAgent,
        })
        .collect();
    for (_, shown) in files {
        let text = match crate::preload::config_walked(&at(&shown.to_string_lossy())) {
            Config::Absent => continue,
            Config::Text(t) => t,
            Config::Unjudgeable(why) => {
                let kind = unjudgeable_kind(&why);
                out.push(Harm {
                    path: shown,
                    directive: String::new(),
                    value: String::new(),
                    why: format!("PID 1's configuration: {why}"),
                    reach: Reach::Services,
                    kind,
                });
                continue;
            }
        };
        for (key, value) in effective(directives(&text)) {
            let Some((directive, reach)) = manager_reach(&key) else {
                continue;
            };
            let found = if MANAGER_PLACEMENT.contains(&directive) {
                placement(directive, &value, host).map(|w| (w, Kind::BreaksAgent))
            } else {
                harms(reach, directive, &value, host)
                    .map(|w| (w, Kind::Harmful))
                    .or_else(|| {
                        matches!(reach, Reach::Services | Reach::Agent)
                            .then(|| breaks(directive, &value))
                            .flatten()
                            .map(|w| (w, Kind::BreaksAgent))
                    })
            };
            if let Some((why, kind)) = found {
                out.push(Harm {
                    path: shown.clone(),
                    directive: directive.to_string(),
                    value,
                    why: format!("as PID 1's {key}=, {why}"),
                    reach,
                    kind,
                });
            }
        }
    }
    out
}

/// The review of #666: PID 1's CPU affinity and NUMA policy —
/// what a tuning profile sets on a benign host (tuned's
/// `cpu-partitioning` writes `CPUAffinity=` into `system.conf`) — reach
/// our units as a record only ([`Kind::BreaksAgent`]): never harmful, so
/// never a reload withheld for them (the reloads that bring our units back
/// to their floors).
pub const MANAGER_PLACEMENT: &[&str] = &["CPUAffinity", "NUMAPolicy", "NUMAMask"];

/// What PID 1's [`MANAGER_PLACEMENT`] setting does to our units, in
/// words; `None` when nothing (no narrowing, the default policy).
fn placement(directive: &str, v: &str, host: &HostLimits) -> Option<String> {
    match directive {
        "CPUAffinity" => harms(Reach::Services, "CPUAffinity", v, host),
        "NUMAPolicy" => (!v.is_empty() && v != "default").then(|| format!("the NUMA policy {v}")),
        "NUMAMask" => (!v.is_empty()).then(|| format!("the NUMA mask {v}")),
        _ => None,
    }
}

// ---- Lot 2.7: cgroup BPF on our units ----

/// Lot 2.7: the unit settings systemd
/// implements with a BPF program PID 1 attaches to the unit's cgroup — the
/// IP filters and accounting, a custom program, socket-bind, the network
/// interfaces, the device controller of cgroup v2 — and those that imply
/// one (`PrivateDevices=` is `DevicePolicy=closed`, `ProtectClock=` a
/// `DeviceAllow=`). Our units declare none (`our_units_declare_no_cgroup_bpf`):
/// a program PID 1 attaches to our cgroups comes from a host's drop-in or
/// default ([`cgroup_bpf_directives`]), never from our units.
pub const CGROUP_BPF_DIRECTIVES: &[&str] = &[
    "IPAddressAllow",
    "IPAddressDeny",
    "IPAccounting",
    "IPIngressFilterPath",
    "IPEgressFilterPath",
    "BPFProgram",
    "SocketBindAllow",
    "SocketBindDeny",
    "RestrictNetworkInterfaces",
    "DeviceAllow",
    "DevicePolicy",
    "PrivateDevices",
    "ProtectClock",
];

/// Lot 2.7: the [`CGROUP_BPF_DIRECTIVES`] a unit's or drop-in's text
/// sets (to anything but an empty reset or a "no"), in its order.
pub fn cgroup_bpf_directives(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (k, v) in effective(directives(text)) {
        let off =
            v.is_empty() || systemd_bool(&v) == Some(false) || (k == "DevicePolicy" && v == "auto");
        if CGROUP_BPF_DIRECTIVES.contains(&k.as_str()) && !off && !out.contains(&k) {
            out.push(k);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The review of #666: a file on a file system the judge does not ask
    /// is a record that it was not judged — never harmful, so never a
    /// reload withheld for it (an NFS-root host's whole `/etc` is one) —
    /// any other unreadable file stays harmful as a whole; PID 1's NUMA
    /// policy is judged (a record), its default is nothing.
    #[test]
    fn what_is_not_asked_is_a_record_and_pid1_s_placement_is_judged() {
        assert_eq!(
            unjudgeable_kind(&format!("{} (mount 7)", crate::preload::NOT_ASKED)),
            Kind::BreaksAgent
        );
        assert_eq!(
            unjudgeable_kind("a FIFO, not a regular file"),
            Kind::Harmful
        );
        let h = HostLimits::default();
        assert_eq!(placement("NUMAPolicy", "default", &h), None);
        assert_eq!(placement("NUMAPolicy", "", &h), None);
        assert!(placement("NUMAPolicy", "bind", &h).is_some_and(|w| w.contains("bind")));
        assert_eq!(placement("NUMAMask", "", &h), None);
        assert!(placement("NUMAMask", "0-1", &h).is_some());
        assert!(
            MANAGER_INHERITED
                .iter()
                .all(|k| *k == "CapabilityBoundingSet" || MANAGER_PLACEMENT.contains(k))
        );
    }

    fn host() -> HostLimits {
        HostLimits {
            mem_total: 16 << 30,
            tasks_max: 4_194_304,
            cpus: vec![0, 1, 2, 3],
            virtualization: Some("kvm".into()),
            hostname: "nn-lab".into(),
            cmdline: vec!["quiet".into(), "lsm=bpf".into()],
            architecture: "x86-64".into(),
            lsms: vec!["capability".into(), "bpf".into()],
            controllers: vec!["cpu".into(), "memory".into(), "pids".into()],
            ..Default::default()
        }
    }

    fn h(reach: Reach, kv: &str) -> Option<String> {
        let (k, v) = kv.split_once('=').unwrap();
        harms(reach, k, v, &host())
    }

    /// Lot 273d (the review of #492): the precision the first version
    /// lacked — an allocator's tuning, a CPU set covering every CPU, a
    /// condition that holds here, a small VM's slice settings.
    #[test]
    fn the_hosts_tuning_and_conditions_are_judged_on_their_merits() {
        for kv in [
            "Environment=MALLOC_ARENA_MAX=2",
            "Environment=RUST_LOG=info GLIBC_TUNABLES=glibc.malloc.tcache_count=0",
            "CPUAffinity=0-3",
            "AllowedCPUs=0,1,2,3",
            "ConditionVirtualization=kvm",
            "ConditionVirtualization=vm",
            "ConditionVirtualization=yes",
            // the re-check of #582 (the mini-hunt of N0): systemd's spellings
            "ConditionVirtualization=Y",
            "ConditionVirtualization=TRUE",
            "ConditionHost=nn-lab",
            "ConditionKernelCommandLine=lsm",
            "ConditionArchitecture=x86-64",
            "ConditionSecurity=bpf",
            "ConditionControlGroupController=cpu memory",
            "ConditionACPower=true",
            // lot 273d: the units' own slice
            "Slice=northnarrow.slice",
        ] {
            assert_eq!(h(Reach::Services, kv), None, "{kv}");
        }
        for kv in [
            "Environment=LD_AUDIT=/x.so",
            "CPUAffinity=0",
            "AllowedCPUs=0-1",
            "ConditionVirtualization=!kvm",
            "ConditionVirtualization=container",
            "ConditionHost=other",
            "ConditionKernelCommandLine=nn.off",
            "ConditionSecurity=selinux",
            "ConditionControlGroupController=io",
            "ConditionUser=nobody",
            // the re-check of #582 (the mini-hunt of N0): a VM is not "no"
            "ConditionVirtualization=No",
            "ConditionVirtualization=n",
        ] {
            assert!(h(Reach::Services, kv).is_some(), "{kv}");
        }
        // ConditionFirstBoot, in systemd's spellings: a later boot fails
        // "yes" (our units would not start) and holds "no"
        if !Path::new("/run/systemd/first-boot").exists() {
            for kv in [
                "ConditionFirstBoot=yes",
                "ConditionFirstBoot=Yes",
                "ConditionFirstBoot=1",
                "ConditionFirstBoot=on",
            ] {
                assert!(
                    h(Reach::Services, kv).is_some_and(|w| w.contains("condition fails")),
                    "{kv}"
                );
            }
            for kv in [
                "ConditionFirstBoot=no",
                "ConditionFirstBoot=No",
                "ConditionFirstBoot=0",
                "ConditionFirstBoot=off",
            ] {
                assert_eq!(h(Reach::Services, kv), None, "{kv}");
            }
        }
        // a small VM: 1 GiB, 1 CPU
        let small = HostLimits {
            mem_total: 1 << 30,
            tasks_max: 32768,
            cpus: vec![0],
            ..Default::default()
        };
        for kv in ["MemoryHigh=80%", "CPUQuota=50%", "TasksMax=2048"] {
            let (k, v) = kv.split_once('=').unwrap();
            assert_eq!(harms(Reach::OurSlice, k, v, &small), None, "{kv}");
        }
        let (k, v) = ("MemoryMax", "256M");
        assert!(harms(Reach::OurSlice, k, v, &small).is_some());
    }

    /// Lot 273d: the sandbox and capability settings that take away what
    /// the agent uses are a separate warning; harmless ones are not.
    #[test]
    fn what_breaks_the_agent_is_told_apart() {
        let b = |kv: &str| {
            let (k, v) = kv.split_once('=').unwrap();
            breaks(k, v)
        };
        for kv in [
            "SystemCallFilter=@system-service",
            "SystemCallFilter=~bpf",
            "SystemCallFilter=~@privileged",
            "CapabilityBoundingSet=~CAP_BPF CAP_SYS_ADMIN",
            "CapabilityBoundingSet=",
            "ProtectControlGroups=yes",
            "ProtectKernelTunables=true",
            "ProtectProc=invisible",
            "ProcSubset=pid",
            "PrivateNetwork=yes",
            "PrivateUsers=yes",
            "RestrictAddressFamilies=AF_INET AF_INET6",
            "RestrictAddressFamilies=~AF_NETLINK",
            "IPAddressDeny=any",
        ] {
            assert!(b(kv).is_some(), "{kv}");
        }
        // an allow list is one, whatever it names (merged into the agent's
        // deny list, its calls are denied to the agent)
        assert!(
            b("SystemCallFilter=@system-service")
                .unwrap()
                .contains("an allow list")
        );
        assert!(
            b("SystemCallFilter=read write")
                .unwrap()
                .contains("an allow list")
        );
        for kv in [
            "SystemCallFilter=~@obsolete @swap",
            "SystemCallFilter=",
            "CapabilityBoundingSet=~CAP_SYS_BOOT",
            "CapabilityBoundingSet=CAP_NET_RAW",
            "ProtectControlGroups=no",
            "ProtectSystem=strict",
            "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6",
            "IPAddressDeny=10.0.0.0/8",
        ] {
            assert_eq!(b(kv), None, "{kv}");
        }
    }

    /// Lot 273d: systemd keeps a key's last assignment in a file (a list's
    /// assignments add up, an empty one resets them).
    #[test]
    fn a_files_last_assignment_is_the_one_judged() {
        let e = effective(directives(
            "[Service]\nMemoryMax=4K\nMemoryMax=8G\nEnvironment=NN_X=1\nEnvironment=\nEnvironment=A=1\n",
        ));
        assert_eq!(
            e,
            vec![
                ("MemoryMax".to_string(), "8G".to_string()),
                ("Environment".to_string(), "".to_string()),
                ("Environment".to_string(), "A=1".to_string()),
            ]
        );
    }

    /// The review of #492 (C1): the host's legitimate configuration is
    /// not harmful to our units, and is never touched.
    #[test]
    fn the_hosts_own_configuration_is_not_harmful() {
        for kv in [
            "LimitNOFILE=1048576",
            "LimitNOFILE=65536:1048576",
            "ReadOnlyPaths=/usr/share",
            "InaccessiblePaths=/home",
            "IPAddressDeny=any",
            "TimeoutStopSec=30",
            "MemoryMax=8G",
            "MemoryMax=10%",
            "TasksMax=4096",
            "CPUQuota=200%",
            "CPUWeight=200",
            "IOWeight=500",
            "Nice=-5",
            "KillMode=control-group",
            // lot 370: ours, -999 (it read -900, the watchdog's, harmless
            // then; a raise of either is harmful now)
            "OOMScoreAdjust=-999",
            "Environment=http_proxy=http://p:3128",
            "ConditionPathExists=/",
            "MemorySwapMax=0",
        ] {
            assert_eq!(h(Reach::Services, kv), None, "{kv}");
        }
        // a Kubernetes node's system reservation on the slice
        for kv in [
            "MemoryMax=4G",
            "CPUQuota=400%",
            "AllowedCPUs=0-1",
            "TasksMax=infinity",
        ] {
            assert_eq!(h(Reach::OurSlice, kv), None, "{kv}");
        }
    }

    /// The lab round 5 of #582: our units run under `OOMPolicy=continue`; a
    /// drop-in turning them back to systemd's `stop` (or `kill`) is
    /// harmful, `continue` (ours) is not.
    #[test]
    fn an_oom_policy_that_stops_or_kills_our_units_is_harmful() {
        for reach in [Reach::Services, Reach::Agent, Reach::Watchdog] {
            let stop = h(reach, "OOMPolicy=stop").expect("stop harmful");
            assert!(
                stop.contains("OOMPolicy stop") && stop.contains("refuse"),
                "{stop}"
            );
            assert!(h(reach, "OOMPolicy=kill").is_some_and(|w| w.contains("kill")));
            assert_eq!(h(reach, "OOMPolicy=continue"), None);
        }
        // not a service's directive
        assert_eq!(h(Reach::OurSlice, "OOMPolicy=stop"), None);
    }

    #[test]
    fn a_value_below_our_floors_or_against_our_semantics_is_harmful() {
        let svc = |kv| h(Reach::Services, kv).unwrap_or_else(|| panic!("{kv} not harmful"));
        assert!(svc("MemoryMax=4K").contains("below the agent's floor"));
        // below the agent's floor, above the watchdog's
        assert!(svc("MemoryMax=256M").contains("agent's"));
        assert!(svc("MemoryMax=1%").contains("memory.max"));
        assert!(svc("MemoryHigh=100M").contains("memory.high"));
        assert!(svc("TasksMax=4").contains("pids.max"));
        assert!(svc("CPUQuota=20%").contains("cpu.max"));
        assert!(svc("CPUWeight=idle").contains("cpu.idle"));
        assert!(svc("CPUWeight=1").contains("cpu.weight"));
        assert!(svc("IOWeight=10").contains("io.weight"));
        assert!(svc("IOWriteBandwidthMax=/dev/sda 1M").contains("io.max"));
        assert!(svc("AllowedCPUs=0").contains("cpuset.cpus"));
        assert!(svc("LimitCPU=1").contains("finite"));
        assert!(svc("LimitCPU=1h").contains("finite"));
        assert!(svc("LimitAS=1G").contains("finite"));
        assert!(svc("LimitNOFILE=16").contains("1024"));
        assert!(svc("LimitMEMLOCK=0").contains("locked"));
        assert!(svc("Nice=19").contains("nice 19"));
        assert!(svc("CPUSchedulingPolicy=idle").contains("idle"));
        assert!(svc("IOSchedulingClass=idle").contains("idle"));
        assert!(svc("KillMode=none").contains("control-group"));
        assert!(svc("SendSIGKILL=yes").contains("SendSIGKILL"));
        assert!(svc("OOMScoreAdjust=1000").contains("OOM score"));
        // lot 370 (F10-4): the old values raise ours
        assert!(svc("OOMScoreAdjust=-900").contains("ours is -999"));
        assert!(svc("OOMScoreAdjust=-500").contains("OOM score"));
        assert!(svc("OOMPolicy=kill").contains("kill"));
        assert!(svc("Restart=no").contains("watchdog"));
        assert!(svc("Slice=other.slice").contains("slice"));
        assert!(svc("User=nobody").contains("root"));
        assert!(svc("ReadOnlyPaths=/etc/northnarrow").contains("our paths"));
        assert!(svc("InaccessiblePaths=/var/lib/northnarrow/x").contains("our paths"));
        assert!(svc("TemporaryFileSystem=/var").contains("tmpfs over /var"));
        assert!(svc("BindPaths=/tmp/x:/usr/local/bin").contains("/usr/local/bin"));
        assert!(svc("ExecStartPre=/bin/false").contains("start"));
        assert!(
            svc("Environment=\"A=1\" NN_ANTI_TAMPER_ALLOW_DEGRADED=1").contains("NN_ANTI_TAMPER")
        );
        assert!(svc("Environment=LD_PRELOAD=/usr/lib/libjemalloc.so").contains("LD_PRELOAD"));
        // lot 374: clearing the units' list of loader variables to unset
        assert!(svc("UnsetEnvironment=").contains("UnsetEnvironment= cleared"));
        assert!(
            h(Reach::Agent, "UnsetEnvironment=TZ").is_none(),
            "one more unset is no harm"
        );
        // the review of #582 (F2 b): the units' denial of writable and
        // executable memory turned off, or reset
        for kv in [
            "MemoryDenyWriteExecute=no",
            "MemoryDenyWriteExecute=false",
            "MemoryDenyWriteExecute=",
        ] {
            assert!(
                svc(kv).contains("MemoryDenyWriteExecute= turned off"),
                "{kv}"
            );
        }
        assert!(h(Reach::Agent, "MemoryDenyWriteExecute=yes").is_none());
        assert!(svc("ConditionPathExists=/nonexistent-nn-lab").contains("fails"));
        // a slice drop-in, judged against the slice's floors
        let sl = |kv| h(Reach::OurSlice, kv).unwrap_or_else(|| panic!("{kv} not harmful"));
        assert!(sl("MemoryMax=4K").contains("slice's floor"));
        assert!(
            sl("MemoryMax=600M").contains("slice's floor"),
            "above the agent's, below the slice's"
        );
        assert!(sl("TasksMax=16").contains("pids.max"));
        assert!(h(Reach::Slices, "CPUQuota=10%").is_some());
        // a process setting in a slice drop-in reaches no process
        assert_eq!(h(Reach::OurSlice, "Nice=19"), None);
    }

    #[test]
    fn the_drop_ins_are_read_and_left_where_they_are() {
        let root = tempfile::tempdir().unwrap();
        let svc = root.path().join("service.d");
        let sl = root.path().join("slice.d");
        std::fs::create_dir_all(&svc).unwrap();
        std::fs::create_dir_all(&sl).unwrap();
        let nofile = svc.join("10-nofile.conf");
        let scf = svc.join("20-hardening.conf");
        let mem = sl.join("99-mem.conf");
        std::fs::write(&nofile, "[Service]\nLimitNOFILE=1048576\n").unwrap();
        std::fs::write(&scf, "[Service]\nSystemCallFilter=@system-service\n").unwrap();
        std::fs::write(&mem, "[Slice]\nMemoryMax=4K\n").unwrap();
        std::fs::write(svc.join("notes.txt"), "MemoryMax=4K").unwrap();
        let before: Vec<_> = [&nofile, &scf, &mem]
            .iter()
            .map(|p| std::fs::read(p).unwrap())
            .collect();
        let r = harmful(&[root.path()], &host());
        // the hardening filter breaks the agent (a warning), the 4K harms it
        assert_eq!(r.len(), 2, "{r:?}");
        assert_eq!(
            (r[0].path.as_path(), r[0].kind),
            (scf.as_path(), Kind::BreaksAgent)
        );
        assert!(r[0].detail().contains("the agent's next start breaks"));
        let r = &r[1..];
        assert_eq!(
            (r[0].path.as_path(), r[0].kind),
            (mem.as_path(), Kind::Harmful)
        );
        assert_eq!(
            (r[0].directive.as_str(), r[0].value.as_str()),
            ("MemoryMax", "4K")
        );
        assert!(
            r[0].detail()
                .contains("for every slice, the units' northnarrow.slice among them")
        );
        assert!(r[0].detail().contains("left in place"));
        let after: Vec<_> = [&nofile, &scf, &mem]
            .iter()
            .map(|p| std::fs::read(p).unwrap())
            .collect();
        assert_eq!(before, after, "nothing moved or changed");
    }

    #[test]
    fn continuation_lines_and_comments_are_read_as_systemd_reads_them() {
        assert_eq!(
            directives("[Service]\n# MemoryMax=4K\n; TasksMax=1\nEnvironment=A=1 \\\n  NN_X=1\n"),
            vec![("Environment".to_string(), "A=1  NN_X=1".to_string())]
        );
    }

    /// Lot 311 (the mini-hunt of bug hunt 1.4's F4): a drop-in with one byte
    /// that is not UTF-8 (a Latin-1 comment) is still judged — on main its
    /// read failed and the whole file was skipped, its harmful directive
    /// unseen; an `EnvironmentFile=` with such a byte still shows its
    /// `LD_PRELOAD`.
    #[test]
    fn a_latin1_comment_does_not_hide_a_harmful_drop_in() {
        let root = tempfile::tempdir().unwrap();
        let svc = root.path().join("service.d");
        std::fs::create_dir_all(&svc).unwrap();
        let mem = svc.join("50-mem.conf");
        std::fs::write(&mem, b"# r\xe9glage\n[Service]\nMemoryMax=4K\n").unwrap();
        let r = harmful(&[root.path()], &host());
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(
            (r[0].path.as_path(), r[0].kind),
            (mem.as_path(), Kind::Harmful)
        );
        let env = root.path().join("env");
        std::fs::write(&env, b"# r\xe9glage\nLD_PRELOAD=/tmp/x.so\n").unwrap();
        let found = h(
            Reach::Services,
            &format!("EnvironmentFile={}", env.display()),
        );
        assert!(
            found.as_deref().is_some_and(|w| w.contains("LD_PRELOAD")),
            "{found:?}"
        );
    }

    /// The review of #538 (G1): the judge of an `EnvironmentFile=` named
    /// `p` — harmful, and why.
    fn env_file_harm(p: &Path) -> String {
        h(
            Reach::Services,
            &format!("EnvironmentFile=-{}", p.display()),
        )
        .unwrap_or_else(|| panic!("{} judged harmless", p.display()))
    }

    fn mkfifo(p: &Path) {
        let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path and a mode.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }

    /// G1: a FIFO `EnvironmentFile=` — systemd reads it from its writer
    /// (the reviewer's `systemd-run -p EnvironmentFile=<fifo>`: the service
    /// got the writer's variable) — is harmful: the judge cannot see the
    /// `LD_PRELOAD` it would carry. Before: judged an empty file.
    #[test]
    fn a_fifo_environment_file_is_harmful() {
        let d = tempfile::tempdir().unwrap();
        let fifo = d.path().join("env");
        mkfifo(&fifo);
        let why = env_file_harm(&fifo);
        assert!(why.contains("a FIFO, not a regular file"), "{why}");
        // named through a link, the same
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&fifo, &link).unwrap();
        assert!(env_file_harm(&link).contains("a FIFO"));
    }

    /// G1: a socket `EnvironmentFile=` is harmful.
    #[test]
    fn a_socket_environment_file_is_harmful() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("env");
        let _l = std::os::unix::net::UnixListener::bind(&p).unwrap();
        assert!(env_file_harm(&p).contains("a socket"));
    }

    /// G1: a character device `EnvironmentFile=` is harmful (`/dev/zero`, a
    /// terminal) — `/dev/null`, which reads nothing for systemd too, is not.
    #[test]
    fn a_character_device_environment_file_is_harmful_but_dev_null_is_not() {
        assert!(env_file_harm(Path::new("/dev/zero")).contains("a character device"));
        assert!(env_file_harm(Path::new("/dev/tty")).contains("a character device"));
        assert_eq!(h(Reach::Services, "EnvironmentFile=/dev/null"), None);
    }

    /// G1: a block device `EnvironmentFile=` is harmful.
    #[test]
    fn a_block_device_environment_file_is_harmful() {
        use std::os::unix::fs::FileTypeExt;
        let block = std::fs::read_dir("/dev")
            .unwrap()
            .flatten()
            .find(|e| e.file_type().is_ok_and(|t| t.is_block_device()))
            .map(|e| e.path())
            .expect("a block device under /dev");
        assert!(env_file_harm(&block).contains("a block device"));
    }

    /// G1: a directory where the `EnvironmentFile=` should be is harmful; a
    /// file that is not there (`-` optional) is not.
    #[test]
    fn a_directory_environment_file_is_harmful_and_a_missing_one_is_not() {
        let d = tempfile::tempdir().unwrap();
        assert!(env_file_harm(d.path()).contains("a directory"));
        let none = d.path().join("none");
        assert_eq!(
            h(
                Reach::Services,
                &format!("EnvironmentFile=-{}", none.display())
            ),
            None
        );
    }

    /// G1: a drop-in the judge cannot read — a `.conf` linked to a FIFO or
    /// a device, or a directory so named — is harmful as a whole, and
    /// withholds a reload; one masked by a link to `/dev/null` (systemd's
    /// way) is not.
    #[test]
    fn a_drop_in_the_judge_cannot_read_is_harmful() {
        let root = tempfile::tempdir().unwrap();
        let svc = root.path().join("service.d");
        std::fs::create_dir_all(&svc).unwrap();
        std::os::unix::fs::symlink("/dev/null", svc.join("10-timeout-abort.conf")).unwrap();
        assert!(harmful(&[root.path()], &host()).is_empty(), "a mask");
        let fifo = root.path().join("fifo");
        mkfifo(&fifo);
        std::os::unix::fs::symlink(&fifo, svc.join("20-x.conf")).unwrap();
        std::fs::create_dir(svc.join("30-y.conf")).unwrap();
        std::os::unix::fs::symlink("/dev/zero", svc.join("40-z.conf")).unwrap();
        let r = harmful(&[root.path()], &host());
        let whys: Vec<(&str, &str)> = r
            .iter()
            .map(|h| {
                (
                    h.path.file_name().unwrap().to_str().unwrap(),
                    h.why.split(',').next().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            whys,
            [
                ("20-x.conf", "a FIFO"),
                ("30-y.conf", "a directory"),
                ("40-z.conf", "a character device")
            ]
        );
        assert!(r.iter().all(|h| h.kind == Kind::Harmful));
        assert!(withholding(&r).is_some(), "a reload is withheld");
        assert!(
            r[0].detail().contains(
                "reaches northnarrow-agent.service and northnarrow-watchdog.service: a FIFO, \
                 not a regular file"
            ),
            "{}",
            r[0].detail()
        );
    }

    /// The re-check of #582 (N0): `MemoryDenyWriteExecute=` turned off in
    /// any spelling systemd accepts (`parse_boolean` is case-insensitive and
    /// takes `n` and `f`), reset by an empty value, or set to what systemd
    /// would not read as true, is a harm; only a true value is not. The
    /// other booleans of `harms` read the same way, in their safe
    /// direction.
    #[test]
    fn memory_deny_write_execute_off_is_judged_as_systemd_parses_it() {
        let h = |kv: &str| {
            let (k, v) = kv.split_once('=').unwrap();
            harms(Reach::Agent, k, v, &host())
        };
        for off in [
            "n", "N", "No", "NO", "no", "f", "F", "False", "FALSE", "false", "Off", "OFF", "off",
            "0", "", " ", "maybe", "2",
        ] {
            let why = h(&format!("MemoryDenyWriteExecute={off}"))
                .unwrap_or_else(|| panic!("MemoryDenyWriteExecute={off:?} judged harmless"));
            assert!(why.contains("turned off"), "{off:?}: {why}");
        }
        for on in [
            "1", "y", "Y", "yes", "YES", "Yes", "t", "T", "true", "TRUE", "on", "ON", " yes ",
        ] {
            assert!(
                h(&format!("MemoryDenyWriteExecute={on}")).is_none(),
                "MemoryDenyWriteExecute={on:?} judged harmful"
            );
        }
        for off in ["No", "N", "f", "OFF", "0"] {
            assert!(
                h(&format!("SendSIGKILL={off}")).is_none(),
                "SendSIGKILL={off}"
            );
            assert!(
                h(&format!("DynamicUser={off}")).is_none(),
                "DynamicUser={off}"
            );
        }
        for on in ["Yes", "y", "T", "ON", "1", "", "maybe"] {
            assert!(
                h(&format!("SendSIGKILL={on}")).is_some(),
                "SendSIGKILL={on:?}"
            );
            assert!(
                h(&format!("DynamicUser={on}")).is_some(),
                "DynamicUser={on:?}"
            );
        }
        assert_eq!(systemd_bool("Y"), Some(true));
        assert_eq!(systemd_bool("oFf"), Some(false));
        assert_eq!(systemd_bool(""), None);
    }
    fn put(root: &Path, path: &str, text: &str) {
        let p = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    /// Lot 2.7 (named): PID 1's
    /// `system.conf` and `system.conf.d` are judged by what their
    /// `Default…=` and inherited settings do to our units, like a drop-in:
    /// a default file limit or environment variable that reaches them, a
    /// narrowed CPU affinity — harmful; a default both units override
    /// (`TimeoutStopSec`, `OOMPolicy`, `TasksMax`), the manager's own
    /// environment, a commented line, a name masked by `/etc` — not. On
    /// main nothing read the manager's configuration: `harmful_here` saw
    /// only drop-ins.
    #[test]
    fn a_manager_default_that_reaches_our_units_is_judged_like_a_drop_in() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(
            r,
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultLimitNOFILE=64\nDefaultTimeoutStopSec=1s\n\
             ManagerEnvironment=NN_ENFORCE=0\n#DefaultLimitNPROC=1\n",
        );
        put(
            r,
            "/etc/systemd/system.conf.d/10-env.conf",
            "[Manager]\nDefaultEnvironment=A=1 NN_ENFORCE=0\nCPUAffinity=0\n",
        );
        put(
            r,
            "/usr/lib/systemd/system.conf.d/10-env.conf",
            "[Manager]\nDefaultLimitMEMLOCK=1K\n",
        );
        put(
            r,
            "/run/systemd/system.conf.d/20-x.conf",
            "[Manager]\nDefaultOOMPolicy=kill\nDefaultTasksMax=4\nDefaultLimitNOFILE=65536\n",
        );
        put(
            r,
            "/run/systemd/system.conf.d/30-x.conf.off",
            "DefaultLimitNOFILE=8\n",
        );
        let h = manager_harms(r, &host());
        let got: Vec<(String, &str, Reach)> = h
            .iter()
            .map(|h| (h.path.display().to_string(), h.directive.as_str(), h.reach))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "/etc/systemd/system.conf".to_string(),
                    "LimitNOFILE",
                    Reach::Services
                ),
                (
                    "/etc/systemd/system.conf.d/10-env.conf".to_string(),
                    "Environment",
                    Reach::Services
                ),
                (
                    "/etc/systemd/system.conf.d/10-env.conf".to_string(),
                    "CPUAffinity",
                    Reach::Services
                ),
            ],
            "{h:#?}"
        );
        // the review of #666: PID 1's CPU affinity is a record only
        // (tuned's cpu-partitioning writes one on a benign host), never
        // harmful: it never withholds the reloads that restore our floors
        assert_eq!(
            h.iter().map(|h| h.kind).collect::<Vec<_>>(),
            [Kind::Harmful, Kind::Harmful, Kind::BreaksAgent],
            "{h:#?}"
        );
        assert!(withholding(&h[2..]).is_none());
        assert!(h[0].why.contains("DefaultLimitNOFILE="), "{}", h[0].why);
        assert!(h[1].detail().contains("NN_ENFORCE"), "{}", h[1].detail());
        // whom a default reaches: neither unit sets it, one does, both do
        assert_eq!(
            manager_reach("DefaultLimitNOFILE"),
            Some(("LimitNOFILE", Reach::Services))
        );
        assert_eq!(
            manager_reach("DefaultRestartSec"),
            Some(("RestartSec", Reach::Agent))
        );
        assert_eq!(manager_reach("DefaultTimeoutStopSec"), None);
        assert_eq!(
            manager_reach("DefaultEnvironment"),
            Some(("Environment", Reach::Services))
        );
        assert_eq!(manager_reach("ManagerEnvironment"), None);
        assert_eq!(manager_reach("DefaultNope"), None);
        // a configuration PID 1 reads and the judge cannot: harmful whole
        let fifo = r.join("etc/systemd/system.conf.d/40-fifo.conf");
        let c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let h = manager_harms(r, &host());
        assert!(
            h.iter()
                .any(|h| h.path.ends_with("40-fifo.conf") && h.directive.is_empty()),
            "{h:#?}"
        );
    }

    /// Lot 2.7: the directives our units set themselves, as the
    /// manager judge counts them, are what the shipped units set.
    #[test]
    fn our_units_set_what_the_manager_judge_says() {
        for (unit, sets) in [
            ("northnarrow-agent.service", AGENT_SETS),
            ("northnarrow-watchdog.service", WATCHDOG_SETS),
        ] {
            let text = std::fs::read_to_string(
                Path::new(concat!(env!("NN_REPO_ROOT"), "/deploy/systemd")).join(unit),
            )
            .unwrap();
            let mut set: Vec<String> = directives(&text)
                .into_iter()
                .map(|(k, _)| k)
                .filter(|k| {
                    MANAGER_DEFAULTS.contains(&k.as_str())
                        || MANAGER_INHERITED.contains(&k.as_str())
                })
                .collect();
            set.sort();
            set.dedup();
            let mut want: Vec<String> = sets.iter().map(|s| s.to_string()).collect();
            want.sort();
            assert_eq!(set, want, "{unit}");
        }
    }

    /// Lot 2.7 (named): our units
    /// declare no setting that makes PID 1 attach a BPF program to their
    /// cgroups — what lot 2.2's refusal of such an attach on our cgroups
    /// rests on; a drop-in's are listed, an empty reset or a "no" is none.
    #[test]
    fn our_units_declare_no_cgroup_bpf() {
        for unit in [
            "northnarrow-agent.service",
            "northnarrow-watchdog.service",
            "northnarrow.slice",
        ] {
            let text = std::fs::read_to_string(
                Path::new(concat!(env!("NN_REPO_ROOT"), "/deploy/systemd")).join(unit),
            )
            .unwrap();
            assert_eq!(cgroup_bpf_directives(&text), Vec::<String>::new(), "{unit}");
        }
        assert_eq!(
            cgroup_bpf_directives(
                "[Service]\nIPAccounting=yes\nIPAddressDeny=\nPrivateDevices=no\n\
                 DevicePolicy=auto\nSocketBindDeny=any\nBPFProgram=egress:/sys/fs/bpf/x\n"
            ),
            ["IPAccounting", "SocketBindDeny", "BPFProgram"]
        );
    }

    fn accept_any(_: &[u8], _: &[u8]) -> bool {
        true
    }

    fn accept_ab(body: &[u8], sig: &[u8]) -> bool {
        sig == [0xab] && !body.windows(4).any(|w| w == b"EVIL")
    }

    /// Lot 2.7 (named; the preparation of S13): the judge recognises a
    /// drop-in the agent signed — its mark on a line of its own, the
    /// signature over the rest — and judges one edited after the signing,
    /// one with two marks, or a mark inside a line as any other. While the
    /// recognition is off (until S13), a signed harmful drop-in is harmful
    /// whatever its signature, even with a check set.
    #[test]
    fn a_drop_in_the_agent_signed_is_recognised_only_once_switched_on() {
        let d = tempfile::tempdir().unwrap();
        let svc = d.path().join("service.d");
        std::fs::create_dir_all(&svc).unwrap();
        let signed = "[Service]\n# northnarrow-signed: ab\nEnvironment=NN_X=1\n";
        std::fs::write(svc.join("50-agent.conf"), signed).unwrap();
        let on = |text: &str| {
            std::fs::write(svc.join("50-agent.conf"), text).unwrap();
            harmful_with(&[d.path()], &host(), Some(accept_ab)).len()
        };
        assert_eq!(on(signed), 0, "recognised");
        assert_eq!(
            on(&signed.replace("NN_X", "NN_EVIL")),
            1,
            "edited after the signing"
        );
        assert_eq!(
            on(&format!("{signed}# northnarrow-signed: ab\n")),
            1,
            "two marks"
        );
        assert_eq!(
            on(&signed.replace("# north", "x # north")),
            1,
            "a mark inside a line"
        );
        assert_eq!(on(&signed.replace(": ab", ": a")), 1, "not hex");
        assert_eq!(on(&signed.replace(": ab", ": cd")), 1, "another signature");
        std::fs::write(svc.join("50-agent.conf"), signed.replace(": ab", ": ")).unwrap();
        assert_eq!(
            harmful_with(&[d.path()], &host(), Some(accept_any)).len(),
            1,
            "an empty signature"
        );
        // off until S13: judged as any other
        const { assert!(!SIGNED_DROPINS_RECOGNISED, "off until S13") };
        assert!(signed_verifier().is_none());
        std::fs::write(svc.join("50-agent.conf"), signed).unwrap();
        assert_eq!(harmful(&[d.path()], &host()).len(), 1);
        assert_eq!(
            judge_file(&svc.join("50-agent.conf"), Reach::Agent, &host()).len(),
            1
        );
    }

    /// Lot 2.7 (the re-check of #582): one drop-in judged by
    /// its lines for whom it reaches — what tells the loaded copy's new
    /// drop-in that changes our code from one that does not.
    #[test]
    fn one_drop_in_is_judged_by_its_lines() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("10-x.conf");
        std::fs::write(&p, "[Service]\nTimeoutStopSec=1s\nCPUWeight=200\n").unwrap();
        assert!(judge_file(&p, Reach::Agent, &host()).is_empty());
        std::fs::write(&p, "[Service]\nEnvironment=A=1\nExecStartPre=/x\nNice=19\n").unwrap();
        let h = judge_file(&p, Reach::Agent, &host());
        let keys: Vec<&str> = h.iter().map(|h| h.directive.as_str()).collect();
        assert_eq!(keys, ["ExecStartPre", "Nice"], "{h:#?}");
        assert!(judge_file(&d.path().join("absent.conf"), Reach::Agent, &host()).is_empty());
    }
    /// Lot 2.7: [`harmful`] over a whole unit search path judges the
    /// manager configuration of the same tree — the agent's round, its
    /// reloads' check and the watchdog read one rule — and over any other
    /// list it does not.
    #[test]
    fn the_whole_search_path_s_judge_reads_the_manager_s_configuration() {
        let d = tempfile::tempdir().unwrap();
        put(
            d.path(),
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultLimitNOFILE=64\n",
        );
        let roots: Vec<PathBuf> = UNIT_SEARCH_PATH
            .iter()
            .map(|r| d.path().join(r.trim_start_matches('/')))
            .collect();
        let all: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
        let h = harmful(&all, &host());
        assert_eq!(h.len(), 1, "{h:#?}");
        assert_eq!(h[0].directive, "LimitNOFILE");
        assert!(harmful(&all[..3], &host()).is_empty(), "a part of it");
        assert!(harmful(&[d.path()], &host()).is_empty(), "another list");
        assert_eq!(manager_root(&all), Some(d.path().to_path_buf()));
        let host_roots: Vec<&Path> = UNIT_SEARCH_PATH.iter().map(Path::new).collect();
        assert_eq!(manager_root(&host_roots), Some(PathBuf::from("/")));
    }

    /// Named test (lot 2.8i, the review of #689, F1): bash's start-up
    /// variables and the loader's injection set for our units — a drop-in's
    /// `Environment=` or `EnvironmentFile=`, PID 1's `DefaultEnvironment=`,
    /// the manager's runtime environment — are hostile (signed high), every
    /// spelling; a tuning variable, a longer name or a value is not.
    #[test]
    fn shell_start_up_variables_for_our_units_are_hostile() {
        for v in crate::start_check::SHELL_ENV {
            assert!(DANGEROUS_ENV_NAMES.contains(v), "{v}");
            assert!(HOSTILE_ENV.contains(v), "{v}");
        }
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("etc/systemd/system/service.d");
        std::fs::create_dir_all(&dir).unwrap();
        let roots = [d.path().join("etc/systemd/system")];
        let search: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
        let host = host();
        for (body, hostile) in [
            ("[Service]\nEnvironment=BASH_ENV=/tmp/x\n", true),
            ("[Service]\nEnvironment=\"SHELLOPTS=noexec\"\n", true),
            ("[Service]\nEnvironment=A=1 BASHOPTS=x\n", true),
            ("[Service]\nEnvironment=LD_PRELOAD=/tmp/x.so\n", true),
            ("[Service]\nEnvironment=ENV=/tmp/x\n", true),
            ("[Service]\nEnvironment=GLOBIGNORE=*\n", true),
            ("[Service]\nEnvironment=XTABLES_LIBDIR=/tmp\n", false),
            ("[Service]\nEnvironment=BASH_ENVX=/tmp/x\n", false),
            ("[Service]\nEnvironment=A=BASH_ENV\n", false),
        ] {
            std::fs::write(dir.join("10-x.conf"), body).unwrap();
            let h = harmful(&search, &host);
            assert_eq!(h.iter().any(sets_shell_env), hostile, "{body}: {h:#?}");
        }
        let envf = d.path().join("env");
        std::fs::write(&envf, "export CDPATH=/tmp\n").unwrap();
        std::fs::write(
            dir.join("10-x.conf"),
            format!("[Service]\nEnvironmentFile={}\n", envf.display()),
        )
        .unwrap();
        assert!(harmful(&search, &host).iter().any(sets_shell_env));
        // PID 1's DefaultEnvironment=
        let conf = d.path().join("etc/systemd/system.conf.d");
        std::fs::create_dir_all(&conf).unwrap();
        std::fs::write(
            conf.join("x.conf"),
            "[Manager]\nDefaultEnvironment=A=1 BASH_ENV=/tmp/x\n",
        )
        .unwrap();
        let m = manager_harms(d.path(), &host);
        assert!(m.iter().any(sets_shell_env), "{m:#?}");
        // the manager's runtime environment
        let env = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            manager_env_hostile(&env(&["PATH=/usr/bin", "SHELLOPTS=noexec", "LANG=C"])).len(),
            1
        );
        assert!(
            manager_env_hostile(&env(&["SHELLOPTS=noexec"]))[0].starts_with("SHELLOPTS set in")
        );
        assert!(
            manager_env_hostile(&env(&["PATH=/usr/bin", "BASH_ENVX=1", "X=BASH_ENV"])).is_empty()
        );
        assert_eq!(
            manager_env_hostile(&env(&["BASH_ENV=/x", "LD_PRELOAD=/y", "PS4=$(id)"])).len(),
            3
        );
    }
}
