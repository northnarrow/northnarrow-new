//! Tappa 10.9 step 1 — userland half of the file-open sensor on LSM
//! `file_open` (`agent-ebpf/src/open_sensor.rs`, design
//! `docs/design/TAPPA10_9_SENSOR_ATTACH_POINTS_DESIGN.md` §10).
//!
//! - [`RuleSet::build`] turns the posture's path lists, the telemetry
//!   probe directory, the home roots, the runtime directories and the
//!   credential names into the kernel's rule maps; [`OpenSensorMaps::apply`]
//!   writes them and bumps the directory-class generation.
//! - [`MountTable`] maps the root of a record's mount-relative path to a
//!   mount point, so consumers keep absolute paths. A path it cannot place,
//!   or with a component the kernel cut or could not read, is marked and
//!   never looks like an exact host path ([`path_is_exact`]).
//! - [`pump`] turns records into the events the rest of the agent reads
//!   today: `Event::FileOpen` (sensitive, critical, persistence, probe),
//!   `Event::Fim` `Opened` (credential stores, for NN-L-FIM-011..017) and
//!   `Event::MassWrite`.
//! - [`arm`] switches the kernel side on; the caller then drops the old
//!   `sys_enter_openat` tracepoint.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use aya::Ebpf;
use aya::maps::{Array, HashMap as BpfHashMap, MapData, PerCpuArray, RingBuf};
use common::wire::InodeKey;
use common::wire::open_sensor::{
    CHILD_RULES_MAX, ChildRuleKey, OPEN_CLASSIFY_DEPTH, OPEN_NAME_LEN, OPEN_NAME_RULES_MAX,
    OPEN_PATH_SLOT_LEN, OPEN_PATH_SLOTS, OPEN_RULES_MAX, OPEN_SENSOR_ARMED, OpenRecordRaw,
    OpenTaskRaw, RUNTIME_UIDS_MAX,
    open_class::{
        CHILD_FILES, CHILDREN_PROBE, DIR_HAS_FILES, FILE_CRITICAL, FILE_PERSIST, FILE_SENSITIVE,
        LEAF_CRED, LEAVES_CRED, SUBTREE, TREE_CARVEOUT, TREE_CRED, TREE_CRITICAL, TREE_HOME,
        TREE_PERSIST, TREE_RUNTIME, TREE_SHM, TREE_SVC_DATA, TREE_UNIT_DATA, TREE_USER_CACHE,
        UNIT_TAG_SHIFT,
    },
    open_reason,
};
use nn_model::Event;
use nn_model::telemetry::{FileCapability, FimEvent, FimOp};
use tracing::{info, warn};

use crate::anti_tamper::filesystem::{AyaInodeKey, stat_dev_to_kernel_dev};
use crate::sensors::reject::RejectThrottle;

/// The ring of interesting opens.
pub const OPEN_SENSOR_EVENTS_MAP: &str = "OPEN_SENSOR_EVENTS";

/// The `sys_enter_openat` program's switch (review 69): slot 0 non-zero =
/// the tracepoint emits one record per `openat`.
pub const FILE_OPEN_TP_ON_MAP: &str = "FILE_OPEN_TP_ON";

/// Turn the `sys_enter_openat` records on or off (review 69). The program
/// is attached at start in both modes. In LSM mode it stays off (the map's
/// initial value) until the LSM sensor takes over and it is detached, or
/// until a failure to arm that sensor turns it on as the fallback. Before,
/// it emitted from the start: its records filled the ring and the event
/// channel while the agent booted, and every sensor's events waited.
pub fn set_tracepoint_emitting(ebpf: &mut Ebpf, on: bool) -> Result<()> {
    let map = ebpf
        .map_mut(FILE_OPEN_TP_ON_MAP)
        .ok_or_else(|| anyhow!("{FILE_OPEN_TP_ON_MAP} missing from the eBPF object"))?;
    let mut switch: Array<&mut MapData, u32> = Array::try_from(map)?;
    switch.set(0, &u32::from(on), 0)?;
    Ok(())
}

/// Credential-store names (Q1, review 54), the kernel side of the path
/// fragments NN-L-FIM-011..017 match: `(name, parent name or "" for any,
/// bits)`. Directory names mark trees (`TREE_CRED`) or directories whose
/// leaves are checked (`LEAVES_CRED`); leaf names are `LEAF_CRED`, read
/// in those directories and, for the browser stores, in home trees.
/// Names are cut at 31 bytes, as the kernel cuts them.
pub const CRED_NAME_RULES: &[(&str, &str, u32)] = &[
    (".aws", "", LEAVES_CRED),
    (".docker", "", LEAVES_CRED),
    ("gcloud", "", LEAVES_CRED),
    ("docker", "", LEAVES_CRED),
    (".gnupg", "", TREE_CRED),
    (".password-store", "", TREE_CRED),
    (".azure", "", TREE_CRED),
    ("legacy_credentials", "gcloud", TREE_CRED),
    ("credentials", ".aws", LEAF_CRED),
    ("config", ".aws", LEAF_CRED),
    ("config.json", ".docker", LEAF_CRED),
    ("credentials.db", "gcloud", LEAF_CRED),
    ("access_tokens.db", "gcloud", LEAF_CRED),
    ("application_default_credentials.json", "gcloud", LEAF_CRED),
    ("credentials.json", "docker", LEAF_CRED),
    ("Login Data", "", LEAF_CRED),
    ("logins.json", "", LEAF_CRED),
    ("key4.db", "", LEAF_CRED),
    ("key3.db", "", LEAF_CRED),
    ("signons.sqlite", "", LEAF_CRED),
];

/// `ChildRuleKey` for aya (the orphan rule: same bytes, local type).
#[repr(transparent)]
#[derive(Clone, Copy)]
struct AyaChildKey(ChildRuleKey);
// SAFETY: `ChildRuleKey` is `#[repr(C)]`, two u64 and 32 bytes, no
// padding; every bit pattern is valid.
unsafe impl aya::Pod for AyaChildKey {}

/// A NUL-padded rule name, cut at 31 bytes like the kernel's read.
pub fn name32(s: &str) -> [u8; OPEN_NAME_LEN] {
    let mut k = [0u8; OPEN_NAME_LEN];
    let b = s.as_bytes();
    let n = b.len().min(OPEN_NAME_LEN - 1);
    k[..n].copy_from_slice(&b[..n]);
    k
}

fn name_key(name: &str, parent: &str) -> [u8; 2 * OPEN_NAME_LEN] {
    let mut k = [0u8; 2 * OPEN_NAME_LEN];
    k[..OPEN_NAME_LEN].copy_from_slice(&name32(name));
    if !parent.is_empty() {
        k[OPEN_NAME_LEN..].copy_from_slice(&name32(parent));
    }
    k
}

fn key_of(meta: &std::fs::Metadata) -> InodeKey {
    InodeKey {
        dev: stat_dev_to_kernel_dev(meta.dev()),
        ino: meta.ino(),
    }
}

/// What the agent registers in the kernel.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RuleSet {
    pub inodes: HashMap<InodeKey, u32>,
    pub children: HashMap<ChildRuleKey, u32>,
    pub names: HashMap<[u8; 2 * OPEN_NAME_LEN], u32>,
    pub runtime: HashMap<InodeKey, u32>,
    /// Rules that could not be registered (a file two levels below a
    /// missing directory): logged, not fatal.
    pub skipped: Vec<String>,
    /// Carve-outs refused because a symbolic link is on their path, with
    /// the link (external audit POS-010, lab PR 198): a WARN when new.
    pub refused: Vec<String>,
}

/// The inputs of [`RuleSet::build`].
#[derive(Debug, Clone, Default)]
pub struct RuleInputs {
    pub sensitive: Vec<String>,
    pub critical: Vec<String>,
    pub persistence: Vec<String>,
    /// Mass-write carve-outs (`/run/systemd/`, the journal, the
    /// operator's `mass-write-carveout.local`); pseudo-filesystems are
    /// carved out by superblock magic in the kernel.
    pub carveout: Vec<String>,
    pub probe_dir: PathBuf,
    pub homes: Vec<PathBuf>,
    /// `/run/user/<uid>` mount roots and their uid.
    pub runtime: Vec<(PathBuf, u32)>,
    /// Lot 283c: the trees a service account's own files are its own data
    /// in (`TREE_SVC_DATA`): `/var/lib` (`None`: any owner) and each
    /// service account's home with its uid ([`account_dirs`]).
    pub svc_data: Vec<(PathBuf, Option<u32>)>,
    /// Lot 283c: each person's `~/.cache` and its owner
    /// (`TREE_USER_CACHE`).
    pub caches: Vec<(PathBuf, u32)>,
    /// Lot 283c: the POSIX shared memory directory (`/dev/shm`,
    /// `TREE_SHM`): a segment there is its owner's own data.
    pub shm: Option<PathBuf>,
    /// Lot 283c: the daemons' data directories, each with its tag
    /// (`TREE_UNIT_DATA`; nn-core's `posture::daemon_data`; lot 380: a
    /// unit's directories share one).
    pub unit_dirs: Vec<(String, u32)>,
}

/// Lot 283c: what the agent adds to the file-open sensor's rules from its
/// configuration — the operator's mass-write carve-outs and the daemons'
/// data directories (in tag order) — read once at boot and at every
/// refresh.
#[derive(Debug, Clone, Default)]
pub struct OpenSensorExtras {
    pub carveout: Vec<String>,
    pub unit_dirs: Vec<(String, u32)>,
}

impl RuleInputs {
    /// The agent's own lists, the probe directory, `/root` and the home
    /// of every account ([`home_roots`]), the runtime directories under
    /// `/run/user`, and (lot 283c) the own-data trees: `/var/lib`, the
    /// service accounts' homes, the persons' `~/.cache` ([`account_dirs`])
    /// and the daemons' directories of `extras`.
    pub fn from_host(extras: &OpenSensorExtras) -> Self {
        use crate::posture::triggers::{
            CRITICAL_FILES_PREFIXES, MASS_WRITE_CARVEOUT_PREFIXES, PERSISTENCE_PREFIXES,
            SENSITIVE_FILES,
        };
        let own = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let mut carveout = own(MASS_WRITE_CARVEOUT_PREFIXES);
        carveout.extend(extras.carveout.iter().cloned());
        // lot 311 (F4): read as bytes — one account whose GECOS is not
        // UTF-8 (a Latin-1 full name) hid every home and service account
        let passwd = crate::state_read::read_state("/etc/passwd").unwrap_or_default();
        let login_defs = crate::state_read::read_state("/etc/login.defs").unwrap_or_default();
        let (svc_homes, caches) = account_dirs(&passwd, crate::accounts::uid_min(&login_defs));
        let mut svc_data = vec![(PathBuf::from("/var/lib"), None)];
        svc_data.extend(svc_homes.into_iter().map(|(h, uid)| (h, Some(uid))));
        // Lot 352 (NN-L-FIM-008): the kernel's module trees, at any depth —
        // a write-open below them is reported (`TREE_CRITICAL`) and judged
        // as the tree's `Created` / `Modified` ([`kmod_tree_write`])
        let mut critical = own(CRITICAL_FILES_PREFIXES);
        critical.extend(own(nn_core::fim::rules::KMOD_TREES));
        RuleInputs {
            sensitive: own(SENSITIVE_FILES),
            critical,
            persistence: own(PERSISTENCE_PREFIXES),
            carveout,
            probe_dir: PathBuf::from(crate::telemetry_probe::PROBE_DIR),
            homes: home_roots(&passwd),
            runtime: runtime_dirs(Path::new("/run/user")),
            svc_data,
            caches,
            shm: Some(PathBuf::from("/dev/shm")),
            unit_dirs: extras.unit_dirs.clone(),
        }
    }
}

/// Lot 283c: a directory and the uid it belongs to.
pub type OwnedDir = (PathBuf, u32);

/// Lot 283c: from a `passwd` text and `UID_MIN`, the homes of the service
/// accounts (nn-core's `AccountKind::System`: below `UID_MIN`, or a shell
/// that refuses a login) and each person's `~/.cache`
/// (`AccountKind::Human`), each with its uid — root's never, nor a home
/// that is a shared system directory ([`is_shared_system_dir`]) or not
/// absolute. [`RuleSet::build`] keeps the directories that exist, are no
/// symbolic link and belong to their account.
pub fn account_dirs(passwd: &str, uid_min: u32) -> (Vec<OwnedDir>, Vec<OwnedDir>) {
    use nn_core::decision::host::{AccountKind, classify_account};
    let mut svc = Vec::new();
    let mut caches = Vec::new();
    for line in passwd.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 7 || f[0].starts_with('+') || f[0].starts_with('-') {
            continue;
        }
        let Ok(uid) = f[2].parse::<u32>() else {
            continue;
        };
        let home = PathBuf::from(f[5]);
        if !f[5].starts_with('/') || is_shared_system_dir(&home) {
            continue;
        }
        match classify_account(uid, uid_min, Some(f[6])) {
            AccountKind::System if !svc.iter().any(|(h, _)| *h == home) => svc.push((home, uid)),
            AccountKind::Human => {
                let cache = home.join(".cache");
                if !caches.iter().any(|(c, _)| *c == cache) {
                    caches.push((cache, uid));
                }
            }
            _ => {}
        }
    }
    (svc, caches)
}

/// External audit SNS-010: declared homes that are directories every
/// account shares, never one account's tree.
const SHARED_HOMES: &[&str] = &[
    "/",
    "/nonexistent",
    "/home",
    "/mnt",
    "/media",
    "/opt",
    "/run",
    "/srv",
    "/tmp",
    "/usr",
    "/usr/games",
    "/usr/local",
    "/usr/share",
    "/var",
    "/var/cache",
    "/var/lib",
    "/var/lib/misc",
    "/var/log",
    "/var/mail",
    "/var/run",
    "/var/spool",
    "/var/tmp",
];

/// External audit SNS-010: trees no account's home lies in — programs and
/// libraries, configuration, kernel interfaces (`/dev/null`, `/proc`) and
/// the empty chroots under `/var/empty`.
const SYSTEM_TREES: &[&str] = &[
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/proc",
    "/sbin",
    "/sys",
    "/usr/bin",
    "/usr/lib",
    "/usr/libexec",
    "/usr/sbin",
    "/var/empty",
];

/// External audit SNS-010: whether `home` is a shared system directory
/// ([`SHARED_HOMES`], [`SYSTEM_TREES`]) rather than one account's home.
/// Compared by component, so `/var/lib/` and `//var/lib` are `/var/lib`.
pub fn is_shared_system_dir(home: &Path) -> bool {
    SHARED_HOMES.iter().any(|s| home == Path::new(s))
        || SYSTEM_TREES.iter().any(|t| home.starts_with(t))
}

/// The home of every `/etc/passwd` account, each once, and `/root`.
/// External audit SNS-010: it was `/root` and the accounts with uid 1000 to
/// 65533 only — uid 0's declared home and the service accounts' homes
/// (Jenkins, GitLab Runner, PostgreSQL) had no `TREE_HOME` name checks.
/// Now every uid except the overflow ones (`nobody`/`nfsnobody`, 65534,
/// 4294967294, 4294967295, and any account named `nobody`), unless the
/// home is a shared system directory ([`is_shared_system_dir`]).
/// [`RuleSet::build`] keeps the ones that resolve to an existing directory
/// that is not one either.
pub fn home_roots(passwd: &str) -> Vec<PathBuf> {
    const OVERFLOW_UIDS: [u32; 3] = [65534, 4_294_967_294, 4_294_967_295];
    let mut out = vec![PathBuf::from("/root")];
    for line in passwd.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        let Ok(uid) = f[2].parse::<u32>() else {
            continue;
        };
        if OVERFLOW_UIDS.contains(&uid) || f[0] == "nobody" || !f[5].starts_with('/') {
            continue;
        }
        let p = PathBuf::from(f[5]);
        if is_shared_system_dir(&p) || out.contains(&p) {
            continue;
        }
        out.push(p);
    }
    out
}

/// Lot 283c: the metadata of `dir` when it is a directory itself (no
/// symbolic link followed at its last component) owned by `owner` (any
/// owner for `None`).
fn owned_dir(dir: &Path, owner: Option<u32>) -> Option<std::fs::Metadata> {
    antitamper_bpf::kernel_roots::symlink_metadata(dir)
        .ok()
        .filter(|m| m.is_dir() && owner.is_none_or(|o| m.uid() == o))
}

/// `/run/user/<uid>` directories and their uid.
pub fn runtime_dirs(base: &Path) -> Vec<(PathBuf, u32)> {
    let Ok(rd) = std::fs::read_dir(base) else {
        return Vec::new();
    };
    rd.filter_map(|e| e.ok())
        .filter_map(|e| {
            let uid = e.file_name().to_str()?.parse::<u32>().ok()?;
            Some((e.path(), uid))
        })
        .collect()
}

impl RuleSet {
    pub fn build(inputs: &RuleInputs) -> Self {
        let mut set = RuleSet::default();
        for p in &inputs.sensitive {
            set.add_path(p, FILE_SENSITIVE, 0);
        }
        for p in &inputs.critical {
            set.add_path(p, FILE_CRITICAL, TREE_CRITICAL);
        }
        for p in &inputs.persistence {
            set.add_path(p, FILE_PERSIST, TREE_PERSIST);
        }
        for p in &inputs.carveout {
            set.add_carveout(p);
        }
        let probe = format!("{}/", inputs.probe_dir.display());
        set.add_path(&probe, 0, CHILDREN_PROBE);
        for h in &inputs.homes {
            // External audit SNS-010: a home that resolves (a symbolic
            // link, `..`) into a shared system directory is not one
            // account's tree either.
            let Ok(real) = std::fs::canonicalize(h) else {
                continue;
            };
            if is_shared_system_dir(&real) {
                continue;
            }
            if let Ok(m) = antitamper_bpf::kernel_roots::metadata(&real) {
                if m.is_dir() {
                    *set.inodes.entry(key_of(&m)).or_default() |= TREE_HOME;
                }
            }
        }
        for (dir, uid) in &inputs.runtime {
            if let Ok(m) = antitamper_bpf::kernel_roots::metadata(dir) {
                let k = key_of(&m);
                *set.inodes.entry(k).or_default() |= TREE_RUNTIME;
                set.runtime.insert(k, *uid);
            }
        }
        for (name, parent, bits) in CRED_NAME_RULES {
            *set.names.entry(name_key(name, parent)).or_default() |= bits;
        }
        // Lot 283c: the own-data trees. The kernel still counts every write
        // there; it tells the posture whose own data a window's files were.
        for (dir, owner) in &inputs.svc_data {
            if let Some(m) = owned_dir(dir, *owner) {
                *set.inodes.entry(key_of(&m)).or_default() |= TREE_SVC_DATA;
            }
        }
        for (dir, uid) in &inputs.caches {
            if let Some(m) = owned_dir(dir, Some(*uid)) {
                let k = key_of(&m);
                *set.inodes.entry(k).or_default() |= TREE_USER_CACHE;
                set.runtime.insert(k, *uid);
            }
        }
        if let Some(m) = inputs.shm.as_deref().and_then(|d| owned_dir(d, None)) {
            *set.inodes.entry(key_of(&m)).or_default() |= TREE_SHM;
        }
        for (dir, tag) in &inputs.unit_dirs {
            set.add_unit_dir(dir, *tag);
        }
        set
    }

    /// Lot 283c: a daemon's data directory, with its tag (lot 380: its
    /// unit set's, `DaemonData::tagged_dirs`). Placed as a carve-out is (walked from `/` — a view's from its
    /// anchored root, [`place_carveout`] —, no symbolic link
    /// followed: one refuses it); a missing directory whose parent exists
    /// is a rule under that parent by its name, one missing deeper waits
    /// for the next refresh (a rule higher up would tag a wider tree).
    fn add_unit_dir(&mut self, dir: &str, tag: u32) {
        let bits = TREE_UNIT_DATA | (tag << UNIT_TAG_SHIFT);
        match place_carveout(Path::new(dir)) {
            Ok(CarveoutPlace::Dir(m)) => {
                *self.inodes.entry(key_of(&m)).or_default() |= bits;
            }
            Ok(CarveoutPlace::Missing {
                parent,
                name,
                direct: true,
            }) => {
                let key = ChildRuleKey {
                    parent: key_of(&parent),
                    name: name32(&name),
                };
                *self.children.entry(key).or_default() |= bits;
            }
            Ok(CarveoutPlace::Missing { direct: false, .. }) => {}
            Ok(CarveoutPlace::Link(at)) => self.refused.push(format!(
                "{dir}: `{}` is a symbolic link — a daemon's data directory never follows one",
                at.display()
            )),
            Ok(CarveoutPlace::NotDir) | Err(_) => self.skipped.push(dir.to_string()),
        }
    }

    /// One mass-write carve-out: a directory rule (its subtree), or, while
    /// it is missing, a rule under its nearest existing ancestor by the
    /// first missing name. External audit POS-010 (lab PR 198): the path
    /// is walked from `/` (lot 353: one under `/proc` or `/sys` from its
    /// view's anchored root) without following a symbolic link. `metadata`
    /// followed them, every minute: a user who replaced the directory of a
    /// signed carve-out under their home (`~/.claude/`) with a link to `~`
    /// or `/` moved the carve-out to that tree (in a sticky directory such
    /// as `/tmp`, `fs.protected_symlinks` keeps root from following another
    /// user's link, where it is on). A link on the way refuses the
    /// carve-out (the tree is counted); a file or a non-directory on the
    /// way is `skipped`.
    fn add_carveout(&mut self, rule: &str) {
        match place_carveout(Path::new(rule)) {
            Ok(CarveoutPlace::Dir(m)) => {
                *self.inodes.entry(key_of(&m)).or_default() |= TREE_CARVEOUT;
            }
            Ok(CarveoutPlace::Missing {
                parent,
                name,
                direct,
            }) => {
                let bits = if direct {
                    TREE_CARVEOUT
                } else {
                    TREE_CARVEOUT & SUBTREE
                };
                let key = ChildRuleKey {
                    parent: key_of(&parent),
                    name: name32(&name),
                };
                *self.children.entry(key).or_default() |= bits;
            }
            Ok(CarveoutPlace::Link(at)) => self.refused.push(format!(
                "{rule}: `{}` is a symbolic link — a carve-out never follows one",
                at.display()
            )),
            Ok(CarveoutPlace::NotDir) | Err(_) => self.skipped.push(rule.to_string()),
        }
    }

    /// One path rule. The posture's lists are path prefixes; the kernel
    /// classifies by inode, so `dir/` (or an existing directory) is a
    /// directory rule (`tree_bits` for its children or subtree) and
    /// anything else a file rule (`file_bits`). A list with no file rules
    /// (the mass-write carve-outs) reads every entry as a directory, with
    /// or without the final `/`. A missing path is registered under its
    /// nearest existing ancestor by the first missing name, so it is
    /// caught when it appears. What the kernel cannot express (a
    /// carve-out naming a file) goes to `skipped`.
    fn add_path(&mut self, rule: &str, file_bits: u32, tree_bits: u32) {
        let is_dir = (rule.ends_with('/') && rule.len() > 1) || file_bits == 0;
        let path = Path::new(if rule.len() > 1 {
            rule.trim_end_matches('/')
        } else {
            rule
        });
        if let Ok(m) = antitamper_bpf::kernel_roots::metadata(path) {
            // A path that turned out to be a directory gets the tree bits.
            let b = if m.is_dir() { tree_bits } else { file_bits };
            if b == 0 {
                self.skipped.push(rule.to_string());
                return;
            }
            *self.inodes.entry(key_of(&m)).or_default() |= b;
            // The kernel looks a file's own rule up only in directories
            // marked as holding some (the file's real parent).
            if !m.is_dir() {
                let parent = std::fs::canonicalize(path).ok().and_then(|real| {
                    real.parent()
                        .and_then(|p| antitamper_bpf::kernel_roots::metadata(p).ok())
                });
                if let Some(pm) = parent {
                    *self.inodes.entry(key_of(&pm)).or_default() |= DIR_HAS_FILES;
                }
            }
            return;
        }
        if (if is_dir { tree_bits } else { file_bits }) == 0 {
            return;
        }
        // Nearest existing ancestor and the first missing component.
        let mut missing = path;
        let mut parent = path.parent();
        while let Some(p) = parent {
            if let Ok(m) = antitamper_bpf::kernel_roots::metadata(p) {
                let Some(name) = missing.file_name().and_then(|n| n.to_str()) else {
                    return;
                };
                let direct = missing == path;
                // Deeper than one missing level only what passes to a
                // whole subtree still means the right thing.
                let child_bits = match (is_dir, direct) {
                    (true, true) => tree_bits,
                    (false, true) => file_bits,
                    (true, false) => tree_bits & SUBTREE,
                    (false, false) => 0,
                };
                if child_bits == 0 {
                    self.skipped.push(rule.to_string());
                    return;
                }
                let key = ChildRuleKey {
                    parent: key_of(&m),
                    name: name32(name),
                };
                *self.children.entry(key).or_default() |= child_bits;
                if !is_dir {
                    *self.inodes.entry(key_of(&m)).or_default() |= CHILD_FILES;
                }
                return;
            }
            missing = p;
            parent = p.parent();
        }
        self.skipped.push(rule.to_string());
    }
}

/// Where a carve-out lands ([`RuleSet::add_carveout`]).
#[derive(Debug)]
enum CarveoutPlace {
    /// The directory itself.
    Dir(std::fs::Metadata),
    /// Its nearest existing ancestor and the first missing name below it;
    /// `direct` when that name is the carve-out's own.
    Missing {
        parent: std::fs::Metadata,
        name: String,
        direct: bool,
    },
    /// No directory rule can hold it: a file, a non-directory or a `..`
    /// on the way, a name that is not UTF-8.
    NotDir,
    /// A symbolic link at this prefix of the path.
    Link(PathBuf),
}

/// Walk `path` one component at a time, each opened `O_PATH | O_NOFOLLOW`
/// below the last and checked on its own fd (no window between the check
/// and the inode taken). Lot 353 (re-check 1 of #563, N1): the walk starts
/// where [`antitamper_bpf::kernel_roots::walk_root`] says — a carve-out
/// under `/proc` or `/sys` (the mass-write ones, `"/sys/"` and `"/proc/"`)
/// at the root of its view the start anchored, crossing no mount below it
/// (`EXDEV`: skipped), any other from `/`. It walked `/proc/` from `/`:
/// the `fstat` of a FUSE root mounted over `/proc` held the refresh (and,
/// on a host with one runtime worker, the whole runtime) for as long as
/// the mount stayed. The carve-out keys the kernel's own `/proc`, never
/// what is mounted over it now (a write there is counted).
fn place_carveout(path: &Path) -> std::io::Result<CarveoutPlace> {
    let (mut cur, names) = match antitamper_bpf::kernel_roots::walk_root(path) {
        Ok(start) => start,
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => return Ok(CarveoutPlace::NotDir),
        Err(e) => return Err(e),
    };
    for (i, n) in names.iter().enumerate() {
        let next = match cur.step(n) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = n.to_str() else {
                    return Ok(CarveoutPlace::NotDir);
                };
                return Ok(CarveoutPlace::Missing {
                    parent: cur.file().metadata()?,
                    name: name.to_string(),
                    direct: i + 1 == names.len(),
                });
            }
            Err(e) => return Err(e),
        };
        let m = next.file().metadata()?;
        if m.file_type().is_symlink() {
            return Ok(CarveoutPlace::Link(next.at().to_path_buf()));
        }
        if !m.is_dir() {
            return Ok(CarveoutPlace::NotDir);
        }
        cur = next;
    }
    Ok(CarveoutPlace::Dir(cur.file().metadata()?))
}

/// External audit POS-010 (lab PR 198): a WARN for each carve-out `next`
/// refuses that `previous` did not (at boot every one; then once, not at
/// every refresh).
pub fn warn_refused_carveouts(previous: Option<&RuleSet>, next: &RuleSet) {
    for r in &next.refused {
        if previous.is_some_and(|p| p.refused.contains(r)) {
            continue;
        }
        warn!(
            carveout = %r,
            "file-open sensor: mass-write carve-out NOT applied — a symbolic link on its path \
             (the mass-write arm counts that tree)"
        );
    }
}

/// Owned handles on the sensor's rule maps (taken out of the object, so a
/// task can refresh them).
pub struct OpenSensorMaps {
    rules: BpfHashMap<MapData, AyaInodeKey, u32>,
    children: BpfHashMap<MapData, AyaChildKey, u32>,
    names: BpfHashMap<MapData, [u8; 2 * OPEN_NAME_LEN], u32>,
    runtime: BpfHashMap<MapData, AyaInodeKey, u32>,
    generation: Array<MapData, u32>,
    /// External audit SNS-011: the generation this process last wrote
    /// (0: none yet), so a bump never goes back below it.
    last_generation: u32,
    armed: Array<MapData, u32>,
    depth_capped: PerCpuArray<MapData, u64>,
    /// The review of #547 (F6): `OPEN_TASK_COUNTERS` (opens judged in a
    /// run's own buffer while `task_free` runs; opens with no buffer).
    task_counters: PerCpuArray<MapData, u64>,
    /// The review of #547 (F6): the tasks' buffers (`OPEN_TASK`) and each
    /// uid's share of them (`OPEN_TASK_UIDS`), recounted
    /// ([`Self::recount_shares`]).
    tasks: BpfHashMap<MapData, u64, AyaOpenTask>,
    task_uids: BpfHashMap<MapData, u32, u64>,
    /// The re-check of #547 (G5): the overflow row's count.
    task_overflow: Array<MapData, u64>,
    /// [`Self::per_call_total`] at the last recount, and when.
    recounted: (u64, Option<Instant>),
}

/// `OpenTaskRaw` for aya (its own `Pod` marker).
#[repr(transparent)]
#[derive(Copy, Clone)]
struct AyaOpenTask(OpenTaskRaw);
// SAFETY: `#[repr(C)]`, 512 bytes then two u32, no padding.
unsafe impl aya::Pod for AyaOpenTask {}

/// The review of #547 (F6): `OPEN_TASK` holds at most this many entries
/// (`OPEN_TASK_CAP`): a recount reads no more.
const OPEN_TASK_ENTRIES_MAX: usize = 65536;
/// At most one recount of the tasks' shares this often.
pub const OPEN_TASK_RECOUNT_EVERY: Duration = Duration::from_secs(300);

/// External audit SNS-011: the slot that holds the directory-class
/// generation (`DIR_CLASS_GEN`), as [`bump_generation_in`] reads and writes
/// it (a trait, so a test can stand in a map that fails).
pub trait GenerationSlot {
    fn read_generation(&self) -> Result<u32>;
    fn write_generation(&mut self, value: u32) -> Result<()>;
}

impl GenerationSlot for Array<MapData, u32> {
    fn read_generation(&self) -> Result<u32> {
        Ok(self.get(&0, 0)?)
    }
    fn write_generation(&mut self, value: u32) -> Result<()> {
        Ok(self.set(0, &value, 0)?)
    }
}

/// External audit SNS-011: the generation after `read` (the slot's value)
/// when this process last wrote `last_written` (0: never). The later of the
/// two, in serial-number order (RFC 1982: the slot wraps), plus one, and
/// never 0, the slot's value before any rule was written. A slot read back
/// lower than this process wrote it — something else reset it — does not
/// take the generation back to a value classes may still be cached under.
pub fn next_generation(read: u32, last_written: u32) -> u32 {
    let ahead = last_written != 0 && (last_written.wrapping_sub(read) as i32) > 0;
    match (if ahead { last_written } else { read }).wrapping_add(1) {
        0 => 1,
        n => n,
    }
}

/// External audit SNS-011: invalidate every cached directory class. A read
/// that fails is an error (the bump used to read 0 and write 1, which could
/// take the generation back); nothing is written then. The kernel bumps the
/// same slot on a directory rename without coordination
/// (`agent-ebpf/src/open_sensor.rs`, `bump_generation`): the only property
/// needed is that the value changes after the rules are written, and a
/// kernel bump between this read and this write may merge with this one
/// (both write N + 1). That is accepted: the rules were written before the
/// read, so every class cached before the write is still stale, and a
/// class cached in between was built under the new rules. An atomic add in
/// the kernel would cost verifier budget in `fim_file_open_sensor` for
/// nothing more.
pub fn bump_generation_in(slot: &mut impl GenerationSlot, last_written: &mut u32) -> Result<()> {
    let read = slot
        .read_generation()
        .map_err(|e| anyhow!("reading DIR_CLASS_GEN: {e:#}"))?;
    let next = next_generation(read, *last_written);
    slot.write_generation(next)?;
    *last_written = next;
    Ok(())
}

fn take(ebpf: &mut Ebpf, name: &str) -> Result<aya::maps::Map> {
    ebpf.take_map(name)
        .ok_or_else(|| anyhow!("map `{name}` missing from eBPF object"))
}

impl OpenSensorMaps {
    pub fn take(ebpf: &mut Ebpf) -> Result<Self> {
        Ok(OpenSensorMaps {
            rules: BpfHashMap::try_from(take(ebpf, "OPEN_RULES")?)?,
            children: BpfHashMap::try_from(take(ebpf, "CHILD_RULES")?)?,
            names: BpfHashMap::try_from(take(ebpf, "OPEN_NAME_RULES")?)?,
            runtime: BpfHashMap::try_from(take(ebpf, "RUNTIME_UIDS")?)?,
            generation: Array::try_from(take(ebpf, "DIR_CLASS_GEN")?)?,
            last_generation: 0,
            armed: Array::try_from(take(ebpf, "OPEN_SENSOR")?)?,
            depth_capped: PerCpuArray::try_from(take(ebpf, "OPEN_DEPTH_CAPPED")?)?,
            task_counters: PerCpuArray::try_from(take(ebpf, "OPEN_TASK_COUNTERS")?)?,
            tasks: BpfHashMap::try_from(take(ebpf, "OPEN_TASK")?)?,
            task_uids: BpfHashMap::try_from(take(ebpf, "OPEN_TASK_UIDS")?)?,
            task_overflow: Array::try_from(take(ebpf, "OPEN_TASK_OVERFLOW")?)?,
            recounted: (0, None),
        })
    }

    /// Write `set` over `previous` ([`apply_rules`]): every rule that
    /// fits, the generation bumped whatever failed.
    pub fn apply(&mut self, set: &RuleSet, previous: Option<&RuleSet>) -> Applied {
        apply_rules(self, set, previous)
    }

    /// External audit EBPF-011: classifications whose walk stopped at the
    /// depth cap since the sensor loaded (all CPUs).
    pub fn depth_capped_total(&self) -> Result<u64> {
        // lot 353 (#563 F2): no per-thread read of /sys by path
        Ok(antitamper_bpf::per_cpu::sum(&self.depth_capped, 0)?)
    }

    /// The review of #547 (F6): opens judged in a run's own buffer because
    /// the task's could not be kept (`OPEN_TASK` full, or its uid's share
    /// taken) — correct, at an insert and a delete each — since the sensor
    /// loaded (all CPUs). Also published for `nn-admin status`
    /// ([`per_call_total`]).
    pub fn per_call_total(&self) -> Result<u64> {
        let n = antitamper_bpf::per_cpu::sum(&self.task_counters, 0)?;
        PER_CALL_TOTAL.store(n, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }

    /// The review of #547 (F6): each uid's share of the tasks' buffers
    /// recounted from the entries
    /// ([`crate::sensors::task_free::rewrite_shares`]) when opens went to a
    /// run's own buffer since the last recount — the only effect of a share
    /// that drifted up (a lost update) — at most once per
    /// [`OPEN_TASK_RECOUNT_EVERY`]. `None`: nothing to do.
    pub fn recount_shares(&mut self, now: Instant) -> Option<crate::sensors::task_free::Rewritten> {
        let per_call = self.per_call_total().ok()?;
        let (at, when) = self.recounted;
        if per_call <= at || when.is_some_and(|t| now.duration_since(t) < OPEN_TASK_RECOUNT_EVERY) {
            return None;
        }
        self.recounted = (per_call, Some(now));
        let uids = self
            .tasks
            .iter()
            .take(OPEN_TASK_ENTRIES_MAX)
            .filter_map(|r| r.ok())
            .map(|(_, t)| t.0.uid);
        let mut want = crate::sensors::task_free::uid_shares(uids);
        let total = crate::sensors::task_free::total_of(&want);
        let overflow = crate::sensors::task_free::take_overflow(&mut want);
        let mut r = crate::sensors::task_free::rewrite_shares(&mut self.task_uids, &want).ok()?;
        // lot 332: the overflow row and the total (the global cap's)
        for (row, n) in [
            (common::wire::execq::OVERFLOW_ROW, overflow),
            (common::wire::execq::TOTAL_ROW, total),
        ] {
            if self.task_overflow.set(row, &n, 0).is_err() {
                r.failed += 1;
            }
        }
        Some(r)
    }

    /// Invalidate every cached directory class ([`bump_generation_in`]).
    pub fn bump_generation(&mut self) -> Result<()> {
        bump_generation_in(&mut self.generation, &mut self.last_generation)
    }

    /// Switch the kernel side on (or off): from now on the FIM
    /// `file_open` observer classifies every open.
    pub fn arm(&mut self, on: bool) -> Result<()> {
        self.armed
            .set(0, if on { &OPEN_SENSOR_ARMED } else { &0 }, 0)?;
        Ok(())
    }
}

/// The review of #547 (F6): the last [`OpenSensorMaps::per_call_total`]
/// read, for `nn-admin status` (0 until the sensor runs).
static PER_CALL_TOTAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The file-open sensor's opens judged in a run's own buffer (the review of
/// #547, F6), as last sampled.
pub fn per_call_total() -> u64 {
    PER_CALL_TOTAL.load(std::sync::atomic::Ordering::Relaxed)
}

/// A rule already absent is removed (`ENOENT`).
fn removed(r: std::result::Result<(), aya::maps::MapError>) -> Result<()> {
    match r {
        Ok(()) | Err(aya::maps::MapError::KeyNotFound) => Ok(()),
        Err(aya::maps::MapError::SyscallError(e))
            if e.io_error.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

impl RuleMaps for OpenSensorMaps {
    fn insert_inode(&mut self, k: InodeKey, v: u32) -> Result<()> {
        Ok(self.rules.insert(&AyaInodeKey(k), &v, 0)?)
    }
    fn remove_inode(&mut self, k: InodeKey) -> Result<()> {
        removed(self.rules.remove(&AyaInodeKey(k)))
    }
    fn insert_child(&mut self, k: ChildRuleKey, v: u32) -> Result<()> {
        Ok(self.children.insert(&AyaChildKey(k), &v, 0)?)
    }
    fn remove_child(&mut self, k: ChildRuleKey) -> Result<()> {
        removed(self.children.remove(&AyaChildKey(k)))
    }
    fn insert_name(&mut self, k: [u8; 2 * OPEN_NAME_LEN], v: u32) -> Result<()> {
        Ok(self.names.insert(&k, &v, 0)?)
    }
    fn remove_name(&mut self, k: [u8; 2 * OPEN_NAME_LEN]) -> Result<()> {
        removed(self.names.remove(&k))
    }
    fn insert_runtime(&mut self, k: InodeKey, uid: u32) -> Result<()> {
        Ok(self.runtime.insert(&AyaInodeKey(k), &uid, 0)?)
    }
    fn remove_runtime(&mut self, k: InodeKey) -> Result<()> {
        removed(self.runtime.remove(&AyaInodeKey(k)))
    }
    fn bump_generation(&mut self) -> Result<()> {
        OpenSensorMaps::bump_generation(self)
    }
}

/// The kernel's rule maps as [`apply_rules`] writes them (a trait, so a
/// test can stand in a map that fills up).
pub trait RuleMaps {
    fn insert_inode(&mut self, k: InodeKey, v: u32) -> Result<()>;
    fn remove_inode(&mut self, k: InodeKey) -> Result<()>;
    fn insert_child(&mut self, k: ChildRuleKey, v: u32) -> Result<()>;
    fn remove_child(&mut self, k: ChildRuleKey) -> Result<()>;
    fn insert_name(&mut self, k: [u8; 2 * OPEN_NAME_LEN], v: u32) -> Result<()>;
    fn remove_name(&mut self, k: [u8; 2 * OPEN_NAME_LEN]) -> Result<()>;
    fn insert_runtime(&mut self, k: InodeKey, uid: u32) -> Result<()>;
    fn remove_runtime(&mut self, k: InodeKey) -> Result<()>;
    fn bump_generation(&mut self) -> Result<()>;
}

/// What [`apply_rules`] did.
#[derive(Debug, Default)]
pub struct Applied {
    /// Rules written (new or updated).
    pub inserted: usize,
    /// Rules refused (a full map), and stale rules that could not be
    /// removed.
    pub failed: usize,
    /// The generation could not be bumped: cached classes may be stale.
    pub generation_failed: bool,
    /// The first error, for the log.
    pub first_error: Option<String>,
    /// What the maps hold now: `set` without the refused rules, plus the
    /// stale rules still there. The next refresh writes the difference
    /// against this, so a refused rule is tried again and a stale one
    /// removed again.
    pub in_maps: RuleSet,
}

impl Applied {
    pub fn degraded(&self) -> bool {
        self.failed > 0 || self.generation_failed
    }

    fn fail(&mut self, e: anyhow::Error) {
        self.failed += 1;
        if self.first_error.is_none() {
            self.first_error = Some(format!("{e:#}"));
        }
    }
}

/// Order of the inode rules when a map cannot hold them all: the posture's
/// own paths (sensitive, critical, persistence files and trees, carve-outs,
/// the probe) first, then home trees, then runtime directories.
fn insert_rank(bits: u32) -> u8 {
    if bits & !(TREE_HOME | TREE_RUNTIME) != 0 {
        0
    } else if bits & TREE_HOME != 0 {
        1
    } else {
        2
    }
}

/// External audit SNS-007: write `set` where `previous` was, without
/// stopping at the first refused rule. Stale rules (in `previous`, not in
/// `set`) are removed first, so they free room; then the inode rules go in
/// by [`insert_rank`], then child, name and runtime-owner rules (a runtime
/// owner only where its directory rule went in). The generation is bumped
/// whatever failed, so no class cached under the old rules survives.
pub fn apply_rules(maps: &mut impl RuleMaps, set: &RuleSet, previous: Option<&RuleSet>) -> Applied {
    let mut out = Applied {
        in_maps: RuleSet {
            skipped: set.skipped.clone(),
            refused: set.refused.clone(),
            ..RuleSet::default()
        },
        ..Applied::default()
    };
    if let Some(prev) = previous {
        for (k, v) in prev
            .inodes
            .iter()
            .filter(|(k, _)| !set.inodes.contains_key(k))
        {
            if let Err(e) = maps.remove_inode(*k) {
                out.fail(e);
                out.in_maps.inodes.insert(*k, *v);
            }
        }
        for (k, v) in prev
            .children
            .iter()
            .filter(|(k, _)| !set.children.contains_key(k))
        {
            if let Err(e) = maps.remove_child(*k) {
                out.fail(e);
                out.in_maps.children.insert(*k, *v);
            }
        }
        for (k, v) in prev
            .names
            .iter()
            .filter(|(k, _)| !set.names.contains_key(*k))
        {
            if let Err(e) = maps.remove_name(*k) {
                out.fail(e);
                out.in_maps.names.insert(*k, *v);
            }
        }
        for (k, v) in prev
            .runtime
            .iter()
            .filter(|(k, _)| !set.runtime.contains_key(k))
        {
            if let Err(e) = maps.remove_runtime(*k) {
                out.fail(e);
                out.in_maps.runtime.insert(*k, *v);
            }
        }
    }
    let mut inodes: Vec<(&InodeKey, &u32)> = set.inodes.iter().collect();
    inodes.sort_by_key(|(k, v)| (insert_rank(**v), k.dev, k.ino));
    for (k, v) in inodes {
        match maps.insert_inode(*k, *v) {
            Ok(()) => {
                out.inserted += 1;
                out.in_maps.inodes.insert(*k, *v);
            }
            Err(e) => out.fail(e),
        }
    }
    let mut children: Vec<(&ChildRuleKey, &u32)> = set.children.iter().collect();
    children.sort_by_key(|(k, _)| (k.parent.dev, k.parent.ino, k.name));
    for (k, v) in children {
        match maps.insert_child(*k, *v) {
            Ok(()) => {
                out.inserted += 1;
                out.in_maps.children.insert(*k, *v);
            }
            Err(e) => out.fail(e),
        }
    }
    let mut names: Vec<(&[u8; 2 * OPEN_NAME_LEN], &u32)> = set.names.iter().collect();
    names.sort();
    for (k, v) in names {
        match maps.insert_name(*k, *v) {
            Ok(()) => {
                out.inserted += 1;
                out.in_maps.names.insert(*k, *v);
            }
            Err(e) => out.fail(e),
        }
    }
    let mut runtime: Vec<(&InodeKey, &u32)> = set
        .runtime
        .iter()
        .filter(|(k, _)| out.in_maps.inodes.contains_key(k))
        .collect();
    runtime.sort_by_key(|(k, _)| (k.dev, k.ino));
    for (k, uid) in runtime {
        match maps.insert_runtime(*k, *uid) {
            Ok(()) => {
                out.inserted += 1;
                out.in_maps.runtime.insert(*k, *uid);
            }
            Err(e) => out.fail(e),
        }
    }
    if let Err(e) = maps.bump_generation() {
        out.generation_failed = true;
        if out.first_error.is_none() {
            out.first_error = Some(format!("generation bump: {e:#}"));
        }
    }
    out
}

/// Whether the rules in the maps are complete, tracked across refreshes so
/// a lasting failure is reported once ([`RuleHealth::note`]).
#[derive(Debug, Default)]
pub struct RuleHealth {
    failing: Option<usize>,
}

/// What a refresh changed in [`RuleHealth`].
#[derive(Debug, PartialEq, Eq)]
pub enum RuleHealthChange {
    /// Rules were refused (or the generation not bumped) after a complete
    /// write: ERROR and one signed `subsystem_degraded`.
    Degraded,
    /// Still refused, a different number of them: WARN.
    Changed,
    /// Complete again: INFO.
    Recovered,
    /// Nothing new to say.
    Same,
}

impl RuleHealth {
    pub fn note(&mut self, a: &Applied) -> RuleHealthChange {
        let now = a.degraded().then_some(a.failed);
        let change = match (self.failing, now) {
            (None, Some(_)) => RuleHealthChange::Degraded,
            (Some(_), None) => RuleHealthChange::Recovered,
            (Some(was), Some(is)) if was != is => RuleHealthChange::Changed,
            _ => RuleHealthChange::Same,
        };
        self.failing = now;
        change
    }
}

/// The map capacities the kernel object declares, for the log.
pub const RULE_CAPACITY: (u32, u32, u32, u32) = (
    OPEN_RULES_MAX,
    CHILD_RULES_MAX,
    OPEN_NAME_RULES_MAX,
    RUNTIME_UIDS_MAX,
);

pub fn take_ringbuf(ebpf: &mut Ebpf) -> Result<RingBuf<MapData>> {
    RingBuf::try_from(take(ebpf, OPEN_SENSOR_EVENTS_MAP)?)
        .map_err(|e| anyhow!("{OPEN_SENSOR_EVENTS_MAP} is not a RINGBUF: {e}"))
}

// ───────────────────────────── paths ─────────────────────────────

/// Filesystem roots → mount points, from `/proc/self/mountinfo` and a
/// `stat()` of each mount point (the key the kernel records for the top
/// of a path walk).
///
/// External audit SNS-004: the table was re-read on a miss only, so a hit
/// was never checked again. An anonymous device is reused (a tmpfs
/// unmounted and another mounted elsewhere gets the same `0:N` and root
/// inode 1), and on a quiet host the old mount point kept naming the new
/// filesystem's files. A hit is now checked:
/// - the open `mountinfo` is polled (`POLLPRI`, no wait) at every lookup:
///   the kernel flags it whenever a mount or an unmount changes this
///   namespace's table. After a change the table is re-read, at most once
///   per [`MOUNT_REFRESH_MIN`] — at once for a root it does not hold (lot
///   366: a mount made since it was read), within a budget per window
///   ([`MOUNT_MISS_BUDGET`], signed past it); until then a hit is answered only while a
///   `stat()` of its mount point still shows that root, and dropped (the
///   path is then unplaced, never another mount's) when it does not;
/// - whatever the poll says, the table is re-read when it is older than
///   [`MOUNT_HIT_TTL`].
///
/// The kernel's record names the filesystem root, not the mount: a record
/// queued before an unmount and read after the device was reused is put
/// on the new mount point (a window of the ring's latency; a mount id in
/// the record would be a kernel change).
#[derive(Debug)]
pub struct MountTable {
    /// Lot 311 (the review of #538, F6): the mount points as the table
    /// gives them, bytes kept.
    roots: HashMap<(u64, u64), PathBuf>,
    /// Lot 311 (the review of #538, F1): the FUSE mounts, by device alone —
    /// their daemon names the root's inode (and changes it at will), so a
    /// record of one is placed by its device.
    fuse: HashMap<u64, PathBuf>,
    /// Lot 366 (the re-check of #573, btrfs): the mounts by id — their
    /// superblock's device and whether it is btrfs — for the exec sensor's
    /// placing by the process's own link ([`Self::mount_of`]).
    by_id: HashMap<u64, (u64, bool)>,
    loaded: Option<Instant>,
    /// The `mountinfo` a refresh reads (`/proc/self/mountinfo`; a fixture
    /// in tests).
    source: PathBuf,
    /// `source`, open for the change poll (`None`: not opened, or not
    /// pollable; the TTL alone then bounds the table's age).
    watch: Option<std::fs::File>,
    /// A change was polled and the table not re-read yet.
    changed: bool,
    /// Lot 311 (F4): a table that cannot be read leaves the roots last
    /// read in force, signed.
    read: crate::state_read::LastGood,
    /// Lot 311 (the review of #538, F2): lines not in the kernel's shape.
    rows: crate::state_read::Condition,
    /// The re-check 2 of #573 (M3): the at-once re-reads of the current
    /// window ([`MOUNT_MISS_BUDGET`]).
    at_once: AtOnce,
    /// The at-once re-reads' budget used up: signed once while it lasts
    /// ([`MOUNT_REREADS`]).
    rereads: crate::state_read::Condition,
}

/// The re-check 2 of #573 (M3): a table's at-once re-reads in the current
/// window of [`MOUNT_MISS_WINDOW`].
#[derive(Debug, Default, Clone, Copy)]
struct AtOnce {
    since: Option<Instant>,
    reads: u32,
    /// A re-read was refused in this window (the budget used up).
    over: bool,
}

impl Default for MountTable {
    fn default() -> Self {
        MountTable {
            roots: HashMap::new(),
            fuse: HashMap::new(),
            by_id: HashMap::new(),
            loaded: None,
            source: PathBuf::from("/proc/self/mountinfo"),
            watch: None,
            changed: false,
            read: crate::state_read::LastGood::new("mount_table", "the mount table"),
            rows: crate::state_read::Condition::new("mount_table_rows"),
            at_once: AtOnce::default(),
            rereads: crate::state_read::Condition::deferred(
                MOUNT_REREADS,
                Duration::from_secs(60),
                MOUNT_REREAD_RECORDS,
            ),
        }
    }
}

/// Re-read the table, on a miss or after a polled change, at most this
/// often.
const MOUNT_REFRESH_MIN: Duration = Duration::from_secs(2);

/// Lot 366 (the re-check of #573): a root the table does not hold, after
/// the kernel flagged a change, re-reads it at once — at most this often
/// (a user's mounts and unmounts in a loop cost one read each, bounded).
const MOUNT_MISS_MIN: Duration = Duration::from_millis(10);

/// The re-check 2 of #573 (M3): the at-once re-reads (a miss after a
/// flagged change, [`MOUNT_MISS_MIN`]) one table makes within
/// [`MOUNT_MISS_WINDOW`] at most. Each is the whole `mountinfo` and a look
/// at every mount point, on the pump that asked; a user who mounts and
/// unmounts in a loop and runs from a root no table shows drove one per
/// 10 ms. Past the budget a miss waits for [`MOUNT_REFRESH_MIN`], as
/// before the at-once re-read, and that is signed ([`MOUNT_REREADS`]). An
/// AppImage's start takes one or two.
const MOUNT_MISS_BUDGET: u32 = 5;
const MOUNT_MISS_WINDOW: Duration = Duration::from_secs(1);

/// The re-check 2 of #573 (M3): the degradation's source while a table's
/// at-once re-reads are past their budget.
pub const MOUNT_REREADS: &str = "mount_table_rereads";

/// The tables that may sign it at once: the exec pump's, the exec-check
/// pump's, the file-open sensor's (each record names its thread).
const MOUNT_REREAD_RECORDS: usize = 3;

/// External audit SNS-004: re-read the table when it is older than this,
/// whatever the lookups found.
pub const MOUNT_HIT_TTL: Duration = Duration::from_secs(30);

/// Whether the kernel flagged a change of the mount table `mountinfo`
/// shows since the last poll (`POLLPRI`; the poll itself clears it). A
/// regular file never reports one.
fn mounts_changed(mountinfo: &std::fs::File) -> bool {
    use std::os::fd::AsRawFd;
    let mut p = libc::pollfd {
        fd: mountinfo.as_raw_fd(),
        events: libc::POLLPRI,
        revents: 0,
    };
    // SAFETY: one valid, initialised pollfd for a descriptor `mountinfo`
    // keeps open; a zero timeout never blocks.
    let n = unsafe { libc::poll(&mut p, 1, 0) };
    n > 0 && p.revents & (libc::POLLPRI | libc::POLLERR) != 0
}

impl MountTable {
    pub fn load() -> Self {
        Self::load_from(Path::new("/proc/self/mountinfo"))
    }

    /// [`Self::load`] from another `mountinfo` (tests: a fixture file).
    pub fn load_from(source: &Path) -> Self {
        let mut t = MountTable {
            source: source.to_path_buf(),
            // lot 353 (#563, the lab's FUSE over /proc): beneath the
            // anchored root
            watch: antitamper_bpf::kernel_roots::open(source, libc::O_RDONLY).ok(),
            ..MountTable::default()
        };
        t.refresh();
        t
    }

    /// Lot 311 (the mini-hunt of bug hunt 1.4's BUG-98): the table is read
    /// as bytes ([`crate::mountinfo`]). Read as strict text, one mount whose
    /// point or source is not UTF-8 — a user's FUSE mount (`fusermount3`)
    /// at `~/\xff` — emptied it: no opened file had its path (FIM's rules
    /// matched none), and an exec's kernel-resolved file was unplaced, its
    /// rules back on the caller's string. A table that cannot be read at
    /// all keeps the roots last read (signed), never none.
    pub fn refresh(&mut self) {
        let table = match crate::mountinfo::read(&self.source) {
            Ok(table) => {
                self.read.ok();
                table
            }
            Err(e) => {
                self.read.failed(&e);
                self.loaded = Some(Instant::now());
                self.changed = false;
                return;
            }
        };
        crate::state_read::mount_rows(&mut self.rows, &table, "the sensors' path placing");
        let mut roots: HashMap<(u64, u64), PathBuf> = HashMap::new();
        let mut fuse: HashMap<u64, PathBuf> = HashMap::new();
        let by_id: HashMap<u64, (u64, bool)> = table
            .entries
            .iter()
            .map(|m| (m.id, m.device_and_btrfs()))
            .collect();
        // The shortest mount point wins (a bind mount of the same root
        // elsewhere is an alias).
        let shorter = |cur: &mut PathBuf, mp: &PathBuf| {
            if mp.as_os_str().len() < cur.as_os_str().len() {
                *cur = mp.clone();
            }
        };
        for m in &table.entries {
            let mp = m.mount_point.clone();
            if crate::mountinfo::is_fuse(&m.fstype) {
                fuse.entry(m.kernel_dev())
                    .and_modify(|cur| shorter(cur, &mp))
                    .or_insert(mp);
            } else if let Some(key) = m.root_key() {
                roots
                    .entry(key)
                    .and_modify(|cur| shorter(cur, &mp))
                    .or_insert(mp);
            }
        }
        self.roots = roots;
        self.fuse = fuse;
        self.by_id = by_id;
        self.loaded = Some(Instant::now());
        self.changed = false;
    }

    /// The re-check 2 of #573 (M3): the window of the at-once re-reads
    /// begun again once [`MOUNT_MISS_WINDOW`] passed; a window that kept
    /// within the budget ends the condition (after its hold).
    fn at_once_roll(&mut self, now: Instant) {
        let a = &mut self.at_once;
        if a.since
            .is_some_and(|t| now.saturating_duration_since(t) < MOUNT_MISS_WINDOW)
        {
            return;
        }
        if !a.over {
            self.rereads.ended_at(now);
        }
        self.at_once = AtOnce {
            since: Some(now),
            ..AtOnce::default()
        };
    }

    /// The re-check 2 of #573 (M3): whether an at-once re-read is within
    /// the window's budget (counted); past it, signed once while it lasts.
    fn at_once_take(&mut self, now: Instant) -> bool {
        if self.at_once.reads < MOUNT_MISS_BUDGET {
            self.at_once.reads += 1;
            return true;
        }
        self.at_once.over = true;
        let thread = std::thread::current();
        self.rereads.holds_at(
            format!(
                "{}: the mount table was read again at once, after changes of the mounts, {} \
                 times within {} ms: until such changes slow down, a mount made since the last \
                 read is placed only after the table's throttle ({} s) — its files unplaced \
                 meanwhile",
                thread.name().unwrap_or("a thread"),
                MOUNT_MISS_BUDGET,
                MOUNT_MISS_WINDOW.as_millis(),
                MOUNT_REFRESH_MIN.as_secs(),
            ),
            now,
        );
        false
    }

    /// Lot 366 (the re-check of #573, btrfs): the mount `id` of this table
    /// (this process's namespace), as read last: its superblock's device
    /// and whether it is btrfs.
    pub fn mount_of(&self, id: u64) -> Option<(u64, bool)> {
        self.by_id.get(&id).copied()
    }

    /// Whether the mount point `mp` still shows the filesystem root `root`
    /// (read without following a link). Lot 353 (the review of #563, the
    /// lab's FUSE over `/proc`): opened as the mount roots are
    /// (`MountEntry::root_key`: beneath the views, a crossing bounded) and
    /// its identity read from the kernel's cache (`AT_STATX_DONT_SYNC`) —
    /// the open by path and `metadata` of `/proc` asked the FUSE mounted
    /// over it (`FUSE_STATX`) and held a runtime worker.
    fn still_shows(mp: &Path, root: (u64, u64)) -> bool {
        crate::mountinfo::dir_identity(mp, libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .is_some_and(|(dev, ino, _)| (dev, ino) == root)
    }

    /// Absolute path of `rel` (mount-relative, starting with `/`) under
    /// the filesystem root `root`: re-reading the table on a miss, after a
    /// change of the mounts, and when it is older than [`MOUNT_HIT_TTL`].
    pub fn absolute(&mut self, root: (u64, u64), rel: &str) -> Option<String> {
        if root == (0, 0) {
            return None;
        }
        if self.watch.as_ref().is_some_and(mounts_changed) {
            self.changed = true;
        }
        // lot 369 (the soak of rc5): a FUSE file system is placed by its
        // device alone — never `stat`ed, its daemon may stall the caller —
        // and the kernel hands an anonymous device out again at once: an
        // AppImage relaunched within the throttle mounts its image at a new
        // `/tmp/.mount_*` with the device of the mount just gone. After a
        // change the kernel flagged, such a placement is no hit: the table
        // is read again (at once, within the budget), or the file stays
        // unplaced — never the old mount point (its programs were placed
        // under the first launch's mount, the tie refused them: R001 and
        // CHAIN-002/005 at every quick relaunch; and a user's FUSE mount
        // in its home, unmounted, gave its device to one in `/tmp`)
        let in_roots = self.roots.contains_key(&root);
        let fuse_only = !in_roots && self.fuse.contains_key(&root.0);
        let hit = in_roots || (fuse_only && !self.changed);
        let age = self.loaded.map(|t| t.elapsed());
        // lot 366 (the re-check of #573): a miss after the kernel flagged a
        // change is a mount made since the table was read (the AppImage's,
        // just after its image ran from a file no mount places — a btrfs
        // subvolume's): read again at once, at most once per change and
        // within the window's budget (the re-check 2 of #573, M3) — the
        // throttle's re-reads first, taking nothing of it
        let now = Instant::now();
        self.at_once_roll(now);
        let refresh = match age {
            None => true,
            Some(age) => {
                age >= MOUNT_HIT_TTL
                    || ((!hit || self.changed) && age >= MOUNT_REFRESH_MIN)
                    || (!hit && self.changed && age >= MOUNT_MISS_MIN && self.at_once_take(now))
            }
        };
        if refresh {
            self.refresh();
        } else if self.changed {
            if let Some(mp) = self.roots.get(&root) {
                if !Self::still_shows(mp, root) {
                    self.roots.remove(&root);
                }
            } else if fuse_only {
                // not read again (the floor, the budget): unplaced
                return None;
            }
        }
        let mp = self.roots.get(&root).or_else(|| self.fuse.get(&root.0))?;
        // lot 311 (the review of #538, F6): a mount point that is not
        // UTF-8 has no text a file has — the record stays unplaced
        // (`mnt[…]`), never a path that names nothing
        let mp = mp.to_str()?;
        Some(if mp == "/" {
            rel.to_string()
        } else {
            format!("{mp}{rel}")
        })
    }
}

/// The mount points of a `mountinfo` text (field 5, octal escapes
/// decoded).
pub fn mount_points(mountinfo: &str) -> Vec<String> {
    mountinfo
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .map(unescape_octal)
        .collect()
}

pub use crate::path_text::unescape_octal;
/// The text of the paths this sensor renders, shared with their readers:
/// `crate::path_text`'s since R04b (lab PR 241), named here as before.
pub use crate::path_text::{CUT_MARK, UNREAD_COMPONENT, path_is_exact};

/// The record's path components, leaf → root. External audit SNS-006: a
/// name of `OPEN_PATH_SLOT_LEN - 1` bytes may have been cut (a longer name
/// reads the same) and gets [`CUT_MARK`]; an empty slot is a read that
/// failed, [`UNREAD_COMPONENT`].
/// Lot 352: of any kernel walk in the open sensor's slot layout
/// (`OPEN_PATH_SLOTS` names of `OPEN_PATH_SLOT_LEN` bytes, the leaf first):
/// an open record's, the FIM link record's too.
fn components_of(path: &[u8], path_n: u16) -> Vec<String> {
    (0..(path_n as usize).min(OPEN_PATH_SLOTS))
        .map(|i| {
            let slot = &path[i * OPEN_PATH_SLOT_LEN..(i + 1) * OPEN_PATH_SLOT_LEN];
            match slot.iter().position(|&b| b == 0) {
                Some(0) => UNREAD_COMPONENT.to_string(),
                Some(end) if end < OPEN_PATH_SLOT_LEN - 1 => {
                    String::from_utf8_lossy(&slot[..end]).into_owned()
                }
                end => {
                    let end = end.unwrap_or(slot.len()).min(OPEN_PATH_SLOT_LEN - 1);
                    format!("{}{CUT_MARK}", String::from_utf8_lossy(&slot[..end]))
                }
            }
        })
        .collect()
}

/// Mount-relative path (`/a/b/c`) of a record.
pub fn relative_path(r: &OpenRecordRaw) -> String {
    relative_path_of(&r.path, r.path_n)
}

/// Lot 352: the mount-relative path of a kernel walk ([`components_of`]).
pub fn relative_path_of(path: &[u8], path_n: u16) -> String {
    let c = components_of(path, path_n);
    let parts: Vec<&str> = c
        .iter()
        .rev()
        .map(String::as_str)
        .filter(|s| *s != "/")
        .collect();
    format!("/{}", parts.join("/"))
}

fn comm_of(r: &OpenRecordRaw) -> String {
    let end = r.comm.iter().position(|&b| b == 0).unwrap_or(r.comm.len());
    String::from_utf8_lossy(&r.comm[..end]).into_owned()
}

/// Q8 (decided 2026-10-12): the uid that owns the credential file a record
/// opened, read by path. Only when the path still names the opened inode:
/// a replaced or vanished file yields `None`, and the rule only reports.
/// The path is the opener's (`uid`) to lay a file system over: walked on
/// the exec pumps' reader, within its deadline and its share for `uid`,
/// never asking a FUSE ([`super::pump_reads::walk_host`]) — a walk refused
/// or not answered is `None` too.
fn owner_of(path: &str, opened: InodeKey, uid: u32) -> Option<u32> {
    let path = PathBuf::from(path);
    let c = super::pump_reads::bounded(uid, "a credential file's owner", move || {
        let judge = super::pump_reads::Judge::host();
        super::pump_reads::walk_host(Path::new("/"), &path, true, &judge).map(|w| w.cached)
    })
    .ok()?
    .ok()?;
    ((c.dev, c.ino) == (opened.dev, opened.ino)).then_some(c.uid)
}

/// Q8: whether the reader reads every file as root does — it holds
/// `CAP_DAC_OVERRIDE` or `CAP_DAC_READ_SEARCH` in the initial user
/// namespace. A capability held only inside a user namespace
/// (`unshare -r`, a rootless container) grants nothing on the host's
/// files and does not count. Read when the record is drained: a reader
/// that has already exited counts as not capable.
fn reader_dac_capable(pid: u32) -> bool {
    const DAC_CAPS: u64 = (1 << 1) | (1 << 2); // CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH
    let Ok(status) = crate::state_read::read_state(format!("/proc/{pid}/status")) else {
        return false;
    };
    let caps = crate::response::caps_preflight::parse_cap_eff(&status).unwrap_or(0);
    if caps & DAC_CAPS == 0 {
        return false;
    }
    match (
        antitamper_bpf::kernel_roots::read_link(format!("/proc/{pid}/ns/user")),
        antitamper_bpf::kernel_roots::read_link("/proc/1/ns/user"),
    ) {
        (Ok(reader), Ok(init)) => reader == init,
        _ => false,
    }
}

/// Review 86: the capability a `FILE_CAP` record carries (see
/// [`open_reason::FILE_CAP`]): `VFS_CAP_FLAGS_EFFECTIVE` is bit 0 of
/// `magic_etc`, and revision 3 (`0x03`) in its top byte is a namespaced
/// capability.
fn file_capability(r: &OpenRecordRaw) -> FileCapability {
    FileCapability {
        permitted: u64::from(r.count) | (u64::from(r.flags) << 32),
        effective: r.mode & 1 != 0,
        namespaced: r.mode >> 24 == 3,
    }
}

/// External audit SNS-005: the path of a record whose filesystem root no
/// mount of the agent's namespace shows (a rootless container's overlay, a
/// filesystem mounted only in another namespace): relative to that root,
/// so never written as an absolute path. `mnt[<major>:<minor>:<root
/// inode>]` names the root as `/proc/<pid>/mountinfo` would.
fn unplaced_path(r: &OpenRecordRaw, rel: &str) -> String {
    unplaced_at((r.root_dev, r.root_ino), rel)
}

fn unplaced_at(root: (u64, u64), rel: &str) -> String {
    let (major, minor) = (root.0 >> 20, root.0 & 0xF_FFFF);
    format!("mnt[{major}:{minor}:{}]{rel}", root.1)
}

/// Lot 352: the absolute path of a kernel walk — its names (the open
/// sensor's slot layout), whether it stopped before a filesystem root, and
/// that root — as [`events_of`] names an open record's file: the mount
/// point of the root, else the walk marked cut, else the root's
/// `mnt[major:minor:ino]`.
pub fn walk_path(
    path: &[u8],
    path_n: u16,
    truncated: bool,
    root: (u64, u64),
    mounts: &mut MountTable,
) -> String {
    let rel = relative_path_of(path, path_n);
    match mounts.absolute(root, &rel) {
        Some(abs) => abs,
        None if truncated => format!("{CUT_MARK}{rel}"),
        None => unplaced_at(root, &rel),
    }
}

/// `file->f_mode` bit: the open created the file.
const FMODE_CREATED: u32 = 0x10_0000;

/// Lot 352 (pre-alpha Phase 4, NN-L-FIM-008): the FIM event of a
/// write-open the kernel reported below a kernel module tree
/// (`TREE_CRITICAL`, [`nn_core::fim::rules::KMOD_TREES`]) at any depth —
/// `Created` when the open created the file (`FMODE_CREATED`), else
/// `Modified` (a module rewritten in place). FIM's own hooks report the
/// tree's directory itself (its direct children), so those are left to
/// them. The path starts with a tree's absolute name, so the walk reached a
/// filesystem root the mount table places (a cut walk reads `…/…`, an
/// unplaced one `mnt[…]…`, and names no tree: the open is reported as a
/// critical one, as before), and the tree's own names are exact; a name
/// below them that the kernel cut or could not read is still in the tree —
/// depmod's temporary indexes (`modules.dep.<pid>.<usec>.<sec>`) and a
/// module given a long name are longer than a slot (the lab of lot 352).
fn kmod_tree_write(r: &OpenRecordRaw, path: &str, comm: &str) -> Option<FimEvent> {
    if r.reason & open_reason::CRITICAL == 0 {
        return None;
    }
    let rest = nn_core::fim::rules::KMOD_TREES
        .iter()
        .find_map(|t| path.strip_prefix(t))?;
    if !rest.contains('/') {
        return None;
    }
    let op = if r.mode & FMODE_CREATED != 0 {
        FimOp::Created
    } else {
        FimOp::Modified
    };
    Some(FimEvent {
        timestamp_ns: r.timestamp_ns,
        path: path.to_string(),
        op,
        new_sha256: None,
        baseline_sha256: None,
        new_size: None,
        baseline_size: None,
        modifier_exe: None,
        modifier_pid: r.pid,
        modifier_uid: r.uid,
        modifier_comm: comm.to_string(),
        dest_path: None,
        child_truncated: false,
        wide_coverage: false,
        owner_uid: None,
        reader_dac_capable: false,
        capability: None,
        attrs: None,
        file_key: None,
        is_dir: false,
        moved_in: false,
        appends_only: false,
        one_writer: false,
        truncated_by_another: false,
        unchanged_since_read: false,
        renamed_away: false,
        // lot 352 (the re-check of #561, N1): a fork-only process's start
        modifier_start: r.fork_start,
    })
}

/// The events one record stands for.
pub fn events_of(r: &OpenRecordRaw, mounts: &mut MountTable) -> Vec<Event> {
    // Lab PR 225: a signal to a security tool's process carries no path.
    if r.reason & open_reason::DEFENDER_SIGNAL != 0 {
        return vec![Event::DefenderSignal {
            pid: r.pid,
            uid: r.uid,
            comm: comm_of(r),
            target_pid: r.flags,
            signal: r.count,
            timestamp_ns: r.timestamp_ns,
        }];
    }
    let rel = relative_path(r);
    let filename = match mounts.absolute((r.root_dev, r.root_ino), &rel) {
        Some(abs) => abs,
        None if r.path_truncated != 0 => format!("{CUT_MARK}{rel}"),
        None => unplaced_path(r, &rel),
    };
    let comm = comm_of(r);
    let mut out = Vec::new();
    let mut file_open =
        open_reason::SENSITIVE | open_reason::CRITICAL | open_reason::PERSIST | open_reason::PROBE;
    // Lot 352: a write-open below a kernel module tree is that tree's
    // creation or modification (NN-L-FIM-008), not a critical file's open
    if let Some(fe) = kmod_tree_write(r, &filename, &comm) {
        out.push(Event::Fim(fe));
        file_open &= !open_reason::CRITICAL;
    }
    if r.reason & file_open != 0 {
        out.push(Event::FileOpen {
            pid: r.pid,
            uid: r.uid,
            gid: r.gid,
            comm: comm.clone(),
            filename: filename.clone(),
            flags: r.flags,
            timestamp_ns: r.timestamp_ns,
            path_from_user: false,
            kernel_class: r.reason,
            exe_file: (r.exe_dev, r.exe_ino),
            // lot 378: the opener's cgroup at the open
            cgroup_id: r.cgroup,
        });
    }
    if r.reason & open_reason::CRED != 0 {
        out.push(Event::Fim(FimEvent {
            timestamp_ns: r.timestamp_ns,
            path: filename.clone(),
            op: FimOp::Opened,
            new_sha256: None,
            baseline_sha256: None,
            new_size: None,
            baseline_size: None,
            modifier_exe: None,
            modifier_pid: r.pid,
            modifier_uid: r.uid,
            modifier_comm: comm.clone(),
            dest_path: None,
            child_truncated: false,
            wide_coverage: true,
            owner_uid: owner_of(
                &filename,
                InodeKey {
                    dev: r.dev,
                    ino: r.ino,
                },
                r.uid,
            ),
            reader_dac_capable: r.uid != 0 && reader_dac_capable(r.pid),
            capability: None,
            attrs: None,
            file_key: None,
            // lot 340: a directory opened (`O_DIRECTORY`, kept in
            // `f_flags`; a file opened so fails before `file_open`) — a
            // listing of the store, an indexer's walk
            is_dir: r.flags & (libc::O_DIRECTORY as u32) != 0,
            moved_in: false,
            appends_only: false,
            one_writer: false,
            truncated_by_another: false,
            unchanged_since_read: false,
            renamed_away: false,
            // lot 352: as above
            modifier_start: r.fork_start,
        }));
    }
    if r.reason & open_reason::FILE_CAP != 0 {
        out.push(Event::Fim(FimEvent {
            timestamp_ns: r.timestamp_ns,
            path: filename.clone(),
            op: FimOp::CapabilitySet,
            new_sha256: None,
            baseline_sha256: None,
            new_size: None,
            baseline_size: None,
            modifier_exe: None,
            modifier_pid: r.pid,
            modifier_uid: r.uid,
            modifier_comm: comm.clone(),
            dest_path: None,
            child_truncated: false,
            wide_coverage: false,
            owner_uid: None,
            reader_dac_capable: false,
            capability: Some(file_capability(r)),
            attrs: None,
            file_key: None,
            is_dir: false,
            moved_in: false,
            appends_only: false,
            one_writer: false,
            truncated_by_another: false,
            unchanged_since_read: false,
            renamed_away: false,
            // lot 352: as above
            modifier_start: r.fork_start,
        }));
    }
    // External audit POS-002: one event per crossing; an open crossing
    // both thresholds is one event, an overwrite one. EBPF-011: the cgroup
    // window's crossing is an overwrite crossing too, and says so. Lot 282
    // (the review of #500, C1): so is the crossing that needed files under
    // 4 KiB, which says so too — unless a crossing of files of 4 KiB or
    // more (the process's, or its cgroup's) came with it.
    let large = open_reason::MASS_OVERWRITE | open_reason::MASS_OVERWRITE_CGROUP;
    let overwrites = large | open_reason::MASS_OVERWRITE_SMALL;
    if r.reason & (open_reason::MASS_WRITE | overwrites) != 0 {
        out.push(Event::MassWrite {
            pid: r.pid,
            uid: r.uid,
            comm: comm.clone(),
            count: r.count,
            filename: filename.clone(),
            timestamp_ns: r.timestamp_ns,
            overwrites: r.reason & overwrites != 0,
            cgroup_window: r.reason & open_reason::MASS_OVERWRITE_CGROUP != 0,
            small_files: r.reason & open_reason::MASS_OVERWRITE_SMALL != 0 && r.reason & large == 0,
            cgroup_id: r.cgroup,
            own_data: r.own,
        });
    }
    // Lab PR 225: the rename and unlink bursts (`inode_rename`,
    // `inode_unlink`), one record each, never combined with an open.
    if r.reason & open_reason::MASS_RENAME != 0 {
        out.push(Event::FileBurst {
            pid: r.pid,
            uid: r.uid,
            comm: comm.clone(),
            kind: nn_model::FileBurstKind::RenameExtension,
            count: r.count,
            appended: r.flags,
            sources: r.mode,
            filename: filename.clone(),
            timestamp_ns: r.timestamp_ns,
            cgroup_id: r.cgroup,
            own_data: 0,
        });
    }
    if r.reason & open_reason::MASS_UNLINK != 0 {
        out.push(Event::FileBurst {
            pid: r.pid,
            uid: r.uid,
            comm,
            kind: nn_model::FileBurstKind::Unlink,
            count: r.count,
            appended: 0,
            sources: 0,
            filename,
            timestamp_ns: r.timestamp_ns,
            cgroup_id: r.cgroup,
            own_data: r.own,
        });
    }
    out
}

/// Ring label of the open-sensor pump (rejected-record counts, pump
/// liveness).
pub const PUMP_LABEL: &str = "open_sensor";

/// External audit SNS-008: one ring read, decoded. A record shorter than
/// [`OpenRecordRaw`] is not decoded; its length is kept in `rejected` so the
/// pump counts and reports it.
#[derive(Default)]
pub(crate) struct BatchDecoder {
    pub(crate) records: Vec<OpenRecordRaw>,
    pub(crate) rejected: Vec<usize>,
}

impl BatchDecoder {
    pub(crate) fn push(&mut self, item: &[u8]) {
        let size = std::mem::size_of::<OpenRecordRaw>();
        if item.len() < size {
            self.rejected.push(item.len());
        } else {
            self.records
                .push(bytemuck::pod_read_unaligned::<OpenRecordRaw>(&item[..size]));
        }
    }
}

/// [`BatchDecoder`] over a whole batch: `(records, rejected lengths)`.
#[cfg(test)]
pub(crate) fn decode_batch<'a>(
    items: impl IntoIterator<Item = &'a [u8]>,
) -> (Vec<OpenRecordRaw>, Vec<usize>) {
    let mut d = BatchDecoder::default();
    for item in items {
        d.push(item);
    }
    (d.records, d.rejected)
}

/// The open sensor's pump (R12b, lab PR 269: a thread of its own, the
/// bus's source `open_sensor`): drain the ring onto the agent's event bus
/// until the receiver goes away ([`pump`]).
/// Lot 340: `lineage` learns the writers' fork records the kernel carried
/// ([`teach_fork`]).
pub fn spawn_pump(
    ring: RingBuf<MapData>,
    tx: &crate::sensors::bus::BusSender,
    rt: &tokio::runtime::Handle,
    lineage: Option<crate::posture::lineage::AuthSessionTracker>,
) -> std::io::Result<crate::sensors::pump::PumpThread> {
    let tx = tx.for_source(PUMP_LABEL);
    let rt = rt.clone();
    crate::sensors::pump::PumpThread::spawn(PUMP_LABEL, move |stop| {
        let mut ring = ring;
        pump(&mut ring, &tx, &rt, stop, lineage.as_ref());
        Ok(())
    })
}

/// Lot 340 (the alpha's daily false positives): the writer's fork record
/// the kernel carried in `r` (`fork_ppid`: a process that executed nothing
/// since its fork — a backup's receiver) taught to `lineage` before any of
/// the record's events is sent: a burst of it judged after it exited is
/// judged on its forker's lineage, not as a writer of unknown lineage.
pub(crate) fn teach_fork(
    r: &OpenRecordRaw,
    lineage: Option<&crate::posture::lineage::AuthSessionTracker>,
) {
    let Some(l) = lineage.filter(|_| r.fork_ppid != 0) else {
        return;
    };
    // the forker's own record first (rsync's generator: never executed
    // either); its uid not known, the writer's taken (a fork changes it only
    // by dropping root); its forker's start not carried
    if r.fork_pppid != 0 {
        l.ingest_kernel_fork(
            r.fork_ppid,
            r.fork_parent_start,
            (r.fork_pppid, 0),
            r.uid,
            r.timestamp_ns,
        );
    }
    // lot 360 (the review of #568, F1): the forker's start, carried for a
    // forker that never executed either (0 otherwise: not checked)
    l.ingest_kernel_fork(
        r.pid,
        r.fork_start,
        (r.fork_ppid, r.fork_parent_start),
        r.uid,
        r.timestamp_ns,
    );
}

/// Drain the ring onto the agent's event bus until the receiver goes away
/// or the stop flag is set: each pass's records — at most
/// [`crate::sensors::pump::PASS_MAX`] — decoded, the signals to a security
/// tool first ([`send_order`]), sent in batches of at most
/// [`crate::sensors::bus::BATCH_MAX`] events (R12b); each record's fork
/// record taught to `lineage` first (lot 340, [`teach_fork`]).
pub fn pump(
    ring: &mut dyn crate::sensors::pump::RingSource,
    tx: &crate::sensors::bus::BusSender,
    rt: &tokio::runtime::Handle,
    stop: &std::sync::atomic::AtomicBool,
    lineage: Option<&crate::posture::lineage::AuthSessionTracker>,
) {
    use crate::sensors::bus::BATCH_MAX;
    use crate::sensors::pump::{PASS_MAX, POLL_MS};
    let mut mounts = MountTable::load();
    let size = std::mem::size_of::<OpenRecordRaw>();
    let mut reject = RejectThrottle::new();
    let mut out: Vec<Event> = Vec::with_capacity(BATCH_MAX + 8);
    loop {
        if stop.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let mut batch = BatchDecoder::default();
        while batch.records.len() + batch.rejected.len() < PASS_MAX {
            if !ring.next_record(&mut |item| batch.push(item)) {
                break;
            }
        }
        let read = batch.records.len() + batch.rejected.len();
        // External audit SNS-008: a short record is counted and WARNed
        // (coalesced), like every other pump's, not skipped at debug level.
        for got in &batch.rejected {
            reject.record(PUMP_LABEL, size, *got);
        }
        if batch.rejected.is_empty() {
            reject.flush_idle(PUMP_LABEL, size);
        }
        for r in send_order(&batch.records) {
            // lot 340: before any event of the record can be judged
            teach_fork(r, lineage);
            // Second review of #471: an open the opens' cap would drop is
            // not decoded, resolved and allocated first — counted as P2's.
            if open_only(r) && !tx.open_room() {
                tx.note_open_dropped();
                continue;
            }
            out.extend(events_of(r, &mut mounts));
            if out.len() >= BATCH_MAX
                && tx
                    .send_batch_blocking(rt, std::mem::take(&mut out))
                    .is_err()
            {
                return;
            }
        }
        if !out.is_empty()
            && tx
                .send_batch_blocking(rt, std::mem::take(&mut out))
                .is_err()
        {
            return;
        }
        if read < PASS_MAX {
            if let Err(e) = ring.wait(POLL_MS) {
                warn!(error = %e, "open sensor: ring wait failed");
                return;
            }
        }
    }
}

/// A record that makes one plain `FileOpen` and nothing else — no FIM
/// credential read, mass write, burst, capability or signal — and not a
/// write-open of a CRITICAL or PERSIST file (which waits for room): what a
/// full opens' cap drops (second review of #471).
pub(crate) fn open_only(r: &OpenRecordRaw) -> bool {
    let open =
        open_reason::SENSITIVE | open_reason::CRITICAL | open_reason::PERSIST | open_reason::PROBE;
    let guarded = open_reason::CRITICAL | open_reason::PERSIST;
    r.reason & open != 0
        && r.reason & !open == 0
        && !(matches!(r.flags & 0b11, 1 | 2) && r.reason & guarded != 0)
}

/// The order a pass's records are sent in (review #471 M2): the signals
/// to a security tool (P0, tamper) first, then the file records in the
/// ring's order. A file record other than an open waits for room on a full
/// P2 (review 75), and the pump with it: a signal read in the same pass
/// behind it does not wait too. (One read in a later pass still can, while
/// P2 is full of file events other than opens: `EVENT_BUS.md`, Open.)
pub(crate) fn send_order(records: &[OpenRecordRaw]) -> impl Iterator<Item = &OpenRecordRaw> {
    let signal = |r: &&OpenRecordRaw| r.reason & open_reason::DEFENDER_SIGNAL != 0;
    records
        .iter()
        .filter(signal)
        .chain(records.iter().filter(move |r| !signal(r)))
}

/// External audit EBPF-011: the kernel's count of classifications whose
/// walk stopped at the depth cap (`OPEN_DEPTH_CAPPED`), read at every rule
/// refresh and logged at most once per [`DEPTH_CAP_LOG_EVERY`] with the
/// number since the last line.
#[derive(Debug, Default)]
pub struct DepthCapLog {
    seen: u64,
    logged: u64,
    last: Option<Instant>,
}

pub const DEPTH_CAP_LOG_EVERY: Duration = Duration::from_secs(600);

impl DepthCapLog {
    /// The kernel's running `total` at `now`: the count to log since the
    /// last line, when one is due.
    pub fn note(&mut self, total: u64, now: Instant) -> Option<u64> {
        self.seen = self.seen.max(total);
        let new = self.seen - self.logged;
        if new == 0
            || self
                .last
                .is_some_and(|t| now.duration_since(t) < DEPTH_CAP_LOG_EVERY)
        {
            return None;
        }
        self.logged = self.seen;
        self.last = Some(now);
        Some(new)
    }

    /// Read the counter from `maps` and log what is due.
    pub fn sample(&mut self, maps: &OpenSensorMaps) {
        // the review of #547 (F6): published for the status, at each sample
        let _ = maps.per_call_total();
        let Ok(total) = maps.depth_capped_total() else {
            return;
        };
        if let Some(n) = self.note(total, Instant::now()) {
            info!(
                depth = OPEN_CLASSIFY_DEPTH,
                directories = n,
                "file-open sensor: directories classified without reaching their filesystem root \
                 (ancestor walk capped) — a rule further up was not applied to them"
            );
        }
    }
}

/// Lot 353 (re-check 1 of #563, N1): how often the rules are rebuilt from
/// the host ([`RuleRefresh`]).
pub const REFRESH_EVERY: Duration = Duration::from_secs(60);

/// Lot 353 (re-check 1 of #563, N1): how long a build of the rules from
/// the host is waited for ([`build_bounded`]). The build reads `/etc/passwd`
/// and walks every home, `/run/user`, the own-data trees and the daemons'
/// directories by path: on any host it answers in milliseconds; a file
/// system mounted on one of those paths that does not answer (a FUSE)
/// holds it until the daemon cares to.
pub const BUILD_DEADLINE: Duration = Duration::from_secs(10);

/// Lot 353 (re-check 1 of #563, N1): the reader of the rules' builds — one
/// unanswered at a time: while a build is held, the next is unjudged at
/// once, no thread made.
pub static BUILD_READER: std::sync::LazyLock<crate::state_read::TimedReader> =
    std::sync::LazyLock::new(|| crate::state_read::TimedReader::new(BUILD_DEADLINE, 1));

/// Lot 353 (re-check 1 of #563, N1): the rules built from the host
/// ([`RuleSet::build`] of [`RuleInputs::from_host`]) on a helper thread of
/// `reader`, waited for at most its deadline — `Err(why)` past it, or at
/// once while an earlier build has not answered. The build ran on a
/// runtime worker every minute: a FUSE over `/proc` held it (and every
/// task on a host with one worker — the status, the admin socket) for as
/// long as the mount stayed.
pub fn build_bounded(
    reader: &crate::state_read::TimedReader,
    extras: &OpenSensorExtras,
) -> std::result::Result<RuleSet, String> {
    let extras = extras.clone();
    reader.run("the file-open sensor's rules", move || {
        RuleSet::build(&RuleInputs::from_host(&extras))
    })
}

/// Lot 353 (re-check 1 of #563, N1): the source of the degradation a rule
/// refresh that did not answer holds ([`RuleRefresh::next`]).
pub const RULES_UNJUDGED: &str = "open_sensor_rules";

/// Lot 353 (re-check 1 of #563, N1): the degradation's text.
pub const RULES_UNJUDGED_DETAIL: &str = "the file-open sensor's rules were not rebuilt: their \
     build did not answer (a mount that does not answer on a path it walks?) — the rules \
     last written stay in force; new homes, logins and replaced directories are not keyed";

/// Lot 353 (re-check 1 of #563, N1): the rules' periodic rebuild. A build
/// that does not answer within the deadline is a refresh not judged: the
/// rules last written stay in force, and it is a degradation
/// ([`RULES_UNJUDGED`], listed by the status, signed in the chain) until a
/// build answers again.
#[derive(Debug)]
pub struct RuleRefresh {
    extras: OpenSensorExtras,
    unjudged: crate::state_read::Condition,
}

impl RuleRefresh {
    pub fn new(extras: OpenSensorExtras) -> Self {
        RuleRefresh {
            extras,
            unjudged: crate::state_read::Condition::new(RULES_UNJUDGED),
        }
    }

    /// The host's rules now ([`build_bounded`]); `None` when the build did
    /// not answer (the degradation then holds, the reason logged).
    pub fn next(&mut self, reader: &crate::state_read::TimedReader) -> Option<RuleSet> {
        match build_bounded(reader, &self.extras) {
            Ok(set) => {
                self.unjudged.ended();
                Some(set)
            }
            Err(why) => {
                warn!(detail = %why, "file-open sensor: the rules' refresh did not answer");
                self.unjudged.holds(RULES_UNJUDGED_DETAIL.to_string());
                None
            }
        }
    }

    /// Whether the last refresh was not judged.
    pub fn unjudged(&self) -> bool {
        self.unjudged.holding()
    }
}

/// Write the difference between `next` (the rules rebuilt from the host:
/// new homes, runtime directories, paths created since) and what the maps
/// hold (`current`); `None` when nothing changed. The caller keeps
/// [`Applied::in_maps`] as the next `current`.
pub fn refresh(maps: &mut OpenSensorMaps, current: &RuleSet, next: &RuleSet) -> Option<Applied> {
    if next == current {
        return None;
    }
    warn_refused_carveouts(Some(current), next);
    let applied = maps.apply(next, Some(current));
    info!(
        inodes = next.inodes.len(),
        children = next.children.len(),
        runtime_dirs = next.runtime.len(),
        failed = applied.failed,
        "open sensor: rules refreshed"
    );
    Some(applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// External audit SNS-008: a short record is not decoded and its length
    /// is reported, so the pump counts it (it was a `debug!` and gone).
    #[test]
    fn decode_batch_reports_short_records() {
        let mut rec: OpenRecordRaw = bytemuck::Zeroable::zeroed();
        rec.pid = 4242;
        let full = bytemuck::bytes_of(&rec).to_vec();
        let mut longer = full.clone();
        longer.extend_from_slice(&[0u8; 8]);
        let short = vec![0u8; 16];
        let empty: Vec<u8> = Vec::new();
        let (records, rejected) = decode_batch([
            full.as_slice(),
            short.as_slice(),
            longer.as_slice(),
            empty.as_slice(),
        ]);
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|r| r.pid == 4242));
        assert_eq!(rejected, vec![16, 0]);
    }

    /// External audit SNS-010: uid 0's declared home and the service
    /// accounts' own homes are home trees; shared system directories and
    /// the overflow accounts are not.
    #[test]
    fn home_roots_read_every_account_s_own_home() {
        let passwd = "root:x:0:0:root:/srv/root-home:/bin/bash\n\
                      daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                      bin:x:2:2:bin:/bin:/usr/sbin/nologin\n\
                      mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n\
                      rtkit:x:107:113::/proc:/usr/sbin/nologin\n\
                      tss:x:59:59::/dev/null:/sbin/nologin\n\
                      sshd:x:74:74::/var/empty/sshd:/sbin/nologin\n\
                      unbound:x:995:993::/etc/unbound:/sbin/nologin\n\
                      dnsmasq:x:116:65534::/var/lib/misc:/usr/sbin/nologin\n\
                      postgres:x:113:120:PostgreSQL administrator:/var/lib/postgresql:/bin/bash\n\
                      jenkins:x:114:121::/var/lib/jenkins:/bin/bash\n\
                      alice:x:1000:1000::/home/alice:/bin/bash\n\
                      bob:x:1001:1001::/srv/bob/:/bin/sh\n\
                      carol:x:200000:200000::/home/carol:/bin/bash\n\
                      twin:x:1002:1002::/home/alice:/bin/bash\n\
                      rel:x:1003:1003::home/rel:/bin/bash\n\
                      nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n\
                      nobody:x:99:99:Nobody:/srv/nobody:/sbin/nologin\n\
                      nfsnobody:x:4294967294:4294967294::/var/lib/nfs:/sbin/nologin\n\
                      broken line\n";
        assert_eq!(
            home_roots(passwd),
            vec![
                PathBuf::from("/root"),
                PathBuf::from("/srv/root-home"),
                PathBuf::from("/var/lib/postgresql"),
                PathBuf::from("/var/lib/jenkins"),
                PathBuf::from("/home/alice"),
                PathBuf::from("/srv/bob"),
                PathBuf::from("/home/carol"),
            ]
        );
        for shared in [
            "/",
            "//var/lib",
            "/var/lib/",
            "/usr/sbin",
            "/etc/x",
            "/dev/null",
        ] {
            assert!(is_shared_system_dir(Path::new(shared)), "{shared}");
        }
        for own in [
            "/var/lib/postgresql",
            "/home/alice",
            "/srv/bob",
            "/etcetera",
        ] {
            assert!(!is_shared_system_dir(Path::new(own)), "{own}");
        }
    }

    /// External audit SNS-010: a declared home becomes a home tree only
    /// where it resolves to an existing directory that is not a shared
    /// system one (a symbolic link to `/etc` is not a home).
    #[test]
    fn a_home_is_a_tree_where_it_resolves_to_an_account_s_own_directory() {
        let t = tempfile::tempdir().unwrap();
        let own = t.path().join("svc");
        std::fs::create_dir(&own).unwrap();
        let to_etc = t.path().join("to-etc");
        std::os::unix::fs::symlink("/etc", &to_etc).unwrap();
        let to_own = t.path().join("to-svc");
        std::os::unix::fs::symlink(&own, &to_own).unwrap();
        let file = t.path().join("file");
        std::fs::write(&file, "").unwrap();
        let set = RuleSet::build(&RuleInputs {
            homes: vec![own.clone(), to_etc, to_own, file, t.path().join("missing")],
            probe_dir: t.path().join("probe"),
            ..RuleInputs::default()
        });
        let homes: Vec<&InodeKey> = set
            .inodes
            .iter()
            .filter(|(_, b)| **b & TREE_HOME != 0)
            .map(|(k, _)| k)
            .collect();
        assert_eq!(homes, vec![&key_of(&std::fs::metadata(&own).unwrap())]);
    }

    /// Lab PR 175: an unplaced path names its filesystem as mountinfo does.
    #[test]
    fn an_unplaced_path_names_its_filesystem() {
        use crate::path_text::unplaced_root_dev;
        let r = record(
            open_reason::MASS_WRITE,
            &["x", "lib", "/"],
            ((7 << 20) | 77, 2),
        );
        let path = unplaced_path(&r, &relative_path(&r));
        assert_eq!(path, "mnt[7:77:2]/lib/x");
        assert_eq!(unplaced_root_dev(&path), Some((7, 77)));
        for other in ["/home/u/x", "…/lib/x", "mnt[7:77]/x", "mnt[a:77:2]/x"] {
            assert_eq!(unplaced_root_dev(other), None, "{other}");
        }
    }

    #[test]
    fn mount_points_decode_octal_escapes() {
        let mi = "22 1 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n\
                  40 22 0:45 / /mnt/with\\040space rw - tmpfs tmpfs rw\n";
        assert_eq!(
            mount_points(mi),
            vec!["/".to_string(), "/mnt/with space".to_string()]
        );
    }

    /// A `mountinfo` fixture with one mount at `mp`, and the root key a
    /// `stat()` of `mp` gives.
    fn one_mount(info: &Path, mp: &Path) {
        std::fs::write(info, format!("{}\n", mount_line(mp))).unwrap();
    }

    /// A `mountinfo` line of a mount at `mp` with `mp`'s own device (lot
    /// 311: a root is read only while its mount point shows the line's
    /// device).
    fn mount_line(mp: &Path) -> String {
        use std::os::unix::fs::MetadataExt;
        let dev = std::fs::metadata(mp).unwrap().dev();
        format!(
            "40 22 {}:{} / {} rw - tmpfs tmpfs rw",
            libc::major(dev),
            libc::minor(dev),
            mp.display()
        )
    }

    fn root_of(p: &Path) -> (u64, u64) {
        let k = key_of(&std::fs::metadata(p).unwrap());
        (k.dev, k.ino)
    }

    /// Lot 311 (the mini-hunt of BUG-98): a mount whose point (or source)
    /// is not UTF-8 — a user's FUSE mount at `~/\xff` — does not empty the
    /// table: the other mounts still place their files (on main no file
    /// had its path, every one `mnt[…]`); and a table that cannot be read
    /// keeps the roots last read.
    #[test]
    fn a_non_utf8_mount_does_not_empty_the_table() {
        // the table's conditions report to the process's one registry
        let _g = crate::boot::degradation::TEST_LOCK.lock();
        let t = tempfile::tempdir().unwrap();
        let (a, info) = (t.path().join("a"), t.path().join("mi"));
        std::fs::create_dir(&a).unwrap();
        let mut text = format!("{}\n", mount_line(&a)).into_bytes();
        text.extend_from_slice(
            b"57 22 0:46 / /home/u/\xff rw,nosuid - fuse.x \xff rw,user_id=1000\n",
        );
        std::fs::write(&info, &text).unwrap();
        let mut mounts = MountTable::load_from(&info);
        let root = root_of(&a);
        assert_eq!(
            mounts.absolute(root, "/f"),
            Some(format!("{}/f", a.display()))
        );
        std::fs::remove_file(&info).unwrap();
        mounts.loaded = Instant::now().checked_sub(MOUNT_HIT_TTL);
        assert_eq!(
            mounts.absolute(root, "/f"),
            Some(format!("{}/f", a.display())),
            "the roots last read stay"
        );
        assert!(mounts.read.failing());
    }

    /// Lot 311 (the review of #538, F1, F2, F6): a FUSE mount — its source
    /// `-` (`fsname=-`) or not — places its files by its device, whatever
    /// root inode its daemon answers (and never `stat`ed: root cannot, or
    /// the daemon stalls it); a mount point that is not UTF-8 leaves its
    /// files unplaced (`mnt[…]`) rather than under a path that names
    /// nothing; a line not in the kernel's shape is a degradation.
    #[test]
    fn fuse_mounts_are_placed_by_device_and_odd_points_stay_unplaced() {
        // the table's conditions report to the process's one registry
        let _g = crate::boot::degradation::TEST_LOCK.lock();
        let t = tempfile::tempdir().unwrap();
        let info = t.path().join("mi");
        std::fs::write(
            &info,
            b"57 22 0:44 / /home/u/mnt rw,nosuid,nodev - fuse.x - rw,user_id=1000\n\
              58 22 0:45 / /tmp/f rw,nosuid,nodev - fuse  rw,user_id=1000\n\
              59 22 0:46 / /home/u/\xff rw,nosuid,nodev - fuse.y y rw,user_id=1000\n",
        )
        .unwrap();
        let mut mounts = MountTable::load_from(&info);
        assert!(!mounts.rows.holding());
        for ino in [1, 7, 4242] {
            assert_eq!(
                mounts.absolute((44, ino), "/f").as_deref(),
                Some("/home/u/mnt/f"),
                "root inode {ino}"
            );
        }
        assert_eq!(mounts.absolute((45, 9), "/g").as_deref(), Some("/tmp/f/g"));
        assert_eq!(mounts.absolute((46, 1), "/h"), None, "not UTF-8: unplaced");
        let mut odd = std::fs::read(&info).unwrap();
        odd.extend_from_slice(b"60 22 0:47 / /tmp/z rw tmpfs z rw\n");
        std::fs::write(&info, &odd).unwrap();
        mounts.loaded = Instant::now().checked_sub(MOUNT_HIT_TTL);
        let _ = mounts.absolute((44, 1), "/f");
        assert!(mounts.rows.holding(), "a dropped line is signed");
    }

    /// Lot 311 (the lab's check of the review of #538, F1/F2): the FUSE
    /// mount at `NN_LOT311_FUSE_MP` (a user's, `fsname=-`, its daemon
    /// answering a root inode of its choice) is read from this process's
    /// own table — no line dropped — and places its files by its device,
    /// whatever root inode the record names. A no-op without the variable.
    #[test]
    #[ignore = "lab: a FUSE mount named by NN_LOT311_FUSE_MP"]
    fn a_real_fuse_mount_places_its_files_by_device() {
        // the table's conditions report to the process's one registry
        let _g = crate::boot::degradation::TEST_LOCK.lock();
        let Some(mp) = std::env::var_os("NN_LOT311_FUSE_MP") else {
            return;
        };
        let table = crate::mountinfo::read(Path::new("/proc/self/mountinfo")).unwrap();
        let entry = table
            .entries
            .iter()
            .find(|m| m.mount_point.as_os_str() == mp)
            .unwrap_or_else(|| panic!("{mp:?} is not a mount point: {:?}", table.malformed));
        println!(
            "mount {mp:?}: fstype {:?} source {:?} dev {}:{}; lines not read: {}",
            entry.fstype,
            entry.source,
            entry.major,
            entry.minor,
            table.malformed.len()
        );
        assert!(crate::mountinfo::is_fuse(&entry.fstype));
        let mut mounts = MountTable::load();
        assert!(!mounts.rows.holding(), "a line of the table was dropped");
        for ino in [1, 7, 4242] {
            assert_eq!(
                mounts.absolute((entry.kernel_dev(), ino), "/f"),
                Some(format!("{}/f", Path::new(&mp).display())),
                "root inode {ino}"
            );
        }
    }

    /// External audit SNS-004: a hit was never checked again — a
    /// filesystem root that moved to another mount point (an anonymous
    /// device reused by the next tmpfs) kept its old mount point. The
    /// table is re-read once it is older than the TTL, hit or not.
    #[test]
    fn stale_hit_is_refreshed_after_ttl() {
        let t = tempfile::tempdir().unwrap();
        let (a, b, info) = (t.path().join("a"), t.path().join("b"), t.path().join("mi"));
        std::fs::create_dir(&a).unwrap();
        one_mount(&info, &a);
        let mut mounts = MountTable::load_from(&info);
        let root = root_of(&a);
        let under = |p: &Path| Some(format!("{}/f", p.display()));
        assert_eq!(mounts.absolute(root, "/f"), under(&a));
        // the same root (dev, inode) now at another mount point
        std::fs::rename(&a, &b).unwrap();
        one_mount(&info, &b);
        // a fixture file never polls a change: inside the TTL the table
        // answers as read
        assert_eq!(mounts.absolute(root, "/f"), under(&a));
        mounts.loaded = Instant::now().checked_sub(MOUNT_HIT_TTL);
        assert_eq!(mounts.absolute(root, "/f"), under(&b));
    }

    /// External audit SNS-004: after a polled change, while the re-read
    /// waits for the throttle, a hit whose mount point no longer shows its
    /// root is dropped (unplaced), never answered with that mount point.
    #[test]
    fn a_changed_table_never_answers_with_a_mount_point_that_lost_its_root() {
        let t = tempfile::tempdir().unwrap();
        let (a, b, info) = (t.path().join("a"), t.path().join("b"), t.path().join("mi"));
        std::fs::create_dir(&a).unwrap();
        one_mount(&info, &a);
        let mut mounts = MountTable::load_from(&info);
        let root = root_of(&a);
        // a change polled, the mount point still shows the root: answered
        mounts.changed = true;
        assert_eq!(
            mounts.absolute(root, "/f"),
            Some(format!("{}/f", a.display()))
        );
        // lot 366: the mount gone from the table (a root missed after a
        // change re-reads it at once, past a floor: it is not there)
        std::fs::rename(&a, &b).unwrap();
        std::fs::write(&info, "").unwrap();
        assert_eq!(mounts.absolute(root, "/f"), None);
        mounts.loaded = Instant::now().checked_sub(MOUNT_MISS_MIN);
        let r = record(open_reason::PERSIST, &["f", "/"], root);
        let Event::FileOpen { filename, .. } = &events_of(&r, &mut mounts)[0] else {
            panic!()
        };
        assert!(filename.starts_with("mnt["), "{filename}");
        // back at another mount point; the throttle passed: the re-read
        // table places it again
        one_mount(&info, &b);
        mounts.loaded = Instant::now().checked_sub(MOUNT_REFRESH_MIN);
        assert_eq!(
            mounts.absolute(root, "/f"),
            Some(format!("{}/f", b.display()))
        );
        assert!(!mounts.changed);
    }

    /// Lot 366 (the re-check of #573, the btrfs fork-only NN-L-NET-008): a
    /// root the table does not hold, after the kernel flagged a change of
    /// the mounts, is a mount made since it was read: the table is read
    /// again at once, not after the throttle. An AppImage's runtime runs
    /// its image from a file no mount places (a btrfs subvolume's: the
    /// table read again for it), then mounts its image and runs from it:
    /// its programs were unplaced for the throttle's while, a zygote's
    /// `/proc/self/exe` named by the caller's string, unmarked, and its
    /// fork-only child's connect judged from `/tmp`. A miss with no change
    /// flagged still waits for the throttle (no re-read per miss). Fails
    /// where a miss waited for the throttle whatever the kernel flagged
    /// (a79a10b9, and main).
    #[test]
    fn a_mount_made_since_the_table_was_read_is_placed_at_once() {
        let _g = crate::boot::degradation::TEST_LOCK.lock();
        let t = tempfile::tempdir().unwrap();
        let info = t.path().join("mi");
        std::fs::write(&info, "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n").unwrap();
        let mut mounts = MountTable::load_from(&info);
        // the image's exec: a root no mount places
        assert_eq!(mounts.absolute((46, 256), "/data/App.AppImage"), None);
        // its runtime mounts the image; the kernel flags the change
        std::fs::write(
            &info,
            "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             61 30 0:48 / /tmp/.mount_App123 ro,nosuid,nodev - fuse.App.AppImage App.AppImage ro,user_id=1000\n",
        )
        .unwrap();
        mounts.changed = true;
        // within the floor (the table read this very moment): not yet
        mounts.loaded = Some(Instant::now() + Duration::from_secs(60));
        assert_eq!(mounts.absolute((48, 1), "/usr/bin/app"), None, "the floor");
        mounts.loaded = Instant::now().checked_sub(MOUNT_MISS_MIN);
        assert_eq!(
            mounts.absolute((48, 1), "/usr/bin/app").as_deref(),
            Some("/tmp/.mount_App123/usr/bin/app"),
            "placed at once, not after the throttle"
        );
        assert!(!mounts.changed);
        // a miss with no change flagged: no re-read before the throttle
        std::fs::write(
            &info,
            "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             62 30 0:49 / /tmp/.mount_B rw - fuse.B B rw,user_id=1000\n",
        )
        .unwrap();
        mounts.loaded = Instant::now().checked_sub(MOUNT_MISS_MIN);
        assert_eq!(mounts.absolute((49, 1), "/x"), None, "throttled");
        assert_eq!(mounts.mount_of(61), Some((48, false)));
        assert_eq!(mounts.mount_of(62), None, "not read yet");
    }

    /// Lot 369 (the soak of rc5: the AppImage relaunched 70 ms after its
    /// first run): the kernel hands an anonymous device out again at once,
    /// so a new FUSE mount may have the device of the one just gone. After
    /// a change the kernel flagged, a FUSE placement by device is no hit:
    /// the table is read again at once (within its budget) and the file is
    /// placed at its new mount point — or, not read again (the floor),
    /// unplaced: never the old mount point. Main placed the relaunch's
    /// programs under the first launch's `/tmp/.mount_*` for the throttle's
    /// two seconds; the AppImage tie refused them (R001, CHAIN-002/005
    /// Critical at every quick relaunch), and a user's FUSE mount in its
    /// home, unmounted, gave its device and its path to the next one in
    /// `/tmp` (an exec there placed in the home: no staging rule). Fails on
    /// main (the old mount point).
    #[test]
    fn a_fuse_device_handed_to_a_new_mount_is_placed_at_its_new_mount_point() {
        let _g = crate::boot::degradation::TEST_LOCK.lock();
        let t = tempfile::tempdir().unwrap();
        let info = t.path().join("mi");
        let table = |lines: &[&str]| {
            let mut text = String::from("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n");
            for l in lines {
                text.push_str(l);
                text.push('\n');
            }
            std::fs::write(&info, text).unwrap();
        };
        let first = "61 30 0:48 / /tmp/.mount_F05-x8EknEGp ro,nosuid,nodev - fuse.F05 F05 \
                     ro,user_id=1000";
        let second = "63 30 0:48 / /tmp/.mount_F05-x8iBBlIE ro,nosuid,nodev - fuse.F05 F05 \
                      ro,user_id=1000";
        table(&[first]);
        let mut mounts = MountTable::load_from(&info);
        assert_eq!(
            mounts.absolute((48, 1), "/AppRun").as_deref(),
            Some("/tmp/.mount_F05-x8EknEGp/AppRun")
        );
        // the first run's mount gone, the relaunch's made with its device
        table(&[second]);
        // within the floor (the table read this very moment): unplaced
        mounts.changed = true;
        mounts.loaded = Some(Instant::now() + Duration::from_secs(60));
        assert_eq!(mounts.absolute((48, 1), "/AppRun"), None, "the floor");
        // past the floor, within the throttle: read again at once
        mounts.loaded = Instant::now().checked_sub(MOUNT_MISS_MIN);
        assert_eq!(
            mounts.absolute((48, 1), "/AppRun").as_deref(),
            Some("/tmp/.mount_F05-x8iBBlIE/AppRun"),
            "the relaunch's mount point"
        );
        assert!(!mounts.changed);
        // no change flagged: the placement answers as read (no re-read per
        // hit, as before)
        assert_eq!(
            mounts.absolute((48, 1), "/usr/bin/app").as_deref(),
            Some("/tmp/.mount_F05-x8iBBlIE/usr/bin/app")
        );
        // the evasion shape: a FUSE mount in a home, gone, its device given
        // to one in /tmp — the exec there is placed in /tmp
        table(&["64 30 0:50 / /home/u/mnt ro,nosuid,nodev - fuse.x x ro,user_id=1000"]);
        mounts.loaded = Instant::now().checked_sub(MOUNT_REFRESH_MIN);
        mounts.changed = true;
        assert_eq!(
            mounts.absolute((50, 1), "/payload").as_deref(),
            Some("/home/u/mnt/payload")
        );
        table(&["65 30 0:50 / /tmp/x ro,nosuid,nodev - fuse.x x ro,user_id=1000"]);
        mounts.changed = true;
        mounts.loaded = Instant::now().checked_sub(MOUNT_MISS_MIN);
        assert_eq!(
            mounts.absolute((50, 1), "/payload").as_deref(),
            Some("/tmp/x/payload")
        );
    }

    /// The re-check 2 of #573 (M3): the at-once re-reads a user can drive
    /// (mounts and unmounts in a loop, and runs from a root no table shows)
    /// are bounded: past [`MOUNT_MISS_BUDGET`] within [`MOUNT_MISS_WINDOW`]
    /// a miss waits for the throttle, as before the at-once re-read, and
    /// that is signed once while it lasts; the throttle's re-read is not
    /// held back; the next window re-reads at once again, and a window kept
    /// within the budget ends the record (after its hold). Fails where
    /// every miss after a flagged change re-read past the 10 ms floor
    /// (f7dd98ce: up to 100 a second, unsigned).
    #[test]
    fn the_at_once_re_reads_are_bounded_and_signed() {
        let _g = crate::boot::degradation::TEST_LOCK.lock();
        let t = tempfile::tempdir().unwrap();
        let info = t.path().join("mi");
        std::fs::write(&info, "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n").unwrap();
        let mut mounts = MountTable::load_from(&info);
        // a miss after a flagged change, past the floor: read again?
        let miss = |m: &mut MountTable| {
            m.changed = true;
            m.loaded = Instant::now().checked_sub(MOUNT_MISS_MIN);
            assert_eq!(m.absolute((46, 256), "/x"), None);
            !m.changed
        };
        // the throttle's re-reads take nothing of the budget
        for _ in 0..3 {
            mounts.changed = true;
            mounts.loaded = Instant::now().checked_sub(MOUNT_REFRESH_MIN);
            assert_eq!(mounts.absolute((46, 256), "/x"), None);
            assert!(!mounts.changed, "the throttle's re-read");
        }
        for _ in 0..MOUNT_MISS_BUDGET {
            assert!(miss(&mut mounts), "within the budget: read again at once");
        }
        assert!(!mounts.rereads.holding(), "not signed within the budget");
        for _ in 0..10 {
            assert!(!miss(&mut mounts), "past it: the throttle");
        }
        assert!(mounts.rereads.holding(), "signed");
        assert_eq!(mounts.rereads.reports(), 1, "once while it lasts");
        mounts.loaded = Instant::now().checked_sub(MOUNT_REFRESH_MIN);
        assert_eq!(mounts.absolute((46, 256), "/x"), None);
        assert!(!mounts.changed, "the throttle's re-read, as ever");
        // past its hold: a window past the budget does not end it, the next
        // window kept within it does
        let later = Instant::now() + Duration::from_secs(61);
        mounts.at_once_roll(later);
        assert!(mounts.rereads.holding(), "the window before was past it");
        mounts.at_once_roll(later + MOUNT_MISS_WINDOW);
        assert!(
            !mounts.rereads.holding(),
            "a window within the budget ends it"
        );
        assert_eq!(mounts.rereads.reports(), 1);
        // a new window: at once again
        assert!(miss(&mut mounts), "a new window");
    }

    /// External audit SNS-004: a change of the mount table is polled on
    /// the open `mountinfo` without waiting; a regular file never reports
    /// one.
    #[test]
    fn a_regular_file_never_polls_a_mount_change() {
        // the table's conditions report to the process's one registry
        let _g = crate::boot::degradation::TEST_LOCK.lock();
        let t = tempfile::tempdir().unwrap();
        let info = t.path().join("mi");
        std::fs::write(&info, "").unwrap();
        let f = std::fs::File::open(&info).unwrap();
        assert!(!mounts_changed(&f));
        assert!(MountTable::load_from(&info).watch.is_some());
        assert!(
            MountTable::load_from(&t.path().join("none"))
                .watch
                .is_none()
        );
    }

    /// A generation slot that can fail its read.
    #[derive(Default)]
    struct StubSlot {
        value: u32,
        fail_read: bool,
        writes: Vec<u32>,
    }

    impl GenerationSlot for StubSlot {
        fn read_generation(&self) -> Result<u32> {
            if self.fail_read {
                return Err(anyhow!("EFAULT: lookup failed"));
            }
            Ok(self.value)
        }
        fn write_generation(&mut self, value: u32) -> Result<()> {
            self.value = value;
            self.writes.push(value);
            Ok(())
        }
    }

    /// External audit SNS-011: a failed read took the generation to 1 (read
    /// as 0, plus one), back to a value classes may still be cached under.
    /// It is an error now, nothing is written, and the rule write reports
    /// the generation as not bumped (degraded).
    #[test]
    fn bump_generation_propagates_read_error() {
        let mut slot = StubSlot {
            value: 7,
            fail_read: true,
            ..StubSlot::default()
        };
        let mut last = 5;
        let e = bump_generation_in(&mut slot, &mut last).unwrap_err();
        assert!(format!("{e:#}").contains("DIR_CLASS_GEN"), "{e:#}");
        assert!(slot.writes.is_empty());
        assert_eq!((slot.value, last), (7, 5));
        let mut maps = FakeMaps {
            cap: 8,
            ..FakeMaps::default()
        };
        maps.slot.fail_read = true;
        let a = apply_rules(&mut maps, &busy_set(), None);
        assert!(a.generation_failed && a.degraded());
        assert!(
            a.first_error
                .as_deref()
                .is_some_and(|e| e.contains("DIR_CLASS_GEN"))
        );
    }

    /// External audit SNS-011: the generation moves forward from the later
    /// of the slot and this process's last write, in serial order, and is
    /// never 0.
    #[test]
    fn generation_never_moves_back() {
        let mut slot = StubSlot::default();
        let mut last = 0;
        bump_generation_in(&mut slot, &mut last).unwrap();
        assert_eq!(slot.value, 1);
        slot.value = 41; // kernel bumps (directory renames)
        bump_generation_in(&mut slot, &mut last).unwrap();
        assert_eq!((slot.value, last), (42, 42));
        slot.value = 0; // reset behind this process's back
        bump_generation_in(&mut slot, &mut last).unwrap();
        assert_eq!(slot.value, 43, "not back to 1");
        slot.value = 100; // the kernel is ahead
        bump_generation_in(&mut slot, &mut last).unwrap();
        assert_eq!(slot.value, 101);
        // the wrap skips 0, and the kernel's small values after it are
        // still later than this process's last write
        assert_eq!(next_generation(u32::MAX, u32::MAX - 1), 1);
        assert_eq!(next_generation(5, u32::MAX), 6);
        assert_eq!(next_generation(u32::MAX - 3, 2), 3);
        assert_eq!(next_generation(0, 0), 1);
    }

    #[test]
    fn path_rules_register_files_directories_and_missing_children() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        std::fs::create_dir_all(root.join("etc/cron.d")).unwrap();
        std::fs::create_dir_all(root.join("run")).unwrap();
        std::fs::write(root.join("etc/crontab"), "").unwrap();
        let p = |s: &str| root.join(s).display().to_string();
        let inputs = RuleInputs {
            critical: vec![p("etc/crontab"), format!("{}/", p("root/.ssh"))],
            persistence: vec![format!("{}/", p("etc/cron.d")), p("etc/.bashrc")],
            probe_dir: root.join("run/probe"),
            ..RuleInputs::default()
        };
        let set = RuleSet::build(&inputs);
        let key = |s: &str| key_of(&std::fs::metadata(root.join(s)).unwrap());
        assert_eq!(set.inodes.get(&key("etc/crontab")), Some(&FILE_CRITICAL));
        // its directory is marked, so the kernel looks the file up there
        assert_eq!(
            set.inodes.get(&key("etc")).map(|b| b & DIR_HAS_FILES),
            Some(DIR_HAS_FILES)
        );
        assert_eq!(set.inodes.get(&key("etc/cron.d")), Some(&TREE_PERSIST));
        // /etc/.bashrc is missing: a child rule on etc, and etc reads leaves.
        let bashrc = ChildRuleKey {
            parent: key("etc"),
            name: name32(".bashrc"),
        };
        assert_eq!(set.children.get(&bashrc), Some(&FILE_PERSIST));
        assert_eq!(
            set.inodes.get(&key("etc")).map(|b| b & CHILD_FILES),
            Some(CHILD_FILES)
        );
        // root/.ssh/ is missing two levels down: the first missing name
        // under the temp dir carries the tree bits.
        let ssh = ChildRuleKey {
            parent: key_of(&std::fs::metadata(root).unwrap()),
            name: name32("root"),
        };
        assert_eq!(set.children.get(&ssh), Some(&TREE_CRITICAL));
        // the probe directory is missing under an existing run/: a child
        // rule for its children
        let probe = ChildRuleKey {
            parent: key("run"),
            name: name32("probe"),
        };
        assert_eq!(set.children.get(&probe), Some(&CHILDREN_PROBE));
        assert!(set.skipped.is_empty(), "{:?}", set.skipped);
        // two missing levels: only subtree bits survive, a children-only
        // rule is skipped
        let deep = RuleSet::build(&RuleInputs {
            probe_dir: root.join("none/probe"),
            ..RuleInputs::default()
        });
        assert!(deep.children.is_empty());
        assert_eq!(deep.skipped.len(), 1);
    }

    #[test]
    fn carveouts_are_trees_with_or_without_the_final_slash() {
        let t = tempfile::tempdir().unwrap();
        // canonical: a carve-out never follows a link (POS-010)
        let root = &std::fs::canonicalize(t.path()).unwrap();
        std::fs::create_dir_all(root.join("state/tool")).unwrap();
        std::fs::write(root.join("state/app.log"), "").unwrap();
        let p = |s: &str| root.join(s).display().to_string();
        let set = RuleSet::build(&RuleInputs {
            carveout: vec![p("state/tool"), p("later"), p("state/app.log")],
            probe_dir: root.join("probe"),
            ..RuleInputs::default()
        });
        let key = |s: &str| key_of(&std::fs::metadata(root.join(s)).unwrap());
        assert_eq!(set.inodes.get(&key("state/tool")), Some(&TREE_CARVEOUT));
        // missing: caught as a directory when it appears
        let later = ChildRuleKey {
            parent: key_of(&std::fs::metadata(root).unwrap()),
            name: name32("later"),
        };
        assert_eq!(set.children.get(&later), Some(&TREE_CARVEOUT));
        // a carve-out naming a file cannot be a directory class
        assert_eq!(set.skipped, vec![p("state/app.log")]);
        assert!(set.refused.is_empty(), "{:?}", set.refused);
    }

    /// External audit POS-010 (lab PR 198): a user who replaces the
    /// directory of a signed carve-out (`~/.claude/`) with a link to
    /// their home or `/` moved the carve-out to that tree at the
    /// next refresh (`metadata` follows links). A link anywhere on the path
    /// now refuses it, and the tree it points to gets no carve-out.
    #[test]
    fn a_carveout_never_follows_a_symlink() {
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        std::fs::create_dir_all(root.join("home/u/Documents")).unwrap();
        std::fs::create_dir_all(root.join("home/u/real-tool")).unwrap();
        // `~/.claude` → `~`; `~/via` → `~/Documents`, a carve-out below it;
        // `~/dangling` → a name that does not exist yet.
        std::os::unix::fs::symlink(root.join("home/u"), root.join("home/u/.claude")).unwrap();
        std::os::unix::fs::symlink(root.join("home/u/Documents"), root.join("home/u/via")).unwrap();
        std::os::unix::fs::symlink(root.join("home/u/later"), root.join("home/u/dangling"))
            .unwrap();
        let p = |s: &str| root.join(s).display().to_string();
        let set = RuleSet::build(&RuleInputs {
            carveout: vec![
                format!("{}/", p("home/u/.claude")),
                p("home/u/via/sub"),
                p("home/u/dangling"),
                p("home/u/real-tool"),
            ],
            probe_dir: root.join("probe"),
            ..RuleInputs::default()
        });
        let key = |s: &str| key_of(&std::fs::metadata(root.join(s)).unwrap());
        assert_eq!(
            set.inodes.get(&key("home/u")),
            None,
            "the home got a carve-out"
        );
        assert_eq!(set.inodes.get(&key("home/u/Documents")), None);
        assert_eq!(
            set.inodes.get(&key("home/u/real-tool")),
            Some(&TREE_CARVEOUT)
        );
        assert!(
            set.children.values().all(|b| b & TREE_CARVEOUT == 0),
            "{:?}",
            set.children
        );
        assert_eq!(set.refused.len(), 3, "{:?}", set.refused);
        for (r, link) in set
            .refused
            .iter()
            .zip(["home/u/.claude", "home/u/via", "home/u/dangling"])
        {
            assert!(r.contains(&format!("`{}`", p(link))), "{r}");
        }
        assert!(set.skipped.is_empty(), "{:?}", set.skipped);
    }

    #[test]
    fn cred_names_cut_like_the_kernel() {
        let k = name_key("application_default_credentials.json", "gcloud");
        assert_eq!(&k[..31], b"application_default_credentials");
        assert_eq!(k[31], 0);
        assert_eq!(&k[32..38], b"gcloud");
    }

    fn record(reason: u32, comps: &[&str], root: (u64, u64)) -> OpenRecordRaw {
        let mut r: OpenRecordRaw = bytemuck::Zeroable::zeroed();
        r.reason = reason;
        r.pid = 42;
        r.uid = 1000;
        r.flags = 1;
        r.count = 20;
        r.comm[..3].copy_from_slice(b"cat");
        for (i, c) in comps.iter().enumerate() {
            r.path[i * OPEN_PATH_SLOT_LEN..i * OPEN_PATH_SLOT_LEN + c.len()]
                .copy_from_slice(c.as_bytes());
        }
        r.path_n = comps.len() as u16;
        (r.root_dev, r.root_ino) = root;
        r
    }

    /// Lot 340 (named): a record that carries its writer's fork record
    /// (`fork_ppid`, `fork_start`: the writer executed nothing since its
    /// fork) teaches it to the lineage, which then reads the exited writer
    /// as its forker's copy in a judgement at the record's time; a record
    /// without one teaches nothing. The pump does it before the record's
    /// events go out.
    #[test]
    fn a_record_s_fork_record_is_taught_to_the_lineage_first() {
        use crate::posture::lineage::{AsOf, AuthSessionTracker};
        const S: u64 = 1_000_000_000;
        let proc = tempfile::tempdir().unwrap();
        let lineage = AuthSessionTracker::new(proc.path());
        lineage.ingest_exec(
            701,
            1,
            "/usr/bin/rsync",
            &["rsync".to_string()],
            3 * S,
            3 * S,
            0,
        );
        let mut r = record(open_reason::MASS_OVERWRITE, &["x"], (0, 0));
        (r.pid, r.timestamp_ns) = (702, 9 * S);
        teach_fork(&r, Some(&lineage));
        let at = AsOf::judged(9 * S);
        assert!(
            lineage.exec_identity(702, at).is_none(),
            "no fork record carried"
        );
        (r.fork_ppid, r.fork_start) = (701, 4 * S);
        teach_fork(&r, None);
        assert!(
            lineage.exec_identity(702, at).is_none(),
            "no lineage to teach"
        );
        teach_fork(&r, Some(&lineage));
        let id = lineage.exec_identity(702, at).expect("rsync's copy");
        assert_eq!(id.exe, std::path::Path::new("/usr/bin/rsync"));
        assert_eq!(lineage.fork_parent(702, at), None, "no exec of its own");
        assert_eq!(lineage.lineage_fork_parents(702, at).first(), Some(&701));
        // two levels: the receiver (712), a fork of the generator (711), a
        // fork of rsync (701) — the generator known by the same record
        (r.pid, r.fork_ppid, r.fork_start) = (712, 711, 5 * S);
        (r.fork_pppid, r.fork_parent_start) = (701, 4 * S);
        teach_fork(&r, Some(&lineage));
        let walk = lineage.lineage_starts(712, at);
        let pids: Vec<u32> = walk.iter().map(|(p, _)| *p).collect();
        assert_eq!(pids, [712, 711, 701]);
        assert_eq!(walk[1].1, 4 * S, "the generator's start");
        assert_eq!(
            lineage.exec_identity(712, at).map(|id| id.exe),
            Some("/usr/bin/rsync".into())
        );
        // lot 360 (the review of #568, F1): the generator's pid held earlier
        // by curl (its exec still cached) and its own record replaced since
        // by a later process's: the receiver's record names the generator's
        // start, which is not curl's — curl is lent to no write
        lineage.ingest_exec(731, 1, "/usr/bin/curl", &["curl".to_string()], S, S, 0);
        lineage.ingest_kernel_fork(731, 20 * S, (1, 0), 0, 21 * S);
        (r.pid, r.fork_ppid, r.fork_start) = (732, 731, 5 * S);
        (r.fork_pppid, r.fork_parent_start) = (701, 4 * S);
        teach_fork(&r, Some(&lineage));
        assert!(lineage.exec_identity(732, at).is_none(), "not curl's");
        // the pump teaches before it decodes and sends the record's events
        let pump = pump_source();
        let taught = pump.find("teach_fork(r, lineage);").expect("taught");
        assert!(taught < pump.find("events_of(r, &mut mounts)").unwrap());
        assert!(taught < pump.find("if open_only(r) && !tx.open_room() {").unwrap());
    }

    /// Lot 352 (pre-alpha Phase 4, NN-L-FIM-008): a write-open the kernel
    /// reports below a module tree (its directory is a `TREE_CRITICAL` one)
    /// is the tree's `Created` — the open made the file — or `Modified`, at
    /// any depth and kernel version, under either name of the tree; and
    /// NN-L-FIM-008 judges it. A direct child of the tree is FIM's own (the
    /// critical open, as before), and so is an open elsewhere or a path the
    /// mount table does not place.
    #[test]
    fn a_write_open_below_a_module_tree_is_its_creation_or_modification() {
        use nn_core::decision::Rule as _;
        let mut mounts = MountTable::default();
        mounts.roots.insert((7, 2), "/".into());
        mounts.loaded = Some(Instant::now());
        let mut created = record(
            open_reason::CRITICAL,
            &[
                "nn-test.ko",
                "6.8.0-1-generic",
                "modules",
                "lib",
                "usr",
                "/",
            ],
            (7, 2),
        );
        created.mode = 2 | FMODE_CREATED;
        let ev = events_of(&created, &mut mounts);
        let [Event::Fim(fe)] = &ev[..] else {
            panic!("one FIM event: {} events", ev.len());
        };
        assert_eq!(fe.op, FimOp::Created);
        assert_eq!(fe.path, "/usr/lib/modules/6.8.0-1-generic/nn-test.ko");
        assert_eq!((fe.modifier_pid, fe.modifier_uid), (42, 1000));
        let v = nn_core::fim::rules::NnLFim008KernelModuleModified
            .evaluate(&ev[0])
            .expect("FIM-008 judges the tree");
        assert_eq!(v.severity, nn_model::Severity::Critical);
        let mut modified = record(
            open_reason::CRITICAL,
            &[
                "ext4.ko",
                "ext4",
                "fs",
                "kernel",
                "6.12.0-1-amd64",
                "modules",
                "lib",
                "/",
            ],
            (7, 2),
        );
        modified.mode = 2;
        let ev = events_of(&modified, &mut mounts);
        assert!(
            matches!(&ev[..], [Event::Fim(fe)] if fe.op == FimOp::Modified
                && fe.path == "/lib/modules/6.12.0-1-amd64/kernel/fs/ext4/ext4.ko"),
            "a Modified: {} events",
            ev.len()
        );
        // FIM's own: the tree's direct child, another critical tree, an
        // unplaced path, a record of another reason
        for (comps, root, reason) in [
            (
                &["x.ko", "modules", "lib", "/"][..],
                (7, 2),
                open_reason::CRITICAL,
            ),
            (
                &["x", "sudoers.d", "etc", "/"][..],
                (7, 2),
                open_reason::CRITICAL,
            ),
            (
                &["x.ko", "6.8", "modules", "lib", "/"][..],
                (9, 9),
                open_reason::CRITICAL,
            ),
            (
                &["x.ko", "6.8", "modules", "lib", "/"][..],
                (7, 2),
                open_reason::PERSIST,
            ),
            // a walk that stopped before a root
            (
                &["x.ko", "6.8", "modules", "lib"][..],
                (0, 0),
                open_reason::CRITICAL,
            ),
        ] {
            let mut r = record(reason, comps, root);
            r.mode = 2 | FMODE_CREATED;
            let ev = events_of(&r, &mut mounts);
            assert!(
                matches!(&ev[..], [Event::FileOpen { kernel_class, .. }] if *kernel_class == reason),
                "{comps:?}: {} events",
                ev.len()
            );
        }
        // a name below the tree longer than a slot (depmod's temporary
        // index, a module's long name) or unread: still the tree's
        // (a slot holds 31 bytes and its NUL, as the kernel reads it)
        let long = &"modules.dep.12345.678901.1794695493"[..OPEN_PATH_SLOT_LEN - 1];
        for leaf in [long, ""] {
            let mut r = record(
                open_reason::CRITICAL,
                &[
                    leaf,
                    "6.12.116+deb13-cloud-amd64",
                    "modules",
                    "lib",
                    "usr",
                    "/",
                ],
                (7, 2),
            );
            r.mode = 2 | FMODE_CREATED;
            let ev = events_of(&r, &mut mounts);
            assert!(
                matches!(&ev[..], [Event::Fim(fe)] if fe.op == FimOp::Created
                    && fe.path.starts_with("/usr/lib/modules/6.12.116+deb13-cloud-amd64/")
                    && !path_is_exact(&fe.path)),
                "{leaf}: {} events",
                ev.len()
            );
        }
        // the sensor is told about the trees
        let inputs = RuleInputs::from_host(&OpenSensorExtras::default());
        for t in nn_core::fim::rules::KMOD_TREES {
            assert!(inputs.critical.iter().any(|c| c == t), "{t}");
        }
    }

    /// Lab PR 225: the rename and unlink bursts and the signal to a
    /// security tool, as the kernel reports them.
    #[test]
    fn burst_and_defender_records_become_their_events() {
        let mut mounts = MountTable::default();
        mounts.roots.insert((7, 2), "/".into());
        mounts.loaded = Some(Instant::now());
        let mut r = record(
            open_reason::MASS_RENAME,
            &["f020.locked", "nn-malsim", "srv", "/"],
            (7, 2),
        );
        r.flags = 18;
        r.mode = 4;
        let ev = events_of(&r, &mut mounts);
        assert!(
            matches!(&ev[..], [Event::FileBurst {
                kind: nn_model::FileBurstKind::RenameExtension,
                count: 20,
                appended: 18,
                sources: 4,
                filename,
                ..
            }] if filename == "/srv/nn-malsim/f020.locked"),
            "{ev:?}"
        );
        let r = record(
            open_reason::MASS_UNLINK,
            &["f020", "nn-malsim", "srv", "/"],
            (7, 2),
        );
        assert!(matches!(
            &events_of(&r, &mut mounts)[..],
            [Event::FileBurst {
                kind: nn_model::FileBurstKind::Unlink,
                count: 20,
                ..
            }]
        ));
        let mut r = record(open_reason::DEFENDER_SIGNAL, &[], (0, 0));
        r.count = 9;
        r.flags = 777;
        assert!(matches!(
            &events_of(&r, &mut mounts)[..],
            [Event::DefenderSignal {
                pid: 42,
                target_pid: 777,
                signal: 9,
                ..
            }]
        ));
    }

    /// Second review of #471: the pump's early check names the records
    /// that make one plain open only — not a guarded write-open, not one
    /// that carries any other event; and it matches what the events are.
    #[test]
    fn open_only_is_a_plain_open_and_nothing_else() {
        let mut mounts = MountTable::default();
        mounts.roots.insert((0, 0), "/".into());
        mounts.loaded = Some(Instant::now());
        for (reason, flags, want) in [
            (open_reason::SENSITIVE, 0, true),
            (open_reason::PROBE, 0, true),
            (open_reason::PERSIST, 0, true),
            (open_reason::PERSIST, 1, false),
            (open_reason::CRITICAL, 2, false),
            (open_reason::SENSITIVE, 1, true),
            (open_reason::SENSITIVE | open_reason::CRED, 0, false),
            (open_reason::MASS_WRITE, 1, false),
            (open_reason::DEFENDER_SIGNAL, 0, false),
        ] {
            let mut r = record(reason, &["etc", "x"], (0, 0));
            r.flags = flags;
            assert_eq!(open_only(&r), want, "{reason:#x} {flags}");
            if want {
                let evs = events_of(&r, &mut mounts);
                assert!(
                    matches!(&evs[..], [e @ Event::FileOpen { .. }] if !nn_core::bus::guarded_write_open(e)),
                    "{evs:?}"
                );
            }
        }
        let pump = pump_source();
        assert!(
            pump.contains("if open_only(r) && !tx.open_room() {"),
            "{pump}"
        );
    }

    /// The pump's source, from the file's code before its tests (R12b: a
    /// search of the whole file found the tests' own text).
    fn pump_source() -> &'static str {
        let file = include_str!("open_sensor.rs");
        let code = &file[..file.find("\n#[cfg(test)]\nmod tests {").unwrap()];
        let pump = &code[code.find("\npub fn pump(").expect("the pump")..];
        &pump[..pump.find("\n}\n").unwrap()]
    }

    /// Review #471 M2: a batch's signals to a security tool are sent
    /// first, the file records after them in the ring's order.
    #[test]
    fn a_batch_sends_its_defender_signals_first() {
        let mut batch = Vec::new();
        for (i, reason) in [
            open_reason::CRED,
            open_reason::MASS_WRITE,
            open_reason::DEFENDER_SIGNAL,
            open_reason::SENSITIVE,
            open_reason::DEFENDER_SIGNAL,
        ]
        .into_iter()
        .enumerate()
        {
            let mut r = record(reason, &[], (0, 0));
            r.pid = i as u32;
            batch.push(r);
        }
        let order: Vec<u32> = send_order(&batch).map(|r| r.pid).collect();
        assert_eq!(order, [2, 4, 0, 1, 3]);
    }

    /// Review #471 M2, R12b: the pump sends a pass's signals first — with
    /// P2 full of file events that wait for room, a mass write read before
    /// a signal holds the pump, and the signal is queued all the same.
    #[test]
    fn the_pump_queues_a_pass_s_signal_while_a_file_event_waits() {
        use crate::sensors::pump::RingSource;
        struct Ring(
            std::collections::VecDeque<OpenRecordRaw>,
            std::sync::Arc<std::sync::atomic::AtomicBool>,
        );
        impl RingSource for Ring {
            fn next_record(&mut self, f: &mut dyn FnMut(&[u8])) -> bool {
                match self.0.pop_front() {
                    Some(r) => {
                        f(bytemuck::bytes_of(&r));
                        true
                    }
                    None => false,
                }
            }
            fn wait(&mut self, _: i32) -> std::io::Result<()> {
                self.1.store(true, std::sync::atomic::Ordering::Release);
                Ok(())
            }
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let mut specs = nn_core::bus::SPECS;
        specs[2].capacity = 2;
        let (tx, mut rx) = crate::sensors::bus::channel_with(specs);
        let mass = |pid: u32| Event::MassWrite {
            pid,
            uid: 0,
            comm: "w".into(),
            count: 64,
            filename: "/srv/x".into(),
            timestamp_ns: 0,
            overwrites: true,
            cgroup_window: false,
            small_files: false,
            cgroup_id: 0,
            own_data: 0,
        };
        rt.block_on(async {
            tx.send(mass(100)).await.unwrap();
            tx.send(mass(101)).await.unwrap();
        });
        let mut w = record(open_reason::MASS_WRITE, &["srv", "x"], (0, 0));
        w.pid = 7;
        let mut sig = record(open_reason::DEFENDER_SIGNAL, &[], (0, 0));
        sig.pid = 8;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut ring = Ring([w, sig].into(), std::sync::Arc::clone(&stop));
        let pump_tx = tx.for_source("open_sensor_test");
        let handle = rt.handle().clone();
        let stop2 = std::sync::Arc::clone(&stop);
        let t = std::thread::spawn(move || pump(&mut ring, &pump_tx, &handle, &stop2, None));
        // the pump waits for room for the mass write; the signal is queued
        let started = Instant::now();
        while rx.stats().snapshot()[0].stats.enqueued == 0 {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "the signal waits behind the mass write"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!t.is_finished(), "the pump waits for room in P2");
        let first = rx.try_recv().unwrap();
        assert!(matches!(
            first.envelope.event,
            Event::DefenderSignal { pid: 8, .. }
        ));
        assert!(matches!(
            rx.try_recv().unwrap().envelope.event,
            Event::MassWrite { pid: 100, .. }
        ));
        t.join().unwrap();
        let rest: Vec<u32> = std::iter::from_fn(|| rx.try_recv())
            .map(|r| match r.envelope.event {
                Event::MassWrite { pid, .. } => pid,
                e => panic!("{e:?}"),
            })
            .collect();
        assert_eq!(rest, [101, 7]);
        assert!(stop.load(std::sync::atomic::Ordering::Acquire));
    }

    #[test]
    fn records_become_the_events_consumers_read() {
        let mut mounts = MountTable::default();
        mounts.roots.insert((7, 2), "/".into());
        mounts.roots.insert((9, 1), "/run".into());
        mounts.loaded = Some(Instant::now());
        let r = record(
            open_reason::PERSIST | open_reason::MASS_WRITE,
            &["x.service", "system", "systemd", "etc", "/"],
            (7, 2),
        );
        let ev = events_of(&r, &mut mounts);
        assert!(
            matches!(&ev[0], Event::FileOpen { filename, flags: 1, .. } if filename == "/etc/systemd/system/x.service")
        );
        assert!(
            matches!(&ev[1], Event::MassWrite { count: 20, filename, overwrites: false, .. } if filename == "/etc/systemd/system/x.service")
        );
        // External audit POS-002: the overwrite threshold, alone or with
        // the write one on the same open, is one event that says so.
        for reason in [
            open_reason::MASS_OVERWRITE,
            open_reason::MASS_WRITE | open_reason::MASS_OVERWRITE,
        ] {
            let r = record(reason, &["a.docx", "nn", "home", "/"], (7, 2));
            let ev = events_of(&r, &mut mounts);
            assert_eq!(ev.len(), 1);
            assert!(
                matches!(&ev[0], Event::MassWrite { overwrites: true, filename, .. } if filename == "/home/nn/a.docx")
            );
        }
        let r = record(
            open_reason::PROBE,
            &["n0nce", "probe", "northnarrow", "/"],
            (9, 1),
        );
        assert!(
            matches!(&events_of(&r, &mut mounts)[0], Event::FileOpen { filename, .. } if filename == "/run/northnarrow/probe/n0nce")
        );
        let r = record(
            open_reason::CRED,
            &["credentials", ".aws", "alice", "home", "/"],
            (7, 2),
        );
        assert!(
            matches!(&events_of(&r, &mut mounts)[0], Event::Fim(fe) if fe.op == FimOp::Opened && fe.path == "/home/alice/.aws/credentials" && fe.modifier_comm == "cat")
        );
        // lot 340: a directory of a store opened (its listing) says so
        let mut r = record(
            open_reason::CRED,
            &["private-keys-v1.d", ".gnupg", "root", "/"],
            (7, 2),
        );
        r.flags = (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK) as u32;
        assert!(
            matches!(&events_of(&r, &mut mounts)[0], Event::Fim(fe) if fe.is_dir && fe.path == "/root/.gnupg/private-keys-v1.d")
        );
        r.flags = libc::O_RDONLY as u32;
        assert!(matches!(&events_of(&r, &mut mounts)[0], Event::Fim(fe) if !fe.is_dir));
        // An unknown root keeps the mount-relative path, marked (SNS-005).
        let r = record(open_reason::CRED, &["credentials", ".aws", "/"], (5, 5));
        assert!(
            matches!(&events_of(&r, &mut mounts)[0], Event::Fim(fe) if fe.path == "mnt[0:5:5]/.aws/credentials")
        );
    }

    /// Lot 376 (named): the opener's executable the kernel read at the open
    /// (`mm->exe_file`) travels with the `FileOpen` event — the posture tells
    /// `sudo`'s own read of `/etc/sudoers` by it while its exec is not in
    /// the lineage yet; a record without it says `(0, 0)`.
    #[test]
    fn the_opener_s_executable_travels_with_the_open() {
        let mut mounts = MountTable {
            loaded: Some(Instant::now()),
            ..MountTable::default()
        };
        let dev = (0x2d << 20) | 7;
        let mut r = record(open_reason::SENSITIVE, &["sudoers", "etc", "/"], (dev, 2));
        let image = |r: &OpenRecordRaw, mounts: &mut MountTable| match &events_of(r, mounts)[0] {
            Event::FileOpen { exe_file, .. } => *exe_file,
            other => panic!("{other:?}"),
        };
        assert_eq!(image(&r, &mut mounts), (0, 0));
        (r.exe_dev, r.exe_ino) = (0x80_0001, 4242);
        assert_eq!(image(&r, &mut mounts), (0x80_0001, 4242));
    }

    /// Lot 378 (named): the opener's cgroup v2 id the kernel read at the
    /// open travels with the `FileOpen` event — the posture tells the user's
    /// manager's `(sd-pam)` (its manager's own scope) by it when the manager
    /// is older than the agent; a record without it says 0.
    #[test]
    fn the_opener_s_cgroup_travels_with_the_open() {
        let mut mounts = MountTable {
            loaded: Some(Instant::now()),
            ..MountTable::default()
        };
        let dev = (0x2d << 20) | 7;
        let mut r = record(
            open_reason::SENSITIVE,
            &["login.defs", "etc", "/"],
            (dev, 2),
        );
        let cgroup = |r: &OpenRecordRaw, mounts: &mut MountTable| match &events_of(r, mounts)[0] {
            Event::FileOpen { cgroup_id, .. } => *cgroup_id,
            other => panic!("{other:?}"),
        };
        assert_eq!(cgroup(&r, &mut mounts), 0);
        r.cgroup = 8_675;
        assert_eq!(cgroup(&r, &mut mounts), 8_675);
    }

    /// External audit SNS-005: a record whose filesystem root no mount of
    /// the agent's namespace shows (a rootless container's overlay) never
    /// reads as a host path; the kernel's class travels with the event.
    #[test]
    fn unresolved_root_is_marked() {
        let mut mounts = MountTable {
            loaded: Some(Instant::now()),
            ..MountTable::default()
        };
        let dev = (0x2d << 20) | 7; // 45:7
        let r = record(
            open_reason::PERSIST,
            &["job", "cron.d", "etc", "/"],
            (dev, 256),
        );
        let ev = events_of(&r, &mut mounts);
        let Event::FileOpen {
            filename,
            kernel_class,
            ..
        } = &ev[0]
        else {
            panic!("{ev:?}")
        };
        assert_eq!(filename, "mnt[45:7:256]/etc/cron.d/job");
        assert_eq!(*kernel_class, open_reason::PERSIST);
        assert!(!path_is_exact(filename));
        let r = record(
            open_reason::CRED,
            &["credentials", ".aws", "root", "/"],
            (dev, 256),
        );
        let Event::Fim(fe) = &events_of(&r, &mut mounts)[0] else {
            panic!()
        };
        assert_eq!(fe.path, "mnt[45:7:256]/root/.aws/credentials");
        // the credential rules match by fragment and still see it
        assert!(fe.path.contains("/.aws/credentials"));
        assert_eq!(fe.owner_uid, None);
        // a walk that never reached a root keeps its own mark
        let mut r = record(open_reason::PERSIST, &["job", "cron.d"], (0, 0));
        r.path_truncated = 1;
        let Event::FileOpen { filename, .. } = &events_of(&r, &mut mounts)[0] else {
            panic!()
        };
        assert_eq!(filename, "…/cron.d/job");
        // a placed path is exact
        mounts.roots.insert((dev, 256), "/".into());
        let r = record(
            open_reason::PERSIST,
            &["job", "cron.d", "etc", "/"],
            (dev, 256),
        );
        let Event::FileOpen { filename, .. } = &events_of(&r, &mut mounts)[0] else {
            panic!()
        };
        assert_eq!(filename, "/etc/cron.d/job");
        assert!(path_is_exact(filename));
    }

    /// External audit SNS-006: a 31-byte component may be a longer name the
    /// kernel cut; it is marked and the path is not exact.
    #[test]
    fn long_component_is_marked() {
        let mut mounts = MountTable::default();
        mounts.roots.insert((7, 2), "/".into());
        mounts.loaded = Some(Instant::now());
        let long = "a-project-with-a-very-long-name"; // 31 bytes
        assert_eq!(long.len(), OPEN_PATH_SLOT_LEN - 1);
        let r = record(
            open_reason::CRED,
            &["credentials", ".aws", long, "home", "/"],
            (7, 2),
        );
        let Event::Fim(fe) = &events_of(&r, &mut mounts)[0] else {
            panic!()
        };
        assert_eq!(fe.path, format!("/home/{long}…/.aws/credentials"));
        assert!(!path_is_exact(&fe.path));
        // a slot with no NUL at all (never written by the kernel) is cut too
        let mut r = record(open_reason::PERSIST, &["x", "etc", "/"], (7, 2));
        r.path[..OPEN_PATH_SLOT_LEN].fill(b'b');
        let Event::FileOpen { filename, .. } = &events_of(&r, &mut mounts)[0] else {
            panic!()
        };
        assert_eq!(
            filename,
            &format!("/etc/{}…", "b".repeat(OPEN_PATH_SLOT_LEN - 1))
        );
        // 30 bytes fit whole
        let r = record(open_reason::PERSIST, &[&long[..30], "etc", "/"], (7, 2));
        let Event::FileOpen { filename, .. } = &events_of(&r, &mut mounts)[0] else {
            panic!()
        };
        assert_eq!(filename, &format!("/etc/{}", &long[..30]));
        assert!(path_is_exact(filename));
    }

    /// External audit SNS-006: a component the kernel could not read (an
    /// empty slot) is `?`, not an empty name that turns into `//`.
    #[test]
    fn failed_component_read_is_marked() {
        let mut mounts = MountTable::default();
        mounts.roots.insert((7, 2), "/".into());
        mounts.loaded = Some(Instant::now());
        let r = record(
            open_reason::CRITICAL,
            &["sshd_config", "", "etc", "/"],
            (7, 2),
        );
        let Event::FileOpen { filename, .. } = &events_of(&r, &mut mounts)[0] else {
            panic!()
        };
        assert_eq!(filename, "/etc/?/sshd_config");
        assert!(!path_is_exact(filename));
    }

    /// Lot 282, the review of #500 (C1): the crossing that needed files
    /// under 4 KiB is an overwrite mass write that says so — unless a
    /// crossing of files of 4 KiB or more (the process's, or its
    /// cgroup's) came with it — and every mass record carries the writer's
    /// cgroup, the unlink burst's included.
    #[test]
    fn small_file_crossing_and_cgroup_reach_the_events() {
        let mut mounts = MountTable::default();
        mounts.roots.insert((7, 2), "/".into());
        mounts.loaded = Some(Instant::now());
        let mut r = record(
            open_reason::MASS_OVERWRITE_SMALL,
            &["a.txt", "u", "home", "/"],
            (7, 2),
        );
        r.cgroup = 4242;
        let ev = events_of(&r, &mut mounts);
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert!(matches!(
            &ev[0],
            Event::MassWrite {
                overwrites: true,
                small_files: true,
                cgroup_window: false,
                cgroup_id: 4242,
                ..
            }
        ));
        r.reason = open_reason::MASS_OVERWRITE_SMALL | open_reason::MASS_OVERWRITE_CGROUP;
        assert!(matches!(
            &events_of(&r, &mut mounts)[0],
            Event::MassWrite {
                overwrites: true,
                small_files: false,
                cgroup_window: true,
                ..
            }
        ));
        r.reason = open_reason::MASS_WRITE;
        assert!(matches!(
            &events_of(&r, &mut mounts)[0],
            Event::MassWrite {
                overwrites: false,
                small_files: false,
                cgroup_id: 4242,
                ..
            }
        ));
        r.reason = open_reason::MASS_UNLINK;
        assert!(matches!(
            &events_of(&r, &mut mounts)[0],
            Event::FileBurst {
                kind: nn_model::FileBurstKind::Unlink,
                cgroup_id: 4242,
                ..
            }
        ));
    }

    /// Lot 283c: a crossing's own-data summary reaches its event — a mass
    /// write's and an unlink burst's; a rename burst carries none.
    #[test]
    fn the_own_data_summary_reaches_the_events() {
        use common::wire::open_sensor::own_data;
        let mut mounts = MountTable::default();
        mounts.roots.insert((7, 2), "/".into());
        mounts.loaded = Some(Instant::now());
        let mut r = record(
            open_reason::MASS_OVERWRITE,
            &[
                "2833",
                "16384",
                "base",
                "main",
                "16",
                "postgresql",
                "lib",
                "var",
                "/",
            ],
            (7, 2),
        );
        r.own = own_data::SERVICE;
        assert!(matches!(
            &events_of(&r, &mut mounts)[..],
            [Event::MassWrite {
                own_data: own_data::SERVICE,
                ..
            }]
        ));
        r.reason = open_reason::MASS_UNLINK;
        r.own = own_data::UNIT_BASE + 2;
        assert!(matches!(
            &events_of(&r, &mut mounts)[..],
            [Event::FileBurst {
                kind: nn_model::FileBurstKind::Unlink,
                own_data: 5,
                ..
            }]
        ));
        r.reason = open_reason::MASS_RENAME;
        assert!(matches!(
            &events_of(&r, &mut mounts)[..],
            [Event::FileBurst {
                kind: nn_model::FileBurstKind::RenameExtension,
                own_data: 0,
                ..
            }]
        ));
        r.reason = open_reason::MASS_OVERWRITE;
        r.own = own_data::NONE;
        assert!(matches!(
            &events_of(&r, &mut mounts)[..],
            [Event::MassWrite { own_data: 0, .. }]
        ));
    }

    /// Lot 283c: the service accounts' homes and the persons' caches, from
    /// the account database — never root's, never a shared directory.
    #[test]
    fn account_dirs_are_service_homes_and_persons_caches() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                      postgres:x:113:120::/var/lib/postgresql:/bin/bash\n\
                      redis:x:114:121::/var/lib/redis:/usr/sbin/nologin\n\
                      www-data:x:33:33::/var/www:/usr/sbin/nologin\n\
                      nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n\
                      alice:x:1000:1000::/home/alice:/bin/bash\n\
                      bob:x:1001:1001::/home/bob:/bin/zsh\n\
                      ci:x:1002:1002::/srv/ci:/usr/sbin/nologin\n\
                      shared:x:1003:1003::/tmp:/bin/bash\n\
                      rel:x:1004:1004::home/rel:/bin/bash\n";
        let (svc, caches) = account_dirs(passwd, 1000);
        assert_eq!(
            svc,
            vec![
                (PathBuf::from("/var/lib/postgresql"), 113),
                (PathBuf::from("/var/lib/redis"), 114),
                (PathBuf::from("/var/www"), 33),
                (PathBuf::from("/srv/ci"), 1002),
            ]
        );
        assert_eq!(
            caches,
            vec![
                (PathBuf::from("/home/alice/.cache"), 1000),
                (PathBuf::from("/home/bob/.cache"), 1001),
            ]
        );
    }

    /// Lot 283c: the own-data trees reach the kernel's rules — a tree of a
    /// service account only where its account owns it, a person's cache
    /// with its owner, a daemon's directory with its tag (a missing one
    /// under its parent; never through a symbolic link).
    #[test]
    fn own_data_trees_become_rules() {
        use common::wire::open_sensor::open_class::UNIT_TAG_MASK;
        let t = tempfile::TempDir::new().unwrap();
        let me = std::fs::metadata(t.path()).unwrap().uid();
        let dir = |p: &str| {
            let d = t.path().join(p);
            std::fs::create_dir_all(&d).unwrap();
            d
        };
        let key = |p: &Path| key_of(&std::fs::symlink_metadata(p).unwrap());
        let (lib, home, cache, data) = (dir("lib"), dir("svc"), dir("u/.cache"), dir("cd"));
        let shm = dir("shm");
        std::os::unix::fs::symlink(&data, t.path().join("link")).unwrap();
        let inputs = RuleInputs {
            svc_data: vec![
                (lib.clone(), None),
                (home.clone(), Some(me)),
                (dir("theirs"), Some(me.wrapping_add(1))),
            ],
            caches: vec![(cache.clone(), me), (t.path().join("v/.cache"), me)],
            shm: Some(shm.clone()),
            unit_dirs: vec![
                (format!("{}/", data.display()), 0),
                (format!("{}/run-k3s/", t.path().display()), 1),
                (format!("{}/link/", t.path().display()), 2),
                (format!("{}/a/b/", t.path().display()), 3),
                // lot 380: a second directory of the first one's unit
                (format!("{}/run-cd/", t.path().display()), 0),
            ],
            ..RuleInputs::default()
        };
        let set = RuleSet::build(&inputs);
        assert_eq!(set.inodes.get(&key(&lib)), Some(&TREE_SVC_DATA));
        assert_eq!(set.inodes.get(&key(&home)), Some(&TREE_SVC_DATA));
        assert_eq!(
            set.inodes.get(&key(&t.path().join("theirs"))),
            None,
            "another's"
        );
        assert_eq!(set.inodes.get(&key(&cache)), Some(&TREE_USER_CACHE));
        assert_eq!(set.inodes.get(&key(&shm)), Some(&TREE_SHM));
        assert_eq!(set.runtime.get(&key(&cache)), Some(&me));
        assert_eq!(set.inodes.get(&key(&data)), Some(&TREE_UNIT_DATA));
        let missing = ChildRuleKey {
            parent: key(t.path()),
            name: name32("run-k3s"),
        };
        assert_eq!(
            set.children.get(&missing),
            Some(&(TREE_UNIT_DATA | (1 << UNIT_TAG_SHIFT)))
        );
        // lot 380: the tag given, its unit's, not the directory's index
        let shared = ChildRuleKey {
            parent: key(t.path()),
            name: name32("run-cd"),
        };
        assert_eq!(set.children.get(&shared), Some(&TREE_UNIT_DATA));
        assert!(
            set.refused.iter().any(|r| r.contains("link")),
            "{:?}",
            set.refused
        );
        assert!(
            set.children
                .values()
                .all(|b| b & UNIT_TAG_MASK != 3 << UNIT_TAG_SHIFT),
            "a directory missing deeper waits"
        );
        assert!(!set.children.keys().any(|k| k.name == name32("a")));
    }

    /// External audit EBPF-011: the cgroup window's crossing is an
    /// overwrite mass write that names its window.
    #[test]
    fn cgroup_crossing_is_an_overwrite_mass_write() {
        let mut mounts = MountTable::default();
        mounts.roots.insert((7, 2), "/".into());
        mounts.loaded = Some(Instant::now());
        let mut r = record(
            open_reason::MASS_OVERWRITE_CGROUP,
            &["a.docx", "u", "home", "/"],
            (7, 2),
        );
        r.count = 40;
        let ev = events_of(&r, &mut mounts);
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert!(matches!(
            &ev[0],
            Event::MassWrite {
                count: 40,
                overwrites: true,
                cgroup_window: true,
                ..
            }
        ));
        let r = record(
            open_reason::MASS_OVERWRITE,
            &["a.docx", "u", "home", "/"],
            (7, 2),
        );
        assert!(matches!(
            &events_of(&r, &mut mounts)[0],
            Event::MassWrite {
                overwrites: true,
                cgroup_window: false,
                ..
            }
        ));
    }

    /// External audit EBPF-011: the depth-cap count is logged when it
    /// grows, at most once per interval, with what accumulated meanwhile.
    #[test]
    fn depth_cap_count_is_logged_once_per_interval() {
        let mut log = DepthCapLog::default();
        let t0 = Instant::now();
        assert_eq!(log.note(0, t0), None);
        assert_eq!(log.note(3, t0), Some(3));
        assert_eq!(log.note(10, t0 + Duration::from_secs(60)), None);
        assert_eq!(log.note(12, t0 + DEPTH_CAP_LOG_EVERY), Some(9));
        assert_eq!(log.note(12, t0 + 3 * DEPTH_CAP_LOG_EVERY), None);
    }

    /// Rule maps of fixed capacities, like the kernel's.
    #[derive(Default)]
    struct FakeMaps {
        cap: usize,
        inodes: HashMap<InodeKey, u32>,
        children: HashMap<ChildRuleKey, u32>,
        names: HashMap<[u8; 2 * OPEN_NAME_LEN], u32>,
        runtime: HashMap<InodeKey, u32>,
        /// Generation bumps that went through.
        generation: u32,
        /// External audit SNS-011: the slot behind them.
        slot: StubSlot,
        last: u32,
    }

    fn put<K: std::hash::Hash + Eq>(
        m: &mut HashMap<K, u32>,
        cap: usize,
        k: K,
        v: u32,
    ) -> Result<()> {
        if !m.contains_key(&k) && m.len() >= cap {
            return Err(anyhow!("E2BIG: map full"));
        }
        m.insert(k, v);
        Ok(())
    }

    impl RuleMaps for FakeMaps {
        fn insert_inode(&mut self, k: InodeKey, v: u32) -> Result<()> {
            put(&mut self.inodes, self.cap, k, v)
        }
        fn remove_inode(&mut self, k: InodeKey) -> Result<()> {
            self.inodes.remove(&k);
            Ok(())
        }
        fn insert_child(&mut self, k: ChildRuleKey, v: u32) -> Result<()> {
            put(&mut self.children, self.cap, k, v)
        }
        fn remove_child(&mut self, k: ChildRuleKey) -> Result<()> {
            self.children.remove(&k);
            Ok(())
        }
        fn insert_name(&mut self, k: [u8; 2 * OPEN_NAME_LEN], v: u32) -> Result<()> {
            put(&mut self.names, self.cap, k, v)
        }
        fn remove_name(&mut self, k: [u8; 2 * OPEN_NAME_LEN]) -> Result<()> {
            self.names.remove(&k);
            Ok(())
        }
        fn insert_runtime(&mut self, k: InodeKey, uid: u32) -> Result<()> {
            put(&mut self.runtime, self.cap, k, uid)
        }
        fn remove_runtime(&mut self, k: InodeKey) -> Result<()> {
            self.runtime.remove(&k);
            Ok(())
        }
        fn bump_generation(&mut self) -> Result<()> {
            bump_generation_in(&mut self.slot, &mut self.last)?;
            self.generation += 1;
            Ok(())
        }
    }

    fn ik(ino: u64) -> InodeKey {
        InodeKey { dev: 7, ino }
    }

    /// Two posture rules, one child and one name rule, two homes and two
    /// runtime directories.
    fn busy_set() -> RuleSet {
        let mut set = RuleSet::default();
        set.inodes.insert(ik(1), FILE_SENSITIVE);
        set.inodes.insert(ik(2), TREE_PERSIST | TREE_HOME);
        set.inodes.insert(ik(10), TREE_HOME);
        set.inodes.insert(ik(11), TREE_HOME);
        set.inodes.insert(ik(20), TREE_RUNTIME);
        set.inodes.insert(ik(21), TREE_RUNTIME);
        set.runtime.insert(ik(20), 1000);
        set.runtime.insert(ik(21), 1001);
        set.children.insert(
            ChildRuleKey {
                parent: ik(2),
                name: name32(".bashrc"),
            },
            FILE_PERSIST,
        );
        set.names.insert(name_key(".gnupg", ""), TREE_CRED);
        set
    }

    /// External audit SNS-007: a full map refused the first rule and the
    /// whole write stopped there — no other map written, no generation
    /// bump (stale cached classes), nothing to tell the caller what was in.
    #[test]
    fn apply_continues_and_bumps_generation_on_full_map() {
        let mut maps = FakeMaps {
            cap: 3,
            ..FakeMaps::default()
        };
        let set = busy_set();
        let a = apply_rules(&mut maps, &set, None);
        assert_eq!(
            maps.generation, 1,
            "the generation is bumped whatever failed"
        );
        assert_eq!(a.failed, 3);
        assert!(a.degraded());
        assert!(
            a.first_error
                .as_deref()
                .is_some_and(|e| e.contains("E2BIG"))
        );
        // the other maps were written past the refused inode rules
        assert_eq!(maps.children.len(), 1);
        assert_eq!(maps.names.len(), 1);
        // the posture's rules went in first, then a home
        let mut held: Vec<u64> = maps.inodes.keys().map(|k| k.ino).collect();
        held.sort();
        assert_eq!(held, vec![1, 2, 10]);
        // what the caller keeps is what the maps hold; a runtime owner
        // only where its directory rule went in (none here)
        assert_eq!(a.in_maps.inodes, maps.inodes);
        assert!(a.in_maps.runtime.is_empty() && maps.runtime.is_empty());
        assert_eq!(a.inserted, 3 + 1 + 1);
        // the next refresh tries the refused rules again
        maps.cap = 8;
        let b = apply_rules(&mut maps, &set, Some(&a.in_maps));
        assert!(!b.degraded());
        assert_eq!(b.in_maps, set);
        assert_eq!(maps.generation, 2);
        assert_eq!(maps.runtime.len(), 2);
    }

    /// External audit SNS-007: stale rules (logins gone) are removed before
    /// the new ones are written, so a full map frees itself.
    #[test]
    fn removals_free_room_before_inserts() {
        let mut maps = FakeMaps {
            cap: 4,
            ..FakeMaps::default()
        };
        let mut old = RuleSet::default();
        for i in 30..34 {
            old.inodes.insert(ik(i), TREE_RUNTIME);
        }
        assert!(!apply_rules(&mut maps, &old, None).degraded());
        let mut next = RuleSet::default();
        next.inodes.insert(ik(1), FILE_SENSITIVE);
        next.inodes.insert(ik(2), TREE_CRITICAL);
        next.inodes.insert(ik(30), TREE_RUNTIME);
        let a = apply_rules(&mut maps, &next, Some(&old));
        assert!(!a.degraded(), "{a:?}");
        assert_eq!(maps.inodes, next.inodes);
        assert_eq!(a.in_maps, next);
    }

    /// External audit SNS-007: one ERROR and one signed record when rules
    /// are first refused, not one per minute; a WARN when the count moves,
    /// an INFO when all fit again.
    #[test]
    fn rule_health_reports_once_per_change() {
        let mut h = RuleHealth::default();
        let ok = Applied::default();
        let bad = |n| Applied {
            failed: n,
            ..Applied::default()
        };
        assert_eq!(h.note(&ok), RuleHealthChange::Same);
        assert_eq!(h.note(&bad(3)), RuleHealthChange::Degraded);
        assert_eq!(h.note(&bad(3)), RuleHealthChange::Same);
        assert_eq!(h.note(&bad(5)), RuleHealthChange::Changed);
        assert_eq!(h.note(&ok), RuleHealthChange::Recovered);
        let generation_failed = Applied {
            generation_failed: true,
            ..Applied::default()
        };
        assert_eq!(h.note(&generation_failed), RuleHealthChange::Degraded);
    }

    /// External audit SNS-007: the kernel maps hold the sizes this side
    /// reports; about 300 logins fit with room to spare.
    #[test]
    fn rule_maps_hold_hundreds_of_runtime_directories() {
        assert_eq!(RULE_CAPACITY, (4096, 1024, 64, 4096));
        assert!(CRED_NAME_RULES.len() <= OPEN_NAME_RULES_MAX as usize);
        let mut set = busy_set();
        for uid in 0..300u64 {
            set.inodes.insert(ik(1000 + uid), TREE_RUNTIME);
            set.runtime.insert(ik(1000 + uid), uid as u32);
        }
        let mut maps = FakeMaps {
            cap: RUNTIME_UIDS_MAX.min(OPEN_RULES_MAX) as usize,
            ..FakeMaps::default()
        };
        assert!(!apply_rules(&mut maps, &set, None).degraded());
    }

    /// Review 86: a FILE_CAP record is one capability grant: the permitted
    /// set from `count` (low) and `flags` (high), the effective flag and
    /// the revision from `magic_etc` in `mode`.
    #[test]
    fn a_file_cap_record_is_a_capability_grant() {
        let mut mounts = MountTable::default();
        mounts.roots.insert((7, 2), "/".into());
        mounts.loaded = Some(Instant::now());
        let mut r = record(
            open_reason::FILE_CAP,
            &["catcap", "lab48", "opt", "/"],
            (7, 2),
        );
        r.count = 1 << 2; // cap_dac_read_search
        r.flags = 1 << (39 - 32); // cap_bpf
        r.mode = 0x0200_0001; // revision 2, effective
        let ev = events_of(&r, &mut mounts);
        assert_eq!(ev.len(), 1, "{ev:?}");
        let Event::Fim(fe) = &ev[0] else {
            panic!("{ev:?}")
        };
        assert_eq!(fe.op, FimOp::CapabilitySet);
        assert_eq!(fe.path, "/opt/lab48/catcap");
        assert_eq!(
            fe.capability,
            Some(FileCapability {
                permitted: (1 << 2) | (1 << 39),
                effective: true,
                namespaced: false,
            })
        );
        r.mode = 0x0300_0000; // revision 3: namespaced, not effective
        let Event::Fim(fe) = &events_of(&r, &mut mounts)[0] else {
            panic!()
        };
        let cap = fe.capability.unwrap();
        assert!(cap.namespaced && !cap.effective);
    }

    /// A FUSE file system mounted over `target` in the caller's user and
    /// mount namespaces (uid and gid 0 mapped there), whose daemon never
    /// answers: its descriptor, which aborts the connection when dropped.
    fn fuse_over(target: &Path) -> Option<std::fs::File> {
        use std::os::fd::AsRawFd;
        let fuse = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/fuse")
            .ok()?;
        let opts = std::ffi::CString::new(format!(
            "fd={},rootmode=40000,user_id=0,group_id=0",
            fuse.as_raw_fd()
        ))
        .ok()?;
        let t = std::ffi::CString::new(target.as_os_str().as_encoded_bytes()).ok()?;
        // SAFETY: NUL-terminated strings; the options name our descriptor.
        let ok = unsafe {
            libc::mount(
                c"nntest".as_ptr(),
                t.as_ptr(),
                c"fuse".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                opts.as_ptr().cast(),
            )
        } == 0;
        ok.then_some(fuse)
    }

    /// Lot 353 (re-check 1 of #563, N1, named; the re-check's probe 3): a
    /// FUSE mounted over `/proc` that never answers. The rule refresh's
    /// carve-outs `/proc/` and `/sys/` are placed at once, beneath the
    /// roots the start anchored (the kernel's `/proc` and `/sys`, never the
    /// FUSE: a write under it is counted) — the walk from `/` was held by
    /// the `fstat` of the FUSE root. And a refresh whose build a second
    /// FUSE holds (over a daemon's directory it walks by path) is
    /// unjudged within the deadline, on its own thread
    /// ([`PumpThread::every`]), while a runtime with one worker keeps
    /// answering.
    #[test]
    fn a_fuse_over_proc_does_not_hold_the_rule_refresh() {
        // lot M16: its namespace child forks in a test process of its own
        if !crate::fuse_testing::alone() {
            return;
        }
        let _ = antitamper_bpf::kernel_roots::init();
        let want = |p: &str| antitamper_bpf::kernel_roots::symlink_metadata(p).map(|m| key_of(&m));
        let (Ok(proc_key), Ok(sys_key)) = (want("/proc"), want("/sys")) else {
            crate::fuse_testing::missing("the views are not anchored here");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let held = dir.path().join("held");
        std::fs::create_dir(&held).unwrap();
        // SAFETY: plain getters.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let rc = crate::anchored::testing::in_userns(|| {
            let w = |p: &str, s: String| std::fs::write(p, s).is_ok();
            if !(w("/proc/self/setgroups", "deny".into())
                && w("/proc/self/uid_map", format!("0 {uid} 1"))
                && w("/proc/self/gid_map", format!("0 {gid} 1")))
            {
                return 99;
            }
            let Some(over_proc) = fuse_over(Path::new("/proc")) else {
                return 99; // no FUSE in a user namespace here
            };
            // 1. the carve-outs, at once, the kernel's own views
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let key = |p: &str| match place_carveout(Path::new(p)) {
                    Ok(CarveoutPlace::Dir(m)) => Some(key_of(&m)),
                    _ => None,
                };
                let _ = tx.send((key("/proc/"), key("/sys/")));
            });
            match rx.recv_timeout(Duration::from_secs(3)) {
                Ok((Some(p), Some(s))) if p == proc_key && s == sys_key => {}
                Ok(_) => return 10,  // placed elsewhere, or not placed
                Err(_) => return 11, // held by the FUSE over /proc
            }
            // 2. a build held by a FUSE over a daemon's directory: unjudged,
            // off the runtime, which answers meanwhile
            let Some(over_dir) = fuse_over(&held) else {
                return 12;
            };
            let reader = crate::state_read::TimedReader::new(Duration::from_millis(500), 1);
            let mut refresh = RuleRefresh::new(OpenSensorExtras {
                carveout: Vec::new(),
                unit_dirs: vec![(format!("{}/data", held.display()), 0)],
            });
            let (rtx, rrx) = std::sync::mpsc::channel();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let answered = rt.block_on(async move {
                let Ok(t) = crate::sensors::pump::PumpThread::every(
                    "rules_test",
                    Duration::from_millis(50),
                    move || {
                        let built = refresh.next(&reader).is_some();
                        let _ = rtx.send((built, refresh.unjudged()));
                    },
                ) else {
                    return None;
                };
                // the one worker answers ten 20 ms timers while the
                // refresh is held
                let started = Instant::now();
                for _ in 0..10 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let took = started.elapsed();
                Some((t, took))
            });
            let Some((t, took)) = answered else {
                return 13;
            };
            if took > Duration::from_secs(1) {
                return 14; // the runtime was held
            }
            let first = rrx.recv_timeout(Duration::from_secs(3));
            t.stop();
            drop(over_dir);
            drop(over_proc);
            match first {
                Ok((false, true)) => 0,
                Ok(_) => 15,  // judged although its build was held
                Err(_) => 16, // the refresher itself was held
            }
        });
        if let Some(rc) = crate::fuse_testing::ran(rc) {
            assert_eq!(rc, 0, "the child failed (see the codes)");
        }
    }

    /// A credential file's owner under a FUSE that answers nothing (laid
    /// by the opener over its own directory, `allow_other`) is `None` at
    /// once — the rule reports only — never a wait of the open pump; a file
    /// beside it is read, by a link to it too.
    #[test]
    fn a_credential_owner_under_a_fuse_that_does_not_answer_is_not_waited_for() {
        let rc = crate::fuse_testing::answers_beside_a_held_fuse(|held| {
            let Ok(f) = tempfile::NamedTempFile::new() else {
                return false;
            };
            let Ok(m) = f.as_file().metadata() else {
                return false;
            };
            let key = InodeKey {
                dev: stat_dev_to_kernel_dev(m.dev()),
                ino: m.ino(),
            };
            let t0 = Instant::now();
            let covered = owner_of(&format!("{}/x", held.display()), key, 1000);
            let took = t0.elapsed();
            let beside = owner_of(&f.path().to_string_lossy(), key, 1000);
            let link = f.path().with_extension("link");
            let linked = std::os::unix::fs::symlink(f.path(), &link)
                .ok()
                .and_then(|()| owner_of(&link.to_string_lossy(), key, 1000));
            let _ = std::fs::remove_file(&link);
            eprintln!("covered {covered:?} in {took:?}, beside {beside:?}, linked {linked:?}");
            covered.is_none()
                && took < Duration::from_millis(300)
                && beside == Some(m.uid())
                && linked == beside
        });
        if let Some(rc) = rc {
            assert_eq!(rc, 0, "answered (0), not held (5) nor wrong (1)");
        }
    }
}
