//! Lot 2.4b: an upgrade's successors — the role binaries it staged.
//!
//! An upgrade keeps this agent's deny hooks pinned and enforcing until the
//! new agent has attached and verified its own (the handover:
//! `antitamper_bpf::handover_dir`). The new binaries are other inodes, and
//! the hooks take a process for the agent's or the watchdog's role by its
//! executable's inode (`OWN_EXE_INODES`, frozen at the registration): a new
//! agent they did not know would be a stranger to them — its early
//! registration, its loads and its pin lock refused. So, inside the signed
//! trusted-installer window, a member (the upgrade's script) names the two
//! staged binaries before it asks the controlled stop, and the agent writes
//! them into `SUCCESSOR_EXE_INODES` (by role) and marks them in the pinned
//! `EXEC_MARKS` (`MARK_ROLE`): the hooks it leaves behind take them for the
//! roles' successors. A window closed without the stop clears them.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use aya::maps::{HashMap, MapData};
use parking_lot::Mutex;

use super::filesystem::{AyaInodeKey, stat_dev_to_kernel_dev};
use common::wire::InodeKey;

/// The eBPF object's map of the staged successors.
pub const SUCCESSOR_MAP_NAME: &str = "SUCCESSOR_EXE_INODES";

/// The roles, as `OWN_EXE_INODES` values them.
pub const ROLE_WATCHDOG: u8 = 1;
pub const ROLE_AGENT: u8 = 2;

static MAP: OnceLock<Mutex<HashMap<MapData, AyaInodeKey, u8>>> = OnceLock::new();

/// What was written: each successor's inode, role and path.
static STAGED: Mutex<Vec<Successor>> = Mutex::new(Vec::new());

/// One staged successor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Successor {
    pub key: InodeKey,
    pub role: u8,
    pub path: PathBuf,
}

/// What a file looks like to the checks: owner, mode, device, inode,
/// regular (not a symbolic link).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFacts {
    pub uid: u32,
    pub mode: u32,
    pub dev: u64,
    pub ino: u64,
    pub regular: bool,
}

impl FileFacts {
    /// The facts of `path`, a symbolic link not followed.
    pub fn of(path: &Path) -> std::io::Result<FileFacts> {
        let m = antitamper_bpf::kernel_roots::symlink_metadata(path)?;
        Ok(FileFacts {
            uid: m.uid(),
            mode: m.mode(),
            dev: m.dev(),
            ino: m.ino(),
            regular: m.file_type().is_file(),
        })
    }
}

/// The successor `path` may be for `role`, beside `installed` (the role's
/// binary as this agent runs it: the upgrade renames the staged file over
/// it, so it must be in the same directory and on the same device) —
/// `facts` read for each by `stat`. Pure: what is checked is tested once.
pub fn judge(
    role: u8,
    path: &Path,
    installed: &Path,
    stat: impl Fn(&Path) -> std::io::Result<FileFacts>,
) -> Result<Successor, String> {
    let what = if role == ROLE_AGENT {
        "the agent's successor"
    } else {
        "the watchdog's successor"
    };
    if !path.is_absolute() {
        return Err(format!("{what} {} is not an absolute path", path.display()));
    }
    if path.parent() != installed.parent() {
        return Err(format!(
            "{what} {} is not beside {} (the upgrade renames it over that file)",
            path.display(),
            installed.display()
        ));
    }
    if path == installed {
        return Err(format!(
            "{what} {} is the installed binary itself",
            path.display()
        ));
    }
    let f = stat(path).map_err(|e| format!("{what} {}: {e}", path.display()))?;
    let i = stat(installed).map_err(|e| format!("{}: {e}", installed.display()))?;
    if !f.regular {
        return Err(format!("{what} {} is not a regular file", path.display()));
    }
    if f.uid != 0 || f.mode & 0o022 != 0 {
        return Err(format!(
            "{what} {} is not root's, or others may write it (uid {}, mode {:o})",
            path.display(),
            f.uid,
            f.mode & 0o7777
        ));
    }
    if f.dev != i.dev {
        return Err(format!(
            "{what} {} is on another file system than {}",
            path.display(),
            installed.display()
        ));
    }
    Ok(Successor {
        key: InodeKey {
            dev: stat_dev_to_kernel_dev(f.dev),
            ino: f.ino,
        },
        role,
        path: path.to_path_buf(),
    })
}

/// The map taken out of the loaded object (after its id was recorded for
/// the BPF guard: `BpfGuard::remember_loaded_maps`).
pub fn install_kernel_map(map: HashMap<MapData, AyaInodeKey, u8>) {
    let _ = MAP.set(Mutex::new(map));
}

/// Write `successors` (replacing any earlier ones): into the kernel's map
/// by role, and marked in the pinned `EXEC_MARKS` of `pin_root`. The
/// successors written, or why not (nothing is left half written: an
/// entry written before a failure is removed again).
pub fn stage(pin_root: Option<&Path>, successors: Vec<Successor>) -> Result<usize, String> {
    let lock = MAP
        .get()
        .ok_or_else(|| format!("{SUCCESSOR_MAP_NAME} is not held by this start"))?;
    clear();
    {
        let mut map = lock.lock();
        for s in &successors {
            if let Err(e) = map.insert(&AyaInodeKey(s.key), &s.role, 0) {
                for w in &successors {
                    let _ = map.remove(&AyaInodeKey(w.key));
                }
                return Err(format!("{SUCCESSOR_MAP_NAME}: {}: {e}", s.path.display()));
            }
        }
    }
    *STAGED.lock() = successors;
    if let Some(root) = pin_root {
        if let Err(e) = super::bpf_defense::mark_successors(root, &images()) {
            clear();
            return Err(format!("marking the successors: {e}"));
        }
    }
    Ok(STAGED.lock().len())
}

/// The successors staged now, as role images (what the role marks keep).
pub fn images() -> Vec<(InodeKey, &'static str)> {
    STAGED
        .lock()
        .iter()
        .map(|s| (s.key, "an upgrade's staged successor"))
        .collect()
}

/// The successors staged now.
pub fn staged() -> Vec<Successor> {
    STAGED.lock().clone()
}

/// Forget the successors: removed from the kernel's map (their marks go
/// at the next refresh of the role marks, which no longer keeps them).
pub fn clear() {
    let gone: Vec<Successor> = std::mem::take(&mut *STAGED.lock());
    if let Some(lock) = MAP.get() {
        let mut map = lock.lock();
        for s in gone {
            let _ = map.remove(&AyaInodeKey(s.key));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(uid: u32, mode: u32, dev: u64, ino: u64, regular: bool) -> FileFacts {
        FileFacts {
            uid,
            mode,
            dev,
            ino,
            regular,
        }
    }

    /// Named test (lot 2.4b): a staged successor is accepted only beside
    /// the installed binary, root's, not writable by others, a regular file
    /// on the same device — each refusal says why.
    #[test]
    fn a_successor_is_root_s_staged_file_beside_the_role_binary() {
        let installed = Path::new("/usr/local/bin/northnarrow-agent");
        let staged = Path::new("/usr/local/bin/northnarrow-agent.nn-new");
        let stat = |good: FileFacts| {
            move |p: &Path| {
                if p == installed {
                    Ok(facts(0, 0o100755, 2049, 10, true))
                } else {
                    Ok(good)
                }
            }
        };
        let ok = judge(
            ROLE_AGENT,
            staged,
            installed,
            stat(facts(0, 0o100755, 2049, 77, true)),
        )
        .unwrap();
        assert_eq!((ok.role, ok.key.ino), (ROLE_AGENT, 77));
        for (path, f, why) in [
            (
                Path::new("bin/x"),
                facts(0, 0o100755, 2049, 77, true),
                "not an absolute path",
            ),
            (
                Path::new("/tmp/northnarrow-agent.nn-new"),
                facts(0, 0o100755, 2049, 77, true),
                "not beside",
            ),
            (
                installed,
                facts(0, 0o100755, 2049, 10, true),
                "the installed binary itself",
            ),
            (
                staged,
                facts(0, 0o100755, 2049, 77, false),
                "not a regular file",
            ),
            (staged, facts(1000, 0o100755, 2049, 77, true), "not root's"),
            (staged, facts(0, 0o100775, 2049, 77, true), "not root's"),
            (staged, facts(0, 0o100757, 2049, 77, true), "not root's"),
            (
                staged,
                facts(0, 0o100755, 2050, 77, true),
                "another file system",
            ),
        ] {
            let e = judge(ROLE_AGENT, path, installed, stat(f)).unwrap_err();
            assert!(e.contains(why), "{path:?}: {e}");
        }
        let missing = |p: &Path| {
            if p == installed {
                Ok(facts(0, 0o100755, 2049, 10, true))
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            }
        };
        assert!(
            judge(ROLE_WATCHDOG, staged, installed, missing)
                .unwrap_err()
                .contains("watchdog")
        );
    }

    /// Named test (lot 2.4b): with no map held, nothing is staged and the
    /// refusal says so; the successors' images are the staged ones.
    #[test]
    fn nothing_is_staged_without_the_kernel_map() {
        if MAP.get().is_some() {
            return;
        }
        let s = Successor {
            key: InodeKey { dev: 1, ino: 2 },
            role: ROLE_AGENT,
            path: PathBuf::from("/usr/local/bin/northnarrow-agent.nn-new"),
        };
        assert!(stage(None, vec![s]).unwrap_err().contains("not held"));
        assert!(images().is_empty());
        assert!(staged().is_empty());
    }
}
