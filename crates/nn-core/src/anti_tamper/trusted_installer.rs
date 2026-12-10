//! The trusted-installer window's vocabulary (FIM-009 self-upgrade, §15.1;
//! lab PR 225): the agent's own systemd units, the only ones whose
//! NN-L-FIM-009 verdict an open window downgrades, and who opened a window
//! and until when.
//!
//! R08b (lab PR 251): cut verbatim from the agent's
//! `anti_tamper::trusted_installer`, which re-exports both and keeps the
//! window itself — its kernel half (`FS_GRANT`, `KILL_GRANT`), its signed
//! close, its clock — until R04b splits the window from its kernel sync.
//! The rules that read them move to nn-core; they reach the window through
//! their host ([`crate::posture::host::PostureAgent::InstallerWindow`]).
//! R10 (lab PR 259): the window's ceiling too, which the agent clamps a
//! signed grant to and nn-admin clamps `--window-secs` to before it signs
//! (`MAX_TRUSTED_INSTALLER_WINDOW_SECS`, cut verbatim; the agent's module
//! re-exports it).

/// The agent's OWN systemd unit paths — the ONLY units whose
/// `NN-L-FIM-009` verdict the override downgrades. A write to any other
/// unit path still trips `KillProcess` even inside an open window. These
/// are the canonical install locations (`deploy/install.sh` copies the
/// units to `/etc/systemd/system/`).
pub const OWN_SYSTEMD_UNITS: &[&str] = &[
    "/etc/systemd/system/northnarrow-agent.service",
    "/etc/systemd/system/northnarrow-watchdog.service",
    // Review 26: a distro package ships the units in the vendor
    // directory. On a merged-/usr host the FIM sensor may report that
    // directory through either spelling.
    "/usr/lib/systemd/system/northnarrow-agent.service",
    "/usr/lib/systemd/system/northnarrow-watchdog.service",
    "/lib/systemd/system/northnarrow-agent.service",
    "/lib/systemd/system/northnarrow-watchdog.service",
    // Lab PR 216: the watchdog's `OnFailure=` handler.
    "/etc/systemd/system/northnarrow-watchdog-failed.service",
    "/usr/lib/systemd/system/northnarrow-watchdog-failed.service",
    "/lib/systemd/system/northnarrow-watchdog-failed.service",
    // Lot 273d: the units' slice.
    "/etc/systemd/system/northnarrow.slice",
    "/usr/lib/systemd/system/northnarrow.slice",
    "/lib/systemd/system/northnarrow.slice",
];

/// Lot 273d (round 17's C111): our units' drop-in directories under the
/// unit directories NN-L-FIM-009 watches. A drop-in written in one of them
/// inside an open window is the operator's configuration — judged at the
/// window's close (`own_dropins`), never a reason to kill its writer.
pub const OWN_UNIT_DROPIN_DIRS: &[&str] = &[
    "northnarrow-agent.service.d",
    "northnarrow-watchdog.service.d",
    "northnarrow-.service.d",
    "northnarrow.slice.d",
];

/// `path` is a drop-in of our units: `<unit dir>/<one of
/// [`OWN_UNIT_DROPIN_DIRS`]>/<name>.conf`, one level deep, no `.` or `..`.
pub fn is_own_unit_dropin(path: &str) -> bool {
    [
        "/etc/systemd/system/",
        "/usr/lib/systemd/system/",
        "/lib/systemd/system/",
    ]
    .iter()
    .filter_map(|p| path.strip_prefix(p))
    .any(|rest| match rest.split_once('/') {
        Some((dir, name)) => {
            OWN_UNIT_DROPIN_DIRS.contains(&dir)
                && name.ends_with(".conf")
                && !name.contains('/')
                && name != ".conf"
                && !name.starts_with('.')
        }
        None => false,
    })
}

/// Lab PR 225: who opened the current window and when it ends — named in
/// the records the window sanctions (a stop or restart of the agent's own
/// units, NN-L-EVA-001 at Low: [`crate::impair`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowGrant {
    /// Fingerprint of the admin key whose signed grant opened the window.
    pub key_id: String,
    /// The window's deadline, wall clock (UTC, RFC 3339 to the second).
    pub expires_at: String,
    /// Lot 278: the installer the window was granted to — the process that
    /// ran `nn-admin trusted-installer-grant` (the requester's parent) —
    /// when the agent could tell it. R009 records, at Low, what that
    /// process's own tree executes from a home or `/tmp` while the window
    /// is open, after the grant: the tree by lineage from that process
    /// (its pid and its start), never by a name or a path.
    pub grantee: Option<WindowGrantee>,
}

/// Lot 278: the process a trusted-installer window was granted to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowGrantee {
    pub pid: u32,
    /// Its start, `starttime` (field 22) of `/proc/<pid>/stat`, in clock
    /// ticks since boot: with the pid, the process itself (a pid reused
    /// since names another start).
    pub start_ticks: u64,
    /// When the window was granted to it (`CLOCK_MONOTONIC` ns, the clock
    /// of the exec events): what its tree executed before is not covered.
    pub granted_ns: u64,
}

/// Hard ceiling on a grant window. A grant whose `window_secs` exceeds
/// this is clamped down — a captured or fat-fingered grant can never
/// hold the FS pin open longer than this, and the operator lifecycle
/// (arm → install → `systemctl restart`) closes it far sooner in
/// practice. 10 minutes is generous for an in-place upgrade.
pub const MAX_TRUSTED_INSTALLER_WINDOW_SECS: u32 = 600;

// ── Lot 2.3b: the window per process tree, the user flows ──────────────
//
// The decisions of the flows that need no host: `nn-admin window-run`'s
// environment, the admission policy's shapes of a root, the system code the
// window freezes against outsiders, our units' enablement links a lease may
// name, and PID 1's environment. The design:
// `docs/design/ANTITAMPER_TRUST_MODEL.md`, "Trusted-installer window per
// process tree", sections 1 to 3.

/// `nn-admin window-run`'s `PATH`: the system default, whatever the
/// caller's was (a directory a user can write is never searched).
pub const WINDOW_RUN_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The variables `nn-admin window-run` passes to its command, besides
/// [`WINDOW_RUN_PATH`] and the `LC_*` family; every other is dropped. The
/// terminal, the locale and the user's identity; the key `install.sh` signs
/// a rollback's window with (`NN_GRANT_KEY`); and the non-interactive
/// switches of the package tools (`DEBIAN_FRONTEND`, `DEBIAN_PRIORITY`,
/// `DEBCONF_NONINTERACTIVE_SEEN`). None of them is a variable the
/// kernel's eviction rule judges dangerous (a ratchet holds it): a root
/// login shell's exported functions (`BASH_FUNC_which%%` on RHEL), its
/// options and the loader's variables never reach the command.
pub const WINDOW_RUN_ENV_KEPT: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "TERM",
    "LANG",
    "LANGUAGE",
    "TZ",
    "NO_COLOR",
    "NN_GRANT_KEY",
    "DEBIAN_FRONTEND",
    "DEBIAN_PRIORITY",
    "DEBCONF_NONINTERACTIVE_SEEN",
    // the review of #654 (P3-3): a package manager behind a proxy
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
];

/// The fix round of #654 (P2-4): what `window-run` always sets — no
/// user site directory for Python (`HOME`'s `~/.local/lib/python3*`: its
/// `.pth` files run at every start).
pub const WINDOW_RUN_ENV_SET: &[(&str, &str)] = &[("PYTHONNOUSERSITE", "1")];

/// The longest value [`window_run_env`] passes on (a longer one is dropped:
/// the kernel's eviction rule reads a bounded environment).
pub const WINDOW_RUN_ENV_VALUE_MAX: usize = 1024;

/// The environment `nn-admin window-run` gives its command, from the
/// caller's `vars`: [`WINDOW_RUN_PATH`], the kept names
/// ([`WINDOW_RUN_ENV_KEPT`]) and the `LC_*` locale variables, each with a
/// value no longer than [`WINDOW_RUN_ENV_VALUE_MAX`] and free of NUL; every
/// other variable is dropped. Sorted by name, one value per name.
pub fn window_run_env<I>(vars: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (String, String)>,
{
    let locale = |k: &str| {
        k == "LANG"
            || k == "LANGUAGE"
            || (k.len() > 3
                && k.starts_with("LC_")
                && k[3..].bytes().all(|b| b.is_ascii_uppercase() || b == b'_'))
    };
    let mut out: std::collections::BTreeMap<String, String> = vars
        .into_iter()
        .filter(|(k, v)| {
            (WINDOW_RUN_ENV_KEPT.contains(&k.as_str()) || locale(k))
                && v.len() <= WINDOW_RUN_ENV_VALUE_MAX
                && !v.contains('\0')
                // a locale named by a path, a time zone read from a file of
                // the caller's choosing: the C library would load them
                && !(locale(k) && v.contains('/'))
                && !(k == "TZ" && (v.starts_with('/') || v.starts_with(':') || v.contains("..")))
        })
        .collect();
    out.insert("PATH".to_string(), WINDOW_RUN_PATH.to_string());
    for (k, v) in WINDOW_RUN_ENV_SET {
        out.insert((*k).to_string(), (*v).to_string());
    }
    out.into_iter().collect()
}

/// Our package's name in the package managers' databases.
pub const OUR_PACKAGE: &str = "northnarrow";

/// The system directories a root's or a line's shell is read from.
const SYSTEM_BIN_DIRS: &[&str] = &["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"];

/// The shells our scripts and the package scriptlets run under.
const SHELLS: &[&str] = &["sh", "bash", "dash"];

/// Whether `exe` (`/proc/<pid>/exe`, resolved) is a system shell — a
/// script root's, or a scriptlet's between a package manager and
/// `nn-admin`.
pub fn is_system_shell(exe: &str) -> bool {
    SYSTEM_BIN_DIRS.iter().any(|d| {
        exe.strip_prefix(d)
            .is_some_and(|name| SHELLS.contains(&name))
    })
}

/// The fix round of #654 (decision 7): a script root's operations — what
/// our scripts do under a window: `install.sh`'s install, its upgrade
/// (`--upgrade`, `--package-configure`: its rollback inside it) and its
/// package stop (`--package-stop`), and `uninstall.sh`'s removal.
pub const SCRIPT_OPERATIONS: &[&str] = &["install", "upgrade", "stop", "uninstall"];

/// The fix round of #654 (decision 7, the adversarial review's n. 28): what
/// a script root runs — the shell `exe` with its command line `argv`, read
/// by the one reader of an interpreter's options
/// (`posture::script_args::runs_of`) — the script it names and the
/// operation ([`SCRIPT_OPERATIONS`]) our script's own flags ask for. `Err`
/// for a shell given code (`-c`, `-s`), one running no script or whose
/// options are not understood, a script that is not one of ours
/// (`install.sh`, `uninstall.sh`), or a mode that needs no window
/// (`--package-verify`, `--help`).
pub fn script_operation(
    exe: &std::path::Path,
    argv: &[String],
) -> std::result::Result<(String, &'static str), String> {
    use crate::posture::script_args::{Runs, runs_of};
    let script = match runs_of(exe, argv) {
        Runs::Script(s) => s.to_string(),
        Runs::Code => {
            return Err("the shell is given code (-c, -s): not a script's run".to_string());
        }
        Runs::Inline => return Err("the shell runs no script".to_string()),
        Runs::Unknown(_) => return Err("the shell's options are not understood".to_string()),
    };
    let name = script.rsplit('/').next().unwrap_or(&script);
    // our script's own flags: what follows the script on its command line
    let rest: Vec<&str> = argv
        .iter()
        .skip_while(|a| a.as_str() != script)
        .skip(1)
        .map(String::as_str)
        .collect();
    let has = |flags: &[&str]| rest.iter().any(|a| flags.contains(a));
    let op = match name {
        "install.sh" if has(&["--package-verify", "--help", "-h"]) => {
            return Err("install.sh's verify or help needs no window".to_string());
        }
        "install.sh" if has(&["--upgrade", "--package-configure"]) => "upgrade",
        "install.sh" if has(&["--package-stop"]) => "stop",
        "install.sh" => "install",
        "uninstall.sh" if has(&["--help", "-h"]) => {
            return Err("uninstall.sh's help needs no window".to_string());
        }
        "uninstall.sh" => "uninstall",
        other => {
            return Err(format!(
                "the script {other} is not one of ours (install.sh, uninstall.sh)"
            ));
        }
    };
    Ok((script, op))
}

/// The package managers whose process may root a window for our package's
/// scriptlet: their packaged binaries.
const PACKAGE_MANAGERS: &[&str] = &[
    "/usr/bin/dpkg",
    "/usr/bin/rpm",
    "/usr/bin/dnf5",
    "/usr/bin/microdnf",
    "/usr/bin/zypper",
];

/// dnf and yum before dnf5 are Python programs: the process runs the
/// interpreter, the program is its first argument.
const PYTHON_PACKAGE_MANAGERS: &[&str] = &[
    "/usr/bin/dnf",
    "/usr/bin/dnf-3",
    "/usr/bin/yum",
    "/bin/dnf",
    "/bin/yum",
];

/// The package manager `exe` (resolved) running `cmdline` is, by its
/// packaged program: `dpkg`, `rpm`, … — `None` for any other process.
pub fn package_manager(exe: &str, cmdline: &[String]) -> Option<&'static str> {
    let usr = |p: &str| {
        p.strip_prefix("/usr")
            .filter(|r| r.starts_with('/'))
            .map(str::to_string)
    };
    if let Some(m) = PACKAGE_MANAGERS
        .iter()
        .find(|m| **m == exe || usr(m).as_deref() == Some(exe))
    {
        return m.rsplit('/').next();
    }
    let python = ["/usr/bin/", "/usr/libexec/"].iter().any(|d| {
        exe.strip_prefix(d).is_some_and(|n| {
            (n.starts_with("python3") || n.starts_with("platform-python")) && !n.contains('/')
        })
    });
    if !python {
        return None;
    }
    let prog = cmdline.get(1)?;
    PYTHON_PACKAGE_MANAGERS
        .iter()
        .find(|m| **m == prog.as_str())
        .and_then(|m| m.rsplit('/').next())
}

/// Whether the environment `env` (`/proc/<pid>/environ`'s `NAME=value`
/// entries) is that of a scriptlet of our package: dpkg's
/// `DPKG_MAINTSCRIPT_PACKAGE`, or rpm's `RPM_PACKAGE_NAME`, naming
/// [`OUR_PACKAGE`].
pub fn is_our_scriptlet_env<'a, I>(env: I) -> bool
where
    I: IntoIterator<Item = &'a str>,
{
    env.into_iter().any(|e| {
        matches!(
            e.split_once('='),
            Some(("DPKG_MAINTSCRIPT_PACKAGE" | "RPM_PACKAGE_NAME", v)) if v == OUR_PACKAGE
        )
    })
}

/// The system code a window freezes against every process outside its
/// tree (the design's section 3, "The system's code is frozen"), and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freeze {
    /// The object and everything below it (the kernel walks up to
    /// [`FREEZE_WALK`] directories from what is changed).
    Subtree,
    /// Only the object itself: it is not renamed, removed or replaced (an
    /// ancestor of a frozen subtree; a file of the loader's configuration).
    SelfOnly,
    /// The fix round of #654 (P2-2, decision 6): a system prefix — the
    /// code-class objects below it, at any depth (root-owned regular
    /// files, executable or named as code: shared objects, kernel modules,
    /// the interpreters' modules and `.pth` files;
    /// `common::window_tree::code_object`). Nothing else below it, and not
    /// the prefix itself: never a name mark.
    Code,
    /// The review of #685 (F1): `/` alone — never the freeze's walk (a
    /// fresh mount namespace's `mount --make-rslave /`, a mount over it, a
    /// rename: none changes the code a running process reaches), only the
    /// unmount judge's: a lazy unmount of a copy of it (an rbind made
    /// before the window) that takes the copies of the covers with it, and
    /// reaches the originals by propagation (`common::wire::FROZEN_HOLD`).
    /// Never a name mark.
    Held,
}

/// How many directories the kernel walks up from the object an outsider
/// changes, looking for a frozen subtree (`common::window_tree`'s): to the
/// file system's root, at most this many; a walk cut short refuses code.
pub const FREEZE_WALK: usize = common::window_tree::FREEZE_WALK as usize;

/// The frozen objects, by path: the default `PATH` directories
/// (`/usr/local` included), the loader's search directories, the
/// interpreters' library directories, the loader's configuration, the
/// package managers' hook, plugin and maintainer-script directories, PID
/// 1's manager configuration; the system prefixes' code at any depth (the
/// fix round of #654: `/usr`, `/etc` — `/etc/perl`, `/etc/python3*`, their
/// `sitecustomize` among it — `/opt`, `/boot`, the `/lib*` directories);
/// and, rename-only, the ancestors that would move them. An object that
/// does not exist at the grant is frozen by its name in its parent (it
/// cannot be created): [`frozen_names`]. `binfmt_misc` is frozen by its
/// file system, wherever it is mounted (the kernel's
/// `common::window_tree::BINFMTFS_MAGIC`), not by the path that may be
/// systemd's automount point.
pub const FROZEN: &[(&str, Freeze)] = &[
    ("/usr/local/sbin", Freeze::Subtree),
    ("/usr/local/bin", Freeze::Subtree),
    ("/usr/sbin", Freeze::Subtree),
    ("/usr/bin", Freeze::Subtree),
    ("/sbin", Freeze::Subtree),
    ("/bin", Freeze::Subtree),
    ("/usr/lib", Freeze::Subtree),
    ("/usr/lib64", Freeze::Subtree),
    ("/usr/libexec", Freeze::Subtree),
    ("/lib", Freeze::Subtree),
    ("/lib64", Freeze::Subtree),
    ("/usr/local/lib", Freeze::Subtree),
    ("/usr/local/lib64", Freeze::Subtree),
    ("/usr/share/perl5", Freeze::Subtree),
    ("/usr/share/perl", Freeze::Subtree),
    ("/etc/ld.so.preload", Freeze::Subtree),
    ("/etc/ld.so.cache", Freeze::Subtree),
    ("/etc/ld.so.conf", Freeze::Subtree),
    ("/etc/ld.so.conf.d", Freeze::Subtree),
    ("/etc/apt/apt.conf", Freeze::Subtree),
    ("/etc/apt/apt.conf.d", Freeze::Subtree),
    ("/etc/dpkg/dpkg.cfg", Freeze::Subtree),
    ("/etc/dpkg/dpkg.cfg.d", Freeze::Subtree),
    ("/var/lib/dpkg/info", Freeze::Subtree),
    ("/etc/dnf/dnf.conf", Freeze::Subtree),
    ("/etc/dnf/plugins", Freeze::Subtree),
    ("/etc/yum.conf", Freeze::Subtree),
    ("/etc/yum/pluginconf.d", Freeze::Subtree),
    ("/etc/rpm", Freeze::Subtree),
    // the fix round of #654: rpm's file triggers, checked before the window
    ("/var/lib/rpm/filetriggers", Freeze::Subtree),
    ("/etc/systemd/system.conf", Freeze::Subtree),
    ("/etc/systemd/system.conf.d", Freeze::Subtree),
    ("/run/systemd/system.conf.d", Freeze::Subtree),
    ("/usr", Freeze::Code),
    ("/etc", Freeze::Code),
    ("/opt", Freeze::Code),
    ("/boot", Freeze::Code),
    ("/lib32", Freeze::Code),
    ("/libx32", Freeze::Code),
    ("/usr", Freeze::SelfOnly),
    ("/usr/local", Freeze::SelfOnly),
    ("/usr/share", Freeze::SelfOnly),
    ("/etc/apt", Freeze::SelfOnly),
    ("/etc/dpkg", Freeze::SelfOnly),
    ("/var/lib/dpkg", Freeze::SelfOnly),
    ("/var/lib/rpm", Freeze::SelfOnly),
    ("/var/lib", Freeze::SelfOnly),
    ("/etc/dnf", Freeze::SelfOnly),
    ("/etc/yum", Freeze::SelfOnly),
    ("/etc/systemd", Freeze::SelfOnly),
    ("/run/systemd", Freeze::SelfOnly),
    // Lot 2.8e (A1): every ancestor of a frozen subtree or of a hook
    // directory carries a mark, so that a mount covering one at any height
    // has a marked root (`stat` follows it) and an outsider's unmount or
    // move of it is refused in a window (`tree_frz_umount`). `/` itself
    // needs none: a mount over it changes no running process's view.
    ("/etc", Freeze::SelfOnly),
    ("/var", Freeze::SelfOnly),
    ("/run", Freeze::SelfOnly),
    // Lot 2.8e (A1, the adversarial pass): `/` too — a copy of it (a bind
    // or an rbind, made before the window) holds copies of every mount;
    // its lazy unmount reaches the originals by propagation. The review of
    // #685 (F1): only that — its own mark, read by the unmount judge alone:
    // as an object's own mark it refused every fresh mount namespace's
    // first call (systemd's sandboxed units, containers, `unshare -m`)
    ("/", Freeze::Held),
    // Lot 2.8e (the adversarial pass): the code reached by another name —
    // the alternatives' links (`/usr/bin/awk` → `/etc/alternatives/awk`)
    // and their databases — and the shell code every maintainer script
    // and `update-initramfs` source, with no exec bit nor code name
    ("/etc/alternatives", Freeze::Subtree),
    ("/var/lib/dpkg/alternatives", Freeze::Subtree),
    ("/var/lib/alternatives", Freeze::Subtree),
    ("/usr/share/debconf", Freeze::Subtree),
    ("/usr/share/initramfs-tools", Freeze::Subtree),
    // Lot 2.8g (the review of #685, F4): the boot chain's configuration —
    // what the tools a kernel's package operation runs inside its window
    // to rebuild the initramfs and the boot menu source as shell code, run
    // as hooks, or put into the next boot: initramfs-tools' whole
    // configuration (conf.d, hooks, scripts, modules), dracut's, grub's
    // (`/etc/default/grub` and its `grub.d`, the scripts of `/etc/grub.d`,
    // its shell library in `/usr/share/grub`) and the kernel's hook and
    // install directories (`/etc/kernel`: run-parts and kernel-install
    // follow a link, which is never code-class). `/etc/default` itself is
    // only an ancestor: the other files there are written by daemons
    // outside any package operation (localed's `locale` and `keyboard`).
    // `/etc/os-release`, which grub's own `/etc/default/grub` (Debian,
    // Ubuntu) and kernel-install's plugins source: its name (a link to
    // `/usr/lib`'s, or a file)
    ("/etc/initramfs-tools", Freeze::Subtree),
    ("/etc/dracut.conf", Freeze::Subtree),
    ("/etc/dracut.conf.d", Freeze::Subtree),
    ("/etc/default", Freeze::SelfOnly),
    ("/etc/default/grub", Freeze::Subtree),
    ("/etc/default/grub.d", Freeze::Subtree),
    ("/etc/grub.d", Freeze::Subtree),
    ("/etc/kernel", Freeze::Subtree),
    ("/usr/share/grub", Freeze::Subtree),
    ("/etc/os-release", Freeze::Subtree),
    // Lot 2.8g's fix round (the review of #688, P1-1): the other hook
    // directories a window's members run with `run-parts` (which follows a
    // link): the kernel package's `linux-run-hooks` (Debian 13) runs
    // `/usr/share/kernel/<type>.d` beside `/etc/kernel/<type>.d`, and
    // `update-initramfs` runs `/etc/initramfs/post-update.d` after each
    // rebuild (every initramfs-tools host)
    ("/usr/share/kernel", Freeze::Subtree),
    ("/etc/initramfs", Freeze::Subtree),
    // (P1-2, P1-3) what members source or evaluate as code, outside the
    // boot chain's own directories: cryptsetup's initramfs hook sources
    // `conf-hook`; `ucf` (grub's postinst for `/etc/default/grub`, and
    // every package that manages a file with it) sources `/etc/ucf.conf`;
    // needrestart, which apt runs after every operation, evaluates its
    // configuration and `conf.d` as Perl and runs `hook.d`, `notify.d` and
    // `restart.d`; EL's selinux-policy scriptlets source
    // `/etc/selinux/config` (the rest of `/etc/selinux`, the policy store,
    // is written by `semanage` and `setsebool -P` outside any package
    // operation: an ancestor only)
    ("/etc/cryptsetup-initramfs", Freeze::Subtree),
    ("/etc/ucf.conf", Freeze::Subtree),
    ("/etc/needrestart", Freeze::Subtree),
    ("/etc/selinux", Freeze::SelfOnly),
    ("/etc/selinux/config", Freeze::Subtree),
    // (the adversarial pass of the fix round, F4) semodule and semanage, run
    // by selinux-policy's scriptlets, run the programs `semanage.conf` names
    // (`[load_policy]`, `[setfiles]`, `[sefcontext_compile]`, `[verify ...]`)
    ("/etc/selinux/semanage.conf", Freeze::Subtree),
    // (F2) kernel-install reads its plugins and `install.conf` from
    // `/run/kernel` too (systemd's own search path): no host keeps one
    // there, an outsider cannot make it inside a window
    ("/run/kernel", Freeze::Subtree),
    // the fix round's inventory of what members run and read in a real
    // boot-chain upgrade (lab case C131), each read as code or naming
    // code: debconf's configuration (its Perl loads the frontend and the
    // database drivers it names); the kernel's `kernel-img.conf` (read by
    // the kernel's maintainer scripts and linux-update-symlinks); OpenSSL's
    // configuration, which can name a module the library loads into a
    // member that imports it (Python's `ssl`, `hashlib`), with EL's
    // crypto policies it includes; EL's `/etc/sysconfig/kernel` and
    // `kdump` (sourced by kernel-install's plugins) and the copy of
    // `/etc/selinux/config` selinux-policy's scriptlets keep and read back
    ("/etc/debconf.conf", Freeze::Subtree),
    ("/etc/kernel-img.conf", Freeze::Subtree),
    ("/etc/ssl", Freeze::SelfOnly),
    ("/etc/ssl/openssl.cnf", Freeze::Subtree),
    ("/etc/pki", Freeze::SelfOnly),
    ("/etc/pki/tls", Freeze::SelfOnly),
    ("/etc/pki/tls/openssl.cnf", Freeze::Subtree),
    // lot 2.8g's second re-check (G): the drop-ins EL 9's openssl.cnf
    // includes (absent: frozen by its name)
    ("/etc/pki/tls/openssl.d", Freeze::Subtree),
    ("/etc/crypto-policies", Freeze::Subtree),
    ("/usr/share/crypto-policies", Freeze::Subtree),
    ("/etc/sysconfig", Freeze::SelfOnly),
    ("/etc/sysconfig/kernel", Freeze::Subtree),
    ("/etc/sysconfig/kdump", Freeze::Subtree),
    ("/etc/selinux/.config_backup", Freeze::Subtree),
    // the files of `/etc/default` an initramfs hook sources that only their
    // own package writes (the others — `keyboard`, `console-setup`,
    // `locale` — system daemons write: declared)
    ("/etc/default/mdadm", Freeze::Subtree),
    ("/etc/default/intel-microcode", Freeze::Subtree),
    ("/etc/default/amd64-microcode", Freeze::Subtree),
    // where dpkg extracts a package's maintainer scripts and runs its
    // `preinst` from, before they reach `/var/lib/dpkg/info` (only dpkg
    // writes it, and no other dpkg runs beside a window's: its lock)
    ("/var/lib/dpkg/tmp.ci", Freeze::Subtree),
    // The re-check of #688 (N1): configuration that a program a window's
    // members run (an ELF one, which the lab's inventory of shell, Perl and
    // Python reads did not count) applies as instructions, with the
    // window's lifts. systemd-tmpfiles, which maintainer scripts and EL's
    // file triggers run (`dh_installtmpfiles`, `%tmpfiles_create`): its
    // directives create, write, link, remove and chmod paths, and a file
    // of `/etc/tmpfiles.d` or `/run/tmpfiles.d` overrides `/usr/lib`'s of
    // the same name
    ("/etc/tmpfiles.d", Freeze::Subtree),
    ("/run/tmpfiles.d", Freeze::Subtree),
    // `su` and `runuser` (and their `-l` variants), which maintainer
    // scripts run to act as a service's account: the PAM stacks they load
    // (a module by its path, `pam_exec`'s program), `other` (libpam reads
    // it beside every service), and the stacks they include — Debian's and
    // Ubuntu's `common-*`, EL's `system-auth` and `postlogin` (links to
    // authselect's own where it manages them); `pam_env`'s files, whose
    // variables (`LD_PRELOAD`, `PATH`) the command gets; the settings that
    // give the command its `PATH` (`ENV_SUPATH`, `ENV_PATH`); what a login
    // shell (`-l`) sources. `/etc/pam.d`, `/etc/authselect` and
    // `/etc/security` themselves only against a rename: the other
    // services' stacks (sshd's, sudo's) and the other modules' settings
    // are written outside any package operation
    ("/etc/pam.d", Freeze::SelfOnly),
    ("/etc/pam.d/su", Freeze::Subtree),
    ("/etc/pam.d/su-l", Freeze::Subtree),
    ("/etc/pam.d/runuser", Freeze::Subtree),
    ("/etc/pam.d/runuser-l", Freeze::Subtree),
    ("/etc/pam.d/other", Freeze::Subtree),
    ("/etc/pam.d/common-auth", Freeze::Subtree),
    ("/etc/pam.d/common-account", Freeze::Subtree),
    ("/etc/pam.d/common-password", Freeze::Subtree),
    ("/etc/pam.d/common-session", Freeze::Subtree),
    ("/etc/pam.d/system-auth", Freeze::Subtree),
    ("/etc/pam.d/postlogin", Freeze::Subtree),
    ("/etc/authselect", Freeze::SelfOnly),
    ("/etc/authselect/system-auth", Freeze::Subtree),
    ("/etc/authselect/postlogin", Freeze::Subtree),
    ("/etc/security", Freeze::SelfOnly),
    ("/etc/security/pam_env.conf", Freeze::Subtree),
    // lot 2.8g's second re-check (G): pam_env's drop-ins, which EL 9's
    // libpam reads through libeconf (absent: frozen by its name)
    ("/etc/security/pam_env.conf.d", Freeze::Subtree),
    ("/etc/environment", Freeze::Subtree),
    ("/etc/login.defs", Freeze::Subtree),
    ("/etc/login.defs.d", Freeze::Subtree),
    ("/etc/default/su", Freeze::Subtree),
    ("/etc/default/runuser", Freeze::Subtree),
    ("/etc/default/login", Freeze::Subtree),
    ("/etc/profile", Freeze::Subtree),
    ("/etc/profile.d", Freeze::Subtree),
    ("/etc/bashrc", Freeze::Subtree),
    // sudo's plugins (`Plugin` lines name a shared object by its path)
    ("/etc/sudo.conf", Freeze::Subtree),
    // Its second re-check (P1-A): the name service's configuration — every
    // member's account, group and host lookup (dpkg, tar, su, runuser,
    // id, systemd-tmpfiles, dracut-install …) maps the module of each
    // service it names (`libnss_<service>.so.2`; a name with a `/` by a
    // path from the working directory), and glibc reads it again when it
    // changes, in members already running. EL's `/etc/nsswitch.conf` is a
    // link to authselect's own where a profile is selected, which authselect
    // writes from `user-nsswitch.conf` (its input, read by a member's
    // `authselect apply-changes`)
    ("/etc/nsswitch.conf", Freeze::Subtree),
    ("/etc/authselect/nsswitch.conf", Freeze::Subtree),
    ("/etc/authselect/user-nsswitch.conf", Freeze::Subtree),
    // (P1-B) ldconfig's temporary cache, which it reuses (truncates, writes)
    // and renames over `/etc/ld.so.cache`: a second name an outsider made of
    // it would be a name of the next cache. Frozen by its name: absent, it
    // cannot be made or linked inside the window; present with another name
    // at the grant, the census marks it by its inode
    ("/etc/ld.so.cache~", Freeze::Subtree),
    // Lot 2.8i: ldconfig's auxiliary cache, which a member's ldconfig reads
    // to take each library's name and kind from it, unread, when the
    // library's device, inode, size and change time are those it recorded:
    // what it holds shapes the cache renamed over `/etc/ld.so.cache`.
    // Frozen by its name and its temporary's (written, then renamed over
    // it), and its directories against a rename
    ("/var/cache/ldconfig/aux-cache", Freeze::Subtree),
    ("/var/cache/ldconfig/aux-cache~", Freeze::Subtree),
    ("/var/cache/ldconfig", Freeze::SelfOnly),
    ("/var/cache", Freeze::SelfOnly),
];

/// The frozen objects whose name is frozen in their parent directory
/// (`(parent, name, how)`): every [`FROZEN`] object directly below a
/// directory that is itself not a frozen subtree — so that an outsider can
/// neither create one that does not exist (`/etc/ld.so.preload`) nor put
/// another in its place. The name of an object below a frozen subtree is
/// that subtree's already.
pub fn frozen_names() -> Vec<(&'static str, &'static str, Freeze)> {
    frozen_names_of(FROZEN)
}

/// [`frozen_names`] of the list `frozen`.
fn frozen_names_of(frozen: &[(&'static str, Freeze)]) -> Vec<(&'static str, &'static str, Freeze)> {
    frozen
        .iter()
        .filter_map(|(path, how)| {
            let (parent, name) = path.rsplit_once('/')?;
            let parent = if parent.is_empty() { "/" } else { parent };
            // component by component (`/usr/lib64` is not below `/usr/lib`)
            let under_subtree = frozen
                .iter()
                .any(|(p, h)| *h == Freeze::Subtree && std::path::Path::new(parent).starts_with(p));
            // a prefix's code mark is never a name's (a mount on `/boot`,
            // systemd's automount, is no change of code)
            (!under_subtree && !name.is_empty() && !matches!(how, Freeze::Code | Freeze::Held))
                .then_some((parent, name, *how))
        })
        .collect()
}

/// The longest name the kernel compares for [`frozen_names`] (its 32-byte
/// key, the terminating NUL included).
pub const FROZEN_NAME_MAX: usize = 31;

/// Whether `name` is one of our units' enablement links' names
/// (`common::window_tree::UNIT_LINK_NAMES`, the kernel's), as a lease's
/// link must be named.
pub fn is_unit_link_name(name: &str) -> bool {
    common::window_tree::UNIT_LINK_NAMES.contains(&name.as_bytes())
}

/// The unit directories our enablement links live in.
const UNIT_LINK_ROOTS: &[&str] = &[
    "/etc/systemd/system/",
    "/usr/lib/systemd/system/",
    "/lib/systemd/system/",
    "/run/systemd/system/",
];

/// The link a lease may name (`path`, absolute): one of our units' names
/// ([`is_unit_link_name`]) in a `<target>.wants` or `<target>.requires`
/// directory of a unit directory, one level deep, no `.` or `..` and no
/// other separator — `(directory, name)`. `None` for any other path: a
/// mask, a drop-in, a link to another unit, any file of ours.
pub fn lease_link(path: &str) -> Option<(&str, &str)> {
    let (dir, name) = path.rsplit_once('/')?;
    if !is_unit_link_name(name) {
        return None;
    }
    let target = UNIT_LINK_ROOTS.iter().find_map(|r| {
        format!("{dir}/")
            .strip_prefix(r)
            .map(|t| t.trim_end_matches('/').to_string())
    })?;
    let unit = target
        .strip_suffix(".wants")
        .or_else(|| target.strip_suffix(".requires"))?;
    // (no `/` either: the characters below exclude it)
    let ok = !unit.is_empty()
        && !unit.starts_with('.')
        && unit.contains('.')
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@:\\".contains(&b));
    ok.then_some((dir, name))
}

/// Whether PID 1's manager environment changed between the window's grant
/// (`at_grant`) and now (`now`): the same variables, in any order. A
/// change closes the window, High (the design's section 3, "PID 1's
/// global environment": detected, not refused).
pub fn pid1_env_changed(at_grant: &[String], now: &[String]) -> bool {
    let mut a: Vec<&String> = at_grant.iter().collect();
    let mut b: Vec<&String> = now.iter().collect();
    a.sort();
    b.sort();
    a != b
}

#[cfg(test)]
mod window_flow_tests {
    use super::*;

    fn s(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// Lot 2.3b (the re-check of #647): `window-run`'s command gets the
    /// system `PATH` and the kept names only — a RHEL root login shell's
    /// `BASH_FUNC_which%%`, the loader's variables and a user's `PATH` are
    /// dropped, the locale kept.
    #[test]
    fn window_run_keeps_the_allowlist_and_the_system_path_only() {
        let env = window_run_env(s(&[
            ("PATH", "/home/u/bin:/usr/bin"),
            (
                "BASH_FUNC_which%%",
                "() { ( alias; eval ${which_declare} ) | /usr/bin/which }",
            ),
            ("LD_PRELOAD", "/tmp/x.so"),
            ("SHELLOPTS", "xtrace"),
            ("PS4", "$(id)"),
            ("HOME", "/root"),
            ("LANG", "C.UTF-8"),
            ("LC_ALL", "C"),
            ("LC_", "x"),
            ("LC_lower", "x"),
            ("TERM", "xterm"),
            ("NN_GRANT_KEY", "/root/admin.key"),
            ("DEBIAN_FRONTEND", "noninteractive"),
            ("TZDIR", "/tmp/tz"),
            ("USER", &"u".repeat(WINDOW_RUN_ENV_VALUE_MAX + 1)),
            ("LC_CTYPE", "/tmp/locale"),
            ("TZ", ":/tmp/zone"),
        ]));
        let names: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            [
                "DEBIAN_FRONTEND",
                "HOME",
                "LANG",
                "LC_ALL",
                "NN_GRANT_KEY",
                "PATH",
                // the fix round of #654 (P2-4): always set
                "PYTHONNOUSERSITE",
                "TERM"
            ]
        );
        assert!(env.contains(&("PYTHONNOUSERSITE".to_string(), "1".to_string())));
        // the review of #654 (P3-3): a zone read from a file by `..`, a
        // caller's PYTHONNOUSERSITE replaced; the proxies kept
        let more = window_run_env(s(&[
            ("TZ", "../../../tmp/evil"),
            ("PYTHONNOUSERSITE", ""),
            ("https_proxy", "http://proxy:3128"),
            ("NO_PROXY", "localhost"),
        ]));
        assert!(more.iter().all(|(k, _)| k != "TZ"), "{more:?}");
        assert!(more.contains(&("PYTHONNOUSERSITE".to_string(), "1".to_string())));
        assert!(more.contains(&("https_proxy".to_string(), "http://proxy:3128".to_string())));
        assert!(more.contains(&("NO_PROXY".to_string(), "localhost".to_string())));
        assert!(env.contains(&("PATH".to_string(), WINDOW_RUN_PATH.to_string())));
        // a zone by its name is kept, by a path it is not
        let tz = window_run_env(s(&[("TZ", "Europe/Rome"), ("LANGUAGE", "it:en")]));
        assert!(
            tz.contains(&("TZ".to_string(), "Europe/Rome".to_string())),
            "{tz:?}"
        );
        assert!(
            tz.contains(&("LANGUAGE".to_string(), "it:en".to_string())),
            "{tz:?}"
        );
        assert!(
            window_run_env(s(&[("TZ", "/etc/x")]))
                .iter()
                .all(|(k, _)| k != "TZ")
        );
    }

    /// Lot 2.3b: no name `window-run` keeps is one the kernel's eviction
    /// rule judges dangerous (`common::window_tree::DANGEROUS_ENV`): the
    /// environment is sanitised, the eviction list is not weakened.
    #[test]
    fn no_kept_variable_is_one_the_eviction_rule_judges_dangerous() {
        let mut names: Vec<String> = WINDOW_RUN_ENV_KEPT.iter().map(|n| n.to_string()).collect();
        names.push("PATH".to_string());
        names.push("LC_ALL".to_string());
        names.extend(WINDOW_RUN_ENV_SET.iter().map(|(n, _)| n.to_string()));
        for n in names {
            let var = format!("{n}=x");
            for p in common::window_tree::DANGEROUS_ENV {
                assert!(
                    !var.as_bytes().starts_with(p),
                    "{n} kept by window-run is judged dangerous ({})",
                    String::from_utf8_lossy(p)
                );
            }
        }
    }

    /// Lot 2.3b (the admission policy): a system shell, a package manager
    /// by its packaged program, our scriptlet by its package manager's
    /// variables — and nothing else.
    #[test]
    fn the_admission_shapes_are_told_by_their_program() {
        assert!(is_system_shell("/usr/bin/bash") && is_system_shell("/bin/sh"));
        assert!(is_system_shell("/usr/bin/dash"));
        for not in [
            "/tmp/bash",
            "/usr/local/bin/bash",
            "/usr/bin/zsh",
            "/usr/bin/bash5",
            "/usr/bin/",
        ] {
            assert!(!is_system_shell(not), "{not}");
        }
        let cmd = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            package_manager("/usr/bin/dpkg", &cmd(&["dpkg"])),
            Some("dpkg")
        );
        assert_eq!(package_manager("/bin/rpm", &cmd(&["rpm"])), Some("rpm"));
        assert_eq!(
            package_manager(
                "/usr/bin/python3.9",
                &cmd(&["/usr/bin/python3", "/usr/bin/dnf", "install"])
            ),
            Some("dnf")
        );
        assert_eq!(
            package_manager(
                "/usr/libexec/platform-python3.6",
                &cmd(&["/usr/libexec/platform-python", "/usr/bin/yum"])
            ),
            Some("yum")
        );
        for (exe, c) in [
            ("/usr/bin/python3.9", cmd(&["python3", "/tmp/dnf"])),
            ("/usr/bin/python3.9", cmd(&["python3"])),
            ("/tmp/dpkg", cmd(&["dpkg"])),
            ("/usr/sbin/sshd", cmd(&["sshd"])),
            ("/usr/bin/apt", cmd(&["apt"])),
            ("/home/u/python3", cmd(&["python3", "/usr/bin/dnf"])),
            ("/tmp/python3", cmd(&["python3", "/usr/bin/dnf"])),
            ("/usr/bin/perl", cmd(&["perl", "/usr/bin/dnf"])),
        ] {
            assert_eq!(package_manager(exe, &c), None, "{exe} {c:?}");
        }
        assert!(is_our_scriptlet_env([
            "A=1",
            "DPKG_MAINTSCRIPT_PACKAGE=northnarrow"
        ]));
        assert!(is_our_scriptlet_env(["RPM_PACKAGE_NAME=northnarrow"]));
        assert!(!is_our_scriptlet_env(["DPKG_MAINTSCRIPT_PACKAGE=other"]));
        assert!(!is_our_scriptlet_env([
            "DPKG_MAINTSCRIPT_PACKAGE=northnarrow-extra"
        ]));
        assert!(!is_our_scriptlet_env([
            "XDPKG_MAINTSCRIPT_PACKAGE=northnarrow"
        ]));
    }

    /// Lot 2.3b (D5): the frozen set holds every class the design names,
    /// each subtree's ancestors are frozen against a rename, and a name is
    /// frozen in its parent only outside a frozen subtree.
    #[test]
    fn the_frozen_set_covers_the_design_s_classes_and_their_ancestors() {
        let subtree = |p: &str| FROZEN.iter().any(|(f, h)| *f == p && *h == Freeze::Subtree);
        for p in [
            "/usr/bin",
            "/usr/local/bin",
            "/usr/lib",
            "/etc/ld.so.preload",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf.d",
            "/etc/apt/apt.conf",
            "/etc/apt/apt.conf.d",
            "/etc/dpkg/dpkg.cfg",
            "/etc/dpkg/dpkg.cfg.d",
            "/etc/dnf/dnf.conf",
            "/etc/yum.conf",
            "/var/lib/dpkg/info",
            "/etc/dnf/plugins",
            "/etc/systemd/system.conf",
            "/etc/systemd/system.conf.d",
            "/run/systemd/system.conf.d",
        ] {
            assert!(subtree(p), "{p}");
        }
        // the fix round of #654 (P2-3): binfmt_misc is frozen by its file
        // system, never by the path (systemd's automount point there)
        assert!(!FROZEN.iter().any(|(f, _)| f.contains("binfmt_misc")));
        // every subtree's parents up to `/` (but `/etc`, `/proc`, `/run`
        // and `/var`, which the agent's own ancestors or the kernel hold)
        // are frozen against a rename
        for (p, h) in FROZEN {
            if *h != Freeze::Subtree {
                continue;
            }
            let mut cur = *p;
            while let Some((parent, _)) = cur.rsplit_once('/') {
                if parent.is_empty()
                    || ["/etc", "/proc", "/proc/sys", "/proc/sys/fs", "/run", "/var"]
                        .contains(&parent)
                {
                    break;
                }
                assert!(
                    FROZEN.iter().any(|(f, _)| *f == parent),
                    "{parent} (above {p}) can be renamed"
                );
                cur = parent;
            }
        }
        let names = frozen_names();
        assert!(names.contains(&("/etc", "ld.so.preload", Freeze::Subtree)));
        assert!(names.contains(&("/run/systemd", "system.conf.d", Freeze::Subtree)));
        assert!(names.contains(&("/etc", "apt", Freeze::SelfOnly)));
        assert!(names.contains(&("/", "usr", Freeze::SelfOnly)));
        // `/usr` is rename-only, not a subtree: `/usr/bin` is named there
        assert!(names.contains(&("/usr", "bin", Freeze::Subtree)));
        assert!(
            names.contains(&("/", "bin", Freeze::Subtree)),
            "merged-/usr's link"
        );
        assert!(
            !names.iter().any(|(p, _, _)| *p == "/usr/lib"),
            "below /usr/lib"
        );
        for (_, n, _) in &names {
            assert!(n.len() <= FROZEN_NAME_MAX && !n.contains('/'), "{n}");
        }
        // an object below a frozen subtree is named by it already
        let below = frozen_names_of(&[
            ("/usr/lib", Freeze::Subtree),
            ("/usr/lib/x", Freeze::Subtree),
            ("/usr/lib64", Freeze::Subtree),
        ]);
        assert!(
            !below.iter().any(|(p, n, _)| *p == "/usr/lib" && *n == "x"),
            "{below:?}"
        );
        assert!(
            below.contains(&("/usr", "lib64", Freeze::Subtree)),
            "not below /usr/lib: {below:?}"
        );
    }

    /// Lot 2.8e (A1): every ancestor (but `/`) of a frozen subtree and of
    /// the pre-grant check's directories carries a subtree's or an object's
    /// own mark — a mount covering one at any height has a marked root (the
    /// grant's `stat` follows it), so an outsider's unmount or move of it is
    /// refused while a window is open; a prefix's code mark alone (`/boot`,
    /// `/opt`) holds nothing (an automount's expiry stays free).
    #[test]
    fn every_ancestor_of_the_frozen_code_holds_a_cover_in_place() {
        let held = |p: &str| {
            FROZEN
                .iter()
                .any(|(f, h)| *f == p && matches!(h, Freeze::Subtree | Freeze::SelfOnly))
        };
        let hook_dirs = [
            "/etc/apt/apt.conf.d",
            "/etc/dpkg/dpkg.cfg.d",
            "/etc/ld.so.conf.d",
            "/etc/dnf/plugins",
            "/etc/yum/pluginconf.d",
            "/etc/rpm",
            "/usr/lib/rpm/macros.d",
            "/var/lib/rpm/filetriggers",
            "/etc/perl",
            "/etc/python3",
            "/usr/lib/python3/dist-packages",
            "/usr/local/lib/python3/dist-packages",
        ];
        let subtrees = FROZEN
            .iter()
            .filter(|(_, h)| *h == Freeze::Subtree)
            .map(|(p, _)| *p);
        for p in subtrees.chain(hook_dirs) {
            let mut cur = p;
            while let Some((parent, _)) = cur.rsplit_once('/') {
                if parent.is_empty() {
                    break;
                }
                // below a subtree, the subtree's mark is the walk's
                if !FROZEN
                    .iter()
                    .any(|(f, h)| *h == Freeze::Subtree && parent.starts_with(&format!("{f}/")))
                {
                    assert!(held(parent), "{parent} (above {p}) holds no mark");
                }
                cur = parent;
            }
        }
        for p in ["/etc", "/var", "/run"] {
            assert!(FROZEN.contains(&(p, Freeze::SelfOnly)), "{p}");
        }
        // the review of #685 (F1): `/` holds its copies' lazy unmount, by a
        // mark of its own that no walk reads (an object's own mark there
        // refused every fresh mount namespace's `--make-rslave /`)
        assert!(FROZEN.contains(&("/", Freeze::Held)));
        assert!(!FROZEN.contains(&("/", Freeze::SelfOnly)));
        assert!(
            FROZEN.iter().all(|(p, h)| *h != Freeze::Held || *p == "/"),
            "the hold is the root's alone"
        );
        for p in ["/boot", "/opt"] {
            assert!(!held(p), "{p}");
        }
        // the code reached by another name, and the sourced shell code
        for p in [
            "/etc/alternatives",
            "/var/lib/dpkg/alternatives",
            "/var/lib/alternatives",
            "/usr/share/debconf",
            "/usr/share/initramfs-tools",
            // lot 2.8g: the boot chain's configuration
            "/etc/initramfs-tools",
            "/etc/default/grub.d",
            "/etc/grub.d",
            "/etc/kernel",
            "/usr/share/grub",
        ] {
            assert!(FROZEN.contains(&(p, Freeze::Subtree)), "{p}");
        }
    }

    /// Lot 2.8g (the review of #685, F4): the configuration the tools that
    /// rebuild the initramfs and the boot menu read inside a kernel's
    /// package operation — sourced as shell code, run as hooks, or put into
    /// the next boot — is frozen whole (a 0644 file, a link, a new name
    /// there were free: none is code-class); `/etc/default` only against a
    /// rename (its other files are written by daemons outside any package
    /// operation: localed's `locale` and `keyboard`).
    #[test]
    fn the_boot_chain_s_configuration_is_frozen_whole() {
        for p in [
            "/etc/initramfs-tools",
            "/etc/dracut.conf",
            "/etc/dracut.conf.d",
            "/etc/default/grub",
            "/etc/default/grub.d",
            "/etc/grub.d",
            "/etc/kernel",
            "/usr/share/grub",
            "/etc/os-release",
        ] {
            assert!(FROZEN.contains(&(p, Freeze::Subtree)), "{p}");
        }
        assert!(FROZEN.contains(&("/etc/default", Freeze::SelfOnly)));
        assert!(!FROZEN.contains(&("/etc/default", Freeze::Subtree)));
        let names = frozen_names();
        for (d, n) in [
            ("/etc", "initramfs-tools"),
            ("/etc", "dracut.conf"),
            ("/etc", "dracut.conf.d"),
            ("/etc", "default"),
            ("/etc/default", "grub"),
            ("/etc/default", "grub.d"),
            ("/etc", "grub.d"),
            ("/etc", "kernel"),
            ("/usr/share", "grub"),
            ("/etc", "os-release"),
        ] {
            assert!(
                names.iter().any(|(pd, pn, _)| *pd == d && *pn == n),
                "{d}/{n}: absent, it cannot be created; present, it cannot be replaced"
            );
        }
    }

    /// Lot 2.8g: the frozen names never pass the kernel's map of them (a
    /// name not written refuses every window: "a frozen object not
    /// written") — every parent present, the worst case. Its fix round (the
    /// review of #688, P3-2): with a quarter of the map left over, so that
    /// a name added is a deliberate raise of the pinned map, never the last
    /// slot. Its re-check (N1, N3): the map raised with the configuration
    /// the members' programs apply, the quarter kept.
    #[test]
    fn the_frozen_names_fit_the_kernel_s_map() {
        let n = frozen_names().len();
        let max = common::wire::FROZEN_NAMES_MAX as usize;
        assert!(n <= max, "{n} frozen names, the map holds {max}");
        assert!(
            n * 4 <= max * 3,
            "{n} frozen names of {max}: less than a quarter of the map left (raise it)"
        );
    }

    /// Lot 2.8g's fix round (the review of #688, P1-1, P1-2, P1-3): the
    /// hook directories a window's members run with `run-parts`, and the
    /// files they source or evaluate as code outside the boot chain's own
    /// directories, are frozen whole and by their names (absent, they
    /// cannot be made; present, not replaced); `/etc/selinux` only against
    /// a rename (its policy store is written outside package operations).
    #[test]
    fn the_members_hook_directories_and_sourced_configuration_are_frozen_whole() {
        for p in [
            "/usr/share/kernel",
            "/etc/initramfs",
            "/etc/cryptsetup-initramfs",
            "/etc/ucf.conf",
            "/etc/needrestart",
            "/etc/selinux/config",
            "/etc/selinux/semanage.conf",
            "/run/kernel",
            "/etc/debconf.conf",
            "/etc/kernel-img.conf",
            "/etc/ssl/openssl.cnf",
            "/etc/pki/tls/openssl.cnf",
            "/etc/pki/tls/openssl.d",
            "/etc/crypto-policies",
            "/usr/share/crypto-policies",
            "/etc/sysconfig/kernel",
            "/etc/sysconfig/kdump",
            "/etc/selinux/.config_backup",
            "/etc/default/mdadm",
            "/etc/default/intel-microcode",
            "/etc/default/amd64-microcode",
            "/var/lib/dpkg/tmp.ci",
        ] {
            assert!(FROZEN.contains(&(p, Freeze::Subtree)), "{p}");
        }
        // the directories of these files only against a rename: certificates,
        // keys and other services' settings are written in them outside any
        // package operation
        for p in [
            "/etc/selinux",
            "/etc/ssl",
            "/etc/pki",
            "/etc/pki/tls",
            "/etc/sysconfig",
        ] {
            assert!(FROZEN.contains(&(p, Freeze::SelfOnly)), "{p}");
            assert!(!FROZEN.contains(&(p, Freeze::Subtree)), "{p}");
        }
        let names = frozen_names();
        for (d, n) in [
            ("/usr/share", "kernel"),
            ("/etc", "initramfs"),
            ("/etc", "cryptsetup-initramfs"),
            ("/etc", "ucf.conf"),
            ("/etc", "needrestart"),
            ("/etc", "selinux"),
            ("/etc/selinux", "config"),
            ("/etc/selinux", "semanage.conf"),
            ("/run", "kernel"),
            ("/etc", "debconf.conf"),
            ("/etc", "kernel-img.conf"),
            ("/etc/ssl", "openssl.cnf"),
            ("/etc/pki/tls", "openssl.cnf"),
            ("/etc", "crypto-policies"),
            ("/usr/share", "crypto-policies"),
            ("/etc/sysconfig", "kernel"),
            ("/etc/sysconfig", "kdump"),
            ("/etc/selinux", ".config_backup"),
            ("/var/lib/dpkg", "tmp.ci"),
        ] {
            assert!(
                names.iter().any(|(pd, pn, _)| *pd == d && *pn == n),
                "{d}/{n}: absent, it cannot be created; present, it cannot be replaced"
            );
        }
        // localed writes these outside any package operation, tuned its
        // boot command line, semanage and setsebool the policy store: declared,
        // never frozen
        for p in [
            "/etc/default/keyboard",
            "/etc/default/console-setup",
            "/etc/default/locale",
            "/etc/vconsole.conf",
            "/etc/locale.conf",
            "/etc/tuned/bootcmdline",
            "/etc/tuned",
            "/etc/selinux/targeted",
        ] {
            assert!(!FROZEN.iter().any(|(f, _)| *f == p), "{p}");
        }
    }

    /// The re-check of #688 (N1): the configuration the programs a window's
    /// members run apply as instructions — systemd-tmpfiles' (`/etc` and
    /// `/run` override `/usr/lib`), the PAM stacks `su` and `runuser` (and
    /// `-l`) load with what they include on Debian, Ubuntu and EL, `pam_env`'s
    /// files, the settings that give their command its `PATH`, a login
    /// shell's start-up, sudo's plugins — is frozen whole and by its names
    /// (absent, it cannot be made; present, not replaced); the directories
    /// of the PAM stacks and of the modules' settings only against a
    /// rename. The other services' stacks and the other modules' settings,
    /// written outside any package operation (sshd's and sudo's stacks,
    /// `limits.conf`, sudoers), and the locale file `localed` writes, are
    /// not frozen (declared). Its second re-check (P1-A, P1-B): the name
    /// service's configuration (every member's lookup maps the modules it
    /// names), EL's authselect copy it links to and authselect's input, and
    /// ldconfig's temporary cache (renamed over `/etc/ld.so.cache`) too.
    #[test]
    fn the_configuration_members_programs_apply_is_frozen() {
        let subtrees = [
            "/etc/tmpfiles.d",
            "/run/tmpfiles.d",
            "/etc/pam.d/su",
            "/etc/pam.d/su-l",
            "/etc/pam.d/runuser",
            "/etc/pam.d/runuser-l",
            "/etc/pam.d/other",
            "/etc/pam.d/common-auth",
            "/etc/pam.d/common-account",
            "/etc/pam.d/common-password",
            "/etc/pam.d/common-session",
            "/etc/pam.d/system-auth",
            "/etc/pam.d/postlogin",
            "/etc/authselect/system-auth",
            "/etc/authselect/postlogin",
            "/etc/security/pam_env.conf",
            "/etc/security/pam_env.conf.d",
            "/etc/environment",
            "/etc/login.defs",
            "/etc/login.defs.d",
            "/etc/default/su",
            "/etc/default/runuser",
            "/etc/default/login",
            "/etc/profile",
            "/etc/profile.d",
            "/etc/bashrc",
            "/etc/sudo.conf",
            // its second re-check (P1-A, P1-B)
            "/etc/nsswitch.conf",
            "/etc/authselect/nsswitch.conf",
            "/etc/authselect/user-nsswitch.conf",
            "/etc/ld.so.cache~",
            // lot 2.8i: ldconfig's auxiliary cache, and its temporary
            "/var/cache/ldconfig/aux-cache",
            "/var/cache/ldconfig/aux-cache~",
        ];
        for p in subtrees {
            assert!(FROZEN.contains(&(p, Freeze::Subtree)), "{p}");
        }
        for p in [
            "/etc/pam.d",
            "/etc/authselect",
            "/etc/security",
            "/var/cache/ldconfig",
            "/var/cache",
        ] {
            assert!(FROZEN.contains(&(p, Freeze::SelfOnly)), "{p}");
            assert!(!FROZEN.contains(&(p, Freeze::Subtree)), "{p}");
        }
        let names = frozen_names();
        for p in subtrees.iter().chain(&[
            "/etc/pam.d",
            "/etc/authselect",
            "/etc/security",
            "/var/cache/ldconfig",
            "/var/cache",
        ]) {
            let (d, n) = p.rsplit_once('/').unwrap();
            assert!(
                names.iter().any(|(pd, pn, _)| *pd == d && *pn == n),
                "{p}: absent, it cannot be created; present, it cannot be replaced"
            );
        }
        for p in [
            "/etc/pam.d/sshd",
            "/etc/pam.d/sudo",
            "/etc/pam.d/sudo-i",
            "/etc/pam.d/passwd",
            "/etc/pam.d/chpasswd",
            "/etc/pam.d/common-session-noninteractive",
            "/etc/pam.d/password-auth",
            "/etc/authselect/password-auth",
            "/etc/security/limits.conf",
            "/etc/security/limits.d",
            "/etc/sudoers",
            "/etc/sudoers.d",
            "/etc/default/locale",
            "/etc/pkcs11",
            "/etc/krb5.conf",
            "/etc/krb5.conf.d",
            "/etc/passwd",
        ] {
            assert!(!FROZEN.iter().any(|(f, _)| *f == p), "{p}");
        }
    }

    /// The fix round of #654 (P2-2, P2-4, decision 6): the system prefixes
    /// freeze their code at any depth — `/etc` among them, so `/etc/perl`
    /// and `/etc/python3*` (their `sitecustomize`) too — and a prefix's code
    /// mark is never a name mark (a mount on `/boot` is no change of code).
    #[test]
    fn the_system_prefixes_freeze_their_code_and_are_never_names() {
        let code = |p: &str| FROZEN.iter().any(|(f, h)| *f == p && *h == Freeze::Code);
        for p in ["/usr", "/etc", "/opt", "/boot", "/lib32", "/libx32"] {
            assert!(code(p), "{p}");
        }
        // `/lib`, `/lib64`, `/bin`, `/sbin`: whole subtrees already
        for p in ["/lib", "/lib64", "/bin", "/sbin"] {
            assert!(
                FROZEN.iter().any(|(f, h)| *f == p && *h == Freeze::Subtree),
                "{p}"
            );
        }
        let names = frozen_names();
        assert!(
            !names.iter().any(|(_, _, h)| *h == Freeze::Code),
            "{names:?}"
        );
        assert!(!names.contains(&("/", "boot", Freeze::Code)));
        // `/usr` keeps its rename mark beside its code mark
        assert!(names.contains(&("/", "usr", Freeze::SelfOnly)));
    }

    /// The fix round of #654 (decision 7, the adversarial n. 28): a script
    /// root is the shell running our script for one of its operations — not
    /// a shell given code, nor another script, nor a mode with no window.
    #[test]
    fn a_script_root_runs_our_script_for_one_of_its_operations() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let bash = std::path::Path::new("/usr/bin/bash");
        let op = |a: &[&str]| script_operation(bash, &v(a)).map(|(s, o)| (s, o.to_string()));
        assert_eq!(
            op(&["bash", "./install.sh", "--upgrade"]),
            Ok(("./install.sh".to_string(), "upgrade".to_string()))
        );
        assert_eq!(
            op(&["/bin/bash", "-e", "/opt/r/deploy/install.sh"]),
            Ok((
                "/opt/r/deploy/install.sh".to_string(),
                "install".to_string()
            ))
        );
        assert_eq!(
            op(&["bash", "install.sh", "--package-configure"])
                .unwrap()
                .1,
            "upgrade"
        );
        assert_eq!(
            op(&["bash", "install.sh", "--package-stop"]).unwrap().1,
            "stop"
        );
        assert_eq!(
            op(&["bash", "--", "./uninstall.sh", "--purge"]),
            Ok(("./uninstall.sh".to_string(), "uninstall".to_string()))
        );
        for bad in [
            &["bash", "-c", "id", "./install.sh"][..],
            &["bash", "-s", "./install.sh"],
            &["bash", "-ic", "x"],
            &["bash", "./other.sh", "./install.sh"],
            &["bash", "./install.sh", "--package-verify"],
            &["bash", "./install.sh", "--help"],
            &["bash"],
            &["-bash"],
        ] {
            assert!(op(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            SCRIPT_OPERATIONS,
            ["install", "upgrade", "stop", "uninstall"]
        );
    }

    /// Lot 2.3b: a lease names one of our units' enablement links and
    /// nothing else.
    #[test]
    fn a_lease_names_one_of_our_enablement_links_only() {
        assert_eq!(
            lease_link("/etc/systemd/system/multi-user.target.wants/northnarrow-agent.service"),
            Some((
                "/etc/systemd/system/multi-user.target.wants",
                "northnarrow-agent.service"
            ))
        );
        assert!(lease_link("/etc/systemd/system/northnarrow-agent.service.requires/northnarrow-watchdog.service").is_some());
        assert_eq!(
            lease_link("/etc/systemd/system/multi-user.target.wants/northnarrow.slice"),
            None
        );
        assert!(
            lease_link(
                "/usr/lib/systemd/system/sysinit.target.requires/northnarrow-watchdog.service"
            )
            .is_some()
        );
        for not in [
            "/etc/systemd/system/northnarrow-agent.service",
            "/etc/systemd/system/multi-user.target.wants/sshd.service",
            "/etc/systemd/system/multi-user.target.d/northnarrow-agent.service",
            "/etc/systemd/system/../system/multi-user.target.wants/northnarrow-agent.service",
            "/etc/systemd/system/a/multi-user.target.wants/northnarrow-agent.service",
            "/etc/systemd/system/.wants/northnarrow-agent.service",
            "/tmp/multi-user.target.wants/northnarrow-agent.service",
            "/etc/systemd/system/multi-user.target.wants/northnarrow-agent.service.d",
            "northnarrow-agent.service",
        ] {
            assert_eq!(lease_link(not), None, "{not}");
        }
    }

    /// Lot 2.3b: PID 1's environment is compared as a set.
    #[test]
    fn pid1_s_environment_is_compared_as_a_set() {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(!pid1_env_changed(&v(&["A=1", "B=2"]), &v(&["B=2", "A=1"])));
        assert!(pid1_env_changed(
            &v(&["A=1"]),
            &v(&["A=1", "LD_PRELOAD=/x.so"])
        ));
        assert!(pid1_env_changed(&v(&["A=1"]), &v(&["A=2"])));
        assert!(pid1_env_changed(&v(&["A=1", "B=2"]), &v(&["A=1"])));
    }
}
