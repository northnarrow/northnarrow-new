//! Lot 313 (external bug hunt, edition 1.4: BUG-85, N1, BUG-112, BUG-119):
//! the programs the rules judge — shells, interpreters, busybox — told by
//! what the kernel executed, never by a name alone; and the one place in
//! the rules that matches such a program by its name
//! (`xtask/tests/program_names.rs`).
//!
//! R020 read a shell from the basename of the executed file: `cp /bin/bash
//! ~/x` with its standard streams on a socket was no shell (N1), and busybox
//! was asked for its applet in `argv[0]` only, so `busybox sh`, `-sh` and
//! `-ash` were none either (BUG-85). Now [`shell_or_interpreter`] asks, in
//! order:
//!
//! 1. **the exec pump's content check** ([`keep_copy`]): for an exec whose
//!    standard streams (or its parent's) are an inet socket — R020's shapes
//!    — the pump compared the running image (`/proc/<pid>/exe`, the exec's
//!    own file by its device and inode) with every installed program of
//!    the same length, byte for byte (`nn_linux::program_images`): a copy of
//!    an installed shell under any name is that shell;
//! 2. **the installed programs' identities** ([`record_installed`]): the
//!    device and inode, in the kernel's form, of each shell `/etc/shells`
//!    lists (resolved), and of each shell, interpreter and busybox in the
//!    system's binary directories, recorded by the agent at its start and
//!    every minute — a hard link, a bind mount, a link the kernel resolved:
//!    the same file;
//! 3. **the executed file's name** ([`ProgramKind::of_name`]), as before:
//!    a shell built elsewhere (a container's image, a static build) is
//!    still recognised by its name. A name only ever adds a program, never
//!    exempts one.
//!
//! busybox runs the program its `argv` names, read as busybox reads it
//! (`crate::posture::script_args::busybox_program`, the interpreters'
//! reader's own): `argv[0]` less a login shell's `-`, and after `busybox`
//! itself the next argument.
//!
//! The system-tree exemptions of the rules (the trusted actor's record of
//! R011, R012, R013 and R017, R011's package transaction and initramfs
//! build, R006's distribution socat) are decided on the kernel's executed
//! file only ([`kernel_image`], [`exec_in_system_tree`]), never on the
//! caller's string (BUG-119): a string the kernel cut at 255 bytes named
//! `/usr/bin/./././…` and passed for `/usr/bin`.
//!
//! Not covered (said so): a shell that is not byte-identical to an
//! installed program (rebuilt, patched, downloaded) and named otherwise; a
//! copy checked only at an exec R020 looks at (its socket stdio).
//!
//! The core reads none of it (no file, no `/proc`): the pump reads and keeps
//! the facts here, per exec — (pid, the exec's time) — and the agent records
//! the installed programs.

use std::collections::{HashMap, VecDeque};
use std::sync::LazyLock;

use nn_model::Event;
use parking_lot::RwLock;

/// Shells, by the name of their executed file (a version suffix allowed:
/// `ksh93`, `bash5.2`).
pub const SHELLS: &[&str] = &[
    "sh", "bash", "rbash", "dash", "ash", "zsh", "ksh", "mksh", "pdksh", "yash", "csh", "tcsh",
    "fish",
];

/// Interpreters a reverse shell is written in.
pub const INTERPRETERS: &[&str] = &[
    "python", "python2", "python3", "pypy", "pypy3", "perl", "ruby", "irb", "php", "lua", "luajit",
    "node", "nodejs", "deno", "tclsh", "wish", "expect", "pwsh",
];

/// busybox, by the name its executed file and its `argv[0]` start with
/// (`busybox`, `busybox.static`).
const BUSYBOX: &str = "busybox";

/// What a program is to the rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProgramKind {
    Shell,
    Interpreter,
    /// busybox: the program its `argv` names.
    Busybox,
    /// Lot 313 (the re-check of #549, R2): the dynamic loader — the program
    /// is its operand (a renamed copy of `ld-linux-x86-64.so.2` runs bash as
    /// the loader does).
    Loader,
    /// Lot 347: an OCI runtime (`runc`, `crun`), which re-executes itself
    /// from a sealed memfd copy of its own image (the CVE-2019-5736 defence:
    /// [`runtime_clone_of`]). Recorded by the installed file's name only
    /// ([`ProgramKind::of_installed_name`]), never given by a name to an exec.
    ContainerRuntime,
    /// Lot 347: what runs an OCI runtime — containerd's shim, containerd,
    /// dockerd, conmon, podman — by the installed file's name only, as
    /// [`Self::ContainerRuntime`].
    RuntimeManager,
}

/// Lot 347: the OCI runtimes, by the name of an installed file in the
/// system's binary directories (the name only chooses which files are
/// recorded: an exec is then told by its identity or its content).
pub const CONTAINER_RUNTIMES: &[&str] = &["runc", "crun"];

/// Lot 347: what starts an OCI runtime, by the installed file's name as
/// [`CONTAINER_RUNTIMES`]: containerd's shims (Docker, containerd, nerdctl),
/// dockerd (its builder's runc), conmon and podman (Podman).
pub const RUNTIME_MANAGERS: &[&str] = &[
    "containerd-shim-runc-v2",
    "containerd-shim-runc-v1",
    "containerd-shim",
    "containerd",
    "dockerd",
    "conmon",
    "podman",
];

impl ProgramKind {
    /// The kind a program's name gives — an executed file's basename, a word
    /// of a command line (its directories dropped): a shell or an
    /// interpreter of [`SHELLS`] or [`INTERPRETERS`], with a version suffix
    /// of digits and dots, or busybox.
    pub fn of_name(name: &str) -> Option<Self> {
        let base = base_of(name);
        if base.starts_with(BUSYBOX) {
            return Some(Self::Busybox);
        }
        if crate::posture::script_args::is_loader_name(base) {
            return Some(Self::Loader);
        }
        if SHELLS.iter().any(|s| program_is(base, s)) {
            return Some(Self::Shell);
        }
        INTERPRETERS
            .iter()
            .any(|s| program_is(base, s))
            .then_some(Self::Interpreter)
    }

    /// Lot 347: the kind an INSTALLED file's name gives (the agent's records
    /// of the system's binary directories only): [`Self::of_name`]'s, or an
    /// OCI runtime or its manager by the exact name. An exec is never given
    /// these kinds by its name ([`Self::of_name`] knows none of them).
    pub fn of_installed_name(name: &str) -> Option<Self> {
        Self::of_name(name).or_else(|| {
            let base = base_of(name);
            if CONTAINER_RUNTIMES.contains(&base) {
                Some(Self::ContainerRuntime)
            } else if RUNTIME_MANAGERS.contains(&base) {
                Some(Self::RuntimeManager)
            } else {
                None
            }
        })
    }

    /// Lot 347: a container runtime's kind — the programs R020 does not
    /// compare a running image with (no shell runs in them).
    pub fn is_container_runtime(self) -> bool {
        matches!(self, Self::ContainerRuntime | Self::RuntimeManager)
    }
}

/// `base` is the program `name`, or `name` with a version suffix of digits
/// and dots (`php-fpm8.3`, `python3.12`).
pub(crate) fn program_is(base: &str, name: &str) -> bool {
    base.strip_prefix(name)
        .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// The last component of a path.
pub(crate) fn base_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The review of #578 (P3): musl's dynamic loader run as `ldd` (its
/// `argv[0]` ends with `ldd`, as musl reads it: Debian's `musl-ldd`), which
/// lists its operand's libraries and runs nothing — the loader by the
/// kernel's file (the LSM hook's, or the pump's `/proc/<pid>/exe`), musl's
/// by that file's name in a root-owned tree.
pub fn musl_ldd(event: &Event) -> bool {
    let Event::ProcessSpawn { argv, .. } = event else {
        return false;
    };
    system_loader(event) == Some(SystemLoader::Musl)
        && argv.first().is_some_and(|a| a.ends_with("ldd"))
}

/// The review of #578 (re-check 1, R1-1): the C library whose dynamic
/// loader an exec of the loader runs ([`system_loader`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemLoader {
    /// glibc's: `--list` and `LD_TRACE_LOADED_OBJECTS` list the program —
    /// and still load and run the libraries it names for auditing.
    Glibc,
    /// musl's: `--list`, or run as `ldd`, lists the program; it reads no
    /// `LD_TRACE_LOADED_OBJECTS` (it runs the program then) and has no
    /// auditing interface.
    Musl,
}

/// The review of #578 (re-check 1, R1-1): whose loader the kernel executed
/// for `event` — its file (the LSM hook's, or the pump's
/// `/proc/<pid>/exe`) by its IDENTITY: the device and inode of a dynamic
/// loader the system installed ([`installed_image`]: the distributions'
/// loader paths, recorded at the agent's start, every minute and when an
/// exec of a loader not known yet is read), in a root-owned system tree,
/// neither a memfd nor unlinked — musl's by the name of the loader path it
/// was recorded at (`ld-musl-*`), glibc's any other — never by the executed
/// file's PATH: a program named `ld.so` can be placed in a system tree a
/// user writes (`/nix/store`, `/opt`). `None`
/// for any other file, one known by its name only: what such a program
/// does with a loader's options is not known — it is judged as running
/// what it was given ([`super::loader_code`]).
pub fn system_loader(event: &Event) -> Option<SystemLoader> {
    use common::wire::exe::exe_flags::{DELETED, KNOWN, MEMFD, PROC_EXE};
    let Event::ProcessSpawn { exe, .. } = event else {
        return None;
    };
    if exe.flags & (KNOWN | PROC_EXE) == 0 || exe.flags & (MEMFD | DELETED) != 0 {
        return None;
    }
    let image = installed_image((exe.dev, exe.ino)).filter(|i| {
        i.kind == ProgramKind::Loader && crate::posture::lineage::in_system_tree(&i.path)
    })?;
    Some(if base_of(&image.path).starts_with("ld-musl-") {
        SystemLoader::Musl
    } else {
        SystemLoader::Glibc
    })
}

/// A word of a command line names a shell (`/bin/sh`, `bash`): by name —
/// a command line holds names, no executed file.
pub fn names_a_shell(word: &str) -> bool {
    ProgramKind::of_name(word) == Some(ProgramKind::Shell)
}

/// A word of a command line names an interpreter (`python3`, `perl`).
pub fn names_an_interpreter(word: &str) -> bool {
    ProgramKind::of_name(word) == Some(ProgramKind::Interpreter)
}

/// A word of a command line names busybox.
pub fn names_busybox(word: &str) -> bool {
    ProgramKind::of_name(word) == Some(ProgramKind::Busybox)
}

/// Launchers a command line runs its program through (lot 313, BUG-112:
/// socat's `EXEC:/usr/bin/env sh`, `EXEC:setsid bash -i`): each with the
/// letters of its options that take a value (`-u NAME`), its long options
/// that do (`--unset NAME`; `--name=value` carries its own), the operands
/// it reads before the program (`timeout`'s duration, `chrt`'s priority,
/// `taskset`'s mask, `chroot`'s root), and whether, given no program, it
/// starts a shell itself (`chroot /`, `nsenter -t 1 -m`, `unshare -r`; the
/// review of #549, F6).
const LAUNCHERS: &[(&str, &str, &[&str], usize, bool)] = &[
    ("env", "uCPS", &["unset", "chdir", "split-string"], 0, false),
    ("setsid", "", &[], 0, false),
    ("nohup", "", &[], 0, false),
    ("stdbuf", "ioe", &["input", "output", "error"], 0, false),
    ("timeout", "ks", &["kill-after", "signal"], 1, false),
    ("nice", "n", &["adjustment"], 0, false),
    ("ionice", "cnp", &["class", "classdata", "pid"], 0, false),
    ("chrt", "", &[], 1, false),
    ("taskset", "", &[], 1, false),
    (
        "sudo",
        "ugCDhprtUT",
        &[
            "user",
            "group",
            "close-from",
            "chdir",
            "host",
            "prompt",
            "role",
            "type",
        ],
        0,
        false,
    ),
    ("doas", "uC", &[], 0, false),
    ("chroot", "", &["userspec", "groups"], 1, true),
    (
        "nsenter",
        "tSGwWNmuinpUCT",
        &["target", "setuid", "setgid", "wd", "wdns"],
        0,
        true,
    ),
    (
        "unshare",
        "S",
        &["setuid", "setgid", "map-user", "map-group"],
        0,
        true,
    ),
    (
        "setpriv",
        "",
        &[
            "reuid",
            "regid",
            "groups",
            "inh-caps",
            "bounding-set",
            "securebits",
        ],
        0,
        false,
    ),
];

/// Programs that start a shell of their own (`script -qc /bin/bash
/// /dev/null`; `script` alone runs `$SHELL`; `su` and `runuser` run the
/// target's shell, with `-c` too).
const STARTS_A_SHELL: &[&str] = &["script", "su", "runuser"];

/// Lot 313 (the review of #549, F2, F6): `exe` (a path or a name) is a
/// program that starts another one in its process or as its child — a
/// launcher ([`LAUNCHERS`]), `su`, `runuser`, `script`, busybox, the
/// dynamic loader.
pub fn names_a_launcher(exe: &str) -> bool {
    let base = base_of(exe);
    LAUNCHERS.iter().any(|(n, ..)| program_is(base, n))
        || STARTS_A_SHELL.iter().any(|n| program_is(base, n))
        || names_busybox(base)
        || crate::posture::script_args::is_loader_name(base)
}

/// Lot 313 (BUG-112): the command line `words` (its program first, as a
/// command line names it) runs a shell — its program, read past its
/// launchers ([`LAUNCHERS`]; `sudo -i`/`-s`; `env -S` splitting its
/// string; the dynamic loader, read with its table; busybox, the program
/// its argv names, as busybox reads it), is a shell, a program that starts
/// one, a launcher that starts one given no program, or an interpreter
/// running no script it names (inline code, its standard input, a REPL,
/// options the interpreters' one reader does not understand).
pub fn command_runs_a_shell(words: &[String]) -> bool {
    let mut at = 0;
    let mut shell_if_none = false;
    while let Some(word) = words.get(at) {
        let base = base_of(word);
        if names_busybox(base) {
            // busybox's own reading (`busybox_program`)
            let Some((program, from)) = crate::posture::script_args::busybox_program(&words[at..])
            else {
                return false;
            };
            if crate::posture::script_args::BUSYBOX_SHELLS.contains(&program) {
                return true;
            }
            // the program's own word, read on as any program
            at += from - 1;
            if names_busybox(base_of(program)) {
                return false;
            }
            continue;
        }
        if crate::posture::script_args::is_loader_name(base) {
            let Some((_, from)) = crate::posture::script_args::loader_program(&words[at..]) else {
                return false;
            };
            at += from;
            continue;
        }
        let Some((_, letters, long, operands, shell_alone)) =
            LAUNCHERS.iter().find(|(n, ..)| *n == base)
        else {
            break;
        };
        at += 1;
        shell_if_none = *shell_alone;
        // its options, then its operands before the program
        while let Some(w) = words.get(at) {
            if w == "--" {
                at += 1;
                break;
            }
            if base == "env" && !w.starts_with('-') && w.contains('=') {
                at += 1;
                continue;
            }
            if let Some(name) = w.strip_prefix("--") {
                at += 1;
                let (name, value) = name
                    .split_once('=')
                    .map_or((name, None), |(n, v)| (n, Some(v)));
                if base == "env" && name == "split-string" {
                    // env -S: its string is the command line
                    let split = value.or_else(|| words.get(at).map(String::as_str));
                    return split_string_runs_a_shell(
                        split,
                        &words[at + usize::from(value.is_none())..],
                    );
                }
                if base == "sudo" && ["login", "shell"].contains(&name) {
                    return true;
                }
                if value.is_none() && long.contains(&name) {
                    at += 1;
                }
                continue;
            }
            if let Some(cluster) = w.strip_prefix('-').filter(|c| !c.is_empty()) {
                at += 1;
                if base == "sudo" && cluster.contains(['i', 's']) {
                    return true;
                }
                // a letter that takes a value: the rest, else the next word
                if let Some(i) = cluster.find(|c| letters.contains(c)) {
                    let rest = &cluster[i + 1..];
                    if base == "env" && cluster[i..].starts_with('S') {
                        let split = (!rest.is_empty())
                            .then_some(rest)
                            .or_else(|| words.get(at).map(String::as_str));
                        let after = at + usize::from(rest.is_empty());
                        return split_string_runs_a_shell(split, words.get(after..).unwrap_or(&[]));
                    }
                    if rest.is_empty() {
                        at += 1;
                    }
                }
                continue;
            }
            break;
        }
        at += operands;
    }
    let Some(program) = words.get(at) else {
        // a launcher that starts a shell given no program (`chroot /`)
        return shell_if_none;
    };
    if names_a_shell(program)
        || STARTS_A_SHELL
            .iter()
            .any(|n| program_is(base_of(program), n))
    {
        return true;
    }
    names_an_interpreter(program)
        && crate::posture::script_args::runs_of(std::path::Path::new(program), &words[at..])
            .script()
            .is_none()
}

/// `env -S STRING [ARGS]`: the string split at its whitespace, then the
/// arguments, is the command line.
fn split_string_runs_a_shell(split: Option<&str>, rest: &[String]) -> bool {
    let mut words: Vec<String> = split
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_string)
        .collect();
    words.extend(rest.iter().cloned());
    command_runs_a_shell(&words)
}

/// The tool of `tools` an exec runs: by its `comm`, or by the kernel's
/// executed file's name (lot 313: a link to `/usr/bin/socat` under another
/// name runs socat; its `comm` is the link's), a version suffix of digits
/// and dots allowed on either (the lab, 12/11: Debian's and Ubuntu's socat
/// 1.8 installs `/usr/bin/socat1`, `/usr/bin/socat` a link to it).
pub fn tool_named<'a>(event: &Event, tools: &[&'a str]) -> Option<&'a str> {
    let Event::ProcessSpawn { comm, .. } = event else {
        return None;
    };
    let image = kernel_image(event).map(base_of);
    tools
        .iter()
        .find(|t| program_is(comm, t) || image.is_some_and(|i| program_is(i, t)))
        .copied()
}

/// One installed program: its identity as the exec sensor reports an
/// executed file (`st_dev` in the kernel's form, `MKDEV`, and `st_ino`), its
/// length and path (what a copy is compared with), and its kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledImage {
    pub id: (u64, u64),
    pub len: u64,
    pub path: String,
    pub kind: ProgramKind,
}

/// (pid, the exec's time): one exec.
type ExecKey = (u32, u64);

#[derive(Default)]
struct Known {
    /// The installed programs, oldest first (an upgrade adds an image and
    /// keeps the one it replaced: a process may still run it).
    installed: VecDeque<InstalledImage>,
    /// The execs the pump found to be a copy of an installed program; lot
    /// 313 (the 2404 lab's review): `None` for an exec the pump could not
    /// compare (its budget spent), its identity unverified.
    copies: HashMap<ExecKey, Option<ProgramKind>>,
    order: VecDeque<ExecKey>,
    /// Lot 347: the memfd execs the pump found to be, byte for byte and
    /// sealed, an installed OCI runtime's image — that image's identity.
    clones: HashMap<ExecKey, RuntimeClone>,
    clone_order: VecDeque<ExecKey>,
    /// The review of #578 (N1): the files the dynamic loader was given
    /// through a link of `/proc`, as the pump placed them ([`LoaderFile`]).
    loader_files: HashMap<ExecKey, Vec<LoaderFile>>,
    loader_order: VecDeque<ExecKey>,
}

/// The review of #578 (N1): a file the dynamic loader was given through a
/// link of `/proc` — `/proc/self/root/…`, `/proc/<pid>/cwd/…`,
/// `/proc/self/fd/N`, `/dev/fd/N` and their kin — placed by the exec pump
/// by the kernel's identity of the file: the link opened in the process's
/// own view (the kernel follows it), the file it reaches found among the
/// files the process maps (the loader mapped it). The staging rules judge
/// it as a direct exec of that file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoaderFile {
    /// The caller's text, as the loader was given it.
    pub text: String,
    /// The file's path in the host's view, as the kernel names it (a
    /// memfd's `/memfd:` name), without the ` (deleted)` of an unlinked one.
    pub path: String,
    /// A `memfd_create` file.
    pub memfd: bool,
    /// Unlinked (`i_nlink == 0`), or an `O_TMPFILE`.
    pub deleted: bool,
}

/// The installed programs the agent recorded, and the copies the exec pump
/// found: one host's.
static KNOWN: LazyLock<RwLock<Known>> = LazyLock::new(Default::default);

/// The installed images kept at most: every shell and interpreter of a
/// host, and the ones its upgrades replaced.
pub const INSTALLED_CAP: usize = 512;

/// The execs whose copy the pump found, kept at most (the oldest out).
pub const COPIES_CAP: usize = 1024;

impl Known {
    /// `image` recorded, at most `cap` kept (the oldest out); `true` when
    /// its identity is new.
    fn record(&mut self, image: InstalledImage, cap: usize) -> bool {
        if image.id == (0, 0) || self.installed.contains(&image) {
            return false;
        }
        // an inode number a removed file had, now another installed
        // program's: the latest is the file
        if let Some(old) = self.installed.iter_mut().find(|i| i.id == image.id) {
            *old = image;
            return true;
        }
        if self.installed.len() >= cap {
            self.installed.pop_front();
        }
        self.installed.push_back(image);
        true
    }

    /// Lot 347: the installed runtime image `id` kept as the content of the
    /// memfd exec `key`, at most `cap` execs (the oldest out).
    fn keep_clone(&mut self, key: ExecKey, clone: RuntimeClone, cap: usize) {
        if self.clones.insert(key, clone).is_none() {
            self.clone_order.push_back(key);
        }
        while self.clone_order.len() > cap {
            if let Some(old) = self.clone_order.pop_front() {
                self.clones.remove(&old);
            }
        }
    }

    /// The review of #578 (N1): `files` kept for the exec `key`, at most
    /// `cap` execs (the oldest out).
    fn keep_loader_files(&mut self, key: ExecKey, files: Vec<LoaderFile>, cap: usize) {
        if self.loader_files.insert(key, files).is_none() {
            self.loader_order.push_back(key);
        }
        while self.loader_order.len() > cap {
            if let Some(old) = self.loader_order.pop_front() {
                self.loader_files.remove(&old);
            }
        }
    }

    /// `kind` kept for the exec `key`, at most `cap` execs (the oldest out).
    fn keep(&mut self, key: ExecKey, kind: Option<ProgramKind>, cap: usize) {
        if self.copies.insert(key, kind).is_none() {
            self.order.push_back(key);
        }
        while self.order.len() > cap {
            if let Some(old) = self.order.pop_front() {
                self.copies.remove(&old);
            }
        }
    }
}

/// Record an installed program; `true` when its identity is new. `(0, 0)`
/// is no identity.
pub fn record_installed(image: InstalledImage) -> bool {
    KNOWN.write().record(image, INSTALLED_CAP)
}

/// The installed programs `len` bytes long (what the pump compares a
/// running image with).
pub fn installed_of_len(len: u64) -> Vec<InstalledImage> {
    KNOWN
        .read()
        .installed
        .iter()
        .filter(|i| i.len == len)
        .cloned()
        .collect()
}

/// Lot 347: the installed OCI runtimes ([`ProgramKind::ContainerRuntime`])
/// `len` bytes long, the latest recorded first (what the pump compares a
/// memfd copy with).
pub fn runtimes_of_len(len: u64) -> Vec<InstalledImage> {
    KNOWN
        .read()
        .installed
        .iter()
        .rev()
        .filter(|i| i.len == len && i.kind == ProgramKind::ContainerRuntime)
        .cloned()
        .collect()
}

/// The installed program whose identity is `id` and whose length is `len`
/// (the exec pump's `fstat`: an inode number a removed program had, now a
/// user's file of another length, is not that program).
pub fn installed_kind_sized(id: (u64, u64), len: u64) -> Option<ProgramKind> {
    if id == (0, 0) {
        return None;
    }
    KNOWN
        .read()
        .installed
        .iter()
        .find(|i| i.id == id && i.len == len)
        .map(|i| i.kind)
}

/// Lot 347: the installed program whose identity is `id` (its path and
/// kind as recorded).
pub fn installed_image(id: (u64, u64)) -> Option<InstalledImage> {
    if id == (0, 0) {
        return None;
    }
    KNOWN.read().installed.iter().find(|i| i.id == id).cloned()
}

/// The installed program whose identity is `id`.
pub fn installed_kind(id: (u64, u64)) -> Option<ProgramKind> {
    if id == (0, 0) {
        return None;
    }
    KNOWN
        .read()
        .installed
        .iter()
        .find(|i| i.id == id)
        .map(|i| i.kind)
}

fn exec_key(event: &Event) -> Option<ExecKey> {
    match event {
        Event::ProcessSpawn {
            pid, timestamp_ns, ..
        } => Some((*pid, *timestamp_ns)),
        _ => None,
    }
}

/// The exec pump's answer for `event`: its running image is a copy of an
/// installed program of `kind`.
pub fn keep_copy(event: &Event, kind: ProgramKind) {
    if let Some(key) = exec_key(event) {
        KNOWN.write().keep(key, Some(kind), COPIES_CAP);
    }
}

/// Lot 313 (the coordinator's fail-safe for F1's budget): the exec pump
/// could not compare `event`'s running image (the second's budget spent):
/// its identity is unverified ([`unverified`]).
pub fn keep_unverified(event: &Event) {
    if let Some(key) = exec_key(event) {
        KNOWN.write().keep(key, None, COPIES_CAP);
    }
}

/// The exec pump did not compare `event`'s running image: a flood spent
/// the budget. R020 records such an exec of a user-writable image with its
/// stdio on a socket ("identity unverified"), never lets it pass silently.
pub fn unverified(event: &Event) -> bool {
    exec_key(event).is_some_and(|key| matches!(KNOWN.read().copies.get(&key), Some(None)))
}

/// Lot 347: what the exec pump found of a memfd exec that is an installed
/// OCI runtime's copy of itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeClone {
    /// The installed runtime whose image the memfd — sealed against
    /// writing, shrinking and growing when the pump read it — is, byte for
    /// byte.
    pub image: (u64, u64),
    /// The processes the pump saw above the exec at the exec, with the
    /// image each ran (`/proc/<pid>/exe`'s device, in the kernel's form, and
    /// inode): its parent, and that parent's parent when it started no
    /// later. R004 asks it for a forker the lineage holds no exec of — a
    /// fork that never executed (conmon's monitor, forked as it daemonized).
    pub seen: Vec<(u32, (u64, u64))>,
    /// The review of #556 (F2): the bytes were NOT compared — the compare
    /// budget's share of the exec's uid was spent this second; `image` is
    /// then the installed runtime of the copy's length, every other fact
    /// held (sealed at the exec and at the read, the parent a runtime's or a
    /// manager's file) — any program of that length. R004 records root's,
    /// never killing it, and kills any other uid's (the re-check of #556,
    /// N1: a user spends its own share with decoys).
    pub unverified: bool,
    /// Lot 381 (F6-6 of the pre-alpha's Phase 6b): with `unverified`, the
    /// bytes were not compared because the copy was gone before the pump
    /// read it — every thread of the exec's process exited, and none of
    /// its parent's children the pump read ran the copy (runc 1.1's `runc
    /// init` lives a few milliseconds past its exec) — not the budget;
    /// `image` is then the installed runtime the exec's parent runs, the
    /// length not known (the review of #588, F2: kept only in runc 1.1's
    /// re-exec). R004 records root's High, never killing it, and kills any
    /// other uid's, as past the budget.
    pub gone: bool,
    /// The review of #578 (N3): with `unverified`, this skip opened an
    /// episode of its uid's spent budget (none for that uid in the minute
    /// before) — R004's record of it says so, once per episode, naming who
    /// spent the budget.
    pub episode: Option<BudgetEpisode>,
}

/// The review of #578 (N3): the first runtime copy left uncompared in an
/// episode of a spent compare budget — the uid whose share ran out, and the
/// uid that read the most in that second (and how many bytes), which may be
/// another: a flood spent on purpose is named.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BudgetEpisode {
    pub uid: u32,
    pub top: Option<(u32, u64)>,
}

impl RuntimeClone {
    /// The image the pump saw `pid` run at the exec.
    pub fn seen_image(&self, pid: u32) -> Option<(u64, u64)> {
        self.seen
            .iter()
            .find(|(p, id)| *p == pid && pid != 0 && *id != (0, 0))
            .map(|(_, id)| *id)
    }
}

/// Lot 347: the exec pump's answer for `event`, a memfd exec: its running
/// image is an installed OCI runtime's ([`RuntimeClone`]), or (F2) may be,
/// its bytes not compared (`unverified`).
pub fn keep_runtime_clone(event: &Event, clone: RuntimeClone) {
    if clone.image == (0, 0) {
        return;
    }
    if let Some(key) = exec_key(event) {
        KNOWN.write().keep_clone(key, clone, COPIES_CAP);
    }
}

/// The review of #578 (N1): the exec pump's placement of the files
/// `event`'s dynamic loader was given through a link of `/proc`
/// ([`LoaderFile`]); those it could not place are not kept.
pub fn keep_loader_files(event: &Event, files: Vec<LoaderFile>) {
    if files.is_empty() {
        return;
    }
    if let Some(key) = exec_key(event) {
        KNOWN.write().keep_loader_files(key, files, COPIES_CAP);
    }
}

/// The review of #578 (N1): the pump's placement of `text`, a file
/// `event`'s dynamic loader was given ([`keep_loader_files`]).
pub fn loader_file(event: &Event, text: &str) -> Option<LoaderFile> {
    let key = exec_key(event)?;
    KNOWN
        .read()
        .loader_files
        .get(&key)?
        .iter()
        .find(|f| f.text == text)
        .cloned()
}

/// Lot 347: what the exec pump found of `event`'s memfd
/// ([`keep_runtime_clone`]); `None` when it found no installed runtime's
/// copy, could not compare (the process gone, the budget spent) or the exec
/// is no memfd's.
pub fn runtime_clone_of(event: &Event) -> Option<RuntimeClone> {
    let key = exec_key(event)?;
    KNOWN.read().clones.get(&key).cloned()
}

/// What the pump found `event`'s image to be a copy of.
pub fn copy_of(event: &Event) -> Option<ProgramKind> {
    let key = exec_key(event)?;
    KNOWN.read().copies.get(&key).copied().flatten()
}

/// What the kernel executed for `event` (an exec), by identity: the pump's
/// content check, else the installed programs' device and inode (the LSM
/// hook's, or the pump's `/proc/<pid>/exe` in tracepoint mode), else the
/// executed file's name
/// (module docs) — and, for the dynamic loader (by any of those: a renamed
/// copy of it too, the re-check of #549's R2), the program it runs: its
/// operand's kind, as the pump found it (a copy by its content) or by its
/// name (the review of #549, F4).
pub fn image_kind(event: &Event) -> Option<ProgramKind> {
    let Event::ProcessSpawn {
        filename,
        exe,
        argv,
        ..
    } = event
    else {
        return None;
    };
    use common::wire::exe::exe_flags::{KNOWN, PROC_EXE};
    let kind = copy_of(event)
        .or_else(|| {
            (exe.flags & (KNOWN | PROC_EXE) != 0)
                .then(|| installed_kind((exe.dev, exe.ino)))
                .flatten()
        })
        .or_else(|| ProgramKind::of_name(exe.path_or(filename)))?;
    if kind != ProgramKind::Loader {
        return Some(kind);
    }
    let (program, _) = crate::posture::script_args::loader_program(argv)?;
    ProgramKind::of_name(program).filter(|k| *k != ProgramKind::Loader)
}

/// The exec runs the dynamic loader (by identity or name): its operand's
/// index in its argv. Lot 370 (05-3.3): the staging rules read it too
/// ([`super::loader_code`]).
pub fn loader_operand_at(event: &Event) -> Option<usize> {
    let Event::ProcessSpawn {
        filename,
        exe,
        argv,
        ..
    } = event
    else {
        return None;
    };
    use common::wire::exe::exe_flags::{KNOWN, PROC_EXE};
    let loader = matches!(copy_of(event), Some(ProgramKind::Loader))
        || (exe.flags & (KNOWN | PROC_EXE) != 0
            && installed_kind((exe.dev, exe.ino)) == Some(ProgramKind::Loader))
        || ProgramKind::of_name(exe.path_or(filename)) == Some(ProgramKind::Loader);
    loader
        .then(|| crate::posture::script_args::loader_program(argv))
        .flatten()
        .map(|(_, at)| at)
}

/// The arguments the program an exec runs reads: the exec's own, or under
/// the dynamic loader its operand's (its `argv[0]` the operand).
fn program_argv(event: &Event) -> &[String] {
    let Event::ProcessSpawn { argv, .. } = event else {
        return &[];
    };
    match loader_operand_at(event) {
        Some(at) => &argv[at..],
        None => argv,
    }
}

/// The program an exec runs is a shell (`Some(true)`) or an interpreter
/// (`Some(false)`) — busybox's by the program its `argv` names; `None` for
/// anything else.
pub fn shell_or_interpreter(event: &Event) -> Option<bool> {
    match image_kind(event)? {
        ProgramKind::Shell => Some(true),
        ProgramKind::Interpreter => Some(false),
        ProgramKind::Loader | ProgramKind::ContainerRuntime | ProgramKind::RuntimeManager => None,
        ProgramKind::Busybox => {
            let (program, _) = crate::posture::script_args::busybox_program(program_argv(event))?;
            crate::posture::script_args::BUSYBOX_SHELLS
                .contains(&program)
                .then_some(true)
        }
    }
}

/// The file the kernel executed for `event`, as the exec sensor placed it
/// (`ExeIdentity::path`: the LSM hook's path mapped to its mount point; in
/// tracepoint mode the exec pump's — `/proc/<pid>/exe`, or a whole absolute
/// string resolved lexically, external audit PROC-002/003) — `None` when it
/// is not known: never the caller's raw string, cut at 255 bytes or not
/// (BUG-119).
pub fn kernel_image(event: &Event) -> Option<&str> {
    let exe = match event {
        Event::ProcessSpawn { exe, .. } | Event::ExecCheck { exe, .. } => exe,
        _ => return None,
    };
    let path = exe.path_or("");
    (!path.is_empty()).then_some(path)
}

/// The executed file lies in a root-owned system tree
/// ([`crate::posture::lineage::in_system_tree`]), by the kernel's path
/// ([`kernel_image`]): a file whose place is not known is in none.
pub fn exec_in_system_tree(event: &Event) -> bool {
    kernel_image(event).is_some_and(crate::posture::lineage::in_system_tree)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::rules::testutil::{spawn, spawn_exe};

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn with_argv(mut e: Event, a: &[&str]) -> Event {
        if let Event::ProcessSpawn { argv: v, .. } = &mut e {
            *v = argv(a);
        }
        e
    }

    fn with_id(mut e: Event, pid: u32, ts: u64, id: (u64, u64)) -> Event {
        if let Event::ProcessSpawn {
            pid: p,
            timestamp_ns,
            exe,
            ..
        } = &mut e
        {
            *p = pid;
            *timestamp_ns = ts;
            (exe.dev, exe.ino) = id;
        }
        e
    }

    #[test]
    fn names_give_a_kind() {
        for (n, k) in [
            ("/bin/sh", Some(ProgramKind::Shell)),
            ("bash", Some(ProgramKind::Shell)),
            ("ksh93", Some(ProgramKind::Shell)),
            ("python3.12", Some(ProgramKind::Interpreter)),
            ("/usr/bin/perl", Some(ProgramKind::Interpreter)),
            ("/bin/busybox", Some(ProgramKind::Busybox)),
            ("busybox.static", Some(ProgramKind::Busybox)),
            ("/lib64/ld-linux-x86-64.so.2", Some(ProgramKind::Loader)),
            ("shellcheck", None),
            ("bashbug", None),
            ("x", None),
            ("", None),
        ] {
            assert_eq!(ProgramKind::of_name(n), k, "{n}");
        }
        assert!(names_a_shell("/usr/bin/zsh") && !names_a_shell("python3"));
        assert!(names_an_interpreter("ruby") && !names_an_interpreter("sh"));
        assert!(names_busybox("/bin/busybox") && !names_busybox("sh"));
    }

    /// The installed programs by their identity: a hard link or a bind
    /// mount of `/usr/bin/bash` under another name is bash; `(0, 0)` and a
    /// tracepoint exec (no identity from the hook) are none.
    #[test]
    fn an_installed_shell_is_known_by_its_identity_under_any_name() {
        let bash = (0x0fd0_0001, 313_001);
        assert!(record_installed(InstalledImage {
            id: bash,
            len: 1_446_024,
            path: "/usr/bin/bash".into(),
            kind: ProgramKind::Shell,
        }));
        assert!(!record_installed(InstalledImage {
            id: bash,
            len: 1_446_024,
            path: "/usr/bin/bash".into(),
            kind: ProgramKind::Shell,
        }));
        assert!(!record_installed(InstalledImage {
            id: (0, 0),
            len: 1,
            path: "/x".into(),
            kind: ProgramKind::Shell,
        }));
        assert_eq!(installed_kind(bash), Some(ProgramKind::Shell));
        assert_eq!(installed_kind((0, 0)), None);
        assert!(installed_of_len(1_446_024).iter().any(|i| i.id == bash));
        let link = with_id(
            spawn_exe("x", "/home/u/x", "/home/u/x", 0),
            313_101,
            1,
            bash,
        );
        assert_eq!(image_kind(&link), Some(ProgramKind::Shell));
        assert_eq!(shell_or_interpreter(&link), Some(true));
        // the same numbers from a tracepoint exec: no identity from the hook
        let tp = with_id(spawn("x", "/home/u/x"), 313_102, 1, bash);
        assert_eq!(image_kind(&tp), None);
    }

    /// The pump's content check is per exec: another exec of the pid is
    /// not a copy.
    #[test]
    fn a_copy_is_kept_per_exec() {
        let e = with_id(
            spawn_exe("x", "/home/u/x", "/home/u/x", 0),
            313_201,
            7,
            (9, 9),
        );
        assert_eq!(image_kind(&e), None);
        keep_copy(&e, ProgramKind::Shell);
        assert_eq!(copy_of(&e), Some(ProgramKind::Shell));
        assert_eq!(shell_or_interpreter(&e), Some(true));
        let later = with_id(e.clone(), 313_201, 8, (9, 9));
        assert_eq!(copy_of(&later), None);
    }

    /// Both tables are bounded, the oldest out first (on a table of the
    /// test's own: the process's is shared by the tests).
    #[test]
    fn the_tables_are_bounded() {
        let mut k = Known::default();
        for i in 0..5u32 {
            k.keep((i, 1), Some(ProgramKind::Shell), 3);
        }
        assert_eq!(k.copies.len(), 3);
        assert!(!k.copies.contains_key(&(0, 1)) && k.copies.contains_key(&(4, 1)));
        let image = |n: u64| InstalledImage {
            id: (1, n),
            len: n,
            path: format!("/usr/bin/sh{n}"),
            kind: ProgramKind::Shell,
        };
        for n in 1..=4 {
            assert!(k.record(image(n), 3));
        }
        assert!(!k.record(image(4), 3), "known");
        // an inode number reused by another installed program: the latest
        let reused = InstalledImage {
            id: (1, 4),
            len: 99,
            path: "/usr/bin/python3".into(),
            kind: ProgramKind::Interpreter,
        };
        assert!(k.record(reused.clone(), 3));
        assert_eq!(k.installed.iter().filter(|i| i.id == (1, 4)).count(), 1);
        assert!(k.installed.contains(&reused));
        assert_eq!(k.installed.len(), 3);
        assert!(k.installed.iter().all(|i| i.id != (1, 1)), "the oldest out");
    }

    /// busybox runs the program its `argv` names, as busybox reads it.
    #[test]
    fn busybox_runs_the_shell_its_argv_names() {
        let bb = |a: &[&str]| {
            shell_or_interpreter(&with_argv(
                spawn_exe("busybox", "/bin/busybox", "/bin/busybox", 0),
                a,
            ))
        };
        for a in [
            &["sh", "-i"][..],
            &["-sh"],
            &["-ash"],
            &["/bin/sh"],
            &["busybox", "sh", "-i"],
            &["/bin/busybox", "sh"],
            &["busybox", "/bin/ash"],
            &["busybox.static", "sh"],
            &["busybox", "busybox", "hush"],
        ] {
            assert_eq!(bb(a), Some(true), "{a:?}");
        }
        for a in [
            &["busybox", "nc", "h", "1"][..],
            &["busybox", "cat"],
            &["busybox"],
            &["busybox", "--help", "sh"],
            &["busybox", "--list"],
            &["busybox", "-sh"],
            &["/x/-sh"],
            &["ls"],
        ] {
            assert_eq!(bb(a), None, "{a:?}");
        }
    }

    /// BUG-112: a command line's program, read past its launchers.
    #[test]
    fn a_command_line_s_program_is_read_past_its_launchers() {
        let runs = |c: &str| command_runs_a_shell(&argv(&c.split(' ').collect::<Vec<_>>()));
        for c in [
            "/bin/sh",
            "bash -li",
            "/usr/bin/env sh",
            "env -i PATH=/bin HOME=/ bash -i",
            "env -u HISTFILE -- /bin/bash",
            "/usr/bin/setsid bash -i",
            "setsid -w nohup zsh",
            "stdbuf -o0 -e 0 bash",
            "stdbuf --output L sh",
            "timeout 3600 bash",
            "timeout -k 5 -s KILL 60 sh -i",
            "nice -n 19 ionice -c 3 bash",
            "chrt -f 10 taskset 0x1 sh",
            "sudo -u root bash",
            "doas sh",
            "busybox sh",
            "/bin/busybox ash -i",
            "script -qc /bin/bash /dev/null",
            "python3 -c import",
            "python3",
            "perl -e exec",
            "ruby -rsocket -e x",
            "python3 -X frozen_modules=off -c x",
        ] {
            assert!(runs(c), "{c}");
        }
        for c in [
            "/usr/bin/id",
            "cat",
            "env",
            "env FOO=1",
            "timeout 5",
            "python3 /srv/app/main.py",
            "busybox cat",
            "nohup /usr/bin/tail -f /var/log/syslog",
            "",
        ] {
            assert!(!runs(c), "{c}");
        }
    }

    /// The tool an exec runs: by its `comm`, or the kernel's executed file.
    #[test]
    fn a_tool_is_named_by_its_comm_or_its_executed_file() {
        let tools = ["socat", "msfvenom"];
        let by_link = spawn_exe("x", "/home/u/x", "/usr/bin/socat", 0);
        assert_eq!(tool_named(&by_link, &tools), Some("socat"));
        assert_eq!(tool_named(&spawn("socat", "/x"), &tools), Some("socat"));
        assert_eq!(tool_named(&spawn("x", "/usr/bin/socat"), &tools), None);
        assert_eq!(
            tool_named(&spawn_exe("socatx", "/x", "/usr/bin/socatx", 0), &tools),
            None
        );
        // the lab (12/11): socat 1.8's file is `socat1`, `socat` a link
        let socat1 = spawn_exe("relay", "/home/u/relay", "/usr/bin/socat1", 0);
        assert_eq!(tool_named(&socat1, &tools), Some("socat"));
        assert_eq!(
            tool_named(
                &spawn_exe("socat1", "/usr/bin/socat1", "/usr/bin/socat1", 0),
                &tools
            ),
            Some("socat")
        );
        assert_eq!(
            tool_named(&spawn_exe("socat-x", "/x", "/usr/bin/socat-x", 0), &tools),
            None
        );
    }

    /// BUG-119's family (lot 313's mini-hunt): the lineage keeps the
    /// caller's string when the kernel's path is not known, and judged it
    /// with the same tree test — a cut `/usr/bin/./././…` was an installed
    /// program, a trusted writer's hop. A string with an empty, `.` or `..`
    /// segment is no canonical path: in no system tree.
    #[test]
    fn bug119_a_cut_string_is_no_installed_program_anywhere() {
        let cut = format!("/usr/bin/{}", "./".repeat(123));
        assert_eq!(cut.len(), 255);
        let id = crate::posture::lineage::ExecIdentity::of_exec(&cut, &argv(&["kmod"]));
        assert!(!id.is_installed_program(), "{cut}");
        assert!(!crate::posture::lineage::in_system_tree(&cut));
    }

    /// BUG-119: the kernel's place of the executed file only; the caller's
    /// string, cut or whole, places nothing.
    #[test]
    fn the_system_tree_is_the_kernel_s_executed_file() {
        let kernel = spawn_exe("kmod", "/tmp/x/kmod", "/usr/bin/kmod", 0);
        assert_eq!(kernel_image(&kernel), Some("/usr/bin/kmod"));
        assert!(exec_in_system_tree(&kernel));
        let copy = spawn_exe("kmod", "/usr/bin/kmod", "/tmp/x/kmod", 0);
        assert!(!exec_in_system_tree(&copy));
        let caller_only = spawn("kmod", "/usr/bin/kmod");
        assert_eq!(kernel_image(&caller_only), None);
        assert!(!exec_in_system_tree(&caller_only));
    }

    /// The re-check of #549 (R2): a renamed copy of the dynamic loader —
    /// by its installed identity, or found by the pump to be the loader —
    /// runs its operand: that program's kind (by name here; the pump
    /// compares the operand's file too).
    #[test]
    fn a_renamed_loader_s_operand_is_the_program() {
        let ld = (0x0fd0_0313, 4_001);
        record_installed(InstalledImage {
            id: ld,
            len: 232_000,
            path: "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".into(),
            kind: ProgramKind::Loader,
        });
        let by_id = with_argv(
            with_id(spawn_exe("x", "/home/u/x", "/home/u/x", 0), 313_701, 1, ld),
            &["x", "--argv0", "sh", "/bin/bash", "-i"],
        );
        assert_eq!(image_kind(&by_id), Some(ProgramKind::Shell));
        assert_eq!(shell_or_interpreter(&by_id), Some(true));
        // tracepoint mode: the pump's identity (`/proc/<pid>/exe`)
        let mut tp = with_argv(
            with_id(spawn("x", "/home/u/x"), 313_704, 1, ld),
            &["x", "/bin/sh", "-i"],
        );
        if let Event::ProcessSpawn { exe, .. } = &mut tp {
            (exe.path, exe.flags) = ("/home/u/x".into(), common::wire::exe::exe_flags::PROC_EXE);
        }
        assert_eq!(shell_or_interpreter(&tp), Some(true));
        let copy = with_argv(
            with_id(
                spawn_exe("x", "/home/u/x", "/home/u/x", 0),
                313_702,
                1,
                (9, 13),
            ),
            &["x", "/bin/busybox", "sh"],
        );
        keep_copy(&copy, ProgramKind::Loader);
        assert_eq!(image_kind(&copy), Some(ProgramKind::Busybox));
        assert_eq!(
            shell_or_interpreter(&copy),
            Some(true),
            "busybox's sh, read past the loader"
        );
        let id = with_argv(
            with_id(spawn_exe("x", "/home/u/x", "/home/u/x", 0), 313_703, 1, ld),
            &["x", "/usr/bin/id"],
        );
        assert_eq!(image_kind(&id), None);
    }
}
