# `nn-admin`: the commands, the keys they need, the exit codes

`nn-admin` is the operator's client of the agent. It runs on the agent's
host (as root: the admin socket and the agent's files are root's; without
root a command that needs them exits 17 and says to use `sudo`), except
`heartbeat watch` and `export verify`, which run on another host. Every
command has its own help: `nn-admin <command> --help`. This page lists them
all, the options they share and every exit code an operator or a script
meets, `install.sh` and `uninstall.sh` included.

## 1. Keys and roles

A command that changes something, or reads more than the posture, is a
**signed request**: `--key` names an admin private key, and the agent
accepts it only if that key's line in `/etc/northnarrow/admin.pub` carries
the role the command needs. The key `install.sh` writes
(`/root/northnarrow-admin.key`) has `unlock`, `audit-read`,
`telemetry-read`, `trusted-installer` and `config-manage`, and nothing else:
the canary, FIM-baseline, response, force-posture, shutdown and key-rotation
commands answer "role denied" with it.
[`COMBAT_RECOVERY.md` §1.1](COMBAT_RECOVERY.md#11-what-the-install-key-can-do-roles)
explains the roles and how to add a key that holds others.

## 2. Options many commands share

| Option | What it is | Default |
|---|---|---|
| `--key PATH` | the admin private key that signs the request | none (required where the command is signed) |
| `--cosign-key PATH` | a second, distinct admin key, for the commands that need two (`shutdown`, `rotate-keys`) or accept one | none |
| `--socket PATH` | the agent's admin socket | `/run/northnarrow/admin.sock` |
| `--agent-id-file PATH` | this install's agent id: it binds a signed request to this agent, so a signature cannot be replayed on another host | `/etc/northnarrow/agent_id` |
| `--json` | JSON instead of text (one object per line where the command streams records) | text |

Colours: `nn-admin` colours a few verdict lines only on a terminal, and never
when `NO_COLOR` is set to a non-empty value. The colour only decorates: the
words carry the whole message. `install.sh` and `uninstall.sh` print no
colour.

## 3. The commands

### The agent's state

| Command | What it does | Key |
|---|---|---|
| `nn-admin status` | the posture, the network isolation, the last admin action, the COMBAT stage; with `--key` also the telemetry (lost events, the response mode: `OBSERVE-ONLY` under the `alpha` profile; the review of #565: the kernel-state round's findings past its quota, `kernel-state quota`, JSON `kernel_state_held_back`; lot 369: the container runtimes' sealed clones kept, compared, not compared and not read, `runtime clones`, JSON `runtime_clones`; lot 381: those read through a process still running the copy, gone before the read (kept unverified, or nothing kept), and no runtime's copy) | none, or `audit-read` / `telemetry-read` |
| `nn-admin capabilities` | this boot's signed capability manifest: kernel, BTF, deny hooks and their self-test, each sensor's attach point, the degradations, the trust level | `audit-read` or `telemetry-read` |
| `nn-admin integrity acknowledge` | lot 379: acknowledge the signed integrity findings `nn-admin status --key` holds (its `integrity:` degradations: a cut or rewritten chain, an unauthorized overlay, a modified default list, a drift of the host), through one audit row (`--through <row>`, the row each line names; `--note`). The agent signs the acknowledgement (`integrity_acknowledged`, with the key's fingerprint and the note); the findings whose newest row is at or before it leave the status, the trust level and the capability manifest; their rows stay in the chain, `chain verify` still fails on a cut chain, and a finding signed after that row is held again. A row not signed yet is refused (exit 9). The rule: [`EVIDENCE_CHAINS.md`](EVIDENCE_CHAINS.md#what-nn-admin-status-holds) | `triage` or `config-manage` |
| `nn-admin host-check` | the host's hardening: lockdown, module signing, Secure Boot, unprivileged BPF, kexec, IMA, BPF LSM, a single bpffs (the agent's own pin lock, recognised as such, is not counted), the library preload list (`/etc/ld.so.preload`: a library every program would load fails the check, since the agent and the watchdog refuse to start with it), the install's verification level. Reads `/sys`, `/proc` and the preload list only; run it as root — a row this user cannot read (the admin key under `/root`, IMA's securityfs files, a preloaded library in a directory this user cannot search) says `cannot check: run as root`, never `OK` | none |
| `nn-admin verify-keys` | parse `admin.pub`, print each key's fingerprint and roles | none |
| `nn-admin feedback-report` | write an anonymous report to a new file: the version and modes, the kind of host, how often each rule fired and for which class of program, the agent's own health; no personal data (an allowlist of fields: [the feedback page](https://github.com/northnarrow/northnarrow-new/blob/main/docs/FEEDBACK.md)). It opens no socket and sends nothing: the user reads the file and shares it by hand. `--days N` (1 to 30, default 7), `--out FILE` (never overwritten), `--json`, `--show`; `--stop-asking` / `--ask-again` switch the weekly invitation under `nn-admin status` (a terminal only, never with `--json` or `NO_COLOR`). Run it as root to read the agent's records | none |

### Detections

| Command | What it does | Key |
|---|---|---|
| `nn-admin detections` | the last N detections, newest first, as JSONL (filters: `--since`, `--until`, `--min-severity`, `--status`, `--sensor`, `--path`) | `telemetry-read` |
| `nn-admin detection-set-status` | change a detection's triage status (`--id`, `--status`, `--note`); the agent appends a signed status event, the detection itself is never rewritten | `triage` |

### Evidence

| Command | What it does | Key |
|---|---|---|
| `nn-admin audit read` | print the signed audit log (`--json`: the rows as on disk) | none (root reads the file) |
| `nn-admin audit verify` | verify the audit log, or a copy of it offline: every row's hash link and signature (`--from`, default the agent's `/etc/northnarrow/audit.log`, which must then exist; `--agent-pubkey` or `--agent-sig-key`, `--expect-head`) | none |
| `nn-admin chain verify` | verify every signed chain on the host in full, offline, and the files against their signed head anchor | none |
| `nn-admin heartbeat export` | print the newest lines of the heartbeat chain (for an SSH forced command) | none |
| `nn-admin heartbeat watch` | on another host: verify the heartbeat and alert on silence, a broken chain, a replay, a stop or degraded health ([`HEARTBEAT.md`](HEARTBEAT.md)) | none |
| `nn-admin export status` | the OCSF export's configuration, worker, sinks and cursors ([`EXPORT.md`](EXPORT.md)) | `--key` for the signed read |
| `nn-admin export verify` | where the records arrive: check each exported record against the agent's public key and each chain's continuity | none |

### File integrity, network, canaries

| Command | What it does | Key |
|---|---|---|
| `nn-admin fim baseline` | queue a re-compute of the watched files' baseline (done at the next agent start) | `fim-manage` |
| `nn-admin fim status` | the watched paths, the baseline's and the drift log's state | `fim-read` |
| `nn-admin fim report` | the signed drift log, newest first (`--since`) | `fim-read` |
| `nn-admin net status` | what the network observation covers now, and what it cannot see | `--key` for the signed read |
| `nn-admin net flows` | the signed netflow log, newest first | `net-read` |
| `nn-admin net listeners` | the listening sockets the agent observed, newest first (events, not a snapshot) | `net-read` |
| `nn-admin net resolve` | the hostname the agent attributed to a destination IP, from the newest flow to it | `net-read` |
| `nn-admin net fingerprint` | a flow's rows with their JA3 / JA4 / SNI (`--flow-id`) | `net-read` |
| `nn-admin canary deploy` | install a canary, one of four kinds below; prints its id | `canary-manage` |
| `nn-admin canary deploy file` | a decoy file the agent writes at `--path` | `canary-manage` |
| `nn-admin canary deploy credential` | a decoy credential file (`--cred-family`, e.g. `aws`) the agent writes at `--path` | `canary-manage` |
| `nn-admin canary deploy process` | a decoy executable: the agent registers `--path` and `--fake-arg0` and writes **no** file — place the decoy yourself (a copy of `/bin/true` is enough) | `canary-manage` |
| `nn-admin canary deploy network` | a decoy destination (`--bind-addr`, `--bind-port`): a local connect to it trips the canary; the agent opens no listener | `canary-manage` |
| `nn-admin canary list` | the canary registry, newest first | `canary-read` |
| `nn-admin canary refresh` | write a canary's decoy again (`--canary-id`) | `canary-manage` |
| `nn-admin canary burn` | retire a canary for good (`--canary-id`): the agent stops watching it; a decoy file stays on disk, remove it yourself | `canary-manage` |

### Responses, COMBAT and the posture

Under the `alpha` profile the agent takes no response against the users'
programs ([`ALPHA_PROFILE.md`](ALPHA_PROFILE.md)); these commands matter
under `enforcing`.

| Command | What it does | Key |
|---|---|---|
| `nn-admin unlock` | release COMBAT: the agent tears the network isolation down and reads the tables back clear | `unlock` |
| `nn-admin force-posture` | set the posture (leaving COMBAT this way also needs `unlock`; prefer `unlock`) | `force-posture` |
| `nn-admin response status` | the contained processes, the quarantined files, the COMBAT stage | `audit-read` |
| `nn-admin response release` | return a contained process to the cgroup it came from (`--pid`) | `response-manage` |
| `nn-admin response restore` | write a quarantined file back out of the vault, as a new file, mode 0600 (`--vault-id`, `--to`); it may be malware: inspect it, do not run it | `response-manage` |
| `nn-admin remediate ransomware` | restore the files a process tree rewrote, from the copies taken before each first write (`--pid`, `--since`, `--dry-run`) | `response-manage` |

### Configuration, keys and the agent's lifecycle

| Command | What it does | Key |
|---|---|---|
| `nn-admin config overlay set` | sign an operator overlay (`/etc/northnarrow/*.local`: allowlists, FIM paths, the profile, …) and store it through the agent; it applies at the next agent start | `config-manage` |
| `nn-admin config overlay sign` | the same offline, for a stopped agent: writes `<file>.sig` | `config-manage` |
| `nn-admin config overlay status` | which overlays are present and whether each would load | none |
| `nn-admin policy show` | the per-rule response policy in force and the held responses | none |
| `nn-admin policy set` | validate, sign and apply a new per-rule policy ([`RULE_POLICY.md`](RULE_POLICY.md)) | `config-manage` |
| `nn-admin policy test` | replay sample events under a candidate policy, offline; nothing is signed or applied | none |
| `nn-admin window-run -- <command>` | run one command inside a trusted-installer window for its own process tree (renewed while it runs, 600 s at most): the agent's protections are lifted for that command and what it starts, and for nothing else on the host ([the window per process tree](#the-window-per-process-tree)) | `trusted-installer` |
| `nn-admin installer-window` | the same window for the script that runs it (`--script`, what `install.sh` and `uninstall.sh` pass) or for the package manager running a maintainer script (`--for-package`); prints `NN_WINDOW_GENERATION=<number>` | `trusted-installer` |
| `nn-admin window-stop` | inside such a window: stop the agent and the watchdog (both stand down), or `--restart` the agent (the watchdog starts it again) | none: a process inside the window |
| `nn-admin window-lease` | inside such a window: let systemd remove one of the units' enablement links, once, within 5 s (`--link`; run it just before `systemctl disable`) | none: a process inside the window |
| `nn-admin window-pending` | inside such a window, from a package upgrade's pre-unpack hook: hand the running agent the pending install manifest the hook staged (`--sha256`: the digest of the bytes it wrote); the agent checks the digest and the manifest it binds to, puts its own protected copy in place and signs it ([the handover](INSTALL_UPGRADE_UNINSTALL.md)). An agent that refuses it, or does not know it, leaves the hook to write none; a name it finds at the pending manifest's place is refused, never replaced | none: a process inside the window |
| `nn-admin window-successor` | inside such a window, from the installer's script only, before `window-stop`: name the new agent and watchdog binaries an upgrade staged (`--agent`, `--watchdog`); the agent hashes each against the tree's `MANIFEST.sha256` and lets them succeed the roles, so its LSM set stays attached until the new agent proves its own ([the handover](INSTALL_UPGRADE_UNINSTALL.md), §2.1); `install.sh --upgrade` asks it | none: the window's own script |
| `nn-admin handover-state` | during an upgrade's handover, for the installer's script: print the new agent's word on the handover (`attached`, `releasing`, `released`, `kept <why>`, `alone <why>`) only when `/run/northnarrow/handover.state` (`--state`) is signed with the agent key (`agent.sig.pub` beside `--agent-sig-key`) and names this window (`--generation`, default `NN_WINDOW_GENERATION`) and this boot; otherwise `unknown <why>`, exit 3 — on which `install.sh` removes nothing ([the handover](INSTALL_UPGRADE_UNINSTALL.md), §2.1) | none: it reads a file |
| `nn-admin trusted-installer-grant` | deprecated: open the host-wide trusted-installer window (at most 600 s, ended by an agent restart), kept for the install, upgrade and removal scripts that still ask for it ([`INSTALL_UPGRADE_UNINSTALL.md`](INSTALL_UPGRADE_UNINSTALL.md) §3.7); use `window-run` | `trusted-installer` |
| `nn-admin shutdown` | stop the agent with a request signed by two distinct keys; the watchdog stands down | `shutdown` on one of the two keys |
| `nn-admin init` | generate a new admin keypair and append its public half to `admin.pub` (from a root shell, before the agent protects the file) | none |
| `nn-admin rotate-keys add` | add an admin key, with the roles one of the two signers holds | two keys, one with `rotate-keys` |
| `nn-admin rotate-keys revoke` | remove an admin key by its fingerprint (never the last one) | two keys, one with `rotate-keys` |

### The window per process tree

`nn-admin window-run` opens a trusted-installer window for one process tree,
and runs a command in it (`nn-admin window-run --key <key> -- <command>
[args…]`):

- **The tree.** The window's root is that `nn-admin` process, the one
  installed beside the agent. `<command>` is its child; every process
  `<command>` starts while the window is open is in the tree, a daemon it
  starts included. A process started by systemd (`systemctl start`) is not.
- **How long.** The window lasts `--window-secs` (default 120 s) and is
  renewed in steps of that length while `<command>` runs, each renewal
  signed with the same key, up to 600 s from its opening. It ends when
  `<command>` exits (and with it `nn-admin`), at that 600 s limit, or at the
  agent's next start. At the limit with `<command>` still running, the
  window closes anyway: `nn-admin` says so in plain words and keeps waiting
  for `<command>`, whose remaining changes to protected files are refused;
  the agent records a High finding (`window_expired_command_running`)
  naming the command. Check what it did, and run what is left in a new
  `window-run`.
- **The command's own session.** `<command>` runs in a session of its own:
  a terminal that hangs up (an ssh session that drops) does not stop it,
  and `nn-admin` ignores the hang-up too. `SIGTERM`, `SIGINT` (Ctrl-C) and
  `SIGQUIT` sent to `nn-admin` are passed on to `<command>`'s process
  group, and `nn-admin` waits for it to end. A process outside the window
  cannot signal `nn-admin` or `<command>` at all while the window is open.
  If the terminal is gone, `<command>`'s own writes to it fail: run long
  commands with their output redirected to a file, or in `tmux`.
- **What the command gets.** Its input is `/dev/null`, and
  `DEBIAN_FRONTEND=noninteractive` unless you set it; with `--interactive`
  its input is the terminal, which is refused where any process may type
  into a terminal (`dev.tty.legacy_tiocsti` is 1, or a kernel before 6.2)
  and is recorded as degraded elsewhere. Its environment is rebuilt from a
  short list: `PATH` set to `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
  `HOME`, `USER`, `LOGNAME`, `TERM`, `LANG`, `LANGUAGE`, the `LC_*`
  variables, `TZ` (a zone name, never a path), `NO_COLOR`, `NN_GRANT_KEY`
  (the key `install.sh` signs a rollback's window with), `DEBIAN_FRONTEND`,
  `DEBIAN_PRIORITY`, `DEBCONF_NONINTERACTIVE_SEEN`, the proxy variables
  (`http_proxy`, `https_proxy`, `no_proxy` and their upper-case forms),
  `PYTHONNOUSERSITE=1` (always: no `.pth` file of root's home runs), and
  `NN_WINDOW_GENERATION`, the window's number. Every other variable is
  dropped: a root login shell's exported shell functions
  (`BASH_FUNC_which%%` on RHEL), the loader's and the interpreters'
  variables would otherwise take a process out of the tree at its next
  program.
- **Who stays out.** A process of the tree that runs a program from a
  directory others can write (`/tmp`), a program that is not root's, or a
  program with one of the loader's or the interpreters' variables in its
  environment, leaves the tree: what it does next is refused, signed High.
- **The system's code is frozen.** While the window is open, a process
  outside the tree cannot write (through a descriptor opened before the
  window too), truncate, rename, remove, link, chmod, chown or set an
  attribute on, create, or mount on:
  - everything below the programs' and libraries' directories: `/usr/bin`,
    `/usr/sbin`, `/bin`, `/sbin`, `/usr/local/bin`, `/usr/local/sbin`,
    `/usr/lib`, `/usr/lib64`, `/usr/libexec`, `/lib`, `/lib64`,
    `/usr/local/lib`, `/usr/share/perl`, `/usr/share/perl5`, at any depth
    (kernel modules included);
  - the code anywhere below `/usr`, `/etc`, `/opt`, `/boot`, `/lib32` and
    `/libx32`: a root-owned file that is executable, a shared object
    (`.so`, `.so.N`), a kernel module (`.ko`, compressed too), or an
    interpreter's module or start-up file (`.py`, `.pyc`, `.pth`, `.pl`,
    `.pm`, `.rb`, `.sh`, `.lua`) — so `/etc/perl`, `/etc/python3*` and
    their `sitecustomize`, `/usr/local/share/perl` and the site
    directories' `.pth` files are frozen; other files there (a log, a
    configuration not listed below) are not;
  - the loader's configuration (`/etc/ld.so.preload`, `ld.so.cache`,
    `ld.so.conf`, `ld.so.conf.d`); the package managers' hooks and scripts
    (`/etc/apt/apt.conf`, `/etc/apt/apt.conf.d`, `/etc/dpkg/dpkg.cfg`,
    `/etc/dpkg/dpkg.cfg.d`, `/var/lib/dpkg/info`, `/etc/dnf/dnf.conf`,
    `/etc/dnf/plugins`, `/etc/yum.conf`, `/etc/yum/pluginconf.d`,
    `/etc/rpm`); systemd's `system.conf` and `system.conf.d`;
  - since lot 2.8e: the alternatives' links and databases
    (`/etc/alternatives`, `/var/lib/dpkg/alternatives`,
    `/var/lib/alternatives`), the shell libraries maintainer scripts and
    `update-initramfs` source (`/usr/share/debconf`,
    `/usr/share/initramfs-tools`), `/etc`, `/var` and `/run` themselves
    (a rename, a mount over them, an unmount or a move of a mount laid
    over them), and `/` for one thing only: the lazy unmount or the move
    of a copy of it (a bind or an rbind of the root, seen by the window's
    tree: `umount -l` of it takes the copies of other mounts with it and
    reaches the originals by propagation — a plain `umount` of it is not
    judged), signed as an impairment since the re-check of lot 2.8e (a
    backup's or a chroot helper's copy meets it; never COMBAT on its
    own);
  - since lot 2.8g: what the tools that rebuild the initramfs and the boot
    menu read when a package operation runs them inside the window —
    sourced as shell code or run as hooks, with the window's lifts:
    `/etc/initramfs-tools` (its configuration, `conf.d`, hooks and
    scripts), `/etc/dracut.conf` and `/etc/dracut.conf.d`,
    `/etc/default/grub` and `/etc/default/grub.d`, `/etc/grub.d`, the
    kernel's hook and install directories (`/etc/kernel`, Debian 13's
    `/usr/share/kernel`, kernel-install's `/run/kernel`), update-initramfs'
    `/etc/initramfs` (`post-update.d`), cryptsetup-initramfs' `conf-hook`
    (`/etc/cryptsetup-initramfs`), grub's shell library
    (`/usr/share/grub`) and `/etc/os-release` (which Debian's and Ubuntu's
    `/etc/default/grub` sources); since its fix round also what other
    members source or evaluate in every window: `/etc/ucf.conf`,
    needrestart's configuration (`/etc/needrestart`, Perl, evaluated after
    every apt operation), debconf's `/etc/debconf.conf`, the kernel's
    `/etc/kernel-img.conf`, OpenSSL's configuration (`/etc/ssl/openssl.cnf`,
    EL's `/etc/pki/tls/openssl.cnf` and its `openssl.d` and the crypto policies it includes,
    `/etc/crypto-policies`, `/usr/share/crypto-policies`: it can name a
    module the library loads into a Python member), the files of
    `/etc/default` an initramfs hook sources that only their package writes
    (`mdadm`, `intel-microcode`, `amd64-microcode`), the directory dpkg
    extracts a package's maintainer scripts to (`/var/lib/dpkg/tmp.ci`),
    and on EL
    `/etc/sysconfig/kernel` and `kdump` (sourced by kernel-install's
    plugins), `/etc/selinux/config`, its scriptlets' copy
    `/etc/selinux/.config_backup` and `/etc/selinux/semanage.conf` (the
    selinux-policy scriptlets); since its re-check, what the programs
    members run apply as instructions: systemd-tmpfiles' `/etc/tmpfiles.d`
    and `/run/tmpfiles.d`, the PAM stacks `su` and `runuser` load
    (`/etc/pam.d/su`, `su-l`, `runuser`, `runuser-l`, `other`) with what
    they include (Debian's and Ubuntu's `common-auth`, `-account`,
    `-password`, `-session`; EL's `system-auth`, `postlogin` and
    authselect's own), `pam_env`'s `/etc/security/pam_env.conf` (and EL 9's `pam_env.conf.d`) and
    `/etc/environment`, `/etc/login.defs` and `login.defs.d`,
    `/etc/default/su`, `runuser` and `login`, what a login shell sources
    (`/etc/profile`, `/etc/profile.d`, EL's `/etc/bashrc`) and sudo's
    `/etc/sudo.conf`; since its second re-check the name service's
    `/etc/nsswitch.conf` (the `libnss_*` modules every program that
    resolves an account loads), on EL with `/etc/authselect/nsswitch.conf`
    and `user-nsswitch.conf`, and ldconfig's `/etc/ld.so.cache~` — run
    `authselect` and `pam-auth-update` outside
    windows (`/etc/pam.d`, `/etc/authselect` and `/etc/security`
    themselves only against a rename). Running `update-crypto-policies` while
    someone's window is open is refused: run it outside windows. The
    window's own tree rebuilds and edits them freely, and outside a window
    you edit them as before; while a window is open, edit them inside it
    (`nn-admin window-run`) or after it — and run or pause configuration
    management (Ansible, Puppet, Salt, cloud-init modules) around windows:
    its edit of `/etc/default/grub`, `/etc/kernel/cmdline` or a
    `dracut.conf.d` file during someone's window is refused, signed, and
    under the alpha profile locks COMBAT. `/etc/default` and `/etc/selinux`
    themselves only against a rename (other files there, `keyboard` or
    `locale`, are written by system daemons; the SELinux policy store by
    `semanage` and `setsebool -P`). The boot image and menu the window's
    tree builds in `/boot` are not frozen: the freeze protects what runs
    with the window's lifts, not the next boot;
  - since the re-check of lot 2.8e: the mounts the frozen paths lie on in
    PID 1's namespace (a separate `/usr`, `/var` or `/run`, a cover laid
    before the window), held by their identity and by their place: an
    unmount that would take one — itself, the mount at its place under a
    mount in a peer group (the kernel's propagation of an unmount reaches
    it with no check of its own), one below a lazy unmount — and a change
    of a mount's peer group of `MOVE_MOUNT_SET_GROUP`'s shape that would
    join the members' mounts are refused and signed High as a tamper. The
    grant writes these mounts before it takes effect and reads them again
    after: a mount laid or taken meanwhile refuses the window, named. A
    namespace made slave (a unit's sandbox, a container, `ip netns
    exec`) and its own mounts are never judged; a lazy unmount of a tree
    the kernel's check cannot read whole (more than 32 mounts) is refused
    as an impairment in PID 1's namespace, or past a mount in a peer
    group;
  - every `binfmt_misc` file system, wherever it is mounted.

  Each attempt is refused and signed High; NN-L-AT-002's record names
  the frozen place the change met (the file, the frozen directory above
  it, or the directory that holds a frozen name — else its device and
  inode) and the window (its generation, its root's tgid, name and
  start), so the owner of a refused edit knows whose window it met. A
  file a member renames or links into the frozen code from a place not
  frozen whole (a temporary renamed into place), or makes code where it
  is, is frozen by its inode for the rest of the window, every other name
  of it with it; while any process maps it shared and writable, the
  member's change is refused, signed as an impairment (`freeze_move`, the
  operation and the file named; NN-L-AT-002 `member_refused` names the
  place): end the mapping's holder and run the operation again. A package
  manager's temporary of a frozen name (dpkg's `.dpkg-new` and
  `.dpkg-tmp`, rpm's `;<transaction id>`) is judged as the frozen name, the
  record naming both. Two more are refused to an
  outsider while a window is open: `open_by_handle_at` (x86_64), and a
  write to a file whose place the kernel cannot read (a handle's
  disconnected entry) when it is code. Since lot 2.8e the freeze also
  judges a file by its inode where its path cannot tell: every file
  system that holds the system code is marked, and on one, a root-owned
  regular file reached through a handle or an `O_PATH` descriptor reopened
  (its place unreadable) is refused a write, a change of its attributes or
  extended attributes, a shared writable mapping and a new name
  (`linkat(AT_EMPTY_PATH)`) — signed as an impairment, not as a tamper
  (no path tells which file it is; knfsd writing a `no_root_squash`
  export's file through a cold handle meets it: see the known
  limitations). A frozen file that had other names when the window
  opened (a hard link made before it, in a directory the freeze does not
  cover: the census below finds each one, before the grant takes effect)
  is refused a change of its content or attributes through any of them —
  its names stay free (an unlink, a rename); a new name for a frozen file
  is refused through its frozen path (through one of its other names it
  is let through: the file stays judged by its inode under every name).
  A shared writable mapping, by a process outside the tree, whose second
  check the kernel cannot record (no memory for the thread's own record,
  or 32,768 mapping calls already between their two checks) is refused
  and signed as an impairment; so is, before Linux 6.2 on a fully
  preemptible kernel, any mapping call of such a process (`mmap`,
  `shmat`, `remap_file_pages`, 32-bit and x32 ones too, an anonymous
  mapping included) whose record cannot be read back at that instant.
  Outside a window such a mapping
  is let through and counted, and the next grant is refused, naming the
  count and its causes (`TREE_MMAP_LOST`; asked again, the window opens
  when no other was lost). After an upgrade's handover the new agent
  counts its predecessor's mapping calls still in flight (none, nothing
  counted; signed in the handover record): the next grant is then
  refused so once, named. A file on a device without frozen code (FUSE,
  a tmpfs) is never recorded. Any other file with several names is not judged: a
  container runtime's image layers, a backup's link tree (`rsync
  --link-dest`, `rsnapshot`, `cp -al`), knfsd. An outsider's shared
  writable mapping of a frozen file (`mmap` with `MAP_SHARED` of a
  descriptor open for writing, `mprotect` adding `PROT_WRITE` to one) is
  refused as a write is — judged again where the kernel links the
  mapping, so a call that passed its first check before the window and
  waited for its process's memory lock is judged too — and so are its unmount or
  move of a mount whose root is frozen (a cover laid over the code before
  the window keeps covering it) and a mount stacked on one that covers a
  frozen object. A memfd, a file of another file system, a container's
  own files stay free. A file of the kernel's own file
  systems of kernel objects is never the system's code and is not judged:
  a pidfd (pidfs), a namespace file (nsfs), an anonymous inode (an
  eventfd, a timerfd, an io_uring …), a socket, a pipe, a dma-buf, an aio
  ring, a secret memory area — told by their file system's magic, which
  the kernel sets, not by their mode (inside the kernel a pidfd's inode
  is a root-owned 0700 regular file). So `pidfd_open`, a pidfd's reopen
  and an `open_by_handle_at` of a pidfd's or a namespace's handle are no
  longer refused by the freeze while a window is open: each gets what it
  gets outside any window (the kernel's own answer, such as AlmaLinux 9's
  `EPERM` for a pidfd's read-write reopen). A mount is judged only in PID 1's
  mount namespace, where the window's processes run (and a mount whose
  propagation reaches it); a change of propagation alone is never judged
  (`mount --make-rslave /`, `--make-private`: the first call of every
  fresh mount namespace — systemd's sandboxes for its units, with
  `PrivateTmp=`, `ProtectSystem=`, `ProtectHome=` …, containers, `unshare
  -m`, `ip netns exec`). Before lot 2.8e's review it was refused on `/`,
  and such a unit restarted inside a window failed (`226/NAMESPACE`).
  A shared writable mapping of the frozen code made
  before the window refuses the window (below); one made inside it by an
  outsider is refused. Not covered: a descriptor opened for writing through
  an overlay or a FUSE passthrough file before the window, mapped inside
  it (the kernel shows the mapping the overlay's file only).
  systemd's global environment (`systemctl set-environment`) cannot be
  refused: a change closes the window, signed High. PID 1's environment is read with retries (a manager slow after a
  `daemon-reload`); one that still cannot be read is recorded as degraded,
  and never stops a lease, a stop or the window.
- **Other package managers.** The window is refused while another
  process runs a package transaction (it holds dpkg's or rpm's lock):
  "a package transaction is running (pid, name): wait for it to end, then
  ask for the window again" — a window opened in the middle of one would
  freeze the system code under it. One holder is let through: the apt
  front end (`apt-get`, `apt`, `aptitude`, their packaged programs) that
  holds dpkg's front-end lock while the dpkg that runs our maintainer
  script — the window's root — runs under it. It must be that dpkg's own
  parent (pinned by its pidfd), dpkg must carry `DPKG_FRONTEND_LOCKED` (apt
  sets it), and the front end passes the line's checks (not traced, no
  seccomp filter, the initial namespaces); it is named in the window's
  signed open record and is not a member. Any other holder, and
  `unattended-upgrade` (whose Python script nothing here verifies), is
  still refused. While
  the window is open its own package manager holds the lock, so an
  `unattended-upgrades`, a PackageKit or a `dnf-automatic` that starts
  meanwhile waits for it, as for any transaction; one that does not wait
  (it takes the lock between the window's opening and its command's first
  transaction) fails at its first write to a frozen file, before it
  changes anything, and is retried later.
- **What is checked first.** While the window is being opened (its freeze
  already in force, nothing lifted yet), the agent first looks up the
  frozen objects again (one replaced since its first look withdraws the
  window) and refuses the window, signed
  (`trusted_installer_tree_grant_refused`) and named, when (lot 2.8e):
  - a mount lies on or below a frozen directory or one of the files and
    directories checked below (a cover: the check would read the cover,
    not what it hides), or an overlay writes to one (its upper layer or work
    directory there), in PID 1's mount namespace or any other
    (another namespace's is read through a process of it: best effort, a
    namespace no process is in is not met; a process that ends while it is
    read is passed over);
  - a frozen file is mapped shared and writable by some process (the
    census, since lot 2.8e's review: every frozen regular file is
    `stat`ed by two threads of the agent and the kernel reads, for each,
    its own count of the shared mappings of a descriptor opened for
    writing — kept at every map, unmap, fork and exit, so no process list
    is read and none can be missed). The refusal names the file: find its
    holder with `fuser -v <file>`, stop it, then ask again. The census
    also refuses when it cannot be whole: the kernel counted fewer (or
    more) frozen files than the agent read, a count it could not read, a
    frozen directory that cannot be read, a frozen root on an overlay or a
    FUSE file system (`systemd-sysext` merges one over `/usr`: no window
    while it is merged), more than 4 million names or 20 s. No window
    opens either while the mount guard is not armed (an offset it needs
    unknown on the kernel, or not attached): the freeze could not tell the
    window's mount namespace from a sandboxed unit's or a container's.
    Before its
    counts, the kernel must read the census's own file — a `memfd` the
    agent maps shared and writable twice — as mapped twice: a kernel whose
    count the agent cannot prove that way (an offset that reads another
    field, an accounting this build does not know) refuses every window,
    named, rather than trusting a count of 0. The frozen files with other
    names are found by a walk of their own before the grant takes effect,
    and marked by their inode (above); a frozen file the census finds with
    a name that walk did not see (a hard link made while the window was
    being opened) refuses the window. Its figures are noted in the open
    record (`census`: files, names, aliases, milliseconds of both walks).

  Then it compares the files of
  those hook directories, the loader's configuration and the interpreters'
  start-up files with the package database (dpkg's digests, rpm's):
  - a file no package owns, or one that differs from it, that holds code
    the tools run — an apt `Pre-Invoke`, `Post-Invoke`, `Pre-Install-Pkgs`,
    `APT::Update::*-Invoke*`, `Dir::Bin::*`, `Proxy-Auto-Detect`,
    `GPGVCommand` or `#include`, a dpkg `pre-invoke`/`post-invoke`/`status-logger`, a dnf or
    yum plugin's `.py` or `pluginpath`, an rpm macro with `%{lua:` or `%(`
    or naming rpm's plugins,
    an rpm file trigger, a non-empty `/etc/ld.so.preload` — refuses the
    window. The refusal names each with its SHA-256; once you have checked
    such a file, accept it with `--accept-foreign <sha256>` (repeatable);
  - since lot 2.8g, a symbolic link there, one in the boot chain's
    frozen directories above (whose files are your configuration and are
    not compared), and a frozen path that is itself a link (merged
    `/usr`'s `/bin`, `/etc/os-release`), is judged as the link: every place its target passes
    through must be frozen for the window (each directory, each further
    link, a relative target from the link's own directory), or be code
    the freeze holds file by file (a root-owned executable below `/usr`,
    as Ubuntu's `update-notifier` kernel hook); a link to `/dev/null` (a
    mask) passes. A link that leads elsewhere — to a file outside the
    frozen code, even one a package owns, to a name that does not exist,
    through a link that leaves it — refuses the window, named with where
    its resolution leaves the frozen code. No digest accepts it (what it
    names could change while the window is open): replace the link with
    the file it names, or remove it. Since the fix round of lot 2.8g the
    directories a link that holds passes through without the freeze naming
    them (`/usr/share/update-notifier`) are held against a rename for the
    window (at most 16, else the window is refused, named), and a frozen
    path that is itself a link to a place of your own (`/usr/local` →
    `/opt/local` or `/srv/local`) is accepted: the places on its way are
    held for the window and what it names is frozen as the code below
    `/usr` would be;
  - a configuration file that differs from the package's (a modified
    `50unattended-upgrades`, cloud-init's `20auto-upgrades`, a custom
    `dnf.conf`, a vendor's `ld.so.conf.d` entry, a `.pth` file) is only
    reported: named in the reply and in the window's signed record.

  The check reads a few hundred small files at each grant.
- **Inside the window**, `nn-admin window-stop` stops the agent and the
  watchdog (both stand down; nothing starts them again until
  `systemctl start northnarrow-agent`), or with `--restart` restarts the
  agent. systemd's own stop signals stay refused. `nn-admin window-lease
  --link <path>` lets systemd remove one of the units' enablement links
  (`/etc/systemd/system/multi-user.target.wants/northnarrow-agent.service`),
  once, within 5 s: run it just before `systemctl disable`, once per link.
  Both take the window's number from `NN_WINDOW_GENERATION` (or
  `--generation`). A process outside the window is refused. The agent
  knows the requester by the socket's own handle on it (Linux 6.5 and
  later; before, a handle taken when it connected).
- **Exit status:** the command's; 9 when the agent refused the window (the
  reason is printed, nothing was armed), and the shared codes below for a
  key, a role or the socket.

Only one window is open at a time: a host-wide grant
(`trusted-installer-grant`, deprecated) is refused while a window per
process tree is open, and the reverse.

## 4. Exit codes

### `nn-admin`

The numbers are stable: scripts may rely on them. A command's own help says
which of them it uses.

| Exit | Meaning |
|---|---|
| 0 | success |
| 1 | a failure before or around the request: a file that cannot be read, a key that does not load, no capability manifest signed yet (`capabilities`), an overlay or policy present that would not load (`config overlay status`, `policy show`) |
| 2 | a usage error (an unknown option, a missing value: the help is printed); `unlock` / `shutdown`: the agent rejected the signature; `host-check`: warnings found, no check failed |
| 3 | `unlock` / `shutdown`: the agent has no pending challenge for this request (retry); `host-check`: a check failed (`FAIL`, `fail` in `--json`): the agent cannot run on this host as it is |
| 4 | rate-limited by the agent (the wait is printed; retry after it) |
| 5 | the agent could not be reached or answered something else: no socket or nobody listening on it (the agent is not running), protocol, a skewed clock, another install's agent id, an operation this agent does not know (an `nn-admin` of another release) |
| 6 | `shutdown`, `rotate-keys`: the quorum was not met (two distinct valid keys are needed) |
| 7 | the key is valid but lacks the role the command needs |
| 8 | evidence missing or altered: `audit verify`, `chain verify` (a `BROKEN` chain), `audit read` (lines that are not rows were skipped) — [`EVIDENCE_CHAINS.md`](EVIDENCE_CHAINS.md#exit-codes-of-the-verifiers) |
| 9 | the agent verified the request and did nothing: no such canary (`canary burn` / `refresh`), nothing to release or restore (`response`), the isolation could not be released (`unlock`, `force-posture` out of COMBAT: the posture stays COMBAT), nothing held at or before the row, or a row not signed yet (`integrity acknowledge`), a window refused (`window-run`, `installer-window`) or a request of a process outside it (`window-stop`, `window-lease`) — the reason is printed |
| 10 | `detection-set-status`: the change was not recorded (the agent could not append its chain: disk full?) |
| 17 | the host refused this user the agent's admin socket, a key, the agent id or (`chain verify`) a chain (permission denied): run it with `sudo`. It says nothing about whether the agent runs, nor about the chains. 11 to 16 and 18 are left to the alerts of `heartbeat watch` and `export verify` |
| 141 | the output was closed before everything was written (`nn-admin status \| head -1`) |

`heartbeat watch` and `export verify` have their own codes, one per alert:
[`HEARTBEAT.md`](HEARTBEAT.md) ("What the verifier checks") and
[`EXPORT.md`](EXPORT.md).

### `install.sh`

| Exit | Meaning |
|---|---|
| 0 | installed (or upgraded), the health check passed |
| 1 | refused or failed, nothing changed: a release check (the attestation, the checksums, the manifest), a prerequisite, a preflight, the trusted-installer window |
| 2 | a usage error: an unknown or conflicting option, a profile switch asked of an installed agent |
| 3 | an upgrade failed and was rolled back: the previous version runs again |
| 4 | an upgrade failed and its rollback could not be completed: the message says how to finish it ([`INSTALL_UPGRADE_UNINSTALL.md`](INSTALL_UPGRADE_UNINSTALL.md) §2) |
| 5 | refused, nothing changed: `/etc/ld.so.preload` names a library every program would load (the files are named), or the list cannot be read as a regular file; the agent and the watchdog would refuse to start with it ([`INSTALL_UPGRADE_UNINSTALL.md`](INSTALL_UPGRADE_UNINSTALL.md) §1) |
| 129, 130, 143 | interrupted by a signal (HUP, INT, TERM) |

### `uninstall.sh`

| Exit | Meaning |
|---|---|
| 0 | removed |
| 1 | refused or failed: not root, no confirmation, no key or a unit that did not stop |
| 2 | an unknown argument |
| 3 | the agent was wedged: the removal finishes at the next boot — reboot |
| 4 | removed, but processes the agent had contained were found: they were thawed and are listed — look at each (kill it, or let it run) |

### The agent

| Exit | Meaning |
|---|---|
| 0 | stopped (a signal), or `--build-features` printed its list (`--btf-check` and `--own-dropins`: below) |
| 1 | an error without a status of its own |
| 2 | the command line was refused, or a lab-only option was asked of a release build |
| 75 | a stop cut at its deadline (`EX_TEMPFAIL`); inside a signed trusted-installer window it is the operator's stop (`stop_deadline`) |
| 78 | refused to start (`EX_CONFIG`): a verification failed — a binary that is not the one the installer verified, a kernel layout it cannot read safely, a deny hook that did not attach — or the start's own check found a loader variable in its environment or an executable mapping of a library the release does not link (`start_self_check`) |

A refused start leaves its unit `failed` (the watchdog's restart limit
bounds any respawn), the reason in its journal
(`journalctl --namespace=northnarrow -u northnarrow-agent`) and, when the
audit chain could be written, a signed `agent_boot` row.
[`INSTALL_UPGRADE_UNINSTALL.md`](INSTALL_UPGRADE_UNINSTALL.md) §5.1 says how to
recover.

Two modes have codes of their own: `--btf-check <file>` exits 0 when the
kernel is supported, 2 when the agent would refuse it, 3 when the file
cannot be read or parsed; `--own-dropins check` exits 0 when no drop-in of
its units would be set aside, 3 when one would, and `--own-dropins
quarantine` 0, or 1 when one could not be moved.

### The watchdog

Every status of the watchdog, and what each means, is in the table of
[`INSTALL_UPGRADE_UNINSTALL.md`](INSTALL_UPGRADE_UNINSTALL.md) §3.9: 0 for a
stop it was told to make, 16 when its start refused itself, one status per
failure otherwise.
