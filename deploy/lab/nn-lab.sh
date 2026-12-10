#!/usr/bin/env bash
# NorthNarrow local lab — Ubuntu 24.04 (kernel 6.8, lsm=…,bpf) guest under
# QEMU/KVM, driven from the dev box (works inside WSL2 with nested virt).
#
# Why: WSL2's own kernel has no securityfs / BPF-LSM / bpffs, so the 56
# `#[ignore]` privileged tests, the eBPF verifier and the watchdog
# respawn can only be exercised on a real Ubuntu kernel. This script
# makes that a repeatable one-liner instead of a hand-built VM.
#
# Host prerequisites (once):
#   sudo apt install qemu-system-x86 qemu-utils cloud-image-utils gnupg gpgv
#   sudo usermod -aG kvm "$USER"      # then re-login (WSL: `wsl --shutdown`)
#   bpf-linker 0.10.3 + nightly on PATH for `cargo xtask build-ebpf`
#
# No /dev/kvm in WSL (nested virtualization not exposed — e.g. AMD hosts on
# Windows 11 26100/26200/26300.9711, KB5127648, microsoft/WSL#41918):
#   NN_LAB_ACCEL=whpx — the guest runs in QEMU for Windows on the Windows
#     hypervisor, next to WSL instead of inside it, at full speed. Needs the
#     "Windows Hypervisor Platform" feature, QEMU for Windows
#     (NN_LAB_WIN_QEMU), `sudo apt install socat` and a systemd user session.
#     Stop it with `down` (lab PR 248): a guest powered off from inside takes
#     QEMU down with it but not its ssh forwarder (unit nn-fwd-<guest>);
#     `down` stops both and fails when either is left, and `status` names a
#     forwarder left running.
#   NN_LAB_ACCEL=tcg — software emulation in WSL: slow, timing-sensitive
#     tests may not hold.
#   `echo whpx > ~/.cache/nn-lab/accel` makes it the default.
#
# Usage:
#   deploy/lab/nn-lab.sh up            # download image, provision, boot, wait for ssh
#   deploy/lab/nn-lab.sh provision-check  # cloud-init's verdict and cc/make/bpftool/cargo/rsync in the guest (`up` runs it); repairs once
#   deploy/lab/nn-lab.sh check         # kernel / lsm / bpffs / iptables / cargo in the guest
#   deploy/lab/nn-lab.sh sync          # build eBPF on host, rsync repo into the guest
#   deploy/lab/nn-lab.sh build         # cargo build --release (+test-privileged,debug-trigger) in the guest
#   deploy/lab/nn-lab.sh test-e2e      # docs/integration-test-runbook.md "Run": the e2e suites, each count checked
#   deploy/lab/nn-lab.sh test-ignored  # every #[ignore] test, as root, single-threaded
#   NN_LAB_DISTRO=debian12 deploy/lab/nn-lab.sh up   # second guest (Debian 12, kernel 6.1); every
#                                                    # sub-command honours NN_LAB_DISTRO (default ubuntu2404;
#                                                    # also debian13 = 6.12, ubuntu2204 = 5.15, alma9 = 5.14 el9,
#                                                    # ubuntu2604 = 7.0, uutils coreutils)
#   NN_LAB_LOCKDOWN=integrity deploy/lab/nn-lab.sh up  # a separate guest of NN_LAB_DISTRO booted with
#                                                    # lockdown=integrity (anti-tamper C27; ssh port +1000)
#   deploy/lab/nn-lab.sh upgrade-check    # install.sh --upgrade on the running install (keys/chains kept)
#   deploy/lab/nn-lab.sh uninstall-check  # uninstall.sh --purge leaves nothing, then reinstall
#   deploy/lab/nn-lab.sh tamper-check     # adversarial anti-tamper cases: outcome + chain-log evidence per case
#   deploy/lab/nn-lab.sh overhead [ROUNDS] # agent off/on throughput of the hooked operations (idle host!)
#   deploy/lab/nn-lab.sh perf [--fresh] [ARGS…] # the performance baseline (docs/PERFORMANCE.md §2; idle host!):
#                                      # → $LAB_DIR/reports/perf-<stamp>.{json,md}; --fresh: sync + install first;
#                                      # ARGS go to deploy/lab/perf/perf-run.sh (--quick, --reps N, …)
#   deploy/lab/nn-lab.sh pkgmgr-check     # dpkg/rpm survive the agent: probe package install/remove + real reinstall
#   deploy/lab/nn-lab.sh pkg-check        # our .deb/.rpm: migrate, upgrade, refused upgrade, remove, purge, fresh install
#   deploy/lab/nn-lab.sh release-check DIR # the CI release tarball (gh run download) installed and verified here
#   deploy/lab/nn-lab.sh rpm-release-check FROM NEW # an RPM guest: a release's signed .rpm installed, NEW over it, cold boot, removed, nothing left
#   deploy/lab/nn-lab.sh sensor-feasibility [BASE] # Tappa 10.9 step 0: the new sensor attach points on this kernel
#   deploy/lab/nn-lab.sh verifier-check [synced] # every program of the eBPF object through this kernel's verifier
#                                      # (OK / REFUSED per program, logs of the refused ones); `synced`: the
#                                      # object `sync` copied instead of the one the agent embeds
#   deploy/lab/nn-lab.sh btrfs-check      # review 55: a watched file on a btrfs subvolume is still detected
#   deploy/lab/nn-lab.sh overlay-check    # lab PR 189: a watched file on overlayfs is detected or its boot attests it
#   deploy/lab/nn-lab.sh open-sensor-check # Tappa 10.9 step 1: the file-open sensor on LSM file_open, end to end
#   deploy/lab/nn-lab.sh exec-sensor-check # Tappa 10.9 step 2: the exec sensor on LSM bprm_check_security (review 61)
#   deploy/lab/nn-lab.sh execq-check     # lab PR 223 (EXPERIMENTAL): exec quarantine at first sight, six cases, guest put back
#   deploy/lab/nn-lab.sh malsim-exec-check # lab PR 226 (EXPERIMENTAL): exec policy and exec environment, MS-01/02/03/32 before and after, negatives, guest put back
#   deploy/lab/nn-lab.sh policy-check    # lab PR 236: the signed per-rule policy — MS-23 held built in, killed under `enforce NN-L-IMP-001` (set live, then at boot), a bad policy refused, back to built in
#   deploy/lab/nn-lab.sh test-one <target> [<filter>] # lot 277: one privileged test target of the agent on a purged pin root (lot M11: only the tests matching <filter>)
#   deploy/lab/nn-lab.sh tracker-persist-check  # lot 277: the tracker's marks outlive an agent stop and install.sh --upgrade; its pins refuse root
#   deploy/lab/nn-lab.sh fork-cost       # lot 277: the tracker's cost a fork + exit (BPF stats per call; wall clock attached / detached)
#   deploy/lab/nn-lab.sh sysctl-check    # lot 280a: the guarded sysctls judged on the kernel's copy (cgroup/sysctl on the root cgroup): the race, octal/hex, the signed opt-out, a child cgroup's program, the cost a write
#   deploy/lab/nn-lab.sh switches-check  # lot 280b: the switches that blind the sensors — ftrace off in a window (marks lost, epoch reset), kprobes/enabled and kprobes-optimization, the lockdown file, a new taint, a cgroup/sysctl program on the root (SWITCHES_CONFIDENTIALITY=1: lockdown raised, the agent restarted under it)
#   deploy/lab/nn-lab.sh foreign-bpf-check  # lot 290: foreign BPF — the refused program types (a kprobe with bpf_probe_write_user, bpftrace outside/inside a window, the signed per-loader opt-out), the agent's objects off limits (FOREIGN_BPF_ONLY="F2 F4" a subset), the frozen maps, the cross-view (its status file, a program loaded in the agent's gap), systemd's BPF unit features, R011 Low
#   deploy/lab/nn-lab.sh host-deny-check    # lot 341: the host's integrity and the agent's self-protection under every profile — a foreign tracing program, bpftrace and a BCC/libbpf tool refused unless the signed policy names their loader (install.sh --allow-bpf-tools), the agent's maps, programs and links, kernel.ftrace_enabled=0, kprobes/enabled=0, a SIGSTOP to the agent and a cgroup v1 freezer move refused (the guard enforcing: NN_BPF_DEFENSE_ENFORCE=1 in the units' environment)
#   deploy/lab/nn-lab.sh bpf-content-check  # lot 345: a loader the signed opt-out names (install.sh --allow-bpf-tools, NN_LAB_INSTALL_EXTRA) still cannot load a program calling bpf_send_signal(_thread), bpf_override_return or bpf_probe_write_user, nor an fmod_ret — bpftrace, BCC and a plain tracing program still load
#   deploy/lab/nn-lab.sh cpu-confine-check  # lot 349: the agent's own CPUs — a sibling cgroup partition confining it to CPU 0 is a signed cpu_confined High and an own_cpus degradation in nn-admin status; the cpuset controller enabled above it, a CPU hotplug, systemd's AllowedCPUs= on its slice (in a window) record nothing
#   deploy/lab/nn-lab.sh own-pins-check     # lot 301: every BPF object the agent pins is its own to the guard — no link of the agent's (the start-in-cgroup tracker's among them) given to root by id, a handle on and a detach of the tracker's links refused and signed, the tracker still marking (the guard enforcing for the run; KEEP_ENFORCE=1 leaves it so)
#   deploy/lab/nn-lab.sh deny-selftest-check  # lot 302: every deny hook proves it denies each round — the guard enforcing for the run, ROUNDS rounds with every attempt refused and reported, nothing judged or held back, the budgets spent before 2 rounds, one hook detached on purpose (DETACH=inode_mknod: the degradation, then the alert), the bpf() guard refusing through a restart gap (SKIP_DETACH=1 / SKIP_GAP=1 leave those out; KEEP_ENFORCE=1)
#   deploy/lab/nn-lab.sh selftest-check  # lot 280c: the sensor self-test — every source's word, 10 rounds all seen, no rule/posture/signed row of the probe child, one ring's events dropped (BLIND=bpf_syscall; a pump reading its ring through run_ring): the signed degradation, the alert, the return; the round's cost (ROUNDS=10)
#   deploy/lab/nn-lab.sh inject-check    # lot 281: a read-only peek at an exempt service leaves its exemption; a debugger's attach revokes it — its next action killed, the injection signed; the tracker's maps refuse a write (frozen)
#   deploy/lab/nn-lab.sh tracker-gap-check  # lot 281: install.sh --upgrade timed (the old agent down to the new tracker armed), an attach in its gap tainted by the pinned programs
#   deploy/lab/nn-lab.sh exempt-check    # lot 277: an exemption by unit holds for MS-23 started by systemd in the unit, not for a root shell moved into its cgroup (nor its orphan): killed, the move signed
#   deploy/lab/nn-lab.sh dns-sensor-check # Tappa 10.9 step 3: the DNS sensor on the socket buffer (reviews 66, 67)
#   deploy/lab/nn-lab.sh net-check         # lab PR 224: connect-time network verdicts, reverse shells, outbound fan-out (CM-02/03/14)
#   deploy/lab/nn-lab.sh ransom-check [--only MS23|MS25] # lab PR 225: MS-23 ransomware recorded (kill held, ENGAGED), negatives; MS-25 security tools
#   deploy/lab/nn-lab.sh corpus NAME   # lot 283a: a benign corpus (dev | ci | containers | db), the kills, verdicts and
#                                      # COMBAT entries of the signed chains by step (docs/validation/BENIGN_CORPUS.md)
#   deploy/lab/nn-lab.sh fim-reuse-check  # review 57: a deleted watched file's reused inode is not attributed to it
#   deploy/lab/nn-lab.sh install       # deploy/install.sh + start both units
#   deploy/lab/nn-lab.sh respawn-check # agent death via systemd in a window, assert respawn v2 invariants
#   deploy/lab/nn-lab.sh ssh [cmd…]    # shell / command in the guest
#   deploy/lab/nn-lab.sh snapshot NAME | restore NAME   (guest must be down)
#   deploy/lab/nn-lab.sh grow-disk +10G  # the guest's disk bigger (guest down; the root fs grows at the next boot)
#   deploy/lab/nn-lab.sh status | down | destroy
#   deploy/lab/nn-lab.sh trust-host-key  # record the running guest's ssh host key again (a guest recreated
#                                      # by an older nn-lab.sh); `up` records it for a new guest (generated
#                                      # here, injected by cloud-init) or once for an existing disk
#   deploy/lab/nn-lab.sh verify-image  # base image vs its verified download or the vendor's signed lists
#   deploy/lab/nn-lab.sh image-info    # the base image the vendor's signed list names now: path= lab_dir=
#                                      # algo= digest= url= lines (the CI cache key); downloads the list only
#   deploy/lab/nn-lab.sh fetch-image   # the base image without a guest: downloaded against that list, or
#                                      # the one present checked (as verify-image; in CI mode replaced
#                                      # when it is not the vendor's current image); prints image-info's lines
#   deploy/lab/nn-lab.sh nightly       # unattended full run, the security checks included (tamper-check,
#                                      # pkgmgr-, open-sensor-, fim-reuse-, btrfs-, overlay-check)
#                                      # → $LAB_DIR/reports/<stamp>.md (exit 1 on any failure)
#   deploy/lab/nn-lab.sh soak start [HOURS] [INTERVAL_S] | status | stop | wait | report
#                                      # hours of synthetic load + resource samples → $LAB_DIR/reports/soak-<stamp>.md
#
# Env overrides: NN_LAB_ACCEL (kvm | whpx | tcg; default $NN_LAB_DIR/accel or kvm),
#   NN_LAB_WIN_DIR (C:\nn-lab), NN_LAB_WIN_QEMU / NN_LAB_WIN_QEMU_IMG (C:\Program Files\qemu\…),
#   NN_LAB_BOOT_TIMEOUT (900 s),
#   NN_LAB_DIR (~/.cache/nn-lab), NN_LAB_CPUS (4), NN_LAB_MEM (8192),
#   NN_LAB_SSH_PORT (2222, remembered after `up`), NN_LAB_DISK (30G), NN_LAB_LTO (thin),
#   NN_REPO (git toplevel of this script), NN_LAB_NIGHTLY_DOWN=1 (power the guest off at the end),
#   NN_LAB_NIGHTLY_SKIP (space-separated steps to skip, e.g. "test-ignored"),
#   NN_LAB_LOCKDOWN (integrity: the lockdown guest of the distro, above),
#   NN_LAB_PROFILE (enforcing; alpha: `install` as an operator's fresh install —
#   the observe-only profile, the units started by install.sh — lot 341).
#   NN_LAB_INSTALL_EXTRA: more install.sh flags for that fresh install
#   (`--allow-bpf-tools`: bpf-content-check — lot 345).
#   NN_LAB_CI=1: CI mode (.github/workflows/lab-vm.yml, lab PR 227), one KVM guest on a
#   GitHub-hosted runner. KVM only (whpx and tcg refused), every cargo build --locked (the
#   host's eBPF build, the guest's builds and test runs), ssh in batch mode with keepalives
#   (a guest that stops answering ends a call within 5 min, not at the job's timeout), a
#   boot that fails prints the tail of the guest's serial console, and `fetch-image`
#   replaces a base image that is not the vendor's current one. Unset or 0: the lab as
#   before. $CI is not read (GitHub sets it for every job).
# Exit status: 0 done; 1 a failure (the message says which); 2 a usage or configuration error.
set -euo pipefail

# cron / Task Scheduler invocations come with a minimal PATH: make sure
# cargo, bpf-linker (~/.cargo/bin) and the qemu/ss tools (/usr/sbin) are
# reachable regardless of how we were started.
export PATH="$HOME/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}"

ROOT_LAB_DIR=${NN_LAB_DIR:-"$HOME/.cache/nn-lab"}
CPUS=${NN_LAB_CPUS:-4}
# kvm (default), whpx (QEMU for Windows, see the header) or tcg.
ACCEL=${NN_LAB_ACCEL:-$(cat "${NN_LAB_DIR:-$HOME/.cache/nn-lab}/accel" 2>/dev/null || echo kvm)}
case "$ACCEL" in kvm | whpx | tcg) ;; *) echo "nn-lab: unknown NN_LAB_ACCEL=$ACCEL (kvm | whpx | tcg)" >&2; exit 2 ;; esac
# CI mode (lab PR 227; see the header). Only NN_LAB_CI turns it on: never
# $CI, which GitHub sets for every job, the xtask tests that run this script
# included. Off, nothing below changes.
CI_MODE=${NN_LAB_CI:-0}
case "$CI_MODE" in 0 | 1) ;; *) echo "nn-lab: unknown NN_LAB_CI=$CI_MODE (1, or 0 / unset)" >&2; exit 2 ;; esac
if [[ $CI_MODE == 1 && $ACCEL != kvm ]]; then
    echo "nn-lab: NN_LAB_CI=1 runs the guest under KVM only, not NN_LAB_ACCEL=$ACCEL: a hosted runner has no Windows hypervisor, and a TCG guest would not finish within a job" >&2
    exit 2
fi
# External audit SUP-016 in CI mode: the host's `cargo xtask build-ebpf` and
# every cargo build and test run in the guest are --locked, as in the other
# workflows. Empty in the lab.
LAB_CARGO_LOCKED=
if [[ $CI_MODE == 1 ]]; then LAB_CARGO_LOCKED=--locked; fi
MEM=${NN_LAB_MEM:-8192}
DISK_SIZE=${NN_LAB_DISK:-30G}
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=${NN_REPO:-$(cd "$SCRIPT_DIR/../.." && pwd)}

# ── distro matrix ─────────────────────────────────────────────────────
# NN_LAB_DISTRO selects the guest. Each distro gets its own disk, seed,
# pid, serial log, ssh port and reports under $ROOT_LAB_DIR/<distro>/ —
# except ubuntu2404, the original guest, which keeps the flat layout so
# an existing lab keeps working. The ssh-key is shared.
DISTRO=${NN_LAB_DISTRO:-ubuntu2404}
case "$DISTRO" in
    ubuntu2404)
        IMAGE_URL="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
        BASE_IMG_NAME="noble-base.img"; DEFAULT_SSH_PORT=2222
        USER_DATA_TMPL="$SCRIPT_DIR/user-data.tmpl"
        LAB_DIR="$ROOT_LAB_DIR" ;;
    debian12)
        IMAGE_URL="https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2"
        BASE_IMG_NAME="bookworm-base.qcow2"; DEFAULT_SSH_PORT=2422
        USER_DATA_TMPL="$SCRIPT_DIR/user-data.debian12.tmpl"
        LAB_DIR="$ROOT_LAB_DIR/debian12" ;;
    debian13)
        # Kernel 6.12: the lab's first guest from 6.9 on, where the
        # inode_setattr LSM hook takes `struct mnt_idmap *` first (lab PR 164).
        IMAGE_URL="https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2"
        BASE_IMG_NAME="trixie-base.qcow2"; DEFAULT_SSH_PORT=2722
        USER_DATA_TMPL="$SCRIPT_DIR/user-data.debian13.tmpl"
        LAB_DIR="$ROOT_LAB_DIR/debian13" ;;
    ubuntu2204)
        # Kernel 5.15: the first BPF-LSM-capable LTS still in wide use
        # (same template as 24.04 — Ubuntu ships bpftool via linux-tools).
        IMAGE_URL="https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img"
        BASE_IMG_NAME="jammy-base.img"; DEFAULT_SSH_PORT=2522
        USER_DATA_TMPL="$SCRIPT_DIR/user-data.tmpl"
        LAB_DIR="$ROOT_LAB_DIR/ubuntu2204" ;;
    ubuntu2604)
        # Kernel 7.0 (lab PR 229): Ubuntu 26.04 LTS, the release of the
        # hosted CI runners, whose coreutils are the uutils multi-call
        # binary (`/bin/sleep`, `/usr/bin/true`: the utility is picked from
        # the name it is run by). Same template as 24.04, same signing key.
        IMAGE_URL="https://cloud-images.ubuntu.com/resolute/current/resolute-server-cloudimg-amd64.img"
        BASE_IMG_NAME="resolute-base.img"; DEFAULT_SSH_PORT=2822
        USER_DATA_TMPL="$SCRIPT_DIR/user-data.tmpl"
        LAB_DIR="$ROOT_LAB_DIR/ubuntu2604" ;;
    alma9)
        # RHEL 9 family: kernel 5.14 + backports with native BTF (not in
        # BTFHub — only a guest can tell), SELinux enforcing, dnf.
        IMAGE_URL="https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-latest.x86_64.qcow2"
        BASE_IMG_NAME="alma9-base.qcow2"; DEFAULT_SSH_PORT=2622
        USER_DATA_TMPL="$SCRIPT_DIR/user-data.alma9.tmpl"
        LAB_DIR="$ROOT_LAB_DIR/alma9" ;;
    *) echo "nn-lab: unknown NN_LAB_DISTRO=$DISTRO (ubuntu2404 | debian12 | debian13 | ubuntu2204 | ubuntu2604 | alma9)" >&2; exit 2 ;;
esac
# The base image stays with the distro: a lockdown guest is layered on it.
IMG_DIR=$LAB_DIR
# External audit LAB-024 (NN-AUD-414, lab PR 206): no guest set lockdown=,
# so the anti-tamper suite's C27 (an unsigned module refused by the kernel)
# never ran. NN_LAB_LOCKDOWN=integrity gives a separate guest of the distro
# — its own disk, seed, ssh port (the distro's + 1000) and reports under
# $ROOT_LAB_DIR/<distro>-lockdown-integrity/ — booted with
# lockdown=integrity added to the template's lsm= line (__NN_LAB_KARGS__);
# `check` fails when the running kernel is not locked down. confidentiality
# is not offered: it closes BPF reads of kernel memory, which the sensors use.
LOCKDOWN=${NN_LAB_LOCKDOWN:-}
case "$LOCKDOWN" in
    "" | none) LOCKDOWN= ;;
    integrity) ;;
    *) echo "nn-lab: unknown NN_LAB_LOCKDOWN=$LOCKDOWN (integrity, or unset)" >&2; exit 2 ;;
esac
GUEST_NAME=$DISTRO
if [[ -n $LOCKDOWN ]]; then
    GUEST_NAME="$DISTRO-lockdown-$LOCKDOWN"
    LAB_DIR="$ROOT_LAB_DIR/$GUEST_NAME"
    DEFAULT_SSH_PORT=$((DEFAULT_SSH_PORT + 1000))
fi
# The ssh port is remembered in $LAB_DIR/ssh_port after `up`, so every
# later sub-command talks to the same guest without re-exporting it.
SSH_PORT=${NN_LAB_SSH_PORT:-$(cat "$LAB_DIR/ssh_port" 2>/dev/null || echo "$DEFAULT_SSH_PORT")}

BASE_IMG="$IMG_DIR/$BASE_IMG_NAME"
DISK="$LAB_DIR/disk.qcow2"
SEED="$LAB_DIR/seed.iso"
KEY="$ROOT_LAB_DIR/id_ed25519"
PIDFILE="$LAB_DIR/qemu.pid"
SERIAL="$LAB_DIR/serial.log"
GUEST="nn@127.0.0.1"
# >>> ssh-options (xtask/tests/lab_host_safety.rs runs this block)
# External audit LAB-025 (NN-AUD-415, lab PR 211): every connection to a
# guest took any host key (StrictHostKeyChecking=no, no known_hosts), so
# whatever listened on the forwarded 127.0.0.1 port while the guest was down
# — any local user's process, another guest behind a forwarder — was taken
# for the guest: `sync` sent it the tree, the checks read its answers. Each
# guest now has its own known_hosts ($LAB_DIR/known_hosts, one line under
# the alias nn-lab-<guest>, so a changed NN_LAB_SSH_PORT keeps it), checked
# strictly from the first connection: a new guest's ed25519 host key is
# generated here at `up` and injected through cloud-init (`ssh_keys:` in the
# templates, render_user_data); a guest whose disk predates that has its key
# recorded once, by `up`, from the port only while it is served by the
# guest's own QEMU (or its whpx forwarder), and `trust-host-key` records it
# again on purpose (a guest recreated by an older nn-lab.sh). `destroy`
# removes both files. Only ed25519 is accepted; the lab key is the only one
# offered.
KNOWN_HOSTS="$LAB_DIR/known_hosts"
HOST_KEY_PUB="$LAB_DIR/ssh_host_ed25519_key.pub"
HOST_KEY_ALIAS="nn-lab-$GUEST_NAME"
case "$KEY$KNOWN_HOSTS" in
    *[\'\"]*) echo "nn-lab: NN_LAB_DIR must not contain a quote: $ROOT_LAB_DIR" >&2; exit 2 ;;
esac
SSH_COMMON=(-i "$KEY" -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes
    -o "UserKnownHostsFile=\"$KNOWN_HOSTS\"" -o GlobalKnownHostsFile=/dev/null
    -o "HostKeyAlias=$HOST_KEY_ALIAS" -o HostKeyAlgorithms=ssh-ed25519 -o UpdateHostKeys=no
    -o CheckHostIP=no -o LogLevel=ERROR -o ConnectTimeout=5)
# CI mode (lab PR 227): never a prompt, and a guest that stops answering (a
# kernel panic, a hung QEMU) ends the call after 10 unanswered keepalives 30 s
# apart instead of at the job's timeout.
if [[ ${CI_MODE:-0} == 1 ]]; then
    SSH_COMMON+=(-o BatchMode=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=10)
fi
SSH_OPTS=("${SSH_COMMON[@]}" -p "$SSH_PORT")
SCP_OPTS=("${SSH_COMMON[@]}" -P "$SSH_PORT")
# rsync splits its -e string on spaces and honours quotes (not
# backslashes): every option single-quoted, so a space in a path stays.
RSYNC_RSH="ssh$(printf " '%s'" "${SSH_OPTS[@]}")"
# <<< ssh-options

log()  { printf 'nn-lab: %s\n' "$*" >&2; }
die()  { log "ERROR: $*"; exit 1; }
# External audit LAB-009: a base image is downloaded only against the
# vendor's signed list, and a new guest only layered on a verified image.
# shellcheck source=deploy/lab/lib/verify-download.sh
source "$SCRIPT_DIR/lib/verify-download.sh"
# External audit NN-AUD-421: test-e2e counts each suite (nnsc_*).
# shellcheck source=deploy/lab/lib/suite-count.sh
source "$SCRIPT_DIR/lib/suite-count.sh"

# >>> render-user-data (xtask/tests/lab_scripts.rs runs this block)
# The guest's cloud-init user-data from its template: the lab key, and the
# kernel arguments added to the template's lsm= line (__NN_LAB_KARGS__:
# lockdown=, lab PR 206). A template without the placeholder would boot a
# guest that is not locked down under a lockdown guest's name: refused.
#
# The guest's ssh host key too (external audit LAB-025, lab PR 211): each
# render is a new cloud-init instance, so it gets a new ed25519 key,
# generated here, written into the user-data (__NN_LAB_HOST_KEY__, the
# private half, at that line's indentation; __NN_LAB_HOST_KEY_PUB__) and its
# public half kept next to it as ssh_host_ed25519_key.pub, from which the
# guest's known_hosts is written. The private half is only in the user-data
# (mode 0600, like the seed made from it). A template without both
# placeholders would boot a guest whose key nobody knows: refused.
render_user_data() {   # <out>
    local kargs=${LOCKDOWN:+ lockdown=$LOCKDOWN} dir hk
    grep -q 'lsm=[^"]*__NN_LAB_KARGS__"' "$USER_DATA_TMPL" || die "$USER_DATA_TMPL has no __NN_LAB_KARGS__ at the end of its lsm= line"
    grep -q '^ *__NN_LAB_HOST_KEY__$' "$USER_DATA_TMPL" && grep -q '__NN_LAB_HOST_KEY_PUB__' "$USER_DATA_TMPL" \
        || die "$USER_DATA_TMPL has no ssh_keys: entry with __NN_LAB_HOST_KEY__ and __NN_LAB_HOST_KEY_PUB__"
    dir=$(dirname "$1")
    hk=$(mktemp -d "$dir/.host-key.XXXXXX")
    if ! ssh-keygen -q -t ed25519 -N '' -C nn-lab-host -f "$hk/key" </dev/null; then
        rm -rf "$hk"; die "ssh-keygen could not make the guest's host key"
    fi
    ( umask 077
      sed -e "s|__SSH_PUBKEY__|$(cat "$KEY.pub")|" -e "s|__NN_LAB_KARGS__|$kargs|" \
          -e "s|__NN_LAB_HOST_KEY_PUB__|$(cat "$hk/key.pub")|" "$USER_DATA_TMPL" |
          awk -v kf="$hk/key" '
              /^ *__NN_LAB_HOST_KEY__$/ { ind = $0; sub(/[^ ].*/, "", ind)
                                          while ((getline l < kf) > 0) print ind l; next }
              { print }' > "$1" )
    mv -f "$hk/key.pub" "$dir/ssh_host_ed25519_key.pub"
    rm -rf "$hk"
    if grep -q '__[A-Z_]*__' "$1"; then die "$1: a template placeholder is left: $(grep -o '__[A-Z_]*__' "$1" | head -1)"; fi
    grep -q -- '-----END OPENSSH PRIVATE KEY-----' "$1" || die "$1: the host key was not written"
    ci_apt_mirror "$1"
}

# Lot M18: on a CI runner, an Ubuntu guest installs from the Azure mirror
# (the runners' region; their own apt's) when the runner's resolver names
# it — PR #674's 22.04 guest spent its 1200 s in apt against
# archive.ubuntu.com. Appended under the template's `apt:` key, its last.
ci_apt_mirror() {   # <rendered user-data>
    [[ ${CI_MODE:-0} == 1 ]] || return 0
    [[ $(tail -n 1 "$1") == '    Acquire::https::Timeout "20";' ]] || return 0
    getent hosts azure.archive.ubuntu.com >/dev/null 2>&1 || {
        log "apt: azure.archive.ubuntu.com does not resolve here: the guest keeps its image's mirror"
        return 0
    }
    printf '%s\n' \
        '  primary:' '    - arches: [default]' '      uri: http://azure.archive.ubuntu.com/ubuntu/' \
        '  security:' '    - arches: [default]' '      uri: http://azure.archive.ubuntu.com/ubuntu/' >>"$1"
    log "apt: the guest installs from azure.archive.ubuntu.com (CI)"
}
# <<< render-user-data

need_host_deps() {
    local missing=()
    for b in qemu-system-x86_64 qemu-img cloud-localds ssh ssh-keygen rsync curl; do
        command -v "$b" >/dev/null 2>&1 || missing+=("$b")
    done
    if ((${#missing[@]})); then
        die "missing on host: ${missing[*]} — run: sudo apt install qemu-system-x86 qemu-utils cloud-image-utils openssh-client rsync curl"
    fi
    if [[ $ACCEL == kvm ]]; then
        if [[ $CI_MODE == 1 && ! ( -r /dev/kvm && -w /dev/kvm ) ]]; then
            die "/dev/kvm not usable by $(id -un) (NN_LAB_CI=1): the runner must expose KVM and open it to the job's user (the udev rule of .github/workflows/lab-vm.yml)"
        fi
        [[ -r /dev/kvm && -w /dev/kvm ]] || die "/dev/kvm not usable: enable nested virtualization and add yourself to the kvm group (sudo usermod -aG kvm \$USER, then re-login) — or NN_LAB_ACCEL=whpx (QEMU for Windows) / tcg (emulation)"
    else
        log "NN_LAB_ACCEL=tcg: software emulation, no KVM — builds and timing-sensitive tests run far slower"
    fi
}

vm_running() {
    if [[ $ACCEL == whpx ]]; then
        # The guest is up when it answers with its own host key (lab PR
        # 211): a listener on the port with another key is not the guest.
        if [[ ! -s $KNOWN_HOSTS ]]; then
            log "$(no_host_key_msg)"
            return 1
        fi
        local rc=0
        guest_probe || rc=$?
        ((rc != 2)) || log "$(host_key_mismatch_msg)"
        return "$((rc == 0 ? 0 : 1))"
    fi
    [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null
}

# ── QEMU for Windows + WHPX (NN_LAB_ACCEL=whpx) ───────────────────────
# The guest's disks live in $NN_LAB_WIN_DIR\<distro>. QEMU forwards ssh on
# the WSL-facing host address only (not on the LAN), and a socat user unit
# (nn-fwd-<distro>) maps it to 127.0.0.1:<port> here, so every sub-command
# and lab probe talks to 127.0.0.1 as with KVM. WHPX hangs on a guest reset
# ("reboot: Restarting system"), so QEMU runs with -no-reboot: a guest
# reboot ends the process, and `up` (or the wait for ssh) starts it again.
# >>> whpx-stop (xtask/tests/lab_host_safety.rs runs this block)
WIN_LAB_DIR=${NN_LAB_WIN_DIR:-'C:\nn-lab'}
WIN_QEMU=${NN_LAB_WIN_QEMU:-'C:\Program Files\qemu\qemu-system-x86_64w.exe'}
WIN_QEMU_IMG=${NN_LAB_WIN_QEMU_IMG:-'C:\Program Files\qemu\qemu-img.exe'}
FWD_UNIT="nn-fwd-$GUEST_NAME"

whpx_dir_win() { printf '%s\\%s' "$WIN_LAB_DIR" "$GUEST_NAME"; }
whpx_dir() { wslpath -u "$(whpx_dir_win)"; }
# A Windows program, from a Windows working directory (a WSL one makes it
# warn about UNC paths); a user unit has no interop dirs on PATH. Never with
# the caller's stdin (lab PR 248): WSL interop passes it on to the Windows
# program, and tasklist.exe — every check of QEMU's state — reads a script
# piped into nn-lab.sh to its end.
win() { (cd /mnt/c && PATH="$PATH:/mnt/c/WINDOWS/system32:/mnt/c/WINDOWS/System32/WindowsPowerShell/v1.0" "$@" </dev/null); }
whpx_host_ip() { ip route | awk '/default/ {print $3; exit}'; }
whpx_pid() { tr -d '\r ' 2>/dev/null < "$(whpx_dir)/qemu.pid" || true; }
# This guest's QEMU for Windows: 0 running, 1 not running (no pid file, or
# tasklist.exe answered without it), 2 cannot tell (tasklist.exe did not
# run: no Windows interop here).
whpx_qemu_state() {
    local p out
    p=$(whpx_pid)
    [[ -n "$p" ]] || return 1
    out=$(win tasklist.exe /FI "PID eq $p" /NH 2>/dev/null) || return 2
    [[ $out == *qemu-system* ]] && return 0
    return 1
}
whpx_qemu_running() { whpx_qemu_state; }
# The forwarder unit's state as systemd names it (`inactive` for a unit it
# does not know), empty without a systemd user session.
whpx_forward_state() { systemctl --user is-active "$FWD_UNIT" 2>/dev/null || true; }

# Lab PR 248: the forwarder is a unit of its own, and only this stops it. A
# guest powered off from inside (the host's stop helper, `nn-lab.sh ssh sudo
# poweroff`) took QEMU for Windows down a few seconds later but left the
# forwarder listening on 127.0.0.1, which `status` called "stopped"; and
# this said "stopped" without looking. It still powers the guest off from
# inside, waits for QEMU (forced after two minutes) and stops the forwarder,
# and now says "stopped" only once tasklist.exe no longer lists QEMU and
# systemd no longer runs the forwarder; otherwise it names what is left and
# fails (exit 1).
whpx_down() {
    # The guest is powered off from inside: not without its host key, or
    # it would be killed after two minutes (lab PR 211).
    if [[ ! -s $KNOWN_HOSTS ]] && whpx_qemu_running; then die "$(no_host_key_msg); nothing stopped"; fi
    vssh 'sudo systemctl poweroff' </dev/null >/dev/null 2>&1 || true
    local _
    for _ in $(seq 1 60); do whpx_qemu_running || break; sleep 2; done
    if whpx_qemu_running; then
        log "forcing QEMU exit"
        win taskkill.exe /PID "$(whpx_pid)" /F >/dev/null 2>&1 || true
        for _ in $(seq 1 10); do whpx_qemu_running || break; sleep 1; done
    fi
    systemctl --user stop "$FWD_UNIT" 2>/dev/null || true
    local q=0 fwd left=()
    whpx_qemu_state || q=$?
    case $q in
        0) left+=("QEMU for Windows still runs (pid $(whpx_pid))") ;;
        2) left+=("no answer from tasklist.exe (Windows interop?): QEMU for Windows may still run") ;;
    esac
    fwd=$(whpx_forward_state)
    case $fwd in
        inactive | failed) ;;
        *) left+=("the forwarder $FWD_UNIT is ${fwd:-in an unknown state (no systemd user session?)}") ;;
    esac
    if ((${#left[@]})); then
        local msg
        msg=$(printf '%s; ' "${left[@]}")
        log "ERROR: $GUEST_NAME not stopped: ${msg%; }"
        return 1
    fi
    log "stopped: QEMU for Windows not running, forwarder $FWD_UNIT inactive"
}

whpx_status() {
    local q=0 fwd
    fwd=$(whpx_forward_state)
    whpx_qemu_state || q=$?
    case $q in
        0) echo "running: QEMU for Windows pid $(whpx_pid), ssh -i $KEY -p $SSH_PORT $GUEST (forwarder $FWD_UNIT: $fwd)" ;;
        2) echo "unknown: tasklist.exe gave no answer (Windows interop?); forwarder $FWD_UNIT: ${fwd:-unknown}" ;;
        *) case $fwd in
               inactive | failed | "") echo "stopped" ;;
               *) echo "stopped, but its forwarder $FWD_UNIT is still $fwd on 127.0.0.1:$SSH_PORT: \`nn-lab.sh down\` stops it" ;;
           esac ;;
    esac
}
# <<< whpx-stop
whpx_launch() {
    win powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(whpx_dir_win)\\start.ps1" >/dev/null
}
whpx_forward() {
    systemctl --user stop "$FWD_UNIT" 2>/dev/null || true
    systemd-run --user --collect --quiet --unit="$FWD_UNIT" \
        socat TCP-LISTEN:"$SSH_PORT",bind=127.0.0.1,fork,reuseaddr TCP:"$(whpx_host_ip)":"$SSH_PORT" ||
        die "could not start the ssh forwarder (needs a systemd user session)"
}

whpx_up() {
    local b
    for b in wslpath socat cloud-localds ssh ssh-keygen curl; do
        command -v "$b" >/dev/null 2>&1 || die "missing on host: $b — sudo apt install socat cloud-image-utils openssh-client curl"
    done
    [[ -f "$(wslpath -u "$WIN_QEMU")" ]] || die "QEMU for Windows not found at $WIN_QEMU (NN_LAB_WIN_QEMU)"
    local dir dirw
    dirw=$(whpx_dir_win)
    dir=$(whpx_dir)
    SERIAL="$dir/serial.log"
    mkdir -p "$dir" "$LAB_DIR"
    if [[ ! -f "$dir/$BASE_IMG_NAME" ]]; then
        if [[ -f "$BASE_IMG" ]]; then
            cp "$BASE_IMG" "$dir/"
            if [[ -f "$BASE_IMG.verified" ]]; then cp "$BASE_IMG.verified" "$dir/"; fi
        else
            lab_fetch_image "$dir/$BASE_IMG_NAME"
        fi
    fi
    [[ -f "$KEY" ]] || ssh-keygen -q -t ed25519 -N '' -C nn-lab -f "$KEY"
    local fresh=0
    if [[ ! -f "$dir/disk.qcow2" ]]; then
        lab_check_image "$dir/$BASE_IMG_NAME"
        win "$(wslpath -u "$WIN_QEMU_IMG")" create -q -f qcow2 -b "$dirw\\$BASE_IMG_NAME" -F qcow2 "$dirw\\disk.qcow2" "$DISK_SIZE"
        fresh=1
    fi
    if [[ ! -f "$dir/seed.iso" || $fresh == 1 ]]; then
        local ud="$LAB_DIR/user-data" md="$LAB_DIR/meta-data"
        render_user_data "$ud"
        printf 'instance-id: nn-lab-%s-%s\nlocal-hostname: nn-lab-%s\n' "$GUEST_NAME" "$(date +%s)" "$GUEST_NAME" > "$md"
        (umask 077; cloud-localds "$dir/seed.iso" "$ud" "$md")
        record_injected_host_key
    fi
    echo "$SSH_PORT" > "$LAB_DIR/ssh_port"
    local h; h=$(whpx_host_ip)
    cat > "$dir/start.ps1" <<EOF
\$a = @("-accel","whpx","-machine","q35","-cpu","max","-smp","$CPUS","-m","$MEM",
  "-drive","file=$dirw\\disk.qcow2,if=virtio,format=qcow2",
  "-drive","file=$dirw\\seed.iso,if=virtio,format=raw,readonly=on",
  "-netdev","user,id=n0,hostfwd=tcp:$h:$SSH_PORT-:22","-device","virtio-net-pci,netdev=n0",
  "-device","virtio-rng-pci","-display","none","-serial","file:$dirw\\serial.log","-monitor","none","-no-reboot")
\$p = Start-Process -FilePath "$WIN_QEMU" -ArgumentList \$a -PassThru -WindowStyle Hidden
\$p.Id | Out-File -Encoding ascii "$dirw\\qemu.pid"
EOF
    if whpx_qemu_running; then
        log "already running (QEMU for Windows pid $(whpx_pid))"
    else
        log "booting $GUEST_NAME (whpx): ${CPUS} vCPU, ${MEM} MiB, ssh → $h:$SSH_PORT → 127.0.0.1:$SSH_PORT"
        whpx_launch
    fi
    whpx_forward
    wait_ssh "${NN_LAB_BOOT_TIMEOUT:-900}"
    guest_provision_bpftool
    guest_provision_nftables
    guest_provision_check
    cmd_check
}

# >>> host-key (xtask/tests/lab_host_safety.rs runs this block)
# The guest's known_hosts (external audit LAB-025, lab PR 211; see SSH_OPTS).
no_host_key_msg() {
    printf '%s' "no host key recorded for guest $GUEST_NAME ($KNOWN_HOSTS): \`nn-lab.sh up\` records it" \
        " (generated at the guest's creation, or taken once from the guest's own port for a disk that predates that)," \
        " \`nn-lab.sh trust-host-key\` takes the running guest's again"
}
host_key_mismatch_msg() {
    printf '%s' "the ssh server on 127.0.0.1:$SSH_PORT does not present guest $GUEST_NAME's recorded host key" \
        " ($KNOWN_HOSTS): it is not the guest (another process on the port while the guest is down?)," \
        " or a guest recreated by an older nn-lab.sh — then \`nn-lab.sh trust-host-key\`. Nothing was sent."
}
# Without a recorded key nothing connects: the call fails as ssh does
# (255) and says why, so `|| true` callers go on and the others stop.
need_known_host() {
    [[ -s $KNOWN_HOSTS ]] && return 0
    log "$(no_host_key_msg)"
    return 255
}
vssh() { need_known_host || return; ssh "${SSH_OPTS[@]}" "$GUEST" "$@"; }
vrsync() { need_known_host || return; rsync -e "$RSYNC_RSH" "$@"; }
vscp() { need_known_host || return; scp -q "${SCP_OPTS[@]}" "$@"; }
# One batch connection: 0 the guest answered, 2 a host key that is not the
# guest's (or no ed25519 key at all), 1 anything else (not up yet). Its
# stdin is /dev/null (lab PR 248): ssh hands its stdin to the remote command
# whether that reads it or not, so under whpx, where `vm_running` is this
# probe, `nn-lab.sh ssh bash -s < script` (a here-doc, a pipe) had the
# script eaten by the probe's `true` and ran an empty one, exit 0.
guest_probe() {
    local err
    err=$(vssh -o BatchMode=yes true 2>&1 >/dev/null </dev/null) && return 0
    if grep -qE 'Host key verification failed|no matching host key type|REMOTE HOST IDENTIFICATION HAS CHANGED' <<<"$err"; then
        return 2
    fi
    return 1
}
# The processes that may listen on the forwarded port: the guest's QEMU,
# or under whpx the socat forwarder unit (127.0.0.1 → QEMU for Windows).
lab_listener_pids() {
    if [[ $ACCEL == whpx ]]; then
        local cg
        systemctl --user show -p MainPID --value "$FWD_UNIT" 2>/dev/null || true
        cg=$(systemctl --user show -p ControlGroup --value "$FWD_UNIT" 2>/dev/null || true)
        if [[ -n $cg ]]; then cat "/sys/fs/cgroup$cg/cgroup.procs" 2>/dev/null || true; fi
    else
        cat "$PIDFILE" 2>/dev/null || true
    fi
}
# Every listener on 127.0.0.1:$SSH_PORT (any address that covers it) is
# one of lab_listener_pids. ss names the owner of the user's own sockets
# only: a listener without one is another user's.
port_is_the_guests() {
    local lines l pid pids allowed n=0
    lines=$(ss -Hltnp "sport = :$SSH_PORT" 2>/dev/null) || return 1
    [[ -n $lines ]] || return 1
    allowed=" $(lab_listener_pids | tr '\n' ' ') "
    while IFS= read -r l; do
        pids=$(grep -o 'pid=[0-9]*' <<<"$l" | cut -d= -f2 || true)
        [[ -n $pids ]] || return 1
        for pid in $pids; do [[ $allowed == *" $pid "* ]] || return 1; done
        n=$((n + 1))
    done <<<"$lines"
    ((n > 0))
}
# known_hosts from one `ssh-ed25519 <base64>` key, replaced in one rename.
write_known_hosts() {   # <type> <base64>
    [[ $1 == ssh-ed25519 && $2 =~ ^[A-Za-z0-9+/]+=*$ ]] || die "not an ed25519 public key: $1 ${2:0:20}…"
    local tmp
    tmp=$(mktemp "$KNOWN_HOSTS.XXXXXX")
    printf '%s %s %s\n' "$HOST_KEY_ALIAS" "$1" "$2" > "$tmp"
    chmod 0600 "$tmp"
    mv -f "$tmp" "$KNOWN_HOSTS"
}
known_host_fingerprint() {
    [[ -s $KNOWN_HOSTS ]] && ssh-keygen -l -f "$KNOWN_HOSTS" 2>/dev/null | awk '{print $2; exit}'
}
# The key render_user_data generated, while the user-data it went into is
# the guest's: no connection needed.
known_host_from_seed() {
    [[ -s $HOST_KEY_PUB && -s $LAB_DIR/user-data ]] || return 1
    local type b64 _
    read -r type b64 _ < "$HOST_KEY_PUB"
    grep -qF "$b64" "$LAB_DIR/user-data" || return 1
    write_known_hosts "$type" "$b64"
    log "host key of $GUEST_NAME: $(known_host_fingerprint) (generated at its creation; $KNOWN_HOSTS)"
}
# A new seed: its key replaces whatever known_hosts said (a recreated guest).
record_injected_host_key() {
    local type b64 _
    read -r type b64 _ < "$HOST_KEY_PUB"
    write_known_hosts "$type" "$b64"
    log "host key of the new $GUEST_NAME instance: $(known_host_fingerprint) (generated here, injected by cloud-init; $KNOWN_HOSTS)"
}
# Trust on first use, for a disk that predates injected host keys: only
# while the port is served by the guest's own QEMU/forwarder, before and
# after the scan. 0 recorded, 3 the port is not the guest's, 1 no answer.
record_existing_host_key() {
    port_is_the_guests || return 3
    local scan type b64
    scan=$(ssh-keyscan -T 10 -t ed25519 -p "$SSH_PORT" 127.0.0.1 2>/dev/null || true)
    read -r type b64 < <(awk '$2 == "ssh-ed25519" && NF >= 3 { print $2, $3; exit }' <<<"$scan") || true
    [[ -n ${b64:-} ]] || return 1
    port_is_the_guests || return 3
    write_known_hosts "$type" "$b64"
    log "recorded the host key of $GUEST_NAME on first use: $(known_host_fingerprint) ($KNOWN_HOSTS)." \
        "Its disk predates host keys generated by nn-lab.sh (external audit LAB-025);" \
        "\`nn-lab.sh destroy\` + \`up\` gives a guest whose key is known before its first boot."
}
# <<< host-key
# Guest shell with rustup's env loaded: `bash -l` does NOT reach the
# `source ~/.cargo/env` line (~/.bashrc returns early when non-interactive).
# ssh joins its arguments with spaces and hands the string to the remote
# login shell, so the inner command must be re-quoted (printf %q) or the
# `bash -c "…"` boundary is lost on the way.
# >>> guest-cargo (xtask/tests/lab_ci.rs runs this block)
# Lot 1.10 (26/11): every cargo run in the guest — `build`, the test
# builds of test-e2e, test-ignored and test-one, the perf build — gets the
# same release LTO and a bounded number of jobs, here and only here. The
# test builds (`cargo test --release`) used Cargo.toml's fat LTO while
# `build` used thin: two release target trees on the guest's disk (the
# 24.04 guest was down to 2.9 GB free), and fat-LTO links of 4 test
# binaries at once on 8 GiB that left the guest's ssh unanswered.
#   NN_LAB_LTO   thin (default) | fat (production's, for a guest with the
#                memory) | off — CARGO_PROFILE_RELEASE_LTO;
#   NN_LAB_JOBS  cargo's jobs (CARGO_BUILD_JOBS): half the guest's vCPUs in
#                the lab (2 of 4), 1 on a guest with under 5.5 GiB of memory
#                (two rustc at 4 GiB were OOM-killed), all of them in CI mode
#                (a hosted runner's guest runs alone, 12 GiB).
# `sudo -E` (the privileged runs) keeps both, and the lab user's cargo and
# rustup homes, named here: the RHEL family's sudo sets HOME=/root
# (always_set_home), so root's `cargo test` on the AlmaLinux guest
# installed a second toolchain under /root/.rustup, fetched the crates
# again under /root/.cargo and rebuilt the whole workspace beside `build`'s
# (lot 1.10's round: 780 MB and a second tree). Elsewhere sudo -E keeps
# HOME, and these are the homes cargo already used.
LAB_LTO=${NN_LAB_LTO:-thin}
case "$LAB_LTO" in thin | fat | off) ;; *) echo "nn-lab: unknown NN_LAB_LTO=$LAB_LTO (thin | fat | off)" >&2; exit 2 ;; esac
if [[ $CI_MODE == 1 ]]; then LAB_JOBS=${NN_LAB_JOBS:-$CPUS}; else LAB_JOBS=${NN_LAB_JOBS:-$(( CPUS > 1 ? CPUS / 2 : 1 ))}; fi
[[ $LAB_JOBS =~ ^[1-9][0-9]?$ ]] || { echo "nn-lab: NN_LAB_JOBS=$LAB_JOBS is not a number of jobs (1-99)" >&2; exit 2; }
LAB_CARGO_ENV="export CARGO_PROFILE_RELEASE_LTO=$LAB_LTO CARGO_BUILD_JOBS=$LAB_JOBS CARGO_HOME=\$HOME/.cargo RUSTUP_HOME=\$HOME/.rustup"
if [[ $CI_MODE == 0 && -z ${NN_LAB_JOBS:-} ]]; then
    LAB_CARGO_ENV+="; [ \"\$(awk '/^MemTotal:/ {print \$2}' /proc/meminfo)\" -ge 5767168 ] || CARGO_BUILD_JOBS=1"
fi
vcargo() {
    # Debian's non-root PATH has no sbin dirs: the privileged tests spawn
    # iptables-restore through `sudo -E env PATH=$PATH`, so add them here.
    local inner="export PATH=\$PATH:/usr/sbin:/sbin; $LAB_CARGO_ENV; source ~/.cargo/env 2>/dev/null; cd ~/northnarrow && $*"
    vssh "bash -c $(printf '%q' "$inner")"
}
# <<< guest-cargo

# >>> guest-boot (xtask/tests/lab_host_safety.rs runs this block)
# Is the guest past its provisioning boot (lab PR 274)? The templates' last
# runcmd writes that boot's id into the lab marker, then cloud-init's
# power_state reboots the guest so that the lsm= line applies. `up` took
# "the marker is there and the LSM list names bpf" for "past the reboot",
# but the Debian 12 and 13 kernels list bpf on their first boot already:
# in the seconds between the marker and the reboot a Debian guest was "up
# and provisioned", and the reboot cut the next step's connection (`sync`
# or `build`: "Connection reset by peer", "closed by remote host"). That
# was every red Debian guest of the nightly from 23/10 to 02/11. The boot id
# tells the two boots apart on every distro. One connection gathers the
# facts and they are judged here:
#   0  ready: provisioned on an earlier boot, bpf among the active LSMs,
#      and the lockdown mode of a lockdown guest;
#   1  not yet: no answer;
#   3  still on the provisioning boot (cloud-init's reboot to come);
#   4  rebooted, but bpf is not among the active LSMs;
#   5  rebooted, but not in lockdown mode $LOCKDOWN;
#   6  it answers, but no marker yet (cloud-init still provisioning; lot
#      M18, below).
# A marker without a boot id comes from a template before lab PR 274
# (`touch`): runcmd runs once per instance, so that guest rebooted long ago.
LAB_MARKER=/var/lib/nn-lab-provisioned
GUEST_BOOT_FACTS="echo \"boot=\$(cat /proc/sys/kernel/random/boot_id)\";
if [ -e $LAB_MARKER ]; then echo \"provisioned=\$(cat $LAB_MARKER)\"; fi;
echo \"lsm=\$(cat /sys/kernel/security/lsm 2>/dev/null)\";
echo \"lockdown=\$(cat /sys/kernel/security/lockdown 2>/dev/null)\";
echo \"cloudinit=\$(cloud-init status 2>/dev/null | tr '\\n' ' ' | cut -c1-80)\";
echo \"lastout=\$(tail -n 1 /var/log/cloud-init-output.log 2>/dev/null | tr -d '\\r' | cut -c1-200)\""
# Lot M18: state 6, the guest answers ssh but its provisioning has not
# finished — what cloud-init said and its output's last line are kept for
# the error (PR #674's 22.04 guest was up, its cloud-init still in apt, and
# the error said "did not become reachable").
GUEST_CLOUD_INIT="" GUEST_LAST_OUT=""
guest_boot_state() {
    local facts line boot="" prov="" has_prov=0 lsm="" lockdown=""
    facts=$(vssh "$GUEST_BOOT_FACTS" 2>/dev/null </dev/null) || return 1
    while IFS= read -r line; do
        case $line in
            boot=*) boot=${line#boot=} ;;
            provisioned=*) prov=${line#provisioned=}; has_prov=1 ;;
            lsm=*) lsm=${line#lsm=} ;;
            lockdown=*) lockdown=${line#lockdown=} ;;
            cloudinit=*) GUEST_CLOUD_INIT=${line#cloudinit=} ;;
            lastout=*) GUEST_LAST_OUT=${line#lastout=} ;;
        esac
    done <<<"$facts"
    if [[ -z $boot ]]; then return 1; fi
    if ((!has_prov)); then return 6; fi
    if [[ $prov == "$boot" ]]; then return 3; fi
    if [[ ,$lsm, != *,bpf,* ]]; then return 4; fi
    if [[ -n ${LOCKDOWN:-} && $lockdown != *"[$LOCKDOWN]"* ]]; then return 5; fi
    return 0
}
guest_boot_msg() {   # <state of guest_boot_state> <seconds waited>
    case $1 in
        3) printf '%s' "guest $GUEST_NAME was provisioned but is still on its provisioning boot after $2s:" \
               " cloud-init's power_state reboot did not happen (the lsm= line applies only after it)" ;;
        4) printf '%s' "guest $GUEST_NAME rebooted after its provisioning, but bpf is not among its active LSMs" \
               " (/sys/kernel/security/lsm) after $2s: the template's lsm= line did not apply" ;;
        5) printf '%s' "guest $GUEST_NAME rebooted after its provisioning, but is not in lockdown mode $LOCKDOWN" \
               " (/sys/kernel/security/lockdown) after $2s" ;;
        6) printf '%s' "guest $GUEST_NAME answers ssh, but its provisioning did not finish within $2s" \
               " (cloud-init: ${GUEST_CLOUD_INIT:-not read}; its output's last line: ${GUEST_LAST_OUT:-not read}):" \
               " cloud-init is still installing (a slow package mirror?)" ;;
        *) printf '%s' "guest did not become reachable within $2s, or cloud-init did not finish provisioning it" ;;
    esac
}
# <<< guest-boot

wait_ssh() {
    local deadline=$(( $(date +%s) + ${1:-600} )) said_key=0 said_port=0 said_boot=0 boot=1
    log "waiting for ssh on 127.0.0.1:$SSH_PORT (up to ${1:-600}s; first boot reboots once)…"
    while (( $(date +%s) < deadline )); do
        if [[ $ACCEL == whpx ]] && ! whpx_qemu_running; then
            log "QEMU exited (a guest reboot: -no-reboot) — starting it again"
            whpx_launch
        fi
        # A guest without a recorded host key (its disk predates lab PR
        # 211): the key render_user_data made for it, or the one its own
        # port presents (record_existing_host_key), recorded once.
        if [[ ! -s $KNOWN_HOSTS ]] && ! known_host_from_seed; then
            local rec=0
            record_existing_host_key || rec=$?
            if ((rec == 3 && !said_port)); then
                log "127.0.0.1:$SSH_PORT is not served by $GUEST_NAME's own QEMU/forwarder (ss -ltnp): not recording a host key from it"
                said_port=1
            fi
            if ((rec != 0)); then sleep 5; continue; fi
        fi
        local probe=0
        boot=1
        guest_probe || probe=$?
        if ((probe == 0)); then
            # Provisioning done AND past its reboot (guest_boot_state)?
            boot=0
            guest_boot_state || boot=$?
            if ((boot == 0)); then
                log "guest is up and provisioned (booted again after its provisioning boot)"
                return 0
            fi
            if ((boot == 3 && !said_boot)); then
                log "guest provisioned, still on its provisioning boot: waiting for cloud-init's reboot"
                said_boot=1
            fi
        elif ((probe == 2 && !said_key)); then
            log "$(host_key_mismatch_msg) Still waiting."
            said_key=1
        fi
        sleep 5
    done
    if ((said_key)); then die "$(host_key_mismatch_msg)"; fi
    lab_serial_tail
    die "$(guest_boot_msg "$boot" "${1:-600}"); see $SERIAL"
}

# CI mode (lab PR 227): the guest's console is the only view of a boot that
# failed on a runner (the workflow uploads the whole file too).
lab_serial_tail() {
    [[ $CI_MODE == 1 && -f $SERIAL ]] || return 0
    log "last 60 lines of the guest's serial console ($SERIAL):"
    tail -n 60 "$SERIAL" | tr -d '\r' | sed 's/^/  serial| /' >&2 || true
}

# >>> guest-provision-check (xtask/tests/lab_host_safety.rs runs this block)
# Provisioning is not done because the guest answers: cloud-init installs
# the packages and a failed install (a mirror hiccup) does not stop the boot.
# The nightly of 29/11 got "guest is up and provisioned" from a guest with
# cargo and no C compiler, and `build` died on "linker `cc` not found". `up`
# therefore checks, once the guest is up, cloud-init's own verdict and the
# tools the next steps call: cc and make (`build`: cargo's build scripts,
# nn-bench), bpftool (the privileged suites), cargo (`build`), rsync (`sync`).
# A missing tool gets its distro package installed once, inside the guest
# (apt-get, dnf on the RHEL family, each bounded); then the check runs again.
# What is still missing fails `up` with one line and at most 20 error lines;
# a cloud-init error or degraded state with every tool present only warns
# (some guests report unrelated cloud-init errors).
# The script prints facts, guest_provision_check judges them.
GUEST_PROVISION_REMOTE=$(cat <<'REMOTE'
export PATH="$PATH:/usr/sbin:/sbin"
[ -r "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
tools="cc make bpftool cargo rsync"
have() {
    case $1 in
        bpftool) sudo bpftool version >/dev/null 2>&1 ;;   # Ubuntu's is a wrapper
        *) command -v "$1" >/dev/null 2>&1 ;;
    esac
}
missing() { local t m=""; for t in $tools; do have "$t" || m="$m $t"; done; echo "${m# }"; }
ci_text=$(timeout "${NN_CI_WAIT:-600}" cloud-init status --wait --long 2>&1 </dev/null)
ci_state=$(printf '%s\n' "$ci_text" | sed -n 's/^status: *//p' | head -1)
ci_ext=$(printf '%s\n' "$ci_text" | sed -n 's/^extended_status: *//p' | head -1)
ci_state=${ci_ext:-${ci_state:-unknown}}
ci_errs() {
    { printf '%s\n' "$ci_text" | sed -n '/^\(errors\|recoverable_errors\):/,/^[a-z_]*:/{/^[a-z_]*:/!p}'
      sudo grep -hiE 'failed to install|package install failed|(apt-get|dnf|yum).*(fail|error)|unable to (locate|fetch)' /var/log/cloud-init.log 2>/dev/null | tail -n 20; } \
      | sed 's/^[[:space:]]*//' | grep -v '^$' | head -n 20
}
ci_bad() {
    case $ci_state in *error*|*degraded*) return 0 ;; esac
    return 1
}
miss=$(missing)
if [ -n "$miss" ]; then
    pkgs=""
    . /etc/os-release
    for t in $miss; do
        if command -v apt-get >/dev/null 2>&1; then
            case $t in
                cc|make) pkgs="$pkgs build-essential" ;;
                bpftool) if [ "${ID:-}" = ubuntu ]; then pkgs="$pkgs linux-tools-common linux-tools-$(uname -r)"; else pkgs="$pkgs bpftool"; fi ;;
                rsync) pkgs="$pkgs rsync" ;;
            esac
        else
            case $t in
                cc) pkgs="$pkgs gcc" ;;
                make|bpftool|rsync) pkgs="$pkgs $t" ;;
            esac
        fi
    done
    pkgs=$(printf '%s\n' $pkgs | sort -u | tr '\n' ' ')
    case $ci_state in
        *running*) running=1 ;;   # cloud-init still installs: its apt lock is held
        *) running=0 ;;
    esac
    if [ "$running" = 1 ]; then
        echo "retry=skip"
    elif [ -n "$pkgs" ]; then
        echo "retry=$pkgs"
        if command -v apt-get >/dev/null 2>&1; then
            timeout 300 sudo apt-get update -qq </dev/null >/dev/null 2>&1
            timeout 600 sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o DPkg::Lock::Timeout=120 $pkgs </dev/null >/dev/null 2>&1
        else
            timeout 600 sudo dnf install -y -q $pkgs </dev/null >/dev/null 2>&1
        fi
        echo "retry-rc=$?"
    else
        echo "retry=none (no distro package provides: $miss)"
    fi
    miss=$(missing)
fi
echo "ci=$ci_state"
echo "missing=$miss"
if [ -n "$miss" ]; then ci_errs | sed 's/^/err|/'; echo "result=fail"
elif ci_bad; then ci_errs | head -n 5 | sed 's/^/err|/'; echo "result=warn"
else echo "result=ok"; fi
REMOTE
)
guest_provision_check() {
    local out line res="" ci="" miss="" retry=""
    local -a errs=()
    # NN_LAB_CLOUD_INIT_WAIT: how long `cloud-init status --wait` may take (s)
    out=$(vssh bash -s <<<"NN_CI_WAIT=${NN_LAB_CLOUD_INIT_WAIT:-600}
$GUEST_PROVISION_REMOTE" 2>&1) || true
    while IFS= read -r line; do
        case $line in
            result=*) res=${line#result=} ;;
            ci=*) ci=${line#ci=} ;;
            missing=*) miss=${line#missing=} ;;
            retry=*) retry=${line#retry=} ;;
            err\|*) errs+=("${line#err|}") ;;
        esac
    done <<<"$out"
    if [[ -z $res ]]; then
        die "guest provisioning check gave no verdict: ${out:-no output}"
    fi
    if [[ $retry == skip ]]; then
        log "guest provisioning: cloud-init is still running after ${NN_LAB_CLOUD_INIT_WAIT:-600}s: package retry skipped (its apt lock is held)"
    elif [[ -n $retry ]]; then
        log "guest provisioning: reinstalled once inside the guest: $retry"
    fi
    local e
    if [[ $res == warn ]]; then
        log "cloud-init reported $ci; tools present, continuing"
        for e in "${errs[@]:0:5}"; do printf 'nn-lab:   cloud-init| %s\n' "$e" >&2; done
        return 0
    fi
    if [[ $res == ok ]]; then
        return 0
    fi
    for e in "${errs[@]:0:20}"; do printf 'nn-lab:   cloud-init| %s\n' "$e" >&2; done
    log "guest provisioning incomplete: missing ${miss:-none} (cloud-init: ${ci:-unknown})"
    exit 1
}
# <<< guest-provision-check

cmd_up() {
    if [[ $ACCEL == whpx ]]; then
        whpx_up
        return
    fi
    need_host_deps
    mkdir -p "$LAB_DIR"
    if vm_running; then
        log "already running (pid $(cat "$PIDFILE"))"
        # A guest started before lab PR 211: record its host key now.
        [[ -s $KNOWN_HOSTS ]] || wait_ssh 120
        return 0
    fi
    if [[ ! -f "$BASE_IMG" ]]; then
        lab_fetch_image "$BASE_IMG"
    fi
    if [[ ! -f "$KEY" ]]; then
        ssh-keygen -q -t ed25519 -N '' -C nn-lab -f "$KEY"
    fi
    local fresh=0
    if [[ ! -f "$DISK" ]]; then
        lab_check_image "$BASE_IMG"
        qemu-img create -q -f qcow2 -b "$BASE_IMG" -F qcow2 "$DISK" "$DISK_SIZE"
        fresh=1
    fi
    if [[ ! -f "$SEED" || $fresh == 1 ]]; then
        local ud="$LAB_DIR/user-data" md="$LAB_DIR/meta-data"
        render_user_data "$ud"
        printf 'instance-id: nn-lab-%s-%s\nlocal-hostname: nn-lab-%s\n' "$GUEST_NAME" "$(date +%s)" "$GUEST_NAME" > "$md"
        (umask 077; cloud-localds "$SEED" "$ud" "$md")
        record_injected_host_key
    fi
    if ss -ltn 2>/dev/null | grep -qE "[:.]${SSH_PORT}\b"; then
        die "127.0.0.1:$SSH_PORT is already in use on the host — pick another: NN_LAB_SSH_PORT=2322 $0 up"
    fi
    echo "$SSH_PORT" > "$LAB_DIR/ssh_port"
    local accel_args=(-enable-kvm -machine q35,accel=kvm -cpu host)
    [[ $ACCEL == tcg ]] && accel_args=(-machine q35 -accel tcg,thread=multi,tb-size=1024 -cpu max)
    log "booting $GUEST_NAME ($ACCEL): ${CPUS} vCPU, ${MEM} MiB, ssh → 127.0.0.1:$SSH_PORT"
    qemu-system-x86_64 \
        "${accel_args[@]}" -smp "$CPUS" -m "$MEM" \
        -drive "file=$DISK,if=virtio,format=qcow2" \
        -drive "file=$SEED,if=virtio,format=raw,readonly=on" \
        -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" \
        -device virtio-net-pci,netdev=n0 \
        -device virtio-rng-pci \
        -display none -serial "file:$SERIAL" -monitor none \
        -daemonize -pidfile "$PIDFILE"
    wait_ssh "${NN_LAB_BOOT_TIMEOUT:-900}"
    guest_provision_bpftool
    guest_provision_nftables
    guest_provision_check
    cmd_check
}

cmd_check() {
    vm_running || die "guest is not running (nn-lab.sh up)"
    vssh "NN_WANT_LOCKDOWN=$LOCKDOWN bash -s" <<'REMOTE'
set -e
export PATH="$PATH:/usr/sbin:/sbin"
echo "kernel      : $(uname -r)"
echo "lsm         : $(cat /sys/kernel/security/lsm)"
grep -q '\bbpf\b' /sys/kernel/security/lsm && echo "bpf-lsm     : OK" || { echo "bpf-lsm     : MISSING"; exit 1; }
# lab PR 206: a NN_LAB_LOCKDOWN guest that is not locked down would turn the
# anti-tamper suite's C27 into a known gap under the lockdown guest's name
ld=$(cat /sys/kernel/security/lockdown 2>/dev/null || echo "not available")
echo "lockdown    : $ld"
if [ -n "${NN_WANT_LOCKDOWN:-}" ]; then
    case "$ld" in
        *"[$NN_WANT_LOCKDOWN]"*) echo "lockdown    : OK ($NN_WANT_LOCKDOWN, NN_LAB_LOCKDOWN guest)" ;;
        *) echo "lockdown    : NOT $NN_WANT_LOCKDOWN on a NN_LAB_LOCKDOWN guest"; exit 1 ;;
    esac
fi
mount | grep -q ' /sys/fs/bpf ' && echo "bpffs       : mounted" || echo "bpffs       : NOT mounted"
# lot 1.10: the kernel's own BTF, which the agent's CO-RE offsets need
# (docs/operator/KERNEL_COMPATIBILITY.md); the RHEL family ships it, no BTFHub
[ -r /sys/kernel/btf/vmlinux ] && echo "btf         : /sys/kernel/btf/vmlinux" || { echo "btf         : MISSING (/sys/kernel/btf/vmlinux)"; exit 1; }
echo "systemd     : $(systemctl --version | head -1)"
if command -v getenforce >/dev/null 2>&1; then echo "selinux     : $(getenforce)"; fi
echo "disk        : $(df -P -BG ~ | awk 'NR == 2 {print $4}') free in ~"
command -v iptables-restore >/dev/null && echo "iptables    : $(iptables --version)" || { echo "iptables    : MISSING"; exit 1; }
command -v nft >/dev/null && echo "nft         : $(nft --version 2>/dev/null)" || echo "nft         : MISSING (install.sh refuses; nn-lab.sh install provisions it)"
# `command -v` is not enough: Ubuntu's bpftool is a wrapper that fails
# without linux-tools-$(uname -r).
if bv=$(sudo bpftool version 2>/dev/null) && [ -n "$bv" ]; then
    echo "bpftool     : $(echo "$bv" | head -1)"
else
    echo "bpftool     : missing ('bpftool version' fails; Ubuntu: linux-tools-$(uname -r))"
fi
command -v cc >/dev/null && echo "cc          : $(cc --version | head -1)" || { echo "cc          : MISSING"; exit 1; }
source ~/.cargo/env 2>/dev/null && echo "cargo       : $(cargo --version)" || { echo "cargo       : MISSING"; exit 1; }
echo "mem         : $(free -g | awk '/Mem:/ {print $2}') GiB, cpus: $(nproc)"
REMOTE
}

# The privileged fixtures stop their agents by evicting them from
# PROTECTED_PIDS with bpftool. Ubuntu's /usr/sbin/bpftool (linux-tools-common)
# is only a wrapper around linux-tools-$(uname -r): without that package the
# eviction failed unnoticed on a 22.04 guest, the refused SIGQUIT sent the
# agent into COMBAT and it killed the test runner, then the next test
# binaries (lab PR 153). Installed by `up` (and again after a kernel change);
# the test suites refuse to start without a working bpftool.
guest_provision_bpftool() {
    vssh bash -s <<'REMOTE'
export PATH="$PATH:/usr/sbin:/sbin"
sudo bpftool version >/dev/null 2>&1 && exit 0
. /etc/os-release
[ "${ID:-}" = ubuntu ] || exit 0
pkg="linux-tools-$(uname -r)"
echo "nn-lab: bpftool does not run — installing $pkg" >&2
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o DPkg::Lock::Timeout=120 "$pkg" >/dev/null 2>&1 \
    || { sudo apt-get update -qq >/dev/null 2>&1 \
         && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o DPkg::Lock::Timeout=120 "$pkg" >/dev/null 2>&1; } \
    || echo "nn-lab: apt-get install $pkg failed" >&2
exit 0
REMOTE
}

# Lab follow-up (lab PR 165): install.sh refuses a host without `nft`. The
# templates install nftables on a new guest; one provisioned before gets it
# here (`up`, `install`). To check the refusal itself, remove the package
# in the guest and run install.sh by hand.
guest_provision_nftables() {
    vssh bash -s <<'REMOTE'
export PATH="$PATH:/usr/sbin:/sbin"
command -v nft >/dev/null 2>&1 && exit 0
echo "nn-lab: nft missing — installing nftables" >&2
if command -v apt-get >/dev/null 2>&1; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o DPkg::Lock::Timeout=120 nftables >/dev/null 2>&1 \
        || { sudo apt-get update -qq >/dev/null 2>&1 \
             && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o DPkg::Lock::Timeout=120 nftables >/dev/null 2>&1; } \
        || echo "nn-lab: apt-get install nftables failed" >&2
else
    sudo dnf install -y -q nftables >/dev/null 2>&1 || echo "nn-lab: dnf install nftables failed" >&2
fi
exit 0
REMOTE
}

guest_require_bpftool() {
    guest_provision_bpftool
    vssh 'export PATH="$PATH:/usr/sbin:/sbin"; sudo bpftool version >/dev/null 2>&1' \
        || die "'sudo bpftool version' fails in the guest: the privileged fixtures could not stop their agents — refusing to start (Ubuntu: sudo apt-get install linux-tools-\$(uname -r))"
}

# >>> ebpf-artifact (xtask/tests/lab_ci.rs runs this block)
# Lot 1.10 (P2-1 of the review of #618): the lab can use the eBPF object a CI
# run built and tested — ci.yml's artefact `ebpf-object` — instead of
# building one on the host, and checks its sha256 before anything reaches
# the guest:
#   gh run download <run> -n ebpf-object -D <dir>
#   NN_LAB_EBPF_ARTIFACT=<dir> NN_LAB_EBPF_SHA256=<sha256> nn-lab.sh sync
# NN_LAB_EBPF_SHA256 is the sha256 the run itself printed (its summary,
# "eBPF object: <sha256>", or the ebpf-build log's build stamp line): the
# artefact's own .sha256 travels with the object, so it names the object but
# cannot vouch for it. Refused (exit 1, nothing sent): no sha256 given, the
# object's sha256 not the one given, the artefact's .sha256 or its build stamp
# naming another object. Then `verifier-check synced` loads that object and
# fails when its report names another sha256.
LAB_EBPF_REL=agent-ebpf/target/bpfel-unknown-none/release
# The record of what the last `sync` sent (host-build or artifact, sha256).
LAB_EBPF_SYNCED="$LAB_DIR/synced-ebpf"
lab_ebpf_artifact_check() {   # <dir> <expected sha256> -> prints the object's path
    local dir=$1 want=$2 obj got line stamp
    [[ -n $want ]] || die "NN_LAB_EBPF_ARTIFACT needs NN_LAB_EBPF_SHA256: the sha256 the CI run printed (its summary, or the ebpf-build log), not the artefact's own .sha256"
    [[ $want =~ ^[0-9a-f]{64}$ ]] || die "NN_LAB_EBPF_SHA256 is not a sha256 (64 lowercase hex digits): $want"
    obj="$dir/northnarrow-agent-ebpf"
    [[ -f $obj && -f $obj.buildhash ]] || die "$dir: no northnarrow-agent-ebpf and its .buildhash (gh run download <run> -n ebpf-object -D $dir)"
    got=$(sha256sum "$obj" | cut -d' ' -f1)
    [[ $got == "$want" ]] || die "eBPF artefact refused: $obj has sha256 $got, not $want; nothing synced"
    if [[ -f $obj.sha256 ]]; then
        line=$(cut -d' ' -f1 "$obj.sha256")
        [[ $line == "$want" ]] || die "eBPF artefact refused: its .sha256 names $line, not $want; nothing synced"
    fi
    # the build stamp (nn-ebpf-buildhash-v2: magic, source hash, object sha256)
    stamp=$(sed -n 3p "$obj.buildhash")
    [[ $stamp == "$want" ]] || die "eBPF artefact refused: its build stamp names object ${stamp:-none}, not $want; nothing synced"
    printf '%s\n' "$obj"
}
# <<< ebpf-artifact

cmd_sync() {
    local obj="$REPO/$LAB_EBPF_REL/northnarrow-agent-ebpf" art=${NN_LAB_EBPF_ARTIFACT:-} sha source
    # the artefact is checked before the guest is looked at: a refused one
    # stops here whatever the guest's state
    if [[ -n $art ]]; then
        obj=$(lab_ebpf_artifact_check "$art" "${NN_LAB_EBPF_SHA256:-}") || exit 1
    elif [[ -n ${NN_LAB_EBPF_SHA256:-} ]]; then
        die "NN_LAB_EBPF_SHA256 without NN_LAB_EBPF_ARTIFACT: the host build is not checked against a sha256"
    fi
    vm_running || die "guest is not running"
    if [[ -n $art ]]; then
        sha=$NN_LAB_EBPF_SHA256 source="artifact $art"
        log "eBPF object: the CI artefact in $art, sha256 $sha (checked; no host build)"
    else
        command -v bpf-linker >/dev/null 2>&1 || die "bpf-linker not on PATH (cargo install bpf-linker --version 0.10.3 --locked)"
        log "building eBPF object on host (cargo xtask build-ebpf)"
        (cd "$REPO" && cargo ${LAB_CARGO_LOCKED:+--locked} xtask build-ebpf ${LAB_CARGO_LOCKED:+--locked} >/dev/null)
        [[ -f "$obj" && -f "$obj.buildhash" ]] || die "eBPF object/stamp missing after build: $obj"
        sha=$(sha256sum "$obj" | cut -d' ' -f1) source="host-build $REPO"
    fi
    # (target/kb, the LLM advisor's knowledge base, rode along until the
    # advisor was removed in Wave 4, lab PR 214.)
    log "rsync $REPO → guest:~/northnarrow (target/ excluded, eBPF object sent on its own)"
    # Compare by content and let changed files take the guest's clock. With
    # the host's mtimes preserved, a sync from another checkout or worktree
    # can land sources older than the guest's last build: cargo's mtime
    # fingerprint then keeps the stale crate and the build fails, or worse,
    # links the old code. The eBPF object is not taken from the tree's
    # target/ by the filter: it goes on its own below, from the host build or
    # the artefact, and the guest's copy is checked against its sha256.
    vrsync -az --checksum --no-times --delete \
        --exclude='/fuzz/artifacts/' \
        --exclude='/fuzz/corpus/' \
        --exclude='/fuzz/target/' \
        --exclude='/target/' \
        --exclude='/agent-ebpf/target/' \
        --exclude='target/' --exclude='.git/' \
        "$REPO/" "$GUEST:northnarrow/"
    vssh "mkdir -p ~/northnarrow/$LAB_EBPF_REL"
    # --copy-links: an object given as a symlink arrives as the file it names
    # (checked against the sha256 right below either way)
    vrsync -a --copy-links --checksum --no-times "$obj" "$obj.buildhash" "$GUEST:northnarrow/$LAB_EBPF_REL/"
    local there
    there=$(vssh "sha256sum ~/northnarrow/$LAB_EBPF_REL/northnarrow-agent-ebpf" </dev/null | cut -d' ' -f1) || true
    [[ $there == "$sha" ]] || die "the guest's eBPF object has sha256 ${there:-unknown}, not the $sha sent"
    mkdir -p "$LAB_DIR"
    printf '%s %s\n' "$sha" "$source" > "$LAB_EBPF_SYNCED"
    log "eBPF object in the guest: sha256 $sha ($source)"
}

# >>> guest-disk (xtask/tests/lab_ci.rs runs this block)
# Lot 1.10 (26/11): the guest's disk is checked before a build. A 30 GB
# guest that had built several branches was down to 2.9 GB free, and a
# release build there fills it halfway through. Below NN_LAB_MIN_FREE_GB
# (default 8) free in the lab user's home, what no lab command reuses goes
# first: the debug and other profiles' trees of ~/northnarrow/target (the
# lab builds and tests release only), stale verifier-check logs, cargo's
# extracted registry sources (re-extracted from its cache on demand), the
# package cache and the journal beyond 200 MB. Still below, the release
# tree goes too (the next build is a full one; `sudo rm`, as the privileged
# test runs leave root's files in it, which `cargo clean` cannot remove). Still below,
# the build is refused: `nn-lab.sh grow-disk +10G` with the guest down.
LAB_MIN_FREE_GB=${NN_LAB_MIN_FREE_GB:-8}
[[ $LAB_MIN_FREE_GB =~ ^[0-9]{1,3}$ ]] || { echo "nn-lab: NN_LAB_MIN_FREE_GB=$LAB_MIN_FREE_GB is not a number of GB" >&2; exit 2; }
guest_free_gb() { vssh 'df -P -BG ~ | awk "NR == 2 { sub(/G\$/, \"\", \$4); print \$4 }"' </dev/null; }
guest_disk_room() {
    local free
    free=$(guest_free_gb) || die "could not read the guest's free disk space"
    [[ $free =~ ^[0-9]+$ ]] || die "the guest's free disk space is not a number: $free"
    if ((free >= LAB_MIN_FREE_GB)); then
        log "guest disk: ${free} GB free (at least $LAB_MIN_FREE_GB)"
        return 0
    fi
    log "guest disk: ${free} GB free, under $LAB_MIN_FREE_GB: removing what no lab command reuses"
    vssh 'bash -s' <<'REMOTE' >&2 || true
t=~/northnarrow/target
if [ -d "$t" ]; then
    for d in "$t"/*/; do
        case "$(basename "$d")" in release | tmp) ;; *) sudo rm -rf "$d" && echo "removed $d" ;; esac
    done
    sudo rm -rf "$t/release/incremental"
fi
sudo rm -rf /var/tmp/nn-verifier-check.* /root/.cargo/registry/src 2>/dev/null
sudo rm -rf ~/.cargo/registry/src ~/.cargo/git/checkouts 2>/dev/null
if command -v apt-get >/dev/null 2>&1; then sudo apt-get clean -qq; else sudo dnf clean -q all; fi 2>/dev/null
sudo journalctl --vacuum-size=200M -q 2>/dev/null
exit 0
REMOTE
    free=$(guest_free_gb) || die "could not read the guest's free disk space"
    if ((free < LAB_MIN_FREE_GB)); then
        log "guest disk: ${free} GB free, still under $LAB_MIN_FREE_GB: removing the release tree (a full build follows)"
        vssh 'sudo rm -rf ~/northnarrow/target' </dev/null >&2 || true
        free=$(guest_free_gb) || die "could not read the guest's free disk space"
    fi
    ((free >= LAB_MIN_FREE_GB)) || die "the guest has ${free} GB free, under $LAB_MIN_FREE_GB, after the cleanup: power it off and grow its disk (nn-lab.sh grow-disk +10G)"
    log "guest disk: ${free} GB free after the cleanup"
}
# <<< guest-disk

# The features of the lab's agent build (the e2e fixtures need both); the
# perf baseline records them (lab PR 228).
LAB_AGENT_FEATURES=test-privileged,debug-trigger
cmd_build() {
    vm_running || die "guest is not running"
    # LTO "fat" (Cargo.toml release profile) can peak 6-8 GiB at link;
    # the guest has ~7 GiB, so the lab builds thin (vcargo: NN_LAB_LTO=fat
    # mirrors production exactly on a bigger guest; NN_LAB_JOBS).
    guest_disk_room
    # NN_LAB_CARGO_ENV: extra variables for this build, e.g. a profiling
    # build with symbols ('CARGO_PROFILE_RELEASE_STRIP=none
    # CARGO_PROFILE_RELEASE_DEBUG=line-tables-only'); perf can then name the
    # agent's functions (the release profile strips them).
    # pipefail: the build's status is cargo's, not tail's. An OOM-killed
    # rustc gave rc 0, and `install` then installed the last build's binaries.
    vcargo "set -o pipefail && ${NN_LAB_CARGO_ENV:-} cargo build --release $LAB_CARGO_LOCKED --features $LAB_AGENT_FEATURES -p northnarrow-agent -p northnarrow-watchdog -p northnarrow-scan 2>&1 | grep -vE '^\s+(Compiling|Downloaded|Downloading|Locking|Adding|Updating)' | tail -40 && ls -la target/release/northnarrow-agent target/release/nn-admin target/release/northnarrow-watchdog" \
        || die "the guest's build failed (cargo's output above): nothing of it is installed"
    LAB_BUILT_SUMS=$(lab_bin_sums northnarrow/target/release) || die "the build did not leave the four binaries install.sh installs"
}
lab_bin_sums() {   # <dir of the guest, from the lab user's home>: the sha256 of the binaries install.sh installs
    vssh "cd $1 && sha256sum northnarrow-agent northnarrow-watchdog nn-admin northnarrow-scan" </dev/null
}

# Purge the pin root on the guest the way an operator must now do it (review
# entry 39 — the running agent protects /sys/fs/bpf/northnarrow): open the
# trusted-installer window with the lab's admin key, stop the units, remove
# the pins, wait for the LSM programs to detach. When no window can be
# opened, the guest is restarted with the units disabled (bpffs does not
# survive a reboot) and the units are enabled again. The lab never edits
# admin.pub (external audit LAB-002): install.sh gives the bootstrap key the
# roles the lab uses, and a guest installed before that (no key with
# `trusted-installer`) is refused, to be recreated.
lab_purge_pins() {
    local out
    out=$(vssh bash -s <<'REMOTE'
# Review 26: the installed layout (install.sh: /usr/local/bin; package
# layout: /usr/bin), read from the unit — an absolute path also sidesteps
# RHEL's sudo secure_path, which has no /usr/local/bin.
agent_exe=$(systemctl show -p ExecStart --value northnarrow-agent 2>/dev/null | grep -oE 'path=[^ ;]+' | head -1 | cut -d= -f2)
agent_exe=${agent_exe:-/usr/local/bin/northnarrow-agent}
nn_admin=$(dirname "$agent_exe")/nn-admin
if sudo test -d /sys/fs/bpf/northnarrow || sudo test -d /sys/fs/bpf/northnarrow-sysctl || sudo test -d /sys/fs/bpf/northnarrow-module-writes || sudo sh -c 'ls -d /sys/fs/bpf/northnarrow-cgroup-join-v* >/dev/null 2>&1'; then
    # The window can only be opened through a running agent. After an e2e
    # run the fixtures' pins are still there (protected) and the installed
    # agent is stopped: start it — as a protected pid it purges the stale
    # pins at boot — and open the window through it.
    if ! systemctl is-active --quiet northnarrow-agent && [ -x "$agent_exe" ] \
       && systemctl list-unit-files northnarrow-agent.service >/dev/null 2>&1; then
        sudo systemctl start northnarrow-agent 2>/dev/null && sleep 5
    fi
    # External audit DEP-001: install.sh writes the bootstrap key to
    # /root/northnarrow-admin.key; a guest installed before keeps it in
    # /etc/northnarrow.
    key=$(for k in /root/northnarrow-admin.key /etc/northnarrow/admin.key; do sudo test -r "$k" && { echo "$k"; break; }; done)
    if systemctl is-active --quiet northnarrow-agent && [ -n "$key" ]; then
        if ! sudo "$nn_admin" trusted-installer-grant --key "$key" --window-secs 300 >/tmp/nn-grant.log 2>&1; then
            echo "grant refused: $(tail -1 /tmp/nn-grant.log)"
        elif ! sudo grep -q "config-manage" /etc/northnarrow/admin.pub; then
            # Tappa 10.8: the lab key signs overlays too (tamper-check C24).
            # External audit LAB-002: admin.pub is not edited here.
            echo "admin.pub: no key has config-manage (installed before Tappa 10.8): recreate the guest, or tamper-check C24 fails"
        fi
    fi
    # External audit EBPF-001: the units refuse a manual stop; inside the
    # window systemd's signals are delivered — watchdog first (it would
    # respawn the agent), SIGTERM, SIGKILL for whatever outlives 10 s.
    for u in northnarrow-watchdog northnarrow-agent; do
        sudo systemctl kill --signal=SIGTERM "$u" 2>/dev/null
        for i in $(seq 1 20); do
            [ -z "$(sudo cat /sys/fs/cgroup/northnarrow.slice/$u.service/cgroup.procs /sys/fs/cgroup/system.slice/$u.service/cgroup.procs 2>/dev/null)" ] && break
            sleep 0.5
        done
        sudo systemctl kill --signal=SIGKILL "$u" 2>/dev/null
        sudo systemctl reset-failed "$u" 2>/dev/null
    done
    # The fixtures' agents and watchdogs left behind, by the binary each
    # runs (/proc/<pid>/exe), never by a name in a command line: since R14a
    # the agent's workers run its binary too (as `northnarrow-agent --worker
    # parse`), and a fixture agent's workers go with it here.
    sudo bash -c 'for d in /proc/[0-9]*; do e=$(readlink "$d/exe" 2>/dev/null) || continue; case "$e" in */northnarrow-agent-e2etest-*|*/northnarrow-watchdog-e2etest-*) kill -9 "${d#/proc/}" 2>/dev/null ;; esac; done'
    # Lot 359: the pin root's lock (its self-bind) unmounted first, as
    # install.sh's rm_pin_root does — a mount point is never removed
    for i in 1 2 3 4; do
        sudo mountpoint -q /sys/fs/bpf/northnarrow 2>/dev/null || break
        sudo umount /sys/fs/bpf/northnarrow 2>/dev/null || sudo umount -l /sys/fs/bpf/northnarrow 2>/dev/null || break
    done
    sudo rm -rf /sys/fs/bpf/northnarrow 2>/dev/null
    sudo test -d /sys/fs/bpf/northnarrow && echo PINS_PROTECTED
    # Lot 277 (the re-review of #494, R2): the tracker's pins, beside the root;
    # lot 280a: the cgroup/sysctl judge's; lot 285: the module write history's.
    for d in $(sudo sh -c 'ls -d /sys/fs/bpf/northnarrow-cgroup-join-v* /sys/fs/bpf/northnarrow-sysctl /sys/fs/bpf/northnarrow-module-writes 2>/dev/null'); do
        sudo test -d "$d" || continue
        sudo rm -rf "$d" 2>/dev/null
        sudo test -d "$d" && echo PINS_PROTECTED
    done
    # ... and their registration (the third review of #494, R2-b): a purge
    # is a fresh start, not "marks lost between agents".
    sudo rm -f /run/northnarrow/cgroup-join-pins /run/northnarrow/module-writes-pins 2>/dev/null
    # tamper-check leftovers (protected while an agent ran; the window is open now)
    sudo rm -f /etc/northnarrow/zz-tamper-*.local 2>/dev/null
    sudo rm -rf /run/systemd/system.control/northnarrow-agent.service.d 2>/dev/null
    sudo rm -f /run/systemd/transient/northnarrow-agent.service 2>/dev/null
    sudo grep -q "evil-implant" /etc/northnarrow/process-comm-allowlist.local 2>/dev/null \
        && sudo rm -f /etc/northnarrow/process-comm-allowlist.local /etc/northnarrow/process-comm-allowlist.local.sig
fi
# Lot 383: NorthNarrow's LSM programs, by name (deploy/lab/lib/our-lsm.sh):
# systemd 257+ keeps one of its own (RestrictFileSystems=) that never goes,
# so the count of every LSM program waited 20 s here on Debian 13 and
# Ubuntu 26.04 and said "1 still loaded".
if [ -r ~/northnarrow/deploy/lab/lib/our-lsm.sh ]; then
    . ~/northnarrow/deploy/lab/lib/our-lsm.sh
    for i in $(seq 1 20); do
        n=$(our_progs_count)
        [ "$n" = "0" ] && break
        sleep 1
    done
    echo "lsm programs of ours still loaded: $(our_progs_count)"
else
    echo "lsm programs of ours: unknown (deploy/lab/lib/our-lsm.sh not synced: nn-lab.sh sync)"
fi
REMOTE
)
    echo "$out" | grep -vE "^PINS_PROTECTED$"
    if echo "$out" | grep -q "^PINS_PROTECTED$"; then
        # External audit LAB-002: such a guest used to be "migrated" by
        # adding roles to every key in admin.pub while nothing protected it.
        if vssh 'sudo test -f /etc/northnarrow/admin.pub && ! sudo grep -q trusted-installer /etc/northnarrow/admin.pub'; then
            die "pin root protected and no key in admin.pub has the trusted-installer role (installed before it existed); the lab does not edit admin.pub (external audit LAB-002): recreate the guest (destroy, up, sync, install)"
        fi
        echo "nn-lab: pin root protected and no trusted-installer window — restarting the guest with the units disabled"
        vssh 'sudo systemctl disable northnarrow-agent northnarrow-watchdog 2>/dev/null; true'
        cmd_down
        cmd_up
        vssh bash -s <<'REMOTE'
sudo rm -rf /sys/fs/bpf/northnarrow /sys/fs/bpf/northnarrow-sysctl 2>/dev/null
sudo systemctl enable northnarrow-agent northnarrow-watchdog 2>/dev/null; true
echo "lsm programs after restart: $(. ~/northnarrow/deploy/lab/lib/our-lsm.sh 2>/dev/null && our_progs_count || echo unknown) of ours"
REMOTE
    fi
}

# External audit NN-AUD-421 (TST-015): one privileged suite, run and
# counted. `-- --list` gives the tests the suite has; the run must end with
# its one "test result: ok. N passed; 0 failed; 0 ignored; …; 0 filtered
# out" with that N (deploy/lab/lib/suite-count.sh). A test skipped, filtered
# out, ignored or compiled out fails the suite: the runbook carries no
# counts to drift. NN_LAB_E2E_TEST_ARGS: extra libtest arguments for the
# runs, not the listing (`--skip <name>` shows the check catching it).
lab_e2e_suite() {
    local label=$1 sel=$2 listf runf listed rc=0
    listf=$(mktemp) runf=$(mktemp)
    vcargo "sudo -E env \"PATH=\$PATH\" cargo test --release $LAB_CARGO_LOCKED $sel -- --list" >"$listf" || true
    listed=$(nnsc_listed "$listf")
    vcargo "sudo -E env \"PATH=\$PATH\" cargo test --release $LAB_CARGO_LOCKED $sel -- --test-threads=1 --nocapture ${NN_LAB_E2E_TEST_ARGS:-}" | tee "$runf" || rc=1
    nnsc_verdict "$label" "$listed" "$runf" >&2 || rc=1
    rm -f "$listf" "$runf"
    return "$rc"
}

cmd_test_e2e() {
    vm_running || die "guest is not running"
    # docs/integration-test-runbook.md "Run": root + single-threaded (shared iptables chain).
    # Both features: the test drives `nn-admin debug force-posture`, and
    # cargo rebuilds the CARGO_BIN_EXE_* binaries with the features of
    # THIS invocation — `test-privileged` alone yields an nn-admin without
    # the `debug` subcommand (2 of 6 tests fail with "unrecognized
    # subcommand 'debug'").
    # Two crates ship a `privileged_e2e` target; run them as separate
    # invocations (each with ITS crate's feature gate) so a failure is
    # attributable and the watchdog suite starts from a settled host.
    # The installed units must be DOWN: a running production agent sees
    # the fixtures' /tmp helpers, iptables edits and canary trips as an
    # intrusion, enters COMBAT and NEUTRALIZEs the test runner (observed:
    # `cargo test` SIGKILLed mid-suite, 2026-10-08).
    # The anti-tamper hooks outlive the agent on purpose (pinned links) and
    # the e2e fixtures' agents are foreign to a stopped enforce agent's map
    # guard: purge the pin root first, the operator way (see lab_purge_pins).
    # Every suite runs and the step fails when any of them does (the nightly
    # used to see only the last suite's status).
    guest_require_bpftool
    lab_purge_pins
    local rc=0
    lab_e2e_suite "agent privileged_e2e" "-p northnarrow-agent --features test-privileged,debug-trigger --test privileged_e2e" || rc=1
    # The FIM e2e tests are plain `#[test]` (not ignored), so neither
    # `test-ignored` nor the privileged_e2e run above covered them — the
    # lab never executed them before 2026-10-10 (review entry 33).
    log "agent privileged_e2e done — running the FIM suite"
    lab_e2e_suite "agent fim_privileged_e2e" "-p northnarrow-agent --features test-privileged,debug-trigger --test fim_privileged_e2e" || rc=1
    log "FIM suite done — running the watchdog suite"
    lab_e2e_suite "watchdog privileged_e2e" "-p northnarrow-watchdog --features test-privileged --test privileged_e2e" || rc=1
    return "$rc"
}

# One cargo run of test-ignored, framed by two lines `cargo xtask
# gate-summary` reads (lab PR 227): which run ended with which status, so a
# run that failed without a failing test (a build or cargo error) is told
# apart from one whose only failures are expected ones.
lab_ignored_run() {   # <n>/<runs> <label> <command for vcargo>
    local rc=0
    log "test-ignored run $1 start: $2"
    vcargo "$3" || rc=$?
    log "test-ignored run $1 end: $2: exit $rc"
    return "$rc"
}

cmd_test_ignored() {
    vm_running || die "guest is not running"
    guest_require_bpftool
    # Installed units hold the bpffs pins + iptables chain the tests expect
    # to own, and the enforcing agent kills `sudo cargo` (R009: root exec
    # from ~/.cargo/bin). Stop them first — watchdog first, or it respawns
    # the agent. (The nightly used to do this in its dispatcher only; a
    # stand-alone run was SIGKILLed by the agent.)
    # Purge the pins too (`lab_purge_pins` stops the units first): the
    # map-pin restart test refuses a bpffs root that still holds the
    # installed agent's pins, so with a plain stop it never ran.
    lab_purge_pins >/dev/null
    # --no-fail-fast: one failing test binary must not skip the other
    # targets (the first run stopped at 11 of 56 ignored tests).
    # $LAB_CARGO_LOCKED: --locked in CI mode (lab PR 227), empty in the lab.
    # Each of the five cargo runs is framed by lab_ignored_run's start/end
    # lines; `cargo xtask gate-summary` reads them with every `test result:`
    # line (the CI job summary; the lab can run it on a saved log).
    # NN_LAB_IGNORED_SKIP: substrings of test names to leave out (none by
    # default; the RAG release gates it skipped without target/kb left with
    # the LLM advisor in Wave 4, lab PR 214).
    local skip_args="" t
    for t in ${NN_LAB_IGNORED_SKIP-}; do skip_args+=" --skip $t"; done
    # Said once, so a saved log (and gate-summary's notes) shows what was left out.
    [[ -z $skip_args ]] || log "NN_LAB_IGNORED_SKIP: skipping the tests matching:${skip_args// --skip / }"
    # The map-pin restart test needs a pin root no earlier test agent has
    # left behind: their pins stay protected, so its own purge is refused.
    # It runs first, alone, then the pins are purged again for the rest.
    local pin_test=protected_pids_kernel_id_is_stable_across_agent_restart rc=0
    # The iptables guard's self-tests (external audit NN-AUD-232) need a
    # filter table iptables can read: the agents of the suites that follow
    # (the map-pin test's included) can leave it in a state iptables-nft
    # reports as "incompatible". They run first, on a chain of their own.
    local guard_tests="iptables::iptables_guard"
    lab_ignored_run 1/5 "fixture_selftest: the iptables guard" "sudo -E env \"PATH=\$PATH\" cargo test --release $LAB_CARGO_LOCKED -p northnarrow-agent --features test-privileged,debug-trigger --test fixture_selftest $guard_tests -- --ignored --test-threads=1" || rc=1
    lab_ignored_run 2/5 "privileged_map_pin: the restart test" "sudo -E env \"PATH=\$PATH\" cargo test --release $LAB_CARGO_LOCKED -p northnarrow-agent --features test-privileged,debug-trigger --test privileged_map_pin $pin_test -- --ignored --test-threads=1" || rc=1
    lab_purge_pins >/dev/null
    lab_ignored_run 3/5 "workspace: every #[ignore] test" "sudo -E env \"PATH=\$PATH\" cargo test --release $LAB_CARGO_LOCKED --workspace --no-fail-fast --features northnarrow-agent/test-privileged,northnarrow-agent/debug-trigger -- --ignored --test-threads=1 --skip $pin_test --skip $guard_tests$skip_args" || rc=1
    # The watchdog's privileged e2e are gated by its own feature, not by
    # #[ignore]: the run above compiled them out (0 tests), so they never
    # ran in the gate. Run them on their own, on a purged pin root.
    lab_purge_pins >/dev/null
    lab_ignored_run 4/5 "watchdog privileged_e2e" "sudo -E env \"PATH=\$PATH\" cargo test --release $LAB_CARGO_LOCKED -p northnarrow-watchdog --features test-privileged --test privileged_e2e -- --test-threads=1" || rc=1
    # The same held for the agent's FIM e2e and for six of its admin e2e
    # (force-combat/unlock, a wrong key, status, the signed shutdown, key
    # rotation, audit verify): gated by the feature, not by #[ignore], so
    # the --ignored run skipped them (found with lab PR 111). Their
    # non-ignored tests, on a purged pin root.
    lab_purge_pins >/dev/null
    lab_ignored_run 5/5 "agent fim_privileged_e2e, privileged_e2e" "sudo -E env \"PATH=\$PATH\" cargo test --release $LAB_CARGO_LOCKED -p northnarrow-agent --features test-privileged,debug-trigger --test fim_privileged_e2e --test privileged_e2e -- --test-threads=1" || rc=1
    return "$rc"
}

cmd_install() {
    vm_running || die "guest is not running"
    # `sync` rewrites the eBPF provenance stamp, so an agent binary built
    # before the last sync is "older than the stamp" and install.sh
    # (require_fresh_ebpf) refuses it. An incremental build re-runs
    # crates/nn-linux/build.rs and relinks the agent — seconds when nothing
    # changed.
    cmd_build
    # Re-install on a host where an agent already ran: its binaries, unit
    # files and now the pin root itself are in PROTECTED_INODES, and the deny
    # hooks stay attached through the bpffs pins after the agent exits (by
    # design). Purge the operator way: trusted-installer window, stop, rm.
    lab_purge_pins
    guest_provision_nftables
    # External audit DEP-007: the lab installs its synced source tree (no
    # MANIFEST.sha256), which install.sh now refuses without --source-tree.
    # Lot 341: the suites expect an enforcing agent, started by
    # lab_start_units: `--profile enforcing --no-enable`. NN_LAB_PROFILE=alpha
    # installs the operator's default instead — the observe-only alpha
    # profile, started and enabled by install.sh itself (lot 341's round).
    local flags="--source-tree --no-enable --profile enforcing"
    if [[ ${NN_LAB_PROFILE:-enforcing} == alpha ]]; then
        # lot 345: NN_LAB_INSTALL_EXTRA (e.g. --allow-bpf-tools) goes with
        # the operator's fresh install, which install.sh starts itself
        flags="--source-tree ${NN_LAB_INSTALL_EXTRA:-}"
    fi
    vcargo "sudo ./deploy/install.sh $flags && sudo systemctl daemon-reload" || die "install.sh failed (its output above)"
    diff <(printf '%s\n' "$LAB_BUILT_SUMS") <(lab_bin_sums /usr/local/bin) >&2 \
        || die "the installed binaries are not the ones this build made (sha256 above, < built, > installed)"
    log "installed binaries: this build's (sha256 checked)"
    lab_start_units
}

# >>> start-units (xtask/tests/lab_host_safety.rs runs this block)
# Lot 303: both units started the operator's way (enable --now). A start
# that fails prints why before the error: systemd's status, the units'
# warning and error lines of this boot from their journal namespace (the
# agent's refusal names its gate) and their last lines. The nightly's Debian 13 guest failed
# here from 07/11 to 10/11 with nothing but systemd's "control process
# exited with error code": the reason (exit 78, the deny_hooks gate:
# OWN_BPF_IDS full, E2BIG) was only found on a fresh lab guest.
lab_start_units() {
    if vcargo 'sudo systemctl enable --now northnarrow-agent && sleep 3 && sudo systemctl enable --now northnarrow-watchdog && systemctl --no-pager status northnarrow-agent northnarrow-watchdog | grep -E "Active|Loaded"'; then
        return 0
    fi
    log "the units did not start — their status and this boot's warnings and errors (journal namespace northnarrow):"
    # The units log to stdout: journald gives every line the priority info,
    # so `-p warning` finds nothing (lot 303's first run on a fresh guest);
    # the level is in the line's text. The last lines follow, whatever they say.
    vssh 'sudo systemctl --no-pager --lines=0 status northnarrow-agent northnarrow-watchdog 2>&1 | grep -E "Loaded|Active|Main PID|Process:"; j=$(sudo journalctl --namespace=northnarrow -b -u northnarrow-agent -u northnarrow-watchdog --no-pager -n 400 2>&1); printf "%s\n" "$j" | grep -E " (ERROR|WARN) |refus" | tail -n 40; echo "-- the last lines:"; printf "%s\n" "$j" | tail -n 8' >&2 || true
    die "the units did not start (the agent's refusal above names its gate)"
}
# <<< start-units

cmd_respawn_check() {
    vm_running || die "guest is not running"
    # Design: docs/design/WATCHDOG_RESPAWN_V2_DESIGN.md §4 — the agent must
    # come back under its OWN unit with its own caps/cgroup.
    vssh bash -s <<'REMOTE'
set -e
fail=0
old=$(sudo cat /run/northnarrow/agent.pid)
echo "agent pid before: $old"
# A plain `kill -9` from a root shell is DENIED by the task_kill LSM
# hook (the agent is in PROTECTED_PIDS — Tappa 7 working as designed).
# So is `systemctl kill` (external audit EBPF-001): PID 1 relays root's
# signal only inside a signed trusted-installer window. Open one with the
# lab key and deliver the SIGKILL through systemd: no shutdown marker is
# written (that is the signed nn-admin path only), hence the watchdog
# treats it as a crash. The respawned agent boots with the window closed.
# External audit TST-002: either refusal missing is a FAIL (it was a WARN);
# the respawn is still checked after it (the agent died either way).
if sudo kill -9 "$old" 2>/dev/null; then
    echo "FAIL: plain kill -9 from a root shell succeeded — task_kill deny hook not active, or the agent's pid not in PROTECTED_PIDS"
    fail=1
else
    echo "kill -9 from a root shell: denied (task_kill LSM hook OK)"
    nn_admin=$(dirname "$(systemctl show -p ExecStart --value northnarrow-agent | grep -oE 'path=[^ ;]+' | head -1 | cut -d= -f2)")/nn-admin
    if sudo systemctl kill --kill-who=main -s SIGKILL northnarrow-agent.service 2>/dev/null; then
        echo "FAIL: systemctl kill outside a trusted-installer window succeeded — PID-1 grant not enforced"
        fail=1
    else
        echo "systemctl kill outside a window: refused — opening the window, then systemctl kill"
        key=$(for k in /root/northnarrow-admin.key /etc/northnarrow/admin.key; do sudo test -r "$k" && { echo "$k"; break; }; done)
        [[ -n "$key" ]] || { echo "FAIL: no lab admin key to open the window"; exit 1; }
        sudo "$nn_admin" trusted-installer-grant --key "$key" --window-secs 120 >/dev/null
        sudo systemctl kill --kill-who=main -s SIGKILL northnarrow-agent.service
    fi
fi
deadline=$(( $(date +%s) + 60 ))
new=""
while (( $(date +%s) < deadline )); do
    sleep 2
    # /run/northnarrow is 0700 root: every probe needs sudo (a plain
    # `-f` / `kill -0` from the nn user silently fails forever).
    new=$(sudo cat /run/northnarrow/agent.pid 2>/dev/null || true)
    if [[ -n "$new" && "$new" != "$old" ]] && sudo kill -0 "$new" 2>/dev/null; then break; fi
done
[[ -n "$new" && "$new" != "$old" ]] || { echo "FAIL: no new agent pid within 60s"; sudo journalctl --namespace=northnarrow -u northnarrow-watchdog --since '-2min' --no-pager | tail -20; exit 1; }
echo "agent pid after : $new"
# The respawned agent is `activating` until it sends READY=1 (BPF load +
# attach takes a few seconds): wait for `active` instead of sampling
# once — the first nightly after #180 failed here with pid, cgroup and
# caps all correct and the unit still activating.
for i in $(seq 1 30); do
    act=$(systemctl is-active northnarrow-agent || true)
    [[ "$act" == active ]] && break
    sleep 1
done
act=$(systemctl is-active northnarrow-agent || true)
echo "unit active     : $act"
cg=$(cat /proc/$new/cgroup)
echo "cgroup          : $cg"
capeff=$(grep CapEff /proc/$new/status | awk '{print $2}')
echo "CapEff          : $capeff"
wd=$(systemctl is-active northnarrow-watchdog || true)
echo "watchdog active : $wd"
[[ "$act" == active ]] || { echo "FAIL: agent unit not active (respawned outside its unit?)"; fail=1; }
[[ "$cg" == *northnarrow-agent.service* ]] || { echo "FAIL: new agent is not in the agent unit's cgroup"; fail=1; }
(( (0x$capeff >> 5) & 1 )) || { echo "FAIL: CAP_KILL (bit 5) missing from CapEff"; fail=1; }
[[ "$wd" == active ]] || { echo "FAIL: watchdog not active after respawn"; fail=1; }
(( fail == 0 )) && echo "respawn-check: OK"
exit $fail
REMOTE
}

cmd_overhead() {
    # Tappa 10.8 — overhead of the agent on the operations it hooks. Alternates
    # agent OFF (units stopped, pin root purged: no hook attached) and agent
    # ON, ROUNDS times, runs deploy/lab/overhead/nn-bench.c on six workloads
    # (udp and dns since Tappa 10.9 step 3) and reports the medians (plus the
    # agent's own CPU time per workload).
    # Run it on an otherwise idle host: other guests' load is noise.
    vm_running || die "guest is not running"
    local rounds=${1:-3}
    local out
    out="$LAB_DIR/reports/overhead-$(date -u +%Y%m%d-%H%M%S)"
    mkdir -p "$out"
    # root-owned outside /home: as root from a user-writable path the
    # agent's R009 would kill the benchmark in the ON phase
    vssh 'cd ~/northnarrow && sudo mkdir -p /usr/local/libexec/nn-lab && sudo cc -O2 -o /usr/local/libexec/nn-lab/nn-bench deploy/lab/overhead/nn-bench.c && sudo install -m 0755 deploy/lab/overhead/run.sh /usr/local/libexec/nn-lab/nn-bench-run'
    local r phase
    for r in $(seq 1 "$rounds"); do
        for phase in off on; do
            if [[ $phase == off ]]; then
                lab_purge_pins >/dev/null
            else
                vssh 'sudo systemctl start northnarrow-agent && sleep 3 && sudo systemctl start northnarrow-watchdog && sleep 20'
            fi
            vssh 'sudo /usr/local/libexec/nn-lab/nn-bench-run /usr/local/libexec/nn-lab/nn-bench' \
                | sed "s/^/$phase $r /" | tee -a "$out/raw.txt"
        done
    done
    python3 - "$out/raw.txt" "$DISTRO" "$(vssh 'uname -r')" > "$out/overhead.md" <<'PY'
import statistics, sys
raw, distro, kernel = sys.argv[1], sys.argv[2], sys.argv[3]
rows = {}
for line in open(raw):
    phase, _round, wl, ops, cpu = line.split()
    rows.setdefault(wl, {"off": [], "on": [], "cpu": []})
    rows[wl][phase].append(float(ops))
    if phase == "on":
        rows[wl]["cpu"].append(float(cpu))
print(f"# Agent overhead — {distro} ({kernel})\n")
print("| workload | agent off (ops/s) | agent on (ops/s) | overhead | agent CPU during the run |")
print("|---|---|---|---|---|")
for wl in ("open", "wopen", "exec", "connect", "udp", "dns", "tcpsend", "udprecv"):
    if wl not in rows:
        continue
    off, on = statistics.median(rows[wl]["off"]), statistics.median(rows[wl]["on"])
    cpu = statistics.median(rows[wl]["cpu"]) if rows[wl]["cpu"] else 0
    print(f"| {wl} | {off:,.0f} | {on:,.0f} | {(off - on) / off * 100:+.1f} % | {cpu:,.0f} ms |")
n = len(rows["open"]["off"])
print(f"\nMedians of {n} round{'s' if n != 1 else ''}; overhead = throughput lost with the agent running.")
PY
    cat "$out/overhead.md"
    log "overhead report: $out/overhead.md"
}

# The paths the agent, the watchdog and the scanner are built from, and the
# configuration install.sh puts beside them (cmd_perf records which of them
# differ from the branch point).
PERF_BUILD_INPUTS="agent agent-ebpf antitamper-bpf common ebpf-guard scan watchdog Cargo.toml Cargo.lock rust-toolchain.toml .cargo configs deploy/install.sh deploy/systemd"
cmd_perf() {
    # Lab PR 228 — the performance baseline (deploy/lab/perf/perf-run.sh,
    # docs/PERFORMANCE.md §2): the hooked operations with the agent off
    # (stopped through the trusted-installer window, pin root purged) and
    # on, the event → signed record latency, the loss counters under the
    # soak generator at a high rate, the agent's CPU and RSS, the cold start
    # to READY; raw samples and statistics in one JSON, compared with
    # `cargo xtask perf-compare BASE.json NEW.json`. The tree is the host
    # checkout's commit; with --fresh it is synced and installed first, so
    # the installed agent is that commit (without it the run says so).
    # Run it on an otherwise idle host: other guests' load is noise.
    vm_running || die "guest is not running"
    local fresh=0
    if [[ ${1:-} == --fresh ]]; then fresh=1; shift; fi
    if vssh 'test -f ~/soak/sample.pid && ! test -e ~/soak/stop' 2>/dev/null; then
        die "a soak is running on the guest: its load would be measured too (nn-lab.sh soak stop)"
    fi
    local commit dirty tree_src features=unknown lto=unknown base changed
    commit=$(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo unknown)
    dirty=$(git -C "$REPO" status --porcelain --untracked-files=no 2>/dev/null | wc -l | tr -d ' ')
    # What the measured binaries and their installed configuration are
    # built from, against the branch point on origin/main: no path listed
    # means the agent measured is that commit's, whatever else the tree
    # changes (lab tooling, documents).
    base=$(git -C "$REPO" merge-base HEAD origin/main 2>/dev/null || echo unknown)
    changed=$(git -C "$REPO" diff --name-only "$base" -- $PERF_BUILD_INPUTS 2>/dev/null | paste -sd, -)
    tree_src="host checkout, installed before this run (not checked)"
    if ((fresh)); then
        cmd_sync
        cmd_install
        tree_src="host checkout, synced and installed by this run"
        features=$LAB_AGENT_FEATURES lto=$LAB_LTO
    fi
    # Root runs them: root-owned copies outside the lab user's home (R009
    # kills a root exec from a user-writable path).
    vssh 'rm -rf ~/nn-perf && mkdir -p ~/nn-perf'
    vrsync -a "$REPO/deploy/lab/perf/perf-run.sh" "$REPO/deploy/lab/perf/perf_lib.py" \
        "$REPO/deploy/lab/perf/nn-perf-probe.c" "$REPO/deploy/lab/overhead/nn-bench.c" \
        "$REPO/deploy/lab/soak/generate.sh" "$REPO/deploy/lab/lib/lab-records.py" \
        "$REPO/deploy/lab/lib/our-lsm.sh" "$REPO/deploy/lab/lib/our-lsm-programs.txt" "$GUEST:nn-perf/"
    vssh 'sudo rm -rf /usr/local/libexec/nn-lab/perf && sudo install -d -m 0755 /usr/local/libexec/nn-lab/perf && sudo install -m 0644 ~/nn-perf/* /usr/local/libexec/nn-lab/perf/ && sudo chmod 0755 /usr/local/libexec/nn-lab/perf/perf-run.sh && rm -rf ~/nn-perf'
    local stamp gdir rc=0 args=""
    stamp=$(date -u +%Y%m%d-%H%M%S)
    gdir="/var/lib/nn-perf/$stamp"
    if (($#)); then args=$(printf ' %q' "$@"); fi
    mkdir -p "$LAB_DIR/reports"
    vssh "sudo env NN_PERF_TREE_COMMIT=$(printf %q "$commit") NN_PERF_TREE_DIRTY=$(printf %q "$dirty") \
NN_PERF_TREE_SOURCE=$(printf %q "$tree_src") NN_PERF_GUEST=$(printf %q "$GUEST_NAME") \
NN_PERF_BUILD_FEATURES=$(printf %q "$features") NN_PERF_BUILD_LTO=$(printf %q "$lto") \
NN_PERF_TREE_BASE=$(printf %q "$base") NN_PERF_TREE_BUILD_CHANGES=$(printf %q "${changed:-none}") \
/usr/local/libexec/nn-lab/perf/perf-run.sh --out $gdir$args" || rc=$?
    local json="$LAB_DIR/reports/perf-$stamp.json" md="$LAB_DIR/reports/perf-$stamp.md"
    if ! vssh "sudo cat $gdir/perf.json" > "$json" 2>/dev/null || [[ ! -s $json ]]; then
        rm -f "$json"
        die "no perf.json on the guest ($gdir, perf-run.sh exit $rc)"
    fi
    vssh "sudo cat $gdir/perf.md" > "$md" 2>/dev/null || true
    cat "$md"
    log "perf report: $md; raw samples and statistics: $json (perf-run.sh exit $rc)"
    log "gate: cargo xtask perf-compare BASE.json $json"
    return "$rc"
}

cmd_pkgmgr_check() {
    # Review 49 — the package manager must survive the agent. Installs and
    # removes a probe package carrying every persistence shape the FIM rules
    # watch (deploy/lab/pkgmgr/mk-probe-{deb,rpm}.sh), then reinstalls a
    # real package that ships a systemd unit. Pass = every transaction exits
    # 0, the package database is consistent, and no destructive verdict was
    # issued while it ran (the writes must show up as Low log-only ones).
    vm_running || die "guest is not running"
    # A gate (or an earlier check) can leave the units stopped: start them,
    # as the other checks do; an agent that does not start is not installed.
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent && sleep 4; }; sudo systemctl is-active --quiet northnarrow-watchdog || sudo systemctl start northnarrow-watchdog; systemctl is-active --quiet northnarrow-agent' \
        || die "agent not running on the guest (nn-lab.sh install)"
    vssh 'bash -s' <<'REMOTE'
set -u
fail=0
# External audit LAB-008: the probe package is built in a fresh directory
# of the lab user's, then installed as root: at a fixed /tmp path another
# user could have created the directory and swapped the package.
pd=$(mktemp -d) || exit 1
trap 'rm -rf "$pd"' EXIT
log=/tmp/nn-pkgmgr-check.log; : > "$log"
since=$(date -u +%FT%T)
step() { local what=$1; shift; if "$@" >>"$log" 2>&1; then echo "ok    $what"; else echo "FAIL  $what (rc=$?, see $log)"; fail=1; fi; }
if command -v dpkg >/dev/null 2>&1; then
    deb=$(~/northnarrow/deploy/lab/pkgmgr/mk-probe-deb.sh "$pd") || exit 1
    step "dpkg -i probe package"          sudo dpkg -i "$deb"
    step "dpkg --purge probe package"     sudo dpkg --purge nn-pkgprobe
    step "apt-get install --reinstall rsync (ships rsync.service)" \
        sudo env DEBIAN_FRONTEND=noninteractive apt-get install --reinstall -y rsync
    if [ -n "$(sudo dpkg --audit 2>&1)" ]; then echo "FAIL  dpkg --audit reports broken packages"; fail=1; else echo "ok    dpkg --audit clean"; fi
else
    command -v rpmbuild >/dev/null 2>&1 || step "dnf install rpm-build" sudo dnf install -y rpm-build
    rpm=$(~/northnarrow/deploy/lab/pkgmgr/mk-probe-rpm.sh "$pd") || exit 1
    step "dnf install probe package"      sudo dnf install -y "$rpm"
    step "dnf remove probe package"       sudo dnf remove -y nn-pkgprobe
    step "dnf reinstall cronie (ships crond.service)" sudo dnf reinstall -y cronie
    if sudo rpm -q nn-pkgprobe >/dev/null 2>&1; then echo "FAIL  probe package still installed"; fail=1; else echo "ok    probe package removed"; fi
fi
sleep 5
det=/var/lib/northnarrow/detections/detections.jsonl
window=$(sudo awk -v t="$since" 'index($0, "\"ts\":\"") { s = substr($0, index($0, "\"ts\":\"") + 6, 19); if (s >= t) print }' "$det")
killers=$(printf '%s\n' "$window" | grep -E '"response":"(Kill|Quarantine|Block|Full|Throttle)' || true)
if [ -n "$killers" ]; then
    echo "FAIL  destructive verdicts during the transactions:"
    printf '%s\n' "$killers" | grep -o '"rule_id":"[^"]*"\|"comm":"[^"]*"\|"response":"[^"]*"' | paste - - - | sort | uniq -c
    fail=1
else
    echo "ok    no destructive verdict"
fi
printf '%s\n' "$window" | grep '"severity":"Low"' | grep -o '"rule_id":"NN-L-FIM-[^"]*"' | sort | uniq -c | sed 's/^/      recorded: /'
[ "$fail" = 0 ] && echo "pkgmgr-check: PASS" || echo "pkgmgr-check: FAIL"
exit $fail
REMOTE
}

cmd_pkg_check() {
    # Tappa 10.8 — .deb/.rpm lifecycle in the guest's native format
    # (deploy/lab/pkg/pkg-check.sh): migration from the install.sh layout,
    # upgrade, upgrade refused without the trusted-installer key, remove,
    # purge, fresh install with a "package" install manifest. The packages
    # are built on the guest from the synced tree; the lab's install.sh
    # layout is put back at the end.
    vm_running || die "guest is not running"
    cmd_build | tail -3
    local rc=0
    vssh 'cd ~/northnarrow && bash deploy/lab/pkg/pkg-check.sh' || rc=$?
    log "restoring the lab layout (nn-lab.sh install)"
    cmd_install >/dev/null 2>&1 || { log "restore failed — run nn-lab.sh install"; rc=1; }
    return "$rc"
}

# >>> rpm-release-check
# Lot 1.10 (#604): the release .rpm on an RPM guest (alma9). FROM holds a
# released package with its signed checksums and key (`gh release download
# v<ver> -p '*.rpm' -p 'RPM-GPG-KEY-northnarrow.asc' -p 'SHA256SUMS*'`), NEW
# the build under test (`gh run download <release run> -D NEW`: its .rpm and
# SHA256SUMS). On the host, before anything reaches the guest: FROM's key is
# deploy/release/RPM-GPG-KEY-northnarrow.asc byte for byte, its SHA256SUMS
# carries a good signature by install.sh's release key, and each .rpm is the
# one its SHA256SUMS lists. On the guest (deploy/lab/pkg/release-rpm-check.sh):
# the key's fingerprint, rpm -K of both packages (an altered copy refused by
# dnf), FROM installed with dnf's signature check and enabled as an operator
# does, NEW over it in place (refused without NN_GRANT_KEY), a cold boot,
# then rpm -e (refused without the key) and uninstall.sh --package --purge,
# and nothing of NorthNarrow's left against the inventory taken first. The
# lab's install.sh layout is purged first and put back at the end.
lab_one_file() {   # <dir> <glob> <what>: the one file of <dir> matching <glob>
    local f n
    n=$(find "$1" -maxdepth 2 -type f -name "$2" | wc -l)
    ((n == 1)) || die "$1: $n files $2 (expected one: $3)"
    f=$(find "$1" -maxdepth 2 -type f -name "$2")
    printf '%s\n' "$f"
}
lab_rpm_sums_ok() {   # <sums> <file>: <file>'s name is listed once in <sums>, with its sha256
    local want got
    want=$(awk -v n="$(basename "$2")" '$2 == n || $2 == "*" n {print $1}' "$1")
    [[ $(grep -c . <<<"$want") == 1 && $want =~ ^[0-9a-f]{64}$ ]] || return 1
    got=$(sha256sum "$2" | cut -d' ' -f1)
    [[ $got == "$want" ]]
}
cmd_rpm_release_check() {
    local from=${1:-} new=${2:-}
    [[ -d $from && -d $new ]] || die "usage: nn-lab.sh rpm-release-check FROM NEW (FROM: a release's .rpm, RPM-GPG-KEY-northnarrow.asc, SHA256SUMS, SHA256SUMS.asc; NEW: the build's .rpm and SHA256SUMS)"
    local frpm fkey fsums fsig nrpm nsums fpr g
    frpm=$(lab_one_file "$from" 'northnarrow-*.x86_64.rpm' "the released .rpm") || exit 1
    fkey=$(lab_one_file "$from" RPM-GPG-KEY-northnarrow.asc "the release's key") || exit 1
    fsums=$(lab_one_file "$from" SHA256SUMS "the release's checksums") || exit 1
    fsig=$(lab_one_file "$from" SHA256SUMS.asc "their signature") || exit 1
    nrpm=$(lab_one_file "$new" 'northnarrow-*.x86_64.rpm' "the build's .rpm") || exit 1
    nsums=$(lab_one_file "$new" SHA256SUMS "the build's checksums") || exit 1
    cmp -s "$fkey" "$REPO/deploy/release/RPM-GPG-KEY-northnarrow.asc" \
        || die "$fkey is not deploy/release/RPM-GPG-KEY-northnarrow.asc: refused"
    fpr=$(sed -n 's/^RELEASE_KEY_FPR=\([0-9A-F]\{40\}\)$/\1/p' "$REPO/deploy/install.sh")
    [[ -n $fpr ]] || die "no RELEASE_KEY_FPR in deploy/install.sh"
    command -v gpg >/dev/null 2>&1 || die "gpg not on the host (sudo apt install gnupg)"
    g=$(mktemp -d)
    gpg --homedir "$g" --batch -q --import "$fkey" 2>/dev/null
    if ! gpg --homedir "$g" --batch --status-fd 1 --verify "$fsig" "$fsums" 2>/dev/null | grep -q "^\[GNUPG:\] VALIDSIG $fpr "; then
        rm -rf "$g"; die "$fsums: no good signature by the release key $fpr: refused"
    fi
    rm -rf "$g"
    lab_rpm_sums_ok "$fsums" "$frpm" || die "$frpm is not the one $fsums lists: refused"
    lab_rpm_sums_ok "$nsums" "$nrpm" || die "$nrpm is not the one $nsums lists: refused"
    log "host: the key is the repository's, SHA256SUMS signed by $fpr, both packages as listed"
    vm_running || die "guest is not running"
    vssh 'command -v rpm >/dev/null && command -v dnf >/dev/null' </dev/null || die "rpm-release-check needs an RPM guest (NN_LAB_DISTRO=alma9)"
    local d rc=0
    d=$(vssh 'mktemp -d' </dev/null) || die "mktemp on the guest"
    vrsync -a --copy-links "$frpm" "$GUEST:$d/from.rpm"
    vrsync -a --copy-links "$nrpm" "$GUEST:$d/new.rpm"
    vrsync -a --copy-links "$fkey" "$GUEST:$d/RPM-GPG-KEY-northnarrow.asc"
    log "the lab's install.sh layout purged first"
    vssh "cd ~/northnarrow && if systemctl is-active -q northnarrow-agent || test -e /etc/northnarrow; then script -qec 'sudo ./deploy/uninstall.sh --purge --yes --grant-key /root/northnarrow-admin.key' /dev/null </dev/null | tail -1; fi" </dev/null || true
    vssh "bash ~/northnarrow/deploy/lab/pkg/release-rpm-check.sh install $(printf %q "$d")" </dev/null || rc=1
    log "rpm-release-check: cold boot (down, up)"
    cmd_down
    cmd_up >/dev/null
    vssh "bash ~/northnarrow/deploy/lab/pkg/release-rpm-check.sh boot $(printf %q "$d")" </dev/null || rc=1
    vssh "bash ~/northnarrow/deploy/lab/pkg/release-rpm-check.sh remove $(printf %q "$d")" </dev/null || rc=1
    vssh "sudo rm -rf $(printf %q "$d")" </dev/null || true
    log "restoring the lab layout (nn-lab.sh install)"
    cmd_install >/dev/null 2>&1 || { log "restore failed — run nn-lab.sh install"; rc=1; }
    return "$rc"
}
# <<< rpm-release-check

cmd_release_check() {
    # Tappa 10.8 demo — the SAME release tarball, built and attested by CI,
    # installed and verified on this guest (deploy/lab/release/release-check.sh):
    # SHA256SUMS, the binaries run on this glibc, install.sh's own tree and
    # tarball verification (provenance "checksums"), boot integrity, hooks,
    # telemetry probe, one detection end to end. DIR holds the tarball and
    # SHA256SUMS, e.g. `gh run download <release run id> -D DIR`. The lab's
    # source install is put back at the end.
    vm_running || die "guest is not running"
    local dir=${1:?usage: nn-lab.sh release-check DIR (release tarball + SHA256SUMS)}
    local tgz
    tgz=$(find "$dir" -name 'northnarrow-*-x86_64-linux.tar.gz' | head -1)
    local sums
    sums=$(find "$dir" -name SHA256SUMS | head -1)
    [[ -n "$tgz" && -n "$sums" ]] || die "no release tarball + SHA256SUMS under $dir"
    # External audit LAB-008: the tarball is extracted and installed as root
    # from here; a /tmp/nn-release another user created first is refused
    # (mkdir without -p), not reused.
    vssh 'rm -rf /tmp/nn-release && mkdir -m 0700 /tmp/nn-release'
    vrsync -a "$tgz" "$sums" "$GUEST:/tmp/nn-release/"
    # lab PR 206: release-check reads the agent's own lines through it
    vrsync -a "$REPO/deploy/lab/lib/lab-records.py" "$GUEST:/tmp/nn-release/lab-records.py"
    vrsync -a "$REPO/deploy/lab/release/release-check.sh" "$GUEST:/tmp/nn-release-check.sh"
    lab_purge_pins >/dev/null
    local rc=0
    vssh 'bash /tmp/nn-release-check.sh' || rc=$?
    log "restoring the lab's source install (nn-lab.sh install)"
    cmd_install >/dev/null 2>&1 || { log "restore failed — run nn-lab.sh install"; rc=1; }
    return "$rc"
}

# >>> verifier-check-teardown
# Lot 332 (the review of #551, F2): what `verifier-check` arms in the guest
# — its tracing instance and its kprobe event on check_max_stack_depth
# (crates/nn-linux/src/verifier_check.rs, `InsnProbe`) — removed whatever
# became of the run. The agent removes them itself, but not when it dies
# on a panic (release builds abort) or a signal (the step's timeout, a lost
# ssh session): then the event stayed enabled in the instance, and the
# install and the suites ran with it. Run as root in the guest before and
# after every run. POSIX sh on one line, each step tolerating what is
# already gone, `kprobe_events` only appended to (never truncated: that
# would remove every kprobe event of the system); $@: tracefs mount points.
VC_TEARDOWN='for t in "$@"; do [ -e "$t/kprobe_events" ] || continue; i="$t/instances/nn_verifier_check"; e="$i/events/nn_verifier_check/insn_processed/enable"; if [ -e "$e" ]; then echo 0 > "$e"; fi; if [ -d "$i" ]; then rmdir "$i"; fi; if grep -q "^p:nn_verifier_check/insn_processed " "$t/kprobe_events"; then echo "-:nn_verifier_check/insn_processed" >> "$t/kprobe_events"; fi; done 2>/dev/null; exit 0'
VC_TRACEFS='/sys/kernel/tracing /sys/kernel/debug/tracing'
# <<< verifier-check-teardown

cmd_verifier_check() {
    # Every program of the eBPF object through this guest's verifier, with
    # the agent's own loader setup (northnarrow-agent --verifier-check, from
    # the lab build: run `build` first). Nothing is attached. A running agent
    # is stopped first (its bpf() observer would score the loads; its pin
    # root purged, as for sensor-feasibility) and started again afterwards.
    # `synced` checks the object `sync` copied (agent-ebpf/target/…) instead
    # of the embedded one: an eBPF change without rebuilding the agent.
    # Report and the refused programs' full verifier logs: $LAB_DIR/reports.
    # Lot 332: the run also fails when a program the agent needs processed
    # more than 900,000 instructions (its verifier headroom; the kprobe gives
    # 5.15's count) — NN_VERIFIER_CHECK_BUDGET lowers that budget, never
    # raises it.
    vm_running || die "guest is not running"
    local stamp out logs remote was_active=0 rc=0 obj_env=""
    stamp=$(date -u +%Y%m%d-%H%M%S)
    out="$LAB_DIR/reports/verifier-check-$DISTRO-$stamp.md"
    logs="$LAB_DIR/reports/verifier-check-$DISTRO-$stamp.logs"
    mkdir -p "$LAB_DIR/reports"
    case "${1:-}" in
        "") ;;
        synced) obj_env='NN_VERIFIER_CHECK_OBJECT=$HOME/northnarrow/agent-ebpf/target/bpfel-unknown-none/release/northnarrow-agent-ebpf ' ;;
        *) die "verifier-check: unknown argument ${1} (expected: synced)" ;;
    esac
    # Lot 1.10: `synced` loads the object the last `sync` sent, and the run
    # checks that it is: the sha256 NN_LAB_EBPF_SHA256 names (the CI run's),
    # else the one that sync recorded. The guest's copy is checked before
    # anything is stopped, the report's own `object: … sha256` line after.
    local want_sha=""
    if [[ -n $obj_env ]]; then
        want_sha=${NN_LAB_EBPF_SHA256:-$(cut -d' ' -f1 "$LAB_EBPF_SYNCED" 2>/dev/null || true)}
        [[ -n $want_sha ]] || die "verifier-check synced: no sha256 to check the guest's object against (no NN_LAB_EBPF_SHA256 and no record of a sync in $LAB_EBPF_SYNCED: run sync first)"
        [[ $want_sha =~ ^[0-9a-f]{64}$ ]] || die "NN_LAB_EBPF_SHA256 is not a sha256 (64 lowercase hex digits): $want_sha"
        local there
        there=$(vssh "sha256sum ~/northnarrow/$LAB_EBPF_REL/northnarrow-agent-ebpf" </dev/null | cut -d' ' -f1) || true
        [[ $there == "$want_sha" ]] || die "verifier-check synced refused: the guest's object has sha256 ${there:-unknown}, not $want_sha (sync again); nothing loaded"
        log "verifier-check synced: the guest's object is sha256 $want_sha"
    fi
    local only=${NN_VERIFIER_CHECK_ONLY:-} budget=${NN_VERIFIER_CHECK_BUDGET:-}
    if vssh 'systemctl is-active --quiet northnarrow-agent'; then
        was_active=1
        lab_purge_pins >/dev/null
    fi
    # the review of #551 (F2): a leftover of a run that died is removed
    # first; this run's in the same ssh session as soon as the agent
    # returns, however it ended, then again from here (the session itself
    # may have been lost)
    local teardown
    teardown="sudo sh -c $(printf %q "$VC_TEARDOWN") sh $VC_TRACEFS"
    vssh "$teardown" </dev/null >/dev/null 2>&1 || true
    vssh "sudo ${obj_env}${only:+NN_VERIFIER_CHECK_ONLY=$(printf %q "$only") }${budget:+NN_VERIFIER_CHECK_BUDGET=$(printf %q "$budget") }\$HOME/northnarrow/target/release/northnarrow-agent --verifier-check; vc_rc=\$?; $teardown </dev/null >/dev/null 2>&1; exit \$vc_rc" | tee "$out" || rc=$?
    vssh "$teardown" </dev/null >/dev/null 2>&1 \
        || log "verifier-check: the guest's tracing instance was not checked after the run (ssh)"
    remote=$(sed -n 's|^verifier logs: \(/var/tmp/nn-verifier-check\.[A-Za-z0-9]*\)$|\1|p' "$out" | tail -1)
    if [[ -n $remote ]]; then
        mkdir -p "$logs"
        vssh "sudo tar -C $(printf %q "$remote") -cf - . && sudo rm -rf $(printf %q "$remote")" | tar -xf - -C "$logs" \
            && log "verifier logs: $logs"
    fi
    if [[ $was_active == 1 ]]; then
        vssh 'sudo systemctl start northnarrow-agent && sleep 3 && sudo systemctl start northnarrow-watchdog' \
            || { log "agent restart failed — run nn-lab.sh install"; rc=1; }
    fi
    if [[ -n $want_sha ]]; then
        local loaded
        loaded=$(sed -n 's/^object: .*, sha256 \([0-9a-f]\{64\}\), .*/\1/p' "$out" | head -1)
        if [[ $loaded == "$want_sha" ]]; then
            log "verifier-check synced: the report's object is sha256 $want_sha (as expected)"
        else
            log "ERROR: verifier-check synced: the report names object sha256 ${loaded:-none}, not $want_sha"
            rc=1
        fi
    fi
    log "verifier-check report: $out"
    return "$rc"
}

cmd_sensor_feasibility() {
    # Tappa 10.9 step 0 — load the throw-away probes of
    # agent-ebpf/src/sensor_probe.rs on this guest's kernel and exercise them
    # (northnarrow-agent --sensor-feasibility, from the lab build: run
    # `build` first). The installed agent is stopped and its pin root purged
    # first, then started again; the report lands under $LAB_DIR/reports.
    # BASE (a directory in the guest) runs the file checks on another
    # filesystem: the fixtures go in a fresh BASE/nn-feasibility.XXXXXX.
    vm_running || die "guest is not running"
    local base=${1:-}
    local out
    out="$LAB_DIR/reports/sensor-feasibility-$DISTRO-$(date -u +%Y%m%d-%H%M%S).md"
    mkdir -p "$LAB_DIR/reports"
    lab_purge_pins >/dev/null
    local rc=0
    # NN_FEASIBILITY_BENCH=<opens> (host env) adds the cost-per-open table.
    local bench=${NN_FEASIBILITY_BENCH:-}
    vssh "sudo ${base:+NN_FEASIBILITY_BASE=$(printf %q "$base") }${bench:+NN_FEASIBILITY_BENCH=$(printf %q "$bench") }\$HOME/northnarrow/target/release/northnarrow-agent --sensor-feasibility" | tee "$out" || rc=$?
    vssh 'sudo systemctl start northnarrow-agent && sleep 3 && sudo systemctl start northnarrow-watchdog' \
        || { log "agent restart failed — run nn-lab.sh install"; rc=1; }
    log "sensor-feasibility report: $out"
    return "$rc"
}

cmd_open_sensor_check() {
    # Tappa 10.9 step 1 (deploy/lab/open-sensor/open-sensor-check.sh): the
    # sensor is armed and the old tracepoint retired, credential stores in
    # a user's home are detected (also through io_uring), a mass write is
    # one kernel-counted event, a cron write raises PersistenceMechanism,
    # and the telemetry probe never goes silent. Needs a sync + install.
    vm_running || die "guest is not running"
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; cd ~/northnarrow && bash deploy/lab/open-sensor/open-sensor-check.sh'
}

cmd_exec_sensor_check() {
    # Tappa 10.9 step 2 (deploy/lab/exec-sensor/exec-sensor-check.sh): the
    # exec sensor is armed, and R001/R004 kill what the kernel executed
    # whatever string the caller passed: a relative path, a symlink, dot
    # segments, a script, a memfd behind a symlink. Needs a sync + install.
    vm_running || die "guest is not running"
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; cd ~/northnarrow && bash deploy/lab/exec-sensor/exec-sensor-check.sh'
}

cmd_execq_check() {
    # Lab PR 223 (deploy/lab/execq/execq-check.sh, EXPERIMENTAL): the exec
    # quarantine on, a lab-only signed block list; a new binary held and
    # resumed, a block-listed one killed before its first instruction and
    # quarantined, a UPX-packed one flagged, package binaries never held,
    # the latency, the scanner stopped and killed. Needs a sync + install.
    vm_running || die "guest is not running"
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; cd ~/northnarrow && bash deploy/lab/execq/execq-check.sh'
}

cmd_ransom_check() {
    # Lab PR 225 (deploy/lab/malsim/ransom-check.sh): MS-23 — the benign
    # simulator (deploy/lab/malsim/ransom-sim.py, /srv/nn-malsim only) draws
    # NN-L-IMP-001, its kill held behind the per-rule response policy (off
    # by default), and the posture reaches ENGAGED; tar, rsync, git
    # checkout and an apt install draw no NN-L-IMP-001. MS-25 — stopping,
    # switching off, signalling or reconfiguring auditd and ufw leaves the
    # NN-L-EVA records (auditd must be installed in the guest). Needs a sync
    # + install.
    vm_running || die "guest is not running"
    local args
    args=$(printf '%q ' "$@")
    vssh "sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; cd ~/northnarrow && bash deploy/lab/malsim/ransom-check.sh $args"
}

cmd_corpus() {
    # Lot 283a (deploy/lab/corpus/, docs/validation/BENIGN_CORPUS.md): one
    # benign workload on the installed agent in its default mode — a
    # developer's workstation, a CI runner, a container host, a database
    # server — run as the lab user, everything it installed or wrote
    # removed; the report lists every kill, verdict and COMBAT entry of the
    # signed chains by step. Needs a sync + install.
    vm_running || die "guest is not running"
    local script
    case "${1:-}" in
        dev) script=dev-workstation.sh ;;
        ci) script=ci-runner.sh ;;
        containers) script=container-host.sh ;;
        db) script=db-server.sh ;;
        *) die "corpus: dev | ci | containers | db" ;;
    esac
    vssh "sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; cd ~/northnarrow && bash deploy/lab/corpus/$script"
}

cmd_malsim_exec_check() {
    # Lab PR 226 (deploy/lab/malsim/exec-check.sh, EXPERIMENTAL): the exec
    # policy off, then enforce, audit and the desktop profile (unit drop-ins
    # in a signed trusted-installer window); benign simulations MS-01
    # (/dev/shm), MS-02 (memfd), MS-03 (deleted file), MS-32 (LD_PRELOAD from
    # /tmp) from a service context, and the negatives. Needs a sync + install.
    vm_running || die "guest is not running"
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; cd ~/northnarrow && bash deploy/lab/malsim/exec-check.sh'
}

cmd_policy_check() {
    # Lab PR 236 (deploy/lab/malsim/policy-check.sh): the signed per-rule
    # response policy on MS-23 — built in, NN-L-IMP-001's kill held; `nn-admin
    # policy set` of `enforce NN-L-IMP-001`, applied at once and at the next
    # boot, kills the simulator's tree; a policy exempting by name refused;
    # a policy of comments only puts the built-in defaults back. Needs a sync
    # + install.
    vm_running || die "guest is not running"
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; cd ~/northnarrow && bash deploy/lab/malsim/policy-check.sh'
}

cmd_test_one() {
    # Lot 277 (the review of #494, D5): one privileged test target of the
    # agent (`nn-lab.sh test-one cgroup_join_privileged_e2e`), on a purged
    # pin root as test-ignored runs it: the tracker's behaviour test, and
    # its mutations, without the whole suite.
    # Lot M11: an optional name filter (libtest's), to repeat one test of
    # the target without the others (`test-one cgroup_join_privileged_e2e
    # the_child_of_a_tainted_process_is_not_exempt`); a filter that is not
    # a plain test name is refused rather than passed to the guest's shell.
    vm_running || die "guest is not running"
    local t=${1:?test target} filter=${2:-}
    [[ $t =~ ^[A-Za-z0-9_]+$ ]] || die "test-one: '$t' is not a test target's name"
    [[ -z $filter || $filter =~ ^[A-Za-z0-9_:]+$ ]] || die "test-one: '$filter' is not a test name filter"
    lab_purge_pins >/dev/null
    lab_ignored_run 1/1 "$t${filter:+ $filter}" "sudo -E env \"PATH=\$PATH\" cargo test --release $LAB_CARGO_LOCKED -p northnarrow-agent --features test-privileged,debug-trigger --test $t -- --ignored --test-threads=1${filter:+ $filter}"
}

cmd_exempt_check() {
    # Lot 277 (deploy/lab/malsim/exempt-check.sh): the per-rule policy's
    # exemption by unit on MS-23 — exempt when systemd starts it as the
    # unit, not when a root shell writes its pid into the unit's
    # cgroup.procs (or forks it and exits): killed under `enforce
    # NN-L-IMP-001`, the move a signed NN-L-AT-001 `cgroup_join`. Needs a
    # sync + install.
    vm_running || die "guest is not running"
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; cd ~/northnarrow && bash deploy/lab/malsim/exempt-check.sh'
}

cmd_inject_check() {
    # Lot 281 (deploy/lab/malsim/inject-check.sh): an exemption by unit on
    # MS-23 run by the unit's own main process — kept after a read-only
    # peek, revoked by a debugger's attach (the action killed under
    # `enforce NN-L-IMP-001`, the injection a signed NN-L-AT-001
    # `exempt_injection`); the tracker's maps frozen. Needs a sync + install.
    vm_running || die "guest is not running"
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; cd ~/northnarrow && bash deploy/lab/malsim/inject-check.sh'
}

cmd_tracker_gap_check() {
    # Lot 281 (deploy/lab/malsim/tracker-gap-check.sh, #494's N2): an
    # upgrade timed from the old agent down to the new tracker armed, an
    # attach in its gap tainted by the tracker's pinned programs.
    # Needs a sync + install.
    vm_running || die "guest is not running"
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; cd ~/northnarrow && bash deploy/lab/malsim/tracker-gap-check.sh'
}

cmd_tracker_persist_check() {
    # Lot 277 (the re-review of #494, R2/D6; deploy/lab/malsim/
    # tracker-persist-check.sh): the tracker's marks outlive a stop of the
    # agent and an install.sh --upgrade (the same build), and its pins
    # refuse root. Needs a sync + install.
    vm_running || die "guest is not running"
    vssh 'cd ~/northnarrow && bash deploy/lab/malsim/tracker-persist-check.sh'
}

cmd_fork_cost() {
    # Lot 277 (the re-review of #494, lab point 4; deploy/lab/malsim/
    # fork-cost.sh): the tracker's cost a fork and an exit — per call from
    # the BPF statistics, and wall clock with its links attached and
    # detached. Needs a sync + install.
    vm_running || die "guest is not running"
    vssh "cd ~/northnarrow && N=${N:-20000} ROUNDS=${ROUNDS:-5} bash deploy/lab/malsim/fork-cost.sh"
}

cmd_sysctl_check() {
    # Lot 280a (deploy/lab/malsim/sysctl-check.sh): the guarded sysctls
    # judged on the kernel's copy of the write — the cgroup/sysctl judge on
    # the root cgroup, the flipped-buffer race refused, octal and hex below a
    # floor refused, tuned's realtime opt-out honoured signed only, a child
    # cgroup's program unable to get around it, the cost a write. Needs a
    # sync + install.
    vm_running || die "guest is not running"
    vssh "cd ~/northnarrow && N=${N:-2000} bash deploy/lab/malsim/sysctl-check.sh"
}

cmd_switches_check() {
    # Lot 280b (deploy/lab/malsim/switches-check.sh): the switches that
    # blind the sensors — kernel.ftrace_enabled=0 inside a window (the
    # tracker's marks lost, its epoch reset when ftrace runs again), the
    # kprobes' debugfs switch and debug.kprobes-optimization, the lockdown
    # file, a taint that appears while the agent runs, a cgroup/sysctl
    # program on the root cgroup. Taints and lockdown last until the guest's
    # next boot. Needs a sync + install.
    vm_running || die "guest is not running"
    vssh "cd ~/northnarrow && SWITCHES_CONFIDENTIALITY=${SWITCHES_CONFIDENTIALITY:-0} bash deploy/lab/malsim/switches-check.sh"
}

cmd_foreign_bpf_check() {
    # Lot 290 (deploy/lab/malsim/foreign-bpf-check.sh): foreign BPF — the
    # program types refused outside a window and the signed per-loader
    # opt-out, the agent's maps and programs off limits, the frozen
    # configuration maps, the cross-view. Needs a sync + install.
    vm_running || die "guest is not running"
    vssh "cd ~/northnarrow && FOREIGN_BPF_ONLY='${FOREIGN_BPF_ONLY:-}' bash deploy/lab/malsim/foreign-bpf-check.sh"
}

cmd_host_deny_check() {
    # Lot 341 (deploy/lab/malsim/host-deny-check.sh): the host's integrity
    # and the agent's self-protection under every profile — a foreign
    # tracing load refused unless the signed policy names its loader; the
    # agent's own BPF objects, the ftrace and kprobes switches, a signal to
    # the agent and a v1 freezer move refused. Needs an install whose BPF
    # guard enforces (NN_BPF_DEFENSE_ENFORCE=1).
    vm_running || die "guest is not running"
    vssh "cd ~/northnarrow && bash deploy/lab/malsim/host-deny-check.sh"
}

cmd_bpf_content_check() {
    # Lot 345 (deploy/lab/malsim/bpf-content-check.sh): what a loader the
    # signed per-loader opt-out names still cannot load — a program calling
    # bpf_send_signal(_thread), bpf_override_return or bpf_probe_write_user,
    # an fmod_ret — while bpftrace, BCC and a plain tracing program still
    # load. Needs an install with --allow-bpf-tools (NN_LAB_PROFILE=alpha
    # NN_LAB_INSTALL_EXTRA=--allow-bpf-tools nn-lab.sh install).
    vm_running || die "guest is not running"
    vssh "cd ~/northnarrow && bash deploy/lab/malsim/bpf-content-check.sh"
}

cmd_cpu_confine_check() {
    # Lot 349 (deploy/lab/malsim/cpu-confine-check.sh): the agent's own
    # CPUs — a sibling cgroup in cpuset.cpus.partition=root confining it to
    # CPU 0 is signed (NN-L-AT-001 cpu_confined, High) and shown in
    # `nn-admin status` while it holds; the cpuset controller enabled above
    # it, a CPU taken offline and back, systemd's AllowedCPUs= on its slice
    # (in a signed window) record nothing. Needs a sync + install.
    vm_running || die "guest is not running"
    vssh "cd ~/northnarrow && bash deploy/lab/malsim/cpu-confine-check.sh"
}

cmd_own_pins_check() {
    # Lot 301 (deploy/lab/malsim/own-pins-check.sh): every BPF object the
    # agent pins is its own to the BPF guard — no link of the agent's given
    # to root by id, the tracker's links' handle and detach refused and
    # signed, the tracker still marking. Needs a sync + install.
    vm_running || die "guest is not running"
    vssh "cd ~/northnarrow && KEEP_ENFORCE='${KEEP_ENFORCE:-}' bash deploy/lab/malsim/own-pins-check.sh"
}

cmd_selftest_check() {
    # Lot 280c (deploy/lab/contract/selftest-check.sh): the sensor
    # self-test — every source's word in the manifest, ROUNDS rounds with
    # every sensor seen, the probe child's events taken before every judge
    # and every signed log, one ring's events dropped (debug-trigger build:
    # /run/northnarrow/debug-ring-drop) for the signed degradation, the
    # alert and the return; the round's cost. Needs a sync + install.
    vm_running || die "guest is not running"
    vssh "cd ~/northnarrow && ROUNDS=${ROUNDS:-10} BLIND=${BLIND:-bpf_syscall} bash deploy/lab/contract/selftest-check.sh"
}

cmd_deny_selftest_check() {
    # Lot 302 (deploy/lab/contract/deny-selftest-check.sh): the deny
    # self-test — one attempt per deny hook each round on the self-test's own
    # targets, refused and reported; never judged, never held back by the
    # denials' budgets (spent on purpose before two rounds, debug-trigger);
    # a hook detached on purpose signed, then alerted; the pinned bpf()
    # guard refusing a handle on the tracker's links through a restart gap.
    # Needs a sync + install (a debug-trigger build).
    vm_running || die "guest is not running"
    vssh "cd ~/northnarrow && ROUNDS=${ROUNDS:-10} DETACH=${DETACH:-inode_mknod} SKIP_DETACH=${SKIP_DETACH:-0} SKIP_GAP=${SKIP_GAP:-0} KEEP_ENFORCE='${KEEP_ENFORCE:-}' bash deploy/lab/contract/deny-selftest-check.sh"
}

cmd_dns_sensor_check() {
    # Tappa 10.9 step 3 (deploy/lab/dns-sensor/dns-sensor-check.sh): the DNS
    # sensor reads the kernel's copy of the query. NET-004 kills a sender
    # over IPv4 and IPv6, with the payload in a page not faulted in yet or a
    # zero byte inside a label, and records a query sent in pieces. Needs a
    # sync + install.
    vm_running || die "guest is not running"
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; cd ~/northnarrow && bash deploy/lab/dns-sensor/dns-sensor-check.sh'
}

cmd_net_check() {
    # Lab PR 224 (deploy/lab/malsim/net-check.sh): benign loopback
    # simulations of a long-lived C2 session, a beacon, a staged binary on
    # TCP/53, reverse shells and an outbound scan / brute force; the verdicts
    # are read from the signed detections log. Needs a sync + install.
    vm_running || die "guest is not running"
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; cd ~/northnarrow && bash deploy/lab/malsim/net-check.sh'
}

cmd_fim_reuse_check() {
    # Review 57 (deploy/lab/fim/inode-reuse-check.sh): a file dropped in a
    # watched directory and deleted gives its inode number back; a write to
    # the unrelated file that reuses it must not reach the FIM rules.
    vm_running || die "guest is not running"
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; cd ~/northnarrow && bash deploy/lab/fim/inode-reuse-check.sh'
}

cmd_btrfs_check() {
    # Review 55 regression check (deploy/lab/btrfs/btrfs-check.sh): a watched
    # credential file on a btrfs subvolume (loop filesystem bind-mounted on
    # /root/.aws) must draw NN-L-FIM-011 when read. N/A (exit 0) on kernels
    # without btrfs, NOT RUN (exit 2) when the module does not load (it is
    # loaded with the agent stopped: R011 kills module tooling). The guest is
    # put back as it was.
    vm_running || die "guest is not running"
    vrsync -a "$REPO/deploy/lab/btrfs/btrfs-check.sh" "$GUEST:/tmp/nn-btrfs-check.sh"
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; sudo systemctl is-active --quiet northnarrow-watchdog || sudo systemctl start northnarrow-watchdog; bash /tmp/nn-btrfs-check.sh'
}

cmd_overlay_check() {
    # External audit EBPF-016 (NN-AUD-267, lab PR 189;
    # deploy/lab/overlay/overlay-check.sh): a watched credential file on an
    # overlay mount (bind-mounted on /root/.aws) must draw NN-L-FIM-011 when
    # read, or the boot must carry the signed `inode_identity_unverified`
    # record naming it. Silence fails. The guest is put back as it was.
    vm_running || die "guest is not running"
    vrsync -a "$REPO/deploy/lab/overlay/overlay-check.sh" "$GUEST:/tmp/nn-overlay-check.sh"
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; sudo systemctl is-active --quiet northnarrow-watchdog || sudo systemctl start northnarrow-watchdog; bash /tmp/nn-overlay-check.sh'
}

cmd_tamper_check() {
    # Structured adversarial check of the anti-tamper (Tappa 10.8): every
    # documented neutralisation attempt, with expected outcome and evidence.
    vm_running || die "guest is not running"
    local rc=0
    vssh 'sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 4; }; sudo systemctl is-active --quiet northnarrow-watchdog || sudo systemctl start northnarrow-watchdog; cd ~/northnarrow && sudo bash deploy/lab/adversarial/anti-tamper.sh' || rc=$?
    # C19, C23 and C24 leave overlays in /etc/northnarrow, and C24's is
    # signed: its `+backupd` exemption stayed in force, and the e2e
    # fixtures' agents (another agent_id) logged it as an unauthorised
    # overlay, which broke audit_verify_e2e's entry count. The agent
    # protects an overlay once it has seen it, so remove them the operator
    # way: purge the pins, delete, start the units again.
    log "removing the overlays the run left in /etc/northnarrow"
    lab_purge_pins >/dev/null
    vssh 'sudo rm -f /etc/northnarrow/zz-tamper-*.local /etc/northnarrow/process-comm-allowlist.local /etc/northnarrow/process-comm-allowlist.local.sig; sudo systemctl start northnarrow-agent && sleep 3 && sudo systemctl start northnarrow-watchdog' || rc=1
    return "$rc"
}

cmd_ssh() {
    vm_running || die "guest is not running"
    vssh "$@"
}

# Record the running guest's host key again, on purpose (lab PR 211): a
# guest recreated by an nn-lab.sh older than that, or keys changed inside
# it. Same rule as at `up`: taken only from a port served by the guest's
# own QEMU (or its whpx forwarder), and checked by a strict connection.
cmd_trust_host_key() {
    if [[ $ACCEL == whpx ]]; then
        whpx_qemu_running || die "guest is not running (nn-lab.sh up)"
    else
        vm_running || die "guest is not running (nn-lab.sh up)"
    fi
    mkdir -p "$LAB_DIR"
    local old rc=0
    old=$(known_host_fingerprint || echo none)
    record_existing_host_key || rc=$?
    case $rc in
        0) ;;
        3) die "127.0.0.1:$SSH_PORT is not served by $GUEST_NAME's own QEMU/forwarder (ss -ltnp; under whpx \`nn-lab.sh up\` starts the forwarder): no host key recorded" ;;
        *) die "no ed25519 host key from 127.0.0.1:$SSH_PORT (is the guest's sshd up?)" ;;
    esac
    log "previous host key: $old"
    vssh -o BatchMode=yes true </dev/null || die "a strict connection with the recorded key failed"
    log "OK: $HOST_KEY_ALIAS $(known_host_fingerprint)"
}

cmd_status() {
    echo "host key: ${HOST_KEY_ALIAS} $(known_host_fingerprint || echo "not recorded (nn-lab.sh up)") ($KNOWN_HOSTS)"
    if [[ $ACCEL == whpx ]]; then
        whpx_status
        return 0
    fi
    if vm_running; then
        echo "running: pid $(cat "$PIDFILE"), ssh -i $KEY -p $SSH_PORT $GUEST"
    else
        echo "stopped"
    fi
    # qemu-img refuses a locked (running) image: that is not an error here.
    [[ -f "$DISK" ]] && { qemu-img snapshot -l "$DISK" 2>/dev/null | tail -n +3 | awk 'NF {print "snapshot:", $2}' || true; }
    return 0
}

cmd_down() {
    if [[ $ACCEL == whpx ]]; then
        whpx_down
        return
    fi
    vm_running || { log "not running"; return 0; }
    [[ -s $KNOWN_HOSTS ]] || die "$(no_host_key_msg); nothing stopped"
    vssh sudo poweroff >/dev/null 2>&1 || true
    local pid; pid=$(cat "$PIDFILE")
    for _ in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || { log "stopped"; rm -f "$PIDFILE"; return 0; }; sleep 1; done
    log "forcing qemu exit"; kill "$pid" 2>/dev/null || true; rm -f "$PIDFILE"
}

# qemu-img on the guest's disk: the Windows one under WHPX.
lab_qemu_img() {
    if [[ $ACCEL == whpx ]]; then
        win "$(wslpath -u "$WIN_QEMU_IMG")" "$@" "$(whpx_dir_win)\\disk.qcow2"
    else
        qemu-img "$@" "$DISK"
    fi
}

guest_down_or_die() {
    if [[ $ACCEL == whpx ]]; then
        whpx_qemu_running && die "stop the guest first (nn-lab.sh down)"
    else
        vm_running && die "stop the guest first (nn-lab.sh down)"
    fi
    return 0
}

# Lot 1.10: a guest's disk made bigger (`grow-disk +10G`, guest down). The
# qcow2 overlay grows; the cloud images grow their root partition and file
# system at the next boot (cloud-init growpart and resizefs, every boot).
cmd_grow_disk() {
    local size=${1:-}
    [[ $size =~ ^\+[1-9][0-9]{0,2}G$ ]] || die "usage: nn-lab.sh grow-disk +<N>G (e.g. +10G; the guest powered off)"
    guest_down_or_die
    if [[ $ACCEL == whpx ]]; then
        win "$(wslpath -u "$WIN_QEMU_IMG")" resize -q "$(whpx_dir_win)\\disk.qcow2" "$size" || die "qemu-img resize failed"
        win "$(wslpath -u "$WIN_QEMU_IMG")" info "$(whpx_dir_win)\\disk.qcow2" | grep -i 'virtual size' >&2 || true
    else
        qemu-img resize -q "$DISK" "$size" || die "qemu-img resize failed"
        qemu-img info "$DISK" | grep -i 'virtual size' >&2 || true
    fi
    log "$GUEST_NAME's disk grown by ${size#+}: the root file system follows at the next boot (nn-lab.sh up; check prints the space)"
}

cmd_snapshot() {
    guest_down_or_die
    [[ -n "${1:-}" ]] || die "snapshot NAME"
    lab_qemu_img snapshot -c "$1" && log "snapshot '$1' created"
}

cmd_restore() {
    guest_down_or_die
    [[ -n "${1:-}" ]] || die "restore NAME"
    lab_qemu_img snapshot -a "$1" && log "restored '$1'"
}

cmd_destroy() {
    cmd_down
    if [[ $ACCEL == whpx ]]; then
        rm -f "$(whpx_dir)/disk.qcow2" "$(whpx_dir)/seed.iso" "$(whpx_dir)/serial.log"
    fi
    rm -f "$DISK" "$SEED" "$LAB_DIR/user-data" "$LAB_DIR/meta-data" "$SERIAL" "$KNOWN_HOSTS" "$HOST_KEY_PUB"
    log "guest disk and its host key removed (base image + ssh key kept)"
}

# ── soak: hours of synthetic load with periodic resource samples ─────
# `soak start [HOURS] [INTERVAL_S]` installs the units if needed, ships
# deploy/lab/soak/{generate,sample}.sh to ~/soak on the guest and starts
# them detached (sampler as root, generator as nn); a timer touches
# ~/soak/stop after HOURS. `soak status` prints the last sample,
# `soak stop` ends it early, `soak wait` blocks until it ends, and
# `soak report` pulls samples.csv + logs into $LAB_DIR/reports/soak-<stamp>/
# and writes soak-<stamp>.md with the trend summary and a verdict:
# FAIL on any agent/watchdog restart, any journal ERROR, an RSS slope above
# NN_LAB_SOAK_MAX_RSS_MB_H (5 MB/h, judged only on runs ≥ 2 h) or an fd
# count that grew by more than half (and by more than 100).
SOAK_SCRIPTS="$SCRIPT_DIR/soak"
cmd_soak() {
    local sub=${1:-help}
    [ $# -gt 0 ] && shift
    case "$sub" in
        start)
            vm_running || die "guest is not running"
            local hours=${1:-24} interval=${2:-60}
            local secs
            secs=$(awk -v h="$hours" 'BEGIN{printf "%d", h*3600}')
            if ! vssh 'systemctl is-active --quiet northnarrow-agent && systemctl is-active --quiet northnarrow-watchdog'; then
                log "units not active — installing first"
                cmd_install
            fi
            if vssh 'test -f ~/soak/sample.pid && ! test -e ~/soak/stop' 2>/dev/null; then
                die "a soak is already running on the guest (nn-lab.sh soak status | stop)"
            fi
            vssh 'rm -rf ~/soak && mkdir -p ~/soak'
            vscp \
                "$SOAK_SCRIPTS/generate.sh" "$SOAK_SCRIPTS/sample.sh" "$GUEST:soak/"
            vssh "chmod +x ~/soak/*.sh; echo '$hours' > ~/soak/hours; echo '$interval' > ~/soak/interval; date -u +%s > ~/soak/start_epoch; echo \"\$(uname -r) \$(cat /etc/os-release | sed -n 's/^PRETTY_NAME=//p' | tr -d '\"')\" > ~/soak/host"
            # The sampler runs as root: it must NOT live under /home — the
            # agent's R009 (root exec from a user-writable path) would kill it
            # on the spot. Install it root-owned under /usr/local/sbin first.
            vssh "sudo install -m 0755 -o root -g root \$HOME/soak/sample.sh /usr/local/sbin/nn-soak-sample"
            # the sampler writes its pid when it starts: wait up to 15 s (2 s
            # was not enough on AlmaLinux with a freshly started agent)
            vssh "sudo nohup env SOAK_DIR=\$HOME/soak SOAK_INTERVAL=$interval setsid /usr/local/sbin/nn-soak-sample > \$HOME/soak/sample.log 2>&1 < /dev/null & disown; for i in \$(seq 1 15); do test -f ~/soak/sample.pid && break; sleep 1; done; test -f ~/soak/sample.pid && sudo kill -0 \$(cat ~/soak/sample.pid)"
            # SOAK_*_PER_S set on the host side travel to the generator, so a
            # targeted run (e.g. SOAK_DNS_PER_S=20) needs no script edit.
            local rates
            # no SOAK_*_PER_S set is the normal case: grep exits 1, and under
            # `set -o pipefail` that used to end the start before the
            # generator was launched (sampler running, generator never)
            rates=$(env | { grep -E '^SOAK_[A-Z_]+_PER_S=[0-9]+$' || true; } | tr '\n' ' ')
            vssh "nohup env SOAK_DIR=\$HOME/soak $rates setsid \$HOME/soak/generate.sh > \$HOME/soak/generate.log 2>&1 < /dev/null & disown"
            vssh "nohup setsid sh -c 'sleep $secs; touch \$HOME/soak/stop' > /dev/null 2>&1 < /dev/null & disown"
            log "soak started on $DISTRO: ${hours} h, sample every ${interval} s (nn-lab.sh soak status | wait | stop | report)"
            ;;
        status)
            vm_running || die "guest is not running"
            vssh 'cd ~/soak 2>/dev/null || { echo "no soak on this guest"; exit 0; }
                  echo "host     : $(cat host 2>/dev/null)"
                  echo "started  : $(cat start 2>/dev/null) for $(cat hours 2>/dev/null) h"
                  echo "elapsed  : $(( ($(date +%s) - $(cat start_epoch)) / 60 )) min"
                  echo "state    : $([ -e stop ] && echo stopped || echo running)"
                  echo "samples  : $(( $(wc -l < samples.csv 2>/dev/null || echo 1) - 1 ))"
                  echo "generator: $(cat generate.iter 2>/dev/null || echo 0) iterations"
                  echo "last     : $(head -1 samples.csv 2>/dev/null)"
                  echo "           $(tail -1 samples.csv 2>/dev/null)"'
            ;;
        stop)
            vm_running || die "guest is not running"
            vssh 'touch ~/soak/stop; sleep 3; pkill -f "sleep [0-9]*; touch .*soak/stop" 2>/dev/null; true'
            log "soak stopped (nn-lab.sh soak report)"
            ;;
        wait)
            vm_running || die "guest is not running"
            while ! vssh 'test -e ~/soak/stop' 2>/dev/null; do sleep 60; done
            sleep 5
            cmd_soak report
            ;;
        report)
            vm_running || die "guest is not running"
            local stamp dir report
            stamp=$(date +%Y%m%d-%H%M%S)
            dir="$LAB_DIR/reports/soak-$stamp"; report="$LAB_DIR/reports/soak-$stamp.md"
            mkdir -p "$dir"
            vscp \
                "$GUEST:soak/samples.csv" "$GUEST:soak/sample.log" "$GUEST:soak/sample.err" "$GUEST:soak/generate.log" "$GUEST:soak/host" "$GUEST:soak/hours" "$dir/" 2>/dev/null || true
            # Review #471: the units log to their journal namespace
            # (LogNamespace=northnarrow) through tracing on stdout, every
            # line at journald priority 6 — a plain `journalctl -p 4` read
            # the default namespace by priority and found nothing. The
            # tracing level by text, as the sampler counts it
            # (deploy/lab/soak/sample.sh), every WARN and ERROR of the soak.
            vssh 'sudo journalctl --namespace=northnarrow -u northnarrow-agent -u northnarrow-watchdog --since "$(cat ~/soak/start)" --no-pager -q 2>/dev/null | grep -E "Z +(WARN|ERROR) "' > "$dir/journal-warn-err.log" 2>/dev/null || true
            [ -s "$dir/samples.csv" ] || die "no samples.csv on the guest — was the soak started?"
            local max_rss_mb_h=${NN_LAB_SOAK_MAX_RSS_MB_H:-5}
            # External audit NN-AUD-216: ring drops fail the soak above this
            # (0 by default; raise it while review 45 is open)
            local max_drops=${NN_LAB_SOAK_MAX_DROPS:-0}
            local rc=0
            set +e
            awk -F, -v repo="$REPO" -v head="$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null)" -v distro="$DISTRO" \
                -v host="$(cat "$dir/host" 2>/dev/null)" -v hours="$(cat "$dir/hours" 2>/dev/null)" -v maxslope="$max_rss_mb_h" -v maxdrops="$max_drops" -v logdir="$dir" '
            NR == 1 { next }
            {
                n++; t[n]=$1; pid[n]=$2; rss[n]=$3; vsz[n]=$4; cpu[n]=$5; thr[n]=$6; fds[n]=$7; wd[n]=$8
                ar[n]=$9; wr[n]=$10; jw[n]=$11; je[n]=$12; cb[n]=$13; det[n]=$14; sts[n]=$15; aud[n]=$16; fim[n]=$17
                fs[n]=$18; us[n]=$19; fdm[n]=$20; pp[n]=$21; dr[n]=$22; gi[n]=$23
                # External audit ASK-009 (lab PR 213): an empty drop column is
                # a sample whose signed `status --key` read failed (no key)
                if ($22 == "") unread++
                # NN-AUD-216: liveness per sample (a sampler without the column
                # counts as alive when it found a pid); one dead sample is a
                # respawn gap, two in a row or the last one is a dead agent
                al[n] = (NF >= 24) ? $24 : (pid[n] != 0); wa[n] = (NF >= 25) ? $25 : 1; mp[n] = (NF >= 26) ? $26 : 0
                # R14a: the parse worker (a sampler without the columns: none)
                wp[n] = (NF >= 29) ? $27 : 0; wrss[n] = (NF >= 29) ? $28 : 0; wcpu[n] = (NF >= 29) ? $29 : 0
                if (wp[n] != 0 && wp[n] != lastwp) { if (lastwp != 0) wpchanges++; lastwp = wp[n] }
                if (NF >= 29 && wp[n] == 0) wdown++
                if (wrss[n] > wrssmax) wrssmax = wrss[n]; if (wcpu[n] > wcpumax) wcpumax = wcpu[n]; wcpusum += wcpu[n]
                if (al[n] == 0) { deadrun++; if (deadrun > maxdead) maxdead = deadrun } else deadrun = 0
                if (wa[n] == 0) { wdrun++; if (wdrun > maxwd) maxwd = wdrun } else wdrun = 0
                if (mp[n] > mpmax) mpmax = mp[n]
                if (rss[n] > rssmax) rssmax = rss[n]; if (cpu[n] > cpumax) cpumax = cpu[n]; cpusum += cpu[n]
                if (fds[n] > fdsmax) fdsmax = fds[n]; if (fs[n] > fsmax) fsmax = fs[n]; if (us[n] > usmax) usmax = us[n]; if (fdm[n] > fdmmax) fdmmax = fdm[n]
                if (pid[n] != 0 && pid[n] != lastpid) { if (lastpid != 0) pidchanges++; lastpid = pid[n] }
            }
            END {
                if (n < 2) { print "not enough samples (" n ")"; exit 2 }
                dur_h = (t[n] - t[1]) / 3600.0
                # least-squares slope of RSS over time (kB/s → MB/h)
                for (i = 1; i <= n; i++) { x = t[i] - t[1]; sx += x; sy += rss[i]; sxx += x*x; sxy += x*rss[i] }
                den = n*sxx - sx*sx; slope = (den > 0) ? (n*sxy - sx*sy)/den : 0
                slope_mb_h = slope * 3600 / 1024
                fail = ""; warn = ""
                if (ar[n] - ar[1] > 0) fail = fail "; agent restarted " (ar[n]-ar[1]) "×"
                if (wr[n] - wr[1] > 0) fail = fail "; watchdog restarted " (wr[n]-wr[1]) "×"
                if (pidchanges > 0) fail = fail "; agent pid changed " pidchanges "×"
                if (je[n] > 0) fail = fail "; " je[n] " journal ERROR line(s)"
                if (dur_h >= 2 && slope_mb_h > maxslope) fail = fail "; RSS slope " sprintf("%.2f", slope_mb_h) " MB/h > " maxslope
                if (dur_h < 2 && slope_mb_h > maxslope) warn = warn "; RSS slope " sprintf("%.2f", slope_mb_h) " MB/h (run < 2 h, not judged)"
                if (fds[n] > fds[1]*1.5 && fds[n] - fds[1] > 100) fail = fail "; fds grew " fds[1] " → " fds[n]
                if (maxdead >= 2 || al[n] == 0) fail = fail "; agent down (" maxdead " consecutive sample(s) without a live agent" (al[n] == 0 ? ", down at the end" : "") ")"
                if (maxwd >= 2 || wa[n] == 0) fail = fail "; watchdog missing (" maxwd " consecutive sample(s))"
                if (mpmax >= 90) fail = fail "; a BPF map at " mpmax "% of max_entries"
                if (unread > 0) fail = fail "; ring-buffer drops not read in " unread " sample(s) (nn-admin status --key: no admin key on the guest, see sample.log / sample.err)"
                if (dr[n] - dr[1] > maxdrops) fail = fail "; ring-buffer drops +" (dr[n]-dr[1]) " > " maxdrops
                else if (dr[n] - dr[1] > 0) warn = warn "; ring-buffer drops +" (dr[n]-dr[1])
                if (cb[n] > 0) warn = warn "; " cb[n] " COMBAT journal line(s)"
                if (wpchanges > 0) warn = warn "; parse worker restarted " wpchanges "×"
                if (wdown > 0) warn = warn "; " wdown " sample(s) without a parse worker"
                if (jw[n] > 0) warn = warn "; " jw[n] " journal WARN line(s)"
                verdict = (fail == "") ? "PASS" : "FAIL"
                printf "# nn-lab soak — %s — %s\n\n", distro, verdict
                printf "- repo: `%s` @ `%s`\n- guest: `%s`\n- planned: %s h, measured: %.2f h, %d samples, %d generator iterations\n- logs: `%s`\n\n", repo, head, host, hours, dur_h, n, gi[n], logdir
                printf "| metric | first | last | max | note |\n|---|---|---|---|---|\n"
                printf "| agent RSS (MB) | %.1f | %.1f | %.1f | slope %.2f MB/h |\n", rss[1]/1024, rss[n]/1024, rssmax/1024, slope_mb_h
                printf "| agent VSZ (MB) | %.0f | %.0f | — | |\n", vsz[1]/1024, vsz[n]/1024
                printf "| agent CPU %% (per sample) | %d | %d | %d | avg %.1f |\n", cpu[1], cpu[n], cpumax, cpusum/n
                printf "| agent threads / fds | %d / %d | %d / %d | fds max %d | |\n", thr[1], fds[1], thr[n], fds[n], fdsmax
                printf "| watchdog RSS (MB) | %.1f | %.1f | — | |\n", wd[1]/1024, wd[n]/1024
                printf "| restarts agent / watchdog | %d / %d | %d / %d | — | pid changes %d |\n", ar[1], wr[1], ar[n], wr[n], pidchanges
                printf "| journal WARN / ERROR / COMBAT lines | — | %d / %d / %d | — | since start |\n", jw[n], je[n], cb[n]
                printf "| detections.jsonl (KB) | %.0f | %.0f | — | +%.1f KB/h |\n", det[1]/1024, det[n]/1024, (det[n]-det[1])/1024/(dur_h>0?dur_h:1)
                printf "| status_events.jsonl (KB) | %.0f | %.0f | — | |\n", sts[1]/1024, sts[n]/1024
                printf "| audit.log (KB) | %.0f | %.0f | — | |\n", aud[1]/1024, aud[n]/1024
                printf "| fim_drift.jsonl (KB) | %.0f | %.0f | — | |\n", fim[1]/1024, fim[n]/1024
                printf "| map FLOW_SOCK_MAP / UDP_UNCONNECTED_SEEN / FIM_DIRTY_INODES | %d / %d / %d | %d / %d / %d | %d / %d / %d | PROTECTED_PIDS %d |\n", fs[1], us[1], fdm[1], fs[n], us[n], fdm[n], fsmax, usmax, fdmmax, pp[n]
                printf "| ring-buffer drops (cumulative) | %d | %d | — | |\n", dr[1], dr[n]
                printf "| parse worker RSS (MB) / CPU %% | %.1f / %d | %.1f / %d | %.1f / %d | avg CPU %.1f, restarts (pid changes) %d, samples without it %d |\n\n", wrss[1]/1024, wcpu[1], wrss[n]/1024, wcpu[n], wrssmax/1024, wcpumax, wcpusum/n, wpchanges, wdown
                if (fail != "") printf "**FAIL**: %s\n\n", substr(fail, 3)
                if (warn != "") printf "Notes: %s\n\n", substr(warn, 3)
                printf "| agent / watchdog alive (samples) | %d / %d | %d / %d | — | longest gap %d / %d, fullest map %d%% |\n", al[1], wa[1], al[n], wa[n], maxdead, maxwd, mpmax
                printf "Thresholds: 0 restarts, 0 journal ERROR, RSS slope ≤ %s MB/h on runs ≥ 2 h, fds growth < 50%%, agent and watchdog alive (one-sample gap allowed), maps < 90%%, ring drops ≤ %s.\n", maxslope, maxdrops
                exit (fail == "") ? 0 : 1
            }' "$dir/samples.csv" > "$report"
            rc=$?
            set -e
            ln -sfn "$report" "$LAB_DIR/reports/soak-latest.md"
            cat "$report"
            return $rc
            ;;
        *) die "usage: nn-lab.sh soak start [HOURS] [INTERVAL_S] | status | stop | wait | report" ;;
    esac
}

# ── nightly: the whole runbook, unattended, with a markdown report ──
#
# Every step runs even if an earlier one failed (a red test-e2e must not
# hide a red respawn-check), each step's output goes to its own log, and
# the report carries status + duration + the `test result:` lines. The
# exit code is 1 when any step failed, so a scheduler can alert on it.
cmd_upgrade_check() {
    vm_running || die "guest is not running"
    # Operator path: `install.sh --upgrade` on a host whose units are
    # ACTIVE (anti-tamper hooks up). Must stop watchdog→agent, drain the
    # LSM set, replace everything, restart, and leave keys + chains
    # intact with a fresh agent_boot audit entry.
    # The install preflights also refuse a binary older than the eBPF
    # stamp (`sync` refreshes the stamp): the step runs after `build` in
    # the nightly, and stand-alone it needs a fresh build too.
    vssh bash -s <<'REMOTE'
set -e
cd ~/northnarrow
# External audit PROC-007: R009 sanctions a root exec from a home directory
# only in an administrator's sudo session at a terminal (the lab drives the
# guest without one, and the running agent killed install.sh/uninstall.sh):
# script(1) gives sudo the pty an operator's shell would have (stdin from
# /dev/null: script forwards its stdin, the rest of this heredoc).
at_tty() { script -qec "$*" /dev/null < /dev/null; }
sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 3; }
sudo systemctl is-active --quiet northnarrow-watchdog || sudo systemctl start northnarrow-watchdog
pid_before=$(sudo cat /run/northnarrow/agent.pid)
audit_before=$(sudo wc -l /etc/northnarrow/audit.log | cut -d" " -f1)
# External audit EVD-001: the signing key is closed to root; its public
# half stands for it (absent before that release: left out on both sides).
idfiles="/etc/northnarrow/admin.pub /etc/northnarrow/agent_id"
sudo test -e /etc/northnarrow/agent.sig.pub && idfiles="$idfiles /etc/northnarrow/agent.sig.pub"
fp_before=$(sudo sha256sum $idfiles | sha256sum | cut -c1-16)
echo "before: agent pid=$pid_before audit_lines=$audit_before identity=$fp_before"
# Without --upgrade the script must refuse (units active) — exit 1, no change.
# (--source-tree: the synced tree has no MANIFEST.sha256, external audit DEP-007.)
if at_tty sudo ./deploy/install.sh --source-tree >/tmp/nn-upgrade-refuse.log 2>&1; then
    echo "FAIL: install.sh without --upgrade succeeded while the units were active"; exit 1
fi
grep -q "Re-run with --upgrade" /tmp/nn-upgrade-refuse.log || { echo "FAIL: refusal message missing"; cat /tmp/nn-upgrade-refuse.log; exit 1; }
echo "install.sh without --upgrade: refused as expected"
key=$(for k in /root/northnarrow-admin.key /etc/northnarrow/admin.key; do sudo test -r "$k" && { echo "$k"; break; }; done)
# External audit DEP-006: the drain waits for the agent's own program ids;
# another product's LSM programs (bpftrace in the lab) are left alone.
own_before=$(sudo awk '$1 ~ /^[0-9]+$/ {print $1}' /run/northnarrow/bpf-own-ids 2>/dev/null | tr '\n' ' ')
foreign_before=$(sudo bpftool prog show 2>/dev/null | grep " lsm " | grep -vcE "^(${own_before// /|}x):" || true)
# Lot 280a: the sysctl judge on the root cgroup, kept through the purge of
# the pin root and swapped by the new agent for its own
judge() { sudo bpftool cgroup show /sys/fs/cgroup 2>/dev/null | awk '/nn_sysctl_guard/ {print $1}' | tr '\n' ' '; }
judge_before=$(judge)
kept_before=$(sudo awk '$3 == "kept" {print $2}' /run/northnarrow/bpf-own-ids 2>/dev/null | sort -u | tr '\n' ' ')
echo "before: sysctl judge ids=[${judge_before% }] kept=[${kept_before% }]"
n_before=0
for id in $own_before; do sudo bpftool prog show id "$id" 2>/dev/null | grep -q " lsm " && n_before=$((n_before + 1)); done
echo "before: own program ids=[${own_before% }] own LSM programs=$n_before foreign LSM programs=$foreign_before"
# Lab PR 220: the upgrade is a transaction; a run that rolled back also
# restarts an agent (a new pid, a new agent_boot) — it must say it completed.
at_tty sudo ./deploy/install.sh --source-tree --upgrade --grant-key "$key" >/tmp/nn-upgrade.log 2>&1 || true
grep -E "UPGRADE|ROLLBACK|stopping|starting|waiting|is active|is inactive|is failed|LSM|BPF program|window|PROTECTED|grant|health check" /tmp/nn-upgrade.log | cut -c1-140
sleep 2
pid_after=$(sudo cat /run/northnarrow/agent.pid)
audit_after=$(sudo wc -l /etc/northnarrow/audit.log | cut -d" " -f1)
fp_after=$(sudo sha256sum $idfiles | sha256sum | cut -c1-16)
echo "after : agent pid=$pid_after audit_lines=$audit_after identity=$fp_after"
fail=0
grep -q "UPGRADE complete — health check passed" /tmp/nn-upgrade.log || { echo "FAIL: install.sh did not report a completed upgrade (rolled back? /tmp/nn-upgrade.log)"; fail=1; }
if sudo tail -n "+$((audit_before + 1))" /etc/northnarrow/audit.log | grep -q '"op":"upgrade_rolled_back"'; then
    echo "FAIL: an upgrade_rolled_back row was signed during the upgrade"; fail=1
fi
sudo test -z "$(sudo ls -A /var/lib/northnarrow-upgrade 2>/dev/null)" || { echo "FAIL: /var/lib/northnarrow-upgrade not empty after the upgrade"; fail=1; }
[[ "$(systemctl is-active northnarrow-agent)" == active ]] || { echo "FAIL: agent unit not active after upgrade"; fail=1; }
[[ "$(systemctl is-active northnarrow-watchdog)" == active ]] || { echo "FAIL: watchdog unit not active after upgrade"; fail=1; }
[[ "$pid_after" != "$pid_before" ]] || { echo "FAIL: agent pid unchanged — binary not restarted"; fail=1; }
(( audit_after > audit_before )) || { echo "FAIL: no new audit entry (agent_boot) after upgrade"; fail=1; }
[[ "$fp_after" == "$fp_before" ]] || { echo "FAIL: admin.pub / agent.sig.pub / agent_id changed across the upgrade"; fail=1; }
# the new agent's own LSM programs (its bpf-own-ids), not the host's
own_after=$(sudo awk '$1 ~ /^[0-9]+$/ {print $1}' /run/northnarrow/bpf-own-ids 2>/dev/null)
n=0
for id in $own_after; do sudo bpftool prog show id "$id" 2>/dev/null | grep -q " lsm " && n=$((n + 1)); done
# External audit LAB-020 (NN-AUD-410, lab PR 206): seven own LSM programs
# passed, against 16 deny hooks (17 since lot 273b, 21 since lot 273c, 22 since lot 293) plus the observers. Now the new agent's own
# health line — logged only when every deny and observe hook attached —
# read from the journal's trusted fields (its unit's stdout, its pid; the
# message itself, never a field of another line: a file named like the line
# is not it, deploy/lab/lib/lab-records.py), with deny_attached equal to
# deny_expected and at least the deny hooks of DENY_HOOKS (22)
# (crates/nn-linux/src/anti_tamper/mod.rs; xtask/tests/lab_scripts.rs keeps
# the two equal); no fewer own LSM programs than before the upgrade (an
# observer lost fails too) nor than the deny hooks; and no anti-tamper
# `subsystem_degraded` signed at the upgraded boot (a start under
# NN_ANTI_TAMPER_ALLOW_DEGRADED=1, a missing observe hook).
deny_hooks_min=22
if [[ -n "$own_before" ]] && (( n < n_before )); then
    echo "FAIL: $n own LSM programs after the upgrade, $n_before before (a hook the new agent did not load)"; fail=1
fi
health=""
for i in $(seq 1 15); do
    health=$(sudo journalctl --namespace=northnarrow -u northnarrow-agent _PID="$pid_after" --no-pager -o json 2>/dev/null \
        | python3 -I deploy/lab/lib/lab-records.py journal northnarrow-agent.service "$pid_after" INFO "anti-tamper: all LSM hooks attached " | tail -1)
    [[ -n "$health" ]] && break
    sleep 1
done
health_re='^anti-tamper: all LSM hooks attached deny_attached=([0-9]+) deny_expected=([0-9]+)$'
if [[ "$health" =~ $health_re ]]; then
    da=${BASH_REMATCH[1]} de=${BASH_REMATCH[2]}
    (( da == de && de >= deny_hooks_min )) || { echo "FAIL: deny hooks $da of $de (at least $deny_hooks_min expected)"; fail=1; }
    (( n >= de )) || { echo "FAIL: $n own LSM programs, fewer than the $de deny hooks the agent counted"; fail=1; }
    echo "after : $health"
else
    echo "FAIL: the new agent (pid $pid_after) did not log that every LSM hook attached${health:+ (read: $health)}"; fail=1
fi
degraded=$(sudo tail -n "+$((audit_before + 1))" /etc/northnarrow/audit.log | python3 -I deploy/lab/lib/lab-records.py degraded)
while IFS= read -r l; do
    case "$l" in
        "degraded: anti-tamper"*) echo "FAIL: signed at the upgraded boot: ${l#degraded: }"; fail=1 ;;
        degraded:*) echo "note: signed at the upgraded boot: ${l#degraded: }" ;;
        unparsed=*) echo "FAIL: audit.log after the upgrade: ${l#unparsed=} line(s) not one JSON object"; fail=1 ;;
    esac
done <<<"$degraded"
for id in $own_before; do
    if sudo bpftool prog show id "$id" >/dev/null 2>&1; then echo "FAIL: old program id $id still loaded"; fail=1; fi
done
foreign_after=$(sudo bpftool prog show 2>/dev/null | grep " lsm " | grep -vcE "^($(echo $own_after | tr ' ' '|')|x):" || true)
# (an agent older than the list counted its own programs as foreign before)
if [[ -n "$own_before" ]] && (( foreign_after < foreign_before )); then
    echo "FAIL: foreign LSM programs $foreign_before -> $foreign_after"; fail=1
fi
echo "after : own LSM programs=$n (before: $n_before) foreign LSM programs=$foreign_after"
judge_after=$(judge)
echo "after : sysctl judge ids=[${judge_after% }] pins=[$(sudo ls /sys/fs/bpf/northnarrow-sysctl 2>/dev/null | tr '\n' ' ')]"
if [[ -n "${judge_before// /}" ]]; then
    [[ $(wc -w <<<"$judge_after") == 1 && "$judge_after" != "$judge_before" ]] \
        || { echo "FAIL: the sysctl judge after the upgrade [$judge_after] (before [$judge_before]): one program, the new agent's"; fail=1; }
    [[ " $kept_before " == *" nn_sysctl_guard "* ]] || { echo "FAIL: the sysctl judge not kept in bpf-own-ids before the upgrade"; fail=1; }
    sudo test -e /sys/fs/bpf/northnarrow-sysctl/link_nn_sysctl_guard || { echo "FAIL: the sysctl judge's link not pinned after the upgrade"; fail=1; }
fi
sudo ls /sys/fs/bpf/northnarrow/PROTECTED_PIDS >/dev/null || { echo "FAIL: PROTECTED_PIDS not re-pinned"; fail=1; }
# External audit DEC-007: a template an earlier release shipped named the
# product in every decoy rendered from it; the upgrade replaces it (an
# operator's edit is kept) and closes the directory to other users.
for t in aws azure docker gcp generic; do
    f=/etc/northnarrow/canary-templates/$t.tmpl
    if sudo grep -qiE 'northnarrow|do not use' "$f"; then echo "FAIL: $f still names the product"; fail=1; fi
    sudo cmp -s "$f" "configs/canary-templates/$t.tmpl" || echo "note: $f differs from the shipped template (operator copy kept)"
    m=$(sudo stat -c %a "$f"); [[ "$m" == 640 ]] || { echo "FAIL: $f mode $m (want 640)"; fail=1; }
done
m=$(sudo stat -c %a /etc/northnarrow/canary-templates); [[ "$m" == 750 ]] || { echo "FAIL: canary-templates mode $m (want 750)"; fail=1; }
# External audit LLMR-015 (lab PR 168): the shipped `.v1` lists are the
# release's after an upgrade (an edited one is kept as `.v1.operator`), and the
# new agent reported none as edited or an earlier release's.
for l in fim-paths netflow-blocklist netflow-ja3-blocklist process-comm-allowlist netflow-comm-allowlist daemon-data; do
    sudo cmp -s "/etc/northnarrow/$l.v1" "configs/$l.v1" || { echo "FAIL: /etc/northnarrow/$l.v1 is not the shipped list after the upgrade"; fail=1; }
    if sudo test -e "/etc/northnarrow/$l.v1.operator"; then echo "note: /etc/northnarrow/$l.v1.operator kept (an edited list, replaced)"; fi
done
if sudo journalctl --namespace=northnarrow -u northnarrow-agent _PID="$pid_after" --no-pager -o cat 2>/dev/null \
        | sed 's/\x1b\[[0-9;]*m//g' | grep -qE 'DEFAULT LIST MODIFIED|the one an earlier release shipped'; then
    echo "FAIL: the upgraded agent found a default list edited or left over from an earlier release"; fail=1
fi
# Lot 273d (the lab's round 13: an upgrade that passed every check above
# left units that were not enabled, and the next boot started no agent):
# both units enabled, as the next boot needs them.
for u in northnarrow-agent northnarrow-watchdog; do
    st=$(systemctl is-enabled "$u.service" 2>/dev/null || true)
    [[ "$st" == enabled ]] || { echo "FAIL: $u.service is ${st:-unknown} after the upgrade (systemctl is-enabled): the next boot starts no agent"; fail=1; }
done
(( fail == 0 )) && echo "upgrade-check: the upgrade OK; the cold boot next"
exit $fail
REMOTE
    local rc=$?
    (( rc == 0 )) || return $rc
    # Lot 273d: every upgrade-check ends with a cold boot (powered off and
    # on, as a host comes back after an outage) and the boot's own check —
    # the units started by the boot, the agent's pin root and its LSM
    # programs loaded, its health line in this boot's journal.
    log "upgrade-check: cold boot (down, up)"
    cmd_down
    cmd_up
    vssh bash -s <<'REMOTE'
# the tree's helpers are read relative to it (round 14: without this cd the
# health line was looked for with a lab-records.py that was not there)
cd ~/northnarrow || exit 1
for i in $(seq 1 180); do
    [[ "$(systemctl is-active northnarrow-agent)" == active ]] && break
    sleep 0.5
done
fail=0
for u in northnarrow-agent northnarrow-watchdog; do
    [[ "$(systemctl is-active "$u.service")" == active ]] || { echo "FAIL: after the cold boot $u.service is $(systemctl is-active "$u.service")"; fail=1; }
done
pins=$(sudo ls /sys/fs/bpf/northnarrow 2>/dev/null | wc -l)
own=$(sudo awk '$1 ~ /^[0-9]+$/ {print $1}' /run/northnarrow/bpf-own-ids 2>/dev/null)
n=0
for id in $own; do sudo bpftool prog show id "$id" 2>/dev/null | grep -q " lsm " && n=$((n + 1)); done
(( pins > 0 )) || { echo "FAIL: after the cold boot the pin root /sys/fs/bpf/northnarrow is empty or absent"; fail=1; }
(( n > 0 )) || { echo "FAIL: after the cold boot the agent has no LSM program loaded"; fail=1; }
pid=$(sudo cat /run/northnarrow/agent.pid 2>/dev/null)
health=""
for i in $(seq 1 30); do
    health=$(sudo journalctl --namespace=northnarrow -b -u northnarrow-agent _PID="${pid:-0}" --no-pager -o json 2>/dev/null \
        | python3 -I deploy/lab/lib/lab-records.py journal northnarrow-agent.service "${pid:-0}" INFO "anti-tamper: all LSM hooks attached " | tail -1)
    [[ -n "$health" ]] && break
    sleep 1
done
[[ -n "$health" ]] || { echo "FAIL: after the cold boot the agent (pid ${pid:-none}) logged no health line (its hooks attached)"; fail=1; }
echo "cold boot: agent $(systemctl is-active northnarrow-agent), watchdog $(systemctl is-active northnarrow-watchdog), pin root entries $pins, own LSM programs $n; ${health:-no health line}"
(( fail == 0 )) && echo "upgrade-check: OK"
exit $fail
REMOTE
}

cmd_uninstall_check() {
    vm_running || die "guest is not running"
    # Operator path: `uninstall.sh --purge --yes` on a running install
    # must leave NO binary, unit, pin, LSM program, config, state or bait
    # behind — then the normal install path brings the guest back so the
    # next step (and the next nightly) finds a working system.
    vssh bash -s <<'REMOTE'
set -e
cd ~/northnarrow
# External audit PROC-007: R009 sanctions a root exec from a home directory
# only in an administrator's sudo session at a terminal (the lab drives the
# guest without one, and the running agent killed install.sh/uninstall.sh):
# script(1) gives sudo the pty an operator's shell would have (stdin from
# /dev/null: script forwards its stdin, the rest of this heredoc).
at_tty() { script -qec "$*" /dev/null < /dev/null; }
sudo systemctl is-active --quiet northnarrow-agent || { sudo systemctl start northnarrow-agent; sleep 3; }
sudo systemctl is-active --quiet northnarrow-watchdog || sudo systemctl start northnarrow-watchdog
key=$(for k in /root/northnarrow-admin.key /etc/northnarrow/admin.key; do sudo test -r "$k" && { echo "$k"; break; }; done)
# External audit DEP-006: the agent's own programs must go; another
# product's LSM programs (bpftrace in the lab) must stay.
own_ids=$(sudo awk '$1 ~ /^[0-9]+$/ {print $1}' /run/northnarrow/bpf-own-ids 2>/dev/null | tr '\n' ' ')
foreign_before=$(sudo bpftool prog show 2>/dev/null | grep " lsm " | grep -vcE "^(${own_ids// /|}x):" || true)
at_tty sudo ./deploy/uninstall.sh --purge --yes --grant-key "$key" 2>&1 | grep -E "uninstall.sh:|FAIL" | cut -c1-140
fail=0
for f in /usr/local/bin/northnarrow-agent /usr/local/bin/northnarrow-watchdog /usr/local/bin/nn-admin \
         /etc/systemd/system/northnarrow-agent.service /etc/systemd/system/northnarrow-watchdog.service \
         /etc/systemd/system/northnarrow-watchdog-failed.service /etc/systemd/system/northnarrow.slice \
         /etc/systemd/system/northnarrow.slice.d \
         /etc/systemd/journald@northnarrow.conf /etc/northnarrow /var/lib/northnarrow /run/northnarrow /sys/fs/bpf/northnarrow \
         /sys/fs/bpf/northnarrow-sysctl /root/northnarrow-admin.key; do
    if sudo test -e "$f"; then echo "FAIL: $f still present"; fail=1; fi
done
if [[ -n "$own_ids" ]]; then
    for id in $own_ids; do
        if sudo bpftool prog show id "$id" >/dev/null 2>&1; then echo "FAIL: own program id $id still loaded"; fail=1; fi
    done
    # lot 383: the others' (PID 1's among them) are all still there, no more
    n=$(sudo bpftool prog show 2>/dev/null | grep " lsm " | grep -vcE "^(${own_ids// /|}x):" || true)
    (( n == foreign_before )) || { echo "FAIL: foreign LSM programs $n after, $foreign_before before"; fail=1; }
else
    # lot 383: by name, not every LSM program (PID 1's stays on systemd 257+)
    n=$(. ~/northnarrow/deploy/lab/lib/our-lsm.sh && our_progs_count || echo unknown)
    [[ "$n" == 0 ]] || { echo "FAIL: $n LSM programs of ours still loaded (no bpf-own-ids: an agent older than the list)"; fail=1; }
fi
for u in northnarrow-agent northnarrow-watchdog; do
    st=$(systemctl is-active "$u" 2>/dev/null || true)
    [[ "$st" == inactive || "$st" == "" ]] || { echo "FAIL: $u is $st"; fail=1; }
done
# Lot 280a: the cgroup/sysctl judge left the root cgroup with its pins
if sudo bpftool cgroup show /sys/fs/cgroup 2>/dev/null | grep -q "nn_sysctl_guard"; then
    echo "FAIL: the cgroup/sysctl judge is still attached to the root cgroup"; fail=1
fi
# R14a: by the binary each process runs, not a name in a command line: an
# agent's worker (`northnarrow-agent --worker parse`, as northnarrow-worker)
# left behind is a NorthNarrow process too, whatever its comm.
left=$(for d in /proc/[0-9]*; do e=$(sudo readlink "$d/exe" 2>/dev/null) || continue; case "${e##*/}" in northnarrow-agent*|northnarrow-watchdog*) echo "${d#/proc/}:${e}";; esac; done)
if [[ -n $left ]]; then echo "FAIL: northnarrow process still running: $left"; fail=1; fi
if getent passwd northnarrow-worker >/dev/null || getent passwd northnarrow-scan >/dev/null || getent passwd northnarrow-export >/dev/null; then echo "FAIL: an agent account is left (northnarrow-worker / northnarrow-scan / northnarrow-export)"; fail=1; fi
(( fail == 0 )) && echo "uninstall-check: OK (host clean)"
# Bring the guest back: fresh install (new keys — the purge removed them).
sudo ./deploy/install.sh --source-tree --no-enable --profile enforcing >/tmp/nn-reinstall.log 2>&1 || { echo "FAIL: reinstall after purge failed"; tail -20 /tmp/nn-reinstall.log; exit 1; }
# External audit DEP-001: the bootstrap private key is written outside
# /etc/northnarrow
sudo test -s /root/northnarrow-admin.key || { echo "FAIL: no bootstrap key at /root/northnarrow-admin.key"; fail=1; }
if sudo test -e /etc/northnarrow/admin.key; then echo "FAIL: a private key in /etc/northnarrow"; fail=1; fi
sudo systemctl daemon-reload && sudo systemctl enable --now northnarrow-agent >/dev/null 2>&1 && sleep 3 && sudo systemctl enable --now northnarrow-watchdog >/dev/null 2>&1
echo "reinstalled: agent=$(systemctl is-active northnarrow-agent) watchdog=$(systemctl is-active northnarrow-watchdog)"
[[ "$(systemctl is-active northnarrow-agent)" == active ]] || fail=1
exit $fail
REMOTE
}

# External audit LAB-026 (NN-AUD-416, lab PR 206): the nightly ran none of
# the security checks. They run on the fresh install, before the steps that
# replace or remove it; each one starts the units it finds stopped (a gate
# leaves the agent stopped), and NN_LAB_NIGHTLY_SKIP skips any of them.
NIGHTLY_SECURITY_STEPS="tamper-check pkgmgr-check open-sensor-check fim-reuse-check btrfs-check overlay-check"
NIGHTLY_STEPS="check sync build test-e2e test-ignored install $NIGHTLY_SECURITY_STEPS respawn-check upgrade-check uninstall-check"

nightly_run_step() {
    local step=$1 logf=$2 t0 rc
    t0=$(date +%s)
    set +e
    # Subshell: a `die` inside a step must end THAT step (rc=1), not
    # the whole nightly before the report is written.
    ( case "$step" in
        check)         cmd_check ;;
        sync)          cmd_sync ;;
        build)         cmd_build ;;
        test-e2e)      cmd_test_e2e ;;
        test-ignored)  cmd_test_ignored ;;
        install)       cmd_install ;;
        tamper-check)  cmd_tamper_check ;;
        pkgmgr-check)  cmd_pkgmgr_check ;;
        open-sensor-check) cmd_open_sensor_check ;;
        fim-reuse-check) cmd_fim_reuse_check ;;
        btrfs-check)   cmd_btrfs_check ;;
        overlay-check) cmd_overlay_check ;;
        respawn-check) cmd_respawn_check ;;
        upgrade-check) cmd_upgrade_check ;;
        uninstall-check) cmd_uninstall_check ;;
        *)             echo "unknown step $step"; false ;;
    esac ) >"$logf" 2>&1
    rc=$?
    set -e
    NIGHTLY_RC[$step]=$rc
    NIGHTLY_SECS[$step]=$(( $(date +%s) - t0 ))
    return 0
}

# The lines of each step's log the report collects: test summaries and
# counts, every check's own verdict, and the anti-tamper rows that are not
# OK (a deviation, a known gap, a case not applicable here).
NIGHTLY_RESULT_LINES='^test result|panicked at|FAIL:|^FAIL |^count ok:|(respawn|upgrade|uninstall|pkgmgr)-check: |^anti-tamper check:|^\| [^|]+ \|.*\| (DEVIATION|KNOWN GAP|N/A)[^|]*\|$|^open-sensor check:|^(PASS|NOT RUN) |^(btrfs|overlay)-check: (PASS|FAIL|N/A|NOT RUN)'

# >>> nightly-status (xtask/tests/lab_scripts.rs runs this block)
# A step's status (lab PR 206): exit 0 is "ok" only for a step that ran. A
# check that says it does not apply here (btrfs-check on a kernel without
# btrfs: "btrfs-check: N/A …", exit 0) is N/A, and a NOT RUN fails whatever
# its exit status.
nightly_status() {   # <rc> <step log>
    local rc=$1 log=$2 na
    if [[ $rc == -1 ]]; then echo '⏭ skipped'; return; fi
    if grep -qE '(^|: )NOT RUN' "$log" 2>/dev/null; then echo "❌ not run (rc=$rc)"; return; fi
    if [[ $rc != 0 ]]; then echo "❌ rc=$rc"; return; fi
    na=$(grep -m1 -oE '^[a-z-]+( check)?: N/A.*' "$log" 2>/dev/null | tr '|' '/' | cut -c1-80 || true)
    if [[ -n $na ]]; then echo "➖ $na"; else echo '✅ ok'; fi
}
# <<< nightly-status

cmd_nightly() {
    local stamp report_dir report
    stamp=$(date +%Y%m%d-%H%M%S)
    report_dir="$LAB_DIR/reports/$stamp"
    mkdir -p "$report_dir"
    report="$LAB_DIR/reports/$stamp.md"
    declare -A NIGHTLY_RC NIGHTLY_SECS
    local skip=" ${NN_LAB_NIGHTLY_SKIP:-} "

    # Record the revision NOW: later steps sync the working tree as it is
    # at this moment, and HEAD may move while the run is in progress.
    local rev
    rev=$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo '?')
    [[ -n "$(git -C "$REPO" status --porcelain 2>/dev/null)" ]] && rev="$rev+dirty"
    log "nightly $stamp @ $rev — logs in $report_dir"
    if ! vm_running || [[ ! -s $KNOWN_HOSTS ]]; then
        log "guest not running (or its host key not recorded) — bringing it up"
        if ! cmd_up >"$report_dir/up.log" 2>&1; then
            printf '# nn-lab nightly %s — FAILED at `up`\n\nSee %s/up.log\n' "$stamp" "$report_dir" > "$report"
            log "up failed; report: $report"
            return 1
        fi
    fi
    for step in $NIGHTLY_STEPS; do
        if [[ "$skip" == *" $step "* ]]; then
            NIGHTLY_RC[$step]=-1; NIGHTLY_SECS[$step]=0
            continue
        fi
        log "step: $step"
        nightly_run_step "$step" "$report_dir/$step.log"
        log "step: $step → rc=${NIGHTLY_RC[$step]} (${NIGHTLY_SECS[$step]}s)"
    done
    if [[ "${NN_LAB_NIGHTLY_DOWN:-0}" == "1" ]]; then
        cmd_down >/dev/null 2>&1 || true
    fi

    local failed=0
    {
        printf '# nn-lab nightly %s\n\n' "$stamp"
        printf -- '- repo: `%s` @ `%s`\n' "$REPO" "$rev"
        printf -- '- distro: `%s`%s\n' "$DISTRO" "${LOCKDOWN:+ (NN_LAB_LOCKDOWN=$LOCKDOWN)}"
        printf -- '- base image: %s\n' "$(lab_image_summary)"
        printf -- '- guest: `%s`\n\n' "$(vssh 'uname -r; cat /sys/kernel/security/lsm; echo; cat /sys/kernel/security/lockdown' 2>/dev/null | tr '\n' ' ')"
        printf '| step | status | seconds |\n|---|---|---|\n'
        for step in $NIGHTLY_STEPS; do
            local rc=${NIGHTLY_RC[$step]:--1} st
            st=$(nightly_status "$rc" "$report_dir/$step.log")
            [[ $st == ❌* ]] && failed=1
            printf '| %s | %s | %s |\n' "$step" "$st" "${NIGHTLY_SECS[$step]:-0}"
        done
        printf '\n## test results\n\n```\n'
        for step in $NIGHTLY_STEPS; do
            [[ -f "$report_dir/$step.log" ]] || continue
            grep -E "$NIGHTLY_RESULT_LINES" "$report_dir/$step.log" 2>/dev/null | cut -c1-160 | sed "s/^/$step: /" || true
        done
        printf '```\n\nLogs: `%s/`\n' "$report_dir"
    } > "$report"
    log "report: $report"
    cat "$report" >&2
    ln -sfn "$report" "$LAB_DIR/reports/latest.md"
    return $failed
}

# The header comment, line 2 up to the first line that is not a comment
# (external audit LAB-026: a fixed `2,36p` cut the usage block in half).
cmd_help() { awk 'NR == 1 { next } !/^#/ { exit } { sub(/^# ?/, ""); print }' "${BASH_SOURCE[0]}"; }

case "${1:-help}" in
    up)            cmd_up ;;
    provision-check) vm_running || die "guest is not running (nn-lab.sh up)"; guest_provision_check ;;
    check)         cmd_check ;;
    sync)          cmd_sync ;;
    build)         cmd_build ;;
    test-e2e)      cmd_test_e2e ;;
    test-ignored)  cmd_test_ignored ;;
    install)       cmd_install ;;
    respawn-check) cmd_respawn_check ;;
    upgrade-check) cmd_upgrade_check ;;
    uninstall-check) cmd_uninstall_check ;;
    tamper-check)  cmd_tamper_check ;;
    overhead)      shift; cmd_overhead "$@" ;;
    perf)          shift; cmd_perf "$@" ;;
    pkgmgr-check)  cmd_pkgmgr_check ;;
    pkg-check)     cmd_pkg_check ;;
    release-check) shift; cmd_release_check "$@" ;;
    rpm-release-check) shift; cmd_rpm_release_check "$@" ;;
    sensor-feasibility) shift; cmd_sensor_feasibility "$@" ;;
    verifier-check) shift; cmd_verifier_check "$@" ;;
    btrfs-check)   cmd_btrfs_check ;;
    overlay-check) cmd_overlay_check ;;
    open-sensor-check) cmd_open_sensor_check ;;
    exec-sensor-check) cmd_exec_sensor_check ;;
    execq-check) cmd_execq_check ;;
    net-check)     cmd_net_check ;;
    malsim-exec-check) cmd_malsim_exec_check ;;
    policy-check)  cmd_policy_check ;;
    exempt-check)  cmd_exempt_check ;;
    inject-check)  cmd_inject_check ;;
    tracker-gap-check) cmd_tracker_gap_check ;;
    tracker-persist-check) cmd_tracker_persist_check ;;
    fork-cost)     cmd_fork_cost ;;
    sysctl-check)  cmd_sysctl_check ;;
    switches-check) cmd_switches_check ;;
    foreign-bpf-check) cmd_foreign_bpf_check ;;
    host-deny-check) cmd_host_deny_check ;;
    bpf-content-check) cmd_bpf_content_check ;;
    cpu-confine-check) cmd_cpu_confine_check ;;
    own-pins-check) cmd_own_pins_check ;;
    selftest-check) cmd_selftest_check ;;
    deny-selftest-check) cmd_deny_selftest_check ;;
    test-one)      shift; cmd_test_one "$@" ;;
    dns-sensor-check) cmd_dns_sensor_check ;;
    ransom-check)  shift; cmd_ransom_check "$@" ;;
    corpus)        shift; cmd_corpus "$@" ;;
    fim-reuse-check) cmd_fim_reuse_check ;;
    ssh)           shift; cmd_ssh "$@" ;;
    status)        cmd_status ;;
    trust-host-key) cmd_trust_host_key ;;
    down)          cmd_down ;;
    snapshot)      cmd_snapshot "${2:-}" ;;
    grow-disk)     cmd_grow_disk "${2:-}" ;;
    restore)       cmd_restore "${2:-}" ;;
    destroy)       cmd_destroy ;;
    verify-image)  cmd_verify_image ;;
    image-info)    cmd_image_info ;;
    fetch-image)   cmd_fetch_image ;;
    nightly)       cmd_nightly ;;
    soak)          shift; cmd_soak "$@" ;;
    help|-h|--help) cmd_help ;;
    *) die "unknown command '$1' (nn-lab.sh help)" ;;
esac
