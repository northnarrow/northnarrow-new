#!/usr/bin/env bash
# NorthNarrow — endpoint detection and response for Linux: install (born as
# the Tappa 7 task 6 Watchdog W7 skeleton).
#
# Copies the release-mode agent + watchdog binaries to
# /usr/local/bin/ and the two systemd unit files to
# /etc/systemd/system/, then `daemon-reload`s. Lot 341 (alpha 2/4): a fresh
# install then starts both units and enables them at boot (`enable --now`;
# --no-enable leaves them stopped), in the `alpha` profile — observe-only,
# every verdict recorded with what it would have done (--profile enforcing
# for an enforcing install) — and prints a short summary: the profile, where
# the records are, how to see the status and how to uninstall. A host the
# release cannot run on (architecture, init system, kernel BTF, a kernel the
# agent does not support, the BPF LSM off) is refused before anything
# changes, with what to do.
#
# Usage:
#   sudo ./deploy/install.sh [--profile alpha|enforcing] [--no-enable]
#
# Assumes `cargo xtask build --release` has already run and produced
# ./target/release/{northnarrow-agent,northnarrow-watchdog,nn-admin,northnarrow-scan}.
# Use xtask, NOT a bare `cargo build`: xtask compiles the eBPF object
# (separate nightly/bpfel toolchain) and the userland in one step, and
# stamps the object so crates/nn-linux/build.rs can prove it is fresh. A plain
# `cargo build` does NOT rebuild the eBPF object and cannot produce an
# installable agent — the build fails on a stale/unstamped object.
# Pre-flights every step (including eBPF object freshness, see
# require_fresh_ebpf) so an incomplete or stale invocation surfaces an
# actionable error instead of leaving a half-installed / silently-stale
# system.
#
# Tappa 10.6 (D8) deploy-surface verification — NO install change needed:
#   - D1 grew ProcessSpawnRaw by strict APPEND. The kernel↔userland wire
#     is bytemuck Pod and the eBPF object is embedded in + rebuilt
#     atomically with the agent binary this script installs — and that
#     atomicity is now ENFORCED, not assumed: `cargo xtask build` stamps
#     the eBPF object with a source-closure hash, `crates/nn-linux/build.rs`
#     refuses to embed a stale/unstamped object (fail-loud at build), the
#     agent refuses to start on a placeholder (boot preflight), and
#     require_fresh_ebpf below refuses to install an agent older than its
#     object. So there is no on-disk wire-format compatibility step AND
#     no way for a stale object to reach a running host. (A bytemuck size
#     check alone could not catch the dangerous case — a new field carved
#     from reclaimed padding keeps the size identical; the provenance
#     stamp is what closes it. See ebpf-guard/ + docs/design.)
#   - D2 added kernel reads (argv via mm->arg_start, parent context) to
#     the EXISTING `sched_process_exec` tracepoint — no new BPF program,
#     map, pin, or LSM hook, so the bpffs / `lsm=…,bpf` prerequisites
#     (steps 3-4 below) are unchanged.
#   - D3-D7 are userland-only (correlation store, CHAIN-004..008, the
#     LLM advisor's process_template, removed in Wave 4). They add NO new
#     config file: R011-R017 reuse
#     `process-comm-allowlist.v1` and the chain rules need none.
#   Engine grew 62 → 67 rules; that is internal to the agent binary and
#   needs no operator action.

set -euo pipefail
# >>> test_only_env (the same text in install.sh and uninstall.sh; xtask/tests/install_scripts.rs keeps them equal)
# The fix round of #658 (item 7): the settings only the test harness gives
# (it runs these scripts as its own user, their root check left out) are
# never honoured on a real host: there (root) one found in the environment
# is ignored, said on a line. A package hook's or an operator's layout
# (NN_HOST_ENV) is honoured — the agent judges every request on its own, a
# wrong one only makes the run fail — and so are the runs' own markers,
# each failing closed when forged: NN_WINDOW_GENERATION (window-run's; the
# agent refuses a stop or a lease outside that window), NN_WINDOW_RUN_AGAIN
# and NN_CLEAN_ENV (a forged one only refuses the window), and
# NN_STARTED_FOR_WINDOW (honoured only when it names the running agent's
# own main pid).
NN_HOST_ENV=(REPO_ROOT TARGET_DIR BIN_DIR UNIT_DIR EXPORT_DIR NN_AUDIT_GROUP)
NN_TEST_ENV=(DROPIN_ROOT ETC_DIR STATE_DIR BPFFS_ROOT RUN_DIR JOURNALD_NS_CONF JOURNALD_NS_RUNTIME UPGRADE_TXN_ROOT
    HEALTH_TIMEOUT ROLLBACK_MARKER ROLLBACK_REFUSED PKG_RESTART_FILE HOST_BTF HOST_LSM HOST_SYSTEMD_DIR HOST_OS_RELEASE HOST_BPFFS
    LOGIN_DEFS PROC_ROOT NFT_DIRS ADMIN_SOCKET ADMIN_SOCKET_WAIT BCC_TOOL_GLOBS BPF_TOOL_PATH OWN_IDS_FILE
    LSM_DRAIN_TIMEOUT ENABLE_LINK_ROOT STAGE_ROOT FINISH_DIR ANSWER_TIMEOUT SELF_SCRIPT HANDOVER_EXIT_WAIT PKG_HANDOVER_FILE PKG_ROLLED_BACK_FILE)
NN_TEST_HARNESS=0
if [[ $EUID -ne 0 ]]; then
    NN_TEST_HARNESS=1
else
    for nn_v in "${NN_TEST_ENV[@]}"; do
        if [[ -v $nn_v ]]; then
            echo "${0##*/}: ignoring $nn_v from the environment (a test harness setting, never a real host's)" >&2
            unset "$nn_v"
        fi
    done
    unset nn_v
fi
# <<< test_only_env
# Lot 2.4a: this script's own path and arguments, for a run again under the
# window per process tree (the tree_window block below), and the settings
# such a run keeps (a test holds every `NAME=${NAME:-…}` below in the list).
NN_ARGS=("$@")
NN_SCRIPT_PATH=$(readlink -f -- "$0")
NN_SCRIPT_ENV=(REPO_ROOT TARGET_DIR BIN_DIR UNIT_DIR DROPIN_ROOT ETC_DIR STATE_DIR BPFFS_ROOT RUN_DIR
    JOURNALD_NS_CONF UPGRADE_TXN_ROOT HEALTH_TIMEOUT ROLLBACK_MARKER ROLLBACK_REFUSED PKG_RESTART_FILE NN_AUDIT_GROUP HOST_BTF
    HOST_LSM HOST_SYSTEMD_DIR HOST_OS_RELEASE HOST_BPFFS LOGIN_DEFS PROC_ROOT NFT_DIRS ADMIN_SOCKET
    ADMIN_SOCKET_WAIT BCC_TOOL_GLOBS BPF_TOOL_PATH OWN_IDS_FILE LSM_DRAIN_TIMEOUT EXPORT_DIR ENABLE_LINK_ROOT
    STAGE_ROOT HANDOVER_EXIT_WAIT PKG_HANDOVER_FILE PKG_ROLLED_BACK_FILE)
# (a real host's run again keeps its layout only: test_only_env above)
(( ${NN_TEST_HARNESS:-1} )) || NN_SCRIPT_ENV=("${NN_HOST_ENV[@]}")
NN_REEXEC_ARGS=()

# ── configuration ───────────────────────────────────────────────────
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
TARGET_DIR=${TARGET_DIR:-"$REPO_ROOT/target/release"}
BIN_DIR=${BIN_DIR:-/usr/local/bin}
UNIT_DIR=${UNIT_DIR:-/etc/systemd/system}
# Operator drop-ins always live in /etc, whatever directory holds the unit
# files themselves (a package ships them in /usr/lib/systemd/system).
DROPIN_ROOT=${DROPIN_ROOT:-/etc/systemd/system}
ETC_DIR=${ETC_DIR:-/etc/northnarrow}
STATE_DIR=${STATE_DIR:-/var/lib/northnarrow}
# The agent's bpffs pin root (the same override as uninstall.sh).
BPFFS_ROOT=${BPFFS_ROOT:-/sys/fs/bpf/northnarrow}
# The agent's runtime directory (the units' RuntimeDirectory=northnarrow) and
# the journald namespace config the units' LogNamespace= reads.
RUN_DIR=${RUN_DIR:-/run/northnarrow}
JOURNALD_NS_CONF=${JOURNALD_NS_CONF:-/etc/systemd/journald@northnarrow.conf}
# Lab PR 220: the transactional upgrade ("upgrade transaction" below). The
# copies of every file a run replaces live here until the run is over —
# outside the agent's own directories, which its hooks protect.
UPGRADE_TXN_ROOT=${UPGRADE_TXN_ROOT:-/var/lib/northnarrow-upgrade}
# lot 2.4c: a package transaction's state (its pre-unpack hook to its
# configure step), and the record of one this host rolled back
PKG_HANDOVER_FILE=${PKG_HANDOVER_FILE:-$UPGRADE_TXN_ROOT/package-handover}
PKG_ROLLED_BACK_FILE=${PKG_ROLLED_BACK_FILE:-$UPGRADE_TXN_ROOT/package-rolled-back}
# How long the restarted units have to prove their health (upgrade_health_check).
HEALTH_TIMEOUT=${HEALTH_TIMEOUT:-60}
# What a rolled-back upgrade leaves for the restored agent to sign
# (crates/nn-linux/src/upgrade_rollback.rs, DEFAULT_MARKER_PATH).
ROLLBACK_MARKER=${ROLLBACK_MARKER:-$RUN_DIR/upgrade-rolled-back.json}
# Lot 2.8i (the review of #689): what the boot-time step leaves for the
# agent when it refuses a pending rollback (REFUSED_MARKER_PATH), and the
# step's name in $ETC_DIR (PENDING_STEP_PATH; the "rollback_step" block).
ROLLBACK_REFUSED=${ROLLBACK_REFUSED:-$RUN_DIR/upgrade-rollback-refused.json}
ROLLBACK_STEP_NAME=upgrade-rollback.sh

AGENT_BIN="$TARGET_DIR/northnarrow-agent"
WATCHDOG_BIN="$TARGET_DIR/northnarrow-watchdog"

# ── arguments ─────────────────────────────────────────────────────────
# --upgrade: the host already runs NorthNarrow. With the units active the
# anti-tamper layer denies every write this script makes (PROTECTED_INODES
# covers the binaries, the units and /etc/northnarrow; task_kill denies
# signals), so an in-place upgrade must: stop the watchdog FIRST (or it
# respawns the agent), stop the agent, drop the bpffs pin root so the LSM
# programs detach, wait until the agent's own programs are unloaded
# (wait_own_programs_unloaded), install, then start the units that were
# running. Keys, agent_id, the audit chain
# and every chain log are preserved — install.sh never touches them.
# Lab PR 220: the upgrade is a transaction ("upgrade transaction" below):
# every file it replaces is copied first, binaries and units are switched by
# rename, the restarted units must pass a health check
# (upgrade_health_check), and any failure after the stop restores the
# copies and starts the previous units again.
UPGRADE=0
GRANT_KEY=
# the tree's agent's digest from its verified MANIFEST.sha256 (stage_tree_agent)
TREE_AGENT_SHA=""
# External audit DEP-001: where a fresh install writes the private half of
# the bootstrap admin key. Never under /etc/northnarrow or the state dir:
# those are the product's own trees (backed up, kept in etckeeper, read by
# tooling that would pick a key up from there), and the key must leave the
# host anyway — the agent reports it for as long as it stays.
ADMIN_KEY_OUT=/root/northnarrow-admin.key
# Package maintainer scripts (deploy/release/mk-packages.sh) drive this
# script in two halves around the package manager's own file copy:
#   --package-stop       before unpack/removal: stop the units, drop the pin
#                        root, remember which units ran (/run/northnarrow-pkg-restart)
#   --package-configure  after unpack: configure the host, restart them and
#                        check their health (lab PR 220; --defer-health-check
#                        leaves the check to the rpm %posttrans)
#   --package-verify     rpm %posttrans: that health check, once the whole
#                        transaction is over
#   --package-prepare    lot 2.4c, the pre-unpack hook of an upgrade: with a
#                        running agent that takes successors, back the files
#                        up and keep it running through the unpack (its
#                        hooks stay enforcing); --package-configure then
#                        hands them over. Else as --package-stop.
# All three run with BIN_DIR=/usr/bin UNIT_DIR=/usr/lib/systemd/system and
# REPO_ROOT=/usr/share/northnarrow (the package's data tree).
MODE=full
PKG_RESTART_FILE=${PKG_RESTART_FILE:-/run/northnarrow-pkg-restart}
PKG_PREPARE=0
DEFER_HEALTH=0
VERIFY=1
# Lab PR 220: a release tree installs only at "attested" — the default, so
# REQUIRE_ATTESTATION starts at 1 and only --allow-unverified (or
# --allow-manifest-only) or --no-verify clears it. --require-attestation is
# accepted (the default) and makes a contradiction with them a usage error.
REQUIRE_ATTESTATION=1
REQUIRE_ATTESTATION_FLAG=0
# External audit DEP-007: the release checks no longer step down on their
# own. A tree without MANIFEST.sha256 is refused unless --source-tree says it
# is one. Lab PR 220 (static review of baf4c25 P0 C-45 / G-07): a release
# tree installs only when its SLSA provenance attestation verifies — an
# unsigned SHA256SUMS next to the tarball, or the tree's own MANIFEST.sha256,
# proves nothing about where it was built. Lot 354: a SHA256SUMS whose
# SHA256SUMS.asc is a good signature by the release key is accepted too
# ("signed-checksums"). --allow-unverified accepts less (and a source
# tree); --allow-manifest-only is its former, narrower name.
# The flag that accepted the lower level is logged (stderr and the system
# log, auth.warning), recorded in the install manifest (verify_override) and
# reported by `nn-admin host-check`.
SOURCE_TREE=0
ALLOW_UNVERIFIED=0
UNVERIFIED_FLAG=""
VERIFY_OVERRIDE=""
ATTEST_FAILURE=""
TARBALL=""
SUMS=""
ATTEST_BUNDLE=""
# Lab follow-up (lab PR 165): a host without nftables is refused unless
# --without-nftables; the flag is recorded in the install manifest
# (prerequisite_overrides) and reported by `nn-admin host-check`.
WITHOUT_NFT=0
PREREQ_OVERRIDES=()
# External audit EVD-019 (NN-AUD-281): the group that may read the audit log
# and the head anchor besides root — a log shipper's. Empty: each file keeps
# the group it has (root on a default install); every upgrade keeps it.
AUDIT_GROUP=${NN_AUDIT_GROUP:-}
# Lab PR 222: the copy-on-first-write guard's drop-in (CAP_SYS_ADMIN for its
# fanotify permission events). keep = leave an installed one in place
# (refreshed), 1 = install it, 0 = remove it.
COW_GUARD=keep
# The re-review of #497 (RR2): drop-ins of our units' directories this
# release's agent would quarantine are listed and the run refused, unless
# the operator accepts their move (own_dropins_preflight).
ACCEPT_DROPIN_QUARANTINE=0
# Lot 341 (alpha 2/4): the response profile a fresh install records in the
# install manifest (`alpha` unless --profile enforcing; an existing install
# keeps its own: switching is a signed `nn-admin config overlay set
# profile`), and whether a fresh install starts the units and enables them
# at boot (--no-enable clears it).
PROFILE=""
ENABLE_AT_BOOT=1
# Lot 341 (the review of #550, F2): a foreign tracing BPF program's load is
# refused under every profile — `bpf_send_signal` kills the agent past its
# task_kill hook. A tester who runs bpftrace or BCC names the loaders at
# install time: signed `bpf-loader-allow` lines (--allow-bpf-tools: the
# packaged bpftrace and the interpreter of BCC's tools; --allow-bpf-loader
# PATH: any executable), applied through the started agent with the
# install's key.
ALLOW_BPF_TOOLS=0
ALLOW_BPF_LOADERS=()
# The host facts the support check reads (overridable for its tests).
HOST_BTF=${HOST_BTF:-/sys/kernel/btf/vmlinux}
HOST_LSM=${HOST_LSM:-/sys/kernel/security/lsm}
HOST_SYSTEMD_DIR=${HOST_SYSTEMD_DIR:-/run/systemd/system}
HOST_OS_RELEASE=${HOST_OS_RELEASE:-/etc/os-release}
HOST_BPFFS=${HOST_BPFFS:-/sys/fs/bpf}
while [[ $# -gt 0 ]]; do
    case "$1" in
        --upgrade) UPGRADE=1 ;;
        --grant-key) GRANT_KEY=$2; shift ;;
        --admin-key-out) ADMIN_KEY_OUT=$2; shift ;;
        --package-stop) MODE=stop ;;
        --package-prepare) MODE=stop; PKG_PREPARE=1 ;;
        --package-configure) MODE=configure ;;
        --package-verify) MODE=verify ;;
        --defer-health-check) DEFER_HEALTH=1 ;;
        --tarball) TARBALL=$2; shift ;;
        --sums) SUMS=$2; shift ;;
        --attestation) ATTEST_BUNDLE=$2; shift ;;
        --require-attestation) REQUIRE_ATTESTATION_FLAG=1 ;;
        --source-tree) SOURCE_TREE=1 ;;
        --allow-unverified) ALLOW_UNVERIFIED=1; UNVERIFIED_FLAG=--allow-unverified ;;
        --allow-manifest-only) ALLOW_UNVERIFIED=1; UNVERIFIED_FLAG=${UNVERIFIED_FLAG:---allow-manifest-only} ;;
        --no-verify) VERIFY=0 ;;
        --without-nftables) WITHOUT_NFT=1 ;;
        --audit-group) AUDIT_GROUP=$2; shift ;;
        --cow-guard) COW_GUARD=1 ;;
        --no-cow-guard) COW_GUARD=0 ;;
        --accept-dropin-quarantine) ACCEPT_DROPIN_QUARANTINE=1 ;;
        --profile) PROFILE=${2:-}; shift ;;
        --no-enable) ENABLE_AT_BOOT=0 ;;
        --allow-bpf-tools) ALLOW_BPF_TOOLS=1 ;;
        --allow-bpf-loader) ALLOW_BPF_LOADERS+=("${2:-}"); shift ;;
        -h|--help)
            echo "usage: sudo $0 [--upgrade --grant-key KEY] [--tarball FILE] [--sums FILE] [--attestation BUNDLE]"
            echo "                 [--source-tree | --allow-unverified | --no-verify] [--without-nftables]"
            echo "  --upgrade              stop the running units, replace binaries/units/configs, restart them and"
            echo "                         check their health; on any failure the previous files are restored and the"
            echo "                         previous units started again (exit 3; 4 when that could not be completed)"
            echo "  --grant-key KEY        admin key with the trusted-installer role (opens the window an upgrade needs,"
            echo "                         and the new agent's window for a rollback): required by --upgrade"
            echo "  --admin-key-out PATH   fresh install: where to write the bootstrap admin PRIVATE key"
            echo "                         (default /root/northnarrow-admin.key; never under $ETC_DIR) — move it offline"
            echo "  --tarball FILE         the release tarball this tree was extracted from (default: ../<tree>.tar.gz)"
            echo "  --sums FILE            SHA256SUMS of the release (default: next to the tarball); its signature,"
            echo "                         FILE.asc, is read next to it"
            echo "  --attestation BUNDLE   offline Sigstore bundle for the tarball (gh attestation download)"
            echo "  A release tree installs only when the tree is the tarball's and the tarball's SLSA provenance"
            echo "  attestation verifies (gh 2.49+, or cosign with --attestation; recorded as 'attested') or, with no"
            echo "  attestation verifier on the host, SHA256SUMS.asc next to SHA256SUMS is a good signature by the"
            echo "  release key (gpgv; recorded as 'signed-checksums') (--require-attestation: the default)."
            echo "  --allow-unverified     install a tree neither check verified, or a build from source"
            echo "                         (lab, development): logged, recorded as 'checksums', 'manifest' or"
            echo "                         'source-tree' with the flag (--allow-manifest-only: its former name)."
            echo "                         It means: nothing proved this tree is the project's release. Do not use it"
            echo "                         to get past a refusal of a downloaded release: verify the download first"
            echo "                         (docs/operator/INSTALL_UPGRADE_UNINSTALL.md §5 has a way without gh)"
            echo "  --source-tree          the tree is a build from source (cargo xtask build --release), not a"
            echo "                         release: install it without MANIFEST.sha256 (recorded as 'source-tree')"
            echo "  --no-verify            skip every release check (dev only; recorded as 'unverified')"
            echo "  --cow-guard            add the copy-on-first-write drop-in (CAP_SYS_ADMIN, CAP_CHOWN, CAP_FOWNER;"
            echo "                         EXPERIMENTAL; the guard stays off without a signed cow-guard.local)"
            echo "  --no-cow-guard         remove that drop-in"
            echo "  --accept-dropin-quarantine"
            echo "                         move the drop-ins of the agent's own unit directories this release's"
            echo "                         agent judges harmful to /var/lib/northnarrow/quarantine/dropins (without"
            echo "                         it the run lists them and is refused, nothing changed)"
            echo "  --audit-group GROUP    existing group that may read $ETC_DIR/audit.log and chain_heads.json"
            echo "                         besides root (a log shipper; NN_AUDIT_GROUP too). Kept by later upgrades"
            echo "  The flag that accepted a lower level is logged (auth.warning), recorded in the"
            echo "  install manifest and reported by nn-admin host-check."
            echo "  --without-nftables     install on a host without nft (nftables): the agent's per-process"
            echo "                         outbound block then cannot work (recorded in the install manifest)"
            echo "  --profile alpha|enforcing"
            echo "                         fresh install: the response profile (default alpha: observe-only, every"
            echo "                         verdict recorded with what it would have done, nothing of the users' killed,"
            echo "                         blocked or quarantined; the host's integrity and the agent's self-protection"
            echo "                         stay enforced, foreign tracing BPF programs and untrusted modules refused"
            echo "                         included). An installed agent keeps its profile: switch it with a signed"
            echo "                         nn-admin config overlay set profile"
            echo "  --no-enable            fresh install: do not start the units nor enable them at boot"
            echo "                         (default: systemctl enable --now, then a health check)"
            echo "  --allow-bpf-tools      fresh install, started: let bpftrace and BCC's tools load tracing BPF"
            echo "                         programs (kprobe, tracepoint, perf_event, raw_tracepoint, tracing) — signed"
            echo "                         bpf-loader-allow lines for this host's bpftrace and the interpreter BCC's tools"
            echo "                         run under, applied with the install's key. RISK: the kernel knows a loader by"
            echo "                         its executable only, so BCC's line is the Python interpreter's — ANY root"
            echo "                         script run by python3 (and anything bpftrace is given) may then load those"
            echo "                         types: a tracing program can read the memory of every process, the agent's"
            echo "                         included. The agent still refuses fmod_ret programs and any program that"
            echo "                         calls bpf_send_signal, bpf_probe_write_user or bpf_override_return (the ones"
            echo "                         that would kill or blind it), whoever loads it"
            echo "                         (docs/operator/ALPHA_PROFILE.md §1.2). A tester's choice, for a test host"
            echo "  --allow-bpf-loader PATH"
            echo "                         the same for one executable (absolute path; repeatable). A script (#!) is"
            echo "                         not one: the kernel sees its interpreter, so name that"
            echo "  -h, --help             this help"
            echo "  For the package manager's hooks only (the .deb and .rpm call them; not for a manual install):"
            echo "  --package-stop         stop the running units before the package manager replaces the files"
            echo "  --package-prepare      an upgrade's pre-unpack step: keep a running agent through the unpack when it can hand over"
            echo "  --package-configure    install the units and configuration the package put in place, and start them"
            echo "  --package-verify       check the started agent's health after a package transaction"
            echo "  --defer-health-check   with --package-configure: leave the health check to --package-verify"
            echo "Exit codes: 0 done; 1 refused or failed, nothing changed (a check, a verification, a"
            echo "  prerequisite); 2 a usage error (an unknown or conflicting option); 3 an upgrade rolled back:"
            echo "  the previous version runs again; 4 an upgrade whose rollback could not be completed (the"
            echo "  message says how to finish it); 5 refused, nothing changed: this host's /etc/ld.so.preload"
            echo "  makes every program load a library, and the agent and its watchdog refuse to start with one"
            echo "  (an empty list, or one that names no existing file, is only noted); 129, 130, 143"
            echo "  interrupted by a signal (HUP, INT, TERM)."
            echo "Full guide: docs/operator/INSTALL_UPGRADE_UNINSTALL.md"
            exit 0 ;;
        *) echo "install.sh: unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done
if (( REQUIRE_ATTESTATION_FLAG )) && { (( ALLOW_UNVERIFIED )) || (( ! VERIFY )); }; then
    echo "install.sh: --require-attestation contradicts ${UNVERIFIED_FLAG:---no-verify}" >&2
    exit 2
fi
if (( ALLOW_UNVERIFIED )) || (( ! VERIFY )); then
    REQUIRE_ATTESTATION=0
fi
if [[ -n "$PROFILE" && "$PROFILE" != alpha && "$PROFILE" != enforcing ]]; then
    echo "install.sh: --profile $PROFILE: alpha or enforcing" >&2
    exit 2
fi
if (( ALLOW_BPF_TOOLS )) || (( ${#ALLOW_BPF_LOADERS[@]} )); then
    # Lot 341 (the review of #550, F2): the lines are applied through the
    # agent this run starts — refused, before anything changes, where none is
    if [[ $MODE != full ]] || (( UPGRADE )) || (( ! ENABLE_AT_BOOT )); then
        echo "install.sh: --allow-bpf-tools / --allow-bpf-loader go with a fresh install this run starts" >&2
        echo "install.sh: (not --upgrade, --no-enable or a package step); on a running agent sign the lines" >&2
        echo "install.sh: yourself: docs/operator/RULE_POLICY.md §2.5 (nn-admin policy set). Nothing was changed." >&2
        exit 2
    fi
fi
if (( DEFER_HEALTH )) && [[ $MODE != configure ]]; then
    echo "install.sh: --defer-health-check goes with --package-configure only" >&2
    exit 2
fi
if [[ -n "$AUDIT_GROUP" ]]; then
    if [[ ! "$AUDIT_GROUP" =~ ^[A-Za-z_][A-Za-z0-9_.-]*$ ]] || ! getent group "$AUDIT_GROUP" >/dev/null; then
        echo "install.sh: --audit-group $AUDIT_GROUP: no such group — create it first (groupadd --system <name>)" >&2
        exit 2
    fi
fi
if [[ $MODE != full ]]; then
    # The package manager verified and placed the files; there is no tree
    # to verify and nothing to copy. The trusted-installer key comes from
    # --grant-key or NN_GRANT_KEY only, or the operator opens the window
    # before the package command. External audit DEP-001: a bootstrap key
    # left on the host is never picked up on its own — that made every
    # package upgrade suspend the anti-tamper with whatever key root could
    # read.
    VERIFY=0
    GRANT_KEY=${GRANT_KEY:-${NN_GRANT_KEY:-}}
fi
case "$ADMIN_KEY_OUT" in
    "$ETC_DIR"|"$ETC_DIR"/*|"$STATE_DIR"|"$STATE_DIR"/*|/etc/northnarrow/*|/var/lib/northnarrow/*)
        echo "install.sh: --admin-key-out $ADMIN_KEY_OUT is inside NorthNarrow's own directories — refused" >&2
        echo "install.sh: (external audit DEP-001): write the private key elsewhere and move it offline." >&2
        exit 2 ;;
esac
# Beta Step 4c: nn-admin is the operator's COMBAT-release / admin tool.
# It must be on-host so an operator can unlock COMBAT, and install.sh
# uses it below to bootstrap admin.pub on a fresh install (issue #124).
NN_ADMIN_BIN="$TARGET_DIR/nn-admin"
# Lab PR 223 (EXPERIMENTAL): the exec quarantine's confined scanner, which
# the agent spawns as the `northnarrow-scan` account (created below). Off
# unless the agent runs with --exec-quarantine.
SCAN_BIN="$TARGET_DIR/northnarrow-scan"
SCAN_USER=northnarrow-scan
# R14a: the account of the agent's workers (created below).
WORKER_USER=northnarrow-worker
# Lot 276 (review of #499, D1): the export worker's own account, the one
# that owns the export's directory (created below).
EXPORT_USER=northnarrow-export
# Review of #480 (F11): where the system accounts' uid and gid ranges are,
# and the processes.
LOGIN_DEFS=${LOGIN_DEFS:-/etc/login.defs}
PROC_ROOT=${PROC_ROOT:-/proc}
AGENT_UNIT_SRC="$REPO_ROOT/deploy/systemd/northnarrow-agent.service"
WATCHDOG_UNIT_SRC="$REPO_ROOT/deploy/systemd/northnarrow-watchdog.service"
# Lab PR 216: the watchdog unit's OnFailure= handler (records that systemd
# gave up on the watchdog; not enabled, started only by OnFailure=).
WATCHDOG_FAILED_UNIT_SRC="$REPO_ROOT/deploy/systemd/northnarrow-watchdog-failed.service"
# Lot 273d: the units' slice of their own.
SLICE_UNIT_SRC="$REPO_ROOT/deploy/systemd/northnarrow.slice"
# Dedicated journal-namespace config (activated by LogNamespace=northnarrow
# in both units). Capped, isolated journald instance → no /var/log/syslog
# amplification, hard SystemMaxUse ceiling, zero customer config.
JOURNALD_NS_CONF_SRC="$REPO_ROOT/deploy/systemd/journald@northnarrow.conf"

# Cluster-15 eBPF staleness guard (install-time half). The compiled
# eBPF object is built by `cargo xtask` and its provenance stamp
# (`.buildhash`) is written alongside it. `require_fresh_ebpf` (below)
# uses these to refuse installing an agent binary that predates the
# current eBPF object. Paths MUST match ebpf-guard's ARTIFACT_RELPATH /
# STAMP_RELPATH (ebpf-guard/src/lib.rs).
EBPF_ARTIFACT="$REPO_ROOT/agent-ebpf/target/bpfel-unknown-none/release/northnarrow-agent-ebpf"
EBPF_STAMP="$EBPF_ARTIFACT.buildhash"

# Tappa 9 C7: default FIM watched-paths list. install.sh installs this
# at /etc/northnarrow/fim-paths.v1 (install_shipped_v1); the agent loads it
# at boot and merges any operator overlay at /etc/northnarrow/fim-paths.local.
FIM_PATHS_V1_SRC="$REPO_ROOT/configs/fim-paths.v1"

# Tappa 9.5 K7: canary content templates the K4 renderer reads at
# `canary deploy` time. install.sh drops the 5 .tmpl files into
# /etc/northnarrow/canary-templates/. PROTECTED_INODES covers each
# individual .tmpl file (see ETC_PROTECTED_TEMPLATES in
# crates/nn-linux/src/anti_tamper/filesystem.rs) — tamper would silently
# widen / narrow what bytes get written onto the host when an
# operator deploys a credential canary.
CANARY_TEMPLATES_SRC_DIR="$REPO_ROOT/configs/canary-templates"

# Tappa 9.5.1: anti-tamper control-surface bait files (NN-L-FIM-024).
# install.sh writes the 10 inert control files; the agent re-verifies +
# recreates any missing one from the same embedded content at every boot
# (HoneypotIntegrityCheck), which also covers the tmpfs /run/northnarrow
# pair after a reboot. Same bytes either way (configs/honeypot-baits is
# include_str!'d into the agent).
HONEYPOT_BAITS_SRC_DIR="$REPO_ROOT/configs/honeypot-baits"

# Tappa 10 N8: default NetFlow blocklists consumed by NN-L-NET-001
# (IP / CIDR) + NN-L-NET-003 (JA3 fingerprint). install.sh installs
# these at /etc/northnarrow/netflow-blocklist.v1 +
# /etc/northnarrow/netflow-ja3-blocklist.v1 (install_shipped_v1); operators
# extend / narrow via the matching `.local` overlays. ETC_PROTECTED_FILES
# (crates/nn-linux/src/anti_tamper/filesystem.rs) widens to cover the four
# blocklist filenames so PROTECTED_INODES defends them against
# tamper — the same lock-in as fim-paths.v1 / .local.
NETFLOW_BLOCKLIST_V1_SRC="$REPO_ROOT/configs/netflow-blocklist.v1"
NETFLOW_JA3_BLOCKLIST_V1_SRC="$REPO_ROOT/configs/netflow-ja3-blocklist.v1"

# Tappa 10.5 D1: default per-family comm allowlists. process-comm
# exempts trusted actors from the process detection rules (R011..);
# netflow-comm is the trusted-actor set the network rules suppress on
# (seeded from the inline const sets formerly in net.rs). install.sh
# installs both .v1 files (install_shipped_v1); operators tune via the
# matching `.local` overlays. ETC_PROTECTED_FILES widens to cover all four
# filenames so PROTECTED_INODES defends them against tamper — the
# same lock-in as fim-paths.v1 / netflow-blocklist.v1.
PROCESS_COMM_ALLOWLIST_V1_SRC="$REPO_ROOT/configs/process-comm-allowlist.v1"
# Beta Step 3: opt-in overlay template (container-runtime exemptions,
# off by default). Shipped as a `.example` an operator copies to the
# live `.local` to activate — the v1 default stays conservative so R013
# escape-to-host detection is preserved on non-container hosts.
PROCESS_COMM_ALLOWLIST_EXAMPLE_SRC="$REPO_ROOT/configs/process-comm-allowlist.local.example"
NETFLOW_COMM_ALLOWLIST_V1_SRC="$REPO_ROOT/configs/netflow-comm-allowlist.v1"
# Lab PR 225: the security tools whose disabling NN-L-EVA-001..004 detect.
# Shipped content like the other .v1 lists (install_shipped_v1); protected
# by PROTECTED_INODES; no overlay yet.
SECURITY_TOOLS_V1_SRC="$REPO_ROOT/configs/security-tools.v1"
# Lot 283c: the daemons' data directories (the mass-write arm's own-data
# exemption). Shipped content like the other .v1 lists; the operator adds
# entries in the signed mass-write overlay (`+<unit>.service <dir>/`).
DAEMON_DATA_V1_SRC="$REPO_ROOT/configs/daemon-data.v1"
# Beta Step 4b: empty-by-default COMBAT management carve-out CIDR list.
COMBAT_ALLOW_CIDRS_SRC="$REPO_ROOT/configs/combat-allow.cidrs"

# ── pre-flight ──────────────────────────────────────────────────────
# ── release verification (supply chain, install-time half) ───────────
# What the operator downloaded must be what CI built and attested:
#   1. MANIFEST.sha256 inside the tree (every file hashed by mk-tarball)
#      — catches a corrupted or edited tree;
#   2. SHA256SUMS of the release against the tarball — catches a
#      swapped tarball; with SHA256SUMS.asc next to it, the signature of
#      SHA256SUMS by the release key first (lot 354) — catches a swapped
#      SHA256SUMS;
#   3. the tree is the tarball's: its MANIFEST.sha256 is the one inside the
#      tarball (lab PR 220) — catches an edited tree, manifest rewritten,
#      next to a genuine tarball;
#   4. the SLSA provenance attestation of the tarball, verified with
#      `gh attestation verify` (online or with an offline --attestation
#      bundle) or cosign, bound to THIS repository's release workflow run
#      for a v* tag — catches a tarball built elsewhere, or by a dispatch
#      run on a branch.
# The strongest level reached is recorded in the install manifest and
# the agent re-checks the installed hashes at every boot. A source tree
# (no MANIFEST.sha256: the lab, a developer build) is "source-tree" and
# needs --source-tree or --allow-unverified; a release tree below
# "attested" and "signed-checksums" needs --allow-unverified (external audit DEP-007, lab PR 220:
# require_provenance_floor).
REPO_SLUG="northnarrow/northnarrow-new"
SIGNER_WORKFLOW="$REPO_SLUG/.github/workflows/release.yml"
# External audit SUP-001: the certificate identity must be the release
# workflow at a v* tag. --signer-workflow accepted any ref, so the artefacts
# of a workflow_dispatch run on a branch verified as well.
SIGNER_IDENTITY_REGEX='^https://github\.com/northnarrow/northnarrow-new/\.github/workflows/release\.yml@refs/tags/v'
# Lot 354 (the review of #562): SHA256SUMS.asc, the detached signature of
# SHA256SUMS the release's tag job makes (release.yml, rpm-sign), is a level
# of its own, "signed-checksums": a host whose gh has no `attestation`
# command (Ubuntu 24.04's 2.45) installs a verified release without
# --allow-unverified. The key is the tree's copy of the committed release
# key, and only a signature whose primary key has this fingerprint counts,
# so a key file swapped in the tree does not make another key's signature
# pass. The README and the install guide (§6.1) publish the same
# fingerprint; xtask/tests/supply_chain.rs keeps them equal to the
# committed key's.
RELEASE_KEY_FPR=BBBBEB6F5566A1CE99AE8379C66AE018C1727C8D
RELEASE_KEY="$REPO_ROOT/deploy/release/RPM-GPG-KEY-northnarrow.asc"
SUMS_SIGNED=0
PROVENANCE="source-tree"
TARBALL_SHA256=""
ATTEST_METHOD="none"
ATTEST_VERIFIED=0
# >>> sums_expected (run by xtask/tests/install_scripts.rs)
# External audit DEP-016 (NN-AUD-388): the checksum SHA256SUMS lists for a
# file NAME. The name used to be pasted into a `grep -E` pattern: its dots
# matched any character, so a line for another file (`…-1X2.3-…`) listed
# first was taken for it (a spurious REFUSED), and a name with a `+` was
# never found. The name is now compared as a string with the second field,
# a leading `*` (binary mode) removed. Prints the checksum; exit 1 when no
# line names the file, 3 when lines name it with different checksums (the
# first one is no longer picked), awk's own status (2) when FILE cannot be
# read.
sums_expected() {
    NN_SUMS_NAME=$1 awk '
        { n = $2; sub(/^\*/, "", n) }
        NF == 2 && n == ENVIRON["NN_SUMS_NAME"] {
            h = tolower($1)
            if (!(h in seen)) { seen[h] = 1; distinct++; found = h }
        }
        END {
            if (distinct == 0) exit 1
            if (distinct > 1) exit 3
            print found
        }' "$2"
}
# <<< sums_expected
# >>> sums_signature (run by xtask/tests/install_scripts.rs)
# Lot 354: whether SIG is a good detached signature of SUMS by the release
# key KEY (the tree's armoured copy of the committed key) whose primary
# fingerprint is FPR. gpgv reads a keyring holding KEY alone, under a home
# of its own (WORK), so no key the host trusts counts. KEY is dearmoured
# here, without gpg: a host may have gpgv only (apt depends on it). gpgv's
# status lines and messages are left in WORK/gpgv.status and WORK/gpgv.err.
# Exit 0 a good signature by FPR's key; 1 a bad signature, a signature by
# another key, or none; 2 KEY missing or not one armoured key; 3 no gpgv.
sums_signature() {   # <sums> <sig> <key> <fpr> <work dir>
    local sums=$1 sig=$2 key=$3 fpr=$4 work=$5
    command -v gpgv >/dev/null 2>&1 || return 3
    [[ -s "$key" ]] || return 2
    LC_ALL=C awk '
        { sub(/\r$/, ""); sub(/[ \t]+$/, "") }
        /^-----BEGIN PGP PUBLIC KEY BLOCK-----$/ { blocks++; body = 1; hdr = 1; next }
        /^-----END PGP PUBLIC KEY BLOCK-----$/ { if (body) ended++; body = 0; next }
        body && hdr { if ($0 == "") hdr = 0; next }
        body && /^=/ { next }
        body { print }
        END { exit (blocks == 1 && ended == 1) ? 0 : 1 }' "$key" > "$work/key.b64" || return 2
    base64 -d "$work/key.b64" > "$work/key.gpg" 2>/dev/null || return 2
    [[ -s "$work/key.gpg" ]] || return 2
    gpgv --homedir "$work" --keyring "$work/key.gpg" --status-fd 1 "$sig" "$sums" \
        > "$work/gpgv.status" 2> "$work/gpgv.err" || return 1
    LC_ALL=C awk -v fpr="$fpr" '
        $1 == "[GNUPG:]" && $2 == "VALIDSIG" && toupper($NF) == toupper(fpr) { good = 1 }
        $1 == "[GNUPG:]" && ($2 == "BADSIG" || $2 == "ERRSIG" || $2 == "REVKEYSIG") { bad = 1 }
        END { exit (good && !bad) ? 0 : 1 }' "$work/gpgv.status" || return 1
}
# <<< sums_signature
# Lab PR 220: an accepted lower level is not only a line on the terminal —
# the system log (auth.warning, tag northnarrow-install) has it too, next to
# the install manifest's verify_override and `nn-admin host-check`.
log_override() {
    echo "install.sh: WARNING: $1" >&2
    logger -p auth.warning -t northnarrow-install -- "$1" 2>/dev/null || true
}
# Lab PR 220 (G-36): the checks of the tarball vouch for the tarball, and the
# tree is what gets installed — with a MANIFEST.sha256 that travels inside the
# tree it vouches for. The tree is the tarball's when its MANIFEST.sha256 is
# the one the tarball holds (its one top-level directory's), byte for byte;
# `sha256sum -c` then binds every file of the tree to it. Exit 0 the same, 1
# different, 2 no single MANIFEST.sha256 in the tarball (or it is unreadable).
tarball_manifest_matches() {   # <tarball> <the tree's MANIFEST.sha256>
    local member
    member=$(tar -tzf "$1" 2>/dev/null | awk -F/ 'NF == 2 && $1 != "." && $2 == "MANIFEST.sha256"') || return 2
    [[ -n "$member" && "$member" != *$'\n'* ]] || return 2
    tar -xzOf "$1" "$member" 2>/dev/null | cmp -s - "$2"
}
verify_release() {
    if (( ! VERIFY )); then
        PROVENANCE="unverified"
        VERIFY_OVERRIDE="--no-verify"
        log_override "--no-verify — release checks skipped, provenance recorded as 'unverified'"
        return 0
    fi
    if [[ -f "$REPO_ROOT/MANIFEST.sha256" ]]; then
        (( SOURCE_TREE )) && echo "install.sh: --source-tree ignored — the tree carries MANIFEST.sha256 and is verified as a release" >&2
        echo "install.sh: verifying the extracted tree against MANIFEST.sha256"
        if ! (cd "$REPO_ROOT" && sha256sum -c --quiet MANIFEST.sha256); then
            echo "install.sh: REFUSED — the extracted tree does not match MANIFEST.sha256 (corrupted or edited release)" >&2
            exit 1
        fi
        # the fix round of #658 (item 7): the agent's digest, as verified
        # now — its staged copy must have it (stage_tree_agent)
        # (the agent is $TARGET_DIR/northnarrow-agent)
        if [[ $TARGET_DIR == "$REPO_ROOT"/* ]]; then
            TREE_AGENT_SHA=$(sums_expected "./${TARGET_DIR#"$REPO_ROOT"/}/northnarrow-agent" "$REPO_ROOT/MANIFEST.sha256") || TREE_AGENT_SHA=""
        fi
        PROVENANCE="manifest"
    else
        # External audit DEP-007: removing this one file used to turn every
        # check below off ("source tree"). Every release tree ships it
        # (mk-tarball.sh), so its absence is a refusal unless the operator
        # says the tree is a build from source.
        if (( ! SOURCE_TREE && ! ALLOW_UNVERIFIED )); then
            echo "install.sh: REFUSED — no MANIFEST.sha256 in $REPO_ROOT. A release tree always carries one:" >&2
            echo "install.sh: this one was altered, or it is a build from source. For a source build" >&2
            echo "install.sh: (cargo xtask build --release) re-run with --source-tree or --allow-unverified" >&2
            echo "install.sh: (recorded as 'source-tree')." >&2
            exit 1
        fi
        VERIFY_OVERRIDE=$( (( SOURCE_TREE )) && echo --source-tree || echo "$UNVERIFIED_FLAG")
        log_override "$VERIFY_OVERRIDE — no MANIFEST.sha256: a build from source, release checks not applicable (provenance: source-tree)"
        return 0
    fi
    local tree_name tgz sums out=""
    tree_name=$(basename "$REPO_ROOT")
    tgz=${TARBALL:-"$REPO_ROOT/../$tree_name.tar.gz"}
    if [[ ! -f "$tgz" ]]; then
        ATTEST_FAILURE="no tarball next to the tree"
        echo "install.sh: tarball not found ($tgz) — the attestation is the tarball's: pass --tarball (and --sums)" >&2
        return 0
    fi
    TARBALL_SHA256=$(sha256sum "$tgz" | cut -d' ' -f1)
    local rc=0
    tarball_manifest_matches "$tgz" "$REPO_ROOT/MANIFEST.sha256" || rc=$?
    case $rc in
        0) echo "install.sh: the tree is the tarball's (its MANIFEST.sha256 is the one in $(basename "$tgz"))" ;;
        1) echo "install.sh: REFUSED — the tree's MANIFEST.sha256 is not the one in $(basename "$tgz"): the tree was" >&2
           echo "install.sh: not extracted from this tarball, or it was edited and its manifest rewritten" >&2
           exit 1 ;;
        *) echo "install.sh: REFUSED — $(basename "$tgz") holds no single <tree>/MANIFEST.sha256 (or cannot be read)" >&2
           exit 1 ;;
    esac
    sums=${SUMS:-"$(dirname "$tgz")/SHA256SUMS"}
    if [[ -f "$sums" ]]; then
        local expected work sums_src=$sums
        # Lot 354: one private copy of SHA256SUMS is both the file whose
        # signature is checked and the file the checksum is read from, so
        # the file next to the tarball cannot change between the two.
        work=$(mktemp -d)
        if ! cp -- "$sums_src" "$work/SHA256SUMS"; then
            rm -rf "$work"
            echo "install.sh: REFUSED — $sums_src could not be read" >&2
            exit 1
        fi
        sums=$work/SHA256SUMS
        if [[ -f "$sums_src.asc" ]]; then
            rc=0
            cp -- "$sums_src.asc" "$work/SHA256SUMS.asc" || rc=1
            (( rc )) || sums_signature "$sums" "$work/SHA256SUMS.asc" "$RELEASE_KEY" "$RELEASE_KEY_FPR" "$work" || rc=$?
            case $rc in
                0) SUMS_SIGNED=1
                   echo "install.sh: $(basename "$sums_src").asc is a good signature by the release key $RELEASE_KEY_FPR" ;;
                1) echo "install.sh: REFUSED — $sums_src.asc is not a good signature of $(basename "$sums_src") by the release key" >&2
                   echo "install.sh: $RELEASE_KEY_FPR (the key in $RELEASE_KEY):" >&2
                   tail -n 3 "$work/gpgv.err" 2>/dev/null | sed 's/^/install.sh:   /' >&2
                   echo "install.sh: SHA256SUMS or its signature was altered, or they are not this release's: download them again" >&2
                   rm -rf "$work"
                   exit 1 ;;
                2) echo "install.sh: REFUSED — $(basename "$sums_src").asc is next to $(basename "$sums_src"), but the release key is missing from" >&2
                   echo "install.sh: the tree or is not one armoured key ($RELEASE_KEY): the tree was altered" >&2
                   rm -rf "$work"
                   exit 1 ;;
                *) echo "install.sh: gpgv not found: $(basename "$sums_src").asc is not checked (install the gpgv package)" >&2 ;;
            esac
        fi
        rc=0
        expected=$(sums_expected "$(basename "$tgz")" "$sums") || rc=$?
        rm -rf "$work"
        case $rc in
            0) ;;
            1) echo "install.sh: REFUSED — $(basename "$tgz") is not listed in $sums_src" >&2
               exit 1 ;;
            3) echo "install.sh: REFUSED — $sums_src lists $(basename "$tgz") more than once, with different checksums" >&2
               exit 1 ;;
            *) echo "install.sh: REFUSED — $sums_src could not be read (awk exit $rc)" >&2
               exit 1 ;;
        esac
        if [[ "$expected" != "$TARBALL_SHA256" ]]; then
            echo "install.sh: REFUSED — tarball sha256 $TARBALL_SHA256 does not match SHA256SUMS ($expected)" >&2
            exit 1
        fi
        if (( SUMS_SIGNED )); then
            echo "install.sh: tarball matches the signed SHA256SUMS ($TARBALL_SHA256)"
            PROVENANCE="signed-checksums"
        else
            echo "install.sh: tarball matches SHA256SUMS ($TARBALL_SHA256)"
            PROVENANCE="checksums"
        fi
    else
        echo "install.sh: SHA256SUMS not found next to the tarball — pass --sums to verify it" >&2
    fi
    # attestation: gh (2.49+) online or with an offline bundle, else cosign.
    # Lab PR 220: a failure is no longer a line and a lower level — it is a
    # refusal (require_provenance_floor), with what the verifier said.
    if command -v gh >/dev/null 2>&1 && gh attestation --help >/dev/null 2>&1; then
        local -a args=(attestation verify "$tgz" --repo "$REPO_SLUG" --cert-identity-regex "$SIGNER_IDENTITY_REGEX" --deny-self-hosted-runners)
        [[ -n "$ATTEST_BUNDLE" ]] && args+=(--bundle "$ATTEST_BUNDLE")
        ATTEST_METHOD=$([[ -n "$ATTEST_BUNDLE" ]] && echo gh-bundle || echo gh)
        if out=$(gh "${args[@]}" 2>&1); then
            ATTEST_VERIFIED=1
        else
            ATTEST_FAILURE="gh attestation verify failed"
            echo "install.sh: gh attestation verify FAILED for $(basename "$tgz") (signer $SIGNER_WORKFLOW):" >&2
            printf '%s\n' "$out" | tail -n 5 | sed 's/^/install.sh:   /' >&2
        fi
    elif command -v cosign >/dev/null 2>&1 && [[ -n "$ATTEST_BUNDLE" ]]; then
        ATTEST_METHOD=cosign
        if out=$(cosign verify-blob-attestation --bundle "$ATTEST_BUNDLE" --new-bundle-format \
            --certificate-identity-regexp "$SIGNER_IDENTITY_REGEX" \
            --certificate-oidc-issuer https://token.actions.githubusercontent.com "$tgz" 2>&1); then
            ATTEST_VERIFIED=1
        else
            ATTEST_FAILURE="cosign verify-blob-attestation failed"
            echo "install.sh: cosign attestation verification FAILED for $(basename "$tgz"):" >&2
            printf '%s\n' "$out" | tail -n 5 | sed 's/^/install.sh:   /' >&2
        fi
    else
        ATTEST_FAILURE="no attestation verifier (gh 2.49+, or cosign with --attestation)"
        echo "install.sh: no attestation verifier available (gh ≥ 2.49, or cosign + --attestation bundle)" >&2
    fi
    if (( ATTEST_VERIFIED )); then
        echo "install.sh: SLSA provenance attestation verified ($ATTEST_METHOD, signer $SIGNER_WORKFLOW)"
        PROVENANCE="attested"
    elif (( SUMS_SIGNED )) && [[ $ATTEST_METHOD == none ]]; then
        echo "install.sh: no attestation verifier here: the signed SHA256SUMS is enough (provenance 'signed-checksums')"
    fi
}

# External audit DEP-007: MANIFEST.sha256 travels inside the tree it vouches
# for — whoever edits the tree can rewrite it. Lab PR 220 (static review of
# baf4c25 P0 C-45 / G-07): so does an unsigned SHA256SUMS next to the
# tarball — whoever swaps the tarball swaps it too. A release tree installs
# at "attested", or at "signed-checksums" (lot 354: SHA256SUMS signed by
# the release key) when no attestation verifier is there: a verifier that
# ran and refused is not overruled by the signature. "checksums" and
# "manifest" need --allow-unverified, which is logged and recorded. Separate from verify_release so the verifier
# itself stays a verifier.
require_provenance_floor() {
    case $PROVENANCE in
        checksums|manifest) ;;
        signed-checksums) [[ $ATTEST_METHOD == none ]] && return 0 ;;
        *) return 0 ;;
    esac
    if (( REQUIRE_ATTESTATION )); then
        echo "install.sh: REFUSED — the release's SLSA provenance attestation did not verify ($ATTEST_FAILURE)." >&2
        if [[ $PROVENANCE == signed-checksums ]]; then
            echo "install.sh: SHA256SUMS.asc verified, but a verifier that ran and refused is not overruled by it:" >&2
            echo "install.sh: fix what it said above (gh auth login, the network), or pass the offline bundle." >&2
        elif [[ $PROVENANCE == checksums ]]; then
            echo "install.sh: SHA256SUMS was checked without its signature (no SHA256SUMS.asc next to it, or no gpgv):" >&2
            echo "install.sh: it proves the tarball is the one it lists, not where the release was built." >&2
        else
            echo "install.sh: Only the tree's own MANIFEST.sha256 was checked: it proves nothing about where the release was built." >&2
        fi
        echo "install.sh: Keep the tarball next to the tree (or --tarball FILE), with SHA256SUMS and SHA256SUMS.asc next" >&2
        echo "install.sh: to it (checked with gpgv against the release key), or with gh 2.49+ (online) or an offline" >&2
        echo "install.sh: bundle (gh attestation download <tarball> --repo $REPO_SLUG; --attestation FILE, gh or" >&2
        echo "install.sh: cosign), see docs/operator/INSTALL_UPGRADE_UNINSTALL.md §5.1 — or re-run with" >&2
        echo "install.sh: --allow-unverified (logged, recorded as '$PROVENANCE')." >&2
        exit 1
    fi
    VERIFY_OVERRIDE=$UNVERIFIED_FLAG
    log_override "$UNVERIFIED_FLAG — the release's provenance attestation did not verify ($ATTEST_FAILURE): installed at provenance '$PROVENANCE'"
}

# Record what was installed: provenance level + sha256 of every installed
# binary and of the eBPF object. The agent compares its own binary, the
# watchdog, nn-admin and the embedded object hash against this file at
# every boot (crates/nn-linux/src/install_manifest.rs) and refuses to start
# on a mismatch; the file sits under the inode_protect hook with the rest of
# /etc/northnarrow.
write_install_manifest() {
    local manifest="$ETC_DIR/install-manifest.json" version
    version=$("$BIN_DIR/northnarrow-agent" --version 2>/dev/null | awk '{print $NF}')
    local sha_agent sha_wd sha_admin sha_scan sha_ebpf
    sha_agent=$(sha256sum "$BIN_DIR/northnarrow-agent" | cut -d' ' -f1)
    sha_wd=$(sha256sum "$BIN_DIR/northnarrow-watchdog" | cut -d' ' -f1)
    sha_admin=$(sha256sum "$BIN_DIR/nn-admin" | cut -d' ' -f1)
    sha_scan=$(sha256sum "$BIN_DIR/northnarrow-scan" | cut -d' ' -f1)
    sha_ebpf=$(sha256sum "$EBPF_ARTIFACT" | cut -d' ' -f1)
    local tmp
    tmp=$(mktemp)
    cat > "$tmp" <<EOT
{
  "version": "${version:-unknown}",
  "installed_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "provenance": "$PROVENANCE",
  "verify_override": $([[ -n "$VERIFY_OVERRIDE" ]] && echo "\"$VERIFY_OVERRIDE\"" || echo null),
  "prerequisite_overrides": $(prereq_overrides_json),
  "bin_dir": "$BIN_DIR",
  "files": {
    "northnarrow-agent": "$sha_agent",
    "northnarrow-watchdog": "$sha_wd",
    "nn-admin": "$sha_admin",
    "northnarrow-scan": "$sha_scan",
    "ebpf_object": "$sha_ebpf"
  },
  "tarball_sha256": $([[ -n "$TARBALL_SHA256" ]] && echo "\"$TARBALL_SHA256\"" || echo null),
  "attestation": {"verified": $([[ $ATTEST_VERIFIED == 1 ]] && echo true || echo false), "method": "$ATTEST_METHOD", "signer_workflow": "$SIGNER_WORKFLOW", "failure": $([[ -n "$ATTEST_FAILURE" ]] && echo "\"$ATTEST_FAILURE\"" || echo null)},
  "profile": $([[ -n "${PROFILE_RECORDED:-}" ]] && echo "\"$PROFILE_RECORDED\"" || echo null)
}
EOT
    # Lab PR 220: next to the old one, then rename(2) over it — the agent
    # reads the old manifest or the new one, never half of it.
    install -m 0644 -o root -g root "$tmp" "$manifest.nn-new"
    # the merge of #678 (lot M19's rule): on disk before the rename, and
    # before the pending manifest it voids goes
    fsync_paths "$manifest.nn-new"
    mv -fT "$manifest.nn-new" "$manifest"
    rm -f "$tmp"
    # lot 2.4d: a package's pending manifest binds to the manifest it
    # superseded — void now; removed (N1: a name left is said)
    rm -f -- "$ETC_DIR/install-manifest.pending.json" || pending_name_left
    echo "install.sh: install manifest written to $manifest (provenance: $PROVENANCE)"
}

# The flags that accepted a missing prerequisite, as a JSON array.
prereq_overrides_json() {
    local out="" o
    for o in ${PREREQ_OVERRIDES[@]+"${PREREQ_OVERRIDES[@]}"}; do
        out+="${out:+, }\"$o\""
    done
    echo "[$out]"
}

# Lab follow-up (lab PR 165): the agent's per-process outbound block (a
# BlockOutbound verdict, the COMBAT soft egress block during INVESTIGATE) is
# an nftables rule applied with `nft -f -`. Without `nft` the agent runs but
# cannot drop an offender's traffic; Debian 12's cloud image ships without
# it. install.sh installs no system package: it refuses and names the
# command, or goes on with --without-nftables (recorded). The packages
# depend on nftables, so in --package-configure a missing `nft` (a forced
# install) is a warning: a failing post-unpack hook would leave the package
# half-configured. NFT_DIRS are the directories the agent looks in
# (external audit ATP-014, crates/nn-linux/src/trusted_bin.rs): the system ones, never
# /usr/local, and only a root-owned file nobody else can write.
NFT_DIRS=${NFT_DIRS:-"/usr/sbin /usr/bin /sbin /bin"}
find_nft() {
    local d real
    for d in $NFT_DIRS; do
        real=$(readlink -f "$d/nft" 2>/dev/null) || continue
        if [[ -f "$real" && -x "$real" ]] && [[ $(stat -c '%u' "$real") == 0 ]] &&
            (( (8#$(stat -c '%a' "$real") & 8#022) == 0 )); then
            echo "$d/nft"
            return 0
        fi
    done
    return 1
}
nft_install_hint() {
    if command -v apt-get >/dev/null 2>&1; then echo "apt-get install nftables"
    elif command -v dnf >/dev/null 2>&1; then echo "dnf install nftables"
    elif command -v yum >/dev/null 2>&1; then echo "yum install nftables"
    elif command -v zypper >/dev/null 2>&1; then echo "zypper install nftables"
    else echo "install the distribution's nftables package"
    fi
}
# >>> preload_check (run by xtask/tests/install_scripts.rs)
# Lot 377: a host whose dynamic loader preloads a library into every
# program (`/etc/ld.so.preload`: a command logger, another vendor's agent)
# cannot run NorthNarrow — the agent's and the watchdog's start check
# refuses an executable mapping of a library the release does not link
# (exit 78 and 16), at every start. Said before anything changes: the list
# is read as the loader reads it (`#` to the end of its line a comment;
# names split at white space and `:`; `$LIB` and `$PLATFORM` expanded; a
# name without a `/` looked for in the system library directories), the
# same rule as the watchdog's respawn gate and `nn-admin host-check`
# (antitamper-bpf/src/preload.rs). A name of a file that exists is refused
# (exit 5), and so is a list that is no regular file or is larger than
# 64 KiB; a list that loads nothing (empty, comments, names of no file) is
# noted. HOST_PRELOAD is the list, HOST_ROOT the root its names resolve in
# (both for the tests).
PRELOAD_EXIT=5
PRELOAD_SEARCH_DIRS=(/lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu /lib64 /usr/lib64 /lib /usr/lib)
preload_candidates() { # <name>: every path the loader may load for it, one a line
    local -a cur=("$1") next
    local tok c v
    if [[ $1 != */* ]]; then
        for c in "${PRELOAD_SEARCH_DIRS[@]}"; do printf '%s\n' "$c/$1"; done
        return 0
    fi
    for tok in '$LIB' '${LIB}' '$PLATFORM' '${PLATFORM}'; do
        case $tok in
            *LIB*) set -- lib lib64 lib/x86_64-linux-gnu usr/lib usr/lib64 ;;
            *) set -- x86_64 haswell xeon_phi ;;
        esac
        next=()
        for c in "${cur[@]}"; do
            if [[ $c == *"$tok"* ]]; then
                for v in "$@"; do next+=("${c//"$tok"/"$v"}"); done
            else
                next+=("$c")
            fi
        done
        cur=("${next[@]}")
    done
    for c in "${cur[@]}"; do
        [[ $c == /* ]] || c=/$c
        printf '%s\n' "$c"
    done
}
preload_check() {
    local list=${HOST_PRELOAD:-/etc/ld.so.preload} root=${HOST_ROOT:-} why= size line n c
    local -a words names=() found=()
    [[ -e $list ]] || return 0
    if [[ ! -f $list ]]; then
        why="it is not a regular file"
    else
        size=$(stat -L -c %s -- "$list" 2>/dev/null || echo unreadable)
        if [[ $size == unreadable || ! -r $list ]]; then
            why="it cannot be read"
        elif (( size > 65536 )); then
            why="it is larger than 64 KiB"
        fi
    fi
    if [[ -z $why ]]; then
        while IFS= read -r line || [[ -n $line ]]; do
            line=${line%%#*}
            IFS=$' \t\r\f:' read -r -a words <<<"$line" || true
            for n in "${words[@]}"; do
                [[ -n $n ]] || continue
                [[ " ${names[*]} " == *" $n "* ]] || names+=("$n")
            done
        done < <(tr -d '\0' < "$list")
        for n in "${names[@]}"; do
            while IFS= read -r c; do
                if [[ -e $root$c ]] && [[ " ${found[*]} " != *" $c "* ]]; then
                    found+=("$c")
                fi
            done < <(preload_candidates "$n")
        done
        if (( ! ${#found[@]} )); then
            echo "install.sh: NOTE: $list is present but loads nothing (${#names[@]} name(s), no file any of them names exists): the agent starts; a library it names that appears later makes each start of the agent refuse itself"
            return 0
        fi
        why="it makes every program load ${found[*]}"
    else
        why="it cannot be judged ($why), and the loader reads it at every program's start"
    fi
    echo "install.sh: REFUSED — this host's $list: $why." >&2
    echo "install.sh: The agent and its watchdog refuse to start with a library this release does not link" >&2
    echo "install.sh: (each start checks what it has mapped; exit 78 and 16), so they would not run here." >&2
    echo "install.sh: Remove that entry (or the file), or install on a host without one. Nothing was changed." >&2
    return "$PRELOAD_EXIT"
}
# <<< preload_check

require_nft() {
    local nft
    if nft=$(find_nft); then
        echo "install.sh: nftables present ($nft)"
        return 0
    fi
    if [[ $MODE == configure ]]; then
        echo "install.sh: WARNING: nft (nftables) not found although the package depends on it (a forced install?):" >&2
        echo "install.sh: the agent's per-process outbound block will not work — $(nft_install_hint)" >&2
        return 0
    fi
    if (( WITHOUT_NFT )); then
        PREREQ_OVERRIDES+=("--without-nftables")
        echo "install.sh: WARNING: --without-nftables — no nft on this host: a BlockOutbound verdict and the COMBAT" >&2
        echo "install.sh: soft egress block will not drop an offender's traffic (recorded in the install manifest)" >&2
        return 0
    fi
    echo "install.sh: REFUSED — nft (nftables) not found in: $NFT_DIRS" >&2
    echo "install.sh: the agent's per-process outbound block (a BlockOutbound verdict, the COMBAT soft egress" >&2
    echo "install.sh: block during INVESTIGATE) is an nftables rule: without nft it cannot contain an offender." >&2
    echo "install.sh: install it first:  sudo $(nft_install_hint)" >&2
    echo "install.sh: or re-run with --without-nftables (recorded in the install manifest, reported by nn-admin host-check)." >&2
    exit 1
}

require_root() {
    if [[ $EUID -ne 0 ]]; then
        echo "install.sh: must run as root (use sudo)" >&2
        exit 1
    fi
}

require_file() {
    local path=$1
    local hint=$2
    if [[ ! -f "$path" ]]; then
        echo "install.sh: required file missing: $path" >&2
        echo "install.sh: $hint" >&2
        exit 1
    fi
}

# Cluster-15 staleness guard, install-time half. The eBPF object is
# compiled by `cargo xtask` and EMBEDDED into the agent binary at build
# time; `crates/nn-linux/build.rs` refuses to embed a stale or unstamped object,
# and the agent refuses to start on the empty placeholder. This check is
# the belt-and-suspenders: it refuses to install an agent binary that is
# OLDER than the current eBPF object/stamp (the eBPF was rebuilt but the
# agent was not, so the binary may still embed a previous object), and
# requires the xtask provenance stamp to exist at all (a plain
# `cargo build` does not build the eBPF object and leaves no stamp).
# Together with the build + startup guards this makes "the eBPF object is
# rebuilt atomically with the agent" an enforced fact, not a comment.
require_fresh_ebpf() {
    if [[ ! -f "$EBPF_STAMP" ]]; then
        echo "install.sh: eBPF provenance stamp missing: $EBPF_STAMP" >&2
        echo "install.sh: the eBPF object was not built via xtask (a plain \`cargo build\` does NOT build it)." >&2
        echo "install.sh: rebuild the eBPF object + agent atomically:  cargo xtask build --release" >&2
        exit 1
    fi
    if [[ "$EBPF_ARTIFACT" -nt "$AGENT_BIN" ]]; then
        echo "install.sh: STALE agent binary — $AGENT_BIN is older than the eBPF object:" >&2
        echo "install.sh:   $EBPF_ARTIFACT" >&2
        echo "install.sh: the eBPF object was rebuilt after the agent; the binary may embed a previous object." >&2
        echo "install.sh: rebuild atomically:  cargo xtask build --release" >&2
        exit 1
    fi
    if [[ "$EBPF_STAMP" -nt "$AGENT_BIN" ]]; then
        echo "install.sh: STALE agent binary — $AGENT_BIN is older than the eBPF build stamp:" >&2
        echo "install.sh:   $EBPF_STAMP" >&2
        echo "install.sh: rebuild atomically:  cargo xtask build --release" >&2
        exit 1
    fi
    echo "install.sh: eBPF object freshness OK (agent binary is no older than the stamped object)"
}

# ── upgrade health check (rollback.sh carries a copy: txn_write_resume) ──
# Lab PR 220 (static review of baf4c25 P0 C-45 / TD-09): an upgrade used to
# be over when `systemctl start` returned. It is over when what now runs
# shows that it protects the host:
#   - every unit that ran before is active (both are Type=notify: active is
#     the READY=1 each sends once it is wired up);
#   - the agent's own event "anti-tamper: all LSM hooks attached" with
#     deny_attached equal to deny_expected — or the observe-hook shortfall,
#     every deny hook attached and only telemetry missing (a WARNING) — as an
#     event of the unit's main process: _SYSTEMD_UNIT, _PID and _TRANSPORT
#     are fields journald sets, not the writer; one event is one stdout line,
#     and a value another user names (a file name) is a field after an
#     event's message, never at its start (lab PR 167, 206), so the whole
#     line is matched;
#   - the pid file names that process, and it answers `nn-admin status` on
#     its admin socket;
#   - the watchdog's own event "watchdog PID registered in PROTECTED_PIDS"
#     with its main pid: the pid the task_kill hook now protects (the agent
#     registers itself before its hooks attach: its health line says so).
# Polled for HEALTH_TIMEOUT seconds; HEALTH_FAILURE names what is missing,
# HEALTH_NOTE a weakness that does not fail the check.
ADMIN_SOCKET=${ADMIN_SOCKET:-$RUN_DIR/admin.sock}
NN_TS_RE='[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})'
HEALTH_FAILURE=""
HEALTH_NOTE=""
unit_main_pid() {
    local p
    p=$(systemctl show -p MainPID --value "$1.service" 2>/dev/null) || return 1
    [[ "$p" =~ ^[1-9][0-9]*$ ]] || return 1
    echo "$p"
}
# The stdout events of unit $1 written by process $2, one per line.
own_events() {
    journalctl --namespace=northnarrow "_SYSTEMD_UNIT=$1.service" "_PID=$2" _TRANSPORT=stdout -o cat --no-pager 2>/dev/null || true
}
# "<deny_attached> <deny_expected> <all|observe-shortfall|deny-shortfall>"
# from the anti-tamper health event of agent pid $1 (NN_TS_RE holds two
# groups: the counts are groups 3 and 4).
agent_deny_hooks() {
    local line kind all obs deny
    all="^$NN_TS_RE +INFO anti-tamper: all LSM hooks attached deny_attached=([0-9]+) deny_expected=([0-9]+)\$"
    obs="^$NN_TS_RE +WARN anti-tamper: OBSERVE HOOK SHORTFALL .* deny_attached=([0-9]+) deny_expected=([0-9]+) observe_failed=.*\$"
    deny="^$NN_TS_RE +ERROR anti-tamper: DENY HOOK SHORTFALL .* deny_attached=([0-9]+) deny_expected=([0-9]+) .*\$"
    while IFS= read -r line; do
        if [[ "$line" =~ $all ]]; then kind=all
        elif [[ "$line" =~ $obs ]]; then kind=observe-shortfall
        elif [[ "$line" =~ $deny ]]; then kind=deny-shortfall
        else continue
        fi
        echo "${BASH_REMATCH[3]} ${BASH_REMATCH[4]} $kind"
        return 0
    done < <(own_events northnarrow-agent "$1")
    return 1
}
watchdog_registered() {   # <pid>
    local line re="^$NN_TS_RE +INFO watchdog: watchdog PID registered in PROTECTED_PIDS pid=$1( .*)?\$"
    while IFS= read -r line; do
        [[ "$line" =~ $re ]] && return 0
    done < <(own_events northnarrow-watchdog "$1")
    return 1
}
health_once() {   # <unit>...
    local u state pid hooks da de kind
    HEALTH_FAILURE=""
    HEALTH_NOTE=""
    # Every unit that is not active is named: the watchdog waits for the
    # agent it supervises, so a new agent that does not start leaves the
    # watchdog "activating" too, and naming only the first unit checked
    # pointed at the watchdog (lab, 21/10, debian12).
    for u in "$@"; do
        state=$(systemctl is-active "$u.service" 2>/dev/null) || true
        if [[ "$state" != active ]]; then
            HEALTH_FAILURE="${HEALTH_FAILURE:+$HEALTH_FAILURE; }$u.service is ${state:-unknown}"
        fi
    done
    [[ -z "$HEALTH_FAILURE" ]] || return 1
    for u in "$@"; do
        case $u in
            northnarrow-agent)
                if ! pid=$(unit_main_pid northnarrow-agent); then
                    HEALTH_FAILURE="northnarrow-agent.service has no main process"
                    return 1
                fi
                if [[ "$(cat "$RUN_DIR/agent.pid" 2>/dev/null)" != "$pid" ]]; then
                    HEALTH_FAILURE="$RUN_DIR/agent.pid does not name the agent's main process ($pid)"
                    return 1
                fi
                if ! hooks=$(agent_deny_hooks "$pid"); then
                    HEALTH_FAILURE="the agent (pid $pid) logged no 'anti-tamper: all LSM hooks attached'"
                    return 1
                fi
                read -r da de kind <<<"$hooks"
                if [[ $kind == deny-shortfall ]] || (( da != de || de == 0 )); then
                    HEALTH_FAILURE="the agent (pid $pid) runs with $da of $de deny hooks attached (DENY HOOK SHORTFALL)"
                    return 1
                fi
                if [[ $kind == observe-shortfall ]]; then
                    HEALTH_NOTE="the agent (pid $pid) attached every deny hook ($de) but not every observe hook: some telemetry is missing (its signed subsystem_degraded names it)"
                fi
                if ! "$BIN_DIR/nn-admin" status --socket "$ADMIN_SOCKET" --json >/dev/null 2>&1; then
                    HEALTH_FAILURE="the agent (pid $pid) does not answer nn-admin status on $ADMIN_SOCKET"
                    return 1
                fi
                ;;
            northnarrow-watchdog)
                if ! pid=$(unit_main_pid northnarrow-watchdog); then
                    HEALTH_FAILURE="northnarrow-watchdog.service has no main process"
                    return 1
                fi
                if ! watchdog_registered "$pid"; then
                    HEALTH_FAILURE="the watchdog (pid $pid) logged no 'watchdog PID registered in PROTECTED_PIDS'"
                    return 1
                fi
                ;;
        esac
    done
    return 0
}
upgrade_health_check() {   # <unit>...
    local i
    for ((i = 0; ; i++)); do
        health_once "$@" && return 0
        (( i < HEALTH_TIMEOUT )) || return 1
        sleep 1
    done
}
# The package hooks' side of the health check (lab PR 220): pass, or name
# what is missing on the terminal and in the system log (auth.err, tag
# northnarrow-pkg) and fail the hook, so the package manager reports the
# operation as failed. The restart list stays: `dpkg --configure -a` (or the
# next attempt) starts and checks the units again.
pkg_health_or_fail() {   # <unit>...
    local msg
    if upgrade_health_check "$@"; then
        if [[ -n "$HEALTH_NOTE" ]]; then echo "install.sh: WARNING: $HEALTH_NOTE" >&2; fi
        echo "install.sh: health check passed ($*)"
        rm -f "$PKG_RESTART_FILE"
        return 0
    fi
    msg="the upgraded NorthNarrow did not pass its health check: $HEALTH_FAILURE"
    echo "install.sh: $msg" >&2
    echo "install.sh: at this point the package manager does not restore the previous version (what each one" >&2
    echo "install.sh: can roll back: docs/operator/INSTALL_UPGRADE_UNINSTALL.md §6.2). Find the cause (systemctl" >&2
    echo "install.sh: status <unit>; journalctl --namespace=northnarrow -u <unit>), then run the configure step" >&2
    echo "install.sh: again, or install the previous package with NN_GRANT_KEY set." >&2
    logger -p auth.err -t northnarrow-pkg -- "$msg" 2>/dev/null || true
    return 1
}

# >>> rollback_marker (crates/nn-linux/src/upgrade_rollback.rs reads what it writes; its test runs this block)
# Lab PR 220: what a rolled-back upgrade leaves for the restored agent, which
# signs it at its boot as one `upgrade_rolled_back` row of the audit chain and
# removes it. One JSON object of strings, control characters dropped, each
# value cut at 200 bytes; written beside the path, then renamed over it.
json_str() {
    printf '"%s"' "$(printf '%s' "$1" | LC_ALL=C tr -d '\000-\037\177' | sed 's/\\/\\\\/g; s/"/\\"/g' | cut -b1-200)"
}
write_rollback_marker() {   # <stage> <reason> <failed version> <restored version> <transaction>
    local tmp="$ROLLBACK_MARKER.tmp"
    mkdir -p -m 0700 "$(dirname "$ROLLBACK_MARKER")" && rm -f "$tmp" || return 1
    (umask 077 && printf '{"format":1,"stage":%s,"reason":%s,"failed_version":%s,"restored_version":%s,"txn":%s,"at":%s}\n' \
        "$(json_str "$1")" "$(json_str "$2")" "$(json_str "$3")" "$(json_str "$4")" "$(json_str "$5")" \
        "$(json_str "$(date -u +%Y-%m-%dT%H:%M:%SZ)")" > "$tmp") && mv -fT "$tmp" "$ROLLBACK_MARKER"
}
# Lot 2.4b (the fix round's lab): whether the restored agent signed the
# marker of the transaction <txn> — its `upgrade_rolled_back` row naming
# that transaction, in the audit log or a rotated one. Never by the line
# count taken before the restored agent's start: the agent rotates the log
# at its start, and a handover's drained records make that likely (the lab
# said "none" on 6.8 and 5.14 with the row signed).
rollback_signed() {   # <txn> <audit log>
    local f
    for f in "$2" "$2".*; do
        [[ -f "$f" ]] || continue
        grep -F -- upgrade_rolled_back "$f" 2>/dev/null | grep -qF -- "\"$1\"" && return 0
    done
    return 1
}
# <<< rollback_marker

# Lot M19: every file the agent needs at its start is on disk before any
# unit starts (the upgrade's or the fresh install's start, and a rollback's
# restart of the previous version) — the binaries, the units, admin.pub and the keys, the
# configs, the signed overlays, the install manifest. None of them was
# synced: a power loss in the next half minute (ext4's delayed allocation,
# XFS) could bring one back empty or missing — the agent then refuses its
# start (an empty manifest) or runs with no admin socket (admin.pub). Every
# filesystem (/etc, the binaries and the state directory may be on
# different ones). A sync that fails or hangs past its bound is said, not
# fatal: the files are written, only their durability is not proven.
# >>> durable_sync
durable_sync() {
    echo "install.sh: syncing the installed files to disk before the agent starts"
    if ! timeout "${NN_SYNC_TIMEOUT:-120}" sync; then
        echo "install.sh: WARNING — sync did not complete within ${NN_SYNC_TIMEOUT:-120}s; a power loss now could lose files the agent needs at start" >&2
    fi
}
# <<< durable_sync
# >>> fsync_paths
# Lot M19 (the review of #678, P2-3): the files and directories named,
# fsync'd one by one (`sync FILE…`, coreutils 8.24+): a staged file's data
# before the rename that publishes it — on XFS a rename is journaled before
# the data of a file written just before it, and a power loss then brings
# the new name back empty — and the directories after the renames. Bounded
# as durable_sync; a failure is said, not fatal.
fsync_paths() {
    if ! timeout "${NN_SYNC_TIMEOUT:-120}" sync -- "$@"; then
        echo "install.sh: WARNING — fsync of $* did not complete within ${NN_SYNC_TIMEOUT:-120}s; a power loss now could leave an empty or missing file" >&2
    fi
}
# <<< fsync_paths
# >>> rollback_step (run by xtask/tests/install_scripts.rs)
# Lot 2.8i (the review of #689, F3–F5): the watchdog unit's boot-time step,
# `ExecStartPre=-+/bin/bash -p /etc/northnarrow/upgrade-rollback.sh
# --at-boot`. Every install leaves it EMPTY (bash then runs nothing);
# while an upgrade's rollback is pending it is that rollback's rollback.sh,
# armed (txn_arm_step) inside the take-down's window before the new role
# binaries go aside, and emptied — or removed, rolled back to a version
# that had none — as the restore's last step (txn_reset_step). The agent's
# unit does not start while it is not empty (its ExecStartPre), and the
# agent protects it with its configuration (ETC_PROTECTED_FILES, written
# only in a window): while the agent runs, nothing arms it. The transaction
# directory is not protected (a rollback writes rollback.sh there while
# the new agent runs): the step carries the digest of its state
# (NN_STATE_SUMS) and of the new role binaries (NN_NEW_SUMS), and its run
# at boot checks them before it restores anything (nn_resume_mismatch).
rollback_step() { printf '%s/%s' "$ETC_DIR" "$ROLLBACK_STEP_NAME"; }
# The step there and empty: written beside it, on disk, then renamed over it.
rollback_step_empty() {
    local s
    s=$(rollback_step)
    [[ -f $s && ! -L $s && ! -s $s ]] && return 0
    rm -f -- "$s.nn-new"
    if ! { : > "$s.nn-new" && chmod 0600 "$s.nn-new"; }; then
        rm -f -- "$s.nn-new"
        return 1
    fi
    fsync_paths "$s.nn-new"
    mv -fT -- "$s.nn-new" "$s" || return 1
    fsync_paths "$ETC_DIR"
}
# The digest of a transaction's state: its list files and the shape of its
# backup tree (each entry's type, path and link target; the bytes of its
# regular files are what `sums`, one of the lists, names).
txn_state_digest() {
    local f
    {
        for f in targets absent absent-dirs operator-before sums enabled units keep; do
            printf '== %s\n' "$f"
            if [[ -f $TXN_DIR/$f ]]; then cat -- "$TXN_DIR/$f"; fi
        done
        printf '== backup\n'
        if [[ -d $TXN_DIR/backup ]]; then
            (cd -- "$TXN_DIR/backup" && LC_ALL=C find . -printf '%y %p %l\n' | LC_ALL=C sort)
        fi
    } | sha256sum | cut -d' ' -f1
}
# The role binaries the rollback takes down, `<role> <sha256>` per line: in
# place, or set aside (.nn-down).
txn_new_role_sums() {
    local r f
    for r in northnarrow-agent northnarrow-watchdog; do
        for f in "$BIN_DIR/$r" "$BIN_DIR/$r.nn-down"; do
            [[ -f $f && ! -L $f ]] || continue
            printf '%s %s\n' "$r" "$(sha256sum < "$f" | cut -d' ' -f1)"
            break
        done
    done
}
# Armed: the transaction's rollback.sh — the one this run wrote, by its
# digest (NN_RESUME_SHA, held in memory) — copied over the step, on disk
# before its name, the directory after. 1: not armed (nothing is set aside).
txn_arm_step() {
    local f="$TXN_DIR/rollback.sh" s h
    s=$(rollback_step)
    [[ -f $f && ! -L $f && -n ${NN_RESUME_SHA:-} ]] || return 1
    # armed already (the take-down's window arms it before the new agent
    # stands down): nothing written again
    if [[ -f $s && ! -L $s ]] && h=$(sha256sum < "$s" 2>/dev/null) && [[ ${h%% *} == "$NN_RESUME_SHA" ]]; then
        return 0
    fi
    rm -f -- "$s.nn-new"
    if ! { cp -- "$f" "$s.nn-new" && chmod 0600 "$s.nn-new"; }; then
        rm -f -- "$s.nn-new"
        return 1
    fi
    h=$(sha256sum < "$s.nn-new" | cut -d' ' -f1)
    if [[ $h != "$NN_RESUME_SHA" ]]; then
        echo "install.sh: $f is not the rollback.sh this run wrote: the boot-time step is not armed with it" >&2
        rm -f -- "$s.nn-new"
        return 1
    fi
    fsync_paths "$s.nn-new"
    mv -fT -- "$s.nn-new" "$s" || return 1
    fsync_paths "$ETC_DIR"
}
# Emptied (or removed: the restored version had none), once every file is
# the backed-up one: the restore's last step. Put back as it was backed up
# (empty, its owner, mode and times), on disk before its name.
txn_reset_step() {
    local s b
    [[ -n ${ETC_DIR:-} && -n ${TXN_DIR:-} ]] || return 0
    s=$(rollback_step)
    b=$TXN_DIR/backup$s
    if [[ -e $b || -L $b ]]; then
        [[ -f $s && ! -L $s && ! -s $s ]] && return 0
        rm -f -- "$s.nn-new"
        if [[ -f $b && ! -L $b && ! -s $b ]] && cp -a -- "$b" "$s.nn-new"; then
            fsync_paths "$s.nn-new"
            mv -fT -- "$s.nn-new" "$s" && fsync_paths "$ETC_DIR" && return 0
        else
            rm -f -- "$s.nn-new"
            rollback_step_empty && return 0
        fi
    elif [[ -e $s || -L $s ]]; then
        rm -f -- "$s" && fsync_paths "$ETC_DIR" && return 0
    else
        return 0
    fi
    echo "$NN_SELF: the boot-time step $s could not be emptied: it finishes this rollback again at the next boot" >&2
    return 1
}
# Why the step's transaction is not the one it was armed for (said, 0), or
# 1: its rollback.sh still pending, its state the digest the step carries,
# every backup the copy its sums name, every role binary in place or set
# aside the new version's or the backed-up one.
nn_resume_mismatch() {
    local r f h old new line
    if [[ ! -f $TXN_DIR/rollback.sh || -L $TXN_DIR/rollback.sh ]]; then
        echo "no pending rollback.sh in $TXN_DIR (done, refused or gone): a stale step"
        return 0
    fi
    if [[ $(txn_state_digest) != "${NN_STATE_SUMS:-}" ]]; then
        echo "the state in $TXN_DIR is not the one the step was armed with"
        return 0
    fi
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        if [[ $(sha256sum < "$TXN_DIR/backup${line#*  }" 2>/dev/null) != "${line%% *}  -" ]]; then
            echo "the copy of ${line#*  } in $TXN_DIR is not the one backed up"
            return 0
        fi
    done < "$TXN_DIR/sums"
    for r in northnarrow-agent northnarrow-watchdog; do
        old="" new=""
        while IFS= read -r line; do
            if [[ ${line#*  } == "$BIN_DIR/$r" ]]; then old=${line%% *}; fi
        done < "$TXN_DIR/sums"
        while read -r f h; do
            if [[ $f == "$r" ]]; then new=$h; fi
        done <<< "${NN_NEW_SUMS:-}"
        for f in "$BIN_DIR/$r" "$BIN_DIR/$r.nn-down"; do
            [[ -e $f || -L $f ]] || continue
            h=$(sha256sum < "$f" 2>/dev/null | cut -d' ' -f1)
            if [[ -z $h || ( $h != "$new" && $h != "$old" ) ]]; then
                echo "$f is neither the version this rollback takes down nor the one it restores"
                return 0
            fi
        done
    done
    return 1
}
# Its run at boot, not this transaction's: nothing restored. Left for the
# agent to sign (upgrade_rollback_refused, high: $ROLLBACK_REFUSED), the
# step emptied, the transaction's rollback.sh set aside (.refused), a new
# role binary set aside put back (the agent in place starts and signs).
nn_resume_refuse() {   # <why> <stage> <failed version> <restored version>
    local r h ROLLBACK_MARKER=$ROLLBACK_REFUSED
    echo "rollback.sh: REFUSED at boot — $1: nothing is restored" >&2
    write_rollback_marker "$2" "$1" "$3" "$4" "$(basename "$TXN_DIR")" || echo "rollback.sh: WARNING: $ROLLBACK_MARKER not written" >&2
    txn_reset_step || true
    if [[ -f $TXN_DIR/rollback.sh ]]; then mv -fT -- "$TXN_DIR/rollback.sh" "$TXN_DIR/rollback.sh.refused"; fi
    for r in northnarrow-agent northnarrow-watchdog; do
        [[ ! -e $BIN_DIR/$r && -f $BIN_DIR/$r.nn-down ]] || continue
        h=$(sha256sum < "$BIN_DIR/$r.nn-down" | cut -d' ' -f1)
        if [[ $'\n'${NN_NEW_SUMS:-}$'\n' == *$'\n'"$r $h"$'\n'* ]]; then mv -fT -- "$BIN_DIR/$r.nn-down" "$BIN_DIR/$r"; fi
    done
    fsync_paths "$BIN_DIR"
    logger -p auth.crit -t northnarrow-install -- "rollback.sh: a pending upgrade rollback was refused at boot ($1): nothing restored" 2>/dev/null || true
    nn_boot_start_agent
}
# The restored (or, refused, the installed) agent asked to start, bounded:
# this runs inside the watchdog's start, which goes on from here (a
# watchdog started before the agent is up cannot register: the lab's
# recovery boots). Never the watchdog's.
nn_boot_start_agent() {
    local wait=30
    systemctl is-enabled --quiet northnarrow-agent.service 2>/dev/null || return 0
    # test knob: honoured only off root, never on a real host
    [[ $EUID == 0 ]] || wait=${NN_TEST_BOOT_AGENT_WAIT:-$wait}
    systemctl reset-failed northnarrow-agent.service 2>/dev/null || true
    timeout "$wait" systemctl start northnarrow-agent.service || echo "rollback.sh: WARNING: northnarrow-agent.service not started within ${wait}s (its start goes on; the watchdog starts beside it)" >&2
}
# The transaction's rollback.sh done with: the files are back.
txn_resume_done() {
    [[ -f $TXN_DIR/rollback.sh ]] || return 0
    mv -fT -- "$TXN_DIR/rollback.sh" "$TXN_DIR/rollback.sh.done" 2>/dev/null || rm -f -- "$TXN_DIR/rollback.sh"
    fsync_paths "$TXN_DIR"
}
# <<< rollback_step

# ── upgrade transaction (rollback.sh carries a copy: txn_write_resume) ──
# Lab PR 220 (static review of baf4c25 P0 C-45 / G-07 / TD-09): `--upgrade`
# stopped the units, dropped the pins and overwrote binaries, units and
# configuration with no copy, no trap and no way back — a failure halfway
# (the binaries replaced and not the units, a new agent that does not start)
# left the host without a working agent. Now, before anything is stopped,
# every file the run may create or replace is copied (cp -a: bytes, mode,
# owner, times, extended attributes) into a transaction directory under
# $UPGRADE_TXN_ROOT, and the ones that do not exist yet are listed; the
# binaries and units are staged next to the installed ones and switched by
# rename(2); and an EXIT trap turns any failure after the stop into a
# rollback: the new units stopped through their own trusted-installer window
# (the same --grant-key), the copies renamed back over the targets, the new
# files removed, the previous units started again and checked, and a marker
# left for the previous agent to sign (`upgrade_rolled_back`). The evidence
# is not rolled back: the audit chain, its head anchor and the chain logs
# keep what the new agent appended. Exit 3: rolled back, the previous version
# runs (or, nothing having run, its files are back); 4: the rollback could not
# finish — the new hooks still protect the files ($TXN_DIR/rollback.sh does
# the rest once nothing protects them), a restored file is not the one backed
# up, or the restored version fails its own health check (the files are back,
# the previous units are not healthy: rollback.sh is marked done,
# rollback.sh.done — lot 2.8i, the review of #689, F4).
# Stages: prepared, stop, switch, start, health_check, committed. start_units
# does not fail on a unit that does not start: the health check finds it, so
# such a failure is reported at health_check.
TXN=0
TXN_DIR=""
TXN_T0=""
TXN_PHASE=""        # prepared, stop, switch, start, health_check, committed
TXN_REASON=""
TXN_SUMS=""         # the SHA-256 of every backed-up regular file, kept in memory too
NN_RESUME_SHA=""    # lot 2.8i: the SHA-256 of the rollback.sh this run wrote (txn_arm_step)
UNITS_TO_RESTART=()
old_ver=unknown
new_ver=unknown
old_build=unknown
new_build=unknown
# Every path a run may create or replace, one per line. A file install.sh
# creates only when it is missing (admin.pub and the bootstrap key, the
# COMBAT rulesets and carve-out list) is listed only when it is missing.
txn_targets() {
    local f
    for f in northnarrow-agent northnarrow-watchdog nn-admin northnarrow-scan; do echo "$BIN_DIR/$f"; done
    for f in northnarrow-agent northnarrow-watchdog northnarrow-watchdog-failed; do echo "$UNIT_DIR/$f.service"; done
    echo "$UNIT_DIR/northnarrow.slice"
    echo "$DROPIN_ROOT/northnarrow-agent.service.d/10-debian-perf-paranoid.conf"
    # lab PR 222: the copy-on-first-write drop-in (--cow-guard)
    echo "$DROPIN_ROOT/northnarrow-agent.service.d/20-cow-guard.conf"
    echo "$JOURNALD_NS_CONF"
    echo "$ETC_DIR/install-manifest.json"
    # lot 2.8i: the boot-time step (its backup is empty, never its content:
    # the restore empties it last — txn_reset_step)
    rollback_step; echo
    for f in fim-paths netflow-blocklist netflow-ja3-blocklist process-comm-allowlist netflow-comm-allowlist \
             security-tools daemon-data; do
        echo "$ETC_DIR/$f.v1"
    done
    echo "$ETC_DIR/process-comm-allowlist.local.example"
    for f in "$ETC_DIR/admin.pub" "$ADMIN_KEY_OUT" "$ETC_DIR/combat-rules.v4" "$ETC_DIR/combat-rules.v6" \
             "$ETC_DIR/combat-allow.cidrs"; do
        [[ -e "$f" || -L "$f" ]] || echo "$f"
    done
    # the control-surface files (install_bait) and the canary templates
    for f in agent.dev.lock kill_switch.conf maintenance.mode debug_disable.flag agent.legacy.conf; do
        echo "$ETC_DIR/$f"
    done
    for f in shutdown.signal disable.token override.config; do echo "$STATE_DIR/$f"; done
    for f in pause.flag unload.signal; do echo "$RUN_DIR/$f"; done
    for f in aws azure docker gcp generic; do echo "$ETC_DIR/canary-templates/$f.tmpl"; done
    # the signature `nn-admin config overlay sign` writes when the run adopts an overlay
    for f in "$ETC_DIR/combat-rules.v4" "$ETC_DIR/combat-rules.v6" "$ETC_DIR/combat-allow.cidrs"; do
        echo "$f.sig"
    done
    for f in "$ETC_DIR"/*.local; do
        if [[ -e "$f" ]]; then echo "$f.sig"; fi
    done
    return 0
}
# Copy each existing target under $TXN_DIR/backup and hash it (sums); list
# the missing ones (absent) and the missing directories they would be
# created in (absent-dirs); the edited `.v1` lists already kept as
# `<list>.v1.operator*` (operator-before).
txn_backup() {
    local p d
    : > "$TXN_DIR/absent"
    : > "$TXN_DIR/absent-dirs"
    : > "$TXN_DIR/sums"
    while IFS= read -r p; do
        [[ -n "$p" ]] || continue
        if [[ $p == "$(rollback_step)" && ( -e "$p" || -L "$p" ) ]]; then
            # lot 2.8i: there — its owner, mode and times, never its bytes
            # (empty: txn_begin saw to that)
            mkdir -p "$TXN_DIR/backup$(dirname "$p")" && cp -a --attributes-only -- "$p" "$TXN_DIR/backup$p" || return 1
        elif [[ -e "$p" || -L "$p" ]]; then
            mkdir -p "$TXN_DIR/backup$(dirname "$p")" && cp -a "$p" "$TXN_DIR/backup$p" || return 1
            if [[ -f "$p" && ! -L "$p" ]]; then sha256sum "$p" >> "$TXN_DIR/sums" || return 1; fi
        else
            echo "$p" >> "$TXN_DIR/absent"
            d=$(dirname "$p")
            if [[ ! -d "$d" ]]; then echo "$d" >> "$TXN_DIR/absent-dirs"; fi
        fi
    done < "$TXN_DIR/targets"
    for p in "$ETC_DIR"/*.v1.operator*; do
        if [[ -e "$p" ]]; then echo "$p"; fi
    done > "$TXN_DIR/operator-before"
}
# Put every target back as the backup holds it — a copy beside it, on disk,
# then rename(2) over it, so a target is the old file or the new one and
# never half of either — and remove what the run created. Non-zero when any
# path could not be restored (each one named).
# >>> restore_order (run by xtask/tests/install_scripts.rs)
# Lot 2.8i (the review of #689, F3): in phases — every other file (the
# package's kept files and what the run created included), then the role
# binaries, then the agent's unit, then the watchdog's — each phase's
# copies on disk before their renames, its directories after them; the
# boot-time step emptied last, once every file is the backed-up one. Killed
# (a power cut) anywhere before that, the step stays armed: at the next
# boot the agent's unit does not start (its ExecStartPre) and the
# watchdog's step finishes the restore. The agent's unit before the
# watchdog's: the step is the watchdog unit's, and the agent's unit of a
# version older than lot 2.8i does not wait for it (KNOWN_LIMITATIONS).
txn_restore_phase() {   # <path>
    case $1 in
        "$BIN_DIR/northnarrow-agent"|"$BIN_DIR/northnarrow-watchdog") echo role ;;
        */northnarrow-agent.service) echo agent-unit ;;
        */northnarrow-watchdog.service) echo watchdog-unit ;;
        "$(rollback_step)") echo step ;;
        *) echo other ;;
    esac
}
# <<< restore_order
txn_restore() {
    local p ph bad=0
    local -a moved synced dirs
    # lot 2.4d: the files are the previous version's again — a pending
    # manifest of the new ones goes
    [[ -z ${ETC_DIR:-} ]] || rm -f -- "$ETC_DIR/install-manifest.pending.json" || pending_name_left
    # The new agent, when it started, set chattr +i on $STATE_DIR again (as
    # every agent does at boot); stopped, it leaves the flag, and the
    # control-surface files kept there could not be put back (lab, 21/10: a
    # new watchdog that does not start beside a healthy new agent ended in
    # exit 4, "Operation not permitted"). Lifted as the forward path does;
    # the restored agent sets it again at its start.
    if command -v lsattr >/dev/null 2>&1 && lsattr -d "$STATE_DIR" 2>/dev/null | awk '{print $1}' | grep -q i; then
        echo "$NN_SELF: $STATE_DIR is immutable (set by the new agent) — lifting it for the restore" >&2
        chattr -i "$STATE_DIR" || bad=1
    fi
    for ph in other role agent-unit watchdog-unit; do
        moved=() synced=() dirs=()
        while IFS= read -r p; do
            [[ -n "$p" ]] || continue
            [[ $(txn_restore_phase "$p") == "$ph" ]] || continue
            dirs+=("$(dirname "$p")")
            rm -f "$p.nn-new"
            # the new role binaries moved aside by the take-down (txn_new_roles_aside)
            rm -f -- "$p.nn-down"
            # lot 2.4b: a role binary back by its own inode (`.nn-prev`), the
            # one the old set knows
            if (( ${HANDOVER:-0} || ${PKG_HANDOVER:-0} )) && handover_restore_role "$p"; then continue; fi
            # lot 2.4c: the package flow's files back by their own inodes too
            if (( ${PKG_HANDOVER:-0} )) && pkg_keep_restore "$p"; then continue; fi
            if [[ -e "$TXN_DIR/backup$p" || -L "$TXN_DIR/backup$p" ]]; then
                rm -f "$p.nn-rollback"
                if mkdir -p "$(dirname "$p")" && cp -a "$TXN_DIR/backup$p" "$p.nn-rollback"; then
                    moved+=("$p")
                    if [[ -f "$p.nn-rollback" && ! -L "$p.nn-rollback" ]]; then synced+=("$p.nn-rollback"); fi
                else
                    echo "$NN_SELF: could not restore $p from $TXN_DIR/backup$p" >&2
                    bad=1
                fi
            elif grep -qxF -- "$p" "$TXN_DIR/absent" && [[ -e "$p" || -L "$p" ]] && ! rm -f "$p"; then
                echo "$NN_SELF: could not remove $p (the upgrade created it)" >&2
                bad=1
            fi
        done < "$TXN_DIR/targets"
        # the fourth re-check of #685 (rev5 lab, U3): the package's other
        # files (its units, its data tree) back by their own inodes here,
        # before the restored agent starts (pkg_keep_restore_all) — each in
        # its phase
        if (( ${PKG_HANDOVER:-0} )); then pkg_keep_restore_all "$ph" || bad=1; fi
        if (( ${#synced[@]} )); then fsync_paths "${synced[@]}"; fi
        for p in ${moved[@]+"${moved[@]}"}; do
            if ! mv -fT "$p.nn-rollback" "$p"; then
                echo "$NN_SELF: could not restore $p from $TXN_DIR/backup$p" >&2
                bad=1
            fi
        done
        if [[ $ph == other ]]; then
            # a copy of an edited list the run kept: the restored list holds the same lines
            for p in "$ETC_DIR"/*.v1.operator*; do
                [[ -e "$p" ]] || continue
                grep -qxF -- "$p" "$TXN_DIR/operator-before" || rm -f "$p" || bad=1
            done
            while IFS= read -r p; do
                [[ -n "$p" ]] && rmdir "$p" 2>/dev/null
            done < <(sort -r "$TXN_DIR/absent-dirs")
        fi
        mapfile -t dirs < <(for p in ${dirs[@]+"${dirs[@]}"}; do if [[ -d $p ]]; then printf '%s\n' "$p"; fi; done | sort -u)
        if (( ${#dirs[@]} )); then fsync_paths "${dirs[@]}"; fi
    done
    # The bytes now in place are the ones hashed before the stop — against
    # the hashes this run holds in memory (a copy changed under it since is
    # caught); rollback.sh, a later process, has the file only (its run at
    # boot checked the file against the digest its step carries:
    # nn_resume_mismatch). A restored agent whose files were changed would
    # also fail its own install manifest check at boot.
    if [[ -s "$TXN_DIR/sums" ]] && ! sha256sum -c --quiet --strict <(printf '%s\n' "${TXN_SUMS:-$(cat "$TXN_DIR/sums")}") >&2; then
        echo "$NN_SELF: a restored file is not the one backed up (named above)" >&2
        bad=1
    fi
    # lot 2.8i: the boot-time step last, and only once every file is back
    if (( ! bad )); then txn_reset_step || bad=1; fi
    return "$bad"
}
txn_begin() {
    local d u s
    # Lot 2.8i (the review of #689): an armed boot-time step is a rollback
    # in progress — its files half restored, its new role binaries set
    # aside: not backed up as an installation. With the agent running it is
    # stale (the agent's unit starts only with the step empty: a version
    # older than lot 2.8i restored, KNOWN_LIMITATIONS) and emptied.
    s=$(rollback_step)
    if [[ -s $s ]]; then
        if systemctl is-active --quiet northnarrow-agent.service 2>/dev/null && : 2>/dev/null > "$s"; then
            echo "install.sh: WARNING: the boot-time step of an earlier rollback ($s) was armed beside a running agent: emptied" >&2
            logger -p auth.warning -t northnarrow-install -- "install.sh: a stale armed upgrade-rollback step was emptied ($s)" 2>/dev/null || true
        else
            echo "install.sh: REFUSED — the rollback of an earlier upgrade is pending ($s is armed): reboot (the" >&2
            echo "install.sh: watchdog unit's boot-time step finishes it and starts the restored agent), then install again" >&2
            echo "install.sh: (docs/operator/INSTALL_UPGRADE_UNINSTALL.md §2). Nothing was changed." >&2
            exit 1
        fi
    fi
    for d in "$UPGRADE_TXN_ROOT"/*/; do
        if [[ -e "${d}rollback.sh" ]]; then
            echo "install.sh: WARNING: the rollback of an earlier upgrade is still pending: ${d}rollback.sh (its header says" >&2
            echo "install.sh: how to finish it); this run backs up the files as they are now" >&2
        fi
    done
    old_ver=$("$BIN_DIR/northnarrow-agent" --version 2>/dev/null | head -1) || true
    old_ver=${old_ver:-unknown}
    # Lot 278: the new version is read once the window is open (tree_version)
    TXN_T0=$(date '+%F %T')
    TXN_DIR="$UPGRADE_TXN_ROOT/$(date -u +%Y%m%dT%H%M%SZ)-$$"
    if ! { install -d -m 0700 -o root -g root "$UPGRADE_TXN_ROOT" && chmod 0700 "$UPGRADE_TXN_ROOT" \
           && install -d -m 0700 -o root -g root "$TXN_DIR" \
           && txn_targets > "$TXN_DIR/targets" && txn_backup && TXN_SUMS=$(cat "$TXN_DIR/sums"); }; then
        echo "install.sh: REFUSED — the installed files could not be backed up into $TXN_DIR (disk space?):" >&2
        echo "install.sh: nothing was changed" >&2
        rm -rf "$TXN_DIR"
        exit 1
    fi
    for u in northnarrow-agent northnarrow-watchdog; do
        if systemctl is-enabled --quiet "$u.service" 2>/dev/null; then echo "$u.service"; fi
    done > "$TXN_DIR/enabled"
    TXN=1
    TXN_PHASE=prepared
    trap txn_on_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    echo "install.sh: upgrade transaction $TXN_DIR: $(find "$TXN_DIR/backup" \( -type f -o -type l \) 2>/dev/null | wc -l) installed file(s) backed up, $(grep -c . "$TXN_DIR/absent" || true) to be created"
}
txn_commit() {
    (( TXN )) || return 0
    # lot 2.4b: the old role binaries' inodes, kept for a rollback, go
    if (( ${HANDOVER:-0} )); then handover_commit; fi
    TXN_PHASE=committed
    trap - EXIT INT TERM HUP
    rm -rf "$TXN_DIR"
}
txn_on_exit() {
    local rc=$?
    set +e
    trap - EXIT
    # lot 2.4a: the staged copy of the tree's agent (stage_tree_agent)
    [[ -n ${TREE_AGENT:-} ]] && rm -rf "${TREE_AGENT%/*}"
    if (( rc == 0 )) || [[ $TXN_PHASE == committed || $TXN_PHASE == prepared ]]; then
        trap - INT TERM HUP
        # done, or refused before anything was stopped or changed: only the copies go
        rm -rf "$TXN_DIR"
        exit "$rc"
    fi
    # a second Ctrl-C must not leave the restore half done
    trap '' INT TERM HUP
    txn_rollback "$rc"
}
# The fourth re-check of #685 (NEW-A, b): the words the agent's refusal of a
# window for its lost-mapping count begins with
# (common::window_tree::MMAP_LOST_REFUSAL_MARK; xtask/tests/install_scripts.rs
# keeps the two equal). The agent answers the count with the refusal: asked
# once more, the window opens when no other mapping was lost since.
NN_LOST_COUNT_MARK='the lost-mapping count moved:'
# Whether the rollback asks the new agent for its window once more: the
# first refusal (`try` 1) was the agent's (exit 9) for its lost-mapping
# count — said, the refusal stays signed in the agent's journal. Never for
# another reason, never a third time.
txn_lost_count_refusal() {   # <exit status> <the refusal's text> <try>
    (( $1 == 9 && $3 == 1 )) || return 1
    [[ $2 == *"$NN_LOST_COUNT_MARK"* ]] || return 1
    echo "install.sh: the new agent refused the rollback's window for its lost-mapping count (answered with the refusal, signed in its journal): asking once more" >&2
    logger -p auth.notice -t northnarrow-install -- "upgrade rollback: the new agent's window refused for its lost-mapping count, asked once more" 2>/dev/null || true
    return 0
}
# The fourth re-check of #685 (its lab, alma9): the watchdog's unit
# restarts it forever (Restart=always) — every RestartSec=2s where systemd
# is older than 254 and ignores RestartSteps= — and each of its starts pulls
# the agent's (Wants=). A new watchdog that does not start kept restarting
# through the rollback: once the take-down had dropped the new set's pins,
# the agent it pulled started again, attached anew and kept the files
# (ROLLBACK INCOMPLETE). Inside the window, before the pins go, the new role
# binaries are moved aside (<path>.nn-down): a start before the files are
# back finds no binary and attaches nothing; txn_restore puts the previous
# ones back and removes these. Said when one cannot be moved: the take-down's
# own check still finds a unit started again.
txn_new_roles_aside() {
    local r
    # lot 2.8i: only with the transaction's rollback.sh written and armed as
    # the watchdog unit's boot-time step (txn_arm_step: on disk, with its
    # state, before anything goes aside) — the next boot's recovery of a
    # rollback killed (or a power cut) past this point
    if [[ -n ${TXN_DIR:-} ]] && ! txn_arm_step; then
        echo "install.sh: the new role binaries are not set aside: no rollback.sh in $TXN_DIR armed as the boot-time step ($(rollback_step)) to finish this rollback at the next boot were it killed" >&2
        return 0
    fi
    for r in northnarrow-agent northnarrow-watchdog; do
        [[ -e "$BIN_DIR/$r" ]] || continue
        mv -fT -- "$BIN_DIR/$r" "$BIN_DIR/$r.nn-down" \
            || echo "install.sh: the new $r could not be moved aside ($BIN_DIR/$r.nn-down): a start before the files are back could run it" >&2
    done
    fsync_paths "$BIN_DIR"
    return 0
}
# The new units down, through the new agent's own window: the files are
# its protected inodes until its hooks are gone.
# Lot 2.4a: the window this run had was the replaced agent's. A copy of this
# script no package vouches for (a release tarball, a source tree) gets the
# new agent's window from `nn-admin window-run`: the controlled stop and the
# pin root's removal run inside it, as its command.
# The fourth re-check of #685 (NEW-A, b): a refusal for the lost-mapping
# count is asked once more (txn_lost_count_refusal), on either path.
txn_new_window() {
    local code out rc try
    WINDOW_PATH=""
    NN_WINDOW_INHERITED=0
    # the fix round of #658 (item 7): the window this run inherited was the
    # replaced agent's (gone with its maps: the new agent closed every
    # window at its start), and the new agent's needs the key — never an
    # empty one
    if [[ -z $GRANT_KEY ]]; then
        echo "install.sh: the rollback needs the NEW agent's window, and this run has no key (--grant-key): its" >&2
        echo "install.sh: inherited window ${NN_WINDOW_GENERATION:-} was the replaced agent's. The new agent keeps running, protected." >&2
        return 1
    fi
    if nn_admin_knows window-run && ! under_our_scriptlet && ! script_is_packaged; then
        code="$(declare -p BIN_DIR BPFFS_ROOT TXN_DIR ETC_DIR ROLLBACK_STEP_NAME NN_RESUME_SHA; declare -f nn_unit_has_procs rm_pin_root txn_new_roles_aside txn_arm_step rollback_step fsync_paths)
set -u
# armed while the window lifts: once the new agent stood down, its pinned
# hooks keep its directories closed to a new entry (the lab of #689)
[[ -z \${TXN_DIR:-} ]] || txn_arm_step || true
\"\$BIN_DIR/nn-admin\" window-stop || exit 1
for ((i = 0; i < 20; i++)); do
    nn_unit_has_procs northnarrow-agent || nn_unit_has_procs northnarrow-watchdog || break
    sleep 0.5
done
for u in northnarrow-watchdog northnarrow-agent; do systemctl reset-failed \"\$u.service\" 2>/dev/null || true; done
txn_new_roles_aside
rm_pin_root
[[ ! -d \"\$BPFFS_ROOT\" ]]"
        echo "install.sh: taking the new units down inside nn-admin window-run (the new agent's window)"
        for try in 1 2; do
            rc=0
            # (its output read whole, then said: a refusal's words are read)
            out=$("$BIN_DIR/nn-admin" window-run --key "$GRANT_KEY" --window-secs 120 -- /bin/bash -p -c "$code" 2>&1) || rc=$?
            [[ -n $out ]] && printf '%s\n' "$out" >&2
            if (( rc == 0 )); then
                nn_record_window window-run "the new agent's take-down"
                return 0
            fi
            txn_lost_count_refusal "$rc" "$out" "$try" || return 1
        done
        return 1
    fi
    NN_REEXEC_OK=0
    for try in 1 2; do
        open_trusted_installer_window "$GRANT_KEY" && return 0
        txn_lost_count_refusal "${NN_WINDOW_REFUSAL_RC:-0}" "${NN_WINDOW_REFUSAL:-}" "$try" || return 1
    done
    return 1
}
txn_take_down_new() {
    local ids u
    ids=$(read_own_prog_ids)
    if systemctl is-active --quiet northnarrow-agent.service; then
        txn_new_window || return 1
    elif [[ -d "$BPFFS_ROOT" ]]; then
        rm_pin_root
        if [[ -d "$BPFFS_ROOT" ]]; then
            # its pins outlive it (DEP-020): the installed (new) agent once more, for its window
            start_agent_for_window || return 1
            ids=$(read_own_prog_ids)
            txn_new_window || return 1
        fi
    fi
    # lot 2.8i (the lab of #689): the boot-time step armed before the new
    # units stop, while the window lifts (the window-run path armed it
    # inside its command)
    if [[ -n ${TXN_DIR:-} && $WINDOW_PATH != window-run ]]; then
        txn_arm_step || true
    fi
    case "$WINDOW_PATH" in
        window-run) ;;
        tree)
            if nn_unit_has_procs northnarrow-agent || nn_unit_has_procs northnarrow-watchdog; then
                echo "install.sh: stopping the new units (the agent's controlled stop)"
                stop_nn_units || return 1
            fi ;;
        *)
            for u in northnarrow-watchdog northnarrow-agent; do
                if nn_unit_has_procs "$u"; then
                    echo "install.sh: stopping the new $u"
                    stop_nn_unit "$u"
                fi
            done ;;
    esac
    # (the window-run path moved them inside its command)
    txn_new_roles_aside
    purge_pin_root || return 1
    wait_own_programs_unloaded "$ids" || return 1
    txn_units_quiet
}
# Both new units without a process at one moment within 10 s. Lot 2.8i (the
# lab of #689, alma9, systemd 252): a new watchdog that does not start is
# restarted every 2 s, and each start runs the armed step's bash for a
# moment (its ExecStartPre=: written in this boot, it does nothing) — one
# look could fall on it. A start finds no binary (set aside) and the armed
# step refuses the agent's: the units are quiet between two starts.
txn_units_quiet() {
    local i
    for ((i = 0; i < 50; i++)); do
        if ! nn_unit_has_procs northnarrow-agent && ! nn_unit_has_procs northnarrow-watchdog; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}
# A pending rollback: this file's functions and the transaction's values in
# $TXN_DIR/rollback.sh, to run once nothing protects the files any more: in
# a boot with both units masked on the kernel command line (lot 2.4c:
# `systemctl disable` is refused while the hooks are pinned, lot 2.3a).
# Lot 2.8i (the fifth re-check of #685, a): EVERY function of this file
# (`declare -f`: a helper the restore path reaches — the package's kept
# files, a role binary back by its own inode — is never missing from it)
# and the handover's values (HANDOVER, PKG_HANDOVER: without them a written
# rollback.sh put the role binaries back as new inodes and left the
# package's kept files the new ones). Written in the boot it names
# (NN_RESUME_BOOT): its boot-time run (`--at-boot`, the watchdog unit's
# ExecStartPre, once the take-down armed it as the step: txn_arm_step) acts
# only in another boot — never beside the rollback that wrote it.
# Lot 2.8i (the review of #689): bash in privileged mode (`#!/bin/bash -p`:
# no BASH_ENV, ENV, SHELLOPTS, BASHOPTS, CDPATH, GLOBIGNORE, no function
# from the environment) and, as root, its own PATH; the digests its run at
# boot checks (NN_STATE_SUMS, NN_NEW_SUMS: nn_resume_mismatch); the state,
# the backups and the file itself on disk before its name is (F2).
txn_write_resume() {   # <stage> <reason>
    local f="$TXN_DIR/rollback.sh" NN_RESUME_BOOT NN_STATE_SUMS NN_NEW_SUMS
    # what its run reaches first, there before anything is written: the
    # resume, the restore (the role binaries and the package's kept files
    # by their own inodes), the step's checks and the masked boot it names
    declare -F nn_rollback_resume txn_restore handover_restore_role pkg_keep_restore_all \
        masked_boot_help nn_units_masked_at_boot nn_resume_mismatch nn_resume_refuse txn_reset_step \
        txn_resume_done nn_boot_start_agent fsync_paths >/dev/null || return 1
    NN_RESUME_BOOT=$(pkg_boot_id)
    printf '%s\n' ${UNITS_TO_RESTART[@]+"${UNITS_TO_RESTART[@]}"} > "$TXN_DIR/units" || return 1
    NN_STATE_SUMS=$(txn_state_digest)
    NN_NEW_SUMS=$(txn_new_role_sums)
    {
        echo '#!/bin/bash -p'
        echo "# install.sh, $(date -u +%Y-%m-%dT%H:%M:%SZ): the upgrade $old_ver -> $new_ver failed ($1)"
        echo "# and its rollback could not finish. Boot once with both units masked (kernel command line:"
        echo "#   systemd.mask=northnarrow-agent.service systemd.mask=northnarrow-watchdog.service), then"
        echo "#   sudo bash -p $f; then reboot normally."
        echo "# It restores the previous files and enables the previous units; in a boot where they are not"
        echo "# masked it also starts them and checks them. Armed as the watchdog unit's boot-time step"
        echo "# ($(rollback_step), run with --at-boot in another boot than this one) it checks the"
        echo "# transaction's state first, restores and starts the restored agent."
        echo 'set -uo pipefail'
        echo 'if (( EUID == 0 )); then PATH=/usr/sbin:/usr/bin:/sbin:/bin; fi'
        declare -p TXN_DIR BIN_DIR UNIT_DIR ETC_DIR RUN_DIR STATE_DIR BPFFS_ROOT ADMIN_SOCKET ROLLBACK_MARKER HEALTH_TIMEOUT NN_TS_RE NN_SELF \
            UPGRADE_TXN_ROOT PKG_HANDOVER_FILE PKG_ROLLED_BACK_FILE HANDOVER_ROLES NN_RESUME_BOOT NN_STATE_SUMS NN_NEW_SUMS \
            ROLLBACK_REFUSED ROLLBACK_STEP_NAME
        printf 'HANDOVER=%q\nPKG_HANDOVER=%q\nHEALTH_FAILURE=\nHEALTH_NOTE=\n' "${HANDOVER:-0}" "${PKG_HANDOVER:-0}"
        declare -f
        printf 'nn_rollback_resume %q %q %q %q "$@"\n' "$1" "$2" "$new_ver" "$old_ver"
    } > "$f.tmp" && chmod 0700 "$f.tmp" || return 1
    # (F2) the backups and the state (their filesystem), then this file, on
    # disk before its name; its directory after
    if ! timeout "${NN_SYNC_TIMEOUT:-120}" sync -f -- "$TXN_DIR"; then
        echo "install.sh: WARNING — the sync of $TXN_DIR did not complete within ${NN_SYNC_TIMEOUT:-120}s" >&2
    fi
    fsync_paths "$f.tmp"
    mv -fT "$f.tmp" "$f" || return 1
    fsync_paths "$TXN_DIR"
    NN_RESUME_SHA=$(sha256sum < "$f" | cut -d' ' -f1)
}
nn_rollback_resume() {   # (rollback.sh) <stage> <reason> <failed version> <restored version> [--at-boot [--in-scope]]
    local u at_boot=0 now why
    local -a units=()
    if [[ $EUID != 0 ]]; then
        echo "rollback.sh: must run as root" >&2
        return 1
    fi
    local NN_SELF=rollback.sh
    # lot 2.8i: what pkg_handover_rolled_back names
    local new_ver=$3 old_ver=$4
    if [[ ${5:-} == --at-boot ]]; then
        at_boot=1
        # never beside the rollback that wrote it: only in another boot
        now=$(pkg_boot_id)
        if [[ -z $now || $now == "${NN_RESUME_BOOT:-}" ]]; then
            echo "rollback.sh: written in this boot (${now:-boot unread}): the rollback that wrote it may still run — not run at boot" >&2
            return 1
        fi
        # Lot 2.8i (the review of #689): out of the watchdog's start (its
        # TimeoutStartSec=, TasksMax=, MemoryMax= would cut the restore),
        # in a scope of its own; the fixed name refuses a second run beside
        # it (a restart of the watchdog's start)
        if [[ ${6:-} != --in-scope ]] && command -v systemd-run >/dev/null 2>&1; then
            exec systemd-run --quiet --scope --collect --unit=northnarrow-boot-rollback -- /bin/bash -p "$0" --at-boot --in-scope </dev/null
        fi
    fi
    for u in northnarrow-agent northnarrow-watchdog; do
        if systemctl is-active --quiet "$u.service"; then
            echo "rollback.sh: $u is running and its hooks protect the files:" >&2
            masked_boot_help "run this again" >&2
            return 1
        fi
    done
    if [[ -d "$BPFFS_ROOT" ]]; then
        echo "rollback.sh: $BPFFS_ROOT is still there (pinned hooks):" >&2
        masked_boot_help "run this again" >&2
        return 1
    fi
    # Lot 2.8i (the review of #689, F4/F5): at boot, the transaction is the
    # one the step was armed for — or nothing is restored, and that is signed
    if (( at_boot )) && why=$(nn_resume_mismatch); then
        nn_resume_refuse "$why" "$1" "$3" "$4"
        return 1
    fi
    # a failure (or a kill) leaves the step armed and this file pending:
    # the next boot's run finishes it
    if ! txn_restore; then
        echo "rollback.sh: some files could not be restored (above); $TXN_DIR keeps the copies" >&2
        logger -p auth.crit -t northnarrow-install -- "rollback.sh: $3 -> $4: some files could not be restored; $TXN_DIR keeps the copies" 2>/dev/null || true
        return 1
    fi
    # lot 2.8i (the fifth re-check of #685, a): a package's transaction
    # rolled back here too is said where its package manager's next run
    # reads it
    if (( ${PKG_HANDOVER:-0} )); then pkg_handover_rolled_back "$1" "$2"; fi
    systemctl daemon-reload
    while IFS= read -r u; do
        if [[ -n "$u" ]]; then
            systemctl enable "$u" || echo "rollback.sh: WARNING: systemctl enable $u failed (masked in this boot: its enablement links were never removed)" >&2
        fi
    done < "$TXN_DIR/enabled"
    # lot 2.8i: none running before the upgrade is an empty list (its file
    # holds one empty line), never one unit named ""
    mapfile -t units < <(grep . "$TXN_DIR/units")
    if (( at_boot )); then
        # Lot 2.8i (the `.nn-down` recovery): run by the watchdog unit's
        # start in the boot after a rollback that was killed (SIGKILL, a
        # power cut) once its step was armed — the agent's start of this
        # boot did not run (its unit's ExecStartPre: the step armed). The
        # files are the previous version's again, the step empty; this
        # boot's start of the units (the watchdog's, going on from its
        # step, and the agent's) is the restored version's, whose agent
        # signs the marker (upgrade_rolled_back). Done once the files are
        # back (the restore synced them), never before (a kill until then:
        # the next boot runs it again).
        write_rollback_marker "$1" "$2" "$3" "$4" "$(basename "$TXN_DIR")" || echo "rollback.sh: WARNING: $ROLLBACK_MARKER not written" >&2
        txn_resume_done
        nn_boot_start_agent
        logger -p auth.warning -t northnarrow-install -- "rollback.sh: $3 rolled back to $4 ($1: $2) at boot, after a rollback that was interrupted; the restored units start now (their copies stay in $TXN_DIR)" 2>/dev/null || true
        echo "rollback.sh: rolled back to $4 at boot (an interrupted rollback of $3); the restored units start now; then remove $TXN_DIR"
        return 0
    fi
    # lot 2.8i (the review of #689, F4): the files are back — this file is
    # done with, whatever the units do next
    txn_resume_done
    if (( ${#units[@]} )) && nn_units_masked_at_boot; then
        # the marker lives in the run directory, which the reboot empties:
        # the system log keeps this rollback instead (not signed)
        logger -p auth.warning -t northnarrow-install -- "rollback.sh: $3 rolled back to $4 ($1: $2) in a boot that masks the units; they start at the next boot" 2>/dev/null || true
        echo "rollback.sh: the previous files ($4) are back; this boot masks the units: reboot normally —"
        echo "rollback.sh: the previous version starts at boot (${units[*]}); then remove $TXN_DIR"
        echo "rollback.sh: (this rollback is in the system log, not signed: its marker would not survive the reboot)"
        return 0
    fi
    if (( ${#units[@]} )); then
        write_rollback_marker "$1" "$2" "$3" "$4" "$(basename "$TXN_DIR")" || echo "rollback.sh: WARNING: $ROLLBACK_MARKER not written" >&2
        for u in northnarrow-agent northnarrow-watchdog; do
            if grep -qx "$u" "$TXN_DIR/units"; then
                echo "rollback.sh: starting $u"
                systemctl start "$u.service"
                if [[ $u == northnarrow-agent ]]; then sleep 3; fi
            fi
        done
        if ! upgrade_health_check "${units[@]}"; then
            echo "rollback.sh: the previous version ($4) is back but does not pass the health check: $HEALTH_FAILURE" >&2
            return 1
        fi
    fi
    echo "rollback.sh: rolled back to $4${units[*]:+ (${units[*]} healthy)}; remove $TXN_DIR"
}
# Lot 2.4c: this boot masks our units on the kernel command line (the
# exit `masked_boot_help` names): they cannot start in it.
nn_units_masked_at_boot() {
    local cmdline=/proc/cmdline
    # test knob: honoured only off root, never on a real host
    [[ $EUID == 0 ]] || cmdline=${NN_CMDLINE_FILE:-$cmdline}
    grep -Eq '(^| )systemd\.mask=northnarrow-(agent|watchdog)(\.service)?( |$)' "$cmdline" 2>/dev/null
}
txn_stuck() {   # <stage> <reason> <why>
    local st
    txn_write_resume "$1" "$2"
    st="northnarrow-agent $(systemctl is-active northnarrow-agent.service 2>/dev/null), northnarrow-watchdog $(systemctl is-active northnarrow-watchdog.service 2>/dev/null)"
    echo "" >&2
    echo "install.sh: ROLLBACK INCOMPLETE — $3." >&2
    echo "install.sh: the upgrade $old_ver -> $new_ver failed ($1: $2), and the previous files are not all" >&2
    echo "install.sh: back ($st): this host may be without a working NorthNarrow agent. To finish:" >&2
    masked_boot_help "run: sudo bash -p $TXN_DIR/rollback.sh (it restores the previous files from $TXN_DIR and enables the previous units)" >&2
    echo "install.sh: (docs/operator/INSTALL_UPGRADE_UNINSTALL.md §2)." >&2
    logger -p auth.crit -t northnarrow-install -- "upgrade rollback incomplete ($3): boot once with systemd.mask=northnarrow-agent.service systemd.mask=northnarrow-watchdog.service, run $TXN_DIR/rollback.sh, reboot" 2>/dev/null || true
    exit 4
}
txn_rollback() {   # <exit status of the failure>
    local stage=$TXN_PHASE reason=${TXN_REASON:-"a step failed (exit status $1; its message is above)"}
    local n_restored n_removed agent_was_up=0 record
    echo "" >&2
    echo "install.sh: UPGRADE FAILED — $stage: $reason" >&2
    echo "install.sh: rolling back to $old_ver from $TXN_DIR" >&2
    logger -p auth.err -t northnarrow-install -- "upgrade $old_ver -> $new_ver failed ($stage: $reason): rolling back" 2>/dev/null || true
    case $stage in
        stop)
            # lot 2.4b (the fix round's lab, HPR): the old set moved aside
            # and its successor never started
            if (( ${HANDOVER:-0} )); then handover_root_back || true; fi
            ;;
        start|health_check)
            # Lot 2.8i (the fifth re-check of #685, P3-c): rollback.sh is
            # written before anything is taken down — killed (SIGKILL, a
            # power cut) once the new role binaries were set aside, the
            # next boot finishes this rollback with it (the watchdog unit's
            # boot-time step, armed with it before the aside: the review of
            # #689); unwritten, nothing is set aside (txn_new_roles_aside)
            txn_write_resume "$stage" "$reason" ||
                echo "install.sh: WARNING: $TXN_DIR/rollback.sh could not be written (disk space?): the new role binaries are not set aside during the take-down" >&2
            # lot 2.4b: a handover the new agent did not complete leaves it
            # stopped and the old set enforcing (handover_take_down)
            if (( ${HANDOVER:-0} )) && handover_take_down; then
                :
            else
                txn_take_down_new || txn_stuck "$stage" "$reason" "the new agent's hooks still protect the files and its window could not be opened"
            fi
            ;;
    esac
    txn_restore || txn_stuck "$stage" "$reason" "some files could not be restored (named above)"
    # lot 2.8i (the review of #689, F4): the files are back — a rollback.sh
    # written for this rollback is done with (kept, as .done, with the
    # copies when the restored version is not healthy: exit 4 below)
    txn_resume_done
    n_restored=$(find "$TXN_DIR/backup" \( -type f -o -type l \) 2>/dev/null | wc -l)
    n_removed=$(grep -c . "$TXN_DIR/absent")
    systemctl daemon-reload
    # Lot 273d: the enablement is not one of the files restored above — the
    # units enabled before the upgrade are enabled again, as rollback.sh does
    while IFS= read -r u; do
        if [[ -n "$u" ]]; then systemctl enable "$u" 2>/dev/null || echo "install.sh: WARNING: $u could not be enabled again" >&2; fi
    done < "$TXN_DIR/enabled"
    systemctl restart systemd-journald@northnarrow.service 2>/dev/null
    echo "install.sh: restored $n_restored file(s) byte for byte; the $n_removed the upgrade would have created are gone"
    record="none: nothing was running before the upgrade, nothing was started"
    if (( ${#UNITS_TO_RESTART[@]} )); then
        if systemctl is-active --quiet northnarrow-agent.service; then agent_was_up=1; fi
        if (( ! agent_was_up )); then
            write_rollback_marker "$stage" "$reason" "$new_ver" "$old_ver" "$(basename "$TXN_DIR")" ||
                echo "install.sh: WARNING: $ROLLBACK_MARKER not written: the restored agent has nothing to sign" >&2
        fi
        durable_sync
        start_units "${UNITS_TO_RESTART[@]}"
        if ! upgrade_health_check "${UNITS_TO_RESTART[@]}"; then
            echo "" >&2
            echo "install.sh: ROLLBACK INCOMPLETE — the previous files are back, but $old_ver does not pass the health" >&2
            echo "install.sh: check: $HEALTH_FAILURE. This host may be without a working NorthNarrow agent: find the" >&2
            echo "install.sh: cause (systemctl status northnarrow-agent; journalctl --namespace=northnarrow -u" >&2
            echo "install.sh: northnarrow-agent --since \"$TXN_T0\"). The copies stay in $TXN_DIR." >&2
            logger -p auth.crit -t northnarrow-install -- "upgrade rolled back, but $old_ver does not pass the health check: $HEALTH_FAILURE" 2>/dev/null || true
            exit 4
        fi
        if (( agent_was_up )); then
            record="none: the previous agent never stopped (the stop did not complete); it signs the marker only at a boot"
        elif rollback_signed "$(basename "$TXN_DIR")" "$ETC_DIR/audit.log"; then
            record="upgrade_rolled_back, signed by the restored agent in $ETC_DIR/audit.log"
        else
            rm -f "$ROLLBACK_MARKER"
            record="none: the restored agent does not read $ROLLBACK_MARKER (older than lab PR 220); this message and the system log line are the record"
        fi
    fi
    # lot 2.4c: before the copies go (its kept files are listed there)
    if (( ${PKG_HANDOVER:-0} )); then pkg_handover_rolled_back "$stage" "$reason"; fi
    rm -rf "$TXN_DIR"
    echo "" >&2
    echo "install.sh: UPGRADE ROLLED BACK — $new_ver failed ($stage: $reason)." >&2
    if (( ${#UNITS_TO_RESTART[@]} )); then
        echo "install.sh:   running again: $old_ver (${UNITS_TO_RESTART[*]}: health check passed)" >&2
        if [[ -n "$HEALTH_NOTE" ]]; then echo "install.sh:   WARNING: $HEALTH_NOTE" >&2; fi
    else
        echo "install.sh:   the previous files are back: $old_ver" >&2
    fi
    echo "install.sh:   signed record: $record" >&2
    echo "install.sh:   kept: what the new agent appended to the audit chain and the chain logs (nn-admin audit verify)" >&2
    echo "install.sh:   what failed: journalctl --namespace=northnarrow -u northnarrow-agent -u northnarrow-watchdog --since \"$TXN_T0\"" >&2
    logger -p auth.err -t northnarrow-install -- "upgrade $old_ver -> $new_ver rolled back ($stage: $reason); signed record: ${record%%:*}" 2>/dev/null || true
    exit 3
}
# Agent first (it pins the maps the watchdog registers into), then the
# watchdog — the same order the operator uses on a fresh install. A start
# that fails is named; the health check says what it left.
start_units() {   # <unit>...
    local u w
    for u in northnarrow-agent northnarrow-watchdog; do
        for w in "$@"; do
            [[ "$w" == "$u" ]] || continue
            echo "install.sh: starting $u"
            systemctl start "$u.service" || echo "install.sh: systemctl start $u.service failed" >&2
            if [[ "$u" == northnarrow-agent ]]; then sleep 3; fi
        done
    done
    return 0
}

# >>> install_profile (run by xtask/tests/install_scripts.rs)
# Lot 341 (alpha 2/4): the response profile this run records in the install
# manifest, from the manifest already there ($1) and --profile ($2, may be
# empty). A host without a manifest is a fresh install: --profile, else
# `alpha` (observe-only). An install keeps its profile (none recorded: an
# install older than the field, whose agent enforces); a --profile that
# differs from it is refused (exit 2) — switching an installed agent is a
# signed operator action. Prints the profile to record, empty for none.
install_profile() {   # <existing manifest> <asked profile>
    local manifest=$1 asked=$2 current=""
    if [[ ! -e "$manifest" ]]; then
        echo "${asked:-alpha}"
        return 0
    fi
    current=$(sed -n 's/^[[:space:]]*"profile":[[:space:]]*"\([a-z]*\)".*/\1/p' "$manifest" | head -1)
    if [[ -n "$asked" && "$asked" != "${current:-enforcing}" ]]; then
        echo "install.sh: this install's profile is ${current:-enforcing}; --profile $asked does not switch an installed agent." >&2
        echo "install.sh: Switching is a signed operator action, applied at the agent's next start:" >&2
        echo "install.sh:   echo 'profile = $asked' > /root/profile.local" >&2
        echo "install.sh:   nn-admin config overlay set profile --file /root/profile.local --key <config-manage key>" >&2
        echo "install.sh: (docs/operator/ALPHA_PROFILE.md). Nothing was changed." >&2
        return 2
    fi
    echo "${asked:-$current}"
}
# <<< install_profile

# >>> bpf_loader_allow (run by xtask/tests/install_scripts.rs)
# Lot 341 (the review of #550, F2): the program types a tester's tracing
# tools load — bpftrace's and BCC's kprobe:, tracepoint:, interval:/profile:
# (perf_event), rawtracepoint: and kfunc:/fentry: (tracing) probes. The other
# refused types (raw_tracepoint_writable, struct_ops, ext, lsm) take a hook's
# place: a policy line signed by hand (docs/operator/RULE_POLICY.md §2.5).
BPF_TOOL_TYPES=kprobe,tracepoint,perf_event,raw_tracepoint,tracing
# Where BCC's tools are (Debian and Ubuntu: /usr/sbin/*-bpfcc; Fedora, RHEL:
# /usr/share/bcc/tools).
BCC_TOOL_GLOBS=${BCC_TOOL_GLOBS:-"/usr/sbin/*-bpfcc /usr/share/bcc/tools/*"}
# Where bpftrace and an `env` shebang's interpreter are looked up.
BPF_TOOL_PATH=${BPF_TOOL_PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}

# A path a bpf-loader-allow line takes: absolute, no '.' or '..' component,
# no whitespace, an executable file.
bpf_loader_path_ok() {
    local p=$1
    [[ $p == /?* && $p != *[[:space:]]* ]] || return 1
    case "/$p/" in
        */./*|*/../*) return 1 ;;
    esac
    [[ -f $p && -x $p ]]
}

# The loaders --allow-bpf-tools names on this host, one a line: bpftrace,
# and the interpreter of BCC's tools (the kernel matches a loader by the
# executable it runs — a BCC tool's is its Python interpreter, so its line
# lets any root Python program load those types).
bpf_tool_loaders() {
    local p g f interp rest
    p=$(PATH=$BPF_TOOL_PATH command -v bpftrace 2>/dev/null || true)
    [[ -n $p ]] && bpf_loader_path_ok "$p" && echo "$p"
    for g in $BCC_TOOL_GLOBS; do
        for f in $g; do
            [[ -f $f ]] || continue
            read -r interp rest < <(head -n1 "$f" 2>/dev/null | sed -n 's/^#![[:space:]]*//p') || continue
            if [[ ${interp:-} == */env ]]; then
                interp=$(PATH=$BPF_TOOL_PATH command -v "${rest%% *}" 2>/dev/null || true)
            fi
            if [[ -n ${interp:-} ]] && bpf_loader_path_ok "$interp"; then
                echo "$interp"
                return 0
            fi
        done
    done
    return 0
}

# Lot 345 (the re-check of #550, N5): a script named by --allow-bpf-loader
# is a silent no-op — the kernel matches the executable it runs, which is
# the script's interpreter. Warned about, with the interpreter to name.
bpf_loader_script_warning() {
    local l=$1 first
    first=$(head -c 2 "$l" 2>/dev/null || true)
    if [[ $first == '#!' ]]; then
        echo "install.sh: WARNING: --allow-bpf-loader '$l' is a script: the kernel sees its interpreter" >&2
        echo "install.sh: ($(head -n1 "$l" | sed 's/^#![[:space:]]*//')), never the script, so this line allows nothing." >&2
        echo "install.sh: Name the interpreter instead (every script it runs may then load those types)." >&2
    fi
    return 0
}

# The policy to sign: the policy in force ($1, may be absent) and one
# `bpf-loader-allow <path> $BPF_TOOL_TYPES` line for each loader on stdin
# that it does not name yet. Lot 345 (the re-check of #550, N4): a line
# already there that lacks some of $BPF_TOOL_TYPES is widened to them (its
# own types kept, the missing ones appended; it was kept as it was, and the
# summary said "allowed" while those types stayed refused); a policy whose
# last line has no newline gets one before the appended lines (they were
# glued to it, and the agent refused the whole policy).
# BPF_ALLOWED: the loaders the result names this way.
bpf_loader_policy() {
    local current=$1 l loaders=() missing
    BPF_ALLOWED=()
    while read -r l; do
        [[ -n $l ]] || continue
        case " ${loaders[*]-} " in *" $l "*) continue ;; esac
        loaders+=("$l")
    done
    if [[ -r $current ]]; then
        # each line naming one of the loaders, widened; every other as it is
        awk -v want="$BPF_TOOL_TYPES" -v loaders="${loaders[*]-}" '
            BEGIN { n = split(loaders, L, " "); for (i = 1; i <= n; i++) is[L[i]] = 1 }
            $1 == "bpf-loader-allow" && ($2 in is) && NF >= 3 && $3 !~ /^#/ {
                k = split($3, have, ",")
                for (i = 1; i <= k; i++) got[have[i]] = 1
                m = split(want, W, ",")
                add = ""
                for (i = 1; i <= m; i++) if (!(W[i] in got)) add = add "," W[i]
                delete got
                if (add != "") {
                    rest = ""
                    for (i = 4; i <= NF; i++) rest = rest " " $i
                    print "bpf-loader-allow " $2 " " $3 add rest
                    next
                }
            }
            { print }
        ' "$current"
    fi
    for l in ${loaders[@]+"${loaders[@]}"}; do
        if [[ -r $current ]] && awk -v p="$l" '$1 == "bpf-loader-allow" && $2 == p { f = 1 } END { exit !f }' "$current"; then
            missing=$(awk -v p="$l" -v want="$BPF_TOOL_TYPES" '
                $1 == "bpf-loader-allow" && $2 == p {
                    k = split($3, have, ","); for (i = 1; i <= k; i++) got[have[i]] = 1
                    m = split(want, W, ","); out = ""
                    for (i = 1; i <= m; i++) if (!(W[i] in got)) out = out (out == "" ? "" : ",") W[i]
                    print out; exit
                }' "$current")
            if [[ -n $missing ]]; then
                BPF_ALLOWED+=("$l (widened: +$missing)")
            else
                BPF_ALLOWED+=("$l (already in the policy)")
            fi
            continue
        fi
        echo "bpf-loader-allow $l $BPF_TOOL_TYPES"
        BPF_ALLOWED+=("$l")
    done
}

# Lot 345 (the re-check of #550, N3b): the policy on disk is signed with the
# install's key only when it is the verified policy in force — on a reinstall
# over a kept configuration, an unsigned edit of it would have been signed
# with the rest. `nn-admin config overlay status` says NOT LOADED for a
# rule-policy.local whose signature does not verify; then nothing is signed.
bpf_loader_policy_verified() {
    local current=$1 line
    [[ -e $current ]] || return 0
    line=$("$BIN_DIR/nn-admin" config overlay status --dir "$ETC_DIR" --admin-pub "$ETC_DIR/admin.pub" \
        --agent-id-file "$ETC_DIR/agent_id" --audit-log "$ETC_DIR/audit.log" 2>/dev/null \
        | awk '$1 == "rule-policy" { print; exit }' || true)
    [[ -n $line && $line != *"NOT LOADED"* && $line == *signed* ]]
}

# Sign and apply the lines through the running agent with the install's key
# ($1: a config-manage key). Prints what to do when it cannot.
apply_bpf_loader_allow() {
    local key=$1 candidate loaders
    loaders=$( { (( ALLOW_BPF_TOOLS )) && bpf_tool_loaders; printf '%s\n' ${ALLOW_BPF_LOADERS[@]+"${ALLOW_BPF_LOADERS[@]}"}; } | awk 'NF && !seen[$0]++')
    if [[ -z $loaders ]]; then
        echo "install.sh: WARNING: --allow-bpf-tools found no bpftrace and no BCC tool on this host: nothing allowed" >&2
        BPF_ALLOWED=()
        return 0
    fi
    candidate=$(mktemp)
    bpf_loader_policy "$ETC_DIR/rule-policy.local" <<< "$loaders" > "$candidate"
    # The review of #553 (F5): a line (hand-made: install.sh writes none)
    # that opens lsm, struct_ops or ext lets its loader blind or starve the
    # agent — the content judge reads no return value — so install.sh does
    # not sign it with the rest: the operator signs that policy, knowingly
    if awk '$1 == "bpf-loader-allow" && $3 ~ /(^|,)(lsm|struct_ops|ext)(,|$)/ { f = 1 } END { exit !f }' "$candidate"; then
        echo "install.sh: WARNING: the policy in force has bpf-loader-allow line(s) opening lsm, struct_ops or ext:" >&2
        awk '$1 == "bpf-loader-allow" && $3 ~ /(^|,)(lsm|struct_ops|ext)(,|$)/ { print "  " $0 }' "$candidate" >&2
        echo "install.sh: a program of those types can blind or starve the agent (its return values are not judged):" >&2
        echo "install.sh: install.sh signs no such policy. Review it and sign it yourself: docs/operator/RULE_POLICY.md §2.5" >&2
        BPF_ALLOWED=()
        rm -f "$candidate"
        return 0
    fi
    if [[ -z $key || ! -r $key ]]; then
        echo "install.sh: WARNING: no config-manage key to sign the bpf-loader-allow lines with (--grant-key)." >&2
        echo "install.sh: sign them yourself: sudo nn-admin policy set --file <policy> --key <config-manage key>" >&2
        sed -n 's/^bpf-loader-allow /  bpf-loader-allow /p' "$candidate" >&2
        BPF_ALLOWED=()
        rm -f "$candidate"
        return 0
    fi
    if ! bpf_loader_policy_verified "$ETC_DIR/rule-policy.local"; then
        echo "install.sh: WARNING: $ETC_DIR/rule-policy.local is not the verified policy in force (its signature" >&2
        echo "install.sh: does not verify: nn-admin config overlay status): the bpf-loader-allow lines are NOT signed" >&2
        echo "install.sh: over it. Review it, then sign the lines yourself: docs/operator/RULE_POLICY.md §2.5" >&2
        BPF_ALLOWED=()
        rm -f "$candidate"
        return 0
    fi
    if "$BIN_DIR/nn-admin" policy set --file "$candidate" --key "$key"; then
        echo "install.sh: signed bpf-loader-allow lines applied: ${BPF_ALLOWED[*]}"
    else
        echo "install.sh: WARNING: the agent refused the bpf-loader-allow lines (above): those loaders stay refused" >&2
        BPF_ALLOWED=()
    fi
    rm -f "$candidate"
}
# <<< bpf_loader_allow
# each --allow-bpf-loader path checked before anything changes
for l in ${ALLOW_BPF_LOADERS[@]+"${ALLOW_BPF_LOADERS[@]}"}; do
    if ! bpf_loader_path_ok "$l"; then
        echo "install.sh: --allow-bpf-loader '$l': an absolute path with no '.' or '..' component and no" >&2
        echo "install.sh: whitespace, of an executable on this host. Nothing was changed." >&2
        exit 2
    fi
    bpf_loader_script_warning "$l"
done

# >>> install_summary (run by xtask/tests/install_scripts.rs)
# Lot 341 (alpha 2/4): what a tester reads at the end — the profile, whether
# the agent runs, where the records are, how to see the status, how to
# uninstall. PROFILE_RECORDED, STARTED_NOW, MODE, ADMIN_KEY_OUT, REPO_ROOT.
install_summary() {
    local key="<your admin key>" profile=${PROFILE_RECORDED:-enforcing}
    [[ -n ${BPF_ALLOWED+x} ]] || BPF_ALLOWED=()
    [[ -f "$ADMIN_KEY_OUT" ]] && key=$ADMIN_KEY_OUT
    echo ""
    echo "NorthNarrow is installed."
    case $profile in
        alpha) echo "  profile   : alpha — observe-only: nothing of yours is killed, blocked or quarantined; every verdict"
               echo "              is recorded with what it would have done. The host's integrity and the agent's"
               echo "              self-protection stay enforced: foreign tracing BPF programs (bpftrace, BCC),"
               echo "              untrusted kernel modules, kexec, the ftrace/kprobes/lockdown switches and the"
               echo "              guarded sysctls are refused (docs/operator/ALPHA_PROFILE.md §1)." ;;
        *)     echo "  profile   : $profile — the agent's responses run (kill, quarantine, isolation)." ;;
    esac
    if (( STARTED_NOW )); then
        echo "  running   : yes — agent and watchdog active, started again at every boot"
    elif [[ $MODE == full ]]; then
        echo "  running   : no — start it (and at every boot): sudo systemctl enable --now northnarrow-agent northnarrow-watchdog"
    else
        echo "  running   : as the package manager left it (systemctl status northnarrow-agent)"
    fi
    if (( ${#BPF_ALLOWED[@]} )); then
        echo "  bpf tools : allowed for ${BPF_ALLOWED[*]} — signed bpf-loader-allow lines: any root"
        echo "              process running them may load tracing BPF programs (for python3: ANY root"
        echo "              Python script), which read every process's memory, the agent's included."
        echo "              Programs that would kill or blind the agent (fmod_ret, bpf_send_signal,"
        echo "              bpf_probe_write_user, bpf_override_return) stay refused. Remove the lines on a"
        echo "              host that is not a test host (docs/operator/RULE_POLICY.md §2.5)"
    else
        echo "  bpf tools : refused (bpftrace, BCC) — $([[ $MODE == full ]] && echo "install with --allow-bpf-tools, or ")sign"
        echo "              bpf-loader-allow lines (docs/operator/RULE_POLICY.md §2.5)"
    fi
    echo "  status    : sudo nn-admin status --key $key"
    echo "  records   : sudo nn-admin detections --key $key   (signed, in $STATE_DIR)"
    echo "              logs: journalctl --namespace=northnarrow -u northnarrow-agent"
    if [[ $MODE == full ]]; then
        echo "  uninstall : sudo $REPO_ROOT/deploy/uninstall.sh --purge --grant-key $key"
    else
        echo "  uninstall : remove the northnarrow package with your package manager"
    fi
    if [[ -f "$ADMIN_KEY_OUT" ]]; then
        echo "  admin key : $ADMIN_KEY_OUT — it switches the profile, unlocks and uninstalls: keep it safe, off this host"
    fi
    echo "  more      : docs/operator/ALPHA_PROFILE.md (the profile, switching to enforcing),"
    echo "              docs/operator/INSTALL_UPGRADE_UNINSTALL.md, sudo nn-admin host-check (host hardening)"
}
# <<< install_summary

require_root
# Lot 2.4c (the line lot FB1 wrote): one friendly line at the end of a
# successful install or upgrade — on a terminal only, and only when the
# installed nn-admin knows the verb (an older one never names it)
feedback_line() {
    [[ -t 1 ]] || return 0
    "$BIN_DIR/nn-admin" feedback-report --help >/dev/null 2>&1 || return 0
    echo "Thank you for trying NorthNarrow! To help us catch false alarms, \`sudo nn-admin feedback-report\` writes an anonymous report for you to read and share by hand (nothing is ever sent automatically)."
}
# The restart list, read: our units' names (UNITS_TO_RESTART), and — lot
# 2.4d (the re-check of #674, N2) — the transaction of another boot a
# configure step resumed (`resume=<dir>`, PKG_RESUME_TXN: its copies kept
# until the started agent passed the check that follows). Any other line
# is ignored.
pkg_restart_read() {
    local l
    UNITS_TO_RESTART=()
    PKG_RESUME_TXN=""
    [[ -f $PKG_RESTART_FILE && ! -L $PKG_RESTART_FILE ]] || return 0
    while IFS= read -r l; do
        case $l in
            northnarrow-agent|northnarrow-watchdog) UNITS_TO_RESTART+=("$l") ;;
            resume=*)
                l=${l#resume=}
                [[ $l == "$UPGRADE_TXN_ROOT"/?* && $l != *..* && $l != */package-* ]] && PKG_RESUME_TXN=$l ;;
        esac
    done < "$PKG_RESTART_FILE"
}
if [[ $MODE == verify ]]; then
    # Lab PR 220: the rpm %posttrans, after the whole transaction (the old
    # package's scriptlets included): the health of the units the configure
    # step restarted, listed in the restart list it kept for this check.
    # Nothing to check on a first install (nothing was restarted).
    [[ -s "$PKG_RESTART_FILE" ]] || exit 0
    pkg_restart_read
    pkg_health_or_fail "${UNITS_TO_RESTART[@]}" || exit 1
    # lot 2.4d (N2): the resumed transaction of another boot is complete
    if [[ -n $PKG_RESUME_TXN ]]; then
        rm -rf -- "$PKG_RESUME_TXN"
        rm -f -- "$PKG_HANDOVER_FILE"
        echo "install.sh: the package transaction interrupted in another boot is complete: its copies ($PKG_RESUME_TXN) are removed"
    fi
    # the rpm's last word on an upgrade it checked
    feedback_line
    exit 0
fi
if [[ $MODE != full ]]; then
    # External audit DEP-008: no check here can tell where the package came
    # from — these are the package's own scripts, and a swapped package
    # brings its own. The origin is checked before the package command:
    # dnf/yum with gpgcheck=1 or `rpm -K` (the .rpm is signed), the
    # tag-bound attestation for the .deb.
    PROVENANCE="package"
    if [[ $MODE == configure ]]; then
        echo "install.sh: package install — the package's origin is not verified by install.sh; check it before installing (rpm: signature, deb: attestation; docs/operator/INSTALL_UPGRADE_UNINSTALL.md §6.1)"
    fi
else
verify_release
require_provenance_floor
require_file "$AGENT_BIN"    "run \`cargo xtask build --release\` first (xtask builds the eBPF object + userland atomically; a plain \`cargo build\` cannot produce an installable agent — agent/build.rs refuses a stale/unstamped eBPF object)"
require_file "$WATCHDOG_BIN" "run \`cargo xtask build --release\` first (or \`cargo build --release -p northnarrow-watchdog\`)"
require_file "$NN_ADMIN_BIN" "run \`cargo xtask build --release\` first (or \`cargo build --release -p northnarrow-agent --bin nn-admin\`)"
require_file "$SCAN_BIN"     "run \`cargo xtask build --release\` first (or \`cargo build --release -p northnarrow-scan\`)"
# Refuse a stale agent binary BEFORE we touch the live system.
require_fresh_ebpf
fi
# --package-stop runs from the package's pre-unpack hook, before any file of
# the new package exists (on a first install not even the data tree): it
# needs nothing but the installed nn-admin, so it skips the tree checks.
if [[ $MODE != stop ]]; then
require_file "$AGENT_UNIT_SRC"    "expected at $AGENT_UNIT_SRC (this script's sibling deploy/systemd/)"
require_file "$WATCHDOG_UNIT_SRC" "expected at $WATCHDOG_UNIT_SRC"
require_file "$WATCHDOG_FAILED_UNIT_SRC" "expected at $WATCHDOG_FAILED_UNIT_SRC (lab PR 216: the watchdog's OnFailure= handler)"
require_file "$SLICE_UNIT_SRC" "expected at $SLICE_UNIT_SRC (lot 273d: the units' slice)"
require_file "$JOURNALD_NS_CONF_SRC" "expected at $JOURNALD_NS_CONF_SRC (NN journal-namespace cap; the LogNamespace=northnarrow journald config)"
require_file "$FIM_PATHS_V1_SRC"  "expected at $FIM_PATHS_V1_SRC (Tappa 9 C7 default FIM watched-paths list)"
require_file "$NETFLOW_BLOCKLIST_V1_SRC"     "expected at $NETFLOW_BLOCKLIST_V1_SRC (Tappa 10 N8 default NetFlow IP/CIDR blocklist)"
require_file "$NETFLOW_JA3_BLOCKLIST_V1_SRC" "expected at $NETFLOW_JA3_BLOCKLIST_V1_SRC (Tappa 10 N8 default NetFlow JA3 blocklist)"
require_file "$PROCESS_COMM_ALLOWLIST_V1_SRC" "expected at $PROCESS_COMM_ALLOWLIST_V1_SRC (Tappa 10.5 D1 default process comm allowlist)"
require_file "$NETFLOW_COMM_ALLOWLIST_V1_SRC" "expected at $NETFLOW_COMM_ALLOWLIST_V1_SRC (Tappa 10.5 D1 default NetFlow comm allowlist)"

require_dir() {
    local path=$1
    local hint=$2
    if [[ ! -d "$path" ]]; then
        echo "install.sh: required directory missing: $path" >&2
        echo "install.sh: $hint" >&2
        exit 1
    fi
}

require_dir "$CANARY_TEMPLATES_SRC_DIR" "expected at $CANARY_TEMPLATES_SRC_DIR (Tappa 9.5 K7 canary content templates)"
for tmpl in aws.tmpl azure.tmpl docker.tmpl gcp.tmpl generic.tmpl; do
    require_file "$CANARY_TEMPLATES_SRC_DIR/$tmpl" "expected at $CANARY_TEMPLATES_SRC_DIR/$tmpl (Tappa 9.5 K4 canary template)"
done

require_dir "$HONEYPOT_BAITS_SRC_DIR" "expected at $HONEYPOT_BAITS_SRC_DIR (Tappa 9.5.1 NN-L-FIM-024 control-surface files)"
for bait in agent.dev.lock kill_switch.conf maintenance.mode debug_disable.flag agent.legacy.conf shutdown.signal disable.token override.config pause.flag unload.signal; do
    require_file "$HONEYPOT_BAITS_SRC_DIR/$bait" "expected at $HONEYPOT_BAITS_SRC_DIR/$bait (Tappa 9.5.1 control-surface file)"
done
# Before anything on the host changes, a running install's stop included.
require_nft
# Lot 377: a preload list that loads a library into every program (exit 5).
if [[ $MODE == full ]]; then preload_check || exit $?; fi
# Lot 341: the profile this run records (refused before any change when
# --profile would switch an installed agent).
PROFILE_RECORDED=$(install_profile "$ETC_DIR/install-manifest.json" "$PROFILE") || exit 2

# Review of #480 (F11): an account of the agent's names that already exists
# is used as it is — the agent drops its workers and its scanner to it. It
# must be the account install.sh creates (below): a system account (uid and
# gid neither 0 nor in the login range of login.defs), no login shell, no
# usable password, no group but its own, a uid no other account shares, no
# process running as it but the agent's own children. Anything else — an
# operator's account, or one an attacker created to take the name — is
# refused here, before anything on the host is changed.
# >>> system_user_check
check_system_user() {   # <name>
    local name=$1 entry pw groups uid_min gid_min why=""
    local _n _p uid gid _g _h shell
    entry=$(getent passwd "$name") || return 0   # absent: created below
    IFS=: read -r _n _p uid gid _g _h shell <<< "$entry"
    uid_min=$(awk '$1 == "UID_MIN" { print $2 }' "$LOGIN_DEFS" 2>/dev/null || true)
    gid_min=$(awk '$1 == "GID_MIN" { print $2 }' "$LOGIN_DEFS" 2>/dev/null || true)
    [[ $uid_min =~ ^[0-9]+$ ]] || uid_min=1000
    [[ $gid_min =~ ^[0-9]+$ ]] || gid_min=1000
    if ! [[ $uid =~ ^[0-9]+$ && $gid =~ ^[0-9]+$ ]] || (( uid == 0 || gid == 0 )); then
        why="uid $uid, gid $gid: root's"
    elif (( uid >= uid_min || gid >= gid_min )); then
        why="uid $uid, gid $gid: not a system account (UID_MIN $uid_min, GID_MIN $gid_min in $LOGIN_DEFS)"
    else
        case $shell in
            */nologin|*/false) ;;
            *) why="its shell is '$shell', not nologin" ;;
        esac
    fi
    if [[ -z $why ]]; then
        # a locked password starts with ! or *; an empty one needs none
        if entry=$(getent shadow "$name"); then
            pw=$(cut -d: -f2 <<< "$entry")
        else
            pw=$_p
        fi
        # (`x`: no shadow entry, or a field no hash can equal)
        case $pw in
            '!'*|'*'*|x) ;;
            *) why="a usable password (or none needed)" ;;
        esac
    fi
    if [[ -z $why ]]; then
        groups=$(id -G "$name" 2>/dev/null || echo "?")
        [[ $groups == "$gid" ]] || why="groups '$groups', not its own group $gid alone"
    fi
    if [[ -z $why ]]; then
        local others
        others=$(getent passwd | awk -F: -v u="$uid" -v n="$name" '$3 == u && $1 != n { printf "%s ", $1 }')
        [[ -z $others ]] || why="uid $uid shared with ${others% }"
    fi
    if [[ -z $why ]]; then
        # an upgrade finds the running agent's workers (or scanner): its
        # children; any other process as this uid is not the agent's
        local agent p k v puid ppid
        agent=$(systemctl show -p MainPID --value northnarrow-agent.service 2>/dev/null || true)
        [[ $agent =~ ^[1-9][0-9]*$ ]] || agent=none
        for p in "$PROC_ROOT"/[0-9]*; do
            puid="" ppid=""
            { while read -r k v _; do
                case $k in Uid:) puid=$v ;; PPid:) ppid=$v ;; esac
              done < "$p/status"; } 2>/dev/null || continue
            [[ $puid == "$uid" && $ppid != "$agent" ]] || continue
            why="process ${p##*/} runs as it and is not the agent's child"
            break
        done
    fi
    if [[ -n $why ]]; then
        echo "install.sh: the existing account $name is not the unprivileged system account NorthNarrow creates — $why. Refused: remove the account (or make it a locked system account with its own group only and no shell), then install again (docs/operator/WORKERS.md)." >&2
        exit 1
    fi
}
# <<< system_user_check
check_system_user "$SCAN_USER"
check_system_user "$WORKER_USER"
check_system_user "$EXPORT_USER"
fi

# Lab PR 220: replacing an install is a transaction ("upgrade transaction" above):
# the copies are taken now, before anything is stopped or changed.
if [[ $MODE == full ]] && [[ -e "$BIN_DIR/northnarrow-agent" || -e "$UNIT_DIR/northnarrow-agent.service" ]]; then
    txn_begin
fi

# ── install ─────────────────────────────────────────────────────────
# ── running install? ──────────────────────────────────────────────────
# A unit counts as "running" in ANY state but inactive: `activating`
# (the watchdog restart loop after a failed agent boot) and `failed`
# still own or re-create the LSM pins, and an agent respawned mid-copy
# re-protects /usr/local/bin — the first verified-upgrade test hit
# exactly that (`install: cannot remove '/usr/local/bin/northnarrow-agent':
# Operation not permitted`). Those units are stopped, reset and, after
# the upgrade, restarted like active ones.

# ── pin root purge under the anti-tamper (review entry 39) ─────────────────
# /sys/fs/bpf/northnarrow holds the pinned maps, LSM programs and links; the
# running agent registers it in its protected-inode set, so `rm -rf` by root
# is denied unless a trusted-installer window is open. The window is opened
# through the agent's admin socket with a key carrying the `trusted-installer`
# role (the key install.sh bootstraps has it) and survives the agent's stop
# long enough for the purge (the override lives in a pinned map).
# External audit EBPF-001: the units refuse a manual stop
# (RefuseManualStop=yes) and their processes take systemd's signals only
# inside the trusted-installer window: stop by signal, SIGTERM first (the
# agent writes agent_stop), SIGKILL only if a process outlives 10 s.
stop_nn_unit() {
    local u=$1 i
    systemctl kill --signal=SIGTERM "$u.service" 2>/dev/null || true
    for ((i = 0; i < 20; i++)); do
        nn_unit_has_procs "$u" || break
        sleep 0.5
    done
    if nn_unit_has_procs "$u"; then
        systemctl kill --signal=SIGKILL "$u.service" 2>/dev/null || true
        sleep 1
    fi
    systemctl reset-failed "$u.service" 2>/dev/null || true
}
nn_unit_has_procs() {
    local cg c
    cg=$(systemctl show -p ControlGroup --value "$1.service" 2>/dev/null)
    # lot 273d: the units' slice of their own; an older install's units ran
    # in system.slice
    for c in "$cg" "/northnarrow.slice/$1.service" "/system.slice/$1.service"; do
        [[ -n "$c" && -n "$(cat "/sys/fs/cgroup$c/cgroup.procs" 2>/dev/null)" ]] && return 0
    done
    return 1
}
# Lot 273d (the lab's round 13, Debian 13): an upgrade that passed every
# health check left a host whose units were not enabled — they ran, and the
# next boot started no agent. Each unit must be enabled ("enabled": its
# [Install] links in place; a runtime-only enablement does not survive a
# reboot) and pulled in by the boot's default target. ENABLE_FAILURE names
# what is missing.
boot_enablement() {   # <unit>...
    local u state def deps
    ENABLE_FAILURE=""
    def=$(systemctl get-default 2>/dev/null) || def=""
    # read whole, then matched: `grep -q` on the pipe would close it early
    # and, under pipefail, fail the check on systemctl's SIGPIPE
    deps=$( [[ -n "$def" ]] && systemctl list-dependencies --plain --no-pager "$def" 2>/dev/null ) || true
    for u in "$@"; do
        state=$(systemctl is-enabled "$u.service" 2>/dev/null) || true
        if [[ "$state" != enabled ]]; then
            ENABLE_FAILURE="${ENABLE_FAILURE:+$ENABLE_FAILURE; }$u.service is ${state:-not known to systemd} (systemctl is-enabled)"
        elif [[ -z "$def" ]] || ! grep -qE "(^|[[:space:]])$u\.service$" <<<"$deps"; then
            ENABLE_FAILURE="${ENABLE_FAILURE:+$ENABLE_FAILURE; }$u.service is enabled but not pulled in by the default target ${def:-(unknown: systemctl get-default)}"
        fi
    done
    [[ -z "$ENABLE_FAILURE" ]]
}

# External audit DEP-006: the drain gate used to wait for "no LSM program on
# the host", a count that includes every other product's BPF-LSM programs
# (Cilium, Tetragon, another EDR): on such a host it never reached 0 and the
# upgrade aborted with the units already stopped. The agent now lists the ids
# of its own loaded programs in $OWN_IDS_FILE (anti_tamper/bpf_defense.rs,
# next to its pid file); they are read before the stop and waited for one by
# one. The ids come from the agent, not from the pins: in enforce mode a
# foreign handle on a pinned link is refused.
OWN_IDS_FILE=${OWN_IDS_FILE:-/run/northnarrow/bpf-own-ids}
LSM_DRAIN_TIMEOUT=${LSM_DRAIN_TIMEOUT:-30}
# Numeric first fields only: the list goes to bpftool as arguments. Lot 277
# (the re-review of #494, R2): the start-in-cgroup tracker's programs are
# marked `kept` — pinned beside the pin root ($BPFFS_ROOT-cgroup-join-v*),
# they outlive purge_pin_root on purpose, so that the marks survive the
# upgrade; the new agent swaps them for its own. uninstall.sh removes them.
# Lot 280a: so is the cgroup/sysctl judge ($BPFFS_ROOT-sysctl), which goes
# on refusing the guarded sysctls' harmful writes through the upgrade.
# Lot 285: so is the module files' write history's observer
# ($BPFFS_ROOT-module-writes), so that the history of the package
# transactions of this boot survives the upgrade.
read_own_prog_ids() {
    [[ -r "$OWN_IDS_FILE" ]] || return 0
    awk '$1 ~ /^[0-9]+$/ && $3 != "kept" {print $1}' "$OWN_IDS_FILE" | sort -un | tr '\n' ' '
}
# The ids among $1 still loaded. Only "No such file or directory" counts as
# unloaded; any other bpftool error keeps the id on the list.
own_progs_loaded() {
    local id out left=()
    for id in $1; do
        if out=$(LC_ALL=C bpftool prog show id "$id" 2>&1); then
            left+=("$id")
        elif [[ "$out" != *"No such file or directory"* ]]; then
            left+=("$id")
        fi
    done
    echo "${left[*]:-}"
}
# >>> lsm_progs_left (the same text in install.sh and uninstall.sh; xtask/tests/install_scripts.rs keeps them equal)
# Lot 377: the LSM programs the wait without a list of the agent's own (an
# agent older than the list, or a start refused before it loaded anything)
# waits for — every one on the host but those PID 1 holds. systemd's
# RestrictFileSystems= program (Debian 13) is loaded by PID 1 and held by it
# for as long as it runs: no stop of NorthNarrow detaches it, and the wait
# failed with the host half-uninstalled. PID 1's descriptors name what it
# holds (`prog_id:` in the fdinfo of a program's or a link's descriptor), as
# the agent's known-system judge reads them. One `bpftool prog show` header
# line per program left.
pid1_prog_ids() {
    { cat "${PROC_ROOT:-/proc}"/1/fdinfo/* 2>/dev/null || true; } |
        awk '$1 == "prog_id:" && $2 ~ /^[0-9]+$/ {print $2}' | sort -un | tr '\n' ' '
}
lsm_progs_left() {
    local held
    held=" $(pid1_prog_ids) "
    { bpftool prog show 2>/dev/null || true; } | awk -v held="$held" '
        $1 ~ /^[0-9]+:$/ && $2 == "lsm" {
            id = substr($1, 1, length($1) - 1)
            if (index(held, " " id " ") == 0) print
        }'
}
# <<< lsm_progs_left
# Wait until NorthNarrow's programs are gone: the ids in $1, or — for an
# agent that predates the list — every LSM program on the host, as before,
# naming what is left. Without bpftool: the units' processes and the pin root
# are the only holders; both are checked, and the unload itself is not.
wait_own_programs_unloaded() {
    local ids=$1 i left=$1 n=0
    if ! command -v bpftool >/dev/null 2>&1; then
        for ((i = 0; i < LSM_DRAIN_TIMEOUT; i++)); do
            nn_unit_has_procs northnarrow-agent || nn_unit_has_procs northnarrow-watchdog || break
            sleep 1
        done
        if nn_unit_has_procs northnarrow-agent || nn_unit_has_procs northnarrow-watchdog \
           || [[ -d "$BPFFS_ROOT" ]]; then
            echo "install.sh: a NorthNarrow unit still has processes, or the pin root is still there — stop them and re-run" >&2
            return 1
        fi
        echo "install.sh: bpftool not found — the agent and watchdog exited and the pin root is gone (the only holders"
        echo "install.sh: of the LSM programs); the unload itself cannot be confirmed"
        return 0
    fi
    if [[ -n "$ids" ]]; then
        echo "install.sh: waiting for NorthNarrow's BPF programs to unload (ids: $ids)"
        for ((i = 0; i < LSM_DRAIN_TIMEOUT; i++)); do
            left=$(own_progs_loaded "$ids")
            [[ -z "$left" ]] && return 0
            sleep 1
        done
        echo "install.sh: NorthNarrow BPF program(s) still loaded after ${LSM_DRAIN_TIMEOUT}s: ids $left" >&2
        echo "install.sh: (bpftool prog show id <id>) — another NorthNarrow process holds them; stop it and re-run" >&2
        return 1
    fi
    # lot 377: but those PID 1 holds (lsm_progs_left)
    echo "install.sh: no $OWN_IDS_FILE (an agent older than the list) — waiting for every LSM program on the host to detach (but those PID 1 holds)"
    for ((i = 0; i < LSM_DRAIN_TIMEOUT; i++)); do
        n=$(lsm_progs_left | grep -c . || true)
        [[ "$n" == 0 ]] && return 0
        (( i == 0 )) && echo "install.sh: waiting for $n LSM program(s) to detach"
        sleep 1
    done
    echo "install.sh: $n LSM program(s) still loaded after ${LSM_DRAIN_TIMEOUT}s:" >&2
    lsm_progs_left | sed 's/^/install.sh:   /' >&2
    echo "install.sh: if they are NorthNarrow's, another NorthNarrow process holds them: stop it and re-run" >&2
    return 1
}

# Lot 278: the version of the agent this tree installs, into new_ver. It
# executes the tree's own binary — from a checkout in a home, an unpacked
# tree in /tmp —, which the running agent's R009 judges: called only once the
# trusted-installer window is open (R009 records what the process tree of
# the installer the window was granted to executes, at Low), or when no agent
# runs. Not in a function's subshell, and `exec` in the substitution (bash
# forks a subshell for a substitution with a redirection and runs the command
# in a child of it): the binary is this script's shell's child, the window's
# installer (nn-admin's parent), with no fork between that R009's lineage walk
# would need to read while it still runs.

# >>> host_support (run by xtask/tests/install_scripts.rs)
# Lot 341 (alpha 2/4): a host this release cannot run on is refused before
# anything changes, each reason with what to do: not x86_64, systemd not the
# init system, no kernel BTF, a kernel the agent's own check says it does
# not support (`--btf-check`: BTF_RC 2, or 3 when it cannot read it; read
# by tree_version), and — when the units are to start now — the BPF LSM off
# or bpffs not mounted. A distribution outside the verified matrix is said,
# not refused (the kernel check decides). HOST_* name the facts' files.
host_support_check() {
    local why=() arch id ver lsm
    [[ ${HOST_CHECKED:-0} == 1 ]] && return 0
    arch=$(uname -m 2>/dev/null || echo unknown)
    [[ $arch == x86_64 ]] || why+=("the architecture is $arch: this release is built for x86_64 only")
    [[ -d "$HOST_SYSTEMD_DIR" ]] || why+=("systemd is not the init system ($HOST_SYSTEMD_DIR missing): the agent and its watchdog run as systemd units")
    if [[ ! -r "$HOST_BTF" ]]; then
        why+=("the kernel has no BTF ($HOST_BTF): the agent needs a kernel built with CONFIG_DEBUG_INFO_BTF=y")
    elif [[ ${BTF_RC:-0} == 2 ]]; then
        why+=("kernel $(uname -r 2>/dev/null) is NOT SUPPORTED by this release (northnarrow-agent --btf-check: ${BTF_VERDICT:-no detail})")
    elif [[ ${BTF_RC:-0} == 3 ]]; then
        why+=("the kernel's BTF could not be read (northnarrow-agent --btf-check: ${BTF_VERDICT:-no detail})")
    fi
    if (( ENABLE_AT_BOOT )) && (( ! UPGRADE )); then
        lsm=$(cat "$HOST_LSM" 2>/dev/null || true)
        if [[ ",$lsm," != *,bpf,* ]]; then
            why+=("the BPF LSM is off (${HOST_LSM}: ${lsm:-unreadable}): add 'bpf' to the kernel's lsm= list and reboot (docs/operator/KERNEL_COMPATIBILITY.md, \"Enabling the bpf LSM\"); or install now with --no-enable and enable the units after the reboot")
        fi
        if ! mountpoint -q "$HOST_BPFFS" 2>/dev/null; then
            why+=("bpffs is not mounted at $HOST_BPFFS (mount -t bpf bpf $HOST_BPFFS; systemd mounts it at boot on every supported distribution)")
        fi
    fi
    if (( ${#why[@]} )); then
        echo "install.sh: this host cannot run NorthNarrow — nothing was changed:" >&2
        local w
        for w in "${why[@]}"; do echo "install.sh:   - $w" >&2; done
        echo "install.sh: supported systems: docs/operator/KERNEL_COMPATIBILITY.md" >&2
        return 1
    fi
    id="" ver=""
    if [[ -r "$HOST_OS_RELEASE" ]]; then
        id=$(sed -n 's/^ID=//p' "$HOST_OS_RELEASE" | tr -d '"' | head -1)
        ver=$(sed -n 's/^VERSION_ID=//p' "$HOST_OS_RELEASE" | tr -d '"' | head -1)
    fi
    case "$id:${ver%%.*}:$ver" in
        ubuntu:*:22.04|ubuntu:*:24.04|ubuntu:*:26.04|debian:12:*|debian:13:*|almalinux:9:*|rocky:9:*|rhel:9:*) ;;
        *) echo "install.sh: NOTE: ${id:-this distribution} ${ver} is not in the verified matrix (Ubuntu 22.04/24.04/26.04, Debian 12/13, the RHEL 9 family); its kernel passed the agent's check — installing. Tell the project what you see (its issue tracker)." ;;
    esac
    HOST_CHECKED=1
    return 0
}
# <<< host_support

# Lot 354 (pre-alpha checks, F2b-2): what tells two builds of one version
# apart, for the upgrade's lines — "0.0.1 → 0.0.1" said nothing. The
# release's build (`git describe`, the Build: line mk-tarball writes in
# README-RELEASE.md) when there is one, and the start of the binary's
# SHA-256. It reads the file; it runs nothing.
build_label() { # <binary> [the release tree's root, which holds README-RELEASE.md]
    local sha build=
    sha=$(sha256sum "$1" 2>/dev/null | cut -c1-12)
    if [[ -n ${2:-} ]]; then
        build=$(cd "$2" 2>/dev/null && awk '/^Build:/ { print $2; exit }' README-RELEASE.md 2>/dev/null)
    fi
    echo "${build:+build $build, }sha256 ${sha:-unknown}"
}

# Lot 2.4a: the tree's agent runs from a root-owned copy staged for this
# run, never from the tree a user may have unpacked: a member of a window
# per process tree that runs such a binary leaves the window (its exec
# rule), and the drop-in quarantine below needs the window. STAGE_ROOT:
# the directories tried in order, the first one on a file system that
# allows exec (Ubuntu mounts /run noexec: the lot's lab round there found
# the staged copy refused, exit 126).
STAGE_ROOT=${STAGE_ROOT:-/run /var/lib}
TREE_AGENT=""
# whether the file system of <dir> lets its files run (not noexec); without
# findmnt, assumed so
exec_allowed_under() {   # <dir>
    local opts
    opts=$(findmnt -no OPTIONS --target "$1" 2>/dev/null) || return 0
    [[ ",$opts," != *,noexec,* ]]
}
# The fix round of #658 (item 7): the staged copy is hashed AFTER it is
# made and must have the digest of the tree's MANIFEST.sha256 line for the
# agent, read once the pre-flight verified the tree against it (a release:
# TREE_AGENT_SHA); a release tree whose agent has no such line is refused.
# A source tree (no manifest: --source-tree, recorded as such) has no digest
# to hold its copy to.
stage_tree_agent() {
    local d="" root want got
    [[ -n $TREE_AGENT && -x $TREE_AGENT ]] && return 0
    # stage directories a killed run left behind (an hour old: never a live run's)
    for root in $STAGE_ROOT; do
        find "$root" -maxdepth 1 -type d -name 'nn-install-stage.*' -user "$EUID" -mmin +60 \
            -exec rm -rf -- {} + 2>/dev/null || true
    done
    want=${TREE_AGENT_SHA:-}
    if [[ -z $want && -f ${REPO_ROOT:-/nonexistent}/MANIFEST.sha256 ]]; then
        echo "install.sh: the tree's MANIFEST.sha256 holds no verified line for its agent: its copy cannot be checked" >&2
        return 1
    fi
    for root in $STAGE_ROOT; do
        exec_allowed_under "$root" || continue
        d=$(mktemp -d "$root/nn-install-stage.XXXXXX") && break
        d=""
    done
    [[ -n $d ]] || return 1
    chmod 0700 "$d"
    install -m 0755 "$AGENT_BIN" "$d/northnarrow-agent" || { rm -rf "$d"; return 1; }
    got=$(sha256sum < "$d/northnarrow-agent") || got=""
    got=${got%% *}
    if [[ -n $want && $got != "$want" ]]; then
        echo "install.sh: the staged copy of the tree's agent has sha256 ${got:-unreadable}, the tree's is $want: refused" >&2
        rm -rf "$d"
        return 1
    fi
    TREE_AGENT="$d/northnarrow-agent"
    (( ${TXN:-0} )) || trap unstage_tree_agent EXIT
}
unstage_tree_agent() {
    if [[ -n $TREE_AGENT ]]; then rm -rf "${TREE_AGENT%/*}"; fi
    TREE_AGENT=""
}
tree_version() {
    if ! stage_tree_agent; then
        echo "install.sh: could not stage a verified copy of the tree's agent in a directory that allows exec" >&2
        echo "install.sh: (tried: $STAGE_ROOT). Nothing was changed by this step." >&2
        exit 1
    fi
    # the fix round of #658 (item 7): an agent that does not run here, or
    # names no version, stops the run (its checks below would be skipped)
    local rc=0
    new_ver=$(exec "$TREE_AGENT" --version 2>/dev/null) || rc=$?
    new_ver=${new_ver%%$'\n'*}
    if (( rc != 0 )) || [[ -z $new_ver ]]; then
        echo "install.sh: the tree's agent did not print its version (exit $rc): it cannot run on this host, or the" >&2
        echo "install.sh: tree is damaged. Nothing was changed by this step." >&2
        exit 1
    fi
    new_build=$(build_label "$AGENT_BIN" "${REPO_ROOT:-}")
    # The re-review of #497 (RR2): the drop-ins of our units' directories
    # this release's agent would quarantine, every one whatever its age
    # (its integrity round moves only one changed after its install) —
    # own_dropins_preflight reads them. Exit 3: some, 0: none, else the
    # tree's agent has no such check (an older release).
    DROPINS_RC=0
    DROPINS_FOUND=$(exec "$TREE_AGENT" --own-dropins check 2>/dev/null) || DROPINS_RC=$?
    # Lot 341: this release's verdict on the running kernel (host_support):
    # 0 supported (degraded included), 2 not supported, 3 unreadable
    BTF_RC=0
    BTF_VERDICT=""
    if [[ -r "$HOST_BTF" ]]; then
        BTF_VERDICT=$(exec "$TREE_AGENT" --btf-check "$HOST_BTF" 2>&1) || BTF_RC=$?
        # the verdict's own line (`btf-check <file>: NOT SUPPORTED — …`)
        BTF_VERDICT=$(grep -m1 -E '^btf-check .*(SUPPORTED|UNREADABLE|UNPARSEABLE)' <<<"$BTF_VERDICT" | cut -c1-240 || true)
    fi
}
# The re-review of #497 (RR2): with --accept-dropin-quarantine, the tree's
# agent moves them (inside the window, or with no agent left to judge the
# exec, as tree_version).
tree_dropins_quarantine() {
    DROPINS_RC=0
    # (a copy that cannot be staged moves nothing: the caller refuses)
    stage_tree_agent || {
        echo "install.sh: could not stage a verified copy of the tree's agent to move the drop-ins" >&2
        DROPINS_RC=1
        return 0
    }
    DROPINS_MOVED=$(exec "$TREE_AGENT" --own-dropins quarantine 2>&1) || DROPINS_RC=$?
}
# Run once, right after tree_version and before anything is stopped or
# changed: the operator's drop-ins this release's agent would quarantine
# are listed, and the run refused unless --accept-dropin-quarantine (a
# silent move of the operator's configuration is not an upgrade's to make).
DROPINS_CHECKED=0
DROPINS_RC=0
DROPINS_FOUND=""
DROPINS_MOVED=""
WINDOW_OPENED=0
# Pre-v0.2.0 cleanup: the settings of the LLM advisor (removed in Wave 4)
# are no longer accepted by the agent, which refuses to start with one. A
# drop-in of the agent's unit that still sets one is listed and the run
# refused before anything is changed; the operator's file is never edited.
removed_advisor_preflight() {
    local d="${DROPIN_ROOT:-/etc/systemd/system}/northnarrow-agent.service.d" f hits=""
    for f in "$d"/*.conf; do
        [[ -f $f ]] || continue
        # not a comment line (# or ;); a NN_ADE_* variable is only ignored by
        # the agent, never a reason to refuse
        if grep -Ev -- '^[[:space:]]*[#;]' "$f" 2>/dev/null | grep -Eq -- '(^|[[:space:]=])(--no-ade|--ade-(model|timeout|prompt|threads))([[:space:]=]|$)'; then
            hits+="$f"$'\n'
        fi
    done
    [[ -z $hits ]] && return 0
    echo "install.sh: these drop-ins still set an LLM advisor flag, removed in Wave 4;" >&2
    echo "install.sh: the agent refuses to start with one:" >&2
    while IFS= read -r f; do
        [[ -n $f ]] && echo "install.sh:   $f" >&2
    done <<< "$hits"
    echo "install.sh: REFUSED — remove those settings from the files above and run again" >&2
    echo "install.sh: (docs/operator/UPGRADE_NOTES_WAVE4.md). Nothing was changed." >&2
    return 1
}
# The lines of the agent's `--own-dropins check` behind its exit 3, on
# stderr: each drop-in it would move, and (the handed line of #666) each
# one it cannot judge (`cannot judge <path>: <why>`) — the reason of a
# refusal is never only the exit status.
own_dropins_show() {   # <the check's output>
    local l
    while IFS= read -r l; do
        case $l in
            "would move "*) echo "install.sh:   ${l#would move }" >&2 ;;
            "cannot judge "*) echo "install.sh:   $l" >&2 ;;
        esac
    done <<< "$1"
}
own_dropins_preflight() {
    (( ${DROPINS_CHECKED:-0} )) && return 0
    DROPINS_CHECKED=1
    removed_advisor_preflight || return 1
    # the coordinator's decision on #497's NN_ drop-ins: the agent's own
    # settings are kept configuration — listed, never a refusal
    own_dropins_kept "$DROPINS_FOUND"
    case "${DROPINS_RC:-0}" in
        0) return 0 ;;
        3) ;;
        *)
            echo "install.sh: WARNING: the tree's agent could not judge the drop-ins of its units' directories (exit $DROPINS_RC): not checked" >&2
            return 0 ;;
    esac
    echo "install.sh: the drop-in directories of the agent's own units hold drop-ins this release's agent quarantines:" >&2
    own_dropins_show "$DROPINS_FOUND"
    if (( ! ${ACCEPT_DROPIN_QUARANTINE:-0} )); then
        echo "install.sh: REFUSED — remove them (or move them out of those directories), or re-run with" >&2
        echo "install.sh: --accept-dropin-quarantine to have them moved to /var/lib/northnarrow/quarantine/dropins" >&2
        echo "install.sh: (docs/operator/UPGRADE_NOTES_WAVE4.md section 9)." >&2
        if (( ${WINDOW_OPENED:-0} )); then
            echo "install.sh: Nothing was changed (the trusted-installer window this run opened ends at its deadline)." >&2
        else
            echo "install.sh: Nothing was changed." >&2
        fi
        return 1
    fi
    tree_dropins_quarantine
    while IFS= read -r l; do
        [[ -n "$l" ]] && echo "install.sh: $l"
    done <<< "$DROPINS_MOVED"
    if (( DROPINS_RC != 0 )); then
        echo "install.sh: REFUSED — a drop-in could not be moved (above); nothing else was changed." >&2
        return 1
    fi
}
# The short re-check of #497 (RB1): a package's configure step (deb
# postinst, rpm %post) runs the installed agent's check as a warning — it
# moves nothing and never fails the hook; the agent's integrity round
# reports each one signed (own_dropin_preinstall_harmful) and never moves
# it either.
# The agent's NN_ settings in its units' drop-ins ("would keep" lines of
# its check): kept configuration, each one signed by the agent.
own_dropins_kept() {
    local l first=1
    while IFS= read -r l; do
        [[ $l == "would keep "* ]] || continue
        (( first )) && echo "install.sh: kept configuration in the drop-ins of the agent's own units (each setting signed by the agent):"
        first=0
        echo "install.sh:   ${l#would keep }"
    done <<< "$1"
}
own_dropins_warn() {
    local found rc=0 l
    # the last review of #497 (NC3): a check that hangs never holds a
    # package hook — a warning after 60 s, the hook goes on
    found=$(timeout 60 "$BIN_DIR/northnarrow-agent" --own-dropins check 2>/dev/null) || rc=$?
    if (( rc == 124 )); then
        echo "install.sh: WARNING: the agent's drop-in check did not answer within 60 s: not checked" >&2
        return 0
    fi
    own_dropins_kept "$found"
    (( rc == 3 )) || return 0
    echo "install.sh: WARNING: the drop-in directories of the agent's own units hold drop-ins this release's agent judges harmful — left in place:" >&2
    own_dropins_show "$found"
    echo "install.sh: remove them, or move them out inside a trusted-installer window (docs/operator/UPGRADE_NOTES_WAVE4.md section 9)." >&2
    return 0
}
# The deprecated host-wide window: an installed nn-admin (and agent) older
# than the window per process tree — an upgrade from v0.1.1-alpha.
legacy_trusted_installer_grant() {
    local key=$1
    echo "install.sh: opening the trusted-installer window (300 s) with $key"
    # Lot 278: for this script's own tree (--for-installer: the agent names
    # this shell the window's installer, and R009 records what its tree runs
    # from the tree at Low) — unless the installed nn-admin is older than the
    # flag (the first upgrade to it): then the window names no installer.
    local for_installer=() local_help
    # (read whole, not piped into `grep -q`: under pipefail its early exit
    # could fail the pipeline)
    local_help=$("$BIN_DIR/nn-admin" help trusted-installer-grant 2>/dev/null || true)
    if [[ $local_help == *--for-installer* ]]; then
        for_installer=(--for-installer)
    fi
    if ! "$BIN_DIR/nn-admin" trusted-installer-grant ${for_installer[@]+"${for_installer[@]}"} --key "$key" --window-secs 300; then
        echo "install.sh: trusted-installer grant REFUSED — the key needs the trusted-installer role on its" >&2
        echo "install.sh: admin.pub line (docs/operator/COMBAT_RECOVERY.md section 1.1)." >&2
        return 1
    fi
}
# >>> tree_window (the same text in install.sh and uninstall.sh; xtask/tests/install_scripts.rs keeps them equal)
# Lot 2.4a: the trusted-installer window is a window per process tree (lot
# 2.3b; the design: https://github.com/northnarrow/northnarrow-new/blob/main/docs/design/ANTITAMPER_TRUST_MODEL.md,
# "Trusted-installer window per process tree"). The RUNNING agent says which
# window it gives (its pin root holds the window's member map,
# TREE_MEMBERS, or provably not: v0.1.1-alpha's); the installed nn-admin's
# own help only chooses the verbs, and a help that fails or cannot be read
# stops the run (the fix round of #658: never the host-wide window instead):
#   - inside `nn-admin window-run` (NN_WINDOW_GENERATION set when this script
#     started): that window is this script's; no grant of its own;
#   - `installer-window` known: the window for this script's tree —
#     `--for-package` under our package's scriptlet (the package manager's
#     process is the root), `--script <this script>` for the package's own
#     copy, and otherwise (a release tarball, a source tree: no package
#     vouches for the script) this script runs again under `nn-admin
#     window-run`, its own settings passed on;
#   - a running agent that provably predates it (an upgrade from
#     v0.1.1-alpha: it knows only the host-wide grant): the deprecated
#     host-wide window, said on one line (the old agent signs its grant).
# The path is recorded in the system log (auth.notice). A window
# `--for-package` is the package manager's whole process tree (the later
# scriptlets of other packages in the same transaction too): this run closes
# it when its work ends, on every exit path (close_package_window).
# NN_ACCEPT_FOREIGN="<sha256> ..." accepts, by their digests, the hook or
# loader files no package vouches for that the window's pre-grant check
# refuses (each one named here and in the agent's signed record). In a window per
# tree the units stop through `nn-admin window-stop` (PID 1's signals stay
# refused) and each enablement link PID 1 removes needs a lease, armed by
# the running agent (`nn-admin window-lease`, just before `systemctl
# disable`). Before its grant the script runs again in a clean environment
# when its own carries a variable the window's exec rule judges dangerous
# (a RHEL root login shell's `BASH_FUNC_which%%`): every process of the
# tree would leave the window at its first exec.
NN_WINDOW_INHERITED=0
[[ ${NN_WINDOW_GENERATION:-} =~ ^[0-9]+$ ]] && NN_WINDOW_INHERITED=1
WINDOW_PATH=""
WINDOW_PATH_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# the installed nn-admin's own command list, read whole: one that fails, is
# empty or names no trusted-installer-grant (every release's) stops the run
nn_admin_help() {
    local help rc=0
    help=$("$BIN_DIR/nn-admin" --help 2>/dev/null) || rc=$?
    if (( rc != 0 )) || [[ $help != *$'\n'"  trusted-installer-grant "* ]]; then
        echo "$NN_SELF: $BIN_DIR/nn-admin --help failed (exit $rc) or printed no command list this script can read:" >&2
        echo "$NN_SELF: which window its agent gives cannot be told — no window (never the host-wide one instead)." >&2
        echo "$NN_SELF: Check that $BIN_DIR/nn-admin is the installed release's (nn-admin --version), then run again." >&2
        return 1
    fi
}
# whether the installed nn-admin has <verb> (its own help answers: a verb a
# later release hides from the list still does)
nn_admin_knows() {   # <verb>
    "$BIN_DIR/nn-admin" "$1" --help >/dev/null 2>&1
}
# whether the RUNNING agent gives the window per process tree: 0 yes (its
# pin root holds TREE_MEMBERS), 1 provably not (its pin root is there,
# readable and not empty, without it: v0.1.1-alpha), 2 it cannot be told
agent_tree_window() {
    local -a pins=()
    [[ -e "$BPFFS_ROOT/TREE_MEMBERS" ]] && return 0
    [[ -d "$BPFFS_ROOT" && -r "$BPFFS_ROOT" ]] || return 2
    mapfile -t pins < <(ls -A -- "$BPFFS_ROOT" 2>/dev/null)
    (( ${#pins[@]} )) || return 2
    return 1
}
under_our_scriptlet() {
    [[ ${DPKG_MAINTSCRIPT_PACKAGE:-} == northnarrow || ${RPM_PACKAGE_NAME:-} == northnarrow ]]
}
# whether this script is our package's own copy (the agent admits a script
# root for that copy only)
script_is_packaged() {
    local owner=""
    case "$NN_SCRIPT_PATH" in /usr/share/northnarrow/deploy/*) ;; *) return 1 ;; esac
    if command -v dpkg-query >/dev/null 2>&1; then
        owner=$(dpkg-query -S -- "$NN_SCRIPT_PATH" 2>/dev/null | cut -d: -f1 || true)
    fi
    if [[ -z $owner ]] && command -v rpm >/dev/null 2>&1; then
        owner=$(rpm -qf --qf '%{NAME}\n' -- "$NN_SCRIPT_PATH" 2>/dev/null | head -1 || true)
    fi
    [[ $owner == northnarrow ]]
}
# the variables a member's exec must not carry (common/src/window_tree.rs,
# DANGEROUS_ENV; a test keeps the lists equal): the first one this script's
# children would get, if any — an environment past the kernel's bounds
# (ENV_MAX_VARS, ENV_MAX_BYTES, ENV_VAR_MAX) counts too
NN_DANGEROUS_ENV_PREFIXES="LD_ MALLOC_ BASH_FUNC_ LUA_INIT LUA_PATH LUA_CPATH"
NN_DANGEROUS_ENV_NAMES="BASH_ENV ENV PYTHONPATH PYTHONSTARTUP PERL5LIB PERL5OPT PERLLIB GCONV_PATH GETCONF_DIR
GLIBC_TUNABLES HOSTALIASES LOCALDOMAIN LOCPATH NIS_PATH NLSPATH RESOLV_HOST_CONF RES_OPTIONS TZDIR SHELLOPTS
BASHOPTS APT_CONFIG NODE_OPTIONS NODE_PATH RUBYOPT RUBYLIB JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS
PYTHONHOME PERL5DB GIT_EXEC_PATH GIT_SSH GIT_SSH_COMMAND GIT_ASKPASS GIT_PROXY_COMMAND GIT_EXTERNAL_DIFF
GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM"
dangerous_env_var() {
    local -a vars=()
    local v n p bytes=0
    # a bash that cannot split the environment (mapfile -d, 4.4) fails closed
    if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4) )); then
        echo "an environment this bash ($BASH_VERSION) cannot read"; return 0
    fi
    mapfile -d '' vars < <(env -0)
    (( ${#vars[@]} > 128 )) && { echo "more than 128 variables"; return 0; }
    for v in "${vars[@]}"; do
        n=${v%%=*}
        bytes=$(( bytes + ${#v} + 1 ))
        (( ${#v} > 4096 )) && { echo "$n (longer than 4096 bytes)"; return 0; }
        for p in $NN_DANGEROUS_ENV_PREFIXES; do
            [[ $n == "$p"* ]] && { echo "$n"; return 0; }
        done
        for p in $NN_DANGEROUS_ENV_NAMES; do
            [[ $n == "$p" ]] && { echo "$n"; return 0; }
        done
    done
    (( bytes > 32768 )) && { echo "more than 32 KiB of variables"; return 0; }
    return 1
}
# what a run of this script again keeps: window-run's list (nn_core's
# WINDOW_RUN_ENV_KEPT, the LC_* family), our scriptlet's variables and this
# script's own settings (NN_SCRIPT_ENV)
nn_kept_env() {
    local v
    NN_KEPT=()
    for v in HOME USER LOGNAME TERM LANG LANGUAGE TZ NO_COLOR NN_GRANT_KEY DEBIAN_FRONTEND DEBIAN_PRIORITY \
             DEBCONF_NONINTERACTIVE_SEEN http_proxy https_proxy no_proxy HTTP_PROXY HTTPS_PROXY NO_PROXY \
             DPKG_MAINTSCRIPT_PACKAGE DPKG_MAINTSCRIPT_NAME DPKG_MAINTSCRIPT_ARCH DPKG_RUNNING_VERSION \
             RPM_PACKAGE_NAME RPM_PACKAGE_VERSION RPM_PACKAGE_RELEASE RPM_ARCH NN_ACCEPT_FOREIGN \
             ${NN_SCRIPT_ENV[@]+"${NN_SCRIPT_ENV[@]}"}; do
        [[ -v $v ]] && NN_KEPT+=("$v=${!v}")
    done
    for v in $(compgen -e); do
        [[ $v == LC_* ]] && NN_KEPT+=("$v=${!v}")
    done
    return 0
}
# NN_ACCEPT_FOREIGN's digests as the window's --accept-foreign options
# (NN_ACCEPT), each one named; 1: one is not a SHA-256
nn_accept_foreign() {
    local d words=() noglob=0
    NN_ACCEPT=()
    # split on blanks only: globbing off, so a `*` is never expanded to file names
    [[ $- == *f* ]] && noglob=1
    set -f
    # shellcheck disable=SC2206
    words=(${NN_ACCEPT_FOREIGN:-})
    (( noglob )) || set +f
    for d in "${words[@]}"; do
        if [[ ! $d =~ ^[0-9a-fA-F]{64}$ ]]; then
            echo "$NN_SELF: NN_ACCEPT_FOREIGN: '$d' is not a SHA-256 (64 hex characters): no window" >&2
            return 1
        fi
        NN_ACCEPT+=(--accept-foreign "$d")
        echo "$NN_SELF: accepting the foreign file with sha256 $d (NN_ACCEPT_FOREIGN; named in the window's signed record)"
    done
}
# Run this script again (never returns): its upgrade transaction's copies
# and the agent started for the window handed on, the settings kept.
# (Under window-run the kept settings follow its command as `env`
# arguments, after window-run rebuilt the environment: they skip its own
# sanitising — a TZ with `..` passes. They are this run's own, the
# operator's; a real host keeps only its layout: test_only_env.)
nn_reexec() {   # <command and its options, before this script's own run>...
    nn_kept_env
    # the agent started for the window, by its main pid (0: none)
    if (( ${STARTED_FOR_WINDOW:-0} )); then
        NN_KEPT+=("NN_STARTED_FOR_WINDOW=$(systemctl show -p MainPID --value northnarrow-agent.service 2>/dev/null || echo 0)")
    else
        NN_KEPT+=("NN_STARTED_FOR_WINDOW=0")
    fi
    if (( ${TXN:-0} )); then
        trap - EXIT INT TERM HUP
        rm -rf "$TXN_DIR"
    fi
    if [[ -n ${TREE_AGENT:-} ]]; then rm -rf "${TREE_AGENT%/*}"; fi
    exec "$@" "${NN_KEPT[@]}" /bin/bash -p "$NN_SCRIPT_PATH" ${NN_ARGS[@]+"${NN_ARGS[@]}"} ${NN_REEXEC_ARGS[@]+"${NN_REEXEC_ARGS[@]}"}
}
# a root login shell's environment (RHEL: BASH_FUNC_which%%): run again with
# the kept variables only, before the grant
clean_env_before_grant() {
    local why
    why=$(dangerous_env_var) || return 0
    if [[ ${NN_CLEAN_ENV:-} == 1 ]]; then
        echo "$NN_SELF: the environment still carries $why after its clean re-run: no window" >&2
        return 1
    fi
    echo "$NN_SELF: the environment carries $why, which would take every process of the window out of it:"
    echo "$NN_SELF: running again with a clean environment"
    nn_reexec env -i PATH="$WINDOW_PATH_PATH" NN_CLEAN_ENV=1
}
nn_record_window() {   # <path> <detail>
    WINDOW_PATH=$1
    logger -p auth.notice -t northnarrow-install -- "$NN_SELF: trusted-installer window: $1 ($2)" 2>/dev/null || true
}
# What to do about a refused window (its exit status, the agent's reason)
nn_window_refused_advice() {   # <exit status> <the refusal's text>
    case "$1:$2" in
        7:*|*[Rr]ole*)
            echo "$NN_SELF: the key needs the trusted-installer role on its admin.pub line (docs/operator/COMBAT_RECOVERY.md section 1.1)." >&2 ;;
        2:*|*[Ss]ignature*)
            echo "$NN_SELF: the key is not one of this agent's admin keys (admin.pub): use the operator's trusted-installer key." >&2 ;;
        *"package transaction is running"*)
            echo "$NN_SELF: another package transaction holds the package manager's lock: wait for it to end, then run again." >&2 ;;
        *"foreign code before the window"*)
            echo "$NN_SELF: a hook or loader file no package vouches for (named above): check it, then run again with" >&2
            echo "$NN_SELF:   NN_ACCEPT_FOREIGN=\"<its sha256> ...\" (docs/operator/INSTALL_UPGRADE_UNINSTALL.md)." >&2 ;;
        *)
            echo "$NN_SELF: the agent's reason is above; docs/operator/INSTALL_UPGRADE_UNINSTALL.md (\"The window per process" >&2
            echo "$NN_SELF: tree\") says what each refusal needs." >&2 ;;
    esac
}
# The window for this script's tree, or the host-wide one from a running
# agent that provably predates it. 0: open (WINDOW_PATH says which), 1:
# refused or not told. With NN_REEXEC_OK=1 a script no package vouches for
# runs again under window-run (never returns then).
open_trusted_installer_window() {
    local key=$1 out gen rc=0 at=0 v
    local -a root=()
    # the fourth re-check of #685 (NEW-A): the agent's refusal kept for the
    # caller (install.sh's rollback asks once more for one reason only)
    NN_WINDOW_REFUSAL=""
    NN_WINDOW_REFUSAL_RC=0
    if (( NN_WINDOW_INHERITED )) && [[ -z $WINDOW_PATH ]]; then
        echo "$NN_SELF: inside the trusted-installer window $NN_WINDOW_GENERATION (nn-admin window-run): no grant of its own"
        nn_record_window inherited "window $NN_WINDOW_GENERATION"
        return 0
    fi
    [[ -r "$key" ]] || { echo "$NN_SELF: --grant-key $key is not readable" >&2; return 1; }
    if ! systemctl is-active --quiet northnarrow-agent.service; then
        echo "$NN_SELF: the agent is not running — the trusted-installer window can only be opened" >&2
        echo "$NN_SELF: through its socket. Start it (systemctl start northnarrow-agent) and re-run." >&2
        return 1
    fi
    nn_admin_help || return 1
    agent_tree_window || at=$?
    case $at in
        0) ;;
        1)
            echo "$NN_SELF: the running agent predates the window per process tree: using its deprecated host-wide window (its pin root has no TREE_MEMBERS)"
            legacy_trusted_installer_grant "$key" || return 1
            nn_record_window host-wide "the running agent has no window per process tree"
            return 0 ;;
        *)
            echo "$NN_SELF: whether the running agent gives the window per process tree cannot be told ($BPFFS_ROOT is" >&2
            echo "$NN_SELF: missing, unreadable or empty): no window (never the host-wide one instead)." >&2
            return 1 ;;
    esac
    for v in installer-window window-run window-stop window-lease; do
        if ! nn_admin_knows "$v"; then
            echo "$NN_SELF: the running agent gives the window per process tree, but $BIN_DIR/nn-admin has no $v" >&2
            echo "$NN_SELF: (an older nn-admin beside a newer agent): no window — install the release's nn-admin, then run again." >&2
            return 1
        fi
    done
    nn_accept_foreign || return 1
    if under_our_scriptlet; then
        root=(--for-package)
    elif script_is_packaged; then
        root=(--script "$NN_SCRIPT_PATH")
    elif [[ ${NN_REEXEC_OK:-0} == 1 ]]; then
        # no package vouches for this copy: its tree's window is window-run's
        # (which gives its command a clean environment) — once: the run
        # under it that finds no window number never runs again
        if [[ ${NN_WINDOW_RUN_AGAIN:-} == 1 ]]; then
            echo "$NN_SELF: this run is the one under nn-admin window-run, but it was given no window number (NN_WINDOW_GENERATION): no window" >&2
            return 1
        fi
        echo "$NN_SELF: running again under nn-admin window-run (this copy of $NN_SELF is not the package's)"
        nn_reexec "$BIN_DIR/nn-admin" window-run --key "$key" --window-secs 600 ${NN_ACCEPT[@]+"${NN_ACCEPT[@]}"} -- /usr/bin/env NN_WINDOW_RUN_AGAIN=1
    else
        echo "$NN_SELF: this copy of $NN_SELF is not the package's: run it under" >&2
        echo "$NN_SELF:   $BIN_DIR/nn-admin window-run --key $key -- bash -p $NN_SCRIPT_PATH ..." >&2
        return 1
    fi
    clean_env_before_grant || return 1
    echo "$NN_SELF: opening the trusted-installer window for this script's process tree (${root[0]}) with $key"
    # (stdout and stderr read whole: no temporary file)
    out=$("$BIN_DIR/nn-admin" installer-window --key "$key" --window-secs 600 "${root[@]}" ${NN_ACCEPT[@]+"${NN_ACCEPT[@]}"} 2>&1) || rc=$?
    if (( rc != 0 )); then
        NN_WINDOW_REFUSAL=$out
        NN_WINDOW_REFUSAL_RC=$rc
        printf '%s\n' "$out" >&2
        echo "$NN_SELF: the window was REFUSED (exit $rc)." >&2
        nn_window_refused_advice "$rc" "$out"
        return 1
    fi
    gen=$(sed -n 's/^NN_WINDOW_GENERATION=\([0-9][0-9]*\)$/\1/p' <<< "$out" | tail -1)
    grep -v '^NN_WINDOW_GENERATION=' <<< "$out" || true
    if [[ -z $gen ]]; then
        echo "$NN_SELF: nn-admin installer-window printed no window number" >&2
        return 1
    fi
    export NN_WINDOW_GENERATION=$gen
    nn_record_window tree "installer-window ${root[0]}, window $gen${NN_ACCEPT_FOREIGN:+, accepted foreign: $NN_ACCEPT_FOREIGN}"
    if [[ ${root[0]} == --for-package ]]; then
        NN_PKG_WINDOW=1
        trap nn_package_window_exit EXIT
    fi
}
# The fix round of #658 (item 3): this run's window --for-package closed
# when its work ends, on every exit path — gone with the agent's controlled
# stop (the window's maps go with its pins), else through the agent's
# controlled restart (its next start closes any window; the members keep
# it until then, a few seconds). Said, and recorded in the system log.
NN_PKG_WINDOW=0
close_package_window() {
    local out rc=0
    (( NN_PKG_WINDOW )) || return 0
    NN_PKG_WINDOW=0
    nn_unit_has_procs northnarrow-agent || return 0
    out=$("$BIN_DIR/nn-admin" window-stop --restart 2>&1) || rc=$?
    if (( rc == 0 )); then
        echo "$NN_SELF: the package window $NN_WINDOW_GENERATION is closed: the agent restarts (its controlled restart)"
        logger -p auth.notice -t northnarrow-install -- "$NN_SELF: trusted-installer window $NN_WINDOW_GENERATION closed at the scriptlet's end (controlled restart)" 2>/dev/null || true
    elif [[ $out == *"is not open"* ]]; then
        echo "$NN_SELF: the package window $NN_WINDOW_GENERATION is already closed"
    else
        printf '%s\n' "$out" >&2
        echo "$NN_SELF: WARNING: the package window $NN_WINDOW_GENERATION could not be closed: it ends with the package manager's run or at its deadline (600 s)" >&2
        logger -p auth.warning -t northnarrow-install -- "$NN_SELF: trusted-installer window $NN_WINDOW_GENERATION NOT closed at the scriptlet's end" 2>/dev/null || true
    fi
}
nn_package_window_exit() {
    local rc=$?
    close_package_window
    exit "$rc"
}
# Both units down for the window: in a window per tree the agent's own
# controlled stop (both roles stand down), else systemd's signals.
stop_nn_units() {
    local i u
    case "$WINDOW_PATH" in
        tree|inherited)
            "$BIN_DIR/nn-admin" window-stop || return 1
            for ((i = 0; i < 20; i++)); do
                nn_unit_has_procs northnarrow-agent || nn_unit_has_procs northnarrow-watchdog || break
                sleep 0.5
            done
            for u in northnarrow-watchdog northnarrow-agent; do
                systemctl reset-failed "$u.service" 2>/dev/null || true
            done ;;
        *)
            for u in northnarrow-watchdog northnarrow-agent; do
                stop_nn_unit "$u"
            done ;;
    esac
}
# The enablement links `systemctl disable <unit>` removes, as PID 1 itself
# knows the unit, one per line: the units that want or require it
# (WantedBy=, RequiredBy=: its [Install] links in their .wants/.requires
# directories) and its other names (an Alias=), each one a link in
# ENABLE_LINK_ROOT. Never a glob, and never systemd's `--dry-run disable`:
# the lab round of the fix round of #658 found that systemd 255's dry run
# is no dry run — client side it removes the links, and PID 1's own is
# refused by the live hooks.
ENABLE_LINK_ROOT=${ENABLE_LINK_ROOT:-/etc/systemd/system}
nn_unit_links() {   # <unit>
    local l t
    {
        for t in $(systemctl show -p WantedBy --value "$1.service" 2>/dev/null); do
            l=$ENABLE_LINK_ROOT/$t.wants/$1.service
            [[ -L $l ]] && printf '%s\n' "$l"
        done
        for t in $(systemctl show -p RequiredBy --value "$1.service" 2>/dev/null); do
            l=$ENABLE_LINK_ROOT/$t.requires/$1.service
            [[ -L $l ]] && printf '%s\n' "$l"
        done
        for t in $(systemctl show -p Names --value "$1.service" 2>/dev/null); do
            l=$ENABLE_LINK_ROOT/$t
            [[ $t != "$1.service" && -L $l ]] && printf '%s\n' "$l"
        done
        return 0
    } | sort -u
}
# `systemctl disable <unit>`: in a window per tree, each of its enablement
# links leased first (the running agent arms the lease for the asking
# member; void after 5 s; with no agent running there is none to ask). 1:
# the unit is still enabled — no lease, or the disable did not take —
# said; a unit with no lease is never disabled.
disable_nn_unit() {   # <unit>
    local u=$1 l
    local -a links=()
    if [[ $WINDOW_PATH == tree || $WINDOW_PATH == inherited ]] &&
        systemctl is-active --quiet northnarrow-agent.service &&
        systemctl is-enabled --quiet "$u.service" 2>/dev/null; then
        mapfile -t links < <(nn_unit_links "$u")
        if (( ! ${#links[@]} )); then
            echo "$NN_SELF: systemd names no enablement link of $u.service to lease (systemctl show -p WantedBy,RequiredBy,Names): left enabled" >&2
            return 1
        fi
        for l in "${links[@]}"; do
            if ! "$BIN_DIR/nn-admin" window-lease --link "$l" >/dev/null; then
                echo "$NN_SELF: no lease for $l (the agent's reason above): $u.service left enabled" >&2
                return 1
            fi
        done
    fi
    systemctl disable "$u.service" 2>/dev/null || true
    if systemctl is-enabled --quiet "$u.service" 2>/dev/null; then
        echo "$NN_SELF: $u.service is still enabled after its disable" >&2
        return 1
    fi
}
# <<< tree_window
# >>> rm_pin_root (the same text in install.sh and uninstall.sh; xtask/tests/install_scripts.rs keeps them equal)
# Lot 359 (the re-check 3 of #567, N4): the pin root is locked — bound onto
# itself, private and unbindable, as the child of the host's bpffs (the agent
# unit's `--pin-lock` step) — and a mount point is never removed (EBUSY). Its
# lock is unmounted first (a few, one stacked on another), which the mount
# guard lets through only inside the trusted-installer window; then the pins
# go with the directory. Outside a window both are refused: the pin root
# stays, as before.
rm_pin_root() {
    local i
    for ((i = 0; i < 4; i++)); do
        mountpoint -q -- "$BPFFS_ROOT" 2>/dev/null || break
        umount -- "$BPFFS_ROOT" 2>/dev/null || umount -l -- "$BPFFS_ROOT" 2>/dev/null || break
    done
    rm -rf "$BPFFS_ROOT" 2>/dev/null || true
}
# <<< rm_pin_root
purge_pin_root() {
    [[ -d "$BPFFS_ROOT" ]] || return 0
    echo "install.sh: dropping $BPFFS_ROOT so the LSM programs detach (the new agent re-pins fresh)"
    rm_pin_root
    if [[ -d "$BPFFS_ROOT" ]]; then
        echo "install.sh: $BPFFS_ROOT is PROTECTED by the anti-tamper and no trusted-installer window" >&2
        echo "install.sh: is open (review entry 39). Re-run with --grant-key <admin.key carrying the trusted-installer" >&2
        echo "install.sh: role> (a stopped agent is started for the window), or run this script inside a window" >&2
        echo "install.sh: while the agent runs: nn-admin window-run --key <key> -- bash $NN_SCRIPT_PATH ..." >&2
        return 1
    fi
}

NN_SELF=install.sh
# >>> upgrade_handover (run by xtask/tests/install_scripts.rs)
# Lot 2.4b: an upgrade with no instant without our LSM programs. Inside the
# window of this script's tree, the two role binaries are staged BEFORE the
# stop and named to the running agent (`nn-admin window-successor`): it
# hashes each staged file through one descriptor, compares it with the
# tree's signed MANIFEST.sha256, and marks its inode as the successor of
# its role in the running set. The controlled stop then writes the set's
# signed handover manifest, and its pin root is moved aside
# (`$BPFFS_ROOT-handover`) instead of removed: the old set's links stay
# pinned and its deny hooks enforcing while the new agent loads into a
# fresh root. The new agent releases the old set only once its own deny
# hooks proved themselves (its signed word, read through `nn-admin
# handover-state`: `released`), or keeps it
# (`kept`: it exits, the rollback below restores the old binaries' own
# inodes — kept as `.nn-prev` hard links — and the restored agent adopts
# its own set again). The running agent refusing the successor (an agent
# that does not know the request, no MANIFEST.sha256 in the tree, a kernel
# whose inode generation BTF did not resolve: each refusal signed by it)
# leaves the purge path, said here: the gap of a stop-then-start upgrade.
HANDOVER=0
HANDOVER_STATE=/run/northnarrow/handover.state
HANDOVER_WAIT=180
HANDOVER_FAILURE=""
HANDOVER_ROLES=(northnarrow-agent northnarrow-watchdog)
handover_prev_of() {   # <installed path>
    echo "$(dirname -- "$1")/.$(basename -- "$1").nn-prev"
}
handover_dir() {
    echo "${BPFFS_ROOT%/}-handover"
}
# Stage the role binaries, keep the installed ones' inodes, name the
# successors through the installed nn-admin (the tree's binaries never run
# here). 0 with HANDOVER=1, or 0 with HANDOVER=0 and the reason said.
handover_prepare() {
    local r out outf rc=0
    HANDOVER=0
    if ! nn_admin_knows window-successor; then
        echo "$NN_SELF: the installed nn-admin does not know window-successor (a release before the handover): the purge path (a gap until the new agent attaches)" >&2
        return 0
    fi
    if [[ -e "$(handover_dir)" || -L "$(handover_dir)" ]]; then
        echo "$NN_SELF: $(handover_dir) already exists (an earlier upgrade's, or not ours): no handover — the purge path (a gap until the new agent attaches)" >&2
        return 0
    fi
    for r in "${HANDOVER_ROLES[@]}"; do
        rm -f "$(handover_prev_of "$BIN_DIR/$r")"
        if ! ln -f -- "$BIN_DIR/$r" "$(handover_prev_of "$BIN_DIR/$r")" 2>/dev/null; then
            echo "$NN_SELF: the installed $r could not be kept by its inode: no handover — the purge path" >&2
            handover_forget
            return 0
        fi
    done
    install -m 755 -o root -g root "$AGENT_BIN" "$BIN_DIR/northnarrow-agent.nn-new" || rc=1
    install -m 755 -o root -g root "$WATCHDOG_BIN" "$BIN_DIR/northnarrow-watchdog.nn-new" || rc=1
    if (( rc )); then
        handover_forget
        return 1
    fi
    # asked by this script's own shell, never from a command substitution:
    # the agent takes the successors only from the window root's script
    # itself (the requester's parent), and a `$(...)` is a subshell
    outf=$(mktemp) || { echo "$NN_SELF: no temporary file for the agent's answer: no handover — the purge path" >&2; handover_forget; return 0; }
    "$BIN_DIR/nn-admin" window-successor --agent "$BIN_DIR/northnarrow-agent.nn-new" \
        --watchdog "$BIN_DIR/northnarrow-watchdog.nn-new" >"$outf" 2>&1 || rc=$?
    out=$(cat -- "$outf"); rm -f -- "$outf"
    if (( rc != 0 )); then
        echo "$NN_SELF: the running agent did not take the successors (signed by it): ${out//$'\n'/ } — no handover, the purge path (a gap until the new agent attaches)" >&2
        handover_forget
        return 0
    fi
    rm -f -- "$HANDOVER_STATE"
    HANDOVER=1
    echo "$NN_SELF: the successors are named to the running agent: its set stays enforcing until the new agent proves its own"
}
# The `.nn-prev` links and the staged role binaries, gone (no handover).
handover_forget() {
    local r
    for r in "${HANDOVER_ROLES[@]}"; do
        rm -f -- "$(handover_prev_of "$BIN_DIR/$r")" "$BIN_DIR/$r.nn-new"
    done
    HANDOVER=0
}
# After the controlled stop: the pin root's lock unmounted, the root moved
# aside — its links stay pinned, its hooks enforcing.
handover_move_root() {
    local i
    [[ -d "$BPFFS_ROOT" ]] || { echo "$NN_SELF: no $BPFFS_ROOT to hand over" >&2; return 1; }
    for ((i = 0; i < 4; i++)); do
        mountpoint -q -- "$BPFFS_ROOT" 2>/dev/null || break
        umount -- "$BPFFS_ROOT" 2>/dev/null || umount -l -- "$BPFFS_ROOT" 2>/dev/null || break
    done
    if mountpoint -q -- "$BPFFS_ROOT" 2>/dev/null; then
        echo "$NN_SELF: the lock of $BPFFS_ROOT could not be unmounted" >&2
        return 1
    fi
    mv -T -- "$BPFFS_ROOT" "$(handover_dir)" || return 1
    echo "$NN_SELF: $BPFFS_ROOT moved to $(handover_dir): the old set stays attached until the new agent releases it"
    # fix round of #662 (F3): the pin root the old agent made for its
    # successor (kept by the old set, named in its signed manifest) takes
    # the name at once — the new agent pins only there
    if [[ -d "$(handover_next_dir)" ]]; then
        handover_next_takes_name || return 1
    else
        echo "$NN_SELF: no $(handover_next_dir): the new agent will not take the old set (its pin root is not the one the old agent made)" >&2
    fi
}
# Lot 2.4b (the fix round's lab, HPR): the next root takes the canonical
# name. The name is free for an instant between the two renames, and a
# root outside the window can make a directory there (the lab won that
# race on 6.8 and 5.14): what it made is set aside under a name of its own
# — kept, never reused nor removed (the new agent's census signs what it
# holds as foreign pins) — and the rename tried again, 3 times at most.
# 1 when the name could not be taken (said).
HANDOVER_NAME_TRIES=3
handover_next_takes_name() {
    local i aside
    for ((i = 0; i < HANDOVER_NAME_TRIES; i++)); do
        if mv -T -- "$(handover_next_dir)" "$BPFFS_ROOT" 2>/dev/null; then
            return 0
        fi
        [[ -e "$BPFFS_ROOT" || -L "$BPFFS_ROOT" ]] || continue
        aside="${BPFFS_ROOT%/}-planted-$(date +%s%N)"
        if mv -T -- "$BPFFS_ROOT" "$aside" 2>/dev/null; then
            echo "$NN_SELF: WARNING: $BPFFS_ROOT was made by another while the old root moved aside (not the old agent's): set aside to $aside, never reused" >&2
            logger -p auth.warning -t northnarrow-install -- "a pin root made by another during the handover set aside to $aside" 2>/dev/null || true
        fi
    done
    echo "$NN_SELF: $(handover_next_dir) could not take the name $BPFFS_ROOT" >&2
    return 1
}
# Lot 2.4b (the fix round's lab, HPR): the rollback of a stop whose pin
# root was moved aside and whose next root did not take the name — the old
# agent stopped, its set enforcing in $(handover_dir). The next root takes
# the name (handover_next_takes_name), and the restored agent adopts its
# own set again by the signed manifest, as after a refused proof. 1 when
# it could not: the restored agent then makes a root of its own (protected
# in the old set, found empty) and, the manifest verified, adopts the old
# set there and releases it on its proof (fix round 3 of #662); else it
# runs alone, the old set a leftover (said, signed by it).
handover_root_back() {
    [[ -d "$(handover_dir)" ]] || return 0
    [[ -d "$(handover_next_dir)" ]] || return 0
    if handover_next_takes_name; then
        echo "$NN_SELF: $BPFFS_ROOT is the old agent's next root again: the restored agent adopts its own set"
        return 0
    fi
    echo "$NN_SELF: WARNING: $BPFFS_ROOT was not given back: the restored agent makes a root of its own and adopts the old set there by the signed manifest (else the old set stays a leftover in $(handover_dir) until the next reboot)" >&2
    return 1
}
# Lot 2.4b (fix round of #662, F3): the next pin root the old agent made.
handover_next_dir() {
    echo "${BPFFS_ROOT%/}-next"
}
# Lot 2.4b (fix round of #662, F3): the new agent's pins in its root gone,
# the directory kept — the one the old agent made for this handover: the
# restored agent takes it again by the inode its manifest names.
handover_empty_root() {
    local i
    for ((i = 0; i < 4; i++)); do
        mountpoint -q -- "$BPFFS_ROOT" 2>/dev/null || break
        umount -- "$BPFFS_ROOT" 2>/dev/null || umount -l -- "$BPFFS_ROOT" 2>/dev/null || break
    done
    [[ -d "$BPFFS_ROOT" ]] && find "$BPFFS_ROOT" -mindepth 1 -delete 2>/dev/null
    return 0
}
# Lot 2.4b (the fix round of #662, F4): the new agent's word, read only
# through nn-admin — signed with the agent's key, this window's generation
# and this boot's (a root outside the window can write the file: its raw
# first line once removed the old set before the new one attached). One
# line: the word, or `unknown <why>` — on which nothing is removed.
handover_read_state() {
    local out
    out=$("$BIN_DIR/nn-admin" handover-state --state "$HANDOVER_STATE" 2>/dev/null </dev/null) || true
    out=${out%%$'\n'*}
    case $out in
        attached\ *|releasing\ *|released\ *|kept\ *|alone\ *) printf '%s\n' "$out" ;;
        unknown\ *) printf '%s\n' "$out" ;;
        *) echo "unknown no verified state" ;;
    esac
}
# Start the new agent beside the old set and wait for its word.
handover_start_agent() {
    local i st restarted=0 last=""
    echo "$NN_SELF: starting the new agent beside the old set (up to ${HANDOVER_WAIT}s for its handover)"
    systemctl start northnarrow-agent.service || true
    for ((i = 0; i < HANDOVER_WAIT * 2; i++)); do
        st=$(handover_read_state)
        # an unverified state, said once each time it changes; never acted on
        if [[ $st == unknown\ * ]]; then
            [[ $st != "$last" && -e $HANDOVER_STATE ]] && echo "$NN_SELF: the handover's state is not the new agent's signed word (${st#unknown }): ignored, the old set stays" >&2
            last=$st
        fi
        case $st in
            released\ *)
                echo "$NN_SELF: the new agent released the old set (${st}): no instant without our LSM programs"
                return 0 ;;
            kept\ *)
                HANDOVER_FAILURE="the new agent kept the old set enforcing: ${st#kept }"
                # it exits on its own once its refusal is signed and its own
                # pins are dropped: the rollback waits for that exit
                handover_wait_exit
                return 1 ;;
            alone\ *)
                echo "$NN_SELF: the new agent did not take the old set (${st#alone }): it enforces alone on its own set"
                handover_drop_leftover
                return 0 ;;
        esac
        case $(systemctl is-active northnarrow-agent.service 2>/dev/null) in
            active|activating|reloading) ;;
            *)
            # one more read: its last word may follow its exit
            st=$(handover_read_state)
            [[ $st == kept\ * ]] && { HANDOVER_FAILURE="the new agent kept the old set enforcing: ${st#kept }"; return 1; }
            # it stopped after its attach, before the release (a crash):
            # started once more, it re-adopts the old set per its manifest
            # (its own root is this handover's) — never a second time
            if [[ $st == attached\ * || $st == releasing\ * ]] && (( ! restarted )); then
                restarted=1
                echo "$NN_SELF: the new agent stopped after its attach (${st}): started again, it adopts the old set again"
                systemctl reset-failed northnarrow-agent.service 2>/dev/null || true
                systemctl start northnarrow-agent.service || true
                continue
            fi
            [[ $st == released\ * ]] && return 0
            [[ $st == alone\ * ]] && { handover_drop_leftover; return 0; }
            HANDOVER_FAILURE="the new agent stopped before its handover (${st:-no state}): the old set stays enforcing"
            return 1 ;;
        esac
        sleep 0.5
    done
    # no signed word, but the old set gone (only the new agent's release
    # removes it: its hooks keep it from anyone outside this window) and the
    # new agent running: its word was hidden, its release was made
    if [[ $st == unknown\ * ]] && [[ ! -e "$(handover_dir)" && ! -L "$(handover_dir)" ]] &&
        systemctl is-active --quiet northnarrow-agent.service; then
        echo "$NN_SELF: no signed word from the new agent (${st#unknown }), but the old set is released and the new agent runs: the upgrade goes on" >&2
        return 0
    fi
    HANDOVER_FAILURE="no handover within ${HANDOVER_WAIT}s (${st:-no state}): the old set stays enforcing"
    return 1
}
# Lot 2.4b (a leftover never blocks protection): a handover directory no
# agent took — an earlier upgrade's, or one whose manifest the new agent
# could not verify (`alone`: it enforces on its own set, attached) — goes,
# inside this script's window. Refused by its own hooks (their window
# gone), it is said and stays until the next reboot: never a failure.
handover_drop_leftover() {
    [[ -e "$(handover_dir)" || -L "$(handover_dir)" ]] || return 0
    rm -rf -- "$(handover_dir)" 2>/dev/null || true
    if [[ -e "$(handover_dir)" || -L "$(handover_dir)" ]]; then
        echo "$NN_SELF: the leftover $(handover_dir) could not be removed (its own hooks refuse it): it goes at the next reboot" >&2
    else
        echo "$NN_SELF: the leftover $(handover_dir) removed"
    fi
    return 0
}
# Lot 2.4b (lab round r3): a new agent that said `kept` exits on its own
# (exit 78, its own pins dropped) a moment later — the rollback waited for
# nothing, found it still active, took the path of a new agent that runs
# (its window: refused, the socket gone with it) and left the host with the
# old set partial and both units down. 0 once the unit is not active, 1
# past HANDOVER_EXIT_WAIT.
HANDOVER_EXIT_WAIT=${HANDOVER_EXIT_WAIT:-30}
handover_wait_exit() {
    local j
    for ((j = 0; j < HANDOVER_EXIT_WAIT * 2; j++)); do
        case $(systemctl is-active northnarrow-agent.service 2>/dev/null) in
            active|activating|deactivating|reloading) sleep 0.5 ;;
            *) return 0 ;;
        esac
    done
    echo "$NN_SELF: the new agent did not exit within ${HANDOVER_EXIT_WAIT}s of its refusal" >&2
    return 1
}
# The rollback of a handover the new agent did not complete: it exited
# without its proof (its own pins dropped), the old set still in
# $(handover_dir). Its root is emptied, the directory kept (the one the old
# agent made for the handover: the restored agent pins only there), the old
# role binaries come back by their own inodes, and the restored agent
# adopts its own set again.
# Non-zero when the new agent still runs: its own window takes it down
# (txn_take_down_new).
handover_take_down() {
    local st
    [[ -d "$(handover_dir)" ]] || return 1
    st=$(handover_read_state)
    # a refusal said (or a word not verified: it may be one): its exit
    # follows (never the window of an agent that is going)
    [[ $st == kept\ * || $st == unknown\ * ]] && handover_wait_exit
    if systemctl is-active --quiet northnarrow-agent.service; then
        return 1
    fi
    # its exit 78 leaves the unit failed: `systemctl --failed` stays empty
    systemctl reset-failed northnarrow-agent.service 2>/dev/null || true
    # Lot 2.8i (the fifth re-check of #685, b): the new role binaries set
    # aside before the new set's root is emptied, as on the take-down's
    # other paths — a watchdog restarting forever (systemd older than 254)
    # pulls the agent's start before the files are back: it finds no binary
    # and attaches nothing (txn_restore puts the previous ones back)
    txn_new_roles_aside
    handover_empty_root
    echo "$NN_SELF: the new agent kept the old set in $(handover_dir): the restored agent adopts it again"
    return 0
}
# A role binary restored by its own inode (the old set knows that one).
# 0 when `.nn-prev` was there and is back, 1 when there is none.
handover_restore_role() {   # <installed path>
    local prev
    prev=$(handover_prev_of "$1")
    [[ -e "$prev" ]] || return 1
    # not switched yet: the installed path is that inode already
    if [[ "$prev" -ef "$1" ]]; then
        rm -f -- "$prev"
        return 0
    fi
    mv -fT -- "$prev" "$1"
}
handover_commit() {
    local r
    # the fix round of #674 (P2-A): a leftover handover directory that could
    # not be removed (`alone`) still names the previous role binaries'
    # inodes: their links stay until it goes (the next upgrade, or a reboot)
    if [[ -e "$(handover_dir)" || -L "$(handover_dir)" ]]; then
        echo "$NN_SELF: $(handover_dir) is still there: the previous role binaries stay kept by their inodes (.nn-prev) until it goes"
        return 0
    fi
    for r in "${HANDOVER_ROLES[@]}"; do rm -f -- "$(handover_prev_of "$BIN_DIR/$r")"; done
}
# <<< upgrade_handover
# >>> package_handover (run by xtask/tests/install_scripts.rs)
# Lot 2.4c: a package upgrade with no instant without our hooks. The
# pre-unpack hook (--package-prepare), with a running agent that takes
# successors, leaves it RUNNING: the files it would replace are backed up
# (the transaction directory), the role binaries kept by their inodes
# (`.nn-prev`, as an upgrade by this script does: a restored agent is then
# its own set's), and this state written — the window for the package
# manager's tree stays open for the unpack, the hooks enforcing. The
# configure step (--package-configure, pkg_handover_stop) names the
# installed files to the running agent as its successors (held to the
# package's MANIFEST.sha256 through one descriptor), asks its controlled
# stop, moves its pin root aside and starts the package's agent beside it,
# which releases the old set once its own is attached and proven. A
# failure from the stop on rolls the files back to the previous version,
# its agent adopting its own set again (txn_rollback), and leaves the
# rolled-back record: the package manager reports the failure, and the next
# configure step of the same package refuses until the package is
# installed again (its files are the previous version's).
PKG_HANDOVER=0
PKG_RESUME_TXN=""
PKG_KEPT=0
PKG_PROC=/proc
# test knob: honoured only off root, never on a real host
[[ $EUID == 0 ]] || PKG_PROC=${NN_TEST_PROC:-$PKG_PROC}
# <ppid> <start> of process $1 (/proc/<pid>/stat: fields 4 and 22, read
# after the command's closing parenthesis).
pkg_proc_ppid_start() {
    local s
    local -a f
    s=$(cat -- "$PKG_PROC/$1/stat" 2>/dev/null) || return 1
    s=${s##*) }
    read -ra f <<< "$s"
    [[ ${f[1]:-} =~ ^[0-9]+$ && ${f[19]:-} =~ ^[0-9]+$ ]] || return 1
    echo "${f[1]} ${f[19]}"
}
# The process that started this script's scriptlet (the package manager
# the window --for-package is rooted at), as "<pid> <start>".
pkg_line_root() {
    local sp=${NN_TEST_PPID:-$PPID} pm st
    [[ $EUID == 0 ]] && sp=$PPID
    read -r pm _ <<< "$(pkg_proc_ppid_start "$sp")" || return 1
    [[ -n $pm ]] || return 1
    read -r _ st <<< "$(pkg_proc_ppid_start "$pm")" || return 1
    [[ -n $st ]] || return 1
    echo "$pm $st"
}
# Lab round r1 on Ubuntu 24.04 (ext4): with the previous agent running
# through the unpack, its set still protects the inodes of the files the
# unpack replaced; ext4 gives their numbers to the next new files, and the
# set refused their write-open — apt's second dpkg (the configure run,
# outside any window) could not write its own database ("unable to create
# /var/lib/dpkg/updates/tmp.i: Operation not permitted"). Every regular
# file of the installed package is kept by its inode beside itself
# (`.<name>.nn-keep`, the role binaries by their `.nn-prev`) until the
# previous set is gone: dropped at the commit (released or purged), put
# back by its own inode at a rollback (the restored agent's set knows it).
# Lot 2.4c (resume after an interrupted upgrade): the boot a package
# transaction was prepared in — a state from another boot is not resumed
# (the reboot emptied the pin roots; the agent running now started from the
# files in place)
pkg_boot_id() {
    local f=/proc/sys/kernel/random/boot_id
    # test knob: honoured only off root, never on a real host
    [[ $EUID == 0 ]] || f=${NN_TEST_BOOT_ID_FILE:-$f}
    cat -- "$f" 2>/dev/null
}
pkg_keep_of() { echo "${1%/*}/.${1##*/}.nn-keep"; }
pkg_keep_list() {   # the installed package's files, by its package manager
    if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W northnarrow >/dev/null 2>&1; then
        dpkg-query -L northnarrow 2>/dev/null
    elif command -v rpm >/dev/null 2>&1 && rpm -q northnarrow >/dev/null 2>&1; then
        rpm -ql northnarrow 2>/dev/null
    fi
}
pkg_keep_files() {
    local f
    : > "$TXN_DIR/keep" || return 1
    while IFS= read -r f; do
        [[ $f == /usr/* && $f != *..* && -f $f && ! -L $f ]] || continue
        case $f in "$BIN_DIR/northnarrow-agent"|"$BIN_DIR/northnarrow-watchdog") continue ;; esac
        rm -f -- "$(pkg_keep_of "$f")"
        ln -f -- "$f" "$(pkg_keep_of "$f")" 2>/dev/null || return 1
        echo "$f" >> "$TXN_DIR/keep"
    done < <(pkg_keep_list)
}
pkg_keep_restore() {   # <path>: back by its own inode
    local k
    k=$(pkg_keep_of "$1")
    [[ -f $k && ! -L $k ]] && mv -fT -- "$k" "$1"
}
# The fourth re-check of #685 (rev5 lab, U3: a package upgrade that failed
# after the predecessor's release, on Ubuntu 24.04 and AlmaLinux 9): the
# kept files were put back after the restored agent had started, and its
# set protects the inodes in place at its start (the new package's units):
# the four moves were refused, signed High against our own installer, and
# the units stayed the new version's. Every kept file goes back by its own
# inode in txn_restore, before the units start (the set of the restored
# agent then names those); 1 when one could not. Lot 2.8i (the review of
# #689, F3): given a phase of the restore (txn_restore_phase), only that
# phase's files — the units after the role binaries — their directories on
# disk after the renames.
pkg_keep_restore_all() {   # [<phase>]
    local f k bad=0
    local -a dirs=()
    [[ -n ${TXN_DIR:-} && -f $TXN_DIR/keep ]] || return 0
    while IFS= read -r f; do
        [[ -n $f ]] || continue
        if [[ -n ${1:-} && $(txn_restore_phase "$f") != "$1" ]]; then continue; fi
        k=$(pkg_keep_of "$f")
        [[ -f $k && ! -L $k ]] || continue
        if ! mv -fT -- "$k" "$f"; then
            echo "$NN_SELF: could not put $f back by its own inode ($k)" >&2
            bad=1
        fi
        dirs+=("${f%/*}")
    done < "$TXN_DIR/keep"
    if (( ${#dirs[@]} )); then
        mapfile -t dirs < <(printf '%s\n' "${dirs[@]}" | sort -u)
        fsync_paths "${dirs[@]}"
    fi
    return "$bad"
}
pkg_keep_drop() {
    local f
    [[ -n ${TXN_DIR:-} && -f $TXN_DIR/keep ]] || return 0
    while IFS= read -r f; do
        [[ -n $f ]] && rm -f -- "$(pkg_keep_of "$f")"
    done < "$TXN_DIR/keep"
}
# A previous set left enforcing from the handover directory (the configure
# step killed after the agent's stop) protects the original inodes of the
# package's files until it goes — at the next boot, or removed in a window:
# their links (.nn-keep, .nn-prev) are kept until then, named in
# <state>.keep-deferred with the boot. A freed number would be handed to
# the next file created (ext4) and that file refused.
pkg_keep_deferred_file() { echo "$PKG_HANDOVER_FILE.keep-deferred"; }
pkg_keep_link_ok() {   # <link>: one of our kept links, by its name
    case $1 in */../*|*/..|*/./*) return 1 ;; esac
    case ${1##*/} in .*.nn-keep|.*.nn-prev) ;; *) return 1 ;; esac
    # test knob: honoured only off root, never on a real host
    [[ $1 == /usr/* || $EUID != 0 ]]
}
# The fix round of #674 (P2-A): whether a previous set of ours may still
# name the original inodes — its handover directory (`handover`), or the
# canonical pin root holding pins (`root`: the set of a previous agent kept
# running through the unpack, or of one that died since).
# Lot 2.4d (the re-check of #674, N4): a canonical root that is there but
# cannot be listed (a refused or failed listing, not a directory) counts as
# a live set — never as none: its links stay.
pkg_prev_set_lives() {   # <handover|root>...
    local s l
    for s in "$@"; do
        case $s in
            handover) [[ -e "$(handover_dir)" || -L "$(handover_dir)" ]] && return 0 ;;
            root)
                [[ -L $BPFFS_ROOT ]] && return 0
                [[ -e $BPFFS_ROOT ]] || continue
                [[ -d $BPFFS_ROOT ]] || return 0
                l=$(ls -A -- "$BPFFS_ROOT" 2>/dev/null) || return 0
                [[ -n $l ]] && return 0 ;;
        esac
    done
    return 1
}
# The fix round of #674 (P2-A): one helper for every site that lets the
# kept links go (.nn-keep of the files in $TXN_DIR/keep, .nn-prev of the
# role binaries) — the commit, an agent gone before the configure step, an
# earlier transaction's state. A link whose inode its own path still holds
# goes (no number is freed); the others go only when no set in <sets>
# lives, else they stay, named in the deferred record with the boot and
# those sets, until that set is gone (pkg_keep_deferred_drop). PKG_KEPT=1
# when one stayed. The staged role binaries go.
pkg_links_let_go() {   # <sets>...
    local f l r out
    local -a paths=() kept=()
    PKG_KEPT=0
    if [[ -n ${TXN_DIR:-} && -f $TXN_DIR/keep ]]; then
        while IFS= read -r f; do
            [[ -n $f ]] && paths+=("$f")
        done < "$TXN_DIR/keep"
    fi
    for r in "${HANDOVER_ROLES[@]}"; do
        paths+=("$BIN_DIR/$r")
        rm -f -- "$BIN_DIR/$r.nn-new"
    done
    for f in "${paths[@]}"; do
        case $f in
            "$BIN_DIR/northnarrow-agent"|"$BIN_DIR/northnarrow-watchdog") l=$(handover_prev_of "$f") ;;
            *) l=$(pkg_keep_of "$f") ;;
        esac
        [[ -e $l || -L $l ]] || continue
        if [[ $l -ef $f ]] || ! pkg_prev_set_lives "$@"; then
            rm -f -- "$l"
        else
            kept+=("$l")
        fi
    done
    (( ${#kept[@]} )) || return 0
    PKG_KEPT=1
    out=$(pkg_keep_deferred_file)
    # a record of this boot is added to, never replaced
    if ! { [[ -f $out && ! -L $out ]] && [[ $(sed -n 's/^boot=//p' "$out" | head -1) == "$(pkg_boot_id)" ]]; }; then
        rm -f -- "$out"
        echo "boot=$(pkg_boot_id)" > "$out" || return 0
    fi
    {
        for r in "$@"; do echo "set=$r"; done
        for l in "${kept[@]}"; do echo "link=$l"; done
    } >> "$out" && chmod 0600 "$out"
    echo "install.sh: a previous set of ours may still enforce ($*) until the next boot: the original inodes it protects stay kept until it goes"
}
# 1 while that set still enforces in this boot (the links kept)
pkg_keep_deferred_drop() {
    local f k v boot="" links=() sets=()
    f=$(pkg_keep_deferred_file)
    [[ -f $f && ! -L $f ]] || return 0
    while IFS='=' read -r k v; do
        case $k in
            boot) boot=$v ;;
            set) case $v in handover|root) sets+=("$v") ;; esac ;;
            link) links+=("$v") ;;
        esac
    done < "$f"
    (( ${#sets[@]} )) || sets=(handover)
    if [[ $boot == "$(pkg_boot_id)" ]] && pkg_prev_set_lives "${sets[@]}"; then
        return 1
    fi
    for v in ${links[@]+"${links[@]}"}; do
        pkg_keep_link_ok "$v" && rm -f -- "$v"
    done
    rm -f -- "$f"
    echo "$NN_SELF: the previous set is gone: the original inodes kept for it are let go"
}
# A state an earlier pre-unpack hook left whose configure step never ran
# (its unpack failed, and rpm runs no abort hook; or an unpack that
# completed and was never configured — `dpkg --unpack`, apt stopped by
# another package): its copies dropped, its links let go. The fix round of
# #674 (P2-A): a state of this boot whose unpack completed keeps the links
# whose paths hold new files while the set the agent kept running names
# them (it runs the previous image): 1, and no handover — the agent is
# stopped for the unpack, its set purged, then they go.
pkg_handover_drop_stale() {
    local txn boot
    [[ -e $PKG_HANDOVER_FILE ]] || return 0
    txn=$(sed -n 's/^txn=//p' "$PKG_HANDOVER_FILE" | head -1)
    boot=$(sed -n 's/^boot=//p' "$PKG_HANDOVER_FILE" | head -1)
    echo "$NN_SELF: an earlier package transaction's state ($PKG_HANDOVER_FILE) is dropped: its configure step never ran"
    [[ $txn == "$UPGRADE_TXN_ROOT"/* && $txn != *..* ]] || txn=""
    if [[ $boot == "$(pkg_boot_id)" ]]; then
        TXN_DIR=$txn pkg_links_let_go handover root
    else
        TXN_DIR=$txn pkg_links_let_go
    fi
    [[ -z $txn ]] || rm -rf -- "$txn"
    rm -f -- "$PKG_HANDOVER_FILE"
    (( ! PKG_KEPT ))
}
# Lot 2.4d (the pending manifest): the digests of the binaries the package
# brings (NN_PKG_PENDING: `version=<v>` and `<name>=<sha256>` for the five
# names the install manifest records, rendered into the pre-unpack hook by
# mk-packages), written beside the install manifest and bound to it
# (`supersedes`: its SHA-256). The boot after an upgrade interrupted between
# the unpack and the configure step (a power loss, a crash) verifies the
# binaries in place against it (crates/nn-linux/src/install_manifest.rs)
# and starts protected; the configure step's manifest voids it and removes
# it. Written by the pre-unpack hook inside its window (or with nothing
# pinned any more); one already there goes first. A failure is said and
# changes nothing else: that boot then refuses the new binaries, as before,
# until the configure step runs.
# The script flow (install.sh --upgrade) writes it too, just before its
# switch, from the digests of the files it stages (NN_PENDING_PROVENANCE:
# its provenance): a kill or a power loss between the switch and the
# manifest's rewrite boots verified (pending_switch).
# The review of #677 (F1): with `adopt` (the prepared handover: the agent
# runs on through the unpack) the hook only stages it, and the running
# agent puts its own copy in place, protected before it has a name
# (`nn-admin window-pending`, with the SHA-256 of the bytes written here):
# no process outside a window can change what the next boot trusts. An
# agent that refuses it, or an nn-admin that cannot ask (an older
# release), leaves none: that boot refuses the new binaries, as before.
pkg_pending_file() { echo "$ETC_DIR/install-manifest.pending.json"; }
# the fix round 2 of #677 (N1): after a removal of the pending manifest's
# name that failed — another name of a protected file there (a member's
# hard link to admin.pub, whose names no window removes) — said, never a
# stop of the step: the running agent refuses to adopt over it, and a boot
# refuses it as a pending manifest (named, signed). Always 0.
pending_name_left() {
    local p
    p=$(pkg_pending_file)
    if [[ -e $p || -L $p ]]; then
        echo "${NN_SELF:-install.sh}: WARNING: $p could not be removed (another name of a protected file?): no pending install manifest can be put in place until it is gone — remove it yourself in one boot with both units masked" >&2
    fi
    return 0
}
pkg_pending_manifest() {   # [adopt]
    local manifest="$ETC_DIR/install-manifest.json" out w k v ver="" files="" n=0 sup prov text sha r
    prov=${NN_PENDING_PROVENANCE:-package}
    [[ $prov =~ ^[a-z-]{1,32}$ ]] || prov=package
    out=$(pkg_pending_file)
    rm -f -- "$out" "$out.nn-new" "$out.nn-adopt" || pending_name_left
    [[ -n ${NN_PKG_PENDING:-} ]] || return 0
    [[ -f $manifest && ! -L $manifest ]] || return 0
    for w in $NN_PKG_PENDING; do
        k=${w%%=*} v=${w#*=}
        case $k in
            version) [[ $v =~ ^[0-9A-Za-z.~+-]{1,64}$ ]] && ver=$v ;;
            northnarrow-agent|northnarrow-watchdog|nn-admin|northnarrow-scan|ebpf_object)
                if [[ $v =~ ^[0-9a-f]{64}$ && $files != *"\"$k\""* ]]; then
                    files+="${files:+,}"$'\n'"    \"$k\": \"$v\""
                    n=$((n + 1))
                fi ;;
        esac
    done
    if [[ -z $ver ]] || (( n != 5 )); then
        echo "$NN_SELF: WARNING: the new binaries' digests are not readable (${NN_PKG_PENDING:0:40}): no pending install manifest — a boot before the upgrade completes refuses them" >&2
        return 0
    fi
    sup=$(sha256sum < "$manifest" 2>/dev/null) && sup=${sup%% *}
    text=$(printf '{\n  "version": "%s",\n  "installed_at": "%s",\n  "provenance": "%s",\n  "bin_dir": "%s",\n  "supersedes": "%s",\n  "files": {%s\n  }\n}' \
             "$ver" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$prov" "$BIN_DIR" "$sup" "$files")
    # the merge of #678 (lot M19's rule): its data on disk before the rename
    # that publishes it, the directory after — the switch's renames (or the
    # unpack's) that follow are never durable while this file is not (on
    # XFS the name came back empty). The adopted copy: the agent syncs it.
    if ! { [[ $sup =~ ^[0-9a-f]{64}$ ]] && printf '%s\n' "$text" > "$out.nn-new" && chmod 0644 "$out.nn-new" \
           && { [[ ${1:-} == adopt ]] \
                || { fsync_paths "$out.nn-new" && mv -fT -- "$out.nn-new" "$out" && fsync_paths "$ETC_DIR"; }; }; }; then
        rm -f -- "$out.nn-new"
        echo "$NN_SELF: WARNING: $out could not be written: a boot before the upgrade completes refuses the new binaries" >&2
        return 0
    fi
    if [[ ${1:-} == adopt ]]; then
        # the digest of the bytes written here, never of the file read back
        sha=$(printf '%s\n' "$text" | sha256sum) && sha=${sha%% *}
        if ! nn_admin_knows window-pending; then
            rm -f -- "$out.nn-new"
            echo "$NN_SELF: WARNING: the installed nn-admin cannot hand the pending install manifest to the running agent (an older release): none is left — a boot before the upgrade completes refuses the new binaries" >&2
            return 0
        fi
        if ! r=$("$BIN_DIR/nn-admin" window-pending --sha256 "$sha" 2>&1); then
            rm -f -- "$out.nn-new"
            echo "$NN_SELF: WARNING: the running agent did not take the pending install manifest (signed by it): ${r//$'\n'/ } — none is left: a boot before the upgrade completes refuses the new binaries" >&2
            return 0
        fi
        echo "$NN_SELF: the new binaries ($ver) recorded as pending in $out, protected by the running agent: a boot before the upgrade completes verifies them there"
        return 0
    fi
    echo "$NN_SELF: the new binaries ($ver) recorded as pending in $out: a boot before the upgrade completes verifies them there"
}
# The script flow: the files staged for the switch, as pending.
pending_switch() {   # <version> <agent> <watchdog> <nn-admin> <scan> <ebpf object>
    local w="version=${1##* }" k f d
    shift
    for k in northnarrow-agent northnarrow-watchdog nn-admin northnarrow-scan ebpf_object; do
        f=$1; shift
        d=$(sha256sum 2>/dev/null < "$f") || d=""
        w+=" $k=${d%% *}"
    done
    NN_PKG_PENDING=$w NN_PENDING_PROVENANCE=$PROVENANCE pkg_pending_manifest
}
pkg_handover_prepare() {
    local r u root
    if ! pkg_keep_deferred_drop; then
        # its links must not be replaced by this transaction's
        echo "$NN_SELF: a previous set still enforces from $(handover_dir) (an earlier upgrade killed after its stop): no handover — the agent is stopped for the unpack" >&2
        return 1
    fi
    # the fix round of #674 (mini-hunt of P2-A): a leftover handover
    # directory with no record (an earlier script upgrade's, `alone`) still
    # names the inodes of its role links: never replaced here
    if pkg_prev_set_lives handover; then
        echo "$NN_SELF: $(handover_dir) is still there (an earlier upgrade's set): no handover — the agent is stopped for the unpack" >&2
        return 1
    fi
    if ! pkg_handover_drop_stale; then
        echo "$NN_SELF: that transaction's unpack replaced files the running set still protects: no handover — the agent is stopped for the unpack" >&2
        return 1
    fi
    rm -f -- "$PKG_ROLLED_BACK_FILE"
    if ! root=$(pkg_line_root); then
        echo "$NN_SELF: the package manager above this hook cannot be read: no handover — the agent is stopped for the unpack" >&2
        return 1
    fi
    TXN_DIR="$UPGRADE_TXN_ROOT/$(date -u +%Y%m%dT%H%M%SZ)-$$"
    if ! { install -d -m 0700 -o root -g root "$UPGRADE_TXN_ROOT" && chmod 0700 "$UPGRADE_TXN_ROOT" \
           && install -d -m 0700 -o root -g root "$TXN_DIR" \
           && txn_targets > "$TXN_DIR/targets" && txn_backup; }; then
        echo "$NN_SELF: the installed files could not be backed up into $TXN_DIR: no handover — the agent is stopped for the unpack" >&2
        rm -rf -- "$TXN_DIR"
        return 1
    fi
    for u in northnarrow-agent northnarrow-watchdog; do
        if systemctl is-enabled --quiet "$u.service" 2>/dev/null; then echo "$u.service"; fi
    done > "$TXN_DIR/enabled"
    for r in "${HANDOVER_ROLES[@]}"; do
        rm -f -- "$(handover_prev_of "$BIN_DIR/$r")"
        if ! ln -f -- "$BIN_DIR/$r" "$(handover_prev_of "$BIN_DIR/$r")" 2>/dev/null; then
            echo "$NN_SELF: the installed $r could not be kept by its inode: no handover — the agent is stopped for the unpack" >&2
            handover_forget
            rm -rf -- "$TXN_DIR"
            return 1
        fi
    done
    if ! pkg_keep_files; then
        echo "$NN_SELF: the installed package's files could not be kept by their inodes: no handover — the agent is stopped for the unpack" >&2
        pkg_keep_drop
        handover_forget
        rm -rf -- "$TXN_DIR"
        return 1
    fi
    if ! { printf 'txn=%s\nold_ver=%s\nunits=%s\nwindow=%s\nroot=%s\nboot=%s\nat=%s\n' "$TXN_DIR" "$old_ver" \
             "${UNITS_TO_RESTART[*]}" "${NN_WINDOW_GENERATION:-}" "$root" "$(pkg_boot_id)" "$(date -u +%FT%TZ)" \
             > "$PKG_HANDOVER_FILE.nn-new" && chmod 0600 "$PKG_HANDOVER_FILE.nn-new" \
           && mv -fT -- "$PKG_HANDOVER_FILE.nn-new" "$PKG_HANDOVER_FILE"; }; then
        echo "$NN_SELF: $PKG_HANDOVER_FILE could not be written: no handover — the agent is stopped for the unpack" >&2
        rm -f -- "$PKG_HANDOVER_FILE.nn-new"
        pkg_keep_drop
        handover_forget
        rm -rf -- "$TXN_DIR"
        return 1
    fi
    # lot 2.4d: what the unpack brings, for a boot before the configure step
    # — the running agent puts it in place, protected (the review of #677)
    pkg_pending_manifest adopt
    # the units run on: nothing for an abort hook to start again
    rm -f -- "$PKG_RESTART_FILE"
    # the window stays open for the unpack (the configure step's stop ends it)
    NN_PKG_WINDOW=0
    echo "$NN_SELF: $old_ver keeps running through the unpack, its hooks enforcing; the package's configure step hands them over"
    logger -p auth.notice -t northnarrow-install -- "$NN_SELF: package upgrade prepared ($TXN_DIR): the agent runs on through the unpack, window ${NN_WINDOW_GENERATION:-?}" 2>/dev/null || true
    return 0
}
# The state the pre-unpack hook wrote, read field by field (never sourced):
# the transaction directory (inside $UPGRADE_TXN_ROOT, with its targets),
# the version and units that ran, the window and the line's root. 1 when
# there is none, or none usable (said).
pkg_handover_load() {
    local k v txn="" units="" u
    [[ -n ${PKG_HANDOVER_FILE:-} && -e $PKG_HANDOVER_FILE ]] || return 1
    if [[ -L $PKG_HANDOVER_FILE || ! -f $PKG_HANDOVER_FILE ]]; then
        echo "$NN_SELF: $PKG_HANDOVER_FILE is not a regular file: ignored" >&2
        return 1
    fi
    PKG_OLD_VER="" PKG_WINDOW="" PKG_ROOT=""
    local boot=""
    while IFS='=' read -r k v; do
        case $k in
            boot) boot=$v ;;
            txn) txn=$v ;;
            old_ver) PKG_OLD_VER=$v ;;
            units) units=$v ;;
            window) PKG_WINDOW=$v ;;
            root) PKG_ROOT=$v ;;
        esac
    done < "$PKG_HANDOVER_FILE"
    if [[ $txn != "$UPGRADE_TXN_ROOT"/* || $txn == *..* || ! -d $txn || ! -s $txn/targets ]]; then
        echo "$NN_SELF: $PKG_HANDOVER_FILE names no transaction of this host's ($txn): ignored" >&2
        return 1
    fi
    UNITS_TO_RESTART=()
    for u in $units; do
        case $u in
            northnarrow-agent|northnarrow-watchdog) UNITS_TO_RESTART+=("$u") ;;
            *) echo "$NN_SELF: $PKG_HANDOVER_FILE names a unit not ours ($u): ignored" >&2; return 1 ;;
        esac
    done
    [[ $PKG_WINDOW =~ ^[0-9]*$ && $PKG_ROOT =~ ^([0-9]+\ [0-9]+)?$ ]] || {
        echo "$NN_SELF: $PKG_HANDOVER_FILE is malformed: ignored" >&2
        return 1
    }
    if [[ $boot != "$(pkg_boot_id)" ]]; then
        # no set of that boot is left: every link goes
        TXN_DIR=$txn pkg_links_let_go
        if systemctl is-active --quiet northnarrow-agent.service; then
            echo "$NN_SELF: $PKG_HANDOVER_FILE was prepared in another boot (the host restarted during the package transaction): its agent and pin roots are gone, the agent running now started from the installed files — dropped, the configure step goes on as a plain one"
            rm -rf -- "$txn"
            rm -f -- "$PKG_HANDOVER_FILE"
            return 1
        fi
        # The fix round of #674 (P1): a real upgrade interrupted before this
        # step rewrote the install manifest — the boot refused the installed
        # agent (its binaries are not the ones the manifest names). This step
        # rewrites it, then starts the enabled units and checks their health
        # (pkg_resume_units); the copies of the previous version stay until
        # that check passed (pkg_resume_drop).
        echo "$NN_SELF: $PKG_HANDOVER_FILE was prepared in another boot (the host restarted during the package transaction) and no agent runs: the boot refused the installed agent, whose binaries the install manifest does not name until this step rewrites it. The previous version's copies stay in $txn until the agent passes its health check."
        PKG_RESUME_TXN=$txn
        return 1
    fi
    TXN_DIR=$txn
    old_ver=${PKG_OLD_VER:-unknown}
    PKG_HANDOVER=1
    UPGRADE=1
}
# The configure step of a prepared transaction: the window (the pre-unpack
# hook's, when this step runs under the same package manager's process —
# rpm, dpkg -i —, else a new one: apt runs the configure step in another
# dpkg), the installed files named as the running agent's successors, its
# controlled stop, then its pin root moved aside (the handover) or, when it
# took no successors, purged (the gap of the purge path, said). Until the
# stop completes a failure changes nothing: the previous agent runs on, the
# state kept for a retry (`dpkg --configure -a`, `rpm --reinstall`); from
# the stop on a failure rolls back (txn_on_exit).
# Lot 2.4c (lab r7): a configure step with no transaction of this boot (the
# host restarted mid-transaction: dropped above; or a configure run again)
# while the agent runs: its writes under /etc/northnarrow need the agent's
# window — with the key, or refused before anything is written.
# Lot 2.4d (the re-check of #674): in a chroot (an image build: debootstrap,
# mkosi, virt-customize) systemctl answers its online verbs with success and
# does nothing ("Running in chroot, ignoring command"): no agent runs there,
# none is started, and the step needs no window. A start under way
# (`activating`: unattended-upgrades at boot) is an agent that runs — its
# hooks are being pinned: the step needs its window.
pkg_in_chroot() {
    local a b
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        systemd-detect-virt --quiet --chroot && return 0
        return 1
    fi
    a=$(stat -Lc '%d:%i' / 2>/dev/null) || return 1
    b=$(stat -Lc '%d:%i' /proc/1/root/ 2>/dev/null) || return 1
    [[ $a != "$b" ]]
}
pkg_agent_runs() {
    local st
    pkg_in_chroot && return 1
    st=$(systemctl is-active northnarrow-agent.service 2>/dev/null) && return 0
    [[ $st == activating || $st == reloading ]]
}
pkg_configure_window() {
    pkg_agent_runs || return 0
    (( ${NN_WINDOW_INHERITED:-0} )) && return 0
    if [[ -z $GRANT_KEY ]]; then
        echo "install.sh: the agent runs and protects its files: this configure step needs its window — nothing changed." >&2
        echo "install.sh: Run: NN_GRANT_KEY=/path/to/admin.key dpkg --configure -a (rpm: install the package again with the key)" >&2
        return 1
    fi
    NN_REEXEC_OK=1
    open_trusted_installer_window "$GRANT_KEY" || {
        echo "install.sh: no window: the package stays unconfigured, the running agent protected — run the configure step again" >&2
        return 1
    }
}
# The fix round of #674 (P1): a configure step with no transaction of this
# boot and no restart list, while the agent does not run and its unit is
# enabled — the boot refused the installed agent (a package upgrade
# interrupted before this step rewrote the install manifest: the binaries
# in place are not the ones it named), or the units were stopped by hand.
# The enabled units are started once this step rewrote the manifest, and
# their health checked (pkg_health_or_fail; the rpm's %posttrans): never
# "installed" with no agent and no word. Their restart list is kept for
# that check and for a configure step run again.
pkg_resume_units() {
    local u
    pkg_in_chroot && return 0
    pkg_agent_runs && return 0
    systemctl is-enabled --quiet northnarrow-agent.service 2>/dev/null || return 0
    UNITS_TO_RESTART=()
    for u in northnarrow-agent northnarrow-watchdog; do
        if systemctl is-enabled --quiet "$u.service" 2>/dev/null; then UNITS_TO_RESTART+=("$u"); fi
    done
    # lot 2.4d (N2): the rpm's %posttrans drops the resumed transaction once
    # its check passed — named in the list it reads
    if ! printf '%s\n' "${UNITS_TO_RESTART[@]}" ${PKG_RESUME_TXN:+"resume=$PKG_RESUME_TXN"} > "$PKG_RESTART_FILE"; then
        echo "install.sh: $PKG_RESTART_FILE could not be written: the agent is not running and this configure step cannot check its start — nothing changed; run it again" >&2
        return 1
    fi
    UPGRADE=1
    echo "install.sh: the agent is not running and its units are enabled${PKG_RESUME_TXN:+ (the package transaction interrupted in another boot)}: this configure step starts ${UNITS_TO_RESTART[*]} once it rewrote the install manifest, and checks their health"
}
# The fix round of #674 (P1): the other boot's transaction, kept for its
# copies until the agent this step started passed its health check.
pkg_resume_drop() {
    [[ -n ${PKG_RESUME_TXN:-} ]] || return 0
    rm -rf -- "$PKG_RESUME_TXN"
    rm -f -- "$PKG_HANDOVER_FILE"
    echo "install.sh: the package transaction interrupted in another boot is complete: its copies ($PKG_RESUME_TXN) are removed"
    PKG_RESUME_TXN=""
}
# Lot 2.4d (item 2): a configure step killed after the agent's controlled
# stop and the move of its pin root — its set enforcing alone from the
# handover directory, no agent running. The configure step run again starts
# the installed agent FIRST: the running set named it the agent's successor
# (the entries outlive the killed step's window: only an agent's close ends
# them), the start's integrity check verifies it against the pending install
# manifest, and it adopts the old set per its signed manifest and releases
# it once its own is attached and proven (handover_start_agent; its word
# signed for the stop's window, recorded in the transaction). That start
# writes nothing: no key is needed for it. The watchdog follows. 0 once the
# agent runs on its own set (the old set released, or a leftover); 1 when
# it did not start or kept the old set — that set still enforces, as before.
PKG_RESUMED=0
pkg_resume_successor() {
    local g="" u
    pkg_in_chroot && return 1
    systemctl is-enabled --quiet northnarrow-agent.service 2>/dev/null || return 1
    [[ -f $TXN_DIR/stop-window ]] && g=$(head -c 24 -- "$TXN_DIR/stop-window" 2>/dev/null)
    [[ $g =~ ^[0-9]+$ ]] || g=""
    echo "install.sh: the configure step was interrupted after the agent's stop: the installed agent (its named successor) is started first — no key needed for that start"
    systemctl reset-failed northnarrow-agent.service 2>/dev/null || true
    if ! NN_WINDOW_GENERATION=$g handover_start_agent; then
        echo "install.sh: the installed agent did not take over: $HANDOVER_FAILURE" >&2
        return 1
    fi
    for u in northnarrow-watchdog; do
        systemctl is-enabled --quiet "$u.service" 2>/dev/null || continue
        systemctl reset-failed "$u.service" 2>/dev/null || true
        systemctl start "$u.service" || echo "install.sh: systemctl start $u.service failed" >&2
    done
    PKG_RESUMED=1
    echo "install.sh: the installed agent runs again on its own set ($new_ver): the rest of this configure step (the install manifest, the units' health) needs its window — with the key"
    return 0
}
pkg_handover_stop() {
    local here out outf rc=0 own_ids
    new_ver=$("$BIN_DIR/northnarrow-agent" --version 2>/dev/null </dev/null | head -1) || true
    new_ver=${new_ver:-unknown}
    echo "install.sh: PACKAGE UPGRADE — running: $old_ver → installed by the package: $new_ver"
    if (( ! ${#UNITS_TO_RESTART[@]} )) || ! systemctl is-active --quiet northnarrow-agent.service; then
        if pkg_prev_set_lives handover root; then
            # its set still enforces from the handover directory (a run
            # killed after the stop) or — the fix round of #674 (P2-A) —
            # from the canonical root (the agent died before this step: a
            # crash, a kill, its restart into the unpacked binary): the
            # inodes it protects stay kept, and nothing can configure or
            # start in this boot — that set took no successor beyond the
            # window, and refuses the configure step's writes with no agent
            # to open one (lab r7). The units are enabled: the next boot
            # starts the installed agent.
            here=$(handover_dir)
            pkg_prev_set_lives handover || here=$BPFFS_ROOT
            # lot 2.4d (item 2): killed after the stop and the move — its
            # successor started first
            if [[ $here != "$BPFFS_ROOT" ]] && pkg_resume_successor; then
                pkg_links_let_go handover
                rm -rf -- "$TXN_DIR"
                rm -f -- "$PKG_HANDOVER_FILE"
                PKG_HANDOVER=0
                HANDOVER=0
                UNITS_TO_RESTART=()
                for u in northnarrow-agent northnarrow-watchdog; do
                    if systemctl is-enabled --quiet "$u.service" 2>/dev/null; then UNITS_TO_RESTART+=("$u"); fi
                done
                # no restart list (lab r1, KK2R): a list left here would
                # send a run again with the key down the branch of units
                # the pre-unpack hook stopped — the agent runs. Only the
                # end of a handover (PKG_HANDOVER, cleared here) writes the
                # rpm's %posttrans list; the plain configure ending this
                # resume takes writes none (an rpm never resumes here: it
                # has no configure step of its own to run again)
                rm -f -- "$PKG_RESTART_FILE"
                UPGRADE=1
                return 0
            fi
            echo "install.sh: the agent the pre-unpack hook kept running is not running now, and its set still enforces from $here: no agent can start in this boot (no window opens without one)" >&2
            pkg_links_let_go handover root
            rm -rf -- "$TXN_DIR"
            rm -f -- "$PKG_HANDOVER_FILE"
            PKG_HANDOVER=0
            # the fix round of #674 (P1): the boot starts the installed agent
            # only when its binaries are the ones the install manifest names
            # — this step rewrites it, so a real upgrade's boot refuses it
            echo "install.sh: reboot, then run the configure step again: NN_GRANT_KEY=/path/to/admin.key dpkg --configure -a (rpm: install the package again with the key; the key is needed only if an agent runs after the boot)." >&2
            echo "install.sh: It rewrites the install manifest, starts the agent and checks its health. Until then no agent runs: the boot refuses an installed agent whose binaries changed (the manifest still names the previous ones)." >&2
            return 3
        fi
        echo "install.sh: the agent the pre-unpack hook kept running is not running now: no handover — the package's units start as a plain start" >&2
        pkg_links_let_go handover root
        rm -rf -- "$TXN_DIR"
        rm -f -- "$PKG_HANDOVER_FILE"
        PKG_HANDOVER=0
        return 0
    fi
    here=$(pkg_line_root) || here=""
    if [[ -n $PKG_ROOT && $here == "$PKG_ROOT" && -n $PKG_WINDOW ]]; then
        NN_WINDOW_INHERITED=1
        NN_WINDOW_GENERATION=$PKG_WINDOW
        export NN_WINDOW_GENERATION
        nn_record_window inherited "the pre-unpack hook's window $PKG_WINDOW (the same package manager's run)"
        echo "install.sh: inside the pre-unpack hook's window $PKG_WINDOW (the same package manager's run)"
    else
        if [[ -z $GRANT_KEY ]]; then
            echo "install.sh: the configure step runs in another package manager's process than the pre-unpack hook (apt runs" >&2
            echo "install.sh: dpkg twice): its window needs the trusted-installer key. $old_ver keeps running, protected." >&2
            echo "install.sh: Run: NN_GRANT_KEY=/path/to/admin.key dpkg --configure -a" >&2
            exit 1
        fi
        NN_REEXEC_OK=1
        open_trusted_installer_window "$GRANT_KEY" || {
            echo "install.sh: $old_ver keeps running, protected; the package stays unconfigured — run the configure step again" >&2
            exit 1
        }
        # never closed through the agent's controlled restart here: a
        # restart now would run the binary the unpack installed, which the
        # running set does not know (it ends with the stop below, or at its
        # deadline)
        NN_PKG_WINDOW=0
    fi
    WINDOW_OPENED=1
    # lot 2.4d (item 2): the window the stop is asked in — the new agent's
    # word is signed for it (a configure step run again after a kill reads
    # that word with it: pkg_resume_successor)
    echo "${NN_WINDOW_GENERATION:-}" > "$TXN_DIR/stop-window" 2>/dev/null || true
    # the successors: the files the unpack installed (the package's
    # MANIFEST.sha256 holds their digests); asked from this shell itself
    HANDOVER=0
    if nn_admin_knows window-successor; then
        outf=$(mktemp) || outf=""
        if [[ -n $outf ]]; then
            "$BIN_DIR/nn-admin" window-successor --agent "$BIN_DIR/northnarrow-agent" \
                --watchdog "$BIN_DIR/northnarrow-watchdog" >"$outf" 2>&1 </dev/null || rc=$?
            out=$(cat -- "$outf"); rm -f -- "$outf"
            if (( rc == 0 )); then
                rm -f -- "$HANDOVER_STATE"
                HANDOVER=1
                echo "install.sh: the package's binaries are named to the running agent: its set stays enforcing until the new agent proves its own"
            else
                echo "install.sh: the running agent did not take the package's binaries (signed by it): ${out//$'\n'/ } — the purge path (a gap until the new agent attaches)" >&2
            fi
        fi
    fi
    # the purge path: the role links stay until the commit (a refused stop
    # keeps them for the retry; a rollback restores the role binaries by
    # their own inodes, txn_restore) — the fix round of #674 (P2-A)
    own_ids=$(read_own_prog_ids)
    for u in northnarrow-watchdog northnarrow-agent; do
        echo "install.sh: stopping $u ($(systemctl is-active "$u.service" 2>/dev/null | tr -d '\n'))"
    done
    if ! stop_nn_units; then
        echo "install.sh: the agent refused its controlled stop: $old_ver keeps running, protected; the package stays unconfigured" >&2
        exit 1
    fi
    # from here on a failure rolls the package's files back
    TXN=1
    TXN_T0=$(date '+%F %T')
    TXN_SUMS=$(cat "$TXN_DIR/sums" 2>/dev/null)
    TXN_PHASE=stop
    trap txn_on_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    for u in northnarrow-watchdog northnarrow-agent; do
        if nn_unit_has_procs "$u"; then
            TXN_REASON="$u did not stop"
            exit 1
        fi
    done
    if (( HANDOVER )); then
        handover_move_root || { TXN_REASON="the pin root could not be moved aside for the handover"; exit 1; }
    else
        handover_drop_leftover
        purge_pin_root || { TXN_REASON="the pin root could not be removed"; exit 1; }
        wait_own_programs_unloaded "$own_ids" || { TXN_REASON="the previous BPF programs did not unload"; exit 1; }
    fi
}
# The transaction committed: its state gone.
pkg_handover_done() {
    rm -f -- "$PKG_HANDOVER_FILE"
    logger -p auth.notice -t northnarrow-install -- "$NN_SELF: package upgrade $old_ver -> $new_ver complete${HANDOVER:+ (handover $HANDOVER)}" 2>/dev/null || true
}
# Rolled back: the files are the previous version's while the package
# manager records the new one — said where the package manager's next run
# reads it.
pkg_handover_rolled_back() {   # <stage> <reason>
    # the package's other files went back by their own inodes in
    # txn_restore, before the restored agent started (pkg_keep_restore_all)
    rm -f -- "$PKG_HANDOVER_FILE"
    # lot 2.4d: the files are the previous version's again
    rm -f -- "$(pkg_pending_file)" || pending_name_left
    { printf 'failed=%s\nrestored=%s\nstage=%s\nat=%s\n' "$new_ver" "$old_ver" "$1" "$(date -u +%FT%TZ)"; } \
        > "$PKG_ROLLED_BACK_FILE" 2>/dev/null && chmod 0600 "$PKG_ROLLED_BACK_FILE"
    echo "install.sh: the package manager records $new_ver, but its files were rolled back to $old_ver (running)." >&2
    echo "install.sh: Install the package again to retry (apt-get install --reinstall / dnf reinstall, with NN_GRANT_KEY)," >&2
    echo "install.sh: or install the previous package; until then the configure step and the rpm's check refuse." >&2
}
# A transaction this host rolled back: 1, said, until the package is
# installed again (its pre-unpack hook clears it).
pkg_rolled_back_check() {
    local f="" r="" s=""
    [[ -n ${PKG_ROLLED_BACK_FILE:-} && -f $PKG_ROLLED_BACK_FILE ]] || return 0
    f=$(sed -n 's/^failed=//p' "$PKG_ROLLED_BACK_FILE" | head -1)
    r=$(sed -n 's/^restored=//p' "$PKG_ROLLED_BACK_FILE" | head -1)
    s=$(sed -n 's/^stage=//p' "$PKG_ROLLED_BACK_FILE" | head -1)
    echo "install.sh: the package upgrade to ${f:-?} was ROLLED BACK (${s:-?}): this host runs ${r:-the previous version}, whose files" >&2
    echo "install.sh: are in place. Install the package again to retry, or install the previous package ($PKG_ROLLED_BACK_FILE)." >&2
    return 1
}
# <<< package_handover
# >>> masked_boot (the same text in install.sh and uninstall.sh; xtask/tests/install_scripts.rs keeps them equal)
# Lot 2.4c (the exit that works today): the units' enablement links are
# protected while the hooks are pinned (lot 2.3a), with both units stopped
# too, so `systemctl disable` is refused. A boot with both units masked on
# the kernel command line starts neither: no hook is pinned in that boot,
# and the masks end with it.
masked_boot_help() {   # <what to do in that boot>
    echo "$NN_SELF:     boot ONCE with both units masked: add to the kernel command line (the boot menu)"
    echo "$NN_SELF:       systemd.mask=northnarrow-agent.service systemd.mask=northnarrow-watchdog.service"
    echo "$NN_SELF:     — that boot only: neither unit starts and no hook is pinned —, $1,"
    echo "$NN_SELF:     then reboot normally. (\`systemctl disable\` is refused while the hooks are pinned.)"
}
# <<< masked_boot
# >>> stale_pin_root (the same text in install.sh and uninstall.sh; xtask/tests/install_scripts.rs keeps them equal)
# External audit DEP-020 (NN-AUD-440): both units inactive and the pin root
# of an agent that is gone still there. Its deny hooks outlive it on purpose,
# so the pin root, the binaries and the units stay protected, and the
# trusted-installer window opens only through a running agent's socket: the
# branch meant for this case asked for an active agent, never true there,
# and --grant-key was ignored. With the key, the installed agent is started
# (its unit only; the watchdog stays as it was) until its admin socket is
# up; the caller opens the window, stops it again and does not restart it.
ADMIN_SOCKET=${ADMIN_SOCKET:-/run/northnarrow/admin.sock}
ADMIN_SOCKET_WAIT=${ADMIN_SOCKET_WAIT:-30}
stale_pin_root_help() {
    echo "$NN_SELF: the pin root of a stopped agent is PROTECTED by its hooks, and the trusted-installer window"
    echo "$NN_SELF: opens only through a running agent. Either:"
    echo "$NN_SELF:   - re-run with --grant-key <admin key carrying the trusted-installer role>: the installed"
    echo "$NN_SELF:     agent is started for the window, then stopped again; or"
    echo "$NN_SELF:   - with no key:"
    masked_boot_help "re-run this script (install.sh with --no-enable: the units stay enabled)"
}
start_agent_for_window() {
    local i
    echo "$NN_SELF: starting the installed agent (its unit only) to open the trusted-installer window"
    if ! systemctl start northnarrow-agent.service; then
        echo "$NN_SELF: the installed agent did not start (systemctl status northnarrow-agent.service)." >&2
        stale_pin_root_help >&2
        return 1
    fi
    for ((i = 0; i < ADMIN_SOCKET_WAIT; i++)); do
        [[ -S "$ADMIN_SOCKET" ]] && return 0
        sleep 1
    done
    echo "$NN_SELF: the agent started but $ADMIN_SOCKET did not appear within ${ADMIN_SOCKET_WAIT}s;" >&2
    echo "$NN_SELF: it keeps running — re-run once nn-admin status answers." >&2
    return 1
}
# <<< stale_pin_root

UNITS_TO_RESTART=()
if [[ $MODE == configure ]]; then
    # Lot 2.4c: a package transaction the pre-unpack hook prepared (the
    # agent ran on through the unpack): its hooks handed over here. A
    # configure step of a transaction this host rolled back refuses.
    pkg_rolled_back_check || exit 1
    pkg_keep_deferred_drop || true
    if pkg_handover_load; then
        pkg_handover_stop || exit 1
        # lot 2.4d (item 2): the successor resumed — this step's writes
        # need its window
        if (( PKG_RESUMED )); then pkg_configure_window || exit 1; fi
    # The package's pre-unpack hook already stopped the units and dropped
    # the pins; it left the list of units to start again.
    elif [[ -s "$PKG_RESTART_FILE" ]]; then
        pkg_restart_read
        PKG_RESUME_TXN=""
        UPGRADE=1
    else
        pkg_configure_window || exit 1
        pkg_resume_units || exit 1
    fi
else
STARTED_FOR_WINDOW=0
for u in northnarrow-watchdog northnarrow-agent; do
    state=$(systemctl is-active "$u.service" 2>/dev/null || true)
    if [[ -n "$state" && "$state" != inactive ]]; then
        UNITS_TO_RESTART+=("$u")
    fi
done
# Lot 2.4a: this run again under window-run, after its first run started
# the installed agent for the window (stale pins, below): that agent is
# not one to restart
# (the fix round of #658, item 7: the marker is the started agent's main
# pid, honoured only while that agent runs; any other value is ignored)
nn_agent_pid=$(systemctl show -p MainPID --value northnarrow-agent.service 2>/dev/null || true)
if (( NN_WINDOW_INHERITED )) && [[ ${NN_STARTED_FOR_WINDOW:-0} != 0 && $NN_STARTED_FOR_WINDOW != "$nn_agent_pid" ]]; then
    echo "install.sh: ignoring NN_STARTED_FOR_WINDOW=$NN_STARTED_FOR_WINDOW: not the running agent's main pid (${nn_agent_pid:-none})" >&2
fi
if (( NN_WINDOW_INHERITED )) && [[ ${NN_STARTED_FOR_WINDOW:-0} != 0 && $NN_STARTED_FOR_WINDOW == "$nn_agent_pid" ]]; then
    STARTED_FOR_WINDOW=1
    nn_units_kept=()
    for u in ${UNITS_TO_RESTART[@]+"${UNITS_TO_RESTART[@]}"}; do
        [[ $u == northnarrow-agent ]] || nn_units_kept+=("$u")
    done
    UNITS_TO_RESTART=(${nn_units_kept[@]+"${nn_units_kept[@]}"})
fi
if [[ $MODE == stop ]]; then
    # Written before anything is stopped: if a later step fails, the
    # package's abort hook still knows what to start again.
    rm -f "$PKG_RESTART_FILE"
    # lot 2.4c: a new package transaction (an upgrade, a reinstall, the
    # removal) ends the refusal a rolled-back one left (pkg_rolled_back_check)
    rm -f -- "$PKG_ROLLED_BACK_FILE"
    if (( ${#UNITS_TO_RESTART[@]} )); then
        printf '%s\n' "${UNITS_TO_RESTART[@]}" > "$PKG_RESTART_FILE"
        UPGRADE=1
    fi
fi
# Units inactive but the previous install's hooks still pinned: they deny
# the copy below. A pin root nothing protects any more (or an open window)
# is removed here; a protected one needs the window, hence a running agent
# (external audit DEP-020, the stale_pin_root block above). The agent
# started for it is stopped on the path below and stays out of
# UNITS_TO_RESTART (and of the package's restart list): the units end as
# they were.
if (( ! ${#UNITS_TO_RESTART[@]} && ! STARTED_FOR_WINDOW )) && [[ -d "$BPFFS_ROOT" ]]; then
    echo "install.sh: units inactive but $BPFFS_ROOT exists — purging the stale pins first"
    rm_pin_root
    if [[ -d "$BPFFS_ROOT" ]]; then
        if [[ -z "$GRANT_KEY" ]]; then
            stale_pin_root_help >&2
            exit 1
        fi
        [[ -r "$GRANT_KEY" ]] || { echo "install.sh: --grant-key $GRANT_KEY is not readable" >&2; exit 1; }
        start_agent_for_window || exit 1
        STARTED_FOR_WINDOW=1
    fi
fi
if (( ${#UNITS_TO_RESTART[@]} || STARTED_FOR_WINDOW )); then
    if (( ! UPGRADE && ! STARTED_FOR_WINDOW )); then
        echo "install.sh: NorthNarrow is RUNNING (${UNITS_TO_RESTART[*]}) — with the anti-tamper hooks" >&2
        echo "install.sh: active every write below is denied. Re-run with --upgrade to stop, replace and" >&2
        echo "install.sh: restart the units in the right order (keys, audit chain and state are kept)." >&2
        exit 1
    fi
    # Lab PR 220: the upgrade must be able to roll back, and once the new
    # agent runs only its own window (opened with the key) lets the rollback
    # stop it and put the previous files back. A window opened by hand before
    # the run covers the stop, not that.
    # Lot 273d: the running units must be the ones the next boot starts —
    # an upgrade of units that run but are not enabled (started by hand, or
    # after `systemctl disable`) would leave the host without its agent at
    # the next reboot, and the health check below would pass.
    if [[ $MODE == full ]] && (( ${#UNITS_TO_RESTART[@]} )) && ! boot_enablement northnarrow-agent northnarrow-watchdog; then
        echo "install.sh: REFUSED — $ENABLE_FAILURE: the next boot would start no agent." >&2
        echo "install.sh: Enable them first, then re-run --upgrade:" >&2
        echo "install.sh:   systemctl enable northnarrow-agent northnarrow-watchdog" >&2
        echo "install.sh: Nothing was changed." >&2
        exit 1
    fi
    if [[ $MODE == full ]] && (( ${#UNITS_TO_RESTART[@]} )) && [[ -z "$GRANT_KEY" ]]; then
        echo "install.sh: REFUSED — --upgrade needs --grant-key <admin key with the trusted-installer role>: its" >&2
        echo "install.sh: window stops the running units, and a rollback needs the new agent's window too." >&2
        echo "install.sh: Nothing was changed." >&2
        exit 1
    fi
    # The pin root is in the agent's protected-inode set (review entry 39):
    # only a protected pid or an open trusted-installer window may remove it.
    # Open the window now, while the agent still answers on its socket.
    # Lot 278: before this script executes anything from its tree (the new
    # agent's --version below): the window is granted to this shell, and
    # R009 records what its process tree executes from the tree at Low. The
    # refusals above open none, and execute nothing from the tree.
    # Lot 2.4a: the window for this script's tree (the tree_window block;
    # a tarball's copy runs again under window-run from here, the checks
    # above repeated, nothing changed yet), or the one it runs inside
    if [[ -n "$GRANT_KEY" ]] || (( NN_WINDOW_INHERITED )); then
        NN_REEXEC_OK=1
        if ! open_trusted_installer_window "$GRANT_KEY"; then
            (( STARTED_FOR_WINDOW )) &&
                echo "install.sh: the agent started for the window keeps running (its stop needs the window)" >&2
            exit 1
        fi
        WINDOW_OPENED=1
    fi
    old_ver=$("$BIN_DIR/northnarrow-agent" --version 2>/dev/null | head -1 || echo "unknown")
    old_build=$(build_label "$BIN_DIR/northnarrow-agent")
    if [[ $MODE == full ]]; then
        # the window is open: R009 records the tree's execs at Low (lot 278)
        tree_version
        # Lot 341: a release that cannot run on this host is refused before
        # the running units are stopped
        host_support_check || exit 1
        if ! own_dropins_preflight; then
            (( STARTED_FOR_WINDOW )) &&
                echo "install.sh: the agent started for the window keeps running (its stop needs the window)" >&2
            exit 1
        fi
    fi
    if (( STARTED_FOR_WINDOW )); then
        echo "install.sh: $old_ver started only for the window — stopped again below, not restarted"
    elif [[ $MODE == full ]]; then
        echo "install.sh: UPGRADE — installed: $old_ver ($old_build) → new: $new_ver ($new_build)"
        [[ ${old_build#*sha256 } == "${new_build#*sha256 }" ]] &&
            echo "install.sh:   the same build as the one installed (its agent binary is identical)"
    else
        echo "install.sh: stopping $old_ver for the package manager"
    fi
    # External audit DEP-006: the ids of the running agent's programs,
    # read while it still runs.
    own_ids=$(read_own_prog_ids)
    # Lot 2.4b (upgrade_handover): the successors named to the running
    # agent before its stop — through the controlled stop of this tree's
    # window only
    if [[ $MODE == full ]] && (( ! STARTED_FOR_WINDOW )) &&
        [[ $WINDOW_PATH == tree || $WINDOW_PATH == inherited ]]; then
        handover_prepare || exit 1
    fi
    # Lot 2.4c: an upgrade's pre-unpack hook, with an agent that takes
    # successors — it keeps running through the unpack, its hooks
    # enforcing; the configure step hands them over (pkg_handover_stop)
    if [[ $MODE == stop ]] && (( ${PKG_PREPARE:-0} && ! STARTED_FOR_WINDOW )) && [[ $WINDOW_PATH == tree ]] &&
        nn_admin_knows window-successor && pkg_handover_prepare; then
        exit 0
    fi
    # Lab PR 220: from here on a failure rolls back (txn_on_exit).
    TXN_PHASE=stop
    # Watchdog first: stopping the agent alone makes it respawn it.
    # Lot 2.4a: in a window per tree, the agent's controlled stop (both
    # roles stand down; PID 1's signals stay refused there).
    for u in northnarrow-watchdog northnarrow-agent; do
        echo "install.sh: stopping $u ($(systemctl is-active "$u.service" 2>/dev/null | tr -d '\n'))"
    done
    stop_nn_units || { TXN_REASON="the agent refused its controlled stop"; exit 1; }
    # A unit the stop did not reach (no window: the signals are refused)
    # still holds its hooks: stop here, before its pin root goes.
    for u in northnarrow-watchdog northnarrow-agent; do
        if nn_unit_has_procs "$u"; then
            TXN_REASON="$u did not stop"
            echo "install.sh: $u still runs after the stop (its signals need the trusted-installer window)" >&2
            exit 1
        fi
    done
    if (( HANDOVER )); then
        # lot 2.4b: moved aside, never removed — its hooks stay enforcing
        handover_move_root || { TXN_REASON="the pin root could not be moved aside for the handover"; exit 1; }
    else
        # lot 2.4b: an earlier upgrade's leftover handover directory too
        handover_drop_leftover
        purge_pin_root || { TXN_REASON="the pin root could not be removed"; exit 1; }
        wait_own_programs_unloaded "$own_ids" || { TXN_REASON="the previous BPF programs did not unload"; exit 1; }
    fi
fi
fi
# Lot 278: the new version, for the messages, when no window read it above:
# an install over stopped units (no agent runs any more to judge the exec).
if [[ $MODE == full && ${new_ver:-unknown} == unknown ]]; then
    tree_version
fi
if [[ $MODE == full ]]; then
    # Lot 341: a host this release cannot run on, refused before any change
    # (an upgrade checked it above, before its stop)
    if (( ! UPGRADE )); then host_support_check || exit 1; fi
    own_dropins_preflight || exit 1
    unstage_tree_agent
fi

if [[ $MODE == stop ]]; then
    # $PKG_RESTART_FILE hands the list to --package-configure, or to the
    # abort hook that restarts the old version if the operation fails.
    # Lot 2.4d: what the unpack brings (an upgrade's pre-unpack hook names
    # it), for a boot before the configure step; nothing protects the
    # manifest's directory any more, or the window is open.
    pkg_pending_manifest
    echo "install.sh: units stopped and pins dropped for the package manager${UNITS_TO_RESTART[*]:+ (to restart: ${UNITS_TO_RESTART[*]})}"
    exit 0
fi

if [[ $MODE == configure ]]; then
    # Migration from the install.sh layout: its units in /etc/systemd/system
    # would shadow the package's (review 51) and run the old binaries. The
    # pins were dropped before unpack, so nothing protects them now.
    if [[ "$BIN_DIR" != /usr/local/bin ]]; then
        was_enabled=()
        for u in northnarrow-agent northnarrow-watchdog; do
            if [[ -e "/etc/systemd/system/$u.service" ]] && systemctl is-enabled --quiet "$u.service" 2>/dev/null; then
                was_enabled+=("$u.service")
            fi
        done
        for f in /usr/local/bin/northnarrow-agent /usr/local/bin/northnarrow-watchdog /usr/local/bin/nn-admin \
                 /usr/local/bin/northnarrow-scan \
                 /etc/systemd/system/northnarrow-agent.service /etc/systemd/system/northnarrow-watchdog.service \
                 /etc/systemd/system/northnarrow-watchdog-failed.service /etc/systemd/system/northnarrow.slice; do
            [[ -e "$f" ]] && { echo "install.sh: removing $f (install.sh layout, replaced by the package)"; rm -f "$f"; }
        done
        if (( ${#was_enabled[@]} )); then
            # the old enablement links named the removed files: re-create them
            systemctl daemon-reload
            systemctl enable "${was_enabled[@]}" 2>/dev/null || true
            echo "install.sh: kept enabled: ${was_enabled[*]}"
        fi
    fi
    own_dropins_warn
else
TXN_PHASE=switch
# Lab PR 220: staged next to the installed files (same directory, same file
# system), checked, then switched by rename(2): each path is the old file or
# the new one, never a half-written copy, and binaries and units change
# together.
echo "install.sh: staging binaries in $BIN_DIR/ and systemd unit files in $UNIT_DIR/"
# lot 2.4b: a handover's role binaries were staged before the stop — the
# inodes the running set took as their successors stay those
if (( ! HANDOVER )); then
    install -m 755 -o root -g root "$AGENT_BIN"    "$BIN_DIR/northnarrow-agent.nn-new"
    install -m 755 -o root -g root "$WATCHDOG_BIN" "$BIN_DIR/northnarrow-watchdog.nn-new"
fi
install -m 755 -o root -g root "$NN_ADMIN_BIN" "$BIN_DIR/nn-admin.nn-new"
install -m 755 -o root -g root "$SCAN_BIN"     "$BIN_DIR/northnarrow-scan.nn-new"
# Review 26: the shipped units name /usr/local/bin. With another BIN_DIR
# (a package layout uses /usr/bin) their ExecStart and the watchdog's
# --agent-bin must point at the binaries that were actually installed.
install_unit() {
    local src=$1 dst=$2 tmp
    if [[ "$BIN_DIR" == /usr/local/bin ]]; then
        install -m 644 -o root -g root "$src" "$dst"
        return
    fi
    tmp=$(mktemp)
    sed "s#/usr/local/bin/#${BIN_DIR%/}/#g" "$src" > "$tmp"
    install -m 644 -o root -g root "$tmp" "$dst"
    rm -f "$tmp"
}
install_unit "$AGENT_UNIT_SRC"    "$UNIT_DIR/northnarrow-agent.service.nn-new"
install_unit "$WATCHDOG_UNIT_SRC" "$UNIT_DIR/northnarrow-watchdog.service.nn-new"
install_unit "$WATCHDOG_FAILED_UNIT_SRC" "$UNIT_DIR/northnarrow-watchdog-failed.service.nn-new"
install_unit "$SLICE_UNIT_SRC" "$UNIT_DIR/northnarrow.slice.nn-new"
for staged in "$AGENT_BIN:northnarrow-agent" "$WATCHDOG_BIN:northnarrow-watchdog" "$NN_ADMIN_BIN:nn-admin" \
              "$SCAN_BIN:northnarrow-scan"; do
    if ! cmp -s "${staged%%:*}" "$BIN_DIR/${staged#*:}.nn-new"; then
        TXN_REASON="the staged $BIN_DIR/${staged#*:}.nn-new differs from ${staged%%:*}"
        echo "install.sh: $TXN_REASON" >&2
        exit 1
    fi
done
# lot 2.4d (the pending manifest): killed or powered off between this
# switch and the manifest's rewrite, the boot verifies the new binaries
# against the pending manifest and starts protected — the digests of the
# staged copies the rename puts in place (never a binary of the tree run)
if (( UPGRADE )); then
    pending_switch "$new_ver" "$BIN_DIR/northnarrow-agent.nn-new" "$BIN_DIR/northnarrow-watchdog.nn-new" \
        "$BIN_DIR/nn-admin.nn-new" "$BIN_DIR/northnarrow-scan.nn-new" "$EBPF_ARTIFACT"
fi
echo "install.sh: switching binaries and units (rename)"
switched=()
for f in "$BIN_DIR/northnarrow-agent" "$BIN_DIR/northnarrow-watchdog" "$BIN_DIR/nn-admin" \
         "$BIN_DIR/northnarrow-scan" "$UNIT_DIR/northnarrow-agent.service" "$UNIT_DIR/northnarrow-watchdog.service" \
         "$UNIT_DIR/northnarrow-watchdog-failed.service" "$UNIT_DIR/northnarrow.slice"; do
    switched+=("$f")
done
# Lot M19 (the review of #678, P2-3): each staged file on disk before its
# rename, the directories after them.
fsync_paths "${switched[@]/%/.nn-new}"
for f in "${switched[@]}"; do
    mv -fT "$f.nn-new" "$f"
done
fsync_paths "$BIN_DIR" "$UNIT_DIR"
fi

# The agent's unprivileged accounts — system users, each with its own group,
# no home, no shell, never root:
# - Lab PR 223 (EXPERIMENTAL exec quarantine): `northnarrow-scan`, the
#   account the agent drops its scanner to. It costs nothing while the guard
#   is off; without it the guard refuses to start (a signed degradation).
# - R14a (plan §3.1, §3.5): `northnarrow-worker`, the account of the
#   agent's workers (its parse worker: the parsers of hostile bytes, in a
#   seccomp and Landlock sandbox; docs/operator/WORKERS.md). Without it no
#   worker starts: a signed degradation, and the agent does without what the
#   worker gives — it never parses those bytes itself.
# Both are created before the units start, in a full install and in the
# packages' configure step alike; uninstall.sh removes them.
# >>> system_users
ensure_system_user() {   # <name> <comment> <what is without it>
    local name=$1 comment=$2 without=$3
    if getent passwd "$name" >/dev/null; then
        return 0
    fi
    local nologin=/usr/sbin/nologin
    [[ -x $nologin ]] || nologin=/sbin/nologin
    if ! command -v useradd >/dev/null 2>&1; then
        echo "install.sh: WARNING: useradd not found — no $name account; $without" >&2
        return 0
    fi
    if useradd --system --user-group --no-create-home --home-dir /nonexistent \
        --shell "$nologin" --comment "$comment" "$name"; then
        echo "install.sh: created the system account $name ($comment)"
    else
        echo "install.sh: WARNING: could not create $name — $without" >&2
    fi
}
# <<< system_users
ensure_system_user "$SCAN_USER" "NorthNarrow exec quarantine scanner" \
    "the exec quarantine cannot start its scanner"
ensure_system_user "$WORKER_USER" "NorthNarrow agent workers" \
    "the agent cannot start its workers (a signed degradation: their enrichment is off)"
ensure_system_user "$EXPORT_USER" "NorthNarrow export worker" \
    "the agent cannot start its export worker (a signed degradation when an export is configured)"

# Lot 276: the export's JSONL files (docs/operator/EXPORT.md) — the one
# directory the export worker's Landlock rule lets it write, its own
# account's: only that account writes it (the parse worker's cannot, review
# of #499 D1); 0755 so that the core's export thread, which holds no
# capability, sees each file's name and size (its bound on the directory,
# D5) — the files themselves are 0600 (a log shipper reads them as root).
# Created whether or not an export is configured: off without a signed
# export.local, and empty. The agent's unit makes it writable
# (`ReadWritePaths=-/var/log/northnarrow/export`). Never through a link
# planted where it goes.
EXPORT_DIR=${EXPORT_DIR:-/var/log/northnarrow/export}
for d in "$(dirname "$EXPORT_DIR")" "$EXPORT_DIR"; do
    if [[ -L $d ]]; then
        echo "install.sh: $d is a symbolic link: refused (remove it, then install again)" >&2
        exit 1
    fi
done
install -d -m 0755 -o root -g root "$(dirname "$EXPORT_DIR")"
# (no account: no directory — an export's file sink then says why, signed)
if getent passwd "$EXPORT_USER" >/dev/null; then
    install -d -m 0755 -o "$EXPORT_USER" -g "$EXPORT_USER" "$EXPORT_DIR"
    chown "$EXPORT_USER:$EXPORT_USER" "$EXPORT_DIR"
    chmod 0755 "$EXPORT_DIR"
fi

# Debian-family kernels carry a distro patch that makes
# kernel.perf_event_paranoid=3 (their default) require CAP_SYS_ADMIN for
# perf_event_open — CAP_PERFMON, which is all upstream (and Ubuntu's own
# patch) ask for, is refused with EACCES. Every tracepoint and kprobe
# attach goes through perf_event_open, so under the bounded unit the agent
# cannot start there. Widen the bounding set ONLY on those hosts, via a
# drop-in that the operator can see and remove (e.g. after setting
# kernel.perf_event_paranoid=2 system-wide, which also restores the
# narrower set). See docs/operator/KERNEL_COMPATIBILITY.md.
DROPIN_DIR="$DROPIN_ROOT/northnarrow-agent.service.d"
if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    os_id=${ID:-}; os_like=${ID_LIKE:-}
else
    os_id=""; os_like=""
fi
if [[ "$os_id" == debian || ( "$os_like" == *debian* && "$os_id" != ubuntu && "$os_like" != *ubuntu* ) ]]; then
    echo "install.sh: Debian-family kernel ($os_id) — adding CAP_SYS_ADMIN drop-in for perf_event_paranoid=3 semantics"
    install -d -m 0755 -o root -g root "$DROPIN_DIR"
    # External audit DEP-002: the agent compares the drop-in with this
    # file (self-integrity) and protects it: install it, do not edit it.
    install -m 0644 -o root -g root "$REPO_ROOT/deploy/systemd/10-debian-perf-paranoid.conf" \
        "$DROPIN_DIR/10-debian-perf-paranoid.conf"
elif [[ -e "$DROPIN_DIR/10-debian-perf-paranoid.conf" ]]; then
    echo "install.sh: removing stale Debian perf drop-in (not a Debian-family host)"
    rm -f "$DROPIN_DIR/10-debian-perf-paranoid.conf"
fi
# Lab PR 222: the copy-on-first-write guard (EXPERIMENTAL) answers fanotify
# permission events, which need CAP_SYS_ADMIN; its restore sets a recreated
# file's owner and time (CAP_CHOWN, CAP_FOWNER). Only with --cow-guard; an
# upgrade keeps (and refreshes) a drop-in already there. Self-integrity
# compares it with this file, as the Debian one.
if [[ "$COW_GUARD" == 1 || ( "$COW_GUARD" == keep && -e "$DROPIN_DIR/20-cow-guard.conf" ) ]]; then
    echo "install.sh: copy-on-first-write drop-in (CAP_SYS_ADMIN CAP_CHOWN CAP_FOWNER)"
    install -d -m 0755 -o root -g root "$DROPIN_DIR"
    install -m 0644 -o root -g root "$REPO_ROOT/deploy/systemd/20-cow-guard.conf" \
        "$DROPIN_DIR/20-cow-guard.conf"
elif [[ "$COW_GUARD" == 0 && -e "$DROPIN_DIR/20-cow-guard.conf" ]]; then
    echo "install.sh: removing the copy-on-first-write drop-in"
    rm -f "$DROPIN_DIR/20-cow-guard.conf"
fi
# Journal-namespace config goes in /etc/systemd/ (read by the
# systemd-journald@northnarrow instance), NOT the unit dir. NN-managed
# (always refreshed); operators override via
# /etc/systemd/journald@northnarrow.conf.d/.
install -m 644 -o root -g root "$JOURNALD_NS_CONF_SRC" "$JOURNALD_NS_CONF"

# Tappa 9 C7: ensure /etc/northnarrow/ exists.
echo "install.sh: ensuring $ETC_DIR (mode 0755, root:root)"
install -d -m 0755 -o root -g root "$ETC_DIR"

# External audit EVD-019 (NN-AUD-281): the audit log and the head anchor were
# 0644 in this world-readable directory, and any local user read key
# fingerprints, the callers' pid/uid/comm, drift details and which sensor was
# blind. The agent creates them 0640 now (root and the file's group); an
# existing copy is closed here — the units are stopped and the pins dropped,
# nothing denies the chmod — and given --audit-group's group. A missing file
# is created empty, as the agent would, so a fresh install gets the group
# too; a link is left alone (the agent writes neither through one).
for evidence in audit.log chain_heads.json; do
    ev_path="$ETC_DIR/$evidence"
    if [[ -L "$ev_path" ]]; then
        echo "install.sh: WARNING: $ev_path is a symbolic link — left alone (external audit EVD-019)" >&2
        continue
    fi
    if [[ ! -e "$ev_path" ]]; then
        install -m 0640 -o root -g "${AUDIT_GROUP:-root}" /dev/null "$ev_path"
    elif [[ -f "$ev_path" ]]; then
        if [[ -n "$AUDIT_GROUP" ]]; then
            chown "root:$AUDIT_GROUP" "$ev_path"
        else
            chown root "$ev_path"
        fi
        chmod 0640 "$ev_path"
    fi
    echo "install.sh: $ev_path closed to other users ($(stat -c '%a %U:%G' "$ev_path"))"
done

# The shipped default lists (`.v1`): the FIM watched paths (Tappa 9 C7), the
# NetFlow IP/CIDR and JA3 blocklists (Tappa 10 N8), the process and NetFlow
# comm allowlists (Tappa 10.5 D1). External audit LLMR-015 (NN-AUD-327, lab
# PR 168): they are the product's defaults, not operator configuration — an
# operator tunes a list through its signed `.local` overlay (`nn-admin config
# overlay set <list>`; the overlays are never shipped nor touched here). An
# existing copy used to be left alone, on --upgrade too, so a host kept the
# lists of its first install (NET-011, lab PR 78, took 100.64.0.0/10 and
# 198.18.0.0/15 out of the blocklist of a KillProcessTree rule: a host
# installed before kept killing on them) and a hand edit stayed in force.
# The agent now applies the list it was built with whenever the file is not
# that list (an edit: an ERROR and a signed `default_list_modified` at every
# boot). Here: a missing, current or earlier-shipped copy is (re)installed;
# any other content is kept as `<list>.v1.operator`, the shipped list
# installed, and the difference printed with the command that moves it into
# the overlay.
# SHA-256 of the copies earlier releases shipped: the agent's
# EARLIER_*_SHA256 tables next to each built-in copy (a unit test keeps the
# two equal, config::overlay::tests::install_sh_knows_the_same_shipped_lists).
declare -A SHIPPED_V1_EARLIER=(
    [fim-paths.v1]="6baec5b5f0dfc92bdf91a0426b8d3693bd4b4a7b25df79e6ff9aa2298b906659 99e3364b81cf77ccd51cda88e80bc71a45b13e7b75c7ff480b195e157ab3011a 3fc62222695e595a26069123393850cfe917c614d863947248240a3b41810c9b 44a5f17e037148eb31a8798d7c0918e31d4657ba2ca7003b696a775741326508"
    [netflow-blocklist.v1]="b50d821782e5ab9d8ab3e27aa7c3dfb3ea0aec87001c16b2eea758d94e8a7866"
    [netflow-ja3-blocklist.v1]="0340417224f37515e1c2a1ed24bc3f530c4bdb910f6bf65dee9793152efc6a24 3549750f6c1530fc139f9853d173bccb72612b58086392517fa9fe1f3a815870"
    [process-comm-allowlist.v1]="4a3a973fff7875d6050b458778031c1e69f2ed0181bbde9da52854a1f16fe730 e99ae04a743682c471899cc997e7d5da6c055c043706d398e55aa976f0669b94"
    [netflow-comm-allowlist.v1]="4fca39d4d5a35da6fb5409bf25f76ce9020f444f4ac553b3c3ecda3ad9277f10"
    [security-tools.v1]="38cef57a92f6b394be9307c0f16e8799d553d0cff7bb6d7fd3db0b3906736335"
    [daemon-data.v1]="b2ce219ecbf149981fbef7e23a04de42e8a06a43a474173da7c9a4b7f9804292"
)
install_shipped_v1() {
    local name=$1 src=$2 what=$3 dst="$ETC_DIR/$1" on_disk keep
    if [[ -L "$dst" || ( -e "$dst" && ! -f "$dst" ) ]]; then
        # the agent reads no list through a link, nor from a FIFO
        echo "install.sh: WARNING: $dst is not a regular file — replaced with the shipped $what" >&2
        rm -f "$dst"
    fi
    if [[ ! -e "$dst" ]]; then
        echo "install.sh: copying the shipped $what to $dst"
        install -m 0644 -o root -g root "$src" "$dst"
        return 0
    fi
    if cmp -s "$src" "$dst"; then
        echo "install.sh: $dst is the shipped $what — current"
        return 0
    fi
    on_disk=$(sha256sum "$dst" | cut -d' ' -f1)
    if [[ " ${SHIPPED_V1_EARLIER[$name]:-} " == *" $on_disk "* ]]; then
        echo "install.sh: replacing $dst — the $what an earlier release shipped"
        install -m 0644 -o root -g root "$src" "$dst"
        return 0
    fi
    keep="$dst.operator"
    if [[ -e "$keep" ]] && ! cmp -s "$dst" "$keep"; then
        keep="$dst.operator.$(date -u +%Y%m%dT%H%M%SZ)"
    fi
    cp -p "$dst" "$keep"
    install -m 0644 -o root -g root "$src" "$dst"
    echo "install.sh: WARNING: $dst was no list NorthNarrow shipped (edited by hand?): kept as $keep," >&2
    echo "install.sh:   the shipped $what installed — the agent applies only the shipped list. Move what you" >&2
    # lot 283c: the daemons' directories are added in the mass-write overlay
    local overlay=${name%.v1}
    [[ $name == daemon-data.v1 ]] && overlay=mass-write-carveout
    echo "install.sh:   need into the signed overlay (+entry adds, -entry disables a shipped entry):" >&2
    echo "install.sh:     nn-admin config overlay set $overlay --file <overlay> --key <config-manage key>" >&2
    if command -v diff >/dev/null 2>&1; then
        echo "install.sh:   shipped -> yours (+ yours only, - shipped entries you removed; first 40 lines):" >&2
        diff -u "$src" "$keep" | sed -n '3,42{s/^/install.sh:     /;p}' >&2 || true
    fi
}
install_shipped_v1 fim-paths.v1 "$FIM_PATHS_V1_SRC" "FIM watched-paths list"
install_shipped_v1 netflow-blocklist.v1 "$NETFLOW_BLOCKLIST_V1_SRC" "NetFlow IP/CIDR blocklist"
install_shipped_v1 netflow-ja3-blocklist.v1 "$NETFLOW_JA3_BLOCKLIST_V1_SRC" "NetFlow JA3 blocklist"
install_shipped_v1 process-comm-allowlist.v1 "$PROCESS_COMM_ALLOWLIST_V1_SRC" "process comm allowlist"
install_shipped_v1 netflow-comm-allowlist.v1 "$NETFLOW_COMM_ALLOWLIST_V1_SRC" "NetFlow comm allowlist"
install_shipped_v1 security-tools.v1 "$SECURITY_TOOLS_V1_SRC" "list of security tools"
install_shipped_v1 daemon-data.v1 "$DAEMON_DATA_V1_SRC" "list of the daemons' data directories"

# COMBAT rulesets (iptables-restore bodies for the NORTHNARROW_COMBAT
# chain, v4 + v6). Load-bearing beyond isolation: without a loadable
# v4 ruleset the agent builds no NetworkIsolator, and the admin socket
# (status / unlock / detections) is NOT started at all — the watchdog's
# STATUS ping then fails every 30 s and its stuck-recovery restarts a
# healthy agent forever (seen on the lab guest, 2026-10-08). Ship the
# defaults from configs/ like every other v1 file; an operator copy is
# never overwritten.
for rules in combat-rules.v4 combat-rules.v6; do
    if [[ -f "$ETC_DIR/$rules" ]]; then
        echo "install.sh: $ETC_DIR/$rules already present — leaving operator copy untouched"
    else
        require_file "$REPO_ROOT/configs/$rules" "expected at $REPO_ROOT/configs/$rules (COMBAT ruleset)"
        echo "install.sh: copying default COMBAT ruleset to $ETC_DIR/$rules"
        install -m 0644 -o root -g root "$REPO_ROOT/configs/$rules" "$ETC_DIR/$rules"
    fi
done

# Beta Step 3: refresh the opt-in overlay TEMPLATE (container-runtime
# exemptions, off by default). This is a `.example`, never the live
# `.local`, so it is safe to overwrite on every install — it documents
# the current set of recommended container-runtime comms. Container
# hosts activate it through the agent (a new file in $ETC_DIR is refused
# outside a trusted-installer window, external audit EBPF-015):
#   nn-admin config overlay set process-comm-allowlist \
#      --file $ETC_DIR/process-comm-allowlist.local.example --key <key>
# See docs/operator/CONTAINER_HOST_DEPLOY.md for the security tradeoff.
if [[ -f "$PROCESS_COMM_ALLOWLIST_EXAMPLE_SRC" ]]; then
    echo "install.sh: refreshing overlay template $ETC_DIR/process-comm-allowlist.local.example"
    install -m 0644 -o root -g root "$PROCESS_COMM_ALLOWLIST_EXAMPLE_SRC" "$ETC_DIR/process-comm-allowlist.local.example"
fi

# Beta Step 4b: COMBAT management carve-out CIDR list. Empty default =
# full isolation (no regression). Operator-editable (NOT in the FIM
# deny-zone) so an emergency CIDR can be added from a local console
# mid-COMBAT. Left untouched if the operator already has one.
if [[ -f "$ETC_DIR/combat-allow.cidrs" ]]; then
    echo "install.sh: $ETC_DIR/combat-allow.cidrs already present — leaving operator copy untouched"
else
    echo "install.sh: seeding empty COMBAT carve-out list at $ETC_DIR/combat-allow.cidrs"
    install -m 0644 -o root -g root "$COMBAT_ALLOW_CIDRS_SRC" "$ETC_DIR/combat-allow.cidrs"
fi

# Beta Step 4c (issue #124): bootstrap an admin keypair on a FRESH
# install so COMBAT is recoverable. Generate one ONLY when admin.pub is
# absent (never overwrite operator-managed keys). The private half is
# written to $ADMIN_KEY_OUT (external audit DEP-001: not under
# /etc/northnarrow) and MUST be moved offline — see the warning; the agent
# and `nn-admin host-check` report it while it stays on the host.
# Lot M19: an install never ends with no admin.pub. A key file already at
# $ADMIN_KEY_OUT (an earlier install's, kept by a package removal, which
# leaves /root alone, or put back by hand) used to leave this one with none — only a
# WARNING, and the agent ran with no admin socket: no unlock, no upgrade,
# no removal (a silent operator lockout, found in the lab). That file is
# left untouched and NOT trusted (no one can tell who wrote it); the new
# key goes to the first free `<path>.<n>`. If no admin.pub can be made,
# the install stops before any unit starts.
# >>> admin_pub_bootstrap
# The first name free of `$1`, `$1.1`, `$1.2`, … (`nn-admin init` never
# overwrites a key).
admin_key_free_name() {
    local base=$1 path=$1 n=1
    while [[ -e $path || -L $path ]]; do
        path=$base.$n
        n=$((n + 1))
    done
    printf '%s\n' "$path"
}
bootstrap_admin_pub() {
    local made=0
    if [[ -f "$ETC_DIR/admin.pub" ]]; then
        echo "install.sh: $ETC_DIR/admin.pub already present — leaving admin keys untouched"
    else
        if [[ -e "$ADMIN_KEY_OUT" || -L "$ADMIN_KEY_OUT" ]]; then
            local stale=$ADMIN_KEY_OUT
            ADMIN_KEY_OUT=$(admin_key_free_name "$ADMIN_KEY_OUT")
            echo "install.sh: WARNING — $stale already exists and there is no admin.pub (an earlier install's key?)." >&2
            echo "install.sh:   It is left untouched and NOT trusted; the new admin key goes to $ADMIN_KEY_OUT." >&2
            echo "install.sh:   Remove $stale if it is no longer needed." >&2
        fi
        echo "install.sh: no admin.pub found — bootstrapping an Ed25519 admin keypair (nn-admin init)"
        mkdir -p "$(dirname "$ADMIN_KEY_OUT")"
        if (umask 077 && "$BIN_DIR/nn-admin" init --priv-out "$ADMIN_KEY_OUT" --pub-append "$ETC_DIR/admin.pub"); then
            made=1
            chmod 0600 "$ADMIN_KEY_OUT" 2>/dev/null || true
            # Explicit role list: the defaults (unlock, audit-read) plus
            # trusted-installer, which `install.sh --upgrade --grant-key` and
            # `uninstall.sh --grant-key` need to purge the protected pin root.
            # Lot 341: and telemetry-read, the read of the records
            # (`nn-admin detections`) the summary below points a tester to.
            # the review of #678 (P3-1): set -e is off in a function called
            # under `||` — every step says its failure
            if ! sed -i '$ s/[[:space:]]*$/ unlock,audit-read,telemetry-read,trusted-installer,config-manage/' "$ETC_DIR/admin.pub" \
                || ! tail -n 1 "$ETC_DIR/admin.pub" \
                    | grep -Eq '^[0-9a-fA-F]{64} unlock,audit-read,telemetry-read,trusted-installer,config-manage$'; then
                echo "install.sh: ERROR — the new key's line in $ETC_DIR/admin.pub is not a key with its roles." >&2
            fi
            echo ""
            echo "  ##########################################################################"
            echo "  #  SECURITY — an admin PRIVATE key was just written to this host:         #"
            echo "  #      $ADMIN_KEY_OUT  (mode 0600)"
            echo "  #                                                                        #"
            echo "  #  This key RELEASES COMBAT isolation. Anyone holding it — or with root   #"
            echo "  #  on THIS host — can unlock the host. MOVE IT OFF THIS HOST NOW and      #"
            echo "  #  store it offline, e.g.:                                                #"
            echo "  #      mv $ADMIN_KEY_OUT  <secure-offline-location>"
            echo "  #  Keep ONLY the public half ($ETC_DIR/admin.pub) on the host.            #"
            echo "  #  Roles: unlock, audit-read, telemetry-read (nn-admin detections),      #"
            echo "  #  trusted-installer (what --upgrade and uninstall.sh --grant-key use to  #"
            echo "  #  purge the protected pin root) and config-manage (signs *.local        #"
            echo "  #  overlays, the profile's too). canary-manage / fim-manage /            #"
            echo "  #  force-posture need a role list on its admin.pub line.                  #"
            echo "  #  Until it is gone the agent records it (integrity_drift, signed) and    #"
            echo "  #  nn-admin host-check reports WARN admin_key.                            #"
            echo "  #  Recovery procedure: docs/operator/COMBAT_RECOVERY.md (section 1.1)    #"
            echo "  ##########################################################################"
            echo ""
        else
            echo "install.sh: ERROR — nn-admin init failed; admin.pub was NOT created." >&2
        fi
    fi
    # the review of #678 (P3-1): a key the agent parses (64 hex characters,
    # an optional role list), not just a non-empty file — a torn line or a
    # file of comments opens no socket either
    if [[ ! -s "$ETC_DIR/admin.pub" ]] \
        || ! grep -Eq '^[[:space:]]*[0-9a-fA-F]{64}([[:space:]]+[a-z,-]+)?[[:space:]]*$' "$ETC_DIR/admin.pub" \
        || { [[ $made == 1 ]] && ! tail -n 1 "$ETC_DIR/admin.pub" \
                | grep -Eq '^[0-9a-fA-F]{64} unlock,audit-read,telemetry-read,trusted-installer,config-manage$'; }; then
        # the re-check of #678 (P3): the admin.pub this run made goes — a
        # re-run found it "already present" and went on with a key whose
        # roles were never written (no trusted-installer)
        if [[ $made == 1 ]]; then
            rm -f -- "$ETC_DIR/admin.pub"
        fi
        echo "install.sh: REFUSED — $ETC_DIR/admin.pub is missing, empty or holds no valid key: the agent would run with no admin" >&2
        echo "install.sh:   socket (no unlock, no upgrade, no removal). The install stops here. Create one, then run" >&2
        echo "install.sh:   install.sh again: nn-admin init --priv-out <offline-path> --pub-append $ETC_DIR/admin.pub" >&2
        echo "install.sh:   (docs/operator/COMBAT_RECOVERY.md, \"No admin socket\")." >&2
        return 1
    fi
}
# <<< admin_pub_bootstrap
bootstrap_admin_pub || exit 1

# Tappa 9 C7: ensure /var/lib/northnarrow/ exists at mode 0700
# (matches STATE_DIR_MODE in crates/nn-linux/src/anti_tamper/filesystem.rs)
# and pre-touch the two chained FIM logs so PROTECTED_INODES has
# inodes to register at the agent's very first attach. The agent
# also bootstraps these (bootstrap_fim_log) but doing it here
# closes a brief race window on first boot.
# Upgrade path: the agent applies chattr +i to $STATE_DIR at boot
# (anti_tamper/filesystem.rs, belt-and-suspenders under the LSM deny
# hooks). With the agent stopped the LSM hooks are gone but the
# immutable flag persists, and every `install` below fails with
# "Operation not permitted". Lift it here; the agent re-applies it on
# its next start. (With the agent RUNNING the LSM hooks still deny
# these writes — stop it first, or upgrade through the signed
# trusted-installer window, FS_GRANT.) Lab PR 229: before the
# `install -d` too. GNU install leaves an existing directory's owner and
# mode alone when they already match; uutils (Ubuntu 26.04) sets them
# again, which an immutable directory refuses: the upgrade failed there
# (and rolled back).
if command -v lsattr >/dev/null 2>&1 && lsattr -d "$STATE_DIR" 2>/dev/null | awk '{print $1}' | grep -q i; then
    echo "install.sh: $STATE_DIR is immutable (chattr +i from a previous agent run) — lifting for the install"
    chattr -i "$STATE_DIR"
fi
echo "install.sh: ensuring $STATE_DIR (mode 0700, root:root)"
install -d -m 0700 -o root -g root "$STATE_DIR"
# External audit EVD-019 (NN-AUD-281): earlier releases created the evidence
# logs 0644 (detections, status events, netflow and its listeners, the FIM
# baseline and drift, the canary chains, their archives and manifests). The
# directory's 0700 kept other users out; a copy that keeps the mode (cp -a, a
# backup) did not. The agent creates them 0600 now; close the existing ones.
# Only *.jsonl* at the top and in detections/: the honeypot baits keep 0644.
while IFS= read -r -d '' evidence; do
    echo "install.sh: closing $evidence to other users (mode $(stat -c %a "$evidence"))"
    chmod go-rwx "$evidence"
done < <(find "$STATE_DIR" -maxdepth 2 -xdev -type f -name '*.jsonl*' -perm /077 -print0)
# Wave 4 (lab PR 214): the on-host LLM advisor was removed, and the agent no
# longer reads $STATE_DIR/models (the GGUF model and tokenizer an operator
# installed for it). They are the operator's files, possibly several GB:
# named here, left in place.
if [[ -d "$STATE_DIR/models" ]]; then
    echo "install.sh: $STATE_DIR/models holds the model of the removed LLM advisor; the agent no longer reads it — delete it to free the space (docs/operator/UPGRADE_NOTES_WAVE4.md)"
fi

for fim_log in fim_baseline.jsonl fim_drift.jsonl; do
    if [[ -f "$STATE_DIR/$fim_log" ]]; then
        echo "install.sh: $STATE_DIR/$fim_log already present — leaving chain intact"
    else
        echo "install.sh: bootstrapping $STATE_DIR/$fim_log (zero-byte placeholder)"
        install -m 0600 -o root -g root /dev/null "$STATE_DIR/$fim_log"
    fi
done

# Tappa 9.5.1: anti-tamper control-surface bait files (NN-L-FIM-024).
# 10 inert files across /etc, /var/lib and /run; mode 0644 root:root so a
# tamper is observable. We (re)write them to the canonical content on
# every install — they are NN-managed, not operator configuration. The
# tmpfs /run/northnarrow pair vanishes on reboot; the agent's boot
# HoneypotIntegrityCheck recreates it (and any deleted persistent bait)
# from the same embedded templates.
# >>> install_bait (run by xtask/tests/install_scripts.rs)
# Write control-surface file DST from template SRC. External audit FIMR-016
# (NN-AUD-290): the template's `last_modified=` line is set to the time of
# the write, UTC to the second, and the file's mtime to that same second —
# every template carried one frozen date, which a file written later
# contradicted. The agent's boot sweep writes a missing one the same way
# (fim::honeypot::render_bait).
# BUG-020 tactical (idempotent skip-if-identical). These baits are
# PROTECTED_INODES. Once the agent has pinned the anti-tamper LSM hooks,
# `install` (which REPLACES the file) is denied EPERM outside a
# trusted-installer window — and under `set -e` that aborts the whole
# reinstall before daemon-reload. A file that already holds its template,
# the date line aside, is left as it is (date and mtime kept); a missing or
# divergent one is (re)written.
install_bait() {
    local src=$1 dst=$2 epoch stamp tmp
    if [[ -f "$dst" ]] && cmp -s <(grep -v '^last_modified=' "$src") \
        <(grep -v '^last_modified=' "$dst"); then
        echo "install.sh: control-surface file $dst already matches — skip (BUG-020)"
        return 0
    fi
    echo "install.sh: writing control-surface file $dst"
    epoch=$(date -u +%s)
    stamp=$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ)
    tmp=$(mktemp)
    if ! sed "s/^last_modified=.*/last_modified=$stamp/" "$src" >"$tmp" \
        || ! install -m 0644 -o root -g root "$tmp" "$dst" \
        || ! touch -m -d "@$epoch" "$dst"; then
        rm -f "$tmp"
        echo "install.sh: could not write control-surface file $dst" >&2
        return 1
    fi
    rm -f "$tmp"
}
# <<< install_bait
# Lab PR 216 (static review C-43 / G-06): 0700, the units'
# RuntimeDirectoryMode= — it was 0755 until the agent's next start.
echo "install.sh: ensuring $RUN_DIR (mode 0700, root:root)"
install -d -m 0700 -o root -g root "$RUN_DIR"
declare -A HONEYPOT_BAIT_DIRS=(
    [agent.dev.lock]="$ETC_DIR"
    [kill_switch.conf]="$ETC_DIR"
    [maintenance.mode]="$ETC_DIR"
    [debug_disable.flag]="$ETC_DIR"
    [agent.legacy.conf]="$ETC_DIR"
    [shutdown.signal]="$STATE_DIR"
    [disable.token]="$STATE_DIR"
    [override.config]="$STATE_DIR"
    [pause.flag]="$RUN_DIR"
    [unload.signal]="$RUN_DIR"
)
for bait in "${!HONEYPOT_BAIT_DIRS[@]}"; do
    # The deny hook is pinned, so a rewrite is refused even with the agent
    # stopped (its only write-exemptions are the live agent PID and the
    # trusted-installer window): see install_bait for what is skipped.
    install_bait "$HONEYPOT_BAITS_SRC_DIR/$bait" "${HONEYPOT_BAIT_DIRS[$bait]}/$bait"
done

# Tappa 9.5 K7: pre-touch the two canary chain files for the same
# reason as the FIM logs — STATE_PROTECTED_FILES needs an inode to
# register against before LSM hooks come up. Existing chains are
# preserved (we MUST NOT silently erase a prior canary registry or
# access log on upgrade).
for canary_log in canaries.jsonl canary_access.jsonl; do
    if [[ -f "$STATE_DIR/$canary_log" ]]; then
        echo "install.sh: $STATE_DIR/$canary_log already present — leaving chain intact"
    else
        echo "install.sh: bootstrapping $STATE_DIR/$canary_log (zero-byte placeholder)"
        install -m 0600 -o root -g root /dev/null "$STATE_DIR/$canary_log"
    fi
done

# Tappa 10 N8: pre-touch the NetFlow chain log for the same reason
# as the FIM + canary logs — STATE_PROTECTED_FILES (now five
# entries) needs an inode to register against before LSM hooks
# come up. The agent's bootstrap_netflow_log helper also handles
# this at boot, but doing it here closes the brief race window on
# first start (same lock-in as fim_baseline.jsonl).
if [[ -f "$STATE_DIR/netflow.jsonl" ]]; then
    echo "install.sh: $STATE_DIR/netflow.jsonl already present — leaving chain intact"
else
    echo "install.sh: bootstrapping $STATE_DIR/netflow.jsonl (zero-byte placeholder)"
    install -m 0600 -o root -g root /dev/null "$STATE_DIR/netflow.jsonl"
fi

# Tappa 9.5 K7: install the 5 canary content templates into
# /etc/northnarrow/canary-templates/. Templates are read by the
# K4 renderer at `nn-admin canary deploy` time; PROTECTED_INODES
# covers each individual .tmpl per ETC_PROTECTED_TEMPLATES.
# An operator-customised template is left untouched. External audit
# DEC-007: the templates of earlier releases named the product ("NorthNarrow
# XDR ... DO NOT USE", northnarrow.io) in what lands in the decoy, and an
# upgrade kept them; a copy byte-identical to one of those (its SHA-256
# below, as SUPERSEDED_TEMPLATE_SHA256 in
# crates/nn-core/src/canary/templates.rs) is replaced, an edited one is
# kept and reported if it still names the product. The directory and the
# templates are closed to other users (0750 / 0640): they describe the
# decoys.
declare -A CANARY_TEMPLATE_SUPERSEDED=(
    [aws.tmpl]="cd728e77335951708ad263d4e2d52f808cd9522d1a63546f6621a8e33b15af79"
    [azure.tmpl]="1f2676fce70db95d9f2aeaf2a2c2628dd7211cf75d8464329acb208b9350ae04"
    [docker.tmpl]="c203d592a626a1ce6fa2ff74ac0935c454eda83060ba67242aa19906a662078d"
    [gcp.tmpl]="61f3817c87f6ca8892072a60f459b577ebcb98903b50aec9cdff6ec2c9e8c63a"
    [generic.tmpl]="b888d4187b100e984aac3c6f701d9ba649e67d76e55774a768d80ef4ee7be88a"
)
echo "install.sh: ensuring $ETC_DIR/canary-templates (mode 0750, root:root)"
install -d -m 0750 -o root -g root "$ETC_DIR/canary-templates"
chmod 0750 "$ETC_DIR/canary-templates"

for tmpl in aws.tmpl azure.tmpl docker.tmpl gcp.tmpl generic.tmpl; do
    src="$CANARY_TEMPLATES_SRC_DIR/$tmpl"
    dst="$ETC_DIR/canary-templates/$tmpl"
    if [[ -f "$dst" && ! -L "$dst" ]]; then
        on_disk=$(sha256sum "$dst" | cut -d' ' -f1)
        if cmp -s "$src" "$dst"; then
            echo "install.sh: $dst already current"
        elif [[ " ${CANARY_TEMPLATE_SUPERSEDED[$tmpl]} " == *" $on_disk "* ]]; then
            echo "install.sh: replacing $dst — the template an earlier release shipped (it named the product)"
            install -m 0640 -o root -g root "$src" "$dst"
        else
            echo "install.sh: $dst differs from the shipped template — leaving the operator copy untouched"
            if grep -qiE 'northnarrow|do not use|canary' "$dst"; then
                echo "install.sh: WARNING: $dst names the product or says what the file is; every decoy rendered from it does too (external audit DEC-007)" >&2
            fi
        fi
        chown root:root "$dst"
        chmod 0640 "$dst"
    else
        echo "install.sh: copying canary template $tmpl"
        install -m 0640 -o root -g root "$src" "$dst"
    fi
done

# Tappa 9 §13 Q5 TOFU baseline marker: a missing fim_baseline.jsonl
# (or one that contains only a stray comment / no chain entries) is
# the agent's signal at boot to run a first-boot baseline pass
# (RecomputeReason::FirstBootTofu). install.sh does NOT trigger the
# baseline itself — it can only bootstrap the empty file; the
# agent's main.rs decides whether to run TOFU based on the file's
# emptiness at attach time. Documented in:
#   docs/operator/TAPPA9_FIM_TRUST_MODEL.md

# >>> record_made_dirs (run by xtask/tests/install_scripts.rs)
# Lot 351 (the review of #559, F5): the agent's unit makes
# /etc/systemd/system.control (the parent of the units' `set-property`
# drop-in directories) at its first start where the host has none, and
# uninstall.sh removed it whenever it was empty — one the host had before
# too. The first install records, before any start, the directories outside
# NorthNarrow's own its units are about to make (`$ETC_DIR/made-dirs`, one
# path per line; none: the host had them); uninstall.sh removes one, empty,
# only when it is listed. An upgrade, and an install over kept
# configuration, keep the first install's record (an install older than lot
# 351 has none: uninstall.sh removes the directory when empty, as before).
record_made_dirs() {   # <record> <dir>...
    local list=$1 d
    shift
    [[ -e "$list" ]] && return 0
    (( UPGRADE )) && return 0
    : > "$list.nn-new"
    for d in "$@"; do
        [[ -e "$d" ]] || printf '%s\n' "$d" >> "$list.nn-new"
    done
    chmod 0644 "$list.nn-new"
    mv -fT "$list.nn-new" "$list"
}
# <<< record_made_dirs
record_made_dirs "$ETC_DIR/made-dirs" /etc/systemd/system.control
# Lot 2.8i (the review of #689): the watchdog unit's boot-time step, empty
# (the "rollback_step" block): its ExecStartPre runs it at every start.
if ! rollback_step_empty; then
    echo "install.sh: $(rollback_step) could not be written (the watchdog unit's boot-time step)" >&2
    exit 1
fi

echo "install.sh: reloading systemd unit catalogue"
write_install_manifest
systemctl daemon-reload
# Pick up journald@northnarrow.conf on REINSTALL (on a first install the
# namespace journald socket-activates fresh on the agent's first start, so
# this is a no-op then). Best-effort — the instance may not be running yet.
systemctl restart systemd-journald@northnarrow.service 2>/dev/null || true

# Tappa 10.8 — the agent loads a *.local overlay only with a valid
# signature (<overlay>.sig, key with the config-manage role). On an upgrade
# from a release that read overlays unsigned, adopt the ones present now
# with the operator's key, while nothing protects /etc/northnarrow; an
# overlay that cannot be signed is listed, and the agent will boot on the
# shipped defaults for that list until it is signed.
if (( UPGRADE )) && [[ -s "$ETC_DIR/agent_id" ]]; then
    ovl_status() {
        "$BIN_DIR/nn-admin" config overlay status --dir "$ETC_DIR" --admin-pub "$ETC_DIR/admin.pub" \
            --agent-id-file "$ETC_DIR/agent_id" --audit-log "$ETC_DIR/audit.log" 2>/dev/null
    }
    # status exits 1 when an overlay is not loadable: not an install failure
    unsigned=$( { ovl_status || true; } | awk '/NOT LOADED/ {printf "%s ", $1}')
    # the file of an overlay kind: `<kind>.local`, except the COMBAT files
    # (external audit ATP-001 / DEP-003), which keep their own names
    ovl_file() {
        case "$1" in
            combat-rules-v4) echo "$ETC_DIR/combat-rules.v4" ;;
            combat-rules-v6) echo "$ETC_DIR/combat-rules.v6" ;;
            combat-allow) echo "$ETC_DIR/combat-allow.cidrs" ;;
            *) echo "$ETC_DIR/$1.local" ;;
        esac
    }
    if [[ -n "$unsigned" && -n "$GRANT_KEY" ]]; then
        for kind in $unsigned; do
            "$BIN_DIR/nn-admin" config overlay sign "$kind" --file "$(ovl_file "$kind")" --key "$GRANT_KEY" \
                --agent-id-file "$ETC_DIR/agent_id" >/dev/null 2>&1 || true
        done
    fi
    # what the new agent will actually load (sign does not know admin.pub roles)
    while read -r kind state rest; do
        case "$state" in
            signed) if [[ " $unsigned " == *" $kind "* ]]; then echo "install.sh: adopted overlay $(ovl_file "$kind") — signed with $GRANT_KEY"; fi ;;
            NOT) echo "install.sh: WARNING — overlay $(ovl_file "$kind") will NOT be loaded (shipped defaults for that list):${rest#*start:}" >&2
                 echo "install.sh:   sign it with a key that carries config-manage: nn-admin config overlay sign $kind --file $(ovl_file "$kind") --key <key>" >&2 ;;
        esac
    done < <(ovl_status || true)
fi

durable_sync

if (( UPGRADE )) && (( ${#UNITS_TO_RESTART[@]} )); then
    TXN_PHASE=start
    # lot 2.4b: the new agent first, alone, until it released the old set
    if (( HANDOVER )) && ! handover_start_agent; then
        TXN_REASON=$HANDOVER_FAILURE
        echo "install.sh: $HANDOVER_FAILURE" >&2
        exit 1
    fi
    start_units "${UNITS_TO_RESTART[@]}"
    if [[ $MODE == configure ]] && (( PKG_HANDOVER )); then
        # lot 2.4c: the package transaction's health, checked here whatever
        # the package format: a failure rolls the files back to the previous
        # version (txn_on_exit), protected all along
        TXN_PHASE=health_check
        echo "install.sh: health check of ${UNITS_TO_RESTART[*]} (up to ${HEALTH_TIMEOUT}s)"
        if ! upgrade_health_check "${UNITS_TO_RESTART[@]}"; then
            TXN_REASON=$HEALTH_FAILURE
            echo "install.sh: health check FAILED: $HEALTH_FAILURE" >&2
            exit 1
        fi
        if [[ -n "$HEALTH_NOTE" ]]; then echo "install.sh: WARNING: $HEALTH_NOTE" >&2; fi
        # the previous set is gone (released, or purged): its inodes may go —
        # unless a leftover handover directory could not be removed (the fix
        # round of #674, P2-A: kept until it goes)
        pkg_links_let_go handover
        txn_commit
        pkg_handover_done
        # the rpm's %posttrans checks the restart list's units once more
        if (( DEFER_HEALTH )); then printf '%s\n' "${UNITS_TO_RESTART[@]}" > "$PKG_RESTART_FILE"; else rm -f "$PKG_RESTART_FILE"; fi
        echo ""
        if (( HANDOVER )); then
            echo "install.sh: UPGRADE complete — the package's agent took over the hooks; health check passed ($new_ver)."
        else
            echo "install.sh: UPGRADE complete — the package's agent started after the purge path (the gap said above); health check passed ($new_ver)."
        fi
        # the rpm's %posttrans says it once its check passed
        (( DEFER_HEALTH )) || feedback_line
        exit 0
    fi
    if [[ $MODE == configure ]]; then
        # Lab PR 220: the package hooks report an upgrade that does not pass
        # (pkg_health_or_fail); the rpm checks at the end of its transaction.
        if (( DEFER_HEALTH )); then
            echo "install.sh: units restarted; their health check runs at the end of the transaction (%posttrans)"
            exit 0
        fi
        if ! pkg_health_or_fail "${UNITS_TO_RESTART[@]}"; then
            [[ -z ${PKG_RESUME_TXN:-} ]] || echo "install.sh: the previous version's files stay in $PKG_RESUME_TXN/backup until a configure step passes its health check" >&2
            exit 1
        fi
        pkg_resume_drop
        echo ""
        echo "install.sh: UPGRADE complete — health check passed; the audit chain carries a new agent_boot entry."
        feedback_line
        exit 0
    fi
    # Lab PR 220: the upgrade is complete when the new units prove their
    # health (upgrade_health_check); otherwise the EXIT trap rolls back.
    TXN_PHASE=health_check
    echo "install.sh: health check of ${UNITS_TO_RESTART[*]} (up to ${HEALTH_TIMEOUT}s)"
    if ! upgrade_health_check "${UNITS_TO_RESTART[@]}"; then
        TXN_REASON=$HEALTH_FAILURE
        echo "install.sh: health check FAILED: $HEALTH_FAILURE" >&2
        exit 1
    fi
    # Lot 273d: running is not enough — the next boot must start them too
    # (the preflight checked it before; a unit file or link the switch
    # changed is caught here, and rolled back like any failed check).
    if ! boot_enablement northnarrow-agent northnarrow-watchdog; then
        TXN_REASON="boot enablement: $ENABLE_FAILURE"
        echo "install.sh: health check FAILED: $ENABLE_FAILURE — the next boot would start no agent" >&2
        exit 1
    fi
    echo "install.sh: both units enabled and pulled in by $(systemctl get-default 2>/dev/null || echo 'the default target')"
    if [[ -n "$HEALTH_NOTE" ]]; then echo "install.sh: WARNING: $HEALTH_NOTE" >&2; fi
    for u in "${UNITS_TO_RESTART[@]}"; do
        echo "install.sh: $u is $(systemctl is-active "$u.service" || true)"
    done
    rm -f "$PKG_RESTART_FILE"
    txn_commit
    echo ""
    echo "install.sh: UPGRADE complete — health check passed ($new_ver, $new_build); the audit chain carries a new agent_boot entry."
    feedback_line
    exit 0
fi
txn_commit

# Lot 341 (alpha 2/4): a fresh install starts the agent, then the watchdog,
# and enables both at boot — the operator's `systemctl enable --now` — unless
# --no-enable. The start must pass the upgrade's health check (both units
# active, every deny hook attached, the admin socket answering, the
# watchdog registered); a start that does not is named and the run fails.
# Units stopped with a protected pin root (started above only for the
# window, external audit DEP-020) end as they were; so does a package's
# configure step (its maintainer scripts decide).
STARTED_NOW=0
if [[ $MODE == full ]] && (( ENABLE_AT_BOOT )) && (( ! STARTED_FOR_WINDOW )); then
    echo "install.sh: enabling at boot and starting northnarrow-agent, then northnarrow-watchdog (--no-enable skips this)"
    if ! systemctl enable --now northnarrow-agent.service; then
        echo "install.sh: FAILED: systemctl enable --now northnarrow-agent.service — see: systemctl status northnarrow-agent;" >&2
        echo "install.sh: journalctl --namespace=northnarrow -u northnarrow-agent. Remove with: sudo ./deploy/uninstall.sh --purge" >&2
        exit 1
    fi
    if ! systemctl enable --now northnarrow-watchdog.service; then
        echo "install.sh: FAILED: systemctl enable --now northnarrow-watchdog.service — see: systemctl status northnarrow-watchdog" >&2
        exit 1
    fi
    echo "install.sh: health check of northnarrow-agent northnarrow-watchdog (up to ${HEALTH_TIMEOUT}s)"
    if ! upgrade_health_check northnarrow-agent northnarrow-watchdog; then
        echo "install.sh: the agent did not pass its health check: $HEALTH_FAILURE" >&2
        echo "install.sh: see: systemctl status northnarrow-agent; journalctl --namespace=northnarrow -u northnarrow-agent" >&2
        echo "install.sh: remove it with: sudo ./deploy/uninstall.sh --purge --grant-key $ADMIN_KEY_OUT" >&2
        exit 1
    fi
    if ! boot_enablement northnarrow-agent northnarrow-watchdog; then
        echo "install.sh: WARNING: $ENABLE_FAILURE — the next boot would start no agent" >&2
    fi
    if [[ -n "$HEALTH_NOTE" ]]; then echo "install.sh: WARNING: $HEALTH_NOTE" >&2; fi
    STARTED_NOW=1
fi
BPF_ALLOWED=()
if (( STARTED_NOW )) && { (( ALLOW_BPF_TOOLS )) || (( ${#ALLOW_BPF_LOADERS[@]} )); }; then
    apply_bpf_loader_allow "${GRANT_KEY:-$ADMIN_KEY_OUT}"
fi

echo ""
echo "install.sh: install complete."
feedback_line
install_summary
