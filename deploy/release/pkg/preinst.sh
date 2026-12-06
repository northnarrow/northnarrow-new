#!/bin/sh
# NorthNarrow package pre-unpack hook (deb preinst / rpm %pre).
# A running NorthNarrow — an older package or an install.sh install — protects
# its binaries, units and pin root with LSM hooks, so the package manager could
# not replace them. Stop it the way install.sh --upgrade does: trusted-installer
# window, watchdog then agent, drop /sys/fs/bpf/northnarrow, wait for the hooks
# to detach. The window needs a key with the trusted-installer role, given in
# NN_GRANT_KEY, or a window the operator opened around the package command
# (`nn-admin window-run`; a key left on the host is never used on its own:
# external audit DEP-001). Lot 2.4a: with an agent that knows the window per
# process tree, the window is the package manager's process tree
# (`nn-admin installer-window --for-package`); an older agent (v0.1.1-alpha)
# gives its deprecated host-wide window.
# Without it the operation stops here, before any file changes, and the old
# version keeps running.
set -e
# rpm's argument counts the package's instances recorded once this step is
# done: 1 an install, 2 or more an upgrade. Lot 2.4c (lab r8, AlmaLinux 9):
# a transaction cut by a power loss leaves both versions recorded, and the
# operator's reinstall then gives 3 — read as none of ours, this hook ran
# nothing and the running agent's protection refused the unpack.
case "${1:-}" in
    install|upgrade|[1-9]*) ;;
    *) exit 0 ;;
esac
# Lot 2.4a, the lab round on AlmaLinux 9 (rpm 4.16.1, dnf 4.14): rpm gives
# its scriptlets no RPM_* variable, under rpm or dnf, and the window for the
# package manager's process tree is admitted only with our package's
# scriptlet on its line (dpkg names it: DPKG_MAINTSCRIPT_PACKAGE). This
# hook names its own package to the install.sh it runs (rpm's numeric
# argument).
case "${1:-}" in
    [0-9]*) RPM_PACKAGE_NAME=northnarrow; export RPM_PACKAGE_NAME ;;
esac
# >>> restart_stopped (the same text in every package hook; a test keeps them equal)
# A failed package operation started again the units the pre-unpack hook
# stopped (their names in the restart list), agent first. External audit
# DEP-010 (NN-AUD-382): each start was `|| true`, so a unit that did not
# come back left the host without NorthNarrow behind a rollback that
# reported success. Now every listed unit must be active afterwards; one
# that is not is named on stderr (the package manager shows it) and in the
# system log (auth.err), the hook fails — the package manager reports the
# rollback as failed — and the list stays for the next attempt.
restart_stopped() {
    list=/run/northnarrow-pkg-restart
    # test knob: honoured only off root, never on a real host
    [ "$(id -u)" = 0 ] || list=${PKG_RESTART_FILE:-$list}
    [ -s "$list" ] || return 0
    for u in northnarrow-agent northnarrow-watchdog; do
        grep -qx "$u" "$list" || continue
        systemctl start "$u.service" || true
        if [ "$u" = northnarrow-agent ]; then sleep 3; fi
    done
    down=
    for u in northnarrow-agent northnarrow-watchdog; do
        grep -qx "$u" "$list" || continue
        state=$(systemctl is-active "$u.service" 2>/dev/null) || true
        [ "$state" = active ] || down="$down $u.service (${state:-unknown})"
    done
    if [ -n "$down" ]; then
        msg="rollback failed: not running after the restart:$down - this host is without NorthNarrow"
        echo "northnarrow: $msg." >&2
        echo "northnarrow: find the cause (systemctl status <unit>; journalctl --namespace=northnarrow -u <unit>), then start the agent, then the watchdog." >&2
        logger -p auth.err -t northnarrow-pkg -- "$msg" 2>/dev/null || true
        return 1
    fi
    rm -f "$list"
}
# <<< restart_stopped
if [ -x /usr/bin/nn-admin ]; then bindir=/usr/bin
elif [ -x /usr/local/bin/nn-admin ]; then bindir=/usr/local/bin
else exit 0   # nothing installed yet
fi
# Lot 2.4c: an upgrade of the package keeps a running agent that can hand
# its hooks over running through the unpack (--package-prepare: its hooks
# stay enforcing; the configure step hands them over); any other run stops
# it first, as before (an install.sh layout, or an agent without the
# handover: the gap of the purge path).
step=--package-stop
case "${1:-}" in
    upgrade|[2-9]|[1-9][0-9]*) [ "$bindir" = /usr/bin ] && step=--package-prepare ;;
esac
# Lot 2.4d: the digests of the binaries this package brings (mk-packages
# renders them here), recorded beside the install manifest as pending: a
# boot between the unpack and the configure step (a power loss) verifies
# the new binaries against them and starts protected.
pending='@PKG_PENDING@'
case "$pending" in @*) pending= ;; esac
script=$(mktemp /run/nn-pkg-install.XXXXXX)
cat > "$script" <<'NN_INSTALL_SH'
@INSTALL_SH@
NN_INSTALL_SH
rc=0
NN_PKG_PENDING="$pending" BIN_DIR="$bindir" REPO_ROOT=/nonexistent bash -p "$script" "$step" || rc=$?
rm -f "$script"
if [ "$rc" -ne 0 ]; then
    echo "northnarrow: could not stop the running agent for the package operation (the reason above); nothing was replaced." >&2
    # the fix round of #658 (item 5): a failure after the units were
    # stopped starts them again here (rpm runs no abort hook after %pre)
    restart_stopped || true
    if [ -n "${NN_GRANT_KEY:-}" ]; then
        echo "northnarrow: fix what the reason above names, then run the package command again." >&2
    else
        echo "northnarrow: the window needs the operator's trusted-installer key:" >&2
        echo "northnarrow:   NN_GRANT_KEY=/path/to/admin.key <package command>" >&2
    fi
    # lot 2.4a: the manual window is window-run's, where the installed
    # nn-admin knows it (not v0.1.1-alpha's)
    if "$bindir/nn-admin" window-run --help >/dev/null 2>&1; then
        echo "northnarrow:   or: $bindir/nn-admin window-run --key <admin.key> -- <package command>" >&2
    fi
fi
exit "$rc"
