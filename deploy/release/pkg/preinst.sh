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
case "${1:-}" in
    install|upgrade|1|2) ;;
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
if [ -x /usr/bin/nn-admin ]; then bindir=/usr/bin
elif [ -x /usr/local/bin/nn-admin ]; then bindir=/usr/local/bin
else exit 0   # nothing installed yet
fi
script=$(mktemp /run/nn-pkg-install.XXXXXX)
cat > "$script" <<'NN_INSTALL_SH'
@INSTALL_SH@
NN_INSTALL_SH
rc=0
BIN_DIR="$bindir" REPO_ROOT=/nonexistent bash "$script" --package-stop || rc=$?
rm -f "$script"
if [ "$rc" -ne 0 ]; then
    echo "northnarrow: could not stop the running agent for the package operation." >&2
    echo "northnarrow: open the trusted-installer window first, e.g.:" >&2
    echo "northnarrow:   NN_GRANT_KEY=/path/to/admin.key <package command>" >&2
    # lot 2.4a: the manual window is window-run's, where the installed
    # nn-admin knows it (not v0.1.1-alpha's)
    case "$("$bindir/nn-admin" --help 2>/dev/null || true)" in
        *"  window-run "*)
            echo "northnarrow:   or: $bindir/nn-admin window-run --key <admin.key> -- <package command>" >&2 ;;
    esac
fi
exit "$rc"
