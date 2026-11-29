#!/bin/sh
# NorthNarrow package pre-removal hook (deb prerm / rpm %preun). On removal,
# stop the agent and drop its pins with the trusted-installer window (same key
# rules as the pre-unpack hook); on upgrade the new package's pre-unpack hook
# does it. Without the key the removal stops here and the agent keeps running.
set -e
case "${1:-}" in
    remove|deconfigure|0) ;;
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
rc=0
BIN_DIR=/usr/bin UNIT_DIR=/usr/lib/systemd/system REPO_ROOT=/usr/share/northnarrow \
    bash /usr/share/northnarrow/deploy/install.sh --package-stop || rc=$?
if [ "$rc" -ne 0 ]; then
    echo "northnarrow: could not stop the running agent; the package stays installed." >&2
    echo "northnarrow:   NN_GRANT_KEY=/path/to/admin.key <package command>" >&2
    exit "$rc"
fi
rm -f /run/northnarrow-pkg-restart
# Lot 2.4a: the disable below is PID 1's removal of the units' enablement
# links, which the agent's hooks refuse while its pins are in place (a window
# per process tree lifts nothing for PID 1): --package-stop dropped them, or
# the removal stops here with the units enabled.
if [ -d "${BPFFS_ROOT:-/sys/fs/bpf/northnarrow}" ]; then
    echo "northnarrow: the agent's pins (${BPFFS_ROOT:-/sys/fs/bpf/northnarrow}) are still in place after its stop; the package stays installed." >&2
    exit 1
fi
systemctl disable northnarrow-watchdog.service northnarrow-agent.service >/dev/null 2>&1 || true
exit 0
