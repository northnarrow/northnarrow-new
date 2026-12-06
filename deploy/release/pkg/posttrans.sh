#!/bin/sh
# NorthNarrow rpm %posttrans (lab PR 220; static review of baf4c25 App.D
# C-46). It runs once the whole rpm transaction is over — the new package's
# %post restarted the units, the old package's %preun and %postun ran after
# it — and checks the health of the units %post restarted (install.sh
# --package-verify: active, every deny hook attached, the admin socket
# answering, the watchdog registered in PROTECTED_PIDS). An upgrade that
# does not pass fails this scriptlet: rpm and dnf report it, the reason is on
# the terminal and in the system log (auth.err, tag northnarrow-pkg). rpm
# cannot restore the previous package at this point (it has no rollback):
# install it again with NN_GRANT_KEY set (docs/operator/INSTALL_UPGRADE_UNINSTALL.md
# §6.2). A first install restarted nothing and checks nothing.
[ -f /usr/share/northnarrow/deploy/install.sh ] || exit 0
# Lot 2.4c: a package upgrade whose configure step rolled the files back
# to the previous version (its agent running, protected): rpm records the
# new version, so this check fails, loudly, until the package is installed
# again (its pre-unpack hook clears the record).
rolled=/var/lib/northnarrow-upgrade/package-rolled-back
# test knob: honoured only off root, never on a real host
[ "$(id -u)" = 0 ] || rolled=${PKG_ROLLED_BACK_FILE:-$rolled}
if [ -f "$rolled" ]; then
    msg="the package upgrade was ROLLED BACK: this host runs the previous version ($(tr '\n' ' ' < "$rolled")); rpm records the new one - install the package again (dnf reinstall, with NN_GRANT_KEY) or install the previous one"
    echo "northnarrow: $msg" >&2
    logger -p auth.err -t northnarrow-pkg -- "$msg" 2>/dev/null || true
    exit 1
fi
BIN_DIR=/usr/bin UNIT_DIR=/usr/lib/systemd/system REPO_ROOT=/usr/share/northnarrow \
    bash -p /usr/share/northnarrow/deploy/install.sh --package-verify || exit 1
exit 0
