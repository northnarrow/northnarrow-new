#!/bin/sh
# NorthNarrow package post-removal hook (deb postrm / rpm %postun). The package
# files are gone by now, so the cleanup script travels inside this hook. Remove
# keeps /etc/northnarrow and /var/lib/northnarrow (signed audit chain, keys,
# agent identity); a Debian purge removes them too.
set -e
cleanup() {
    script=$(mktemp /run/nn-pkg-uninstall.XXXXXX)
    cat > "$script" <<'NN_UNINSTALL_SH'
@UNINSTALL_SH@
NN_UNINSTALL_SH
    rc=0
    BIN_DIR=/usr/bin UNIT_DIR=/usr/lib/systemd/system bash -p "$script" --package --yes "$@" || rc=$?
    rm -f "$script"
    return "$rc"
}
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
# Lot 2.4c: an unpack that failed after our pre-unpack hook prepared a
# handover (the agent ran on, the files restored by dpkg): the role links
# and the copies it kept are dropped; the agent runs on as it was.
drop_prepared() {
    state=/var/lib/northnarrow-upgrade/package-handover
    bindir=/usr/bin
    # test knobs: honoured only off root, never on a real host
    [ "$(id -u)" = 0 ] || { state=${PKG_HANDOVER_FILE:-$state}; bindir=${BIN_DIR:-$bindir}; }
    [ -f "$state" ] || return 0
    txn=$(sed -n 's/^txn=//p' "$state" | head -1)
    rm -f "$bindir/.northnarrow-agent.nn-prev" "$bindir/.northnarrow-watchdog.nn-prev"
    case "$txn" in
        *..*) ;;
        "${state%/*}"/*)
            # the files dpkg put back are the kept inodes: their links go
            if [ -f "$txn/keep" ]; then
                while IFS= read -r f; do
                    case "$f" in /usr/*) rm -f "${f%/*}/.${f##*/}.nn-keep" ;; esac
                done < "$txn/keep"
            fi
            rm -rf "$txn" ;;
    esac
    rm -f "$state"
    echo "northnarrow: the prepared handover was dropped (the unpack failed); the running agent is unchanged" >&2
}
# Lot 2.4d (the review of #677, F1): the pending install manifest of the
# new binaries goes with the unpack that failed (dpkg put the previous
# files back: it binds nothing any more). Inside the package manager's
# window, which protects it from everyone else; a failure is said (the
# next install removes it, and the boot never trusts it while the manifest
# matches).
drop_pending() {
    etc=/etc/northnarrow
    # test knob: honoured only off root, never on a real host
    [ "$(id -u)" = 0 ] || etc=${ETC_DIR:-$etc}
    for f in "$etc/install-manifest.pending.json" "$etc/install-manifest.pending.json.nn-new"; do
        [ -e "$f" ] || continue
        rm -f "$f" || echo "northnarrow: $f could not be removed (the window is closed): the next install removes it" >&2
    done
}
case "${1:-}" in
    # the files are already gone: a failed cleanup is reported, it does not
    # leave the package half-removed
    remove|0) cleanup || echo "northnarrow: cleanup incomplete" >&2 ;;
    purge) cleanup --purge || echo "northnarrow: purge incomplete" >&2 ;;
    abort-install|abort-upgrade)
        # our pre-unpack hook stopped a previous install, then the operation failed
        drop_pending
        drop_prepared || true
        restart_stopped || exit 1
        ;;
esac
exit 0
