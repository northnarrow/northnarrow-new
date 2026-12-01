# shellcheck shell=bash
# Lot 2.8a — the upgrade faults' common part (f-upgrade-n2.sh,
# f-reboot-upgrade.sh), sourced after benign-lib.sh. Not run by itself.
# REL_IN: a directory holding a published release's tarball, SHA256SUMS and
# SHA256SUMS.asc (host-run.sh copies them from `gh release download`). The
# release is unpacked root-owned under /var/lib/nn-benign-rel — as root from
# a user-writable path the agent's R009 would kill its install.sh — and
# every install.sh / uninstall.sh runs with a terminal (`script`), as an
# operator runs it: without one R009 kills uninstall.sh.
TREE=${NN_BENIGN_TREE:-$HOME/northnarrow}
REL_ROOT=/var/lib/nn-benign-rel

rel_prepare() { # <REL_IN>: unpack the release once, checked against its SHA256SUMS
    local in=$1 tgz
    tgz=$(find "$in" -maxdepth 1 -name 'northnarrow-*-x86_64-linux.tar.gz' | head -1)
    [[ -n $tgz && -f $in/SHA256SUMS ]] || { echo "no release tarball + SHA256SUMS in $in"; return 1; }
    (cd "$in" && sha256sum -c --ignore-missing SHA256SUMS) || return 1
    sudo rm -rf "$REL_ROOT"
    sudo install -d -m 0755 "$REL_ROOT"
    sudo install -m 0644 "$tgz" "$in/SHA256SUMS" "$REL_ROOT/"
    [[ -f $in/SHA256SUMS.asc ]] && sudo install -m 0644 "$in/SHA256SUMS.asc" "$REL_ROOT/"
    sudo tar -xzf "$tgz" -C "$REL_ROOT" || return 1
    REL_TGZ=$REL_ROOT/$(basename "$tgz")
    REL_TREE=$(find "$REL_ROOT" -mindepth 1 -maxdepth 1 -type d | head -1)
    echo "release tree $REL_TREE"
}

rel_vars() { # after rel_prepare (or in a later phase)
    REL_TGZ=$(find "$REL_ROOT" -maxdepth 1 -name 'northnarrow-*-x86_64-linux.tar.gz' | head -1)
    REL_TREE=$(find "$REL_ROOT" -mindepth 1 -maxdepth 1 -type d | head -1)
    [[ -n $REL_TGZ && -n $REL_TREE ]]
}

with_tty() { # <dir> <command line>: run it as an operator does, with a terminal
    (cd "$1" && script -qec "$2" /dev/null </dev/null)
}

agent_version() { sudo /usr/local/bin/northnarrow-agent --version 2>/dev/null </dev/null | head -1; }

lab_purge_install() { # the lab's install removed, as nn-lab.sh's rpm-release-check does
    if systemctl is-active -q northnarrow-agent || test -e /etc/northnarrow; then
        with_tty "$TREE" "sudo ./deploy/uninstall.sh --purge --yes --grant-key $KEY" | tail -3
    fi
    ! systemctl is-active -q northnarrow-agent
}

rel_install() { # the release installed fresh, enforcing, started and enabled by install.sh
    local sums="--tarball $REL_TGZ --sums $REL_ROOT/SHA256SUMS"
    if ! with_tty "$REL_TREE" "sudo ./deploy/install.sh --profile enforcing $sums" > "$OUT/rel-install.log" 2>&1; then
        tail -5 "$OUT/rel-install.log"
        bn_note "the release's verified install failed ($(grep -m1 -iE 'refus|fail|error' "$OUT/rel-install.log" | cut -c1-160)); retried with --allow-unverified (SHA256SUMS checked by the harness)"
        with_tty "$REL_TREE" "sudo ./deploy/install.sh --profile enforcing --allow-unverified $sums" > "$OUT/rel-install.log" 2>&1 || { tail -5 "$OUT/rel-install.log"; return 1; }
    fi
    tail -3 "$OUT/rel-install.log"
    systemctl is-active northnarrow-agent
}

rel_over() { # the release's install.sh --upgrade over what runs (a rollback to it)
    with_tty "$REL_TREE" "sudo ./deploy/install.sh --upgrade --grant-key $KEY --tarball $REL_TGZ --sums $REL_ROOT/SHA256SUMS" > "$OUT/rel-over.log" 2>&1
    local rc=$?
    tail -4 "$OUT/rel-over.log"
    return "$rc"
}

tree_upgrade() { # the synced tree's build (the branch: N) over what runs
    with_tty "$TREE" "sudo ./deploy/install.sh --upgrade --source-tree --grant-key $KEY" > "$OUT/tree-upgrade.log" 2>&1
    local rc=$?
    tail -4 "$OUT/tree-upgrade.log"
    return "$rc"
}
