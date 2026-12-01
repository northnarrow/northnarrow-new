#!/usr/bin/env bash
# Lot 2.8a — fault: an N-2 upgrade and a rollback, with a published
# release. The lab's install (the branch, N) removed; the release N-2
# installed fresh as an operator does (enforcing, enabled); upgraded to N
# (the synced tree's build, `install.sh --upgrade --source-tree`); rolled
# back to N-2 (the release's own `install.sh --upgrade`: putting the
# previous version back); upgraded to N again. The health after each, the
# version running at each, and the records of the whole sequence (the
# chains are new from the N-2 install on). Lab guests only; needs the
# tree built (`nn-lab.sh install` before); see benign-lib.sh.
# usage: f-upgrade-n2.sh REL_IN
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
# shellcheck source=lib-upgrade.sh
. "$here/lib-upgrade.sh"
REL_IN=${1:?usage: f-upgrade-n2.sh REL_IN (a release tarball, SHA256SUMS, SHA256SUMS.asc)}
bn_cleanup() {
    # leave N running: whatever step stopped, the tree's build installed
    if ! systemctl is-active -q northnarrow-agent; then
        [[ -e /etc/northnarrow ]] && tree_upgrade >/dev/null 2>&1
        systemctl is-active -q northnarrow-agent || with_tty "$TREE" "sudo ./deploy/install.sh --source-tree --profile enforcing" >/dev/null 2>&1
    fi
    true
}
bn_init f-upgrade-n2
N=$(agent_version)
V=()
bn_step "unpack the release (checked against SHA256SUMS)" 300 -- rel_prepare "$REL_IN"
rel_vars || { bn_note "no release unpacked: nothing run"; bn_finish; exit 0; }
bn_step "remove the lab's install (uninstall.sh --purge)" 600 -- lab_purge_install
bn_step "install N-2 ($(basename "$REL_TREE"))" 900 -- rel_install
V+=("N-2 installed: $(agent_version)")
# the chains are new: the measure starts here
bn_mark
bn_status > "$OUT/status0.json"
bn_health_mid "N-2 installed"
bn_step "upgrade N-2 -> N (the tree's build)" 900 -- tree_upgrade
V+=("after N-2 -> N: $(agent_version)")
bn_health_mid "after N-2 -> N"
bn_step "roll back N -> N-2 (the release's install.sh --upgrade)" 900 -- rel_over
V+=("after the rollback: $(agent_version)")
bn_health_mid "after the rollback to N-2"
bn_step "upgrade N-2 -> N again" 900 -- tree_upgrade
V+=("after N-2 -> N again: $(agent_version)")
for v in "${V[@]}"; do bn_note "$v"; done
printf '{"n": "%s", "versions": [%s]}\n' "$N" "$(printf '"%s",' "${V[@]}" | sed 's/,$//')" > "$OUT/extra.json"
bn_finish
