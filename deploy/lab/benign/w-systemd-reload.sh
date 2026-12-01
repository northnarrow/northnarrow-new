#!/usr/bin/env bash
# Lot 2.8a — workload: systemd's own upkeep and an administrator's look at
# the host. 40 daemon-reloads, 3 daemon-reexecs, 30 transient units, an
# operator's unit file installed, enabled, started, disabled and removed 5
# times; then the inspection tools root runs on a server: systemctl status,
# journalctl, ss, lsof and the packaged bpftool listing the BPF programs,
# maps and cgroup attachments.
# Lab guests only; see benign-lib.sh.
# usage: w-systemd-reload.sh
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
UNIT=/etc/systemd/system/nn-benign-svc.service
bn_cleanup() {
    sudo systemctl disable --now nn-benign-svc.service >/dev/null 2>&1
    sudo rm -f "$UNIT"
    local u
    for u in $(systemctl list-units --all --plain --no-legend 'nn-benign-t*' 2>/dev/null | awk '{print $1}'); do
        sudo systemctl stop "$u" >/dev/null 2>&1
    done
    sudo systemctl daemon-reload
    true
}
bn_init w-systemd-reload
reloads() { local i; for i in $(seq 1 40); do sudo systemctl daemon-reload || return 1; done; }
reexecs() { local i; for i in 1 2 3; do sudo systemctl daemon-reexec || return 1; sleep 5; done; }
transient() {
    local i
    for i in $(seq 1 30); do
        sudo systemd-run --quiet --collect --unit "nn-benign-t$i" /bin/sleep 2 || return 1
    done
    sleep 4
}
unit_cycles() {
    local i
    printf '[Unit]\nDescription=nn-benign test unit\n[Service]\nType=oneshot\nExecStart=/bin/true\nRemainAfterExit=yes\n[Install]\nWantedBy=multi-user.target\n' > "$W/svc"
    for i in 1 2 3 4 5; do
        sudo install -m 0644 -o root -g root "$W/svc" "$UNIT" &&
            sudo systemctl daemon-reload &&
            sudo systemctl enable --now nn-benign-svc.service &&
            sudo systemctl disable --now nn-benign-svc.service &&
            sudo rm -f "$UNIT" &&
            sudo systemctl daemon-reload || return 1
    done
}
bn_step "40 x daemon-reload" 900 -- reloads
bn_step "3 x daemon-reexec" 300 -- reexecs
bn_step "30 transient units (systemd-run)" 300 -- transient
bn_step "unit file install/enable/disable/remove x5" 600 -- unit_cycles
inspect() {
    sudo systemctl status --no-pager northnarrow-agent >/dev/null 2>&1
    sudo journalctl -q -n 200 --no-pager >/dev/null
    sudo ss -tanp >/dev/null
    command -v lsof >/dev/null && sudo lsof -n -P >/dev/null 2>&1
    if command -v bpftool >/dev/null; then
        sudo bpftool prog show >/dev/null
        sudo bpftool map list >/dev/null
        sudo bpftool cgroup tree >/dev/null
    else
        echo "no bpftool"
    fi
    true
}
bn_step "an admin's inspection (systemctl, journalctl, ss, lsof, bpftool prog/map/cgroup)" 300 -- inspect
bn_finish
