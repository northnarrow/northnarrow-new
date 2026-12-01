#!/usr/bin/env bash
# Lot 2.8a — fault: the agent's state directory full. Never the guest's
# root: /var/lib/northnarrow is moved onto a small loop-mounted ext4 (its
# size: what the state uses + 24 MiB) inside a signed trusted-installer
# window with both units stopped, the agent started on it, the fs filled
# to the last block (a new window), then 3 minutes of benign work (execs,
# opens, a package query) while the agent writes its chains; the
# filler removed (a new window), 60 s, then the state copied back onto the
# root filesystem, the loop unmounted and the agent started there. The
# health is checked on the full disk and at the end. If the window or the
# mount is refused, the scenario says so and stops: nothing is forced.
# The agent refuses to start on a state directory that is a mount of its
# own (`agent_mounts`, docs/operator/BOOT_INTEGRITY.md 1.1: put /var or
# /var/lib on its own filesystem instead): then the fill is not run, the
# unmount is tried with no agent running (no window can be opened), and
# when the deny hooks refuse it the scenario says so and leaves the state
# on the loop fs — run.sh runs nothing more and host-run.sh reboots the
# guest (a loop mount does not survive one), checks the agent came back
# and runs what was left. Lab guests only; see benign-lib.sh.
# usage: f-disk-full.sh
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
STATE_DIR=/var/lib/northnarrow
IMG=/var/tmp/nn-benign-state.img
TMP_MNT=/var/tmp/nn-benign-state.mnt
bn_cleanup() {
    # the state back on the root filesystem, whatever step stopped
    if findmnt -n -S "$(losetup -j "$IMG" 2>/dev/null | cut -d: -f1 | head -1)" "$STATE_DIR" >/dev/null 2>&1 ||
        { [[ -e $IMG ]] && mountpoint -q "$STATE_DIR"; }; then
        if ! systemctl is-active --quiet northnarrow-agent; then
            # the agent refused the loop fs: it never wrote there, nothing
            # to copy back; no window without it, so the unmount as is
            sudo umount "$STATE_DIR" 2>&1 || return 1
            sudo rm -rf "$TMP_MNT"
            for l in $(losetup -j "$IMG" 2>/dev/null | cut -d: -f1); do sudo losetup -d "$l"; done
            sudo rm -f "$IMG"
            bn_agent_on
            return 0
        fi
        bn_agent_off || return 1
        sudo rm -f "$STATE_DIR/nn-benign-filler"
        sudo mkdir -p "$TMP_MNT"
        sudo umount "$STATE_DIR" &&
            sudo mount -o loop "$IMG" "$TMP_MNT" &&
            sudo rsync -aHAX --delete --exclude nn-benign-filler --exclude lost+found "$TMP_MNT/" "$STATE_DIR/" &&
            sudo umount "$TMP_MNT" || return 1
        bn_agent_on
    fi
    mountpoint -q "$TMP_MNT" 2>/dev/null && sudo umount "$TMP_MNT"
    sudo rmdir "$TMP_MNT" 2>/dev/null
    local l
    for l in $(losetup -j "$IMG" 2>/dev/null | cut -d: -f1); do sudo losetup -d "$l"; done
    sudo rm -f "$IMG"
    systemctl is-active --quiet northnarrow-agent || bn_agent_on
    true
}
bn_init f-disk-full
used=$(sudo du -sm "$STATE_DIR" 2>/dev/null | cut -f1)
size=$((${used:-0} + 24))
bn_note "state $STATE_DIR uses ${used} MiB: loop ext4 of ${size} MiB"
onto_loop() {
    sudo rm -f "$IMG"
    sudo truncate -s "${size}M" "$IMG" && sudo mkfs.ext4 -q -F -m 0 "$IMG" || return 1
    bn_agent_off || return 1
    sudo mkdir -p "$TMP_MNT"
    sudo mount -o loop "$IMG" "$TMP_MNT" || return 1
    sudo rsync -aHAX "$STATE_DIR/" "$TMP_MNT/" || { sudo umount "$TMP_MNT"; return 1; }
    sudo umount "$TMP_MNT" || return 1
    sudo mount -o loop "$IMG" "$STATE_DIR" || { echo "mount over $STATE_DIR refused"; return 1; }
    bn_agent_on
    systemctl is-active northnarrow-agent
}
fill() { # to the last block, the agent running (a new window: the restart ended the last)
    bn_window 120 || { cat "$OUT/grant.log"; return 1; }
    sudo dd if=/dev/zero of="$STATE_DIR/nn-benign-filler" bs=1M status=none 2>/dev/null
    sudo sync
    df -h "$STATE_DIR" | tail -1
    [[ $(df --output=avail -k "$STATE_DIR" | tail -1 | tr -d ' ') -lt 1024 ]]
}
work() {
    local i
    for i in $(seq 1 18); do
        for _ in $(seq 1 100); do /bin/true; done
        cat /etc/hostname /etc/os-release >/dev/null
        if command -v dpkg-query >/dev/null; then dpkg-query -W coreutils >/dev/null; else rpm -q coreutils >/dev/null; fi
        sleep 10
    done
    df -h "$STATE_DIR" | tail -1
}
free_it() {
    bn_window 120 || { cat "$OUT/grant.log"; return 1; }
    sudo rm -f "$STATE_DIR/nn-benign-filler" && df -h "$STATE_DIR" | tail -1 && sleep 60
}
back() {
    bn_cleanup
    if mountpoint -q "$STATE_DIR"; then
        echo "the state is still on the loop fs (no window without a running agent): only a reboot puts it back (the loop mount does not survive one)"
        return 1
    fi
    systemctl is-active northnarrow-agent
}
bn_step "state onto a loop fs, agent started on it" 600 -- onto_loop
if mountpoint -q "$STATE_DIR" && ! systemctl is-active --quiet northnarrow-agent; then
    bn_note "the agent refused to start on the loop fs (exit $(systemctl show -p ExecMainStatus --value northnarrow-agent 2>/dev/null): the agent_mounts gate, by design): the fill is not run"
    bn_step "unmount the loop fs with no agent running (no window can be opened)" 120 -- back
    if mountpoint -q "$STATE_DIR"; then
        bn_note "the unmount was refused with no agent running and no window to open: only a reboot puts the state back (host-run.sh reboots the guest)"
    fi
elif mountpoint -q "$STATE_DIR"; then
    bn_step "fill the state fs to the last block (window)" 300 -- fill
    bn_step "3 min of benign work on the full disk" 300 -- work
    bn_health_mid "on the full disk"
    bn_step "filler removed (window), 60 s" 300 -- free_it
    bn_health_mid "the disk freed"
    bn_step "state back on the root fs, agent started there" 600 -- back
else
    bn_note "the state could not be moved onto the loop fs (see the step): disk-full not measured"
    bn_step "state back on the root fs, agent started there" 600 -- back
fi
bn_finish
