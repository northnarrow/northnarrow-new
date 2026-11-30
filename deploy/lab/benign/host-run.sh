#!/usr/bin/env bash
# Lot 2.8a — the harness's host driver, for one running guest
# (NN_LAB_DISTRO), through nn-lab.sh ssh: the guest scenarios (run.sh), the
# upgrade faults with a published release, the reboot in the middle of an
# upgrade, and the results fetched with their summary. The guest must be
# leased, up, synced and installed (nn-lab.sh sync, install) first.
#   host-run.sh OUT guest [scenario…]   run.sh on the guest (default: all)
#   host-run.sh OUT upgrade REL         f-upgrade-n2 with REL (a directory
#                                       from `gh release download vX -p
#                                       '*x86_64-linux.tar.gz' -p 'SHA256SUMS*'`)
#   host-run.sh OUT reboot REL          f-reboot-upgrade: start, the guest
#                                       rebooting, after
#   host-run.sh OUT reboot-after        its second phase alone, the guest
#                                       booted again by hand
# NN_BENIGN_BOOT: the command that boots the guest again when it does not
# come back from a reboot by itself (default: nn-lab.sh up).
#   host-run.sh OUT fetch               results → OUT/results-<distro>.jsonl,
#                                       summary → OUT/summary-<distro>.txt
# NN_BENIGN_RUN names the run: give every call of one round the same.
set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
NNLAB=$here/../nn-lab.sh
OUTD=${1:?usage: host-run.sh OUT guest|upgrade|reboot|reboot-after|fetch …}
what=${2:?usage: host-run.sh OUT guest|upgrade|reboot|reboot-after|fetch …}
shift 2
D=${NN_LAB_DISTRO:-ubuntu2404}
RUN=${NN_BENIGN_RUN:?set NN_BENIGN_RUN (one name for the whole round)}
[[ $RUN =~ ^[A-Za-z0-9T._-]+$ ]] || { echo "host-run.sh: NN_BENIGN_RUN '$RUN': letters, digits, T . _ - only" >&2; exit 2; }
mkdir -p "$OUTD"
G="cd ~/northnarrow && NN_BENIGN_RUN=$RUN NN_BENIGN_GUEST=$D"
g() { local t=$1; shift; timeout "$t" "$NNLAB" ssh "$@" </dev/null; }
wait_ssh() { # <secs>
    local i
    for i in $(seq 1 $(($1 / 10))); do
        sleep 10
        timeout 30 "$NNLAB" ssh true </dev/null >/dev/null 2>&1 && return 0
    done
    return 1
}
# After a guest reboot: ssh back within 120 s, or the guest booted again
# with NN_BENIGN_BOOT (default `nn-lab.sh up`) — under WHPX QEMU runs with
# -no-reboot, so a guest's reboot ends it — and ssh back within 900 s.
reboot_wait() {
    sleep 20
    wait_ssh 120 && return 0
    echo "   (no ssh 120 s after the reboot: booting the guest again: ${NN_BENIGN_BOOT:-nn-lab.sh up})"
    if [[ -n ${NN_BENIGN_BOOT:-} ]]; then bash -c "$NN_BENIGN_BOOT" </dev/null; else timeout 900 "$NNLAB" up </dev/null; fi
    wait_ssh 900
}
copy_rel() { # <REL>
    local f
    g 60 'rm -rf /var/tmp/nn-benign-rel-in && mkdir -m 0700 /var/tmp/nn-benign-rel-in' || return 1
    for f in "$1"/northnarrow-*-x86_64-linux.tar.gz "$1"/SHA256SUMS "$1"/SHA256SUMS.asc; do
        [[ -f $f ]] || { echo "host-run.sh: $f missing" >&2; return 1; }
        timeout 600 "$NNLAB" ssh "cat > /var/tmp/nn-benign-rel-in/$(basename "$f")" < "$f" || return 1
    done
}
case $what in
    guest)
        args=${*:-all}
        [[ $args =~ ^[a-z0-9\ -]+$ ]] || { echo "host-run.sh: scenarios: $args" >&2; exit 2; }
        g 21600 "$G bash deploy/lab/benign/run.sh $args"
        # f-disk-full left the state on its loop fs (the unmount refused with
        # no agent running): the reboot puts it back; then what was left
        if g 30 'mountpoint -q /var/lib/northnarrow'; then
            echo "   (the state is still on the loop fs: rebooting the guest)"
            g 30 'sudo systemctl reboot' >/dev/null 2>&1
            reboot_wait || { echo "=== CASE recover-reboot: rc=1 the guest did not come back"; exit 1; }
            sleep 30
            g 120 'echo "=== CASE recover-reboot: rc=0 agent=$(systemctl is-active northnarrow-agent) watchdog=$(systemctl is-active northnarrow-watchdog) state_mount=$(findmnt -n -o SOURCE /var/lib/northnarrow || echo none) failed=$(systemctl --failed --no-legend --plain | awk "{print \$1}" | paste -sd, -)"'
            left=$(g 30 'cat /var/tmp/nn-benign/skipped 2>/dev/null')
            [[ $left =~ ^[a-z0-9\ -]+$ ]] && g 21600 "$G bash deploy/lab/benign/run.sh $left"
        fi
        ;;
    upgrade)
        copy_rel "${1:?REL}" || exit 1
        g 5400 "$G bash deploy/lab/benign/f-upgrade-n2.sh /var/tmp/nn-benign-rel-in"
        echo "=== CASE f-upgrade-n2: rc=$?"
        ;;
    reboot)
        copy_rel "${1:?REL}" || exit 1
        g 3600 "$G bash deploy/lab/benign/f-reboot-upgrade.sh start /var/tmp/nn-benign-rel-in"
        echo "   (the guest reboots; waiting for ssh)"
        reboot_wait || { echo "=== CASE f-reboot-upgrade: rc=1 the guest did not come back (host-run.sh OUT reboot-after once it is up)"; exit 1; }
        g 3600 "$G bash deploy/lab/benign/f-reboot-upgrade.sh after /var/tmp/nn-benign-rel-in"
        echo "=== CASE f-reboot-upgrade: rc=$?"
        ;;
    reboot-after) # the second phase alone, the guest up again after the reboot
        g 3600 "$G bash deploy/lab/benign/f-reboot-upgrade.sh after /var/tmp/nn-benign-rel-in"
        echo "=== CASE f-reboot-upgrade: rc=$?"
        ;;
    fetch)
        g 120 'cat /var/tmp/nn-benign/results.jsonl' > "$OUTD/results-$D.jsonl" || exit 1
        python3 -I "$here/benign.py" summary --results "$OUTD/results-$D.jsonl" --expected "$here/expected.tsv" --run "$RUN" | tee "$OUTD/summary-$D.txt"
        ;;
    *) echo "usage: host-run.sh OUT guest|upgrade|reboot|reboot-after|fetch …" >&2; exit 2 ;;
esac
