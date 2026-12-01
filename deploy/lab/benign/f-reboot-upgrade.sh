#!/usr/bin/env bash
# Lot 2.8a — fault: a reboot in the middle of an upgrade. Two phases, the
# host driving the reboot between them (host-run.sh reboot):
#   start  the release N-2 put back over N (not measured: the start point),
#          then `install.sh --upgrade` to N launched detached with a
#          terminal, and the guest rebooted (`systemctl reboot`) the moment
#          the upgrade has stopped the old agent — between its stop and its
#          start of the new one;
#   after  what the boot left: the units, the version running, a pending
#          rollback.sh, the upgrade's last lines; then the operator's way
#          out — a pending rollback.sh run, and the upgrade to N run again
#          if N is not what runs — and the health.
# The chains' marks and the steps of `start` are kept under /var/tmp
# across the reboot. Lab guests only; see benign-lib.sh.
# usage: f-reboot-upgrade.sh start|after REL_IN
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
# shellcheck source=lib-upgrade.sh
. "$here/lib-upgrade.sh"
PHASE=${1:?usage: f-reboot-upgrade.sh start|after REL_IN}
REL_IN=${2:?usage: f-reboot-upgrade.sh start|after REL_IN}
KEEP=/var/tmp/nn-benign-reboot
TS=$KEEP/upgrade.typescript
bn_cleanup() { :; }
bn_guard f-reboot-upgrade
case $PHASE in
start)
    export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    rm -rf "$KEEP" && mkdir -p "$KEEP"
    OUT=$KEEP
    STEPS=$KEEP/steps.tsv
    : > "$STEPS"
    : > "$OUT/notes.txt"
    bn_admin
    systemctl is-active --quiet northnarrow-agent || { echo "f-reboot-upgrade: the agent is not running" >&2; exit 2; }
    N=$(agent_version)
    echo "$N" > "$KEEP/n.version"
    rel_vars || bn_step "unpack the release" 300 -- rel_prepare "$REL_IN"
    rel_vars || { echo "no release unpacked" >&2; exit 1; }
    bn_step "prepare: N -> N-2 (not measured)" 900 -- rel_over
    echo "$(agent_version)" > "$KEEP/n2.version"
    bn_mark
    echo "$A0 $D0 $U0 $T0" > "$KEEP/marks"
    bn_status > "$KEEP/status0.json"
    old=$(agent_pid)
    # detached, with a terminal, its output kept across the reboot
    (cd "$TREE" && setsid script -qec "sudo ./deploy/install.sh --upgrade --source-tree --grant-key $KEY" "$TS" </dev/null >/dev/null 2>&1 &)
    t0=$(date +%s)
    seen=no
    for _ in $(seq 1 1500); do
        if ! systemctl is-active --quiet northnarrow-agent || [[ $(agent_pid) != "$old" ]]; then seen=yes; break; fi
        sleep 0.2
    done
    echo "upgrade launched $(($(date +%s) - t0)) s before the reboot; old agent stopped: $seen; last line: $(tail -1 "$TS" 2>/dev/null | tr -d '\r' | cut -c1-160)" | tee "$KEEP/when"
    sync
    echo "=== CASE f-reboot-upgrade start: rebooting"
    sudo systemctl reboot
    exit 0
    ;;
after)
    [[ -d $KEEP ]] || { echo "f-reboot-upgrade after: no $KEEP (start did not run)" >&2; exit 2; }
    ;;
*) echo "usage: f-reboot-upgrade.sh start|after REL_IN" >&2; exit 2 ;;
esac
# after: wait for the units the boot starts (a respawn takes a few seconds)
for _ in $(seq 1 60); do systemctl is-active --quiet northnarrow-agent && break; sleep 2; done
BN_AGENT_MAY_BE_DOWN=1 bn_init f-reboot-upgrade
cat "$KEEP/steps.tsv" >> "$STEPS"
cp "$KEEP/status0.json" "$OUT/status0.json"
read -r A0 D0 U0 T0 < "$KEEP/marks"
bn_note "$(cat "$KEEP/when")"
N=$(cat "$KEEP/n.version")
booted=$(agent_version)
pending=$(sudo find /var/lib/northnarrow-upgrade -maxdepth 2 -name rollback.sh 2>/dev/null </dev/null | head -1)
bn_note "after the boot: agent $(systemctl is-active northnarrow-agent) ($booted), watchdog $(systemctl is-active northnarrow-watchdog); rollback.sh pending: ${pending:-none}; the upgrade's last line: $(tail -1 "$TS" 2>/dev/null | tr -d '\r' | cut -c1-160)"
bn_health_mid "right after the boot"
if [[ -n $pending ]]; then
    bn_step "the pending rollback.sh (the operator's way out)" 900 -- sudo bash "$pending"
fi
rel_vars
[[ $(agent_version) == "$N" ]] || bn_step "the upgrade to N run again" 900 -- tree_upgrade
bn_note "running now: $(agent_version) (N: $N)"
printf '{"n": "%s", "after_boot": "%s", "rollback_pending": "%s", "final": "%s"}\n' "$N" "$booted" "$pending" "$(agent_version)" > "$OUT/extra.json"
sudo rm -rf "$KEEP"
bn_finish
