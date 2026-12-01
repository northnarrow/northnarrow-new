#!/usr/bin/env bash
# Lot 2.8a — fault: the agent killed. The agent has no test hook that kills
# it, and none is added: each fault goes through the operator's own signed
# path, a trusted-installer window (its units refuse a manual stop, the
# task_kill hook refuses root's and systemd's signals outside one).
#   1. SIGKILL: `systemctl kill --signal=SIGKILL` of the agent's main
#      process — no shutdown marker, the watchdog sees a crash and starts it
#      again (the window ends at that restart);
#   2. OOM: the memory.max of the agent's cgroup lowered under what it uses
#      — the cgroup's OOM killer takes its workers first (oom_score_adj
#      1000), then the agent (-999, not -1000); the agent's unit is
#      re-created at its restart with the unit's MemoryMax, and the value is
#      put back at once if the cgroup outlived the kill.
# After each: the agent back with a new pid within 120 s, and the health
# (benign-lib.sh). Lab guests only.
# usage: f-agent-kill.sh
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
bn_cleanup() {
    # a memory.max this run lowered and left on a live cgroup
    if [[ -s /var/tmp/nn-benign-oom.restore ]]; then
        local cg max
        read -r cg max < /var/tmp/nn-benign-oom.restore
        if [[ -e $cg/memory.max && $(cat "$cg/memory.max" 2>/dev/null) != "$max" ]]; then
            bn_window 60 && echo "$max" | sudo tee "$cg/memory.max" >/dev/null
        fi
        sudo rm -f /var/tmp/nn-benign-oom.restore
    fi
    systemctl is-active --quiet northnarrow-agent || bn_agent_on
    true
}
bn_init f-agent-kill
sigkill() {
    local old new
    old=$(agent_pid)
    bn_window 120 || { cat "$OUT/grant.log"; return 1; }
    sudo systemctl kill --kill-whom=main --signal=SIGKILL northnarrow-agent || return 1
    new=$(bn_wait_new_agent "$old" 120) || { echo "no new agent within 120 s"; return 1; }
    echo "agent $old -> $new"
}
oom() {
    local old new cg max cur ev0 ev1 i
    old=$(agent_pid)
    cg=/sys/fs/cgroup$(awk -F: '$1 == "0" {print $3}' "/proc/$old/cgroup" 2>/dev/null)
    [[ -e $cg/memory.max ]] || { echo "no memory.max at $cg (cgroup v1?)"; return 1; }
    max=$(cat "$cg/memory.max")
    cur=$(cat "$cg/memory.current")
    ev0=$(awk '$1 == "oom_kill" {print $2}' "$cg/memory.events")
    echo "$cg $max" | sudo tee /var/tmp/nn-benign-oom.restore >/dev/null
    echo "cgroup $cg memory.max=$max current=$cur oom_kill=$ev0"
    bn_window 120 || { cat "$OUT/grant.log"; return 1; }
    echo 4194304 | sudo tee "$cg/memory.max" >/dev/null || { echo "memory.max write refused"; return 1; }
    for i in $(seq 1 300); do
        ev1=$(awk '$1 == "oom_kill" {print $2}' "$cg/memory.events" 2>/dev/null)
        [[ -z $ev1 ]] && break # the cgroup is gone: the agent died
        kill -0 "$old" 2>/dev/null || break
        sleep 0.1
    done
    echo "oom_kill now ${ev1:-(cgroup gone)}; agent $old $(kill -0 "$old" 2>/dev/null && echo alive || echo dead)"
    # the cgroup outlived the kill: its limit back, now
    if [[ -e $cg/memory.max && $(cat "$cg/memory.max" 2>/dev/null) != "$max" ]]; then
        echo "$max" | sudo tee "$cg/memory.max" >/dev/null || { bn_window 60 && echo "$max" | sudo tee "$cg/memory.max" >/dev/null; }
    fi
    sudo rm -f /var/tmp/nn-benign-oom.restore
    new=$(bn_wait_new_agent "$old" 120) || { echo "no new agent within 120 s"; return 1; }
    echo "agent $old -> $new; its memory.max $(cat "/sys/fs/cgroup$(awk -F: '$1 == "0" {print $3}' "/proc/$new/cgroup")/memory.max" 2>/dev/null)"
}
bn_step "SIGKILL the agent (signed window)" 300 -- sigkill
sed -n 1,3p "$OUT/step.log" | sed 's/^/     /'
bn_health_mid "after the SIGKILL"
bn_step "OOM-kill the agent (memory.max 4 MiB, signed window)" 300 -- oom
sed -n 1,4p "$OUT/step.log" | sed 's/^/     /'
bn_finish
