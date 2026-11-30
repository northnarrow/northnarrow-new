#!/usr/bin/env bash
# Lot 2.8a — the benign-workload and fault-injection harness's guest
# runner (README.md): each scenario in its own process under its timeout,
# one "=== CASE <scenario>: rc=<n>" line each, then the summary of the run.
# Run as the lab user from the synced tree, the agent installed (nn-lab.sh
# install), through `nn-lab.sh ssh` — host-run.sh does it.
#   run.sh all | workloads | faults | <scenario>…    run them
#   run.sh summary [RUN]                             the summary again
# NN_BENIGN_RUN names the run (default: now); NN_BENIGN_KEEP=<dir> keeps
# each scenario's raw records.
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
here=$(cd "$here" && pwd)
WORKLOADS="w-pkg-storm w-systemd-reload w-containers w-db-backup w-logrotate-cron w-mac w-forkexec"
FAULTS="f-ringbuf f-clock-jump f-agent-kill f-disk-full"
RESULTS=${NN_BENIGN_RESULTS:-/var/tmp/nn-benign}/results.jsonl
limit() { # the timeout of a scenario, seconds
    case $1 in
        w-pkg-storm | w-containers) echo 3600 ;;
        bench) echo 2400 ;;
        *) echo 1800 ;;
    esac
}
if [[ ${1:-} == summary ]]; then
    exec python3 -I "$here/benign.py" summary --results "$RESULTS" --expected "$here/expected.tsv" ${2:+--run "$2"}
fi
list=()
for a in "$@"; do
    case $a in
        all) list+=($WORKLOADS $FAULTS bench) ;;
        workloads) list+=($WORKLOADS) ;;
        faults) list+=($FAULTS) ;;
        w-* | f-* | bench)
            [[ -f $here/$a.sh && $a != f-upgrade-n2 && $a != f-reboot-upgrade ]] || { echo "run.sh: no scenario $a here (the upgrade faults run from host-run.sh)" >&2; exit 2; }
            list+=("$a")
            ;;
        *) echo "usage: run.sh all | workloads | faults | <scenario>… | summary [RUN]" >&2; exit 2 ;;
    esac
done
((${#list[@]})) || { echo "usage: run.sh all | workloads | faults | <scenario>… | summary [RUN]" >&2; exit 2; }
export NN_BENIGN_RUN=${NN_BENIGN_RUN:-$(date -u +%Y%m%dT%H%M%SZ)}
echo "== run $NN_BENIGN_RUN: ${list[*]}"
echo "   failed units before the run: $(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | paste -sd, -)"
for s in "${list[@]}"; do
    timeout --kill-after=60 "$(limit "$s")" bash "$here/$s.sh" </dev/null
    echo "=== CASE $s: rc=$?"
done
python3 -I "$here/benign.py" summary --results "$RESULTS" --expected "$here/expected.tsv" --run "$NN_BENIGN_RUN"
