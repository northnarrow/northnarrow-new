# shellcheck shell=bash
# Lot 2.8a — the benign-workload and fault-injection harness's common part,
# sourced by every scenario script of this directory (README.md). Not run by
# itself.
#
# A scenario runs on a lab guest only (cloud-init's marker, or a host
# declared disposable with NN_TEST_DISPOSABLE_HOST=1), as the lab user over
# ssh, with sudo for the root parts, the agent installed and running. It:
#   1. puts back what a run before it may have left (it is idempotent: the
#      scenario's bn_cleanup runs first);
#   2. marks the signed chains, takes the agent's status and starts the
#      CPU/RSS sampler;
#   3. runs its steps, each one timed and named (`bn_step`, under timeout);
#   4. removes everything it installed or wrote (`bn_cleanup`, also from the
#      EXIT trap: a timeout or a signal cleans up too);
#   5. checks the agent's health — both units active, deny hooks loaded, not
#      detect-only, every signed chain verifying, `systemctl --failed` empty;
#   6. appends one JSON line to $RESULTS (benign.py result): its false
#      positives (kills, denials, would-have responses and verdicts on the
#      benign work, each with its rule), the event drops by ring and by
#      queue, the agent's CPU and RSS percentiles, the health.
# The records come from the signed chains read after the mark (the benign
# corpus's report, deploy/lab/corpus/corpus-report.py, reused as is) and
# from the agent unit's own journal; never from text another user can write.
# Network: package mirrors and one container registry (docker.io) only.

# Nothing here runs a program before bn_guard has passed (the xtask test
# runs each scenario on a host that is no guest, with stubs on PATH).
NN_LAB_GUEST_MARKER=/var/lib/nn-lab-provisioned
BN_DIR=${BASH_SOURCE[0]%/*}
[[ $BN_DIR == "${BASH_SOURCE[0]}" ]] && BN_DIR=.
KEY=${NN_BENIGN_ADMIN_KEY:-/root/northnarrow-admin.key}
ACT=/var/lib/northnarrow/detections/actions.jsonl
DET=/var/lib/northnarrow/detections/detections.jsonl
AUD=/etc/northnarrow/audit.log
PIN_ROOT=/sys/fs/bpf/northnarrow
RESULTS_DIR=${NN_BENIGN_RESULTS:-/var/tmp/nn-benign}
RESULTS=$RESULTS_DIR/results.jsonl
LIBEXEC=/usr/local/libexec/nn-lab

bn_guard() { # <scenario>
    if [[ ! -e $NN_LAB_GUEST_MARKER && ${NN_TEST_DISPOSABLE_HOST:-} != 1 ]]; then
        echo "benign $1: refusing to run: not an nn-lab guest ($NN_LAB_GUEST_MARKER missing) and NN_TEST_DISPOSABLE_HOST=1 not set — it installs and removes packages, kills and restarts the agent, moves the clock and mounts over the agent's state" >&2
        exit 2
    fi
    if ((EUID == 0)); then
        echo "benign $1: run it as the lab user (sudo for the root parts), not as root" >&2
        exit 2
    fi
}

bn_init() { # <scenario> — the scenario defines bn_cleanup first
    SCEN=$1
    bn_guard "$SCEN"
    BN_DIR=$(cd "$BN_DIR" && pwd)
    export DEBIAN_FRONTEND=noninteractive
    export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    LABUSER=$(id -un)
    LABGROUP=$(id -gn)
    W=/srv/nn-benign/$SCEN
    STATE=/var/tmp/nn-benign-$SCEN.installed
    OUT=$(mktemp -d "/tmp/nn-benign-$SCEN.XXXXXX")
    STEPS=$OUT/steps.tsv
    : > "$STEPS"
    : > "$OUT/notes.txt"
    INSTALLED=""
    bn_admin
    if command -v apt-get >/dev/null; then PM=apt; elif command -v dnf >/dev/null; then PM=dnf; else PM=none; fi
    BN_RUN=${NN_BENIGN_RUN:-$(date -u +%Y%m%dT%H%M%SZ)}
    mkdir -p "$RESULTS_DIR"
    echo "== benign $SCEN on $(. /etc/os-release && echo "$PRETTY_NAME"), kernel $(uname -r); agent $(sudo "$AG" --version 2>/dev/null | head -1); $(date -u +%FT%TZ)"
    # BN_AGENT_MAY_BE_DOWN=1 (f-reboot-upgrade after): a boot that left no
    # agent is the measure, not a reason to stop
    if ! systemctl is-active --quiet northnarrow-agent && [[ ${BN_AGENT_MAY_BE_DOWN:-0} != 1 ]]; then
        echo "benign $SCEN: the agent is not running: nothing is run" >&2
        exit 2
    fi
    trap bn_on_exit EXIT
    trap 'exit 143' TERM
    trap 'exit 130' INT
    trap 'exit 129' HUP
    # a run killed half-way: its packages and files removed first
    if [[ -s $STATE ]]; then
        INSTALLED=$(cat "$STATE")
        echo "  a run before left:$INSTALLED (removed now)"
    fi
    bn_cleanup >/dev/null 2>&1
    bn_pkg_purge >/dev/null 2>&1
    sudo rm -rf "$W"
    sudo mkdir -p "$W" && sudo chown "$LABUSER:$LABGROUP" "$W"
    bn_reset_posture
    bn_mark
    bn_status > "$OUT/status0.json"
    bn_sampler_start
}

bn_note() { echo "  note: $*"; echo "$*" >> "$OUT/notes.txt"; }

bn_on_exit() {
    local rc=$?
    bn_sampler_stop
    if [[ ${BN_DONE:-0} != 1 ]]; then
        echo "  (interrupted, rc=$rc: cleanup without measure)"
        bn_note "interrupted (rc=$rc) before the end"
        bn_cleanup >/dev/null 2>&1
        bn_pkg_purge >/dev/null 2>&1
        sudo rm -rf "$W"
        BN_HEALTH_LABEL="after an interrupted run" bn_result "$rc" 2>/dev/null
    fi
    if [[ -n ${NN_BENIGN_KEEP:-} ]]; then
        mkdir -p "$NN_BENIGN_KEEP/$SCEN" && cp -a "$OUT/." "$NN_BENIGN_KEEP/$SCEN/" && echo "  raw records kept in $NN_BENIGN_KEEP/$SCEN"
    fi
    sudo rm -rf "$OUT"
}

# ── packages: what a scenario installs is recorded and removed ─────────────
bn_have_pkg() { # <package>
    case $PM in
        apt) dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null | grep -q '^ii' ;;
        dnf) rpm -q "$1" >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

bn_pkg_install() { # <package>…: those not installed yet, recorded for the cleanup
    local p
    for p in "$@"; do
        bn_have_pkg "$p" && continue
        case $PM in
            apt) sudo apt-get install -y -qq "$p" > "$OUT/pkg.log" 2>&1 </dev/null ;;
            dnf) sudo dnf -y -q install "$p" > "$OUT/pkg.log" 2>&1 </dev/null ;;
            *) false ;;
        esac
        if bn_have_pkg "$p"; then
            INSTALLED="$INSTALLED $p"
            echo "$INSTALLED" > "$STATE"
        else
            bn_note "install $p failed: $(tail -1 "$OUT/pkg.log" 2>/dev/null | cut -c1-160)"
        fi
    done
}

bn_pkg_purge() {
    if [[ -n ${INSTALLED// /} ]]; then
        # shellcheck disable=SC2086
        case $PM in
            apt) sudo apt-get purge -y -qq --autoremove $INSTALLED > /dev/null 2>&1 </dev/null ;;
            dnf) sudo dnf -y -q remove $INSTALLED > /dev/null 2>&1 </dev/null ;;
        esac
    fi
    INSTALLED=""
    rm -f "$STATE"
}

# ── the agent ──────────────────────────────────────────────────────────────
# The installed agent and its nn-admin, found again at each use: an upgrade
# scenario changes them.
bn_admin() {
    AG=$(sudo readlink -f /usr/local/bin/northnarrow-agent 2>/dev/null </dev/null)
    ADMIN=$(dirname "${AG:-/usr/local/bin/x}")/nn-admin
    sudo test -x "$ADMIN" || ADMIN=/usr/local/bin/nn-admin
}
# the unit's main pid (the pidfile is not readable by the lab user); empty
# when it is not running
agent_pid() {
    local p
    p=$(systemctl show -p MainPID --value northnarrow-agent 2>/dev/null)
    [[ $p =~ ^[1-9][0-9]*$ ]] && echo "$p"
}
posture() { bn_admin; sudo "$ADMIN" status 2>/dev/null </dev/null | awk -F': *' '/^posture/ {print $2; exit}'; }
mono_ns() { python3 -I -c 'import time; print(time.monotonic_ns())'; }
bn_status() { bn_admin; timeout 60 sudo "$ADMIN" status --key "$KEY" --json 2>/dev/null </dev/null | tail -1; }

# A posture a scenario before raised is put back (debug-trigger builds, the
# lab's; a package build has no `debug`): each scenario is judged from
# OBSERVING, and the reset is noted.
bn_reset_posture() {
    local p
    p=$(posture)
    [[ -z $p || $p == *Observing* || $p == *OBSERVING* ]] && return 0
    sudo "$ADMIN" debug force-posture observing >/dev/null 2>&1 </dev/null
    bn_note "posture $p at the start, reset to $(posture)"
}

# A signed host-wide trusted-installer window, the operator's way to stop
# or signal the agent (its units refuse a manual stop, the task_kill hook
# refuses systemd's signals outside a window). Ended by an agent restart.
bn_window() { # [seconds]
    bn_admin
    sudo "$ADMIN" trusted-installer-grant --key "$KEY" --window-secs "${1:-120}" > "$OUT/grant.log" 2>&1 </dev/null
}

# Both units stopped inside a window — the watchdog first, it would
# respawn the agent — SIGTERM, SIGKILL after 10 s. The pins stay (the deny
# hooks outlive the agent through them, by design) unless `purge`.
bn_agent_off() { # [purge]
    bn_window 300 || { bn_note "window refused: $(tail -1 "$OUT/grant.log")"; return 1; }
    local u i
    for u in northnarrow-watchdog northnarrow-agent; do
        sudo systemctl kill --signal=SIGTERM "$u" 2>/dev/null
        for i in $(seq 1 20); do
            systemctl is-active --quiet "$u" || break
            sleep 0.5
        done
        sudo systemctl kill --signal=SIGKILL "$u" 2>/dev/null
        sudo systemctl reset-failed "$u" 2>/dev/null
    done
    [[ ${1:-} == purge ]] && sudo rm -rf "$PIN_ROOT"
    ! systemctl is-active --quiet northnarrow-agent
}

# The agent started again, as an operator does. Measured (30/11): the first
# start right after both units were stopped is refused now and then (exit
# 78, the agent's own read of its signing key denied); one a few seconds
# later goes through. That is noted each time — a finding, not hidden — and
# the start tried again twice, so what follows runs with the agent on.
bn_agent_on() {
    local try st
    for try in 1 2 3; do
        sudo systemctl reset-failed northnarrow-agent northnarrow-watchdog 2>/dev/null
        sudo systemctl start northnarrow-agent </dev/null && break
        st=$(systemctl show -p ExecMainStatus --value northnarrow-agent 2>/dev/null)
        bn_note "agent start $try refused (exit ${st:-?}): $(sudo journalctl --namespace=northnarrow -n 60 --no-pager -o cat 2>/dev/null </dev/null | grep -m1 -oE 'start refused gate="[a-z_]+"|reading [^ ]+: [A-Za-z ]+' | head -1)"
        ((try < 3)) || return 1
        sleep 5
    done
    sleep 3
    sudo systemctl start northnarrow-watchdog </dev/null
    sleep 10
}

# The agent back after a fault: its pid not <old>, active, for up to <secs>.
bn_wait_new_agent() { # <old pid> <secs>
    local i new
    for i in $(seq 1 "$2"); do
        new=$(agent_pid)
        if [[ -n $new && $new != "$1" ]] && systemctl is-active --quiet northnarrow-agent; then
            echo "$new"
            return 0
        fi
        sleep 1
    done
    return 1
}

# ── the measure ────────────────────────────────────────────────────────────
bn_mark() {
    A0=$(sudo cat "$ACT" 2>/dev/null | wc -l)
    D0=$(sudo cat "$DET" 2>/dev/null | wc -l)
    U0=$(sudo cat "$AUD" 2>/dev/null | wc -l)
    T0=$(date +%s)
}

bn_sampler_start() {
    python3 -I "$BN_DIR/benign.py" sample --out "$OUT/samples.txt" \
        --stop "$OUT/sample.stop" --interval 1 --max-secs 7200 </dev/null >/dev/null 2>&1 &
    SAMPLER=$!
}

bn_sampler_stop() {
    [[ -n ${SAMPLER:-} ]] || return 0
    touch "$OUT/sample.stop" 2>/dev/null
    local i
    for i in 1 2 3 4 5 6; do
        kill -0 "$SAMPLER" 2>/dev/null || break
        sleep 0.5
    done
    kill "$SAMPLER" 2>/dev/null
    wait "$SAMPLER" 2>/dev/null
    SAMPLER=""
}

# bn_step <name> <timeout-s> -- <cmd>…: rc, duration, the tail of a
# failure; the steps file has the benign corpus's layout (name, wall and
# monotonic ns at begin and end, rc, posture after) so its report
# attributes each record to a step. A shell function runs without the
# timeout (timeout(1) runs programs only): each one bounds its own waits.
bn_step() {
    local name=$1 to=$2
    shift 3
    local t0 m0 rc t1 m1 d
    t0=$(date +%s%N)
    m0=$(mono_ns)
    if [[ $(type -t "$1") == function ]]; then
        "$@" > "$OUT/step.log" 2>&1 </dev/null
    else
        timeout --kill-after=10 "$to" "$@" > "$OUT/step.log" 2>&1 </dev/null
    fi
    rc=$?
    t1=$(date +%s%N)
    m1=$(mono_ns)
    d=$(((m1 - m0) / 100000000))
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$t0" "$t1" "$m0" "$m1" "$rc" "$(posture)" >> "$STEPS"
    printf '  %-52s rc=%-3s %d.%d s\n' "$name" "$rc" $((d / 10)) $((d % 10))
    if ((rc != 0)); then
        tail -3 "$OUT/step.log" | cut -c1-200 | sed 's/^/     | /'
    fi
    return 0
}

# The health after the scenario: both units active (waiting up to 120 s for
# a respawn), the agent's pins in place, no capability missing from its
# signed manifest, not detect-only, every signed chain verifying, no
# failed unit.
bn_health() {
    local i a w n
    for i in $(seq 1 60); do
        a=$(systemctl is-active northnarrow-agent 2>/dev/null)
        w=$(systemctl is-active northnarrow-watchdog 2>/dev/null)
        [[ $a == active && $w == active ]] && break
        sleep 2
    done
    sleep 5
    # the pins, not `bpftool prog show`: a root bpftool handle on the
    # agent's programs is itself a signed High (NN-L-BPF-002), which the
    # measure would count
    n=$(sudo find "$PIN_ROOT" -mindepth 1 2>/dev/null </dev/null | wc -l)
    bn_admin
    timeout 600 sudo "$ADMIN" chain verify > "$OUT/chain.txt" 2>&1 </dev/null
    local crc=$?
    {
        echo "label=${BN_HEALTH_LABEL:-after the scenario}"
        echo "agent=$(systemctl is-active northnarrow-agent 2>/dev/null)"
        echo "watchdog=$(systemctl is-active northnarrow-watchdog 2>/dev/null)"
        echo "agent_pid=$(agent_pid)"
        echo "pins=$n"
        echo "chain_verify_rc=$crc"
        echo "chain_verify_tail=$(tail -2 "$OUT/chain.txt" | tr '\n\t' '  ' | cut -c1-240)"
        echo "failed_units=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | paste -sd, -)"
    } > "$OUT/health.txt"
    bn_status > "$OUT/status1.json"
    python3 -I -c 'import json, sys
d = json.loads(open(sys.argv[1]).read().splitlines()[-1])
print("detect_only=" + str(d.get("detect_only")).lower())
print("cap_missing=" + json.dumps((d.get("capabilities") or {}).get("missing")))
print("degradations=" + json.dumps(d.get("degradations"))[:300])' "$OUT/status1.json" >> "$OUT/health.txt" 2>/dev/null
}

# A health check in the middle of a scenario (after one fault of several):
# kept apart, and the scenario's health holds only if each one held.
bn_health_mid() { # <label>
    BN_HEALTH_LABEL=$1 bn_health
    { cat "$OUT/health.txt"; echo "--"; } >> "$OUT/mid-health.txt"
    echo "     health $1: $(grep -E '^(agent|watchdog|pins|chain_verify_rc|detect_only|cap_missing|failed_units)=' "$OUT/health.txt" | tr '\n' ' ')"
}

# The anti-tamper refusals in the agent's journal since the mark, each inode
# resolved to its path now (as the benign corpus does).
bn_refusals() {
    sudo journalctl --namespace=northnarrow -q -o cat -u northnarrow-agent --since "@$T0" 2>/dev/null </dev/null |
        grep -oE '`[^`]+` attempted [a-z_]+ on protected inode [0-9]+:[0-9]+' | sort | uniq -c > "$OUT/refusals.raw"
    : > "$OUT/refusals.tsv"
    local n who op ino path
    while read -r n who _ op _ _ _ ino; do
        path=$(sudo find / /run -xdev -inum "${ino#*:}" 2>/dev/null </dev/null | head -1)
        printf 'TSV\trefusal\t%s\t%s\t%s\t%s\t%s\n' "$SCEN" "$who" "$op" "${path:-$ino}" "$n" >> "$OUT/refusals.tsv"
    done < "$OUT/refusals.raw"
}

# The scenario's result: the chains after the mark through the corpus
# report, the refusals, the health, the samples → one JSON line.
bn_result() { # <rc>
    sleep 3
    sudo tail -n "+$((A0 + 1))" "$ACT" > "$OUT/actions.jsonl" 2>/dev/null
    sudo tail -n "+$((D0 + 1))" "$DET" > "$OUT/detections.jsonl" 2>/dev/null
    sudo tail -n "+$((U0 + 1))" "$AUD" > "$OUT/audit.jsonl" 2>/dev/null
    sudo journalctl --namespace=northnarrow -q -o short-unix -u northnarrow-agent --since "@$T0" 2>/dev/null </dev/null |
        grep -E 'POSTURE TRANSITION|raising ConfirmedIntrusion' > "$OUT/journal.txt"
    sudo chown -R "$LABUSER" "$OUT" 2>/dev/null
    python3 -I "$BN_DIR/../corpus/corpus-report.py" --corpus "$SCEN" --steps "$STEPS" \
        --actions "$OUT/actions.jsonl" --detections "$OUT/detections.jsonl" \
        --audit "$OUT/audit.jsonl" --journal "$OUT/journal.txt" > "$OUT/report.txt" 2>&1
    bn_refusals
    [[ -s $OUT/health.txt ]] || bn_health
    python3 -I "$BN_DIR/benign.py" result --scenario "$SCEN" --dir "$OUT" --run "$BN_RUN" \
        --guest "${NN_BENIGN_GUEST:-$(. /etc/os-release && echo "$ID$VERSION_ID")}" --kernel "$(uname -r)" \
        --agent "$(sudo "$AG" --version 2>/dev/null | head -1)" --rc "${1:-0}" >> "$RESULTS"
    python3 -I "$BN_DIR/benign.py" line --results "$RESULTS" --run "$BN_RUN" --scenario "$SCEN"
}

# The common end of a scenario: cleanup measured, health, result.
bn_finish() {
    bn_step cleanup 900 -- bn_cleanup_all
    bn_sampler_stop
    BN_DONE=1
    bn_health
    bn_result 0
    echo "== done benign $SCEN $(date -u +%FT%TZ) posture=$(posture)"
}

bn_cleanup_all() {
    bn_cleanup
    bn_pkg_purge
    sudo rm -rf "$W"
    sudo rmdir /srv/nn-benign 2>/dev/null
    true
}

# nn-bench (deploy/lab/overhead/nn-bench.c), root-owned outside /home: as
# root from a user-writable path the agent's R009 would kill it.
bn_bench_bin() {
    BENCH=$LIBEXEC/nn-bench
    local src=$BN_DIR/../overhead/nn-bench.c
    if ! sudo test -x "$BENCH" || [[ $src -nt $BENCH ]]; then
        sudo install -d -m 0755 "$LIBEXEC" &&
            sudo cc -O2 -o "$BENCH" "$src" </dev/null || return 1
    fi
}
