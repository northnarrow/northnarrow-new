#!/usr/bin/env bash
# Lot 2.8a — the syscall latency overhead: nn-bench
# (deploy/lab/overhead/nn-bench.c) with the agent off — both units stopped
# in a signed trusted-installer window and the pin root purged, so no hook
# of ours is attached — and on, alternated 3 times: getppid (no hook, the
# floor), open, exec and connect. Per call: the median ns/op of each phase
# and the overhead. Run it on an otherwise idle host. Lab guests only; see
# benign-lib.sh.
# usage: bench.sh [ROUNDS]
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
ROUNDS=${1:-3}
bn_guard bench
[[ $ROUNDS =~ ^[1-9]$ ]] || { echo "bench.sh: ROUNDS 1-9" >&2; exit 2; }
bn_cleanup() { systemctl is-active --quiet northnarrow-agent || bn_agent_on; true; }
bn_init bench
bn_step "build nn-bench (root-owned)" 300 -- bn_bench_bin
BENCH=$LIBEXEC/nn-bench
sudo install -d -m 0700 "$W/r"
: > "$W/raw"
measure() { # <phase>
    local w r
    for w in "getppid 3000000" "open 200000" "exec 2000" "connect 5000"; do
        # shellcheck disable=SC2086
        r=$(sudo "$BENCH" $w "$W/r" </dev/null) || return 1
        echo "$1 $r" >> "$W/raw"
    done
}
for r in $(seq 1 "$ROUNDS"); do
    bn_step "round $r: agent off (window, pins purged)" 300 -- bn_agent_off purge
    bn_step "round $r: measure off" 600 -- measure off
    bn_step "round $r: agent on" 300 -- bn_agent_on
    sleep 20
    bn_step "round $r: measure on" 600 -- measure on
done
python3 -I - "$W/raw" > "$OUT/extra.json" <<'PY'
import json, statistics, sys
rows = {}
for line in open(sys.argv[1]):
    f = line.split()
    if len(f) == 3:
        rows.setdefault(f[1], {"off": [], "on": []})[f[0]].append(float(f[2]))
bench = {}
for w, v in rows.items():
    if v["off"] and v["on"]:
        off, on = 1e9 / statistics.median(v["off"]), 1e9 / statistics.median(v["on"])
        bench[w] = {"off_ns": round(off, 1), "on_ns": round(on, 1), "overhead_pct": round((on - off) / off * 100, 1), "rounds": len(v["on"])}
print(json.dumps({"bench": bench}, sort_keys=True))
PY
cat "$OUT/extra.json"
bn_finish
