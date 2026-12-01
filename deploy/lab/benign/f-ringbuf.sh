#!/usr/bin/env bash
# Lot 2.8a — fault: the kernel rings saturated. nn-bench
# (deploy/lab/overhead/nn-bench.c, built root-owned outside /home) run 8 at
# a time for 60 s at most: opens, execs, connects and UDP sends, as root and
# as the lab user, far above any host's normal rate. The drops are allowed
# (the fault is a flood), counted by ring and by queue; what must hold is
# that no benign process is judged for it, the loss is visible in the
# status, and the agent stays healthy. Lab guests only; see benign-lib.sh.
# usage: f-ringbuf.sh
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
bn_cleanup() { :; }
bn_init f-ringbuf
bn_step "build nn-bench (root-owned)" 300 -- bn_bench_bin
BENCH=$LIBEXEC/nn-bench
install -d -m 0700 "$W/u"
sudo install -d -m 0700 "$W/r"
flood() {
    local pids=() p rc=0
    timeout 90 sudo "$BENCH" open 3000000 "$W/r" >/dev/null 2>&1 </dev/null & pids+=($!)
    timeout 90 sudo "$BENCH" open 3000000 "$W/r" >/dev/null 2>&1 </dev/null & pids+=($!)
    timeout 90 sudo "$BENCH" exec 30000 "$W/r" >/dev/null 2>&1 </dev/null & pids+=($!)
    timeout 90 sudo "$BENCH" connect 50000 "$W/r" >/dev/null 2>&1 </dev/null & pids+=($!)
    timeout 90 sudo "$BENCH" udp 3000000 "$W/r" >/dev/null 2>&1 </dev/null & pids+=($!)
    timeout 90 "$BENCH" open 3000000 "$W/u" >/dev/null 2>&1 </dev/null & pids+=($!)
    timeout 90 "$BENCH" wopen 1000000 "$W/u" >/dev/null 2>&1 </dev/null & pids+=($!)
    timeout 90 "$BENCH" exec 30000 "$W/u" >/dev/null 2>&1 </dev/null & pids+=($!)
    for p in "${pids[@]}"; do wait "$p" || rc=$((rc + 1)); done
    echo "$rc of ${#pids[@]} floods ended non-zero (124: stopped at 90 s)"
}
bn_step "flood: 8 x nn-bench at once, 90 s at most" 150 -- flood
bn_step "quiet 30 s (the agent drains)" 60 -- sleep 30
bn_finish
