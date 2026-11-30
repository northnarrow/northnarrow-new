#!/usr/bin/env bash
# Lot 2.8a — fault: the wall clock jumps. NTP off for the run; the clock
# set 2 h forward, back to the real time, 10 min backward, back again —
# 30 s at each with benign work (execs, a file written and read) — and NTP
# as it was. The real time is computed from the monotonic clock taken at
# the start, so the clock is put back whatever happens (the EXIT trap does
# it too). Lab guests only; see benign-lib.sh.
# usage: f-clock-jump.sh
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
SAVE=/var/tmp/nn-benign-clock.saved
bn_cleanup() {
    # put the clock back: wall = saved wall + monotonic elapsed
    if [[ -s $SAVE ]]; then
        local w m ntp now
        read -r w m ntp < "$SAVE"
        now=$(python3 -I -c "import time; print('%.3f' % ($w + (time.monotonic_ns() - $m) / 1e9))")
        sudo date -s "@$now" >/dev/null
        [[ $ntp == yes ]] && sudo timedatectl set-ntp true
        sudo rm -f "$SAVE"
    fi
    true
}
bn_init f-clock-jump
ntp=$(timedatectl show -p NTP --value 2>/dev/null || echo no)
python3 -I -c "import time; print('%.3f %d $ntp' % (time.time(), time.monotonic_ns()))" | sudo tee "$SAVE" >/dev/null
read -r WALL0 MONO0 _ < "$SAVE"
real_now() { python3 -I -c "import time; print('%.3f' % ($WALL0 + (time.monotonic_ns() - $MONO0) / 1e9))"; }
work() {
    local i
    for i in $(seq 1 300); do /bin/true; done
    date > "$W/stamp" && cat "$W/stamp" >/dev/null
    sleep 30
}
jump() { # <offset s from the real time>
    local t
    t=$(python3 -I -c "print('%.3f' % ($(real_now) + $1))")
    sudo date -s "@$t" >/dev/null && echo "clock now $(date -u +%FT%TZ)"
}
bn_step "NTP off" 60 -- sudo timedatectl set-ntp false
bn_step "clock +2 h" 60 -- jump 7200
bn_step "benign work at +2 h" 120 -- work
bn_step "clock back to the real time" 60 -- jump 0
bn_step "benign work" 120 -- work
bn_step "clock -10 min" 60 -- jump -600
bn_step "benign work at -10 min" 120 -- work
bn_step "clock back to the real time (2)" 60 -- jump 0
bn_step "NTP as it was ($ntp)" 60 -- bash -c "[ '$ntp' != yes ] || sudo timedatectl set-ntp true"
sudo rm -f "$SAVE"
bn_finish
