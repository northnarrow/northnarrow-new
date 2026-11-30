#!/usr/bin/env bash
# Lot 2.8a — workload: log rotation and scheduled jobs. 50 logs of 1 MiB
# rotated 5 times by logrotate (compress, copytruncate), the host's own
# logrotate.service, a burst of cron jobs (a /etc/cron.d drop-in of 10
# lines and the lab user's crontab, seen running twice) and 20 systemd
# timers. The cron daemon (cron / cronie) is installed for the run when the
# guest has none. Lab guests only; see benign-lib.sh.
# usage: w-logrotate-cron.sh
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
CRON=/etc/cron.d/nn-benign
bn_cleanup() {
    sudo rm -f "$CRON"
    crontab -r 2>/dev/null
    local u
    for u in $(systemctl list-units --all --plain --no-legend 'nn-benign-tm*' 2>/dev/null | awk '{print $1}'); do
        sudo systemctl stop "$u" >/dev/null 2>&1
    done
    true
}
bn_init w-logrotate-cron
if [[ $PM == apt ]]; then bn_pkg_install cron logrotate; else bn_pkg_install cronie logrotate; fi
for u in cron crond; do systemctl list-unit-files "$u.service" >/dev/null 2>&1 && sudo systemctl start "$u" 2>/dev/null; done
mkdir -p "$W/logs"
for i in $(seq 1 50); do head -c 1048576 /dev/urandom | base64 > "$W/logs/app$i.log"; done
printf '%s/logs/*.log {\n  su %s %s\n  rotate 3\n  size 1k\n  compress\n  copytruncate\n  missingok\n}\n' "$W" "$LABUSER" "$LABGROUP" > "$W/logrotate.conf"
rotations() {
    local i
    for i in 1 2 3 4 5; do
        sudo logrotate -f -s "$W/logrotate.state" "$W/logrotate.conf" || return 1
        for f in "$W"/logs/app*.log; do head -c 65536 /dev/urandom | base64 >> "$f"; done
    done
}
cron_burst() {
    local i stamp
    stamp=$(date +%s)
    : > "$W/cron.lines"
    for i in $(seq 1 10); do echo "* * * * * root /usr/bin/logger -t nn-benign-cron job$i" >> "$W/cron.lines"; done
    sudo install -m 0644 -o root -g root "$W/cron.lines" "$CRON" || return 1
    echo "* * * * * /usr/bin/logger -t nn-benign-cron user" | crontab - || return 1
    # two minutes of runs: 22 lines expected (10 + 1 per minute)
    local n=0 i
    for i in $(seq 1 40); do
        sleep 5
        n=$(sudo journalctl -q -t nn-benign-cron --since "@$stamp" --no-pager 2>/dev/null | wc -l)
        ((n >= 22)) && break
    done
    echo "cron lines: $n"
    ((n >= 22))
}
timers() {
    local i
    for i in $(seq 1 20); do sudo systemd-run --quiet --collect --on-active=5s --unit "nn-benign-tm$i" /bin/true || return 1; done
    sleep 15
}
bn_step "logrotate -f x5 (50 logs, compress, copytruncate)" 600 -- rotations
bn_step "the host's logrotate.service" 300 -- sudo systemctl start logrotate.service
bn_step "cron burst: 10 cron.d lines + a crontab, 2 minutes" 260 -- cron_burst
bn_step "20 systemd timers (--on-active)" 120 -- timers
bn_finish
