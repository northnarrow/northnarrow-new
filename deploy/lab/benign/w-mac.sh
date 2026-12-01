#!/usr/bin/env bash
# Lot 2.8a — workload: the host's mandatory access control at work beside
# the agent. SELinux (alma9: enforcing expected): restorecon over the
# agent's own paths and /etc, a policy rebuild (semodule -B), and the AVC
# denials of the run. AppArmor (Ubuntu): every profile reloaded 3 times
# (apparmor.service reload) and the DENIED lines of the run. The agent's
# own MAC context is recorded. Lab guests only; see benign-lib.sh.
# usage: w-mac.sh
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
bn_cleanup() { :; }
bn_init w-mac
since=$(date '+%m/%d/%Y %H:%M:%S')
t0=$(date +%s)
if command -v getenforce >/dev/null; then
    mode=$(getenforce 2>/dev/null)
    bn_note "SELinux: $mode; agent context $(ps -o label= -p "$(agent_pid)" 2>/dev/null)"
    [[ $mode == Enforcing ]] || bn_note "SELinux is not enforcing on this guest: the run measures it $mode"
    bn_step "restorecon -R the agent's paths" 600 -- sudo restorecon -R /usr/local/bin /etc/northnarrow /var/lib/northnarrow
    bn_step "restorecon -R /etc" 600 -- sudo restorecon -R /etc
    bn_step "semodule -B (policy rebuild)" 900 -- sudo semodule -B
    bn_step "setenforce 1 (unchanged)" 60 -- sudo setenforce 1
    n=$(sudo ausearch -m AVC,USER_AVC -ts "${since% *}" "${since#* }" 2>/dev/null </dev/null | grep -c 'type=AVC\|type=USER_AVC')
    sudo ausearch -m AVC,USER_AVC -ts "${since% *}" "${since#* }" 2>/dev/null </dev/null | grep -o 'comm="[^"]*"' | sort | uniq -c | head -5 > "$W/avc"
    bn_note "SELinux AVC denials during the run: $n $(tr '\n' ' ' < "$W/avc")"
    echo "{\"mac\":\"selinux\",\"mode\":\"$mode\",\"avc\":$n}" > "$OUT/extra.json"
elif command -v aa-status >/dev/null || [[ -d /sys/kernel/security/apparmor ]]; then
    loaded=$(sudo aa-status --profiled 2>/dev/null </dev/null || echo "?")
    bn_note "AppArmor: $loaded profiles loaded; agent's $(cat "/proc/$(agent_pid)/attr/current" 2>/dev/null)"
    reloads() { local i; for i in 1 2 3; do sudo systemctl reload apparmor.service || return 1; done; }
    bn_step "reload every AppArmor profile x3" 600 -- reloads
    bn_step "apparmor_parser -r of the loaded profiles' files" 600 -- sudo bash -c 'n=0; for f in /etc/apparmor.d/*; do [ -f "$f" ] || continue; apparmor_parser -r -W "$f" >/dev/null 2>&1 && n=$((n+1)); done; echo "$n reloaded"'
    n=$(sudo journalctl -k -q --since "@$t0" --no-pager 2>/dev/null </dev/null | grep -c 'apparmor="DENIED"')
    sudo journalctl -k -q --since "@$t0" --no-pager 2>/dev/null </dev/null | grep 'apparmor="DENIED"' | grep -o 'profile="[^"]*"' | sort | uniq -c | head -5 > "$W/aa"
    bn_note "AppArmor DENIED during the run: $n $(tr '\n' ' ' < "$W/aa")"
    echo "{\"mac\":\"apparmor\",\"profiles\":\"$loaded\",\"denied\":$n}" > "$OUT/extra.json"
else
    bn_note "neither SELinux nor AppArmor on this guest: nothing run"
fi
bn_finish
