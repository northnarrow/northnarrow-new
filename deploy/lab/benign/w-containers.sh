#!/usr/bin/env bash
# Lot 2.8a — workload: container churn as root — the image pulled, 20 runs
# of a short command, 10 detached containers started and stopped, 3 builds
# (no cache) and their images removed. podman, or docker where it is the
# guest's engine; podman is installed (and removed after) when neither is.
# Only the containers and images named nn-benign* and the base image this
# run pulled are removed. Lab guests only; see benign-lib.sh.
# usage: w-containers.sh
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
BASE=docker.io/library/alpine:3.20
PULLED=/var/tmp/nn-benign-containers.pulled
engine() {
    if command -v podman >/dev/null; then echo podman; elif command -v docker >/dev/null; then echo docker; fi
}
bn_cleanup() {
    local e c
    e=$(engine)
    [[ -n $e ]] || return 0
    for c in $(sudo "$e" ps -a --format '{{.Names}}' 2>/dev/null | grep '^nn-benign'); do
        sudo "$e" rm -f "$c" >/dev/null 2>&1
    done
    for c in 1 2 3; do sudo "$e" rmi -f "localhost/nn-benign:$c" "nn-benign:$c" >/dev/null 2>&1; done
    if [[ -e $PULLED ]]; then
        sudo "$e" rmi -f "$BASE" >/dev/null 2>&1
        sudo rm -f "$PULLED"
    fi
    true
}
bn_init w-containers
E=$(engine)
if [[ -z $E ]]; then
    bn_pkg_install podman
    E=$(engine)
fi
[[ -n $E ]] || { bn_note "no container engine and podman could not be installed: nothing run"; bn_finish; exit 0; }
bn_note "engine: $E $(sudo "$E" --version 2>/dev/null | head -1)"
pull() {
    sudo "$E" image exists "$BASE" 2>/dev/null && return 0
    sudo "$E" image inspect "$BASE" >/dev/null 2>&1 && return 0
    sudo "$E" pull -q "$BASE" && sudo touch "$PULLED"
}
# The engine's default network, or none where the guest cannot make it (a
# kernel without the bridge module: netavark's "create bridge: Operation not
# supported" on AlmaLinux 9's cloud kernel without kernel-modules) — the
# churn is the containers', not their network's.
NET=()
net_probe() {
    local out
    out=$(timeout 120 sudo "$E" run --rm --name nn-benign-p "$BASE" true 2>&1 </dev/null) && return 0
    if grep -qiE 'netavark|create bridge|Operation not supported' <<<"$out"; then
        NET=(--network=none)
        bn_note "the engine's default network cannot be made here ($(head -1 <<<"$out" | cut -c1-120)): --network=none"
        sudo "$E" rm -f nn-benign-p >/dev/null 2>&1
        return 0
    fi
    echo "$out" | tail -3
    return 1
}
runs() { local i; for i in $(seq 1 20); do sudo "$E" run "${NET[@]}" --rm --name "nn-benign-r$i" "$BASE" sh -c 'echo hi; ls / >/dev/null' || return 1; done; }
detached() {
    local i
    for i in $(seq 1 10); do sudo "$E" run "${NET[@]}" -d --name "nn-benign-d$i" "$BASE" sleep 300 >/dev/null || return 1; done
    for i in $(seq 1 10); do sudo "$E" stop -t 1 "nn-benign-d$i" >/dev/null && sudo "$E" rm "nn-benign-d$i" >/dev/null || return 1; done
}
builds() {
    local i
    mkdir -p "$W/ctx"
    printf 'FROM %s\nRUN echo built > /built && apk --version >/dev/null 2>&1; true\nCMD ["cat", "/built"]\n' "$BASE" > "$W/ctx/Containerfile"
    for i in 1 2 3; do
        sudo "$E" build "${NET[@]}" -q --no-cache -t "nn-benign:$i" -f "$W/ctx/Containerfile" "$W/ctx" >/dev/null || return 1
        sudo "$E" run "${NET[@]}" --rm --name "nn-benign-b$i" "nn-benign:$i" >/dev/null || return 1
    done
}
rmi() { local i; for i in 1 2 3; do sudo "$E" rmi -f "nn-benign:$i" >/dev/null || return 1; done; }
bn_step "pull $BASE" 600 -- pull
net_probe
bn_step "20 x run --rm" 600 -- runs
bn_step "10 detached containers started, stopped, removed" 600 -- detached
bn_step "3 builds (no cache) and a run each" 900 -- builds
bn_step "remove the built images" 300 -- rmi
bn_finish
