#!/usr/bin/env bash
# Lot 2.8a — workload: a bounded fork/exec storm. 4 loops of 5 000 execs
# of /bin/true as the lab user, 20 000 through xargs -P 16, 2 000 short
# pipelines, 5 000 as root — each under its timeout. Lab guests only; see
# benign-lib.sh.
# usage: w-forkexec.sh
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
bn_cleanup() { :; }
bn_init w-forkexec
bn_step "4 x 5000 execs of /bin/true (user)" 300 -- bash -c 'for j in 1 2 3 4; do (for i in $(seq 5000); do /bin/true; done) & done; wait'
bn_step "20000 execs through xargs -P 16" 300 -- bash -c 'seq 20000 | xargs -P 16 -n 1 /bin/true'
bn_step "2000 short pipelines" 300 -- bash -c 'for i in $(seq 2000); do echo "$i" | sha1sum | cut -c1-4 >/dev/null; done'
bn_step "5000 execs of /bin/true (root)" 300 -- sudo bash -c 'for i in $(seq 5000); do /bin/true; done'
bn_finish
