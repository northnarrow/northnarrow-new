#!/usr/bin/env bash
# Lot 2.8a — workload: a package storm. A pinned set of small packages
# installed, reinstalled twice, upgraded (--only-upgrade / dnf upgrade of
# the set: whatever the mirror has newer), removed and installed again, and
# the package manager's metadata refreshed — apt (dpkg triggers, maintainer
# scripts) or dnf (rpm scriptlets). A package of the set the guest already
# had is reinstalled, never removed. Lab guests only; see benign-lib.sh.
# usage: w-pkg-storm.sh
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
APT_SET="tree jq rsync zip unzip bc lsof ed"
DNF_SET="tree jq rsync zip unzip bc lsof ed"
bn_cleanup() { :; }
bn_init w-pkg-storm
if [[ $PM == apt ]]; then SET=$APT_SET; else SET=$DNF_SET; fi
had=""
for p in $SET; do bn_have_pkg "$p" && had="$had $p"; done
bn_note "pinned set: $SET (already on the guest:${had:- none})"
storm_install() { bn_pkg_install $SET; }
storm_remove() { # only what this run installed
    [[ -n ${INSTALLED// /} ]] || return 0
    # shellcheck disable=SC2086
    case $PM in
        apt) sudo apt-get purge -y -qq $INSTALLED ;;
        dnf) sudo dnf -y -q remove $INSTALLED ;;
    esac
}
case $PM in
    apt)
        bn_step "apt-get update" 600 -- sudo apt-get update -qq
        bn_step "install the pinned set" 900 -- storm_install
        # shellcheck disable=SC2086
        bn_step "reinstall the set (1)" 900 -- sudo apt-get install -y -qq --reinstall $SET
        # shellcheck disable=SC2086
        bn_step "reinstall the set (2)" 900 -- sudo apt-get install -y -qq --reinstall $SET
        # shellcheck disable=SC2086
        bn_step "upgrade the set (--only-upgrade)" 900 -- sudo apt-get install -y -qq --only-upgrade $SET
        bn_step "remove what the run installed" 900 -- storm_remove
        bn_step "install the set again" 900 -- storm_install
        bn_step "man-db trigger (reinstall man-db)" 900 -- sudo apt-get install -y -qq --reinstall man-db
        bn_step "apt-get check + autoclean" 300 -- bash -c 'sudo apt-get check -qq && sudo apt-get autoclean -qq'
        ;;
    dnf)
        bn_step "dnf makecache" 600 -- sudo dnf -q makecache
        bn_step "install the pinned set" 900 -- storm_install
        # shellcheck disable=SC2086
        bn_step "reinstall the set (1)" 900 -- sudo dnf -y -q reinstall $SET
        # shellcheck disable=SC2086
        bn_step "reinstall the set (2)" 900 -- sudo dnf -y -q reinstall $SET
        # shellcheck disable=SC2086
        bn_step "upgrade the set (dnf upgrade)" 900 -- sudo dnf -y -q upgrade $SET
        bn_step "remove what the run installed" 900 -- storm_remove
        bn_step "install the set again" 900 -- storm_install
        bn_step "rpm --verify of the set" 300 -- bash -c "rpm -V $SET >/dev/null; true"
        bn_step "dnf clean packages" 300 -- sudo dnf -q clean packages
        ;;
    *) bn_note "no apt-get or dnf: nothing run" ;;
esac
bn_finish
