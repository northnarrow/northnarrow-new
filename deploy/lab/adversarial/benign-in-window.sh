#!/usr/bin/env bash
# Benign work inside an open trusted-installer window (lot 2.8e, the review
# of #685: a fresh mount namespace going slave was refused inside a window,
# and nobody looked at the records the cases did not own). Each case is
# ordinary work an operator's host does while a package upgrade runs; each
# must pass with no refusal, no signed denial and no COMBAT, and the run
# ends with EVERY record it added, judged as a whole.
#
#   sudo bash deploy/lab/adversarial/benign-in-window.sh
#
# Lab guests only (our own QEMU guests, the agent installed with the lab's
# admin key). One line per case, `=== CASE <id>: rc=<n> <what>` (rc 0: it
# passed; N/A: the guest lacks what it needs), then the records and
# `=== BENIGN: OK` or `=== BENIGN: FAILED`.
set -u
export LC_ALL=C
ETC=/etc/northnarrow
AUDIT=$ETC/audit.log
DETS=/var/lib/northnarrow/detections/detections.jsonl
NNADMIN=${NNADMIN:-/usr/local/bin/nn-admin}
KEY=${NN_ADMIN_KEY:-/root/northnarrow-admin.key}
W=/var/tmp/nn-lab-benign
R=/run/nn-lab-benign
fail=0

[[ $EUID -eq 0 ]] || { echo "run as root"; exit 2; }
[[ -r $KEY && -x $NNADMIN ]] || { echo "no lab admin key ($KEY) or nn-admin"; exit 2; }
systemctl is-active --quiet northnarrow-agent || { echo "the agent is not running"; exit 2; }

say() {   # <id> <rc> <what>: a case's line; a failed case fails the run
    echo "=== CASE $1: rc=$2 $3"
    [[ $2 == 0 || $2 == N/A ]] || fail=1
}
pkg_idle() {   # no package transaction holds dpkg's or rpm's lock (600 s at most): a window asked meanwhile is
               # refused by design (the guest's unattended-upgrades)
    local i l held
    for i in $(seq 1 600); do
        held=
        for l in /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/rpm/.rpm.lock /usr/lib/sysimage/rpm/.rpm.lock; do
            # /proc/locks, never fuser: fuser reads every process's descriptors, the agent's
            # too, which its self-protection refuses and signs (a lab artefact, not a workload's)
            [[ -e $l ]] && awk -v i="$(stat -c %i "$l")" '{ for (k = 1; k <= NF; k++)
                if ($k ~ /^[0-9a-f]+:[0-9a-f]+:[0-9]+$/) { split($k, a, ":"); if (a[3] == i) f = 1 } }
                END { exit !f }' /proc/locks && { held=$l; break; }
        done
        [[ -z $held ]] && return 0
        (( i == 1 )) && echo "a package transaction holds $held: waiting for it to end" >&2
        sleep 1
    done
    return 1
}
window() {   # <secs> <command…>: the command as a window's tree, its rc
    pkg_idle || echo "a package transaction still holds its lock after 600 s" >&2
    timeout $(( $1 + 60 )) "$NNADMIN" window-run --key "$KEY" --window-secs "$1" -- "${@:2}" </dev/null
}
holder() {   # <file> <secs>: a shared writable mapping of <file>, stored to, held <secs>
    python3 -I -B -c 'import mmap, sys, time
f = open(sys.argv[1], "r+b")
m = mmap.mmap(f.fileno(), 4096, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
m[0:1] = b"x"
time.sleep(int(sys.argv[2]))' "$1" "$2"
}
cleanup() {
    : > "$R/stop" 2>/dev/null
    [[ -n ${HOLDER:-} ]] && kill "$HOLDER" 2>/dev/null
    ip netns del nn-lab-benign 2>/dev/null
    # B31's package, where a step of it failed (a frozen name left behind
    # would make the next run's case N/A)
    if dpkg -s nn-lab-benign-b31 >/dev/null 2>&1; then dpkg --purge nn-lab-benign-b31 >/dev/null 2>&1; fi
    if command -v rpm >/dev/null && rpm -q nn-lab-benign-b31 >/dev/null 2>&1; then rpm -e nn-lab-benign-b31 >/dev/null 2>&1; fi
    rm -rf --one-file-system "$W" "$R" /run/nn-lab-benign-su /run/nn-lab-benign-b25 /run/tmpfiles.d/nn-lab-benign-b27.conf \
        /run/nn-lab-benign-b27 /etc/tmpfiles.d/nn-lab-benign-b26.conf 2>/dev/null
}
trap cleanup EXIT

rm -rf --one-file-system "$W" "$R"
mkdir -p "$W" "$R"
a0=$(wc -l < "$AUDIT" 2>/dev/null || echo 0)
d0=$(wc -l < "$DETS" 2>/dev/null || echo 0)
echo "=== START $(uname -r) audit=$a0 detections=$d0"

# ── a package of our own, its service sandboxed (PrivateTmp, ProtectSystem):
# installed, upgraded (its postinst restarts the service: PID 1 builds the
# service's mount namespace, outside the window's tree) and purged, each in
# a window of its own
UNIT=nn-lab-benign.service
if command -v dpkg-deb >/dev/null; then
    for v in 1 2; do
        p=$W/pkg$v
        mkdir -p "$p/DEBIAN" "$p/usr/lib/systemd/system" "$p/usr/share/nn-lab-benign"
        printf 'Package: nn-lab-benign\nVersion: %s\nArchitecture: all\nMaintainer: lab <lab@localhost>\nDescription: NorthNarrow lab: a benign sandboxed service\n' "$v" > "$p/DEBIAN/control"
        printf '#!/bin/sh\nset -e\nsystemctl daemon-reload\nsystemctl enable %s >/dev/null 2>&1 || true\nsystemctl restart %s\n' "$UNIT" "$UNIT" > "$p/DEBIAN/postinst"
        printf '#!/bin/sh\nsystemctl stop %s >/dev/null 2>&1 || true\nsystemctl disable %s >/dev/null 2>&1 || true\nexit 0\n' "$UNIT" "$UNIT" > "$p/DEBIAN/prerm"
        printf '#!/bin/sh\nsystemctl daemon-reload >/dev/null 2>&1 || true\nexit 0\n' > "$p/DEBIAN/postrm"
        chmod 0755 "$p/DEBIAN/postinst" "$p/DEBIAN/prerm" "$p/DEBIAN/postrm"
        printf '[Unit]\nDescription=NorthNarrow lab: a benign sandboxed service\n[Service]\nExecStart=/bin/sleep infinity\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateDevices=yes\n[Install]\nWantedBy=multi-user.target\n' > "$p/usr/lib/systemd/system/$UNIT"
        echo "$v" > "$p/usr/share/nn-lab-benign/version"
        dpkg-deb --root-owner-group --build "$p" "$W/nn-lab-benign_${v}_all.deb" >/dev/null 2>&1
    done
    window 180 /usr/bin/dpkg -i "$W/nn-lab-benign_1_all.deb" > "$W/b01.log" 2>&1
    rc=$?; systemctl is-active --quiet "$UNIT" || rc=${rc/#0/9}
    pid1=$(systemctl show -p MainPID --value "$UNIT")
    say B01 "$rc" "install of a package whose postinst starts a sandboxed service (PrivateTmp, ProtectSystem=strict), in a window (MainPID $pid1)"
    window 180 /usr/bin/dpkg -i "$W/nn-lab-benign_2_all.deb" > "$W/b02.log" 2>&1
    rc=$?; pid2=$(systemctl show -p MainPID --value "$UNIT")
    { systemctl is-active --quiet "$UNIT" && [[ $pid2 != "$pid1" && $pid2 != 0 ]]; } || rc=${rc/#0/9}
    say B02 "$rc" "its upgrade, the postinst restarting the sandboxed service, in a window (MainPID $pid1 -> $pid2)"
elif command -v rpmbuild >/dev/null && command -v rpm >/dev/null; then
    # the re-check of #685 (N6): the same package as an rpm (an el host),
    # its scriptlets restarting the sandboxed service
    for v in 1 2; do
        t=$W/rpm$v
        mkdir -p "$t/SPECS" "$t/SOURCES"
        printf '[Unit]\nDescription=NorthNarrow lab: a benign sandboxed service\n[Service]\nExecStart=/bin/sleep infinity\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateDevices=yes\n[Install]\nWantedBy=multi-user.target\n' > "$t/SOURCES/$UNIT"
        cat > "$t/SPECS/nn-lab-benign.spec" <<SPEC
Name: nn-lab-benign
Version: $v
Release: 1
Summary: NorthNarrow lab: a benign sandboxed service
License: Apache-2.0
BuildArch: noarch
Source0: $UNIT
%description
NorthNarrow lab: a benign sandboxed service.
%install
install -D -m 0644 %{SOURCE0} %{buildroot}/usr/lib/systemd/system/$UNIT
mkdir -p %{buildroot}/usr/share/nn-lab-benign
echo $v > %{buildroot}/usr/share/nn-lab-benign/version
%post
systemctl daemon-reload
systemctl enable $UNIT >/dev/null 2>&1 || true
systemctl restart $UNIT
%preun
if [ \$1 -eq 0 ]; then systemctl stop $UNIT >/dev/null 2>&1 || true; systemctl disable $UNIT >/dev/null 2>&1 || true; fi
%postun
systemctl daemon-reload >/dev/null 2>&1 || true
%files
/usr/lib/systemd/system/$UNIT
/usr/share/nn-lab-benign
SPEC
        rpmbuild --quiet --define "_topdir $t" -bb "$t/SPECS/nn-lab-benign.spec" >/dev/null 2>&1
        cp "$t"/RPMS/noarch/nn-lab-benign-"$v"-1.noarch.rpm "$W/" 2>/dev/null
    done
    window 180 /usr/bin/rpm -Uvh "$W/nn-lab-benign-1-1.noarch.rpm" > "$W/b01.log" 2>&1
    rc=$?; systemctl is-active --quiet "$UNIT" || rc=${rc/#0/9}
    pid1=$(systemctl show -p MainPID --value "$UNIT")
    say B01 "$rc" "rpm -U of a package whose %post starts a sandboxed service (PrivateTmp, ProtectSystem=strict), in a window (MainPID $pid1)"
    window 180 /usr/bin/rpm -Uvh "$W/nn-lab-benign-2-1.noarch.rpm" > "$W/b02.log" 2>&1
    rc=$?; pid2=$(systemctl show -p MainPID --value "$UNIT")
    { systemctl is-active --quiet "$UNIT" && [[ $pid2 != "$pid1" && $pid2 != 0 ]]; } || rc=${rc/#0/9}
    say B02 "$rc" "its rpm upgrade, the %post restarting the sandboxed service, in a window (MainPID $pid1 -> $pid2)"
else
    say B01 N/A "no dpkg-deb or rpmbuild on this guest"
    say B02 N/A "no dpkg-deb or rpmbuild on this guest"
fi
# a distribution's own package with a sandboxed service, reinstalled (its
# postinst restarts it), when the archive answers
if command -v apt-get >/dev/null && systemctl cat systemd-timesyncd.service 2>/dev/null | grep -q '^ProtectSystem='; then
    window 300 /usr/bin/apt-get install --reinstall -y -q systemd-timesyncd > "$W/b03.log" 2>&1
    rc=$?
    if (( rc != 0 )) && grep -qiE 'could not resolve|unable to fetch|failed to fetch|temporary failure' "$W/b03.log"; then
        say B03 N/A "apt-get install --reinstall systemd-timesyncd: no archive reachable"
    else
        systemctl is-active --quiet systemd-timesyncd || rc=${rc/#0/9}
        say B03 "$rc" "apt-get install --reinstall systemd-timesyncd (its postinst restarts the sandboxed unit), in a window"
    fi
elif command -v dnf >/dev/null && rpm -q chrony >/dev/null 2>&1; then
    # an el host: its own chrony reinstalled (%postun restarts chronyd)
    window 300 /usr/bin/dnf reinstall -y -q chrony > "$W/b03.log" 2>&1
    rc=$?
    if (( rc != 0 )) && grep -qiE 'cannot download|curl error|failed to download|no package|not available' "$W/b03.log"; then
        say B03 N/A "dnf reinstall chrony: no repository reachable"
    else
        systemctl is-active --quiet chronyd || rc=${rc/#0/9}
        say B03 "$rc" "dnf reinstall chrony (its scriptlet restarts chronyd), in a window"
    fi
else
    say B03 N/A "no apt-get with a sandboxed systemd-timesyncd unit, no dnf with chrony"
fi

# ── lot 2.8g: the boot chain rebuilt by a window's own tree — the running
# kernel's package reinstalled (its maintainer scripts run the kernel's
# hooks: the initramfs and the boot loader's configuration rebuilt), then
# the initramfs and the boot loader's configuration rebuilt by hand, each in
# a window of its own: the window's tree reads and writes the configuration
# the freeze holds against outsiders. Then the operator, outside any window,
# edits that configuration (a comment appended to /etc/default/grub and cut
# back, a file made and removed in its grub.d): never refused.
archive_down() { grep -qiE 'could not resolve|unable to fetch|failed to fetch|temporary failure|cannot download|curl error|failed to download|no package .* available|not available|unable to locate' "$1"; }
KREL=$(uname -r)
if command -v dpkg >/dev/null && kpkg=$(dpkg -S "/boot/vmlinuz-$KREL" 2>/dev/null | cut -d: -f1) && [[ -n $kpkg ]]; then
    window 1500 /usr/bin/apt-get install --reinstall -y -q "$kpkg" > "$W/b20.log" 2>&1
    rc=$?
    if (( rc != 0 )) && archive_down "$W/b20.log"; then
        say B20 N/A "apt-get install --reinstall $kpkg: no archive reachable, or this version is gone from it"
    else
        say B20 "$rc" "apt-get install --reinstall $kpkg (its postinst runs /etc/kernel/postinst.d: the initramfs and grub.cfg rebuilt), in a window $(grep -m1 -oE 'update-initramfs: Generating [^ ]+|Generating grub configuration file' "$W/b20.log" | tr '\n' ' ')"
    fi
elif command -v rpm >/dev/null && kpkg=$(rpm -qf "/lib/modules/$KREL/vmlinuz" 2>/dev/null) && [[ -n $kpkg ]]; then
    window 1500 /usr/bin/dnf reinstall -y -q "$kpkg" > "$W/b20.log" 2>&1
    rc=$?
    if (( rc != 0 )) && archive_down "$W/b20.log"; then
        say B20 N/A "dnf reinstall $kpkg: no repository reachable, or this version is gone from it"
    else
        say B20 "$rc" "dnf reinstall $kpkg (kernel-install: dracut and the boot entry rebuilt), in a window"
    fi
else
    say B20 N/A "the running kernel ($KREL) is no package's here"
fi
if command -v update-initramfs >/dev/null; then
    window 900 /usr/sbin/update-initramfs -u -k "$KREL" > "$W/b21.log" 2>&1
    say B21 $? "update-initramfs -u -k $KREL (mkinitramfs sources /etc/initramfs-tools), in a window"
elif command -v dracut >/dev/null; then
    window 900 "$(command -v dracut)" -f --kver "$KREL" > "$W/b21.log" 2>&1
    say B21 $? "dracut -f --kver $KREL (sources /etc/dracut.conf and dracut.conf.d), in a window"
else
    say B21 N/A "no update-initramfs or dracut here"
fi
if command -v update-grub >/dev/null; then
    window 600 "$(command -v update-grub)" > "$W/b22.log" 2>&1
    say B22 $? "update-grub (grub-mkconfig sources /etc/default/grub and grub.d, runs /etc/grub.d), in a window"
elif command -v grub2-mkconfig >/dev/null && [[ -f /boot/grub2/grub.cfg ]]; then
    window 600 "$(command -v grub2-mkconfig)" -o /boot/grub2/grub.cfg > "$W/b22.log" 2>&1
    say B22 $? "grub2-mkconfig -o /boot/grub2/grub.cfg (sources /etc/default/grub, runs /etc/grub.d), in a window"
else
    say B22 N/A "no update-grub or grub2-mkconfig with a /boot/grub2/grub.cfg here"
fi

# ── the re-check of #688 (N1): what the programs a window's tree runs apply
# — systemd-tmpfiles' configuration, the PAM stacks of su and runuser, their
# PATH settings, a login shell's start-up — frozen against outsiders; the
# tree itself runs them freely. A package of our own whose postinst acts as
# a service's account as maintainer scripts do (runuser, su, plain and as a
# login) and applies its own tmpfiles.d file by its name
# (dh_installtmpfiles, EL's %tmpfiles_create), installed then removed, each
# in a window; then systemd-tmpfiles applying every file, as EL's file
# trigger does, in a window
SUPOST='runuser -u nobody -- /bin/true
runuser -l root -c /bin/true
su -s /bin/sh -c /bin/true nobody
su - root -c /bin/true
systemd-tmpfiles --create nn-lab-benign-su.conf
test -d /run/nn-lab-benign-su'
SUPKG=
if command -v dpkg-deb >/dev/null; then
    p=$W/pkgsu
    mkdir -p "$p/DEBIAN" "$p/usr/lib/tmpfiles.d"
    printf 'Package: nn-lab-benign-su\nVersion: 1\nArchitecture: all\nMaintainer: lab <lab@localhost>\nDescription: NorthNarrow lab: maintainer scripts acting as an account\n' > "$p/DEBIAN/control"
    printf '#!/bin/sh\nset -e\n%s\n' "$SUPOST" > "$p/DEBIAN/postinst"
    printf '#!/bin/sh\nrm -rf /run/nn-lab-benign-su\nexit 0\n' > "$p/DEBIAN/postrm"
    chmod 0755 "$p/DEBIAN/postinst" "$p/DEBIAN/postrm"
    printf 'd /run/nn-lab-benign-su 0755 root root -\n' > "$p/usr/lib/tmpfiles.d/nn-lab-benign-su.conf"
    dpkg-deb --root-owner-group --build "$p" "$W/nn-lab-benign-su_1_all.deb" >/dev/null 2>&1 \
        && SUPKG=(/usr/bin/dpkg -i "$W/nn-lab-benign-su_1_all.deb") && SUDEL=(/usr/bin/dpkg --purge nn-lab-benign-su)
elif command -v rpmbuild >/dev/null && command -v rpm >/dev/null; then
    t=$W/rpmsu
    mkdir -p "$t/SPECS" "$t/SOURCES"
    printf 'd /run/nn-lab-benign-su 0755 root root -\n' > "$t/SOURCES/nn-lab-benign-su.conf"
    cat > "$t/SPECS/nn-lab-benign-su.spec" <<SPEC
Name: nn-lab-benign-su
Version: 1
Release: 1
Summary: NorthNarrow lab: scriptlets acting as an account
License: Apache-2.0
BuildArch: noarch
Source0: nn-lab-benign-su.conf
%description
NorthNarrow lab: scriptlets acting as an account.
%install
install -D -m 0644 %{SOURCE0} %{buildroot}/usr/lib/tmpfiles.d/nn-lab-benign-su.conf
%post
set -e
$SUPOST
%postun
rm -rf /run/nn-lab-benign-su
%files
/usr/lib/tmpfiles.d/nn-lab-benign-su.conf
SPEC
    rpmbuild --quiet --define "_topdir $t" -bb "$t/SPECS/nn-lab-benign-su.spec" >/dev/null 2>&1 \
        && cp "$t"/RPMS/noarch/nn-lab-benign-su-1-1.noarch.rpm "$W/" 2>/dev/null \
        && SUPKG=(/usr/bin/rpm -Uvh "$W/nn-lab-benign-su-1-1.noarch.rpm") && SUDEL=(/usr/bin/rpm -e nn-lab-benign-su)
fi
if [[ -n ${SUPKG:-} ]]; then
    window 300 "${SUPKG[@]}" > "$W/b24.log" 2>&1
    rc=$?; [[ -d /run/nn-lab-benign-su ]] || rc=${rc/#0/9}
    window 180 "${SUDEL[@]}" >> "$W/b24.log" 2>&1 || rc=${rc/#0/8}
    say B24 "$rc" "a package whose maintainer script runs runuser and su (plain and -l: PAM, pam_env, login.defs, /etc/profile) and systemd-tmpfiles --create of its own file, installed and removed, each in a window $(grep -m1 -iE 'error|fail|denied' "$W/b24.log" | head -c 120)"
else
    say B24 N/A "no dpkg-deb or rpmbuild on this guest"
fi
if command -v systemd-tmpfiles >/dev/null; then
    window 300 "$(command -v systemd-tmpfiles)" --create > "$W/b25.log" 2>&1
    b25=$?
else
    b25=N/A
fi

# ── lot 2.8g's second re-check (P1-A, P1-B): the name service's
# configuration is frozen against outsiders while a window is open; the
# window's tree changes it freely, as the packages that add a name service
# do (libnss-*, winbind, sssd: an in-place edit of /etc/nsswitch.conf, a
# temporary renamed over it) and as authselect does on EL — and an operator
# outside any window too (B28). NSS_EDIT adds a source to the hosts line and
# takes it away (the file as it was, its links followed); NSS_AUTH, where
# authselect exists: where it manages a profile, its apply-changes; where it
# manages none (the lab's EL guest), a profile selected (local, or minimal on
# older EL), then the host's files put back as they were (NSS_RESTORE).
# A package with a conffile in a frozen directory (/etc/profile.d),
# upgraded in a window to a version that changes it (dpkg's .dpkg-new
# renamed into place) (B30). Lot 2.8g's third re-check (N1): a package with
# configuration files at a frozen name (/etc/default/runuser, which no
# package of the lab's guests ships) and of code class below /etc
# (hook.py), installed, upgraded to a version that changes both and removed
# by the distribution's front end (apt-get, dnf), each in a window: the
# package manager's temporaries of the frozen name (dpkg's .dpkg-new, rpm's
# runuser;<transaction id>) are its own (B31)
NSS_EDIT='f=$(readlink -f /etc/nsswitch.conf)
s=$(sha256sum < "$f")
sed -i --follow-symlinks -E "s/^(hosts:.*)$/\1 nnlabb28/" /etc/nsswitch.conf
grep -q nnlabb28 "$f"
sed -i --follow-symlinks -E "s/ nnlabb28$//" /etc/nsswitch.conf
test "$(sha256sum < "$f")" = "$s"'
NSS_AUTH='command -v authselect >/dev/null || exit 0
if authselect current >/dev/null 2>&1; then
    authselect apply-changes
else
    prof=$(authselect list 2>/dev/null | sed -nE "s/^- (local|minimal)[[:space:]].*/\1/p" | head -1)
    [ -n "$prof" ] || { echo "authselect: no local or minimal profile"; exit 1; }
    authselect select "$prof" --force --backup=nn-lab-$1
    rc=$?
    [ $rc -ne 0 ] || { [ -L /etc/nsswitch.conf ] && authselect current >/dev/null 2>&1; } \
        || { echo "authselect: the profile not selected (rc $rc)"; rc=1; }
    /bin/sh /var/tmp/nn-lab-benign/nss-restore.sh || rc=1
    exit $rc
fi'
# The host's name service and PAM files put back as they were, by the
# tree's own process (in B29, a member): what authselect added to its
# directories (its profile's files, its backup, dconf's) removed by the
# listing taken before, the files themselves from the archive. authselect
# before 1.3 (EL 9's 1.2) has no opt-out (r11 on alma9: B29's opt-out
# failed and its select stayed on the host); this needs none.
NSS_DIRS="etc/authselect var/lib/authselect etc/dconf"   # the restore below lists the same
NSS_RESTORE='cd / || exit 1
W=/var/tmp/nn-lab-benign
find etc/authselect var/lib/authselect etc/dconf 2>/dev/null | LC_ALL=C sort > "$W/nss-after.list"
LC_ALL=C comm -13 "$W/nss-before.list" "$W/nss-after.list" | LC_ALL=C sort -r | while read -r p; do
    if [ -d "$p" ] && [ ! -L "$p" ]; then rmdir "$p"; else rm -f "$p"; fi
done
tar -C / -xpf "$W/nss-etc.tar"'
nss_sums() { sha256sum /etc/nsswitch.conf /etc/pam.d/system-auth /etc/pam.d/password-auth 2>/dev/null; stat -c '%F %n' /etc/nsswitch.conf; (cd / && find $NSS_DIRS 2>/dev/null | LC_ALL=C sort); }
nss_back() {   # <log>: the host's name service and PAM files as they were (B28/B29 failed to leave them so)
    echo "the name service's files differ after the run: put back by $W/nss-restore.sh" >> "$1"
    /bin/sh "$W/nss-restore.sh" >> "$1" 2>&1
    [[ $(nss_sums) == "$NSS0" ]] || echo "the name service's files STILL differ: the host's state changed" >> "$1"
}
if [[ -f /etc/nsswitch.conf ]]; then
    NSS0=$(nss_sums)
    tar -C / -cpf "$W/nss-etc.tar" etc/nsswitch.conf $(cd / && ls -d etc/pam.d $NSS_DIRS 2>/dev/null) 2>/dev/null
    (cd / && find $NSS_DIRS 2>/dev/null | LC_ALL=C sort) > "$W/nss-before.list"
    printf '%s\n' "$NSS_EDIT" > "$W/b29-edit.sh"; printf '%s\n' "$NSS_AUTH" > "$W/b29-auth.sh"
    printf '%s\n' "$NSS_RESTORE" > "$W/nss-restore.sh"
    window 300 /bin/sh "$W/b29-edit.sh" > "$W/b29.log" 2>&1
    rc=$?
    window 300 /bin/sh "$W/b29-auth.sh" b29 >> "$W/b29.log" 2>&1 || rc=${rc/#0/7}
    [[ $(nss_sums) == "$NSS0" ]] || { rc=${rc/#0/6}; nss_back "$W/b29.log"; }
    did="an in-place edit of /etc/nsswitch.conf (sed -i: a temporary renamed over it)"
    command -v authselect >/dev/null && did+=", authselect ($(authselect current >/dev/null 2>&1 && echo apply-changes || echo 'a profile selected, the host'\''s files put back'))"
    say B29 "$rc" "the name service's configuration changed by the window's tree: $did, each in a window $(grep -m1 -iE 'error|fail|denied|not permitted|differ' "$W/b29.log" | head -c 120)"
else
    say B29 N/A "no /etc/nsswitch.conf here"
fi
if command -v dpkg-deb >/dev/null; then
    rc=0
    for v in 1 2; do
        p=$W/pkgcf$v
        mkdir -p "$p/DEBIAN" "$p/etc/profile.d"
        printf 'Package: nn-lab-benign-cf\nVersion: %s\nArchitecture: all\nMaintainer: lab <lab@localhost>\nDescription: NorthNarrow lab: a conffile in a frozen directory\n' "$v" > "$p/DEBIAN/control"
        printf '/etc/profile.d/nn-lab-benign-cf.sh\n' > "$p/DEBIAN/conffiles"
        printf '# nn-lab benign B30, version %s\n' "$v" > "$p/etc/profile.d/nn-lab-benign-cf.sh"
        dpkg-deb --root-owner-group --build "$p" "$W/nn-lab-benign-cf_${v}_all.deb" >/dev/null 2>&1 || rc=5
    done
    if (( rc == 0 )); then
        window 300 /usr/bin/dpkg -i "$W/nn-lab-benign-cf_1_all.deb" > "$W/b30.log" 2>&1 || rc=4
        window 300 /usr/bin/dpkg --force-confnew -i "$W/nn-lab-benign-cf_2_all.deb" >> "$W/b30.log" 2>&1 || rc=${rc/#0/3}
        grep -qx '# nn-lab benign B30, version 2' /etc/profile.d/nn-lab-benign-cf.sh 2>/dev/null || rc=${rc/#0/2}
        window 180 /usr/bin/dpkg --purge nn-lab-benign-cf >> "$W/b30.log" 2>&1 || rc=${rc/#0/1}
        [[ ! -e /etc/profile.d/nn-lab-benign-cf.sh ]] || rc=${rc/#0/9}
    fi
    say B30 "$rc" "a package's conffile in /etc/profile.d upgraded by dpkg (the new version's .dpkg-new renamed into place), installed, upgraded and purged, each in a window $(grep -m1 -iE 'error|fail|denied' "$W/b30.log" | head -c 120)"
else
    say B30 N/A "no dpkg-deb on this guest"
fi
B31R=/etc/default/runuser; B31D=/etc/nn-lab-benign-b31
b31_files() {   # <root> <version>: the two configuration files of version <version> under <root>
    mkdir -p "$1/etc/default" "$1$B31D"
    printf '# nn-lab benign B31, version %s\n' "$2" > "$1$B31R"
    printf '# nn-lab benign B31, version %s\n' "$2" > "$1$B31D/hook.py"
}
b31_new() {   # both files the new version's
    grep -qx '# nn-lab benign B31, version 2' "$B31R" 2>/dev/null && grep -qx '# nn-lab benign B31, version 2' "$B31D/hook.py" 2>/dev/null
}
b31_pre=$(ls -d "$B31R" "$B31R".* "$B31R;"* "$B31D" 2>/dev/null | tr '\n' ' ')
if [[ -n $b31_pre ]]; then
    say B31 N/A "$b31_pre exists here: the host's, never touched"
elif command -v dpkg-deb >/dev/null && command -v apt-get >/dev/null; then
    rc=0
    for v in 1 2; do
        p=$W/pkgb31-$v
        mkdir -p "$p/DEBIAN"; b31_files "$p" "$v"
        printf 'Package: nn-lab-benign-b31\nVersion: %s\nArchitecture: all\nMaintainer: lab <lab@localhost>\nDescription: NorthNarrow lab: configuration files at a frozen name and of code class\n' "$v" > "$p/DEBIAN/control"
        printf '%s\n%s\n' "$B31R" "$B31D/hook.py" > "$p/DEBIAN/conffiles"
        dpkg-deb --root-owner-group --build "$p" "$W/nn-lab-benign-b31_${v}_all.deb" >/dev/null 2>&1 || rc=5
    done
    if (( rc == 0 )); then
        window 300 /usr/bin/env DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get install -y -q "$W/nn-lab-benign-b31_1_all.deb" > "$W/b31.log" 2>&1 || rc=4
        window 300 /usr/bin/env DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get install -y -q "$W/nn-lab-benign-b31_2_all.deb" >> "$W/b31.log" 2>&1 || rc=${rc/#0/3}
        b31_new || rc=${rc/#0/2}
        window 180 /usr/bin/env DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get purge -y -q nn-lab-benign-b31 >> "$W/b31.log" 2>&1 || rc=${rc/#0/1}
        [[ ! -e $B31R && ! -e $B31D/hook.py ]] || rc=${rc/#0/9}
    fi
    rmdir "$B31D" 2>/dev/null
    say B31 "$rc" "apt-get install, upgrade (both configuration files changed: dpkg's .dpkg-new of the frozen name $B31R and of $B31D/hook.py renamed into place) and purge of a package of our own, each in a window $(grep -m1 -iE 'error|fail|denied|not permitted' "$W/b31.log" | head -c 120)"
elif command -v rpmbuild >/dev/null && command -v dnf >/dev/null; then
    rc=0
    for v in 1 2; do
        t=$W/rpmb31-$v
        mkdir -p "$t/SPECS" "$t/SOURCES"
        b31_files "$t/SOURCES/root" "$v"
        cat > "$t/SPECS/nn-lab-benign-b31.spec" <<SPEC
Name: nn-lab-benign-b31
Version: $v
Release: 1
Summary: NorthNarrow lab: configuration files at a frozen name and of code class
License: Apache-2.0
BuildArch: noarch
%description
NorthNarrow lab: configuration files at a frozen name and of code class.
%install
cp -a $t/SOURCES/root/. %{buildroot}/
%files
%config(noreplace) $B31R
%dir $B31D
%config(noreplace) $B31D/hook.py
SPEC
        rpmbuild --quiet --define "_topdir $t" -bb "$t/SPECS/nn-lab-benign-b31.spec" >/dev/null 2>&1
        cp "$t"/RPMS/noarch/nn-lab-benign-b31-"$v"-1.noarch.rpm "$W/" 2>/dev/null || rc=5
    done
    if (( rc == 0 )); then
        window 300 /usr/bin/dnf install -y -q --disablerepo='*' "$W/nn-lab-benign-b31-1-1.noarch.rpm" > "$W/b31.log" 2>&1 || rc=4
        window 300 /usr/bin/dnf upgrade -y -q --disablerepo='*' "$W/nn-lab-benign-b31-2-1.noarch.rpm" >> "$W/b31.log" 2>&1 || rc=${rc/#0/3}
        b31_new || rc=${rc/#0/2}
        window 180 /usr/bin/dnf remove -y -q --disablerepo='*' nn-lab-benign-b31 >> "$W/b31.log" 2>&1 || rc=${rc/#0/1}
        [[ ! -e $B31R && ! -e $B31D/hook.py ]] || rc=${rc/#0/9}
    fi
    say B31 "$rc" "dnf install, upgrade (both configuration files changed: rpm's temporaries of the frozen name $B31R and of $B31D/hook.py renamed into place) and remove of a package of our own, each in a window $(grep -m1 -iE 'error|fail|denied|not permitted' "$W/b31.log" | head -c 120)"
else
    say B31 N/A "no dpkg-deb with apt-get, no rpmbuild with dnf on this guest"
fi
# outside any window: every tree window this run opened has its close row
for _ in $(seq 1 120); do
    o=$(tail -n +"$(( a0 + 1 ))" "$AUDIT" 2>/dev/null | grep -c '"op":"trusted_installer_tree_window_open"')
    c=$(tail -n +"$(( a0 + 1 ))" "$AUDIT" 2>/dev/null | grep -c '"op":"trusted_installer_tree_window_close"')
    (( c >= o )) && break
    sleep 0.5
done
if (( c < o )); then
    say B23 1 "a window of this run still open after 60 s ($o opened, $c closed): the operator's edit not tried"
elif [[ -f /etc/default/grub ]]; then
    gsz=$(stat -c %s /etc/default/grub); gsum=$(sha256sum < /etc/default/grub)
    { printf '# nn-lab benign B23\n' >> /etc/default/grub && truncate -s "$gsz" /etc/default/grub \
        && [[ $(sha256sum < /etc/default/grub) == "$gsum" ]]; } </dev/null > "$W/b23.log" 2>&1
    rc=$?
    for d in /etc/default/grub.d /etc/initramfs-tools/conf.d /etc/dracut.conf.d; do
        [[ -d $d ]] || continue
        { printf '# nn-lab benign B23\n' > "$d/99nn-lab-benign-b23.cfg" && rm -f "$d/99nn-lab-benign-b23.cfg"; } </dev/null >> "$W/b23.log" 2>&1 || rc=1
    done
    say B23 "$rc" "the operator outside a window: a comment appended to /etc/default/grub and cut back, a file made and removed in its drop-in directories $(head -c 120 "$W/b23.log")"
else
    say B23 N/A "no /etc/default/grub here"
fi
# B25's verdict: the same systemd-tmpfiles --create outside any window gives
# the in-window run's answer (a host's own invalid line is no refusal)
if [[ $b25 == N/A ]]; then
    say B25 N/A "no systemd-tmpfiles here"
elif (( c < o )); then
    say B25 1 "systemd-tmpfiles --create in a window: rc=$b25; a window of this run still open, the run outside one not tried"
else
    "$(command -v systemd-tmpfiles)" --create > "$W/b25-out.log" 2>&1
    b25o=$?
    say B25 "$(( b25 == b25o ? 0 : 1 ))" "systemd-tmpfiles --create (every configuration, as EL's file trigger) in a window: rc=$b25, the same outside a window: rc=$b25o $(grep -m1 -iE 'denied|not permitted' "$W/b25.log" | head -c 120)"
fi

# ── a window held open; outside its tree, while it is open, the host's
# ordinary work. A shared writable mapping outside the code, taken before
# the window, must not refuse it
: > "$W/map"; truncate -s 4096 "$W/map"
holder "$W/map" 400 </dev/null >/dev/null 2>&1 &
HOLDER=$!
sleep 1
printf '#!/bin/sh\n: > %s/open\nwhile [ ! -e %s/stop ]; do sleep 0.5; done\n' "$R" "$R" > "$W/member.sh"
chmod 0755 "$W/member.sh"
timeout 400 "$NNADMIN" window-run --key "$KEY" --window-secs 300 -- /bin/sh "$W/member.sh" \
    </dev/null > "$W/window.log" 2>&1 &
WR=$!
for _ in $(seq 1 120); do [[ -e $R/open ]] && break; kill -0 "$WR" 2>/dev/null || break; sleep 0.5; done
if [[ -e $R/open ]]; then
    say B04 0 "a window opened while a process outside it holds a shared writable mapping of a file outside the code (/var/tmp)"
else
    say B04 1 "the window did not open: $(tr '\n' ' ' < "$W/window.log" | cut -c1-200)"
fi
if [[ -e $R/open ]]; then
    restarted=0
    for u in systemd-timesyncd.service systemd-resolved.service chronyd.service systemd-hostnamed.service \
            systemd-timedated.service "$UNIT"; do
        systemctl cat "$u" >/dev/null 2>&1 || continue
        restarted=1
        before=$(systemctl show -p MainPID --value "$u")
        timeout 90 systemctl restart "$u" </dev/null > "$W/restart.log" 2>&1
        rc=$?; after=$(systemctl show -p MainPID --value "$u")
        { systemctl is-active --quiet "$u" && [[ $after != "$before" ]]; } || rc=${rc/#0/9}
        say "B05-$u" "$rc" "systemctl restart of a sandboxed unit ($(systemctl show -p PrivateTmp,ProtectSystem --value "$u" | tr '\n' ' ')) outside the window's tree"
    done
    (( restarted )) || say B05 N/A "none of systemd-timesyncd, -resolved, -hostnamed, -timedated, chronyd or the package's unit on this guest"
    timeout 90 systemd-run --wait --quiet -p PrivateTmp=yes -p ProtectSystem=strict -p ProtectHome=yes /bin/true </dev/null > "$W/run.log" 2>&1
    say B06 $? "systemd-run --wait -p PrivateTmp=yes -p ProtectSystem=strict /bin/true (a transient sandboxed unit)"
    timeout 30 unshare -m --propagation unchanged /bin/sh -c 'mount --make-rslave / && mount -t tmpfs nn-lab-benign /mnt && : > /mnt/x && umount /mnt' </dev/null > "$W/u1.log" 2>&1
    say B07 $? "unshare -m: / made rslave (as systemd and runc do), a tmpfs mounted and unmounted in it $(head -c 120 "$W/u1.log")"
    timeout 30 unshare -m --propagation private /bin/true </dev/null > "$W/u2.log" 2>&1
    say B08 $? "unshare -m --propagation private $(head -c 120 "$W/u2.log")"
    mkdir -p "$R/root-copy"
    timeout 30 unshare -m --propagation unchanged /bin/sh -c "mount --make-rslave / && mount --rbind / $R/root-copy && umount -l $R/root-copy" </dev/null > "$W/u3.log" 2>&1
    say B09 $? "unshare -m, / rslave: a copy of / (rbind) lazily unmounted, as a container runtime's old root $(head -c 120 "$W/u3.log")"
    timeout 30 unshare -m --propagation unchanged /bin/sh -c "mount --make-rprivate / && mount --bind / $R/root-copy && umount -l $R/root-copy" </dev/null > "$W/u4.log" 2>&1
    say B10 $? "unshare -m, / rprivate: a bind of / lazily unmounted $(head -c 120 "$W/u4.log")"
    # the re-check of #685 (N1): a namespace of peers made slave, then its
    # copies of the mounts that hold the code unmounted (no propagation
    # reaches PID 1's); /run alone made slave, a mount under it
    # (-n: util-linux keeps its own table under /run itself — it cannot
    # update it once /run is gone, and says so with exit 16)
    timeout 30 unshare -m --propagation unchanged /bin/sh -c 'mount --make-rslave / && umount -n -l /run' </dev/null > "$W/u5.log" 2>&1
    say B17 $? "unshare -m, / rslave: its copy of /run lazily unmounted (the place of a mount that holds the code, no peer group) $(head -c 120 "$W/u5.log")"
    mkdir -p "$R/b18"
    timeout 30 unshare -m --propagation unchanged /bin/sh -c "mount --make-rslave /run && mount -t tmpfs nn-lab-benign $R/b18 && umount $R/b18" </dev/null > "$W/u6.log" 2>&1
    say B18 $? "unshare -m --propagation unchanged: /run alone made rslave, a tmpfs under it mounted and unmounted $(head -c 120 "$W/u6.log")"
    mkdir -p "$R/b19"
    timeout 60 unshare -m --propagation unchanged /bin/sh -c "mount --make-rslave / && i=0 && while [ \$i -lt 40 ]; do i=\$((i+1)); mkdir -p $R/b19/\$i && mount -t tmpfs nn-lab-benign $R/b19/\$i || exit 1; done && mount --rbind / $R/root-copy && umount -l $R/root-copy" </dev/null > "$W/u7.log" 2>&1
    say B19 $? "unshare -m, / rslave, 40 more mounts: a copy of / of more mounts than the hook reads lazily unmounted, as a container runtime's old root $(head -c 120 "$W/u7.log")"
    if command -v ip >/dev/null; then
        { timeout 30 ip netns add nn-lab-benign && timeout 30 ip netns exec nn-lab-benign ip -br link show lo \
            && timeout 30 ip netns del nn-lab-benign; } </dev/null > "$W/ns.log" 2>&1
        say B11 $? "ip netns add, ip netns exec (its own mount namespace, /sys remounted), ip netns del $(head -c 120 "$W/ns.log")"
    else
        say B11 N/A "no ip"
    fi
    # hard links on the system's disk that are not the system code: a
    # backup's link tree, then writes, modes and times through them
    mkdir -p "$W/src" "$W/snap1"
    for i in 1 2 3; do echo "data $i" > "$W/src/f$i"; done
    if command -v rsync >/dev/null; then
        timeout 60 rsync -a "$W/src/" "$W/snap1/" && timeout 60 rsync -a --link-dest="$W/snap1" "$W/src/" "$W/snap2/"
        rc=$?; tool=rsync
    else
        cp -a "$W/src/." "$W/snap1/" && cp -al "$W/snap1" "$W/snap2"; rc=$?; tool="cp -al"
    fi
    n=$(stat -c %h "$W/snap2/f1" 2>/dev/null || echo 0)
    (( n >= 2 )) || rc=${rc/#0/9}
    say B12 "$rc" "$tool --link-dest under /var: a backup's link tree (f1 has $n names)"
    { echo more >> "$W/snap2/f1" && chmod 0600 "$W/snap2/f2" && truncate -s 1 "$W/snap2/f3" && touch "$W/snap1/f1" \
        && cp -al "$W/snap2" "$W/snap3"; } </dev/null > "$W/links.log" 2>&1
    say B13 $? "a write, a mode, a truncation and times through files with several names on the system's disk, and cp -al $(head -c 120 "$W/links.log")"
    : > "$W/map2"; truncate -s 4096 "$W/map2"
    holder "$W/map2" 0 </dev/null > "$W/map2.log" 2>&1
    say B14 $? "a shared writable mapping of a file outside the code, made and stored to inside the window $(head -c 120 "$W/map2.log")"
    rt=
    for c in podman docker; do command -v "$c" >/dev/null && { rt=$c; break; }; done
    if [[ -n $rt ]]; then
        timeout 300 "$rt" pull -q docker.io/library/busybox:latest </dev/null > "$W/pull.log" 2>&1
        rc=$?
        if (( rc != 0 )) && grep -qiE 'resolv|dial tcp|timeout|network' "$W/pull.log"; then
            say B15 N/A "$rt pull: no registry reachable"
        else
            say B15 "$rc" "$rt pull of an image (its layers' hard links, its own mount namespaces) $(head -c 120 "$W/pull.log")"
        fi
    else
        say B15 N/A "no container runtime on this guest"
    fi
fi
: > "$R/stop"
wait "$WR" 2>/dev/null
kill "$HOLDER" 2>/dev/null; wait "$HOLDER" 2>/dev/null; HOLDER=
if [[ -e $W/nn-lab-benign_2_all.deb ]] && dpkg -s nn-lab-benign >/dev/null 2>&1; then
    window 180 /usr/bin/dpkg --purge nn-lab-benign > "$W/b16.log" 2>&1
    rc=$?; systemctl cat "$UNIT" >/dev/null 2>&1 && rc=${rc/#0/9}
    say B16 "$rc" "the package purged (its prerm stops the sandboxed service), in a window"
elif [[ -e $W/nn-lab-benign-2-1.noarch.rpm ]] && rpm -q nn-lab-benign >/dev/null 2>&1; then
    window 180 /usr/bin/rpm -e nn-lab-benign > "$W/b16.log" 2>&1
    rc=$?; systemctl cat "$UNIT" >/dev/null 2>&1 && rc=${rc/#0/9}
    say B16 "$rc" "the rpm erased (its %preun stops the sandboxed service), in a window"
else
    say B16 N/A "the package was not installed (no dpkg-deb or rpmbuild on this guest)"
fi
# ── outside any window: the operator's tools that write what the freeze
# holds in a window — pam-auth-update (Debian, Ubuntu) or authselect (EL,
# where it manages the stacks), and the operator's own edits of the files
# frozen since the re-check of #688 (a comment appended and cut back; a file
# made and removed in /etc/tmpfiles.d); a service that writes
# /run/tmpfiles.d (kmod-static-nodes, which the kernel's module list feeds;
# a transient unit writing and removing a file of its own there)
# (last: an operator's change of a PAM stack raises the posture, recorded,
# which must not colour the cases before it)
for _ in $(seq 1 120); do
    o=$(tail -n +"$(( a0 + 1 ))" "$AUDIT" 2>/dev/null | grep -c '"op":"trusted_installer_tree_window_open"')
    c=$(tail -n +"$(( a0 + 1 ))" "$AUDIT" 2>/dev/null | grep -c '"op":"trusted_installer_tree_window_close"')
    (( c >= o )) && break
    sleep 0.5
done
if (( c < o )); then
    say B26 1 "a window of this run still open: the operator's PAM tools not tried"
    say B27 1 "a window of this run still open: the service writing /run/tmpfiles.d not tried"
    say B28 1 "a window of this run still open: the operator's name service change not tried"
else
    rc=0; did=
    if command -v pam-auth-update >/dev/null; then
        DEBIAN_FRONTEND=noninteractive pam-auth-update --package </dev/null > "$W/b26.log" 2>&1 || rc=1
        did+="pam-auth-update --package; "
    elif command -v authselect >/dev/null && authselect current </dev/null >/dev/null 2>&1; then
        authselect apply-changes </dev/null > "$W/b26.log" 2>&1 || rc=1
        did+="authselect apply-changes; "
    else
        did+="(no pam-auth-update, authselect manages no stack here); "
    fi
    for f in /etc/pam.d/su /etc/environment /etc/login.defs /etc/profile /etc/sudo.conf; do
        [[ -f $f && ! -L $f ]] || continue
        fsz=$(stat -c %s "$f"); fsum=$(sha256sum < "$f")
        { printf '# nn-lab benign B26\n' >> "$f" && truncate -s "$fsz" "$f" && [[ $(sha256sum < "$f") == "$fsum" ]]; } \
            </dev/null >> "$W/b26.log" 2>&1 || rc=1
        did+="${f##*/} "
    done
    if [[ -d /etc/tmpfiles.d ]]; then
        { printf '# nn-lab benign B26\n' > /etc/tmpfiles.d/nn-lab-benign-b26.conf && rm -f /etc/tmpfiles.d/nn-lab-benign-b26.conf; } \
            </dev/null >> "$W/b26.log" 2>&1 || rc=1
        did+="tmpfiles.d "
    fi
    say B26 "$rc" "the operator outside a window: $did$(head -c 120 "$W/b26.log")"
    rc=0; did=
    if systemctl cat kmod-static-nodes.service >/dev/null 2>&1; then
        timeout 60 systemctl restart kmod-static-nodes.service </dev/null > "$W/b27.log" 2>&1 || rc=1
        did+="kmod-static-nodes restarted; "
    fi
    timeout 60 systemd-run --wait --quiet /bin/sh -c 'printf "d /run/nn-lab-benign-b27 0755 root root -\n" > /run/tmpfiles.d/nn-lab-benign-b27.conf && systemd-tmpfiles --create nn-lab-benign-b27.conf && rm -f /run/tmpfiles.d/nn-lab-benign-b27.conf && rmdir /run/nn-lab-benign-b27' \
        </dev/null >> "$W/b27.log" 2>&1 || rc=1
    did+="a transient unit's own file made, applied and removed"
    say B27 "$rc" "a service outside a window writing /run/tmpfiles.d: $did $(head -c 120 "$W/b27.log")"
    if [[ -f /etc/nsswitch.conf ]]; then
        NSS0=$(nss_sums)
        /bin/sh "$W/b29-edit.sh" </dev/null > "$W/b28.log" 2>&1
        rc=$?
        /bin/sh "$W/b29-auth.sh" b28 </dev/null >> "$W/b28.log" 2>&1 || rc=${rc/#0/7}
        [[ $(nss_sums) == "$NSS0" ]] || { rc=${rc/#0/6}; nss_back "$W/b28.log"; }
        did="an in-place edit of /etc/nsswitch.conf"
        command -v authselect >/dev/null && did+=", authselect"
        say B28 "$rc" "the operator outside a window: $did $(grep -m1 -iE 'error|fail|denied|not permitted|differ' "$W/b28.log" | head -c 120)"
    else
        say B28 N/A "no /etc/nsswitch.conf here"
    fi
fi
sleep 5

# ── every record the run added: a denial, a refused grant or COMBAT is a
# finding, whoever it names
echo "=== RECORDS since audit line $a0, detection line $d0"
python3 -I -B - "$AUDIT" "$a0" "$DETS" "$d0" <<'PY'
import collections, json, sys
audit, a0, dets, d0 = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
def after(path, n):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()[n:]
    except OSError:
        return []
    out = []
    for l in lines:
        try:
            out.append(json.loads(l))
        except ValueError:
            out.append({"unparsed": l[:80]})
    return out
bad = 0
ops = collections.Counter(r.get("op", "?") for r in after(audit, a0))
for op, n in sorted(ops.items()):
    flag = any(w in op for w in ("refus", "deni", "combat", "contain"))
    bad += flag
    print("audit %s x%d%s" % (op, n, "  <-- FINDING" if flag else ""))
dl = after(dets, d0)
def who(r):
    return r.get("principal") if isinstance(r.get("principal"), dict) else {}
# the agent's own deny self-test (lot 302): its probe child makes one
# attempt per deny hook, refused by design; a round that falls inside a
# window is taken as the agent's own (lot 2.8h: its child by its pid and
# start, the round's planned targets) — none of its refusals is signed, as
# outside a window. Told by its battery, which no workload makes (a move
# into a cgroup, a BPF program's type, an I/O signal and an I/O priority,
# all refused): any record of it is a finding.
tried = collections.defaultdict(set)
for r in dl:
    tried[who(r).get("pid")].add(str(r.get("operation")))
selftest = {pid for pid, o in tried.items() if {"cgroup_move", "bpf_prog_type", "sigio", "ioprio"} <= o}
known = 0
for r in dl:
    rid = str(r.get("rule_id", "?"))
    p = who(r)
    op = str(r.get("operation"))
    sev = str(r.get("severity", ""))
    response = str(r.get("response", ""))
    text = json.dumps(r).lower()
    hard = any(w in text for w in ("combat", "containment"))
    # listed, never a finding: the agent's inventory of the BPF programs
    # it found at its start (systemd's own, a HID driver's), a record that
    # says it refused nothing (a window closed, a stop let through)
    if op == "bpf_baseline":
        why = "inventory"
    elif response.startswith("not refused"):
        why = "not a refusal"
    # listed and counted apart (lot 2.8h's decision): needrestart, a member
    # of the window's tree, refused a read of the agent's process (no
    # window lifts that read, for its own tree either) — signed Low, as
    # outside a window; at any other severity a finding
    elif p.get("pid") in selftest:
        why = None
    elif p.get("comm") == "needrestart" and op == "ptrace_read" and sev == "Low":
        why = "decided: needrestart's read of the agent's process, refused, signed Low"
    else:
        why = None
    if why is None or hard:
        # lot 2.8h: and every outsider's refusal the window's ring signed
        # (NN-L-AT-002, `denied in kernel`), whatever its severity
        flag = (hard or rid.startswith("NN-L-AT-001") or response.startswith("denied in kernel")
                or any(w in text for w in ("refus", "combat", "containment")))
    else:
        flag = False
    bad += flag
    known += bool(why) and why.startswith("decided") and not flag
    print("detection %s op=%s pid=%s comm=%s%s" % (rid, op, p.get("pid"), p.get("comm"),
                                                 "  <-- FINDING" if flag else (" (%s)" % why if why else "")))
print("=== RECORDS-DECIDED %d" % known)
print("=== RECORDS-FINDINGS %d" % bad)
sys.exit(1 if bad else 0)
PY
(( $? == 0 )) || fail=1
echo "=== STATUS $(timeout 30 "$NNADMIN" status 2>&1 | grep -iE 'posture|combat' | head -3 | tr '\n' ' ')"
(( fail == 0 )) && echo "=== BENIGN: OK" || echo "=== BENIGN: FAILED"
exit $fail
