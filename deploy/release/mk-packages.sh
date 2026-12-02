#!/usr/bin/env bash
# Build the NorthNarrow distribution packages from a finished
# `cargo xtask build --release` (the same inputs as mk-tarball.sh):
#   <out>/northnarrow_<ver>-<rel>_amd64.deb     (dpkg-deb)
#   <out>/northnarrow-<ver>-<rel>.x86_64.rpm    (rpmbuild)
# <ver> is the workspace version (0.1.1-alpha); the packages' own version is
# <ver> with its pre-release's `-` as `~` (0.1.1~alpha), lot 383 below.
#
# Layout (review 26):
#   /usr/bin/{northnarrow-agent,northnarrow-watchdog,nn-admin,northnarrow-scan}
#   /usr/lib/systemd/system/northnarrow-{agent,watchdog,watchdog-failed}.service  (rewritten for /usr/bin)
#   /usr/share/northnarrow/   data tree `install.sh --package-configure` reads:
#                             deploy/{install,uninstall}.sh, deploy/systemd/, configs/,
#                             and the eBPF object the install manifest hashes
#   /usr/share/doc/northnarrow/
# Nothing under /etc is owned by the package: install.sh seeds
# /etc/northnarrow on the first install and never overwrites operator
# configuration. The shipped `.v1` lists are not that: it installs the
# package's on every configure (external audit LLMR-015; an edited one is
# kept as `<list>.v1.operator`).
#
# The maintainer scripts (deploy/release/pkg/) drive install.sh and
# uninstall.sh in their package modes. The pre-unpack and post-removal hooks
# run when the package's own files are not on disk, so each carries an
# inlined copy of the script it needs (@INSTALL_SH@ / @UNINSTALL_SH@).
# Lab PR 220: the configure step fails when the units it restarted do not
# pass install.sh's health check; the .rpm checks in a %posttrans instead,
# once its whole transaction is over. dpkg has no such hook (posttrans.sh is
# the .rpm's only).
#
# Dependencies: nftables besides libc and systemd (lab PR 165). The agent's
# per-process outbound block is an nftables rule applied with `nft`, and
# Debian 12's cloud image ships without it; the package manager pulls it in
# (apt-get / dnf install of the package file; a bare dpkg -i or rpm -U
# refuses). On the .deb it is a Pre-Depends: the pre-unpack hook stops the
# running agent, and a missing plain Depends only fails at configure time,
# after the unpack — the agent would stay stopped with the package
# unconfigured. With Pre-Depends dpkg refuses before any hook runs, as rpm
# does for a missing Requires. Debian's package neither enables nor starts
# nftables.service (dh_installsystemd --no-enable --no-start) and RHEL's is
# disabled by preset: the dependency adds the tool, it loads no ruleset.
#
# Nothing here is signed (external audit DEP-008): the release workflow signs
# the .rpm afterwards, on a tag, in its rpm-sign job (sign-rpm.sh). A .deb
# carries no signature dpkg or apt would check; its origin is the tag-bound
# attestation (docs/operator/INSTALL_UPGRADE_UNINSTALL.md §6.1).
#
# Usage: deploy/release/mk-packages.sh [out-dir]       (default: dist/)
#   NN_PKG_FORMATS="deb rpm"   formats to build (rpm needs rpmbuild)
#   NN_PKG_RELEASE=1           package release number
set -euo pipefail
REPO_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:-"$REPO_ROOT/dist"}
FORMATS=${NN_PKG_FORMATS:-"deb rpm"}
REL=${NN_PKG_RELEASE:-1}
MAINTAINER="NorthNarrow <279109805+northnarrow@users.noreply.github.com>"
HOMEPAGE="https://github.com/northnarrow/northnarrow-new"
SUMMARY="NorthNarrow — endpoint detection and response for Linux"
cd "$REPO_ROOT"
ver=$(grep -m1 '^version = ' Cargo.toml | sed 's/.*"\(.*\)"/\1/')
# Lot 383 (the alpha's version): the workspace version is SemVer, with at
# most one pre-release part (`0.1.1-alpha`). The file names carry it as it
# is (the tarball's too, mk-tarball.sh): no `~` in a release asset's name.
# The packages carry it as their managers order it: the pre-release's `-`
# becomes `~` (`0.1.1~alpha`), which dpkg and rpm sort before the release
# (`0.1.1`) and after every earlier version (`0.1.0~alpha`, `0.0.1`). rpm
# refuses `-` in a Version and takes `~` since 4.10 (AlmaLinux/RHEL 9 ship
# 4.16), so the one form serves both: the alpha is `0.1.1~alpha-1` in
# `dpkg -l` and `rpm -q`.
if [[ ! $ver =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
    echo "mk-packages: the workspace version '$ver' is not X.Y.Z or X.Y.Z-<pre-release> (letters, digits, dots)" >&2
    exit 1
fi
pkgver=${ver/-/\~}
# NN_PKG_PRINT_VERSIONS=1: print the versions and the file names, build nothing
# (xtask/tests/release_version.rs).
if [[ ${NN_PKG_PRINT_VERSIONS:-} == 1 ]]; then
    printf 'version %s\npackage %s\ndeb %s-%s\nrpm %s %s\n' "$ver" "$pkgver" "$pkgver" "$REL" "$pkgver" "$REL"
    printf 'deb_file northnarrow_%s-%s_amd64.deb\nrpm_file northnarrow-%s-%s.x86_64.rpm\n' "$ver" "$REL" "$ver" "$REL"
    exit 0
fi
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
ebpf=agent-ebpf/target/bpfel-unknown-none/release/northnarrow-agent-ebpf
for f in target/release/northnarrow-agent target/release/northnarrow-watchdog target/release/nn-admin \
         target/release/northnarrow-scan "$ebpf" "$ebpf.buildhash"; do
    [[ -f "$f" ]] || { echo "mk-packages: missing $f — run \`cargo xtask build --release\` first" >&2; exit 1; }
done
# Same guard install.sh applies to a tree: the agent must embed the stamped object.
[[ "$ebpf.buildhash" -nt target/release/northnarrow-agent ]] \
    && { echo "mk-packages: agent binary older than the eBPF stamp — rebuild with \`cargo xtask build --release\`" >&2; exit 1; }
# Lab PR 268 (the review of #473, B4): no lab feature in what is packed. A
# binary built with test-privileged or debug-trigger exempts copies of itself
# from the restart rule and runs its BPF guard in observe; release.yml checks
# the artefacts the same way (PROC-015). The agent says what it was built
# with (`--build-features`: `none`); nn-admin has no `debug` subcommand. The
# lab's package check (deploy/lab/pkg/pkg-check.sh) packs its lab build on
# purpose, with NN_PKG_LAB_FEATURES=1: a warning then, never in a release.
lab_features() {
    if [[ ${NN_PKG_LAB_FEATURES:-} == 1 ]]; then
        echo "mk-packages: WARNING: $1 — packed on purpose (NN_PKG_LAB_FEATURES=1, the lab's package check): never a release" >&2
    else
        echo "mk-packages: $1 — rebuild with \`cargo xtask build --release\`" >&2; exit 1
    fi
}
feat=$(target/release/northnarrow-agent --build-features) \
    || { echo "mk-packages: target/release/northnarrow-agent cannot report its build features" >&2; exit 1; }
[[ "$feat" == none ]] || lab_features "target/release/northnarrow-agent was built with lab features ($feat)"
help=$(target/release/nn-admin --help) \
    || { echo "mk-packages: target/release/nn-admin --help failed" >&2; exit 1; }
if grep -qE '^  debug( |$)' <<<"$help"; then
    lab_features "target/release/nn-admin has the debug subcommand (debug-trigger)"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root="$work/root"

# ── payload ───────────────────────────────────────────────────────────
install -d "$root/usr/bin" "$root/usr/lib/systemd/system" \
    "$root/usr/share/northnarrow/deploy/systemd" "$root/usr/share/northnarrow/$(dirname "$ebpf")" \
    "$root/usr/share/doc/northnarrow/operator"
install -m 0755 target/release/northnarrow-agent target/release/northnarrow-watchdog target/release/nn-admin \
    target/release/northnarrow-scan "$root/usr/bin/"
for u in northnarrow-agent northnarrow-watchdog northnarrow-watchdog-failed; do
    sed 's#/usr/local/bin/#/usr/bin/#g' "deploy/systemd/$u.service" > "$root/usr/lib/systemd/system/$u.service"
    chmod 0644 "$root/usr/lib/systemd/system/$u.service"
done
# lot 273d: the units' slice
install -m 0644 deploy/systemd/northnarrow.slice "$root/usr/lib/systemd/system/northnarrow.slice"
install -m 0755 deploy/install.sh deploy/uninstall.sh "$root/usr/share/northnarrow/deploy/"
install -m 0644 deploy/systemd/* "$root/usr/share/northnarrow/deploy/systemd/"
cp -r configs "$root/usr/share/northnarrow/configs"
install -m 0644 "$ebpf" "$ebpf.buildhash" "$root/usr/share/northnarrow/$(dirname "$ebpf")/"
install -m 0644 LICENSE NOTICES.md CHANGELOG.md "$root/usr/share/doc/northnarrow/"
install -m 0644 docs/operator/*.md "$root/usr/share/doc/northnarrow/operator/"
[[ -d LICENSES ]] && cp -r LICENSES "$root/usr/share/doc/northnarrow/LICENSES"
find "$root" -type d -exec chmod 0755 {} +
find "$root/usr/share" -type f -exec chmod go-w {} +

# ── maintainer scripts ────────────────────────────────────────────────
# Inline install.sh / uninstall.sh where the template says so.
# Lot 2.4d: and the pre-unpack hook's `@PKG_PENDING@` with the digests of
# the binaries and the eBPF object packed here (the install manifest's five
# names), recorded as the pending install manifest before the unpack.
pending="version=$ver"
for f in northnarrow-agent northnarrow-watchdog nn-admin northnarrow-scan; do
    pending+=" $f=$(sha256sum < "target/release/$f" | cut -d' ' -f1)"
done
pending+=" ebpf_object=$(sha256sum < "$ebpf" | cut -d' ' -f1)"
render() {
    awk -v ins=deploy/install.sh -v unins=deploy/uninstall.sh -v pending="$pending" '
        /^@INSTALL_SH@$/   { while ((getline l < ins) > 0) print l; close(ins); next }
        /^@UNINSTALL_SH@$/ { while ((getline l < unins) > 0) print l; close(unins); next }
        /^pending=.@PKG_PENDING@.$/ { print "pending='"'"'" pending "'"'"'"; next }
        { print }' "$1" > "$2"
    chmod 0755 "$2"
}
mkdir -p "$work/scripts"
for s in preinst postinst prerm postrm posttrans; do
    render "deploy/release/pkg/$s.sh" "$work/scripts/$s"
done

# Lot 2.4c (the package flow's handover): the digests of the binaries and
# units the package installs, in the data tree the packaged install.sh runs
# from. The running agent holds each successor its unpack installed to this
# file's line for it (one line per name, `./`-relative, as a release tree's
# MANIFEST.sha256): root's, in the package's payload — the .rpm's
# signature covers the package file, and nothing the agent checks signs
# this file once it is unpacked (KNOWN_LIMITATIONS, "The package flow
# trusts the package's files on disk"). The configure hook and the install.sh it runs are
# listed too: only that hook's line names successors — another package's
# scriptlet runs its own file, whose digest is not here. The deb's
# postinst is the rendered file as dpkg runs it; the rpm's %post is the
# body rpmbuild keeps (trailing blanks stripped), checked after the build.
( cd "$root" && find usr/bin usr/lib/systemd/system usr/share/northnarrow/deploy/install.sh -type f -print0 \
    | LC_ALL=C sort -z | xargs -0 sha256sum | sed 's#^\([0-9a-f]*\)  usr/#\1  ./usr/#' ) > "$root/usr/share/northnarrow/MANIFEST.sha256"
deb_hook_sha=$(sha256sum < "$work/scripts/postinst")
rpm_hook=$(cat "$work/scripts/postinst")
rpm_hook=${rpm_hook%"${rpm_hook##*[![:space:]]}"}
rpm_hook_sha=$(printf '%s' "$rpm_hook" | sha256sum)
printf '%s  ./scriptlets/deb-postinst\n%s  ./scriptlets/rpm-post\n' "${deb_hook_sha%% *}" "${rpm_hook_sha%% *}" \
    >> "$root/usr/share/northnarrow/MANIFEST.sha256"
chmod 0644 "$root/usr/share/northnarrow/MANIFEST.sha256"

built=()
# ── .deb ──────────────────────────────────────────────────────────────
if [[ " $FORMATS " == *" deb "* ]]; then
    deb="$work/deb"
    cp -a "$root" "$deb"
    install -d -m 0755 "$deb/DEBIAN"
    for s in preinst postinst prerm postrm; do install -m 0755 "$work/scripts/$s" "$deb/DEBIAN/$s"; done
    (cd "$deb" && find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum) > "$deb/DEBIAN/md5sums"
    cat > "$deb/DEBIAN/control" <<EOT
Package: northnarrow
Version: ${pkgver}-${REL}
Architecture: amd64
Maintainer: ${MAINTAINER}
Section: admin
Priority: optional
Pre-Depends: nftables
Depends: libc6 (>= 2.34), systemd
Installed-Size: $(du -sk "$root" | cut -f1)
Homepage: ${HOMEPAGE}
Description: ${SUMMARY}
 Rust + eBPF agent with an LSM-backed anti-tamper layer, a watchdog and the
 nn-admin operator tool. Upgrades and removal stop the running agent through
 the trusted-installer window: set NN_GRANT_KEY to a key with that role, or
 open the window with nn-admin first.
EOT
    pkg="$OUT/northnarrow_${ver}-${REL}_amd64.deb"
    dpkg-deb --root-owner-group -Zxz --build "$deb" "$pkg" >/dev/null
    built+=("$pkg")
fi

# ── .rpm ──────────────────────────────────────────────────────────────
if [[ " $FORMATS " == *" rpm "* ]]; then
    command -v rpmbuild >/dev/null || { echo "mk-packages: rpmbuild not found (apt-get install rpm / dnf install rpm-build)" >&2; exit 1; }
    top="$work/rpmbuild"
    mkdir -p "$top"/{SPECS,BUILD,RPMS,SOURCES,SRPMS}
    # scriptlet bodies go into the spec: escape rpm's macro character
    body() { sed 's/%/%%/g' "$work/scripts/$1"; }
    {
        cat <<EOT
Name:           northnarrow
Version:        ${pkgver}
Release:        ${REL}
Summary:        ${SUMMARY}
License:        Apache-2.0
URL:            ${HOMEPAGE}
# glibc 2.34 is the hard floor; the release check (glibc-baseline.sh) holds every need, weak included,
# at or below 2.34 (Rust std probes newer symbols weakly),
# so rpm's automatic requires would over-constrain the package.
AutoReqProv:    no
Requires:       glibc >= 2.34
Requires:       systemd
Requires:       nftables
%global debug_package %{nil}
%global __os_install_post %{nil}

%description
Rust + eBPF agent with an LSM-backed anti-tamper layer, a watchdog and the
nn-admin operator tool. Upgrades and removal stop the running agent through
the trusted-installer window: set NN_GRANT_KEY to a key with that role, or
open the window with nn-admin first.

%install
cp -a ${root}/. %{buildroot}/

%pre -p /bin/sh
$(body preinst)

%post -p /bin/sh
$(body postinst)

%preun -p /bin/sh
$(body prerm)

%postun -p /bin/sh
$(body postrm)

%posttrans -p /bin/sh
$(body posttrans)

%files
%defattr(-,root,root,-)
/usr/bin/northnarrow-agent
/usr/bin/northnarrow-watchdog
/usr/bin/nn-admin
/usr/bin/northnarrow-scan
/usr/lib/systemd/system/northnarrow-agent.service
/usr/lib/systemd/system/northnarrow-watchdog.service
/usr/lib/systemd/system/northnarrow-watchdog-failed.service
/usr/lib/systemd/system/northnarrow.slice
/usr/share/northnarrow
%doc /usr/share/doc/northnarrow
EOT
    } > "$top/SPECS/northnarrow.spec"
    rpmbuild --quiet --define "_topdir $top" -bb "$top/SPECS/northnarrow.spec"
    pkg="$OUT/northnarrow-${ver}-${REL}.x86_64.rpm"
    cp "$top/RPMS/x86_64/northnarrow-${pkgver}-${REL}.x86_64.rpm" "$pkg"
    # lot 2.4c: the %post rpm runs is the one its manifest lists
    got=$(rpm -qp --qf '%{POSTIN}' "$pkg" | sha256sum)
    if [[ ${got%% *} != "${rpm_hook_sha%% *}" ]]; then
        echo "mk-packages: the .rpm's %post is not the one its MANIFEST.sha256 lists (rpm-post): the package flow could not name its successors" >&2
        exit 1
    fi
    built+=("$pkg")
fi

(( ${#built[@]} )) || { echo "mk-packages: nothing built (NN_PKG_FORMATS=$FORMATS)" >&2; exit 1; }
printf '%s\n' "${built[@]}"
