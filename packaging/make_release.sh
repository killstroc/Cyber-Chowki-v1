#!/bin/bash
# Builds ~/cyberchowki-share: the .deb, the source archives, the docs and SHA256SUMS. Run from a clean git checkout (commit first).
# Low-memory VM: one compile job only (-j1). Nothing of the user's is copied: only tracked files and the build outputs.
set -euo pipefail
cd "$(dirname "$0")/.."; SRC="$PWD"; PKG="$SRC/packaging"
OUT="${CC_SHARE_DIR:-$HOME/cyberchowki-share}"; B="${CC_RELEASE_BUILD:-$HOME/cyberchowki-release-build}"; STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
VERSION=1.0
avail=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo); [ "$avail" -ge 1000 ] || { echo "only $avail MB free, need 1000: stop"; exit 1; }
cmake -S "$SRC" -B "$B" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCC_PACKAGE=ON >/dev/null
cmake --build "$B" -j1 --target cyberchowki-console cyberchowki-agent
R="$STAGE/root"; mkdir -p "$R/usr/bin" "$R/usr/lib/cyberchowki" "$R/usr/share/cyberchowki/userpc" "$R/usr/share/applications" "$R/usr/share/doc/cyberchowki" "$R/DEBIAN"
install -m755 "$B/cyberchowki-console" "$R/usr/lib/cyberchowki/cyberchowki-console"
install -m755 "$B/cyberchowki-agent" "$R/usr/share/cyberchowki/userpc/cyberchowki-agent"
strip --strip-unneeded "$R/usr/lib/cyberchowki/cyberchowki-console" "$R/usr/share/cyberchowki/userpc/cyberchowki-agent"
install -m755 "$PKG/launcher.sh" "$R/usr/bin/cyberchowki-console"
install -m755 "$SRC/console/tools/cyberchowki-set-sender" "$R/usr/bin/cyberchowki-set-sender"
install -m755 "$SRC/userpc/setup-user-pc.sh" "$SRC/userpc/cyberchowki-helper" "$R/usr/share/cyberchowki/userpc/"
( cd "$R/usr/share/cyberchowki/userpc" && sha256sum cyberchowki-agent cyberchowki-helper setup-user-pc.sh > SHA256SUMS && chmod 644 SHA256SUMS )
install -m644 "$PKG/cyberchowki.desktop" "$R/usr/share/applications/cyberchowki.desktop"
for s in 48 128 256; do install -D -m644 "$PKG/icons/cyberchowki-$s.png" "$R/usr/share/icons/hicolor/${s}x${s}/apps/cyberchowki.png"; done
install -m644 "$PKG/README.package" "$R/usr/share/doc/cyberchowki/README"
install -m644 "$PKG/copyright" "$R/usr/share/doc/cyberchowki/copyright"
install -m644 "$SRC/assets/fonts/OFL_NOTE.txt" "$R/usr/share/doc/cyberchowki/OFL_NOTE.txt"
{ cat "$SRC/docs/LIMITATIONS.md"; printf '\n## Not in the package\nThe team photo (Developer page) is not part of the repository or the package; the page shows a placeholder.\nInstalling on a second real Kali machine was not tested by the build; do it on the user-PC VM.\n'; } > "$R/usr/share/doc/cyberchowki/LIMITATIONS.md"; chmod 644 "$R/usr/share/doc/cyberchowki/LIMITATIONS.md"
printf 'cyberchowki (1.0) unstable; urgency=low\n\n  * First release: Console, Agent, helper, installable package.\n\n -- Cyber Chowki team <no-reply@example.invalid>  %s\n' "$(date -R)" | gzip -9n > "$R/usr/share/doc/cyberchowki/changelog.gz"; chmod 644 "$R/usr/share/doc/cyberchowki/changelog.gz"
install -m755 "$PKG/postinst" "$PKG/postrm" "$R/DEBIAN/"
# Depends: from the shared libraries of every binary, plus the tools the program runs
mkdir -p "$STAGE/debian"; printf 'Source: cyberchowki\n\nPackage: cyberchowki\nArchitecture: amd64\n' > "$STAGE/debian/control"
( cd "$STAGE" && dpkg-shlibdeps -O -e"$R/usr/lib/cyberchowki/cyberchowki-console" -e"$R/usr/share/cyberchowki/userpc/cyberchowki-agent" 2>/dev/null | sed 's/^shlibs:Depends=//' > shlibs.txt )
EXTRA="nmap, openssh-client, openssl, nftables, python3, qt6-qpa-plugins, libxcb-cursor0, libqt6svg6"
DEPENDS="$(cat "$STAGE/shlibs.txt"), $EXTRA"
SIZE=$(du -sk "$R" | cut -f1)
cat > "$R/DEBIAN/control" <<CTL
Package: cyberchowki
Version: $VERSION
Architecture: amd64
Maintainer: Cyber Chowki team <no-reply@example.invalid>
Installed-Size: $SIZE
Depends: $DEPENDS
Section: admin
Priority: optional
Description: Cyber Chowki Admin Console for a small office
 The Console (Qt desktop app) scans the lab network with Nmap, checks and fixes
 risky settings of the user PCs, receives malware alerts from the Agent and keeps
 a tamper-evident audit log with reports. The package also carries the Agent,
 the helper and the setup script that are installed on the user PCs.
CTL
find "$R" -type d -exec chmod 755 {} +; chmod 755 "$R/DEBIAN"
mkdir -p "$OUT"; dpkg-deb --root-owner-group --build "$R" "$OUT/cyberchowki_${VERSION}_amd64.deb" >/dev/null
# sources, tracked files only
git -C "$SRC" archive --format=zip --prefix=cyberchowki-source-v1.0/ -o "$OUT/cyberchowki-source-v1.0.zip" HEAD -- . ':(exclude)NEXT_TASK*' ':(exclude)PROGRESS*' ':(exclude)RESET_RUNBOOK*'
git -C "$SRC" archive --format=tar.gz --prefix=cyberchowki-source-v1.0/ -o "$OUT/cyberchowki-source-v1.0.tar.gz" HEAD -- . ':(exclude)NEXT_TASK*' ':(exclude)PROGRESS*' ':(exclude)RESET_RUNBOOK*'
cp "$PKG/docs/"*.md "$OUT/"; cp "$PKG/check_clean.sh" "$PKG/fresh_start_test.sh" "$OUT/"
echo "built $OUT/cyberchowki_${VERSION}_amd64.deb"
