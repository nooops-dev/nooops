#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/packaging/dist"
VERSION="$(node -e '
  const fs = require("node:fs");
  const path = require("node:path");
  process.stdout.write(JSON.parse(fs.readFileSync(path.join(process.argv[1], "cli", "package.json"), "utf8")).version);
' "${ROOT_DIR}")"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "${ROOT_DIR}" log -1 --format=%ct 2>/dev/null || echo 0)}"
export SOURCE_DATE_EPOCH
TZ=UTC
export TZ
umask 022
CLI_SRC="${ROOT_DIR}/ui/public/cli.mjs"
ROOT_SRC="${ROOT_DIR}/ui/public/root.json"
DAEMON_SRC="${ROOT_DIR}/daemon"
CLI_LICENSE_SRC="${ROOT_DIR}/cli/LICENSE"
DAEMON_LICENSE_SRC="${ROOT_DIR}/daemon/LICENSE"

if [[ ! -f "${CLI_SRC}" ]]; then
  echo "Error: ${CLI_SRC} not found. Build or copy a signed cli.mjs first." >&2
  exit 1
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "Error: dpkg-deb is required to build .deb packages." >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

mkdir -p \
  "${STAGE}/DEBIAN" \
  "${STAGE}/usr/bin" \
  "${STAGE}/usr/sbin" \
  "${STAGE}/usr/lib/nooops" \
  "${STAGE}/usr/share/nooops/daemon/systemd" \
  "${STAGE}/usr/share/doc/nooops" \
  "${STAGE}/usr/share/licenses/nooops"

install -m 0755 "${CLI_SRC}" "${STAGE}/usr/lib/nooops/cli.mjs"
cat > "${STAGE}/usr/bin/nooops" <<'EOF'
#!/usr/bin/env sh
exec node /usr/lib/nooops/cli.mjs "$@"
EOF
chmod 0755 "${STAGE}/usr/bin/nooops"

install -m 0755 "${DAEMON_SRC}/nooopsd.mjs" "${STAGE}/usr/share/nooops/daemon/nooopsd.mjs"
install -m 0755 "${DAEMON_SRC}/launcher.mjs" "${STAGE}/usr/share/nooops/daemon/launcher.mjs"
install -m 0755 "${DAEMON_SRC}/updater.mjs" "${STAGE}/usr/share/nooops/daemon/updater.mjs"
install -m 0755 "${DAEMON_SRC}/install.sh" "${STAGE}/usr/share/nooops/daemon/install.sh"
install -m 0755 "${DAEMON_SRC}/uninstall.sh" "${STAGE}/usr/share/nooops/daemon/uninstall.sh"
install -m 0644 "${DAEMON_SRC}/README.md" "${STAGE}/usr/share/nooops/daemon/README.md"
install -m 0644 "${DAEMON_SRC}/systemd/"* "${STAGE}/usr/share/nooops/daemon/systemd/"

if [[ -f "${ROOT_SRC}" ]]; then
  install -m 0644 "${ROOT_SRC}" "${STAGE}/usr/share/nooops/trusted-root.json"
fi

cat > "${STAGE}/usr/sbin/nooops-daemon-setup" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
PKG_ROOT="/usr/share/nooops/trusted-root.json"
ETC_ROOT="/etc/nooops/trusted-root.json"
if [[ -f "${PKG_ROOT}" ]]; then
  if [[ ! -f "${ETC_ROOT}" ]]; then
    install -d -m 0755 /etc/nooops
    install -m 0644 -o root -g root "${PKG_ROOT}" "${ETC_ROOT}"
  elif node -e '
    const fs = require("node:fs");
    const pkg = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const etc = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
    const pv = Number(pkg && pkg.signed && pkg.signed.version);
    const ev = Number(etc && etc.signed && etc.signed.version);
    process.exit(Number.isInteger(pv) && pv > 0 && (!Number.isInteger(ev) || pv > ev) ? 0 : 1);
  ' "${PKG_ROOT}" "${ETC_ROOT}" 2>/dev/null; then
    install -m 0644 -o root -g root "${PKG_ROOT}" "${ETC_ROOT}"
  fi
fi
exec /usr/share/nooops/daemon/install.sh "$@"
EOF
chmod 0755 "${STAGE}/usr/sbin/nooops-daemon-setup"

# Bundle daemon/README.md (MIT) rather than root AGPL README.md, and install MIT licenses.
install -m 0644 "${DAEMON_SRC}/README.md" "${STAGE}/usr/share/doc/nooops/README.md"
install -m 0644 "${CLI_LICENSE_SRC}" "${STAGE}/usr/share/licenses/nooops/LICENSE-cli"
install -m 0644 "${DAEMON_LICENSE_SRC}" "${STAGE}/usr/share/licenses/nooops/LICENSE-daemon"

{
  cat <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: nooops
Upstream-Contact: NoOops <dev@nooops.dev>
Source: https://github.com/nooops-dev/nooops

Files: usr/bin/nooops usr/lib/nooops/*
Copyright: 2026 NoOops
License: MIT

Files: usr/sbin/nooops-daemon-setup usr/share/nooops/*
Copyright: 2026 NoOops
License: MIT

License: MIT
EOF
  sed 's/^$/./; s/^/ /' "${CLI_LICENSE_SRC}"
} > "${STAGE}/usr/share/doc/nooops/copyright"
chmod 0644 "${STAGE}/usr/share/doc/nooops/copyright"

INSTALLED_KB="$(du --apparent-size -sk "${STAGE}/usr" | awk '{print $1}')"
cat > "${STAGE}/DEBIAN/control" <<EOF
Package: nooops
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: all
Maintainer: NoOops <support@nooops.dev>
Depends: nodejs (>= 22), systemd
Installed-Size: ${INSTALLED_KB}
Homepage: https://nooops.dev
Description: Scoped API key broker CLI and privilege-separated daemon
 Scoped API credential proxy CLI (nooops) and systemd-creds isolated daemon
 installer for Linux hosts.
EOF

cat > "${STAGE}/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env sh
set -e
sync_trusted_root() {
  PKG_ROOT="/usr/share/nooops/trusted-root.json"
  ETC_ROOT="/etc/nooops/trusted-root.json"
  if [ ! -f "$PKG_ROOT" ] || [ ! -d /etc/nooops ]; then
    return 0
  fi
  if [ ! -f "$ETC_ROOT" ]; then
    install -m 0644 -o root -g root "$PKG_ROOT" "$ETC_ROOT"
    return 0
  fi
  if command -v node >/dev/null 2>&1 && node -e '
    const fs = require("node:fs");
    const pkg = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const etc = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
    const pv = Number(pkg && pkg.signed && pkg.signed.version);
    const ev = Number(etc && etc.signed && etc.signed.version);
    process.exit(Number.isInteger(pv) && pv > 0 && (!Number.isInteger(ev) || pv > ev) ? 0 : 1);
  ' "$PKG_ROOT" "$ETC_ROOT" 2>/dev/null; then
    install -m 0644 -o root -g root "$PKG_ROOT" "$ETC_ROOT"
  fi
}

if [ "$1" = "configure" ]; then
  sync_trusted_root
  if [ -x /usr/share/nooops/daemon/install.sh ] && [ -f /etc/nooops/config.json ] && [ -d /run/systemd/system ]; then
    /usr/share/nooops/daemon/install.sh --upgrade
  fi
fi
EOF
chmod 0755 "${STAGE}/DEBIAN/postinst"

cat > "${STAGE}/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env sh
set -e
# On 'remove', disable sockets/timers and stop active units while preserving /var/lib/nooops credentials and /etc/nooops config.
if [ "$1" = "remove" ] && [ -d /run/systemd/system ]; then
  systemctl disable --now nooops-promote.path nooops-updater.timer nooopsd.socket >/dev/null 2>&1 || true
  systemctl stop nooops-promote.service nooops-updater.service nooopsd.service 'nooopsd@*.service' >/dev/null 2>&1 || true
  for USER_DIR in /etc/nooops/users/*/; do
    EXTRA_UID="$(basename "$USER_DIR")"
    case "$EXTRA_UID" in ''|*[!0-9]*) continue ;; esac
    systemctl disable --now "nooopsd@$EXTRA_UID.socket" "nooopsd@$EXTRA_UID.service" >/dev/null 2>&1 || true
  done
fi
EOF
chmod 0755 "${STAGE}/DEBIAN/prerm"

cat > "${STAGE}/DEBIAN/postrm" <<'EOF'
#!/usr/bin/env sh
set -e
# On 'purge', remove systemd units, /var/lib/nooops credentials, /etc/nooops config, and system accounts.
if [ "$1" = "purge" ]; then
  if [ -x /usr/share/nooops/daemon/uninstall.sh ]; then
    /usr/share/nooops/daemon/uninstall.sh --yes
  else
    CLIENT_GROUP=""
    if [ -f /etc/nooops/config.json ] && command -v node >/dev/null 2>&1; then
      CLIENT_GROUP="$(node -e 'try{process.stdout.write(JSON.parse(require("node:fs").readFileSync("/etc/nooops/config.json","utf8")).clientGroup||"")}catch{}' 2>/dev/null || true)"
    fi
    if [ -d /run/systemd/system ]; then
      systemctl disable --now nooops-promote.path nooops-promote.service nooops-updater.timer nooops-updater.service nooopsd.service nooopsd.socket >/dev/null 2>&1 || true
    fi
    for USER_DIR in /etc/nooops/users/*/; do
      EXTRA_UID="$(basename "$USER_DIR")"
      case "$EXTRA_UID" in ''|*[!0-9]*) continue ;; esac
      if [ -d /run/systemd/system ]; then
        systemctl disable --now "nooopsd@$EXTRA_UID.socket" "nooopsd@$EXTRA_UID.service" >/dev/null 2>&1 || true
      fi
      rm -rf "/var/lib/nooops-u$EXTRA_UID" "/run/nooops-u$EXTRA_UID"
      rm -f "/etc/credstore.encrypted/nooops-master-key-u$EXTRA_UID.cred"
      userdel "nooops-d$EXTRA_UID" >/dev/null 2>&1 || true
      groupdel "nooops-d$EXTRA_UID" >/dev/null 2>&1 || true
      groupdel "nooops-u$EXTRA_UID" >/dev/null 2>&1 || true
    done
    rm -f \
      /etc/systemd/system/nooops-promote.path \
      /etc/systemd/system/nooops-promote.service \
      /etc/systemd/system/nooops-updater.timer \
      /etc/systemd/system/nooops-updater.service \
      /etc/systemd/system/nooopsd.service \
      /etc/systemd/system/nooopsd.socket \
      /etc/systemd/system/nooopsd@.service \
      /etc/systemd/system/nooopsd@.socket
    if [ -d /run/systemd/system ]; then
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    rm -rf /var/lib/nooops /var/lib/nooops-staging /var/lib/nooops-launcher /etc/nooops /usr/local/lib/nooops /run/nooops
    rm -f /etc/credstore.encrypted/nooops-master-key.cred
    if id -u nooops >/dev/null 2>&1; then userdel nooops >/dev/null 2>&1 || true; fi
    if getent group nooops >/dev/null 2>&1; then groupdel nooops >/dev/null 2>&1 || true; fi
    if id -u nooops-updater >/dev/null 2>&1; then userdel nooops-updater >/dev/null 2>&1 || true; fi
    if getent group nooops-updater >/dev/null 2>&1; then groupdel nooops-updater >/dev/null 2>&1 || true; fi
    case "$CLIENT_GROUP" in
      nooops-u*)
        if getent group "$CLIENT_GROUP" >/dev/null 2>&1; then groupdel "$CLIENT_GROUP" >/dev/null 2>&1 || true; fi
        ;;
    esac
  fi
fi
EOF
chmod 0755 "${STAGE}/DEBIAN/postrm"

# Clear inherited setgid on shared build volumes.
chmod 00755 "${STAGE}" "${STAGE}/DEBIAN"
find "${STAGE}/usr" -type d -exec chmod 00755 {} +

# Clamp all staged timestamps for reproducible .deb output.
find "${STAGE}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

DEB_OUT="${OUT_DIR}/nooops_${VERSION}_all.deb"
dpkg-deb --root-owner-group --build "${STAGE}" "${DEB_OUT}"
echo "Built ${DEB_OUT}"
