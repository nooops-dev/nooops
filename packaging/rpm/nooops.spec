Name:           nooops
Version:        0.1.18
Release:        1%{?dist}
Summary:        Scoped API key broker CLI and privilege-separated daemon
License:        MIT
URL:            https://nooops.dev
BuildArch:      noarch

Requires:       nodejs >= 22
Requires:       systemd

%description
Scoped API credential proxy CLI (nooops) and systemd-creds isolated
daemon setup (nooopsd + launcher + TUF updater) for Linux hosts.

%install
rm -rf %{buildroot}
install -d %{buildroot}%{_bindir} \
           %{buildroot}%{_sbindir} \
           %{buildroot}%{_prefix}/lib/nooops \
           %{buildroot}%{_datadir}/nooops/daemon/systemd \
           %{buildroot}%{_datadir}/licenses/nooops

install -m 0755 %{_sourcedir}/cli.mjs %{buildroot}%{_prefix}/lib/nooops/cli.mjs
cat > %{buildroot}%{_bindir}/nooops <<'EOF'
#!/usr/bin/env sh
exec node /usr/lib/nooops/cli.mjs "$@"
EOF
chmod 0755 %{buildroot}%{_bindir}/nooops

install -m 0755 %{_sourcedir}/daemon/nooopsd.mjs %{buildroot}%{_datadir}/nooops/daemon/nooopsd.mjs
install -m 0755 %{_sourcedir}/daemon/launcher.mjs %{buildroot}%{_datadir}/nooops/daemon/launcher.mjs
install -m 0755 %{_sourcedir}/daemon/updater.mjs %{buildroot}%{_datadir}/nooops/daemon/updater.mjs
install -m 0755 %{_sourcedir}/daemon/install.sh %{buildroot}%{_datadir}/nooops/daemon/install.sh
install -m 0755 %{_sourcedir}/daemon/uninstall.sh %{buildroot}%{_datadir}/nooops/daemon/uninstall.sh
install -m 0644 %{_sourcedir}/daemon/README.md %{buildroot}%{_datadir}/nooops/daemon/README.md
install -m 0644 %{_sourcedir}/daemon/systemd/* %{buildroot}%{_datadir}/nooops/daemon/systemd/
install -m 0644 %{_sourcedir}/root.json %{buildroot}%{_datadir}/nooops/trusted-root.json

if [ -f %{_sourcedir}/cli/LICENSE ]; then
  install -m 0644 %{_sourcedir}/cli/LICENSE %{buildroot}%{_datadir}/licenses/nooops/LICENSE-cli
else
  install -m 0644 %{_sourcedir}/daemon/LICENSE %{buildroot}%{_datadir}/licenses/nooops/LICENSE-cli
fi
install -m 0644 %{_sourcedir}/daemon/LICENSE %{buildroot}%{_datadir}/licenses/nooops/LICENSE-daemon

cat > %{buildroot}%{_sbindir}/nooops-daemon-setup <<'EOF'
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
chmod 0755 %{buildroot}%{_sbindir}/nooops-daemon-setup

%post
if [ "$1" -ge 2 ]; then
  PKG_ROOT="/usr/share/nooops/trusted-root.json"
  ETC_ROOT="/etc/nooops/trusted-root.json"
  if [ -f "$PKG_ROOT" ] && [ -d /etc/nooops ]; then
    if [ ! -f "$ETC_ROOT" ]; then
      install -m 0644 -o root -g root "$PKG_ROOT" "$ETC_ROOT"
    elif command -v node >/dev/null 2>&1 && node -e '
      const fs = require("node:fs");
      const pkg = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      const etc = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
      const pv = Number(pkg && pkg.signed && pkg.signed.version);
      const ev = Number(etc && etc.signed && etc.signed.version);
      process.exit(Number.isInteger(pv) && pv > 0 && (!Number.isInteger(ev) || pv > ev) ? 0 : 1);
    ' "$PKG_ROOT" "$ETC_ROOT" 2>/dev/null; then
      install -m 0644 -o root -g root "$PKG_ROOT" "$ETC_ROOT"
    fi
  fi
  if [ -x /usr/share/nooops/daemon/install.sh ] && [ -f /etc/nooops/config.json ] && [ -d /run/systemd/system ]; then
    /usr/share/nooops/daemon/install.sh --upgrade
  fi
fi

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
  systemctl disable --now nooops-promote.path nooops-updater.timer nooopsd.socket >/dev/null 2>&1 || true
  systemctl stop nooops-promote.service nooops-updater.service nooopsd.service 'nooopsd@*.service' >/dev/null 2>&1 || true
  for USER_DIR in /etc/nooops/users/*/; do
    EXTRA_UID="$(basename "$USER_DIR")"
    case "$EXTRA_UID" in ''|*[!0-9]*) continue ;; esac
    systemctl disable --now "nooopsd@$EXTRA_UID.socket" "nooopsd@$EXTRA_UID.service" >/dev/null 2>&1 || true
  done
fi

%files
%license %{_datadir}/licenses/nooops/LICENSE-cli
%license %{_datadir}/licenses/nooops/LICENSE-daemon
%{_bindir}/nooops
%{_sbindir}/nooops-daemon-setup
%{_prefix}/lib/nooops/cli.mjs
%{_datadir}/nooops
