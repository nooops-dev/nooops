#!/usr/bin/env bash
set -euo pipefail

ASSUME_YES=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --yes|-y)
      ASSUME_YES=1
      shift
      ;;
    *)
      echo "Error: Unknown option '$1'" >&2
      exit 1
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: uninstall.sh must be run with administrator access (sudo)." >&2
  exit 1
fi

if [[ "${ASSUME_YES}" -ne 1 ]]; then
  read -r -p "Remove nooopsd service, encrypted credentials, and nooops system user? [y/N] " REPLY
  if [[ ! "${REPLY}" =~ ^[Yy]$ ]]; then
    echo "Uninstall cancelled."
    exit 1
  fi
fi

CLIENT_GROUP=""
if [[ -f /etc/nooops/config.json ]] && command -v node >/dev/null 2>&1; then
  CLIENT_GROUP="$(node -e 'try{console.log(JSON.parse(require("fs").readFileSync("/etc/nooops/config.json","utf8")).clientGroup||"")}catch{}' || true)"
fi

systemctl disable --now nooops-promote.path >/dev/null 2>&1 || true
systemctl disable --now nooops-promote.service >/dev/null 2>&1 || true
systemctl disable --now nooops-updater.timer >/dev/null 2>&1 || true
systemctl disable --now nooops-updater.service >/dev/null 2>&1 || true
for USER_DIR in /etc/nooops/users/*/; do
  EXTRA_UID="$(basename "${USER_DIR}")"
  [[ "${EXTRA_UID}" =~ ^[0-9]+$ ]] || continue
  systemctl disable --now "nooopsd@${EXTRA_UID}.socket" "nooopsd@${EXTRA_UID}.service" >/dev/null 2>&1 || true
  rm -rf "/var/lib/nooops-u${EXTRA_UID}" "/run/nooops-u${EXTRA_UID}"
  rm -f "/etc/credstore.encrypted/nooops-master-key-u${EXTRA_UID}.cred"
  userdel "nooops-d${EXTRA_UID}" >/dev/null 2>&1 || true
  groupdel "nooops-d${EXTRA_UID}" >/dev/null 2>&1 || true
  groupdel "nooops-u${EXTRA_UID}" >/dev/null 2>&1 || true
done
systemctl disable --now nooopsd.service >/dev/null 2>&1 || true
systemctl disable --now nooopsd.socket >/dev/null 2>&1 || true
rm -f \
  /etc/systemd/system/nooops-promote.path \
  /etc/systemd/system/nooops-promote.service \
  /etc/systemd/system/nooops-updater.timer \
  /etc/systemd/system/nooops-updater.service \
  /etc/systemd/system/nooopsd.service \
  /etc/systemd/system/nooopsd@.service \
  /etc/systemd/system/nooopsd@.socket \
  /etc/systemd/system/nooopsd.socket
systemctl daemon-reload >/dev/null 2>&1 || true

rm -rf /var/lib/nooops /var/lib/nooops-staging /var/lib/nooops-launcher /etc/nooops /usr/local/lib/nooops /run/nooops
rm -f /etc/credstore.encrypted/nooops-master-key.cred

if id -u nooops >/dev/null 2>&1; then
  userdel nooops >/dev/null 2>&1 || true
fi
if getent group nooops >/dev/null 2>&1; then
  groupdel nooops >/dev/null 2>&1 || true
fi

if id -u nooops-updater >/dev/null 2>&1; then
  userdel nooops-updater >/dev/null 2>&1 || true
fi
if getent group nooops-updater >/dev/null 2>&1; then
  groupdel nooops-updater >/dev/null 2>&1 || true
fi

if [[ "${CLIENT_GROUP}" == nooops-u* ]] && getent group "${CLIENT_GROUP}" >/dev/null 2>&1; then
  groupdel "${CLIENT_GROUP}" >/dev/null 2>&1 || true
fi

echo "NoOops daemon removed cleanly."
echo "If you had a paired device, revoke it under Security -> Devices in your NoOops dashboard."
