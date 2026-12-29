#!/usr/bin/env bash
set -euo pipefail
unset NODE_OPTIONS NODE_PATH

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WITH_KEY="auto"
TARGET_USER="${SUDO_USER:-}"
ASSUME_YES=0
UPGRADE_MODE=0
ROTATE_MASTER_KEY=0
CUSTOM_SERVER_URL=""
ADD_USER=""
REMOVE_USER=""

TMP_FILES=()
cleanup() {
  if [[ ${#TMP_FILES[@]} -gt 0 ]]; then
    rm -f "${TMP_FILES[@]}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage: sudo ./install.sh [--user USERNAME] [--with-key=auto|tpm2|host] [--server-url URL] [--rotate-master-key] [--upgrade] [--yes]
       sudo ./install.sh --add-user USERNAME [--rotate-master-key] [--yes]
       sudo ./install.sh --remove-user USERNAME [--yes]

Installs or upgrades the privilege-separated NoOops background service (nooopsd) on
systemd Linux hosts (Debian, Ubuntu, Fedora, openSUSE, Arch) using systemd-creds encryption. --add-user gives another Linux user on this machine a separate
service instance with its own key, sign-in and socket; --remove-user deletes it.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user)
      TARGET_USER="${2:-}"
      shift 2
      ;;
    --with-key=*)
      WITH_KEY="${1#*=}"
      shift
      ;;
    --with-key)
      WITH_KEY="${2:-}"
      shift 2
      ;;
    --server-url=*)
      CUSTOM_SERVER_URL="${1#*=}"
      shift
      ;;
    --server-url)
      CUSTOM_SERVER_URL="${2:-}"
      shift 2
      ;;
    --add-user)
      ADD_USER="${2:-}"
      [[ -n "${ADD_USER}" ]] || { echo "Error: --add-user needs a user name." >&2; exit 1; }
      shift 2
      ;;
    --remove-user)
      REMOVE_USER="${2:-}"
      [[ -n "${REMOVE_USER}" ]] || { echo "Error: --remove-user needs a user name." >&2; exit 1; }
      shift 2
      ;;
    --rotate-master-key)
      ROTATE_MASTER_KEY=1
      shift
      ;;
    --upgrade)
      UPGRADE_MODE=1
      ASSUME_YES=1
      shift
      ;;
    --yes|-y)
      ASSUME_YES=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: Unknown option '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: install.sh must be run with administrator access (sudo)." >&2
  exit 1
fi

if [[ ! -d /run/systemd/system ]]; then
  echo "Error: systemd is required (no active systemd runtime found)." >&2
  exit 1
fi

NODE_BIN="$(command -v node || true)"
if [[ -z "${NODE_BIN}" ]]; then
  echo "Error: Node.js (>= 20) is required." >&2
  exit 1
fi

NODE_BIN="$(readlink -f "${NODE_BIN}")"
if [[ -z "${NODE_BIN}" || ! -x "${NODE_BIN}" ]]; then
  echo "Error: Resolved Node.js binary '${NODE_BIN}' is not executable." >&2
  exit 1
fi

NODE_UID="$(stat -c '%u' "${NODE_BIN}")"
NODE_MODE="$(stat -c '%a' "${NODE_BIN}")"
if [[ "${NODE_UID}" -ne 0 ]] || (( (8#${NODE_MODE} & 8#022) != 0 )); then
  echo "Error: Node.js at '${NODE_BIN}' must be owned by root and not group/world-writable (uid=${NODE_UID}, mode=${NODE_MODE})." >&2
  exit 1
fi

NODE_MAJOR="$("${NODE_BIN}" -p "process.versions.node.split('.')[0]")"
if [[ "${NODE_MAJOR}" -lt 20 ]]; then
  echo "Error: Node.js >= 20 is required (found $("${NODE_BIN}" -v))." >&2
  exit 1
fi

if [[ "${NODE_BIN}" == /home/* || "${NODE_BIN}" == /root/* ]]; then
  echo "Error: Node.js at '${NODE_BIN}' is inside a home directory, which systemd ProtectHome=yes blocks." >&2
  echo "Install system-wide Node.js (for example /usr/bin/node or /usr/local/bin/node) and re-run." >&2
  exit 1
fi

NORMALIZED_SERVER_URL=""
if [[ -n "${CUSTOM_SERVER_URL}" ]]; then
  if ! NORMALIZED_SERVER_URL="$("${NODE_BIN}" -e '
    const raw = String(process.argv[1] ?? "").trim();
    const parsed = new URL(raw);
    if (parsed.username || parsed.password || parsed.search || parsed.hash) process.exit(1);
    const host = parsed.hostname.toLowerCase();
    const isStrictHost = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:]+\])$/i.test(host);
    if (!isStrictHost) process.exit(1);
    const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
    if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) process.exit(1);
    if (parsed.pathname.replace(/\/+$/, "") !== "") process.exit(1);
    process.stdout.write(parsed.origin);
  ' "${CUSTOM_SERVER_URL}" 2>/dev/null)"; then
    echo "Error: Invalid --server-url '${CUSTOM_SERVER_URL}'. Expected an HTTPS origin (or loopback HTTP origin) without path or query." >&2
    exit 1
  fi
fi

# Arguments: configuration directory, state directory and service account (the main ones by default).
ensure_admin_token_and_daemon_identity() {
  local etc_dir="${1:-/etc/nooops}" state_dir="${2:-/var/lib/nooops}" account="${3:-nooops}"
  install -d -m 0755 -o root -g root "${etc_dir}"
  if [[ ! -e "${state_dir}" && ! -L "${state_dir}" ]]; then
    install -d -m 0700 -o "${account}" -g "${account}" "${state_dir}"
  fi

  local admin_token_path="${etc_dir}/admin.token"
  if [[ ! -f "${admin_token_path}" ]]; then
    "${NODE_BIN}" -e '
      const crypto = require("node:crypto");
      const fs = require("node:fs");
      const target = process.argv[1];
      const tmp = `${target}.tmp.${process.pid}`;
      const secret = crypto.randomBytes(32).toString("hex");
      fs.writeFileSync(tmp, `${secret}\n`, { flag: "wx", mode: 0o600 });
      fs.chmodSync(tmp, 0o600);
      fs.renameSync(tmp, target);
    ' "${admin_token_path}"
  fi
  chown root:root "${admin_token_path}"
  chmod 0600 "${admin_token_path}"

  # Keep daemon-id.key in root-owned etc_dir (loaded read-only via systemd LoadCredential=)
  # so root never chowns or chmods files inside daemon-writable state_dir.
  local id_priv_path="${etc_dir}/daemon-id.key"
  local legacy_priv_path="${state_dir}/daemon-id.key"
  local id_pub_path="${etc_dir}/daemon-id.pub"
  if [[ ! -f "${id_priv_path}" || ! -f "${id_pub_path}" ]]; then
    "${NODE_BIN}" -e '
      const crypto = require("node:crypto");
      const fs = require("node:fs");
      const [, privPath, pubPath, legacyPath] = process.argv;
      let privateKeyPem = null;
      let publicKeyPem = null;
      let migrated = false;
      if (!fs.existsSync(privPath) && legacyPath) {
        try {
          const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
          const fd = fs.openSync(legacyPath, flags);
          try {
            const st = fs.fstatSync(fd);
            if (st.isFile() && st.size > 0 && st.size <= 16384) {
              const raw = fs.readFileSync(fd, "utf8");
              const parsed = crypto.createPrivateKey(raw);
              if (parsed.asymmetricKeyType === "ed25519") {
                privateKeyPem = parsed.export({ type: "pkcs8", format: "pem" }).toString();
                publicKeyPem = crypto.createPublicKey(parsed).export({ type: "spki", format: "pem" }).toString();
                migrated = true;
              }
            }
          } finally {
            fs.closeSync(fd);
          }
        } catch {
          // Ignore symlinked, unreadable, or invalid legacy key in state_dir.
        }
      }
      if (!privateKeyPem || !publicKeyPem) {
        const pair = crypto.generateKeyPairSync("ed25519", {
          publicKeyEncoding: { type: "spki", format: "pem" },
          privateKeyEncoding: { type: "pkcs8", format: "pem" },
        });
        privateKeyPem = pair.privateKey;
        publicKeyPem = pair.publicKey;
      }
      const privTmp = `${privPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
      const pubTmp = `${pubPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
      fs.writeFileSync(privTmp, privateKeyPem, { flag: "wx", mode: 0o600 });
      fs.chmodSync(privTmp, 0o600);
      fs.renameSync(privTmp, privPath);
      fs.writeFileSync(pubTmp, publicKeyPem, { flag: "wx", mode: 0o644 });
      fs.chmodSync(pubTmp, 0o644);
      fs.renameSync(pubTmp, pubPath);
      if (migrated) {
        try { fs.unlinkSync(legacyPath); } catch {}
      }
    ' "${id_priv_path}" "${id_pub_path}" "${legacy_priv_path}"
  fi
  chown root:root "${id_priv_path}"
  chmod 0600 "${id_priv_path}"
  chown root:root "${id_pub_path}"
  chmod 0644 "${id_pub_path}"
}

install_binaries_and_units() {
  local client_group="$1"
  install -d -m 0755 -o root -g root /usr/local/lib/nooops
  install -m 0755 -o root -g root "${SCRIPT_DIR}/nooopsd.mjs" /usr/local/lib/nooops/nooopsd.mjs
  install -m 0755 -o root -g root "${SCRIPT_DIR}/launcher.mjs" /usr/local/lib/nooops/launcher.mjs
  install -m 0755 -o root -g root "${SCRIPT_DIR}/updater.mjs" /usr/local/lib/nooops/updater.mjs
  # Root-owned copy for --add-user and --remove-user; `nooops connect` offers it to new users.
  install -m 0755 -o root -g root "${SCRIPT_DIR}/install.sh" /usr/local/lib/nooops/nooops-setup

  sed -e "s|__NOOOPS_CLIENT_GROUP__|${client_group}|g" \
    "${SCRIPT_DIR}/systemd/nooopsd.socket" > /etc/systemd/system/nooopsd.socket
  sed -e "s|__NODE_BIN__|${NODE_BIN}|g" \
    "${SCRIPT_DIR}/systemd/nooopsd.service" > /etc/systemd/system/nooopsd.service
  cp "${SCRIPT_DIR}/systemd/nooopsd@.socket" /etc/systemd/system/nooopsd@.socket
  sed -e "s|__NODE_BIN__|${NODE_BIN}|g" \
    "${SCRIPT_DIR}/systemd/nooopsd@.service" > /etc/systemd/system/nooopsd@.service
  sed -e "s|__NODE_BIN__|${NODE_BIN}|g" \
    "${SCRIPT_DIR}/systemd/nooops-updater.service" > /etc/systemd/system/nooops-updater.service
  cp "${SCRIPT_DIR}/systemd/nooops-updater.timer" /etc/systemd/system/nooops-updater.timer
  sed -e "s|__NODE_BIN__|${NODE_BIN}|g" \
    "${SCRIPT_DIR}/systemd/nooops-promote.service" > /etc/systemd/system/nooops-promote.service
  cp "${SCRIPT_DIR}/systemd/nooops-promote.path" /etc/systemd/system/nooops-promote.path
  # Earlier versions created this directory without access for the authorized user.
  [[ ! -d /run/nooops ]] || chmod 0755 /run/nooops
  chmod 0644 \
    /etc/systemd/system/nooopsd.socket \
    /etc/systemd/system/nooopsd.service \
    /etc/systemd/system/nooopsd@.socket \
    /etc/systemd/system/nooopsd@.service \
    /etc/systemd/system/nooops-updater.service \
    /etc/systemd/system/nooops-updater.timer \
    /etc/systemd/system/nooops-promote.service \
    /etc/systemd/system/nooops-promote.path

  if command -v restorecon >/dev/null 2>&1; then
    restorecon -RF \
      /etc/credstore.encrypted \
      /etc/nooops \
      /usr/local/lib/nooops \
      /var/lib/nooops \
      /var/lib/nooops-staging \
      /var/lib/nooops-launcher \
      /etc/systemd/system/nooopsd.socket \
      /etc/systemd/system/nooopsd.service \
      /etc/systemd/system/nooopsd@.socket \
      /etc/systemd/system/nooopsd@.service \
      /etc/systemd/system/nooops-updater.service \
      /etc/systemd/system/nooops-updater.timer \
      /etc/systemd/system/nooops-promote.service \
      /etc/systemd/system/nooops-promote.path >/dev/null 2>&1 || true
  fi
}

# Provision the pinned release trust root (public keys) when this checkout ships one, so the
# staging timer is not left disabled just because the file was meant to be copied later.
enable_signed_updates() {
  local ROOT_CANDIDATE
  for ROOT_CANDIDATE in "${SCRIPT_DIR}/root.json" "${SCRIPT_DIR}/../ui/public/root.json"; do
    if [[ -f "${ROOT_CANDIDATE}" ]]; then
      if [[ ! -f /etc/nooops/trusted-root.json ]] || "${NODE_BIN}" -e '
        const fs = require("node:fs");
        const pkg = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
        const etc = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
        const pv = Number(pkg && pkg.signed && pkg.signed.version);
        const ev = Number(etc && etc.signed && etc.signed.version);
        process.exit(Number.isInteger(pv) && pv > 0 && (!Number.isInteger(ev) || pv > ev) ? 0 : 1);
      ' "${ROOT_CANDIDATE}" /etc/nooops/trusted-root.json 2>/dev/null; then
        install -m 0644 -o root -g root "${ROOT_CANDIDATE}" /etc/nooops/trusted-root.json
        command -v restorecon >/dev/null 2>&1 && restorecon -F /etc/nooops/trusted-root.json >/dev/null 2>&1 || true
        echo "Installed release trust root from ${ROOT_CANDIDATE}."
      fi
      break
    fi
  done

  if [[ -f /etc/nooops/trusted-root.json ]]; then
    systemctl enable --now nooops-updater.timer
    systemctl enable --now nooops-promote.path
    echo "nooops-updater.timer and nooops-promote.path enabled (found /etc/nooops/trusted-root.json)."
  else
    systemctl disable nooops-updater.timer >/dev/null 2>&1 || true
    systemctl disable nooops-promote.path >/dev/null 2>&1 || true
    echo "nooops-updater.timer and nooops-promote.path installed but disabled until /etc/nooops/trusted-root.json is provisioned."
  fi
}

# Arguments: output file and sealing key (tpm2 or host).
seal_master_key() {
  local CRED_OUT="$1" key_mode="$2"
  install -d -m 0755 /etc/credstore.encrypted
  if [[ -f "${CRED_OUT}" && "${ROTATE_MASTER_KEY}" -ne 1 ]]; then
    echo "Preserving existing encrypted master key at ${CRED_OUT} (pass --rotate-master-key to rotate)."
  else
    local prev_umask
    prev_umask="$(umask)"
    umask 077
    TMP_MASTER_KEY="$(mktemp)"
    TMP_CRED_OUT="${CRED_OUT}.tmp.$$"
    umask "${prev_umask}"
    TMP_FILES+=("${TMP_MASTER_KEY}" "${TMP_CRED_OUT}")
    chmod 600 "${TMP_MASTER_KEY}"
    head -c 32 /dev/urandom > "${TMP_MASTER_KEY}"
    systemd-creds encrypt --name=nooops-master-key --with-key="${key_mode}" "${TMP_MASTER_KEY}" "${TMP_CRED_OUT}"
    rm -f "${TMP_MASTER_KEY}"
    chmod 0400 "${TMP_CRED_OUT}"
    chown root:root "${TMP_CRED_OUT}"
    mv -f "${TMP_CRED_OUT}" "${CRED_OUT}"
  fi
}

# Arguments: config file, protection mode, user, uid, group, extra server URL, [state dir, socket, config to copy servers from, idle exit seconds].
write_daemon_config() {
  local cfg_path="$1"
  "${NODE_BIN}" -e '
  const fs = require("node:fs");
  const [, cfgPath, protectionMode, allowedUser, allowedUid, clientGroup, extraUrl, stateDir, socketPath, baseCfgPath, idleExit] = process.argv;
  const base = baseCfgPath ? JSON.parse(fs.readFileSync(baseCfgPath, "utf8")) : {};
  const allowedServerUrls = Array.isArray(base.allowedServerUrls)
    ? [...base.allowedServerUrls]
    : ["https://nooops.dev", "https://app.nooops.dev"];
  if (extraUrl && !allowedServerUrls.includes(extraUrl)) {
    allowedServerUrls.push(extraUrl);
  }
  let existing = {};
  if (fs.existsSync(cfgPath)) {
    try { existing = JSON.parse(fs.readFileSync(cfgPath, "utf8")); } catch {}
  }
  const payload = {
    ...(existing && typeof existing === "object" && !Array.isArray(existing) && existing.allowDirectMode === true
      ? { allowDirectMode: true }
      : {}),
    protectionMode,
    allowedUser,
    allowedUid: Number(allowedUid),
    clientGroup,
    allowedServerUrls,
    stateDir: stateDir || "/var/lib/nooops",
    socketPath: socketPath || "/run/nooops/nooopsd.sock",
    ...(idleExit ? { idleExitSeconds: Number(idleExit) } : {}),
  };
  const tmpPath = `${cfgPath}.tmp.${process.pid}`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, { mode: 0o644 });
  fs.chmodSync(tmpPath, 0o644);
  fs.renameSync(tmpPath, cfgPath);
' "$@"
  chmod 0644 "${cfg_path}"
  chown root:root "${cfg_path}"
}

NOLOGIN_SHELL=""
for cand in /usr/sbin/nologin /sbin/nologin /usr/bin/nologin /bin/nologin /bin/false; do
  if [[ -x "${cand}" ]]; then
    NOLOGIN_SHELL="${cand}"
    break
  fi
done
if [[ -z "${NOLOGIN_SHELL}" ]]; then
  echo "Error: Could not find a nologin or false shell binary." >&2
  exit 1
fi

ensure_system_user() {
  local name="$1"
  if ! getent group "${name}" >/dev/null 2>&1; then
    groupadd --system "${name}"
  fi
  if ! id -u "${name}" >/dev/null 2>&1; then
    useradd --system --gid "${name}" --no-create-home --shell "${NOLOGIN_SHELL}" "${name}"
  fi
}

# The first user keeps nooopsd.service. Every added user gets nooopsd@<uid>: separate master key, admin
# token, identity key, credentials, socket and system account, so nobody can use or replace another
# user's sign-in. The socket starts the instance on demand; it exits again when idle.
manage_extra_user() {
  local name="$1" action="$2" uid group account etc_dir state_dir cred base_uid mode
  local base_cfg="/etc/nooops/config.json"
  if [[ ! -f "${base_cfg}" || ! -f /etc/systemd/system/nooopsd@.service ]]; then
    echo "Error: Install or upgrade the service first (install.sh --user USERNAME, or --upgrade)." >&2
    return 1
  fi
  if [[ "${action}" == "remove" && "${name}" =~ ^[0-9]+$ ]]; then
    uid="${name}"
  else
    uid="$(id -u "${name}" 2>/dev/null || true)"
  fi
  if [[ -z "${uid}" || "${uid}" -eq 0 ]]; then
    echo "Error: '${name}' is not a non-root Linux user on this machine." >&2
    return 1
  fi
  base_uid="$("${NODE_BIN}" -p 'JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")).allowedUid' "${base_cfg}")"
  if [[ "${uid}" == "${base_uid}" ]]; then
    echo "Error: '${name}' already uses the main service (nooopsd.service)." >&2
    return 1
  fi
  group="nooops-u${uid}"
  account="nooops-d${uid}"
  etc_dir="/etc/nooops/users/${uid}"
  state_dir="/var/lib/nooops-u${uid}"
  cred="/etc/credstore.encrypted/nooops-master-key-u${uid}.cred"

  if [[ "${ASSUME_YES}" -ne 1 ]]; then
    read -r -p "Proceed: ${action} the separate NoOops service for ${name}? [y/N] " REPLY
    [[ "${REPLY}" =~ ^[Yy]$ ]] || { echo "Cancelled."; return 1; }
  fi

  if [[ "${action}" == "remove" ]]; then
    if [[ ! -d "${etc_dir}" ]]; then
      echo "Error: '${name}' has no separate service." >&2
      return 1
    fi
    systemctl disable --now "nooopsd@${uid}.socket" "nooopsd@${uid}.service"
    rm -rf "${etc_dir}" "${state_dir}" "/run/nooops-u${uid}"
    rm -f "${cred}"
    userdel "${account}" >/dev/null 2>&1 || true
    getent group "${account}" >/dev/null 2>&1 && groupdel "${account}"
    getent group "${group}" >/dev/null 2>&1 && groupdel "${group}"
    echo "Removed the NoOops service of ${name}. If it was paired, revoke the device in the dashboard."
    return 0
  fi

  mode="$("${NODE_BIN}" -p 'JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")).protectionMode' "${base_cfg}")"
  getent group "${group}" >/dev/null 2>&1 || groupadd --system "${group}"
  usermod -a -G "${group}" "${name}"
  ensure_system_user "${account}"
  if [[ "${mode}" == "systemd-tpm2" ]]; then
    seal_master_key "${cred}" tpm2
  else
    seal_master_key "${cred}" host
  fi
  install -d -m 0755 -o root -g root /etc/nooops/users
  systemctl stop "nooopsd@${uid}.socket" "nooopsd@${uid}.service" >/dev/null 2>&1 || true
  ensure_admin_token_and_daemon_identity "${etc_dir}" "${state_dir}" "${account}"
  write_daemon_config "${etc_dir}/config.json" "${mode}" "${name}" "${uid}" "${group}" "${NORMALIZED_SERVER_URL}" \
    "${state_dir}" "/run/nooops-u${uid}/nooopsd.sock" "${base_cfg}" 600
  if command -v restorecon >/dev/null 2>&1; then
    restorecon -RF "${etc_dir}" "${state_dir}" "${cred}" >/dev/null 2>&1 || true
  fi
  systemctl daemon-reload
  systemctl enable --now "nooopsd@${uid}.socket"
  # Prove now that it starts, instead of on the first request of the user.
  systemctl start "nooopsd@${uid}.service"
  sleep 1
  if ! systemctl is-active --quiet "nooopsd@${uid}.service"; then
    echo "Error: the service did not start. Check: sudo journalctl -u nooopsd@${uid}.service -n 50" >&2
    return 1
  fi
  echo "NoOops service for ${name} is ready. ${name} signs in with: nooops connect (in a new login session)"
}

if [[ -n "${ADD_USER}" && -n "${REMOVE_USER}" ]]; then
  echo "Error: Use --add-user or --remove-user, not both." >&2
  exit 1
fi
if [[ -n "${ADD_USER}" ]]; then
  manage_extra_user "${ADD_USER}" add
  exit 0
fi
if [[ -n "${REMOVE_USER}" ]]; then
  manage_extra_user "${REMOVE_USER}" remove
  exit 0
fi

if [[ ! -d "${SCRIPT_DIR}/systemd" ]]; then
  echo "Error: This copy only adds or removes users (--add-user, --remove-user)." >&2
  exit 1
fi

if [[ "${UPGRADE_MODE}" -eq 1 ]]; then
  if [[ ! -f /etc/nooops/config.json ]]; then
    echo "Error: /etc/nooops/config.json not found. Run install.sh without --upgrade for initial setup." >&2
    exit 1
  fi
  CLIENT_GROUP="$("${NODE_BIN}" -e '
    const fs = require("node:fs");
    const cfg = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    if (typeof cfg.clientGroup !== "string" || !/^[a-zA-Z0-9._-]+$/.test(cfg.clientGroup)) {
      process.exit(1);
    }
    process.stdout.write(cfg.clientGroup);
  ' /etc/nooops/config.json)"
  if [[ -z "${CLIENT_GROUP}" ]]; then
    echo "Error: Could not read valid clientGroup from /etc/nooops/config.json." >&2
    exit 1
  fi

  DAEMON_WAS_ACTIVE=0
  if systemctl is-active --quiet nooopsd.service; then
    DAEMON_WAS_ACTIVE=1
  fi

  ensure_admin_token_and_daemon_identity

  "${NODE_BIN}" -e '
    const fs = require("node:fs");
    const [, cfgPath, extraUrl] = process.argv;
    const cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
    const urls = Array.isArray(cfg.allowedServerUrls) && cfg.allowedServerUrls.length > 0
      ? [...cfg.allowedServerUrls]
      : ["https://nooops.dev", "https://app.nooops.dev"];
    if (extraUrl && !urls.includes(extraUrl)) urls.push(extraUrl);
    cfg.allowedServerUrls = urls;
    const tmpPath = `${cfgPath}.tmp.${process.pid}`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(cfg, null, 2)}\n`, { mode: 0o644 });
    fs.chmodSync(tmpPath, 0o644);
    fs.renameSync(tmpPath, cfgPath);
  ' /etc/nooops/config.json "${NORMALIZED_SERVER_URL}"
  chmod 0644 /etc/nooops/config.json
  chown root:root /etc/nooops/config.json

  install_binaries_and_units "${CLIENT_GROUP}"
  if [[ -f /var/lib/nooops-launcher/state.json ]]; then
    "${NODE_BIN}" -e '
      const crypto = require("node:crypto");
      const fs = require("node:fs");
      const [, daemonPath, statePath] = process.argv;
      const parseVer = (v) => {
        const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(String(v || "").trim());
        return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
      };
      const cmp = (a, b) => {
        for (let i = 0; i < 3; i++) {
          if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
        }
        return 0;
      };
      const bytes = fs.readFileSync(daemonPath);
      const match = /version:\s*"([0-9]+\.[0-9]+\.[0-9]+)"/.exec(bytes.toString("utf8"));
      if (!match) process.exit(0);
      const newVer = match[1];
      const state = JSON.parse(fs.readFileSync(statePath, "utf8"));
      const curParsed = parseVer(state.currentVersion);
      const newParsed = parseVer(newVer);
      if (newParsed && (!curParsed || cmp(newParsed, curParsed) >= 0)) {
        state.currentVersion = newVer;
        state.lastGoodVersion = newVer;
        state.sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
        state.updatedAt = new Date().toISOString();
        const tmp = `${statePath}.tmp.${process.pid}`;
        fs.writeFileSync(tmp, `${JSON.stringify(state, null, 2)}\n`, { flag: "wx", mode: 0o600 });
        fs.chmodSync(tmp, 0o600);
        fs.renameSync(tmp, statePath);
      }
    ' /usr/local/lib/nooops/nooopsd.mjs /var/lib/nooops-launcher/state.json 2>/dev/null || true
    chown root:root /var/lib/nooops-launcher/state.json >/dev/null 2>&1 || true
    chmod 0600 /var/lib/nooops-launcher/state.json >/dev/null 2>&1 || true
  fi
  for USER_DIR in /etc/nooops/users/*/; do
    EXTRA_UID="$(basename "${USER_DIR}")"
    [[ "${EXTRA_UID}" =~ ^[0-9]+$ ]] || continue
    ensure_admin_token_and_daemon_identity "/etc/nooops/users/${EXTRA_UID}" "/var/lib/nooops-u${EXTRA_UID}" "nooops-d${EXTRA_UID}"
  done
  systemctl daemon-reload
  if [[ "${DAEMON_WAS_ACTIVE}" -eq 1 ]]; then
    systemctl try-restart nooopsd.service || true
    sleep 2
  fi
  if [[ "${DAEMON_WAS_ACTIVE}" -eq 1 ]] && ! systemctl is-active --quiet nooopsd.service; then
    echo "Error: nooopsd.service is not running after the upgrade. Check: sudo journalctl -u nooopsd.service -n 50" >&2
    exit 1
  fi
  # Restart active per-user instances independently of whether nooopsd.service is active.
  for unit in $(systemctl list-units --type=service --state=active --plain --no-legend 'nooopsd@*.service' 2>/dev/null | awk '{print $1}'); do
    systemctl try-restart "${unit}" >/dev/null 2>&1 || true
  done
  systemctl try-restart nooops-updater.timer >/dev/null 2>&1 || true
  systemctl try-restart nooops-promote.path >/dev/null 2>&1 || true
  enable_signed_updates
  echo "nooopsd upgraded cleanly (existing master key, admin token, identity key, and credentials preserved)."
  exit 0
fi

if [[ -z "${TARGET_USER}" || "${TARGET_USER}" == "root" ]]; then
  echo "Error: Specify the non-root Linux user who will run the CLI via --user USERNAME." >&2
  exit 1
fi

if ! id "${TARGET_USER}" >/dev/null 2>&1; then
  echo "Error: Linux user '${TARGET_USER}' does not exist." >&2
  exit 1
fi

if ! command -v systemd-creds >/dev/null 2>&1; then
  echo "Error: systemd-creds was not found." >&2
  exit 1
fi

if [[ "${WITH_KEY}" != "auto" && "${WITH_KEY}" != "tpm2" && "${WITH_KEY}" != "host" ]]; then
  echo "Error: --with-key must be auto, tpm2, or host." >&2
  exit 1
fi

echo "NoOops Stage 1B installer will configure:"
echo "  - System service user:  nooops (no login shell, isolated state dir /var/lib/nooops)"
echo "  - Staging user:         nooops-updater (unprivileged staging dir /var/lib/nooops-staging)"
echo "  - Authorized CLI user:  ${TARGET_USER}"
echo "  - Socket path:          /run/nooops/nooopsd.sock (0660)"
echo "  - Protected binaries:   /usr/local/lib/nooops/{nooopsd,launcher,updater}.mjs (root-owned)"
echo "  - Launcher state dir:   /var/lib/nooops-launcher (0700 root-owned)"
echo "  - Encrypted master key: /etc/credstore.encrypted/nooops-master-key.cred (mode: ${WITH_KEY})"

if [[ "${ASSUME_YES}" -ne 1 ]]; then
  read -r -p "Proceed with installation? [y/N] " REPLY
  if [[ ! "${REPLY}" =~ ^[Yy]$ ]]; then
    echo "Installation cancelled."
    exit 1
  fi
fi

probe_tpm2() {
  if [[ ! -e /dev/tpmrm0 && ! -e /dev/tpm0 ]]; then
    return 1
  fi
  local has_tpm
  has_tpm="$(systemd-analyze has-tpm2 2>/dev/null | head -n1 || true)"
  if [[ "${has_tpm}" == "no" ]]; then
    return 1
  fi
  local tmp_raw tmp_cred tmp_dec
  local prev_umask
  prev_umask="$(umask)"
  umask 077
  tmp_raw="$(mktemp)"
  tmp_cred="$(mktemp)"
  tmp_dec="$(mktemp)"
  umask "${prev_umask}"
  TMP_FILES+=("${tmp_raw}" "${tmp_cred}" "${tmp_dec}")
  chmod 600 "${tmp_raw}" "${tmp_cred}" "${tmp_dec}"
  head -c 32 /dev/urandom > "${tmp_raw}"
  if systemd-creds encrypt --name=nooops-tpm-probe --with-key=tpm2 "${tmp_raw}" "${tmp_cred}" >/dev/null 2>&1 \
    && systemd-creds decrypt --name=nooops-tpm-probe "${tmp_cred}" "${tmp_dec}" >/dev/null 2>&1 \
    && cmp -s "${tmp_raw}" "${tmp_dec}"; then
    rm -f "${tmp_raw}" "${tmp_cred}" "${tmp_dec}"
    return 0
  fi
  rm -f "${tmp_raw}" "${tmp_cred}" "${tmp_dec}"
  return 1
}

SELECTED_KEY=""
PROTECTION_MODE=""
if [[ "${WITH_KEY}" == "tpm2" ]]; then
  if ! probe_tpm2; then
    echo "Error: TPM2 credential encryption check failed. Refusing to downgrade." >&2
    exit 1
  fi
  SELECTED_KEY="tpm2"
  PROTECTION_MODE="systemd-tpm2"
elif [[ "${WITH_KEY}" == "host" ]]; then
  SELECTED_KEY="host"
  PROTECTION_MODE="systemd-host-key"
else
  if probe_tpm2; then
    SELECTED_KEY="tpm2"
    PROTECTION_MODE="systemd-tpm2"
  else
    SELECTED_KEY="host"
    PROTECTION_MODE="systemd-host-key"
  fi
fi

if [[ "${PROTECTION_MODE}" == "systemd-host-key" ]]; then
  echo "Warning: TPM2 unavailable or host-key selected. Using systemd host-key sealing." >&2
  echo "Full system backups containing /var/lib/systemd/credential.secret can decrypt this host credential." >&2
fi

ensure_system_user nooops
ensure_system_user nooops-updater

TARGET_UID="$(id -u "${TARGET_USER}")"
CLIENT_GROUP="nooops-u${TARGET_UID}"
ADDED_SUPPLEMENTARY_GROUP=0
if ! getent group "${CLIENT_GROUP}" >/dev/null 2>&1; then
  groupadd --system "${CLIENT_GROUP}"
fi
if ! id -nG "${TARGET_USER}" | tr ' ' '\n' | grep -qx "${CLIENT_GROUP}"; then
  usermod -a -G "${CLIENT_GROUP}" "${TARGET_USER}"
  ADDED_SUPPLEMENTARY_GROUP=1
fi

seal_master_key /etc/credstore.encrypted/nooops-master-key.cred "${SELECTED_KEY}"

install -d -m 0755 /etc/nooops
write_daemon_config /etc/nooops/config.json "${PROTECTION_MODE}" "${TARGET_USER}" "${TARGET_UID}" "${CLIENT_GROUP}" "${NORMALIZED_SERVER_URL}"

install -d -m 0700 -o nooops -g nooops /var/lib/nooops
ensure_admin_token_and_daemon_identity
install -d -m 0755 -o nooops-updater -g nooops-updater /var/lib/nooops-staging
install -d -m 0700 -o root -g root /var/lib/nooops-launcher

install_binaries_and_units "${CLIENT_GROUP}"

LAUNCHER_STATE_PATH="/var/lib/nooops-launcher/state.json"
if [[ ! -f "${LAUNCHER_STATE_PATH}" ]]; then
  "${NODE_BIN}" -e '
    const crypto = require("node:crypto");
    const fs = require("node:fs");
    const [, daemonPath, statePath] = process.argv;
    const bytes = fs.readFileSync(daemonPath);
    const text = bytes.toString("utf8");
    const match = /version:\s*"([0-9]+\.[0-9]+\.[0-9]+)"/.exec(text);
    const currentVersion = match ? match[1] : "0.1.7";
    const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
    const state = {
      currentVersion,
      lastGoodVersion: currentVersion,
      targetName: "nooopsd.mjs",
      sha256,
      updatedAt: new Date().toISOString(),
    };
    const tmpPath = `${statePath}.tmp.${process.pid}`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, statePath);
  ' /usr/local/lib/nooops/nooopsd.mjs "${LAUNCHER_STATE_PATH}"
  chmod 0600 "${LAUNCHER_STATE_PATH}"
  chown root:root "${LAUNCHER_STATE_PATH}"
fi

systemctl daemon-reload
systemctl enable --now nooopsd.socket
systemctl enable --now nooopsd.service
systemctl is-active --quiet nooopsd.socket
systemctl is-active --quiet nooopsd.service

enable_signed_updates

echo "nooopsd installed and running (protectionMode=${PROTECTION_MODE}, clientGroup=${CLIENT_GROUP})."
if [[ "${ADDED_SUPPLEMENTARY_GROUP}" -eq 1 ]]; then
  echo "Note: ${TARGET_USER} was added to ${CLIENT_GROUP}. Open a new shell or run 'newgrp ${CLIENT_GROUP}' before running CLI commands."
fi
