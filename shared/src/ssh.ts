export interface SshHost {
  id: string;
  slug: string;
  hostname: string;
  port: number;
  host_pubkey: string;
  allowed_users: string[];
  last_synced_at: number | null;
  locked_at: number | null;
  created_at: number;
}

export interface SshKeyGrant {
  id: string;
  host_id: string;
  host_slug?: string;
  hostname?: string;
  device_id: string | null;
  device_name: string;
  linux_user: string;
  public_key: string;
  fingerprint: string;
  expires_at: number | null;
  revoked_at: number | null;
  created_at: number;
}

export interface SshKnockStartResponse {
  user_code: string;
  device_code: string;
  confirmation_phrase: string;
  verification_uri: string;
  verification_uri_complete: string;
  fingerprint: string;
  expires_in: number;
  interval: number;
}

export interface SshKnockPollResponse {
  status: "pending" | "slow_down" | "approved" | "denied" | "expired";
  host?: {
    slug: string;
    hostname: string;
    port: number;
    host_pubkey: string;
  };
  linux_user?: string;
  expires_at?: number | null;
  error?: string;
}

const ALLOWED_SSH_KEY_TYPES = new Set([
  "ssh-ed25519",
  "ecdsa-sha2-nistp256",
  "ecdsa-sha2-nistp384",
  "ecdsa-sha2-nistp521",
  "ssh-rsa",
  "sk-ssh-ed25519@openssh.com",
  "sk-ecdsa-sha2-nistp256@openssh.com",
]);

const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const SSH_USER_RE = /^[A-Za-z_][A-Za-z0-9._-]{0,31}$/;
const BLOCKED_SSH_USERS = new Set([
  "root",
  "administrator",
  "system",
  "guest",
  "__proto__",
  "constructor",
  "prototype",
  "con",
  "prn",
  "aux",
  "nul",
  "com1",
  "com2",
  "com3",
  "com4",
  "com5",
  "com6",
  "com7",
  "com8",
  "com9",
  "lpt1",
  "lpt2",
  "lpt3",
  "lpt4",
  "lpt5",
  "lpt6",
  "lpt7",
  "lpt8",
  "lpt9",
]);
const HOST_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,39}$/;
const HOSTNAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/;
const IPV6_RE = /^[0-9a-fA-F:]{2,45}$/;

export function isValidSshPort(port: unknown): port is number {
  return typeof port === "number" && Number.isInteger(port) && port >= 1 && port <= 65535;
}

export function isValidLinuxUser(user: string): boolean {
  if (typeof user !== "string" || !user || user !== user.trim()) return false;
  if (BLOCKED_SSH_USERS.has(user.toLowerCase())) return false;
  if (user.includes("..")) return false;
  return SSH_USER_RE.test(user);
}

export function isValidSshHostSlug(slug: string): boolean {
  if (typeof slug !== "string" || !slug || slug !== slug.trim()) return false;
  return HOST_SLUG_RE.test(slug);
}

export function isValidSshHostname(hostname: string): boolean {
  if (typeof hostname !== "string" || !hostname || hostname !== hostname.trim()) return false;
  if (hostname.includes("..") || hostname.startsWith("-")) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
    const octets = hostname.split(".").map(Number);
    return octets.length === 4 && octets.every((n) => Number.isInteger(n) && n >= 0 && n <= 255);
  }
  if (/^[0-9.]+$/.test(hostname)) {
    return false;
  }
  if (HOSTNAME_RE.test(hostname)) return true;
  // Allow canonical IPv6 literals (at least two colons, no triple colons)
  if (IPV6_RE.test(hostname) && hostname.includes(":") && !hostname.includes(":::")) {
    const colons = hostname.split(":").length - 1;
    return colons >= 2 && colons <= 7;
  }
  return false;
}

export interface ParsedOpenSshKey {
  type: string;
  keyBase64: string;
  normalized: string;
}

/**
 * Validates and normalizes an OpenSSH public key line (stripping comments,
 * rejecting newlines/options, and verifying RFC 4253 binary wire header).
 */
export function parseOpenSshPublicKey(raw: string): ParsedOpenSshKey | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 4096 || /[\r\n\0]/.test(trimmed)) return null;
  const parts = trimmed.split(/\s+/);
  if (parts.length < 2) return null;
  const type = parts[0]!;
  const keyBase64 = parts[1]!;
  if (!ALLOWED_SSH_KEY_TYPES.has(type)) return null;
  if (keyBase64.length < 32 || keyBase64.length > 3072 || keyBase64.length % 4 !== 0) return null;
  if (!BASE64_RE.test(keyBase64)) return null;

  let bin: string;
  try {
    bin = atob(keyBase64);
  } catch {
    return null;
  }
  if (bin.length < 4 + type.length + 4) return null;
  const typeLen =
    ((bin.charCodeAt(0) << 24) >>> 0) +
    (bin.charCodeAt(1) << 16) +
    (bin.charCodeAt(2) << 8) +
    bin.charCodeAt(3);
  if (typeLen !== type.length) return null;
  const wireType = bin.slice(4, 4 + typeLen);
  if (wireType !== type) return null;
  // Require >= 2048-bit modulus for ssh-rsa (~275+ byte wire blob)
  if (type === "ssh-rsa" && bin.length < 275) return null;

  return {
    type,
    keyBase64,
    normalized: `${type} ${keyBase64}`,
  };
}

/**
 * Computes the standard OpenSSH SHA-256 fingerprint (`SHA256:<base64-no-pad>`),
 * matching `ssh-keygen -lf`.
 */
export async function sshPublicKeyFingerprint(keyBase64: string): Promise<string> {
  const bin = atob(keyBase64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  let out = "";
  const arr = new Uint8Array(digest);
  for (let i = 0; i < arr.length; i++) {
    out += String.fromCharCode(arr[i]!);
  }
  return `SHA256:${btoa(out).replace(/=+$/, "")}`;
}

const STRICT_URL_HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:]+\])$/i;

export function normalizeSshAppOrigin(origin: string | undefined): string {
  if (typeof origin === "string" && origin.trim()) {
    try {
      const parsed = new URL(origin.trim());
      if (
        (parsed.protocol === "https:" || parsed.protocol === "http:") &&
        parsed.hostname &&
        STRICT_URL_HOST_RE.test(parsed.hostname)
      ) {
        return parsed.origin;
      }
    } catch {
      // fall through to default
    }
  }
  return "https://app.nooops.dev";
}

/**
 * Linux host setup script served at GET /ssh-host.sh.
 * Installs a cached 30s systemd timer + sshd drop-in (offline-safe, zero latency).
 */
export function sshHostInstallScript(origin: string): string {
  const safeOrigin = normalizeSshAppOrigin(origin);
  const shOrigin = safeOrigin.replace(/'/g, "'\\''");
  return `#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:\${PATH:-}"
DEFAULT_NOOOPS_ORIGIN='${shOrigin}'

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: run this installer with sudo (e.g. curl -fsSL '\${DEFAULT_NOOOPS_ORIGIN}/ssh-host.sh' | sudo NOOOPS_HOST_TOKEN=... bash)" >&2
  exit 1
fi

JSON_RUNTIME=""
NODE_BIN=""
if command -v python3 >/dev/null 2>&1; then
  JSON_RUNTIME="python3"
elif [[ -x /usr/bin/node ]]; then
  JSON_RUNTIME="node"
  NODE_BIN="/usr/bin/node"
elif [[ -x /usr/local/bin/node ]]; then
  JSON_RUNTIME="node"
  NODE_BIN="/usr/local/bin/node"
else
  echo "Error: python3 or system node (/usr/bin/node or /usr/local/bin/node) is required." >&2
  exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "Error: curl is required." >&2
  exit 1
fi
if ! command -v sshd >/dev/null 2>&1; then
  echo "Error: OpenSSH server (sshd) is required." >&2
  exit 1
fi

NOOOPS_URL="\${NOOOPS_URL:-\$DEFAULT_NOOOPS_ORIGIN}"
NOOOPS_URL="\${NOOOPS_URL%/}"
URL_RE='^https?://[][A-Za-z0-9._:-]+$'
TOKEN_RE='^nooops_host_[A-Za-z0-9_-]{16,128}$'
if [[ ! "$NOOOPS_URL" =~ $URL_RE ]]; then
  echo "Error: Invalid NOOOPS_URL (must be an http(s):// origin without path, quotes, or whitespace)." >&2
  exit 1
fi
if [[ "$NOOOPS_URL" == http://* ]]; then
  echo "Warning: NOOOPS_URL ($NOOOPS_URL) uses plain HTTP; SSH key sync and host token will traverse the network unencrypted unless tunnelled." >&2
fi

NOOOPS_HOST_TOKEN="\${NOOOPS_HOST_TOKEN:-}"
if [[ "\${NOOOPS_SSH_STRICT:-0}" == "1" ]]; then
  NOOOPS_SSH_STRICT="1"
else
  NOOOPS_SSH_STRICT="0"
fi
if [[ "\${NOOOPS_KICK_ON_REVOKE:-\${NOOOPS_SSH_STRICT}}" == "1" ]]; then
  NOOOPS_KICK_ON_REVOKE="1"
else
  NOOOPS_KICK_ON_REVOKE="0"
fi

DETECTED_USER="\${SUDO_USER:-}"
if [[ -z "$DETECTED_USER" || "$DETECTED_USER" == "root" ]]; then
  DETECTED_USER="$(awk -F: '$3>=1000 && $3<65534 && $1!="nobody"{print $1; exit}' /etc/passwd || true)"
fi

json_get() {
  local key="$1"
  if [[ "$JSON_RUNTIME" == "python3" ]]; then
    python3 -c '
import json, re, sys
try:
    d = json.loads(sys.stdin.read())
    cur = d
    for part in sys.argv[1].split("."):
        cur = cur.get(part) if isinstance(cur, dict) else None
    val = "" if cur is None else str(cur)
    val = re.sub(r"[\\x00-\\x1f\\x7f-\\x9f]", "", val)
    sys.stdout.write(val)
except Exception:
    pass
' "$key"
  else
    "$NODE_BIN" -e '
try {
  const fs = require("node:fs");
  const d = JSON.parse(fs.readFileSync(0, "utf8"));
  let cur = d;
  for (const part of process.argv[1].split(".")) {
    cur = cur && typeof cur === "object" ? cur[part] : undefined;
  }
  const val = cur == null ? "" : String(cur).replace(/[\\x00-\\x1f\\x7f-\\x9f]/g, "");
  process.stdout.write(val);
} catch {}
' "$key"
  fi
}

build_enroll_json() {
  if [[ "$JSON_RUNTIME" == "python3" ]]; then
    python3 -c '
import json, os, sys
payload = {
    "slug": sys.argv[1],
    "hostname": sys.argv[2],
    "port": int(sys.argv[3]) if sys.argv[3].isdigit() else 22,
    "host_pubkey": sys.argv[4],
    "allowed_users": [sys.argv[5]] if sys.argv[5] else [],
    "os": "linux/" + os.uname().release,
}
sys.stdout.write(json.dumps(payload))
' "$1" "$2" "$3" "$4" "$5"
  else
    "$NODE_BIN" -e '
const payload = {
  slug: process.argv[1],
  hostname: process.argv[2],
  port: Number(process.argv[3]) || 22,
  host_pubkey: process.argv[4],
  allowed_users: process.argv[5] ? [process.argv[5]] : [],
  os: "linux/" + require("node:os").release(),
};
process.stdout.write(JSON.stringify(payload));
' "$1" "$2" "$3" "$4" "$5"
  fi
}

if [[ -z "$NOOOPS_HOST_TOKEN" ]]; then
  echo "No NOOOPS_HOST_TOKEN provided -> starting 1-command phone-approved host registration..."
  HOST_PUBKEY=""
  for kf in /etc/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ecdsa_key.pub /etc/ssh/ssh_host_rsa_key.pub; do
    if [[ -r "$kf" ]]; then
      HOST_PUBKEY="$(head -n 1 "$kf")"
      break
    fi
  done
  if [[ -z "$HOST_PUBKEY" ]]; then
    echo "Error: Could not find an OpenSSH host public key in /etc/ssh/." >&2
    exit 1
  fi
  DETECTED_SLUG="$(hostname -s 2>/dev/null || hostname | cut -d. -f1)"
  DETECTED_HOST="$(hostname -f 2>/dev/null || hostname)"
  if command -v tailscale >/dev/null 2>&1; then
    TS_RAW="$(tailscale status --json 2>/dev/null || true)"
    if [[ -n "$TS_RAW" ]]; then
      TS_DNS="$(printf '%s' "$TS_RAW" | json_get "Self.DNSName")"
      TS_DNS="\${TS_DNS%.}"
      if [[ -n "$TS_DNS" ]]; then DETECTED_HOST="$TS_DNS"; fi
    fi
  fi

  if [[ ! -d /run/sshd ]]; then
    install -d -m 0755 /run/sshd
  fi
  DETECTED_PORT="$( (sshd -T 2>/dev/null || true) | awk '$1=="port" && !f {print $2; f=1}' )"
  if [[ ! "$DETECTED_PORT" =~ ^[0-9]+$ ]] || (( DETECTED_PORT < 1 || DETECTED_PORT > 65535 )); then
    DETECTED_PORT="22"
  fi

  ENROLL_JSON="$(build_enroll_json "$DETECTED_SLUG" "$DETECTED_HOST" "$DETECTED_PORT" "$HOST_PUBKEY" "$DETECTED_USER")"

  START_RESP="$(curl -fsS --max-redirs 0 -X POST -H "Content-Type: application/json" -d "$ENROLL_JSON" "\${NOOOPS_URL}/api/ssh/host/enroll/start")"
  DEVICE_CODE="$(printf '%s' "$START_RESP" | json_get "device_code")"
  USER_CODE="$(printf '%s' "$START_RESP" | json_get "user_code")"
  PHRASE="$(printf '%s' "$START_RESP" | json_get "confirmation_phrase")"
  VERIFY_URL="$(printf '%s' "$START_RESP" | json_get "verification_uri_complete")"
  FINGERPRINT="$(printf '%s' "$START_RESP" | json_get "fingerprint")"

  if [[ ! "$DEVICE_CODE" =~ ^[A-Za-z0-9_-]{16,200}$ ]]; then
    echo "Error: Invalid device_code returned by server." >&2
    exit 1
  fi
  if [[ "$VERIFY_URL" != "\${NOOOPS_URL}/"* ]]; then
    echo "Error: Unexpected verification URL returned by server." >&2
    exit 1
  fi

  echo ""
  echo "============================================================"
  echo "  Approve this SSH host on your phone or dashboard:"
  echo "  URL:         $VERIFY_URL"
  echo "  Code:        $USER_CODE"
  echo "  Phrase:      $PHRASE"
  echo "  Host key:    $FINGERPRINT"
  echo "============================================================"
  echo "Waiting for approval (you can edit alias, host, and users on screen)..."

  for _i in $(seq 1 110); do
    sleep 5
    POLL_RESP="$(curl -sS --max-redirs 0 -X POST -H "Content-Type: application/json" -d "{\\"device_code\\":\\"$DEVICE_CODE\\"}" "\${NOOOPS_URL}/api/ssh/host/enroll/poll" || true)"
    STATUS="$(printf '%s' "$POLL_RESP" | json_get "status")"
    if [[ "$STATUS" == "approved" ]]; then
      NOOOPS_HOST_TOKEN="$(printf '%s' "$POLL_RESP" | json_get "host_token")"
      echo "Approved! Installing host sync..."
      break
    elif [[ "$STATUS" == "denied" || "$STATUS" == "expired" ]]; then
      echo "Error: Host enrollment $STATUS." >&2
      exit 1
    fi
  done

  if [[ -z "$NOOOPS_HOST_TOKEN" ]]; then
    echo "Error: Timed out waiting for host enrollment approval." >&2
    exit 1
  fi
fi

if [[ ! "$NOOOPS_HOST_TOKEN" =~ $TOKEN_RE ]]; then
  echo "Error: Invalid NOOOPS_HOST_TOKEN format." >&2
  exit 1
fi

install -d -m 0755 -o root -g root /etc/nooops
install -d -m 0755 -o root -g root /etc/ssh/nooops_keys
install -d -m 0755 -o root -g root /etc/ssh/nooops_emergency_keys
install -d -m 0755 -o root -g root /etc/ssh/sshd_config.d

install -m 0600 -o root -g root /dev/null /etc/nooops/ssh-host.env
cat > /etc/nooops/ssh-host.env <<ENVEOF
NOOOPS_URL=\${NOOOPS_URL}
NOOOPS_HOST_TOKEN=\${NOOOPS_HOST_TOKEN}
NOOOPS_SSH_STRICT=\${NOOOPS_SSH_STRICT}
NOOOPS_KICK_ON_REVOKE=\${NOOOPS_KICK_ON_REVOKE}
ENVEOF
chmod 0600 /etc/nooops/ssh-host.env

install -m 0755 -o root -g root /dev/null /usr/local/bin/nooops-ssh-sync
cat > /usr/local/bin/nooops-ssh-sync <<'SYNCEOF'
#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

INITIAL_SYNC="0"
if [[ "\${1:-}" == "--initial" ]]; then
  INITIAL_SYNC="1"
fi

if [[ ! -r /etc/nooops/ssh-host.env ]]; then
  echo "Error: /etc/nooops/ssh-host.env is missing or unreadable." >&2
  exit 1
fi

NOOOPS_URL=""
NOOOPS_HOST_TOKEN=""
NOOOPS_SSH_STRICT="0"
NOOOPS_KICK_ON_REVOKE="0"

while IFS='=' read -r raw_key raw_val || [[ -n "$raw_key" ]]; do
  key="\${raw_key#"\${raw_key%%[![:space:]]*}"}"
  key="\${key%"\${key##*[![:space:]]}"}"
  [[ -z "$key" || "$key" == \\#* ]] && continue
  val="\${raw_val#"\${raw_val%%[![:space:]]*}"}"
  val="\${val%"\${val##*[![:space:]]}"}"
  if [[ ( "$val" == \\'*\\' && "$val" == *\\' ) || ( "$val" == \\"*\\" && "$val" == *\\" ) ]]; then
    val="\${val:1:\${#val}-2}"
  fi
  case "$key" in
    NOOOPS_URL) NOOOPS_URL="$val" ;;
    NOOOPS_HOST_TOKEN) NOOOPS_HOST_TOKEN="$val" ;;
    NOOOPS_SSH_STRICT) NOOOPS_SSH_STRICT="$val" ;;
    NOOOPS_KICK_ON_REVOKE) NOOOPS_KICK_ON_REVOKE="$val" ;;
  esac
done < /etc/nooops/ssh-host.env

NOOOPS_URL="\${NOOOPS_URL%/}"
URL_RE='^https?://[][A-Za-z0-9._:-]+$'
TOKEN_RE='^nooops_host_[A-Za-z0-9_-]{16,128}$'
if [[ ! "$NOOOPS_URL" =~ $URL_RE || ! "$NOOOPS_HOST_TOKEN" =~ $TOKEN_RE ]]; then
  echo "Error: Invalid NOOOPS_URL or NOOOPS_HOST_TOKEN in /etc/nooops/ssh-host.env" >&2
  exit 1
fi

RUN_DIR="/run"
[[ -d /run && -w /run ]] || RUN_DIR="/tmp"
OLD_UMASK="$(umask)"
umask 077
TMP_JSON="$(mktemp "\${RUN_DIR}/nooops-ssh-sync.XXXXXX.json")"
umask "$OLD_UMASK"
trap 'rm -f "$TMP_JSON"' EXIT

HTTP_CODE="$(printf 'header = "Authorization: Bearer %s"\n' "\${NOOOPS_HOST_TOKEN}" | curl -sS --max-redirs 0 --max-time 8 --config - -w '%{http_code}' "\${NOOOPS_URL}/api/ssh/host/authorized-keys" -o "$TMP_JSON" || echo "000")"
if [[ "$HTTP_CODE" == "401" || "$HTTP_CODE" == "403" ]]; then
  # Host deleted or host token revoked: fail closed and clear NoOops-managed keys.
  rm -f /etc/ssh/nooops_keys/* 2>/dev/null || true
  if [[ "$INITIAL_SYNC" == "1" ]]; then
    echo "Error: Host token rejected (HTTP $HTTP_CODE)." >&2
    exit 1
  fi
  exit 0
fi
if [[ ! "$HTTP_CODE" =~ ^2[0-9][0-9]$ ]]; then
  if [[ "$INITIAL_SYNC" == "1" ]]; then
    echo "Error: Initial SSH key sync request failed (HTTP $HTTP_CODE)." >&2
    exit 1
  fi
  exit 0
fi

if command -v python3 >/dev/null 2>&1; then
  KICK_USERS="$(python3 -c '
import json, os, re, sys

tmp_json = sys.argv[1]
initial = sys.argv[2] == "1"
try:
    with open(tmp_json, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("users"), dict):
        raise ValueError("invalid users payload")
except Exception as exc:
    if initial:
        sys.stderr.write(f"Error: Invalid authorized-keys JSON: {exc}\\n")
        sys.exit(1)
    sys.exit(0)

keys_dir = "/etc/ssh/nooops_keys"
emerg_dir = "/etc/ssh/nooops_emergency_keys"
users = data["users"]
is_locked = bool(data.get("locked", False))
valid_user = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
blocked_users = {"root", "administrator", "system", "guest", "__proto__", "constructor", "prototype"}
valid_key = re.compile(
    r"^(?:expiry-time=\\x22[0-9]{14}Z?\\x22 )?(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa|sk-ssh-ed25519@openssh\\.com|sk-ecdsa-sha2-nistp256@openssh\\.com) [A-Za-z0-9+/]+={0,2}( [\\x21-\\x7e]{1,128})?$"
)
seen_users = set()
kicked = []

if os.path.isdir(emerg_dir):
    if is_locked:
        for entry in os.listdir(emerg_dir):
            if entry.startswith(".") or ".." in entry or entry.lower() in blocked_users or not valid_user.match(entry):
                continue
            src = os.path.join(emerg_dir, entry)
            dst = os.path.join(emerg_dir, f".locked.{entry}")
            if os.path.isfile(src) and not os.path.islink(src):
                os.replace(src, dst)
                os.chmod(dst, 0o600)
                kicked.append(entry)
    else:
        for entry in os.listdir(emerg_dir):
            if not entry.startswith(".locked."):
                continue
            user_name = entry[len(".locked."):]
            if ".." in user_name or user_name.lower() in blocked_users or not valid_user.match(user_name):
                continue
            src = os.path.join(emerg_dir, entry)
            dst = os.path.join(emerg_dir, user_name)
            if os.path.isfile(src) and not os.path.islink(src) and not os.path.exists(dst):
                os.replace(src, dst)
                os.chmod(dst, 0o644)

for user, keys in users.items():
    if not isinstance(user, str) or ".." in user or user.lower() in blocked_users or not valid_user.match(user):
        continue
    if not isinstance(keys, list):
        continue
    seen_users.add(user)
    clean_keys = []
    for raw in keys:
        if not isinstance(raw, str) or "\\r" in raw or "\\n" in raw:
            continue
        line = raw.strip()
        if valid_key.match(line):
            clean_keys.append(line)
    dest = os.path.join(keys_dir, user)
    prev_set = set()
    if os.path.isfile(dest) and not os.path.islink(dest):
        with open(dest, "r", encoding="utf-8", errors="replace") as pf:
            prev_set = {l.strip() for l in pf.read().splitlines() if l.strip()}
    next_set = set(clean_keys)
    removed = any(p not in next_set for p in prev_set)
    out = ("\\n".join(clean_keys) + "\\n") if clean_keys else ""
    tmp = os.path.join(keys_dir, f".{user}.tmp")
    with open(tmp, "w", encoding="utf-8") as tf:
        tf.write(out)
    os.chmod(tmp, 0o644)
    os.replace(tmp, dest)
    if removed:
        kicked.append(user)

for entry in os.listdir(keys_dir):
    if entry.startswith(".") or entry in seen_users:
        continue
    stale_path = os.path.join(keys_dir, entry)
    if os.path.isfile(stale_path) or os.path.islink(stale_path):
        try:
            os.unlink(stale_path)
        except OSError:
            pass
        removed = True
        if removed and ".." not in entry and entry.lower() not in blocked_users and valid_user.match(entry):
            kicked.append(entry)

if kicked:
    sys.stdout.write(" ".join(kicked))
' "$TMP_JSON" "$INITIAL_SYNC")"
else
  SYNC_NODE="/usr/bin/node"
  [[ -x "$SYNC_NODE" ]] || SYNC_NODE="/usr/local/bin/node"
  if [[ ! -x "$SYNC_NODE" ]]; then
    echo "Error: Neither python3 nor system node is available." >&2
    exit 1
  fi
  KICK_USERS="$("$SYNC_NODE" -e '
const fs = require("node:fs");
const path = require("node:path");
const initial = process.argv[2] === "1";
let data;
try {
  data = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  if (!data || typeof data !== "object" || !data.users || typeof data.users !== "object" || Array.isArray(data.users)) {
    throw new Error("invalid users payload");
  }
} catch (err) {
  if (initial) {
    process.stderr.write("Error: Invalid authorized-keys JSON\\n");
    process.exit(1);
  }
  process.exit(0);
}
const dir = "/etc/ssh/nooops_keys";
const emergDir = "/etc/ssh/nooops_emergency_keys";
const isLocked = Boolean(data.locked);
const validUser = /^[A-Za-z_][A-Za-z0-9._-]{0,31}$/;
const blockedUsers = new Set(["root", "administrator", "system", "guest", "__proto__", "constructor", "prototype"]);
const validKey = /^(?:expiry-time="[0-9]{14}Z?" )?(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa|sk-ssh-ed25519@openssh\\.com|sk-ecdsa-sha2-nistp256@openssh\\.com) [A-Za-z0-9+/]+={0,2}( [\\x21-\\x7e]{1,128})?$/;
const seenUsers = new Set();
const kicked = [];
if (fs.existsSync(emergDir)) {
  for (const entry of fs.readdirSync(emergDir)) {
    if (isLocked) {
      if (entry.startsWith(".") || entry.includes("..") || blockedUsers.has(entry.toLowerCase()) || !validUser.test(entry)) continue;
      const src = path.join(emergDir, entry);
      const dst = path.join(emergDir, ".locked." + entry);
      try {
        const st = fs.lstatSync(src);
        if (st.isFile()) {
          fs.renameSync(src, dst);
          fs.chmodSync(dst, 0o600);
          kicked.push(entry);
        }
      } catch {}
    } else if (entry.startsWith(".locked.")) {
      const userName = entry.slice(".locked.".length);
      if (userName.includes("..") || blockedUsers.has(userName.toLowerCase()) || !validUser.test(userName)) continue;
      const src = path.join(emergDir, entry);
      const dst = path.join(emergDir, userName);
      try {
        const st = fs.lstatSync(src);
        if (st.isFile() && !fs.existsSync(dst)) {
          fs.renameSync(src, dst);
          fs.chmodSync(dst, 0o644);
        }
      } catch {}
    }
  }
}
for (const [user, keys] of Object.entries(data.users)) {
  if (typeof user !== "string" || user.includes("..") || blockedUsers.has(user.toLowerCase()) || !validUser.test(user) || !Array.isArray(keys)) {
    continue;
  }
  seenUsers.add(user);
  const cleanKeys = [];
  for (const raw of keys) {
    if (typeof raw !== "string" || /[\\r\\n]/.test(raw)) continue;
    const line = raw.trim();
    if (validKey.test(line)) cleanKeys.push(line);
  }
  const dest = path.join(dir, user);
  const prevSet = new Set(
    fs.existsSync(dest) && !fs.lstatSync(dest).isSymbolicLink()
      ? fs.readFileSync(dest, "utf8").split(/\\r?\\n/).map((l) => l.trim()).filter(Boolean)
      : []
  );
  const nextSet = new Set(cleanKeys);
  let removed = false;
  for (const prev of prevSet) {
    if (!nextSet.has(prev)) { removed = true; break; }
  }
  const out = cleanKeys.length > 0 ? cleanKeys.join("\\n") + "\\n" : "";
  const tmp = path.join(dir, "." + user + ".tmp");
  fs.writeFileSync(tmp, out, "utf8");
  fs.chmodSync(tmp, 0o644);
  fs.renameSync(tmp, dest);
  if (removed) {
    kicked.push(user);
  }
}
for (const entry of fs.readdirSync(dir)) {
  if (entry.startsWith(".") || seenUsers.has(entry)) continue;
  const stalePath = path.join(dir, entry);
  try {
    const st = fs.lstatSync(stalePath);
    if (st.isFile() || st.isSymbolicLink()) {
      fs.unlinkSync(stalePath);
      const removed = true;
      if (removed && !entry.includes("..") && !blockedUsers.has(entry.toLowerCase()) && validUser.test(entry)) {
        kicked.push(entry);
      }
    }
  } catch {}
}
if (kicked.length > 0) process.stdout.write(kicked.join(" "));
' "$TMP_JSON" "$INITIAL_SYNC")"
fi

if [[ "\${NOOOPS_KICK_ON_REVOKE:-0}" == "1" && -n "$KICK_USERS" ]]; then
  for u in $KICK_USERS; do
    if [[ "$u" =~ ^[A-Za-z_][A-Za-z0-9._-]{0,31}$ && "$u" != *".."* && "\${u,,}" != "root" ]]; then
      pkill -TERM -u "$u" -f "^sshd(-session)?:" 2>/dev/null || true
    fi
  done
fi
SYNCEOF
chmod 0755 /usr/local/bin/nooops-ssh-sync

# Run initial sync BEFORE writing sshd drop-in so Strict Mode never reloads sshd on a failed sync.
/usr/local/bin/nooops-ssh-sync --initial

if [[ "\${NOOOPS_SSH_STRICT}" == "1" ]]; then
  TOTAL_ACTIVE_KEYS=0
  for kd in /etc/ssh/nooops_keys /etc/ssh/nooops_emergency_keys; do
    if [[ -d "$kd" ]]; then
      for kf in "$kd"/*; do
        [[ -f "$kf" ]] || continue
        c="$(grep -Evc '^[[:space:]]*(#|$)' "$kf" 2>/dev/null || true)"
        TOTAL_ACTIVE_KEYS=$(( TOTAL_ACTIVE_KEYS + \${c:-0} ))
      done
    fi
  done
  if (( TOTAL_ACTIVE_KEYS == 0 )) && [[ -n "\${DETECTED_USER:-}" && "\${DETECTED_USER,,}" != "root" && "$DETECTED_USER" =~ ^[A-Za-z_][A-Za-z0-9._-]{0,31}$ && "$DETECTED_USER" != *".."* ]]; then
    USER_HOME="$(awk -F: -v u="$DETECTED_USER" '$1==u {print $6; exit}' /etc/passwd || true)"
    if [[ -n "$USER_HOME" && ! -L "$USER_HOME" && -d "$USER_HOME/.ssh" && ! -L "$USER_HOME/.ssh" && -f "$USER_HOME/.ssh/authorized_keys" && ! -L "$USER_HOME/.ssh/authorized_keys" && -s "$USER_HOME/.ssh/authorized_keys" ]]; then
      SEED_OUT="/etc/ssh/nooops_emergency_keys/\${DETECTED_USER}"
      SEED_COUNT=0
      if command -v python3 >/dev/null 2>&1; then
        SEED_COUNT="$(python3 -c '
import os, re, sys
home, dst = sys.argv[1], sys.argv[2]
valid = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa|sk-ssh-ed25519@openssh\\.com|sk-ecdsa-sha2-nistp256@openssh\\.com) [A-Za-z0-9+/]+={0,2}( [\\x21-\\x7e]{1,128})?$")
flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
fd_home = fd_ssh = fd_ak = None
try:
    fd_home = os.open(home, flags)
    fd_ssh = os.open(".ssh", flags, dir_fd=fd_home)
    fd_ak = os.open("authorized_keys", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=fd_ssh)
    with os.fdopen(fd_ak, "r", encoding="utf-8", errors="ignore") as fh:
        fd_ak = None
        lines = [l.strip() for l in fh.read(65536).splitlines() if valid.match(l.strip())]
    if lines:
        tmp = dst + ".tmp"
        with open(tmp, "w", encoding="utf-8") as out:
            out.write("\\n".join(lines) + "\\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, dst)
    print(len(lines))
except Exception:
    print(0)
finally:
    for fd in (fd_ak, fd_ssh, fd_home):
        if fd is not None:
            try: os.close(fd)
            except OSError: pass
' "$USER_HOME" "$SEED_OUT")"
      fi
      if (( \${SEED_COUNT:-0} > 0 )); then
        echo "Notice: Strict Mode enabled with 0 active NoOops keys; seeded \${SEED_COUNT} validated key(s) from \${USER_HOME}/.ssh/authorized_keys into \${SEED_OUT} (quarantined automatically during Host Lockdown)."
      fi
    fi
  fi
fi

if [[ ! -d /run/sshd ]]; then
  install -d -m 0755 /run/sshd
fi

DROPIN_CONF="/etc/ssh/sshd_config.d/05-nooops-keys.conf"
LEGACY_CONF="/etc/ssh/sshd_config.d/20-nooops-keys.conf"
BACKUP_CONF=""
if [[ -f "$DROPIN_CONF" ]]; then
  BACKUP_CONF="$(mktemp /tmp/nooops-sshd-conf.XXXXXX)"
  cp -p "$DROPIN_CONF" "$BACKUP_CONF"
fi

if [[ "\${NOOOPS_SSH_STRICT}" == "1" ]]; then
  cat > "$DROPIN_CONF" <<'SSHDEOF'
# Strict mode: only NoOops-managed keys and dedicated offline emergency keys are accepted.
AuthorizedKeysFile /etc/ssh/nooops_keys/%u /etc/ssh/nooops_emergency_keys/%u
SSHDEOF
else
  cat > "$DROPIN_CONF" <<'SSHDEOF'
# Additive mode: local ~/.ssh/authorized_keys remain active alongside NoOops-managed keys.
AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/nooops_keys/%u
SSHDEOF
fi
chmod 0644 "$DROPIN_CONF"
rm -f "$LEGACY_CONF"

if ! sshd -t; then
  echo "Error: sshd -t validation failed; rolling back $DROPIN_CONF." >&2
  if [[ -n "$BACKUP_CONF" && -f "$BACKUP_CONF" ]]; then
    mv -f "$BACKUP_CONF" "$DROPIN_CONF"
  else
    rm -f "$DROPIN_CONF"
  fi
  exit 1
fi
# Verify OpenSSH effective configuration actually includes /etc/ssh/nooops_keys/%u (e.g. Arch Linux lacks default Include).
if ! sshd -T 2>/dev/null | grep -qi '^authorizedkeysfile .*/etc/ssh/nooops_keys/%u'; then
  MAIN_SSHD_CONF="/etc/ssh/sshd_config"
  if [[ -f "$MAIN_SSHD_CONF" ]]; then
    SSHD_BACKUP="$(mktemp /tmp/nooops-main-sshd.XXXXXX)"
    cp -p "$MAIN_SSHD_CONF" "$SSHD_BACKUP"
    {
      echo "Include /etc/ssh/sshd_config.d/*.conf"
      cat "$SSHD_BACKUP"
    } > "$MAIN_SSHD_CONF"
    chmod 0644 "$MAIN_SSHD_CONF"
    if ! sshd -t || ! sshd -T 2>/dev/null | grep -qi '^authorizedkeysfile .*/etc/ssh/nooops_keys/%u'; then
      echo "Error: Could not activate /etc/ssh/sshd_config.d/05-nooops-keys.conf in effective sshd config; rolling back." >&2
      mv -f "$SSHD_BACKUP" "$MAIN_SSHD_CONF"
      if [[ -n "$BACKUP_CONF" && -f "$BACKUP_CONF" ]]; then
        mv -f "$BACKUP_CONF" "$DROPIN_CONF"
      else
        rm -f "$DROPIN_CONF"
      fi
      exit 1
    fi
    rm -f "$SSHD_BACKUP"
  fi
fi
[[ -n "$BACKUP_CONF" ]] && rm -f "$BACKUP_CONF"

cat > /etc/systemd/system/nooops-ssh-sync.service <<'SVCEOF'
[Unit]
Description=Sync NoOops approved SSH public keys
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
TimeoutStartSec=20s
ExecStart=/usr/local/bin/nooops-ssh-sync
NoNewPrivileges=true
ProtectHome=read-only
SVCEOF
chmod 0644 /etc/systemd/system/nooops-ssh-sync.service

cat > /etc/systemd/system/nooops-ssh-sync.timer <<'TMREOF'
[Unit]
Description=Periodic NoOops SSH key sync (30s)

[Timer]
OnBootSec=15s
OnUnitActiveSec=30s
AccuracySec=5s

[Install]
WantedBy=timers.target
TMREOF
chmod 0644 /etc/systemd/system/nooops-ssh-sync.timer

systemctl daemon-reload
systemctl enable --now nooops-ssh-sync.timer
if ! systemctl reload sshd 2>/dev/null && ! systemctl reload ssh 2>/dev/null; then
  if systemctl is-active --quiet sshd 2>/dev/null || systemctl is-active --quiet ssh 2>/dev/null; then
    echo "Error: Failed to reload active sshd/ssh systemd unit after config update." >&2
    exit 1
  fi
fi
if [[ "\${NOOOPS_SSH_STRICT}" == "1" ]]; then
  echo "NoOops SSH host sync installed in STRICT mode (kick-on-revoke=\${NOOOPS_KICK_ON_REVOKE})."
  echo "Tip: place an offline break-glass public key in /etc/ssh/nooops_emergency_keys/<user> if desired."
else
  echo "NoOops SSH host sync installed in ADDITIVE mode (kick-on-revoke=\${NOOOPS_KICK_ON_REVOKE})."
fi
`;
}

/**
 * Windows Server / Windows OpenSSH host setup script served at GET /ssh-host.ps1.
 * Supports 1-command phone-approved enrollment, Scheduled Task sync, Strict Mode, and Kick on Revoke.
 */
export function sshHostWindowsInstallScript(origin: string): string {
  const safeOrigin = normalizeSshAppOrigin(origin);
  return `$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Error "Run this script in an Administrator PowerShell window."
  exit 1
}

$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
function Write-Utf8NoBom([string]$Path, [string]$Content) {
  [System.IO.File]::WriteAllText($Path, $Content, $Utf8NoBom)
}
function Strip-ControlChars([string]$Value) {
  if ($null -eq $Value) { return '' }
  return ($Value -replace '[\\x00-\\x1F\\x7F-\\x9F]', '')
}

$NooopsUrl = if ($env:NOOOPS_URL) { $env:NOOOPS_URL.Trim().TrimEnd('/') } else { '${safeOrigin.replace(/'/g, "''")}' }
if ($NooopsUrl -notmatch '^https?://[A-Za-z0-9._:\\[\\]-]+$') {
  Write-Error "Invalid NOOOPS_URL (must be an http(s):// origin without path, quotes, or whitespace)."
  exit 1
}
if ($NooopsUrl.StartsWith('http://', [System.StringComparison]::OrdinalIgnoreCase)) {
  Write-Warning "NOOOPS_URL ($NooopsUrl) uses plain HTTP; SSH key sync and host token will traverse the network unencrypted unless tunnelled."
}
$HostToken = if ($env:NOOOPS_HOST_TOKEN) { $env:NOOOPS_HOST_TOKEN.Trim() } else { '' }
$StrictMode = if ($env:NOOOPS_SSH_STRICT -eq '1') { $true } else { $false }
$KickOnRevoke = if ($env:NOOOPS_KICK_ON_REVOKE -eq '1' -or ($StrictMode -and $env:NOOOPS_KICK_ON_REVOKE -ne '0')) { $true } else { $false }

$sshDataDir = Join-Path $env:ProgramData 'ssh'
if (-not (Test-Path $sshDataDir)) {
  Write-Error "OpenSSH Server data folder ($sshDataDir) not found. Install and start OpenSSH Server first."
  exit 1
}

if (-not $HostToken) {
  Write-Host "No NOOOPS_HOST_TOKEN set -> starting 1-command phone-approved host registration..." -ForegroundColor Cyan
  $pubPath = @(
    (Join-Path $sshDataDir 'ssh_host_ed25519_key.pub'),
    (Join-Path $sshDataDir 'ssh_host_ecdsa_key.pub'),
    (Join-Path $sshDataDir 'ssh_host_rsa_key.pub')
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1

  if (-not $pubPath) {
    Write-Error "Could not find an OpenSSH host public key in $sshDataDir. Start the sshd service once to generate host keys."
    exit 1
  }
  $hostPubKey = (Get-Content -Path $pubPath -TotalCount 1).Trim()
  $slug = ($env:COMPUTERNAME.ToLower() -replace '[^a-z0-9_-]', '-')
  $hostname = $env:COMPUTERNAME
  try {
    $ts = (tailscale status --json 2>$null | ConvertFrom-Json)
    if ($ts.Self.DNSName) { $hostname = $ts.Self.DNSName.TrimEnd('.') }
  } catch {}
  $curUser = $env:USERNAME
  $allowedUsers = @()
  if ($curUser -and $curUser.ToLower() -notin @('root', 'administrator', 'system', 'guest')) {
    $allowedUsers += $curUser
  }

  $payload = @{
    slug = $slug
    hostname = $hostname
    port = 22
    host_pubkey = $hostPubKey
    allowed_users = $allowedUsers
    os = "windows/$([Environment]::OSVersion.Version.ToString())"
  } | ConvertTo-Json -Compress

  $start = Invoke-RestMethod -Method Post -Uri "$NooopsUrl/api/ssh/host/enroll/start" -ContentType 'application/json' -Body $payload -MaximumRedirection 0
  $verifyUrl = Strip-ControlChars ([string]$start.verification_uri_complete)
  $userCode = Strip-ControlChars ([string]$start.user_code)
  $phrase = Strip-ControlChars ([string]$start.confirmation_phrase)
  $fingerprint = Strip-ControlChars ([string]$start.fingerprint)
  $deviceCode = Strip-ControlChars ([string]$start.device_code)

  if (-not $verifyUrl.StartsWith("$NooopsUrl/")) {
    Write-Error "Unexpected verification URL returned by server."
    exit 1
  }
  if ($deviceCode -notmatch '^[A-Za-z0-9_-]{16,200}$') {
    Write-Error "Invalid device_code returned by server."
    exit 1
  }

  Write-Host ""
  Write-Host "============================================================" -ForegroundColor Green
  Write-Host "  Approve this Windows SSH host on your phone or dashboard:"
  Write-Host "  URL:         $verifyUrl"
  Write-Host "  Code:        $userCode"
  Write-Host "  Phrase:      $phrase"
  Write-Host "  Host key:    $fingerprint"
  Write-Host "============================================================" -ForegroundColor Green
  Write-Host "Waiting for approval (you can edit alias, host, and users on screen)..."

  for ($i = 0; $i -lt 110; $i++) {
    Start-Sleep -Seconds 5
    $terminalError = $null
    try {
      $pollBody = @{ device_code = $deviceCode } | ConvertTo-Json -Compress
      $poll = Invoke-RestMethod -Method Post -Uri "$NooopsUrl/api/ssh/host/enroll/poll" -ContentType 'application/json' -Body $pollBody -MaximumRedirection 0
      if ($poll.status -eq 'approved' -and $poll.host_token) {
        $HostToken = (Strip-ControlChars ([string]$poll.host_token)).Trim()
        Write-Host "Approved! Installing Windows SSH key sync..." -ForegroundColor Green
        break
      }
      if ($poll.status -eq 'denied' -or $poll.status -eq 'expired') {
        $terminalError = "Host enrollment $($poll.status)."
      }
    } catch {
      $statusCode = $null
      if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
        $statusCode = [int]$_.Exception.Response.StatusCode
      }
      if ($statusCode -eq 403) {
        $terminalError = "Host enrollment denied (HTTP 403)."
      } elseif ($statusCode -eq 410 -or $statusCode -eq 404) {
        $terminalError = "Host enrollment expired (HTTP $statusCode)."
      }
    }
    if ($terminalError) {
      Write-Error $terminalError
      exit 1
    }
  }
  if (-not $HostToken) {
    Write-Error "Timed out waiting for host enrollment approval."
    exit 1
  }
}

if ($HostToken -notmatch '^nooops_host_[A-Za-z0-9_-]{16,128}$') {
  Write-Error "Invalid NOOOPS_HOST_TOKEN format."
  exit 1
}

$nooopsDir = Join-Path $env:ProgramData 'nooops'
$keysDir = Join-Path $sshDataDir 'nooops_keys'
$emergDir = Join-Path $sshDataDir 'nooops_emergency_keys'
New-Item -ItemType Directory -Force -Path $nooopsDir, $keysDir, $emergDir | Out-Null

# Lock down directory ownership and ACLs using well-known SIDs BEFORE writing secrets or SYSTEM scripts.
icacls $nooopsDir /setowner "*S-1-5-32-544" | Out-Null
icacls $nooopsDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)(F)" "*S-1-5-32-544:(OI)(CI)(F)" | Out-Null
if ($LASTEXITCODE -ne 0) {
  Write-Error "Failed to harden ACLs on $nooopsDir."
  exit 1
}

foreach ($d in @($keysDir, $emergDir)) {
  icacls $d /setowner "*S-1-5-32-544" | Out-Null
  icacls $d /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)(F)" "*S-1-5-32-544:(OI)(CI)(F)" "*S-1-5-11:(RX)" | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to harden ACLs on $d."
    exit 1
  }
}

$cfgPath = Join-Path $nooopsDir 'ssh-host.json'
$cfgJson = @{
  url = $NooopsUrl
  token = $HostToken
  strict = $StrictMode
  kick_on_revoke = $KickOnRevoke
} | ConvertTo-Json
Write-Utf8NoBom $cfgPath $cfgJson
icacls $cfgPath /setowner "*S-1-5-32-544" | Out-Null
icacls $cfgPath /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null

$syncScriptPath = Join-Path $nooopsDir 'nooops-ssh-sync.ps1'
$syncScriptContent = @'
param([switch]$Initial)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

try {
  $cfgRaw = [System.IO.File]::ReadAllText("$env:ProgramData\\nooops\\ssh-host.json", [System.Text.Encoding]::UTF8)
  $cfg = $cfgRaw | ConvertFrom-Json
  $baseUrl = ([string]$cfg.url).Trim().TrimEnd('/')
  $token = ([string]$cfg.token).Trim()
  if ($baseUrl -notmatch '^https?://[A-Za-z0-9._:\\[\\]-]+$' -or $token -notmatch '^nooops_host_[A-Za-z0-9_-]{16,128}$') {
    throw "Invalid url or token in ssh-host.json"
  }
  $headers = @{ Authorization = "Bearer $token" }
  $resp = Invoke-RestMethod -Method Get -Uri "$baseUrl/api/ssh/host/authorized-keys" -Headers $headers -TimeoutSec 8 -MaximumRedirection 0
  if ($null -eq $resp -or $null -eq $resp.users) {
    throw "Malformed authorized-keys response"
  }
} catch {
  $statusCode = $null
  if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
    $statusCode = [int]$_.Exception.Response.StatusCode
  }
  if ($statusCode -eq 401 -or $statusCode -eq 403) {
    Get-ChildItem -LiteralPath "$env:ProgramData\\ssh\\nooops_keys" -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
  }
  if ($Initial) {
    Write-Error $_
    exit 1
  }
  exit 0
}

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$keysDir = "$env:ProgramData\\ssh\\nooops_keys"
$emergDir = "$env:ProgramData\\ssh\\nooops_emergency_keys"
$keysRoot = [System.IO.Path]::GetFullPath($keysDir).TrimEnd('\\') + '\\'
$blockedUsers = @(
  'root','administrator','system','guest','__proto__','constructor','prototype',
  'con','prn','aux','nul',
  'com1','com2','com3','com4','com5','com6','com7','com8','com9',
  'lpt1','lpt2','lpt3','lpt4','lpt5','lpt6','lpt7','lpt8','lpt9'
)
$keyRegex = '^(?:expiry-time="[0-9]{14}Z?" )?(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa|sk-ssh-ed25519@openssh\\.com|sk-ecdsa-sha2-nistp256@openssh\\.com) [A-Za-z0-9+/]+={0,2}( [\\x21-\\x7E]{1,128})?$'
$seenUsers = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$kickedUsers = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

if (Test-Path -LiteralPath $emergDir) {
  if ($resp.locked -eq $true) {
    Get-ChildItem -LiteralPath $emergDir -File -ErrorAction SilentlyContinue | Where-Object { -not $_.Name.StartsWith('.') } | ForEach-Object {
      $dst = Join-Path $emergDir ('.locked.' + $_.Name)
      Move-Item -LiteralPath $_.FullName -Destination $dst -Force -ErrorAction SilentlyContinue
      [void]$kickedUsers.Add($_.Name)
    }
  } else {
    Get-ChildItem -LiteralPath $emergDir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name.StartsWith('.locked.') } | ForEach-Object {
      $orig = $_.Name.Substring('.locked.'.Length)
      $dst = Join-Path $emergDir $orig
      if (-not (Test-Path -LiteralPath $dst)) {
        Move-Item -LiteralPath $_.FullName -Destination $dst -Force -ErrorAction SilentlyContinue
      }
    }
  }
}

foreach ($prop in $resp.users.PSObject.Properties) {
  $u = [string]$prop.Name
  if ($u -notcmatch '^[A-Za-z_][A-Za-z0-9._-]{0,31}$' -or $u.Contains('..') -or ($u.ToLowerInvariant() -in $blockedUsers)) {
    continue
  }
  $dest = [System.IO.Path]::GetFullPath((Join-Path $keysDir $u))
  if (-not $dest.StartsWith($keysRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    continue
  }
  [void]$seenUsers.Add($u)

  $prev = if (Test-Path -LiteralPath $dest) {
    @([System.IO.File]::ReadAllLines($dest, [System.Text.Encoding]::UTF8) | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
  } else {
    @()
  }

  $next = @()
  if ($prop.Value -is [System.Collections.IEnumerable] -and -not ($prop.Value -is [string])) {
    foreach ($rawLine in $prop.Value) {
      if ($rawLine -is [string] -and $rawLine -notmatch '[\\r\\n]') {
        $trimmed = $rawLine.Trim()
        if ($trimmed -cmatch $keyRegex) {
          $next += $trimmed
        }
      }
    }
  }

  foreach ($p in $prev) {
    if ($next -notcontains $p) {
      [void]$kickedUsers.Add($u)
      break
    }
  }

  $tmp = [System.IO.Path]::GetFullPath((Join-Path $keysDir ".$u.tmp"))
  if (-not $tmp.StartsWith($keysRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    continue
  }
  $outText = if ($next.Count -gt 0) { ($next -join "\`r\`n") + "\`r\`n" } else { '' }
  [System.IO.File]::WriteAllText($tmp, $outText, $utf8NoBom)

  $grants = @("*S-1-5-18:(F)", "*S-1-5-32-544:(F)")
  try {
    $ntAcct = New-Object System.Security.Principal.NTAccount($u)
    $sidObj = $ntAcct.Translate([System.Security.Principal.SecurityIdentifier])
    if ($sidObj -and $sidObj.Value -match '^S-1-5-[0-9-]+$') {
      $grants += "*$($sidObj.Value):(R)"
    }
  } catch {}

  icacls $tmp /setowner "*S-1-5-32-544" | Out-Null
  & icacls $tmp /inheritance:r /grant:r @grants | Out-Null
  Move-Item -LiteralPath $tmp -Destination $dest -Force
}

Get-ChildItem -LiteralPath $keysDir -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
  if ($_.Name.StartsWith('.')) { return }
  $full = [System.IO.Path]::GetFullPath($_.FullName)
  if (-not $full.StartsWith($keysRoot, [System.StringComparison]::OrdinalIgnoreCase)) { return }
  if (-not $seenUsers.Contains($_.Name)) {
    Remove-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
    if ($_.Name -cmatch '^[A-Za-z_][A-Za-z0-9._-]{0,31}$' -and -not $_.Name.Contains('..') -and ($_.Name.ToLowerInvariant() -notin $blockedUsers)) {
      [void]$kickedUsers.Add($_.Name)
    }
  }
}

if ($kickedUsers.Count -gt 0 -and $cfg.kick_on_revoke -eq $true) {
  $svc = Get-CimInstance Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue
  if ($svc -and $svc.ProcessId -gt 0) {
    $listenerPid = [int]$svc.ProcessId
    Get-CimInstance Win32_Process -Filter "Name='sshd.exe' OR Name='sshd-session.exe'" -ErrorAction SilentlyContinue |
      Where-Object { [int]$_.ProcessId -ne $listenerPid } |
      ForEach-Object {
        $ownerInfo = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
        if ($ownerInfo -and $ownerInfo.User -and $kickedUsers.Contains([string]$ownerInfo.User)) {
          Stop-Process -Id ([int]$_.ProcessId) -Force -ErrorAction SilentlyContinue
        }
      }
  }
}
'@
Write-Utf8NoBom $syncScriptPath $syncScriptContent
icacls $syncScriptPath /setowner "*S-1-5-32-544" | Out-Null
icacls $syncScriptPath /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null

# Verify initial sync succeeds BEFORE editing sshd_config.
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $syncScriptPath -Initial
if ($LASTEXITCODE -ne 0) {
  Write-Error "Initial SSH key sync failed; sshd_config was not modified."
  exit 1
}

if ($StrictMode) {
  $activeKeyLines = 0
  foreach ($kd in @($keysDir, $emergDir)) {
    Get-ChildItem -LiteralPath $kd -File -ErrorAction SilentlyContinue | Where-Object { -not $_.Name.StartsWith('.') } | ForEach-Object {
      $lines = @([System.IO.File]::ReadAllLines($_.FullName, [System.Text.Encoding]::UTF8) | Where-Object { $_.Trim() -ne '' -and -not $_.TrimStart().StartsWith('#') })
      $activeKeyLines += $lines.Count
    }
  }
  if ($activeKeyLines -eq 0) {
    Write-Error "Refusing to enable Strict Mode with 0 active keys in $keysDir and $emergDir. Approve at least one SSH key or place an offline break-glass key in $emergDir first."
    exit 1
  }
}

$sshdExe = @(
  (Join-Path $env:SystemRoot 'System32\\OpenSSH\\sshd.exe'),
  (Join-Path $env:ProgramFiles 'OpenSSH\\sshd.exe'),
  (Join-Path $env:ProgramFiles 'OpenSSH-Win64\\sshd.exe')
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $sshdExe) {
  $cmd = Get-Command sshd.exe -ErrorAction SilentlyContinue
  if ($cmd) { $sshdExe = $cmd.Source }
}
if (-not $sshdExe) {
  Write-Error "Could not locate sshd.exe to validate sshd_config."
  exit 1
}

$sshdCfg = Join-Path $sshDataDir 'sshd_config'
$sshdBackup = Join-Path $sshDataDir 'sshd_config.nooops.bak'
Copy-Item -LiteralPath $sshdCfg -Destination $sshdBackup -Force

$sshdText = [System.IO.File]::ReadAllText($sshdCfg, [System.Text.Encoding]::UTF8)
if ($sshdText.StartsWith([string][char]0xFEFF)) {
  $sshdText = $sshdText.Substring(1)
}
$sshdText = [regex]::Replace($sshdText, '(?ms)^[ \\t]*# nooops:start\\r?\\n.*?^[ \\t]*# nooops:end[ \\t]*\\r?\\n?', '')
$sshdText = [regex]::Replace($sshdText, '(?ms)^[ \\t]*# nooops-admin:start\\r?\\n.*?^[ \\t]*# nooops-admin:end[ \\t]*\\r?\\n?', '')

$globalAuthLine = if ($StrictMode) {
  "AuthorizedKeysFile __PROGRAMDATA__/ssh/nooops_keys/%u __PROGRAMDATA__/ssh/nooops_emergency_keys/%u"
} else {
  "AuthorizedKeysFile .ssh/authorized_keys __PROGRAMDATA__/ssh/nooops_keys/%u"
}
$globalBlock = "# nooops:start\`r\`n$globalAuthLine\`r\`n# nooops:end\`r\`n\`r\`n"
$sshdText = $globalBlock + $sshdText.TrimStart()

$adminAuthLine = if ($StrictMode) {
  "       AuthorizedKeysFile __PROGRAMDATA__/ssh/nooops_keys/%u __PROGRAMDATA__/ssh/nooops_emergency_keys/%u"
} else {
  "       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys __PROGRAMDATA__/ssh/nooops_keys/%u"
}
$adminBlock = "       # nooops-admin:start\`r\`n$adminAuthLine\`r\`n       # nooops-admin:end\`r\`n"
if ($sshdText -match '(?im)^[ \\t]*Match[ \\t]+Group[ \\t]+administrators\\b') {
  $sshdText = [regex]::Replace(
    $sshdText,
    '(?im)^([ \\t]*Match[ \\t]+Group[ \\t]+administrators[^\\r\\n]*\\r?\\n)',
    [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $m.Groups[1].Value + $adminBlock }
  )
}

$sshdTmp = Join-Path $sshDataDir 'sshd_config.nooops.tmp'
Write-Utf8NoBom $sshdTmp $sshdText
icacls $sshdTmp /setowner "*S-1-5-32-544" | Out-Null
icacls $sshdTmp /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null

& $sshdExe -t -f $sshdTmp
if ($LASTEXITCODE -ne 0) {
  Remove-Item -LiteralPath $sshdTmp -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $sshdBackup -Force -ErrorAction SilentlyContinue
  Write-Error "sshd.exe -t rejected the generated sshd_config; existing config was not modified."
  exit 1
}

Move-Item -LiteralPath $sshdTmp -Destination $sshdCfg -Force
& $sshdExe -t
if ($LASTEXITCODE -ne 0) {
  Copy-Item -LiteralPath $sshdBackup -Destination $sshdCfg -Force
  Remove-Item -LiteralPath $sshdBackup -Force -ErrorAction SilentlyContinue
  Write-Error "sshd.exe -t failed after updating sshd_config; rolled back to backup."
  exit 1
}

$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File \`"$syncScriptPath\`""
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Days 3650)
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'NoOopsSshSync' -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null

Restart-Service sshd -ErrorAction Stop
$sshdSvc = Get-Service -Name sshd -ErrorAction Stop
if ($sshdSvc.Status -ne 'Running') {
  Copy-Item -LiteralPath $sshdBackup -Destination $sshdCfg -Force
  Start-Service sshd -ErrorAction SilentlyContinue
  Write-Error "sshd service failed to reach Running state; rolled back sshd_config."
  exit 1
}
Remove-Item -LiteralPath $sshdBackup -Force -ErrorAction SilentlyContinue
Write-Host "NoOops Windows SSH host sync installed and active (strict=$StrictMode, kick=$KickOnRevoke)." -ForegroundColor Green
`;
}
