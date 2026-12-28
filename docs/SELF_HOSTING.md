# Self-Hosting NoOops Community Edition (Docker / TrueNAS / Tailscale)

NoOops Community Edition runs standalone on **Node.js 22 + built-in SQLite** - no Cloudflare account, no D1, no Resend, and no external database required.

---

## 1. Quick Start (Docker Compose)

```bash
git clone https://github.com/nooops-dev/nooops.git
cd nooops
docker compose up -d --build
```

Open **`http://localhost:8787/register`** (or your Tailscale/reverse-proxy HTTPS URL):

1. Create your owner account (`REGISTRATION_MODE=single` by default).
2. Read the 6-digit verification code from container logs (no email provider needed):
   ```bash
   docker logs nooops | grep "Verification code"
   ```
3. Finish TOTP setup. Once your owner account is verified, **registration automatically closes** so nobody else can sign up on your instance. To let someone else in, turn on **Settings → New accounts → Allow new accounts** and turn it off again afterwards.
4. Pair your CLI against your self-hosted instance (either interactively via the 4-step `nooops connect` wizard, or directly with `--url`):
   ```bash
   nooops connect
   # Or non-interactively:
   nooops connect --url https://nooops.your-tailnet.ts.net
   ```

> **Note:** On first boot, NoOops generates a 256-bit encryption key at `/data/kek.key` (`0600`) and creates `/data/nooops.sqlite` (WAL mode, auto-migrated). **Back up both `/data/kek.key` and `/data/nooops.sqlite`** - losing `kek.key` makes stored secrets unrecoverable.

---

## 2. Running Behind Tailscale Serve (Recommended for Homelabs & TrueNAS)

WebAuthn passkeys and secure cookies require **HTTPS**. Tailscale Serve gives you automatic Let's Encrypt TLS over your tailnet in one command:

1. Set `APP_ORIGIN=https://<machine>.<tailnet>.ts.net` and `TRUST_PROXY=1` in `docker-compose.yml` (or your TrueNAS Custom App env vars).
2. Start the container (bound to `127.0.0.1:8787`).
3. Expose it over HTTPS on your tailnet:
   ```bash
   tailscale serve --bg 8787
   ```

Your vault is now reachable at `https://<machine>.<tailnet>.ts.net` with valid TLS, zero public ports opened, and full passkey/phone-approval support.

---

## 3. TrueNAS SCALE Custom App

1. Build or pull the image from this repo's `Dockerfile`.
2. Mount a persistent host dataset to **`/data`** (ensure UID `1000` / `node` has read/write access).
3. Set environment variables:
   - `APP_ORIGIN=https://nooops.your-domain-or-tailnet`
   - `TRUST_PROXY=1` (if behind Reverse Proxy / Tailscale Serve)
   - `REGISTRATION_MODE=single`
4. Map container port **`8787`** and check `GET /api/health` → `{"ok":true,"service":"nooops",...}`.

---

## 4. Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `8787` | HTTP listen port |
| `HOST` | `0.0.0.0` | HTTP bind address |
| `DATA_DIR` | `/data` | Directory for `nooops.sqlite` and auto-generated `kek.key` |
| `APP_ORIGIN` | `http://localhost:8787` | External origin URL (used for cookies, WebAuthn RP ID, OAuth callbacks) |
| `REGISTRATION_MODE` | `single` | `single` (closes after the first owner), `open`, or `closed`. With `single` and `open`, the owner can change this in **Settings → New accounts**; `closed` turns the switch off |
| `TRUST_PROXY` | `0` | Set to `1` when behind Tailscale Serve, Caddy, Nginx, or Traefik |
| `KEK_B64` | *(auto)* | Optional 32-byte base64 master key (`openssl rand -base64 32`); overrides `/data/kek.key` |
| `GITHUB_APP_CLIENT_ID` | *(unset)* | Optional GitHub OAuth App ID (callback: `${APP_ORIGIN}/api/github/oauth/callback`) |
| `GITHUB_APP_CLIENT_SECRET` | *(unset)* | Optional GitHub OAuth App secret |
| `RESEND_API_KEY` | *(unset)* | Optional Resend API key; if unset, registration codes print to stdout |
| `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY` | *(unset)* | Optional Web Push keys for phone approval push notifications (web app and Android app) |

> **Secrets hygiene:** Store optional secrets (`KEK_B64`, `GITHUB_APP_CLIENT_SECRET`, `RESEND_API_KEY`, `VAPID_PRIVATE_KEY`) in a root-only `.env` file (`chmod 0600 .env`) loaded via `env_file` rather than pasting raw secret values directly into `docker-compose.yml`.

---

## 5. Control-Plane Origins, CORS & CLI TUF Updates

- **All vault & approval traffic stays on your `APP_ORIGIN`:** Setting `APP_ORIGIN` overrides approval URLs (`/approve`), CORS, cookies, WebAuthn RP ID, GitHub OAuth callbacks, and host installer scripts (`/install.sh`, `/install.ps1`, `/ssh-host.sh`, `/ssh-host.ps1`). When paired to a self-hosted `APP_ORIGIN`, zero vault secrets, device tokens, approval requests, or proxied API calls contact `nooops.dev` or `app.nooops.dev`.
- **CLI self-updates (TUF 2-of-3):** By default, the `nooops` CLI verifies signed binary updates against the pinned 2-of-3 Ed25519 TUF root embedded in `cli/src/embedded-root.ts` (so a compromised control plane cannot push unsigned binaries). Updates come from `nooops.dev`.
- **Installing the CLI from your server:** `/install.sh` and `/install.ps1` install the version your server was built with. That copy is only accepted for about a week after its release, so nobody can pass off an old version as current. After that, the script gets the current version from `nooops.dev` and checks the same signatures. No vault data is sent. Without internet access, build the CLI from source (next point).
- **Fully air-gapped / source-built CLI:** Build the CLI locally (`npm run build -w @nooops/cli`) and set `NOOOPS_NO_UPDATE=1` (or `NOOOPS_UPDATE_ENABLED=0`) to disable automatic update checks completely.

---

### Passkeys

Signing in with a passkey works when the dashboard is opened over HTTPS at the host name in `APP_ORIGIN` (Tailscale Serve gives you both). It does not work on a plain IP address; use your password there. A passkey belongs to that host name: if you change it, sign in with your password, remove the old passkeys and add new ones. Passkeys are not part of `.nps` backups.

## 6. Backups & Upgrades

- **Primary WAL-safe online backup:** Because `/data/nooops.sqlite` runs in SQLite WAL mode, always use SQLite's online `.backup` command to capture a consistent single-file snapshot while the server is running, and back up `/data/kek.key` (`0600`) alongside it to an encrypted offsite location:
  ```bash
  sqlite3 /data/nooops.sqlite ".backup /backup/nooops.sqlite"
  cp -p /data/kek.key /backup/kek.key
  chmod 600 /backup/nooops.sqlite /backup/kek.key
  ```
  *(Avoid raw `cp` of a live `/data/nooops.sqlite` while the container is running, as in-flight WAL frames in `nooops.sqlite-wal` can leave a raw copy inconsistent unless the container is stopped first.)* You can also export a portable passphrase-encrypted `.nps` vault bundle from **Settings → Backups** in the dashboard and decrypt it offline anytime with `nooops recover <file.nps>`.
- **Upgrade:** **Always back up `/data` (`nooops.sqlite` via `.backup` + `kek.key`) before upgrading.** Then pull the latest release, rebuild (`docker compose up -d --build`), and verify `GET /api/health` returns `{"ok":true,...}`. Any new SQL migrations in `worker/migrations/` are applied automatically on startup.
