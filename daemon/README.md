# NoOops Linux Service (`nooopsd`)

Privilege-separated `systemd` daemon that isolates your permanent NoOops device token under a dedicated `nooops` system user so normal applications, scripts, and AI agents running as your user cannot read the token file or daemon memory.

**License:** [MIT](LICENSE) · **Requirements:** Node.js 20+ (installed outside home directories; `ProtectHome=yes` blocks `~/...`) and `systemd` with `systemd-creds`.

---

## Architecture

```mermaid
flowchart TB
  U["Your User / AI Agent<br/>(nooops CLI)"] -->|"Unix socket<br/>/run/nooops/nooopsd.sock"| D["nooopsd.service<br/>(user: nooops)"]
  D -->|"LoadCredentialEncrypted"| K["/etc/credstore.encrypted/<br/>nooops-master-key.cred<br/>(TPM2 or host key)"]
  D -->|"LoadCredential"| A["/etc/nooops/admin.token<br/>(0600 root:root)"]
  T["nooops-updater.timer<br/>(user: nooops-updater)"] -->|"Stages TUF metadata<br/>+ candidate"| S["/var/lib/nooops-staging"]
  S -->|"Path watcher"| P["nooops-promote.service<br/>(root · launcher.mjs)"]
  P -->|"Verifies 2-of-3 TUF<br/>&amp; atomic swap"| L["/usr/local/lib/nooops"]
```

- **Unprivileged Staging (`nooops-updater`):** Fetches `root.json`, `timestamp.json`, `targets.json`, and the candidate binary from the pinned HTTPS origin (`redirect: "error"`) into `/var/lib/nooops-staging`. Has zero write access to `/usr/local/lib/nooops`, `/var/lib/nooops`, or `/var/lib/nooops-launcher`.
- **Root-Owned Launcher (`launcher.mjs`):** Outside the auto-update path (`0755 root:root`). Copies staged files into a private root-owned work directory (rejecting symlinks to prevent TOCTOU swaps), verifies 2-of-3 TUF signatures, non-truncated root rotation, expiry, anti-downgrade, SHA-256, and byte size, promotes atomically, restarts `nooopsd.service`, probes `/run/nooops/nooopsd.sock` (`health` RPC with 3s timeout), and automatically rolls back to `.prev` (recording `failedTargetSha256` in `/var/lib/nooops-launcher/state.json`) if startup or post-restart health checks fail.

---

## Local Trust Boundary

`nooopsd` separates **credential possession & administrative control** from **day-to-day scoped API usage**:

1. **Permanent token exfiltration prevention:** `/var/lib/nooops/credentials.enc` (`0600 nooops:nooops`) is AES-256-GCM encrypted under a 256-bit master key sealed by `systemd-creds` (`/etc/credstore.encrypted/nooops-master-key.cred`). No RPC returns the permanent `deviceToken`, and `nooops env` mints short-lived, single-scope loopback proxy tokens (`nooops_local_*`) bound to `127.0.0.1`.
2. **Cryptographic daemon identity proof (`identify`):** `install.sh` generates an Ed25519 identity keypair (`/var/lib/nooops/daemon-id.key` `0600 nooops:nooops`, `/etc/nooops/daemon-id.pub` `0644 root:root`). Before sending a newly approved `deviceToken` over `pair`, the CLI verifies root ownership of `/run/nooops`, checks `/etc/nooops/daemon-id.pub` ownership (`0644 root:root`, non-symlink), and verifies a random 32-byte nonce signature against `/etc/nooops/daemon-id.pub`. Custom `NOOOPS_SOCKET_PATH` overrides are refused for `pair`.
3. **Admin-operation lock (`admin.token` & `allowedServerUrls`):** `install.sh` writes `/etc/nooops/admin.token` (`0600 root:root`) and `allowedServerUrls` (`["https://nooops.dev", "https://app.nooops.dev"]`, plus `--server-url` if passed) in `/etc/nooops/config.json`. First-time pairing from an unpaired daemon is permitted without `sudo` only for allowlisted server origins; pairing to any non-allowlisted server, re-pairing an active daemon (`sudo nooops connect --force`), or disconnecting/wiping an active daemon (`sudo nooops disconnect`) requires `/etc/nooops/admin.token`.
4. **Daemon-side scope lock vs same-scope RPC usage:** `nooopsd` enforces the paired device's granted `scopes` locally on `call`, `mint_local_env`, and loopback proxy requests, and supports `sign_openface` signing calls (`nooops sign openface <id>`, release 0.1.16+) without exposing the permanent device token. Any process running in the authorized `nooops-u<uid>` client group can make proxied calls for scopes already granted to this paired device (subject to server-side endpoint policy, rate limits, spend caps, and phone approval rules), without ever obtaining the underlying provider API key or the permanent `deviceToken`.

### Optional Direct Local Provider Mode (`allowDirectMode`)

Direct local provider execution (`nooops local call` / `nooops local env` via `direct_call` / `direct_env` RPCs) is **disabled by default**. To enable it on a dedicated host:

1. Set `"allowDirectMode": true` in `/etc/nooops/config.json` (`0644 root:root`).
2. Encrypt a JSON credential array (`[{"scope":"owner/repo/env","service":"openai","key":"sk-..."}]`, supporting `openai`, `anthropic`, and `deepseek`) with `systemd-creds`:
   ```bash
   sudo systemd-creds encrypt --name=nooops-local /path/to/local-keys.json /etc/credstore.encrypted/nooops-local.cred
   sudo chmod 0400 /etc/credstore.encrypted/nooops-local.cred
   ```
3. Add `LoadCredentialEncrypted=nooops-local:/etc/credstore.encrypted/nooops-local.cred` to `nooopsd.service` (or a drop-in `/etc/systemd/system/nooopsd.service.d/local.conf`) and run `sudo systemctl daemon-reload && sudo systemctl restart nooopsd.service`.

---

## Quick Commands

### Install

```bash
sudo ./daemon/install.sh --user "$USER"
```

| Flag | Description |
| --- | --- |
| `--user USERNAME` | Non-root user allowed to connect to `/run/nooops/nooopsd.sock` (defaults to `$SUDO_USER`). |
| `--with-key=auto\|tpm2\|host` | Prefer TPM2 (`auto`), require TPM2 (`tpm2`), or force systemd host-key sealing (`host`). |
| `--server-url URL` | Add a self-hosted HTTPS Vault origin to `allowedServerUrls` in `/etc/nooops/config.json`. |
| `--rotate-master-key` | Rotate `/etc/credstore.encrypted/nooops-master-key.cred` (re-pair afterwards with `nooops connect`). |
| `--add-user USERNAME` | Give another Linux user on this machine a separate service instance (see below). |
| `--remove-user USERNAME` | Stop that instance and delete its key, credentials and socket. |
| `--upgrade` | Upgrade binaries and systemd units while preserving master key, `admin.token`, `daemon-id`, and credentials. Also turns signed auto-updates on when a trust root is present. |
| `--yes` | Non-interactive install. |

#### Several users on one machine

Each person gets their own service, key and NoOops sign-in. The first user runs on `nooopsd.service`; add the others after that:

```bash
sudo ./daemon/install.sh --add-user alice
```

Alice can also just run `nooops connect`: it notices that the service belongs to someone else and offers to set up hers (an administrator approves with `sudo`). She then logs out and in again, and connects.

- **Separate in every part.** Her instance is `nooopsd@<uid>.service` with its own system account (`nooops-d<uid>`), master key (`/etc/credstore.encrypted/nooops-master-key-u<uid>.cred`), admin token and identity key (`/etc/nooops/users/<uid>/`), credentials (`/var/lib/nooops-u<uid>`) and socket (`/run/nooops-u<uid>/nooopsd.sock`, group `nooops-u<uid>`). Linux refuses other users on her socket.
- **Runs only when needed.** systemd starts it on the first request, and it exits after 10 minutes without one (`idleExitSeconds` in her `config.json`, `0` to keep it running). It stays while a `nooops env` token is valid.
- **Nothing to configure.** The CLI finds the right instance by itself, also under `sudo`, and signed updates restart every running one.

Needs release 0.1.15 or later.

<details>
<summary>Distro packages (<code>.deb</code>, RPM, Arch)</summary>

- **Debian / Ubuntu (`.deb`):** `./packaging/build-deb.sh` builds `packaging/dist/nooops_<version>_all.deb` (installs `/usr/bin/nooops`, `/usr/sbin/nooops-daemon-setup`, `/usr/share/nooops/daemon/*`, and `/usr/share/nooops/trusted-root.json`; removes units and system accounts cleanly on `dpkg -r nooops`).
- **Fedora / openSUSE (RPM):** [`packaging/rpm/nooops.spec`](../packaging/rpm/nooops.spec)
- **Arch Linux:** [`packaging/arch/PKGBUILD`](../packaging/arch/PKGBUILD) and [`packaging/arch/nooops.install`](../packaging/arch/nooops.install)

</details>

### Enable or Run Signed Upgrades

`install.sh` installs `nooops-updater.service`, `nooops-updater.timer`, `nooops-promote.service`, and `nooops-promote.path`. When run from a checkout with `ui/public/root.json`, auto-staging and auto-promotion are enabled automatically. To provision a trust root or promote manually:

```bash
# Provision trust root and enable timers
sudo install -m 0644 -o root -g root /path/to/root.json /etc/nooops/trusted-root.json
sudo systemctl enable --now nooops-updater.timer nooops-promote.path

# Or verify and promote a staged release manually as root
sudo node /usr/local/lib/nooops/launcher.mjs --promote --restart-service nooopsd.service
```

### Uninstall

```bash
sudo ./daemon/uninstall.sh
```

Removes only NoOops-owned units (`nooopsd.*`, `nooops-updater.*`, `nooops-promote.*`), `/etc/credstore.encrypted/nooops-master-key.cred`, `/var/lib/nooops`, `/var/lib/nooops-staging`, `/var/lib/nooops-launcher`, `/etc/nooops`, `/usr/local/lib/nooops`, `/run/nooops`, and the `nooops` / `nooops-updater` system accounts.

> If the machine is offline during removal, revoke the device under **Access → Devices and servers** at `https://app.nooops.dev`.

---

## Supported Platforms & Sealing Matrix

| Platform | Sealing Mode | MAC / Verification Notes |
| --- | --- | --- |
| **Debian 13 (Trixie)** | `systemd-tpm2` / `systemd-host-key` | Verified on physical host & vTPM VM: socket isolation, `mcp`/`env`/`call`, signed TUF update, clean uninstall. |
| **Ubuntu 24.04 LTS (Noble)** | `systemd-host-key` (`auto` fallback) | Verified `.deb` (`dpkg -i`), **AppArmor** enabled (zero denials), `migrate`/`status`/`env`/`update --check`, `dpkg -r`. Install `libtss2-esys-3.0.2-0t64` for TPM2 sealing. |
| **Fedora 44 (Cloud)** | `systemd-tpm2` | Verified `install.sh` (`restorecon -RF`), **SELinux enforcing** (zero AVC denials), `migrate`/`status`/`env`/`update --check`, clean uninstall. |
| **openSUSE Tumbleweed** | `systemd-host-key` (`auto` fallback) | Clean fallback when `libtss2-esys` is absent; clean group teardown on uninstall. Install `tpm2-0-tss` for TPM2 sealing. |
| **Arch Linux** | `systemd-tpm2` | Verified `install.sh`, socket isolation, `migrate`/`status`/`env`/`update --check`, Node 26 compatibility, clean uninstall. |
| **macOS / Windows** | Keychain / DPAPI / `token.enc` | Handled directly by the CLI (unit-tested; no Linux daemon required). |

---

## Troubleshooting & Recovery

- **TPM2 vs Host-Key backups:**
  - `systemd-tpm2` binds the master key to the machine's TPM 2.0 chip - it cannot be decrypted from offline disk images on another host.
  - `systemd-host-key` is used when no TPM 2.0 device is present. Anyone with a root system backup containing `/var/lib/systemd/credential.secret` can decrypt `/etc/credstore.encrypted/nooops-master-key.cred`.
- **Master-key rotation (`--rotate-master-key`):** After rotating the master key, `nooopsd` treats any old `credentials.enc` sealed under the retired key as unpaired and allows clean overwrite via `nooops connect` (or removal via `nooops disconnect`).
- **TPM2 firmware/board swap or host-key loss:** Revoke the old device under **Access → Devices and servers**, run `sudo ./daemon/uninstall.sh`, reinstall with `sudo ./daemon/install.sh --user "$USER"`, and re-pair with `nooops connect`.
- **Migrating legacy sessions:** Run `nooops migrate` to move an older plaintext `session.json` token into `nooopsd` (or passphrase-encrypted `token.enc`) without re-pairing; the CLI verifies readback before clearing the old file.
- **Vault disaster recovery:** Export `.nps` encrypted backups in **Settings -> Backups (.nps)** and decrypt offline anytime with `nooops recover`.
