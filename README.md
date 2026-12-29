<div align="center">

<img src="docs/assets/banner.png" alt="NoOops - Stop letting AI agents read your .env" width="100%" />

# NoOops Community Edition

**Give AI coding agents scoped API access without handing them your raw keys.**

[![CI](https://github.com/nooops-dev/nooops/actions/workflows/ci.yml/badge.svg)](https://github.com/nooops-dev/nooops/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/nooops-dev/nooops?color=4BE277)](https://github.com/nooops-dev/nooops/releases/latest) [![License: MIT / AGPL-3.0](https://img.shields.io/badge/license-MIT%20%2F%20AGPL--3.0-4BE277.svg)](LICENSING.md) [![Self-Host: Docker + SQLite](https://img.shields.io/badge/self--host-Docker%20%2B%20SQLite-141C24.svg)](docs/SELF_HOSTING.md) [![TUF 2-of-3 Signed](https://img.shields.io/badge/releases-TUF%202--of--3%20Signed-4BE277.svg)](SECURITY.md)

[In short](#in-short) · [Quickstart](#quickstart) · [Screenshots](#screenshots) · [Self-Host (Docker)](docs/SELF_HOSTING.md) · [CLI](#cli--agent-workflow) · [Linux Daemon](daemon/README.md) · [Discussions](https://github.com/nooops-dev/nooops/discussions) · [Licensing](LICENSING.md)

</div>

---

## In short

1. You save your API keys in NoOops. They are encrypted.
2. Your AI agent gets a device token instead of the keys. You choose what it may use, and you can stop it at any time.
3. The agent makes a call. NoOops checks your rules, adds the real key and sends it on.
4. Risky requests, such as deleting a DNS record or refunding a payment, wait until you approve them.

**Two ways to use it**

| | Who runs it | How to start |
| --- | --- | --- |
| **Self-hosted** | You, with Docker and SQLite | [Self-hosting guide](docs/SELF_HOSTING.md) |
| **Hosted** at [app.nooops.dev](https://app.nooops.dev) | NoOops | New accounts need an invite from a member |

---

## Screenshots

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/dashboard-vault.png" alt="The vault: keys for GitHub, OpenAI, Resend, Cloudflare and Stripe in one repository" width="100%" /><br/>
      <sub><b>Vault</b> - keys sorted by account, repository and environment</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/dashboard-approvals.png" alt="The approvals page: two risky requests waiting, with buttons to stop the device, deny or approve" width="100%" /><br/>
      <sub><b>Approvals</b> - risky requests wait until you say yes or no</sub>
    </td>
  </tr>
</table>

---

## Why NoOops

AI agents need to call OpenAI, GitHub, Cloudflare, Resend, Stripe, and other APIs - but dropping raw provider keys into `.env` files exposes every credential to any process or prompt running in your workspace.

- **Agents never hold provider keys:** Paired devices receive a revocable NoOops device token; the proxy injects the real credential server-side and strips caller auth headers.
- **No reveal tool for agents:** Neither the CLI nor the MCP server exposes a key-reveal command. Only you can reveal a saved key in the browser with a fresh single-use TOTP code.
- **Scoped like GitHub:** Organize keys by `Personal / Org → Repo → Environment` (narrowest wins, explicit opt-in for org keys, `non_inheritable` guard for write-capable keys).
- **Instant kill switch & guardrails:** Enforce `Read-only` or `Developer` presets, allowed-service lists, call/spend caps, decoy leak-trap tokens, and risky-request approvals.
- **Works with existing SDKs:** `nooops env` routes standard OpenAI, Anthropic, DeepSeek, Resend, and ElevenLabs SDKs through NoOops with zero code changes.

---

## How it works

```mermaid
flowchart LR
  A["AI Agent / SDK / MCP"] --> B["nooops CLI / nooopsd<br/>(revocable device token)"]
  B -->|"HTTPS + scope"| C["NoOops Proxy<br/>(Docker + SQLite or Cloudflare Workers + D1)"]
  C -->|"Policy, caps &amp;<br/>credential injection"| D["Upstream Provider API"]
```

> **Run it anywhere:** Self-host with one command on [Docker / TrueNAS / Tailscale](docs/SELF_HOSTING.md) (Node.js 22 + built-in SQLite), deploy to [Cloudflare Workers + D1](docs/DEPLOY.md), or use the hosted app at [app.nooops.dev](https://app.nooops.dev) (new accounts need an invite).

---

## Features at a glance

| Area | Capabilities |
| --- | --- |
| **Vault & Crypto** | AES-256-GCM encryption at rest with scope-bound AAD, master key isolated from D1, TOTP-gated owner key reveal (auto-hides after 30s), passphrase-encrypted `.nps` backups (600,000 PBKDF2 rounds), offline recovery (`nooops recover`), and full account erasure. |
| **Ready-to-use Services** | About 200 built in, from OpenAI, Claude, GitHub, Stripe and Cloudflare to YouTube, Twitch, Steam, Soniox, DeepL and Notion. Add any other HTTPS API yourself as a custom service. |
| **Notes & Files** | Keep recovery codes, private notes and small files next to your keys, encrypted the same way. Only a signed-in person can open one, with a fresh 6-digit code. Devices, the CLI and AI tools cannot see them. Up to 100 items and 5 MB per account. |
| **Ed25519 Signing Keys** | Generate or import Ed25519 signing keys (`OpenFace Witness` and `Prefixed Ed25519` presets) in the Vault. Paired devices request signatures via `POST /api/sign/:id` or `nooops sign openface <id>` under normal device scopes, policies, and rate limits while the private key stays in the Vault. |
| **Scopes & Policies** | `Personal / Org → Repo → Environment` hierarchy, `Read-only` / `Developer` / `Full` presets, per-device allowed-service lists, expiry windows, and single-device or revoke-all kill switches. |
| **Phone & Dashboard Approvals** | Pair new devices and SSH knocks in the dashboard at `app.nooops.dev/approve` with an 8-character code, 3-word confirmation phrase, and 6-digit TOTP code (never type your master password on the device). Held risky API requests (deletes, refunds, DNS changes) can be approved either in **Access → Approvals** with TOTP or on an enrolled phone at `/phone` and `/approve/<id>` with a WebAuthn passkey protected by device biometrics or PIN - no answer means blocked. A native Android approver app is coming soon. |
| **Decoy Leak Traps & Spend Caps** | Per-device decoy tokens trigger immediate device revocation, an audit entry, and a high-severity phone alert if ever called on `/d/:token/*` or `/s/*`. Set per-device call caps and opt-in daily/monthly inference budgets. |
| **Verified Updates & Reproducible Builds** | `/install.sh`, `/install.ps1`, `nooops update`, and automatic update checks verify 2-of-3 Ed25519 TUF signatures, expiry, byte size, and SHA-256 against the pinned trust root. A short-lived signed label also proves that a download is the newest version, not an old one passed off as current. `scripts/check-reproducible.sh` verifies deterministic `cli.mjs`, `.deb`, and CycloneDX 1.5 SBOM builds plus `ui/public/SHA256SUMS` integrity and `targets.json` version parity in CI. |

---

## Quickstart

You need an account on [app.nooops.dev](https://app.nooops.dev) or [your own server](docs/SELF_HOSTING.md). The steps below use the hosted app. For your own server, install the CLI the same way and pair with `nooops connect --url https://your-server`.

### 1. Install the signed CLI

```bash
curl -fsSL https://nooops.dev/install.sh | sh
```

<details>
<summary>Verify manually with <code>SHA256SUMS</code></summary>

```bash
curl -fsSLO https://nooops.dev/cli.mjs
curl -fsSLO https://nooops.dev/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

</details>

### 2. Pair your workstation

```bash
nooops connect
```

Approve the pairing request in the dashboard (desktop or mobile browser) at `https://app.nooops.dev/approve`, choosing exact repo/org scopes, policy preset (`Developer` by default), and expiry. Held risky API requests can later be approved in **Access → Approvals** or via WebAuthn passkey on an enrolled phone at `/phone` and `/approve/<id>`.

During device approval you can set a daily spend cap for metered proxy requests. Zero blocks those requests. The cap uses estimated reservations and usage reconciliation, so also set limits at the provider. Direct Linux execution does not use hosted budgets.

For GitHub projects with matching owner and repository names, enable **Limit GitHub API paths to the selected repository**. This restricts api.github.com requests to `/repos/{owner}/{repo}` and its subpaths for the selected scope. GraphQL and account routes will fail. Use a fine-grained token restricted to the intended repository and operations. A path filter cannot constrain every effect of a request body.

For custom services, verify the entire HTTPS URL including its path. The destination receives the real credential. Creating a service or changing its URL requires `confirm_base_url` matching the normalized URL. Changing a URL or authentication settings also requires a fresh authenticator code.

Restoring a backup never replaces a live service definition. Resolve conflicting URLs or authentication settings in **Your services** first. For new destinations, the dashboard asks you to review each URL and enter a fresh code before any changes are written. API clients should handle HTTP 409 `review_service_urls` by presenting the returned `service_urls` for review and submitting the approved list as `confirm_service_urls` in the same order.

### 3. Wire up your AI agent or SDK

```bash
# Preview agent config changes (claude-code, cursor, codex, opencode, or all)
nooops setup --agent claude-code --dry-run

# In a trusted Bash shell with a nooopsd session
exports="$(nooops env)" && eval "$exports" && unset exports

# Or call an upstream API directly through the proxy
nooops call openai /v1/models
```

**Version note.** The signed v0.1.18 CLI can export the full device token by default. Check that your installed CLI lists `--allow-device-token` in its help before relying on this protection.

In builds with this protection, without a daemon-backed session, `nooops env` fails without printing any exports. Only in a trusted shell, use `nooops env --allow-device-token` to opt in for one invocation. Child processes can use the token across **all** device grants, even with `--scope`. Check the command exit status before starting a client. On PowerShell, capture the output with `$exports = nooops env --allow-device-token --shell powershell | Out-String` and apply it only on success with `if ($LASTEXITCODE -eq 0) { Invoke-Expression $exports }`. Revoke the device if a copy escapes.

---

## CLI & Agent Workflow

| Command | Purpose |
| --- | --- |
| `nooops` | Open the interactive grouped menu (arrow keys, `Enter`/`Right` to open, `Left`/`Esc` to go back). |
| `nooops help [topic]` | Show a short command overview or focused help for `device`, `agents`, `api`, `ssh`, `openface`, `maintenance`, `env`, or `all`. |
| `nooops connect [--openface-key ID]` | Pin the server URL and pair this device (stores token in `nooopsd`, OS Keychain / Windows DPAPI, or passphrase-encrypted `token.enc`; pass `--keychain-only` to disallow file fallback, or `--openface-key ID` to restrict pairing to one OpenFace witness key). |
| `nooops sign openface <id>` | Read a witness request from stdin and verify both signatures before returning it. Enable **OpenFace compatibility** at creation on a dedicated key. |
| `nooops status` | Inspect active storage backend, server origin, and protection mode. |
| `nooops env` | Export SDK base URLs and a short-lived, single-scope local token with nooopsd. Other sessions require explicit consent on every invocation. |
| `nooops mcp` | Start the local stdio MCP server for AI coding agents. |
| `nooops init` | Scan `.env` / `secrets.md` and install a `.git/hooks/pre-commit` key guard. |
| `nooops migrate` | Upgrade legacy installs into `nooopsd` or encrypted storage without re-pairing. |
| `nooops update [--check]` | Verify 2-of-3 TUF signatures and install the latest CLI release. |
| `nooops recover <file.nps>` | Decrypt an exported `.nps` vault backup completely offline. |
| `nooops disconnect` | Remove local session and restore backed-up agent configs (pass `--keep-agent-config` to skip), then revoke the device in **Access → Devices and servers**. |

> **Linux systemd hosts:** For privilege-separated token storage using `systemd-creds` (`tpm2` or `host`), see the [Linux Daemon (`nooopsd`) guide](daemon/README.md). Tested on Debian 13, Ubuntu 24.04 LTS, Fedora 44 (SELinux enforcing), openSUSE Tumbleweed, and Arch Linux.

---

## Self-Hosting (Docker / TrueNAS / Tailscale)

Run NoOops Community Edition anywhere on **Node.js 22 + built-in SQLite** - no Cloudflare account, no D1, and no external email service required:

```bash
git clone https://github.com/nooops-dev/nooops.git
cd nooops
docker compose up -d --build
```

See [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md) for Tailscale Serve HTTPS, TrueNAS SCALE Custom App setup, single-owner auto-locking registration, and backups.

---

## Repository Layout

| Path | Description | License |
| --- | --- | --- |
| [`worker/`](worker/) | Hono TypeScript API, credential-injecting proxy, D1 migrations, and Vitest suite | [AGPL-3.0-only](LICENSE) |
| [`ui/`](ui/) | React + Vite + Tailwind vault dashboard and phone approval web app | [AGPL-3.0-only](LICENSE) |
| [`shared/`](shared/) | Shared types, service catalogue, and password policy helpers | [AGPL-3.0-only](LICENSE) |
| [`cli/`](cli/) | `nooops` CLI, TUF updater, MCP stdio server, and offline `.nps` recovery | [MIT](cli/LICENSE) |
| [`daemon/`](daemon/) | Privilege-separated Linux `nooopsd` service, TUF staging worker, and root launcher | [MIT](daemon/LICENSE) |
| [`packaging/`](packaging/) | `.deb` builder, RPM spec (Fedora/openSUSE), and Arch `PKGBUILD` | [MIT](cli/LICENSE) |
| [`docs/`](docs/) | Self-hosting guide ([`SELF_HOSTING.md`](docs/SELF_HOSTING.md)), Cloudflare deploy runbook ([`DEPLOY.md`](docs/DEPLOY.md)), and icon licenses | - |

---

## Security & Where to Audit

### Local Trust Boundaries

- **Privilege-separated Linux daemon (`nooopsd`):** Isolates the permanent device token under a dedicated `nooops` system user (`systemd-creds` TPM2 or host-key sealed) so user-space processes and agents cannot exfiltrate the raw token, locks administrative re-pair and disconnect actions to `root`, and enforces the device's granted scopes. Any local process running in the authorized client group (`nooops-u<uid>`) can still issue proxied API calls through `/run/nooops/nooopsd.sock` within those granted scopes (subject to policy presets, service allowlists, call/spend caps, and risky-request approvals).
- **OS Keychain, Windows DPAPI, and `token.enc`:** Protect the device token at rest on disk. When running without `nooopsd`, processes executing under the same local OS user account share that user's unlocked keychain or session boundary; pair workstations with least-privilege scopes, `Developer` or `Read-only` presets, and short TTLs.
- **Dashboard pairing vs. passkey phone approval:** `/approve` is the authenticated dashboard flow (TOTP-gated) for pairing new CLI devices, SSH knocks, and SSH hosts. `/phone` and `/approve/<id>` are dedicated mobile approval routes authenticated by an enrolled phone's approver credential and WebAuthn passkey assertion for held risky outbound API requests.

Before trusting production credentials to any self-hosted instance, you can inspect the core security boundaries directly:

| Area | Source & Verification |
| --- | --- |
| **Proxy SSRF, path normalization, header stripping & echo abort** | [`worker/src/proxy.ts`](worker/src/proxy.ts), [`worker/src/inject.ts`](worker/src/inject.ts) (tests: `proxy.test.ts`, `inject.test.ts`) |
| **Auth, TOTP step-up, WebAuthn & `APP_ORIGIN` pinning** | [`worker/src/auth.ts`](worker/src/auth.ts), [`worker/src/admin.ts`](worker/src/admin.ts), [`worker/src/device.ts`](worker/src/device.ts) |
| **Self-hosted SQLite runtime & `REGISTRATION_MODE=single` auto-lock** | [`worker/src/node-server.ts`](worker/src/node-server.ts), [`worker/src/node-d1.ts`](worker/src/node-d1.ts), [`worker/src/node-selfhost.test.ts`](worker/src/node-selfhost.test.ts) |
| **Privilege-separated Linux daemon & systemd hardening** | [`daemon/nooopsd.mjs`](daemon/nooopsd.mjs), [`daemon/launcher.mjs`](daemon/launcher.mjs), [`daemon/systemd/`](daemon/systemd/) |
| **2-of-3 TUF release verification & reproducible builds** | [`cli/src/tuf.ts`](cli/src/tuf.ts), [`cli/src/updater.ts`](cli/src/updater.ts), [`scripts/check-reproducible.sh`](scripts/check-reproducible.sh) |

---

## Links

- **Website & Docs:** [nooops.dev](https://nooops.dev) · [Guide](https://nooops.dev/docs) · [CLI Quickstart](https://nooops.dev/docs/quickstart) · [Scopes & Access](https://nooops.dev/docs/access) · [Status](https://nooops.dev/status)
- **Hosted Vault App:** [app.nooops.dev](https://app.nooops.dev)
- **Project Policies & Updates:** [SECURITY.md](SECURITY.md) · [LICENSING.md](LICENSING.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md) · [ROADMAP.md](ROADMAP.md)
