# NoOops Roadmap

This roadmap tracks what is shipped in NoOops Community Edition and what is planned next. Priorities may shift based on security findings and community feedback.

## Shipped (up to v0.1.17)

- **Core Vault & Credential Proxy:** Encrypted-at-rest AES-256-GCM vault with scope-bound AAD, per-device proxy tokens, method/service/repo scoping, echo protection, and offline `.nps` backups.
- **Standalone Self-Hosting:** Docker + SQLite (`node:sqlite`) runtime with zero Cloudflare Workers, D1, or Resend required, plus Tailscale Serve / TrueNAS guide ([`docs/SELF_HOSTING.md`](docs/SELF_HOSTING.md)).
- **NoOops CLI & MCP Server:** Arrow-key grouped interactive menu, topic help (`nooops help <topic>`), guided 4-step `nooops connect` wizard, `nooops setup` for Claude Code / Cursor / Codex / OpenCode, git remote auto-scope detection, and 2-of-3 TUF-signed self-updates with CycloneDX SBOM and OIDC build provenance.
- **Ed25519 Signing Keys & OpenFace Witness:** Generate or import Vault-held Ed25519 signing keys (`OpenFace Witness` and `Prefixed Ed25519`), restrict a device pairing to one witness key (`nooops connect --openface-key ID`), and sign OpenFace requests via `nooops sign openface ID` or `nooopsd`.
- **Notes, Files & Custom Folders:** Encrypted private notes and small files (TOTP-gated, invisible to agents/CLI) alongside API keys, plus non-GitHub folders for homelabs and personal projects.
- **NoOops SSH Knock:** Phone-approved ephemeral SSH access (`nooops ssh knock`, `nooops ssh host`, `nooops ssh discover`), 1-command Linux & Windows host auto-enrollment, Strict Mode, kick-on-revoke, and 1-tap host lockdown.
- **Phone Approvals & Trust Controls:** WebAuthn/passkey approvals, 15-minute scoped pattern grants, per-device daily LLM spend caps, decoy keys with auto-revoke, passkey dashboard sign-in, and Notification Bell.
- **~200 Ready-to-use Services:** Covering AI models, voice/speech, cloud, developer tools, creators, games, and 76 self-hosted/homelab services, plus custom HTTPS services.
- **Multi-User Linux Daemon:** Separate per-user `nooopsd@<uid>` systemd instances (`install.sh --add-user`) with idle auto-stop and signed updates.
- **Simpler Dashboard:** One question per tab (Vault, Access, Settings), shorter approval cards, instant device-list refresh on pairing, and owner sign-up controls for self-hosted servers.

## Up Next

- **Native Android Approver App:** Dedicated Kotlin / Jetpack Compose app (`foss` and `play` flavors) with hardware-backed ECDSA P-256 keys and instant push approvals. The server side has shipped and the app works in testing; the first public release is next.
- **Windows & macOS End-to-End Verification:** Live verification passes for Windows DPAPI keychain, Windows OpenSSH host enrollment (`ssh-host.ps1`), and macOS Keychain.
- **Expanded Signing Presets & Policy Templates:** Additional signing presets, built-in API services, and reusable approval rule packs for common developer workflows.

## Feedback & Feature Requests

- Open a [Feature Request](https://github.com/nooops-dev/nooops/issues/new?template=feature_request.yml) or join [GitHub Discussions](https://github.com/nooops-dev/nooops/discussions).
- For security vulnerabilities, see [`SECURITY.md`](SECURITY.md) or use [GitHub Private Vulnerability Reporting](https://github.com/nooops-dev/nooops/security/advisories/new).
