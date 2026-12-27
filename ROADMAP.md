# NoOops Roadmap

This roadmap tracks what is shipped in NoOops Community Edition and what is planned next. Priorities may shift based on security findings and community feedback.

## Shipped (up to v0.1.14)

- **Core Vault & Credential Proxy:** Encrypted-at-rest AES-256-GCM vault with scope-bound AAD, per-device proxy tokens, method/service/repo scoping, echo protection, and offline `.nps` backups.
- **Standalone Self-Hosting:** Docker + SQLite (`node:sqlite`) runtime with zero Cloudflare Workers, D1, or Resend required, plus Tailscale Serve / TrueNAS guide ([`docs/SELF_HOSTING.md`](docs/SELF_HOSTING.md)).
- **NoOops CLI & MCP Server:** Guided 4-step `nooops connect` wizard, interactive menu, `nooops setup` for Claude Code / Cursor / Codex / OpenCode, git remote auto-scope detection, and 2-of-3 TUF-signed self-updates with CycloneDX SBOM and OIDC build provenance.
- **NoOops SSH Knock:** Phone-approved ephemeral SSH access (`nooops ssh knock`, `nooops ssh host`, `nooops ssh discover`), 1-command Linux & Windows host auto-enrollment, Strict Mode, kick-on-revoke, and 1-tap host lockdown.
- **Phone Approvals & Trust Controls:** WebAuthn/passkey approvals, 15-minute scoped pattern grants, per-device daily LLM spend caps, decoy keys with auto-revoke, and Notification Bell.
- **150 Ready-to-use Services:** Including many for creators and games, such as YouTube, Twitch, Steam, itch.io, Instagram and Patreon.
- **Simpler Dashboard:** One question per tab (Vault, Access, Settings) and shorter approval cards.
- **Sign-up Control:** The owner of a self-hosted server can open or close new accounts in Settings.

## Up Next

- **Native Android Approver App:** Dedicated Kotlin / Jetpack Compose app (`foss` and `play` flavors) with hardware-backed ECDSA P-256 keys and instant push approvals. The server side has shipped and the app works in testing; the first public release is next.
- **Windows & macOS End-to-End Verification:** Live verification passes for Windows DPAPI keychain, Windows OpenSSH host enrollment (`ssh-host.ps1`), and macOS Keychain.
- **General-Purpose Encrypted Vault Items:** Store non-API cryptographic keys (such as PGP/signing keys and revocation certificates), secure notes, and sensitive documents inside NoOops with AES-256-GCM encryption, TOTP step-up reveal, and offline `.nps` backups.
- **Expanded Provider Catalogue & Policy Templates:** Additional built-in API presets and reusable approval rule packs for common developer workflows.

## Feedback & Feature Requests

- Open a [Feature Request](https://github.com/nooops-dev/nooops/issues/new?template=feature_request.yml) or join [GitHub Discussions](https://github.com/nooops-dev/nooops/discussions).
- For security vulnerabilities, see [`SECURITY.md`](SECURITY.md) or use [GitHub Private Vulnerability Reporting](https://github.com/nooops-dev/nooops/security/advisories/new).
