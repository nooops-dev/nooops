# Changelog

All notable changes to NoOops Community Edition are documented in this file.

## [Unreleased]

## [0.1.19] - 2026-12-29

- Outside a daemon session, `nooops env` now requires `--allow-device-token` on each invocation. Check the exit status before applying exports. This flag shares the full device token across all granted scopes.
- Device pairing now supports a daily spend cap for metered proxy calls and an optional GitHub REST path restriction for the selected repository. Held requests recheck limits and service settings after approval.
- Vault and Settings require confirmation of the exact HTTPS destination when creating a custom service or changing its URL. Backup restore asks for review of new service URLs and preserves existing service definitions.
- Self-hosted Workers need database migration `0038_device_controls.sql` before upgrading. API clients creating custom services or changing their URLs must send `confirm_base_url`. See the README for the updated restore flow.

## [0.1.18] - 2026-12-29

- The CLI verifies both OpenFace witness signatures before returning them. Use a dedicated signing key with v1 and v2 compatibility enabled.
- Signing through the local daemon now allows time for phone approval.

## [0.1.17] - 2026-12-29

### Security
- **Linux daemon and packaging:** Tightened `nooopsd` identity-key isolation, UID-bound credential sealing (with automatic compatibility for existing installs), server URL validation, and uninstall service cleanup across `.deb`, RPM, and Arch packages.
- **SSH access and CLI:** Hardened SSH host enrollment scripts, quarantined offline emergency keys automatically during Host Lockdown (and restored them on unlock), isolated conflicting host keys into `~/.ssh/nooops_known_hosts`, and disabled SSH agent and port forwarding on `nooops ssh` probes.
- **Outbound proxy, spend caps, and approvals:** Blocked credential-bearing redirect leaks, expanded LLM spend metering (prompt caching, `/v1/responses` streams, and additional providers), added GraphQL and case-insensitive approval matching, excluded critical-severity rules from 15-minute pattern grants, and enforced pinned DNS validation on self-hosted Node servers.
- **Signing keys and dashboard sessions:** Defaulted new OpenFace witness keys to v2-only signatures (existing keys keep legacy v1 support), made domain configuration immutable after creation, added TOTP step-up on scope/rate/resume changes and optional human approval holds, and adopted HTTPS `__Host-` session cookies with dual-read compatibility.

## [0.1.16] - 2026-12-29

### Added
- **Interactive arrow-key CLI menus and topic help:** Running `nooops` opens a grouped menu (Device and project, Agents and secrets, SSH access, OpenFace witness, Maintenance and help) with keyboard navigation (`Up`/`Down`, `Enter`/`Right` to open, `Left`/`Esc` to go back), highlighted next step, command hints, and a static pixel raccoon header. `nooops --help` now prints a short overview and `nooops help <topic>` shows commands by area (`device`, `agents`, `api`, `ssh`, `openface`, `maintenance`, `env`, `all`).
- **Ed25519 signing keys & single-key witness pairing:** Generate or import Ed25519 signing keys in the Vault (`OpenFace Witness` and `Prefixed Ed25519` presets, migration `0037_signing_keys.sql`), sign via `POST /api/sign/:id`, pair a device restricted to a single OpenFace witness key with `nooops connect --openface-key ID`, and sign verified OpenFace stdin requests with `nooops sign openface ID` (supported directly by `nooopsd` via `sign_openface` as well as system keyring storage).

### Improved
- **Flicker-free CLI menu & Guided Setup picker:** The CLI menu hides the cursor while active, overwrites rows in place in a single synchronized terminal write, and keeps the raccoon header static above the menu across submenus and the `[1/4]` Vault picker in `nooops connect`.
- **Instant device list refresh after pairing:** Approving a device in **Access -> Devices and servers** tracks the approved pairing until the client connects (`GET /api/devices?pairing=ID`) and refreshes the device list automatically without reloading the page.

## [0.1.15] - 2026-12-27

### Added
- Linux daemon for several people on one machine: `install.sh --add-user USERNAME` gives each Linux user a separate `nooopsd` with its own system account, key, sign-in and socket, and `--remove-user` deletes it. `nooops connect` offers it to a new user. It starts on the first request and stops after 10 idle minutes.
- **Notes and files** in the Vault, next to your keys: recovery codes, private notes, small documents. **Add** now offers API key, Note or File. Names and contents are encrypted. Opening one needs a fresh 6-digit code, a note hides again after 2 minutes, and a file is only ever downloaded. Devices, the CLI and AI tools cannot see them. Limits: 64 KB for a note, 1 MB for a file, 100 items and 5 MB per account. They are part of backups, and **Empty the vault** removes them too (migration `0036_vault_items.sql`).
- 51 more ready-to-use services: Soniox and other speech-to-text, voice, meeting, phone agent, translation and AI model services, including Speechmatics, Gladia, Rev AI, Fish Audio, Vapi, Retell AI, DeepL, Cohere and Together AI.
- **My folders** in the Vault tree: folders for keys that do not belong to a GitHub repository, such as a homelab. Folders you make have a folder icon, GitHub repositories the GitHub mark. A repository that is no longer on GitHub can be kept with **Keep as my folder** (migration `0035_own_folders.sql`).
- 76 homelab and self-hosted services in the service list, such as Immich, Jellyfin, Home Assistant, Proxmox VE and Paperless-ngx. Pick one and enter your own address; NoOops fills in how the key is sent. The address must open over HTTPS from the internet.
- Security notices, in the app and by email where email is set up, when a password is changed or reset, an authenticator app is replaced, or new recovery codes are made. Every notice says when it happened and from which browser, and what to do if it was not you. A slow email service can no longer hold up the page.
- Invites on app.nooops.dev can be sent by email from **Settings > Invites**, as well as with a link you share yourself. One list shows every invite, its status and what you can do: send again, copy the link, cancel, invite again or remove. Limits: 10 invite emails a day per account, and 3 in 30 days to one address (migration `0034_invite_emails.sql`). Not used on self-hosted servers.
- Sign in with a passkey: your fingerprint, face or PIN instead of a password and code. Add and remove up to 10 in **Settings > Account and sign-in**, each with a fresh authenticator code. You are told in the app, and by email where email is set up. Your password keeps working, and sensitive actions still ask for a code. Needs HTTPS and a host name (migration `0033_login_passkeys.sql`).
- The server can keep the signed release label (`timestamp.json`) valid between releases, so installs and updates no longer stop a week after each release. It needs the `TUF_TIMESTAMP_KEY` secret, renews only what a release already signed, and cannot sign software.

### Changed
- Every email has a new design and clearer words: a welcome look, a look for things you asked for, and an amber one for security notices with the facts in a table. The plain-text version always says the same.
- Dropdown lists in the dashboard use the NoOops design instead of the browser's own style, and work with the keyboard as before.
- Short messages show an icon and no box, so they no longer look like fields to type in. Hint text in fields uses the same font everywhere.
- README and roadmap: a short introduction, screenshots of the real dashboard, and current facts.
- Scrollbars are invisible until you scroll or point at the edge, then fade out again.
- Titles stay in place while the content scrolls: in the Vault (with its column names), in dialogs, on the admin page and on the phone approval page. On very short screens everything scrolls, so there is room to read. Every page and scope opens at its top.

### Fixed
- Linux daemon: on a fresh install the authorized user could not reach the service, because its socket folder was open to root only. `install.sh --upgrade` repairs existing installs.
- Names in the Vault list are no longer squeezed into one letter per line on small laptop screens.
- GitHub sync no longer deletes an empty folder made by hand, or marks one with keys as removed.
- Adding a repository with a name that already exists says so, instead of failing.
- Settings pages are as wide as the Access pages. On larger screens their cards sit in two columns of equal height. "Sign out everywhere" moved to "If you lose access".
- The install scripts of a self-hosted server stopped working a week after each release. They now get the current version from nooops.dev when the server's own copy is too old, with the same signature checks.

## [0.1.14] - 2026-12-24

### Added
- "Allow new accounts" switch in **Settings > New accounts** for the owner of a self-hosted server. Turning it on asks for an authenticator code (migration `0031_invites_and_registration.sql`).
- Invite-only sign-up for app.nooops.dev: single-use links that work for 14 days, 5 per account. Not used on self-hosted servers.
- Admin page at `/admin` for app.nooops.dev: accounts, invites, suspending an account, and sign-up set to invite-only, open or closed. It opens only for sign-in emails named in the server's private settings, after a fresh authenticator code, and never shows keys or projects (migration `0032_site_admin.sql`). Every account there has a short account ID, also shown in **Settings > Personal**, to quote when asking for help.
- Approval cards are redesigned and about half as tall: what is asked, the exact address, the device and the time left, with "Stop this device", "Deny" and "Approve" in one row. "View more" holds the rest, including what is sent.
- The dashboard now follows one question per tab. **Vault**: what keys do I have? **Access** (was Security): who and what can use them? **Settings**: me, and how NoOops is set up. Everything about signing in, including the authenticator and recovery codes, is now in Settings, under Account and sign-in. Approval requests and approval rules are separate pages. Menu names and page titles always match, and phones get one page picker instead of a row of tabs.
- 86 more ready-to-use services for creators and games, including Facebook, Instagram, Threads, WhatsApp, X, LinkedIn, Pinterest, Patreon, Etsy, Notion, Figma, Claude, Gemini and Riot Games. Built-in services now show where to get the key, and a hint where keys are easy to mix up.
- 49 ready-to-use services for games, music, video, images and creator shops, including itch.io, Steam, Twitch, YouTube, Vimeo, TMDB, Last.fm, Discogs, Unsplash and Gumroad. The service list is now alphabetical.
- Clear button for the "Provider returned 401" warning on a key. The warning returns if the provider rejects the key again.
- "Keep me signed in on this device" at sign-in (off by default): up to 30 days, or 7 days without use. Without it, sessions keep the 12-hour and 4-hour idle limits.
- Sign-up saves when the owner agreed to the terms and which versions (migration `0030_remember_and_terms.sql`).

### Changed
- On Cloudflare, plain `http://` addresses now redirect to `https://`, and requests that send data over `http://` are refused.
- The "Page not found" page uses the NoOops design, with a raccoon to catch.
- "Stop this device" on approval cards is now a button instead of a text link.
- The dashboard labels the Android approver app as coming soon.
- Empty lists for approvals and SSH hosts show the icon beside the heading instead of above it.

### Fixed
- Self-hosted servers closed registration before the first owner could finish the authenticator step, so sign-up ended with "Registrations are closed".
- The last sign-up step in the dashboard did not send the password, so new accounts could not be finished.
- People who left sign-up before setting up their authenticator can continue with the same email and password instead of being stuck.
- On servers without email, the sign-up screen says that the code is in the server log.

### Removed
- The nooops.dev newsletter signup API and its tables (migration `0029_remove_newsletter.sql`). It now belongs to the nooops.dev website, so self-hosted servers no longer carry it.

## [0.1.13] - 2026-12-23

### Added
- Dashboard flow for pairing the Android approver app (Security > Approvals > Phone approval), also on servers without Web Push keys.
- Encrypted notifications for the Android approver app through UnifiedPush, and `DELETE /api/approvers/pending` to turn away a phone waiting to be confirmed without removing the one in use.
- Native Android approver backend support (migration `0027_native_approvers.sql`): pair codes, bearer token auth (`nooops_apv_`), and raw/DER ES256 signature verification.
- `DELETE /api/repos/:id` for removing empty repositories that are no longer on GitHub, plus hover/focus delete button in the scope tree.
- `CHANGELOG.md`.

### Fixed
- Replacing an approver phone with another web app phone can now be finished: the new phone offers the final test, and other browsers show what is left to do.

### Changed
- Improved GitHub App org reconciliation so non-personal orgs omitted by an installation token are reconciled cleanly.
- Updated `SECURITY.md` with response targets, current `https://app.nooops.dev` scope, and active GitHub private vulnerability reporting link.

### Security
- Hardened dashboard and phone UI against Unicode/bidi display spoofing (`sanitizeSingleLineText` / `sanitizeDisplayText`), added transparent 15-minute pattern grant scope/host/prefix consent, least-privilege pairing defaults (`Developer` preset, 24h SSH knock TTL), `.nps` backup passphrase entropy floor, 30-second clipboard auto-clear on sensitive values, immediate URL token/code stripping, 10 MB restore upload cap, and TOTP step-up prompts for secret key replacement, revoke-all devices, GitHub disconnect/PAT sync, and email verification confirmation.
- Hardened CI workflows (`persist-credentials: false`, explicit `GITHUB_TOKEN` push header, job timeouts, concurrency, `npm audit --omit=dev --audit-level=high`, Dependabot), read-only root-owned Docker runtime (`Dockerfile`, `docker-compose.yml`, `.dockerignore`), Linux `.deb`/RPM/Arch packaging (`nodejs >= 22`, MIT copyright/docs, `remove` vs `purge` separation, `trusted-root.json` version upgrade sync), reproducible build + `SHA256SUMS`/version parity verification, workspace/license CycloneDX SBOM generation, and secret key scanning.

### Fixed
- Linux daemon `install.sh`: fresh installs and `--upgrade` failed because inline Node.js steps skipped their first argument. `--upgrade` now also checks that the daemon restarted and turns signed auto-updates on.

## [0.1.12] - 2026-12-22

### Changed
- Fresh signed CLI and Linux daemon release with new build provenance. No functional changes since 0.1.11.

## [0.1.10] - 2026-12-20

### Added
- `nooops ssh host` (alias `nooops ssh register`) for 1-command Linux and Windows SSH host enrollment from the CLI, plus interactive menu option.
- Unified **Security -> Devices & Hosts** panel with a single auto-detecting approval code box (`device`, `ssh`, and `ssh_host`).
- `nooops ssh discover` to scan existing `~/.ssh/config` and `known_hosts` entries.
- Automatic GitHub repo scope detection (`detectGitScope` / `resolveAutoScope`), including bare+worktree layouts.
- Push notifications for SSH knock and host enrollment requests.

### Security
- Remediated all 25 findings from the SSH Knock, host scripts, CLI, and UI security audit (migration `0026_ssh_audit_fixes.sql`).
- Hardened Linux (`/ssh-host.sh`) and Windows (`/ssh-host.ps1`) host sync scripts, multi-tenant push isolation, and CLI validation.
- Split 2-of-3 TUF release signing across `cli-release-1` and `cli-release-2` GitHub environments with `actions/attest-build-provenance`.

### Fixed
- Full UI/UX, design system, contrast, accessibility, and responsive layout sweep across all dashboard tabs, modals, and badges (eliminated wrapped buttons and badges across 70 viewport checks).

## [0.1.9] - 2026-12-20

### Added
- 1-command Linux and Windows SSH host auto-enrollment (`0025_ssh_host_enroll.sql`) with editable approval screen and host settings.
- SSH host lockdown kill switch (`0024_ssh_lockdown.sql`), Strict Mode, and kick-on-revoke support.

## [0.1.8] - 2026-12-20

### Added
- **NoOops SSH Knock** (`0023_ssh_hosts.sql`) for phone-approved ephemeral SSH access.
- Interactive 4-step `nooops connect` wizard and grouped interactive menu when running bare `nooops`.

## [0.1.7] - 2026-12-20

### Added
- Initial public Community Edition release (AGPL-3.0, MIT for `cli/` and `daemon/`).
- Standalone self-hosted Docker + SQLite runtime (zero Cloudflare Workers, D1, or Resend required).
- Configurable scope-change TOTP grace window, safe removed-repo lifecycle, and Notification Bell (`0022_ux_polish.sql`).
- Reproducible CLI builds, CycloneDX SBOM, and SHA-pinned GitHub Actions workflows.
