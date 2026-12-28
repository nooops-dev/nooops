# Security policy

NoOops stores API keys and uses them on your behalf, so we take reports about it seriously. Thank you for helping keep its users safe.

## How to report

**Preferred (confidential web form):** report privately via **[GitHub Private Vulnerability Reporting](https://github.com/nooops-dev/nooops/security/advisories/new)**.

**Alternative (PGP-encrypted email):** email **security@nooops.dev** encrypted with our OpenPGP key at **`https://nooops.dev/pgp-key.txt`** (fingerprint: `ECE2 8FB3 EFC2 56D2 3E21 9BEB 6EED 9032 A434 FF38`). If sending unencrypted email, keep your initial message free of live exploit payloads until we coordinate directly.

- Do not open a public GitHub issue, discussion or pull request for a suspected vulnerability.

A useful report says:

- which part is affected (website, dashboard, API, proxy, CLI, Linux background service, phone approval);
- the version (`nooops --version` for the CLI) or the date and time you tested;
- the steps to reproduce and what you observed;
- the impact you believe it has.

Leave out real API keys, device tokens, passwords, authenticator codes, `.nps` backups and other people's data. Synthetic values are enough.

## What is in scope

- The hosted service at `https://app.nooops.dev` (and public site `https://nooops.dev`), including `/api/*` and the proxy under `/s/*`.
- The `nooops` CLI and MCP server (`cli.mjs`).
- The Linux background service, installer, updater and launcher (`daemon/`) and the Linux packages (`packaging/`).
- Release signing and update verification (`root.json`, `targets.json`, `timestamp.json`).
- The phone approval screens and service worker (`/phone`, `/approve/*`, `sw.js`).

Out of scope:

- Problems in the API providers NoOops forwards to (report those to the provider).
- Findings that need a device, browser or account that is already fully compromised, unless NoOops makes the damage worse than it would otherwise be.
- Volume-based denial of service, spam, social engineering and physical attacks.
- Missing best-practice headers or banners with no demonstrated impact.

## Rules for good-faith research

- Use your own account and your own synthetic keys. Never access, change or delete another person's data. If you reach data that is not yours, stop, do not keep a copy, and tell us.
- Do not degrade the service for others: no load testing, flooding or automated scanning at volume.
- Do not use social engineering against users, the maintainer or providers.
- Give us a reasonable chance to fix the issue before telling anyone else.

If you follow these rules, we will treat your research as authorized, will not pursue or support legal action against you for it, and will say so if a third party asks.

## What happens next

- We will confirm that we received your report and keep you informed as we investigate.
- **Response targets:** we aim to acknowledge reports within **3 business days**, share an initial triage assessment within **7 business days**, and ship fixes for confirmed critical vulnerabilities as quickly as possible (target **14 days** or sooner).
- **Coordinated disclosure:** we ask you to wait up to **90 days** from your report, or until a fix is released, whichever comes first, before publishing details. We may ask for a short extension if a fix is nearly ready, and we will agree the publication date with you.
- With your permission, we will credit you on the `/security` page.
- No reward is offered at this time.

## Machine-readable contact

`https://nooops.dev/.well-known/security.txt` (RFC 9116).
