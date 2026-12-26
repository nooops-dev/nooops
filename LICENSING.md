# Licensing

**NoOops Community Edition (CE)** uses a dual-license open-core model designed to make client adoption effortless while keeping the server and vault control plane genuinely open.

## License Breakdown by Directory

| Directory | License | Why |
| --- | --- | --- |
| [`cli/`](cli/LICENSE), [`daemon/`](daemon/LICENSE), [`packaging/`](cli/LICENSE) | **MIT License** | Zero copyleft friction for laptops, CI runners, containers, Linux distributions, and developer workstations. |
| [`worker/`](LICENSE), [`ui/`](LICENSE), [`shared/`](LICENSE) | **GNU AGPL-3.0-only** | Anyone running a modified version of the NoOops server or dashboard as a network service must share their modifications under the same license. |

- Full GNU AGPL-3.0 license text: [`LICENSE`](LICENSE)
- Full MIT license text: [`cli/LICENSE`](cli/LICENSE) and [`daemon/LICENSE`](daemon/LICENSE)

## Security Controls Are Never Paywalled

Core security controls are part of NoOops Community Edition and are never gated behind commercial tiers or license keys:

- AES-256-GCM vault encryption with scope-bound AAD
- TOTP authentication, single-use replay protection, and owner-gated key reveal
- GitHub-mirrored scopes (`Personal / Org → Repo → Environment`), device policy presets, and allowed-service filters
- Risky-request approvals and device revocation
- Decoy leak-trap tokens and per-device call/spend caps
- 2-of-3 Ed25519 TUF-signed CLI and daemon updates
- Passphrase-encrypted `.nps` backups, offline recovery (`nooops recover`), and full account erasure

## Third-Party Attributions

NoOops bundles or depends on the following open-source assets and libraries:

- **EFF Short Wordlist (`ui/src/data/backupPassphrase.ts`):** Created by the Electronic Frontier Foundation ([eff.org/dice](https://www.eff.org/dice)) and licensed under the [Creative Commons Attribution 3.0 Unported License (CC-BY-3.0)](https://creativecommons.org/licenses/by/3.0/). Used client-side to generate random 12-word `.nps` backup passphrases.
- **Self-Hosted Fonts (`@fontsource/*`):**
  - **Alata** (`@fontsource/alata`) - licensed under the [SIL Open Font License 1.1 (OFL-1.1)](https://openfontlicense.org/).
  - **Instrument Sans** (`@fontsource/instrument-sans`) - licensed under the [SIL Open Font License 1.1 (OFL-1.1)](https://openfontlicense.org/).
  - **Spline Sans Mono** (`@fontsource/spline-sans-mono`) - licensed under the [SIL Open Font License 1.1 (OFL-1.1)](https://openfontlicense.org/).
- **UI Icons:** Tabler Icons (`@tabler/icons-react`, MIT License), Phosphor Icons (MIT License), and Lucide Icons (ISC License).
- **Service Brand Marks (`ui/public/service-logos/`, `ui/src/data/serviceBrands.json`):** Bundled from Simple Icons (CC0), Iconify Logos (CC0), theSVG (MIT License; see [`docs/THESVG_LICENSE.txt`](docs/THESVG_LICENSE.txt)), and vendor site icons as documented in [`docs/SERVICE_BRANDS.md`](docs/SERVICE_BRANDS.md) and [`docs/service-icon-sources.csv`](docs/service-icon-sources.csv). Third-party service names and marks remain the trademarks of their respective owners and identify supported upstream APIs without implying endorsement.
- **Runtime npm Dependencies:** Full package inventory, versions, hashes, and SPDX license identifiers are generated deterministically by `node scripts/generate-sbom.mjs` (published as `sbom.cdx.json` with each release).

## Trademark & Brand Notice

The code licenses (MIT and GNU AGPL-3.0) grant rights to the source code only. They do **not** grant any license or right to use:

- The **NoOops** name or wordmark
- The **Oops** raccoon mascot artwork or icon assets
- The `nooops.dev` or `app.nooops.dev` domains and branding

If you distribute a modified version or deploy your own fork of NoOops, you must use a distinct name, logo, and domain that do not imply endorsement by or affiliation with NoOops.

## Questions

For licensing inquiries, contact **dev@nooops.dev**.
