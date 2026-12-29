# Repository hygiene & verification scripts

Run from the repository root. CI runs the hygiene checks in `.github/workflows/ci.yml` (`hygiene` job) and reproducibility/SBOM verification (`test` job) on every push and pull request.

| Script | What it does |
| --- | --- |
| `node scripts/scan-keys.mjs [--tracked\|--staged\|--history]` | Scans for strings shaped like real provider keys, JWTs, Cloudflare API tokens, or PEM private keys. Prints file and line locations only. Strict placeholder fixtures are ignored; other false positives go in `.key-scan-allow` (path prefixes). |
| `scripts/check-build-paths.sh` | Fails if the published CLI or daemon bundles embed a local user directory path. |
| `scripts/check-emdash.sh` | Fails if any tracked text file contains a Unicode em-dash (`U+2014`). |
| `node scripts/check-metadata.mjs [dir...]` | Fails if assets in `ui/public` or `docs` carry author, owner, GPS location, or user-path metadata. Requires `exiftool`. |
| `scripts/check-authors.sh [range]` | Verifies commit author and committer emails against `.github/allowed-authors.txt`. Warn-only locally unless `AUTHOR_ALLOWLIST_ENFORCE=1` (enforced in CI and pre-commit). |
| `scripts/check-reproducible.sh` | Verifies byte-for-byte deterministic builds for `cli.mjs`, `sbom.cdx.json`, and `.deb` packages, checks `ui/public/SHA256SUMS`, and enforces source parity against `ui/public/targets.json` whenever `cli/package.json` version matches the signed release version. |
| `node scripts/generate-sbom.mjs [--out <path>]` | Generates a deterministic CycloneDX 1.5 SBOM covering workspace packages, `nooopsd`, and runtime dependencies with SPDX licenses. |
| `scripts/check-identity.sh [--staged]` | Local only. Searches for personal identifiers listed in the untracked `.identity-patterns` file (one extended regex per line). Skipped when the file is absent. |
| `scripts/strip-metadata.sh <file>...` | Strips embedded metadata before an asset is committed (`exiftool`, or `ffmpeg` for audio and video). |

## Commit Author Allowlist (`.github/allowed-authors.txt`)

`.github/allowed-authors.txt` restricts commit author and committer email addresses in this repository to project addresses (`dev@nooops.dev` and GitHub's automated `noreply` bot addresses). This serves two purposes:

1. **Privacy hygiene:** Prevents maintainers or automation from accidentally committing with a personal or workstation email address.
2. **Contribution policy alignment:** As documented in [`CONTRIBUTING.md`](../CONTRIBUTING.md), external pull requests are not currently accepted while our Contributor License Agreement (CLA) and governance process are being finalized (issues, feature requests, and coordinated security reports remain open).

## Local Pre-Commit Hook

Enable the repository pre-commit hook once per clone:

```bash
git config core.hooksPath scripts/hooks
```

It enforces `.github/allowed-authors.txt`, the staged secret scan, the local identity check, the build-path check, and the em-dash check before every commit.

## Signed CLI release PRs

Dispatching the release workflow **publishes a GitHub Release**. Never use it for a test.
The default `prepare_pr` input replaces `open_pr`. It stages a new signed branch.
Update any saved dispatch commands to use the new input.

After signing, run the command in the workflow summary from the trusted maintainer checkout
on the devbox. Replace VERSION and RUN_ID with the release version and workflow run number
from the URL (the digits after `/runs/`).

```sh
node scripts/release-pr.mjs --check VERSION RUN_ID
node scripts/release-pr.mjs --open VERSION RUN_ID
```

The optional check only reads release and PR state. Open can start during signing and
waits up to an hour. Retry with the same ID after a timeout. An existing open PR is reused.
If staging failed after publication, inspect the branch and release before retrying.
Keep the App key on the devbox. The helper uses the sibling `../bot/bot.mjs` to open
the PR as the GitHub App so CI can start automatically. A PR opened with the workflow
token requires separate approval for CI. Review the diff and wait for both test and
hygiene to pass before manually merging. Signing approval stays in place.

Run `node --test scripts/release-pr.test.mjs` for offline tests with a simulated API.
