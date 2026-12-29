#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "${ROOT_DIR}" log -1 --format=%ct 2>/dev/null || echo 1700000000)}"
export SOURCE_DATE_EPOCH
TZ=UTC
export TZ

TMP_DIR="$(mktemp -d)"
DIST_DIR="${ROOT_DIR}/packaging/dist"
DIST_EXISTED=0
DEB_VERSION="$(node -e 'process.stdout.write(JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")).version)' "${ROOT_DIR}/cli/package.json")"
DEB_FILE="${DIST_DIR}/nooops_${DEB_VERSION}_all.deb"
DEB_EXISTED=0

if [[ -d "${DIST_DIR}" ]]; then
  DIST_EXISTED=1
  if [[ -f "${DEB_FILE}" ]]; then
    DEB_EXISTED=1
    cp -p "${DEB_FILE}" "${TMP_DIR}/orig.deb"
  fi
fi

cleanup() {
  if [[ "${DEB_EXISTED}" -eq 1 && -f "${TMP_DIR}/orig.deb" ]]; then
    mkdir -p "${DIST_DIR}"
    cp -p "${TMP_DIR}/orig.deb" "${DEB_FILE}"
  elif [[ -f "${DEB_FILE}" ]]; then
    rm -f "${DEB_FILE}"
  fi
  if [[ "${DIST_EXISTED}" -eq 0 && -d "${DIST_DIR}" ]]; then
    rmdir "${DIST_DIR}" 2>/dev/null || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT INT TERM

ESBUILD="${ROOT_DIR}/node_modules/.bin/esbuild"
if [[ ! -x "${ESBUILD}" ]]; then
  ESBUILD="$(command -v esbuild || true)"
fi
if [[ -z "${ESBUILD}" || ! -x "${ESBUILD}" ]]; then
  echo "Error: esbuild binary not found. Run npm install first." >&2
  exit 1
fi

FAILED=0
echo "Checking reproducible builds and signed release parity (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})..."

# 1. CLI bundle reproducibility (never touch ui/public/cli.mjs or ui/public/nooopsd.mjs).
(cd "${ROOT_DIR}/cli" && "${ESBUILD}" src/index.ts --bundle --platform=node --format=esm --log-level=warning --outfile="${TMP_DIR}/cli-1.mjs")
(cd "${ROOT_DIR}/cli" && "${ESBUILD}" src/index.ts --bundle --platform=node --format=esm --log-level=warning --outfile="${TMP_DIR}/cli-2.mjs")
CLI_HASH_1="$(sha256sum "${TMP_DIR}/cli-1.mjs" | awk '{print $1}')"
CLI_HASH_2="$(sha256sum "${TMP_DIR}/cli-2.mjs" | awk '{print $1}')"
if ! cmp -s "${TMP_DIR}/cli-1.mjs" "${TMP_DIR}/cli-2.mjs"; then
  echo "FAIL: cli.mjs build is not byte-for-byte reproducible (${CLI_HASH_1} != ${CLI_HASH_2})" >&2
  FAILED=1
else
  echo "OK: cli.mjs reproducible (${CLI_HASH_1})"
fi

# 2. Verify published artifacts in ui/public/ match SHA256SUMS.
if [[ ! -f "${ROOT_DIR}/ui/public/SHA256SUMS" ]]; then
  echo "FAIL: ui/public/SHA256SUMS is missing" >&2
  FAILED=1
elif ! (cd "${ROOT_DIR}/ui/public" && sha256sum -c SHA256SUMS >/dev/null); then
  echo "FAIL: ui/public/ artifacts drifted from ui/public/SHA256SUMS" >&2
  (cd "${ROOT_DIR}/ui/public" && sha256sum -c SHA256SUMS >&2 || true)
  FAILED=1
else
  echo "OK: ui/public/SHA256SUMS verified"
fi

# 3. Verify source parity whenever cli/package.json version equals targets.json signed cli.mjs version.
TARGETS_CLI_VERSION="$(node -e '
  const fs = require("node:fs");
  const t = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  process.stdout.write(String(t?.signed?.targets?.["cli.mjs"]?.version ?? ""));
' "${ROOT_DIR}/ui/public/targets.json")"

if [[ -z "${TARGETS_CLI_VERSION}" ]]; then
  echo "FAIL: Could not read signed.targets[\"cli.mjs\"].version from ui/public/targets.json" >&2
  FAILED=1
elif [[ "${DEB_VERSION}" == "${TARGETS_CLI_VERSION}" ]]; then
  if ! cmp -s "${TMP_DIR}/cli-1.mjs" "${ROOT_DIR}/ui/public/cli.mjs"; then
    echo "FAIL: Freshly built cli.mjs differs from signed ui/public/cli.mjs while cli/package.json version == targets.json version (${DEB_VERSION}). Bump cli/package.json version for the next signed release." >&2
    FAILED=1
  else
    echo "OK: cli.mjs matches signed ui/public/cli.mjs (v${DEB_VERSION})"
  fi
  if ! cmp -s "${ROOT_DIR}/daemon/nooopsd.mjs" "${ROOT_DIR}/ui/public/nooopsd.mjs"; then
    echo "FAIL: daemon/nooopsd.mjs differs from signed ui/public/nooopsd.mjs while cli/package.json version == targets.json version (${DEB_VERSION}). Bump version for the next signed release." >&2
    FAILED=1
  else
    echo "OK: daemon/nooopsd.mjs matches signed ui/public/nooopsd.mjs (v${DEB_VERSION})"
  fi
else
  echo "OK: cli/package.json (${DEB_VERSION}) is ahead of signed ui/public/targets.json (${TARGETS_CLI_VERSION}) pending release signing"
fi

# 4. SBOM reproducibility.
node "${ROOT_DIR}/scripts/generate-sbom.mjs" --out "${TMP_DIR}/sbom-1.cdx.json"
node "${ROOT_DIR}/scripts/generate-sbom.mjs" --out "${TMP_DIR}/sbom-2.cdx.json"
SBOM_HASH_1="$(sha256sum "${TMP_DIR}/sbom-1.cdx.json" | awk '{print $1}')"
SBOM_HASH_2="$(sha256sum "${TMP_DIR}/sbom-2.cdx.json" | awk '{print $1}')"
if ! cmp -s "${TMP_DIR}/sbom-1.cdx.json" "${TMP_DIR}/sbom-2.cdx.json"; then
  echo "FAIL: SBOM generation is not reproducible (${SBOM_HASH_1} != ${SBOM_HASH_2})" >&2
  FAILED=1
else
  echo "OK: sbom.cdx.json reproducible (${SBOM_HASH_1})"
fi

# 5. Debian package reproducibility (when dpkg-deb is available).
if command -v dpkg-deb >/dev/null 2>&1; then
  bash "${ROOT_DIR}/packaging/build-deb.sh" >/dev/null
  cp "${DEB_FILE}" "${TMP_DIR}/pkg-1.deb"
  sleep 1
  bash "${ROOT_DIR}/packaging/build-deb.sh" >/dev/null
  cp "${DEB_FILE}" "${TMP_DIR}/pkg-2.deb"
  DEB_HASH_1="$(sha256sum "${TMP_DIR}/pkg-1.deb" | awk '{print $1}')"
  DEB_HASH_2="$(sha256sum "${TMP_DIR}/pkg-2.deb" | awk '{print $1}')"
  if ! cmp -s "${TMP_DIR}/pkg-1.deb" "${TMP_DIR}/pkg-2.deb"; then
    echo "FAIL: .deb build is not reproducible (${DEB_HASH_1} != ${DEB_HASH_2})" >&2
    FAILED=1
  else
    echo "OK: nooops_${DEB_VERSION}_all.deb reproducible (${DEB_HASH_1})"
  fi
else
  echo "SKIP: dpkg-deb not installed; skipping .deb reproducibility check."
fi

if [[ "${FAILED}" -ne 0 ]]; then
  exit 1
fi
