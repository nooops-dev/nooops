#!/usr/bin/env bash
# Build in a clean directory. The stable CLI and the input checkouts stay read-only.
set -euo pipefail
export LC_ALL=C CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOWORK=off
version=${1:?expected preview version}
openface=${2:?expected OpenFace checkout}
output=${3:?expected output directory}
upstream=7fb456a86a0c8eb98fb5d483381ee30f9a69f59a
base=$(node -p 'require("./cli/package.json").version')
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-preview\.[1-9][0-9]{0,8}$ && ${version%-preview.*} == "$base" ]]
[[ $(git -C "$openface" rev-parse HEAD) == "$upstream" ]]
[[ $(go env GOVERSION) == go1.27.5 && $(node -v) == v22.24.0 ]]
source_commit=$(git rev-parse HEAD)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
stage="$work/nooops-witness"
mkdir -p "$stage"/{src/nooops,src/openface,licenses} "$output"
git archive "$source_commit" cli/src shared/src cli/package.json shared/package.json \
  worker/package.json ui/package.json package.json package-lock.json LICENSE cli/LICENSE |
  tar -xf - -C "$stage/src/nooops"
git -C "$openface" archive "$upstream" cmd pkg LICENSE go.mod go.sum |
  tar -xf - -C "$stage/src/openface"
cp integrations/openface/{Dockerfile,.dockerignore,sign,witness.mjs,README.md} "$stage/"
cp -r "$stage/src/nooops" "$work/build"
(
  cd "$work/build"
  npm ci --ignore-scripts --no-audit --no-fund --workspace @nooops/cli
  cd cli
  ../node_modules/.bin/esbuild src/index.ts --bundle --platform=node --format=esm --outfile="$stage/cli.mjs"
)
cmp "$stage/cli.mjs" ui/public/cli.mjs
(
  cd "$stage/src/openface"
  go build -mod=readonly -trimpath -buildvcs=false -o "$stage/openface" ./cmd/openface
  go list -mod=readonly -deps -f '{{if .Module}}{{.Module.Path}} {{.Module.Dir}}{{end}}' ./cmd/openface |
    sort -u > "$work/modules"
)
cp "$(go env GOROOT)/LICENSE" "$stage/licenses/Go-LICENSE"
while read -r module folder; do
  if [[ "$module" == github.com/openface-ai/openface ]]; then continue; fi
  [[ "$module" != /* && "$module" != *..* && -d "$folder" ]]
  mkdir -p "$stage/licenses/$module"
  find "$folder" -maxdepth 1 -type f -iregex '.*/\(licen[cs]e\|copying\|notice\|authors\|patents\|copyright\).*' \
    -exec cp -t "$stage/licenses/$module" -- {} +
  test -n "$(find "$stage/licenses/$module" -type f -print -quit)" || { echo "Missing license for $module" >&2; exit 1; }
done < "$work/modules"
chmod 755 "$stage"/{openface,cli.mjs,sign,witness.mjs}
(
  cd "$stage"
  echo "NoOops witness $version for Linux amd64"
  echo "NoOops source $source_commit"
  echo "OpenFace source $upstream"
  echo "Node.js $(node -v) / npm $(npm -v)"
  echo "esbuild $("$work/build/node_modules/.bin/esbuild" --version)"
  go version
  sha256sum cli.mjs openface
  go version -m openface
) > "$stage/BUILD.txt"
test -z "$(find "$stage" \( -type l -o -name '.env*' -o -name '*.key' -o -name '*.pem' \) -print -quit)"
archive="$output/nooops-witness-$version-linux-amd64.tar.gz"
test ! -e "$archive"
tar -C "$work" --sort=name --format=gnu --owner=0 --group=0 --numeric-owner \
  --mode='u+rwX,go+rX,go-w,a-s' --mtime="@$(git show -s --format=%ct "$source_commit")" \
  -cf - nooops-witness | gzip -n -9 > "$archive"
sha256sum "$archive"
