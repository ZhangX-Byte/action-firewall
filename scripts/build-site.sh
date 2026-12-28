#!/bin/sh
# Build one static site for both hosts. Requires Go 1.25+, Node 22 and npm ci in web/.
set -eu
cd "$(dirname "$0")/.."
out=${1:-.local/site}
mkdir -p "$(dirname "$out")"
mkdir "$out"
out=$(cd "$out" && pwd)
cp -R docs/. "$out/"
# Re-evaluate the landing page examples and check the exact SQL bundle shown.
AF_SITE_PREVIEW_DIR="$out" go test -count=1 -run '^TestSitePreviews$' ./cmd/action-firewall
test -s "$out/previews.js"
# A new page can refer to controls that older cached scripts don't recognize.
node - "$out" <<'JS'
const { readFileSync, writeFileSync } = require('node:fs');
const { createHash } = require('node:crypto');
const dir = process.argv[2];
const page = dir + '/index.html';
const html = readFileSync(page, 'utf8');
writeFileSync(page, html.replace(/(src|href)="\.\/([\w-]+\.(?:css|js))"/g, (_, attr, file) => {
  const hash = createHash('sha256').update(readFileSync(dir + '/' + file)).digest('hex').slice(0, 16);
  return attr + '="./' + file + '?v=' + hash + '"';
}));
JS
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
GOOS=js GOARCH=wasm CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$build/engine.wasm" ./cmd/action-firewall
gzip -9n "$build/engine.wasm"
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" web/live/worker.js "$build/"
license=$(go env GOROOT)/LICENSE
if [ ! -f "$license" ]; then license=$(go env GOROOT)/../LICENSE; fi
cp "$license" "$build/GO-LICENSE.txt"
# Content-address the worker, loader and engine as one unit across releases.
if command -v sha256sum >/dev/null 2>&1; then
  digest=$(cat "$build/worker.js" "$build/wasm_exec.js" "$build/engine.wasm.gz" | sha256sum | cut -c1-16)
else
  digest=$(cat "$build/worker.js" "$build/wasm_exec.js" "$build/engine.wasm.gz" | shasum -a 256 | cut -c1-16)
fi
export VITE_LIVE_PATH="runtime-$digest"
(cd web && npm run build -- --mode live --base ./ --outDir "$out/demo")
# Only the public browser demo has a canonical URL. Keep self-hosted consoles independent.
sed '/<\/head>/i\
    <link rel="canonical" href="https://insight-into.life/demo/">
' "$out/demo/index.html" > "$out/demo/index.new"
mv "$out/demo/index.new" "$out/demo/index.html"
mkdir "$out/demo/$VITE_LIVE_PATH"
cp "$build/"* "$out/demo/$VITE_LIVE_PATH/"
test -s "$out/demo/index.html"
test -s "$out/demo/$VITE_LIVE_PATH/engine.wasm.gz"
