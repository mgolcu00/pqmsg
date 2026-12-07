#!/usr/bin/env sh
# Builds the WebAssembly engine, the TypeScript SDK and the web demo.
#   needs: rustup target add wasm32-unknown-unknown
#          cargo install wasm-bindgen-cli --version 0.2.130
#          node + npm
set -eu
cd "$(dirname "$0")/.."

cargo build --profile web --target wasm32-unknown-unknown -p pqmsg-wasm
wasm-bindgen --target web --out-dir sdk/web/pkg --out-name pqmsg_wasm \
  target/wasm32-unknown-unknown/web/pqmsg_wasm.wasm
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -O3 --enable-bulk-memory --enable-nontrapping-float-to-int \
    sdk/web/pkg/pqmsg_wasm_bg.wasm -o sdk/web/pkg/pqmsg_wasm_bg.wasm
fi

(cd sdk/web && { [ -d node_modules ] || npm install --silent; } && npx tsc -p .)

rm -rf web/sdk
mkdir -p web/sdk/dist web/sdk/pkg
cp sdk/web/dist/*.js web/sdk/dist/
cp sdk/web/pkg/pqmsg_wasm.js sdk/web/pkg/pqmsg_wasm_bg.wasm web/sdk/pkg/
echo "web demo ready in ./web  (serve it with: pqmsgd --web ./web)"
