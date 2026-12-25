#!/usr/bin/env bash
# Build every engine at the commit pinned in data/sources.lock and write .cache/engines.json.
# Needs: git, cargo/rustc 1.97 (or later), python3 (3.11+), a C compiler. About 10 minutes on 2 cores.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
C=$ROOT/.cache
E=$C/engines
B=$C/build
mkdir -p "$E" "$B"

pin() { awk -v k="$1" '$1 == k {print $2, $3}' data/sources.lock; }
fetch() {                          # fetch NAME DIR: shallow checkout of the pinned commit
  read -r url rev < <(pin "$1")
  if [ ! -d "$2/.git" ]; then git init -q "$2" && git -C "$2" remote add origin "$url"; fi
  git -C "$2" fetch -q --depth 1 origin "$rev" && git -C "$2" checkout -q --detach FETCH_HEAD
  test "$(git -C "$2" rev-parse HEAD)" = "$rev"
}

fetch chainsaw "$E/chainsaw"
fetch hayabusa "$E/hayabusa"
fetch hayabusa-rules "$E/hayabusa-rules"
fetch sigma-to-hayabusa-converter "$E/converter"
fetch zircolite "$E/zircolite"

echo "== chainsaw"
CARGO_TARGET_DIR=$B/chainsaw cargo build -q --release --locked --manifest-path "$E/chainsaw/Cargo.toml"

echo "== hayabusa"
# Hayabusa asks for rustc 1.99 only because one git dependency (ys-e01-parser) calls Option::map_or_default.
# The same expression is written with map_or(Default::default(), ...) in a patched copy; nothing else changes.
cargo fetch -q --locked --manifest-path "$E/hayabusa/Cargo.toml"
src=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/git/checkouts/ys-e01-parser-*/59fc3fb | head -1)
rm -rf "$C/patches/ys-e01-parser" && mkdir -p "$C/patches" && cp -r "$src" "$C/patches/ys-e01-parser"
sed -i 's/\.map_or_default(/.map_or(Default::default(), /g' \
  "$C/patches/ys-e01-parser/src/image.rs" "$C/patches/ys-e01-parser/src/writer.rs"
CARGO_TARGET_DIR=$B/hayabusa cargo build -q --release --offline --ignore-rust-version \
  --manifest-path "$E/hayabusa/Cargo.toml" \
  --config "patch.'https://github.com/Yamato-Security/ys-e01-parser'.ys-e01-parser.path='$C/patches/ys-e01-parser'"

echo "== sigma-rust runner"
CARGO_TARGET_DIR=$B/sigma-rust-runner cargo build -q --release --manifest-path engines/sigma-rust-runner/Cargo.toml

echo "== python engines (Zircolite, pySigma, rsigma-cli)"
python3 -m venv "$C/venv"
"$C/venv/bin/python" -m pip install -q --upgrade pip
"$C/venv/bin/python" -m pip install -q -r data/requirements-engines.txt
"$C/venv/bin/python" -m pip install -q -e .

echo "== SigmaHQ rules converted for Hayabusa"
rm -rf "$C/hayabusa-converted"
(cd "$E/converter" && "$C/venv/bin/python" sigma-to-hayabusa-converter.py -r "$C/sigma" -o "$C/hayabusa-converted") \
  > "$C/converter.log" 2>&1

cat > "$C/engines.json" <<JSON
{"chainsaw": "$B/chainsaw/release/chainsaw",
 "chainsaw_mapping": "$E/chainsaw/mappings/sigma-event-logs-all.yml",
 "hayabusa": "$B/hayabusa/release/hayabusa",
 "hayabusa_home": "$E/hayabusa",
 "hayabusa_rules_config": "$E/hayabusa-rules/config",
 "hayabusa_converted": "$C/hayabusa-converted",
 "zircolite": "$E/zircolite",
 "python": "$C/venv/bin/python",
 "rsigma": "$C/venv/bin/rsigma",
 "sigma_rust_runner": "$B/sigma-rust-runner/release/sigma-rust-runner"}
JSON
echo "engines ready: .cache/engines.json"
