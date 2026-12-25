#!/usr/bin/env bash
# Fetch the pinned SigmaHQ rules, the Sigma specification and the two EVTX attack corpora into .cache/.
# The corpus directories keep their owner_repo names: result files name samples by these paths.
set -euo pipefail
cd "$(dirname "$0")/.."
C=.cache
mkdir -p "$C/corpora"
pin() { awk -v k="$1" '$1 == k {print $2, $3}' data/sources.lock; }
fetch() {
  read -r url rev < <(pin "$1")
  if [ ! -d "$2/.git" ]; then git init -q "$2" && git -C "$2" remote add origin "$url"; fi
  git -C "$2" fetch -q --depth 1 origin "$rev" && git -C "$2" checkout -q --detach FETCH_HEAD
  test "$(git -C "$2" rev-parse HEAD)" = "$rev" && echo "$1 @ $rev"
}
fetch sigma "$C/sigma"
fetch sigma-specification "$C/sigma-specification"
fetch evtx-attack-samples "$C/corpora/sbousseaden_EVTX-ATTACK-SAMPLES"
fetch hayabusa-sample-evtx "$C/corpora/Yamato-Security_hayabusa-sample-evtx"
