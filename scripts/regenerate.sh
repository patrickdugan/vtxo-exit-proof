#!/usr/bin/env bash
# Rebuilds everything derived from bark's test vectors: the exported chains, the Cairo tests of
# the prover, and the argument files for `scarb execute` and `scarb prove`.
set -euo pipefail
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

cd "$root/exporter"
cargo build --quiet --features bark-vectors
target="${CARGO_TARGET_DIR:-target}"
"$target/debug/export-bark-vectors" > "$root/vectors/bark.json"
"$target/debug/export-adversarial-vectors" > "$root/vectors/adversarial.json"

cd "$root/tools"
python3 gen_prover_tests.py "$root/vectors/bark.json" "$root/vectors/adversarial.json" \
	"$root/prover/src/tests.cairo" "$root/vectors/args"
