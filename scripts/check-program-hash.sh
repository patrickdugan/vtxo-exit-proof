#!/usr/bin/env bash
# Builds the prover and checks that its program hash is the one in prover/PROGRAM_HASH, the value
# the published proofs carry and the README states. After changing the prover or its
# dependencies, re-prove the reference chains and update both.
set -euo pipefail
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

cd "$root/prover"
scarb build
target="${SCARB_TARGET_DIR:-$root/prover/target}"
actual="$(cargo run --quiet --release --manifest-path "$root/tools/program-hash/Cargo.toml" -- \
	"$target/dev/main.executable.json" blake)"
expected="$(tr -d '[:space:]' < "$root/prover/PROGRAM_HASH")"
echo "program hash: $actual"
if [ "$actual" != "$expected" ]; then
	echo "expected:     $expected" >&2
	exit 1
fi
