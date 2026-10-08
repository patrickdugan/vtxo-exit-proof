#!/usr/bin/env bash
# Proves the exit chain of one exported vector, verifies the proof, and checks that its public
# claim is the expected statement.
#
# usage: scripts/prove.sh <name>        (a name from vectors/bark.json, for example "board")
#
# Needs Linux or macOS: `scarb prove` is not available on Windows. Proving needs about 16 GB of
# memory for the shortest chain and more for longer ones.
set -euo pipefail
name="$1"
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root/prover"

target="${SCARB_TARGET_DIR:-target}"
rm -rf "$target/execute"
# Executing and proving in one step matters: a separate `scarb execute` uses a layout that the
# verifier rejects.
scarb prove --execute --arguments-file "$root/vectors/args/$name.json"
scarb verify --execution-id 1

proof="$(ls "$target"/execute/*/execution1/proof/proof.json)"
python3 "$root/tools/read_proof.py" "$proof" --chain "$root/vectors/bark.json" --name "$name"
echo "proof: $proof"
