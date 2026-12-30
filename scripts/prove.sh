#!/usr/bin/env bash
# Proves the exit chain of one exported vector, verifies the proof, and checks that its public
# claim is the expected statement.
#
# usage: scripts/prove.sh <name>        (a name from vectors/bark.json, for example "board")
#
# Needs Linux or macOS: `scarb prove` is not available on Windows. Proving needs about 16 GB of
# memory for the shortest chain and more for longer ones.
set -euo pipefail
if [ "$#" -ne 1 ]; then
	echo "usage: scripts/prove.sh <name>" >&2
	exit 1
fi
name="$1"
case "$name" in
	""|*[^A-Za-z0-9_-]*)
		echo "invalid vector name: $name" >&2
		exit 1
		;;
esac
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
args_file="$root/vectors/args/$name.json"
if [ ! -f "$args_file" ]; then
	echo "arguments file not found: $args_file" >&2
	exit 1
fi
expected_hash="$(tr -d '[:space:]' < "$root/prover/PROGRAM_HASH")"
if [ -z "$expected_hash" ]; then
	echo "prover/PROGRAM_HASH is empty" >&2
	exit 1
fi
cd "$root/prover"

target="${SCARB_TARGET_DIR:-target}"
rm -rf "$target/execute"
# Executing and proving in one step matters: a separate `scarb execute` uses a layout that the
# verifier rejects.
scarb prove --execute --arguments-file "$args_file"
scarb verify --execution-id 1

shopt -s nullglob
proofs=("$target"/execute/*/execution1/proof/proof.json)
if [ "${#proofs[@]}" -ne 1 ] || [ ! -f "${proofs[0]}" ]; then
	echo "expected exactly one proof file under $target/execute, found ${#proofs[@]}" >&2
	exit 1
fi
proof="${proofs[0]}"
python3 "$root/tools/read_proof.py" "$proof" \
	--program-hash "$expected_hash" \
	--chain "$root/vectors/bark.json" --name "$name"
echo "proof: $proof"
