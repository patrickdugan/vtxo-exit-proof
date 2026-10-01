#!/usr/bin/env python3
"""Changes a verified proof in one place at a time and checks that verification then fails.

    tamper_proof.py proof.json

Run it from the prover directory (it calls `scarb verify --proof-file`). It edits a copy; the
original file is not modified. Exits non-zero if any tampered proof is accepted.
"""
import copy
import json
import os
import random
import subprocess
import sys
import tempfile

original = json.load(open(sys.argv[1]))
workdir = tempfile.mkdtemp()
candidate = os.path.join(workdir, "proof.json")


def verifies(proof):
    json.dump(proof, open(candidate, "w"))
    run = subprocess.run(["scarb", "verify", "--proof-file", candidate], capture_output=True, text=True)
    lines = [line.strip() for line in (run.stdout + run.stderr).splitlines() if line.strip()]
    return run.returncode == 0, lines[-1] if lines else ""


ok, message = verifies(original)
print(f"untouched: {'verified' if ok else 'REJECTED'} ({message})")
if not ok:
    sys.exit("the original proof does not verify")

memory = lambda proof: proof["claim"]["public_data"]["public_memory"]
# Bootloader output: [tasks, size, program hash, statement...]. The statement is the anchor
# (txid low, txid high, vout, amount, script), the VTXO in the same form, and the count.
edits = [
    ("statement: anchor amount", lambda p: memory(p)["output"][6][1].__setitem__(0, memory(p)["output"][6][1][0] + 1)),
    ("statement: last value (transaction count)", lambda p: memory(p)["output"][-1][1].__setitem__(0, memory(p)["output"][-1][1][0] + 1)),
    ("statement: anchor txid", lambda p: memory(p)["output"][3][1].__setitem__(0, memory(p)["output"][3][1][0] ^ 1)),
    ("program hash", lambda p: memory(p)["output"][2][1].__setitem__(0, memory(p)["output"][2][1][0] ^ 1)),
    ("bootloader instruction", lambda p: memory(p)["program"][100][1].__setitem__(0, memory(p)["program"][100][1][0] ^ 1)),
]


def number_paths(node, path=()):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from number_paths(value, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from number_paths(value, path + (index,))
    elif isinstance(node, int) and not isinstance(node, bool):
        yield path


def flip_at(path):
    def apply(proof):
        node = proof["stark_proof"]
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] ^= 1
    return apply


random.seed(1)
for path in random.sample(list(number_paths(original["stark_proof"])), 10):
    edits.append(("stark_proof" + "".join(f"[{key!r}]" for key in path), flip_at(path)))

accepted = 0
for label, edit in edits:
    proof = copy.deepcopy(original)
    edit(proof)
    ok, message = verifies(proof)
    accepted += ok
    print(f"{label[:70]}: {'ACCEPTED' if ok else 'rejected'} ({message[:80]})")

print(f"rejected {len(edits) - accepted} of {len(edits)}")
sys.exit(1 if accepted else 0)
