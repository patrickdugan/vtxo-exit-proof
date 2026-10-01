#!/usr/bin/env python3
"""Reads the public claim of a proof produced by `scarb prove` for the exit-chain program.

`scarb verify` only says that the proof is valid for the claim stored inside it. This tool
prints that claim, and optionally checks it against what the verifier expects:

    read_proof.py proof.json [--chain chain.json] [--program-hash 0x...] [--bootloader sha256]

A proof is only meaningful if all three match: the bootloader is the known one, the program hash
is that of the exit-chain program, and the statement names the anchor and VTXO you care about.
"""
import argparse
import hashlib
import json
import sys


def felt(limbs):
    """A field element from its eight 32-bit limbs, least significant first."""
    return sum(limb << (32 * i) for i, limb in enumerate(limbs))


class Reader:
    def __init__(self, felts):
        self.felts, self.pos = felts, 0

    def next(self):
        value = self.felts[self.pos]
        self.pos += 1
        return value

    def u256(self):
        low, high = self.next(), self.next()
        return (high << 128) | low

    def byte_array(self):
        words = self.next()
        data = b"".join(self.next().to_bytes(31, "big") for _ in range(words))
        pending = self.next()
        pending_len = self.next()
        return data + pending.to_bytes(pending_len, "big")

    def output(self):
        txid = self.u256().to_bytes(32, "big")
        return {
            # Display order is the reverse of the byte order used inside transactions.
            "txid": txid[::-1].hex(),
            "vout": self.next(),
            "amount_sat": self.next(),
            "script_pubkey": self.byte_array().hex(),
        }


def read_claim(path):
    proof = json.load(open(path))
    memory = proof["claim"]["public_data"]["public_memory"]
    bootloader = hashlib.sha256(
        json.dumps(memory["program"], separators=(",", ":")).encode()
    ).hexdigest()
    output = [felt(limbs) for _, limbs in memory["output"]]
    # Bootloader output: number of tasks, then per task its output size (counting the size
    # itself and the program hash), the program hash, and the program's own output.
    tasks, size, program_hash = output[0], output[1], output[2]
    if tasks != 1 or size != len(output) - 1:
        raise ValueError(f"unexpected bootloader output header: {tasks} tasks, size {size}")
    reader = Reader(output[3:])
    statement = {
        "anchor": reader.output(),
        "vtxo": reader.output(),
        "transaction_count": reader.next(),
    }
    if reader.pos != len(reader.felts):
        raise ValueError("trailing values after the statement")
    return {"bootloader_sha256": bootloader, "program_hash": hex(program_hash), "statement": statement}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("proof")
    parser.add_argument("--chain", help="exit chain JSON from the exporter; its anchor and vtxo must match")
    parser.add_argument("--name", help="pick this entry when the chain file holds a list")
    parser.add_argument("--program-hash", help="expected program hash")
    parser.add_argument("--bootloader", help="expected sha256 of the bootloader program")
    args = parser.parse_args()

    claim = read_claim(args.proof)
    print(json.dumps(claim, indent=2))

    failures = []
    if args.program_hash and int(args.program_hash, 16) != int(claim["program_hash"], 16):
        failures.append("program hash differs from the expected one")
    if args.bootloader and args.bootloader.lower() != claim["bootloader_sha256"]:
        failures.append("bootloader differs from the expected one")
    if args.chain:
        chain = json.load(open(args.chain))
        if isinstance(chain, list):
            chain = next(c for c in chain if c["name"] == args.name)
        expected = {
            "anchor": chain["anchor"],
            "vtxo": chain["vtxo"],
            "transaction_count": len(chain["transactions"]),
        }
        if expected != claim["statement"]:
            failures.append("statement differs from the expected chain")
    for failure in failures:
        print("MISMATCH:", failure, file=sys.stderr)
    if failures:
        sys.exit(1)
    if args.program_hash or args.bootloader or args.chain:
        print("claim matches what was expected", file=sys.stderr)


if __name__ == "__main__":
    main()
