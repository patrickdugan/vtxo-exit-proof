#!/usr/bin/env python3
"""Reads the public claim of a proof produced by `scarb prove` for the exit-chain program.

`scarb verify` only says that the proof is valid for the claim stored inside it. This tool
prints that claim, and optionally checks it against what the verifier expects:

    read_proof.py proof.json [--chain chain.json] [--program-hash 0x...]
                             [--bootloader sha256 | --bootloader-program compiled.json]

A proof is only meaningful if all three match: the bootloader is the known one, the program hash
is that of the exit-chain program, and the statement names the anchor and VTXO you care about.

- The bootloader can be compared with a compiled bootloader published by StarkWare, such as
  `simple_bootloader_compiled.json` in starkware-libs/proving-utils.
- The expected program hash comes from the compiled exit-chain program:
  `tools/program-hash <main.executable.json> blake`.
"""
import argparse
import hashlib
import hmac
import json
import sys

FIELD_PRIME = 2**251 + 17 * 2**192 + 1
U32_MAX = (1 << 32) - 1
U128_MAX = (1 << 128) - 1
BYTES31_MAX = (1 << 248) - 1
MAX_MONEY = 21_000_000 * 100_000_000


def _is_strict_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def felt(limbs):
    """A canonical field element from its eight 32-bit limbs, least significant first."""
    if not isinstance(limbs, (list, tuple)) or len(limbs) != 8:
        raise ValueError("felt must have exactly 8 32-bit limbs")
    value = 0
    for i, limb in enumerate(limbs):
        if not _is_strict_int(limb) or limb < 0 or limb > U32_MAX:
            raise ValueError(f"invalid 32-bit felt limb at index {i}")
        value |= limb << (32 * i)
    if value >= FIELD_PRIME:
        raise ValueError("felt value is not canonical (< FIELD_PRIME)")
    return value


def _parse_memory_section(entries, name):
    if not isinstance(entries, list):
        raise ValueError(f"public_memory.{name} must be a list")
    felts = []
    for entry in entries:
        if not isinstance(entry, (list, tuple)) or len(entry) != 2:
            raise ValueError(f"malformed entry in public_memory.{name}")
        mem_id, limbs = entry
        if not _is_strict_int(mem_id) or mem_id < 0 or mem_id > U32_MAX:
            raise ValueError(f"invalid memory id in public_memory.{name}")
        felts.append(felt(limbs))
    return felts


def _parse_hex_felt(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("empty hex felt")
    s = text.strip()
    if s.startswith(("-", "+")):
        raise ValueError("signed hex felt not allowed")
    value = int(s, 16)
    if value < 0 or value >= FIELD_PRIME:
        raise ValueError("hex felt out of field range")
    return value


class Reader:
    def __init__(self, felts):
        self.felts, self.pos = felts, 0

    def next(self):
        if self.pos >= len(self.felts):
            raise ValueError("unexpected end of proof output")
        value = self.felts[self.pos]
        self.pos += 1
        return value

    def u32(self):
        value = self.next()
        if value < 0 or value > U32_MAX:
            raise ValueError(f"u32 value out of range: {value}")
        return value

    def amount(self):
        value = self.next()
        if value < 0 or value > MAX_MONEY:
            raise ValueError(f"amount out of Bitcoin range: {value}")
        return value

    def u256(self):
        low, high = self.next(), self.next()
        if low < 0 or low > U128_MAX or high < 0 or high > U128_MAX:
            raise ValueError("u256 limb out of 128-bit range")
        return (high << 128) | low

    def byte_array(self):
        words = self.next()
        remaining = len(self.felts) - self.pos
        if words < 0 or words > remaining - 2:
            raise ValueError(f"byte_array word count out of bounds: {words}")
        chunks = []
        for _ in range(words):
            word = self.next()
            if word < 0 or word > BYTES31_MAX:
                raise ValueError("byte_array full word exceeds 31 bytes")
            chunks.append(word.to_bytes(31, "big"))
        pending = self.next()
        pending_len = self.next()
        if pending_len < 0 or pending_len >= 31:
            raise ValueError(f"invalid byte_array pending_word_len: {pending_len}")
        if pending < 0 or pending >= (1 << (8 * pending_len)):
            raise ValueError("byte_array pending word exceeds pending_word_len")
        return b"".join(chunks) + pending.to_bytes(pending_len, "big")

    def output(self):
        txid = self.u256().to_bytes(32, "big")
        return {
            # Display order is the reverse of the byte order used inside transactions.
            "txid": txid[::-1].hex(),
            "vout": self.u32(),
            "amount_sat": self.amount(),
            "script_pubkey": self.byte_array().hex(),
        }


def _load_public_memory(path):
    with open(path, encoding="utf-8") as f:
        proof = json.load(f)
    try:
        memory = proof["claim"]["public_data"]["public_memory"]
    except (KeyError, TypeError) as exc:
        raise ValueError("malformed proof structure: missing public_memory") from exc
    if not isinstance(memory, dict):
        raise ValueError("malformed proof structure: public_memory must be an object")
    return memory


def proof_program(path):
    """The bootloader's bytecode from a proof's public memory, as field elements in order."""
    memory = _load_public_memory(path)
    if "program" not in memory:
        raise ValueError("malformed proof structure: missing public_memory.program")
    program = _parse_memory_section(memory["program"], "program")
    if not program:
        raise ValueError("public_memory.program is empty")
    return program


def compiled_program(path):
    """The bytecode of a compiled Cairo 0 program, as field elements."""
    with open(path, encoding="utf-8") as f:
        compiled = json.load(f)
    if not isinstance(compiled, dict) or not isinstance(compiled.get("data"), list):
        raise ValueError("malformed compiled bootloader JSON")
    return [int(value, 16) % FIELD_PRIME for value in compiled["data"]]


def read_claim(path):
    memory = _load_public_memory(path)
    if "program" not in memory or "output" not in memory:
        raise ValueError("malformed proof structure: missing program or output")
    program = _parse_memory_section(memory["program"], "program")
    if not program:
        raise ValueError("public_memory.program is empty")
    bootloader = hashlib.sha256(
        json.dumps(memory["program"], separators=(",", ":")).encode()
    ).hexdigest()
    output = _parse_memory_section(memory["output"], "output")
    # Bootloader output: number of tasks, then per task its output size (counting the size
    # itself and the program hash), the program hash, and the program's own output.
    if len(output) < 3:
        raise ValueError(f"bootloader output too short: {len(output)} felts")
    tasks, size, program_hash = output[0], output[1], output[2]
    if tasks != 1 or size != len(output) - 1:
        raise ValueError(f"unexpected bootloader output header: {tasks} tasks, size {size}")
    reader = Reader(output[3:])
    anchor = reader.output()
    vtxo = reader.output()
    transaction_count = reader.u32()
    if transaction_count < 1:
        raise ValueError("transaction_count must be at least 1")
    statement = {
        "anchor": anchor,
        "vtxo": vtxo,
        "transaction_count": transaction_count,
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
    parser.add_argument("--bootloader-program",
                        help="compiled bootloader JSON; the proof's bootloader must be identical")
    args = parser.parse_args()

    claim = read_claim(args.proof)
    print(json.dumps(claim, indent=2))

    failures = []
    if args.program_hash is not None:
        try:
            expected_hash = _parse_hex_felt(args.program_hash)
        except ValueError as exc:
            failures.append(f"invalid expected program hash: {exc}")
        else:
            if expected_hash != int(claim["program_hash"], 16):
                failures.append("program hash differs from the expected one")
    if args.bootloader is not None:
        expected_bl = args.bootloader.strip().lower()
        if len(expected_bl) != 64 or not hmac.compare_digest(expected_bl, claim["bootloader_sha256"]):
            failures.append("bootloader differs from the expected one")
    if args.bootloader_program is not None:
        if not args.bootloader_program:
            failures.append("bootloader program path is empty")
        elif proof_program(args.proof) != compiled_program(args.bootloader_program):
            failures.append("bootloader differs from the compiled bootloader given")
    if args.chain is not None:
        if not args.chain:
            failures.append("chain path is empty")
        else:
            with open(args.chain, encoding="utf-8") as f:
                chain = json.load(f)
            if isinstance(chain, list):
                matches = [c for c in chain if isinstance(c, dict) and c.get("name") == args.name]
                if not matches:
                    failures.append(f"chain entry {args.name!r} not found")
                    chain = None
                else:
                    chain = matches[0]
            if chain is not None:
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
    if any(x is not None for x in (args.program_hash, args.bootloader, args.bootloader_program, args.chain)):
        print("claim matches what was expected", file=sys.stderr)


if __name__ == "__main__":
    main()
