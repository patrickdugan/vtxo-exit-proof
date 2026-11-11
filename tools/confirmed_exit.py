#!/usr/bin/env python3
"""Confirmed exit: composes an exit-chain claim with an M16 payment statement.

An exit proof (see read_proof.py) says the VTXO is the output of a valid chain of Bitcoin
transactions rooted at the anchor. An M16 proof (nova-bitvm3, SP1 guest, wrapped under BLAKE3)
says a Bitcoin output exists in a block with k confirmations on a header chain proven from
genesis. This tool accepts a VTXO as a confirmed exit only if the M16 statement is about that
VTXO's own outpoint, amount and script.

    confirmed_exit.py (--proof proof.json | --chain chain.json --name NAME)
                      --wrap WRAP --statement STATEMENT.json --public PUBLIC.bin
                      --min-confirmations N
                      [--anchor-wrap W --anchor-statement S --anchor-public P]
                      [--skip-wrap-verify] [--verifier "cmd prefix"]

What a pass means: the VTXO outpoint exists on a proof-of-work chain from genesis, with the
amount and script the exit proof claims, and has at least N confirmations on that chain. What it
does not mean: that the output is unspent, or that the chain is the heaviest one (the M16
statement does not carry a chainwork floor).

A pass for the anchor means the anchor outpoint exists and is confirmed. It cannot show that the
anchor is unspent.
"""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import read_proof  # noqa: E402

PINS = {
    "program_vk_digest": "dfc68a5d579b86244a60ba0baee7852348cf0d2a3bb13910ebb95a3e625fcb60",
    "nova_vk_sha256": "6aa50d09397c51d0b89d78b3a918d3fe0962251225c8b6ca91e83199a4e6da1d",
    "genesis_z0_sha256": "b6eeaf96639fecb456f742df89c6fb02f54bf94f2484d42c92da21be978bf045",
    "magic": b"NHC1",
    "k": 1,
}
STATE_BYTES = 17 * 32
CHAIN_LEN = 12 + 2 * STATE_BYTES + 32 + 32  # 1164
PAY_LEN = 128
PUBLIC_LEN = CHAIN_LEN + PAY_LEN  # 1292
DEFAULT_VERIFIER = "/root/nb3/m13/verify/target/release/m13-verify"


class Refused(Exception):
    pass


def sha256(data):
    return hashlib.sha256(data).digest()


def parse_public(data):
    """Splits the 1,292 committed bytes into the chain statement and the PAY1 record."""
    if len(data) != PUBLIC_LEN:
        raise Refused(f"public bytes are {len(data)} bytes, expected {PUBLIC_LEN}")
    magic, k, steps = struct.unpack_from("<4sII", data, 0)
    z0 = data[12:12 + STATE_BYTES]
    nova_key = data[12 + 2 * STATE_BYTES:][:32]
    pay = data[CHAIN_LEN:]
    tag, segments, height = struct.unpack_from("<4sII", pay, 0)
    block_hash = pay[12:44]
    (confirmations,) = struct.unpack_from("<I", pay, 44)
    txid = pay[48:80]
    vout, value, script_len = struct.unpack_from("<IQI", pay, 80)
    script_sha = pay[96:128]
    return {
        "magic": magic, "k": k, "steps": steps, "z0_sha256": sha256(z0).hex(),
        "nova_vk_sha256": nova_key.hex(), "pay_tag": tag, "segments": segments,
        "height": height, "block_hash": block_hash[::-1].hex(), "confirmations": confirmations,
        "txid": txid[::-1].hex(),  # display order
        "vout": vout, "value": value, "script_len": script_len,
        "script_sha256": script_sha.hex(),
    }


def verify_wrap(wrap, statement, verifier):
    """Runs m13-verify verify-v2; paths are converted for WSL when run from Windows."""
    def conv(p):
        p = os.path.abspath(p)
        if os.name == "nt":
            drive, rest = os.path.splitdrive(p)
            return "/mnt/" + drive[0].lower() + rest.replace("\\", "/")
        return p
    if verifier:
        prefix = verifier.split()
    elif os.name == "nt":
        prefix = ["wsl.exe", "-d", "Ubuntu-24.04", "-u", "root", "--", DEFAULT_VERIFIER]
    else:
        prefix = [DEFAULT_VERIFIER]
    result = subprocess.run(prefix + ["verify-v2", conv(wrap), conv(statement)],
                            capture_output=True, text=True)
    if result.returncode != 0:
        raise Refused("wrap does not verify: " + (result.stdout + result.stderr).strip()[-300:])


def check_chain(public, statement):
    """Statement-level rules shared by the VTXO and anchor checks."""
    if sha256(public).hex() != statement.get("committed_values_sha256"):
        raise Refused("public bytes do not hash to the statement's committed_values_sha256")
    if statement.get("program_vk_digest") != PINS["program_vk_digest"]:
        raise Refused("program key is not the pinned M16 program")
    if statement.get("exit_code") != 0 or statement.get("is_complete") != 1:
        raise Refused("statement is not a complete, successful execution")
    rec = parse_public(public)
    if rec["magic"] != PINS["magic"]:
        raise Refused(f"magic {rec['magic']!r} is not NHC1")
    if rec["k"] != PINS["k"]:
        raise Refused(f"fold width k={rec['k']}, expected {PINS['k']}")
    if rec["z0_sha256"] != PINS["genesis_z0_sha256"]:
        raise Refused("z0 is not the pinned mainnet genesis state")
    if rec["nova_vk_sha256"] != PINS["nova_vk_sha256"]:
        raise Refused("Nova key digest is not the pinned one")
    if rec["pay_tag"] != b"PAY1":
        raise Refused("payment record is not PAY1")
    return rec


def check_output(rec, out, min_conf, what):
    """The PAY1 record must describe exactly this output."""
    if rec["txid"] != out["txid"]:
        raise Refused(f"{what}: txid differs (statement {rec['txid']}, claim {out['txid']})")
    if rec["vout"] != out["vout"]:
        raise Refused(f"{what}: vout differs")
    if rec["value"] != out["amount_sat"]:
        raise Refused(f"{what}: value differs")
    spk = bytes.fromhex(out["script_pubkey"])
    if rec["script_len"] != len(spk) or rec["script_sha256"] != sha256(spk).hex():
        raise Refused(f"{what}: script differs")
    if rec["confirmations"] < min_conf:
        raise Refused(f"{what}: {rec['confirmations']} confirmations, need {min_conf}")


def confirm(claim, wrap, statement_path, public_path, min_conf, what, verify=True, verifier=None):
    statement = json.load(open(statement_path))
    public = open(public_path, "rb").read()
    if verify:
        verify_wrap(wrap, statement_path, verifier)
    rec = check_chain(public, statement)
    check_output(rec, claim, min_conf, what)
    return rec


def load_claim(args):
    if args.proof:
        return read_proof.read_claim(args.proof)["statement"]
    chain = json.load(open(args.chain))
    if isinstance(chain, list):
        chain = next(c for c in chain if c["name"] == args.name)
    return {"anchor": chain["anchor"], "vtxo": chain["vtxo"],
            "transaction_count": len(chain["transactions"])}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--proof")
    p.add_argument("--chain")
    p.add_argument("--name")
    p.add_argument("--wrap", required=True)
    p.add_argument("--statement", required=True)
    p.add_argument("--public", required=True)
    p.add_argument("--min-confirmations", type=int, required=True)
    p.add_argument("--anchor-wrap")
    p.add_argument("--anchor-statement")
    p.add_argument("--anchor-public")
    p.add_argument("--skip-wrap-verify", action="store_true")
    p.add_argument("--verifier", help="command prefix for m13-verify (default: WSL install)")
    args = p.parse_args()
    if bool(args.proof) == bool(args.chain):
        p.error("give exactly one of --proof or --chain")
    claim = load_claim(args)
    verify = not args.skip_wrap_verify
    try:
        rec = confirm(claim["vtxo"], args.wrap, args.statement, args.public,
                      args.min_confirmations, "vtxo", verify, args.verifier)
        print(f"vtxo confirmed: block {rec['height']} {rec['block_hash']}, "
              f"{rec['confirmations']} confirmations")
        if args.anchor_statement:
            arec = confirm(claim["anchor"], args.anchor_wrap or args.wrap, args.anchor_statement,
                           args.anchor_public, args.min_confirmations, "anchor", verify, args.verifier)
            print(f"anchor exists and is confirmed: block {arec['height']}, "
                  f"{arec['confirmations']} confirmations (spent or unspent is not shown)")
    except Refused as e:
        print("REFUSED:", e, file=sys.stderr)
        sys.exit(1)
    print("accepted: confirmed on a proof-of-work chain from genesis; unspent-ness is not shown")


if __name__ == "__main__":
    main()
