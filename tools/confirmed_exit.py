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
import hmac
import json
import os
import shlex
import struct
import subprocess
import sys
import tempfile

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
PROGRAM_HASH_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "prover", "PROGRAM_HASH"
)


class Refused(Exception):
    pass


def _is_strict_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def default_program_hash():
    try:
        with open(PROGRAM_HASH_PATH, encoding="utf-8") as f:
            return f.read().strip()
    except OSError as exc:
        raise Refused(f"cannot read pinned prover/PROGRAM_HASH: {exc}") from exc


def sha256(data):
    return hashlib.sha256(data).digest()


def parse_public(data):
    """Splits the 1,292 committed bytes into the chain statement and the PAY1 record."""
    if not isinstance(data, (bytes, bytearray)) or len(data) != PUBLIC_LEN:
        actual = len(data) if isinstance(data, (bytes, bytearray)) else type(data).__name__
        raise Refused(f"public bytes are {actual} bytes, expected {PUBLIC_LEN}")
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
    """Runs m13-verify verify-v2; paths are converted for WSL when invoking WSL on Windows."""
    if not wrap or not statement:
        raise Refused("wrap and statement paths are required for wrap verification")
    if verifier is not None:
        try:
            prefix = shlex.split(verifier, posix=(os.name != "nt"))
        except ValueError as exc:
            raise Refused(f"invalid verifier command: {exc}") from exc
        if not prefix:
            raise Refused("empty verifier command")
        use_wsl = os.name == "nt" and os.path.basename(prefix[0]).lower() in ("wsl", "wsl.exe")
    elif os.name == "nt":
        prefix = ["wsl.exe", "-d", "Ubuntu-24.04", "-u", "root", "--", DEFAULT_VERIFIER]
        use_wsl = True
    else:
        prefix = [DEFAULT_VERIFIER]
        use_wsl = False

    def conv(p):
        p = os.path.abspath(p)
        if use_wsl:
            drive, rest = os.path.splitdrive(p)
            if len(drive) != 2 or drive[1] != ":" or not drive[0].isalpha():
                raise Refused(f"cannot map path to WSL mount: {p}")
            return "/mnt/" + drive[0].lower() + rest.replace("\\", "/")
        return p

    try:
        result = subprocess.run(prefix + ["verify-v2", conv(wrap), conv(statement)],
                                capture_output=True, text=True)
    except OSError as exc:
        raise Refused(f"failed to run wrap verifier: {exc}") from exc
    if result.returncode != 0:
        raise Refused("wrap does not verify: " + (result.stdout + result.stderr).strip()[-300:])


def check_chain(public, statement):
    """Statement-level rules shared by the VTXO and anchor checks."""
    if not isinstance(statement, dict):
        raise Refused("statement must be a JSON object")
    if not isinstance(public, (bytes, bytearray)):
        raise Refused("public input must be bytes")
    committed_hash = statement.get("committed_values_sha256")
    if not isinstance(committed_hash, str) or not hmac.compare_digest(sha256(public).hex(), committed_hash):
        raise Refused("public bytes do not hash to the statement's committed_values_sha256")
    program_vk = statement.get("program_vk_digest")
    if not isinstance(program_vk, str) or not hmac.compare_digest(program_vk, PINS["program_vk_digest"]):
        raise Refused("program key is not the pinned M16 program")
    exit_code = statement.get("exit_code")
    is_complete = statement.get("is_complete")
    if not _is_strict_int(exit_code) or not _is_strict_int(is_complete) or exit_code != 0 or is_complete != 1:
        raise Refused("statement is not a complete, successful execution")
    rec = parse_public(public)
    if rec["magic"] != PINS["magic"]:
        raise Refused(f"magic {rec['magic']!r} is not NHC1")
    if rec["k"] != PINS["k"]:
        raise Refused(f"fold width k={rec['k']}, expected {PINS['k']}")
    if not hmac.compare_digest(rec["z0_sha256"], PINS["genesis_z0_sha256"]):
        raise Refused("z0 is not the pinned mainnet genesis state")
    if not hmac.compare_digest(rec["nova_vk_sha256"], PINS["nova_vk_sha256"]):
        raise Refused("Nova key digest is not the pinned one")
    if rec["pay_tag"] != b"PAY1":
        raise Refused("payment record is not PAY1")
    return rec


def check_output(rec, out, min_conf, what):
    """The PAY1 record must describe exactly this output."""
    if not _is_strict_int(min_conf) or min_conf < 1:
        raise Refused(f"{what}: min_confirmations must be >= 1")
    if not isinstance(out, dict):
        raise Refused(f"{what}: output claim must be an object")
    out_txid = out.get("txid")
    if not isinstance(out_txid, str) or not hmac.compare_digest(rec["txid"], out_txid):
        raise Refused(f"{what}: txid differs (statement {rec['txid']}, claim {out_txid})")
    out_vout = out.get("vout")
    if not _is_strict_int(out_vout) or rec["vout"] != out_vout:
        raise Refused(f"{what}: vout differs")
    out_value = out.get("amount_sat")
    if not _is_strict_int(out_value) or rec["value"] != out_value:
        raise Refused(f"{what}: value differs")
    out_spk_hex = out.get("script_pubkey")
    if not isinstance(out_spk_hex, str):
        raise Refused(f"{what}: script differs")
    try:
        spk = bytes.fromhex(out_spk_hex)
    except ValueError as exc:
        raise Refused(f"{what}: script is not valid hex") from exc
    if rec["script_len"] != len(spk) or not hmac.compare_digest(rec["script_sha256"], sha256(spk).hex()):
        raise Refused(f"{what}: script differs")
    if rec["confirmations"] < min_conf:
        raise Refused(f"{what}: {rec['confirmations']} confirmations, need {min_conf}")


def confirm(claim, wrap, statement_path, public_path, min_conf, what, verify=True, verifier=None):
    try:
        with open(statement_path, "rb") as sf:
            statement_bytes = sf.read()
        with open(public_path, "rb") as pf:
            public = pf.read()
    except OSError as exc:
        raise Refused(f"{what}: cannot read input file: {exc}") from exc
    try:
        statement = json.loads(statement_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Refused(f"{what}: invalid statement JSON: {exc}") from exc
    if verify:
        # Verify an isolated snapshot of the exact bytes parsed above to prevent TOCTOU swaps.
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(mode="wb", suffix=".json", delete=False) as tmp:
                tmp_path = tmp.name
                tmp.write(statement_bytes)
            if os.name != "nt":
                os.chmod(tmp_path, 0o600)
            verify_wrap(wrap, tmp_path, verifier)
        finally:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
    rec = check_chain(public, statement)
    check_output(rec, claim, min_conf, what)
    return rec


def load_claim(args):
    if args.proof is not None:
        if not args.proof:
            raise Refused("proof path is empty")
        try:
            claim = read_proof.read_claim(args.proof)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            raise Refused(f"invalid exit proof: {exc}") from exc
        expected_hash_str = args.program_hash if args.program_hash is not None else default_program_hash()
        try:
            expected_hash = read_proof._parse_hex_felt(expected_hash_str)
        except ValueError as exc:
            raise Refused(f"invalid expected program hash: {exc}") from exc
        if expected_hash != int(claim["program_hash"], 16):
            raise Refused(
                f"exit proof program_hash {claim['program_hash']} does not match expected {hex(expected_hash)}"
            )
        if args.bootloader is not None:
            expected_bl = args.bootloader.strip().lower()
            if len(expected_bl) != 64 or not hmac.compare_digest(expected_bl, claim["bootloader_sha256"]):
                raise Refused("exit proof bootloader sha256 does not match expected")
        if args.bootloader_program is not None:
            if not args.bootloader_program:
                raise Refused("bootloader program path is empty")
            try:
                if read_proof.proof_program(args.proof) != read_proof.compiled_program(args.bootloader_program):
                    raise Refused("exit proof bootloader differs from compiled bootloader")
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                raise Refused(f"cannot verify bootloader program: {exc}") from exc
        return claim["statement"]
    if not args.chain:
        raise Refused("chain path is empty")
    try:
        with open(args.chain, encoding="utf-8") as f:
            chain = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        raise Refused(f"cannot read chain JSON: {exc}") from exc
    if isinstance(chain, list):
        matches = [c for c in chain if isinstance(c, dict) and c.get("name") == args.name]
        if not matches:
            raise Refused(f"chain entry {args.name!r} not found")
        chain = matches[0]
    if not isinstance(chain, dict) or not all(k in chain for k in ("anchor", "vtxo", "transactions")):
        raise Refused("malformed chain JSON")
    return {"anchor": chain["anchor"], "vtxo": chain["vtxo"],
            "transaction_count": len(chain["transactions"])}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--proof")
    p.add_argument("--program-hash", help="expected exit-proof program hash (default: prover/PROGRAM_HASH)")
    p.add_argument("--bootloader", help="expected sha256 of the exit-proof bootloader program")
    p.add_argument("--bootloader-program", help="compiled bootloader JSON for exit-proof bootloader check")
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
    if (args.proof is not None) == (args.chain is not None):
        p.error("give exactly one of --proof or --chain")
    if args.min_confirmations < 1:
        p.error("--min-confirmations must be at least 1")
    anchor_args = (args.anchor_wrap, args.anchor_statement, args.anchor_public)
    if any(x is not None for x in anchor_args) and not all(x is not None for x in anchor_args):
        p.error("--anchor-wrap, --anchor-statement, and --anchor-public must be provided together")
    verify = not args.skip_wrap_verify
    try:
        claim = load_claim(args)
        rec = confirm(claim["vtxo"], args.wrap, args.statement, args.public,
                      args.min_confirmations, "vtxo", verify, args.verifier)
        print(f"vtxo confirmed: block {rec['height']} {rec['block_hash']}, "
              f"{rec['confirmations']} confirmations")
        if args.anchor_statement is not None:
            arec = confirm(claim["anchor"], args.anchor_wrap, args.anchor_statement,
                           args.anchor_public, args.min_confirmations, "anchor", verify, args.verifier)
            print(f"anchor exists and is confirmed: block {arec['height']}, "
                  f"{arec['confirmations']} confirmations (spent or unspent is not shown)")
    except Refused as e:
        print("REFUSED:", e, file=sys.stderr)
        sys.exit(1)
    print("accepted: confirmed on a proof-of-work chain from genesis; unspent-ness is not shown")


if __name__ == "__main__":
    main()
