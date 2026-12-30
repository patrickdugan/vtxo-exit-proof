#!/usr/bin/env python3
"""Tests for confirmed_exit.py: python3 tools/test_confirmed_exit.py

Offline tests build PAY1 records from the claims of bark's six VTXO vectors (vectors/bark.json)
around the real M16 mainnet chain statement (tools/fixtures). The local test needs the real
mainnet wrap, a statement and public bytes, and the m13-verify build in WSL; it is skipped when
they are absent (set M16_FIXTURES to their directory).
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

import confirmed_exit as ce
import read_proof as rp

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CHAIN_STATEMENT = open(os.path.join(HERE, "fixtures", "m16-mainnet-chain-statement.bin"), "rb").read()
VECTORS = json.load(open(os.path.join(ROOT, "vectors", "bark.json")))
FIXTURES = os.environ.get(
    "M16_FIXTURES",
    os.path.join(os.path.dirname(ROOT), "garbled-snark-verifier", "nova-bitvm3", "m13", "fixtures"))


def sha(b):
    return hashlib.sha256(b).digest()


def pay1(out, confirmations=6, vout=None, value=None, spk=None, txid=None):
    spk = bytes.fromhex(out["script_pubkey"]) if spk is None else spk
    txid_internal = bytes.fromhex(out["txid"] if txid is None else txid)[::-1]
    return (b"PAY1" + struct.pack("<II", 2, 975067) + bytes(range(32)) +
            struct.pack("<I", confirmations) + txid_internal +
            struct.pack("<IQI", out["vout"] if vout is None else vout,
                        out["amount_sat"] if value is None else value, len(spk)) + sha(spk))


def statement_for(public, **over):
    st = {"committed_values_sha256": sha(public).hex(), "exit_code": 0, "is_complete": 1,
          "program_vk_digest": ce.PINS["program_vk_digest"]}
    st.update(over)
    return st


def check(public, out, min_conf=1, **over):
    st = statement_for(public, **over)
    if "committed_values_sha256" in over:
        st["committed_values_sha256"] = over["committed_values_sha256"]
    rec = ce.check_chain(public, st)
    ce.check_output(rec, out, min_conf, "vtxo")
    return rec


class Offline(unittest.TestCase):
    def setUp(self):
        self.out = VECTORS[0]["vtxo"]

    def public(self, chain=CHAIN_STATEMENT, **kw):
        return chain + pay1(self.out, **kw)

    def refused(self, public, out=None, min_conf=1, **over):
        with self.assertRaises(ce.Refused) as cm:
            check(public, out or self.out, min_conf, **over)
        return str(cm.exception)

    def test_accepts_every_bark_vtxo(self):
        for vec in VECTORS:
            for key in ("vtxo", "anchor"):
                out = vec[key]
                rec = check(CHAIN_STATEMENT + pay1(out), out, 6)
                self.assertEqual(rec["txid"], out["txid"])

    def test_confirmations_at_threshold_accepted(self):
        check(self.public(confirmations=6), self.out, 6)

    def test_refuses_txid(self):
        other = VECTORS[1]["vtxo"]["txid"]
        self.assertIn("txid", self.refused(self.public(txid=other)))

    def test_refuses_vout(self):
        self.assertIn("vout", self.refused(self.public(vout=1)))

    def test_refuses_value(self):
        self.assertIn("value", self.refused(self.public(value=self.out["amount_sat"] + 1)))

    def test_refuses_script(self):
        spk = bytes.fromhex(self.out["script_pubkey"])
        self.assertIn("script", self.refused(self.public(spk=spk[:-1] + bytes([spk[-1] ^ 1]))))

    def test_refuses_script_length(self):
        spk = bytes.fromhex(self.out["script_pubkey"])
        self.assertIn("script", self.refused(self.public(spk=spk + b"\x00")))

    def test_refuses_confirmations(self):
        self.assertIn("confirmations", self.refused(self.public(confirmations=5), min_conf=6))

    def test_refuses_z0(self):
        chain = bytearray(CHAIN_STATEMENT)
        chain[12] ^= 1
        self.assertIn("z0", self.refused(self.public(bytes(chain))))

    def test_refuses_magic(self):
        chain = b"NHT4" + CHAIN_STATEMENT[4:]
        self.assertIn("magic", self.refused(self.public(chain)))

    def test_refuses_k(self):
        chain = CHAIN_STATEMENT[:4] + struct.pack("<I", 2) + CHAIN_STATEMENT[8:]
        self.assertIn("k=2", self.refused(self.public(chain)))

    def test_refuses_nova_key(self):
        chain = bytearray(CHAIN_STATEMENT)
        chain[12 + 2 * ce.STATE_BYTES] ^= 1
        self.assertIn("Nova key", self.refused(self.public(bytes(chain))))

    def test_refuses_program_key(self):
        self.assertIn("program key", self.refused(self.public(), program_vk_digest="00" * 32))

    def test_refuses_public_bytes_not_matching_hash(self):
        public = self.public()
        tampered = public[:-1] + bytes([public[-1] ^ 1])
        st = statement_for(public)
        with self.assertRaises(ce.Refused) as cm:
            ce.check_chain(tampered, st)
        self.assertIn("hash", str(cm.exception))

    def test_refuses_wrong_length(self):
        with self.assertRaises(ce.Refused):
            ce.parse_public(self.public()[:-1])

    def test_refuses_incomplete_statement(self):
        self.assertIn("complete", self.refused(self.public(), is_complete=0))

    def test_anchor_claim_not_accepted_as_vtxo(self):
        vec = VECTORS[0]
        self.assertIn("txid", self.refused(CHAIN_STATEMENT + pay1(vec["anchor"]), vec["vtxo"]))

    def test_refuses_bool_exit_code_and_is_complete(self):
        self.assertIn("complete", self.refused(self.public(), exit_code=False))
        self.assertIn("complete", self.refused(self.public(), is_complete=True))

    def test_refuses_non_dict_statement(self):
        with self.assertRaises(ce.Refused):
            ce.check_chain(self.public(), ["not", "a", "dict"])

    def test_refuses_zero_or_negative_min_confirmations(self):
        self.assertIn("min_confirmations", self.refused(self.public(confirmations=0), min_conf=0))
        self.assertIn("min_confirmations", self.refused(self.public(confirmations=6), min_conf=-1))
        self.assertIn("min_confirmations", self.refused(self.public(confirmations=6), min_conf=True))

    def test_refuses_invalid_hex_script_pubkey(self):
        bad_out = dict(self.out, script_pubkey="zzzz")
        self.assertIn("script", self.refused(self.public(), out=bad_out))


def _to_limbs(value):
    return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(8)]


def _ser_bytes(b):
    full_count = len(b) // 31
    words = [int.from_bytes(b[i * 31:(i + 1) * 31], "big") for i in range(full_count)]
    pending = b[full_count * 31:]
    return [full_count] + words + [int.from_bytes(pending, "big"), len(pending)]


def _ser_output(out):
    txid_int = int.from_bytes(bytes.fromhex(out["txid"])[::-1], "big")
    low = txid_int & ((1 << 128) - 1)
    high = txid_int >> 128
    return [low, high, out["vout"], out["amount_sat"]] + _ser_bytes(bytes.fromhex(out["script_pubkey"]))


def _make_proof_json(vec, program_hash_hex=None):
    if program_hash_hex is None:
        program_hash_hex = ce.default_program_hash()
    body = _ser_output(vec["anchor"]) + _ser_output(vec["vtxo"]) + [len(vec["transactions"])]
    output_felts = [1, 2 + len(body), int(program_hash_hex, 16)] + body
    return {
        "claim": {
            "public_data": {
                "public_memory": {
                    "program": [[0, _to_limbs(0x40780017fff7fff)], [1, _to_limbs(0x1)]],
                    "output": [[i, _to_limbs(v)] for i, v in enumerate(output_felts)],
                }
            }
        }
    }


class ReadProofAndConfirmedExitSecurity(unittest.TestCase):
    def setUp(self):
        self.vec = VECTORS[0]
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)

    def _write_json(self, name, obj):
        path = os.path.join(self.tmpdir.name, name)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f)
        return path

    def _write_bytes(self, name, data):
        path = os.path.join(self.tmpdir.name, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_felt_rejects_invalid_limbs_and_non_canonical_values(self):
        self.assertEqual(rp.felt(_to_limbs(42)), 42)
        with self.assertRaises(ValueError):
            rp.felt([0] * 7)
        with self.assertRaises(ValueError):
            rp.felt([0] * 9)
        with self.assertRaises(ValueError):
            rp.felt([True] + [0] * 7)
        with self.assertRaises(ValueError):
            rp.felt([-1] + [0] * 7)
        with self.assertRaises(ValueError):
            rp.felt([1 << 32] + [0] * 7)
        with self.assertRaises(ValueError):
            rp.felt(_to_limbs(rp.FIELD_PRIME))

    def test_reader_rejects_u256_aliasing_and_byte_array_oom_and_ranges(self):
        # Upper bits in low limb must not alias into high limb.
        with self.assertRaises(ValueError):
            rp.Reader([(1 << 128) | 1, 0]).u256()
        with self.assertRaises(ValueError):
            rp.Reader([0, 1 << 128]).u256()
        # Huge pending_word_len must be rejected without allocating memory.
        with self.assertRaises(ValueError):
            rp.Reader([0, 0, 10**10]).byte_array()
        # pending_word_len == 31 is non-canonical in Cairo ByteArray.
        with self.assertRaises(ValueError):
            rp.Reader([0, 0, 31]).byte_array()
        # pending word must fit within pending_word_len bytes.
        with self.assertRaises(ValueError):
            rp.Reader([0, 0x100, 1]).byte_array()
        with self.assertRaises(ValueError):
            rp.Reader([0, 1, 0]).byte_array()
        # Out-of-bounds word count must be rejected cleanly.
        with self.assertRaises(ValueError):
            rp.Reader([10**9, 0, 0]).byte_array()
        # Full word > 31 bytes must be rejected.
        with self.assertRaises(ValueError):
            rp.Reader([1, 1 << 248, 0, 0]).byte_array()

    def test_read_claim_valid_and_rejects_zero_tx_count_or_bad_header(self):
        proof_path = self._write_json("valid.proof.json", _make_proof_json(self.vec))
        claim = rp.read_claim(proof_path)
        self.assertEqual(claim["statement"]["vtxo"], self.vec["vtxo"])
        self.assertEqual(claim["statement"]["anchor"], self.vec["anchor"])

        # transaction_count == 0 must be rejected.
        zero_tx = _make_proof_json(self.vec)
        zero_tx["claim"]["public_data"]["public_memory"]["output"][-1][1] = _to_limbs(0)
        zero_path = self._write_json("zero_tx.proof.json", zero_tx)
        with self.assertRaises(ValueError):
            rp.read_claim(zero_path)

        # Short output (< 3 felts) must raise ValueError cleanly.
        short_out = _make_proof_json(self.vec)
        short_out["claim"]["public_data"]["public_memory"]["output"] = [[0, _to_limbs(1)]]
        short_path = self._write_json("short.proof.json", short_out)
        with self.assertRaises(ValueError):
            rp.read_claim(short_path)

    def test_read_proof_cli_fails_closed_on_empty_flags(self):
        proof_path = self._write_json("cli.proof.json", _make_proof_json(self.vec))
        script = os.path.join(HERE, "read_proof.py")
        for flag in ("--program-hash", "--bootloader", "--bootloader-program", "--chain"):
            res = subprocess.run([sys.executable, script, proof_path, flag, ""],
                                 capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0, f"{flag} '' must not fail open")

    def test_confirmed_exit_cli_pins_program_hash_and_rejects_partial_anchor_args(self):
        script = os.path.join(HERE, "confirmed_exit.py")
        pub_bytes = CHAIN_STATEMENT + pay1(self.vec["vtxo"], confirmations=6)
        pub_path = self._write_bytes("pub.bin", pub_bytes)
        stmt_path = self._write_json("stmt.json", statement_for(pub_bytes))
        wrap_path = self._write_bytes("wrap.bin", b"dummy")

        # Valid proof with pinned program hash succeeds (skipping wrap verify).
        good_proof = self._write_json("good.proof.json", _make_proof_json(self.vec))
        res_ok = subprocess.run([
            sys.executable, script, "--proof", good_proof,
            "--wrap", wrap_path, "--statement", stmt_path, "--public", pub_path,
            "--min-confirmations", "6", "--skip-wrap-verify",
        ], capture_output=True, text=True)
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)

        # Proof with wrong program_hash is refused by default!
        bad_proof = self._write_json("bad.proof.json", _make_proof_json(self.vec, "0x1234"))
        res_bad = subprocess.run([
            sys.executable, script, "--proof", bad_proof,
            "--wrap", wrap_path, "--statement", stmt_path, "--public", pub_path,
            "--min-confirmations", "6", "--skip-wrap-verify",
        ], capture_output=True, text=True)
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertIn("program_hash", res_bad.stderr)

        # Partial anchor args must fail closed instead of silently skipping anchor check.
        res_partial = subprocess.run([
            sys.executable, script, "--proof", good_proof,
            "--wrap", wrap_path, "--statement", stmt_path, "--public", pub_path,
            "--min-confirmations", "6", "--skip-wrap-verify",
            "--anchor-wrap", wrap_path,
        ], capture_output=True, text=True)
        self.assertNotEqual(res_partial.returncode, 0)

        # --min-confirmations 0 must fail closed.
        res_zero = subprocess.run([
            sys.executable, script, "--proof", good_proof,
            "--wrap", wrap_path, "--statement", stmt_path, "--public", pub_path,
            "--min-confirmations", "0", "--skip-wrap-verify",
        ], capture_output=True, text=True)
        self.assertNotEqual(res_zero.returncode, 0)

    def test_confirm_verifies_isolated_statement_snapshot(self):
        pub_bytes = CHAIN_STATEMENT + pay1(self.vec["vtxo"], confirmations=6)
        pub_path = self._write_bytes("pub2.bin", pub_bytes)
        stmt_path = self._write_json("stmt2.json", statement_for(pub_bytes))
        wrap_path = self._write_bytes("wrap2.bin", b"dummy")
        seen = {}
        orig_verify_wrap = ce.verify_wrap

        def fake_verify_wrap(wrap, stmt, verifier):
            seen["stmt_path"] = stmt
            with open(stmt, "rb") as f:
                seen["stmt_bytes"] = f.read()

        ce.verify_wrap = fake_verify_wrap
        try:
            ce.confirm(self.vec["vtxo"], wrap_path, stmt_path, pub_path, 6, "vtxo", verify=True)
        finally:
            ce.verify_wrap = orig_verify_wrap

        self.assertNotEqual(seen["stmt_path"], stmt_path)
        self.assertFalse(os.path.exists(seen["stmt_path"]))
        with open(stmt_path, "rb") as f:
            self.assertEqual(seen["stmt_bytes"], f.read())


@unittest.skipUnless(os.path.exists(os.path.join(FIXTURES, "m16-wrap-blake3-v2.bin")),
                     "real M16 mainnet fixtures not present")
class RealMainnetWrap(unittest.TestCase):
    def test_real_wrap_verifies_and_is_refused_for_every_bark_vector(self):
        wrap = os.path.join(FIXTURES, "m16-wrap-blake3-v2.bin")
        statement = os.path.join(FIXTURES, "m16-statement.json")
        public = os.path.join(FIXTURES, "m16-public.bin")
        ce.verify_wrap(wrap, statement, None)
        data = open(public, "rb").read()
        st = json.load(open(statement))
        rec = ce.check_chain(data, st)
        self.assertEqual(rec["pay_tag"], b"PAY1")
        self.assertGreaterEqual(rec["confirmations"], 1)
        for vec in VECTORS:
            for key in ("vtxo", "anchor"):
                with self.assertRaises(ce.Refused) as cm:
                    ce.confirm(vec[key], wrap, statement, public, 1, key)
                self.assertIn("txid", str(cm.exception))

    def test_real_proof_claims_are_refused_too(self):
        statement = os.path.join(FIXTURES, "m16-statement.json")
        public = os.path.join(FIXTURES, "m16-public.bin")
        for name in ("board", "round1", "arkoor3"):
            proof = os.path.join(ROOT, "proofs", name + ".proof.json")
            if not os.path.exists(proof):
                continue
            claim = ce.read_proof.read_claim(proof)["statement"]
            for key in ("vtxo", "anchor"):
                with self.assertRaises(ce.Refused):
                    ce.confirm(claim[key], None, statement, public, 1, key, verify=False)

if __name__ == "__main__":
    unittest.main()
