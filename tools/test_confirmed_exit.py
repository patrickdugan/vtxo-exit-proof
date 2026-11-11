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
import tempfile
import unittest

import confirmed_exit as ce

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
