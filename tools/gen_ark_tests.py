#!/usr/bin/env python3
"""Generate packages/tests/src/tests/test_p2tr_ark.cairo: the exit transaction chains of Ark VTXOs
from bark's test vectors, run input by input through the engine."""
import copy
import json
import sys

import btctx

src, dst = sys.argv[1], sys.argv[2]
chains = {c["name"]: c for c in json.load(open(src))}
out = []
w = out.append

w("// Exit transaction chains of Ark VTXOs, taken from the test vectors of bark's ark-lib 0.7.1")
w("// (https://gitlab.com/ark-bitcoin/bark, lib/src/test_util/vectors.rs).")
w("//")
w("// A VTXO is the output of a chain of pre-signed transactions rooted at an on-chain output.")
w("// Board, tree-node and arkoor transactions are Taproot key-path spends. The leaf of a round")
w("// tree is a script-path spend of a hash-lock leaf:")
w("// OP_SIZE 32 OP_EQUALVERIFY OP_HASH160 <hash> OP_EQUALVERIFY <key> OP_CHECKSIG.")
w("// bark checks the same transactions against libbitcoinkernel in its own test suite.")
w("")
w("use shinigami_engine::errors::Error;")
w("use shinigami_engine::flags::ScriptFlags;")
w("use shinigami_engine::transaction::{EngineInternalTransactionTrait, UTXO};")
w("use shinigami_utils::bytecode::hex_to_bytecode;")
w("use crate::validate;")
w("")
w("// Validates the only input of a transaction against the output it spends.")
w("fn validate_spend(")
w("    raw_transaction_hex: ByteArray, prevout_amount: i64, prevout_script_hex: ByteArray,")
w(") -> Result<(), felt252> {")
w("    let flags: u32 = ScriptFlags::ScriptBip16.into()")
w("        | ScriptFlags::ScriptVerifyWitness.into()")
w("        | ScriptFlags::ScriptVerifyTaproot.into();")
w("    let utxo_hints = array![")
w("        UTXO {")
w("            amount: prevout_amount,")
w("            pubkey_script: hex_to_bytecode(@prevout_script_hex),")
w("            block_height: 0,")
w("        },")
w("    ];")
w("    let prevout = UTXO {")
w("        amount: prevout_amount,")
w("        pubkey_script: hex_to_bytecode(@prevout_script_hex),")
w("        block_height: 0,")
w("    };")
w("    let transaction = EngineInternalTransactionTrait::deserialize(")
w("        hex_to_bytecode(@raw_transaction_hex), 0, utxo_hints,")
w("    );")
w("    validate::validate_transaction_at(@transaction, flags, prevout, 0)")
w("}")
w("")


def spends(chain):
    """Yields (tx_hex, prevout_amount, prevout_script_hex, kind) for each transaction."""
    amount, script = chain["anchor"]["amount_sat"], chain["anchor"]["script_pubkey"]
    prev_txid, prev_vout = chain["anchor"]["txid"], chain["anchor"]["vout"]
    for t in chain["transactions"]:
        tx = btctx.parse(t["hex"])
        assert len(tx["vin"]) == 1
        vin = tx["vin"][0]
        assert vin["txid"][::-1].hex() == prev_txid and vin["vout"] == prev_vout, "chain link"
        kind = {1: "key path", 4: "script path"}[len(vin["witness"])]
        yield t["hex"], amount, script, kind
        o = tx["vout"][t["output_index"]]
        amount, script = o["value"], o["script_pubkey"].hex()
        prev_txid, prev_vout = btctx.txid(tx), t["output_index"]
    assert prev_txid == chain["vtxo"]["txid"] and prev_vout == chain["vtxo"]["vout"]
    assert amount == chain["vtxo"]["amount_sat"] and script == chain["vtxo"]["script_pubkey"]


def emit_call(tx_hex, amount, script, indent="    "):
    w(f"{indent}validate_spend(")
    w(f'{indent}    "0x{tx_hex}",')
    w(f"{indent}    {amount},")
    w(f'{indent}    "0x{script}",')
    w(f"{indent})")


descriptions = {
    "board": "a boarded VTXO",
    "arkoor_htlc_out": "an out-of-round payment into an HTLC VTXO",
    "arkoor2": "two chained out-of-round payments",
    "round1": "a round VTXO",
    "round2": "a round HTLC VTXO",
    "arkoor3": "an out-of-round payment of a round VTXO",
}
for name, chain in chains.items():
    kinds = [k for *_, k in spends(chain)]
    w(f"// {descriptions[name].capitalize()}: {', '.join(kinds)}.")
    w("#[test]")
    w(f"fn test_ark_exit_chain_{name}() {{")
    for tx_hex, amount, script, _ in spends(chain):
        emit_call(tx_hex, amount, script)
        w("        .unwrap();")
    w("}")
    w("")

# ---- rejections ----
board_hex, board_amount, board_script, _ = next(spends(chains["board"]))
leaf_hex, leaf_amount, leaf_script, leaf_kind = list(spends(chains["round1"]))[2]
assert leaf_kind == "script path"


def mutated(tx_hex, fn):
    tx = btctx.parse(tx_hex)
    fn(tx)
    return btctx.serialize(tx).hex()


def flip(b, index=-1):
    b = bytearray(b)
    b[index] ^= 1
    return bytes(b)


def negative(name, comment, tx_hex, amount, script, error):
    w(f"// {comment}")
    w("#[test]")
    w(f"fn test_ark_{name}() {{")
    w("    let res = validate_spend(")
    w(f'        "0x{tx_hex}",')
    w(f"        {amount},")
    w(f'        "0x{script}",')
    w("    );")
    if error:
        w(f"    assert_eq!(res.unwrap_err(), Error::{error});")
    else:
        w("    assert!(res.is_err());")
    w("}")
    w("")


def set_witness(i, fn):
    def apply(tx):
        tx["vin"][0]["witness"][i] = fn(tx["vin"][0]["witness"][i])
    return apply


def bump_output(tx):
    tx["vout"][0]["value"] += 1


negative("key_path_wrong_signature", "A key-path spend with one bit of the signature flipped.",
         mutated(board_hex, set_witness(0, flip)), board_amount, board_script, "TAPROOT_INVALID_SIG")
negative("key_path_wrong_prevout_amount", "The signature commits to the amount of the output being spent.",
         board_hex, board_amount + 1, board_script, "TAPROOT_INVALID_SIG")
negative("key_path_changed_output", "The signature commits to the transaction's outputs.",
         mutated(board_hex, bump_output), board_amount, board_script, "TAPROOT_INVALID_SIG")
negative("key_path_wrong_output_key", "The same spend against a different output key.",
         board_hex, board_amount, leaf_script, "TAPROOT_INVALID_SIG")
negative("script_path_wrong_signature", "A script-path spend with one bit of the signature flipped.",
         mutated(leaf_hex, set_witness(0, flip)), leaf_amount, leaf_script, "SIG_NULLFAIL")
negative("script_path_wrong_preimage", "The hash lock is not satisfied by a different preimage.",
         mutated(leaf_hex, set_witness(1, flip)), leaf_amount, leaf_script, "VERIFY_FAILED")
negative("script_path_short_preimage", "The leaf requires a 32-byte preimage.",
         mutated(leaf_hex, set_witness(1, lambda b: b[:-1])), leaf_amount, leaf_script, "VERIFY_FAILED")
negative("script_path_wrong_script", "A leaf script that the output key does not commit to.",
         mutated(leaf_hex, set_witness(2, flip)), leaf_amount, leaf_script, "TAPROOT_INVALID_MERKLE_PROOF")
negative("script_path_wrong_control_block", "A control block with a different sibling hash.",
         mutated(leaf_hex, set_witness(3, flip)), leaf_amount, leaf_script, "TAPROOT_INVALID_MERKLE_PROOF")
negative("script_path_wrong_parity", "A control block stating the wrong parity of the output key.",
         mutated(leaf_hex, set_witness(3, lambda b: flip(b, 0))), leaf_amount, leaf_script, "TAPROOT_PARITY_MISMATCH")
negative("script_path_wrong_prevout_amount", "The tapscript signature commits to the amount being spent.",
         leaf_hex, leaf_amount + 1, leaf_script, "SIG_NULLFAIL")
negative("script_path_changed_output", "The tapscript signature commits to the transaction's outputs.",
         mutated(leaf_hex, bump_output), leaf_amount, leaf_script, "SIG_NULLFAIL")

# An otherwise valid leaf spend that leaves an extra element on the stack.
def extra_item(tx):
    tx["vin"][0]["witness"].insert(0, b"\x01")
negative("script_path_extra_stack_item", "A tapscript must leave exactly one element on the stack.",
         mutated(leaf_hex, extra_item), leaf_amount, leaf_script, "SCRIPT_NON_CLEAN_STACK")

while out and out[-1] == "":
    out.pop()
open(dst, "w").write("\n".join(out) + "\n")
print("wrote", dst, len(out), "lines")
