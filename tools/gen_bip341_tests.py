#!/usr/bin/env python3
"""Generate packages/tests/src/tests/test_p2tr_bip341.cairo from the official BIP-341 wallet
test vectors (bip-0341/wallet-test-vectors.json in bitcoin/bips)."""
import hashlib
import json
import sys

src, dst = sys.argv[1], sys.argv[2]
raw = open(src, "rb").read()
d = json.loads(raw)
out = []
w = out.append

w("// Generated from the BIP-341 wallet test vectors:")
w("// https://github.com/bitcoin/bips/blob/master/bip-0341/wallet-test-vectors.json")
w(f"// sha256 {hashlib.sha256(raw).hexdigest()}")
w("")
w("use shinigami_engine::errors::Error;")
w("use shinigami_engine::flags::ScriptFlags;")
w("use shinigami_engine::taproot;")
w("use shinigami_engine::taproot::ControlBlockTrait;")
w("use shinigami_engine::transaction::{EngineInternalTransactionTrait, EngineTransaction, UTXO};")
w("use shinigami_utils::byte_array::U256IntoByteArray;")
w("use shinigami_utils::bytecode::hex_to_bytecode;")
w("use crate::validate;")
w("")
w("fn taproot_flags() -> u32 {")
w("    ScriptFlags::ScriptBip16.into()")
w("        | ScriptFlags::ScriptVerifyWitness.into()")
w("        | ScriptFlags::ScriptVerifyTaproot.into()")
w("}")
w("")
w("// Checks one leaf of a script tree: its leaf hash, and that the control block proves the")
w("// script is committed to by the output key.")
w("fn check_leaf(")
w("    control_block_hex: ByteArray, script_hex: ByteArray, output_key: u256, leaf_hash: u256,")
w(") -> Result<(), felt252> {")
w("    let control_block = hex_to_bytecode(@control_block_hex);")
w("    let script = hex_to_bytecode(@script_hex);")
w("    let witness_program: ByteArray = output_key.into();")
w("    let parsed = taproot::parse_control_block(@control_block)?;")
w("    assert_eq!(taproot::tap_hash(@script, parsed.leaf_version), leaf_hash);")
w("    parsed.verify_taproot_leaf(@witness_program, @script)")
w("}")
w("")


def leaves(tree):
    if tree is None:
        return []
    if isinstance(tree, dict):
        return [tree]
    return [leaf for sub in tree for leaf in leaves(sub)]


# ---- script-path commitments ----
for n, vec in enumerate(d["scriptPubKey"]):
    tree_leaves = sorted(leaves(vec["given"]["scriptTree"]), key=lambda l: l["id"])
    if not tree_leaves:
        continue
    key = vec["intermediary"]["tweakedPubkey"]
    hashes = vec["intermediary"]["leafHashes"]
    blocks = vec["expected"]["scriptPathControlBlocks"]
    assert len(tree_leaves) == len(hashes) == len(blocks)
    w("#[test]")
    w(f"fn test_bip341_script_tree_{n}() {{")
    for leaf, leaf_hash, cb in zip(tree_leaves, hashes, blocks):
        assert int(cb[:2], 16) & 0xFE == leaf["leafVersion"]
        w("    check_leaf(")
        w(f'        "0x{cb}",')
        w(f'        "0x{leaf["script"]}",')
        w(f"        0x{key},")
        w(f"        0x{leaf_hash},")
        w("    )")
        w("        .unwrap();")
    w("}")
    w("")

# Negative cases from the three-leaf tree (vector 5), leaf 1.
vec = d["scriptPubKey"][5]
tree_leaves = sorted(leaves(vec["given"]["scriptTree"]), key=lambda l: l["id"])
leaf, leaf_hash, cb = tree_leaves[1], vec["intermediary"]["leafHashes"][1], vec["expected"]["scriptPathControlBlocks"][1]
key = vec["intermediary"]["tweakedPubkey"]
flipped_parity = f"{int(cb[:2], 16) ^ 1:02x}" + cb[2:]
wrong_sibling = cb[:66] + f"{int(cb[66:68], 16) ^ 1:02x}" + cb[68:]
wrong_internal_key = cb[:2] + d["scriptPubKey"][4]["given"]["internalPubkey"] + cb[66:]
truncated_path = cb[:-64]
other_key = d["scriptPubKey"][6]["intermediary"]["tweakedPubkey"]

w("#[test]")
w("fn test_bip341_control_block_wrong_parity() {")
w("    let res = check_leaf(")
w(f'        "0x{flipped_parity}",')
w(f'        "0x{leaf["script"]}",')
w(f"        0x{key},")
w(f"        0x{leaf_hash},")
w("    );")
w("    assert_eq!(res.unwrap_err(), Error::TAPROOT_PARITY_MISMATCH);")
w("}")
w("")
for name, bad_cb, bad_key in [
    ("wrong_sibling", wrong_sibling, key),
    ("wrong_internal_key", wrong_internal_key, key),
    ("truncated_path", truncated_path, key),
    ("wrong_output_key", cb, other_key),
]:
    w("#[test]")
    w(f"fn test_bip341_control_block_{name}() {{")
    w("    let res = check_leaf(")
    w(f'        "0x{bad_cb}",')
    w(f'        "0x{leaf["script"]}",')
    w(f"        0x{bad_key},")
    w(f"        0x{leaf_hash},")
    w("    );")
    w("    assert_eq!(res.unwrap_err(), Error::TAPROOT_INVALID_MERKLE_PROOF);")
    w("}")
    w("")

w("#[test]")
w("fn test_bip341_control_block_wrong_script() {")
w(f'    let control_block = hex_to_bytecode(@"0x{cb}");')
w(f'    let script = hex_to_bytecode(@"0x{leaf["script"]}51");')
w(f"    let witness_program: ByteArray = 0x{key}_u256.into();")
w("    let parsed = taproot::parse_control_block(@control_block).unwrap();")
w("    let res = parsed.verify_taproot_leaf(@witness_program, @script);")
w("    assert_eq!(res.unwrap_err(), Error::TAPROOT_INVALID_MERKLE_PROOF);")
w("}")
w("")

# ---- key-path spending ----
k = d["keyPathSpending"][0]
signed = k["auxiliary"]["fullySignedTx"]
utxos = k["given"]["utxosSpent"]


def emit_tx_fn(name, tx_hex, utxo_list):
    w(f"fn {name}() -> EngineTransaction {{")
    w("    let raw_transaction = hex_to_bytecode(")
    w(f'        @"0x{tx_hex}",')
    w("    );")
    w("    let utxo_hints = array![")
    for u in utxo_list:
        w("        UTXO {")
        w(f"            amount: {u['amountSats']},")
        w(f'            pubkey_script: hex_to_bytecode(@"0x{u["scriptPubKey"]}"),')
        w("            block_height: 0,")
        w("        },")
    w("    ];")
    w("    EngineInternalTransactionTrait::deserialize(raw_transaction, 0, utxo_hints)")
    w("}")
    w("")


emit_tx_fn("bip341_transaction", signed, utxos)

w("fn validate_input(transaction: @EngineTransaction, index: u32) -> Result<(), felt252> {")
w("    let utxo = transaction.utxos.at(index);")
w("    let prevout = UTXO {")
w("        amount: *utxo.amount, pubkey_script: utxo.pubkey_script.clone(), block_height: 0,")
w("    };")
w("    validate::validate_transaction_at(transaction, taproot_flags(), prevout, index)")
w("}")
w("")

names = {0: "default", 1: "all", 2: "none", 3: "single", 0x81: "all_anyonecanpay", 0x82: "none_anyonecanpay", 0x83: "single_anyonecanpay"}
for sp in k["inputSpending"]:
    idx, ht = sp["given"]["txinIndex"], sp["given"]["hashType"]
    w("#[test]")
    w(f"fn test_bip341_key_path_input_{idx}_sighash_{names[ht]}() {{")
    w("    let transaction = bip341_transaction();")
    w(f"    validate_input(@transaction, {idx}).unwrap();")
    w("}")
    w("")

# Negative: one satoshi off in another input's amount changes sha_amounts for SIGHASH_DEFAULT.
bad_utxos = [dict(u) for u in utxos]
bad_utxos[0]["amountSats"] += 1
emit_tx_fn("bip341_transaction_wrong_amount", signed, bad_utxos)
w("#[test]")
w("fn test_bip341_key_path_wrong_prevout_amount() {")
w("    let transaction = bip341_transaction_wrong_amount();")
w("    assert_eq!(validate_input(@transaction, 4).unwrap_err(), Error::TAPROOT_INVALID_SIG);")
w("}")
w("")

# Negative: flip one bit in the signature of input 4 (SIGHASH_DEFAULT, 64-byte signature).
sig = next(sp for sp in k["inputSpending"] if sp["given"]["txinIndex"] == 4)["expected"]["witness"][0]
assert len(sig) == 128 and signed.count(sig) == 1
bad_sig = sig[:-2] + f"{int(sig[-2:], 16) ^ 1:02x}"
emit_tx_fn("bip341_transaction_wrong_signature", signed.replace(sig, bad_sig), utxos)
w("#[test]")
w("fn test_bip341_key_path_wrong_signature() {")
w("    let transaction = bip341_transaction_wrong_signature();")
w("    assert_eq!(validate_input(@transaction, 4).unwrap_err(), Error::TAPROOT_INVALID_SIG);")
w("    // The other inputs are unaffected.")
w("    validate_input(@transaction, 3).unwrap();")
w("}")

open(dst, "w").write("\n".join(out) + "\n")
print("wrote", dst, len(out), "lines")
