#!/usr/bin/env python3
"""Generate prover/src/tests.cairo and the Cairo argument files from exported exit chains.

usage: gen_prover_tests.py <bark.json> <adversarial.json or -> <tests.cairo> <args-dir>
"""
import copy
import json
import os
import sys

import btctx

bark_path, adv_path, dst, args_dir = sys.argv[1:5]
chains = json.load(open(bark_path))
adversarial = json.load(open(adv_path)) if adv_path != "-" else []
os.makedirs(args_dir, exist_ok=True)


def internal_txid(display_hex):
    """u256 of a txid as the engine holds it: the digest bytes as a big-endian integer."""
    return int(bytes.fromhex(display_hex)[::-1].hex(), 16)


# ---------------------------------------------------------------- Cairo Serde encoding
def ser_bytes(b):
    words = [b[i:i + 31] for i in range(0, len(b) - len(b) % 31, 31)]
    pending = b[len(words) * 31:]
    return [len(words)] + [int.from_bytes(x, "big") for x in words] + [int.from_bytes(pending, "big"), len(pending)]


def ser_output(o):
    t = internal_txid(o["txid"])
    return [t & ((1 << 128) - 1), t >> 128, o["vout"], o["amount_sat"]] + ser_bytes(bytes.fromhex(o["script_pubkey"]))


def ser_chain(c):
    felts = ser_output(c["anchor"]) + [len(c["transactions"])]
    for t in c["transactions"]:
        felts += ser_bytes(bytes.fromhex(t["hex"])) + [t["output_index"]]
    return felts


for c in chains + adversarial:
    with open(os.path.join(args_dir, c["name"] + ".json"), "w") as f:
        json.dump([hex(x) for x in ser_chain(c)], f)

# ---------------------------------------------------------------- Cairo tests
out = []
w = out.append
w("// Generated from the exit chains exported from bark's VTXO test vectors (ark-lib 0.7.1)")
w("// and from validly signed transactions built to break one rule each.")
w("")
w("use shinigami_engine::engine::EngineImpl;")
w("use shinigami_engine::errors::Error as ScriptError;")
w("use shinigami_engine::hash_cache::HashCacheImpl;")
w("use shinigami_engine::transaction::{EngineInternalTransactionTrait, UTXO};")
w("use shinigami_utils::bytecode::hex_to_bytecode;")
w("use crate::{")
w("    Error, ExitChain, ExitTransaction, Output, Statement, check_size, consensus_flags,")
w("    verify_exit_chain,")
w("};")
w("")
w("// Runs Bitcoin script validation alone on the first transaction of a chain, without the")
w("// other checks of `verify_exit_chain`.")
w("fn script_validation_only(chain: ExitChain) -> Result<(), felt252> {")
w("    let ExitChain { anchor, transactions } = chain;")
w("    let amount: i64 = anchor.amount.try_into().unwrap();")
w("    let utxo = UTXO { amount, pubkey_script: anchor.script_pubkey.clone(), block_height: 0 };")
w("    let transaction = EngineInternalTransactionTrait::deserialize(")
w("        transactions.at(0).raw.clone(), 0, array![utxo],")
w("    );")
w("    let hash_cache = HashCacheImpl::new(@transaction);")
w("    let mut engine = EngineImpl::new(")
w("        @anchor.script_pubkey, @transaction, 0, consensus_flags(), amount, @hash_cache,")
w("    )?;")
w("    engine.execute()?;")
w("    Result::Ok(())")
w("}")
w("")
w("fn output(txid: u256, vout: u32, amount: u64, script_pubkey_hex: ByteArray) -> Output {")
w("    Output { txid, vout, amount, script_pubkey: hex_to_bytecode(@script_pubkey_hex) }")
w("}")
w("")
w("fn transaction(raw_hex: ByteArray, output_index: u32) -> ExitTransaction {")
w("    ExitTransaction { raw: hex_to_bytecode(@raw_hex), output_index }")
w("}")
w("")


def emit_output(o, indent, trailing=","):
    w(f"{indent}output(")
    w(f"{indent}    0x{internal_txid(o['txid']):064x},")
    w(f"{indent}    {o['vout']},")
    w(f"{indent}    {o['amount_sat']},")
    w(f'{indent}    "0x{o["script_pubkey"]}",')
    w(f"{indent}){trailing}")


def emit_chain_fn(fn_name, c):
    w(f"fn {fn_name}() -> ExitChain {{")
    w("    ExitChain {")
    w("        anchor:")
    emit_output(c["anchor"], "            ")
    if c["transactions"]:
        w("        transactions: array![")
        for t in c["transactions"]:
            w(f'            transaction("0x{t["hex"]}", {t["output_index"]}),')
        w("        ],")
    else:
        w("        transactions: array![],")
    w("    }")
    w("}")
    w("")


def expect_error(test_name, comment, fn_name, error):
    w(f"// {comment}")
    w("#[test]")
    w(f"fn {test_name}() {{")
    w(f"    assert_eq!(verify_exit_chain({fn_name}()).unwrap_err(), {error});")
    w("}")
    w("")


by_name = {c["name"]: c for c in chains}
for c in chains:
    emit_chain_fn(f"{c['name']}_chain", c)
    w("#[test]")
    w(f"fn test_{c['name']}() {{")
    w(f"    let statement = verify_exit_chain({c['name']}_chain()).unwrap();")
    w("    let expected = Statement {")
    w("        anchor:")
    emit_output(c["anchor"], "            ")
    w("        vtxo:")
    emit_output(c["vtxo"], "            ")
    w(f"        transaction_count: {len(c['transactions'])},")
    w("    };")
    w("    assert_eq!(statement, expected);")
    w("}")
    w("")

# ---- tampering with real chains ----
base = by_name["arkoor3"]  # five transactions: key path, key path, script path, key path, key path


def variant(name, comment, error, fn, source=base):
    c = copy.deepcopy(source)
    fn(c)
    emit_chain_fn(f"{name}_chain", c)
    expect_error(f"test_{name}", comment, f"{name}_chain", error)


def flip_hex(h, byte_index=-1):
    b = bytearray(bytes.fromhex(h))
    b[byte_index] ^= 1
    return b.hex()


def mutate_tx(c, index, fn):
    tx = btctx.parse(c["transactions"][index]["hex"])
    fn(tx)
    c["transactions"][index]["hex"] = btctx.serialize(tx).hex()


def flip_witness(item):
    def apply(tx):
        b = bytearray(tx["vin"][0]["witness"][item])
        b[-1] ^= 1
        tx["vin"][0]["witness"][item] = bytes(b)
    return apply


variant("empty", "A chain needs at least one transaction.", "Error::EMPTY_CHAIN",
        lambda c: c.update(transactions=[]))
variant("wrong_anchor_txid", "The first transaction must spend the stated anchor.", "Error::BROKEN_LINK",
        lambda c: c["anchor"].update(txid=flip_hex(c["anchor"]["txid"])))
variant("wrong_anchor_vout", "The first transaction must spend the stated anchor output.", "Error::BROKEN_LINK",
        lambda c: c["anchor"].update(vout=c["anchor"]["vout"] + 1))
variant("wrong_anchor_amount", "The first signature commits to the anchor's amount.", "ScriptError::TAPROOT_INVALID_SIG",
        lambda c: c["anchor"].update(amount_sat=c["anchor"]["amount_sat"] + 1))
variant("wrong_anchor_script", "The first signature must verify under the anchor's output key.", "ScriptError::TAPROOT_INVALID_SIG",
        lambda c: c["anchor"].update(script_pubkey=by_name["board"]["anchor"]["script_pubkey"]))
variant("missing_transaction", "Leaving out a transaction breaks the chain.", "Error::BROKEN_LINK",
        lambda c: c["transactions"].pop(2))
variant("swapped_transactions", "Transactions must be in spending order.", "Error::BROKEN_LINK",
        lambda c: c["transactions"].insert(3, c["transactions"].pop(4)))
variant("wrong_output_index", "Each transaction must spend the output the previous step named.", "Error::BROKEN_LINK",
        lambda c: c["transactions"][0].update(output_index=0))
variant("output_index_out_of_range", "The named output must exist.", "Error::OUTPUT_INDEX",
        lambda c: c["transactions"][-1].update(output_index=7))
variant("wrong_key_path_signature", "A flipped bit in a key-path signature deep in the chain.", "ScriptError::TAPROOT_INVALID_SIG",
        lambda c: mutate_tx(c, 3, flip_witness(0)))
variant("wrong_preimage", "A flipped bit in the hash-lock preimage of the leaf transaction.", "ScriptError::VERIFY_FAILED",
        lambda c: mutate_tx(c, 2, flip_witness(1)))
variant("wrong_control_block", "A flipped bit in the leaf transaction's control block.", "ScriptError::TAPROOT_INVALID_MERKLE_PROOF",
        lambda c: mutate_tx(c, 2, flip_witness(3)))


def bump_output(tx):
    tx["vout"][0]["value"] += 1


variant("inflated_unsigned", "Raising an output above the input amount.", "Error::INFLATION",
        lambda c: mutate_tx(c, 0, bump_output), source=by_name["board"])


def second_input(tx):
    tx["vin"].append(copy.deepcopy(tx["vin"][0]))


variant("two_inputs", "Exit transactions have exactly one input.", "Error::INPUT_COUNT",
        lambda c: mutate_tx(c, 0, second_input), source=by_name["board"])
variant("null_anchor", "The null outpoint is what a coinbase input references; it is not an output.",
        "Error::NULL_PREVOUT", lambda c: c["anchor"].update(txid="00" * 32, vout=0xFFFFFFFF),
        source=by_name["board"])

w("// A transaction's serialization without witness may be at most a quarter of the block weight.")
w("#[test]")
w("fn test_check_size() {")
w("    assert!(check_size(0).is_ok());")
w("    assert!(check_size(1000000).is_ok());")
w("    assert_eq!(check_size(1000001).unwrap_err(), Error::OVERSIZE);")
w("}")
w("")

# ---- validly signed transactions that break one rule each ----
for c in adversarial:
    emit_chain_fn(f"{c['name']}_chain", c)
    w(f"// {c['comment']}")
    w("#[test]")
    w(f"fn test_{c['name']}() {{")
    if c["expect"] == "ok":
        w(f"    verify_exit_chain({c['name']}_chain()).unwrap();")
    else:
        w("    // The transaction is validly signed, so script validation alone accepts it.")
        w(f"    script_validation_only({c['name']}_chain()).unwrap();")
        w(f"    assert_eq!(verify_exit_chain({c['name']}_chain()).unwrap_err(), Error::{c['expect']});")
    w("}")
    w("")

while out and out[-1] == "":
    out.pop()
open(dst, "w").write("\n".join(out) + "\n")
print("wrote", dst, len(out), "lines;", len(chains) + len(adversarial), "argument files in", args_dir)
