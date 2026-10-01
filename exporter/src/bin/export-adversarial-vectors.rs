//! Prints one-transaction chains that are validly signed but each break one rule the prover
//! enforces outside script validation, together with the nearest variants that are allowed.
//!
//! Tampering with an existing signed transaction cannot test these rules, because the signature
//! check would fail first. Here the transactions are signed after being built, so script
//! validation accepts every one of them.

use ark::bitcoin::absolute::LockTime;
use ark::bitcoin::consensus::encode::serialize_hex;
use ark::bitcoin::hashes::Hash;
use ark::bitcoin::key::{Keypair, TapTweak};
use ark::bitcoin::secp256k1::{Message, Secp256k1};
use ark::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use ark::bitcoin::transaction::Version;
use ark::bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use serde_json::json;

const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

struct Case {
	name: &'static str,
	comment: &'static str,
	/// "ok", or the name of the prover error expected.
	expect: &'static str,
	version: i32,
	lock_time: u32,
	sequence: u32,
	anchor_amount: u64,
	output_amount: u64,
}

impl Case {
	fn base(name: &'static str, comment: &'static str, expect: &'static str) -> Self {
		Case {
			name, comment, expect,
			version: 3,
			lock_time: 0,
			sequence: 0,
			anchor_amount: 10_000,
			output_amount: 10_000,
		}
	}
}

fn main() {
	let cases = [
		Case {
			output_amount: 10_001,
			..Case::base(
				"signed_inflation",
				"The output is one satoshi more than the input. Script validation accepts it.",
				"INFLATION",
			)
		},
		Case {
			output_amount: 9_900,
			..Case::base(
				"signed_fee_paying",
				"Outputs below the input amount are allowed: the difference is a miner fee.",
				"ok",
			)
		},
		Case {
			anchor_amount: MAX_MONEY,
			output_amount: MAX_MONEY + 1,
			..Case::base(
				"signed_output_above_max_money",
				"An output above 21 million bitcoin.",
				"INVALID_AMOUNT",
			)
		},
		Case {
			anchor_amount: MAX_MONEY + 1,
			..Case::base(
				"signed_anchor_above_max_money",
				"An anchor amount above 21 million bitcoin.",
				"INVALID_AMOUNT",
			)
		},
		Case {
			lock_time: 800_000,
			sequence: 0xffff_fffe,
			..Case::base(
				"signed_absolute_locktime",
				"A lock time on a non-final input cannot be judged without the chain height.",
				"ABSOLUTE_LOCKTIME",
			)
		},
		Case {
			lock_time: 800_000,
			sequence: 0xffff_ffff,
			..Case::base(
				"signed_locktime_on_final_input",
				"A lock time has no effect when the input is final.",
				"ok",
			)
		},
		Case {
			version: 2,
			sequence: 144,
			..Case::base(
				"signed_relative_locktime",
				"A BIP-68 relative lock time of 144 blocks.",
				"RELATIVE_LOCKTIME",
			)
		},
		Case {
			version: 2,
			sequence: 0x0040_0001,
			..Case::base(
				"signed_relative_locktime_time_based",
				"A BIP-68 relative lock time of one 512-second unit.",
				"RELATIVE_LOCKTIME",
			)
		},
		Case {
			version: 2,
			sequence: 0x8000_0090,
			..Case::base(
				"signed_relative_locktime_disabled",
				"The disable flag switches BIP-68 off for the input.",
				"ok",
			)
		},
		Case {
			version: 1,
			sequence: 144,
			..Case::base(
				"signed_relative_locktime_version_1",
				"BIP-68 does not apply to version 1 transactions.",
				"ok",
			)
		},
		Case {
			version: 2,
			sequence: 0x0040_0000,
			..Case::base(
				"signed_relative_locktime_zero",
				"A relative lock time of zero is always satisfied.",
				"ok",
			)
		},
	];

	let secp = Secp256k1::new();
	let keypair = Keypair::from_seckey_slice(&secp, &[0x11; 32]).expect("valid secret key");
	let (internal_key, _) = keypair.x_only_public_key();
	let script_pubkey = ScriptBuf::new_p2tr(&secp, internal_key, None);
	let signing_key = keypair.tap_tweak(&secp, None).to_keypair();
	let anchor_point = OutPoint::new(Txid::from_byte_array([0x22; 32]), 1);

	let chains = cases.iter().map(|case| {
		let anchor_txout = TxOut {
			value: Amount::from_sat(case.anchor_amount),
			script_pubkey: script_pubkey.clone(),
		};
		let mut tx = Transaction {
			version: Version(case.version),
			lock_time: LockTime::from_consensus(case.lock_time),
			input: vec![TxIn {
				previous_output: anchor_point,
				script_sig: ScriptBuf::new(),
				sequence: Sequence(case.sequence),
				witness: Witness::new(),
			}],
			output: vec![TxOut {
				value: Amount::from_sat(case.output_amount),
				script_pubkey: script_pubkey.clone(),
			}],
		};
		let sighash = SighashCache::new(&tx)
			.taproot_key_spend_signature_hash(
				0, &Prevouts::All(&[anchor_txout.clone()]), TapSighashType::Default,
			)
			.expect("valid sighash inputs");
		let message = Message::from_digest(sighash.to_byte_array());
		let signature = secp.sign_schnorr_no_aux_rand(&message, &signing_key);
		tx.input[0].witness = Witness::from_slice(&[signature.as_ref()]);

		json!({
			"name": case.name,
			"comment": case.comment,
			"expect": case.expect,
			"anchor": {
				"txid": anchor_point.txid.to_string(),
				"vout": anchor_point.vout,
				"amount_sat": case.anchor_amount,
				"script_pubkey": script_pubkey.to_hex_string(),
			},
			"transactions": [{ "hex": serialize_hex(&tx), "output_index": 0 }],
		})
	}).collect::<Vec<_>>();

	println!("{}", serde_json::to_string_pretty(&chains).expect("serializable"));
}
