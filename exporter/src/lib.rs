//! Exports the exit transaction chain of a bark VTXO.
//!
//! A VTXO is the output of a chain of pre-signed transactions rooted at an on-chain output, its
//! chain anchor. [`ExitChain::from_vtxo`] returns those transactions fully signed and in order,
//! together with the anchor output they start from, so that the chain can be checked as plain
//! Bitcoin transactions by something other than bark.
//!
//! The export says nothing about whether the anchor is confirmed, whether any output of the chain
//! has already been spent, or whether the VTXO has expired.

use ark::bitcoin::consensus::encode::serialize_hex;
use ark::bitcoin::{OutPoint, Transaction, TxOut, Txid};
use ark::vtxo::{Full, VtxoValidationError};
use ark::Vtxo;
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
	#[error("the anchor transaction is {actual}, but the VTXO's chain anchor is in {expected}")]
	AnchorMismatch { expected: Txid, actual: Txid },
	#[error("the VTXO does not validate against its anchor: {0}")]
	Invalid(#[from] VtxoValidationError),
	#[error("the VTXO is missing a signature or an unlock preimage")]
	MissingWitness,
	#[error("exit transaction {index} has {inputs} inputs, expected exactly one")]
	UnexpectedInputCount { index: usize, inputs: usize },
	#[error("exit transaction {index} does not spend the previous output of the chain")]
	BrokenLink { index: usize },
	#[error("the exit chain does not end in the VTXO's own output")]
	WrongFinalOutput,
}

/// A transaction output together with the outpoint that identifies it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Output {
	/// Transaction id, in the usual display (reversed) byte order.
	pub txid: String,
	pub vout: u32,
	pub amount_sat: u64,
	/// The scriptPubKey as hex.
	pub script_pubkey: String,
}

impl Output {
	fn new(outpoint: OutPoint, txout: &TxOut) -> Self {
		Output {
			txid: outpoint.txid.to_string(),
			vout: outpoint.vout,
			amount_sat: txout.value.to_sat(),
			script_pubkey: txout.script_pubkey.to_hex_string(),
		}
	}
}

/// One transaction of the exit chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExitTransaction {
	/// The fully signed transaction, consensus-serialized with its witness, as hex.
	pub hex: String,
	/// The output that the next transaction spends, or the VTXO itself for the last one.
	pub output_index: u32,
}

/// The exit chain of a VTXO: every transaction from its on-chain anchor down to its own output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExitChain {
	/// The on-chain output spent by the first transaction.
	pub anchor: Output,
	pub transactions: Vec<ExitTransaction>,
	/// The VTXO's own output. Its outpoint is the VTXO id.
	pub vtxo: Output,
}

impl ExitChain {
	/// Builds the exit chain of `vtxo`.
	///
	/// `anchor_tx` must be the transaction containing the VTXO's chain anchor. The VTXO is
	/// validated with bark's own rules first, and the result is checked link by link.
	pub fn from_vtxo(vtxo: &Vtxo<Full>, anchor_tx: &Transaction) -> Result<Self, ExportError> {
		let anchor_point = vtxo.chain_anchor();
		// `Vtxo::validate` takes this as a precondition and does not check it.
		let anchor_txid = anchor_tx.compute_txid();
		if anchor_txid != anchor_point.txid {
			return Err(ExportError::AnchorMismatch {
				expected: anchor_point.txid,
				actual: anchor_txid,
			});
		}
		vtxo.validate(anchor_tx)?;
		if !vtxo.has_all_witnesses() {
			return Err(ExportError::MissingWitness);
		}
		// `validate` checks that the anchor's vout is in range; guard defensively against panics.
		let anchor_txout = anchor_tx
			.output
			.get(anchor_point.vout as usize)
			.ok_or(ExportError::BrokenLink { index: 0 })?;

		let mut transactions = Vec::new();
		let mut prev_point = anchor_point;
		let mut prev_txout = anchor_txout.clone();
		for (index, item) in vtxo.transactions().enumerate() {
			if item.tx.input.len() != 1 {
				return Err(ExportError::UnexpectedInputCount {
					index,
					inputs: item.tx.input.len(),
				});
			}
			if item.tx.input[0].previous_output != prev_point {
				return Err(ExportError::BrokenLink { index });
			}
			let output_index = u32::try_from(item.output_idx)
				.map_err(|_| ExportError::BrokenLink { index })?;
			prev_txout = item.tx.output.get(item.output_idx)
				.ok_or(ExportError::BrokenLink { index })?
				.clone();
			prev_point = OutPoint::new(item.tx.compute_txid(), output_index);
			transactions.push(ExitTransaction { hex: serialize_hex(&item.tx), output_index });
		}

		if transactions.is_empty() || prev_point != vtxo.point() || prev_txout != vtxo.txout() {
			return Err(ExportError::WrongFinalOutput);
		}

		Ok(ExitChain {
			anchor: Output::new(anchor_point, anchor_txout),
			transactions,
			vtxo: Output::new(prev_point, &prev_txout),
		})
	}
}

#[cfg(all(test, feature = "bark-vectors"))]
mod tests {
	use super::*;
	use ark::test_util::VTXO_VECTORS;

	#[test]
	fn exports_bark_vectors_and_rejects_wrong_anchor_tx() {
		let v = &*VTXO_VECTORS;
		let chain = ExitChain::from_vtxo(&v.board_vtxo, &v.anchor_tx).expect("valid board export");
		assert!(!chain.transactions.is_empty());

		let err = ExitChain::from_vtxo(&v.board_vtxo, &v.round_tx).unwrap_err();
		assert!(matches!(err, ExportError::AnchorMismatch { .. }));
	}
}
