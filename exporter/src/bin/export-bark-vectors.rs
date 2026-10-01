//! Prints the exit chains of bark's own VTXO test vectors as JSON.

use ark::test_util::VTXO_VECTORS;
use serde::Serialize;
use vtxo_exit_export::ExitChain;

#[derive(Serialize)]
struct NamedChain {
	name: &'static str,
	#[serde(flatten)]
	chain: ExitChain,
}

fn main() {
	let v = &*VTXO_VECTORS;
	let vectors = [
		("board", &v.board_vtxo, &v.anchor_tx),
		("arkoor_htlc_out", &v.arkoor_htlc_out_vtxo, &v.anchor_tx),
		("arkoor2", &v.arkoor2_vtxo, &v.anchor_tx),
		("round1", &v.round1_vtxo, &v.round_tx),
		("round2", &v.round2_vtxo, &v.round_tx),
		("arkoor3", &v.arkoor3_vtxo, &v.round_tx),
	];

	let chains = vectors.into_iter().map(|(name, vtxo, anchor_tx)| {
		let chain = ExitChain::from_vtxo(vtxo, anchor_tx)
			.unwrap_or_else(|e| panic!("vector {name}: {e}"));
		NamedChain { name, chain }
	}).collect::<Vec<_>>();

	println!("{}", serde_json::to_string_pretty(&chains).expect("serializable"));
}
