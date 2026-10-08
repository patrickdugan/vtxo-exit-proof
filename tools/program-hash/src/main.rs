//! Computes the program hash that the Stwo bootloader puts in a proof's public output, from the
//! `*.executable.json` that `scarb build` writes.
//!
//!     program-hash <executable.json> [pedersen|poseidon|blake]
//!
//! This reimplements `compute_program_hash_chain` from starkware-libs/proving-utils
//! (crates/cairo-program-runner-lib/src/hints/program_hash.rs): the hash covers
//! `[bootloader_version, main, number of builtins, builtin names..., bytecode...]`, where `main`
//! and the builtins are those of the executable's "Bootloader" entry point. With no hash function
//! given, all three are printed.

use starknet_crypto::{pedersen_hash, poseidon_hash_many, Felt};
use starknet_types_core::hash::Blake2Felt252;

const BOOTLOADER_VERSION: u64 = 0;

// Scarb writes bytecode as hex, with a minus sign for values it prints as negative.
fn felt_from_hex(text: &str) -> Felt {
	let parse = |t: &str| Felt::from_hex(t).unwrap_or_else(|e| panic!("bad felt {text}: {e}"));
	match text.strip_prefix('-') {
		Some(magnitude) => Felt::ZERO - parse(magnitude),
		None => parse(text),
	}
}

fn main() {
	let args: Vec<String> = std::env::args().collect();
	let path = args.get(1).expect("usage: program-hash <executable.json> [pedersen|poseidon|blake]");
	let executable: serde_json::Value =
		serde_json::from_reader(std::fs::File::open(path).expect("readable executable"))
			.expect("valid JSON");

	let entrypoint = executable["entrypoints"]
		.as_array()
		.expect("entrypoints")
		.iter()
		.find(|e| e["kind"] == "Bootloader")
		.expect("a Bootloader entry point");
	let main = entrypoint["offset"].as_u64().expect("offset");
	let builtins: Vec<Felt> = entrypoint["builtins"]
		.as_array()
		.expect("builtins")
		.iter()
		.map(|b| Felt::from_bytes_be_slice(b.as_str().expect("builtin name").as_bytes()))
		.collect();
	let bytecode: Vec<Felt> = executable["program"]["bytecode"]
		.as_array()
		.expect("bytecode")
		.iter()
		.map(|v| felt_from_hex(v.as_str().expect("hex felt")))
		.collect();

	let mut data = vec![Felt::from(BOOTLOADER_VERSION), Felt::from(main), Felt::from(builtins.len())];
	data.extend(builtins);
	data.extend(bytecode);

	let pedersen = || {
		// h(len, h(data[0], h(..., h(data[n-2], data[n-1])))) with the length first.
		let mut chain = vec![Felt::from(data.len())];
		chain.extend(data.iter().copied());
		chain.into_iter().rev().reduce(|acc, x| pedersen_hash(&x, &acc)).expect("non-empty")
	};
	let poseidon = || poseidon_hash_many(&data);
	let blake = || Blake2Felt252::encode_felt252_data_and_calc_blake_hash(&data);

	match args.get(2).map(String::as_str) {
		Some("pedersen") => println!("{:#x}", pedersen()),
		Some("poseidon") => println!("{:#x}", poseidon()),
		Some("blake") => println!("{:#x}", blake()),
		Some(other) => panic!("unknown hash function {other}"),
		None => {
			println!("pedersen {:#x}", pedersen());
			println!("poseidon {:#x}", poseidon());
			println!("blake    {:#x}", blake());
		}
	}
}
