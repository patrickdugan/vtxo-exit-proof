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
const MAX_SHORT_STRING_LEN: usize = 31;

// Scarb writes bytecode as hex, with a minus sign for values it prints as negative.
fn felt_from_hex(text: &str) -> Result<Felt, String> {
	let parse = |t: &str| {
		if t.is_empty() || t.starts_with('-') || t.starts_with('+') {
			return Err(format!("bad felt {text}"));
		}
		Felt::from_hex(t).map_err(|e| format!("bad felt {text}: {e}"))
	};
	match text.strip_prefix('-') {
		Some(magnitude) => Ok(Felt::ZERO - parse(magnitude)?),
		None => parse(text),
	}
}

fn builtin_to_felt(name: &str) -> Result<Felt, String> {
	let bytes = name.as_bytes();
	if bytes.is_empty() || bytes.len() > MAX_SHORT_STRING_LEN || !name.is_ascii() {
		return Err(format!("invalid Cairo short-string builtin name: {name:?}"));
	}
	Ok(Felt::from_bytes_be_slice(bytes))
}

fn extract_program_data(executable: &serde_json::Value) -> Result<Vec<Felt>, String> {
	let entrypoints = executable
		.get("entrypoints")
		.and_then(|v| v.as_array())
		.ok_or_else(|| "missing entrypoints array".to_string())?;
	let entrypoint = entrypoints
		.iter()
		.find(|e| e.get("kind").and_then(|k| k.as_str()) == Some("Bootloader"))
		.ok_or_else(|| "missing Bootloader entry point".to_string())?;
	let main = entrypoint
		.get("offset")
		.and_then(|v| v.as_u64())
		.ok_or_else(|| "missing or invalid Bootloader offset".to_string())?;
	let builtins_arr = entrypoint
		.get("builtins")
		.and_then(|v| v.as_array())
		.ok_or_else(|| "missing builtins array".to_string())?;
	let mut builtins = Vec::with_capacity(builtins_arr.len());
	for b in builtins_arr {
		let name = b.as_str().ok_or_else(|| "builtin name must be a string".to_string())?;
		builtins.push(builtin_to_felt(name)?);
	}
	let bytecode_arr = executable
		.get("program")
		.and_then(|p| p.get("bytecode"))
		.and_then(|v| v.as_array())
		.ok_or_else(|| "missing program.bytecode array".to_string())?;
	if bytecode_arr.is_empty() {
		return Err("program.bytecode must not be empty".to_string());
	}
	let mut bytecode = Vec::with_capacity(bytecode_arr.len());
	for v in bytecode_arr {
		let hex = v.as_str().ok_or_else(|| "bytecode entry must be a hex string".to_string())?;
		bytecode.push(felt_from_hex(hex)?);
	}

	let mut data = Vec::with_capacity(3 + builtins.len() + bytecode.len());
	data.push(Felt::from(BOOTLOADER_VERSION));
	data.push(Felt::from(main));
	data.push(Felt::from(builtins.len()));
	data.extend(builtins);
	data.extend(bytecode);
	Ok(data)
}

fn pedersen_program_hash(data: &[Felt]) -> Felt {
	// h(len, h(data[0], h(..., h(data[n-2], data[n-1])))) with the length first.
	let mut chain = Vec::with_capacity(data.len() + 1);
	chain.push(Felt::from(data.len()));
	chain.extend_from_slice(data);
	chain.into_iter().rev().reduce(|acc, x| pedersen_hash(&x, &acc)).expect("non-empty")
}

fn run() -> Result<(), String> {
	let args: Vec<String> = std::env::args().collect();
	let path = args
		.get(1)
		.ok_or_else(|| "usage: program-hash <executable.json> [pedersen|poseidon|blake]".to_string())?;
	let file = std::fs::File::open(path).map_err(|e| format!("cannot open {path}: {e}"))?;
	let executable: serde_json::Value =
		serde_json::from_reader(file).map_err(|e| format!("invalid JSON: {e}"))?;
	let data = extract_program_data(&executable)?;

	let pedersen = || pedersen_program_hash(&data);
	let poseidon = || poseidon_hash_many(&data);
	let blake = || Blake2Felt252::encode_felt252_data_and_calc_blake_hash(&data);

	match args.get(2).map(String::as_str) {
		Some("pedersen") => println!("{:#x}", pedersen()),
		Some("poseidon") => println!("{:#x}", poseidon()),
		Some("blake") => println!("{:#x}", blake()),
		Some(other) => return Err(format!("unknown hash function {other}")),
		None => {
			println!("pedersen {:#x}", pedersen());
			println!("poseidon {:#x}", poseidon());
			println!("blake    {:#x}", blake());
		}
	}
	Ok(())
}

fn main() {
	if let Err(err) = run() {
		eprintln!("error: {err}");
		std::process::exit(1);
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::json;

	#[test]
	fn rejects_oversized_or_non_ascii_builtin_names() {
		assert!(builtin_to_felt("output").is_ok());
		assert!(builtin_to_felt("").is_err());
		assert!(builtin_to_felt(&"a".repeat(32)).is_err());
		assert!(builtin_to_felt("pedersen\u{00e9}").is_err());
	}

	#[test]
	fn rejects_malformed_or_signed_malformed_felts() {
		assert_eq!(felt_from_hex("0x1").unwrap(), Felt::ONE);
		assert_eq!(felt_from_hex("-0x1").unwrap(), Felt::ZERO - Felt::ONE);
		assert!(felt_from_hex("--0x1").is_err());
		assert!(felt_from_hex("+0x1").is_err());
		assert!(felt_from_hex("").is_err());
		assert!(felt_from_hex("-").is_err());
	}

	#[test]
	fn extracts_valid_and_rejects_empty_bytecode() {
		let valid = json!({
			"entrypoints": [{"kind": "Bootloader", "offset": 4, "builtins": ["output"]}],
			"program": {"bytecode": ["0x1", "-0x2"]}
		});
		let data = extract_program_data(&valid).unwrap();
		assert_eq!(data.len(), 6);
		let blake = Blake2Felt252::encode_felt252_data_and_calc_blake_hash(&data);
		assert_ne!(blake, Felt::ZERO);

		let empty = json!({
			"entrypoints": [{"kind": "Bootloader", "offset": 0, "builtins": []}],
			"program": {"bytecode": []}
		});
		assert!(extract_program_data(&empty).is_err());
	}
}
