// Checks the exit transaction chain of an Ark VTXO.
//
// A VTXO is the output of a chain of transactions that have been signed but not broadcast,
// rooted at an on-chain output called its anchor. This program takes the anchor output and the
// transactions, and checks that the chain could be mined as it stands: every transaction spends
// the previous output of the chain and passes Bitcoin script validation, run by the Shinigami
// engine. It returns the anchor and the VTXO's own output, which become the public statement of
// a proof of this program's execution.
//
// What a proof does not establish, and a verifier must check elsewhere:
// - that the anchor output exists on chain with the stated amount and script, and is unspent;
// - that no output along the chain has been spent by a different transaction;
// - that the VTXO has not expired under the Ark server's rules.

use shinigami_engine::engine::EngineImpl;
use shinigami_engine::flags::ScriptFlags;
use shinigami_engine::hash_cache::HashCacheImpl;
use shinigami_engine::transaction::{EngineInternalTransactionTrait, EngineTransaction, UTXO};
use shinigami_utils::hash::double_sha256;

// The largest amount Bitcoin allows, in satoshis.
const MAX_MONEY: u64 = 2100000000000000;
// nSequence value that makes an input final regardless of nLockTime.
const SEQUENCE_FINAL: u32 = 0xffffffff;
// BIP-68: when this bit of nSequence is set, the input has no relative lock time.
const SEQUENCE_LOCKTIME_DISABLE_FLAG: u32 = 0x80000000;
// BIP-68: the low 16 bits of nSequence hold the relative lock time.
const SEQUENCE_LOCKTIME_RANGE: u32 = 0x10000;
// The output index of the null outpoint, which only a coinbase input may reference.
const NULL_VOUT: u32 = 0xffffffff;
// A transaction's serialization without witness data, weighted by four, must fit in a block.
const MAX_BLOCK_WEIGHT: u32 = 4000000;
const WITNESS_SCALE_FACTOR: u32 = 4;

pub mod Error {
    pub const EMPTY_CHAIN: felt252 = 'Exit chain has no transactions';
    pub const NULL_PREVOUT: felt252 = 'Input spends the null outpoint';
    pub const OVERSIZE: felt252 = 'Transaction is too large';
    pub const INVALID_AMOUNT: felt252 = 'Amount out of range';
    pub const INPUT_COUNT: felt252 = 'Transaction must have one input';
    pub const BROKEN_LINK: felt252 = 'Input does not spend chain';
    pub const OUTPUT_INDEX: felt252 = 'Output index out of range';
    pub const INFLATION: felt252 = 'Outputs exceed input amount';
    pub const ABSOLUTE_LOCKTIME: felt252 = 'Transaction has a lock time';
    pub const RELATIVE_LOCKTIME: felt252 = 'Input has a relative lock time';
}

// A transaction output and the outpoint that identifies it.
#[derive(Drop, Clone, Debug, PartialEq, Serde)]
pub struct Output {
    // The transaction id as the big-endian integer of the double-SHA256 digest. This is the
    // byte order used inside transactions, the reverse of how txids are usually displayed.
    pub txid: u256,
    pub vout: u32,
    pub amount: u64,
    pub script_pubkey: ByteArray,
}

#[derive(Drop, Serde)]
pub struct ExitTransaction {
    // The transaction, consensus-serialized with its witness.
    pub raw: ByteArray,
    // The output spent by the next transaction, or the VTXO itself for the last one.
    pub output_index: u32,
}

#[derive(Drop, Serde)]
pub struct ExitChain {
    pub anchor: Output,
    pub transactions: Array<ExitTransaction>,
}

// What the program establishes: `transaction_count` transactions lead from `anchor` to `vtxo`,
// and each is valid given the output it spends.
#[derive(Drop, Debug, PartialEq, Serde)]
pub struct Statement {
    pub anchor: Output,
    pub vtxo: Output,
    pub transaction_count: u32,
}

// The script verification flags that Bitcoin consensus enforces on mainnet.
fn consensus_flags() -> u32 {
    ScriptFlags::ScriptBip16.into()
        | ScriptFlags::ScriptVerifyDERSignatures.into()
        | ScriptFlags::ScriptStrictMultiSig.into()
        | ScriptFlags::ScriptVerifyCheckLockTimeVerify.into()
        | ScriptFlags::ScriptVerifyCheckSequenceVerify.into()
        | ScriptFlags::ScriptVerifyWitness.into()
        | ScriptFlags::ScriptVerifyTaproot.into()
}

fn check_amount(amount: u64) -> Result<(), felt252> {
    if amount > MAX_MONEY {
        return Result::Err(Error::INVALID_AMOUNT);
    }
    Result::Ok(())
}

// Bitcoin's size rule for a single transaction, given the size of its serialization without
// witness data.
fn check_size(stripped_size: u32) -> Result<(), felt252> {
    if stripped_size > MAX_BLOCK_WEIGHT / WITNESS_SCALE_FACTOR {
        return Result::Err(Error::OVERSIZE);
    }
    Result::Ok(())
}

// Checks the parts of transaction validity that script validation does not cover, for a
// transaction whose single input spends `prevout`.
fn check_transaction(transaction: @EngineTransaction, prevout: @Output) -> Result<(), felt252> {
    // Only a coinbase input references the null outpoint, and a coinbase spends nothing.
    if *prevout.txid == 0 && *prevout.vout == NULL_VOUT {
        return Result::Err(Error::NULL_PREVOUT);
    }
    if transaction.transaction_inputs.len() != 1 {
        return Result::Err(Error::INPUT_COUNT);
    }
    let input = transaction.transaction_inputs.at(0);
    if input.previous_outpoint.txid != prevout.txid || input.previous_outpoint.vout != prevout.vout {
        return Result::Err(Error::BROKEN_LINK);
    }

    // No output may be negative or above the money supply, and together they may not exceed
    // the amount being spent.
    let mut total: u64 = 0;
    let mut error = '';
    for output in transaction.transaction_outputs.span() {
        let value: u64 = match (*output.value).try_into() {
            Option::Some(value) => value,
            Option::None => {
                error = Error::INVALID_AMOUNT;
                break;
            },
        };
        if value > MAX_MONEY {
            error = Error::INVALID_AMOUNT;
            break;
        }
        total += value;
        if total > *prevout.amount {
            error = Error::INFLATION;
            break;
        }
    };
    if error != '' {
        return Result::Err(error);
    }

    // The chain must be valid as it stands, with no waiting. An absolute lock time only applies
    // when the input is not final.
    if *transaction.locktime != 0 && *input.sequence != SEQUENCE_FINAL {
        return Result::Err(Error::ABSOLUTE_LOCKTIME);
    }
    // BIP-68 applies from version 2. Consensus reads the version as unsigned, so every value
    // other than 0 and 1 counts.
    let version = *transaction.version;
    let relative_locktime_applies = version != 0
        && version != 1
        && *input.sequence < SEQUENCE_LOCKTIME_DISABLE_FLAG;
    if relative_locktime_applies && *input.sequence % SEQUENCE_LOCKTIME_RANGE != 0 {
        return Result::Err(Error::RELATIVE_LOCKTIME);
    }

    Result::Ok(())
}

// Checks an exit chain and returns the statement it establishes.
pub fn verify_exit_chain(chain: ExitChain) -> Result<Statement, felt252> {
    let ExitChain { anchor, transactions } = chain;
    if transactions.len() == 0 {
        return Result::Err(Error::EMPTY_CHAIN);
    }
    check_amount(anchor.amount)?;

    let transaction_count = transactions.len();
    let flags = consensus_flags();
    let mut prevout = anchor.clone();
    let mut error = '';
    for exit_transaction in transactions {
        let ExitTransaction { raw, output_index } = exit_transaction;
        let amount: i64 = prevout.amount.try_into().unwrap();
        let utxo = UTXO { amount, pubkey_script: prevout.script_pubkey.clone(), block_height: 0 };
        let transaction = EngineInternalTransactionTrait::deserialize(raw, 0, array![utxo]);

        if let Result::Err(e) = check_transaction(@transaction, @prevout) {
            error = e;
            break;
        }
        // The transaction as it is hashed for its id: re-serialized from what was parsed,
        // without the witness.
        let stripped = transaction.clone().serialize_no_witness();
        if let Result::Err(e) = check_size(stripped.len()) {
            error = e;
            break;
        }

        // Bitcoin script validation of the input against the output it spends.
        let hash_cache = HashCacheImpl::new(@transaction);
        let mut engine = match EngineImpl::new(
            @prevout.script_pubkey, @transaction, 0, flags, amount, @hash_cache,
        ) {
            Result::Ok(engine) => engine,
            Result::Err(e) => {
                error = e;
                break;
            },
        };
        if let Result::Err(e) = engine.execute() {
            error = e;
            break;
        }

        if output_index >= transaction.transaction_outputs.len() {
            error = Error::OUTPUT_INDEX;
            break;
        }
        let output = transaction.transaction_outputs.at(output_index);
        prevout =
            Output {
                // The transaction id is computed here from the transaction that was just
                // validated, so the next transaction can only link to exactly that one.
                txid: double_sha256(@stripped),
                vout: output_index,
                amount: (*output.value).try_into().unwrap(),
                script_pubkey: output.publickey_script.clone(),
            };
    };
    if error != '' {
        return Result::Err(error);
    }

    Result::Ok(Statement { anchor, vtxo: prevout, transaction_count })
}

#[executable]
fn main(chain: ExitChain) -> Statement {
    match verify_exit_chain(chain) {
        Result::Ok(statement) => statement,
        // A failed check aborts the run, so no proof can exist for an invalid chain.
        Result::Err(e) => core::panic_with_felt252(e),
    }
}

#[cfg(test)]
mod tests;
