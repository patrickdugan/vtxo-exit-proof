# vtxo-exit-proof

A STARK proof that the exit transaction chain of an Ark VTXO is valid Bitcoin, checkable by
someone who does not run Ark software.

Experimental and unaudited. Read [Status and limits](#status-and-limits) before relying on it.

## What a proof says

A VTXO in [bark](https://gitlab.com/ark-bitcoin/bark) is the output of a chain of transactions
that are signed but not broadcast. The chain is rooted at an on-chain output, the VTXO's
*anchor*. If the owner broadcasts the chain, the VTXO becomes an ordinary UTXO.

The public statement of a proof is:

- the anchor: txid, output index, amount and scriptPubKey;
- the VTXO: txid, output index, amount and scriptPubKey (its outpoint is bark's `VtxoId`);
- the number of transactions, *n*.

The proof establishes that there are transactions T1 … Tn such that:

1. each has exactly one input; T1 spends the anchor and each later one spends the stated output
   of the one before it;
2. each input passes Bitcoin script validation against the output it spends, under the script
   flags mainnet consensus enforces (P2SH, DERSIG, NULLDUMMY, CLTV, CSV, WITNESS, TAPROOT);
3. no transaction creates money: outputs sum to at most the input, and every amount is within
   the 21 million bitcoin range;
4. no transaction has to wait: an absolute lock time is only allowed on a final input, and a
   BIP-68 relative lock time must be zero or disabled;
5. each transaction passes Bitcoin's standalone checks: it does not spend the null outpoint,
   and its size without witness data, times four, fits in a block;
6. the VTXO is the stated output of Tn, with the txid computed inside the program from the
   transaction that was validated.

Script validation is done by [Shinigami](https://github.com/starkware-bitcoin/shinigami), a
Bitcoin Script engine in Cairo. bark's own test suite runs the same transactions through
libbitcoinkernel; here that check happens inside the proof.

## What a proof does not say

A verifier has to establish these separately:

- **The anchor is real.** The proof takes the anchor's amount and script as given. Check on
  chain that the anchor outpoint exists with exactly that amount and script, and is unspent.
- **Nothing in the chain has been spent another way.** A VTXO can be forfeited in a round, spent
  out of round to someone else, or swept by the server after expiry. Those are competing
  transactions that this proof cannot see.
- **The VTXO has not expired** under the Ark server's rules.
- **Who controls the VTXO.** The statement gives its scriptPubKey and nothing about its keys or
  script tree.

Two more caveats about the proof system itself:

- Scarb's documentation says of the prover: "Soundness of the proof is not yet guaranteed by
  Stwo, use at your own risk!"
- The proof is succinct, but I have not established that it hides the transactions. Do not
  treat it as zero-knowledge.

## How it works

| Part | What it does |
| --- | --- |
| `exporter/` (Rust) | Turns a bark `Vtxo` and its anchor transaction into the signed exit transactions, using `ark-lib` 0.7.1. It runs bark's own validation first and checks every link. |
| `prover/` (Cairo) | `verify_exit_chain` applies the rules above and returns the statement. `main` is the executable that gets proven. |
| `tools/` | Test generators, a reader for a proof's public claim, and a tampering check. |
| `vectors/` | bark's six VTXO test vectors as exit chains, eleven validly signed rule-breaking cases, and the Cairo argument files for each. |

The prover depends on [a fork of Shinigami](https://github.com/patrickdugan/shinigami/tree/taproot-provable)
(branch `taproot-provable`, commit `1547fab`). Upstream Shinigami at `7e8c05d` could not be used
as it was:

- its signature checks and SHA-256 went through Starknet syscalls, which a standalone proof
  does not cover. The fork adds secp256k1 arithmetic in pure Cairo and uses a pure-Cairo SHA-256;
- Taproot script-path verification was a set of stubs. The fork implements the leaf hash, the
  Merkle path and the output-key check;
- the Taproot signature message had defects that made every key-path spend fail. The fork fixes
  them and tests against the BIP-341 wallet test vectors.

## Measurements

Scarb 2.19.6, WSL2 Ubuntu 24.04 on an AMD Ryzen AI 9 365 (20 threads), with 15.5 GB of RAM plus
swap.

| Chain | Transactions | Cairo steps | Prove | Verify | Proof size |
| --- | --- | ---: | ---: | ---: | ---: |
| `board` | 1 key path | 794,246 | 70 s | 0.3 s | 15.2 MB |
| `round1` | 2 key path, 1 script path | 3,423,026 | 118 s | 0.3 s | 15.0 MB |
| `arkoor3` | 4 key path, 1 script path | 5,010,928 | 140 s | 0.3 s | 15.0 MB |

Verification took 0.27 to 0.33 s in all runs but one, which took 1.7 s. Proving time is not
stable on this machine: a later run of `board` took 334 s. The prover filled the
15.5 GB of RAM in every run and was killed without swap, so I do not have a clean memory
figure. Most steps go to SHA-256, not to the curve arithmetic.

## Checking a proof

`scarb verify` only says that a proof is valid for the claim stored inside it. A proof is
meaningful only if three things in that claim are what you expect:

```bash
cd prover
scarb verify --proof-file proof.json
python3 ../tools/read_proof.py proof.json \
    --bootloader 78b9adc9d8cee5a3e4836919c2377d8dd3529bcd2265415f3868996b60e94812 \
    --program-hash 0x15f8c30a8befb8ef7c14ee8945af13645139ab7ee7a128e2826e11a196ef37b \
    --chain chain.json
```

- **Bootloader.** Scarb proves a small fixed program that runs the executable. The value above
  is the SHA-256 of that program as it appears in the proofs made here.
- **Program hash.** Identifies the executable that ran. The value above is for this source, the
  Shinigami commit above and Scarb 2.19.6. I read it from the proofs; I have not recomputed it
  independently from the compiled executable. Three proofs of this program agree on it and a
  proof of a different program carries a different one.
- **Statement.** The anchor and VTXO you care about. Then check the anchor on chain.

`tools/tamper_proof.py proof.json` changes a proof in fifteen places, including the statement,
the program hash and the bootloader, and checks that each change is rejected.

## Reproducing

Needs Linux or macOS for proving (`scarb prove` is not available on Windows; WSL2 works), Scarb
2.19.6, Rust, and Python 3. Scarb fetches the Shinigami fork at the pinned commit.

```bash
scripts/regenerate.sh              # export vectors, regenerate tests and argument files
(cd prover && scarb test)          # 33 tests
scripts/prove.sh board             # prove, verify, and check the claim
```

## Tests

- **Shinigami fork**, 298 tests: its existing suite on the new arithmetic; the secp256k1 module
  compared against the Starknet syscall implementation on the same inputs; the BIP-340 vectors;
  the BIP-341 wallet test vectors (script trees, control blocks, and all seven key-path spends
  through the engine); and bark's exit chains with thirteen tampered variants.
- **Prover**, 33 tests: the six bark chains must produce the expected statement; fifteen
  tampered chains must fail with a specific error; eleven validly signed transactions test the
  rules outside script validation; and one test covers the size limit. One of the signed
  transactions outputs more than its input: script validation alone accepts it and rule 3
  rejects it.
- **Proofs**: the three chains in the table were proven and verified, their claims read back
  and matched, and `tools/tamper_proof.py` rejected 15 of 15 changes.

## Status and limits

- Nothing here has been audited. The secp256k1 module in the Shinigami fork is new code.
- The Shinigami changes are not upstream.
- Only single-input chains are supported, which is what bark's exit transactions are.
- The fork is not a complete Taproot validator: `OP_CHECKSIGADD` is not dispatched and the code
  separator position is a byte offset instead of an opcode count. bark's exit chains use neither.
- A chain that needs a timelock to pass is rejected, not proven with a condition attached.
- Block-level limits are not checked beyond the size rule. A transaction whose outputs carry
  more signature operations than a block allows would pass.
- The statement reveals the anchor and the VTXO outpoints.

## License

MIT.
