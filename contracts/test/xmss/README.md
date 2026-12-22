# BEEFY migration from ECDSA to leanXMSS

Run from `contracts` with Foundry 1.10.1, uv and the Rust toolchain for
[yrong/polkadot-sdk#68](https://github.com/yrong/polkadot-sdk/pull/68).
Pass the path to the SDK checkout. The tested SDK revision is
[`26234e112b1`](https://github.com/yrong/polkadot-sdk/commit/26234e112b1bcb572dcca5022a00c87a3dde2a65).

```sh
FOUNDRY_PROFILE=production forge build test/xmss/BeefyClientXMSS.sol src/BeefyClient.sol
uv run test/xmss/handover.py /path/to/polkadot-sdk
```

The harness builds the SDK with `xmss-experimental` and compiles `sign.rs` against
those libraries. It creates fresh in-memory keys and starts a private Anvil node.
It needs no wallet or external RPC. Only public fixtures leave the Rust process.

## Trust and handovers

Each synthetic set has 320 authorities. The same 214 signers per round span both
bitfield words. Rust verifies ownership, signs each vote, checks the signatures and
advances the SDK reference client through all three rounds. Python independently
checks the 642 XMSS signatures and rebuilds the ECDSA and XMSS authority trees.

1. The Ethereum client starts with the trusted ECDSA address root of set 12766.
   It verifies 214 ordered ECDSA membership proofs and signatures on a dual-signed
   commitment. The matching MMR leaf supplies the ID and size of set 12767.
   The signed `xm` entry supplies that set's XMSS root. The MMR leaf still contains
   the ECDSA address root.
2. The deployer models consumer governance. It can permanently disable ECDSA
   bootstrap. The test checks the cutoff before bootstrap on a separate deployment,
   then enables it on both bootstrapped clients.
3. Sets 12767 and 12768 sign with XMSS alone. Both clients verify the same
   commitments and install the same successors. The interactive path checks one
   initial signature and 30 sampled after a 128-block PREVRANDAO delay. The
   Fiat-Shamir path draws 93 positions once and checks three batches of 31. Only
   the final batch updates the MMR root and authority set.

The SCALE commitment contains exactly two ordered 32-byte entries, `mh` for the
MMR root and `xm` for the queued XMSS keys. ECDSA and sampling use the ordinary
commitment hash. The harness cross-checks this hash and the Fiat-Shamir sample
against `BeefyClient`. The XMSS message uses the SDK's provisional domain and
the synthetic relay-chain genesis hash. The signature leaf index must equal
the absolute block number.

```text
keccak256("BEEFY/vote/1" || genesis_hash || SCALE(commitment)) || "BEEFYVT1"
```

The tests reject malformed payloads, altered roots, invalid MMR leaves, a wrong
genesis hash, a valid signature at the wrong height, duplicate signers and stale
or incomplete batches. They also retry a reverted final transaction.

## Local measurements

One run on Anvil 1.10.1 with Amsterdam rules, Solidity 0.8.34 and the production
compiler profile. Fresh keys and sampling can change the totals slightly.

| Operation | First handover gas | Second handover gas |
|---|---:|---:|
| Interactive initial | 453,900 | 453,989 |
| Capture PREVRANDAO | 128,892 | 128,892 |
| Interactive final | 5,481,368 | 5,471,128 |
| **Interactive total** | **6,064,160** | **6,054,009** |
| Fiat-Shamir initial | 5,645,208 | 5,645,208 |
| Fiat-Shamir batch | 5,637,016 | 5,637,016 |
| Fiat-Shamir final | 5,608,344 | 5,573,528 |
| **Fiat-Shamir total** | **16,890,568** | **16,855,752** |

One-time bootstrap used **7,371,672 gas** in a 115,066-byte signed transaction.
The largest XMSS transaction was 88,090 bytes. Bootstrap and each handover
transaction passed with a gas limit of 2²⁴ and stayed below 128 KiB. The table
excludes bootstrap, deployment and negative tests.

**Deployment needs separate validation.** Anvil accepted the client deployment
at its estimated 25,419,093 gas. A separate attempt capped at 2²⁴ failed.
These results establish local interoperability only. The SDK signer loses its
keys on restart, and the demo supplies synthetic session and MMR data.

The [leanXMSS verifier initcode](https://github.com/ethereum/lean-xmss/blob/58a2b86475946f5d0bce7545176193f5cce332e5/evm/bytecode/leanxmss_initcode.hex)
is included under the MIT license. The client checks its runtime code hash.
