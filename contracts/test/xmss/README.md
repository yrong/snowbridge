# Interactive and batched Fiat-Shamir BEEFY with leanXMSS

Run from `contracts` with Foundry 1.10.1 and uv. The script creates and stops
its own local Anvil node. It needs no wallet or external RPC.

```sh
FOUNDRY_PROFILE=production forge build test/xmss/BeefyClientXMSS.sol src/BeefyClient.sol
uv run test/xmss/handover.py
```

The prototype checks two consecutive handovers with fresh XMSS keys for each
validator set. Each authority leaf commits to a 40-byte public key. The first
commitment authenticates the queued set through an MMR leaf. The second uses
those keys to sign the next commitment. Neither step needs a separate signature
over the next key.

Each commitment contains a single MMR root. Validators sign the commitment hash
padded on the right with eight zeros. The XMSS leaf index must equal the
absolute relay-chain block number. Pruning keeps the key small without requiring
the verifier to know the session start.

The harness uses synthetic one-block sessions and takes the first path's
sibling hashes from `beefy-commitment.json`. In each session 214 of 320 validators
sign the same commitment for both paths. The participant indices span both
bitfield words. Each path runs on a separate deployment.

## Three-transaction Fiat-Shamir handover

The prototype uses 93 signatures for the 320-validator experiment. The harness
checks that the sample matches `BeefyClient` configured with the same threshold.
It uses one membership proof per signer.

1. `submitFiatShamirInitial` checks the claimed quorum, draws the sample once,
   verifies 31 signatures and stores the commitment digest and remaining bitmap.
2. `submitFiatShamirBatch` verifies another 31 and clears those positions.
3. `submitFiatShamirFinal` requires all remaining signatures and checks the
   MMR leaf proof before rotating the set and publishing the root.

The relayer chooses batch sizes and can repeat the middle step. Each sender
has one pending sample. Starting over replaces that sender's progress. A failed
final transaction can be retried. A competing update can make the commitment
stale. The harness tests these cases, duplicate signers and invalid proofs.

## Local measurements

Anvil 1.10.1 with Amsterdam rules, production compiler profile. The table
covers successful handover transactions and excludes deployment and test calls.

| Call | First signed transaction size | First handover gas | Second handover gas |
|---|---:|---:|---:|
| Initial | 87,930 B | 5,634,968 | 5,634,968 |
| Batch | 87,802 B | 5,626,776 | 5,626,776 |
| Final | 87,226 B | 5,589,912 | 5,567,384 |
| **Fiat-Shamir total** | | **16,851,656** | **16,829,128** |

The second handover uses a shorter MMR proof. Each transaction fits the
128 KiB size check and a gas limit of 2²⁴. The interactive path checks one
initial signature and 30 sampled via PREVRANDAO. It used about 6.05M gas per
handover. Fiat-Shamir avoids the randomness wait and costs about 2.8 times
as much in this fixture.

The [leanXMSS verifier initcode](https://github.com/ethereum/lean-xmss/blob/58a2b86475946f5d0bce7545176193f5cce332e5/evm/bytecode/leanxmss_initcode.hex)
is included under the MIT license. The client checks its runtime code hash.

This is a local feasibility test. Production would need authenticated XMSS
authority roots, a signing domain, and durable leaf allocation across validator
restarts and failover. Never sign different messages at the same leaf of one key.
