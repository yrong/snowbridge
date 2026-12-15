# Interactive BEEFY with leanXMSS

Run from `contracts` with Foundry 1.10.1 and uv. The script creates and stops
its own local Anvil node. It needs no wallet or external RPC.

```sh
FOUNDRY_PROFILE=production forge build test/xmss/BeefyClientXMSS.sol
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
sibling hashes from `beefy-commitment.json`. In each session 401 of 600 validators
sign. The contract checks one initial signature and 31 signatures selected by
PREVRANDAO. The test also rejects the previous set's membership proof and a
valid signature made at the wrong leaf.

On Anvil 1.10.1 with Amsterdam rules and the production compiler profile the
handovers used 6.32M and 6.30M gas, excluding deployment. The second MMR
proof is shorter. Anvil 1.8.6 charged the older calldata floor on this test.

The [leanXMSS verifier initcode](https://github.com/ethereum/lean-xmss/blob/58a2b86475946f5d0bce7545176193f5cce332e5/evm/bytecode/leanxmss_initcode.hex)
is included under the MIT license. The client checks its runtime code hash.

This is a local feasibility test. Production would need authenticated XMSS
authority roots, a signing domain, and durable leaf allocation across validator
restarts and failover. Never sign different messages at the same leaf of one key.
