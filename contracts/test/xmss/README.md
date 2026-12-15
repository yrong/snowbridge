# Interactive BEEFY with leanXMSS

Run from `contracts` with Foundry 1.10.1 and uv. The script creates and stops
its own local Anvil node. It needs no wallet or external RPC.

```sh
FOUNDRY_PROFILE=production forge build test/xmss/BeefyClientXMSS.sol
uv run test/xmss/handover.py
```

This prototype keeps BEEFY's two-phase sampling and replaces the authority
addresses with leanXMSS public keys. Each Merkle leaf commits to a distinct
40-byte key. The signed message is the BEEFY commitment hash padded on the
right with eight zeros. The test reuses the MMR path in `beefy-commitment.json`
and recalculates the root for the synthetic next authority set.

The harness creates 600 test keys pruned to one XMSS leaf each. It signs
with 401 keys, checks one signature in the initial transaction and verifies
the 31 signatures selected by PREVRANDAO in the final transaction. It then
checks both authority sets, the MMR root, the block number and ticket removal.

With Amsterdam rules, a fresh client and the production compiler profile,
the three transaction receipts used 449,171, 128,716 and 5,745,560 gas.
The 6,323,447 total excludes deployments. Anvil 1.8.6 reported Amsterdam but
charged the older calldata floor on this test.

The [leanXMSS verifier initcode](https://github.com/ethereum/lean-xmss/blob/58a2b86475946f5d0bce7545176193f5cce332e5/evm/bytecode/leanxmss_initcode.hex)
is included under the MIT license. The client checks its runtime code hash.

This is a local feasibility test. Production would need authenticated XMSS
authority roots, a signing domain, and durable leaf allocation across validator
restarts and failover. Never sign different messages at the same leaf of one key.
