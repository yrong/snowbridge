# Switch BEEFY from ECDSA to leanXMSS

Run from `contracts` with Foundry 1.10.1 and uv. The script creates and stops
its own local Anvil node. It needs no wallet or external RPC.

```sh
FOUNDRY_PROFILE=production forge build test/xmss/BeefyClientXMSS.sol src/BeefyClient.sol
uv run test/xmss/handover.py
```

The bridge may stop during the switch, so each validator set has one key type.
The commitment and MMR leaf formats do not change.

1. The last ECDSA set signs a leaf whose next authority root commits to XMSS keys.
   The unmodified `BeefyClient` verifies and stores it.
2. `BeefyClientXMSS` copies that set, the MMR root and the block number from the
   old client. Deployment reverts before the old client reaches the first XMSS set.
3. The first XMSS set signs the next commitment. The new client checks 103 signatures
   selected by Fiat-Shamir, then stores the following XMSS set.

`submitFiatShamir` is the only way to update the client. 103 signatures do not fit in
one transaction, so the relayer calls it three times with up to 35 signatures each. The
calls need no waiting period. The last one applies the commitment. Progress is kept
per sender, so another account cannot make a batch fail by submitting part of it first.
Unfinished submissions stay in storage.

Each set has 320 synthetic validators and 214 claimed signers. All 214 XMSS validators
sign, but only the 103 sampled ECDSA validators do. The XMSS leaf index must equal the
block number. The test rejects a valid signature at the wrong leaf, a wrong signer, a
wrong membership path, a signer outside the sample, an empty batch, a repeated batch
and an altered MMR leaf.

On Anvil 1.10.1 with Amsterdam rules, the XMSS handover used 18.77M gas and the last
ECDSA handover used 3.68M gas with 103 Fiat-Shamir signatures. Deploying
`BeefyClientXMSS` used 14.23M gas.

This is a local feasibility test with synthetic keys and MMR data. It does not cover
the Gateway upgrade, the runtime change, a signing domain or durable signing history.
Never sign different messages at the same leaf of one key.

The [leanXMSS verifier initcode](https://github.com/ethereum/lean-xmss/blob/58a2b86475946f5d0bce7545176193f5cce332e5/evm/bytecode/leanxmss_initcode.hex)
is included under the MIT license. The client checks its runtime code hash.
