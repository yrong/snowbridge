# Move BEEFY from ECDSA to leanXMSS

Run from `contracts` with Foundry 1.10.1 and uv. The script creates and stops
its own local Anvil node. It needs no wallet or external RPC.

```sh
FOUNDRY_PROFILE=production forge build src/BeefyClientXMSS.sol src/BeefyClient.sol
uv run test/xmss/handover.py
```

`BeefyClientXMSS` accepts both key types, so the bridge does not have to stop. The
validator set root commits to each key: an ECDSA leaf hashes a 20-byte address and an
XMSS leaf hashes a 40-byte key. The client reads the type from the proven key and needs
no switch date. The commitment and MMR leaf formats do not change.

1. `BeefyClientXMSS` is deployed while all sets still use ECDSA. It copies the current
   and next sets, the MMR root and the block number from the unmodified `BeefyClient`.
2. An ECDSA set signs a leaf that carries the key root of a mixed set, in which every
   second validator has an XMSS key.
3. The mixed set hands over to an XMSS set, and that set hands over to another one.

`submitFiatShamir` is the only way to update the client. It checks 103 signatures
selected by Fiat-Shamir. For XMSS they do not fit in one transaction, so the relayer
calls it three times with up to 35 signatures each. The calls need no waiting period.
The last one applies the commitment. Progress is kept per sender, so another account
cannot make a batch fail by submitting part of it first. Unfinished submissions stay
in storage.

Each set has 320 synthetic validators and 214 claimed signers. The script signs only
for the validators it submits. The XMSS leaf index must equal the block number. The test
rejects a valid signature at the wrong leaf, a signature by another signer, a key that is
not in the set, a wrong membership path, a signer outside the sample, an empty batch, a
repeated batch and an altered MMR leaf. It also rejects a wrong verifier, too few claimed
signers, padding bits, a payload without a valid MMR root and a next set that is not newer.
For the ECDSA set, both clients must select the same signatures. The mixed set signs a
payload with an extra entry, which the client accepts. After each handover, the script
calls `verifyMMRLeafProof` as the Gateway does and checks both the original and altered
leaves.

Gas on Anvil 1.10.1 with Amsterdam rules:

| Signing set | Transactions | Gas |
|---|---:|---:|
| ECDSA | 1 | 4.52M |
| Mixed | 2 | 11.37M |
| XMSS | 3 | 19.20M |

Deploying `BeefyClientXMSS` used 16.60M gas.

This is a local feasibility test with synthetic keys and MMR data. It does not cover
the Gateway upgrade, message proofs, the runtime change, a signing domain or durable
signing history. Never sign different messages at the same leaf of one key.

The [leanXMSS verifier initcode](https://github.com/ethereum/lean-xmss/blob/58a2b86475946f5d0bce7545176193f5cce332e5/evm/bytecode/leanxmss_initcode.hex)
is included under the MIT license. The client checks its runtime code hash.
