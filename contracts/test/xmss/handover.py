# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-keys==0.8.0", "py-lean-pq==0.24.0b1", "web3==7.14.0"]
# ///
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Snowfork <contact@snowfork.com>

"""Move BEEFY from ECDSA to leanXMSS without a pause, on a private Amsterdam Anvil node."""

import json
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import py_lean_pq as pq
from eth_keys import keys as ecdsa
from web3 import Web3
from web3.exceptions import ContractCustomError, ContractLogicError

HERE = Path(__file__).resolve().parent
N = 320
QUORUM = N - (N - 1) // 3
FS_SAMPLE = 103
# Signatures per transaction, by validator set. The mixed set has both key types.
BATCHES = {"ecdsa": 103, "mixed": 52, "xmss": 35}
GAS_LIMIT = 2**24
keccak = Web3.keccak


def levels(keys):
    tree = [[keccak(key) for key in keys]]
    while len(tree[-1]) > 1:
        row = tree[-1]
        parents = [keccak(a + b) for a, b in zip(row[::2], row[1::2])]
        # Substrate promotes a trailing unpaired node without hashing it.
        if len(row) % 2:
            parents.append(row[-1])
        tree.append(parents)
    return tree


def path(tree, index):
    siblings = []
    for row in tree[:-1]:
        if (index ^ 1) < len(row):
            siblings.append(row[index ^ 1])
        index //= 2
    return siblings


def leaf_hash(leaf):
    return keccak(struct.pack("<BI32sQI32s32s", *leaf))


def mmr_root(leaf, proof, order):
    node = leaf_hash(leaf)
    for i, sibling in enumerate(proof):
        node = keccak(sibling + node if order >> i & 1 else node + sibling)
    return node


def reject(call, error):
    try:
        call.call({"gas": GAS_LIMIT})
    except ContractCustomError as exc:
        assert exc.data == Web3.to_hex(keccak(text=error + "()")[:4]), exc.data
        return
    raise AssertionError(f"expected {error}")


def receipt(w3, tx):
    result = w3.eth.wait_for_transaction_receipt(tx)
    assert result.status == 1, tx.hex()
    return result


def seed(set_id, i):
    return keccak(b"BEEFY test" + struct.pack("<QI", set_id, i))


def validator_set(kind, set_id, block):
    """The validators of a set and their keys. XMSS keys can sign at `block` and the next one."""
    signers, keys = [], []
    for i in range(N):
        if kind == "xmss" or (kind == "mixed" and i % 2):
            signer = pq.XmssSecretKey.from_seed_pruned(seed(set_id, i), block, block + 1)
            keys.append(signer.public_key)
        else:
            signer = ecdsa.PrivateKey(seed(set_id, i))
            keys.append(signer.public_key.to_canonical_address())
        signers.append(signer)
    assert len(set(keys)) == N
    tree = levels(keys)
    return (set_id, N, tree[-1][0]), signers, keys, tree


def sign(signer, digest, block):
    if isinstance(signer, ecdsa.PrivateKey):
        v, r, s = signer.sign_msg_hash(digest).vrs
        return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v + 27])
    return signer.sign(digest + bytes(8), block)


def commit(block, set_id, future, leaf, proof, order, extra=()):
    """Build the commitment whose MMR leaf carries the next set's key root."""
    new_leaf = (
        leaf["version"],
        block - 1,
        Web3.to_bytes(hexstr=leaf["parentHash"]),
        *future,
        Web3.to_bytes(hexstr=leaf["parachainHeadsRoot"]),
    )
    root = mmr_root(new_leaf, proof, order)
    payload = [*extra, (b"mh", root)]
    # A SCALE compact length below 64 is one byte.
    encoded = b"".join(id_ + bytes([len(data) << 2]) + data for id_, data in payload)
    digest = keccak(bytes([len(payload) << 2]) + encoded + struct.pack("<IQ", block, set_id))
    return (block, set_id, payload), digest, root, new_leaf


def selected(sample):
    return [i for i in range(N) if sample[i // 256] >> (i % 256) & 1]


def submit(w3, call):
    tx = call.transact({"gas": GAS_LIMIT})
    result = receipt(w3, tx)
    size = len(w3.eth.get_transaction(tx)["input"])
    if result.gasUsed < size * 64:
        raise RuntimeError("Missing Amsterdam calldata floor. Use Anvil 1.10.1.")
    print(f"{call.fn_name:20} {size:>7,} bytes  {result.gasUsed:>10,} gas")
    return result.gasUsed


def deploy(w3, name, *args):
    out = HERE.parents[1] / f"out/{name}.sol/{name}.json"
    artifact = json.loads(out.read_text())
    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"]["object"])
    call = factory.constructor(*args)
    result = receipt(w3, call.transact({"gas": call.estimate_gas()}))
    print(f"{name} deployment: {result.gasUsed:,} gas")
    return w3.eth.contract(address=result.contractAddress, abi=artifact["abi"]).functions


def switch(w3):
    w3.eth.default_account = w3.eth.accounts[0]
    params = json.loads((HERE.parent / "data/beefy-commitment.json").read_text())["params"]
    block = params["commitment"]["blockNumber"]
    first = params["commitment"]["validatorSetID"]
    leaf = params["leaf"]
    proof = [Web3.to_bytes(hexstr=h) for h in params["leafProof"]]
    order = (1 << len(proof)) - 1

    code = bytes.fromhex((HERE / "leanxmss_initcode.hex").read_text())
    tx = w3.eth.send_transaction({"data": code, "gas": GAS_LIMIT})
    verifier = receipt(w3, tx).contractAddress

    sets = [validator_set(kind, first + i, block + i) for i, kind in enumerate(BATCHES)]
    previous = validator_set("ecdsa", first - 1, block)[0]
    old = deploy(w3, "BeefyClient", 128, 12, 20, FS_SAMPLE, block - 1, previous, sets[0][0])
    try:
        deploy(w3, "BeefyClientXMSS", old.address, old.address)
    except ContractLogicError as exc:
        assert "wrong leanXMSS verifier" in str(exc), exc
    else:
        raise AssertionError("accepted a wrong verifier")
    # Deployed once, before any set announces an XMSS key.
    client = deploy(w3, "BeefyClientXMSS", verifier, old.address)
    assert tuple(client.currentValidatorSet().call()[:3]) == previous
    assert tuple(client.nextValidatorSet().call()[:3]) == sets[0][0]
    assert client.latestBeefyBlock().call() == block - 1

    sets.append(validator_set("xmss", first + len(sets), block + len(sets)))
    for i, (kind, batch) in enumerate(BATCHES.items()):
        future = sets[i + 1][0]
        root = handover(
            w3, old, client, kind, batch, sets[i], future, block + i, leaf, proof, order
        )
        proof, order = [root], 0


def handover(w3, old, client, kind, batch, active, future, block, leaf, proof, order):
    """Have the active set sign the leaf with the future set's root. Returns the new MMR root."""
    signing, signers, keys, tree = active
    # The mixed set signs a payload with another entry before the MMR root.
    extra = [(b"aa", b"other")] if kind == "mixed" else []
    link = (leaf, proof, order, extra)
    commitment, digest, root, new_leaf = commit(block, signing[0], future, *link)
    bits = [(1 << min(256, max(0, QUORUM - i))) - 1 for i in range(0, N, 256)]
    assert client.computeCommitmentHash(commitment).call() == digest

    def validator(i, message=digest):
        return (i, keys[i], sign(signers[i], message, block), path(tree, i))

    def remaining():
        return selected(client.remainingSample(commitment, bits).call())

    def send(proofs, candidate=new_leaf):
        return client.submitFiatShamir(commitment, bits, proofs, candidate, proof, order)

    # One claimed signer below the quorum, and a claimed signer past the end of the set.
    for bad, error in (
        ([bits[0] >> 1, bits[1]], "InvalidBitfield"),
        ([bits[0], 1 << (N % 256)], "InvalidBitfieldPadding"),
    ):
        reject(client.remainingSample(commitment, bad), error)
    for payload, error in (
        ([(b"aa", root)], "CommitmentNotRelevant"),
        ([(b"mh", root[:31])], "InvalidMMRRootLength"),
    ):
        unusable = (*commitment[:2], payload)
        call = client.submitFiatShamir(unusable, bits, [], new_leaf, proof, order)
        reject(call, error)
    if kind == "ecdsa":
        # Both clients must pick the same sample, also with an extra payload entry.
        for payload in (commitment[2], [(b"aa", b"other"), *commitment[2]]):
            args = ((*commitment[:2], payload), bits)
            expected = old.createFiatShamirFinalBitfield(*args).call()
            assert client.remainingSample(*args).call() == expected
        # A fully signed handover to a set that is not newer. An XMSS key must not sign twice here.
        repeat, message, _, old_leaf = commit(block, signing[0], signing, *link)
        chosen = selected(client.remainingSample(repeat, bits).call())
        proofs = [validator(i, message) for i in chosen]
        call = client.submitFiatShamir(repeat, bits, proofs, old_leaf, proof, order)
        reject(call, "InvalidMMRLeaf")

    sample = remaining()
    assert len(sample) == FS_SAMPLE
    i = sample[0]
    first = validator(i)
    if kind == "xmss":
        # Valid signature on the right message, but at a different one-time leaf.
        wrong_leaf = signers[i].sign(digest + bytes(8), block + 1)
        pq.xmss_verify(keys[i], digest + bytes(8), wrong_leaf)
        reject(send([(i, keys[i], wrong_leaf, first[3])]), "InvalidSignature")
    peer = next(j for j in sample[1:] if type(signers[j]) is type(signers[i]))
    reject(send([(*first[:2], validator(peer)[2], first[3])]), "InvalidSignature")
    reject(send([(*first[:3], path(tree, sample[1]))]), "InvalidValidatorProof")
    # A valid ECDSA signature by a key outside the set, and a key of neither length.
    outsider = ecdsa.PrivateKey(seed(0, 0))
    address = outsider.public_key.to_canonical_address()
    reject(send([(i, address, sign(outsider, digest, block), first[3])]), "InvalidValidatorProof")
    reject(send([(i, keys[i] + b"\0", *first[2:])]), "InvalidValidatorProof")
    unsampled = next(i for i in range(QUORUM) if i not in sample)
    reject(send([validator(unsampled)]), "InvalidValidatorProof")
    reject(send([]), "InvalidValidatorProofLength")

    # Another account submits part of the first batch. The relayer's sample must not change.
    receipt(w3, send([first]).transact({"from": w3.eth.accounts[1], "gas": GAS_LIMIT}))
    assert remaining() == sample

    gas = 0
    batches = [[validator(i) for i in sample[k : k + batch]] for k in range(0, FS_SAMPLE, batch)]
    for part in batches[:-1]:
        gas += submit(w3, send(part))
        reject(send(part), "InvalidValidatorProof")
        assert client.latestBeefyBlock().call() == block - 1
    assert remaining() == sample[-len(batches[-1]) :]
    # Progress must not carry over to another commitment or another set of claimed signers.
    other = (*commitment[:2], [(b"mh", keccak(root))])
    more = [bits[0] | 1 << QUORUM, bits[1]]
    for args in ((other, bits), (commitment, more)):
        assert len(selected(client.remainingSample(*args).call())) == FS_SAMPLE
    altered = (*new_leaf[:5], signing[2], new_leaf[6])
    reject(send(batches[-1], altered), "InvalidMMRLeafProof")
    gas += submit(w3, send(batches[-1]))
    reject(send([]), "StaleCommitment")
    reject(client.remainingSample(commitment, bits), "StaleCommitment")

    assert client.latestBeefyBlock().call() == block
    assert client.latestMMRRoot().call() == root
    assert client.verifyMMRLeafProof(leaf_hash(new_leaf), proof, order).call()
    assert not client.verifyMMRLeafProof(leaf_hash(altered), proof, order).call()
    assert tuple(client.currentValidatorSet().call()[:3]) == signing
    assert tuple(client.nextValidatorSet().call()[:3]) == future
    print(f"{kind} set: {len(sample)} of {QUORUM} signatures checked, {gas:,} gas")
    return root


def main():
    with tempfile.TemporaryDirectory() as work:
        ipc = str(Path(work) / "anvil.ipc")
        node = subprocess.Popen(
            [
                "anvil",
                "--hardfork",
                "amsterdam",
                "--enable-tx-gas-limit",
                "--port",
                "0",
                "--ipc",
                ipc,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            w3 = Web3(Web3.IPCProvider(ipc))
            for _ in range(100):
                if node.poll() is not None:
                    raise RuntimeError("Anvil exited during startup")
                if Path(ipc).exists() and w3.is_connected():
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("Anvil did not start")
            switch(w3)
        finally:
            node.terminate()
            node.wait()


if __name__ == "__main__":
    main()
