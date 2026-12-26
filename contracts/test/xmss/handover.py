# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-keys==0.8.0", "py-lean-pq==0.24.0b1", "web3==7.14.0"]
# ///
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Snowfork <contact@snowfork.com>

"""Switch BEEFY from ECDSA to leanXMSS on a private Amsterdam Anvil node."""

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
BATCH = 35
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


def mmr_root(leaf, proof, order):
    node = keccak(struct.pack("<BI32sQI32s32s", *leaf))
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


def xmss_set(set_id, block):
    signers = [
        pq.XmssSecretKey.from_seed_pruned(seed(set_id, i), block, block + 1) for i in range(N)
    ]
    keys = [k.public_key for k in signers]
    assert len(set(keys)) == N
    tree = levels(keys)
    return (set_id, N, tree[-1][0]), signers, keys, tree


def ecdsa_set(set_id):
    signers = [ecdsa.PrivateKey(seed(set_id, i)) for i in range(N)]
    addresses = [k.public_key.to_canonical_address() for k in signers]
    tree = levels(addresses)
    return (set_id, N, tree[-1][0]), signers, addresses, tree


def commit(block, set_id, future, leaf, proof, order):
    """Build the commitment whose MMR leaf carries the next set's key root."""
    new_leaf = (
        leaf["version"],
        block - 1,
        Web3.to_bytes(hexstr=leaf["parentHash"]),
        *future,
        Web3.to_bytes(hexstr=leaf["parachainHeadsRoot"]),
    )
    root = mmr_root(new_leaf, proof, order)
    digest = keccak(b"\x04mh\x80" + root + struct.pack("<IQ", block, set_id))
    return (block, set_id, [(b"mh", root)]), digest, root, new_leaf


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
    last_ecdsa = params["commitment"]["validatorSetID"]
    first_xmss = last_ecdsa + 1
    leaf = params["leaf"]
    proof = [Web3.to_bytes(hexstr=h) for h in params["leafProof"]]
    bits = [(1 << min(256, max(0, QUORUM - i))) - 1 for i in range(0, N, 256)]

    code = bytes.fromhex((HERE / "leanxmss_initcode.hex").read_text())
    tx = w3.eth.send_transaction({"data": code, "gas": GAS_LIMIT})
    verifier = receipt(w3, tx).contractAddress

    signing, signers, addresses, tree = ecdsa_set(last_ecdsa)
    active = xmss_set(first_xmss, block + 1)
    old = deploy(
        w3, "BeefyClient", 128, 12, 20, FS_SAMPLE, block - 1,
        ecdsa_set(last_ecdsa - 1)[0], signing,
    )  # fmt: skip

    def take_over():
        return deploy(w3, "BeefyClientXMSS", verifier, old.address, first_xmss)

    try:
        take_over()
        raise AssertionError("deployed before the switch")
    except ContractLogicError as exc:
        assert "not the first XMSS set" in str(exc)

    # The last ECDSA set signs a leaf that carries the XMSS root. The old client is unmodified.
    order = (1 << len(proof)) - 1
    commitment, digest, root, new_leaf = commit(
        block, last_ecdsa, active[0], leaf, proof, order
    )
    proofs = []
    for i in selected(old.createFiatShamirFinalBitfield(commitment, bits).call()):
        v, r, s = signers[i].sign_msg_hash(digest).vrs
        account = Web3.to_checksum_address(addresses[i])
        proofs.append(
            (v + 27, r.to_bytes(32, "big"), s.to_bytes(32, "big"), i, account, path(tree, i))
        )
    submit(w3, old.submitFiatShamir(commitment, bits, proofs, new_leaf, proof, order))
    assert tuple(old.nextValidatorSet().call()[:3]) == active[0]

    client = take_over()
    assert tuple(client.nextValidatorSet().call()[:3]) == active[0]
    assert client.latestMMRRoot().call() == root
    assert client.latestBeefyBlock().call() == block
    xmss_handover(w3, client, active, block + 1, leaf, [root], bits)


def xmss_handover(w3, client, active, block, leaf, proof, bits):
    signing, signers, keys, tree = active
    future = xmss_set(signing[0] + 1, block + 1)[0]
    commitment, digest, root, new_leaf = commit(block, signing[0], future, leaf, proof, 0)
    message = digest + bytes(8)
    signatures = [k.sign(message, block) for k in signers[:QUORUM]]
    assert client.computeCommitmentHash(commitment).call() == digest

    def validator(i):
        return (i, keys[i][:20], keys[i][20:], signatures[i], path(tree, i))

    def remaining():
        return selected(client.remainingSample(commitment, bits).call())

    def send(proofs, candidate=new_leaf):
        return client.submitFiatShamir(commitment, bits, proofs, candidate, proof, 0)

    sample = remaining()
    assert len(sample) == FS_SAMPLE
    i = sample[0]
    first = validator(i)
    # Valid signature on the right message, but at a different one-time leaf.
    wrong_leaf = signers[i].sign(message, block + 1)
    pq.xmss_verify(keys[i], message, wrong_leaf)
    reject(send([(*first[:3], wrong_leaf, first[4])]), "InvalidSignature")
    reject(send([(*first[:3], signatures[sample[1]], first[4])]), "InvalidSignature")
    reject(send([(*first[:4], path(tree, sample[1]))]), "InvalidValidatorProof")
    unsampled = next(i for i in range(QUORUM) if i not in sample)
    reject(send([validator(unsampled)]), "InvalidValidatorProof")
    reject(send([]), "InvalidValidatorProofLength")

    # Another account submits part of the first batch. The relayer's sample must not change.
    receipt(w3, send([first]).transact({"from": w3.eth.accounts[1], "gas": GAS_LIMIT}))
    assert remaining() == sample

    gas = 0
    batches = [[validator(i) for i in sample[k : k + BATCH]] for k in range(0, FS_SAMPLE, BATCH)]
    for batch in batches[:-1]:
        gas += submit(w3, send(batch))
        reject(send(batch), "InvalidValidatorProof")
        assert client.latestBeefyBlock().call() == block - 1
    assert remaining() == sample[2 * BATCH :]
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
    assert tuple(client.currentValidatorSet().call()[:3]) == signing
    assert tuple(client.nextValidatorSet().call()[:3]) == future
    print(f"XMSS handover: {len(sample)} of {QUORUM} signatures checked, {gas:,} gas")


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
