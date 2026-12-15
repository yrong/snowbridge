# /// script
# requires-python = ">=3.11"
# dependencies = ["py-lean-pq==0.24.0b1", "web3==7.14.0"]
# ///
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Snowfork <contact@snowfork.com>

"""Run consecutive interactive BEEFY handovers on a private Amsterdam Anvil node."""

import json
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import py_lean_pq as pq
from web3 import Web3
from web3.exceptions import ContractCustomError

HERE = Path(__file__).resolve().parent
N = 320
QUORUM = N - (N - 1) // 3
DELAY = 128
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


def session(set_id, block):
    signers = [
        pq.XmssSecretKey.from_seed_pruned(
            keccak(b"BEEFY XMSS test" + struct.pack("<QI", set_id, i)), block - 1, block + 1
        )
        for i in range(N)
    ]
    keys = [k.public_key for k in signers]
    assert len(set(keys)) == N
    tree = levels(keys)
    return (set_id, N, tree[-1][0]), signers, keys, tree


def handover(w3):
    w3.eth.default_account = w3.eth.accounts[0]
    params = json.loads((HERE.parent / "data/beefy-commitment.json").read_text())["params"]
    block = params["commitment"]["blockNumber"]
    set_id = params["commitment"]["validatorSetID"]
    leaf = params["leaf"]
    proof = [Web3.to_bytes(hexstr=h) for h in params["leafProof"]]
    current = session(set_id - 1, block - 1)[0]
    active = session(set_id, block)
    signing = active[0]
    queued = session(set_id + 1, block + 1)
    future = queued[0]

    code = bytes.fromhex((HERE / "leanxmss_initcode.hex").read_text())
    verifier = receipt(
        w3, w3.eth.send_transaction({"data": code, "gas": GAS_LIMIT})
    ).contractAddress
    artifact = json.loads(
        (HERE.parents[1] / "out/BeefyClientXMSS.sol/BeefyClientXMSS.json").read_text()
    )
    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"]["object"])
    deploy = factory.constructor(verifier, DELAY, 12, 20, block - 1, current, signing)
    deployment = receipt(w3, deploy.transact({"gas": deploy.estimate_gas()}))
    print(f"Client deployment (separate): {deployment.gasUsed:,} gas")
    address = deployment.contractAddress
    client = w3.eth.contract(address=address, abi=artifact["abi"]).functions

    # Finish a perfect peak, then bag the next leaf against it.
    root, previous = rotate(w3, client, active, future, block, leaf, proof, (1 << len(proof)) - 1)
    following = session(set_id + 2, block + 2)[0]
    rotate(w3, client, queued, following, block + 1, leaf, [root], 0, previous)


def rotate(w3, client, active, future, block, leaf, proof, order, previous=None):
    signing, signers, keys, tree = active
    set_id = signing[0]
    new_leaf = (
        leaf["version"],
        block - 1,
        Web3.to_bytes(hexstr=leaf["parentHash"]),
        *future,
        Web3.to_bytes(hexstr=leaf["parachainHeadsRoot"]),
    )
    root = mmr_root(new_leaf, proof, order)
    commitment = (block, set_id, [(b"mh", root)])
    digest = keccak(b"\x04mh\x80" + root + struct.pack("<IQ", block, set_id))
    signatures = [k.sign(digest + bytes(8), block) for k in signers[:QUORUM]]
    bits = [(1 << min(256, max(0, QUORUM - i))) - 1 for i in range(0, N, 256)]

    def validator(i):
        return (i, keys[i][:20], keys[i][20:], signatures[i], path(tree, i))

    assert client.computeCommitmentHash(commitment).call() == digest
    costs = []

    def submit(call):
        tx = call.transact({"gas": GAS_LIMIT})
        result = receipt(w3, tx)
        size = len(w3.eth.get_transaction(tx)["input"])
        if result.gasUsed < size * 64:
            raise RuntimeError("Missing Amsterdam calldata floor. Use Anvil 1.10.1.")
        print(f"{call.fn_name:20} {size:>7,} bytes  {result.gasUsed:>10,} gas")
        costs.append(result.gasUsed)

    first = validator(0)
    extra = (block, set_id, [(b"mh", root), (b"zz", b"extra")])
    reject(client.submitInitial(extra, bits, first), "CommitmentNotRelevant")
    # Valid signature on the right message, but at a different one-time leaf.
    wrong_leaf = signers[0].sign(digest + bytes(8), block + 1)
    pq.xmss_verify(keys[0], digest + bytes(8), wrong_leaf)
    reject(
        client.submitInitial(commitment, bits, (*first[:3], wrong_leaf, first[4])),
        "InvalidSignature",
    )
    if previous is not None:
        reject(client.submitInitial(commitment, bits, previous), "InvalidValidatorProof")
    reject(
        client.submitInitial(commitment, bits, (*first[:3], signatures[1], first[4])),
        "InvalidSignature",
    )
    wrong_path = (*first[:4], path(tree, 2))
    reject(client.submitInitial(commitment, bits, wrong_path), "InvalidValidatorProof")
    submit(client.submitInitial(commitment, bits, first))
    reject(client.commitPrevRandao(digest), "WaitPeriodNotOver")
    w3.manager.request_blocking("anvil_mine", [hex(DELAY - 1)])
    submit(client.commitPrevRandao(digest))

    sample = client.createFinalBitfield(digest, bits).call()
    proofs = [validator(i) for i in range(N) if sample[i // 256] >> (i % 256) & 1]
    assert len(proofs) == 30

    def final(selected, candidate=new_leaf):
        return client.submitFinal(commitment, bits, selected, candidate, proof, order)

    reject(final([proofs[0]] + proofs[:-1]), "InvalidValidatorProof")
    bad = (*proofs[-1][:3], proofs[-1][3][::-1], proofs[-1][4])
    reject(final(proofs[:-1] + [bad]), "InvalidSignature")
    reject(final(proofs, (*new_leaf[:5], signing[2], new_leaf[6])), "InvalidMMRLeafProof")
    submit(final(proofs))

    assert client.latestBeefyBlock().call() == block
    assert client.latestMMRRoot().call() == root
    assert tuple(client.currentValidatorSet().call()[:3]) == signing
    assert tuple(client.nextValidatorSet().call()[:3]) == future
    reject(client.createFinalBitfield(digest, bits), "InvalidTicket")
    print(
        f"Signed: {QUORUM}/{N}. Verified on chain: 1 initial and {len(proofs)} sampled signatures."
    )
    print(f"Handover total: {sum(costs):,} gas")
    return root, first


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
            handover(w3)
        finally:
            node.terminate()
            node.wait()


if __name__ == "__main__":
    main()
