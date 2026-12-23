# /// script
# requires-python = ">=3.11"
# dependencies = ["py-lean-pq==0.24.0b1", "web3==7.14.0"]
# ///
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Snowfork <contact@snowfork.com>

"""Bootstrap with ECDSA and verify SDK-signed XMSS handovers on local Amsterdam Anvil."""

import json
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import py_lean_pq as pq
from web3 import Web3
from web3.exceptions import ContractCustomError

HERE = Path(__file__).resolve().parent
N = 320
QUORUM = N - (N - 1) // 3
FS_SAMPLE = 93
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


def reject(call, error, sender=None):
    tx = {"gas": GAS_LIMIT}
    if sender is not None:
        tx["from"] = sender
    try:
        call.call(tx)
    except ContractCustomError as exc:
        assert exc.data == Web3.to_hex(keccak(text=error + "()")[:4]), exc.data
        return
    raise AssertionError(f"expected {error}")


def receipt(w3, tx):
    result = w3.eth.wait_for_transaction_receipt(tx)
    assert result.status == 1, tx.hex()
    return result


def sdk_fixture(sdk):
    # Build inside the SDK workspace so its lockfile and leanXMSS dependency patch apply.
    crates = {
        "array_bytes",
        "binary_merkle_tree",
        "pallet_beefy_mmr",
        "pallet_mmr",
        "serde_json",
        "sp_consensus_beefy",
        "sp_core",
        "sp_io",
        "sp_keystore",
        "sp_runtime",
    }
    build = subprocess.run(
        [
            "cargo",
            "build",
            "--release",
            "--locked",
            "--lib",
            "-p",
            "pallet-beefy-mmr",
            "--features",
            "xmss-experimental",
            "--message-format=json-render-diagnostics",
        ],
        cwd=sdk,
        stdout=subprocess.PIPE,
        check=True,
    )
    libs = {}
    for line in build.stdout.splitlines():
        artifact = json.loads(line)
        if (
            artifact["reason"] != "compiler-artifact"
            or artifact["target"]["name"] not in crates
        ):
            continue
        for filename in artifact["filenames"]:
            if filename.endswith(".rlib"):
                libs[artifact["target"]["name"]] = filename
    with tempfile.TemporaryDirectory() as work:
        binary = Path(work) / "sign"
        cmd = [
            "rustc",
            "--edition=2021",
            "-O",
            HERE / "sign.rs",
            "-o",
            binary,
            "-L",
            f"dependency={Path(libs['sp_core']).parent}",
        ]
        for name in sorted(crates):
            cmd.extend(["--extern", f"{name}={libs[name]}"])
        subprocess.run(cmd, cwd=sdk, check=True)
        return json.loads(subprocess.check_output([binary]))


def data(value):
    return Web3.to_bytes(hexstr=value)


def submit(w3, call):
    tx = call.transact({"gas": GAS_LIMIT})
    result = receipt(w3, tx)
    size = len(w3.eth.get_transaction(tx)["input"])
    if result.gasUsed < size * 64:
        raise RuntimeError("Missing Amsterdam calldata floor. Use Anvil 1.10.1.")
    raw_size = len(w3.eth.get_raw_transaction(tx))
    assert raw_size <= 128 * 1024
    print(
        f"{call.fn_name:24} {size:>7,} B calldata  {raw_size:>7,} B tx  "
        f"{result.gasUsed:>10,} gas"
    )
    return result.gasUsed


def decode(vote, genesis, active, queued):
    encoded = data(vote["commitment"])
    block, set_id = struct.unpack("<IQ", encoded[71:])
    leaf = struct.unpack("<BI32sQI32s32s", data(vote["leaf"]))
    proof = list(map(data, vote["proof"]))
    order = vote["order"]
    root = mmr_root(leaf, proof, order)
    xmss = data(queued["xmss"])
    assert leaf[1] == block - 1 and leaf[3:6] == (set_id + 1, N, data(queued["ecdsa"]))
    assert encoded[:71] == b"\x08mh\x80" + root + b"xm\x80" + xmss
    commitment = (block, set_id, [(b"mh", root), (b"xm", xmss)])
    message = keccak(b"BEEFY/vote/1" + genesis + encoded) + b"BEEFYVT1"
    signatures = {entry["index"]: data(entry["xmss"]) for entry in vote["signatures"]}
    assert len(signatures) == QUORUM
    for i, sig in signatures.items():
        assert sig[:4] == struct.pack("<I", block)
        pq.xmss_verify(data(active["keys"][i]), message, sig)
    print(f"SDK set {set_id}: {QUORUM}/{N} XMSS signatures checked with py-lean-pq.")
    return commitment, keccak(encoded), message, signatures, leaf, proof, order


def handover(w3, fixture):
    w3.eth.default_account = w3.eth.accounts[0]
    genesis = data(fixture["genesis"])
    sets = fixture["sets"]
    for s in sets:
        for field, root in [("keys", "xmss"), ("addresses", "ecdsa")]:
            assert len(set(s[field])) == N
            assert levels(list(map(data, s[field])))[-1][0] == data(s[root])
    votes = [
        decode(vote, genesis, sets[i], sets[i + 1])
        for i, vote in enumerate(fixture["votes"])
    ]
    commitment, digest, _, _, leaf, proof, order = votes[0]
    block, set_id, payload = commitment
    trusted = (set_id, N, data(sets[0]["ecdsa"]))
    signing = (set_id + 1, N, data(sets[1]["xmss"]))
    future = (set_id + 2, N, data(sets[2]["xmss"]))
    addresses = list(map(data, sets[0]["addresses"]))
    tree = levels(addresses)
    ecdsa = []
    for entry in fixture["votes"][0]["signatures"]:
        i, sig = entry["index"], data(entry["ecdsa"])
        ecdsa.append(
            (
                sig[64] + 27,
                sig[:32],
                sig[32:64],
                i,
                Web3.to_checksum_address(addresses[i]),
                path(tree, i),
            )
        )

    code = bytes.fromhex((HERE / "leanxmss_initcode.hex").read_text())
    verifier = receipt(
        w3, w3.eth.send_transaction({"data": code, "gas": GAS_LIMIT})
    ).contractAddress
    artifact = json.loads(
        (HERE.parents[1] / "out/BeefyClientXMSS.sol/BeefyClientXMSS.json").read_text()
    )
    factory = w3.eth.contract(
        abi=artifact["abi"], bytecode=artifact["bytecode"]["object"]
    )

    def deploy_client(chain=genesis):
        deploy = factory.constructor(verifier, DELAY, 12, 20, block - 1, trusted, chain)
        deployment = receipt(w3, deploy.transact({"gas": deploy.estimate_gas()}))
        print(f"Client deployment (separate): {deployment.gasUsed:,} gas")
        return w3.eth.contract(
            address=deployment.contractAddress, abi=artifact["abi"]
        ).functions

    base = json.loads(
        (HERE.parents[1] / "out/BeefyClient.sol/BeefyClient.json").read_text()
    )
    reference_factory = w3.eth.contract(
        abi=base["abi"], bytecode=base["bytecode"]["object"]
    )
    sampler = reference_factory.constructor(
        DELAY, 12, 20, FS_SAMPLE, block - 1, signing, future
    )
    address = receipt(
        w3, sampler.transact({"gas": sampler.estimate_gas()})
    ).contractAddress
    reference = w3.eth.contract(address=address, abi=base["abi"]).functions
    assert reference.computeCommitmentHash(commitment).call() == digest

    def bootstrap(client, votes=ecdsa, candidate=commitment, mmr_leaf=leaf):
        return client.bootstrap(candidate, votes, mmr_leaf, proof, order)

    stopped = deploy_client()
    reject(stopped.disableEcdsaBootstrap(), "Unauthorized", w3.eth.accounts[1])
    receipt(w3, stopped.disableEcdsaBootstrap().transact())
    reject(bootstrap(stopped), "BootstrapDisabled")

    client, fs = deploy_client(), deploy_client()
    reject(bootstrap(client, ecdsa[:-1]), "InvalidValidatorProofLength")
    reject(bootstrap(client, [ecdsa[0]] + ecdsa[:-1]), "InvalidValidatorProof")
    wrong_member = (*ecdsa[-1][:-1], ecdsa[0][-1])
    reject(bootstrap(client, ecdsa[:-1] + [wrong_member]), "InvalidValidatorProof")
    wrong_signature = (*ecdsa[0][:3], *ecdsa[-1][3:])
    reject(bootstrap(client, ecdsa[:-1] + [wrong_signature]), "InvalidSignature")
    reject(
        bootstrap(client, candidate=(block, set_id, [payload[0], (b"xm", leaf[5])])),
        "InvalidSignature",
    )
    reject(bootstrap(client, mmr_leaf=(leaf[0], block, *leaf[2:])), "InvalidMMRLeaf")
    reject(
        bootstrap(client, mmr_leaf=(*leaf[:3], set_id + 2, *leaf[4:])), "InvalidMMRLeaf"
    )
    reject(
        bootstrap(client, mmr_leaf=(*leaf[:5], signing[2], leaf[6])),
        "InvalidMMRLeafProof",
    )
    for c in (client, fs):
        submit(w3, bootstrap(c))
        assert tuple(c.nextValidatorSet().call()[:3]) == signing
        assert c.latestMMRRoot().call() == payload[0][1]
        assert c.latestBeefyBlock().call() == block
        reject(bootstrap(c), "BootstrapDisabled")
        receipt(w3, c.disableEcdsaBootstrap().transact())
        assert c.ecdsaDisabled().call()

    wrong_chain = deploy_client(bytes(32))
    receipt(w3, bootstrap(wrong_chain).transact({"gas": GAS_LIMIT}))
    previous = None
    for i in (1, 2):
        previous = rotate(
            w3,
            (client, fs, reference),
            sets[i],
            votes[i],
            data(fixture["votes"][i]["wrong_leaf"]),
            previous,
            wrong_chain,
        )


def rotate(w3, clients, active, decoded, wrong_leaf, previous, wrong_chain):
    client, fs, reference = clients
    commitment, digest, message, signatures, new_leaf, proof, order = decoded
    block, set_id, payload = commitment
    root = payload[0][1]
    signing = (set_id, N, data(active["xmss"]))
    future = (set_id + 1, N, payload[1][1])
    keys = list(map(data, active["keys"]))
    tree = levels(keys)
    participants = list(signatures)
    bits = [0] * ((N + 255) // 256)
    for i in participants:
        bits[i // 256] |= 1 << (i % 256)

    def validator(i):
        return (i, keys[i][:20], keys[i][20:], signatures[i], path(tree, i))

    def sampled_proofs(sample):
        return [validator(i) for i in participants if sample[i // 256] >> (i % 256) & 1]

    assert reference.computeCommitmentHash(commitment).call() == digest
    assert client.computeCommitmentHash(commitment).call() == digest
    costs = []
    first = validator(0)
    if previous is None:
        reject(wrong_chain.submitInitial(commitment, bits, first), "InvalidSignature")
    for malformed in [
        payload[:1],
        payload[::-1],
        payload + [(b"zz", b"extra")],
        [payload[0]] * 2,
    ]:
        reject(
            client.submitInitial((block, set_id, malformed), bits, first),
            "CommitmentNotRelevant",
        )
    for index in (0, 1):
        changed = payload.copy()
        changed[index] = (payload[index][0], payload[index][1][:-1])
        reject(
            client.submitInitial((block, set_id, changed), bits, first),
            "InvalidMMRRootLength" if index == 0 else "InvalidCommitment",
        )
        changed[index] = (payload[index][0], bytes(32))
        reject(
            client.submitInitial((block, set_id, changed), bits, first),
            "InvalidSignature",
        )
    pq.xmss_verify(keys[0], message, wrong_leaf)
    reject(
        client.submitInitial(commitment, bits, (*first[:3], wrong_leaf, first[4])),
        "InvalidSignature",
    )
    if previous is not None:
        reject(
            client.submitInitial(commitment, bits, previous), "InvalidValidatorProof"
        )
    reject(
        client.submitInitial(
            commitment, bits, (*first[:3], signatures[participants[1]], first[4])
        ),
        "InvalidSignature",
    )
    wrong_path = (*first[:4], path(tree, 2))
    reject(client.submitInitial(commitment, bits, wrong_path), "InvalidValidatorProof")
    costs.append(submit(w3, client.submitInitial(commitment, bits, first)))
    reject(client.commitPrevRandao(digest), "WaitPeriodNotOver")
    w3.manager.request_blocking("anvil_mine", [hex(DELAY - 1)])
    costs.append(submit(w3, client.commitPrevRandao(digest)))

    sample = client.createFinalBitfield(digest, bits).call()
    proofs = sampled_proofs(sample)
    assert len(proofs) == 30

    def final(selected, candidate=new_leaf):
        return client.submitFinal(commitment, bits, selected, candidate, proof, order)

    reject(final([proofs[0]] + proofs[:-1]), "InvalidValidatorProof")
    bad = (*proofs[-1][:3], proofs[-1][3][::-1], proofs[-1][4])
    reject(final(proofs[:-1] + [bad]), "InvalidSignature")
    reject(
        final(proofs, (*new_leaf[:5], signing[2], new_leaf[6])), "InvalidMMRLeafProof"
    )
    costs.append(submit(w3, final(proofs)))

    assert client.latestBeefyBlock().call() == block
    assert client.latestMMRRoot().call() == root
    assert tuple(client.currentValidatorSet().call()[:3]) == signing
    assert tuple(client.nextValidatorSet().call()[:3]) == future
    reject(client.createFinalBitfield(digest, bits), "InvalidTicket")
    print(
        f"Signed: {QUORUM}/{N}. Verified on chain: 1 initial and {len(proofs)} sampled signatures."
    )
    print(f"Handover total: {sum(costs):,} gas")

    costs.clear()
    sample = fs.createFiatShamirFinalBitfield(commitment, bits).call()
    assert sample == reference.createFiatShamirFinalBitfield(commitment, bits).call()
    selected = sampled_proofs(sample)
    assert len(selected) == FS_SAMPLE
    assert sample[0] and sample[1]
    batch_size = FS_SAMPLE // 3
    initial = selected[:batch_size]
    middle = selected[batch_size : 2 * batch_size]
    last = selected[2 * batch_size :]

    def state():
        return (
            fs.latestBeefyBlock().call(),
            fs.latestMMRRoot().call(),
            tuple(fs.currentValidatorSet().call()[:3]),
            tuple(fs.nextValidatorSet().call()[:3]),
        )

    def finish(batch, candidate=new_leaf):
        return fs.submitFiatShamirFinal(commitment, batch, candidate, proof, order)

    before = state()
    short = [bits[0] ^ 1, bits[1]]
    reject(fs.submitFiatShamirInitial(commitment, short, initial), "InvalidBitfield")
    padded = [bits[0], bits[1] | (1 << (N - 256))]
    reject(
        fs.submitFiatShamirInitial(commitment, padded, initial),
        "InvalidBitfieldPadding",
    )
    outside = next(i for i in participants if not (sample[i // 256] >> (i % 256) & 1))
    reject(
        fs.submitFiatShamirInitial(commitment, bits, [validator(outside)]),
        "InvalidValidatorProof",
    )
    reject(fs.submitFiatShamirBatch(commitment, middle), "InvalidTicket")
    costs.append(submit(w3, fs.submitFiatShamirInitial(commitment, bits, initial)))
    assert state() == before
    competitor = w3.eth.accounts[1]
    reject(fs.submitFiatShamirBatch(commitment, middle), "InvalidTicket", competitor)
    competing = fs.submitFiatShamirInitial(commitment, bits, initial)
    receipt(w3, competing.transact({"gas": GAS_LIMIT, "from": competitor}))
    restart = fs.submitFiatShamirInitial(commitment, bits, middle)
    receipt(w3, restart.transact({"gas": GAS_LIMIT, "from": competitor}))
    reject(finish(last), "InvalidValidatorProofLength", competitor)
    reject(
        fs.submitFiatShamirBatch(commitment, middle),
        "InvalidValidatorProof",
        competitor,
    )
    other = (block + 1, set_id, commitment[2])
    reject(fs.submitFiatShamirBatch(other, middle), "InvalidTicket")
    reject(fs.submitFiatShamirBatch(commitment, initial), "InvalidValidatorProof")
    reject(fs.submitFiatShamirBatch(commitment, []), "InvalidValidatorProofLength")
    reject(finish(last), "InvalidValidatorProofLength")
    costs.append(submit(w3, fs.submitFiatShamirBatch(commitment, middle)))
    assert state() == before
    reject(finish(last[:-1]), "InvalidValidatorProofLength")
    reject(finish([middle[0]] + last[1:]), "InvalidValidatorProof")
    reject(finish([last[0]] + last[:-1]), "InvalidValidatorProof")
    invalid = (*last[-1][:3], last[-1][3][::-1], last[-1][4])
    reject(finish(last[:-1] + [invalid]), "InvalidSignature")
    bad_final = finish(last, (*new_leaf[:5], signing[2], new_leaf[6]))
    reject(bad_final, "InvalidMMRLeafProof")
    failed = w3.eth.wait_for_transaction_receipt(bad_final.transact({"gas": GAS_LIMIT}))
    assert failed.status == 0 and state() == before
    costs.append(submit(w3, finish(last)))
    assert state() == (block, root, signing, future)
    reject(fs.submitFiatShamirBatch(commitment, middle), "StaleCommitment", competitor)
    reject(fs.submitFiatShamirInitial(commitment, bits, initial), "StaleCommitment")
    print(
        f"Fiat-Shamir: {len(selected)} signatures in three transactions, {sum(costs):,} gas"
    )
    return first


def main(fixture):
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
            handover(w3, fixture)
        finally:
            node.terminate()
            node.wait()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: uv run test/xmss/handover.py /path/to/polkadot-sdk")
    main(sdk_fixture(Path(sys.argv[1]).resolve()))
