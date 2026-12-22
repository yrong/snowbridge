// SPDX-License-Identifier: Apache-2.0

//! Produce public handover fixtures with the SDK's in-memory BEEFY keystore.
use binary_merkle_tree::merkle_root;
use pallet_beefy_mmr::{
    xmss::{Migration, MigrationState, Schedule, Signature, Trust},
    BeefyEcdsaToEthereum,
};
use pallet_mmr::LeafProof;
use serde_json::{json, Value};
use sp_consensus_beefy::{
    ecdsa_crypto::AuthorityId,
    mmr::{BeefyAuthoritySet, MmrLeaf, MmrLeafVersion},
    xmss_crypto::{Public, Signature as XmssSignature},
    ConsensusLog, SignedCommitment, ValidatorSet, BEEFY_ENGINE_ID, KEY_TYPE,
};
use sp_core::H256;
use sp_io::hashing::keccak_256;
use sp_keystore::{testing::MemoryKeystore, KeystoreExt, KeystorePtr};
use sp_runtime::{
    codec::Encode,
    traits::{Convert, Keccak256},
    Digest, DigestItem, RuntimeAppPublic,
};

const N: usize = 320;
const QUORUM: usize = N - (N - 1) / 3;

fn hex(bytes: impl AsRef<[u8]>) -> String {
    array_bytes::bytes2hex("0x", bytes.as_ref())
}

fn main() {
    let store: KeystorePtr = MemoryKeystore::new().into();
    let mut ext = sp_io::TestExternalities::default();
    ext.register_extension(KeystoreExt::from(store.clone()));
    ext.execute_with(|| generate(store));
}

fn generate(store: KeystorePtr) {
    let fixture: Value =
        serde_json::from_str(include_str!("../data/beefy-commitment.json")).unwrap();
    let params = &fixture["params"];
    let block = params["commitment"]["blockNumber"].as_u64().unwrap() as u32 - 1;
    let first = params["commitment"]["validatorSetID"].as_u64().unwrap() - 1;
    let genesis = H256::repeat_byte(7);
    let policy = Migration::new(
        genesis,
        MigrationState {
            schedule: Schedule {
                earliest_activation: first,
                sunset: first + 1,
            },
            first_xmss_set: Some(first),
        },
    );
    let keys = store.beefy_xmss().unwrap();
    let mut ids: Vec<_> = (0..N)
        .map(|_| AuthorityId::from(store.ecdsa_generate_new(KEY_TYPE, None).unwrap()))
        .collect();
    let mut trust = Trust::Ecdsa(ValidatorSet::new(ids.clone(), first).unwrap());
    let mut sessions = Vec::new();
    let mut sets = Vec::new();
    for offset in 0..4u32 {
        let height = block + offset;
        let set = first + u64::from(offset);
        let mut members = Vec::new();
        let mut public = Vec::new();
        for (i, id) in ids.iter_mut().enumerate() {
            let range = height..=height + 1;
            let key = Public(keys.generate(set, range.clone()).unwrap());
            let owner = (((i + offset as usize) % N) as u64).encode();
            let proof = id.generate_proof_of_possession(&owner).unwrap();
            let pop = XmssSignature(
                keys.prove_ownership(&key.0, &policy.ownership_message(&owner))
                    .unwrap(),
            );
            members.push(
                policy
                    .register(&owner, id.clone(), key, range, &proof, &pop)
                    .unwrap(),
            );
            public.push(key);
        }
        let addresses: Vec<_> = ids
            .iter()
            .cloned()
            .map(BeefyEcdsaToEthereum::convert)
            .collect();
        let ecdsa = merkle_root::<Keccak256, _>(&addresses);
        let xmss = merkle_root::<Keccak256, _>(public.iter().map(|k| k.0));
        sets.push(json!({
            "addresses": addresses.iter().map(hex).collect::<Vec<_>>(),
            "keys": public.iter().map(|k| hex(k.0)).collect::<Vec<_>>(),
            "ecdsa": hex(ecdsa), "xmss": hex(xmss)
        }));
        sessions.push((members, public, ecdsa, xmss));
        ids.rotate_left(1);
    }

    // The bootstrap leaf is the last singleton peak before a perfect tree.
    let mut siblings: Vec<H256> = serde_json::from_value(params["leafProof"].clone()).unwrap();
    let perfect = 1u64 << siblings.len();
    siblings.remove(0);
    let mut votes = Vec::new();
    for offset in 0..3 {
        let height = block + offset as u32;
        let set = first + offset as u64;
        let (members, public, _, _) = &sessions[offset];
        let (_, _, ecdsa, xmss) = &sessions[offset + 1];
        let leaf = MmrLeaf {
            version: MmrLeafVersion::new(0, 0),
            parent_number_and_hash: (height - 1, H256::from_low_u64_be(u64::from(height - 1))),
            beefy_next_authority_set: BeefyAuthoritySet {
                id: set + 1,
                len: N as u32,
                keyset_commitment: *ecdsa,
            },
            leaf_extra: H256::from_low_u64_be(set),
        };
        let leaf_hash = H256::from(keccak_256(&leaf.encode()));
        let mut root = leaf_hash;
        for sibling in &siblings {
            let pair = if offset == 1 {
                (*sibling, root)
            } else {
                (root, *sibling)
            };
            root = keccak_256(&pair.encode()).into();
        }
        let log =
            |item: ConsensusLog<AuthorityId>| DigestItem::Consensus(BEEFY_ENGINE_ID, item.encode());
        let digest = Digest {
            logs: vec![
                log(ConsensusLog::MmrRoot(root)),
                log(ConsensusLog::NextXmssRoot(set, *xmss)),
            ],
        };
        let vote = policy.commitment(height, set, &digest, &digest).unwrap();
        let mut signatures = vec![None; N];
        let mut signed = Vec::new();
        for i in (0..QUORUM).map(|j| j * N / QUORUM) {
            let sig = policy
                .sign(store.clone(), &members[i], &vote, &digest, &digest)
                .unwrap();
            assert!(policy.verify_vote(&members[i], &vote, &sig));
            let (e, x) = match &sig {
                Signature::Dual(e, x) => (Some(hex(e.encode())), x),
                Signature::Xmss(x) => (None, x),
                _ => panic!("missing XMSS signature"),
            };
            signed.push(json!({"index":i, "ecdsa":e, "xmss":hex(x.0)}));
            signatures[i] = Some(sig);
        }
        let encoded = vote.encode();
        let mut message = [0u8; 40];
        message[..32].copy_from_slice(&keccak_256(
            &[b"BEEFY/vote/1".as_slice(), genesis.as_bytes(), &encoded].concat(),
        ));
        message[32..].copy_from_slice(b"BEEFYVT1");
        // Use a separate, otherwise unused leaf for the wrong-height test.
        let wrong = keys
            .sign(&public[0].0, set, height + 1, &message)
            .unwrap()
            .unwrap();
        let count = perfect - 1 + offset as u64;
        let mut items = siblings.clone();
        if offset == 0 {
            items.reverse();
        }
        let branch = LeafProof {
            leaf_indices: vec![count - 1],
            leaf_count: count,
            items,
        };
        trust
            .advance(
                &policy,
                offset != 0,
                &SignedCommitment {
                    commitment: vote,
                    signatures,
                },
                public,
                leaf.clone(),
                branch,
            )
            .unwrap();
        assert_eq!(
            trust,
            Trust::Xmss(BeefyAuthoritySet {
                id: set + 1,
                len: N as u32,
                keyset_commitment: *xmss
            })
        );
        votes.push(json!({
            "commitment": hex(encoded), "leaf":hex(leaf.encode()), "proof":siblings,
            "order":if offset==1 {perfect-1} else {0}, "signatures":signed, "wrong_leaf":hex(wrong)
        }));
        if offset == 0 {
            siblings.insert(0, leaf_hash);
        } else {
            siblings = vec![root];
        }
    }
    println!(
        "{}",
        json!({"genesis":hex(genesis),"sets":sets,"votes":votes})
    );
}
