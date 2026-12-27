// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Snowfork <contact@snowfork.com>
pragma solidity 0.8.34;

import {ECDSA} from "openzeppelin/utils/cryptography/ECDSA.sol";
import {BeefyClient} from "./BeefyClient.sol";
import {Bitfield} from "./utils/Bitfield.sol";
import {Math} from "./utils/Math.sol";
import {MMRProof} from "./utils/MMRProof.sol";
import {ScaleCodec} from "./utils/ScaleCodec.sol";
import {SubstrateMerkleProof} from "./utils/SubstrateMerkleProof.sol";

interface ILeanXmss {
    function verify(
        bytes20 root,
        bytes20 parameter,
        uint32 leaf,
        bytes32 message,
        bytes8 tail,
        bytes calldata signature
    ) external pure returns (bool);
}

/// Experimental Fiat-Shamir BEEFY client for ECDSA and XMSS validators. It takes over from the ECDSA
/// client before the first XMSS set, so the switch needs no pause.
contract BeefyClientXMSS {
    struct ValidatorProof {
        uint256 index;
        // Ethereum address for ECDSA, or root and parameter for XMSS.
        bytes key;
        bytes signature;
        bytes32[] proof;
    }

    uint256 public constant fiatShamirRequiredSignatures = 103;

    ILeanXmss public immutable verifier;

    bytes32 public latestMMRRoot;
    uint64 public latestBeefyBlock;
    BeefyClient.ValidatorSet public currentValidatorSet;
    BeefyClient.ValidatorSet public nextValidatorSet;
    // Sampled validators still to check, by sender, commitment and claimed signers.
    mapping(bytes32 => uint256[]) private pending;

    constructor(ILeanXmss _verifier, BeefyClient old) {
        require(
            address(_verifier).codehash
                == 0x2a359a3cc911e527523a68d0e415219970a29ad71e015671ca789086827eb754,
            "wrong leanXMSS verifier"
        );
        verifier = _verifier;
        latestMMRRoot = old.latestMMRRoot();
        latestBeefyBlock = old.latestBeefyBlock();
        (uint128 id, uint128 length, bytes32 root,) = old.currentValidatorSet();
        currentValidatorSet = BeefyClient.ValidatorSet(id, length, root);
        (id, length, root,) = old.nextValidatorSet();
        nextValidatorSet = BeefyClient.ValidatorSet(id, length, root);
    }

    /// Check some of the sampled signatures. The full sample does not fit in one transaction, so
    /// call this until none remain. The last call applies the commitment. Progress is per sender,
    /// so another account cannot make a batch fail by submitting part of it first.
    function submitFiatShamir(
        BeefyClient.Commitment calldata commitment,
        uint256[] calldata bitfield,
        ValidatorProof[] calldata proofs,
        BeefyClient.MMRLeaf calldata leaf,
        bytes32[] calldata leafProof,
        uint256 leafProofOrder
    ) external {
        bytes32 root = mmrRoot(commitment);
        bytes32 digest = computeCommitmentHash(commitment);
        BeefyClient.ValidatorSet storage validators = validatorSet(commitment.validatorSetID);
        uint256[] memory sample = remainingSample(commitment, bitfield);
        if (proofs.length == 0) revert BeefyClient.InvalidValidatorProofLength();
        for (uint256 i; i < proofs.length; ++i) {
            verifyValidator(validators, sample, proofs[i], digest, commitment.blockNumber);
            Bitfield.unset(sample, proofs[i].index);
        }
        bytes32 id = keccak256(abi.encode(msg.sender, digest, bitfield));
        if (Bitfield.countSetBits(sample) != 0) {
            pending[id] = sample;
            return;
        }
        delete pending[id];

        if (commitment.validatorSetID == nextValidatorSet.id) {
            if (leaf.nextAuthoritySetID <= nextValidatorSet.id) {
                revert BeefyClient.InvalidMMRLeaf();
            }
            if (!MMRProof.verifyLeafProof(root, hashLeaf(leaf), leafProof, leafProofOrder)) {
                revert BeefyClient.InvalidMMRLeafProof();
            }
            currentValidatorSet = nextValidatorSet;
            nextValidatorSet = BeefyClient.ValidatorSet(
                leaf.nextAuthoritySetID, leaf.nextAuthoritySetLen, leaf.nextAuthoritySetRoot
            );
        }
        latestMMRRoot = root;
        latestBeefyBlock = commitment.blockNumber;
        emit BeefyClient.NewMMRRoot(root, commitment.blockNumber);
    }

    function verifyMMRLeafProof(bytes32 leafHash, bytes32[] calldata proof, uint256 proofOrder)
        external
        view
        returns (bool)
    {
        return MMRProof.verifyLeafProof(latestMMRRoot, leafHash, proof, proofOrder);
    }

    /// The sampled validators whose signatures the caller has not submitted yet.
    function remainingSample(
        BeefyClient.Commitment calldata commitment,
        uint256[] calldata bitfield
    ) public view returns (uint256[] memory) {
        if (commitment.blockNumber <= latestBeefyBlock) {
            revert BeefyClient.StaleCommitment();
        }
        bytes32 digest = computeCommitmentHash(commitment);
        uint256[] memory sample = pending[keccak256(abi.encode(msg.sender, digest, bitfield))];
        if (sample.length != 0) return sample;

        BeefyClient.ValidatorSet storage validators = validatorSet(commitment.validatorSetID);
        uint256 n = validators.length;
        if (
            bitfield.length != Bitfield.containerLength(n)
                || Bitfield.countSetBits(bitfield, n) < n - (n - 1) / 3
        ) {
            revert BeefyClient.InvalidBitfield();
        }
        Bitfield.validatePadding(bitfield, n);
        // Same transcript as BeefyClient.createFiatShamirHash.
        bytes32 inner = sha256(
            abi.encode(
                digest, keccak256(abi.encodePacked(bitfield)), validators.root, validators.id, n
            )
        );
        bytes32 seed = sha256(bytes.concat("SNOWBRIDGE-FIAT-SHAMIR-V1", inner));
        return Bitfield.subsample(
            uint256(seed), bitfield, n, Math.min(fiatShamirRequiredSignatures, n / 3 + 1)
        );
    }

    function verifyValidator(
        BeefyClient.ValidatorSet storage validators,
        uint256[] memory bitfield,
        ValidatorProof calldata proof,
        bytes32 digest,
        uint32 height
    ) internal view {
        bytes32 keyHash = keccak256(proof.key);
        if (
            !SubstrateMerkleProof.verify(
                    validators.root, keyHash, proof.index, validators.length, proof.proof
                ) || !Bitfield.isSet(bitfield, proof.index)
        ) {
            revert BeefyClient.InvalidValidatorProof();
        }
        bytes calldata sig = proof.signature;
        // The set root commits to the key, so its length is a safe way to tell its type.
        bool valid;
        if (proof.key.length == 20) {
            valid = ECDSA.recover(digest, sig) == address(bytes20(proof.key));
        } else if (proof.key.length == 40) {
            valid = sig.length == 2264 && bytes4(sig[:4]) == ScaleCodec.encodeU32(height)
                && verifier.verify(
                    bytes20(proof.key[:20]),
                    bytes20(proof.key[20:]),
                    height,
                    digest,
                    bytes8(0),
                    sig[4:]
                );
        }
        if (!valid) revert BeefyClient.InvalidSignature();
    }

    function validatorSet(uint64 id) internal view returns (BeefyClient.ValidatorSet storage) {
        if (id == currentValidatorSet.id) {
            return currentValidatorSet;
        }
        if (id == nextValidatorSet.id) return nextValidatorSet;
        revert BeefyClient.InvalidCommitment();
    }

    function computeCommitmentHash(BeefyClient.Commitment calldata commitment)
        public
        pure
        returns (bytes32)
    {
        bytes memory payload = ScaleCodec.checkedEncodeCompactU32(commitment.payload.length);
        for (uint256 i; i < commitment.payload.length; ++i) {
            BeefyClient.PayloadItem calldata item = commitment.payload[i];
            payload = bytes.concat(
                payload,
                item.payloadID,
                ScaleCodec.checkedEncodeCompactU32(item.data.length),
                item.data
            );
        }
        return keccak256(
            bytes.concat(
                payload,
                ScaleCodec.encodeU32(commitment.blockNumber),
                ScaleCodec.encodeU64(commitment.validatorSetID)
            )
        );
    }

    function mmrRoot(BeefyClient.Commitment calldata commitment) internal pure returns (bytes32) {
        for (uint256 i; i < commitment.payload.length; ++i) {
            BeefyClient.PayloadItem calldata item = commitment.payload[i];
            if (item.payloadID == bytes2("mh")) {
                if (item.data.length != 32) revert BeefyClient.InvalidMMRRootLength();
                return bytes32(item.data);
            }
        }
        revert BeefyClient.CommitmentNotRelevant();
    }

    function hashLeaf(BeefyClient.MMRLeaf calldata leaf) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                ScaleCodec.encodeU8(leaf.version),
                ScaleCodec.encodeU32(leaf.parentNumber),
                leaf.parentHash,
                ScaleCodec.encodeU64(leaf.nextAuthoritySetID),
                ScaleCodec.encodeU32(leaf.nextAuthoritySetLen),
                leaf.nextAuthoritySetRoot,
                leaf.parachainHeadsRoot
            )
        );
    }
}
