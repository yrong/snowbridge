// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Snowfork <contact@snowfork.com>
pragma solidity 0.8.34;

import {BeefyClient} from "../../src/BeefyClient.sol";
import {Bitfield} from "../../src/utils/Bitfield.sol";
import {Math} from "../../src/utils/Math.sol";
import {MMRProof} from "../../src/utils/MMRProof.sol";
import {ScaleCodec} from "../../src/utils/ScaleCodec.sol";
import {SubstrateMerkleProof} from "../../src/utils/SubstrateMerkleProof.sol";
import {createUint16Array} from "../../src/utils/Uint16Array.sol";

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

/// Experimental interactive BEEFY client. Authority roots commit to distinct leanXMSS keys.
contract BeefyClientXMSS {
    struct ValidatorProof {
        uint256 index;
        bytes20 root;
        bytes20 parameter;
        bytes signature;
        bytes32[] proof;
    }

    ILeanXmss public immutable verifier;
    uint256 public immutable randaoCommitDelay;
    uint256 public immutable randaoCommitExpiration;
    uint256 public immutable minNumRequiredSignatures;

    bytes32 public latestMMRRoot;
    uint64 public latestBeefyBlock;
    BeefyClient.ValidatorSetState public currentValidatorSet;
    BeefyClient.ValidatorSetState public nextValidatorSet;
    mapping(bytes32 => BeefyClient.Ticket) public tickets;

    constructor(
        ILeanXmss _verifier,
        uint256 delay,
        uint256 expiration,
        uint256 minimum,
        uint64 initialBlock,
        BeefyClient.ValidatorSet memory current,
        BeefyClient.ValidatorSet memory next
    ) {
        require(
            address(_verifier).codehash
                == 0x2a359a3cc911e527523a68d0e415219970a29ad71e015671ca789086827eb754,
            "wrong leanXMSS verifier"
        );
        require(next.id == current.id + 1, "invalid validator sets");
        verifier = _verifier;
        randaoCommitDelay = delay;
        randaoCommitExpiration = expiration;
        minNumRequiredSignatures = minimum;
        latestBeefyBlock = initialBlock;
        currentValidatorSet = BeefyClient.ValidatorSetState(
            current.id, current.length, current.root, createUint16Array(current.length)
        );
        nextValidatorSet = BeefyClient.ValidatorSetState(
            next.id, next.length, next.root, createUint16Array(next.length)
        );
    }

    function submitInitial(
        BeefyClient.Commitment calldata commitment,
        uint256[] calldata bitfield,
        ValidatorProof calldata proof
    ) external {
        if (commitment.blockNumber <= latestBeefyBlock) {
            revert BeefyClient.StaleCommitment();
        }
        BeefyClient.ValidatorSetState storage validators = validatorSet(commitment.validatorSetID);
        uint256 n = validators.length;
        if (
            bitfield.length != Bitfield.containerLength(n)
                || Bitfield.countSetBits(bitfield, n) < n - (n - 1) / 3
        ) {
            revert BeefyClient.InvalidBitfield();
        }
        Bitfield.validatePadding(bitfield, n);
        bytes32 digest = computeCommitmentHash(commitment);
        verifyValidator(validators, bitfield, proof, digest);
        uint16 uses = validators.usageCounters.get(proof.index);
        validators.usageCounters.set(proof.index, Math.saturatingAdd(uses, 1));
        uint256 required = minNumRequiredSignatures + Math.log2(n, Math.Rounding.Ceil) + 1 + 2
            * Math.log2(uint256(uses) + 1, Math.Rounding.Ceil);
        tickets[ticketID(digest)] = BeefyClient.Ticket({
            blockNumber: uint64(block.number),
            validatorSetLen: uint32(n),
            numRequiredSignatures: uint32(Math.min(required, n / 3 + 1)),
            prevRandao: 0,
            bitfieldHash: keccak256(abi.encodePacked(bitfield))
        });
        emit BeefyClient.NewTicket(msg.sender, commitment.blockNumber);
    }

    function commitPrevRandao(bytes32 digest) external {
        bytes32 id = ticketID(digest);
        BeefyClient.Ticket storage ticket = tickets[id];
        if (ticket.blockNumber == 0) revert BeefyClient.InvalidTicket();
        if (ticket.prevRandao != 0) revert BeefyClient.PrevRandaoAlreadyCaptured();
        uint256 earliest = ticket.blockNumber + randaoCommitDelay;
        if (block.number < earliest) revert BeefyClient.WaitPeriodNotOver();
        if (block.number > earliest + randaoCommitExpiration) {
            delete tickets[id];
            emit BeefyClient.TicketExpired();
            return;
        }
        ticket.prevRandao = block.prevrandao;
    }

    function createFinalBitfield(bytes32 digest, uint256[] calldata bitfield)
        public
        view
        returns (uint256[] memory)
    {
        BeefyClient.Ticket storage ticket = tickets[ticketID(digest)];
        if (ticket.blockNumber == 0) revert BeefyClient.InvalidTicket();
        if (ticket.prevRandao == 0) revert BeefyClient.PrevRandaoNotCaptured();
        if (ticket.bitfieldHash != keccak256(abi.encodePacked(bitfield))) {
            revert BeefyClient.InvalidBitfield();
        }
        return Bitfield.subsample(
            ticket.prevRandao, bitfield, ticket.validatorSetLen, ticket.numRequiredSignatures
        );
    }

    function submitFinal(
        BeefyClient.Commitment calldata commitment,
        uint256[] calldata bitfield,
        ValidatorProof[] calldata proofs,
        BeefyClient.MMRLeaf calldata leaf,
        bytes32[] calldata leafProof,
        uint256 leafProofOrder
    ) external {
        if (commitment.blockNumber <= latestBeefyBlock) {
            revert BeefyClient.StaleCommitment();
        }
        bytes32 digest = computeCommitmentHash(commitment);
        uint256[] memory sample = createFinalBitfield(digest, bitfield);
        bytes32 id = ticketID(digest);
        if (proofs.length != tickets[id].numRequiredSignatures) {
            revert BeefyClient.InvalidValidatorProofLength();
        }
        BeefyClient.ValidatorSetState storage validators = validatorSet(commitment.validatorSetID);
        for (uint256 i; i < proofs.length; ++i) {
            verifyValidator(validators, sample, proofs[i], digest);
            Bitfield.unset(sample, proofs[i].index);
        }

        bytes32 root = mmrRoot(commitment);
        if (commitment.validatorSetID == nextValidatorSet.id) {
            if (leaf.nextAuthoritySetID <= nextValidatorSet.id) {
                revert BeefyClient.InvalidMMRLeaf();
            }
            if (!MMRProof.verifyLeafProof(root, hashLeaf(leaf), leafProof, leafProofOrder)) {
                revert BeefyClient.InvalidMMRLeafProof();
            }
            currentValidatorSet = nextValidatorSet;
            nextValidatorSet = BeefyClient.ValidatorSetState(
                leaf.nextAuthoritySetID,
                leaf.nextAuthoritySetLen,
                leaf.nextAuthoritySetRoot,
                createUint16Array(leaf.nextAuthoritySetLen)
            );
        }
        latestMMRRoot = root;
        latestBeefyBlock = commitment.blockNumber;
        delete tickets[id];
        emit BeefyClient.NewMMRRoot(root, commitment.blockNumber);
    }

    function verifyValidator(
        BeefyClient.ValidatorSetState storage validators,
        uint256[] memory bitfield,
        ValidatorProof calldata proof,
        bytes32 digest
    ) internal view {
        bytes32 keyHash = keccak256(abi.encodePacked(proof.root, proof.parameter));
        if (
            !SubstrateMerkleProof.verify(
                    validators.root, keyHash, proof.index, validators.length, proof.proof
                ) || !Bitfield.isSet(bitfield, proof.index)
        ) {
            revert BeefyClient.InvalidValidatorProof();
        }
        // leanVM prefixes the signature with a little-endian XMSS leaf index, independent of the validator index.
        bytes calldata sig = proof.signature;
        if (
            sig.length != 2264
                || !verifier.verify(
                    proof.root,
                    proof.parameter,
                    ScaleCodec.reverse32(uint32(bytes4(sig[:4]))),
                    digest,
                    bytes8(0),
                    sig[4:]
                )
        ) revert BeefyClient.InvalidSignature();
    }

    function validatorSet(uint64 id)
        internal
        view
        returns (BeefyClient.ValidatorSetState storage)
    {
        if (id == currentValidatorSet.id) {
            return currentValidatorSet;
        }
        if (id == nextValidatorSet.id) return nextValidatorSet;
        revert BeefyClient.InvalidCommitment();
    }

    function ticketID(bytes32 digest) internal view returns (bytes32) {
        return keccak256(abi.encode(msg.sender, digest));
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
