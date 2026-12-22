// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Snowfork <contact@snowfork.com>
pragma solidity 0.8.34;

import {ECDSA} from "openzeppelin/utils/cryptography/ECDSA.sol";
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

/// Experimental BEEFY client. Authority roots commit to distinct leanXMSS keys.
contract BeefyClientXMSS {
    struct ValidatorProof {
        uint256 index;
        bytes20 root;
        bytes20 parameter;
        bytes signature;
        bytes32[] proof;
    }

    struct PendingSample {
        bytes32 digest;
        uint256[] remaining;
    }

    uint256 public constant fiatShamirRequiredSignatures = 93;
    mapping(address => PendingSample) private pending;

    error BootstrapDisabled();
    error Unauthorized();

    address public immutable governance;
    bytes32 public immutable genesisHash;
    BeefyClient.ValidatorSet public ecdsaSet;
    bool public ecdsaDisabled;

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
        BeefyClient.ValidatorSet memory trusted,
        bytes32 genesis
    ) {
        require(
            address(_verifier).codehash
                == 0x2a359a3cc911e527523a68d0e415219970a29ad71e015671ca789086827eb754,
            "wrong leanXMSS verifier"
        );
        require(trusted.length != 0, "empty validator set");
        governance = msg.sender;
        genesisHash = genesis;
        ecdsaSet = trusted;
        verifier = _verifier;
        randaoCommitDelay = delay;
        randaoCommitExpiration = expiration;
        minNumRequiredSignatures = minimum;
        latestBeefyBlock = initialBlock;
    }

    function disableEcdsaBootstrap() external {
        if (msg.sender != governance) revert Unauthorized();
        ecdsaDisabled = true;
    }

    /// The trusted ECDSA set signs both roots. Check a full quorum once, in index order.
    function bootstrap(
        BeefyClient.Commitment calldata commitment,
        BeefyClient.ValidatorProof[] calldata proofs,
        BeefyClient.MMRLeaf calldata leaf,
        bytes32[] calldata leafProof,
        uint256 leafProofOrder
    ) external {
        if (ecdsaDisabled || nextValidatorSet.length != 0) {
            revert BootstrapDisabled();
        }
        if (commitment.validatorSetID != ecdsaSet.id) revert BeefyClient.InvalidCommitment();
        bytes32 digest = freshCommitmentHash(commitment);
        uint256 n = ecdsaSet.length;
        if (proofs.length < n - (n - 1) / 3) revert BeefyClient.InvalidValidatorProofLength();
        for (uint256 i; i < proofs.length; ++i) {
            BeefyClient.ValidatorProof calldata proof = proofs[i];
            if (
                (i != 0 && proof.index <= proofs[i - 1].index)
                    || !SubstrateMerkleProof.verify(
                        ecdsaSet.root,
                        keccak256(abi.encodePacked(proof.account)),
                        proof.index,
                        n,
                        proof.proof
                    )
            ) revert BeefyClient.InvalidValidatorProof();
            if (ECDSA.recover(digest, proof.v, proof.r, proof.s) != proof.account) {
                revert BeefyClient.InvalidSignature();
            }
        }
        applyCommitment(commitment, leaf, leafProof, leafProofOrder);
    }

    function submitInitial(
        BeefyClient.Commitment calldata commitment,
        uint256[] calldata bitfield,
        ValidatorProof calldata proof
    ) external {
        bytes32 digest = freshCommitmentHash(commitment);
        BeefyClient.ValidatorSetState storage validators = validatorSet(commitment.validatorSetID);
        uint256 n = validators.length;
        validateClaim(bitfield, n);
        verifyValidator(
            validators, bitfield, proof, xmssMessage(commitment), commitment.blockNumber
        );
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
        bytes32 digest = freshCommitmentHash(commitment);
        uint256[] memory sample = createFinalBitfield(digest, bitfield);
        verifyBatch(commitment, sample, proofs, true);

        delete tickets[ticketID(digest)];
        applyCommitment(commitment, leaf, leafProof, leafProofOrder);
    }

    function validateClaim(uint256[] calldata bitfield, uint256 n) internal pure {
        if (
            bitfield.length != Bitfield.containerLength(n)
                || Bitfield.countSetBits(bitfield, n) < n - (n - 1) / 3
        ) {
            revert BeefyClient.InvalidBitfield();
        }
        Bitfield.validatePadding(bitfield, n);
    }

    function createFiatShamirFinalBitfield(
        BeefyClient.Commitment calldata commitment,
        uint256[] calldata bitfield
    ) external view returns (uint256[] memory) {
        return fiatShamirSample(
            computeCommitmentHash(commitment), bitfield, validatorSet(commitment.validatorSetID)
        );
    }

    function fiatShamirSample(
        bytes32 digest,
        uint256[] calldata bitfield,
        BeefyClient.ValidatorSetState storage validators
    ) internal view returns (uint256[] memory) {
        uint256 n = validators.length;
        validateClaim(bitfield, n);
        // Keep the transcript identical to BeefyClient.createFiatShamirHash.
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

    // A relayer can replace its own unfinished sample by starting again from scratch.
    function submitFiatShamirInitial(
        BeefyClient.Commitment calldata commitment,
        uint256[] calldata bitfield,
        ValidatorProof[] calldata proofs
    ) external {
        bytes32 digest = freshCommitmentHash(commitment);
        uint256[] memory sample =
            fiatShamirSample(digest, bitfield, validatorSet(commitment.validatorSetID));
        verifyBatch(commitment, sample, proofs, false);
        pending[msg.sender] = PendingSample(digest, sample);
    }

    function submitFiatShamirBatch(
        BeefyClient.Commitment calldata commitment,
        ValidatorProof[] calldata proofs
    ) external {
        pending[msg.sender].remaining = continueSample(commitment, proofs, false);
    }

    function submitFiatShamirFinal(
        BeefyClient.Commitment calldata commitment,
        ValidatorProof[] calldata proofs,
        BeefyClient.MMRLeaf calldata leaf,
        bytes32[] calldata leafProof,
        uint256 leafProofOrder
    ) external {
        continueSample(commitment, proofs, true);
        delete pending[msg.sender];
        applyCommitment(commitment, leaf, leafProof, leafProofOrder);
    }

    function continueSample(
        BeefyClient.Commitment calldata commitment,
        ValidatorProof[] calldata proofs,
        bool finalBatch
    ) internal view returns (uint256[] memory sample) {
        PendingSample storage ticket = pending[msg.sender];
        bytes32 digest = freshCommitmentHash(commitment);
        if (ticket.digest != digest) revert BeefyClient.InvalidTicket();
        sample = ticket.remaining;
        verifyBatch(commitment, sample, proofs, finalBatch);
    }

    function applyCommitment(
        BeefyClient.Commitment calldata commitment,
        BeefyClient.MMRLeaf calldata leaf,
        bytes32[] calldata leafProof,
        uint256 leafProofOrder
    ) internal {
        bytes32 root = bytes32(commitment.payload[0].data);
        bytes32 nextRoot = bytes32(commitment.payload[1].data);
        if (nextValidatorSet.length == 0 || commitment.validatorSetID == nextValidatorSet.id) {
            if (
                leaf.parentNumber != commitment.blockNumber - 1
                    || leaf.nextAuthoritySetID != uint256(commitment.validatorSetID) + 1
                    || leaf.nextAuthoritySetLen == 0
            ) {
                revert BeefyClient.InvalidMMRLeaf();
            }
            if (!MMRProof.verifyLeafProof(root, hashLeaf(leaf), leafProof, leafProofOrder)) {
                revert BeefyClient.InvalidMMRLeafProof();
            }
            currentValidatorSet = nextValidatorSet;
            nextValidatorSet = BeefyClient.ValidatorSetState(
                leaf.nextAuthoritySetID,
                leaf.nextAuthoritySetLen,
                nextRoot,
                createUint16Array(leaf.nextAuthoritySetLen)
            );
        } else if (nextRoot != nextValidatorSet.root) {
            revert BeefyClient.InvalidCommitment();
        }
        latestMMRRoot = root;
        latestBeefyBlock = commitment.blockNumber;
        emit BeefyClient.NewMMRRoot(root, commitment.blockNumber);
    }

    function verifyBatch(
        BeefyClient.Commitment calldata commitment,
        uint256[] memory sample,
        ValidatorProof[] calldata proofs,
        bool finalBatch
    ) internal view {
        uint256 remaining = Bitfield.countSetBits(sample);
        if (
            proofs.length == 0
                || (finalBatch ? proofs.length != remaining : proofs.length >= remaining)
        ) {
            revert BeefyClient.InvalidValidatorProofLength();
        }
        BeefyClient.ValidatorSetState storage validators = validatorSet(commitment.validatorSetID);
        bytes32 message = xmssMessage(commitment);
        for (uint256 i; i < proofs.length; ++i) {
            verifyValidator(validators, sample, proofs[i], message, commitment.blockNumber);
            Bitfield.unset(sample, proofs[i].index);
        }
    }

    function verifyValidator(
        BeefyClient.ValidatorSetState storage validators,
        uint256[] memory bitfield,
        ValidatorProof calldata proof,
        bytes32 message,
        uint32 height
    ) internal view {
        bytes32 keyHash = keccak256(abi.encodePacked(proof.root, proof.parameter));
        if (
            !SubstrateMerkleProof.verify(
                    validators.root, keyHash, proof.index, validators.length, proof.proof
                ) || !Bitfield.isSet(bitfield, proof.index)
        ) {
            revert BeefyClient.InvalidValidatorProof();
        }
        bytes calldata sig = proof.signature;
        if (
            sig.length != 2264 || bytes4(sig[:4]) != ScaleCodec.encodeU32(height)
                || !verifier.verify(
                    proof.root, proof.parameter, height, message, "BEEFYVT1", sig[4:]
                )
        ) revert BeefyClient.InvalidSignature();
    }

    function validatorSet(uint64 id)
        internal
        view
        returns (BeefyClient.ValidatorSetState storage)
    {
        if (currentValidatorSet.length != 0 && id == currentValidatorSet.id) {
            return currentValidatorSet;
        }
        if (nextValidatorSet.length != 0 && id == nextValidatorSet.id) return nextValidatorSet;
        revert BeefyClient.InvalidCommitment();
    }

    function ticketID(bytes32 digest) internal view returns (bytes32) {
        return keccak256(abi.encode(msg.sender, digest));
    }

    function freshCommitmentHash(BeefyClient.Commitment calldata commitment)
        internal
        view
        returns (bytes32)
    {
        if (commitment.blockNumber <= latestBeefyBlock) revert BeefyClient.StaleCommitment();
        return computeCommitmentHash(commitment);
    }

    function computeCommitmentHash(BeefyClient.Commitment calldata commitment)
        public
        pure
        returns (bytes32)
    {
        return keccak256(encodeCommitment(commitment));
    }

    function xmssMessage(BeefyClient.Commitment calldata commitment)
        internal
        view
        returns (bytes32)
    {
        return keccak256(bytes.concat("BEEFY/vote/1", genesisHash, encodeCommitment(commitment)));
    }

    function encodeCommitment(BeefyClient.Commitment calldata commitment)
        internal
        pure
        returns (bytes memory)
    {
        BeefyClient.PayloadItem[] calldata items = commitment.payload;
        if (items.length != 2 || items[0].payloadID != "mh" || items[1].payloadID != "xm") {
            revert BeefyClient.CommitmentNotRelevant();
        }
        if (items[0].data.length != 32) revert BeefyClient.InvalidMMRRootLength();
        if (items[1].data.length != 32) revert BeefyClient.InvalidCommitment();
        return bytes.concat(
            ScaleCodec.checkedEncodeCompactU32(2),
            items[0].payloadID,
            ScaleCodec.checkedEncodeCompactU32(32),
            items[0].data,
            items[1].payloadID,
            ScaleCodec.checkedEncodeCompactU32(32),
            items[1].data,
            ScaleCodec.encodeU32(commitment.blockNumber),
            ScaleCodec.encodeU64(commitment.validatorSetID)
        );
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
