// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FlopReceiptRoot} from "flop-receipt-root/FlopReceiptRoot.sol";
import {IServedRegistry} from "./IServedRegistry.sol";
import {IUnservedAttestor} from "./IUnservedAttestor.sol";

/// @title UnservedProofVerifier (reference, IF-D8 v0.4)
/// @notice Proves "channel unserved" from a FlopUnservedLeaf that sits in the same sorted-pair tree,
///         under the same EIP-712 ReceiptRoot, as flop-receipt-root's Settled leaves. It reads the
///         accepted roots from an unmodified FlopReceiptRoot v0.3.2 and applies its `verify` rules to
///         the second leaf kind. It also holds the cross-consumer state that rules out double-dipping:
///         - a channel seen served (any consumer acted on a Settled leaf) can never be reclaimed;
///         - a channel recorded unserved can never be paid on a Settled leaf through a wired consumer;
///         - each caller can spend a channel's unserved record once, whichever epoch roots it;
///         - a Settled leaf and an unserved record for one channel, or two different unserved records
///           for one channel, are attester-signed contradictions: anyone can prove them, and the
///           verifier then refuses every reclaim for good.
/// @dev Reference only: not audited, not deployed. The unserved leaf kind is a proposal to upstream.
contract UnservedProofVerifier is IUnservedAttestor, IServedRegistry {
    struct UnservedRecord {
        bytes32 genesis;
        bytes32 channelId;
        bytes32 agent;
        bytes32 miner;
        bytes32 modelHash;
        uint128 escrow;
        uint64 openedBlock;
        uint64 expiryBlock;
        uint64 closedBlock;
        bytes32 closedBlockHash;
        uint32 eventIndex;
    }

    bytes32 public constant UNSERVED_TYPEHASH = keccak256(
        "FlopUnservedLeaf(bytes32 genesis,bytes32 channelId,bytes32 agent,bytes32 miner,bytes32 modelHash,uint128 escrow,uint64 openedBlock,uint64 expiryBlock,uint64 closedBlock,bytes32 closedBlockHash,uint32 eventIndex)"
    );
    bytes32 public constant UNSERVED_KEY_TAG = keccak256("InferenceFi.IF-D8.unservedKey.v1");
    uint256 public constant MAX_PROOF = 64;

    FlopReceiptRoot public immutable ROOTS;

    mapping(bytes32 channelId => bool) public isServed;
    mapping(bytes32 channelId => bytes32 leaf) public unservedLeaf;
    mapping(address consumer => mapping(bytes32 key => bool)) public isSpent;
    bool public frozen;

    event ChannelServedRecorded(bytes32 indexed channelId);
    event ChannelUnservedRecorded(bytes32 indexed channelId, bytes32 leaf);
    event UnservedSpentBy(address indexed consumer, bytes32 indexed channelId);
    event ConflictProven(bytes32 indexed channelId);

    error ProofRejected();
    error BadAttestation();
    error AttestationMismatch();
    error UnservedProofRejected();
    error ChannelServed();
    error ChannelUnserved();
    error UnservedSpent();
    error NotAConflict();
    error VerifierFrozen();

    constructor(FlopReceiptRoot roots) {
        ROOTS = roots;
    }

    // ------------------------------------------------------------------ hashing

    function unservedLeafOf(UnservedRecord memory u) public pure returns (bytes32) {
        // Two static-only halves concatenate to exactly abi.encode(UNSERVED_TYPEHASH, ...all 11 fields).
        bytes memory head = abi.encode(UNSERVED_TYPEHASH, u.genesis, u.channelId, u.agent, u.miner, u.modelHash);
        bytes memory tail = abi.encode(u.escrow, u.openedBlock, u.expiryBlock, u.closedBlock, u.closedBlockHash, u.eventIndex);
        return keccak256(bytes.concat(keccak256(bytes.concat(head, tail))));
    }

    function unservedKeyOf(bytes32 genesis, bytes32 channelId) public pure returns (bytes32) {
        return keccak256(abi.encode(UNSERVED_KEY_TAG, genesis, channelId));
    }

    /// @notice FlopReceiptRoot.verify's rules for the unserved leaf kind. Reads only; never reverts on a bad proof.
    function verifyUnservedProof(uint64 epoch, UnservedRecord memory u, bytes32[] memory proof) public view returns (bool) {
        if (ROOTS.frozen() || proof.length > MAX_PROOF) return false;
        (bytes32 root, uint64 fromBlock, uint64 toBlock,) = ROOTS.epochs(epoch);
        if (root == bytes32(0) || u.genesis != ROOTS.GENESIS()) return false;
        if (u.closedBlock < fromBlock || u.closedBlock > toBlock) return false;
        if (u.openedBlock > u.expiryBlock || u.expiryBlock > u.closedBlock) return false;
        bytes32 h = unservedLeafOf(u);
        for (uint256 i; i < proof.length; ++i) {
            bytes32 p = proof[i];
            h = h <= p ? keccak256(abi.encodePacked(h, p)) : keccak256(abi.encodePacked(p, h));
        }
        return h == root;
    }

    // ------------------------------------------------------------------ served / unserved

    /// @inheritdoc IServedRegistry
    function recordServed(uint64 epoch, FlopReceiptRoot.Settlement calldata s, bytes32[] calldata proof) external {
        if (!ROOTS.verify(epoch, s, proof)) revert ProofRejected();
        if (unservedLeaf[s.channelId] != bytes32(0)) revert ChannelUnserved();
        if (!isServed[s.channelId]) {
            isServed[s.channelId] = true;
            emit ChannelServedRecorded(s.channelId);
        }
    }

    function recordUnserved(uint64 epoch, UnservedRecord memory u, bytes32[] memory proof) public {
        if (frozen) revert VerifierFrozen();
        if (!verifyUnservedProof(epoch, u, proof)) revert UnservedProofRejected();
        if (isServed[u.channelId]) revert ChannelServed();
        if (unservedLeaf[u.channelId] == bytes32(0)) {
            bytes32 leaf = unservedLeafOf(u);
            unservedLeaf[u.channelId] = leaf;
            emit ChannelUnservedRecorded(u.channelId, leaf);
        }
    }

    /// @inheritdoc IUnservedAttestor
    /// @dev `attestation` = canonical `abi.encode(uint64 recordEpoch, UnservedRecord u, bytes32[] proof)`, with
    ///      `recordEpoch <= epoch`. The unserved state is the channel's opening state, so the last finalized
    ///      height is `openedBlock` and nothing is owed.
    function verifyUnserved(bytes32 genesis, bytes32 channelId, uint64 epoch, bytes calldata attestation)
        external
        returns (uint64 lastFinalizedHeight, uint128 owed)
    {
        if (frozen) revert VerifierFrozen();
        (uint64 recordEpoch, UnservedRecord memory u, bytes32[] memory proof) = decodeAttestation(attestation);
        if (u.genesis != genesis || u.channelId != channelId) revert AttestationMismatch();
        if (recordEpoch > epoch) revert UnservedProofRejected();
        recordUnserved(recordEpoch, u, proof);
        bytes32 key = unservedKeyOf(genesis, channelId);
        if (isSpent[msg.sender][key]) revert UnservedSpent();
        isSpent[msg.sender][key] = true;
        emit UnservedSpentBy(msg.sender, channelId);
        return (u.openedBlock, 0);
    }

    // ------------------------------------------------------------------ contradictions

    function proveConflict(
        uint64 sEpoch,
        FlopReceiptRoot.Settlement calldata s,
        bytes32[] calldata sProof,
        uint64 uEpoch,
        UnservedRecord calldata u,
        bytes32[] calldata uProof
    ) external {
        if (frozen) revert VerifierFrozen();
        bool both = ROOTS.verify(sEpoch, s, sProof) && verifyUnservedProof(uEpoch, u, uProof);
        if (!both || s.genesis != u.genesis || s.channelId != u.channelId) revert NotAConflict();
        frozen = true;
        emit ConflictProven(s.channelId);
    }

    function proveDoubleUnserved(
        uint64 e1,
        UnservedRecord calldata u1,
        bytes32[] calldata p1,
        uint64 e2,
        UnservedRecord calldata u2,
        bytes32[] calldata p2
    ) external {
        if (frozen) revert VerifierFrozen();
        bool both = verifyUnservedProof(e1, u1, p1) && verifyUnservedProof(e2, u2, p2);
        if (!both || u1.channelId != u2.channelId || unservedLeafOf(u1) == unservedLeafOf(u2)) revert NotAConflict();
        frozen = true;
        emit ConflictProven(u1.channelId);
    }

    // ------------------------------------------------------------------ attestation bytes

    /// @notice Canonical `abi.encode(uint64, UnservedRecord, bytes32[])` bytes only; anything else is BadAttestation.
    /// @dev Checked by hand (offset, exact length, clean high bits, field order), so `abi.decode` cannot revert.
    function decodeAttestation(bytes calldata a)
        public
        pure
        returns (uint64 recordEpoch, UnservedRecord memory u, bytes32[] memory proof)
    {
        uint256 head = 13 * 32;
        if (a.length < head + 32 || _word(a, 12) != head) revert BadAttestation();
        uint256 n = _word(a, 13);
        if (n > (a.length - head - 32) / 32 || a.length != head + 32 + 32 * n) revert BadAttestation();
        if (_word(a, 0) >> 64 != 0 || _word(a, 6) >> 128 != 0) revert BadAttestation();
        if (_word(a, 7) >> 64 != 0 || _word(a, 8) >> 64 != 0 || _word(a, 9) >> 64 != 0) revert BadAttestation();
        if (_word(a, 11) >> 32 != 0) revert BadAttestation();
        (recordEpoch, u, proof) = abi.decode(a, (uint64, UnservedRecord, bytes32[]));
        if (u.openedBlock > u.expiryBlock || u.expiryBlock > u.closedBlock) revert BadAttestation();
    }

    function _word(bytes calldata a, uint256 i) private pure returns (uint256) {
        return uint256(bytes32(a[32 * i:32 * i + 32]));
    }
}
