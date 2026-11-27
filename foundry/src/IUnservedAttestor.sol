// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Proves that a channel was NOT served, for OmerMinter's reclaim. An implementation must show,
///         for `genesis` and an epoch at or before the checkpoint `epoch`, that `channelId` closed on
///         FLOP with no Settled event, and return the height of its last finalized state and the OMER
///         still owed to the provider. It reverts if it cannot.
/// @dev Not `view` since v0.4: `UnservedProofVerifier` spends the proof (once per caller and channel)
///      and records the channel as unserved. Stricter implementations (`view`, `pure`) still conform.
interface IUnservedAttestor {
    function verifyUnserved(bytes32 genesis, bytes32 channelId, uint64 epoch, bytes calldata attestation)
        external
        returns (uint64 lastFinalizedHeight, uint128 owed);
}
