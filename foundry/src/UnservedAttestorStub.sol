// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IUnservedAttestor} from "./IUnservedAttestor.sol";

/// @notice STUB, kept for the v2 vectors. flop-receipt-root v0.3.2 has no unserved-channel
///         attestation (issue #4, question 1), so every reclaim through it fails closed.
///         Superseded in v0.3 by `UnservedProofVerifier`, which needs the proposed unserved leaf kind.
contract UnservedAttestorStub is IUnservedAttestor {
    error UnservedProofUnavailable();

    function verifyUnserved(bytes32, bytes32, uint64, bytes calldata) external pure returns (uint64, uint128) {
        revert UnservedProofUnavailable();
    }
}
