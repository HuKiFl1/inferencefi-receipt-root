// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FlopReceiptRoot} from "flop-receipt-root/FlopReceiptRoot.sol";

/// @notice Called by every consumer that acts on a Settled leaf, so the channel is known served and
///         can never be reclaimed as unserved. Reverts if the channel was already recorded unserved.
interface IServedRegistry {
    function recordServed(uint64 epoch, FlopReceiptRoot.Settlement calldata s, bytes32[] calldata proof) external;
}
