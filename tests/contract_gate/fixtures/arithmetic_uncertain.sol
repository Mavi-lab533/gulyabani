// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: unchecked arithmetic and a narrowing cast need a human to decide.
contract Uncertain {
    function drain(uint256 a, uint256 b) external pure returns (uint256 r) {
        unchecked {
            r = a - b;
        }
    }

    function shrink(uint256 big) external pure returns (uint128) {
        return uint128(big);
    }
}
