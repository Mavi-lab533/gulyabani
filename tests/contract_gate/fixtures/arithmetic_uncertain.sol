// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: unchecked arithmetic and a narrowing cast need a human to decide.
// 'drain' can be called from outside, changes state and has no comparison guard, so it stays medium.
contract Uncertain {
    uint256 public total;

    function drain(uint256 a, uint256 b) external {
        unchecked {
            total = a - b;
        }
    }

    function shrink(uint256 big) external pure returns (uint128) {
        return uint128(big);
    }
}
