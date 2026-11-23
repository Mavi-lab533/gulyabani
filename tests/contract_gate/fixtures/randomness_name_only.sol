// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: a variable named like a random value is set straight from block data.
contract Named {
    uint256 public randomSeed;
    function refresh() external {
        randomSeed = block.timestamp;
    }
}
