// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: block values used only for time checks.
contract TimeLock {
    uint256 public unlockTime;

    function lock(uint256 secondsFromNow) external {
        unlockTime = block.timestamp + secondsFromNow;
    }

    function release() external view returns (bool) {
        require(block.timestamp >= unlockTime, "too early");
        return block.number > 0;
    }
}
