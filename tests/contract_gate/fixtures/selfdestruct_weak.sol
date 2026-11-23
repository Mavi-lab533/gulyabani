// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: anyone can destroy the contract.
contract WeakKill {
    function shutdown(address payable to) external {
        selfdestruct(to);
    }
}
