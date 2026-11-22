// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: intentionally vulnerable. Not real product code.
contract WeakTreasury {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    // Weakness: pays out with no caller check
    function withdraw(uint256 amount) external {
        payable(msg.sender).transfer(amount);
    }

    // Weakness: ownership can be changed by anyone
    function setOwner(address newOwner) external {
        owner = newOwner;
    }
}
