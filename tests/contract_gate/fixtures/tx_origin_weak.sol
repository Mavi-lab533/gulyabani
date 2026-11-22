// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract WeakAuth {
    address public owner;

    modifier onlyOwner() {
        require(tx.origin == owner, "not owner");
        _;
    }

    function wipe() external {
        if (tx.origin != owner) revert();
    }
}
