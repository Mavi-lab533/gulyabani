// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: no selfdestruct at all.
contract NoKill {
    address public owner;
    constructor() { owner = msg.sender; }
    function ping() external pure returns (uint256) { return 1; }
}
