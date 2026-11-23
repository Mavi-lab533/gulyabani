// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: ether goes in and can never come out.
contract Piggy {
    mapping(address => uint256) public deposits;

    function deposit() external payable {
        deposits[msg.sender] += msg.value;
    }
}
