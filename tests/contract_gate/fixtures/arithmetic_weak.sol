// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

// Test fixture: pre-0.8 arithmetic wraps around silently.
contract WeakToken {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function transfer(address to, uint256 amount) external {
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }

    function mintTo(address to, uint256 amount) external {
        totalSupply = totalSupply + amount;
        balances[to] = balances[to] + amount;
    }
}
