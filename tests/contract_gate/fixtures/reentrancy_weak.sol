// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: classic reentrancy.
contract WeakBank {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount);
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] -= amount;
    }
}
