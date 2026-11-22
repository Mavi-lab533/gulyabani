// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Uncertain {
    mapping(address => uint256) public balances;

    // A normal user withdrawal with per-caller accounting: reported only as low/uncertain
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }

    // A modifier this rule cannot identify: reported as uncertain
    function pause() external guardedByGovernor {
    }
}
