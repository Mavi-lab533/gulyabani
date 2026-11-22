// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract HumanOnly {
    function enter() external {
        require(tx.origin == msg.sender, "no contracts");
    }
}
