// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract WeakCalls {
    // Weakness 1: success flag thrown away
    function pay(address to, uint256 amount) external {
        to.call{value: amount}("");
    }

    // Weakness 2: flag stored but never used
    function pay2(address to, uint256 amount) external {
        (bool ok, ) = to.call{value: amount}("");
    }

    // Weakness 3: nothing captured at all
    function pay3(address to, uint256 amount) external {
        (, ) = to.call{value: amount}("");
    }
}
