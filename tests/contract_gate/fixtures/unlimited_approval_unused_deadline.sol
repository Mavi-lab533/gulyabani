// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract UnusedDeadline {
    function permit(address owner, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        // deadline is accepted but never checked
    }
}
