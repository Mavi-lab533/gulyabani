// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: whoever shows the answer first takes the reward.
contract Puzzle {
    bytes32 public answerHash;

    function solve(string calldata answer) external {
        require(keccak256(abi.encodePacked(answer)) == answerHash, "wrong");
        payable(msg.sender).transfer(address(this).balance);
    }
}
