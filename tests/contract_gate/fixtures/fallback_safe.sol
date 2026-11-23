// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: plain receive, and a way to take the ether out.
contract Wallet {
    address public owner;
    event Received(address from, uint256 amount);

    constructor() { owner = msg.sender; }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    function withdraw() external {
        require(msg.sender == owner, "owner only");
        (bool ok, ) = owner.call{value: address(this).balance}("");
        require(ok);
    }
}
