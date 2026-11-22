// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: the same functions, written safely. Must not raise this rule.
contract GulyabaniSafeTreasury {
    address public owner;
    mapping(address => bool) public isAllowed;
    uint256 public level;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function withdraw(uint256 amount) external onlyOwner {
        payable(msg.sender).transfer(amount);
    }

    function setOwner(address newOwner) external {
        if (msg.sender != owner) revert();
        owner = newOwner;
    }

    function pause() external {
        require(isAllowed[msg.sender], "not allowed");
    }

    // "skill" contains the letters k-i-l-l but is not a kill switch
    function skillUp(uint256 x) external {
        level = x;
    }
}
