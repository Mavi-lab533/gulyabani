// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: tricks that must NOT make a vulnerable function look protected.
contract Evasions {
    // msg.sender compared with zero is not an access check
    function withdraw(uint256 amount) external {
        require(msg.sender != address(0));
        payable(msg.sender).transfer(amount);
    }

    // words in comments and strings are not code
    function mint(uint256 amount) external {
        // onlyOwner  require(msg.sender == owner)
        string memory note = "onlyOwner";
        total += amount;
    }

    uint256 public total;
}
