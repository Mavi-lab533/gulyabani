// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture (harmless text, never compiled or deployed): an executor that
// only its owner may use.
contract OwnerExecutor {
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    receive() external payable {}

    function execute(address target, uint256 value, bytes calldata data) external onlyOwner {
        (bool ok, ) = target.call{value: value}(data);
        require(ok, "call failed");
    }
}
