// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture (harmless text, never compiled or deployed): a multicall router
// that only calls targets an admin put on an allowlist.
interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract AllowlistRouter {
    struct Call {
        address target;
        bytes data;
    }

    address public owner;
    mapping(address => bool) public allowedTarget;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function setAllowed(address target, bool allowed) external onlyOwner {
        allowedTarget[target] = allowed;
    }

    function pull(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function multicall(Call[] calldata calls) external {
        for (uint256 i = 0; i < calls.length; i++) {
            require(allowedTarget[calls[i].target], "target not allowed");
            (bool ok, ) = calls[i].target.call(calls[i].data);
            require(ok, "call failed");
        }
    }
}
