// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture (harmless text, never compiled or deployed): anyone can choose
// the target and the data of a call made with this contract's identity.
interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract OpenExecutor {
    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function execute(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok, "call failed");
    }
}
