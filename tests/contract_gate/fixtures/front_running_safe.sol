// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IRouter {
    function swapExactTokensForTokens(uint256, uint256, address[] calldata, address, uint256) external returns (uint256[] memory);
}

// Test fixture: caller-supplied minimum and deadline.
contract SafeTrader {
    IRouter public router;

    function sell(uint256 amountIn, uint256 minOut, address[] calldata path, uint256 deadline) external {
        router.swapExactTokensForTokens(amountIn, minOut, path, msg.sender, deadline);
    }
}
