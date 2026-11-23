// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IRouter {
    struct ExactInputSingleParams {
        address tokenIn; address tokenOut; uint24 fee; address recipient;
        uint256 deadline; uint256 amountIn; uint256 amountOutMinimum; uint160 sqrtPriceLimitX96;
    }
    function swapExactTokensForTokens(uint256, uint256, address[] calldata, address, uint256) external returns (uint256[] memory);
    function exactInputSingle(ExactInputSingleParams calldata) external returns (uint256);
}

// Test fixture: trades that accept any price, and a copyable reward.
contract WeakTrader {
    IRouter public router;
    bytes32 public answerHash;

    function sellOld(uint256 amountIn, address[] calldata path) external {
        router.swapExactTokensForTokens(amountIn, 0, path, msg.sender, block.timestamp + 300);
    }

    function sellNew(address a, address b, uint256 amountIn) external {
        router.exactInputSingle(IRouter.ExactInputSingleParams({
            tokenIn: a, tokenOut: b, fee: 3000, recipient: msg.sender,
            deadline: block.timestamp, amountIn: amountIn, amountOutMinimum: 0, sqrtPriceLimitX96: 0
        }));
    }
}
