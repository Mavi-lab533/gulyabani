// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

interface IRouter {
    function swapExactTokensForTokens(uint256, uint256, address[] calldata, address, uint256) external returns (uint256[] memory);
}
interface IPair { function getReserves() external view returns (uint112, uint112, uint32); }

// Test fixture: each function combines two weak signals into a known attack shape.
contract Combined {
    mapping(address => uint256) public balances;
    address public impl;
    IRouter public router;
    IPair public pair;

    // reentrancy + unchecked call
    function pay(uint256 amount) external {
        msg.sender.call{value: amount}("");
        balances[msg.sender] -= amount;
    }

    // no caller check + selfdestruct
    function destroy(address payable to) external {
        selfdestruct(to);
    }

    // no caller check + delegatecall to a caller-chosen target
    function upgrade(address target, bytes calldata data) external {
        target.delegatecall(data);
    }

    // no caller check + raw pre-0.8 arithmetic
    function withdraw(uint256 amount) external {
        balances[msg.sender] = balances[msg.sender] - amount;
    }

    // manipulable spot price + a trade that accepts any price
    function rebalance(uint256 amountIn, address[] calldata path) external {
        (uint112 r0, uint112 r1, ) = pair.getReserves();
        uint256 price = uint256(r1) / uint256(r0);
        router.swapExactTokensForTokens(amountIn, 0, path, msg.sender, price);
    }
}
