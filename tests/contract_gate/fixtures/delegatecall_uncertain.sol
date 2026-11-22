// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract MutableProxy {
    address public implementation;

    fallback() external payable {
        implementation.delegatecall(msg.data);
    }

    function forward(bytes calldata data) external {
        (bool ok, ) = implementation.delegatecall(data);
        require(ok);
    }
}
