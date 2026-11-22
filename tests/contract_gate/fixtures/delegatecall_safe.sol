// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract FixedProxy {
    address public immutable LIB;

    constructor(address lib) {
        LIB = lib;
    }

    function forward(bytes calldata data) external {
        (bool ok, ) = LIB.delegatecall(data);
        require(ok);
    }
}
