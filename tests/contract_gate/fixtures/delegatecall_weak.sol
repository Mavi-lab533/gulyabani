// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract WeakProxy {
    // target comes straight from the caller
    function execute(address target, bytes calldata data) external {
        target.delegatecall(data);
    }
}
