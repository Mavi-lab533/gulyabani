// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: proxy-style delegatecall, onward transfer, and state write in receive.
contract Odd {
    address public impl;
    address payable public sink;
    uint256 public hits;

    fallback() external payable {
        (bool ok, ) = impl.delegatecall(msg.data);
        require(ok);
    }

    receive() external payable {
        hits += 1;
        sink.transfer(msg.value);
    }
}
