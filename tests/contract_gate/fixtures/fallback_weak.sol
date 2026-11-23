// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: dangerous receive and fallback.
contract WeakReceiver {
    address public target;

    receive() external payable {
        selfdestruct(payable(msg.sender));
    }

    fallback() external payable {
        (bool ok, ) = target.call(msg.data);
        require(ok);
    }
}
