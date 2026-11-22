// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract GulyabaniSafeCalls {
    function pay(address to, uint256 amount) external {
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "failed");
    }

    function pay2(address to, uint256 amount) external {
        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert();
    }

    function pay3(address to, uint256 amount) external {
        require(to.send(amount));
    }
}
