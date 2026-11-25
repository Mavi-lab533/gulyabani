// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture (harmless text, never compiled or deployed): a self-multicall
// and a call whose selector is checked against one allowed value.
contract SelfMulticall {
    bytes4 public constant ALLOWED_SELECTOR = 0x12345678;
    mapping(address => uint256) public balances;

    receive() external payable {
        balances[msg.sender] += msg.value;
    }

    function multicall(bytes[] calldata data) external {
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this).delegatecall(data[i]);
            require(ok, "call failed");
        }
    }

    function forward(address target, bytes calldata data) external {
        require(bytes4(data[:4]) == ALLOWED_SELECTOR, "selector not allowed");
        (bool ok, ) = target.call(data);
        require(ok, "call failed");
    }
}
