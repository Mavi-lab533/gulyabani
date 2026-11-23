// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: guarded selfdestruct, unknown modifier, and an internal one.
contract Guarded {
    address public owner;

    function shutdown(address payable to) external {
        require(msg.sender == owner, "owner only");
        selfdestruct(to);
    }

    modifier mystery() { _; }

    function closeShop(address payable to) external mystery {
        selfdestruct(to);
    }

    function _die(address payable to) internal {
        selfdestruct(to);
    }
}
