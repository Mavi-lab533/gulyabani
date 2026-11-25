// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture (harmless text, never compiled or deployed): the target is fixed
// at construction and the selector is fixed in the code.
interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract FixedPayout {
    IERC20 public immutable token;
    mapping(address => uint256) public owed;

    constructor(IERC20 t) {
        token = t;
    }

    function claim() external {
        uint256 amount = owed[msg.sender];
        owed[msg.sender] = 0;
        (bool ok, ) = address(token).call(abi.encodeWithSelector(IERC20.transfer.selector, msg.sender, amount));
        require(ok, "transfer failed");
    }
}
