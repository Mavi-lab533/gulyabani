// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture (harmless text, never compiled or deployed): the router address
// is set only by an admin; users choose only the call data.
interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract AdminRouterAdapter {
    address public owner;
    address public router;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor(address r) {
        owner = msg.sender;
        router = r;
    }

    function setRouter(address r) external onlyOwner {
        router = r;
    }

    function swap(IERC20 token, uint256 amount, bytes calldata routeData) external {
        token.transferFrom(msg.sender, address(this), amount);
        (bool ok, ) = router.call(routeData);
        require(ok, "swap failed");
    }
}
