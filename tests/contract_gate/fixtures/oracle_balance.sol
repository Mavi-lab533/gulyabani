// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IToken { function balanceOf(address) external view returns (uint256); }

// Test fixture: share price from the contract's own balance.
contract Vault {
    IToken public token;
    uint256 public totalShares;

    function sharePrice() external view returns (uint256) {
        return token.balanceOf(address(this)) * 1e18 / totalShares;
    }
}
