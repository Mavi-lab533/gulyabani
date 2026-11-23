// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: checked arithmetic, counter-only unchecked block, literal-only math.
contract SafeToken {
    mapping(address => uint256) public balances;
    uint256 public constant DAY = 24 * 60 * 60;

    function transfer(address to, uint256 amount) external {
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }

    function sum(uint256[] calldata xs) external pure returns (uint256 total) {
        for (uint256 i = 0; i < xs.length; ) {
            total += xs[i];
            unchecked { ++i; }
        }
    }

    function widen(uint64 small) external pure returns (uint256) {
        return uint256(small);
    }

    function literalCast() external pure returns (uint8) {
        return uint8(200);
    }
}
