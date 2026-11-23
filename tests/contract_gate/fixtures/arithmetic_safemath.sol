// SPDX-License-Identifier: MIT
pragma solidity ^0.6.12;

library SafeMath {
    function add(uint256 a, uint256 b) internal pure returns (uint256) { return a + b; }
}

// Test fixture: a file that uses SafeMath is not examined for raw operators.
contract UsesSafeMath {
    using SafeMath for uint256;
    uint256 public total;
    function addTo(uint256 x) external { total = total.add(x); }
}
