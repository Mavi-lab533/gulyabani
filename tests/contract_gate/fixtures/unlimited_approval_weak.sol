// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: intentionally weak.
interface IToken {
    function approve(address spender, uint256 amount) external returns (bool);
    function setApprovalForAll(address operator, bool approved) external;
}

contract WeakVault {
    IToken public token;
    uint256 constant MAX = type(uint256).max;

    // Weakness 1: direct unlimited amount
    function grantDirect(address spender) external {
        token.approve(spender, type(uint256).max);
    }

    // Weakness 2: unlimited amount through a constant
    function grantConstant(address spender) external {
        token.approve(spender, MAX);
    }

    // Weakness 3: older spellings
    function grantOld(address spender) external {
        token.approve(spender, ~uint256(0));
        token.approve(spender, uint256(-1));
    }

    // Weakness 4: amount written over several lines
    function grantMultiline(address spender) external {
        token.approve(
            spender,
            type(uint256)
                .max
        );
    }

    // Weakness 5: permanent operator approval
    function handOver(address operator) external {
        token.setApprovalForAll(operator, true);
    }

    // Weakness 6: signed authorization without deadline or nonce
    function permit(address owner, address spender, uint256 value, uint8 v, bytes32 r, bytes32 s) external {
    }
}
