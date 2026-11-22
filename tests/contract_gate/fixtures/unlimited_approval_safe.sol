// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: safe versions. Must not raise this rule.
interface IToken {
    function approve(address spender, uint256 amount) external returns (bool);
    function setApprovalForAll(address operator, bool approved) external;
}

contract GulyabaniSafeVault {
    IToken public token;
    uint256 public constant MAX_SUPPLY = 1000 ether;
    mapping(address => uint256) public nonces;

    function grantLimited(address spender, uint256 amount) external {
        require(amount <= 1000 ether, "too much");
        token.approve(spender, amount);
    }

    function grantSupplyCap(address spender) external {
        token.approve(spender, MAX_SUPPLY);
    }

    function revoke(address operator) external {
        token.setApprovalForAll(operator, false);
    }

    function permit(
        address owner, address spender, uint256 value,
        uint256 deadline, uint256 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp <= deadline, "expired");
        require(nonces[owner] == nonce, "bad nonce");
        nonces[owner] += 1;
    }

    // declared, but defines an ordinary delegate(address) with no signature
    function delegate(address to) external {
        nonces[to] = 0;
    }
}
