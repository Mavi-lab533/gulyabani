// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// The words tx.origin appear only in a comment and a string.
contract Clean {
    // never use tx.origin for authorization
    string public note = "tx.origin is dangerous";
    address public owner;

    function ping() external view returns (address) {
        return owner;
    }
}
