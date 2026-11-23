// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Test fixture: lottery that draws from block data.
contract WeakLottery {
    address[] public players;

    function enter() external payable {
        players.push(msg.sender);
    }

    function drawDirect() external {
        uint256 index = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao))) % players.length;
        payable(players[index]).transfer(address(this).balance);
    }

    function drawViaVariable() external {
        uint256 seed = block.number;
        uint256 pick = seed % players.length;
        payable(players[pick]).transfer(address(this).balance);
    }

    function coinFlip() external view returns (bool) {
        return block.timestamp % 2 == 0;
    }
}
