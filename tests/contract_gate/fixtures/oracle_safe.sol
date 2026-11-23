// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IFeed {
    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);
}

// Test fixture: the freshness value is checked.
contract SafeOracleUser {
    IFeed public feed;

    function price() external view returns (int256) {
        (, int256 answer, , uint256 updatedAt, ) = feed.latestRoundData();
        require(block.timestamp - updatedAt < 1 hours, "stale");
        require(answer > 0, "bad");
        return answer;
    }
}
