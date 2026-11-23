// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IPair { function getReserves() external view returns (uint112, uint112, uint32); }
interface IPool { function slot0() external view returns (uint160, int24, uint16, uint16, uint16, uint8, bool); }
interface IFeed {
    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);
    function latestAnswer() external view returns (int256);
}

// Test fixture: manipulable and stale prices.
contract WeakOracleUser {
    IPair public pair;
    IPool public pool;
    IFeed public feed;

    function spotFromReserves() external view returns (uint256) {
        (uint112 r0, uint112 r1, ) = pair.getReserves();
        return uint256(r1) * 1e18 / uint256(r0);
    }

    function spotFromPool() external view returns (uint160) {
        (uint160 sqrtPrice, , , , , , ) = pool.slot0();
        return sqrtPrice;
    }

    function priceNoFreshness() external view returns (int256) {
        (, int256 answer, , , ) = feed.latestRoundData();
        return answer;
    }

    function priceOld() external view returns (int256) {
        return feed.latestAnswer();
    }
}
