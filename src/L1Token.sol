// SPDX-License-Identifier: MIT
// @audit-info-written - PUSH0 is not supported by all chains
pragma solidity 0.8.20;

import { ERC20 } from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract L1Token is ERC20 {
    // @audit-info-written - Large literal values multiples of 10000 can be replaced with scientific notation 1_000_000 -> 1e6
    uint256 private constant INITIAL_SUPPLY = 1_000_000;

    constructor() ERC20("BossBridgeToken", "BBT") {
        _mint(msg.sender, INITIAL_SUPPLY * 10 ** decimals());
    }
}
