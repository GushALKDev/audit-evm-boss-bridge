// SPDX-License-Identifier: MIT
// @audit-info-written - PUSH0 is not supported by all chains
pragma solidity 0.8.20;

import { IERC20 } from "@openzeppelin/contracts/interfaces/IERC20.sol";
import { Ownable } from "@openzeppelin/contracts/access/Ownable.sol";

/// @title L1Vault
/// @author Boss Bridge Peeps
/// @notice This contract is responsible for locking & unlocking tokens on the L1 or L2
/// @notice It will approve the bridge to move money in and out of this contract
/// @notice It's owner should be the bridge
// @audit-question Each vault works with a single token. Is this a limitation we want?
contract L1Vault is Ownable {
    // @audit-info-written - This is a global variable, it should be a immutable
    IERC20 public token;

    constructor(IERC20 _token) Ownable(msg.sender) {
        token = _token;
    }

    // @audit-question Why not hardcore max allowance only to the bridge instead of having the possibility to approve any amount to any address?
    // @audit-info-written Missing NatSpec
    function approveTo(address target, uint256 amount) external onlyOwner {
        // @audit-info-written This should check the return value
        token.approve(target, amount);
    }
}
