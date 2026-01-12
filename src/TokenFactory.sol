// SPDX-License-Identifier: MIT
// @audit-info-written - Version constraint 0.8.20 contains known severe issues (https://github.com/argotorg/solidity/blob/9cc88f9325e503ff8e54d8d0376898856463b535/docs/bugs_by_version.json#L1961C5-L1968C33)
// @audit-info-written - PUSH0 is not supported by all chains
pragma solidity 0.8.20;

import { Ownable } from "@openzeppelin/contracts/access/Ownable.sol";

/* 
* @title TokenFactory
* @dev Allows the owner to deploy new ERC20 contracts
* @dev This contract will be deployed on both an L1 & an L2
*/
contract TokenFactory is Ownable {
    mapping(string tokenSymbol => address tokenAddress) private s_tokenToAddress;

    // @audit-info-written - Missing indexed fields
    event TokenDeployed(string symbol, address addr);

    constructor() Ownable(msg.sender) { }

    /*
     * @dev Deploys a new ERC20 contract
     * @param symbol The symbol of the new token
     * @param contractBytecode The bytecode of the new token
     */
    // @audit-question - Is this a gas effcient way to deploy new contracts?
    // @audit-question - Why not pass constructor arguments separately instead of passing the full bytecode?
    // @audit-info-written - Instead of marking a function as public, consider marking it as external if it is not used internally.
    function deployToken(string memory symbol, bytes memory contractBytecode) public onlyOwner returns (address addr) {
        assembly {
            // @audit-issue-written - HIGH -> IMPACT: HIGH - LIKELIHOOD: HIGH
            // @audit-issue-written - This code will never work with ZKSync!!
            // @audit-issue-written - ZKSync requires the use of CREATE2 for contract deployment, it does not support CREATE
            // @audit-issue-written - https://docs.zksync.io/zksync-protocol/era-vm/differences/evm-instructions
            addr := create(0, add(contractBytecode, 0x20), mload(contractBytecode))
        }
        s_tokenToAddress[symbol] = addr;
        emit TokenDeployed(symbol, addr);
    }

    // @audit-info-written - Instead of marking a function as public, consider marking it as external if it is not used internally.
    function getTokenAddressFromSymbol(string memory symbol) public view returns (address addr) {
        return s_tokenToAddress[symbol];
    }
}
