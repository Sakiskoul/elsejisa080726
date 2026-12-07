// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IRenewalVerifier} from "./RenewBountyV3.sol";

contract TestRenewalVerifier is IRenewalVerifier {
    address public immutable operator;
    mapping(bytes32 => bool) public markedInvalid;

    constructor() {
        operator = msg.sender;
    }

    function markInvalid(bytes32 authCommit, bool bad) external {
        require(msg.sender == operator, "only-operator");
        markedInvalid[authCommit] = bad;
    }

    function verify(bytes calldata authorization, bytes calldata,
                    bytes calldata) external view returns (bool) {
        return !markedInvalid[keccak256(authorization)];
    }
}
