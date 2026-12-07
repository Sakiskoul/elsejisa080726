// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IRenewalVerifier} from "./RenewBountyV3.sol";

contract AttestedRenewalVerifier is IRenewalVerifier {
    address public immutable operator = msg.sender;
    mapping(bytes32 => bool) public approved;
    event Approved(bytes32 indexed envelope);

    function approve(bytes32 envelope) external {
        require(msg.sender == operator, "operator");
        approved[envelope] = true;
        emit Approved(envelope);
    }

    function verify(bytes calldata sig, bytes calldata pk, bytes calldata msgDigest)
        external view returns (bool)
    {
        return approved[keccak256(abi.encode(sig, pk, msgDigest))];
    }
}
