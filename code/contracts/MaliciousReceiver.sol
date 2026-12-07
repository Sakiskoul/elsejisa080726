// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {RenewBountyV3} from "./RenewBountyV3.sol";

contract MaliciousReceiver {
    RenewBountyV3 public immutable target;
    bool public reenter;
    bool public reject;

    constructor(RenewBountyV3 _target) {
        target = _target;
    }

    function setBehavior(bool _reenter, bool _reject) external {
        reenter = _reenter;
        reject = _reject;
    }

    function submit(bytes32 h, bytes32 nk, bytes32 eh, bytes32 ac)
        external payable returns (bytes32)
    {
        return target.submitPending{value: msg.value}(h, nk, eh, ac);
    }

    function finalize(bytes32 candId, bytes32 cp, uint64 idx,
                      RenewBountyV3.RenewalAuthorization calldata a) external {
        target.finalizeRenewal(candId, cp, idx, a);
    }

    function tryWithdraw() external {
        target.withdraw();
    }

    receive() external payable {
        if (reject) revert("no-thanks");
        if (reenter) target.withdraw();
    }
}
