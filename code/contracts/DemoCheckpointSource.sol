// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ICheckpointSource} from "./RenewBountyV3.sol";

contract DemoCheckpointSource is ICheckpointSource {
    address public immutable operator;

    mapping(uint64 => bytes32) private idAt;       
    mapping(bytes32 => bytes32) public parentOf;   
    mapping(bytes32 => uint64) public coverage;    
    bytes32 private headId_;
    uint64 private headIndex_;

    constructor() { operator = msg.sender; }

    
    
    function setFinalizedCheckpoint(uint64 index, bytes32 checkpointId,
                                    bytes32 parent, uint64 coversUpToBlock,
                                    bool force) external {
        require(msg.sender == operator, "only-operator");
        if (!force && index > 0) {
            require(parentOf[checkpointId] == bytes32(0), "already-set");
            require(idAt[index - 1] == parent, "parent-mismatch");
            require(coversUpToBlock >= coverage[parent], "coverage-regression");
        }
        idAt[index] = checkpointId;
        parentOf[checkpointId] = parent;
        coverage[checkpointId] = coversUpToBlock;
        if (index >= headIndex_) { headId_ = checkpointId; headIndex_ = index; }
    }

    function finalizedHead() external view returns (bytes32, uint64) {
        return (headId_, headIndex_);
    }

    function checkpointAt(uint64 index) external view returns (bytes32) {
        return idAt[index];
    }

    function isFinalizedAncestor(bytes32 checkpointId, uint64 index)
        external view returns (bool) {
        if (checkpointId == bytes32(0) || index > headIndex_) return false;
        if (idAt[index] != checkpointId) return false;
        bytes32 node = headId_;
        for (uint64 i = headIndex_; i > index; i--) {
            node = parentOf[node];
            if (node == bytes32(0)) return false;
        }
        return node == checkpointId;
    }

    function coversBlock(bytes32 checkpointId, uint64 blockNumber)
        external view returns (bool) {
        return coverage[checkpointId] >= blockNumber && coverage[checkpointId] != 0;
    }
}
