// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ICheckpointSource {
    function finalizedHead() external view returns (bytes32 headId, uint64 headIndex);
    function checkpointAt(uint64 index) external view returns (bytes32);
    
    
    function isFinalizedAncestor(bytes32 checkpointId, uint64 index) external view returns (bool);
    
    
    function coversBlock(bytes32 checkpointId, uint64 blockNumber) external view returns (bool);
}

interface IRenewalVerifier {
    function verify(bytes calldata signature, bytes calldata outgoingPublicKey,
                    bytes calldata message) external view returns (bool);
}

contract RenewBountyV3 {
    ICheckpointSource public immutable checkpoints;
    IRenewalVerifier public immutable verifier;
    bool public immutable verifyAtFinalize;      
    uint64 public immutable challengeWindowSlots;
    uint96 public immutable minBond;
    uint96 public immutable challengeDeposit;
    bytes32 public immutable policyId;

    enum Status { None, Pending, Challengeable, Effective, Rejected, Expired, LostRace }

    
    struct RenewalAuthorization {
        bytes32 previousAnchorId;   
        bytes outgoingPublicKey;    
        bytes incomingPublicKey;    
        uint32 outgoingWave;        
        uint64 alphaNext;           
        uint64 betaCurrent;
        bytes32 policyIdField;
        bytes signature;            
    }

    struct Record {
        address owner;          uint96 endowment;
        uint96 rewardPerWave;   uint32 wave;   uint64 lastBlock;  uint64 anchoredAtBlock;
        bytes32 keyCommit;      
        bytes32 headId;         
        bytes32 currentEvidenceAnchorId; 
        bytes32 lastTag;        
    }

    struct Candidate {
        address relayer;        uint64 submitBlock;   uint32 wave;   Status status;
        bytes32 h;
        bytes32 newKeyCommit;
        bytes32 expectedHead;   
        bytes32 authCommit;     
        bytes32 newEvidenceAnchorId;
        bytes32 tag;
        uint96 bond;            uint64 challengeDeadline;
    }

    uint64[] public alphaNext;   
    uint64[] public beta;        

    mapping(bytes32 => Record) public records;
    mapping(bytes32 => Candidate) public candidates;
    mapping(address => uint256) public owed;

    event Anchored(bytes32 indexed h, address owner, uint96 endowment, uint96 rewardPerWave, uint64 blockNo);
    event PendingSubmitted(bytes32 indexed h, bytes32 indexed candId, uint32 wave,
                           address relayer, uint64 submitBlock, bytes32 expectedHead,
                           bytes32 authCommit, uint96 bond);
    event Challengeable(bytes32 indexed candId, bytes32 tag, uint64 challengeDeadline);
    event Challenged(bytes32 indexed candId, address challenger, bool authorizationValid);
    event StatusChanged(bytes32 indexed candId, Status status);
    event Renewed(bytes32 indexed h, uint32 wave, address relayer, uint96 reward, bytes32 tag);
    event CandidateCleaned(bytes32 indexed candId);
    event Withdrawn(address indexed to, uint256 amount);

    constructor(ICheckpointSource _cp, IRenewalVerifier _v, bool _verifyAtFinalize,
                uint64 _challengeWindowSlots, uint96 _minBond, uint96 _challengeDeposit,
                uint64[] memory _alphaNext, uint64[] memory _beta, bytes32 _policyId) {
        require(_alphaNext.length == _beta.length, "policy-length");
        checkpoints = _cp; verifier = _v; verifyAtFinalize = _verifyAtFinalize;
        challengeWindowSlots = _challengeWindowSlots;
        minBond = _minBond; challengeDeposit = _challengeDeposit;
        alphaNext = _alphaNext; beta = _beta; policyId = _policyId;
    }

    
    function _lp(bytes memory x) internal pure returns (bytes memory) {
        return abi.encodePacked(uint64(x.length), x);
    }

    
    
    
    
    function renewalMessage(uint64 chainId, bytes memory registry, bytes32 h,
                            bytes32 prevAnchorId, uint32 wave, bytes memory pkNext,
                            uint64 a, uint64 b, bytes memory policy)
        public pure returns (bytes32)
    {
        bytes memory m = bytes.concat(
            _lp(bytes("REC-renewal")), abi.encodePacked(chainId),
            _lp(registry), _lp(abi.encodePacked(h)), _lp(abi.encodePacked(prevAnchorId)),
            abi.encodePacked(wave), _lp(pkNext), abi.encodePacked(a, b), _lp(policy));
        return sha256(m);
    }

    
    
    
    function evidenceAnchorId(bytes32 h, bytes32 prevAnchorId, uint32 wave,
                              bytes memory pk, bytes memory sig)
        public pure returns (bytes32)
    {
        bytes memory core = bytes.concat(
            abi.encodePacked(wave),
            _lp(abi.encodePacked(h)),
            wave == 0 && prevAnchorId == bytes32(0) ? _lp(bytes("")) : _lp(abi.encodePacked(prevAnchorId)),
            _lp(pk),
            _lp(sig));
        return sha256(bytes.concat(bytes("REC-anchor-id"), core));
    }

    
    function anchor(bytes32 h, bytes32 originEvidenceAnchorId,
                    bytes32 keyCommit, uint96 rewardPerWave) external payable {
        require(records[h].owner == address(0), "exists");
        require(originEvidenceAnchorId != bytes32(0), "anchor-id");
        require(msg.value <= type(uint96).max, "endowment-range");
        bytes32 head = keccak256(abi.encode(h, uint32(0), keyCommit));
        records[h] = Record(msg.sender, uint96(msg.value), rewardPerWave, 0, 0,
                            uint64(block.number), keyCommit, head,
                            originEvidenceAnchorId, bytes32(0));
        emit Anchored(h, msg.sender, uint96(msg.value), rewardPerWave, uint64(block.number));
    }

    
    function submitPending(bytes32 h, bytes32 newKeyCommit, bytes32 expectedHead,
                           bytes32 authCommit) external payable returns (bytes32 candId) {
        Record storage r = records[h];
        if (r.owner == address(0)) { _refundNow(); return bytes32(0); }
        if (r.headId != expectedHead) { _refundNow(); return bytes32(0); } 
        uint32 wave = r.wave + 1;
        require(wave <= alphaNext.length, "no-window-policy");
        require(block.number >= alphaNext[wave - 1] && block.number < beta[wave - 1],
                "outside-window");                                   
        require(msg.value >= minBond && msg.value <= type(uint96).max, "bond");
        candId = keccak256(abi.encode(h, expectedHead, msg.sender, newKeyCommit,
                                      wave, uint64(block.number)));
        if (candidates[candId].status != Status.None) { _refundNow(); return bytes32(0); }
        candidates[candId] = Candidate(msg.sender, uint64(block.number), wave,
                                       Status.Pending, h, newKeyCommit, expectedHead,
                                       authCommit, bytes32(0), bytes32(0),
                                       uint96(msg.value), 0);
        emit PendingSubmitted(h, candId, wave, msg.sender, uint64(block.number),
                              expectedHead, authCommit, uint96(msg.value));
    }

    
    
    
    
    
    function finalizeRenewal(bytes32 candId, bytes32 checkpointId, uint64 checkpointIndex,
                             RenewalAuthorization calldata a) external returns (bool) {
        Candidate storage c = candidates[candId];
        require(c.status == Status.Pending, "not-pending");
        require(msg.sender == c.relayer, "only-relayer");
        Record storage r = records[c.h];
        if (r.headId != c.expectedHead) {                    
            owed[c.relayer] += c.bond;
            c.status = Status.LostRace;
            emit StatusChanged(candId, Status.LostRace);
            return false;
        }
        
        require(checkpoints.checkpointAt(checkpointIndex) == checkpointId, "wrong-checkpoint");
        require(checkpoints.isFinalizedAncestor(checkpointId, checkpointIndex),
                "not-finalized-ancestor");
        require(checkpoints.coversBlock(checkpointId, c.submitBlock), "block-not-covered");
        
        require(block.number < beta[c.wave - 1], "window-closed");
        
        require(keccak256(abi.encode(a)) == c.authCommit, "auth-mismatch");
        require(a.previousAnchorId == r.currentEvidenceAnchorId, "previous-anchor");
        
        require(sha256(bytes.concat(bytes("REC-key-commit"), a.outgoingPublicKey))
                == r.keyCommit, "outgoing-key");
        require(sha256(bytes.concat(bytes("REC-key-commit"), a.incomingPublicKey))
                == c.newKeyCommit, "incoming-key");
        require(a.outgoingWave == c.wave - 1, "wave-mismatch");
        require(a.alphaNext == alphaNext[c.wave - 1] && a.betaCurrent == beta[c.wave - 1],
                "window-mismatch");
        require(a.policyIdField == policyId, "policy-mismatch");
        if (verifyAtFinalize) {
            bytes32 m = renewalMessage(uint64(block.chainid), abi.encodePacked(address(this)),
                                       c.h, a.previousAnchorId, a.outgoingWave,
                                       a.incomingPublicKey, a.alphaNext, a.betaCurrent,
                                       abi.encodePacked(a.policyIdField));
            require(verifier.verify(a.signature, a.outgoingPublicKey,
                                    abi.encodePacked(m)), "invalid-authorization");
        }
        c.newEvidenceAnchorId = evidenceAnchorId(c.h, a.previousAnchorId, c.wave,
                                                 a.incomingPublicKey, a.signature);
        c.tag = checkpointId;
        if (challengeWindowSlots == 0) {
            _settle(candId, c, r);
        } else {
            c.status = Status.Challengeable;
            c.challengeDeadline = uint64(block.number) + challengeWindowSlots;
            emit Challengeable(candId, checkpointId, c.challengeDeadline);
        }
        return true;
    }

    
    
    function challenge(bytes32 candId, RenewalAuthorization calldata a)
        external payable returns (bool) {
        Candidate storage c = candidates[candId];
        require(c.status == Status.Challengeable, "not-challengeable");
        require(block.number <= c.challengeDeadline, "window-over");
        require(msg.value == challengeDeposit, "deposit");
        require(keccak256(abi.encode(a)) == c.authCommit, "auth-mismatch");
        require(evidenceAnchorId(c.h, a.previousAnchorId, c.wave,
                                 a.incomingPublicKey, a.signature)
                == c.newEvidenceAnchorId, "anchor-id");
        bytes32 m = renewalMessage(uint64(block.chainid), abi.encodePacked(address(this)),
                                   c.h, a.previousAnchorId, a.outgoingWave,
                                   a.incomingPublicKey, a.alphaNext, a.betaCurrent,
                                   abi.encodePacked(a.policyIdField));
        bool ok = verifier.verify(a.signature, a.outgoingPublicKey, abi.encodePacked(m));
        emit Challenged(candId, msg.sender, ok);
        if (!ok) {
            owed[msg.sender] += uint256(c.bond) + msg.value;   
            c.status = Status.Rejected;
            emit StatusChanged(candId, Status.Rejected);
            return true;
        }
        owed[c.relayer] += msg.value;                          
        return false;
    }

    function settle(bytes32 candId) external returns (bool) {
        Candidate storage c = candidates[candId];
        require(c.status == Status.Challengeable, "not-challengeable");
        require(msg.sender == c.relayer, "only-relayer");
        require(block.number > c.challengeDeadline, "challenge-open");
        Record storage r = records[c.h];
        if (r.headId != c.expectedHead) {
            owed[c.relayer] += c.bond;
            c.status = Status.LostRace;
            emit StatusChanged(candId, Status.LostRace);
            return false;
        }
        _settle(candId, c, r);
        return true;
    }

    function _settle(bytes32 candId, Candidate storage c, Record storage r) internal {
        uint96 reward = r.rewardPerWave <= r.endowment ? r.rewardPerWave : r.endowment;
        r.endowment -= reward;
        r.wave = c.wave;
        r.lastBlock = c.submitBlock;
        r.keyCommit = c.newKeyCommit;
        r.headId = keccak256(abi.encode(c.h, c.wave, c.newKeyCommit));
        r.currentEvidenceAnchorId = c.newEvidenceAnchorId;
        r.lastTag = c.tag;
        c.status = Status.Effective;
        owed[c.relayer] += uint256(reward) + uint256(c.bond);
        emit StatusChanged(candId, Status.Effective);
        emit Renewed(c.h, c.wave, c.relayer, reward, c.tag);
    }

    
    
    function cleanupExpired(bytes32 candId) external {
        Candidate storage c = candidates[candId];
        require(c.status != Status.None, "no-candidate");
        if (c.status == Status.Pending) {
            require(block.number >= beta[c.wave - 1], "window-open");
            owed[c.relayer] += c.bond;
            emit StatusChanged(candId, Status.Expired);
        } else {
            require(c.status == Status.Rejected || c.status == Status.Effective
                    || c.status == Status.LostRace, "live");
        }
        delete candidates[candId];
        emit CandidateCleaned(candId);
    }

    function withdraw() external {
        uint256 amount = owed[msg.sender];
        require(amount > 0, "nothing-owed");
        owed[msg.sender] = 0;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "withdraw-failed");
        emit Withdrawn(msg.sender, amount);
    }

    function head(bytes32 h) external view returns (uint32 wave, bytes32 headId,
                                                    bytes32 currentEvidenceAnchorId,
                                                    bytes32 keyCommit, bytes32 lastTag) {
        Record storage r = records[h];
        return (r.wave, r.headId, r.currentEvidenceAnchorId, r.keyCommit, r.lastTag);
    }

    function _refundNow() internal {
        if (msg.value > 0) {
            (bool ok, ) = payable(msg.sender).call{value: msg.value}("");
            require(ok, "refund");
        }
    }
}
