// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract BatchLeafPilot {
    address public immutable operator = msg.sender;
    struct Head { bytes32 ref; bytes32 authority; uint32 wave; }
    struct Leaf { bytes32 h; bytes32 ref; uint256 index; bytes32[] siblings; }
    mapping(bytes32 => Head) public heads;
    mapping(bytes32 => bytes32) public rootAuthority;
    bytes32 public immutable policy;
    event Count(bytes32 indexed root,uint256 accepted,uint256 skipped);

    constructor(bytes32 p){ policy=p; }
    function seed(bytes32[] calldata hs,bytes32[] calldata refs,bytes32 authority) external {
        require(msg.sender==operator && authority!=0 && hs.length==refs.length);
        for(uint i=0;i<hs.length;++i){
            require(heads[hs[i]].authority==0);
            heads[hs[i]]=Head(refs[i],authority,0);
        }
    }
    function install(bytes32 root,bytes32 authority) external {
        require(msg.sender==operator && authority!=0 && rootAuthority[root]==0);
        rootAuthority[root]=authority;
    }
    function _lp(bytes memory v) private pure returns(bytes memory){return abi.encodePacked(uint64(v.length),v);}
    function settle(bytes32 root,bytes calldata incoming,Leaf[] calldata batch) external {
        bytes32 authority=rootAuthority[root]; require(authority!=0);
        bytes memory pre=bytes.concat(_lp(bytes("REC-batch-leaf")),abi.encodePacked(uint64(block.chainid)),
            _lp(abi.encodePacked(address(this))));
        bytes memory tail=bytes.concat(_lp(incoming),abi.encodePacked(uint32(0),uint64(0),uint64(10000000)),
            _lp(abi.encodePacked(policy)));
        require(block.number<10000000);
        uint accepted;
        bytes32 nextKey=sha256(incoming);
        for(uint i=0;i<batch.length;++i){
            Leaf calldata l=batch[i]; Head storage h=heads[l.h];
            if(h.wave!=0 || h.ref!=l.ref || h.authority!=authority) continue;
            bytes32 leaf=sha256(bytes.concat(pre,_lp(abi.encodePacked(l.h)),_lp(abi.encodePacked(l.ref)),tail));
            bytes32 node=leaf;uint idx=l.index;
            for(uint j=0;j<l.siblings.length;++j){
                node=(idx&1)==0 ? sha256(abi.encodePacked("REC-node",node,l.siblings[j]))
                                : sha256(abi.encodePacked("REC-node",l.siblings[j],node));
                idx>>=1;
            }
            if(idx!=0 || node!=root) continue;
            h.ref=sha256(abi.encodePacked("REC-batch-settled-1",root,leaf));
            h.wave=1; h.authority=nextKey; ++accepted;
        }
        emit Count(root,accepted,batch.length-accepted);
    }
}
