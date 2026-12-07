const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const assert = require("node:assert/strict");
const { performance } = require("node:perf_hooks");
const solc = require("solc"), ganache = require("ganache"), { ethers: e } = require("ethers");
const root = path.resolve(__dirname, ".."), out = process.argv[2];
const python = process.env.REC_PYTHON || path.join(root, ".venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python");
const coder = e.AbiCoder.defaultAbiCoder(), chain = 1337, end = 10000;
const policy = e.id("attested-pilot-ml-dsa-44-v1"), opts = { gasLimit: 7000000 };
const tuple = ["tuple(bytes32,bytes,bytes,uint32,uint64,uint64,bytes32,bytes)"];
const kc = pk => e.sha256(e.concat([e.toUtf8Bytes("REC-key-commit"),pk]));
function worker(mode, data, script="actor_worker.py") {
    const r = spawnSync(python, [path.join(root,"experiments",script),mode],
        {input: JSON.stringify(data), encoding:"utf8"});
    if (r.status !== 0) throw Error(r.stderr || String(r.error));
    return JSON.parse(r.stdout.trim().split(/\r?\n/).pop());
}
async function main() {
    assert(out, "supply output JSON path");
    const sources = {};
    for (const n of ["AttestedRenewalVerifier","RenewBountyV3","DemoCheckpointSource"])
        sources[n+".sol"] = {content:fs.readFileSync(path.join(root,"contracts",n+".sol"),"utf8")};
    const settings = {optimizer:{enabled:true,runs:200},evmVersion:"paris",
        outputSelection:{"*":{"*":["abi","evm.bytecode.object"]}}};
    const comp = JSON.parse(solc.compile(JSON.stringify({language:"Solidity",sources,settings})));
    assert(!(comp.errors||[]).some(x=>x.severity==="error"), JSON.stringify(comp.errors));
    const rpc = ganache.provider({logging:{quiet:true}, chain:{chainId:chain},wallet:{deterministic:true}});
    const provider = new e.BrowserProvider(rpc, undefined, {cacheTimeout:-1});
    provider.pollingInterval = 20;
    const operator = await provider.getSigner(0), relay = await provider.getSigner(1);
    const logs = [], clock = performance.now(), record = {chain,policy,solc:solc.version(),settings,
        consensus:"Ganache instant inclusion; operator checkpoints, no BFT or beacon finality", logs};
    async function receipt(stage, tx, expected=1) {
        let r; const sent = performance.now()-clock;
        try { r = await (await tx).wait(); } catch(err) { if (!err.receipt) throw err; r=err.receipt; }
        assert.equal(r.status,expected,stage);
        logs.push({stage, sent_ms:sent, receipt_ms:performance.now()-clock, receipt:r.toJSON()});
        return r;
    }
    async function deploy(n, signer,...args) {
        const art = comp.contracts[n+".sol"][n];
        const c = await new e.ContractFactory(art.abi,art.evm.bytecode.object,signer).deploy(...args);
        await receipt("deploy:"+n,Promise.resolve(c.deploymentTransaction()));
        return c;
    }
    try {
        const src = await deploy("DemoCheckpointSource",operator);
        const val = await deploy("AttestedRenewalVerifier",operator);
        const custody=process.argv.includes("--custody"), nw=custody?3:2;
        const reg = await deploy("RenewBountyV3",operator,src.target,val.target,true,0,0,0,Array(nw).fill(0),Array(nw).fill(end),policy);
        record.addresses = {source:src.target,verifier:val.target,registry:reg.target};
        const payload = e.hexlify(e.toUtf8Bytes("synthetic BCRA audit record"));
        const start = performance.now();
        const doc=custody?worker("prepare",{chain,registry:reg.target.slice(2),policy:policy.slice(2)},"custody_bridge.py"):null;
        const rows = custody?[]:worker("chain",{chain, registry:reg.target, policy,end,payload});
        record.chain_generation_ms = performance.now()-start;
        const a = rows.map(r=>Object.fromEntries(Object.entries(r).map(([k,v])=>[k,"0x"+v])));
        record.publicAnchors = a;
        if(custody){
            record.custody=doc;
            a.push({h:"0x"+doc.steps[0].claim,id:"0x"+doc.pin,pk:"0x"+doc.steps[0].out});
            for(const [i,x] of doc.steps.entries()){
                const h="0x"+x.claim,pk="0x"+x.inc,sig="0x"+x.cert;
                const id=await reg.evidenceAnchorId(h,"0x"+x.ref,i+1,pk,sig);
                a.push({h,id,pk,sig});
            }
        }
        const h = a[0].h, r = reg.connect(relay);
        await receipt("origin",reg.anchor(h,a[0].id,kc(a[0].pk),10n,{...opts,value:BigInt(10*nw)}));
        let ix=0, parent=e.ZeroHash;
        async function checkpoint(stage,rc) {
            const block = await provider.getBlock(rc.blockNumber);
            assert.equal(block.hash,rc.blockHash);
            assert(block.transactions.includes(rc.hash));
            const id = e.keccak256(coder.encode(["uint256","bytes32","bytes32","bytes32"],[chain,reg.target.padEnd(66,"0"),block.hash,rc.hash]));
            await receipt(stage,src.setFinalizedCheckpoint(ix,id,parent,rc.blockNumber,false,opts));
            parent=id;
            return [id,ix++];
        }
        const initial=await provider.getTransactionReceipt(logs.at(-1).receipt.hash);
        await checkpoint("source:origin", initial);
        const slots=[];
        for(let i=0;i<nw;i++){
            const pre=await reg.head(h), prev=a[i], next=a[i+1];
            assert.equal(pre.currentEvidenceAnchorId,prev.id);
            const message=await reg.renewalMessage(chain,reg.target,h,prev.id,i,next.pk,0,end,policy);
            const env=[prev.id,prev.pk,next.pk,i,0,end,policy,next.sig];
            const tag = async (label,env) => {
                const rc = await receipt(label,r.submitPending(h,kc(next.pk),pre.headId,
                    e.keccak256(coder.encode(tuple,[env])),opts));
                const id = rc.logs.map(l=>reg.interface.parseLog(l)).find(l=>l.name==="PendingSubmitted").args.candId;
                return {rc,id};
            };
            const bad = [...env]; bad[7] = "0x"+(next.sig.slice(2,4)==="00"?"01":"00")+next.sig.slice(4);
            const invalid = await tag("pending:negative",bad);
            const good = await tag("pending:valid",env);
            const [cp,k] = await checkpoint("source:pending",good.rc);
            const oldOwed=await reg.owed(await relay.getAddress());
            function scopedCheck(data,t){
                return worker("check",{d:data,pin:doc.pin,issuer:doc.issuer,index:i,slot:[...slots,t]},"custody_bridge.py");
            }
            if(custody){
                assert.equal(message,"0x"+doc.steps[i].message);
                const copy=structuredClone(doc);copy.steps[i].cert=bad[7].slice(2);
                assert.equal(scopedCheck(copy,good.rc.blockNumber),false);
                const insufficient=structuredClone(doc); insufficient.steps[i].votes.pop();
                assert.equal(scopedCheck(insufficient,good.rc.blockNumber),false);
            } else assert.equal(worker("check",[prev.pk,message,bad[7]]),false);
            await receipt("reject:invalid-signature",r.finalizeRenewal(invalid.id,cp,k,bad,opts),0);
            await receipt("reject:unattested",r.finalizeRenewal(good.id,cp,k,env,opts),0);
            assert.equal(await reg.owed(await relay.getAddress()),oldOwed);
            assert.equal((await reg.head(h)).currentEvidenceAnchorId,prev.id);
            assert.equal(custody?scopedCheck(doc,good.rc.blockNumber):worker("check",[prev.pk,message,next.sig]),true);
            const envelope=e.keccak256(coder.encode(["bytes","bytes","bytes"],[next.sig,prev.pk,message]));
            await receipt("attest:valid",val.approve(envelope,opts));
            const prom=await receipt("promote:valid",r.finalizeRenewal(good.id,cp,k,env,opts));
            assert.equal(await src.coversBlock(cp,prom.blockNumber),false);
            assert.equal((await reg.head(h)).currentEvidenceAnchorId,next.id);
            await checkpoint("source:promotion",prom);
            assert.equal(await reg.owed(await relay.getAddress()),oldOwed+10n);
            assert.equal(custody?scopedCheck(doc,prom.blockNumber):worker("check",[prev.pk,message,next.sig]),true);
            slots.push(prom.blockNumber);
        }
        fs.writeFileSync(out,JSON.stringify(record,null,2)+"\n");
        console.log(logs.map(x=>[x.stage,x.receipt.gasUsed].join(" ")).join("\n"));
    } finally { await rpc.disconnect(); }
}
main().catch(e=>{console.error(e);process.exitCode=1;});
