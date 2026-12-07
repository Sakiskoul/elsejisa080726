const fs=require("node:fs"),path=require("node:path"),assert=require("node:assert/strict");
const {ethers:e}=require("ethers"),ganache=require("ganache"),solc=require("solc");
const options={gasLimit:28000000}, top=e.toUtf8Bytes;
const u=(v,n)=>e.zeroPadValue(e.toBeHex(v),n);
const lp=x=>e.concat([u(e.getBytes(x).length,8),x]);
const hash=(...x)=>e.sha256(e.concat(x));
async function main(){
    const name="BatchLeafPilot", src=fs.readFileSync(path.join(__dirname,"../contracts",name+".sol"),"utf8");
    const settings={evmVersion:"paris",optimizer:{enabled:true,runs:200},viaIR:true,
        outputSelection:{"*":{"*":["abi","evm.bytecode.object"]}}};
    const c=JSON.parse(solc.compile(JSON.stringify({language:"Solidity",sources:{p:{content:src}},settings})));
    if(!c.contracts) throw Error(JSON.stringify(c.errors));
    const art=c.contracts.p[name],rpc=ganache.provider({logging:{quiet:true},wallet:{deterministic:true}});
    const w=new e.BrowserProvider(rpc,undefined,{cacheTimeout:-1}); w.pollingInterval=20;
    const key=e.getBytes("0x"+"ab".repeat(1312)),policy=e.id("leaf pilot"),auth=e.id("common authority");
    const results=[];
    try {
        const owner=await w.getSigner(),reg=await new e.ContractFactory(art.abi,art.evm.bytecode.object,owner).deploy(policy);
        await reg.waitForDeployment();const chain=(await w.getNetwork()).chainId;
        for(const n of [1,8,32,128]){
            const hs=Array.from({length:n},(_,i)=>e.id(n+":artifact:"+i)), refs=hs.map(x=>e.id(x));
            await (await reg.seed(hs,refs,auth,options)).wait();
            const levels=[hs.map((h,i)=>hash(lp(top("REC-batch-leaf")),u(chain,8),lp(reg.target),lp(h),
                lp(refs[i]),lp(key),u(0,4),u(0,8),u(10000000,8),lp(policy)))];
            do {const a=levels.at(-1); if(a.length%2) a.push(a.at(-1));
                levels.push(a.filter((_,i)=>!(i%2)).map((_,i)=>hash(top("REC-node"),a[2*i],a[2*i+1])));
            }while(levels.at(-1).length>1);
            const root=levels.at(-1)[0], install=await (await reg.install(root,auth,options)).wait();
            const leaves=hs.map((h,i)=>[h,refs[i],i,levels.slice(0,-1).map((a,d)=>a[(i>>d)^1])]);
            for(const stale of [...new Set([0,1,Math.floor(n*.1),Math.floor(n*.5)])]){
                const snap=await w.send("evm_snapshot",[]);
                if(stale) await (await reg.settle(root,key,leaves.slice(0,stale),options)).wait();
                const rc=await (await reg.settle(root,key,leaves,options)).wait();
                const event=reg.interface.parseLog(rc.logs[0]);
                assert.equal(Number(event.args.accepted),n-stale);
                assert.equal(Number(event.args.skipped),stale);
                assert.equal((await reg.heads(hs[n-1])).wave,1n);
                results.push({n,stale,accepted:n-stale,rootGas:Number(install.gasUsed),gas:Number(rc.gasUsed),receipt:rc.toJSON()});
                assert(await w.send("evm_revert",[snap]));
            }
        }
        fs.writeFileSync(process.argv[2],JSON.stringify({settings,solc:solc.version(),rows:results},null,2));
        console.log(results.map(x=>[x.n,x.stale,x.accepted,x.gas].join(" ")).join("\n"));
    } finally {await rpc.disconnect();}
}
main().catch(e=>{console.error(e);process.exitCode=1;});
