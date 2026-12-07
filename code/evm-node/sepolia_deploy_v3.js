"use strict";
const fs = require("fs");
const path = require("path");
const solc = require("solc");
const { ethers } = require("ethers");

const RPC = process.env.SEPOLIA_RPC || "https://ethereum-sepolia-rpc.publicnode.com";
const SOURCES = ["RenewBountyV3.sol", "DemoCheckpointSource.sol",
                 "TestRenewalVerifier.sol", "MaliciousReceiver.sol"];
const SETTINGS = { evmVersion: "paris", optimizer: { enabled: true, runs: 200 } };

function compile() {
  const dir = path.join(__dirname, "..", "contracts");
  const sources = {};
  for (const f of SOURCES) sources[f] = { content: fs.readFileSync(path.join(dir, f), "utf8") };
  const out = JSON.parse(solc.compile(JSON.stringify({
    language: "Solidity", sources,
    settings: { ...SETTINGS, outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } } },
  })));
  const errs = (out.errors || []).filter((e) => e.severity === "error");
  if (errs.length) { console.error(errs.map((e) => e.formattedMessage).join("\n")); process.exit(1); }
  return {
    reg: out.contracts["RenewBountyV3.sol"]["RenewBountyV3"],
    src: out.contracts["DemoCheckpointSource.sol"]["DemoCheckpointSource"],
    ver: out.contracts["TestRenewalVerifier.sol"]["TestRenewalVerifier"],
  };
}

async function main() {
  const key = process.env.PRIVATE_KEY;
  if (!key) {
    console.error("Set PRIVATE_KEY (and optionally SEPOLIA_RPC). Never commit a key.");
    process.exit(1);
  }
  const provider = new ethers.JsonRpcProvider(RPC);
  const wallet = new ethers.Wallet(key, provider);
  const addr = await wallet.getAddress();
  const net = await provider.getNetwork();
  const bal = await provider.getBalance(addr);
  console.log(`deployer : ${addr}`);
  console.log(`balance  : ${ethers.formatEther(bal)} SepoliaETH  chainId ${net.chainId}`);
  if (net.chainId !== 11155111n) { console.error("Refusing: not Sepolia (11155111)."); process.exit(1); }
  if (bal === 0n) { console.error("Refusing: zero balance."); process.exit(1); }

  const art = compile();
  const D = async (a, ...args) => {
    const c = await (await new ethers.ContractFactory(a.abi, a.evm.bytecode.object, wallet)
      .deploy(...args)).waitForDeployment();
    const rc = await c.deploymentTransaction().wait();
    return [c, rc];
  };

  const [src, srcRc] = await D(art.src);
  console.log(`source   : ${await src.getAddress()}  tx ${srcRc.hash}  gas ${srcRc.gasUsed}`);
  const [ver, verRc] = await D(art.ver);
  console.log(`verifier : ${await ver.getAddress()}  tx ${verRc.hash}  gas ${verRc.gasUsed}`);

  const wideA = Array(8).fill(0), wideB = Array(8).fill(2 ** 48);
  const POLICY32 = ethers.encodeBytes32String("REC-policy-v1");
  const [reg, regRc] = await D(art.reg, await src.getAddress(), await ver.getAddress(),
    true, 0, 0, 0, wideA, wideB, POLICY32);
  console.log(`registry : ${await reg.getAddress()}  tx ${regRc.hash}  gas ${regRc.gasUsed}`);

  const coder = ethers.AbiCoder.defaultAbiCoder();
  const K = (s) => ethers.keccak256(ethers.toUtf8Bytes(s));
  const headOf = (h, w, kc) =>
    ethers.keccak256(coder.encode(["bytes32", "uint32", "bytes32"], [h, w, kc]));
  const OUT_PK = ethers.toUtf8Bytes("sepolia-outgoing-pk");
  const IN_PK = ethers.toUtf8Bytes("sepolia-incoming-pk");
  const ORIGIN_SIG = ethers.toUtf8Bytes("sepolia-origin-cert");
  const SIG = ethers.toUtf8Bytes("sepolia-pq-authorization-blob");
  const kcOf = (pk) => ethers.sha256(ethers.concat([ethers.toUtf8Bytes("REC-key-commit"), pk]));
  const AUTH_ABI = ["tuple(bytes32,bytes,bytes,uint32,uint64,uint64,bytes32,bytes)"];
  const u32 = (n) => ethers.getBytes(ethers.zeroPadValue(ethers.toBeHex(n), 4));
  const u64 = (n) => ethers.getBytes(ethers.zeroPadValue(ethers.toBeHex(n), 8));
  const lp = (x) => {
    const b = ethers.getBytes(x);
    return ethers.concat([u64(b.length), b]);
  };
  const anchorId = (digest, prevId, wave, pk, sig) => {
    const ref = wave === 0 && prevId === ethers.ZeroHash ? "0x" : prevId;
    return ethers.sha256(ethers.concat([
      ethers.toUtf8Bytes("REC-anchor-id"), u32(wave), lp(digest), lp(ref), lp(pk), lp(sig),
    ]));
  };
  const h = K("audit-log-root@sepolia-v3");
  const kc0 = kcOf(OUT_PK), kc1 = kcOf(IN_PK);
  const aid0 = anchorId(h, ethers.ZeroHash, 0, OUT_PK, ORIGIN_SIG);
  const auth = [aid0, OUT_PK, IN_PK, 0, 0, BigInt(2 ** 48), POLICY32, SIG];
  const authCommit = ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(AUTH_ABI, [auth]));

  const aRc = await (await reg.anchor(h, aid0, kc0, 0, { value: 0 })).wait();
  console.log(`anchor   : tx ${aRc.hash}  gas ${aRc.gasUsed}`);
  const pRc = await (await reg.submitPending(h, kc1, headOf(h, 0, kc0), authCommit)).wait();
  const ev = pRc.logs.map((l) => { try { return reg.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args;
  console.log(`pending  : tx ${pRc.hash}  gas ${pRc.gasUsed}  candId ${ev.candId}`);
  const cp = K("sepolia-demo-cp-" + ev.submitBlock);
  const cRc = await (await src.setFinalizedCheckpoint(0, cp, ethers.ZeroHash, ev.submitBlock + 10n, false)).wait();
  console.log(`chkpoint : tx ${cRc.hash}  gas ${cRc.gasUsed}`);
  const fRc = await (await reg.finalizeRenewal(ev.candId, cp, 0, auth, { gasLimit: 400000 })).wait();
  console.log(`finalize : tx ${fRc.hash}  gas ${fRc.gasUsed}`);
  const [wave] = await reg.head(h);
  console.log(`head wave after finalize: ${wave} (expect 1)`);

  const bytecodeHash = (a) => ethers.keccak256("0x" + a.evm.bytecode.object);
  const out = {
    network: "sepolia", chainId: 11155111, deployer: addr,
    contract: "RenewBountyV3 (S2 mode: verify-at-finalize, no challenge window)",
    compiler: { solc: solc.version(), ...SETTINGS },
    bytecode_keccak256: {
      RenewBountyV3: bytecodeHash(art.reg),
      DemoCheckpointSource: bytecodeHash(art.src),
      TestRenewalVerifier: bytecodeHash(art.ver),
    },
    addresses: {
      checkpoint_source: await src.getAddress(),
      verifier: await ver.getAddress(),
      registry: await reg.getAddress(),
    },
    etherscan: `https://sepolia.etherscan.io/address/${await reg.getAddress()}`,
    tx: {
      checkpoint_source_deploy: srcRc.hash, verifier_deploy: verRc.hash,
      registry_deploy: regRc.hash, anchor: aRc.hash, submitPending: pRc.hash,
      set_checkpoint: cRc.hash, finalizeRenewal: fRc.hash,
    },
    gas: {
      checkpoint_source_deploy: Number(srcRc.gasUsed),
      verifier_deploy: Number(verRc.gasUsed),
      registry_deploy: Number(regRc.gasUsed), anchor: Number(aRc.gasUsed),
      submitPending: Number(pRc.gasUsed), set_checkpoint: Number(cRc.gasUsed),
      finalizeRenewal: Number(fRc.gasUsed),
    },
    head_wave_after_finalize: Number(wave),
  };
  const p = path.join(__dirname, "..", "results", "sepolia.json");
  fs.writeFileSync(p, JSON.stringify(out, null, 2));
  console.log(`saved -> ${p}`);
}

main().catch((e) => { console.error(e.shortMessage || e.message || e); process.exit(1); });
