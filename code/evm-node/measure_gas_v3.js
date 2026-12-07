"use strict";
const fs = require("fs");
const path = require("path");
const solc = require("solc");
const ganache = require("ganache");
const { ethers } = require("ethers");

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

const K = (s) => ethers.keccak256(ethers.toUtf8Bytes(s));
const cpId = (e) => K("cp" + e);
const POLICY32 = ethers.encodeBytes32String("REC-policy-v1");
const OUT_PK = ethers.toUtf8Bytes("outgoing-pk-material");
const IN_PK = ethers.toUtf8Bytes("incoming-pk-material");
const ORIGIN_SIG = ethers.toUtf8Bytes("origin-self-certificate");
const SIG = ethers.toUtf8Bytes("pq-signature-blob");
const kcOf = (pk) => ethers.sha256(ethers.concat([ethers.toUtf8Bytes("REC-key-commit"), pk]));
const AUTH_ABI = ["tuple(bytes32,bytes,bytes,uint32,uint64,uint64,bytes32,bytes)"];
const env = (prevId, wave, a, b, sig, inPk) => [prevId, OUT_PK, inPk || IN_PK, wave, a, b, POLICY32, sig || SIG];
const commit = (e) => ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(AUTH_ABI, [e]));
const u32 = (n) => ethers.getBytes(ethers.zeroPadValue(ethers.toBeHex(n), 4));
const u64 = (n) => ethers.getBytes(ethers.zeroPadValue(ethers.toBeHex(n), 8));
const lp = (x) => {
  const b = ethers.getBytes(x);
  return ethers.concat([u64(b.length), b]);
};
function anchorId(h, prevId, wave, pk, sig) {
  const ref = wave === 0 && prevId === ethers.ZeroHash ? "0x" : prevId;
  return ethers.sha256(ethers.concat([
    ethers.toUtf8Bytes("REC-anchor-id"), u32(wave), lp(h), lp(ref), lp(pk), lp(sig),
  ]));
}
const originId = (h) => anchorId(h, ethers.ZeroHash, 0, OUT_PK, ORIGIN_SIG);

async function main() {
  const art = compile();
  const provider = new ethers.BrowserProvider(ganache.provider({
    logging: { quiet: true }, wallet: { deterministic: true } }));
  const owner = await provider.getSigner(0);
  const relayer = await provider.getSigner(1);
  const rival = await provider.getSigner(2);
  const challenger = await provider.getSigner(3);
  const GL = { gasLimit: 6000000 };
  const gas = {};
  const rec = async (label, txp) => {
    const r = await (await txp).wait().catch((e) => e.receipt);
    gas[label] = Number(r.gasUsed); return r;
  };
  const deploy = async (a, s, ...args) =>
    (await new ethers.ContractFactory(a.abi, a.evm.bytecode.object, s).deploy(...args)).waitForDeployment();
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const headOf = (h, w, kc) => ethers.keccak256(coder.encode(["bytes32", "uint32", "bytes32"], [h, w, kc]));
  const bn = async () => await provider.getBlockNumber();
  const evId = (r, c) => r.logs.map((l) => { try { return c.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args.candId;

  const src = await deploy(art.src, owner);
  gas["deploy_checkpoint_source"] = Number((await src.deploymentTransaction().wait()).gasUsed);
  const ver = await deploy(art.ver, owner);
  gas["deploy_verifier"] = Number((await ver.deploymentTransaction().wait()).gasUsed);
  const wideA = Array(8).fill(0), wideB = Array(8).fill(1000000);
  const reg = await deploy(art.reg, owner, await src.getAddress(), await ver.getAddress(),
    true, 0, 0, 0, wideA, wideB, POLICY32);
  gas["deploy_registry"] = Number((await reg.deploymentTransaction().wait()).gasUsed);
  const regR = reg.connect(relayer), regV = reg.connect(rival);

  const h = K("g-artifact-1");
  const kc0 = kcOf(OUT_PK), kc1 = kcOf(IN_PK), kcR = K("g-rival");
  const aid0 = originId(h);
  const e1 = env(aid0, 0, 0n, 1000000n);
  await rec("anchor", reg.anchor(h, aid0, kc0, ethers.parseEther("0.1"), { value: ethers.parseEther("1"), ...GL }));
  const head0 = headOf(h, 0, kc0);
  const rc1 = await rec("submitPending", regR.submitPending(h, kc1, head0, commit(e1), GL));
  const candId = evId(rc1, reg);
  const rc2 = await rec("submitPending_concurrent", regV.submitPending(h, kcR, head0, commit(e1), GL));
  const candRival = evId(rc2, reg);
  await provider.send("miner_stop", []);
  const nDup = await provider.getTransactionCount(await rival.getAddress());
  const txDupA = await regV.submitPending(h, K("g-dup-key"), head0, commit(e1), { ...GL, nonce: nDup });
  const txDupB = await regV.submitPending(h, K("g-dup-key"), head0, commit(e1), { ...GL, nonce: nDup + 1 });
  await provider.send("evm_mine", []);
  await provider.send("miner_start", []);
  const rcDupA = await provider.getTransactionReceipt(txDupA.hash);
  const rcDupB = await provider.getTransactionReceipt(txDupB.hash);
  gas["submitPending_same_block_first"] = Number(rcDupA.gasUsed);
  gas["submitPending_duplicate_cheap"] = Number(rcDupB.gasUsed);

  const sb = Number((await reg.candidates(candId)).submitBlock);
  await (await src.setFinalizedCheckpoint(0, cpId(0), ethers.ZeroHash, sb + 10, false, GL)).wait();
  await (await src.setFinalizedCheckpoint(1, cpId(1), cpId(0), sb + 10, false, GL)).wait();
  await rec("finalizeRenewal_success_S2", regR.finalizeRenewal(candId, cpId(1), 1, e1, GL));
  await rec("submitPending_stale_head_cheap", regV.submitPending(h, kcR, head0, commit(e1), GL));
  await rec("finalizeRenewal_losing_cheap", regV.finalizeRenewal(candRival, cpId(1), 1, e1, GL));
  await rec("withdraw_reward", regR.withdraw(GL));

  const h2 = K("g-artifact-2");
  const h2a0 = originId(h2);
  await (await reg.anchor(h2, h2a0, kc0, 0, { value: 0, ...GL })).wait();
  const badSig = ethers.toUtf8Bytes("forged");
  const eBad = env(h2a0, 0, 0n, 1000000n, badSig);
  await (await ver.markInvalid(ethers.keccak256(badSig), true, GL)).wait();
  const rc3 = await (await regR.submitPending(h2, kc1, headOf(h2, 0, kc0), commit(eBad), GL)).wait();
  const candBad = evId(rc3, reg);
  const sb2 = Number((await reg.candidates(candBad)).submitBlock);
  await (await src.setFinalizedCheckpoint(2, cpId(2), cpId(1), sb2 + 10, false, GL)).wait();
  await rec("finalizeRenewal_invalid_auth_revert", regR.finalizeRenewal(candBad, cpId(2), 2, eBad, GL));

  const regS1 = await deploy(art.reg, owner, await src.getAddress(), await ver.getAddress(),
    false, 16, ethers.parseEther("0.5"), ethers.parseEther("0.05"), wideA, wideB, POLICY32);
  gas["deploy_registry_S1_bonded"] = Number((await regS1.deploymentTransaction().wait()).gasUsed);
  const s1R = regS1.connect(relayer), s1C = regS1.connect(challenger);
  const h4 = K("g-artifact-4");
  const h4a0 = originId(h4);
  const h4e1 = env(h4a0, 0, 0n, 1000000n);
  await (await regS1.anchor(h4, h4a0, kc0, ethers.parseEther("0.1"), { value: ethers.parseEther("1"), ...GL })).wait();
  const rc4 = await rec("S1_submitPending_bonded",
    s1R.submitPending(h4, kc1, headOf(h4, 0, kc0), commit(h4e1), { value: ethers.parseEther("0.5"), ...GL }));
  const cand4 = evId(rc4, regS1);
  const sb4 = Number((await regS1.candidates(cand4)).submitBlock);
  await (await src.setFinalizedCheckpoint(3, cpId(3), cpId(2), sb4 + 10, false, GL)).wait();
  await rec("S1_finalize_opens_challenge", s1R.finalizeRenewal(cand4, cpId(3), 3, h4e1, GL));
  await rec("S1_frivolous_challenge", s1C.challenge(cand4, h4e1, { value: ethers.parseEther("0.05"), ...GL }));
  for (let i = 0; i < 20; i++) await provider.send("evm_mine", []);
  await rec("S1_settle", s1R.settle(cand4, GL));

  const h5 = K("g-artifact-5");
  const h5a0 = originId(h5);
  await (await regS1.anchor(h5, h5a0, kc0, ethers.parseEther("0.1"), { value: ethers.parseEther("1"), ...GL })).wait();
  const eBad2 = env(h5a0, 0, 0n, 1000000n, badSig, ethers.toUtf8Bytes("g-slash-in"));
  const rc5 = await (await s1R.submitPending(h5, kcOf(ethers.toUtf8Bytes("g-slash-in")),
    headOf(h5, 0, kc0), commit(eBad2), { value: ethers.parseEther("0.5"), ...GL })).wait();
  const cand5 = evId(rc5, regS1);
  const sb5 = Number((await regS1.candidates(cand5)).submitBlock);
  await (await src.setFinalizedCheckpoint(4, cpId(4), cpId(3), sb5 + 10, false, GL)).wait();
  await (await s1R.finalizeRenewal(cand5, cpId(4), 4, eBad2, GL)).wait();
  await rec("S1_slashing_challenge", s1C.challenge(cand5, eBad2, { value: ethers.parseEther("0.05"), ...GL }));
  await rec("cleanupExpired_rejected", regS1.cleanupExpired(cand5, GL));

  gas["successful_two_stage_total"] = gas["submitPending"] + gas["finalizeRenewal_success_S2"];
  gas["S1_bonded_three_tx_total"] = gas["S1_submitPending_bonded"]
    + gas["S1_finalize_opens_challenge"] + gas["S1_settle"];

  const crossH = K("cross-vector-artifact"), crossKC = K("cross-vector-key");
  const out = {
    contract: "RenewBountyV3.sol (V3.1)",
    modes: {
      S2: "verifier at finalize, challengeWindow=0: success = submitPending + finalizeRenewal",
      S1: "bonded optimistic: success = submitPending + finalize + settle (+ challenge on dispute)",
    },
    economics: "Model 1: only the candidate relayer finalizes and settles",
    environment: {
      solc: solc.version(), optimizer: SETTINGS.optimizer, evmVersion: SETTINGS.evmVersion,
      node: process.version,
      ganache: JSON.parse(fs.readFileSync(path.join(__dirname, "node_modules", "ganache", "package.json"), "utf8")).version,
      ethers: JSON.parse(fs.readFileSync(path.join(__dirname, "node_modules", "ethers", "package.json"), "utf8")).version,
    },
    gas,
    cross_language_vector: {
      note: "registryHeadCommitment = keccak256(abi.encode(bytes32 h, uint32 wave, bytes32 keyCommit)); asserted equal in tests/test_cross_layer.py",
      h: crossH, wave: 0, keyCommit: crossKC, expected_head: headOf(crossH, 0, crossKC),
      origin_pk: ethers.hexlify(OUT_PK),
      origin_sig: ethers.hexlify(ORIGIN_SIG),
      origin_evidence_anchor_id: originId(crossH),
      renewal_pk: ethers.hexlify(IN_PK),
      renewal_sig: ethers.hexlify(SIG),
      renewal_evidence_anchor_id: anchorId(crossH, originId(crossH), 1, IN_PK, SIG),
      renewal_message_vector: "0x5570757115ad6111c3481ad872aed92ce348e73e80c873a10a0f5f54bed84286",
    },
  };
  const p = path.join(__dirname, "..", "results", "gas_authoritative.json");
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, JSON.stringify(out, null, 2));
  for (const [k, v] of Object.entries(gas)) console.log(`${k.padEnd(36)} ${String(v).padStart(9)}`);
  console.log(`-> ${p}`);
}

main().catch((e) => { console.error(e); process.exit(1); });
