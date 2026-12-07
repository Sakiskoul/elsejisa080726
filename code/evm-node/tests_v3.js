"use strict";
const fs = require("fs");
const path = require("path");
const solc = require("solc");
const ganache = require("ganache");
const { ethers } = require("ethers");

const SOURCES = ["RenewBountyV3.sol", "DemoCheckpointSource.sol",
                 "TestRenewalVerifier.sol", "MaliciousReceiver.sol"];

function compile() {
  const dir = path.join(__dirname, "..", "contracts");
  const sources = {};
  for (const f of SOURCES) sources[f] = { content: fs.readFileSync(path.join(dir, f), "utf8") };
  const out = JSON.parse(solc.compile(JSON.stringify({
    language: "Solidity", sources,
    settings: { evmVersion: "paris", optimizer: { enabled: true, runs: 200 },
                outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } } },
  })));
  const errs = (out.errors || []).filter((e) => e.severity === "error");
  if (errs.length) { console.error(errs.map((e) => e.formattedMessage).join("\n")); process.exit(1); }
  return {
    registry: out.contracts["RenewBountyV3.sol"]["RenewBountyV3"],
    source: out.contracts["DemoCheckpointSource.sol"]["DemoCheckpointSource"],
    verifier: out.contracts["TestRenewalVerifier.sol"]["TestRenewalVerifier"],
    mal: out.contracts["MaliciousReceiver.sol"]["MaliciousReceiver"],
    solcVersion: solc.version(),
  };
}

const results = [];
let provider;
const GL = { gasLimit: 6000000 };
const K = (s) => ethers.keccak256(ethers.toUtf8Bytes(s));
const cpId = (e) => K("cp" + e);
const POLICY32 = ethers.encodeBytes32String("REC-policy-v1");

function check(name, cond, detail) {
  results.push({ test: name, pass: !!cond, detail: detail || "" });
  console.log(`${cond ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`);
}
async function expectRevert(name, p, needle) {
  try {
    const tx = await p; if (tx && tx.wait) await tx.wait();
    check(name, false, "no revert");
  } catch (e) {
    const parts = [e.shortMessage, e.message, e.reason,
                   e.info && e.info.error && e.info.error.message,
                   e.info && e.info.error && e.info.error.data && e.info.error.data.reason];
    try { parts.push(JSON.stringify(e.info || {})); } catch (_) {}
    const msg = parts.filter(Boolean).join(" | ");
    check(name, needle ? msg.includes(needle) : true,
          needle && !msg.includes(needle) ? `reverted without '${needle}': ${msg.slice(0, 120)}` : "");
  }
}
async function mine(n) { for (let i = 0; i < n; i++) await provider.send("evm_mine", []); }
const bn = async () => await provider.getBlockNumber();

const OUT_PK = ethers.toUtf8Bytes("outgoing-pk-material");
const IN_PK = ethers.toUtf8Bytes("incoming-pk-material");
const NEXT_PK = ethers.toUtf8Bytes("next-pk-material");
const ORIGIN_SIG = ethers.toUtf8Bytes("origin-self-certificate");
const SIG = ethers.toUtf8Bytes("pq-signature-blob");
const kcOf = (pk) => ethers.sha256(ethers.concat([ethers.toUtf8Bytes("REC-key-commit"), pk]));
const AUTH_ABI = ["tuple(bytes32,bytes,bytes,uint32,uint64,uint64,bytes32,bytes)"];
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
function originId(h) {
  return anchorId(h, ethers.ZeroHash, 0, OUT_PK, ORIGIN_SIG);
}
function envelope(prevId, wave, alphaN, betaC, sig, inPk, outPk) {
  return [prevId, outPk || OUT_PK, inPk || IN_PK, wave, alphaN, betaC, POLICY32, sig || SIG];
}
function commitOf(env) {
  return ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(AUTH_ABI, [env]));
}

async function main() {
  const art = compile();
  provider = new ethers.BrowserProvider(ganache.provider({
    logging: { quiet: true }, wallet: { deterministic: true } }));
  const [owner, relayer, rival, challenger] = await Promise.all(
    [0, 1, 2, 3].map((i) => provider.getSigner(i)));
  const deploy = async (a, s, ...args) =>
    (await new ethers.ContractFactory(a.abi, a.evm.bytecode.object, s).deploy(...args)).waitForDeployment();
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const headOf = (h, w, kc) => ethers.keccak256(coder.encode(["bytes32", "uint32", "bytes32"], [h, w, kc]));

  const src = await deploy(art.source, owner);
  const ver = await deploy(art.verifier, owner);
  const wideA = Array(8).fill(0), wideB = Array(8).fill(1000000);

  const reg = await deploy(art.registry, owner, await src.getAddress(), await ver.getAddress(),
    true, 0, 0, 0, wideA, wideB, POLICY32);
  const regR = reg.connect(relayer), regV = reg.connect(rival);

  const mrSol = await reg.renewalMessage(11155111, "0x101112131415161718191a1b1c1d1e1f20212223",
    "0x" + "11".repeat(32), "0x" + "22".repeat(32), 3, "0x" + "bb".repeat(44),
    3000, 4000, ethers.toUtf8Bytes("REC-policy-v1"));
  check("30 cross-language renewal message vector",
        mrSol === "0x5570757115ad6111c3481ad872aed92ce348e73e80c873a10a0f5f54bed84286", mrSol);

  const h = K("artifact-1");
  const kc0 = kcOf(OUT_PK), kc1 = kcOf(IN_PK), kcR = K("pk-rival");
  const aid0 = originId(h);
  await (await reg.anchor(h, aid0, kc0, ethers.parseEther("0.1"), { value: ethers.parseEther("1"), ...GL })).wait();
  let [wave, headId] = await reg.head(h);
  check("1 anchor success", wave === 0n && headId === headOf(h, 0, kc0));
  check("36 anchor stores evidence anchor id", (await reg.head(h))[2] === aid0);
  await expectRevert("2 duplicate origin rejected", reg.anchor(h, aid0, kc0, 0, { value: 0 }), "exists");

  const head0 = headOf(h, 0, kc0);
  const winA = 0n, winB = 1000000n;
  const env1 = envelope(aid0, 0, winA, winB);
  let rc = await (await regR.submitPending(h, kc1, head0, commitOf(env1), GL)).wait();
  const candId = rc.logs.map((l) => { try { return reg.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args.candId;
  [wave] = await reg.head(h);
  check("3 pending not effective", wave === 0n && candId !== ethers.ZeroHash);
  const cand = await reg.candidates(candId);
  check("31 candidate commits carrying block",
        cand.submitBlock > 0n, `submitBlock=${cand.submitBlock}`);

  rc = await (await regV.submitPending(h, kcR, head0, commitOf(env1), GL)).wait();
  const candRival = rc.logs.map((l) => { try { return reg.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args.candId;
  check("4 concurrent candidates coexist", candRival !== ethers.ZeroHash && candRival !== candId);
  check("22 candidate-ID uniqueness", candId !== candRival);

  await provider.send("miner_stop", []);
  const n0 = await provider.getTransactionCount(await rival.getAddress());
  const txA = await regV.submitPending(h, K("dup-key"), head0, commitOf(env1), { ...GL, nonce: n0 });
  const txB = await regV.submitPending(h, K("dup-key"), head0, commitOf(env1), { ...GL, nonce: n0 + 1 });
  await provider.send("evm_mine", []);
  await provider.send("miner_start", []);
  const rcA = await provider.getTransactionReceipt(txA.hash);
  const rcB = await provider.getTransactionReceipt(txB.hash);
  const evCount = (r) => r.logs.filter((l) => { try { return reg.interface.parseLog(l).name === "PendingSubmitted"; } catch { return false; } }).length;
  check("5 same-block duplicate cheap exit",
        rcA.blockNumber === rcB.blockNumber && evCount(rcA) === 1 && evCount(rcB) === 0,
        `blocks ${rcA.blockNumber}/${rcB.blockNumber} events ${evCount(rcA)}/${evCount(rcB)}`);

  const sb = Number(cand.submitBlock);
  await expectRevert("11 unfinalized checkpoint blocks finalize",
    regR.finalizeRenewal.staticCall(candId, cpId(0), 0, env1), "wrong-checkpoint");

  await (await src.setFinalizedCheckpoint(0, cpId(0), ethers.ZeroHash, sb - 1, false, GL)).wait();
  await expectRevert("32 carrying block not covered rejected",
    regR.finalizeRenewal.staticCall(candId, cpId(0), 0, env1), "block-not-covered");

  await (await src.setFinalizedCheckpoint(1, cpId(1), cpId(0), (await bn()) + 5, false, GL)).wait();
  await expectRevert("12 wrong checkpoint identity rejected",
    regR.finalizeRenewal.staticCall(candId, K("bogus"), 1, env1), "wrong-checkpoint");
  await expectRevert("15 only candidate relayer finalizes",
    regV.finalizeRenewal.staticCall(candId, cpId(1), 1, env1), "only-relayer");

  const badWave = envelope(aid0, 3, winA, winB);
  await expectRevert("33a wave mutation rejected",
    regR.finalizeRenewal.staticCall(candId, cpId(1), 1, badWave), "auth-mismatch");

  const badWin = envelope(aid0, 0, 7n, winB);
  rc = await (await regR.submitPending(h, kc1, head0, commitOf(badWin), GL)).wait();
  const candBadWin = rc.logs.map((l) => { try { return reg.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args.candId;
  await expectRevert("33b window mutation rejected",
    regR.finalizeRenewal.staticCall(candBadWin, cpId(1), 1, badWin), "window-mismatch");

  rc = await (await regR.submitPending(h, kcOf(ethers.toUtf8Bytes("alt-key")), head0, commitOf(env1), GL)).wait();
  const candBadKey = rc.logs.map((l) => { try { return reg.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args.candId;
  await (await src.setFinalizedCheckpoint(1, cpId(1), cpId(0), (await bn()) + 20, true, GL)).wait();
  await expectRevert("33c incoming-key mutation rejected",
    regR.finalizeRenewal.staticCall(candBadKey, cpId(1), 1, env1), "incoming-key");
  const envBadPrev = envelope(K("arbitrary-previous-anchor"), 0, winA, winB);
  rc = await (await regR.submitPending(h, kc1, head0, commitOf(envBadPrev), GL)).wait();
  const candBadPrev = rc.logs.map((l) => { try { return reg.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args.candId;
  await expectRevert("37 arbitrary previousAnchorId rejected",
    regR.finalizeRenewal.staticCall(candBadPrev, cpId(1), 1, envBadPrev), "previous-anchor");
  const envHeadPrev = envelope(head0, 0, winA, winB);
  rc = await (await regR.submitPending(h, kc1, head0, commitOf(envHeadPrev), GL)).wait();
  const candHeadPrev = rc.logs.map((l) => { try { return reg.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args.candId;
  await expectRevert("38 registry head cannot replace evidence anchor id",
    regR.finalizeRenewal.staticCall(candHeadPrev, cpId(1), 1, envHeadPrev), "previous-anchor");

  await (await ver.markInvalid(ethers.keccak256(SIG), true, GL)).wait();
  await expectRevert("9 invalid authorization cannot finalize",
    regR.finalizeRenewal.staticCall(candId, cpId(1), 1, env1), "invalid-authorization");
  await (await ver.markInvalid(ethers.keccak256(SIG), false, GL)).wait();

  rc = await (await regR.finalizeRenewal(candId, cpId(1), 1, env1, GL)).wait();
  [wave, headId] = await reg.head(h);
  check("7 first valid candidate finalizes", wave === 1n && headId === headOf(h, 1, kc1));
  const aid1 = anchorId(h, aid0, 1, IN_PK, SIG);
  check("39 finalization updates evidence anchor id", (await reg.head(h))[2] === aid1);
  check("34 lifecycle Effective", (await reg.candidates(candId)).status === 3n);
  const owedRelayer = await reg.owed(await relayer.getAddress());
  check("14 reward equals configured per-wave reward", owedRelayer === ethers.parseEther("0.1"));

  await (await regV.finalizeRenewal(candRival, cpId(1), 1, env1, GL).catch(() => null));
  rc = await (await regV.finalizeRenewal(candRival, cpId(1), 1, env1, GL).catch(() => null));
  const lostStatus = (await reg.candidates(candRival)).status;
  check("8 losing candidate LostRace", lostStatus === 6n, `status=${lostStatus}`);
  const stale = await regV.submitPending.staticCall(h, kcR, head0, commitOf(env1));
  check("6 stale-head cheap exit", stale === ethers.ZeroHash);
  const head1 = headOf(h, 1, kc1);
  const envStalePrev = envelope(aid0, 1, winA, winB, SIG, NEXT_PK, IN_PK);
  const kc2 = kcOf(NEXT_PK);
  rc = await (await regR.submitPending(h, kc2, head1, commitOf(envStalePrev), GL)).wait();
  const candStalePrev = rc.logs.map((l) => { try { return reg.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args.candId;
  await (await src.setFinalizedCheckpoint(20, K("stale-prev-cp"), cpId(1), (await bn()) + 10, true, GL)).wait();
  await expectRevert("40 stale previousAnchorId rejected at current head",
    regR.finalizeRenewal.staticCall(candStalePrev, K("stale-prev-cp"), 20, envStalePrev),
    "previous-anchor");

  const nb = await bn();
  const narrow = await deploy(art.registry, owner, await src.getAddress(), await ver.getAddress(),
    true, 0, 0, 0, [0, 0, 0], [nb + 30, nb + 30, nb + 30], POLICY32);
  const h2 = K("artifact-2");
  const h2a0 = originId(h2);
  const h2env1 = envelope(h2a0, 0, winA, winB);
  await (await narrow.anchor(h2, h2a0, kc0, 0, { value: 0, ...GL })).wait();
  rc = await (await narrow.connect(relayer).submitPending(h2, kc1, headOf(h2, 0, kc0), commitOf(h2env1), GL)).wait();
  const cand2 = rc.logs.map((l) => { try { return narrow.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args.candId;
  await mine(40);
  const cpWindow = K("window-closed-cp");
  await (await src.setFinalizedCheckpoint(21, cpWindow, K("stale-prev-cp"), (await bn()) + 5, true, GL)).wait();
  await expectRevert("10 finalize outside window rejected",
    narrow.connect(relayer).finalizeRenewal.staticCall(cand2, cpWindow, 21, h2env1), "window-closed");
  await (await narrow.cleanupExpired(cand2, GL)).wait();
  check("18 expired candidate cleanup", (await narrow.candidates(cand2)).status === 0n);

  const h3 = K("artifact-3");
  const h3a0 = originId(h3);
  const h3env1 = envelope(h3a0, 0, winA, winB);
  await (await reg.anchor(h3, h3a0, kc0, 0, { value: 0, ...GL })).wait();
  rc = await (await regR.submitPending(h3, kc1, headOf(h3, 0, kc0), commitOf(h3env1), GL)).wait();
  const cand3 = rc.logs.map((l) => { try { return reg.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args.candId;
  await (await src.setFinalizedCheckpoint(3, K("forkA"), cpId(2), (await bn()) + 5, true, GL)).wait();
  await (await src.setFinalizedCheckpoint(4, K("forkB-head"), K("unrelated"), (await bn()) + 5, true, GL)).wait();
  await expectRevert("13 non-ancestor checkpoint rejected",
    regR.finalizeRenewal.staticCall(cand3, K("forkA"), 3, h3env1), "not-finalized-ancestor");

  await (await src.setFinalizedCheckpoint(3, cpId(3), cpId(2), (await bn()) + 5, true, GL)).wait();
  await (await src.setFinalizedCheckpoint(4, cpId(4), cpId(3), (await bn()) + 5, true, GL)).wait();

  const regS1 = await deploy(art.registry, owner, await src.getAddress(), await ver.getAddress(),
    false, 16, ethers.parseEther("0.5"), ethers.parseEther("0.05"), wideA, wideB, POLICY32);
  const s1R = regS1.connect(relayer), s1C = regS1.connect(challenger);
  const h4 = K("artifact-4");
  const h4a0 = originId(h4);
  await (await regS1.anchor(h4, h4a0, kc0, ethers.parseEther("0.1"), { value: ethers.parseEther("1"), ...GL })).wait();

  const badSig = ethers.toUtf8Bytes("forged-signature");
  await (await ver.markInvalid(ethers.keccak256(badSig), true, GL)).wait();
  const envBad = envelope(h4a0, 0, winA, winB, badSig);
  rc = await (await s1R.submitPending(h4, kc1, headOf(h4, 0, kc0), commitOf(envBad),
    { value: ethers.parseEther("0.5"), ...GL })).wait();
  const cand4 = rc.logs.map((l) => { try { return regS1.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args.candId;
  const cpS1Bad = K("s1-bad-cp");
  await (await src.setFinalizedCheckpoint(30, cpS1Bad, ethers.ZeroHash, (await bn()) + 8, true, GL)).wait();
  await (await s1R.finalizeRenewal(cand4, cpS1Bad, 30, envBad, GL)).wait();
  check("35 lifecycle Challengeable", (await regS1.candidates(cand4)).status === 2n);
  await (await s1C.challenge(cand4, envBad, { value: ethers.parseEther("0.05"), ...GL })).wait();
  const c4 = await regS1.candidates(cand4);
  const owedChal = await regS1.owed(await challenger.getAddress());
  check("16 challenge slashes invalid candidate (Rejected)",
        c4.status === 4n && owedChal === ethers.parseEther("0.55"));
  check("16b rejected candidate never effective", (await regS1.head(h4))[0] === 0n);

  const kc1b = kcOf(ethers.toUtf8Bytes("retry-incoming"));
  const envOk = envelope(h4a0, 0, winA, winB, SIG, ethers.toUtf8Bytes("retry-incoming"));
  rc = await (await s1R.submitPending(h4, kc1b, headOf(h4, 0, kc0), commitOf(envOk),
    { value: ethers.parseEther("0.5"), ...GL })).wait();
  const cand5 = rc.logs.map((l) => { try { return regS1.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args.candId;
  const cpS1Ok = K("s1-ok-cp");
  await (await src.setFinalizedCheckpoint(31, cpS1Ok, cpS1Bad, (await bn()) + 8, true, GL)).wait();
  await (await s1R.finalizeRenewal(cand5, cpS1Ok, 31, envOk, GL)).wait();
  const owedR0 = await regS1.owed(await relayer.getAddress());
  await (await s1C.challenge(cand5, envOk, { value: ethers.parseEther("0.05"), ...GL })).wait();
  check("17 frivolous challenge pays relayer",
        (await regS1.owed(await relayer.getAddress())) - owedR0 === ethers.parseEther("0.05"));
  await mine(20);
  await (await s1R.settle(cand5, GL)).wait();
  check("17b settle after challenge window", (await regS1.head(h4))[0] === 1n);

  const mal = await deploy(art.mal, owner, await reg.getAddress());
  const h5 = K("artifact-5");
  const h5a0 = originId(h5);
  const h5env1 = envelope(h5a0, 0, winA, winB);
  await (await reg.anchor(h5, h5a0, kc0, ethers.parseEther("0.1"), { value: ethers.parseEther("0.5"), ...GL })).wait();
  rc = await (await mal.submit(h5, kc1, headOf(h5, 0, kc0), commitOf(h5env1), GL)).wait();
  const cand6 = rc.logs.map((l) => { try { return reg.interface.parseLog(l); } catch { return null; } })
    .filter((e) => e && e.name === "PendingSubmitted")[0].args.candId;
  const cpMal = K("malicious-receiver-cp");
  await (await src.setFinalizedCheckpoint(32, cpMal, cpS1Ok, (await bn()) + 5, true, GL)).wait();
  await (await mal.finalize(cand6, cpMal, 32, h5env1, GL)).wait();
  check("20 malicious receiver: reward credited, not pushed",
        (await reg.owed(await mal.getAddress())) === ethers.parseEther("0.1"));
  await (await mal.setBehavior(true, false, GL)).wait();
  await expectRevert("19 reentrant withdraw reverts", mal.tryWithdraw());
  await (await mal.setBehavior(false, true, GL)).wait();
  await expectRevert("20b rejecting receiver only blocks itself", mal.tryWithdraw());
  check("20c funds remain claimable", (await reg.owed(await mal.getAddress())) === ethers.parseEther("0.1"));
  const h6 = K("artifact-6");
  await (await reg.anchor(h6, originId(h6), kc0, 0, { value: 0, ...GL })).wait();
  check("21 zero-endowment anchor works", (await reg.head(h6))[0] === 0n);
  await expectRevert("21b oversized endowment rejected",
    reg.anchor(K("artifact-7"), originId(K("artifact-7")), kc0, 0, { value: 2n ** 96n }), "endowment-range");

  const passed = results.filter((r) => r.pass).length;
  const summary = { suite: "RenewBountyV3.1 behavioural tests", solc: art.solcVersion,
                    total: results.length, passed, failed: results.length - passed, results };
  const out = path.join(__dirname, "..", "results", "solidity_test_summary.json");
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify(summary, null, 2));
  console.log(`\n${passed}/${results.length} passed -> ${out}`);
  if (passed !== results.length) process.exit(1);
}

main().catch((e) => { console.error(e); process.exit(1); });
