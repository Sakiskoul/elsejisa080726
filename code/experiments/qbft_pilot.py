import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid
from eth_abi import encode
from eth_account import Account
from pqcrypto.sign import ml_dsa_44 as pq
from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware
IMAGE = 'hyperledger/besu:25.6.0'
CHAIN = 811226
LIMIT = 10000000
ABI = '(bytes32,bytes,bytes,uint32,uint64,uint64,bytes32,bytes)'
digest = lambda x: hashlib.sha256(x).digest()
lp = lambda x: len(x).to_bytes(8, 'big') + x

def docker(*args):
    return subprocess.check_output(['docker', *args], text=True, timeout=100).strip()

def experiment(work, sources, count):
    work.mkdir(mode=448)
    ident = 'rec-qbft-' + uuid.uuid4().hex[:12]
    (nodes, clients) = ([], [])
    user = f'{os.getuid()}:{os.getgid()}'
    (operator, relayer) = (Account.create(), Account.create())
    cfg = {'genesis': {'config': {'chainId': CHAIN, 'berlinBlock': 0, 'londonBlock': 0, 'zeroBaseFee': True, 'qbft': {'blockperiodseconds': 1, 'epochlength': 30000, 'requesttimeoutseconds': 3}}, 'nonce': '0x0', 'timestamp': hex(int(time.time())), 'gasLimit': '0x1c9c380', 'difficulty': '0x1', 'mixHash': '0x63746963616c2062797a616e74696e65206661756c7420746f6c6572616e6365', 'coinbase': '0x' + '00' * 20, 'alloc': {a.address: {'balance': str(10 ** 24)} for a in (operator, relayer)}}, 'blockchain': {'nodes': {'generate': True, 'count': 4}}}
    (work / 'config.json').write_text(json.dumps(cfg))
    contracts = ['RenewBountyV3', 'AttestedRenewalVerifier', 'DemoCheckpointSource']
    inp = {'language': 'Solidity', 'sources': {n + '.sol': {'content': (sources / (n + '.sol')).read_text()} for n in contracts}, 'settings': {'optimizer': {'enabled': True, 'runs': 200}, 'evmVersion': 'paris', 'outputSelection': {'*': {'*': ['abi', 'evm.bytecode.object']}}}}
    comp = json.loads(subprocess.check_output(['node', '-e', "const s=require('solc');process.stdout.write(s.compile(require('fs').readFileSync(0,'utf8')))"], input=json.dumps(inp), text=True))
    arts = comp['contracts']
    results = {'kind': 'four-validator single-host QBFT, two RPC readers, synthetic workload', 'image': docker('image', 'inspect', IMAGE, '--format', '{{.Id}}'), 'chain': CHAIN, 'genesis_config': cfg, 'source_sha256': {n: digest(inp['sources'][n + '.sol']['content'].encode()).hex() for n in contracts}, 'records': [], 'anchors': [], 'stages': [], 'start_unix': time.time()}

    def save():
        tmp = work / 'trace.tmp'
        tmp.write_text(json.dumps(results))
        tmp.replace(work / 'trace.json')
    docker('network', 'create', '--internal', ident)
    try:
        docker('run', '--rm', '--network', 'none', '--user', user, '-v', f'{work}:/runrec', IMAGE, 'operator', 'generate-blockchain-config', '--config-file=/runrec/config.json', '--to=/runrec/network', '--private-key-file-name=key')
        genesis = work / 'network/genesis.json'
        results['genesis'] = json.loads(genesis.read_text())
        boot = None
        for (i, k) in enumerate(sorted((work / 'network/keys').iterdir())):
            data = work / ('data' + str(i))
            data.mkdir()
            name = ident + '-' + str(i)
            args = ['run', '-d', '--rm', '--name', name, '--network', ident, '--memory', '1600m', '--user', user, '-e', 'JAVA_OPTS=-Xms128m -Xmx768m', '-v', f'{genesis}:/rec/genesis.json:ro', '-v', f"{k / 'key'}:/rec/nodekey:ro", '-v', f'{data}:/rec/data', IMAGE, '--data-path=/rec/data', '--genesis-file=/rec/genesis.json', '--node-private-key-file=/rec/nodekey', '--rpc-http-enabled', '--rpc-http-host=0.0.0.0', '--rpc-http-api=ETH,NET,QBFT', '--host-allowlist=*', '--min-gas-price=0', '--sync-mode=FULL', '--data-storage-format=FOREST']
            if boot:
                args.append('--bootnodes=' + boot)
            docker(*args)
            nodes.append(name)
            ip = docker('inspect', name, '--format', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
            if not boot:
                boot = 'enode://' + (k / 'key.pub').read_text().strip().removeprefix('0x') + '@' + ip + ':30303'
            w = Web3(Web3.HTTPProvider('http://' + ip + ':8545', request_kwargs={'timeout': 4}))
            w.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
            clients.append(w)
        (w, reader) = (clients[0], clients[-1])
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            try:
                if all((c.eth.block_number >= 2 for c in clients)):
                    break
            except Exception:
                pass
            time.sleep(1)
        else:
            raise RuntimeError('no quorum progress: ' + docker('logs', nodes[0], '--tail', '12'))
        results['validators'] = w.provider.make_request('qbft_getValidatorsByBlockNumber', ['latest'])['result']
        assert len(results['validators']) == 4
        t0 = time.monotonic()

        def ms():
            return (time.monotonic() - t0) * 1000

        def transact(fn, actor, stage, artifact=-1, wave=-1, value=0, expected=1):
            tx = fn.build_transaction({'from': actor.address, 'nonce': w.eth.get_transaction_count(actor.address), 'chainId': CHAIN, 'gas': LIMIT, 'gasPrice': 10 ** 9, 'value': value})
            sent = ms()
            txid = w.eth.send_raw_transaction(actor.sign_transaction(tx).raw_transaction)
            rc = w.eth.wait_for_transaction_receipt(txid, timeout=40, poll_latency=0.05)
            included = ms()
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                try:
                    other = reader.eth.get_transaction_receipt(txid)
                    block = reader.eth.get_block(other.blockNumber)
                    if block.hash == rc.blockHash and txid in block.transactions:
                        break
                except Exception:
                    pass
                time.sleep(0.025)
            else:
                raise RuntimeError('second validator did not converge')
            assert rc.status == expected and other.status == expected
            results['records'].append(dict(artifact=artifact, wave=wave, stage=stage, sent_ms=sent, first_receipt_ms=included, second_confirmed_ms=ms(), block_timestamp=block.timestamp, receipt=json.loads(Web3.to_json(rc))))
            return rc

        def deploy(name, *args):
            a = arts[name + '.sol'][name]
            factory = w.eth.contract(abi=a['abi'], bytecode=a['evm']['bytecode']['object'])
            rc = transact(factory.constructor(*args), operator, 'deploy:' + name)
            return w.eth.contract(address=rc.contractAddress, abi=a['abi'])
        src = deploy('DemoCheckpointSource')
        val = deploy('AttestedRenewalVerifier')
        policy = digest(b'QBFT-ML-DSA-44-v1')
        reg = deploy('RenewBountyV3', src.address, val.address, True, 0, 0, 0, [0, 0], [LIMIT, LIMIT], policy)
        results.update(registry=reg.address, source=src.address, verifier=val.address, policy=policy.hex())
        (ix, parent) = (0, bytes(32))

        def checkpoint(rc, stage, j, i):
            nonlocal ix, parent
            cp = Web3.keccak(encode(['uint256', 'address', 'bytes32', 'bytes32'], [CHAIN, reg.address, rc.blockHash, rc.transactionHash]))
            transact(src.functions.setFinalizedCheckpoint(ix, cp, parent, rc.blockNumber, False), operator, stage, j, i)
            parent = cp
            ix += 1
            return (cp, ix - 1)
        for j in range(count):
            h = digest(f'controlled bank record {j}'.encode())
            keys = [pq.generate_keypair() for _ in range(3)]
            (pk, sk) = keys[0]
            prefix = CHAIN.to_bytes(8, 'big') + lp(bytes.fromhex(reg.address[2:]))
            osig = pq.sign(sk, digest(lp(b'REC-origin') + prefix + lp(h) + lp(pk) + lp(policy)))
            aid = reg.functions.evidenceAnchorId(h, bytes(32), 0, pk, osig).call()
            kc = lambda k: digest(b'REC-key-commit' + k)
            rc = transact(reg.functions.anchor(h, aid, kc(pk), 10), operator, 'origin', j, value=20)
            results['anchors'].append({'artifact': j, 'wave': 0, 'h': h.hex(), 'pk': pk.hex(), 'sig': osig.hex(), 'id': aid.hex()})
            for i in range(2):
                (pk, sk) = keys[i]
                nxt = keys[i + 1][0]
                pre = reg.functions.head(h).call()
                assert pre[2] == aid
                start = ms()
                msg = digest(lp(b'REC-renewal') + prefix + lp(h) + lp(aid) + i.to_bytes(4, 'big') + lp(nxt) + bytes(8) + LIMIT.to_bytes(8, 'big') + lp(policy))
                assert msg == reg.functions.renewalMessage(CHAIN, reg.address, h, aid, i, nxt, 0, LIMIT, policy).call()
                sig = pq.sign(sk, msg)
                done = ms()
                env = (aid, pk, nxt, i, 0, LIMIT, policy, sig)
                rc = transact(reg.functions.submitPending(h, kc(nxt), pre[1], Web3.keccak(encode([ABI], [env]))), relayer, 'pending', j, i)
                cand = reg.events.PendingSubmitted().process_receipt(rc)[0]['args']['candId']
                (cp, k) = checkpoint(rc, 'source:pending', j, i)
                owed = reg.functions.owed(relayer.address).call()
                if j == 0:
                    transact(reg.functions.finalizeRenewal(cand, cp, k, env), relayer, 'unattested', j, i, expected=0)
                    assert reg.functions.owed(relayer.address).call() == owed
                assert pq.verify(pk, msg, sig)
                transact(val.functions.approve(Web3.keccak(encode(['bytes', 'bytes', 'bytes'], [sig, pk, msg]))), operator, 'attest', j, i)
                prom = transact(reg.functions.finalizeRenewal(cand, cp, k, env), relayer, 'promote', j, i)
                seen = ms()
                assert reg.functions.owed(relayer.address).call() == owed + 10
                aid = reg.functions.evidenceAnchorId(h, aid, i + 1, nxt, sig).call()
                assert reg.functions.head(h).call(block_identifier=prom.blockNumber)[2] == aid
                assert reader.eth.get_block(prom.blockNumber).hash == prom.blockHash and pq.verify(pk, msg, sig)
                results['anchors'].append({'artifact': j, 'wave': i + 1, 'h': h.hex(), 'pk': nxt.hex(), 'sig': sig.hex(), 'id': aid.hex()})
                results['stages'].append(dict(artifact=j, wave=i, auth_start=start, auth_done=done, promotion_quorum_receipt=seen, verification_done=ms(), checkpoint=cp.hex()))
                save()
        results['complete'] = True
        save()
        print('completed', len(results['stages']), 'renewals', flush=True)
    finally:
        for name in reversed(nodes):
            subprocess.run(['docker', 'stop', '-t', '5', name], check=False, stdout=subprocess.DEVNULL)
        subprocess.run(['docker', 'network', 'rm', ident], check=False, stdout=subprocess.DEVNULL)
if __name__ == '__main__':
    experiment(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), int(sys.argv[3]))
