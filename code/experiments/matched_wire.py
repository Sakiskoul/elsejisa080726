import json
import sys
from pathlib import Path
from zipfile import ZipFile, ZIP_STORED
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from batching import build_tree, merkle_path, verify_path
from rec import crypto
from rec.encoding import lp, sha256, u32, u64
from rec.messages import renewal_message
from rec.models import Anchor, evidence_anchor_id
(A, B, C) = ('ML-DSA-44', 'Falcon-512', 'SPHINCS+-SHA2-128s-simple')
(chain, registry, policy) = (811226, b'r' * 20, sha256(b'matched-wire-policy'))
prefix = u64(chain) + lp(registry)

def trial(n, schedule, z, group):
    pairs = [crypto.keygen(alg) for alg in schedule]
    hs = [sha256(b'fixture' + u64(j)) for j in range(n)]
    origins = [sha256(b'external origin' + h + lp(pairs[0][0])) for h in hs]
    heads = {k: origins.copy() for k in ('direct', 'batch')}
    rows = []
    try:
        for (i, alg) in enumerate(schedule[:-1]):
            (pk, signer) = pairs[i]
            nxt = pairs[i + 1][0]
            (start, end) = (i * 10, i * 10 + 10)
            win = u64(start) + u64(end)
            header = lp(b'REC-wire-1') + prefix + lp(policy) + u32(i) + win + lp(alg.encode()) + lp(schedule[i + 1].encode()) + lp(pk) + lp(nxt)
            auth = sha256(pk)
            snapshot = sha256(b'external snapshot' + u32(i))
            leaf = lambda h, ref: sha256(lp(b'REC-batch-leaf') + prefix + lp(h) + lp(ref) + lp(nxt) + u32(i) + win + lp(policy))
            leaves = [leaf(h, ref) for (h, ref) in zip(hs, heads['batch'])]
            levels = build_tree(leaves)
            root = levels[-1][0]
            msg = sha256(lp(b'REC-batch-renewal') + prefix + lp(auth) + u32(i) + win + lp(snapshot) + lp(root))
            rootsig = crypto.sign(signer, msg)
            assert crypto.verify(alg, msg, rootsig, pk)
            for mode in heads:
                shared = header + lp(mode.encode())
                if mode == 'batch':
                    shared += lp(auth) + lp(snapshot) + lp(root) + lp(rootsig)
                base = f'{group}/{n}/{i}/{mode}'
                z.writestr(base + '/shared', shared)
                sizes = []
                for (j, h) in enumerate(hs):
                    ref = heads[mode][j]
                    local = lp(h) + lp(ref)
                    if mode == 'direct':
                        msg1 = renewal_message(chain, registry, h, ref, i, nxt, start, end, policy)
                        sig = crypto.sign(signer, msg1)
                        assert crypto.verify(alg, msg1, sig, pk)
                        local += lp(sig)
                        heads[mode][j] = evidence_anchor_id(Anchor(i + 1, h, ref, nxt, schedule[i + 1], sig))
                    else:
                        path = merkle_path(levels, j)
                        assert verify_path(leaf(h, ref), j, path, root)
                        local += u64(j) + u32(len(path)) + b''.join(path)
                        heads[mode][j] = sha256(lp(b'REC-wire-batch-id') + lp(root) + lp(leaves[j]) + lp(rootsig))
                    z.writestr(base + f'/{j}', local)
                    sizes.append(len(local))
                total = sum(sizes) + len(shared)
                rows.append(dict(schedule=group, n=n, wave=i, algorithm=alg, mode=mode, shared=len(shared), corpus=total, amortized=total / n, standalone=sum(sizes) / n + len(shared), first_standalone=sizes[0] + len(shared)))
    finally:
        for (_, k) in pairs:
            k.free()
    return rows
if __name__ == '__main__':
    dest = Path(sys.argv[1])
    rows = []
    with ZipFile(dest / 'wire_records.zip', 'w', compression=ZIP_STORED) as z:
        for (label, sched) in [('uniform', (A, A, A, A)), ('mixed', (A, B, C, A))]:
            for n in (1, 8, 32) if label == 'uniform' else (1, 8):
                rows += trial(n, sched, z, label)
    (dest / 'wire_sizes.json').write_text(json.dumps(rows, indent=2))
