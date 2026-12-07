from __future__ import annotations
from bench.timing import time_operation
from experiments._io import write_csv
from rec.config import load
from rec.models import ChainContext, WaveSpec
from rec.verify import build_chain, verify_chain

def lattice_context(T: int) -> ChainContext:
    ctx = load()['context']
    algs = [('ML-DSA-44', 'lattice'), ('Falcon-512', 'lattice')]
    waves = tuple((WaveSpec(i, algs[i % 2][0], algs[i % 2][1], 1000 * i, 1000 * (i + 2)) for i in range(T)))
    return ChainContext(chain_id=ctx['chain_id'], registry=ctx['registry'].encode('ascii'), policy_id=ctx['policy_id'].encode('ascii'), waves=waves)

def main() -> None:
    rows = []
    for T in range(1, 13):
        ctx = lattice_context(T)
        (h, anchors, signers) = build_chain(ctx, b'verify-scaling artifact')
        for s in signers:
            s.free()
        stats = time_operation(f'verify-T{T}', lambda i: verify_chain(ctx, h, anchors), n=20, warmup=2, check=lambda i, ok: (_ for _ in ()).throw(AssertionError('verify')) if ok is not True else None)
        rows.append({'T': T, **{k: v for (k, v) in stats.row().items() if k != 'label'}})
        print(f'  T={T:>2}  {stats.mean_ms:.2f} ms')
    write_csv('verify_scaling_authoritative.csv', rows)
if __name__ == '__main__':
    main()
