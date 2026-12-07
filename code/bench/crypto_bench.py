from __future__ import annotations
import hashlib
from typing import Dict, List, Tuple
import oqs
from bench.timing import time_operation, TimingStats

def _msg(scheme: str, kind: str, i: int) -> bytes:
    return hashlib.sha256(f'REC-bench|{scheme}|{kind}|{i}'.encode()).digest()

def bench_scheme(algorithm: str, n: int, warmup: int) -> Dict:
    signer = oqs.Signature(algorithm)
    pk = signer.generate_keypair()
    sigs: Dict[int, bytes] = {}

    def sign_op(i: int) -> bytes:
        s = signer.sign(_msg(algorithm, 'sign', i))
        sigs[i] = s
        return s

    def sign_check(i: int, sig: bytes) -> None:
        with oqs.Signature(algorithm) as v:
            assert v.verify(_msg(algorithm, 'sign', i), sig, pk), f'{algorithm}: produced signature failed verification'
    sign_stats = time_operation(f'{algorithm}/sign', sign_op, n=n, warmup=warmup, check=sign_check)
    verifier = oqs.Signature(algorithm)
    ver_msgs: List[Tuple[bytes, bytes]] = []
    for i in range(n + warmup):
        m = _msg(algorithm, 'verify', i)
        ver_msgs.append((m, signer.sign(m)))

    def verify_op(i: int) -> bool:
        (m, s) = ver_msgs[i if i >= 0 else n + (-i - 1)]
        return verifier.verify(m, s, pk)

    def verify_check(i: int, ok: object) -> None:
        assert ok is True, f'{algorithm}: verification returned {ok}'
    verify_stats = time_operation(f'{algorithm}/verify', verify_op, n=n, warmup=warmup, check=verify_check)
    sig_len = len(sigs[0]) if 0 in sigs else len(signer.sign(_msg(algorithm, 'x', 0)))
    out = {'algorithm': algorithm, 'pk_bytes': len(pk), 'sig_bytes': sig_len, 'sign': sign_stats, 'verify': verify_stats}
    verifier.free()
    signer.free()
    return out

def run(config: dict) -> Tuple[List[dict], List[dict]]:
    warmup = config['warmup']
    reps = config['repetitions']
    (summary, raw) = ([], [])
    for entry in config['schemes']:
        (alg, cls) = (entry['algorithm'], entry['class'])
        n = reps[cls]
        r = bench_scheme(alg, n=n, warmup=warmup)
        for kind in ('sign', 'verify'):
            st: TimingStats = r[kind]
            row = {'algorithm': alg, 'operation': kind, 'class': cls, 'pk_bytes': r['pk_bytes'], 'sig_bytes': r['sig_bytes']}
            row.update(st.row())
            summary.append(row)
            for (j, s) in enumerate(st.samples_ms):
                raw.append({'algorithm': alg, 'operation': kind, 'iteration': j, 'ms': round(s, 4)})
    return (summary, raw)
