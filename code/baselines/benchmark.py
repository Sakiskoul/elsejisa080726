from __future__ import annotations
from typing import Dict, List
from baselines.bltts import BLTTSStyleScheme
from baselines.ers import ERSStyleScheme
from baselines.opentimestamps import OpenTimestampsStyleScheme
from baselines.rec_scheme import RECScheme
from baselines.xmlers import XMLERSStyleScheme
from bench.timing import time_operation
from rec.config import evaluation_context

def build_all(lifetime_waves: int=6, artifact: bytes=b'REC evaluation artifact'):
    ctx = evaluation_context(lifetime_waves)
    schemes = [ERSStyleScheme(ctx), XMLERSStyleScheme(ctx), BLTTSStyleScheme(ctx), OpenTimestampsStyleScheme(ctx), RECScheme(ctx)]
    for s in schemes:
        s.build(artifact)
        for w in range(1, lifetime_waves):
            s.renew(w)
        assert s.verify(), f'{s.name}: freshly built record failed verification'
    return (ctx, schemes)

def run(lifetime_waves: int=6, verify_reps: int=20, warmup: int=2) -> Dict:
    (ctx, schemes) = build_all(lifetime_waves)
    out: Dict[str, dict] = {}
    breakdown_rows: List[dict] = []
    try:
        for s in schemes:
            stats = time_operation(f'{s.name}/verify', lambda i, s=s: s.verify(), n=verify_reps, warmup=warmup, check=lambda i, ok: (_ for _ in ()).throw(AssertionError(f'{s.name} verify failed')) if ok is not True else None)
            comp = s.size_breakdown()
            total = s.evidence_size()
            accounted = sum((b for (_, b, _) in comp))
            assert accounted == total, f'{s.name}: size breakdown {accounted} != serialized {total}'
            out[s.name] = {'lifetime_waves': lifetime_waves, 'evidence_bytes': total, 'verify': stats.row(), 'protocol_metadata': s.protocol_metadata()}
            for (component, nbytes, reason) in comp:
                breakdown_rows.append({'scheme': s.name, 'component': component, 'bytes': nbytes, 'included_reason': reason})
    finally:
        for s in schemes:
            s.free()
    return {'schemes': out, 'breakdown': breakdown_rows}
