import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rec import crypto, scoped
from rec.encoding import H
from rec.models import ChainContext, WaveSpec, evidence_anchor_id
from rec.verify import build_chain, verify_chain

def binary(s):
    return bytes.fromhex(s.removeprefix('0x'))

def run(mode, d):
    if mode == 'issue':
        (ctx, a, payload, vc, policy) = map(binary, d)
        (pk, issuer) = crypto.keygen(scoped.SUITE)
        try:
            msg = H('REC-C-claim-1', ctx, a, payload, vc, pk)
            sig = crypto.sign(issuer, msg)
            grant = H('REC-C-deposit-1', ctx, a, H('REC-C-signed-claim-1', msg, sig), policy)
            nomination = crypto.sign(issuer, grant)
            return [x.hex() for x in (pk, sig, nomination, H('REC-C-origin-1', grant, nomination))]
        finally:
            issuer.free()
    if mode == 'check':
        return scoped.valid(*map(binary, d))
    if mode == 'chain':
        ctx = ChainContext(d['chain'], binary(d['registry']), binary(d['policy']), tuple((WaveSpec(i, scoped.SUITE, 'lattice', 0, d['end']) for i in range(3))))
        (h, anchors, keys) = build_chain(ctx, binary(d['payload']))
        try:
            assert verify_chain(ctx, h, anchors)
            return [{'h': x.h.hex(), 'pk': x.pk.hex(), 'sig': x.sig.hex(), 'id': evidence_anchor_id(x).hex()} for x in anchors]
        finally:
            for key in keys:
                key.free()
    raise ValueError('unknown worker')
if __name__ == '__main__':
    print(json.dumps(run(sys.argv[1], json.load(sys.stdin))))
