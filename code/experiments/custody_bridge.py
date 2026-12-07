import json
import subprocess
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rec import crypto, scoped as c
from rec.encoding import Fixed, H, u64
from rec.messages import renewal_message
from rec.models import Anchor, evidence_anchor_id
END = 10000
hx = bytes.fromhex

def policy(p):
    return c.Policy(p['v'], tuple(map(hx, p['keys'])), p['q'], tuple(map(hx, p['next'])))

def prepare(d):
    keys = dict((crypto.keygen(c.SUITE) for _ in range(4)))
    k = list(keys)
    issuer_script = Path(__file__).with_name('actor_worker.py')
    try:
        p1 = dict(v=2, keys=[k[-1].hex()], q=1, next=[])
        p0 = dict(v=1, keys=sorted((x.hex() for x in k[:3])), q=2, next=[policy(p1).digest().hex()])
        ctx = H('REC-C-registry', Fixed(u64(d['chain'])), hx(d['registry']), hx(d['policy']))
        (asset, record, vc) = (b'bank:A:item:01', b'synthetic reconciliation record', b'fixture issuer identity')
        issue = subprocess.run([sys.executable, str(issuer_script), 'issue'], capture_output=True, check=True, text=True, input=json.dumps([v.hex() for v in (ctx, asset, record, vc, policy(p0).digest())]))
        (pk, sig, nom, pin) = map(hx, json.loads(issue.stdout.splitlines()[-1]))
        doc = {**d, 'issuer': pk.hex(), 'signature': sig.hex(), 'nomination': nom.hex(), 'pin': pin.hex(), 'asset': asset.hex(), 'payload': record.hex(), 'validation': vc.hex(), 'initial': p0, 'steps': []}
        state = c.original(ctx, asset, record, vc, pk, sig, policy(p0), nom, pin)
        aid = pin
        for (i, nextpol) in enumerate((p0, p1, p1)):
            new = policy(nextpol)
            msg = renewal_message(d['chain'], hx(d['registry']), state.claim, aid, i, new.digest(), 0, END, hx(d['policy']))
            req = c.Request(state.head, i + 1, state.claim, 'AUTHORIZE' if i == 1 else 'PRESERVE', new, 0, END, i, msg)
            m = req.message(state)
            votes = [(v, crypto.sign(keys[v], m)) for v in state.policy.voters[:state.policy.required]]
            pop = {v: crypto.sign(keys[v], H('REC-C-possession-1', m)) for v in new.voters} if i == 1 else {}
            post = c.advance(state, req, votes, pop, (0, END), 0)
            doc['steps'].append(dict(op=req.operation, next=nextpol, votes=[[v.hex(), s.hex()] for (v, s) in votes], pop={v.hex(): s.hex() for (v, s) in pop.items()}, ref=aid.hex(), out=state.policy.digest().hex(), inc=new.digest().hex(), cert=post.head.hex(), message=msg.hex(), claim=state.claim.hex()))
            aid = evidence_anchor_id(Anchor(i + 1, state.claim, aid, new.digest(), c.SUITE, post.head))
            state = post
        return doc
    finally:
        for signer in keys.values():
            signer.free()

def check(d, pin, issuer, index, slot):
    ctx = H('REC-C-registry', Fixed(u64(d['chain'])), hx(d['registry']), hx(d['policy']))
    state = c.original(ctx, hx(d['asset']), hx(d['payload']), hx(d['validation']), hx(issuer), hx(d['signature']), policy(d['initial']), hx(d['nomination']), hx(pin))
    aid = hx(pin)
    if not 0 <= index < len(d['steps']) or len(slot) != index + 1:
        return False
    for (i, x) in enumerate(d['steps'][:index + 1]):
        new = policy(x['next'])
        msg = renewal_message(d['chain'], hx(d['registry']), state.claim, aid, i, new.digest(), 0, END, hx(d['policy']))
        if (x['claim'], x['ref'], x['out'], x['inc'], x['message']) != (state.claim.hex(), aid.hex(), state.policy.digest().hex(), new.digest().hex(), msg.hex()):
            return False
        req = c.Request(state.head, i + 1, state.claim, x['op'], new, 0, END, i, msg)
        state = c.advance(state, req, [(hx(v), hx(s)) for (v, s) in x['votes']], {hx(v): hx(s) for (v, s) in x['pop'].items()}, (0, END), slot[i])
        if state.head.hex() != x['cert']:
            return False
        aid = evidence_anchor_id(Anchor(i + 1, state.claim, aid, new.digest(), c.SUITE, state.head))
    return True
if __name__ == '__main__':
    d = json.load(sys.stdin)
    try:
        result = prepare(d) if sys.argv[1] == 'prepare' else check(**d)
    except (ValueError, TypeError, KeyError, IndexError):
        if sys.argv[1] == 'prepare':
            raise
        result = False
    print(json.dumps(result))
