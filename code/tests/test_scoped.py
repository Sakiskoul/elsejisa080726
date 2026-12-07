import json
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import pytest
from rec import crypto, scoped as c
from rec.encoding import H

@pytest.fixture(scope='module', params=[(1, 1), (2, 3)])
def world(request):
    (threshold, size) = request.param
    signers = dict((crypto.keygen(c.SUITE) for _ in range(size + 1)))
    keys = list(signers)
    successor = c.Policy(2, (keys[-1],), 1, ())
    policy = c.Policy(1, tuple(sorted(keys[:-1])), threshold, (successor.digest(),))
    (ctx, asset, data, validation) = (H('chain', 'registry'), b'bank:A:001', b'opening balance', b'pinned test issuer')
    worker = Path(__file__).resolve().parents[1] / 'experiments/actor_worker.py'
    issued = subprocess.run([sys.executable, str(worker), 'issue'], check=True, capture_output=True, text=True, input=json.dumps([v.hex() for v in (ctx, asset, data, validation, policy.digest())]))
    (pk, sig, grant, pin) = [bytes.fromhex(x) for x in json.loads(issued.stdout.splitlines()[-1])]
    args = (ctx, asset, data, validation, pk, sig, policy, grant, pin)
    state = c.original(*args)
    yield (args, state, signers, successor)
    for signer in signers.values():
        signer.free()

@pytest.mark.parametrize('case', ['three-waves', 'duplicate-vote', 'insufficient', 'stale-head', 'altered-claim', 'new-rights', 'unknown-operation', 'wrong-domain', 'late-finality', 'wrong-window', 'expired-policy', 'unlisted-successor', 'missing-possession', 'missing-grant', 'missing-data', 'foreign-issuer', 'untrusted-origin', 'duplicate-policy-key'])
def test_transition(world, case):
    (args, state, keys, successor) = world
    if case in {'missing-grant', 'missing-data', 'foreign-issuer', 'untrusted-origin'}:
        ix = {'missing-grant': 7, 'missing-data': 2, 'foreign-issuer': 4, 'untrusted-origin': 8}[case]
        with pytest.raises(ValueError):
            c.original(*[b'' if i == ix else x for (i, x) in enumerate(args)])
        return
    if case == 'duplicate-policy-key':
        with pytest.raises(ValueError):
            replace(state.policy, voters=(state.policy.voters[0],) * 2).digest()
        return
    origin_claim = state.claim
    for (i, op) in enumerate(('PRESERVE', 'AUTHORIZE', 'PRESERVE')):
        p = state.policy
        win = (10 * i, 10 * i + 8)
        q = successor if op == 'AUTHORIZE' else p
        if case in {'missing-possession', 'unlisted-successor'} and i == 0:
            pass
        elif case == 'unlisted-successor':
            q = replace(q, successors=(b'x' * 32,))
        r = c.Request(state.head, state.wave + 1, state.claim, op, q, *win, i)
        if case == 'new-rights':
            r = replace(r, next_policy=successor)
        if case == 'altered-claim':
            r = replace(r, claim=H('another document'))
        if case == 'unknown-operation':
            r = replace(r, operation='ISSUE')
        if case == 'stale-head':
            r = replace(r, previous=b'stale')
        if case == 'expired-policy':
            r = replace(r, next_policy=replace(p, version=0))
        signed = r.message(replace(state, context=b'other registry') if case == 'wrong-domain' else state)
        votes = [(k, crypto.sign(keys[k], signed)) for k in p.voters[:p.required]]
        if case == 'duplicate-vote':
            votes = votes[:1] * 2
        if case == 'insufficient':
            votes.pop()
        pop = {k: crypto.sign(keys[k], H('REC-C-possession-1', signed)) for k in q.voters} if op == 'AUTHORIZE' else {}
        if case == 'missing-possession':
            pop = {}
        passed = case == 'three-waves' or (i == 0 and case in {'missing-possession', 'unlisted-successor'})
        inputs = (state, r, votes, pop, (0, 100) if case == 'wrong-window' else win, win[1] if case == 'late-finality' else win[0])
        if not passed:
            with pytest.raises(ValueError):
                c.advance(*inputs)
            return
        state = c.advance(*inputs)
        assert state.claim == origin_claim and state.wave == i + 1
