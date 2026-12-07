from dataclasses import replace
import pytest
from rec import archival as a, crypto
from rec.models import ChainContext, WaveSpec, evidence_anchor_id

@pytest.fixture(scope='module')
def sample():
    ctx = ChainContext(11155111, b'r' * 20, b'audit-archive-1', tuple((WaveSpec(i, 'ML-DSA-44', 'lattice', i * 8, i * 8 + 16) for i in range(2))))
    (issuer_pk, issuer) = crypto.keygen('ML-DSA-44')
    (pk0, custodian) = crypto.keygen('ML-DSA-44')
    (pk1, next_key) = crypto.keygen('ML-DSA-44')
    record = a.deposit(ctx, b'illustrative clearing record', issuer, pk0)
    issuer.free()
    origin = a.open_archive(ctx, record, pk0, custodian)
    link = a.preserve(ctx, origin, custodian, pk1)
    outsider_link = a.preserve(ctx, origin, next_key, pk1)
    custodian.free()
    next_key.free()
    return (ctx, record, [origin, link], issuer_pk, a.origin_commitment(record, origin), outsider_link)

@pytest.mark.parametrize('case', ['owner-absent', 'wrong-issuer', 'missing-record', 'edited-claim', 'no-nomination', 'wrong-custodian', 'truncated', 'changed-policy'])
def test_preservation(sample, case):
    (ctx, record, chain, pk, pin, outsider) = sample
    head = evidence_anchor_id(chain[-1])
    if case == 'wrong-issuer':
        pk = chain[0].pk
    elif case == 'missing-record':
        record = None
    elif case == 'edited-claim':
        record = replace(record, claim=b'changed')
    elif case == 'no-nomination':
        record = replace(record, nomination=b'')
    elif case == 'wrong-custodian':
        chain = [chain[0], outsider]
        head = evidence_anchor_id(outsider)
    elif case == 'truncated':
        chain = chain[:1]
    elif case == 'changed-policy':
        ctx = replace(ctx, policy_id=b'different')
    assert a.verify_archive(ctx, record, chain, pk, pin, head, 1) == (case == 'owner-absent')
