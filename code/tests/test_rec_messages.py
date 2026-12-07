import pytest
from rec.messages import origin_message, renewal_message
from rec.models import Anchor, evidence_anchor_id, key_commitment, registry_head_commitment
H32 = b'\x11' * 32
PK0 = b'\xaa' * 40
PK1 = b'\xbb' * 44
PREV = b'"' * 32
POLICY = b'REC-policy-v1'
REGISTRY = b'REC-test-registry'
CHAIN = 11155111
GOLD_M0 = 'f2c65b7aca364f18e18930f86d90f570cae526e3f08155b4b8b23ae29215a890'
GOLD_MR = '7199133157d5ac35efb095ff613a054c0c0e9427768ab1f155e1fa47665eb1e9'
GOLD_AID = 'f80f8336b207929d01e3e31f777cf1bb2959a256ee3b50a217184a5e73b50b7a'
GOLD_KC = '44996d8b979a4b71909d6eab342f3520965c8f029909c6d0437989d858508870'
GOLD_RHC = '98d65ba2a23697882d48a7b0f0a22ef3697456d0a46a99e49e06ef719ae958a6'

def _m0(**kw):
    args = dict(chain_id=CHAIN, registry=REGISTRY, h=H32, pk0=PK0, policy_id=POLICY)
    args.update(kw)
    return origin_message(**args)

def _mr(**kw):
    args = dict(chain_id=CHAIN, registry=REGISTRY, h=H32, prev_anchor_id=PREV, wave_index=0, pk_next=PK1, alpha_next=3000, beta_i=4000, policy_id=POLICY)
    args.update(kw)
    return renewal_message(**args)

def test_golden_m0():
    assert _m0().hex() == GOLD_M0

def test_golden_renewal():
    assert _mr().hex() == GOLD_MR

def test_golden_anchor_id_and_commitments():
    a0 = Anchor(0, H32, b'', PK0, 'ML-DSA-44', b'\xcc' * 16, b'')
    assert evidence_anchor_id(a0).hex() == GOLD_AID
    assert key_commitment(PK0).hex() == GOLD_KC
    assert registry_head_commitment(H32, 0, key_commitment(PK0)).hex() == GOLD_RHC

@pytest.mark.parametrize('field,val', [('chain_id', 1), ('registry', b'other-registry'), ('policy_id', b'REC-policy-v2'), ('pk0', PK1), ('h', b'\x12' * 32)])
def test_m0_context_separation(field, val):
    assert _m0(**{field: val}) != _m0()

@pytest.mark.parametrize('field,val', [('chain_id', 1), ('registry', b'other-registry'), ('policy_id', b'REC-policy-v2'), ('prev_anchor_id', b'#' * 32), ('wave_index', 1), ('pk_next', PK0), ('alpha_next', 3001), ('beta_i', 4001)])
def test_renewal_context_separation(field, val):
    assert _mr(**{field: val}) != _mr()

def test_length_prefixing_prevents_field_sliding():
    m1 = origin_message(CHAIN, b'ab', b'c' + H32[1:], PK0, POLICY)
    m2 = origin_message(CHAIN, b'a', b'bc' + H32[2:] + b'\x00', PK0, POLICY)
    assert m1 != m2

def test_domain_tags_differ():
    m0 = _m0()
    mr = _mr()
    assert m0 != mr

def test_anchor_id_stable_under_tag_assignment():
    a = Anchor(0, H32, b'', PK0, 'ML-DSA-44', bytes([204]) * 16, b'')
    before = evidence_anchor_id(a)
    ref_next = before
    a.tag = bytes([153]) * 32
    assert evidence_anchor_id(a) == before
    assert ref_next == evidence_anchor_id(a)
    assert a.serialize() != a.serialize_core()

def test_serialization_deterministic():
    a = Anchor(3, H32, PREV, PK1, 'Falcon-512', b'\xdd' * 20, b'\x01\x02')
    assert a.serialize() == a.serialize()
    assert evidence_anchor_id(a) == evidence_anchor_id(a)
