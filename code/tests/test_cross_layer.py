import os
import pytest
from experiments._io import RESULTS, read_json
from rec.models import Anchor, evidence_anchor_id, registry_head_commitment

@pytest.mark.skipif(not os.path.exists(os.path.join(RESULTS, 'gas_authoritative.json')), reason='run evm-node/measure_gas_v3.js first')
def test_registry_head_commitment_matches_evm():
    vec = read_json('gas_authoritative.json')['cross_language_vector']
    h = bytes.fromhex(vec['h'][2:])
    kc = bytes.fromhex(vec['keyCommit'][2:])
    got = registry_head_commitment(h, vec['wave'], kc)
    assert '0x' + got.hex() == vec['expected_head']

@pytest.mark.skipif(not os.path.exists(os.path.join(RESULTS, 'gas_authoritative.json')), reason='run evm-node/measure_gas_v3.js first')
def test_evidence_anchor_id_matches_evm_vector():
    vec = read_json('gas_authoritative.json')['cross_language_vector']
    h = bytes.fromhex(vec['h'][2:])
    origin = Anchor(0, h, b'', bytes.fromhex(vec['origin_pk'][2:]), 'ML-DSA-44', bytes.fromhex(vec['origin_sig'][2:]), b'')
    assert '0x' + evidence_anchor_id(origin).hex() == vec['origin_evidence_anchor_id']
    renewal = Anchor(1, h, evidence_anchor_id(origin), bytes.fromhex(vec['renewal_pk'][2:]), 'Falcon-512', bytes.fromhex(vec['renewal_sig'][2:]), b'')
    assert '0x' + evidence_anchor_id(renewal).hex() == vec['renewal_evidence_anchor_id']
