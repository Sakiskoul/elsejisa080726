import pytest
from baselines.bltts import BLTTSStyleScheme
from baselines.ers import ERSStyleScheme
from baselines.opentimestamps import OpenTimestampsStyleScheme
from baselines.rec_scheme import RECScheme
from baselines.xmlers import XMLERSStyleScheme
from rec.config import evaluation_context
ARTIFACT = b'baseline test artifact'

@pytest.fixture(scope='module')
def schemes():
    ctx = evaluation_context(3)
    out = []
    for cls in (ERSStyleScheme, XMLERSStyleScheme, BLTTSStyleScheme, OpenTimestampsStyleScheme, RECScheme):
        s = cls(ctx)
        s.build(ARTIFACT)
        for w in range(1, 3):
            s.renew(w)
        out.append(s)
    yield out
    for s in out:
        s.free()

def test_all_verify(schemes):
    for s in schemes:
        assert s.verify(), s.name

def test_distinct_protocol_objects(schemes):
    (ers, xmlers, bltts, ots, rec) = schemes
    assert ers.serialize()[:10] == b'ERS-RECORD'
    assert xmlers.serialize().startswith(b'<?xml')
    assert bltts.serialize()[:12] == b'BLTTS-RECORD'
    assert ots.serialize()[:10] == b'OTS-RECORD'
    assert rec.serialize()[:10] == b'REC-RECORD'
    assert ers.evidence_size() > 10 * bltts.evidence_size()
    assert xmlers.evidence_size() > ers.evidence_size()
    assert ers.protocol_metadata()['trust_anchor'] != bltts.protocol_metadata()['trust_anchor']
    assert ers.protocol_metadata()['renewal_message'] != bltts.protocol_metadata()['renewal_message']

def test_size_accounting(schemes):
    for s in schemes:
        assert sum((b for (_, b, _) in s.size_breakdown())) == s.evidence_size()

def test_ers_tamper_rejected(schemes):
    ers = schemes[0]
    sig = ers.chains[0][1].token_sig
    ers.chains[0][1].token_sig = bytes([sig[0] ^ 1]) + sig[1:]
    try:
        assert not ers.verify()
    finally:
        ers.chains[0][1].token_sig = sig

def test_ers_imprint_chain_checked(schemes):
    ers = schemes[0]
    imp = ers.chains[0][1].message_imprint
    ers.chains[0][1].message_imprint = bytes(32)
    try:
        assert not ers.verify()
    finally:
        ers.chains[0][1].message_imprint = imp

def test_bltts_tamper_rejected(schemes):
    bltts = schemes[2]
    h = bltts.records[-1].h
    bltts.records[-1].h = bytes([h[0] ^ 1]) + h[1:]
    try:
        assert not bltts.verify()
    finally:
        bltts.records[-1].h = h

def test_bltts_nested_tamper_rejected(schemes):
    bltts = schemes[2]
    ep = bltts.records[-1].embedded_prev
    bltts.records[-1].embedded_prev = bytes([ep[0] ^ 1]) + ep[1:]
    try:
        assert not bltts.verify()
    finally:
        bltts.records[-1].embedded_prev = ep

def test_bltts_solution3_connection(schemes):
    bltts = schemes[2]
    for i in range(1, len(bltts.records)):
        (r, prev) = (bltts.records[i], bltts.records[i - 1])
        assert r.embedded_prev == prev.serialize()
        assert r.payload() == r.h + prev.serialize()

def test_bltts_wrong_artifact_rejected(schemes):
    assert not schemes[2].verify(artifact=b'different artifact')

def test_xmlers_wire_format_and_tamper_rejected(schemes):
    xmlers = schemes[1]
    assert b'<EvidenceRecord' in xmlers.serialize()
    assert b'<ArchiveTimeStampSequence>' in xmlers.serialize()
    sig = xmlers.chains[0][1].token_sig
    xmlers.chains[0][1].token_sig = bytes([sig[0] ^ 1]) + sig[1:]
    try:
        assert not xmlers.verify()
    finally:
        xmlers.chains[0][1].token_sig = sig

def test_opentimestamps_path_and_tamper_rejected(schemes):
    ots = schemes[3]
    assert ots.verify()
    assert not ots.verify(artifact=b'different artifact')
    root = ots.proofs[-1].root
    ots.proofs[-1].root = bytes([root[0] ^ 1]) + root[1:]
    try:
        assert not ots.verify()
    finally:
        ots.proofs[-1].root = root

def test_opentimestamps_carries_no_signature_material(schemes):
    ots = schemes[3]
    meta = ots.protocol_metadata()
    assert 'no signatures' in meta['trust_anchor']
    assert 'no algorithm migration' in meta['renewal_message']

def test_ers_hash_tree_renewal():
    ctx = evaluation_context(3)
    s = ERSStyleScheme(ctx)
    try:
        s.build(ARTIFACT)
        s.renew_hash_tree(1, ARTIFACT, 'sha3_256')
        assert len(s.chains) == 2 and s.digest_alg == 'sha3_256'
        assert s.verify()
    finally:
        s.free()
