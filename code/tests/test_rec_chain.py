import copy
import pytest
from rec.config import chain_context
from rec.models import ChainContext, WaveSpec
from rec.verify import build_chain, verify_chain

@pytest.fixture(scope='module')
def chain():
    ctx = chain_context('headline')
    (h, anchors, signers) = build_chain(ctx, b'pytest artifact 2026-07-04')
    for s in signers:
        s.free()
    return (ctx, h, anchors)

def test_valid_chain_verifies(chain):
    (ctx, h, anchors) = chain
    assert verify_chain(ctx, h, anchors) is True

def _mutated(anchors, idx, **changes):
    out = copy.deepcopy(anchors)
    for (k, v) in changes.items():
        setattr(out[idx], k, v)
    return out

def test_tampered_stored_pk_fails(chain):
    (ctx, h, anchors) = chain
    bad_pk = bytes([anchors[0].pk[0] ^ 1]) + anchors[0].pk[1:]
    assert not verify_chain(ctx, h, _mutated(anchors, 0, pk=bad_pk))

def test_tampered_incoming_pk_fails(chain):
    (ctx, h, anchors) = chain
    bad_pk = bytes([anchors[1].pk[0] ^ 1]) + anchors[1].pk[1:]
    assert not verify_chain(ctx, h, _mutated(anchors, 1, pk=bad_pk))

def test_tampered_ref_fails(chain):
    (ctx, h, anchors) = chain
    bad_ref = bytes([anchors[1].ref[0] ^ 1]) + anchors[1].ref[1:]
    assert not verify_chain(ctx, h, _mutated(anchors, 1, ref=bad_ref))

def test_tampered_link_signature_fails(chain):
    (ctx, h, anchors) = chain
    bad_sig = bytes([anchors[1].sig[0] ^ 1]) + anchors[1].sig[1:]
    assert not verify_chain(ctx, h, _mutated(anchors, 1, sig=bad_sig))

def test_wrong_wave_index_fails(chain):
    (ctx, h, anchors) = chain
    assert not verify_chain(ctx, h, _mutated(anchors, 1, wave=2))

def test_wrong_scheme_fails(chain):
    (ctx, h, anchors) = chain
    assert not verify_chain(ctx, h, _mutated(anchors, 1, algorithm='ML-DSA-65'))

def test_altered_artifact_digest_fails(chain):
    (ctx, h, anchors) = chain
    other = bytes([h[0] ^ 1]) + h[1:]
    assert not verify_chain(ctx, other, anchors)

def test_swapped_anchors_fail(chain):
    (ctx, h, anchors) = chain
    swapped = [anchors[0], anchors[2], anchors[1]]
    assert not verify_chain(ctx, h, swapped)

def test_duplicate_anchor_fails(chain):
    (ctx, h, anchors) = chain
    dup = [anchors[0], anchors[1], anchors[1]]
    assert not verify_chain(ctx, h, dup)

def test_truncated_chain_is_a_valid_shorter_chain(chain):
    (ctx, h, anchors) = chain
    assert verify_chain(ctx, h, anchors[:2]) is True
    assert verify_chain(ctx, h, anchors[:1]) is True

def _ctx_with(ctx, **changes):
    return ChainContext(chain_id=changes.get('chain_id', ctx.chain_id), registry=changes.get('registry', ctx.registry), policy_id=changes.get('policy_id', ctx.policy_id), waves=changes.get('waves', ctx.waves))

def test_wrong_chain_id_fails(chain):
    (ctx, h, anchors) = chain
    assert not verify_chain(_ctx_with(ctx, chain_id=ctx.chain_id + 1), h, anchors)

def test_wrong_registry_fails(chain):
    (ctx, h, anchors) = chain
    assert not verify_chain(_ctx_with(ctx, registry=b'evil-registry'), h, anchors)

def test_wrong_policy_fails(chain):
    (ctx, h, anchors) = chain
    assert not verify_chain(_ctx_with(ctx, policy_id=b'REC-policy-v2'), h, anchors)

def test_wrong_window_fails(chain):
    (ctx, h, anchors) = chain
    waves = list(ctx.waves)
    w1 = waves[1]
    waves[1] = WaveSpec(w1.index, w1.algorithm, w1.family, w1.alpha + 1, w1.beta, w1.measured_headline, w1.experimental)
    assert not verify_chain(_ctx_with(ctx, waves=tuple(waves)), h, anchors)
