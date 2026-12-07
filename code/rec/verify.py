from __future__ import annotations
from typing import List, Optional, Tuple
from rec import crypto
from rec.messages import origin_message, renewal_message
from rec.models import Anchor, ChainContext, evidence_anchor_id

class VerificationError(Exception):
    pass

def build_chain(context: ChainContext, artifact: bytes, upto_wave: Optional[int]=None):
    import hashlib
    waves = context.waves if upto_wave is None else context.waves[:upto_wave + 1]
    h = hashlib.sha256(artifact).digest()
    (pks, signers) = ([], [])
    for w in waves:
        (pk, signer) = crypto.keygen(w.algorithm)
        pks.append(pk)
        signers.append(signer)
    anchors: List[Anchor] = []
    m0 = origin_message(context.chain_id, context.registry, h, pks[0], context.policy_id)
    sigma0 = crypto.sign(signers[0], m0)
    anchors.append(Anchor(0, h, b'', pks[0], waves[0].algorithm, sigma0))
    for i in range(len(waves) - 1):
        prev_id = evidence_anchor_id(anchors[i])
        (alpha_next, beta_i) = context.window(i)
        m = renewal_message(context.chain_id, context.registry, h, prev_id, i, pks[i + 1], alpha_next, beta_i, context.policy_id)
        link = crypto.sign(signers[i], m)
        anchors.append(Anchor(i + 1, h, prev_id, pks[i + 1], waves[i + 1].algorithm, link))
    return (h, anchors, signers)

def verify_chain(context: ChainContext, h: bytes, anchors: List[Anchor], strict: bool=False) -> bool:

    def fail(reason: str) -> bool:
        if strict:
            raise VerificationError(reason)
        return False
    if not anchors:
        return fail('empty-chain')
    a0 = anchors[0]
    if a0.wave != 0:
        return fail('origin-wave-index')
    if a0.h != h:
        return fail('origin-digest')
    if a0.ref != b'':
        return fail('origin-ref-not-bottom')
    if a0.algorithm != context.waves[0].algorithm:
        return fail('origin-algorithm')
    m0 = origin_message(context.chain_id, context.registry, h, a0.pk, context.policy_id)
    if not crypto.verify(a0.algorithm, m0, a0.sig, a0.pk):
        return fail('origin-self-certificate')
    for i in range(len(anchors) - 1):
        (prev, nxt) = (anchors[i], anchors[i + 1])
        if nxt.wave != prev.wave + 1:
            return fail(f'wave-index-{i + 1}')
        if nxt.h != h:
            return fail(f'digest-{i + 1}')
        if nxt.ref != evidence_anchor_id(prev):
            return fail(f'ref-{i + 1}')
        if nxt.algorithm != context.waves[i + 1].algorithm:
            return fail(f'algorithm-{i + 1}')
        (alpha_next, beta_i) = context.window(i)
        m = renewal_message(context.chain_id, context.registry, h, evidence_anchor_id(prev), i, nxt.pk, alpha_next, beta_i, context.policy_id)
        if not crypto.verify(prev.algorithm, m, nxt.sig, prev.pk):
            return fail(f'link-{i}-{i + 1}')
    return True
