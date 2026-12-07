from dataclasses import dataclass
from rec import crypto
from rec.encoding import H, Fixed, sha256, u32, u64
from rec.messages import origin_message, renewal_message
from rec.models import Anchor, evidence_anchor_id
from rec.verify import verify_chain

@dataclass(frozen=True)
class Deposit:
    claim: bytes
    institution_sig: bytes
    nomination: bytes

def profile(context):
    schedule = [H(w.algorithm, Fixed(u32(w.index)), Fixed(u64(w.alpha)), Fixed(u64(w.beta))) for w in context.waves]
    return H('REC-preserve-only-v1', Fixed(u64(context.chain_id)), context.registry, context.policy_id, *schedule)

def nomination_message(context, h, pk):
    return H('REC-appoint-archive-v1', 'ML-DSA-44', profile(context), h, pk)

def deposit(context, claim, institution, custody_pk):
    sig = crypto.sign(institution, H('REC-original-claim-v1', claim))
    h = H('REC-signed-object-v1', claim, sig)
    return Deposit(claim, sig, crypto.sign(institution, nomination_message(context, h, custody_pk)))

def open_archive(context, record, custody_pk, custodian):
    h = H('REC-signed-object-v1', record.claim, record.institution_sig)
    msg = origin_message(context.chain_id, context.registry, h, custody_pk, context.policy_id)
    return Anchor(0, h, b'', custody_pk, context.waves[0].algorithm, crypto.sign(custodian, msg))

def preserve(context, head, outgoing, incoming_pk):
    i = head.wave
    msg = renewal_message(context.chain_id, context.registry, head.h, evidence_anchor_id(head), i, incoming_pk, *context.window(i), context.policy_id)
    return Anchor(i + 1, head.h, evidence_anchor_id(head), incoming_pk, context.waves[i + 1].algorithm, crypto.sign(outgoing, msg))

def origin_commitment(record, origin):
    return H('REC-archive-deposit-v1', evidence_anchor_id(origin), sha256(record.nomination))

def verify_archive(context, record, anchors, issuer_pk, pinned_deposit, finalized_head, wave):
    if not record or not anchors or (not 0 <= wave < len(context.waves)) or (len(anchors) != wave + 1):
        return False
    a0 = anchors[0]
    h = H('REC-signed-object-v1', record.claim, record.institution_sig)
    return origin_commitment(record, a0) == pinned_deposit and evidence_anchor_id(anchors[-1]) == finalized_head and crypto.verify('ML-DSA-44', H('REC-original-claim-v1', record.claim), record.institution_sig, issuer_pk) and crypto.verify('ML-DSA-44', nomination_message(context, h, a0.pk), record.nomination, issuer_pk) and verify_chain(context, h, anchors)
