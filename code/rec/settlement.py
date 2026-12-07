from dataclasses import dataclass
from enum import Enum

class Verdict(str, Enum):
    VALID = 'valid'
    INVALID = 'invalid'
    PENDING = 'pending'
    UNSUPPORTED = 'unsupported'
    INDETERMINATE = 'indeterminate'

@dataclass(frozen=True)
class Promotion:
    candidate: bytes
    predecessor: bytes
    successor: bytes
    pre_head: bytes
    post_head: bytes
    pending_checkpoint: bytes
    first_settlement_slot: int

@dataclass(frozen=True)
class Witness:
    pending: frozenset[tuple[bytes, bytes]]
    promotions: tuple[Promotion, ...]

def historical_verdict(witness, candidate, predecessor, successor, window, authorization_ok, supported=True):
    if not supported:
        return Verdict.UNSUPPORTED
    if witness is None or authorization_ok is None:
        return Verdict.INDETERMINATE
    if not authorization_ok:
        return Verdict.INVALID
    found = [p for p in witness.promotions if p.candidate == candidate]
    if not found:
        return Verdict.PENDING
    if len(found) != 1:
        return Verdict.INVALID
    p = found[0]
    if (candidate, p.pending_checkpoint) not in witness.pending or p.predecessor != predecessor or p.pre_head != predecessor or (p.successor != successor) or (p.post_head != successor):
        return Verdict.INVALID
    return Verdict.VALID if window[0] <= p.first_settlement_slot < window[1] else Verdict.INVALID
