from dataclasses import dataclass
from rec import crypto
from rec.encoding import Fixed, H, sha256, u32, u64
SUITE = 'ML-DSA-44'

@dataclass(frozen=True)
class Policy:
    version: int
    voters: tuple[bytes, ...]
    required: int
    successors: tuple[bytes, ...]

    def digest(self):
        if not 1 <= self.required <= len(self.voters) or tuple(sorted(set(self.voters))) != self.voters or any((len(k) != 1312 for k in self.voters)) or (tuple(sorted(set(self.successors))) != self.successors) or any((len(d) != 32 for d in self.successors)):
            raise ValueError('invalid policy')
        return H('REC-C-policy-1', SUITE, Fixed(u32(self.version)), Fixed(u32(self.required)), Fixed(u32(len(self.voters))), *self.voters, *self.successors)

@dataclass(frozen=True)
class State:
    context: bytes
    artifact: bytes
    claim: bytes
    head: bytes
    wave: int
    policy: Policy

def original(context, artifact, payload, validation_context, issuer, signature, policy, nomination, pin):
    claim = H('REC-C-claim-1', context, artifact, payload, validation_context, issuer)
    if not valid(issuer, claim, signature):
        raise ValueError('original signature')
    cid = H('REC-C-signed-claim-1', claim, signature)
    grant = H('REC-C-deposit-1', context, artifact, cid, policy.digest())
    head = H('REC-C-origin-1', grant, nomination)
    if head != pin or not valid(issuer, grant, nomination):
        raise ValueError('missing or untrusted delegation')
    return State(context, artifact, cid, head, 0, policy)

def valid(pk, msg, sig):
    return len(pk) == 1312 and len(sig) == 2420 and crypto.verify(SUITE, msg, sig, pk)

@dataclass(frozen=True)
class Request:
    previous: bytes
    wave: int
    claim: bytes
    operation: str
    next_policy: Policy
    start: int
    end: int
    nonce: int
    registry_message: bytes = b''

    def message(self, state):
        return H('REC-C-transition-1', state.context, state.artifact, self.claim, self.previous, Fixed(u32(self.wave)), self.operation, state.policy.digest(), self.next_policy.digest(), Fixed(u64(self.start)), Fixed(u64(self.end)), Fixed(u64(self.nonce)), SUITE, self.registry_message)

def advance(state, request, signatures, incoming, window, finalized_slot):
    (p, q) = (state.policy, request.next_policy)
    if request.previous != state.head or request.wave != state.wave + 1 or request.claim != state.claim or (window != (request.start, request.end)) or (not request.start <= finalized_slot < request.end):
        raise ValueError('history or window')
    digest = request.message(state)
    if request.operation == 'PRESERVE':
        if p != q or incoming:
            raise ValueError('preservation cannot alter authority')
    elif request.operation == 'AUTHORIZE':
        if q.version != p.version + 1 or q.digest() not in p.successors:
            raise ValueError('unauthorized succession')
        pop = H('REC-C-possession-1', digest)
        if set(incoming) != set(q.voters) or not all((valid(k, pop, incoming[k]) for k in q.voters)):
            raise ValueError('incoming key possession')
    else:
        raise ValueError('unknown operation')
    keys = [k for (k, _) in signatures]
    if len(set(keys)) != len(keys) or len(keys) < p.required or (not all((k in p.voters and valid(k, digest, sig) for (k, sig) in signatures))):
        raise ValueError('quorum')
    head = H('REC-C-successor-1', digest, *(H(k, sha256(s)) for (k, s) in sorted(signatures)), *(H(k, sha256(s)) for (k, s) in sorted(incoming.items())))
    return State(state.context, state.artifact, state.claim, head, request.wave, q)
