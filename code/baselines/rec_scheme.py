from __future__ import annotations
import hashlib
from typing import List, Optional, Tuple
from baselines.base import EvidenceScheme
from rec import crypto
from rec.encoding import lp, u32
from rec.messages import origin_message, renewal_message
from rec.models import Anchor, ChainContext, evidence_anchor_id
from rec.verify import verify_chain

class RECScheme(EvidenceScheme):
    name = 'REC (rule R)'

    def __init__(self, context: ChainContext):
        self.ctx = context
        self.h: bytes = b''
        self.anchors: List[Anchor] = []
        self._signers: List = []
        self._pks: List[bytes] = []

    def build(self, artifact: bytes) -> None:
        self.h = hashlib.sha256(artifact).digest()
        (pk0, s0) = crypto.keygen(self.ctx.waves[0].algorithm)
        (self._pks, self._signers) = ([pk0], [s0])
        m0 = origin_message(self.ctx.chain_id, self.ctx.registry, self.h, pk0, self.ctx.policy_id)
        self.anchors = [Anchor(0, self.h, b'', pk0, self.ctx.waves[0].algorithm, crypto.sign(s0, m0))]

    def renew(self, wave_index: int) -> None:
        i = wave_index - 1
        (pk_next, s_next) = crypto.keygen(self.ctx.waves[wave_index].algorithm)
        prev_id = evidence_anchor_id(self.anchors[i])
        (alpha_next, beta_i) = self.ctx.window(i)
        m = renewal_message(self.ctx.chain_id, self.ctx.registry, self.h, prev_id, i, pk_next, alpha_next, beta_i, self.ctx.policy_id)
        link = crypto.sign(self._signers[i], m)
        self.anchors.append(Anchor(wave_index, self.h, prev_id, pk_next, self.ctx.waves[wave_index].algorithm, link))
        self._pks.append(pk_next)
        self._signers.append(s_next)

    def verify(self, artifact: Optional[bytes]=None) -> bool:
        h = hashlib.sha256(artifact).digest() if artifact is not None else self.h
        return verify_chain(self.ctx, h, self.anchors)

    def serialize(self) -> bytes:
        out = bytearray(b'REC-RECORD')
        out += u32(len(self.anchors))
        for a in self.anchors:
            out += lp(a.serialize())
        return bytes(out)

    def size_breakdown(self) -> List[Tuple[str, int, str]]:
        rows = [('record-header', 10 + 4, 'record framing')]
        for a in self.anchors:
            s = a.serialize()
            kind = 'origin self-certificate' if a.wave == 0 else 'renewal link L'
            rows.append((f'anchor-w{a.wave}-signature', len(a.sig), f'{kind} ({a.algorithm})'))
            rows.append((f'anchor-w{a.wave}-pk', len(a.pk), 'wave public key (rotating key material)'))
            rows.append((f'anchor-w{a.wave}-metadata', len(lp(s)) - len(a.sig) - len(a.pk), 'wave index, digest, ref, algorithm id, settlement tag field, lengths'))
        return rows

    def protocol_metadata(self) -> dict:
        return {'protocol_object': 'chain of canonical anchors A_0..A_T', 'renewal_message': 'exact M_{i->i+1} of the manuscript (rec.messages)', 'linkage_rule': 'ref = evidence_anchor_id(A_i); link signed by the OUTGOING key sk_i', 'on_ledger_state': 'registry record + pending/finalize state machine', 'verification_path': 'rec.verify.verify_chain (self-contained)', 'trust_anchor': 'finalized checkpoints + wave-key continuity', 'storage_accounting': 'evidence bytes are the cryptographic anchor payload; finalized-checkpoint tags are settlement metadata and are not counted as full finality proofs'}

    def free(self) -> None:
        for s in self._signers:
            s.free()
        self._signers.clear()
