from __future__ import annotations
import hashlib
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from baselines.base import EvidenceScheme
from rec.encoding import lp, u32, u64
from rec.models import ChainContext
AGG_DEPTH = 6

def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

@dataclass
class OTSAttestation:
    wave: int
    ops: List[Tuple[str, bytes]]
    block_height: int
    root: bytes

    def serialize(self) -> bytes:
        out = bytearray()
        out += u32(self.wave)
        out += u32(len(self.ops))
        for (op, sib) in self.ops:
            out += lp(op) + lp(sib)
        out += u64(self.block_height)
        out += lp(self.root)
        return bytes(out)

class OpenTimestampsStyleScheme(EvidenceScheme):
    name = 'OpenTimestamps-style'

    def __init__(self, context: ChainContext):
        self.ctx = context
        self._artifact: bytes = b''
        self.proofs: List[OTSAttestation] = []

    def _anchor(self, wave: int) -> OTSAttestation:
        digest = _sha256(self._artifact)
        cur = digest
        ops: List[Tuple[str, bytes]] = []
        for level in range(AGG_DEPTH):
            sib = _sha256(b'OTS-agg' + u32(wave) + u32(level) + cur)
            op = 'append' if level % 2 == 0 else 'prepend'
            cur = _sha256(cur + sib) if op == 'append' else _sha256(sib + cur)
            ops.append((op, sib))
        return OTSAttestation(wave, ops, block_height=700000 + wave, root=cur)

    def build(self, artifact: bytes) -> None:
        self._artifact = artifact
        self.proofs = [self._anchor(0)]

    def renew(self, wave_index: int) -> None:
        self.proofs.append(self._anchor(wave_index))

    def _recompute(self, digest: bytes, att: OTSAttestation) -> bytes:
        cur = digest
        for (op, sib) in att.ops:
            cur = _sha256(cur + sib) if op == 'append' else _sha256(sib + cur)
        return cur

    def verify(self, artifact: Optional[bytes]=None) -> bool:
        art = artifact if artifact is not None else self._artifact
        if not self.proofs:
            return False
        digest = _sha256(art)
        for att in self.proofs:
            if len(att.ops) != AGG_DEPTH:
                return False
            if self._recompute(digest, att) != att.root:
                return False
        return True

    def serialize(self) -> bytes:
        out = bytearray(b'OTS-RECORD')
        out += u32(len(self.proofs))
        for att in self.proofs:
            out += lp(att.serialize())
        return bytes(out)

    def size_breakdown(self) -> List[Tuple[str, int, str]]:
        total = self.evidence_size()
        rows: List[Tuple[str, int, str]] = []
        payload = 0
        for att in self.proofs:
            s = att.serialize()
            ops_bytes = sum((len(lp(op)) + len(lp(sib)) for (op, sib) in att.ops))
            payload += ops_bytes
            rows.append((f'ots-w{att.wave}-ops', ops_bytes, 'aggregation path (sibling hashes + op codes)'))
            rows.append((f'ots-w{att.wave}-attestation', 8 + len(lp(att.root)), 'block-height attestation + committed root'))
            payload += 8 + len(lp(att.root))
        rows.append(('record-framing', total - payload, 'record header, per-proof length prefixes, wave/op counts'))
        return rows

    def protocol_metadata(self) -> dict:
        return {'protocol_object': 'per-document OpenTimestamps proof (operation list + block attestation)', 'renewal_message': 're-anchor SHA-256(D) via an aggregation path to a new block attestation; no algorithm migration', 'linkage_rule': 'operation list commits the document digest to an attested aggregation root', 'on_ledger_state': 'one attested aggregation root per anchor', 'verification_path': 'recompute the operation list to the committed root; chain inclusion evaluated separately by the ledger model', 'trust_anchor': 'blockchain inclusion (no signatures, fixed SHA-256)', 'limitation': 'no cross-era signature or hash renewal; not post-quantum-migration-aware'}

    def free(self) -> None:
        pass
