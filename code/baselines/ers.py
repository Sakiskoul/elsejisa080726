from __future__ import annotations
import hashlib
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
import oqs
from baselines.base import EvidenceScheme
from rec.encoding import lp, u32, u64
from rec.models import ChainContext

def _h(data: bytes, alg: str='sha256') -> bytes:
    return hashlib.new(alg, data).digest()

@dataclass
class ArchiveTimestamp:
    wave: int
    scheme: str
    digest_alg: str
    time: int
    message_imprint: bytes
    tsa_pk: bytes
    token_sig: bytes

    def tst_info(self) -> bytes:
        return _h(b'ERS-TST' + lp(self.digest_alg) + lp(self.message_imprint) + u64(self.time), 'sha256')

    def serialize(self) -> bytes:
        return u32(self.wave) + lp(self.scheme) + lp(self.digest_alg) + u64(self.time) + lp(self.message_imprint) + lp(self.tsa_pk) + lp(self.token_sig)

class ERSStyleScheme(EvidenceScheme):
    name = 'ERS-style'

    def __init__(self, context: ChainContext):
        self.ctx = context
        self.digest_alg = 'sha256'
        self.doc_digest: bytes = b''
        self.chains: List[List[ArchiveTimestamp]] = []
        self.seq_meta: List[Tuple[str, bytes]] = []
        self._tsa: Dict[int, Tuple[bytes, 'oqs.Signature']] = {}

    def _tsa_key(self, wave: int) -> Tuple[bytes, 'oqs.Signature']:
        if wave not in self._tsa:
            signer = oqs.Signature(self.ctx.waves[wave].algorithm)
            pk = signer.generate_keypair()
            self._tsa[wave] = (pk, signer)
        return self._tsa[wave]

    def _issue(self, wave: int, imprint: bytes, time: int) -> ArchiveTimestamp:
        (pk, signer) = self._tsa_key(wave)
        ats = ArchiveTimestamp(wave, self.ctx.waves[wave].algorithm, self.digest_alg, time, imprint, pk, b'')
        ats.token_sig = signer.sign(ats.tst_info())
        return ats

    def build(self, artifact: bytes) -> None:
        self.doc_digest = _h(artifact, self.digest_alg)
        first = self._issue(0, self.doc_digest, time=self.ctx.waves[0].alpha)
        self.chains = [[first]]
        self.seq_meta = [(self.digest_alg, self.doc_digest)]

    def renew(self, wave_index: int) -> None:
        prev = self.chains[-1][-1]
        imprint = _h(prev.serialize(), self.digest_alg)
        self.chains[-1].append(self._issue(wave_index, imprint, time=self.ctx.waves[wave_index].alpha))

    def renew_hash_tree(self, wave_index: int, artifact: bytes, new_digest_alg: str) -> None:
        self.digest_alg = new_digest_alg
        prior = b''.join((a.serialize() for c in self.chains for a in c))
        self.doc_digest = _h(artifact, new_digest_alg)
        imprint = _h(lp(self.doc_digest) + lp(prior), new_digest_alg)
        self.chains.append([self._issue(wave_index, imprint, time=self.ctx.waves[wave_index].alpha)])
        self.seq_meta.append((new_digest_alg, self.doc_digest))

    def verify(self, artifact: Optional[bytes]=None) -> bool:
        if not self.chains:
            return False
        for (ci, chain) in enumerate(self.chains):
            for (ti, ats) in enumerate(chain):
                with oqs.Signature(ats.scheme) as v:
                    if not v.verify(ats.tst_info(), ats.token_sig, ats.tsa_pk):
                        return False
                if ti > 0:
                    expected = _h(chain[ti - 1].serialize(), ats.digest_alg)
                    if ats.message_imprint != expected:
                        return False
            if ci > 0:
                (alg, doc) = self.seq_meta[ci]
                prior = b''.join((a.serialize() for c in self.chains[:ci] for a in c))
                if chain[0].message_imprint != _h(lp(doc) + lp(prior), alg):
                    return False
                if artifact is not None and doc != _h(artifact, alg):
                    return False
        if artifact is not None:
            if self.chains[0][0].message_imprint != _h(artifact, 'sha256'):
                return False
        return True

    def serialize(self) -> bytes:
        out = bytearray(b'ERS-RECORD')
        out += u32(len(self.chains))
        for chain in self.chains:
            out += u32(len(chain))
            for ats in chain:
                out += lp(ats.serialize())
        return bytes(out)

    def size_breakdown(self) -> List[Tuple[str, int, str]]:
        rows = [('record-header', 10 + 4, 'ArchiveTimestampSequence framing')]
        for (ci, chain) in enumerate(self.chains):
            rows.append((f'chain{ci}-header', 4, 'ArchiveTimestampChain framing'))
            for ats in chain:
                s = ats.serialize()
                rows.append((f'ats-w{ats.wave}-token-sig', len(ats.token_sig), 'TSA token signature (renewal trust)'))
                rows.append((f'ats-w{ats.wave}-tsa-pk', len(ats.tsa_pk), 'TSA public key / certificate stand-in'))
                rows.append((f'ats-w{ats.wave}-metadata', len(lp(s)) - len(ats.token_sig) - len(ats.tsa_pk), 'imprint, scheme id, digest id, time, length prefixes'))
        return rows

    def protocol_metadata(self) -> dict:
        return {'protocol_object': 'ArchiveTimestampSequence of ArchiveTimestampChains', 'renewal_message': "TSTInfo = H('ERS-TST'||digestAlg||imprint||time); imprint = H(previous ATS) for timestamp renewal", 'linkage_rule': 'each ATS covers the hash of the previous ATS', 'on_ledger_state': 'none (trusted-authority model)', 'verification_path': 'verify every TSA token newest-to-oldest and the imprint chain back to the document digest', 'trust_anchor': 'timestamping authority keys per wave', 'wire_format': 'canonical binary model, NOT ASN.1 RFC 4998'}

    def free(self) -> None:
        for (_, signer) in self._tsa.values():
            signer.free()
        self._tsa.clear()
