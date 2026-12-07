from __future__ import annotations
import base64
from typing import List, Tuple
from baselines.ers import ArchiveTimestamp, ERSStyleScheme

def _b64(b: bytes) -> bytes:
    return base64.b64encode(b)

class XMLERSStyleScheme(ERSStyleScheme):
    name = 'XMLERS-style'

    def _ats_xml(self, ats: ArchiveTimestamp, order: int) -> bytes:
        return f'''<ArchiveTimeStamp Order="{order}"><DigestMethod Algorithm="{ats.digest_alg}"/><Wave>{ats.wave}</Wave><SignatureScheme>{ats.scheme}</SignatureScheme><GenTime>{ats.time}</GenTime><MessageImprint>{_b64(ats.message_imprint).decode('ascii')}</MessageImprint><TSACertificate>{_b64(ats.tsa_pk).decode('ascii')}</TSACertificate><TimeStampToken>{_b64(ats.token_sig).decode('ascii')}</TimeStampToken></ArchiveTimeStamp>'''.encode('utf-8')

    def serialize(self) -> bytes:
        parts = [b'<?xml version="1.0" encoding="UTF-8"?>', b'<EvidenceRecord Version="1" xmlns="urn:ietf:params:xml:ns:ers">', b'<ArchiveTimeStampSequence>']
        for (ci, chain) in enumerate(self.chains, 1):
            parts.append(f'<ArchiveTimeStampChain Order="{ci}">'.encode('ascii'))
            for (ti, ats) in enumerate(chain, 1):
                parts.append(self._ats_xml(ats, ti))
            parts.append(b'</ArchiveTimeStampChain>')
        parts.append(b'</ArchiveTimeStampSequence></EvidenceRecord>')
        return b''.join(parts)

    def size_breakdown(self) -> List[Tuple[str, int, str]]:
        total = self.evidence_size()
        rows: List[Tuple[str, int, str]] = []
        payload = 0
        for chain in self.chains:
            for ats in chain:
                sig = len(_b64(ats.token_sig))
                pk = len(_b64(ats.tsa_pk))
                payload += sig + pk
                rows.append((f'ats-w{ats.wave}-token-sig-b64', sig, 'base64 TSA token signature (XML text node)'))
                rows.append((f'ats-w{ats.wave}-tsa-cert-b64', pk, 'base64 TSA certificate stand-in (XML text node)'))
        rows.append(('xml-framing', total - payload, 'XML element markup, base64 imprints, and metadata'))
        return rows

    def protocol_metadata(self) -> dict:
        meta = super().protocol_metadata()
        meta.update({'protocol_object': 'XML EvidenceRecord / ArchiveTimeStampSequence (RFC 6283), same objects as RFC 4998', 'wire_format': 'XML with base64-encoded tokens/certificates/imprints; renewal and verification semantics identical to ERS'})
        return meta
