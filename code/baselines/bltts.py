from __future__ import annotations
import hashlib
from dataclasses import dataclass
from typing import List, Optional, Tuple
from baselines.base import EvidenceScheme
from rec.encoding import lp, u32, u64
from rec.models import ChainContext
HASH_CYCLE = ['sha256', 'sha3_256', 'blake2b256']

def _h(data: bytes, alg: str) -> bytes:
    if alg == 'blake2b256':
        return hashlib.blake2b(data, digest_size=32).digest()
    return hashlib.new(alg, data).digest()

@dataclass
class LedgerRef:
    block_number: int
    tx_index: int

    def serialize(self) -> bytes:
        return u64(self.block_number) + u32(self.tx_index)

@dataclass
class LedgerTimestamp:
    wave: int
    hash_alg: str
    h: bytes
    embedded_prev: bytes
    ledger_ref: LedgerRef

    def payload(self) -> bytes:
        return self.h + self.embedded_prev

    def serialize(self) -> bytes:
        return u32(self.wave) + lp(self.hash_alg) + lp(self.h) + lp(self.embedded_prev) + self.ledger_ref.serialize()

class BLTTSStyleScheme(EvidenceScheme):
    name = 'BLTTS-style'

    def __init__(self, context: ChainContext):
        self.ctx = context
        self.records: List[LedgerTimestamp] = []
        self._artifact: bytes = b''

    def _alg(self, wave: int) -> str:
        return HASH_CYCLE[wave % len(HASH_CYCLE)]

    def build(self, artifact: bytes) -> None:
        self._artifact = artifact
        alg = self._alg(0)
        self.records = [LedgerTimestamp(0, alg, _h(artifact, alg), b'', LedgerRef(self.ctx.waves[0].alpha, 0))]

    def renew(self, wave_index: int) -> None:
        alg = self._alg(wave_index)
        prev = self.records[-1]
        self.records.append(LedgerTimestamp(wave_index, alg, _h(self._artifact, alg), prev.serialize(), LedgerRef(self.ctx.waves[wave_index].alpha, 0)))

    def _parse(self, blob: bytes):
        try:
            wave = int.from_bytes(blob[0:4], 'big')
            off = 4
            n = int.from_bytes(blob[off:off + 8], 'big')
            off += 8
            alg = blob[off:off + n].decode('ascii')
            off += n
            n = int.from_bytes(blob[off:off + 8], 'big')
            off += 8
            h = blob[off:off + n]
            off += n
            n = int.from_bytes(blob[off:off + 8], 'big')
            off += 8
            prev = blob[off:off + n]
            off += n
            if off + 12 != len(blob):
                return None
            block = int.from_bytes(blob[off:off + 8], 'big')
            txi = int.from_bytes(blob[off + 8:off + 12], 'big')
            return (wave, alg, h, prev, block, txi)
        except Exception:
            return None

    def verify(self, artifact: Optional[bytes]=None) -> bool:
        art = artifact if artifact is not None else self._artifact
        if not self.records:
            return False
        blob = self.records[-1].serialize()
        expected_wave = None
        outer_block = None
        while True:
            parsed = self._parse(blob)
            if parsed is None:
                return False
            (wave, alg, h, prev, block, txi) = parsed
            if outer_block is not None and block > outer_block:
                return False
            outer_block = block
            if expected_wave is not None and wave != expected_wave:
                return False
            if alg != self._alg(wave):
                return False
            if _h(art, alg) != h:
                return False
            if prev == b'':
                return wave == 0
            expected_wave = wave - 1
            blob = prev

    def serialize(self) -> bytes:
        out = bytearray(b'BLTTS-RECORD')
        out += lp(self.records[-1].serialize() if self.records else b'')
        return bytes(out)

    def size_breakdown(self) -> List[Tuple[str, int, str]]:
        rows = [('record-header', 12 + 8, 'record framing + length prefix')]
        for (i, r) in enumerate(self.records):
            own = len(r.serialize()) - len(r.embedded_prev)
            rows.append((f'ts-w{r.wave}-hash', len(r.h), f'document digest under {r.hash_alg}'))
            rows.append((f'ts-w{r.wave}-ledger-ref', 12, 'block number + tx index (inclusion pointer)'))
            rows.append((f'ts-w{r.wave}-metadata', own - len(r.h) - 12, 'wave index, algorithm id, length prefixes'))
        return rows

    def protocol_metadata(self) -> dict:
        return {'protocol_object': 'nested time-stamp proofs TS_0..TS_n (Solution 3 of Meng-Chen ESORICS 2022)', 'renewal_message': 'tx_i payload = h_i || TS_{i-1}, h_i = cH_i(D) (MT degenerate case)', 'linkage_rule': 'each transaction embeds the previous proof (connected client-side proofs)', 'on_ledger_state': 'one anchoring transaction per renewal', 'verification_path': 'unwind the LAST proof only, recomputing every h_i and parsing each compact ledger reference; ledger inclusion and finality are evaluated separately by the ledger model', 'trust_anchor': 'ledger inclusion (no authority signature)', 'protocol_verified': 'layout checked against the source paper (ESORICS 2022, LNCS 13554; OA copy DOI 10.5281/zenodo.10069400): h_i covers the document only, renewal submits h_i || TS_{i-1}, last-proof verification'}
