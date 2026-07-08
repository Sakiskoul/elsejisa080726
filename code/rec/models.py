from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Optional
from rec.encoding import H, Fixed, u32, u64, lp, sha256, window

@dataclass(frozen=True)
class WaveSpec:
    index: int
    algorithm: str
    family: str
    alpha: int
    beta: int
    measured_headline: bool = True
    experimental: bool = False

    @property
    def window_next(self):
        raise AttributeError('use ChainContext.window(i) for W_i')

@dataclass(frozen=True)
class ChainContext:
    chain_id: int
    registry: bytes
    policy_id: bytes
    waves: tuple

    def window(self, i: int):
        return (self.waves[i + 1].alpha, self.waves[i].beta)

@dataclass
class Anchor:
    wave: int
    h: bytes
    ref: bytes
    pk: bytes
    algorithm: str
    sig: bytes
    tag: bytes = b''

    def identity_core(self) -> bytes:
        return Fixed(u32(self.wave)).raw + lp(self.h) + lp(self.ref) + lp(self.pk) + lp(self.sig)

    def serialize_core(self) -> bytes:
        return Fixed(u32(self.wave)).raw + lp(self.h) + lp(self.ref) + lp(self.pk) + lp(self.algorithm.encode('ascii')) + lp(self.sig)

    def serialize(self) -> bytes:
        return self.serialize_core() + lp(self.tag)

def evidence_anchor_id(a: Anchor) -> bytes:
    return sha256(b'REC-anchor-id' + a.identity_core())

def key_commitment(pk: bytes) -> bytes:
    return sha256(b'REC-key-commit' + pk)

def registry_head_commitment(h32: bytes, wave: int, key_commit32: bytes) -> bytes:
    try:
        from Crypto.Hash import keccak
        k = keccak.new(digest_bits=256)
    except Exception:
        import sha3
        k = sha3.keccak_256()
    k.update(h32.rjust(32, b'\x00') + wave.to_bytes(32, 'big') + key_commit32.rjust(32, b'\x00'))
    return k.digest()
