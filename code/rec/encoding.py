from __future__ import annotations
import hashlib

def u32(x: int) -> bytes:
    if not 0 <= x < 2 ** 32:
        raise ValueError(f'u32 out of range: {x}')
    return x.to_bytes(4, 'big')

def u64(x: int) -> bytes:
    if not 0 <= x < 2 ** 64:
        raise ValueError(f'u64 out of range: {x}')
    return x.to_bytes(8, 'big')

def lp(field: bytes) -> bytes:
    if isinstance(field, str):
        field = field.encode('ascii')
    return u64(len(field)) + field

def window(alpha_next: int, beta_i: int) -> bytes:
    return u64(alpha_next) + u64(beta_i)

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def H(*fields) -> bytes:
    out = bytearray()
    for f in fields:
        if isinstance(f, Fixed):
            out += f.raw
        else:
            out += lp(f)
    return sha256(bytes(out))

class Fixed:
    __slots__ = ('raw',)

    def __init__(self, raw: bytes):
        self.raw = raw
