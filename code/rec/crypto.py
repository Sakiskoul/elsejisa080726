from __future__ import annotations
from typing import Tuple
import oqs

def keygen(algorithm: str) -> Tuple[bytes, 'oqs.Signature']:
    signer = oqs.Signature(algorithm)
    pk = signer.generate_keypair()
    return (pk, signer)

def sign(signer: 'oqs.Signature', message: bytes) -> bytes:
    return signer.sign(message)

def verify(algorithm: str, message: bytes, signature: bytes, pk: bytes) -> bool:
    with oqs.Signature(algorithm) as v:
        return v.verify(message, signature, pk)
