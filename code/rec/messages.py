from __future__ import annotations
from rec.encoding import H, Fixed, u32, u64, window
ORIGIN_TAG = b'REC-origin'
RENEWAL_TAG = b'REC-renewal'

def origin_message(chain_id: int, registry: bytes, h: bytes, pk0: bytes, policy_id: bytes) -> bytes:
    return H(ORIGIN_TAG, Fixed(u64(chain_id)), registry, h, pk0, policy_id)

def renewal_message(chain_id: int, registry: bytes, h: bytes, prev_anchor_id: bytes, wave_index: int, pk_next: bytes, alpha_next: int, beta_i: int, policy_id: bytes) -> bytes:
    return H(RENEWAL_TAG, Fixed(u64(chain_id)), registry, h, prev_anchor_id, Fixed(u32(wave_index)), pk_next, Fixed(window(alpha_next, beta_i)), policy_id)
