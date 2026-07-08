from __future__ import annotations
import hashlib
import math
import statistics
import time
from typing import List, Tuple
from rec.encoding import lp, u32, u64

def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def build_tree(leaves: List[bytes]) -> List[List[bytes]]:
    level = list(leaves)
    if len(level) == 1:
        level = [level[0], level[0]]
    levels = [level]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level = level + [level[-1]]
            levels[-1] = level
        level = [_h(b'REC-node' + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        levels.append(level)
    return levels

def merkle_path(levels: List[List[bytes]], index: int) -> List[bytes]:
    path = []
    for level in levels[:-1]:
        sib = index ^ 1
        path.append(level[sib])
        index //= 2
    return path

def verify_path(leaf: bytes, index: int, path: List[bytes], root: bytes) -> bool:
    node = leaf
    for sib in path:
        node = _h(b'REC-node' + node + sib) if index % 2 == 0 else _h(b'REC-node' + sib + node)
        index //= 2
    return node == root

def amortized_storage_bytes(index: int, path: List[bytes], sig_len: int, pk_len: int, n_batch: int, wave: int, algorithm: str) -> bytes:
    share_sig = math.ceil(sig_len / n_batch)
    share_pk = math.ceil(pk_len / n_batch)
    return u64(index) + u32(len(path)) + b''.join(path) + u32(wave) + lp(algorithm.encode('ascii')) + bytes(share_sig) + bytes(share_pk)

def proof_bytes(index: int, path: List[bytes], sig_len: int, pk_len: int, n_batch: int, wave: int, algorithm: str) -> bytes:
    return amortized_storage_bytes(index, path, sig_len, pk_len, n_batch, wave, algorithm)

def measure(N: int, sig_len: int, pk_len: int, sign_ms: float, repeats: int, waves: int, algorithm: str, seed: int) -> dict:
    times = []
    for r in range(repeats):
        t0 = time.perf_counter()
        leaves = [_h(b'REC-leaf' + u64(seed) + u64(r) + u64(i)) for i in range(N)]
        levels = build_tree(leaves)
        times.append((time.perf_counter() - t0) * 1000.0)
    root = levels[-1][0]
    path = merkle_path(levels, 0)
    assert verify_path(leaves[0] if N >= 1 else levels[0][0], 0, path, root)
    storage = amortized_storage_bytes(0, path, sig_len, pk_len, N, 0, algorithm)
    per_wave = len(storage)
    tree_ms = statistics.median(times)
    amort_ms = (tree_ms + sign_ms) / N
    return {'N': N, 'path_len': len(path), 'per_wave_storage_B': per_wave, 'lifetime_storage_B': per_wave * waves, 'per_wave_proof_B': per_wave, 'lifetime_proof_B': per_wave * waves, 'tree_build_ms_median': round(tree_ms, 3), 'tree_build_ms_mean': round(statistics.fmean(times), 3), 'tree_build_ms_std': round(statistics.stdev(times) if repeats > 1 else 0.0, 3), 'amortized_ms_per_artifact': round(amort_ms, 6), 'amortized_throughput_per_s': round(1000.0 / amort_ms, 1) if amort_ms > 0 else None, 'repeats': repeats}
