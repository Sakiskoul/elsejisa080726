import math
from batching import amortized_storage_bytes, build_tree, merkle_path, verify_path
from rec.encoding import u64
import hashlib

def _leaves(n):
    return [hashlib.sha256(b'REC-leaf' + u64(0) + u64(0) + u64(i)).digest() for i in range(n)]

def test_n1_pads_to_two_leaves():
    levels = build_tree(_leaves(1))
    assert len(levels[0]) == 2
    path = merkle_path(levels, 0)
    assert len(path) == 1
    assert verify_path(levels[0][0], 0, path, levels[-1][0])

def test_odd_and_non_power_of_two():
    for n in (3, 5, 7, 100, 1000):
        leaves = _leaves(n)
        levels = build_tree(leaves)
        root = levels[-1][0]
        for idx in (0, n // 2, n - 1):
            path = merkle_path(levels, idx)
            assert verify_path(leaves[idx], idx, path, root), (n, idx)

def test_path_length_formula():
    for n in (1, 2, 10, 100, 1000, 10000):
        levels = build_tree(_leaves(n))
        expected = max(1, math.ceil(math.log2(n))) if n > 1 else 1
        assert len(merkle_path(levels, 0)) == expected, n

def test_amortized_storage_formula_million():
    path = [b'\x00' * 32] * 20
    pb = amortized_storage_bytes(0, path, sig_len=2420, pk_len=1312, n_batch=10 ** 6, wave=0, algorithm='ML-DSA-44')
    overhead = 8 + 4 + 4 + 8 + len(b'ML-DSA-44')
    share = math.ceil(2420 / 10 ** 6) + math.ceil(1312 / 10 ** 6)
    assert len(pb) == overhead + 20 * 32 + share
