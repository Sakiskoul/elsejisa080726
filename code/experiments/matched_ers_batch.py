from __future__ import annotations
import base64
import csv
import hashlib
import json
import math
import sys
from pathlib import Path

def u32(x: int) -> bytes:
    return x.to_bytes(4, 'big')

def u64(x: int) -> bytes:
    return x.to_bytes(8, 'big')

def lp(field: bytes | str) -> bytes:
    if isinstance(field, str):
        field = field.encode('ascii')
    return u64(len(field)) + field

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def build_tree(leaves: list[bytes]) -> list[list[bytes]]:
    level = list(leaves)
    if len(level) == 1:
        level = [level[0], level[0]]
    levels = [level]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level = level + [level[-1]]
            levels[-1] = level
        level = [sha256(b'REC-node' + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        levels.append(level)
    return levels

def merkle_path(levels: list[list[bytes]], index: int) -> list[bytes]:
    path = []
    for level in levels[:-1]:
        path.append(level[index ^ 1])
        index //= 2
    return path

def load_crypto_sizes(code_root: Path) -> dict[str, tuple[int, int]]:
    sizes = {}
    with (code_root / 'results/crypto_authoritative.csv').open(encoding='utf-8') as f:
        for r in csv.DictReader(f):
            if r['operation'] == 'sign':
                sizes[r['algorithm']] = (int(r['pk_bytes']), int(r['sig_bytes']))
    return sizes

def measure_schedule(schedule_name: str, waves_algs: list[str], n_list: list[int], sizes: dict[str, tuple[int, int]]) -> list[dict]:
    chain_id = 811226
    registry = b'r' * 20
    policy = sha256(b'matched-6wave-policy')
    prefix = u64(chain_id) + lp(registry)
    rows = []
    for n in n_list:
        leaves_dummy = [sha256(b'leaf' + u64(i)) for i in range(n)]
        levels = build_tree(leaves_dummy)
        rec_path_len = len(merkle_path(levels, 0))
        ers_path_len = 0 if n == 1 else math.ceil(math.log2(n))
        totals = {'Direct REC': {'shared': 0, 'local_per_rec': 0}, 'Batched REC': {'shared': 0, 'local_per_rec': 0}, 'Batched ERS (RFC 4998 model)': {'shared': 0, 'local_per_rec': 0}, 'Batched XMLERS (RFC 6283 model)': {'shared': 0, 'local_per_rec': 0}}
        for (w, alg) in enumerate(waves_algs):
            (pk_len, sig_len) = sizes[alg]
            nxt_alg = waves_algs[min(w + 1, len(waves_algs) - 1)]
            (nxt_pk_len, _) = sizes[nxt_alg]
            rec_header = lp(b'REC-wire-1') + prefix + lp(policy) + u32(w) + u64(w * 1000) + u64((w + 2) * 1000) + lp(alg.encode()) + lp(nxt_alg.encode()) + bytes(pk_len) + bytes(nxt_pk_len)
            totals['Direct REC']['shared'] += len(rec_header) + len(lp(b'direct'))
            totals['Direct REC']['local_per_rec'] += len(lp(bytes(32)) + lp(bytes(32)) + lp(bytes(sig_len)))
            rec_batch_shared = len(rec_header) + len(lp(b'batch')) + len(lp(bytes(32)) + lp(bytes(32)) + lp(bytes(32)) + lp(bytes(sig_len)))
            rec_batch_local = len(lp(bytes(32)) + lp(bytes(32)) + u64(0) + u32(rec_path_len) + bytes(32 * rec_path_len))
            totals['Batched REC']['shared'] += rec_batch_shared
            totals['Batched REC']['local_per_rec'] += rec_batch_local
            ats_bin = u32(w) + lp(alg) + lp('sha256') + u64(w * 1000) + lp(bytes(32)) + lp(bytes(pk_len)) + lp(bytes(sig_len))
            totals['Batched ERS (RFC 4998 model)']['shared'] += len(lp(ats_bin)) + (18 if w == 0 else 0)
            if w == 0:
                ers_tree_local = len(lp(bytes(32))) + ers_path_len * len(lp(bytes(32))) + 4
                totals['Batched ERS (RFC 4998 model)']['local_per_rec'] += ers_tree_local
            b64_pk = len(base64.b64encode(bytes(pk_len)))
            b64_sig = len(base64.b64encode(bytes(sig_len)))
            b64_h = len(base64.b64encode(bytes(32)))
            xml_ats_markup = len(f'<ArchiveTimeStamp Order="{w + 1}"><DigestMethod Algorithm="sha256"/><Wave>{w}</Wave><SignatureScheme>{alg}</SignatureScheme><GenTime>{w * 1000}</GenTime><MessageImprint></MessageImprint><TSACertificate></TSACertificate><TimeStampToken></TimeStampToken></ArchiveTimeStamp>')
            xml_wrapper = 155 if w == 0 else 0
            totals['Batched XMLERS (RFC 6283 model)']['shared'] += xml_wrapper + xml_ats_markup + b64_h + b64_pk + b64_sig
            if w == 0:
                xml_tree_local = len('<HashTree></HashTree>') + (ers_path_len + 1) * (len('<Sequence Order="1"><DigestValue></DigestValue></Sequence>') + b64_h)
                totals['Batched XMLERS (RFC 6283 model)']['local_per_rec'] += xml_tree_local
        for (scheme, d) in totals.items():
            shared = d['shared']
            local = d['local_per_rec']
            corpus = shared + n * local
            amortized = corpus / n
            standalone = shared + local
            rows.append({'schedule': schedule_name, 'waves': len(waves_algs), 'N': n, 'scheme': scheme, 'shared_B': shared, 'local_B': local, 'corpus_B': corpus, 'amortized_B': round(amortized, 2), 'standalone_B': standalone})
    return rows

def leaf_capacity(evidence_dir: Path) -> None:
    lg = json.loads((evidence_dir / 'leaf_gas.json').read_text(encoding='utf-8'))
    clean = [r for r in lg['rows'] if r['stale'] == 0]
    xs = [r['n'] for r in clean if r['n'] >= 8]
    ys = [r['gas'] for r in clean if r['n'] >= 8]
    g_leaf = (ys[-1] - ys[0]) / (xs[-1] - xs[0])
    g_fixed = ys[0] - g_leaf * xs[0]
    out = {'source': 'leaf_gas.json', 'clean_rows': [{'N': r['n'], 'gas': r['gas'], 'gas_per_leaf': round(r['gas'] / r['n'], 1)} for r in clean], 'linear_fit_N8_to_128': {'G_fixed': round(g_fixed, 1), 'G_leaf': round(g_leaf, 1)}, 'max_leaves_per_tx_30M_block': int((30000000 - g_fixed) // g_leaf), 'max_leaves_per_tx_36M_block': int((36000000 - g_fixed) // g_leaf), 'note': 'Eager per-leaf CAS only; excludes root PQ signature verification and consensus finality checks.'}
    (evidence_dir / 'leaf_capacity.json').write_text(json.dumps(out, indent=2) + '\n', encoding='utf-8')

def run(out_dir: Path) -> None:
    code_root = Path(__file__).resolve().parents[1]
    sizes = load_crypto_sizes(code_root)
    uniform_6 = ['ML-DSA-44'] * 6
    mixed_6 = ['ML-DSA-44', 'Falcon-512', 'SPHINCS+-SHA2-128s-simple', 'ML-DSA-44', 'Falcon-512', 'SPHINCS+-SHA2-128s-simple']
    n_list = [1, 8, 32, 128, 1024]
    rows = measure_schedule('uniform_ML-DSA-44', uniform_6, n_list, sizes)
    rows += measure_schedule('mixed_headline', mixed_6, n_list, sizes)
    out_path = out_dir / 'matched_ers_batch.csv'
    with out_path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    leaf_capacity(out_dir)
    print(f'Wrote {len(rows)} rows to {out_path}')
if __name__ == '__main__':
    run(Path(sys.argv[1]))
