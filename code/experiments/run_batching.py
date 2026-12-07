from __future__ import annotations
import csv
import sys
from batching import measure
from experiments._io import path, read_json, write_csv, write_json
from rec.config import batching_params

def _crypto_row(algorithm: str, operation: str) -> dict:
    with open(path('crypto_authoritative.csv'), newline='', encoding='utf-8') as f:
        for row in csv.DictReader(f):
            if row['algorithm'] == algorithm and row['operation'] == operation:
                return row
    raise LookupError(f'{algorithm}/{operation} not in crypto_authoritative.csv; run experiments.run_crypto first')

def main(quick: bool=False) -> None:
    cfg = batching_params()
    alg = cfg['root_algorithm']
    sign = _crypto_row(alg, 'sign')
    (sig_len, pk_len) = (int(sign['sig_bytes']), int(sign['pk_bytes']))
    sign_ms = float(sign['mean_ms'])
    baselines = read_json('baselines_authoritative.json')
    direct_bytes = baselines['REC (rule R)']['evidence_bytes']
    waves = baselines['REC (rule R)']['lifetime_waves']
    sizes = cfg['sizes'] if not quick else [1, 10, 100, 1000]
    repeats = cfg['repeats'] if not quick else 2
    rows = []
    for N in sizes:
        r = measure(N, sig_len, pk_len, sign_ms, repeats=repeats, waves=waves, algorithm=alg, seed=cfg['seed'])
        r['root_algorithm'] = alg
        r['root_sign_ms_source'] = 'crypto_authoritative.csv'
        rows.append(r)
        print(f"  N={N:>9,} path={r['path_len']:>2} storage/wave={r['per_wave_storage_B']:>6} B lifetime={r['lifetime_storage_B']:>7} B amortized={r['amortized_throughput_per_s']:>10} /s")
    write_csv('batching_authoritative.csv', rows)
    write_json('batching_meta.json', {'direct_chain_bytes_source': 'baselines_authoritative.json', 'direct_chain_bytes': direct_bytes, 'lifetime_waves': waves, 'root_algorithm': alg, 'root_sig_bytes': sig_len, 'root_pk_bytes': pk_len, 'root_sign_ms': sign_ms, 'throughput_metric': 'amortized root-construction and signing throughput; excludes registry interaction', 'storage_accounting': 'per-artifact storage combines the local Merkle path with an amortized share of the full batch-level signature and public key', 'convention': 'pad-to-two-leaves at N=1; odd levels duplicate last node', 'seed': cfg['seed']})
if __name__ == '__main__':
    main(quick='--quick' in sys.argv)
