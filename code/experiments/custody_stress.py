from __future__ import annotations
import csv
import math
import sys
from pathlib import Path
import numpy as np

def binomial_quorum_prob(n: int, q: int, p: float) -> float:
    return sum((math.comb(n, k) * p ** k * (1.0 - p) ** (n - k) for k in range(q, n + 1)))

def wilson_95(k: int, n: int) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    z = 1.96
    ph = k / n
    denom = 1.0 + z * z / n
    center = (ph + z * z / (2.0 * n)) / denom
    half = z * math.sqrt(ph * (1.0 - ph) / n + z * z / (4.0 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))

def run(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    seeds = 30
    trials_per_seed = 2000
    p_grid = (0.5, 0.8, 0.95, 0.99)
    u_grid = (0.0, 0.01, 0.1)
    variants = (('owner-absent (original REC)', 0, 1), ('no-delegation (negative control)', 0, 1), ('REC-C 1-of-1', 1, 1), ('REC-C 2-of-3', 3, 2))
    rows = []
    for u in u_grid:
        for p in p_grid:
            seed_rates = {v[0]: [] for v in variants}
            total_ok = {v[0]: 0 for v in variants}
            for s in range(seeds):
                rng = np.random.default_rng(20261202 + s * 1000 + int(round(p * 100)) * 10 + int(round(u * 100)))
                common_down = rng.random(trials_per_seed) < u
                cust_up = rng.random((trials_per_seed, 3)) < p
                for (name, n_cust, q) in variants:
                    if n_cust == 0:
                        ok = np.zeros(trials_per_seed, dtype=bool)
                    else:
                        ok = ~common_down & (cust_up[:, :n_cust].sum(axis=1) >= q)
                    cnt = int(ok.sum())
                    total_ok[name] += cnt
                    seed_rates[name].append(cnt / trials_per_seed)
            n_tot = seeds * trials_per_seed
            for (name, n_cust, q) in variants:
                analytic = 0.0 if n_cust == 0 else (1.0 - u) * binomial_quorum_prob(n_cust, q, p)
                arr = np.array(seed_rates[name])
                (lo, hi) = wilson_95(total_ok[name], n_tot)
                rows.append({'variant': name, 'n_custodians': n_cust, 'quorum': q, 'availability_p': p, 'common_outage_u': u, 'seeds': seeds, 'trials_per_seed': trials_per_seed, 'empirical_mean': round(float(arr.mean()), 6), 'seed_std': round(float(arr.std(ddof=1)), 6), 'wilson_lo': round(lo, 6), 'wilson_hi': round(hi, 6), 'analytic_prob': round(analytic, 6), 'abs_diff': round(abs(float(arr.mean()) - analytic), 6)})
    out_path = out_dir / 'custody_stress.csv'
    with out_path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f'Wrote {len(rows)} rows to {out_path}')
if __name__ == '__main__':
    run(Path(sys.argv[1]))
