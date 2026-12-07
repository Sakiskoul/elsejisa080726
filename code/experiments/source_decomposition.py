from __future__ import annotations
import csv
import math
import sys
from pathlib import Path
import numpy as np

def wilson_95(k: int, n: int) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    z = 1.96
    ph = k / n
    denom = 1.0 + z * z / n
    center = (ph + z * z / (2.0 * n)) / denom
    half = z * math.sqrt(ph * (1.0 - ph) / n + z * z / (4.0 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))

def exact_markov_loss(k_waves: int, p_enter: float, p_stay: float, r_calm: float, r_storm: float) -> float:
    pi = np.array([1.0 - p_enter, p_enter], dtype=float)
    P = np.array([[1.0 - p_enter, p_enter], [1.0 - p_stay, p_stay]], dtype=float)
    D = np.diag([1.0 - r_calm, 1.0 - r_storm])
    v = pi @ D
    for _ in range(k_waves - 1):
        v = v @ P @ D
    return float(1.0 - v.sum())

def run(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    waves = 6
    seeds = 30
    trials_per_seed = 5000
    eps_fin = 0.0001
    sigma_stall = 0.001
    p_no_auth = 0.002
    p_no_relay = 0.001
    src_configs = [('ideal_source', 0.0, 0.0), ('eps_src_1e-4_out_0', 0.0001, 0.0), ('eps_src_1e-3_out_0', 0.001, 0.0), ('eps_src_1e-2_out_0', 0.01, 0.0), ('eps_src_0_out_0.005', 0.0, 0.005), ('eps_src_0_out_0.02', 0.0, 0.02), ('eps_src_0_out_0.05', 0.0, 0.05), ('combined_nonideal', 0.001, 0.02)]
    decomp_rows = []
    for (label, eps_src, p_out) in src_configs:
        seed_tot = []
        cause_totals = {c: 0 for c in ('finalized_rollback', 'false_source', 'stall_deadline', 'source_outage', 'no_auth', 'no_relay', 'any_failure')}
        for s in range(seeds):
            rng = np.random.default_rng(20261207 + s * 100 + len(decomp_rows))
            u_fin = rng.random((trials_per_seed, waves)) < eps_fin
            u_src = rng.random((trials_per_seed, waves)) < eps_src
            u_stl = rng.random((trials_per_seed, waves)) < sigma_stall
            u_out = rng.random((trials_per_seed, waves)) < p_out
            u_aut = rng.random((trials_per_seed, waves)) < p_no_auth
            u_rel = rng.random((trials_per_seed, waves)) < p_no_relay
            any_fin = u_fin.any(axis=1)
            any_src = u_src.any(axis=1)
            any_stl = u_stl.any(axis=1)
            any_out = u_out.any(axis=1)
            any_aut = u_aut.any(axis=1)
            any_rel = u_rel.any(axis=1)
            any_fail = any_fin | any_src | any_stl | any_out | any_aut | any_rel
            cause_totals['finalized_rollback'] += int(any_fin.sum())
            cause_totals['false_source'] += int(any_src.sum())
            cause_totals['stall_deadline'] += int(any_stl.sum())
            cause_totals['source_outage'] += int(any_out.sum())
            cause_totals['no_auth'] += int(any_aut.sum())
            cause_totals['no_relay'] += int(any_rel.sum())
            cause_totals['any_failure'] += int(any_fail.sum())
            seed_tot.append(float(any_fail.mean()))
        n_tot = seeds * trials_per_seed
        (lo, hi) = wilson_95(cause_totals['any_failure'], n_tot)
        arr = np.array(seed_tot)
        decomp_rows.append({'scenario': label, 'eps_src': eps_src, 'source_outage': p_out, 'waves': waves, 'n_total': n_tot, 'rollback_pct': round(100.0 * cause_totals['finalized_rollback'] / n_tot, 4), 'false_source_pct': round(100.0 * cause_totals['false_source'] / n_tot, 4), 'stall_pct': round(100.0 * cause_totals['stall_deadline'] / n_tot, 4), 'source_outage_pct': round(100.0 * cause_totals['source_outage'] / n_tot, 4), 'no_auth_pct': round(100.0 * cause_totals['no_auth'] / n_tot, 4), 'no_relay_pct': round(100.0 * cause_totals['no_relay'] / n_tot, 4), 'total_failure_pct': round(100.0 * cause_totals['any_failure'] / n_tot, 4), 'seed_std_pct': round(100.0 * float(arr.std(ddof=1)), 4), 'wilson_lo_pct': round(100.0 * lo, 4), 'wilson_hi_pct': round(100.0 * hi, 4)})
    with (out_dir / 'source_decomposition.csv').open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=list(decomp_rows[0].keys()))
        w.writeheader()
        w.writerows(decomp_rows)
    r_calm = 0.0001
    r_storm = 1.0 - (1.0 - 0.005) * (1.0 - 0.02) * (1.0 - 0.8 ** 63)
    r_storm_rollback_only = 1.0 - (1.0 - 0.005) * (1.0 - 0.8 ** 63)
    r_storm_stall_only = 0.02
    markov_rows = []
    for k in (6, 12, 20, 40):
        p_loss_exact = exact_markov_loss(k, 0.1, 0.6, r_calm, r_storm)
        p_loss_rollback = exact_markov_loss(k, 0.1, 0.6, r_calm, r_storm_rollback_only)
        p_loss_stall = exact_markov_loss(k, 0.1, 0.6, 0.0, r_storm_stall_only)
        markov_rows.append({'model': 'wave_index_calm_storm', 'horizon_K': k, 'mean_storm_duration_units': round(1.0 / (1.0 - 0.6), 2), 'time_unit': 'waves', 'exact_total_loss_pct': round(100.0 * p_loss_exact, 4), 'exact_rollback_only_pct': round(100.0 * p_loss_rollback, 4), 'exact_stall_only_pct': round(100.0 * p_loss_stall, 4)})
    rng_op = np.random.default_rng(20261208)
    n_op_trials = 20000
    win_slots = 384
    needed_calm_slots = 140
    for p_stay_slot in (0.9, 0.96, 0.985):
        mean_ep_slots = 1.0 / (1.0 - p_stay_slot)
        misses = 0
        for _ in range(n_op_trials):
            in_st = False
            calm_progress = 0
            for _sl in range(win_slots):
                in_st = rng_op.random() < p_stay_slot if in_st else rng_op.random() < 0.01
                if not in_st:
                    calm_progress += 1
                    if calm_progress >= needed_calm_slots:
                        break
            if calm_progress < needed_calm_slots:
                misses += 1
        markov_rows.append({'model': f'operational_slot_pstay_{p_stay_slot}', 'horizon_K': 1, 'mean_storm_duration_units': round(mean_ep_slots, 2), 'time_unit': 'slots (12s)', 'exact_total_loss_pct': round(100.0 * misses / n_op_trials, 4), 'exact_rollback_only_pct': 0.0, 'exact_stall_only_pct': round(100.0 * misses / n_op_trials, 4)})
    with (out_dir / 'markov_exact_check.csv').open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=list(markov_rows[0].keys()))
        w.writeheader()
        w.writerows(markov_rows)
    print(f'Wrote {len(decomp_rows)} decomposition rows and {len(markov_rows)} Markov rows')
if __name__ == '__main__':
    run(Path(sys.argv[1]))
