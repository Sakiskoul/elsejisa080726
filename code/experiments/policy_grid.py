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

def sample_latency_hours(rng: np.random.Generator, n: int, shifted: bool=False) -> np.ndarray:
    base = rng.lognormal(mean=math.log(4.0), sigma=0.85, size=n)
    if not shifted:
        stall = (rng.random(n) < 0.01) * rng.uniform(12.0, 36.0, size=n)
    else:
        base = base * 1.6
        stall = (rng.random(n) < 0.08) * rng.uniform(24.0, 96.0, size=n)
    return base + stall

def run(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    org_counts = (2, 5, 10)
    base_windows_days = (1, 7, 30, 90)
    shorten_grid = (0.0, 0.25, 0.5, 0.9)
    n_cal = 2000
    n_eval = 2000
    eta = 0.05
    margin_h = 6.0
    rng_cal = np.random.default_rng(20261203)
    cal_lat = sample_latency_hours(rng_cal, n_cal, shifted=False)
    q95_h = float(np.quantile(cal_lat, 1.0 - eta, method='higher'))
    grid_rows = []
    for n_orgs in org_counts:
        readiness_days = np.linspace(0.0, min(30.0, 3.0 * (n_orgs - 1)), n_orgs)
        max_ready_h = float(readiness_days.max() * 24.0)
        for win_d in base_windows_days:
            base_overlap_h = win_d * 24.0
            for frac in shorten_grid:
                eff_overlap_h = base_overlap_h * (1.0 - frac)
                d_star = max_ready_h + eff_overlap_h
                feasible_policy = eff_overlap_h > q95_h + margin_h
                has_positive_overlap = eff_overlap_h > 0.0
                rng_ev = np.random.default_rng(20261204 + n_orgs * 10000 + win_d * 100 + int(round(frac * 100)))
                ev_lat = sample_latency_hours(rng_ev, n_eval, shifted=False)
                t_mid = max_ready_h + 0.5 * base_overlap_h
                t_cons = max_ready_h
                t_trig = d_star - q95_h - margin_h
                for (pname, t_start, allowed) in (('fixed-midpoint', t_mid, t_mid < d_star), ('fixed-earliest', t_cons, has_positive_overlap), ('quantile-triggered', t_trig, feasible_policy)):
                    if not has_positive_overlap:
                        status = 'INFEASIBLE_NO_OVERLAP'
                        misses = n_eval
                    elif not allowed:
                        status = 'INFEASIBLE_LATE_TRIGGER'
                        misses = n_eval
                    else:
                        status = 'FEASIBLE'
                        misses = int((t_start + ev_lat >= d_star).sum())
                    (lo, hi) = wilson_95(misses, n_eval)
                    grid_rows.append({'n_orgs': n_orgs, 'base_window_days': win_d, 'emergency_shortening': frac, 'overlap_hours': round(eff_overlap_h, 2), 'q95_hours': round(q95_h, 3), 'margin_hours': margin_h, 'policy': pname, 'feasibility': status, 'slack_hours': round(max(0.0, d_star - t_start), 2) if allowed else 0.0, 'n_eval': n_eval, 'miss_rate': round(misses / n_eval, 6), 'wilson_lo': round(lo, 6), 'wilson_hi': round(hi, 6)})
    with (out_dir / 'policy_grid.csv').open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=list(grid_rows[0].keys()))
        w.writeheader()
        w.writerows(grid_rows)
    cal_rows = []
    seeds = 30
    for (regime, shifted) in (('stationary', False), ('shifted_tail', True)):
        for target_eta in (0.05, 0.01):
            for margin in (0.0, 2.0, 6.0):
                seed_misses = []
                tot_miss = 0
                tot_n = 0
                for s in range(seeds):
                    rng = np.random.default_rng(20261205 + s * 100 + int(shifted) * 10 + int(target_eta * 1000))
                    train = sample_latency_hours(rng, 2000, shifted=False)
                    test = sample_latency_hours(rng, 2000, shifted=shifted)
                    q_est = float(np.quantile(train, 1.0 - target_eta, method='higher'))
                    budget = q_est + margin
                    m = int((test >= budget).sum())
                    seed_misses.append(m / len(test))
                    tot_miss += m
                    tot_n += len(test)
                (lo, hi) = wilson_95(tot_miss, tot_n)
                arr = np.array(seed_misses)
                cal_rows.append({'regime': regime, 'target_eta': target_eta, 'margin_hours': margin, 'seeds': seeds, 'test_per_seed': 2000, 'empirical_miss_mean': round(float(arr.mean()), 6), 'seed_std': round(float(arr.std(ddof=1)), 6), 'wilson_lo': round(lo, 6), 'wilson_hi': round(hi, 6), 'calibrated_at_eta': bool(arr.mean() <= target_eta)})
    with (out_dir / 'policy_calibration.csv').open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=list(cal_rows[0].keys()))
        w.writeheader()
        w.writerows(cal_rows)
    print(f'Wrote {len(grid_rows)} grid rows and {len(cal_rows)} calibration rows')
if __name__ == '__main__':
    run(Path(sys.argv[1]))
