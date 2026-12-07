import csv
import json
import math
import sys
from pathlib import Path
import numpy as np

def equilibrium(n, a, fee, bounty, cost_win, cost_lose, overhead):

    def utility(x):
        y = a * x
        p = -math.expm1(n * math.log1p(-y)) / (n * y) if 0 < y < 1 else 1 / n if y else 1
        return p * (bounty - fee * cost_win) - (1 - p) * fee * cost_lose - overhead
    if utility(0) <= 0:
        return 0.0
    if utility(1) >= 0:
        return 1.0
    (lo, hi) = (0.0, 1.0)
    for _ in range(50):
        mid = (lo + hi) / 2
        if utility(mid) > 0:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2

def market(out):
    gas = json.loads((Path(__file__).resolve().parents[1] / 'results/gas_authoritative.json').read_text())['gas']
    win = gas['successful_two_stage_total']
    lose = gas['submitPending_concurrent'] + gas['finalizeRenewal_losing_cheap']
    rows = []
    for seed in range(30):
        rng = np.random.default_rng(20261201 + seed)
        (avail, choice) = rng.random((2, 1000, 100))
        for n in (1, 3, 10, 50, 100):
            for a in (0.5, 0.8, 0.95, 0.99):
                for gwei in (1, 5, 15, 30, 100):
                    fee = gwei * 1e-09
                    for reward in (0.005, 0.01, 0.02):
                        op = 0.0005
                        x = equilibrium(n, a, fee, reward, win, lose, op)
                        elig = avail[:, :n] < a
                        for (label, entries) in (('primary', elig[:, 0].astype(int) * (reward > fee * win + op)), ('failover', elig.any(axis=1).astype(int) * (reward > fee * win + op)), ('race', (elig & (choice[:, :n] < x)).sum(axis=1))):
                            success = entries > 0
                            losses = entries - success
                            costs = success * (win * fee + op) + losses * (lose * fee + op)
                            rows.append((seed, n, a, gwei, reward, label, x if label == 'race' else '', int(success.sum()), int(losses.sum()), success.sum() * reward, costs.sum()))
    with (out / 'market_runs.csv').open('w', newline='') as f:
        w = csv.writer(f)
        w.writerow('seed n availability gwei reward_ETH service entry_if_available success_per_1000 losing_attempts sponsor_ETH resource_ETH'.split())
        w.writerows(rows)

def stress(out):
    rows = []
    for seed in range(30):
        rng = np.random.default_rng(719003 + seed)
        for group in (1, 10, 100):
            for common in (0.001, 0.01, 0.05):
                group_fail = rng.random((4000, 100 // group)) < common
                private = rng.random((4000, 100)) < 0.005
                loss = (private | np.repeat(group_fail, group, axis=1)).mean(axis=1)
                rows.append((seed, group, common, loss.mean(), np.quantile(loss, 0.99, method='higher'), (loss >= 0.5).mean(), loss.max()))
    with (out / 'portfolio_runs.csv').open('w', newline='') as f:
        w = csv.writer(f)
        w.writerow('seed group common_outage mean_fraction p99_fraction prob_half worst'.split())
        w.writerows(rows)
if __name__ == '__main__':
    market(Path(sys.argv[1]))
    stress(Path(sys.argv[1]))
