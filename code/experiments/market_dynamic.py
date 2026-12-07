from __future__ import annotations
import csv
import json
import math
import sys
from pathlib import Path
import numpy as np

def worked_example(out_dir: Path) -> None:
    gas_win_adapter = 396926
    gas_lose_adapter = 183134 + 46146
    gas_win_attested = 657411
    gas_lose_attested = 183234 + 46146
    gwei = 30
    fee = gwei * 1e-09
    p_win = 0.25
    rho = 0.001

    def calc(g_win: int, g_lose: int) -> dict:
        c_win = g_win * fee
        c_lose = g_lose * fee
        b_p1 = c_win + rho
        b_p025 = c_win + (1.0 - p_win) / p_win * c_lose + rho / p_win
        return {'gwei': gwei, 'gas_win': g_win, 'gas_lose': g_lose, 'c_win_ETH': round(c_win, 8), 'c_lose_ETH': round(c_lose, 8), 'rho_ETH': rho, 'p_win': p_win, 'min_bounty_p1_ETH': round(b_p1, 8), 'min_bounty_p025_ETH': round(b_p025, 8)}
    obj = {'adapter_path': calc(gas_win_adapter, gas_lose_adapter), 'attested_4tx_path': calc(gas_win_attested, gas_lose_attested), 'note': 'Derived from measured local EVM / QBFT receipt gas; not production fee quotes.'}
    (out_dir / 'market_worked_example.json').write_text(json.dumps(obj, indent=2) + '\n', encoding='utf-8')

def run(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    worked_example(out_dir)
    seeds = 30
    lifetimes_per_seed = 500
    waves = 6
    n_relayers = 10
    avail_p = 0.8
    op_mu = math.log(0.0005)
    op_sigma = 0.35
    gas_profiles = (('adapter_397k', 396926, 229280), ('attested_657k', 657411, 229380))
    fee_regimes = (('moderate_15gwei', 15.0, 45.0, 0.15), ('volatile_30gwei', 30.0, 100.0, 0.25))
    budget_0 = 0.12
    fixed_bounty = 0.02
    mechanisms = ('altruistic_no_funding', 'funded_primary', 'coordinated_failover', 'open_bounty_fixed', 'adaptive_bounty_rising')
    rows = []
    for (gname, g_win, g_lose) in gas_profiles:
        for (fname, f_base, f_spike, p_spike) in fee_regimes:
            for mech in mechanisms:
                seed_surv = []
                seed_wave_ok = []
                seed_sponsor = []
                seed_total_res = []
                seed_exhaust = []
                seed_wait_miss = []
                for s in range(seeds):
                    rng = np.random.default_rng(20261206 + s * 1000 + (0 if gname == 'adapter_397k' else 500) + (0 if fname == 'moderate_15gwei' else 250))
                    is_spike = rng.random((lifetimes_per_seed, waves)) < p_spike
                    gwei_mat = np.where(is_spike, f_spike, f_base)
                    avail_mat = rng.random((lifetimes_per_seed, waves, n_relayers)) < avail_p
                    prio_mat = rng.choice([1.0, 1.2, 2.0], size=(lifetimes_per_seed, waves, n_relayers), p=[0.5, 0.35, 0.15])
                    op_mat = rng.lognormal(mean=op_mu, sigma=op_sigma, size=(lifetimes_per_seed, waves, n_relayers))
                    late_drop = rng.random((lifetimes_per_seed, waves)) < 0.06
                    altruistic_draw = rng.random((lifetimes_per_seed, waves, n_relayers)) < 0.08
                    surv_cnt = 0
                    wave_ok_cnt = 0
                    exhaust_cnt = 0
                    wait_miss_cnt = 0
                    sponsor_sum = 0.0
                    resource_sum = 0.0
                    for l in range(lifetimes_per_seed):
                        bal = budget_0
                        alive = True
                        for w in range(waves):
                            fee = gwei_mat[l, w] * 1e-09
                            c_win = prio_mat[l, w] * g_win * fee + op_mat[l, w]
                            c_lose = prio_mat[l, w] * g_lose * fee + op_mat[l, w]
                            av = avail_mat[l, w]
                            submitted = False
                            losers_cost = 0.0
                            win_cost = 0.0
                            paid = 0.0
                            if mech == 'altruistic_no_funding':
                                entrants = np.where(av & altruistic_draw[l, w])[0]
                                if len(entrants) > 0:
                                    submitted = True
                                    win_idx = entrants[0]
                                    win_cost = float(c_win[win_idx])
                                    losers_cost = float(c_lose[entrants[1:]].sum())
                            elif mech == 'funded_primary':
                                b_offer = min(bal, fixed_bounty)
                                if b_offer < fixed_bounty * 0.5:
                                    exhaust_cnt += 1
                                if av[0] and b_offer > c_win[0]:
                                    submitted = True
                                    win_cost = float(c_win[0])
                                    paid = b_offer
                            elif mech == 'coordinated_failover':
                                b_offer = min(bal, fixed_bounty)
                                if b_offer < fixed_bounty * 0.5:
                                    exhaust_cnt += 1
                                elig = np.where(av & (b_offer > c_win))[0]
                                if len(elig) > 0:
                                    best = elig[int(np.argmin(c_win[elig]))]
                                    submitted = True
                                    win_cost = float(c_win[best])
                                    paid = b_offer
                            elif mech == 'open_bounty_fixed':
                                b_offer = min(bal, fixed_bounty)
                                if b_offer < fixed_bounty * 0.5:
                                    exhaust_cnt += 1
                                prof = np.where(av & (b_offer > c_win))[0]
                                if len(prof) > 0:
                                    order = prof[np.argsort(c_win[prof])]
                                    entrants = []
                                    for idx in order:
                                        k_est = len(entrants) + 1
                                        p_est = 1.0 / k_est
                                        eu = p_est * (b_offer - c_win[idx]) - (1.0 - p_est) * c_lose[idx]
                                        if eu > 0.0:
                                            entrants.append(idx)
                                    if entrants:
                                        ent_arr = np.array(entrants)
                                        max_prio = prio_mat[l, w, ent_arr].max()
                                        top = ent_arr[prio_mat[l, w, ent_arr] == max_prio]
                                        win_idx = int(top[0])
                                        submitted = True
                                        win_cost = float(c_win[win_idx])
                                        losers_cost = float(sum((c_lose[e] for e in entrants if e != win_idx)))
                                        paid = b_offer
                            elif mech == 'adaptive_bounty_rising':
                                b_early = min(bal, 0.5 * fixed_bounty)
                                b_late = min(bal, 1.8 * fixed_bounty)
                                if bal < fixed_bounty * 0.5:
                                    exhaust_cnt += 1
                                prof_late = np.where(av & (b_late > c_win))[0]
                                prof_early = np.where(av & (b_early > c_win))[0]
                                if len(prof_early) >= 2:
                                    order = prof_early[np.argsort(c_win[prof_early])]
                                    entrants = []
                                    for idx in order:
                                        p_est = 1.0 / (len(entrants) + 1)
                                        if p_est * (b_early - c_win[idx]) - (1.0 - p_est) * c_lose[idx] > 0.0:
                                            entrants.append(idx)
                                    if entrants:
                                        win_idx = int(entrants[0])
                                        submitted = True
                                        win_cost = float(c_win[win_idx])
                                        losers_cost = float(sum((c_lose[e] for e in entrants if e != win_idx)))
                                        paid = b_early
                                elif len(prof_late) > 0:
                                    order = prof_late[np.argsort(c_win[prof_late])]
                                    entrants = []
                                    for idx in order:
                                        p_est = 1.0 / (len(entrants) + 1)
                                        if p_est * (b_late - c_win[idx]) - (1.0 - p_est) * c_lose[idx] > 0.0:
                                            entrants.append(idx)
                                    if entrants:
                                        if late_drop[l, w]:
                                            wait_miss_cnt += 1
                                            losers_cost = float(sum((c_lose[e] for e in entrants)))
                                        else:
                                            win_idx = int(entrants[0])
                                            submitted = True
                                            win_cost = float(c_win[win_idx])
                                            losers_cost = float(sum((c_lose[e] for e in entrants if e != win_idx)))
                                            paid = b_late
                            if submitted:
                                assert paid <= bal + 1e-12
                                bal = max(0.0, bal - paid)
                                wave_ok_cnt += 1
                                sponsor_sum += paid
                            else:
                                alive = False
                            resource_sum += win_cost + losers_cost
                        if alive:
                            surv_cnt += 1
                    seed_surv.append(surv_cnt / lifetimes_per_seed)
                    seed_wave_ok.append(wave_ok_cnt / (lifetimes_per_seed * waves))
                    seed_sponsor.append(sponsor_sum / lifetimes_per_seed)
                    seed_total_res.append(resource_sum / lifetimes_per_seed)
                    seed_exhaust.append(exhaust_cnt / (lifetimes_per_seed * waves))
                    seed_wait_miss.append(wait_miss_cnt / (lifetimes_per_seed * waves))
                s_arr = np.array(seed_surv)
                w_arr = np.array(seed_wave_ok)
                sp_arr = np.array(seed_sponsor)
                tr_arr = np.array(seed_total_res)
                rows.append({'gas_profile': gname, 'fee_regime': fname, 'mechanism': mech, 'seeds': seeds, 'lifetimes_per_seed': lifetimes_per_seed, 'waves': waves, 'budget_ETH': budget_0, 'lifetime_survival_mean': round(float(s_arr.mean()), 5), 'lifetime_survival_std': round(float(s_arr.std(ddof=1)), 5), 'wave_success_mean': round(float(w_arr.mean()), 5), 'sponsor_ETH_per_artifact': round(float(sp_arr.mean()), 6), 'total_resource_ETH_per_artifact': round(float(tr_arr.mean()), 6), 'cost_per_surviving_ETH': round(float(tr_arr.mean() / max(1e-09, s_arr.mean())), 6), 'budget_exhaust_wave_frac': round(float(np.mean(seed_exhaust)), 5), 'strategic_wait_miss_frac': round(float(np.mean(seed_wait_miss)), 5)})
    out_path = out_dir / 'market_dynamic.csv'
    with out_path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f'Wrote {len(rows)} rows to {out_path}')
if __name__ == '__main__':
    run(Path(sys.argv[1]))
