from __future__ import annotations
import sys
import time
from functools import partial
from experiments._io import write_csv, write_json
from rec.config import simulation_params
from sim.events import ScenarioParams, StormParams, sample_correlated_sequence
from sim.run import loss_multiseed, loss_probability
SWEEP_RULES = ['rule R', 'inclusion k=1', 'inclusion k=6', 'inclusion k=32', 'inclusion k=6 retry']
SCENARIO_RULES = SWEEP_RULES + ['inclusion k=1 retry', 'inclusion k=32 retry']
ABLATION_RULES = ['inclusion k=1', 'inclusion k=6', 'minimal finalized inclusion', 'rule R', 'altruistic (B7)', 'endowed (B8)']

def pct(x: float) -> float:
    return round(100 * x, 3)

def main(quick: bool=False) -> None:
    cfg = simulation_params()
    seed = cfg['seed']
    trials = 2000 if quick else cfg['trials']
    trials_heavy = 1000 if quick else cfg['trials_heavy']
    base = dict(waves=cfg['waves_default'], attack_prob=cfg['attack_prob'], reorg_tail=cfg['reorg_tail'], split_minority=cfg['split_minority'], eps_fin=cfg['eps_fin'], finality_depth=cfg['finality_depth'], window_slots=cfg['window_slots'])
    t0 = time.time()
    rows = []
    for d in [1, 2, 4, 8, 16, 32]:
        p = ScenarioParams(d_cap=d, split_prob=0.05, **base)
        res = loss_probability(SWEEP_RULES, p, trials, seed, f'sweep-d{d}')
        for (r, v) in res.items():
            rows.append({'sweep': 'd', 'd': d, 'p': 0.05, 'rule': r, 'loss_pct': pct(v['loss']), 'ci_lo_pct': pct(v['ci_lo']), 'ci_hi_pct': pct(v['ci_hi']), 'trials': v['trials']})
    for sp in [0.0, 0.01, 0.05, 0.1, 0.2, 0.3]:
        p = ScenarioParams(d_cap=8, split_prob=sp, **base)
        res = loss_probability(SWEEP_RULES, p, trials, seed, f'sweep-p{sp}')
        for (r, v) in res.items():
            rows.append({'sweep': 'p', 'd': 8, 'p': sp, 'rule': r, 'loss_pct': pct(v['loss']), 'ci_lo_pct': pct(v['ci_lo']), 'ci_hi_pct': pct(v['ci_hi']), 'trials': v['trials']})
    write_csv('sim_loss_authoritative.csv', rows)
    rows = []
    for (label, d, sp) in [('reorg d=2, p=0.05', 2, 0.05), ('reorg d=8, p=0.05', 8, 0.05), ('split p=0.30, d=8', 8, 0.3)]:
        p = ScenarioParams(d_cap=d, split_prob=sp, **base)
        res = loss_probability(SCENARIO_RULES, p, trials, seed, f'scenario-{label}')
        for (r, v) in res.items():
            rows.append({'scenario': label, 'rule': r, 'loss_pct': pct(v['loss']), 'ci_lo_pct': pct(v['ci_lo']), 'ci_hi_pct': pct(v['ci_hi']), 'trials': v['trials']})
    write_csv('sim_scenarios_authoritative.csv', rows)
    rows = []
    for T in cfg['horizon_grid']:
        b = dict(base)
        b['waves'] = T
        p = ScenarioParams(d_cap=8, split_prob=0.05, **b)
        res = loss_probability(['rule R', 'inclusion k=1', 'inclusion k=6'], p, trials_heavy, seed, f'horizon-{T}')
        for (r, v) in res.items():
            rows.append({'T': T, 'rule': r, 'loss_pct': pct(v['loss']), 'ci_lo_pct': pct(v['ci_lo']), 'ci_hi_pct': pct(v['ci_hi']), 'trials': v['trials']})
    write_csv('sim_horizon_authoritative.csv', rows)
    rows = []
    for d in [1, 2, 4, 8, 16, 32]:
        for sp in [0.0, 0.01, 0.05, 0.1, 0.2, 0.3]:
            p = ScenarioParams(d_cap=d, split_prob=sp, **base)
            res = loss_probability(['inclusion k=6', 'rule R'], p, trials_heavy, seed, f'heat-{d}-{sp}')
            rows.append({'d': d, 'p': sp, 'k6_loss_pct': pct(res['inclusion k=6']['loss']), 'ruleR_loss_pct': pct(res['rule R']['loss']), 'trials': trials_heavy})
    write_csv('sim_heatmap_authoritative.csv', rows)
    rows = []
    T = cfg['waves_default']
    for sig in cfg['stall_grid']:
        b = dict(base)
        b['sigma_stall'] = sig
        p = ScenarioParams(d_cap=8, split_prob=0.05, **b)
        res = loss_probability(['rule R'], p, trials, seed, f'stall-{sig}')
        v = res['rule R']
        closed = 1 - ((1 - cfg['eps_fin']) * (1 - sig)) ** T
        rows.append({'sigma_stall': sig, 'loss_pct': pct(v['loss']), 'ci_lo_pct': pct(v['ci_lo']), 'ci_hi_pct': pct(v['ci_hi']), 'closed_form_pct': pct(closed), 'trials': v['trials']})
    write_csv('sim_stall_authoritative.csv', rows)
    p = ScenarioParams(d_cap=8, split_prob=0.05, **base)
    res = loss_probability(['altruistic (B7)', 'endowed (B8)', 'rule R'], p, trials, seed, 'economics')
    rows = [{'rule': r, 'loss_pct': pct(v['loss']), 'ci_lo_pct': pct(v['ci_lo']), 'ci_hi_pct': pct(v['ci_hi']), 'trials': v['trials']} for (r, v) in res.items()]
    write_csv('sim_economics_authoritative.csv', rows)
    p = ScenarioParams(d_cap=8, split_prob=0.05, **base)
    res = loss_probability(ABLATION_RULES, p, trials, seed, 'economics')
    rows = [{'variant': r, 'loss_pct': pct(v['loss']), 'ci_lo_pct': pct(v['ci_lo']), 'ci_hi_pct': pct(v['ci_hi']), 'trials': v['trials']} for (r, v) in res.items()]
    write_csv('sim_ablation_authoritative.csv', rows)
    rows = []
    for eps in cfg['eps_fin_grid']:
        b = dict(base)
        b['eps_fin'] = eps
        p = ScenarioParams(d_cap=8, split_prob=0.05, **b)
        res = loss_probability(['rule R'], p, trials, seed, f'eps-{eps}')
        v = res['rule R']
        rows.append({'eps_fin': eps, 'loss_pct': pct(v['loss']), 'ci_lo_pct': pct(v['ci_lo']), 'ci_hi_pct': pct(v['ci_hi']), 'trials': v['trials']})
    write_csv('sim_eps_sensitivity.csv', rows)
    scfg = cfg.get('storm', {})
    storm = StormParams(**scfg) if scfg else StormParams()
    seq = partial(sample_correlated_sequence, storm=storm)
    rows = []
    for T in [6, 12, 20, 40]:
        b = dict(base)
        b['waves'] = T
        p = ScenarioParams(d_cap=8, split_prob=0.05, **b)
        res = loss_probability(SCENARIO_RULES, p, trials_heavy, seed, f'storm-T{T}', sample_seq=seq)
        for (r, v) in res.items():
            rows.append({'horizon': T, 'rule': r, 'loss_pct': pct(v['loss']), 'ci_lo_pct': pct(v['ci_lo']), 'ci_hi_pct': pct(v['ci_hi']), 'trials': v['trials']})
    write_csv('sim_correlated_authoritative.csv', rows)
    nseeds = 5 if quick else int(cfg.get('multiseed_count', 30))
    seeds = [seed + 7919 * i for i in range(nseeds)]
    ms_rules = ['rule R', 'inclusion k=6 retry', 'inclusion k=32 retry']
    rows = []
    for (model_name, sfn) in [('independent', None), ('correlated', seq)]:
        p = ScenarioParams(d_cap=8, split_prob=0.05, **base)
        res = loss_multiseed(ms_rules, p, trials, seeds, f'ms-{model_name}', sample_seq=sfn)
        for (r, v) in res.items():
            rows.append({'model': model_name, 'rule': r, 'mean_pct': pct(v['mean']), 'std_pct': pct(v['std']), 'min_pct': pct(v['min']), 'max_pct': pct(v['max']), 'seeds': v['seeds'], 'trials': v['trials']})
    write_csv('sim_multiseed_authoritative.csv', rows)
    write_json('sim_params_authoritative.json', {'master_seed': seed, 'trials': trials, 'trials_heavy': trials_heavy, 'base_params': base, 'sweep_rules': SWEEP_RULES, 'scenario_rules': SCENARIO_RULES, 'ablation_rules': ABLATION_RULES, 'retry_model': 'submission slot s_j, confirmation at s_j+k <= L, orphan observed at s_j+k, resubmission at s_j+k+1, L = window_slots; splits unobservable in-window', 'economics_model': {'altruistic_prob': ScenarioParams(d_cap=8, split_prob=0.05, **base).altruistic_prob, 'endowed_prob': ScenarioParams(d_cap=8, split_prob=0.05, **base).endowed_prob, 'interpretation': 'per-window submission availability for B7 and B8 before the shared finality-loss channel'}, 'crn': 'all rules consume identical WaveOutcome sequences', 'storm_model': vars(storm), 'storm_desc': 'two-state calm/storm Markov chain; storms cluster reorg, split, and finality stress across consecutive waves', 'multiseed_count': nseeds, 'multiseed_seeds': seeds, 'quick_mode': quick})
    print(f'simulation done in {time.time() - t0:.0f}s')
if __name__ == '__main__':
    main(quick='--quick' in sys.argv)
