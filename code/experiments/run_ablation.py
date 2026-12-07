from __future__ import annotations
from experiments._io import write_csv
from experiments.run_simulation import ABLATION_RULES, pct
from rec.config import simulation_params
from sim.events import ScenarioParams
from sim.run import loss_probability

def main() -> None:
    cfg = simulation_params()
    base = dict(waves=cfg['waves_default'], attack_prob=cfg['attack_prob'], reorg_tail=cfg['reorg_tail'], split_minority=cfg['split_minority'], eps_fin=cfg['eps_fin'], finality_depth=cfg['finality_depth'], window_slots=cfg['window_slots'])
    params = ScenarioParams(d_cap=8, split_prob=0.05, **base)
    res = loss_probability(ABLATION_RULES, params, cfg['trials'], cfg['seed'], 'economics')
    rows = [{'variant': r, 'loss_pct': pct(v['loss']), 'ci_lo_pct': pct(v['ci_lo']), 'ci_hi_pct': pct(v['ci_hi']), 'trials': v['trials']} for (r, v) in res.items()]
    write_csv('sim_ablation_authoritative.csv', rows)
if __name__ == '__main__':
    main()
