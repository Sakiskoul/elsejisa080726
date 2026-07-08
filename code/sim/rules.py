from __future__ import annotations
import random
from sim.events import ScenarioParams, WaveOutcome, sample_depth

def rule_r_lost(o: WaveOutcome, p: ScenarioParams) -> bool:
    if o.finality_stalled or o.finality_reverted:
        return True
    return o.reorg_depth >= p.finality_depth

def minimal_finalized_inclusion_lost(o: WaveOutcome, p: ScenarioParams) -> bool:
    return rule_r_lost(o, p)

def inclusion_lost(o: WaveOutcome, p: ScenarioParams, k: int) -> bool:
    if o.attacked and o.reorg_depth >= k:
        return True
    return o.on_minority

def inclusion_retry_lost(o: WaveOutcome, p: ScenarioParams, k: int) -> bool:
    if o.on_minority:
        return True
    if not o.attacked:
        return False
    sub = random.Random(o.attempt_seed)
    slot = 0
    depth = o.reorg_depth
    while True:
        if slot + k > p.window_slots:
            return True
        if depth < k:
            return False
        slot = slot + k + 1
        if slot + k > p.window_slots:
            return True
        depth = sample_depth(sub, p.reorg_tail, p.d_cap) if sub.random() < p.attack_prob else 0

def altruistic_lost(o: WaveOutcome, p: ScenarioParams) -> bool:
    return not o.altruistic_submitted or rule_r_lost(o, p)

def endowed_lost(o: WaveOutcome, p: ScenarioParams) -> bool:
    return not o.endowed_submitted or rule_r_lost(o, p)
RULES = {'rule R': rule_r_lost, 'minimal finalized inclusion': minimal_finalized_inclusion_lost, 'inclusion k=1': lambda o, p: inclusion_lost(o, p, 1), 'inclusion k=6': lambda o, p: inclusion_lost(o, p, 6), 'inclusion k=32': lambda o, p: inclusion_lost(o, p, 32), 'inclusion k=1 retry': lambda o, p: inclusion_retry_lost(o, p, 1), 'inclusion k=6 retry': lambda o, p: inclusion_retry_lost(o, p, 6), 'inclusion k=32 retry': lambda o, p: inclusion_retry_lost(o, p, 32), 'altruistic (B7)': altruistic_lost, 'endowed (B8)': endowed_lost}

def rule_lost(name: str, o: WaveOutcome, p: ScenarioParams) -> bool:
    return RULES[name](o, p)
