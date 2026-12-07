from __future__ import annotations
import math
from typing import Callable, Dict, Iterable, List, Optional, Tuple
from sim.events import ScenarioParams, sample_wave, scenario_rng
from sim.rules import RULES

def wilson(k: int, n: int, z: float=1.96) -> Tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))

def artifact_lost(rules: Iterable[str], outcomes, params: ScenarioParams) -> Dict[str, bool]:
    lost = {r: False for r in rules}
    for o in outcomes:
        for r in rules:
            if not lost[r] and RULES[r](o, params):
                lost[r] = True
        if all(lost.values()):
            break
    return lost

def loss_probability(rules: List[str], params: ScenarioParams, trials: int, master_seed: int, label: str, sample_seq: Optional[Callable]=None) -> Dict[str, dict]:
    rng = scenario_rng(master_seed, label)
    counts = {r: 0 for r in rules}
    for _ in range(trials):
        if sample_seq is None:
            outcomes = [sample_wave(rng, params) for _ in range(params.waves)]
        else:
            outcomes = sample_seq(rng, params)
        lost = artifact_lost(rules, outcomes, params)
        for r in rules:
            counts[r] += lost[r]
    out = {}
    for r in rules:
        (lo, hi) = wilson(counts[r], trials)
        out[r] = {'loss': counts[r] / trials, 'ci_lo': lo, 'ci_hi': hi, 'trials': trials}
    return out

def loss_multiseed(rules: List[str], params: ScenarioParams, trials: int, seeds: Iterable[int], label: str, sample_seq: Optional[Callable]=None) -> Dict[str, dict]:
    per_seed: Dict[str, List[float]] = {r: [] for r in rules}
    seeds = list(seeds)
    for s in seeds:
        res = loss_probability(rules, params, trials, s, f'{label}-s{s}', sample_seq)
        for r in rules:
            per_seed[r].append(res[r]['loss'])
    out = {}
    for r in rules:
        vals = per_seed[r]
        n = len(vals)
        mean = sum(vals) / n
        var = sum(((v - mean) ** 2 for v in vals)) / (n - 1) if n > 1 else 0.0
        out[r] = {'mean': mean, 'std': math.sqrt(var), 'min': min(vals), 'max': max(vals), 'seeds': n, 'trials': trials}
    return out
