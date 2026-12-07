from __future__ import annotations
import random
from dataclasses import dataclass

@dataclass(frozen=True)
class ScenarioParams:
    d_cap: int
    split_prob: float
    waves: int = 6
    attack_prob: float = 1.0
    reorg_tail: float = 0.5
    split_minority: float = 0.5
    eps_fin: float = 0.0001
    sigma_stall: float = 0.0
    finality_depth: int = 64
    window_slots: int = 128
    altruistic_prob: float = 0.6
    endowed_prob: float = 0.999

@dataclass(frozen=True)
class WaveOutcome:
    attacked: bool
    reorg_depth: int
    split: bool
    on_minority: bool
    finality_reverted: bool
    finality_stalled: bool
    altruistic_submitted: bool
    endowed_submitted: bool
    attempt_seed: int

@dataclass(frozen=True)
class StormParams:
    p_enter: float = 0.1
    p_stay: float = 0.6
    split_prob_storm: float = 0.3
    reorg_tail_storm: float = 0.8
    d_cap_storm: int = 64
    eps_fin_storm: float = 0.005
    sigma_stall_storm: float = 0.02

def sample_depth(rng: random.Random, tail: float, cap: int) -> int:
    depth = 1
    while depth < cap and rng.random() < tail:
        depth += 1
    return depth

def sample_wave(rng: random.Random, p: ScenarioParams) -> WaveOutcome:
    attacked = rng.random() < p.attack_prob
    depth = sample_depth(rng, p.reorg_tail, p.d_cap) if attacked else 0
    split = rng.random() < p.split_prob
    on_minority = split and rng.random() < p.split_minority
    return WaveOutcome(attacked=attacked, reorg_depth=depth, split=split, on_minority=on_minority, finality_reverted=rng.random() < p.eps_fin, finality_stalled=rng.random() < p.sigma_stall, altruistic_submitted=rng.random() < p.altruistic_prob, endowed_submitted=rng.random() < p.endowed_prob, attempt_seed=rng.getrandbits(48))

def sample_correlated_sequence(rng: random.Random, p: ScenarioParams, storm: StormParams) -> list:
    outcomes = []
    in_storm = False
    for _ in range(p.waves):
        in_storm = rng.random() < storm.p_stay if in_storm else rng.random() < storm.p_enter
        if in_storm:
            (attack_prob, reorg_tail, d_cap) = (1.0, storm.reorg_tail_storm, storm.d_cap_storm)
            (split_prob, eps_fin, sigma_stall) = (storm.split_prob_storm, storm.eps_fin_storm, storm.sigma_stall_storm)
        else:
            (attack_prob, reorg_tail, d_cap) = (p.attack_prob, p.reorg_tail, p.d_cap)
            (split_prob, eps_fin, sigma_stall) = (p.split_prob, p.eps_fin, p.sigma_stall)
        attacked = rng.random() < attack_prob
        depth = sample_depth(rng, reorg_tail, d_cap) if attacked else 0
        split = rng.random() < split_prob
        on_minority = split and rng.random() < p.split_minority
        outcomes.append(WaveOutcome(attacked=attacked, reorg_depth=depth, split=split, on_minority=on_minority, finality_reverted=rng.random() < eps_fin, finality_stalled=rng.random() < sigma_stall, altruistic_submitted=rng.random() < p.altruistic_prob, endowed_submitted=rng.random() < p.endowed_prob, attempt_seed=rng.getrandbits(48)))
    return outcomes

def scenario_rng(master_seed: int, label: str) -> random.Random:
    import hashlib
    digest = hashlib.sha256(f'{master_seed}|{label}'.encode()).digest()
    return random.Random(int.from_bytes(digest[:8], 'big'))
