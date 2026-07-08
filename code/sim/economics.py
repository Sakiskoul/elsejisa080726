from __future__ import annotations
from dataclasses import dataclass

@dataclass(frozen=True)
class RaceCosts:
    c_win: float
    c_loss: float
    c_dup: float
    rho: float = 0.0

def race_expected_utility(bounty: float, win_probability: float, costs: RaceCosts) -> float:
    if not 0.0 <= win_probability <= 1.0:
        raise ValueError('win_probability must be in [0,1]')
    return win_probability * (bounty - costs.c_win) - (1.0 - win_probability) * costs.c_loss - costs.rho

def participates(bounty: float, win_probability: float, costs: RaceCosts) -> bool:
    return race_expected_utility(bounty, win_probability, costs) > 0.0

def duplicate_utility(costs: RaceCosts) -> float:
    return -costs.c_dup

def losing_race_waste(loss_costs: list[float]) -> float:
    if any((c < 0 for c in loss_costs)):
        raise ValueError('loss costs must be non-negative')
    return sum(loss_costs)

def losing_race_waste_bound(num_losers: int, c_loss_max: float) -> float:
    if num_losers < 0 or c_loss_max < 0:
        raise ValueError('bound inputs must be non-negative')
    return num_losers * c_loss_max
