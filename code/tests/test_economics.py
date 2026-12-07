from sim.economics import RaceCosts, duplicate_utility, losing_race_waste, losing_race_waste_bound, participates, race_expected_utility

def test_one_profitable_relayer_participates():
    costs = RaceCosts(c_win=10.0, c_loss=0.0, c_dup=1.0, rho=0.5)
    assert participates(bounty=11.0, win_probability=1.0, costs=costs)

def test_multiple_profitable_relayer_race_uses_win_probability():
    costs = RaceCosts(c_win=10.0, c_loss=4.0, c_dup=1.0, rho=0.0)
    assert race_expected_utility(30.0, 0.5, costs) == 8.0
    assert participates(30.0, 0.5, costs)

def test_same_block_duplicate_is_negative_utility():
    costs = RaceCosts(c_win=10.0, c_loss=4.0, c_dup=1.25)
    assert duplicate_utility(costs) == -1.25

def test_high_loser_cost_blocks_participation():
    costs = RaceCosts(c_win=10.0, c_loss=30.0, c_dup=1.0)
    assert not participates(bounty=30.0, win_probability=0.25, costs=costs)

def test_bounty_threshold_below_and_above():
    costs = RaceCosts(c_win=10.0, c_loss=6.0, c_dup=1.0, rho=1.0)
    assert not participates(bounty=18.0, win_probability=0.5, costs=costs)
    assert participates(bounty=19.0, win_probability=0.5, costs=costs)

def test_losing_waste_bound_matches_distinct_contenders():
    losses = [4.0, 5.0, 6.0]
    assert losing_race_waste(losses) == 15.0
    assert losing_race_waste(losses) <= losing_race_waste_bound(3, 6.0)
