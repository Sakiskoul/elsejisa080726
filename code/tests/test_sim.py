import math
import pytest
from functools import partial
from sim.events import ScenarioParams, StormParams, sample_correlated_sequence, sample_wave, scenario_rng
from sim.rules import RULES, inclusion_retry_lost
from sim.run import loss_multiseed, loss_probability

def _params(**kw):
    base = dict(d_cap=8, split_prob=0.05, waves=6, attack_prob=1.0, reorg_tail=0.5, split_minority=0.5, eps_fin=0.0001, sigma_stall=0.0, finality_depth=64, window_slots=128)
    base.update(kw)
    return ScenarioParams(**base)

def test_deterministic_seed():
    a = loss_probability(['rule R', 'inclusion k=6'], _params(), 2000, 1, 'x')
    b = loss_probability(['rule R', 'inclusion k=6'], _params(), 2000, 1, 'x')
    assert a == b
    c = loss_probability(['rule R'], _params(), 2000, 1, 'y')
    assert c['rule R'] != a['rule R']

def test_common_random_numbers_across_rules():
    res = loss_probability(['inclusion k=6', 'inclusion k=32'], _params(), 4000, 2, 'crn')
    assert res['inclusion k=32']['loss'] <= res['inclusion k=6']['loss']

def test_rule_r_closed_form():
    (eps, T) = (0.01, 6)
    res = loss_probability(['rule R'], _params(eps_fin=eps, split_prob=0.0), 20000, 3, 'closed-r')
    expected = 1 - (1 - eps) ** T
    assert abs(res['rule R']['loss'] - expected) < 4 * math.sqrt(expected * (1 - expected) / 20000)

def test_minimal_finalized_inclusion_matches_finality_channel():
    rules = ['rule R', 'minimal finalized inclusion']
    res = loss_probability(rules, _params(), 5000, 31, 'minimal-finalized')
    assert res['minimal finalized inclusion'] == res['rule R']

def test_stall_closed_form():
    (eps, sig, T) = (0.0001, 0.02, 6)
    res = loss_probability(['rule R'], _params(eps_fin=eps, sigma_stall=sig), 20000, 4, 'closed-stall')
    expected = 1 - ((1 - eps) * (1 - sig)) ** T
    assert abs(res['rule R']['loss'] - expected) < 4 * math.sqrt(expected * (1 - expected) / 20000)

def test_split_only_closed_form():
    (p, q, T) = (0.2, 0.5, 6)
    res = loss_probability(['inclusion k=6'], _params(attack_prob=0.0, split_prob=p), 20000, 5, 'closed-split')
    expected = 1 - (1 - p * q) ** T
    assert abs(res['inclusion k=6']['loss'] - expected) < 4 * math.sqrt(expected * (1 - expected) / 20000)

def test_realized_depth_not_capability():
    res = loss_probability(['inclusion k=6'], _params(d_cap=2, split_prob=0.0), 5000, 6, 'cap')
    assert res['inclusion k=6']['loss'] == 0.0

def test_retry_single_attempt_window_matches_no_retry():
    p = _params(window_slots=6)
    rng = scenario_rng(7, 'retry-window')
    for _ in range(500):
        o = sample_wave(rng, p)
        assert inclusion_retry_lost(o, p, 6) == RULES['inclusion k=6'](o, p)

def test_retry_repairs_reorgs_not_splits():
    res = loss_probability(['inclusion k=6', 'inclusion k=6 retry'], _params(d_cap=8, split_prob=0.3), 8000, 8, 'retry')
    assert res['inclusion k=6 retry']['loss'] < res['inclusion k=6']['loss']
    floor = 1 - (1 - 0.3 * 0.5) ** 6
    assert res['inclusion k=6 retry']['loss'] >= floor - 4 * math.sqrt(floor * (1 - floor) / 8000)

def test_correlated_sequence_length_and_determinism():
    p = _params()
    storm = StormParams()
    a = sample_correlated_sequence(scenario_rng(11, 'cor'), p, storm)
    b = sample_correlated_sequence(scenario_rng(11, 'cor'), p, storm)
    assert len(a) == p.waves and a == b

def test_correlated_reduces_to_independent_when_no_storm():
    p = _params(split_prob=0.05)
    inert = StormParams(p_enter=1.0, p_stay=1.0, split_prob_storm=p.split_prob, reorg_tail_storm=p.reorg_tail, d_cap_storm=p.d_cap, eps_fin_storm=p.eps_fin, sigma_stall_storm=p.sigma_stall)
    seq = partial(sample_correlated_sequence, storm=inert)
    ind = loss_probability(['inclusion k=6'], p, 6000, 12, 'eq')
    cor = loss_probability(['inclusion k=6'], p, 6000, 12, 'eq', sample_seq=seq)
    assert abs(ind['inclusion k=6']['loss'] - cor['inclusion k=6']['loss']) < 0.03

def test_correlated_storm_raises_baseline_loss():
    p = _params(split_prob=0.05)
    storm = StormParams()
    seq = partial(sample_correlated_sequence, storm=storm)
    ind = loss_probability(['inclusion k=6 retry'], p, 8000, 13, 'st')
    cor = loss_probability(['inclusion k=6 retry'], p, 8000, 13, 'st', sample_seq=seq)
    assert cor['inclusion k=6 retry']['loss'] >= ind['inclusion k=6 retry']['loss']

def test_multiseed_reports_spread():
    p = _params()
    res = loss_multiseed(['rule R', 'inclusion k=6 retry'], p, 2000, [1, 2, 3, 4, 5], 'ms')
    for r in res:
        assert res[r]['min'] <= res[r]['mean'] <= res[r]['max']
        assert res[r]['std'] >= 0.0 and res[r]['seeds'] == 5
