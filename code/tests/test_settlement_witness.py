from dataclasses import replace
import pytest
from rec.settlement import Promotion, Witness, historical_verdict

@pytest.mark.parametrize('case,expected', [('both finalized', 'valid'), ('pending orphan', 'pending'), ('promotion orphan', 'pending'), ('promotion included only', 'pending'), ('stalled', 'pending'), ('source unavailable', 'indeterminate'), ('wrong checkpoint', 'invalid'), ('old predecessor', 'invalid'), ('bad authorization', 'invalid'), ('exclusive deadline', 'invalid'), ('unsupported suite', 'unsupported'), ('later head', 'valid')])
def test_observer(case, expected):
    p = Promotion(b'x', b'old', b'new', b'old', b'new', b'cp', 19)
    w = Witness(frozenset({(b'x', b'cp')}), (p,))
    if case in {'pending orphan', 'promotion orphan', 'promotion included only', 'stalled'}:
        w = replace(w, promotions=(), pending=frozenset() if case == 'pending orphan' else w.pending)
    elif case == 'source unavailable':
        w = None
    elif case == 'wrong checkpoint':
        w = replace(w, pending=frozenset({(b'x', b'other')}))
    elif case == 'old predecessor':
        w = replace(w, promotions=(replace(p, pre_head=b'already-promoted'),))
    elif case == 'exclusive deadline':
        w = replace(w, promotions=(replace(p, first_settlement_slot=20),))
    elif case == 'later head':
        w = replace(w, promotions=(p, Promotion(b'y', b'new', b'later', b'new', b'later', b'cp2', 29)))
    assert historical_verdict(w, b'x', b'old', b'new', (10, 20), case != 'bad authorization', case != 'unsupported suite').value == expected
