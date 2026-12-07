from dataclasses import replace
import pytest
from rec import crypto
from rec.scheduling import Decision, admissible, install, upper_quantile

def test_bank_policy():
    d = Decision(b'bank archive', 1, b'', (('A', 10, 60), ('B', 30, 75), ('C', 0, 90)), b'illustrative days', 2, 3, 0)
    assert d.trigger() == 55 and admissible(d, d.message(), 55)
    assert not admissible(d, d.message(), 56)
    (pk, gov) = crypto.keygen('ML-DSA-44')
    try:
        e = replace(d, version=2, parent=d.message(), parties=(('A', 10, 32), ('B', 30, 75), ('C', 0, 90)), effective=15)
        sig = crypto.sign(gov, e.message())
        assert install(d, e, sig, pk, 15) == e and e.trigger() is None
        assert not admissible(e, d.message(), 30)
        for bad in (replace(e, parent=b'unknown'), replace(e, version=1), replace(e, duration=1)):
            with pytest.raises(ValueError):
                install(d, bad, sig, pk, 15)
        for (current, now) in [(d, 14), (e, 16)]:
            with pytest.raises(ValueError):
                install(current, e, sig, pk, now)
        later = replace(e, parties=(('A', 10, 60), ('B', 30, 75), ('C', 0, 90)))
        assert later.trigger() == 55 and (not admissible(later, d.message(), 40))
        assert replace(d, parties=(('A', 10, 60), ('B', 65, 75), ('C', 0, 90))).trigger() is None
        assert upper_quantile([32, 1, 7, 5], 0.75) == 7
    finally:
        gov.free()
