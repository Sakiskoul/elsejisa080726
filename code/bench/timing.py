from __future__ import annotations
import statistics
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional

@dataclass
class TimingStats:
    label: str
    n: int
    mean_ms: float
    median_ms: float
    std_ms: float
    min_ms: float
    max_ms: float
    p95_ms: float
    samples_ms: List[float] = field(repr=False, default_factory=list)

    def row(self) -> dict:
        return {'label': self.label, 'n': self.n, 'mean_ms': round(self.mean_ms, 4), 'median_ms': round(self.median_ms, 4), 'std_ms': round(self.std_ms, 4), 'min_ms': round(self.min_ms, 4), 'max_ms': round(self.max_ms, 4), 'p95_ms': round(self.p95_ms, 4)}

def _p95(sorted_samples: List[float]) -> float:
    if len(sorted_samples) == 1:
        return sorted_samples[0]
    k = 0.95 * (len(sorted_samples) - 1)
    lo = int(k)
    hi = min(lo + 1, len(sorted_samples) - 1)
    return sorted_samples[lo] + (sorted_samples[hi] - sorted_samples[lo]) * (k - lo)

def time_operation(label: str, op: Callable[[int], object], n: int, warmup: int=2, check: Optional[Callable[[int, object], None]]=None) -> TimingStats:
    if n < 1:
        raise ValueError('n must be >= 1')
    for w in range(warmup):
        r = op(-1 - w)
        if check is not None:
            check(-1 - w, r)
    samples: List[float] = []
    for i in range(n):
        t0 = time.perf_counter()
        r = op(i)
        samples.append((time.perf_counter() - t0) * 1000.0)
        if check is not None:
            check(i, r)
    s = sorted(samples)
    return TimingStats(label=label, n=n, mean_ms=statistics.fmean(samples), median_ms=statistics.median(samples), std_ms=statistics.stdev(samples) if n > 1 else 0.0, min_ms=s[0], max_ms=s[-1], p95_ms=_p95(s), samples_ms=samples)
