from __future__ import annotations
from math import erf, log, sqrt
from experiments._io import write_csv
SIGMA = 0.5
RATIOS = [0.2, 0.5, 0.8, 1.0, 1.5, 2, 3, 5, 10]
NS = [1, 3, 10, 50, 100]

def F(b: float) -> float:
    return 0.0 if b <= 0 else 0.5 * (1 + erf(log(b) / (SIGMA * sqrt(2))))

def main() -> None:
    rows = []
    for r in RATIOS:
        row = {'ratio': r, 'sigma': SIGMA, 'median_cost': 1.0}
        for n in NS:
            row[f'success_pct_n{n}'] = round(100 * (1 - (1 - F(r)) ** n), 3)
        rows.append(row)
    write_csv('success_model_authoritative.csv', rows)
if __name__ == '__main__':
    main()
