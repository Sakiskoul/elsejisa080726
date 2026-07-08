from __future__ import annotations
from experiments._io import read_json, write_csv
FEES_GWEI = [1, 5, 15, 30, 100]
SAFETIES = [1, 1.5, 2, 3]

def main() -> None:
    gas = read_json('gas_authoritative.json')['gas']
    succ = gas['successful_two_stage_total']
    rows = []
    for g in FEES_GWEI:
        row = {'baseFee_gwei': g, 'gas_succ': succ}
        for s in SAFETIES:
            row[f'milliETH_s{s}'] = round(succ * g * s / 1000000.0, 3)
        rows.append(row)
    write_csv('bounty_authoritative.csv', rows)
    for r in rows:
        print(r)
if __name__ == '__main__':
    main()
