from __future__ import annotations
from bench.crypto_bench import run
from experiments._io import write_csv
from rec.config import benchmark_params

def main() -> None:
    (summary, raw) = run(benchmark_params())
    write_csv('crypto_authoritative.csv', summary)
    write_csv('raw_crypto_timing.csv', raw)
    for r in summary:
        if r['operation'] == 'sign':
            print(f"  {r['algorithm']:<28} pk={r['pk_bytes']:>5} sig={r['sig_bytes']:>6} sign={r['mean_ms']:>10.2f}ms (n={r['n']}, std {r['std_ms']:.2f})")
if __name__ == '__main__':
    main()
