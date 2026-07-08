# Renewable Evidence Chains core artifact

This repository is a compact source snapshot for the JISA submission "Renewable Evidence Chains: Fork-Safe, Economically-Sustained Long-Term Verifiability Across Post-Quantum Migration Waves".

Included:

- `code/rec`: canonical REC evidence objects, messages, encoding, and verifier logic.
- `code/sim`: Monte Carlo ledger, reorganization, split, finality, and relayer-economics model.
- `code/baselines`: REC, ERS-style, XMLERS-style, BLTTS-style, and OpenTimestamps-style baseline implementations.
- `code/bench`: cryptographic timing harnesses.
- `code/experiments`: paper-facing experiment runners.
- `code/contracts`: core `RenewBountyV3` registry and demo checkpoint source.
- `code/config/experiment.yaml`: shared experiment configuration.

Omitted intentionally: tests, legacy scripts, generated results, generated figures, LaTeX files, virtual environments, node modules, cache directories, old contract revisions, and deployment logs.

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
cd code
python -m experiments.run_simulation --quick
python -m experiments.run_ablation
```

The runners create fresh outputs under `code/results/`, which is ignored by Git in this compact repository.

## License

MIT. See `LICENSE`.
