# Renewable Evidence Chains

Reference implementation, smart contracts, and experiment scripts for *Renewable Evidence Chains: Fork-Safe, Economically-Sustained Long-Term Verifiability Across Post-Quantum Migration Waves*.

## Layout

- `code/rec`: REC evidence objects, custody profiles, versioned policy scheduling, domain-separated messages, settlement semantics, and verification.
- `code/sim`: Monte Carlo ledger, reorganization, split, finality, and relayer-economics simulation modules.
- `code/baselines`: REC, ERS, XMLERS, BLTTS, and OpenTimestamps baseline modules.
- `code/bench`: cryptographic timing harnesses.
- `code/contracts`: Solidity contracts (`RenewBountyV3`, `AttestedRenewalVerifier`, `BatchLeafPilot`, `DemoCheckpointSource`, `TestRenewalVerifier`, `MaliciousReceiver`).
- `code/evm-node`: EVM gas, behavioral test, and attested verification scripts.
- `code/experiments`: experiment runners for survivability, batching, custody, policy scheduling, market dynamics, and QBFT auditing.
- `code/tests`: automated unit test suite.
- `code/config/experiment.yaml`: experiment configuration.

## Setup

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt
pytest code/tests
```

## License

MIT. See `LICENSE`.
