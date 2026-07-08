from __future__ import annotations
import os
from functools import lru_cache
import yaml
from rec.models import ChainContext, WaveSpec
_CFG_PATH = os.path.join(os.path.dirname(__file__), '..', 'config', 'experiment.yaml')

@lru_cache(maxsize=None)
def load() -> dict:
    with open(_CFG_PATH, 'r', encoding='utf-8') as f:
        return yaml.safe_load(f)

def chain_context(configuration: str='headline') -> ChainContext:
    cfg = load()
    ctx = cfg['context']
    waves = tuple((WaveSpec(index=w['index'], algorithm=w['algorithm'], family=w['family'], alpha=w['alpha'], beta=w['beta'], measured_headline=w['measured_headline'], experimental=w['experimental']) for w in cfg['configurations'][configuration]['waves']))
    return ChainContext(chain_id=ctx['chain_id'], registry=ctx['registry'].encode('ascii'), policy_id=ctx['policy_id'].encode('ascii'), waves=waves)

def evaluation_context(lifetime_waves: int=6, configuration: str='headline') -> ChainContext:
    base = chain_context(configuration).waves
    ctx = load()['context']
    waves = tuple((WaveSpec(index=i, algorithm=base[i % len(base)].algorithm, family=base[i % len(base)].family, alpha=1000 * i, beta=1000 * (i + 2), measured_headline=base[i % len(base)].measured_headline, experimental=base[i % len(base)].experimental) for i in range(lifetime_waves)))
    return ChainContext(chain_id=ctx['chain_id'], registry=ctx['registry'].encode('ascii'), policy_id=ctx['policy_id'].encode('ascii'), waves=waves)

def simulation_params() -> dict:
    return dict(load()['simulation'])

def benchmark_params() -> dict:
    return dict(load()['benchmark'])

def batching_params() -> dict:
    return dict(load()['batching'])
