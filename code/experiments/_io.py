from __future__ import annotations
import csv
import json
import os
RESULTS = os.path.normpath(os.path.join(os.path.dirname(__file__), '..', 'results'))

def path(name: str) -> str:
    os.makedirs(RESULTS, exist_ok=True)
    return os.path.join(RESULTS, name)

def write_csv(name: str, rows: list) -> str:
    p = path(name)
    with open(p, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f'wrote {p} ({len(rows)} rows)')
    return p

def write_json(name: str, obj) -> str:
    p = path(name)
    with open(p, 'w', encoding='utf-8') as f:
        json.dump(obj, f, indent=2)
    print(f'wrote {p}')
    return p

def read_json(name: str):
    with open(path(name), 'r', encoding='utf-8') as f:
        return json.load(f)
