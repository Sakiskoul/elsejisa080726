import hashlib
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from zipfile import ZipFile, ZIP_STORED
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rec import crypto
from rec.encoding import H, lp, sha256, u64
CHUNK = 1024 * 1024
SCHEME = 'ML-DSA-44'

def transcript(z, logical, policy):
    yield (lp(b'REC-content-handoff-1') + lp(b'sha256') + lp(b'sha384') + lp(logical) + lp(policy))
    for member in ('original', 'old-evidence'):
        yield u64(z.getinfo(member).file_size)
        with z.open(member) as f:
            while (buf := f.read(CHUNK)):
                yield buf

def verify(bundle, pins):
    obj = json.loads(Path(pins).read_text())
    with ZipFile(bundle) as z:
        hand = json.loads(z.read('handoff'))
        raw = lambda k: bytes.fromhex(obj[k])
        h = hashlib.sha256()
        with z.open('original') as f:
            while (buf := f.read(CHUNK)):
                h.update(buf)
        ev = z.read('old-evidence')
        if H('REC-old-deposit', raw('logical'), h.digest(), ev, raw('pk'), raw('policy')) != raw('old'):
            return False
        with subprocess.Popen(['openssl', 'dgst', '-sha384', '-binary'], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
            for block in transcript(z, raw('logical'), raw('policy')):
                p.stdin.write(block)
            p.stdin.close()
            d = p.stdout.read()
            if p.wait() != 0:
                raise RuntimeError('openssl')
        m = H('REC-content-renewal-1', raw('logical'), raw('old'), raw('policy'), d)
        sig = bytes.fromhex(hand['sig'])
        return obj['settled'] < obj['retired'] and hand['new'] == d.hex() and (H('REC-pinned-handoff', m, sig) == raw('new')) and crypto.verify(SCHEME, m, sig, raw('pk'))

def main(out):
    results = []
    for size in (1024, CHUNK, 100 * CHUNK):
        (logical, policy) = (b'archive:item:01', sha256(b'handoff policy'))
        (pk, key) = crypto.keygen(SCHEME)
        try:
            with tempfile.TemporaryDirectory() as td:
                zpath = Path(td) / 'transfer.zip'
                pins = Path(td) / 'pins.json'
                oldhash = hashlib.sha256()
                piece = b'A' * min(CHUNK, size)
                ev = b'synthetic historical evidence'
                with ZipFile(zpath, 'w', compression=ZIP_STORED) as z:
                    with z.open('original', 'w') as f:
                        for _ in range(size // len(piece)):
                            f.write(piece)
                            oldhash.update(piece)
                    z.writestr('old-evidence', ev)
                old = H('REC-old-deposit', logical, oldhash.digest(), ev, pk, policy)
                with ZipFile(zpath, 'a', compression=ZIP_STORED) as z:
                    nh = hashlib.sha384()
                    for part in transcript(z, logical, policy):
                        nh.update(part)
                    new = nh.digest()
                    assert new != hashlib.sha384(oldhash.digest()).digest()
                    m = H('REC-content-renewal-1', logical, old, policy, new)
                    sig = crypto.sign(key, m)
                    z.writestr('handoff', json.dumps(dict(new=new.hex(), sig=sig.hex())))
                obj = dict(logical=logical.hex(), policy=policy.hex(), old=old.hex(), pk=pk.hex(), new=H('REC-pinned-handoff', m, sig).hex(), settled=9, retired=10)
                pins.write_text(json.dumps(obj))
                start = time.perf_counter()
                subprocess.run([sys.executable, __file__, 'verify', str(zpath), str(pins)], check=True)
                elapsed = time.perf_counter() - start
                for (field, value) in (('settled', 10), ('old', '00' * 32), ('logical', '00'), ('new', '00' * 32)):
                    pins.write_text(json.dumps({**obj, field: value}))
                    assert not verify(zpath, pins)
                results.append(dict(payload=size, archive=zpath.stat().st_size, restore_seconds=elapsed, tested_negative=['late', 'wrong old pin', 'wrong logical ID', 'wrong successor pin'], timing='one fresh auditor process including startup', external_pins=True))
        finally:
            key.free()
    Path(out).write_text(json.dumps(results, indent=2))
if __name__ == '__main__':
    if sys.argv[1] == 'verify':
        if not verify(*sys.argv[2:]):
            raise SystemExit(1)
    else:
        main(sys.argv[1])
