from dataclasses import dataclass
from math import ceil
from rec.encoding import Fixed, H, u32, u64
from rec.scoped import valid

@dataclass(frozen=True)
class Decision:
    context: bytes
    version: int
    parent: bytes
    parties: tuple[tuple[str, int, int], ...]
    model: bytes
    duration: int
    margin: int
    effective: int

    def message(self):
        names = [p[0] for p in self.parties]
        if not names or names != sorted(set(names)) or self.margin <= 0 or (not self.model) or (self.duration <= 0):
            raise ValueError('invalid decision')
        return H('REC-governance-1', self.context, Fixed(u32(self.version)), self.parent, self.model, Fixed(u64(self.duration)), Fixed(u64(self.margin)), Fixed(u64(self.effective)), *(H(name, Fixed(u64(a)), Fixed(u64(d))) for (name, a, d) in self.parties))

    def trigger(self):
        self.message()
        earliest = max(self.effective, max((a for (_, a, _) in self.parties)))
        latest = min((d for (_, _, d) in self.parties)) - self.duration - self.margin
        return latest if latest >= earliest else None

def install(current, update, signature, governor, now):
    if update.context != current.context or update.version != current.version + 1 or update.parent != current.message() or (not current.effective <= update.effective <= now) or (not valid(governor, update.message(), signature)):
        raise ValueError('unauthenticated or stale update')
    return update

def admissible(current, signed_policy, now):
    trigger = current.trigger()
    return trigger is not None and signed_policy == current.message() and (max(current.effective, max((a for (_, a, _) in current.parties))) <= now <= trigger)

def upper_quantile(values, probability):
    if not values or not 0 < probability <= 1:
        raise ValueError('empty calibration or invalid probability')
    return sorted(values)[ceil(probability * len(values)) - 1]
