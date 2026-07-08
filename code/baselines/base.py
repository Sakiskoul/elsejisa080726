from __future__ import annotations
from abc import ABC, abstractmethod
from typing import List, Tuple

class EvidenceScheme(ABC):
    name: str = 'abstract'

    @abstractmethod
    def build(self, artifact: bytes) -> None:
        ...

    @abstractmethod
    def renew(self, wave_index: int) -> None:
        ...

    @abstractmethod
    def verify(self) -> bool:
        ...

    @abstractmethod
    def serialize(self) -> bytes:
        ...

    def evidence_size(self) -> int:
        return len(self.serialize())

    @abstractmethod
    def size_breakdown(self) -> List[Tuple[str, int, str]]:
        pass

    @abstractmethod
    def protocol_metadata(self) -> dict:
        pass

    def free(self) -> None:
        pass
