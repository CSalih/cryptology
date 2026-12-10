from abc import ABC, abstractmethod


class Hash(ABC):
    @abstractmethod
    def hash(self, data: bytes) -> bytes:
        """Hashes raw bytes and returns the raw digest bytes."""
