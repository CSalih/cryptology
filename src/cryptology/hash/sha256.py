from typing import Callable

from cryptography.hazmat.primitives import hashes

from .base import Hash


class SHA256(Hash):
    def hash(self, data: bytes) -> bytes:
        digest = hashes.Hash(hashes.SHA256())
        digest.update(data)
        return digest.finalize()
