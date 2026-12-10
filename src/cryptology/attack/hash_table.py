from dataclasses import dataclass
from typing import Callable, Sequence

from cryptology.hash import Hash


def make_password_reducer(candidates: Sequence[str]) -> Callable[[bytes], str]:
    """Maps a digest to a candidate password string from `candidates`."""
    if not candidates:
        raise ValueError("candidates must not be empty")
    ordered_bytes = [pw.encode("utf-8") for pw in sorted(candidates)]
    count = len(candidates)

    def reduce_digest(digest: bytes) -> bytes:
        idx = int.from_bytes(digest, "big") % count
        return ordered_bytes[idx]

    return reduce_digest


@dataclass
class LookupTable:
    hasher: Hash
    """The hash function used to generate the hashes in the table."""
    reducer_fn: Callable[[bytes], bytes]
    """The function used to reduce a hash to a candidate password."""
    chain_len: int
    """The number of iterations used to generate the chains in the table."""
    hash_table: dict[str, str]
    """The hash as key and message as value."""

    def find_message(self, target_hash: bytes) -> str | None:
        """Finds a matching password for `target_hash`, or returns None."""
        current_digest = target_hash
        for _ in range(self.chain_len + 1):
            start_point = self.hash_table.get(current_digest.hex())
            if start_point:
                message = self._replay_from_starting_point(start_point, target_hash)
                if message:
                    return message
            current_digest = self.hasher.hash(self.reducer_fn(current_digest))

        return None

    def _replay_from_starting_point(self, start_point: str, target_hash: bytes) -> str | None:
        current_bytes = start_point.encode("utf-8")

        for _ in range(self.chain_len + 1):
            current_digest = self.hasher.hash(current_bytes)
            if current_digest == target_hash:
                return current_bytes.decode("utf-8")
            current_bytes = self.reducer_fn(current_digest)

        return None

    def get_table(self) -> dict[str, str]:
        """Returns the hash table as a dictionary."""
        return self.hash_table


class TableBuilder:
    def __init__(
        self,
        hasher: Hash,
        candidates: Sequence[str],
        reducer_fn: Callable[[bytes], bytes] | None = None,
    ) -> None:
        if not candidates:
            raise ValueError("candidates must not be empty")
        self.hasher = hasher
        self.candidates = sorted(candidates)
        self.reducer_fn = reducer_fn or make_password_reducer(self.candidates)

    def build(self, starting_points: Sequence[str], chain_len: int = 10) -> LookupTable:
        """
        Builds a LookupTable mapping each chain's final hash to its starting message.
        starting_points: The initial messages (e.g. passwords) to start the chains from.
        chain_len: The number of iterations to perform for each chain.
        """
        if not starting_points:
            raise ValueError("starting_points must not be empty")
        if chain_len < 1:
            raise ValueError("chain_len must be at least 1")

        hash_table: dict[str, str] = {}

        for start_point in starting_points:
            current_point = start_point.encode("utf-8")
            for _ in range(chain_len):
                digest = self.hasher.hash(current_point)
                current_point = self.reducer_fn(digest)

            final_digest = self.hasher.hash(current_point)
            hash_table[final_digest.hex()] = start_point

        return LookupTable(
            hasher=self.hasher,
            reducer_fn=self.reducer_fn,
            chain_len=chain_len,
            hash_table=hash_table,
        )
