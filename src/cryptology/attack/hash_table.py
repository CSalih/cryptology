import inspect
from dataclasses import dataclass
from typing import TypeAlias, Callable, Sequence

from cryptology import math
from cryptology.hash import Hash


HashFn: TypeAlias = Hash
ReducerFn: TypeAlias = Callable[[bytes, int], bytes]
HashTable: TypeAlias = dict[str, str]


def make_single_reducer(candidates: Sequence[str]) -> ReducerFn:
    """Maps a digest to a candidate password string from `candidates`."""
    if not candidates:
        raise ValueError("candidates must not be empty")
    ordered_bytes = [pw.encode("utf-8") for pw in sorted(candidates)]
    count = len(candidates)

    def reduce_digest(digest: bytes, _: int) -> bytes:
        idx = int.from_bytes(digest, "big") % count
        return ordered_bytes[idx]

    return reduce_digest


def make_rainbow_reducer(candidates: Sequence[str]) -> ReducerFn:
    """Maps `(digest, step)` to UTF-8 bytes of a candidate password using step-specific mixing."""
    if not candidates:
        raise ValueError("candidates must not be empty")
    ordered_bytes = [pw.encode("utf-8") for pw in sorted(candidates)]
    count = len(ordered_bytes)

    def reduce_at_step(digest: bytes, step: int) -> bytes:
        # Mix `step` with a large constant so each column index behaves like a distinct reducer
        mixed = int.from_bytes(digest, "big") ^ (step * 0x9E3779B97F4A7C15)
        idx = mixed % count
        return ordered_bytes[idx]

    return reduce_at_step


@dataclass
class SingleReducerTable:
    hash_fn: HashFn
    """The hash function used to generate the hashes in the table."""
    reducer_fn: ReducerFn
    """The function used to reduce a hash to a candidate password."""
    chain_len: int
    """The number of iterations used to generate the chains in the table."""
    hash_table: HashTable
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
            current_digest = self.hash_fn.hash(self.reducer_fn(current_digest))

        return None

    def _replay_from_starting_point(
        self, start_point: str, target_hash: bytes
    ) -> str | None:
        current_bytes = start_point.encode("utf-8")

        for _ in range(self.chain_len + 1):
            current_digest = self.hash_fn.hash(current_bytes)
            if current_digest == target_hash:
                return current_bytes.decode("utf-8")
            current_bytes = self.reducer_fn(current_digest, -1)

        return None

    def get_table(self) -> dict[str, str]:
        """Returns the hash table as a dictionary."""
        return self.hash_table


@dataclass
class RainbowTable:
    hash_fn: HashFn
    """The hash function used to generate the hashes in the table."""
    reducer_fn: ReducerFn
    """Step-indexed reducer `(digest, step) -> candidate_bytes`."""
    chain_len: int
    """The number of reduction steps per chain."""
    hash_table: HashTable
    """Maps chain end_hash (hex) -> chain starting message."""

    def find_message(self, target_hash: bytes) -> str | None:
        """Finds a matching password for `target_hash` by probing candidate positions backward."""
        # Direct hit if target_hash already equals a stored chain endpoint
        start_point = self.hash_table.get(target_hash.hex())
        if start_point is not None:
            message = self._replay_from_starting_point(start_point, target_hash)
            if message is not None:
                return message

        # Probe candidate positions `pos` from chain_len - 1 down to 0
        for pos in range(self.chain_len - 1, -1, -1):
            current_digest = target_hash
            for step in range(pos, self.chain_len):
                reduced_bytes = self.reducer_fn(current_digest, step)
                current_digest = self.hash_fn.hash(reduced_bytes)

            start_point = self.hash_table.get(current_digest.hex())
            if start_point is not None:
                message = self._replay_from_starting_point(start_point, target_hash)
                if message is not None:
                    return message

        return None

    def _replay_from_starting_point(
        self, start_point: str, target_hash: bytes
    ) -> str | None:
        current_bytes = start_point.encode("utf-8")

        for step in range(self.chain_len):
            current_digest = self.hash_fn.hash(current_bytes)
            if current_digest == target_hash:
                return current_bytes.decode("utf-8")
            current_bytes = self.reducer_fn(current_digest, step)

        # Final digest computed right after the last reduction in build()
        if self.hash_fn.hash(current_bytes) == target_hash:
            return current_bytes.decode("utf-8")

        return None

    def get_table(self) -> dict[str, str]:
        """Returns the rainbow hash table as a dictionary."""
        return self.hash_table


class TableBuilder:
    def __init__(
        self,
        hash_fn: HashFn,
        candidates: Sequence[str],
    ) -> None:
        if not candidates:
            raise ValueError("candidates must not be empty")

        self.hash_fn = hash_fn
        self.candidates = sorted(candidates)

    def build_single(
        self, reducer_fn: ReducerFn, chain_len: int = -1
    ) -> SingleReducerTable:
        """Builds a single reducer table mapping each chain's final hash to its starting message."""

        chain_len = chain_len or math.sqrt(len(self.candidates))

        step_reducer = reducer_fn or make_single_reducer(self.candidates)
        hash_table = self._create_table(
            self.hash_fn, reducer_fn, self.candidates, chain_len
        )

        return SingleReducerTable(
            hash_fn=self.hash_fn,
            reducer_fn=step_reducer,
            chain_len=chain_len,
            hash_table=hash_table,
        )

    def build_rainbow(self, reducer_fn: ReducerFn, chain_len: int = -1) -> RainbowTable:
        """Builds a RainbowTable mapping each chain's final hash to its starting message."""
        chain_len = chain_len or max(1, int(len(self.candidates) * 0.25))
        hash_table = self._create_table(
            self.hash_fn, reducer_fn, self.candidates, chain_len
        )
        step_reducer = reducer_fn or make_rainbow_reducer(self.candidates)

        return RainbowTable(
            hash_fn=self.hash_fn,
            reducer_fn=step_reducer,
            chain_len=chain_len,
            hash_table=hash_table,
        )

    def _create_table(
        self,
        hash_fn: HashFn,
        reducer_fn: ReducerFn,
        starting_points: Sequence[str],
        chain_len: int = 10,
    ) -> dict[str, str]:
        """
        Builds a hash table mapping each chain's final hash to its starting message.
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
            for step in range(chain_len):
                digest = hash_fn.hash(current_point)
                current_point = reducer_fn(digest, step)

            final_digest = hash_fn.hash(current_point)
            hash_table[final_digest.hex()] = start_point

        return hash_table
