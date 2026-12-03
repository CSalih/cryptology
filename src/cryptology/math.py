"""Number-theory helpers for cryptanalysis experiments."""


def gcd(a: int, b: int) -> int:
    """Return the greatest common divisor of ``a`` and ``b``."""
    if b == 0:
        return abs(a)
    return gcd(b, a % b)
