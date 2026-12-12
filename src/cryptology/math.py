"""Number-theory helpers for cryptanalysis experiments."""


def gcd(a: int, b: int) -> int:
    """Return the greatest common divisor of ``a`` and ``b``."""
    if b == 0:
        return abs(a)
    return gcd(b, a % b)


def sqrt(n: int) -> int:
    """Return the integer square root of ``n``."""
    if n < 0:
        raise ValueError("Cannot compute square root of negative number")
    x = n
    y = (x + 1) // 2
    while y < x:
        x = y
        y = (x + n // x) // 2
    return x
