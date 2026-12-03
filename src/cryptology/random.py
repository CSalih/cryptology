from random import randint


def random(min_value: int, max_value: int) -> int:
    """
    Generate a random integer between min_value and max_value (inclusive).
    """
    return randint(min_value, max_value)
