import unittest

from cryptology.math import gcd


class NumberTheoryTests(unittest.TestCase):
    def test_gcd_handles_signs_and_zero(self) -> None:
        self.assertEqual(gcd(48, 18), 6)
        self.assertEqual(gcd(-48, 18), 6)
        self.assertEqual(gcd(0, 0), 0)


if __name__ == "__main__":
    unittest.main()
