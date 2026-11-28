import unittest


class ArithmeticTests(unittest.TestCase):
    def test_addition(self):
        self.assertEqual(2 + 3, 5)

    def test_multiplication(self):
        self.assertEqual(4 * 3, 12)
