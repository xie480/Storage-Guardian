import unittest
from review import readable_size, display_sizes

class DisplayUnitsTest(unittest.TestCase):
    def test_thresholds(self):
        for raw, expected in [(0, "0.00 KB"), (1, "<0.01 KB"), (512, "0.50 KB"), (1024, "1.00 KB"), (1024**2, "1.00 MB"), (1024**3, "1.00 GB"), (-1024**2, "-1.00 MB")]:
            self.assertEqual(expected, readable_size(raw))

    def test_display_only(self):
        original = {"allocated": 1024**2, "delta": -1024, "count": 10, "id": 3}
        self.assertEqual(display_sizes(original), {"allocated": "1.00 MB", "delta": "-1.00 KB", "count": 10, "id": 3})
        self.assertEqual(original["allocated"], 1024**2)
