import unittest

from app.evaluate import metrics


class MetricsTest(unittest.TestCase):
    def test_zero_f1_and_exclusion_of_unmeasured_cases(self):
        rows = [{"label": "attack", "blocked": False, "status": 200},
                {"label": "benign", "blocked": True, "status": 403},
                {"label": "benign", "blocked": False, "status": "connection error"},
                {"label": "attack", "blocked": None, "status": 403}]
        result = metrics(rows, "blocked")
        self.assertEqual((result["tp"], result["fp"], result["fn"], result["tn"]), (0, 1, 1, 0))
        self.assertEqual(result["f1"], 0)
        self.assertEqual(result["excluded"], 2)
