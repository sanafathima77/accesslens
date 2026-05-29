"""Run with:  python -m unittest discover -s tests"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import analyze  # noqa: E402


def user(uid, ents, role="Clerk", status="active", last="2026-05-20"):
    return {
        "user_id": uid, "name": uid, "department": "Test", "role": role,
        "status": status, "last_login": analyze._parse_date(last),
        "entitlements": set(ents),
    }


RULES = [
    {"name": "Pay", "entitlements": ["payment.create", "payment.approve"],
     "severity": "CRITICAL", "description": "x"},
]


class TestSoD(unittest.TestCase):
    def test_violation_fires_when_all_held(self):
        u = user("U1", ["payment.create", "payment.approve", "x"])
        self.assertEqual(len(analyze.check_sod(u, RULES)), 1)

    def test_no_violation_when_partial(self):
        u = user("U2", ["payment.create"])
        self.assertEqual(analyze.check_sod(u, RULES), [])


class TestLifecycle(unittest.TestCase):
    def test_orphaned_disabled_account(self):
        u = user("U3", ["x"], status="disabled")
        types = [f["type"] for f in analyze.check_lifecycle(u, date(2026, 5, 25))]
        self.assertIn("Orphaned Account", types)

    def test_dormant_active_account(self):
        u = user("U4", ["x"], last="2026-01-01")
        types = [f["type"] for f in analyze.check_lifecycle(u, date(2026, 5, 25))]
        self.assertIn("Dormant Account", types)

    def test_recent_login_is_clean(self):
        u = user("U5", ["x"], last="2026-05-24")
        self.assertEqual(analyze.check_lifecycle(u, date(2026, 5, 25)), [])


class TestScoring(unittest.TestCase):
    def test_score_caps_at_100(self):
        findings = [{"severity": "CRITICAL"}] * 5
        self.assertEqual(analyze.score(findings), 100)

    def test_band_thresholds(self):
        self.assertEqual(analyze.band(70), "CRITICAL")
        self.assertEqual(analyze.band(40), "HIGH")
        self.assertEqual(analyze.band(20), "MEDIUM")
        self.assertEqual(analyze.band(5), "LOW")


if __name__ == "__main__":
    unittest.main()
