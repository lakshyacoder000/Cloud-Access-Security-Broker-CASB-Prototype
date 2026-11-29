import unittest

from ml_engine import detector
from risk_engine import calculate_risk
from ai_integration import (
    EVENTS,
    record_event,
    get_activity,
)


class TestCASBAI(unittest.TestCase):

    def setUp(self):
        EVENTS.clear()

    def tearDown(self):
        EVENTS.clear()

    def test_normal_behavior(self):
        activity = {
            "failed_logins": 0,
            "downloads": 1,
            "uploads": 0,
            "shares": 0,
            "blocked_requests": 0,
        }

        result = calculate_risk(activity)

        self.assertLess(result["risk_score"], 60)

    def test_high_risk_behavior(self):
        activity = {
            "failed_logins": 5,
            "downloads": 12,
            "uploads": 4,
            "shares": 6,
            "blocked_requests": 4,
        }

        result = calculate_risk(activity)

        self.assertEqual(result["decision"], "BLOCK")

    def test_locked_account(self):
        result = calculate_risk({}, locked=True)

        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(result["decision"], "BLOCK")

    def test_risk_score_limit(self):
        activity = {
            "failed_logins": 100,
            "downloads": 100,
            "uploads": 100,
            "shares": 100,
            "blocked_requests": 100,
        }

        result = calculate_risk(activity)

        self.assertLessEqual(result["risk_score"], 100)

    def test_model_prediction(self):
        result = detector.predict({
            "failed_logins": 0,
            "downloads": 1,
            "uploads": 0,
            "shares": 0,
            "blocked_requests": 0,
        })

        self.assertIn("anomaly", result)
        self.assertIn("decision_score", result)
        self.assertEqual(
            result["algorithm"], "Isolation Forest"
        )

    def test_model_evaluation(self):
        result = detector.evaluate()

        self.assertEqual(result["training_samples"], 3000)
        self.assertEqual(result["test_samples"], 1000)
        self.assertIn("hybrid", result)

    def test_hybrid_improvement(self):
        result = detector.evaluate()

        baseline = result[
            "existing_behavioral_thresholds"
        ]["recall"]

        hybrid = result["hybrid"]["recall"]

        self.assertGreaterEqual(hybrid, baseline)

    def test_activity_tracking(self):
        record_event("alice", "DOWNLOAD", "ALLOWED")
        record_event("alice", "DOWNLOAD", "ALLOWED")
        record_event("alice", "LOGIN", "DENIED")
        record_event("alice", "SHARE", "BLOCKED")

        activity = get_activity("alice")

        self.assertEqual(activity["downloads"], 2)
        self.assertEqual(activity["failed_logins"], 1)
        self.assertEqual(activity["shares"], 1)
        self.assertEqual(activity["blocked_requests"], 1)

    def test_user_activity_isolation(self):
        record_event("alice", "DOWNLOAD", "ALLOWED")
        record_event("bob", "UPLOAD", "ALLOWED")

        self.assertEqual(
            get_activity("alice")["downloads"], 1
        )

        self.assertEqual(
            get_activity("bob")["downloads"], 0
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)