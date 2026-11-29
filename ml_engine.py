
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)

FEATURES = (
    "failed_logins",
    "downloads",
    "uploads",
    "shares",
    "blocked_requests",
)


def normal_samples(n, rng):
    return np.column_stack([
        rng.choice([0, 1], n, p=[0.95, 0.05]),
        rng.integers(0, 4, n),
        rng.integers(0, 4, n),
        rng.integers(0, 3, n),
        rng.choice([0, 1], n, p=[0.97, 0.03]),
    ]).astype(float)


def suspicious_samples(n, rng):
    data = normal_samples(n, rng)

    for i in range(n):
        scenario = i % 4

        if scenario == 0:
            data[i, 0] = rng.integers(3, 10)
        elif scenario == 1:
            data[i, 1] = rng.integers(5, 18)
        elif scenario == 2:
            data[i, 3] = rng.integers(5, 15)
        else:
            data[i] = [2, 4, 4, 3, 2]

    return data


class ThreatDetector:

    def __init__(self):
        rng = np.random.default_rng(42)

        training_data = normal_samples(3000, rng)

        self.model = IsolationForest(
            n_estimators=150,
            contamination=0.03,
            random_state=42,
            n_jobs=1,
        )

        self.model.fit(training_data)

    def predict(self, activity):
        vector = np.array(
            [[activity.get(name, 0) for name in FEATURES]],
            dtype=float,
        )

        prediction = int(self.model.predict(vector)[0])
        decision = float(
            self.model.decision_function(vector)[0]
        )

        return {
            "algorithm": "Isolation Forest",
            "anomaly": prediction == -1,
            "decision_score": round(decision, 4),
            "classification": (
                "Suspicious" if prediction == -1
                else "Normal"
            ),
        }

    def evaluate(self):
        rng = np.random.default_rng(2026)

        normal = normal_samples(500, rng)
        suspicious = suspicious_samples(500, rng)

        X = np.vstack([normal, suspicious])
        y = np.array([0] * 500 + [1] * 500)

        predictions = (
            self.model.predict(X) == -1
        ).astype(int)

        rules = (
            (X[:, 0] >= 3) |
            (X[:, 1] > 5)
        ).astype(int)

        def metrics(pred):
            tn, fp, fn, tp = confusion_matrix(
                y, pred, labels=[0, 1]
            ).ravel()

            return {
                "accuracy": round(
                    accuracy_score(y, pred), 4
                ),
                "precision": round(
                    precision_score(
                        y, pred, zero_division=0
                    ), 4
                ),
                "recall": round(
                    recall_score(
                        y, pred, zero_division=0
                    ), 4
                ),
                "f1_score": round(
                    f1_score(
                        y, pred, zero_division=0
                    ), 4
                ),
                "false_positive_rate": round(
                    fp / (fp + tn), 4
                ),
                "confusion_matrix": [
                    [int(tn), int(fp)],
                    [int(fn), int(tp)],
                ],
            }

        return {
            "dataset": "Synthetic behavioral test data",
            "training_samples": 3000,
            "test_samples": 1000,
            "existing_behavioral_thresholds": metrics(rules),
            "isolation_forest": metrics(predictions),
            "hybrid": metrics(
                np.maximum(rules, predictions)
            ),
        }


detector = ThreatDetector()


if __name__ == "__main__":
    import json

    print(json.dumps(detector.evaluate(), indent=4))
