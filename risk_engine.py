
from ml_engine import detector


def calculate_risk(activity, locked=False):
    ml_result = detector.predict(activity)

    score = 0
    reasons = []

    factors = [
        ("failed_logins", 12, 36, "Failed authentication"),
        ("downloads", 5, 30, "Elevated download volume"),
        ("uploads", 3, 15, "Elevated upload volume"),
        ("shares", 6, 30, "Frequent file sharing"),
        ("blocked_requests", 12, 36, "Policy violations"),
    ]

    for key, weight, maximum, description in factors:
        count = max(0, int(activity.get(key, 0)))

        if count:
            points = min(count * weight, maximum)
            score += points

            reasons.append({
                "factor": description,
                "count": count,
                "points": points,
            })

    if ml_result["anomaly"]:
        score += 30

        reasons.append({
            "factor": "ML behavioral anomaly",
            "count": 1,
            "points": 30,
        })

    if locked:
        score = 100

        reasons.append({
            "factor": "Active account lock",
            "count": 1,
            "points": 100,
        })

    score = min(score, 100)

    if score >= 80:
        level = "Critical"
        decision = "BLOCK"
    elif score >= 60:
        level = "High"
        decision = "RESTRICT"
    elif score >= 30:
        level = "Medium"
        decision = "MONITOR"
    else:
        level = "Low"
        decision = "ALLOW"

    return {
        "risk_score": score,
        "risk_level": level,
        "decision": decision,
        "reasons": reasons,
        "activity": activity,
        "ml": ml_result,
    }
