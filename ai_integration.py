
import time
from collections import deque
from threading import RLock

from flask import jsonify, request, render_template, g

from risk_engine import calculate_risk
from ml_engine import detector


WINDOW = 60
EVENTS = {}
MUTEX = RLock()


def record_event(user, action, result):
    if not user or user in ("system", "?"):
        return

    with MUTEX:
        history = EVENTS.setdefault(user, deque())

        history.append({
            "time": time.time(),
            "action": action,
            "result": result,
        })

        prune(history)


def prune(history):
    cutoff = time.time() - WINDOW

    while history and history[0]["time"] < cutoff:
        history.popleft()


def get_activity(user):
    with MUTEX:
        history = EVENTS.get(user, deque())
        prune(history)
        events = list(history)

    return {
        "failed_logins": sum(
            e["action"] == "LOGIN"
            and e["result"] == "DENIED"
            for e in events
        ),
        "downloads": sum(
            e["action"] == "DOWNLOAD"
            for e in events
        ),
        "uploads": sum(
            e["action"] == "UPLOAD"
            for e in events
        ),
        "shares": sum(
            e["action"] == "SHARE"
            for e in events
        ),
        "blocked_requests": sum(
            e["result"] == "BLOCKED"
            for e in events
        ),
    }


def install_ai(
    app,
    users,
    locked,
    current_user,
    admin_required,
    log,
    alert,
):

    def profile(user, pending=None):
        activity = get_activity(user)

        if pending:
            activity[pending] += 1

        return calculate_risk(
            activity,
            locked.get(user, 0) > time.time(),
        )

    @app.before_request
    def enforce_ai_policy():
        user = current_user()

        if not user or user not in users:
            return None

        if users[user]["role"] == "admin":
            return None

        endpoint = request.endpoint

        if endpoint not in ("download", "share"):
            return None

        pending = (
            "downloads"
            if endpoint == "download"
            else "shares"
        )

        result = profile(user, pending)
        g.ai_risk = result

        # Preserve the original download-limit rule.
        # The existing route handles the sixth download.
        if (
            endpoint == "download"
            and result["activity"]["downloads"] > 5
            and result["risk_score"] < 80
        ):
            return None

        score = result["risk_score"]

        deny = (
            score >= 80
            or (score >= 60 and endpoint == "share")
        )

        if deny:
            action = (
                "DOWNLOAD"
                if endpoint == "download"
                else "SHARE"
            )

            log(
                user,
                action,
                request.path,
                "BLOCKED",
                f"AI risk policy: score {score}/100",
            )

            alert(
                "high",
                user,
                f"AI security policy blocked {action}. "
                f"Risk score: {score}/100",
            )

            return jsonify(
                error=(
                    "BLOCKED: AI security policy "
                    f"(risk {score}/100)"
                ),
                risk=result,
            ), 403

        return None

    @app.get("/api/ai/risk")
    @admin_required
    def ai_risk():
        profiles = []

        for username, info in users.items():
            result = profile(username)

            profiles.append({
                "username": username,
                "role": info["role"],
                **result,
            })

        profiles.sort(
            key=lambda item: item["risk_score"],
            reverse=True,
        )

        return jsonify({
            "algorithm": "Isolation Forest",
            "window_seconds": WINDOW,
            "users": profiles,
            "anomalies": sum(
                p["ml"]["anomaly"] for p in profiles
            ),
            "high_risk_users": sum(
                p["risk_score"] >= 60
                for p in profiles
            ),
        })

    @app.get("/api/ai/evaluation")
    @admin_required
    def ai_evaluation():
        return jsonify(detector.evaluate())

    @app.get("/ai-dashboard")
    @admin_required
    def ai_dashboard():
        return render_template("ai_dashboard.html")

    @app.after_request
    def reset_ai_events(response):
        if (
            request.endpoint == "reset"
            and response.status_code == 200
        ):
            with MUTEX:
                EVENTS.clear()

        return response
