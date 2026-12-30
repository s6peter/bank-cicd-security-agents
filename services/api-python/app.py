import os
from datetime import datetime, timezone

import psycopg
from flask import Flask, jsonify, request
from flask_wtf.csrf import CSRFError, CSRFProtect, generate_csrf

SEASONS = ["spring", "summer", "fall", "winter"]
DATABASE_URL = os.environ["DATABASE_URL"]

app = Flask(__name__)
# All browser traffic uses the same-origin Express proxy. No permissive CORS.
app.config.update(
    SECRET_KEY=os.environ["FLASK_SECRET_KEY"],
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("SESSION_COOKIE_SECURE", "true").lower() == "true",
)
CSRFProtect(app)


@app.errorhandler(CSRFError)
def csrf_error(_error):
    return jsonify({"error": "Invalid or expired CSRF token. Refresh and try again."}), 400


def connection():
    return psycopg.connect(DATABASE_URL)


def init_db():
    with connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS votes (
                id BIGSERIAL PRIMARY KEY,
                season TEXT NOT NULL CHECK (season IN ('spring', 'summer', 'fall', 'winter')),
                created_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            """
        )


@app.before_request
def ensure_schema():
    init_db()


@app.get("/health")
def health():
    return jsonify({"status": "ok", "time": datetime.now(timezone.utc).isoformat()})


@app.get("/options")
def options():
    response = jsonify({
        "question": "What is your favorite season?",
        "options": SEASONS,
        "csrf_token": generate_csrf(),
    })
    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/votes")
def vote():
    if not request.is_json:
        return jsonify({"error": "JSON content required"}), 415
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON object"}), 400
    season = str(body.get("season", "")).lower()
    if season not in SEASONS:
        return jsonify({"error": f"season must be one of: {', '.join(SEASONS)}"}), 400

    with connection() as conn:
        conn.execute("INSERT INTO votes (season) VALUES (%s)", (season,))
    return jsonify({"status": "recorded", "season": season}), 201


@app.get("/results")
def results():
    with connection() as conn:
        rows = conn.execute(
            """
            SELECT season, COUNT(*)::int AS votes
            FROM votes
            GROUP BY season
            ORDER BY season
            """
        ).fetchall()
    totals = {season: 0 for season in SEASONS}
    totals.update({season: count for season, count in rows})
    return jsonify({"question": "What is your favorite season?", "results": totals})

#so it can run
