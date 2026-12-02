from flask import Flask, jsonify, request
from workers import wsgi

from store import D1Store

app = Flask(__name__)


@app.get("/")
def index():
    return jsonify({
        "service": "FamilyGame",
        "environment": "cloudflare-python-preview",
        "status": "ok",
    })


@app.get("/health")
def health():
    try:
        env = request.environ["workers.env"]
        database_health = D1Store(env.DB).health()
        ready = database_health["d1"] and database_health["schema_tables"] == 4
        return jsonify({
            "status": "ok" if ready else "degraded",
            "runtime": "python-workers",
            "flask": True,
            "d1": database_health["d1"],
            "d1_schema_ready": database_health["schema_tables"] == 4,
            "schema_tables": database_health["schema_tables"],
            "repository_adapter": True,
        }), 200 if ready else 503
    except Exception:
        app.logger.exception("Cloudflare preview health check failed")
        return jsonify({"status": "error", "d1": False}), 500


Default = wsgi.entrypoint(app)
