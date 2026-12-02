from flask import Flask, jsonify, request
from pyodide.ffi import run_sync
from workers import wsgi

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
        result = run_sync(
            env.DB.prepare("SELECT 1 AS ok").first()
        )
        schema = run_sync(
            env.DB.prepare(
                """
                SELECT COUNT(*) AS total
                FROM sqlite_master
                WHERE type = 'table'
                  AND name IN ('user', 'friend', 'notification', 'message')
                """
            ).first()
        )
        table_count = int(schema["total"]) if schema else 0
        return jsonify({
            "status": "ok",
            "runtime": "python-workers",
            "flask": True,
            "d1": bool(result and result["ok"] == 1),
            "d1_schema_ready": table_count == 4,
            "schema_tables": table_count,
        })
    except Exception:
        app.logger.exception("Cloudflare preview health check failed")
        return jsonify({"status": "error", "d1": False}), 500


Default = wsgi.entrypoint(app)
