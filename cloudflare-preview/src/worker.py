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
        result = run_sync(env.DB.prepare("SELECT 1 AS ok").first())
        return jsonify({
            "status": "ok",
            "runtime": "python-workers",
            "flask": True,
            "d1": bool(result and result["ok"] == 1),
        })
    except Exception:
        app.logger.exception("Cloudflare preview health check failed")
        return jsonify({"status": "error", "d1": False}), 500


Default = wsgi.entrypoint(app)
