"""
SecureData Flask Application Factory
------------------------------------
Constructs the Flask app with:
  - Environment-driven configuration
  - Restricted CORS (explicit origins + Chrome Extension origins for API calls)
  - Structured logging with PII redaction filter
  - SQLAlchemy database initialization (idempotent schema & baseline policy setup)
  - Safe JSON error handlers (never exposes internal stack traces)
"""

from __future__ import annotations

import logging
import re
from typing import Type

from pathlib import Path

from flask import Flask, jsonify, send_file
from flask_cors import CORS
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from app.config import Config
from app.extensions import db
from app.utils.sanitizers import sanitize_for_log


class PIIRedactingLogFilter(logging.Filter):
    """Logging filter that redacts PII-like strings before records hit stdout/files."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = sanitize_for_log(str(record.msg))
        except Exception:
            pass
        return True


def _configure_logging(app: Flask) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("[%(asctime)s] %(levelname)s %(name)s: %(message)s"))
    handler.addFilter(PIIRedactingLogFilter())

    app.logger.handlers.clear()
    app.logger.addHandler(handler)
    app.logger.setLevel(logging.INFO)


def _register_error_handlers(app: Flask) -> None:
    """Return consistent JSON error responses without leaking stack traces."""

    @app.errorhandler(400)
    def bad_request(_err):
        return jsonify({"error": "Bad request."}), 400

    @app.errorhandler(404)
    def not_found(_err):
        return jsonify({"error": "Requested resource not found."}), 404

    @app.errorhandler(413)
    def payload_too_large(_err):
        return jsonify({"error": "Uploaded payload exceeds the maximum allowed size."}), 413

    @app.errorhandler(HTTPException)
    def handle_http_exception(err: HTTPException):
        return jsonify({"error": err.description}), err.code or 500

    @app.errorhandler(Exception)
    def handle_unexpected_error(err: Exception):
        app.logger.error("Unhandled server exception: %s", type(err).__name__)
        return jsonify({"error": "An internal server error occurred."}), 500


def create_app(config_class: Type[Config] = Config) -> Flask:
    """Create and configure the SecureData Flask application."""
    app = Flask(__name__)
    app.config.from_object(config_class)
    # Honor Render/reverse-proxy HTTPS headers so downloaded extension URLs use https://
    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

    _configure_logging(app)

    # Restrict CORS to configured dashboard origins, Vercel deployment, and Chrome extensions
    allowed_origins: list[str | re.Pattern[str]] = list(app.config.get("ALLOWED_ORIGINS", []))
    if "https://dlp-project-ecru.vercel.app" not in allowed_origins:
        allowed_origins.append("https://dlp-project-ecru.vercel.app")
    allowed_origins.append(re.compile(r"^chrome-extension://[a-z]{32}$"))

    CORS(
        app,
        resources={r"/api/*": {"origins": allowed_origins}},
        allow_headers=["Content-Type", "Authorization", "X-Extension-Key"],
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        supports_credentials=False,
    )

    db.init_app(app)

    # Register modular API blueprints
    from app.routes.analytics import analytics_bp
    from app.routes.audit import audit_bp
    from app.routes.auth import auth_bp
    from app.routes.health import health_bp
    from app.routes.incidents import incidents_bp
    from app.routes.policies import policies_bp
    from app.routes.scan import scan_bp

    app.register_blueprint(health_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(scan_bp)
    app.register_blueprint(incidents_bp)
    app.register_blueprint(policies_bp)
    app.register_blueprint(analytics_bp)
    app.register_blueprint(audit_bp)

    _register_error_handlers(app)

    # Serve the synthetic demo test portal over HTTP so Chrome injects content
    # scripts automatically without requiring manual "Allow access to file URLs".
    demo_page_path = Path(__file__).resolve().parent.parent.parent / "demo" / "demo_upload_page.html"

    @app.get("/demo")
    def serve_demo_portal():
        if not demo_page_path.exists():
            return jsonify({"error": "Demo portal file not found."}), 404
        return send_file(str(demo_page_path))

    # Initialize database tables and baseline policy configuration
    from migrations.init_db import init_database

    init_database(app)

    return app
