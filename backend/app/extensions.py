"""
Shared Flask Extensions
-----------------------
Centralizing extension instances (`db`) prevents circular imports between
models, services, and the app factory.
"""

from __future__ import annotations

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
