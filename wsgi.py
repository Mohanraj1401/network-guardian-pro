"""Gunicorn entry point for the hosted service."""
import os

from app import create_app

if os.getenv("NG_HOSTED") != "1":
    raise RuntimeError("Set NG_HOSTED=1 for the hosted WSGI service.")

app = create_app()
