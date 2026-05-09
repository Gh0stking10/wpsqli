"""
wpsqli GUI — minimal Flask dashboard wrapping `wpsqli pwn`.
The CLI command `wpsqli gui` boots `app.create_app().run()`.
"""
from .app import create_app

__all__ = ["create_app"]
