"""Load only source files in this checkout. No network lookups."""
import importlib.util
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "ip-safe.sh"
PYTHON = ROOT / "ip-safe.py"


def launcher():
    if os.name == "nt":
        return [sys.executable, "-I", "-S", "-B", "-X", "utf8", str(PYTHON)]
    return ["/bin/bash", str(SCRIPT)]


def load_app():
    spec = importlib.util.spec_from_file_location("ip_safe", PYTHON)
    app = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(app)
    return app
