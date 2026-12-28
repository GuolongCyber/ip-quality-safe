"""Load only the Python section of the checked-out, single-file program."""
from pathlib import Path
import types

SCRIPT = Path(__file__).resolve().parents[1] / "ip-safe.sh"


def load_app():
    app = types.ModuleType("ip_safe")
    text = SCRIPT.read_text(encoding="utf-8")
    code = text.split("<<'IPSAFE_PY'\n", 1)[1].split("\nIPSAFE_PY\n", 1)[0]
    exec(compile(code, SCRIPT.name, "exec"), app.__dict__)
    return app
