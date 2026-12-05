"""
Root package bridge so `gunicorn app.main:app` and `uvicorn app.main:app`
work directly from the repository root (e.g. default Render deployments)
as well as from inside `Threat_Backend/`.
"""

import os
import sys

_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BACKEND_DIR = os.path.join(_ROOT_DIR, "Threat_Backend")
_BACKEND_APP_DIR = os.path.join(_BACKEND_DIR, "app")

if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

if os.path.isdir(_BACKEND_APP_DIR) and _BACKEND_APP_DIR not in __path__:
    __path__.insert(0, _BACKEND_APP_DIR)

try:
    from dotenv import load_dotenv
    _env_file = os.path.join(_BACKEND_DIR, ".env")
    if os.path.exists(_env_file):
        load_dotenv(_env_file)
except Exception:
    pass
