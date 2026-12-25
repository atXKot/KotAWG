"""Platform dispatcher for core.engine (Windows, macOS & Linux)."""

import sys

if sys.platform == "darwin":
    from core import engine_mac as _impl
elif sys.platform.startswith("linux"):
    from core import engine_linux as _impl
else:
    from core import engine_win as _impl

globals().update({k: v for k, v in vars(_impl).items() if not k.startswith("__")})
