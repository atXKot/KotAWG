"""Platform dispatcher for core.updater (Windows, macOS & Linux)."""

import sys

if sys.platform == "darwin":
    from core import updater_mac as _impl
elif sys.platform.startswith("linux"):
    from core import updater_linux as _impl
else:
    from core import updater_win as _impl

globals().update({k: v for k, v in vars(_impl).items() if not k.startswith("__")})
