"""Platform dispatcher for utils.logger (Windows, macOS & Linux)."""

import sys

if sys.platform == "darwin":
    from utils import logger_mac as _impl
elif sys.platform.startswith("linux"):
    from utils import logger_linux as _impl
else:
    from utils import logger_win as _impl

globals().update({k: v for k, v in vars(_impl).items() if not k.startswith("__")})
