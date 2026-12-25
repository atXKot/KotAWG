"""Platform dispatcher for utils.privileges (Windows, macOS & Linux)."""

import sys

if sys.platform == "darwin":
    from utils import privileges_mac as _impl
elif sys.platform.startswith("linux"):
    from utils import privileges_linux as _impl
else:
    from utils import privileges_win as _impl

globals().update({k: v for k, v in vars(_impl).items() if not k.startswith("__")})
