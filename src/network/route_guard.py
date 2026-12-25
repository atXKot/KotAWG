"""Platform dispatcher for network.route_guard (Windows, macOS & Linux)."""

import sys

if sys.platform == "darwin":
    from network import route_guard_mac as _impl
elif sys.platform.startswith("linux"):
    from network import route_guard_linux as _impl
else:
    from network import route_guard_win as _impl

globals().update({k: v for k, v in vars(_impl).items() if not k.startswith("__")})
