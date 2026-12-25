"""Platform dispatcher for network.interface_detector (Windows, macOS & Linux)."""

import sys

if sys.platform == "darwin":
    from network import interface_detector_mac as _impl
elif sys.platform.startswith("linux"):
    from network import interface_detector_linux as _impl
else:
    from network import interface_detector_win as _impl

globals().update({k: v for k, v in vars(_impl).items() if not k.startswith("__")})
