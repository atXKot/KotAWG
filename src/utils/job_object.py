"""Platform dispatcher for utils.job_object (Windows, macOS & Linux)."""

import sys

if sys.platform == "darwin":
    from utils import job_object_mac as _impl
elif sys.platform.startswith("linux"):
    from utils import job_object_linux as _impl
else:
    from utils import job_object_win as _impl

globals().update({k: v for k, v in vars(_impl).items() if not k.startswith("__")})
