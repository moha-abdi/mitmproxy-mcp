"""Loads the addon from a clone of the repository: mitmproxy -s addon.py

Where it is installed as a package, `mitmproxy-mcp addon-path` prints what to load.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mitmproxy_mcp.script.addon import addons  # noqa: E402

__all__ = ["addons"]
