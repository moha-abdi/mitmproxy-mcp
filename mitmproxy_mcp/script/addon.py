"""The file that mitmproxy loads. `mitmproxy-mcp addon-path` prints where it is.

It has a folder of its own, because mitmproxy adds the folder of a script to
sys.path. Other scripts would otherwise import our modules by accident, with
something like `import server`.
"""

import sys

try:
    from mitmproxy_mcp.addon import addons
except ImportError as e:
    raise ImportError(
        f"mitmproxy-mcp can't start: {e}. This mitmproxy runs in {sys.prefix}, where "
        "packages that mitmproxy-mcp needs are missing or too old. How to install or "
        "update both together: https://github.com/moha-abdi/mitmproxy-mcp#installation"
    ) from e

__all__ = ["addons"]
