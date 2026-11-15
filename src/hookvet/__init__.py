"""hookvet -- audit git hooks the way an attacker reads them.

The package is importable with no third-party modules installed; the optional
MCP server and the CLI import their own extras lazily.
"""

from .__about__ import __version__
from .engine import run
from .model import Report
from .scanner import discover, looks_like_hook, parse_script

__all__ = ["Report", "__version__", "discover", "looks_like_hook", "parse_script", "run"]
