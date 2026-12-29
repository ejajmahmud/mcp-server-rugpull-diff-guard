"""MCP Server Rugpull Diff Guard for TOFU pinning and tool mutation detection."""
from .core import (
    RugPullGuardError,
    RugPullReport,
    SnapshotStore,
    ToolDiff,
    ToolFingerprint,
    compute_tool_fingerprint,
    verify_tools_against_snapshot,
)

__version__ = "0.1.0"
__all__ = [
    "RugPullGuardError",
    "RugPullReport",
    "SnapshotStore",
    "ToolDiff",
    "ToolFingerprint",
    "compute_tool_fingerprint",
    "verify_tools_against_snapshot",
]
