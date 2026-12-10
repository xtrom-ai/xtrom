"""Xtrom SDK — wrap agent tools with runtime enforcement (taint/IFC + policy)."""

from .session import BlockedError, Session, StepUpRequired

__all__ = ["Session", "BlockedError", "StepUpRequired", "xtrom_headers", "API_VERSION"]
__version__ = "0.5.10"

# Version headers any future HTTP integration (e.g. remote authorize call,
# telemetry ship, control-plane sync) should attach so the server can log SDK
# skew, emit deprecation warnings, and correlate incidents with SDK build.
# Same handshake as the control plane's `X-Xtrom-API-Version`.
API_VERSION = "1"


def xtrom_headers() -> dict:
    """HTTP headers every SDK-originated request MUST carry. Kept as one helper so
    a version bump is a single-file change and no call site can silently omit."""
    return {
        "X-Xtrom-API-Version": API_VERSION,
        "X-Xtrom-SDK-Version": __version__,
        "X-Xtrom-SDK-Lang": "python",
    }
