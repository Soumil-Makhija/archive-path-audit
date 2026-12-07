"""Metadata-only ZIP inspection. No member data is opened or extracted."""

from .audit import Limits, audit

__all__ = ["Limits", "audit"]
__version__ = "0.2.0"
