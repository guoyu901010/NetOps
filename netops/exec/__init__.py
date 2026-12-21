"""Explicit, confirm-gated local execution (see :mod:`netops.exec.executor`)."""
from __future__ import annotations

from .executor import SUPPORTED_ACTIONS, SystemBackend, apply_decision, rollback

__all__ = ["SUPPORTED_ACTIONS", "SystemBackend", "apply_decision", "rollback"]
