from __future__ import annotations

from typing import Any

__all__ = ["EvaluationRunner"]


def __getattr__(name: str) -> Any:
    # Imported on first use (EVL-22): the runner pulls in httpx, FastAPI and the gateway app,
    # and importing `evaluation.stats` (the scorers do) must not need any of them.
    if name == "EvaluationRunner":
        from .runner import EvaluationRunner

        return EvaluationRunner
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
