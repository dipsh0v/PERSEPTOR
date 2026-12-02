"""
Which model a run uses, what it has spent, and whether it should stop.

An Engine is created per analysis (or Rule Lab request). Its Ledger is shared by every model call
of that run, across threads: it adds up tokens and cost, enforces the run's budget, and carries
the cancellation that aborts calls in flight and stops the ones that have not started.
"""

import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable, List, Optional

PROVIDERS = ("openai", "anthropic", "google", "ollama")


class LLMError(Exception):
    """A model call produced nothing usable. `reason` is one of REASONS; the message is for people."""

    REASONS = (
        "max_tokens", "refusal", "invalid_output", "rate_limit", "auth", "quota", "context_window",
        "timeout", "connection", "budget", "cancelled", "not_found", "provider",
    )

    def __init__(self, reason: str, message: str, step: str = "", model: str = ""):
        super().__init__(message)
        self.reason = reason
        self.step = step
        self.model = model


@dataclass
class Call:
    step: str
    model: str
    status: str  # "ok" or an LLMError reason
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    reasoning_tokens: int = 0
    cost_usd: Optional[float] = None  # None when the price of the model is unknown (e.g. local)
    seconds: float = 0.0
    error: str = ""


class Ledger:
    """Calls of one run. Thread-safe."""

    def __init__(self, budget_usd: Optional[float] = None):
        self.run_id = str(uuid.uuid4())
        self.budget_usd = budget_usd
        self.calls: List[Call] = []
        self._lock = threading.Lock()
        self._cancelled = threading.Event()
        self._on_cancel: list = []  # stop functions of calls in flight
        self.started = time.time()

    # cost
    @property
    def spent_usd(self) -> float:
        with self._lock:
            return sum(c.cost_usd or 0.0 for c in self.calls)

    def remaining_usd(self) -> Optional[float]:
        return None if self.budget_usd is None else max(0.0, self.budget_usd - self.spent_usd)

    def add(self, call: Call) -> None:
        with self._lock:
            self.calls.append(call)

    # stopping
    def cancel(self) -> None:
        """Stop the run: calls in flight are aborted and no new ones start."""
        self._cancelled.set()
        with self._lock:
            stops = list(self._on_cancel)
        for stop in stops:
            try:
                stop()
            except Exception:
                pass  # the call already ended

    def on_cancel(self, stop: Callable[[], None]) -> Callable[[], None]:
        """Run `stop` when the run is cancelled (now, if it already is). Returns a function that unregisters it."""
        with self._lock:
            self._on_cancel.append(stop)
        if self.cancelled:
            stop()

        def unregister():
            with self._lock:
                if stop in self._on_cancel:
                    self._on_cancel.remove(stop)

        return unregister

    @property
    def cancelled(self) -> bool:
        return self._cancelled.is_set()

    def check(self, step: str) -> None:
        """Raise before a call that should not start: run cancelled or budget used up."""
        if self.cancelled:
            raise LLMError("cancelled", "The analysis was cancelled", step)
        remaining = self.remaining_usd()
        if remaining is not None and remaining <= 0:
            raise LLMError("budget", f"The run's ${self.budget_usd:.2f} budget is used up", step)

    def summary(self) -> dict:
        with self._lock:
            calls = list(self.calls)
        known = [c.cost_usd for c in calls if c.cost_usd is not None]
        return {
            "run_id": self.run_id,
            "calls": len(calls),
            "failed": sum(1 for c in calls if c.status != "ok"),
            "input_tokens": sum(c.input_tokens for c in calls),
            "output_tokens": sum(c.output_tokens for c in calls),
            "cache_read_tokens": sum(c.cache_read_tokens for c in calls),
            "reasoning_tokens": sum(c.reasoning_tokens for c in calls),
            "cost_usd": round(sum(known), 6) if known else None,
            "cost_complete": len(known) == len(calls),
            "budget_usd": self.budget_usd,
            "seconds": round(time.time() - self.started, 1),
            "by_step": [
                {"step": c.step, "model": c.model, "status": c.status,
                 "input_tokens": c.input_tokens, "output_tokens": c.output_tokens,
                 "cost_usd": c.cost_usd, "seconds": round(c.seconds, 1), "error": c.error}
                for c in calls
            ],
        }


@dataclass
class Engine:
    """The model a run calls. `fast_model` is used for steps that only reformat (optional)."""

    provider: str
    model: str
    api_key: str = ""
    base_url: Optional[str] = None  # Ollama or another OpenAI-compatible server
    fast_model: Optional[str] = None
    ledger: Ledger = field(default_factory=Ledger)
    override: object = None  # a ready PydanticAI model, used instead of the provider (tests)

    def __post_init__(self):
        if self.provider not in PROVIDERS:
            raise ValueError(f"Unsupported provider '{self.provider}'. Supported: {', '.join(PROVIDERS)}")

    def model_for(self, fast: bool) -> str:
        return self.fast_model if fast and self.fast_model else self.model
