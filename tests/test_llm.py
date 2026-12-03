"""The model layer, with PydanticAI's test models instead of a provider."""

import pytest
from pydantic_ai import exceptions as pai
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.models.test import TestModel

from modules.llm import Engine, Ledger, LLMError, run
from modules.llm.calls import _classify
from modules.llm.schemas import AttackGraph, SigmaDrafts


def _engine(model, budget=None):
    return Engine(provider="anthropic", model="test-model", override=model, ledger=Ledger(budget_usd=budget))


def test_typed_output_and_ledger():
    engine = _engine(TestModel())
    out = run(engine, "attack_graph", AttackGraph, "instructions", "report text", effort="medium")
    assert isinstance(out, AttackGraph)
    s = engine.ledger.summary()
    assert s["calls"] == 1 and s["failed"] == 0 and s["input_tokens"] > 0
    assert s["by_step"][0]["step"] == "attack_graph" and s["by_step"][0]["status"] == "ok"


def test_text_output():
    out = run(_engine(TestModel(custom_output_text="A summary.")), "summary", str, "i", "p")
    assert out == "A summary."


def test_cancelled_run_does_not_call_the_model():
    engine = _engine(TestModel())
    engine.ledger.cancel()
    with pytest.raises(LLMError) as e:
        run(engine, "summary", str, "i", "p")
    assert e.value.reason == "cancelled" and engine.ledger.summary()["calls"] == 0


def test_spent_budget_stops_the_next_call():
    from modules.llm.engine import Call

    engine = _engine(TestModel(), budget=0.01)
    engine.ledger.add(Call(step="earlier", model="m", status="ok", cost_usd=0.02))
    with pytest.raises(LLMError) as e:
        run(engine, "summary", str, "i", "p")
    assert e.value.reason == "budget"


def test_model_errors_are_recorded_with_a_reason():
    def boom(messages, info: AgentInfo):
        raise pai.ModelRateLimitError("test-model", "slow down")

    async def boom_stream(messages, info: AgentInfo):
        raise pai.ModelRateLimitError("test-model", "slow down")
        yield ""  # pragma: no cover - makes this an async generator

    engine = _engine(FunctionModel(boom, stream_function=boom_stream))
    with pytest.raises(LLMError) as e:
        run(engine, "sigma", SigmaDrafts, "i", "p")
    assert e.value.reason == "rate_limit"
    assert engine.ledger.summary()["by_step"][0]["status"] == "rate_limit"


@pytest.mark.parametrize(
    "exc, reason",
    [
        (pai.UnexpectedModelBehavior("bad"), "invalid_output"),
        (pai.ContentFilterError("blocked"), "refusal"),
        (RuntimeError("weird"), "provider"),
    ],
)
def test_classify(exc, reason):
    assert _classify(exc, "m", "s").reason == reason


def test_unknown_provider_rejected():
    with pytest.raises(ValueError):
        Engine(provider="nope", model="x")


def test_cancel_aborts_a_call_in_flight():
    import asyncio
    import threading
    import time

    async def slow_stream(messages, info: AgentInfo):
        yield "a"
        await asyncio.sleep(30)
        yield "b"

    engine = _engine(FunctionModel(stream_function=slow_stream))
    threading.Timer(0.3, engine.ledger.cancel).start()
    started = time.time()
    with pytest.raises(LLMError) as e:
        run(engine, "summary", str, "i", "p")
    assert e.value.reason == "cancelled"
    assert time.time() - started < 5, "the call stopped when the run was cancelled, not when it finished"


def test_dropped_connection_is_retried(monkeypatch):
    from modules.llm import calls

    monkeypatch.setattr(calls, "RETRY_DELAYS_S", (0, 0))
    attempts = []

    async def flaky_stream(messages, info: AgentInfo):
        attempts.append(1)
        if len(attempts) == 1:
            raise pai.ModelConnectionError("test-model", "connection reset")
        yield "ok"

    engine = _engine(FunctionModel(stream_function=flaky_stream))
    assert run(engine, "summary", str, "i", "p") == "ok"
    s = engine.ledger.summary()
    assert [c["status"] for c in s["by_step"]] == ["connection", "ok"]


def test_refusal_is_not_retried():
    async def refuse(messages, info: AgentInfo):
        raise pai.ContentFilterError("blocked")
        yield ""  # pragma: no cover

    engine = _engine(FunctionModel(stream_function=refuse))
    with pytest.raises(LLMError):
        run(engine, "summary", str, "i", "p")
    assert engine.ledger.summary()["calls"] == 1
