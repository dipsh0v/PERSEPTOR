"""
One typed model call.

    summary = run(engine, "summary", str, instructions, prompt, effort="low")
    found = run(engine, "extraction", Extraction, instructions, prompt, effort="medium")

The output is validated against the Pydantic type: the provider's own structured output where it
has one (schema-constrained decoding), a forced tool call otherwise. Requests are streamed under
the hood so long answers don't hit idle-connection drops. Every call, failed or not, goes into the
run's Ledger with its tokens, cost and time; failures raise LLMError with a reason.
"""

import asyncio
import os
import time
from typing import Any, Optional, Sequence, Type, TypeVar, Union

os.environ.setdefault("PYDANTIC_AI_NO_BANNER", "1")

from pydantic_ai import Agent, CancellationToken, NativeOutput, ToolOutput, exceptions as pai  # noqa: E402
from pydantic_ai.messages import ModelResponse  # noqa: E402
from pydantic_ai.usage import UsageLimits  # noqa: E402

from modules.llm.engine import Call, Engine, LLMError  # noqa: E402
from modules.logging_config import get_logger  # noqa: E402

logger = get_logger("llm")

T = TypeVar("T")
Prompt = Union[str, Sequence[Any]]  # text, or text with images (pydantic_ai BinaryContent)

MAX_OUTPUT_TOKENS = 32000  # thinking included; enough that thinking doesn't crowd out the answer
# Small local models can loop until the limit; a lower cap makes that fail in minutes, not a quarter hour.
LOCAL_MAX_OUTPUT_TOKENS = int(os.environ.get("OLLAMA_MAX_TOKENS", "8192"))
CALL_TIMEOUT_S = 900
# Times an answer that fails validation is sent back with the errors (small local models need it).
OUTPUT_RETRIES = 2
OLLAMA_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434/v1")

# Effort → thinking. Reading and reformatting need none; writing detections needs some.
THINKING = {"low": False, "medium": "medium", "high": "high"}


def build_model(engine: Engine, model_name: str):
    """A PydanticAI model for the engine's provider (built per call: clients are bound to an event loop)."""
    if engine.override is not None:
        return engine.override
    if engine.provider == "anthropic":
        from pydantic_ai.models.anthropic import AnthropicModel
        from pydantic_ai.providers.anthropic import AnthropicProvider

        return AnthropicModel(model_name, provider=AnthropicProvider(api_key=engine.api_key))
    if engine.provider == "openai":
        from pydantic_ai.models.openai import OpenAIResponsesModel
        from pydantic_ai.providers.openai import OpenAIProvider

        return OpenAIResponsesModel(model_name, provider=OpenAIProvider(api_key=engine.api_key))
    if engine.provider == "google":
        from pydantic_ai.models.google import GoogleModel
        from pydantic_ai.providers.google import GoogleProvider

        return GoogleModel(model_name, provider=GoogleProvider(api_key=engine.api_key))
    if engine.provider == "ollama":
        from pydantic_ai.models.openai import OpenAIChatModel
        from pydantic_ai.providers.ollama import OllamaProvider

        return OpenAIChatModel(model_name, provider=OllamaProvider(base_url=engine.base_url or OLLAMA_URL))
    raise LLMError("provider", f"Unsupported provider '{engine.provider}'")


def _output_spec(engine: Engine, output_type):
    if output_type is str:
        return str
    # Providers (Ollama too) constrain decoding to the schema; PydanticAI's test models only do tool calls.
    return ToolOutput(output_type) if engine.override is not None else NativeOutput(output_type)


_ERRORS = (
    (pai.OutputTokenLimitExceeded, "max_tokens", "reached its output limit before finishing the answer"),
    (pai.ContentFilterError, "refusal", "declined the request"),
    (pai.ModelContextWindowExceededError, "context_window", "cannot fit the report in its context window"),
    (pai.ModelRateLimitError, "rate_limit", "rate limit reached; try again shortly"),
    (pai.ModelQuotaExceededError, "quota", "account quota or credit exhausted"),
    (pai.ModelAuthenticationError, "auth", "rejected the API key"),
    (pai.ModelNotFoundError, "not_found", "model not found for this key"),
    (pai.ModelTimeoutError, "timeout", "timed out"),
    (pai.ModelRequestTimeout, "timeout", "timed out"),
    (pai.ModelConnectionError, "connection", "could not be reached"),
    (pai.UsageLimitExceeded, "budget", "would exceed the run's budget"),
    (pai.RunCancelled, "cancelled", "call cancelled"),
    (pai.UnexpectedModelBehavior, "invalid_output", "did not return output matching the expected format"),
    (pai.ModelAPIError, "provider", "returned an error"),
)


def _classify(e: Exception, model: str, step: str) -> LLMError:
    for cls, reason, text in _ERRORS:
        if isinstance(e, cls):
            detail = str(e).strip().splitlines()[0][:200] if str(e).strip() else ""
            return LLMError(reason, f"{model} {text}" + (f" ({detail})" if detail and reason in ("provider", "invalid_output") else ""), step, model)
    return LLMError("provider", f"{model}: {type(e).__name__}: {str(e)[:200]}", step, model)


def _cost(messages) -> Optional[float]:
    total = 0.0
    for m in messages:
        if isinstance(m, ModelResponse):
            try:
                total += float(m.cost().total_price)
            except Exception:
                return None  # unknown price (local or brand-new model)
    return total


async def _drain(ctx, events):
    async for _ in events:
        pass


# Failures worth another try: the network dropped or the provider asked us to slow down.
RETRY_REASONS = ("connection", "rate_limit")
RETRY_DELAYS_S = (3, 10)


async def run_async(engine: Engine, step: str, output_type: Type[T], instructions: str, prompt: Prompt, **kwargs) -> T:
    """One model step, retried after a dropped connection or a rate limit. Every attempt is in the ledger."""
    for delay in RETRY_DELAYS_S:
        try:
            return await _attempt(engine, step, output_type, instructions, prompt, **kwargs)
        except LLMError as e:
            if e.reason not in RETRY_REASONS:
                raise
            logger.info(f"{step}: {e.reason}, trying again in {delay}s")
            await asyncio.sleep(delay)
    return await _attempt(engine, step, output_type, instructions, prompt, **kwargs)


async def _attempt(
    engine: Engine,
    step: str,
    output_type: Type[T],
    instructions: str,
    prompt: Prompt,
    effort: str = "low",
    fast: bool = False,
    max_tokens: int = MAX_OUTPUT_TOKENS,
) -> T:
    ledger = engine.ledger
    ledger.check(step)
    model_name = engine.model_for(fast)
    agent = Agent(
        build_model(engine, model_name), output_type=_output_spec(engine, output_type), instructions=instructions,
        retries={"output": OUTPUT_RETRIES},
    )
    # Local and test models have no price, so a cost limit could not be enforced (and would warn).
    priced = engine.provider != "ollama" and engine.override is None
    remaining = ledger.remaining_usd() if priced else None
    started = time.perf_counter()
    call = Call(step=step, model=model_name, status="ok")
    token = CancellationToken()
    unregister = ledger.on_cancel(token.cancel)
    try:
        result = await agent.run(
            prompt,
            model_settings={"max_tokens": min(max_tokens, LOCAL_MAX_OUTPUT_TOKENS) if engine.provider == "ollama" else max_tokens, "thinking": THINKING.get(effort, False)},
            usage_limits=UsageLimits(cost_limit=remaining) if remaining is not None else None,
            event_stream_handler=_drain,  # stream the request; the whole answer is still returned at once
            timeout=CALL_TIMEOUT_S,
            cancellation_token=token,
        )
    except Exception as e:  # noqa: BLE001 - every failure becomes an LLMError with a reason
        err = _classify(e, model_name, step)
        call.status, call.error, call.seconds = err.reason, str(err), time.perf_counter() - started
        ledger.add(call)
        logger.warning(f"{step} failed on {model_name}: {err}")
        raise err from e
    finally:
        unregister()

    usage = result.usage
    call.input_tokens = usage.input_tokens or 0
    call.output_tokens = usage.output_tokens or 0
    call.cache_read_tokens = usage.cache_read_tokens or 0
    call.cache_write_tokens = usage.cache_write_tokens or 0
    call.reasoning_tokens = usage.output_reasoning_tokens or 0
    call.cost_usd = _cost(result.all_messages())
    call.seconds = time.perf_counter() - started
    ledger.add(call)
    logger.info(
        f"{step} on {model_name}: {call.input_tokens} in / {call.output_tokens} out"
        + (f" / ${call.cost_usd:.4f}" if call.cost_usd is not None else "")
        + f" / {call.seconds:.1f}s"
    )
    return result.output


async def run_agent_async(
    engine: Engine,
    step: str,
    output_type: Type[T],
    instructions: str,
    prompt: Prompt,
    tools: Sequence[Any],
    max_requests: int = 12,
    effort: str = "medium",
    message_history: Optional[list] = None,
) -> T:
    """A model run that may call tools, at most `max_requests` model requests, within the run's budget.
    One ledger entry covers the whole run. Not retried: the tools it called would be called again."""
    ledger = engine.ledger
    ledger.check(step)
    model_name = engine.model_for(False)
    agent = Agent(
        build_model(engine, model_name), output_type=ToolOutput(output_type) if output_type is not str else str,
        instructions=instructions, tools=list(tools), retries={"output": OUTPUT_RETRIES, "tool": 2},
    )
    priced = engine.provider != "ollama" and engine.override is None
    remaining = ledger.remaining_usd() if priced else None
    started = time.perf_counter()
    call = Call(step=step, model=model_name, status="ok")
    token = CancellationToken()
    unregister = ledger.on_cancel(token.cancel)
    try:
        result = await agent.run(
            prompt,
            message_history=message_history,
            model_settings={"max_tokens": LOCAL_MAX_OUTPUT_TOKENS if engine.provider == "ollama" else 16000,
                            "thinking": THINKING.get(effort, False)},
            usage_limits=UsageLimits(request_limit=max_requests, **({"cost_limit": remaining} if remaining is not None else {})),
            timeout=CALL_TIMEOUT_S,
            cancellation_token=token,
        )
    except Exception as e:  # noqa: BLE001
        err = _classify(e, model_name, step)
        if isinstance(e, pai.UsageLimitExceeded) and "request" in str(e).lower():
            err = LLMError("steps", f"{model_name} used all {max_requests} steps without finishing", step, model_name)
        call.status, call.error, call.seconds = err.reason, str(err), time.perf_counter() - started
        ledger.add(call)
        logger.warning(f"{step} failed on {model_name}: {err}")
        raise err from e
    finally:
        unregister()
    usage = result.usage
    call.input_tokens = usage.input_tokens or 0
    call.output_tokens = usage.output_tokens or 0
    call.cache_read_tokens = usage.cache_read_tokens or 0
    call.reasoning_tokens = usage.output_reasoning_tokens or 0
    call.cost_usd = _cost(result.all_messages())
    call.seconds = time.perf_counter() - started
    ledger.add(call)
    logger.info(f"{step} on {model_name}: {usage.requests} requests, {call.input_tokens} in / {call.output_tokens} out")
    return result.output


def run_agent(engine: Engine, step: str, output_type: Type[T], instructions: str, prompt: Prompt, tools: Sequence[Any], **kwargs) -> T:
    return asyncio.run(run_agent_async(engine, step, output_type, instructions, prompt, tools, **kwargs))


def run(engine: Engine, step: str, output_type: Type[T], instructions: str, prompt: Prompt, **kwargs) -> T:
    """Synchronous wrapper for worker threads (each call gets its own event loop)."""
    return asyncio.run(run_async(engine, step, output_type, instructions, prompt, **kwargs))
