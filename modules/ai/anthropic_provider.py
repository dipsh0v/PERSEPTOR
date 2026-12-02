"""
Anthropic Claude provider.
Model list is fetched live from the Models API (modules.ai.model_registry).
"""

import time
from typing import List, Optional
from modules.ai.base_provider import AIProvider, AIResponse, Message, ModelInfo, ModelOutputError, TokenUsage
from modules.ai.model_registry import anthropic_supports_temperature, find_model
from modules.logging_config import get_logger

logger = get_logger("ai.anthropic")

# Fallback list, used when the live Models API can't be reached (see model_registry)
ANTHROPIC_MODELS = [
    ModelInfo(
        provider="anthropic", model_id="claude-opus-5-5",
        display_name="Claude Opus 5.5", tier="flagship",
        max_tokens=1000000, supports_streaming=True, supports_temperature=False,
        cost_per_1k_input=0.004, cost_per_1k_output=0.020,
    ),
    ModelInfo(
        provider="anthropic", model_id="claude-sonnet-5-5",
        display_name="Claude Sonnet 5.5", tier="flagship",
        max_tokens=1000000, supports_streaming=True, supports_temperature=False,
        cost_per_1k_input=0.002, cost_per_1k_output=0.010,
    ),
    ModelInfo(
        provider="anthropic", model_id="claude-haiku-5-5",
        display_name="Claude Haiku 5.5", tier="efficient",
        max_tokens=1000000, supports_streaming=True, supports_temperature=False,
        cost_per_1k_input=0.0001, cost_per_1k_output=0.0005,
    ),
]

_MODEL_MAP = {m.model_id: m for m in ANTHROPIC_MODELS}


class AnthropicProvider(AIProvider):
    """Anthropic Claude API provider."""

    def __init__(self, api_key: str, default_model: str = "claude-opus-5-5", **kwargs):
        super().__init__(api_key, default_model, **kwargs)
        try:
            import anthropic
            self._client = anthropic.Anthropic(api_key=api_key)
        except ImportError:
            raise ImportError(
                "anthropic package is required. Install with: pip install anthropic>=0.30.0"
            )
        self._caps_cache: dict = {}
        logger.info(f"Anthropic provider initialized with model: {default_model}")

    @property
    def provider_name(self) -> str:
        return "anthropic"

    def _caps(self, model_id: str) -> dict:
        """What the Models API says this model accepts (cached): effort levels, and whether thinking can be off."""
        if model_id not in self._caps_cache:
            found = {"efforts": set(), "thinking_off": False}
            try:
                caps = self._client.models.retrieve(model_id).capabilities
                effort = getattr(caps, "effort", None)
                if effort and effort.supported:
                    found["efforts"] = {lvl for lvl in ("low", "medium", "high") if getattr(getattr(effort, lvl, None), "supported", False)}
                types = getattr(getattr(caps, "thinking", None), "types", None)
                found["thinking_off"] = bool(getattr(getattr(types, "disabled", None), "supported", False))
            except Exception as e:
                logger.debug(f"Could not read capabilities for {model_id}: {e}")
            self._caps_cache[model_id] = found
        return self._caps_cache[model_id]

    def _params(self, messages: List[Message], model_id: str, temperature: float, max_tokens: int, effort: Optional[str]) -> dict:
        # Anthropic takes the system prompt separately from the turns
        system_prompt = "\n".join(m.content for m in messages if m.role == "system").strip()
        turns = [{"role": m.role, "content": m.content} for m in messages if m.role != "system"]
        if not turns:
            turns, system_prompt = [{"role": "user", "content": system_prompt}], ""

        params = {"model": model_id, "max_tokens": max_tokens, "messages": turns}
        if system_prompt:
            params["system"] = system_prompt
        caps = self._caps(model_id)
        if effort and effort in caps["efforts"]:
            params["output_config"] = {"effort": effort}
        # Extraction and formatting don't need thinking; where the model allows it, skip it entirely.
        if effort == "low" and caps["thinking_off"]:
            params["thinking"] = {"type": "disabled"}
        # Older models still take temperature; SDK 2.x no longer has the argument, so send it raw.
        if anthropic_supports_temperature(model_id):
            params["extra_body"] = {"temperature": temperature}
        return params

    def generate(
        self,
        messages: List[Message],
        model: Optional[str] = None,
        temperature: float = 0.1,
        max_tokens: int = 32000,
        effort: Optional[str] = None,
        **kwargs,
    ) -> AIResponse:
        model_id = self._resolve_model(model)
        start_time = time.perf_counter()

        # Streamed even though we wait for the whole answer: long non-streamed requests get their idle
        # connection dropped ("Connection error") and the API refuses ones that may exceed 10 minutes.
        with self._client.messages.stream(**self._params(messages, model_id, temperature, max_tokens, effort)) as stream:
            response = stream.get_final_message()
        latency = (time.perf_counter() - start_time) * 1000

        # Thinking blocks are the model's working; only text blocks are the answer.
        content = "".join(block.text for block in response.content if getattr(block, "type", "") == "text")

        usage = TokenUsage(
            prompt_tokens=response.usage.input_tokens if response.usage else 0,
            completion_tokens=response.usage.output_tokens if response.usage else 0,
            total_tokens=(response.usage.input_tokens + response.usage.output_tokens) if response.usage else 0,
        )
        logger.info(
            "Anthropic generation complete",
            extra={"model": model_id, "tokens": usage.total_tokens, "duration_ms": latency, "stop_reason": response.stop_reason},
        )
        result = AIResponse(
            content=content,
            model=model_id,
            provider="anthropic",
            usage=usage,
            latency_ms=latency,
            finish_reason=response.stop_reason or "",
            raw_response=response,
        )

        if response.stop_reason == "refusal":
            category = getattr(getattr(response, "stop_details", None), "category", None)
            raise ModelOutputError("refusal", f"Claude declined the request ({category or 'no category given'})", "anthropic", model_id, result)
        if response.stop_reason == "max_tokens":
            raise ModelOutputError(
                "max_tokens",
                f"{model_id} reached its {max_tokens}-token output limit"
                + (" before writing an answer" if not content.strip() else " and the answer was cut off"),
                "anthropic", model_id, result,
            )
        if not content.strip():
            raise ModelOutputError("empty", f"{model_id} returned no text", "anthropic", model_id, result)
        return result

    def generate_stream(self, messages, model=None, temperature=0.1, max_tokens=32000, effort=None, **kwargs):
        """Stream response chunks using Anthropic streaming API."""
        model_id = self._resolve_model(model)
        with self._client.messages.stream(**self._params(messages, model_id, temperature, max_tokens, effort)) as stream:
            for text in stream.text_stream:
                yield text

    def get_model_info(self, model=None):
        model_id = self._resolve_model(model)
        return find_model("anthropic", model_id) or _MODEL_MAP.get(model_id, ANTHROPIC_MODELS[0])

    def list_models(self):
        from modules.ai.model_registry import get_models
        return get_models("anthropic", self.api_key)[0]
