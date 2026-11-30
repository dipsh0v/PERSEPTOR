"""
PERSEPTOR v2.0 - Anthropic Claude Provider
Model list is fetched live from the Models API (modules.ai.model_registry).
"""

import time
from typing import List, Optional
from modules.ai.base_provider import AIProvider, AIResponse, Message, ModelInfo, TokenUsage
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
        logger.info(f"Anthropic provider initialized with model: {default_model}")

    @property
    def provider_name(self) -> str:
        return "anthropic"

    def generate(
        self,
        messages: List[Message],
        model: Optional[str] = None,
        temperature: float = 0.1,
        max_tokens: int = 16384,
        **kwargs,
    ) -> AIResponse:
        model_id = self._resolve_model(model)
        start_time = time.perf_counter()

        # Anthropic separates system prompt from messages
        system_prompt = ""
        user_messages = []
        for m in messages:
            if m.role == "system":
                system_prompt += m.content + "\n"
            else:
                user_messages.append({"role": m.role, "content": m.content})

        # Ensure at least one user message
        if not user_messages:
            user_messages = [{"role": "user", "content": system_prompt.strip()}]
            system_prompt = ""

        params = {
            "model": model_id,
            "max_tokens": max_tokens,
            "messages": user_messages,
        }
        # Newer Claude models reject sampling parameters
        if anthropic_supports_temperature(model_id):
            params["temperature"] = temperature
        if system_prompt.strip():
            params["system"] = system_prompt.strip()

        response = self._client.messages.create(**params)
        latency = (time.perf_counter() - start_time) * 1000

        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            logger.warning(f"Claude declined the request (category: {getattr(details, 'category', None)})")

        content = ""
        for block in response.content:
            if hasattr(block, "text"):
                content += block.text
            elif hasattr(block, "thinking"):
                # Extended thinking blocks - log but don't include in output
                logger.debug(f"Thinking block ({len(block.thinking)} chars): {block.thinking[:200]}")
            elif block.type == "thinking":
                # Alternative thinking block format
                thinking_text = getattr(block, "thinking", "") or getattr(block, "text", "")
                if thinking_text:
                    logger.debug(f"Thinking block ({len(thinking_text)} chars): {thinking_text[:200]}")

        usage = TokenUsage(
            prompt_tokens=response.usage.input_tokens if response.usage else 0,
            completion_tokens=response.usage.output_tokens if response.usage else 0,
            total_tokens=(
                (response.usage.input_tokens + response.usage.output_tokens)
                if response.usage else 0
            ),
        )

        logger.info(
            f"Anthropic generation complete",
            extra={"model": model_id, "tokens": usage.total_tokens, "duration_ms": latency},
        )

        return AIResponse(
            content=content,
            model=model_id,
            provider="anthropic",
            usage=usage,
            latency_ms=latency,
            finish_reason=response.stop_reason or "",
            raw_response=response,
        )

    def generate_stream(self, messages, model=None, temperature=0.1, max_tokens=16384, **kwargs):
        """Stream response chunks using Anthropic streaming API."""
        model_id = self._resolve_model(model)

        system_prompt = ""
        user_messages = []
        for m in messages:
            if m.role == "system":
                system_prompt += m.content + "\n"
            else:
                user_messages.append({"role": m.role, "content": m.content})

        if not user_messages:
            user_messages = [{"role": "user", "content": system_prompt.strip()}]
            system_prompt = ""

        params = {
            "model": model_id,
            "max_tokens": max_tokens,
            "messages": user_messages,
        }
        # Newer Claude models reject sampling parameters
        if anthropic_supports_temperature(model_id):
            params["temperature"] = temperature
        if system_prompt.strip():
            params["system"] = system_prompt.strip()

        with self._client.messages.stream(**params) as stream:
            for text in stream.text_stream:
                yield text

    def get_model_info(self, model=None):
        model_id = self._resolve_model(model)
        return find_model("anthropic", model_id) or _MODEL_MAP.get(model_id, ANTHROPIC_MODELS[0])

    def list_models(self):
        from modules.ai.model_registry import get_models
        return get_models("anthropic", self.api_key)[0]
