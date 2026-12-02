"""
Google Gemini provider, on the google-genai SDK.
The static list below is the fallback; model_registry fetches the live list.
"""

import time
from typing import List, Optional

from modules.ai.base_provider import AIProvider, AIResponse, Message, ModelInfo, ModelOutputError, TokenUsage
from modules.logging_config import get_logger

logger = get_logger("ai.google")

GOOGLE_MODELS = [
    ModelInfo(
        provider="google", model_id="gemini-2.5-pro",
        display_name="Gemini 2.5 Pro", tier="flagship",
        max_tokens=1000000, supports_streaming=True, supports_temperature=True,
        cost_per_1k_input=0.00125, cost_per_1k_output=0.01,
    ),
    ModelInfo(
        provider="google", model_id="gemini-2.5-flash",
        display_name="Gemini 2.5 Flash", tier="efficient",
        max_tokens=1000000, supports_streaming=True, supports_temperature=True,
        cost_per_1k_input=0.0003, cost_per_1k_output=0.0025,
    ),
    ModelInfo(
        provider="google", model_id="gemini-2.5-flash-lite",
        display_name="Gemini 2.5 Flash-Lite", tier="efficient",
        max_tokens=1000000, supports_streaming=True, supports_temperature=True,
        cost_per_1k_input=0.0001, cost_per_1k_output=0.0004,
    ),
]

_MODEL_MAP = {m.model_id: m for m in GOOGLE_MODELS}


class GoogleProvider(AIProvider):
    """Google Gemini API provider."""

    def __init__(self, api_key: str, default_model: str = "gemini-2.5-flash", **kwargs):
        super().__init__(api_key, default_model, **kwargs)
        try:
            from google import genai
            from google.genai import types
        except ImportError:
            raise ImportError("google-genai package is required. Install with: pip install google-genai>=1.0")
        self._client = genai.Client(api_key=api_key)
        self._types = types
        logger.info(f"Google provider initialized with model: {default_model}")

    @property
    def provider_name(self) -> str:
        return "google"

    def _request(self, messages: List[Message], temperature: float, max_tokens: int):
        """(contents, config): system messages become the system instruction."""
        system = "\n".join(m.content for m in messages if m.role == "system")
        contents = [
            {"role": "model" if m.role == "assistant" else "user", "parts": [{"text": m.content}]}
            for m in messages
            if m.role in ("user", "assistant")
        ]
        if not contents:
            # Only a system prompt: send it as the user turn.
            contents, system = [{"role": "user", "parts": [{"text": system}]}], ""
        config = self._types.GenerateContentConfig(
            temperature=temperature,
            max_output_tokens=max_tokens,
            system_instruction=system or None,
        )
        return contents, config

    def generate(
        self,
        messages: List[Message],
        model: Optional[str] = None,
        temperature: float = 0.1,
        max_tokens: int = 16384,
        effort: Optional[str] = None,
        **kwargs,
    ) -> AIResponse:
        model_id = self._resolve_model(model)
        start_time = time.perf_counter()
        contents, config = self._request(messages, temperature, max_tokens)

        response = self._client.models.generate_content(model=model_id, contents=contents, config=config)
        latency = (time.perf_counter() - start_time) * 1000

        meta = response.usage_metadata
        usage = TokenUsage(
            prompt_tokens=(meta.prompt_token_count or 0) if meta else 0,
            completion_tokens=(meta.candidates_token_count or 0) if meta else 0,
            total_tokens=(meta.total_token_count or 0) if meta else 0,
        )
        logger.info(
            "Google generation complete",
            extra={"model": model_id, "tokens": usage.total_tokens, "duration_ms": latency},
        )
        finish = str(response.candidates[0].finish_reason or "") if response.candidates else ""
        result = AIResponse(
            content=response.text or "",
            model=model_id,
            provider="google",
            usage=usage,
            latency_ms=latency,
            finish_reason=finish,
            raw_response=response,
        )
        if "MAX_TOKENS" in finish:
            raise ModelOutputError("max_tokens", f"{model_id} reached its {max_tokens}-token output limit", "google", model_id, result)
        if "SAFETY" in finish or "PROHIBITED" in finish or "BLOCKLIST" in finish:
            raise ModelOutputError("refusal", f"{model_id} blocked the answer ({finish})", "google", model_id, result)
        if not result.content.strip():
            raise ModelOutputError("empty", f"{model_id} returned no text", "google", model_id, result)
        return result

    def generate_stream(self, messages, model=None, temperature=0.1, max_tokens=16384, **kwargs):
        """Stream response chunks."""
        model_id = self._resolve_model(model)
        contents, config = self._request(messages, temperature, max_tokens)
        for chunk in self._client.models.generate_content_stream(model=model_id, contents=contents, config=config):
            if chunk.text:
                yield chunk.text

    def get_model_info(self, model=None):
        model_id = self._resolve_model(model)
        return _MODEL_MAP.get(model_id, GOOGLE_MODELS[0])

    def list_models(self):
        return GOOGLE_MODELS.copy()
