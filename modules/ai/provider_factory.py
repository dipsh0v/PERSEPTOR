"""
PERSEPTOR v2.0 - AI Provider Factory
Creates and caches provider instances based on configuration.
"""

import threading
from typing import Optional, Dict, List
from modules.ai.base_provider import AIProvider, ModelInfo
from modules.logging_config import get_logger

logger = get_logger("ai.factory")

# Provider instance cache: (provider_name, api_key_hash) -> AIProvider
_provider_cache: Dict[str, AIProvider] = {}
_provider_lock = threading.Lock()


def _hash_key(api_key: str) -> str:
    """Create a short hash of the API key for caching (not for security)."""
    import hashlib
    return hashlib.sha256(api_key.encode()).hexdigest()[:16]


def get_provider(
    provider_name: str,
    api_key: str,
    model: Optional[str] = None,
    **kwargs,
) -> AIProvider:
    """
    Get an AI provider instance. Cached per (provider, api_key) pair.

    Args:
        provider_name: "openai", "anthropic", or "google"
        api_key: API key for the provider
        model: Default model override
        **kwargs: Additional provider-specific arguments

    Returns:
        AIProvider instance

    Raises:
        ValueError: If provider_name is not supported
        ImportError: If required SDK is not installed
    """
    if not api_key:
        raise ValueError(f"API key is required for provider '{provider_name}'")

    cache_key = f"{provider_name}:{_hash_key(api_key)}"

    # Thread-safe cache check + creation to prevent triple initialization
    # from ThreadPoolExecutor concurrent calls
    with _provider_lock:
        if cache_key in _provider_cache:
            provider = _provider_cache[cache_key]
            # Update default model if specified
            if model:
                provider.default_model = model
            return provider

        provider_name = provider_name.lower().strip()

        if provider_name == "openai":
            from modules.ai.openai_provider import OpenAIProvider
            provider = OpenAIProvider(
                api_key=api_key,
                default_model=model or "gpt-4.1-2025-04-14",
                **kwargs,
            )

        elif provider_name == "anthropic":
            from modules.ai.anthropic_provider import AnthropicProvider
            provider = AnthropicProvider(
                api_key=api_key,
                default_model=model or "claude-opus-5-5",
                **kwargs,
            )

        elif provider_name == "google":
            from modules.ai.google_provider import GoogleProvider
            provider = GoogleProvider(
                api_key=api_key,
                default_model=model or "gemini-2.5-flash",
                **kwargs,
            )

        else:
            raise ValueError(
                f"Unsupported provider: '{provider_name}'. "
                f"Supported: openai, anthropic, google"
            )

        _provider_cache[cache_key] = provider
        logger.info(f"Created new {provider_name} provider (cached)")
    return provider


def _serialize_model(m) -> Dict:
    """Serialize a ModelInfo to dict matching frontend ModelInfo interface."""
    return {
        "model_id": m.model_id,
        "display_name": m.display_name,
        "tier": m.tier,
        "max_tokens": m.max_tokens,
        "supports_streaming": m.supports_streaming,
        "cost_per_1k_input": getattr(m, 'cost_per_1k_input', 0.0),
        "cost_per_1k_output": getattr(m, 'cost_per_1k_output', 0.0),
    }


_PROVIDER_META = [
    ("openai", "OpenAI", "sk-"),
    ("anthropic", "Anthropic", "sk-ant-"),
    ("google", "Google Gemini", "AIza"),
]


def get_available_providers(
    api_keys: Optional[Dict[str, str]] = None, force_refresh: bool = False
) -> List[Dict]:
    """Get list of available providers with their models.
    OpenAI and Anthropic lists come live from their Models APIs when a key is
    available (from api_keys or the environment); otherwise a static fallback.
    Returns format matching frontend ProviderInfo interface:
      { provider, display_name, models: ModelInfo[], key_prefix, live }
    """
    from modules.ai.model_registry import get_models

    api_keys = api_keys or {}
    providers = []
    for name, display_name, key_prefix in _PROVIDER_META:
        try:
            models, live = get_models(name, api_keys.get(name), force_refresh=force_refresh)
        except ImportError:
            continue
        providers.append({
            "provider": name,
            "display_name": display_name,
            "models": [_serialize_model(m) for m in models],
            "key_prefix": key_prefix,
            "live": live,
        })
    return providers


def clear_cache():
    """Clear the provider cache."""
    global _provider_cache
    _provider_cache.clear()
    logger.info("Provider cache cleared")
