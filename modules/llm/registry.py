"""
Which models each provider offers, for the model picker.

OpenAI, Anthropic and Gemini lists come live from their Models APIs; Ollama's from the local
server. Lists are cached per (provider, key) for MODEL_LIST_TTL seconds (default 6h). Without a
usable key, or when the call fails, a short static list is returned instead.
"""

import os
import re
import time
import threading
import hashlib
from typing import Dict, List, Optional, Tuple

from dataclasses import asdict, dataclass

import requests

from modules.logging_config import get_logger

logger = get_logger("llm.models")


@dataclass
class ModelInfo:
    provider: str
    model_id: str
    display_name: str
    tier: str  # "flagship", "efficient", "reasoning", "local"
    max_tokens: int = 128000
    supports_streaming: bool = True
    supports_temperature: bool = True
    cost_per_1k_input: float = 0.0
    cost_per_1k_output: float = 0.0


# Used when the request names no model.
DEFAULT_MODELS = {
    "openai": "gpt-4.1-2025-04-14",
    "anthropic": "claude-opus-5-5",
    "google": "gemini-2.5-flash",
    "ollama": os.environ.get("OLLAMA_MODEL", "gpt-oss:20b"),
}

CACHE_TTL_SECONDS = int(os.environ.get("MODEL_LIST_TTL", str(6 * 3600)))
MAX_OPENAI_MODELS = 12

_cache: Dict[str, Tuple[float, List[ModelInfo]]] = {}
_cache_lock = threading.Lock()

# Known prices (USD per 1K tokens). The Models APIs don't return pricing, so
# models missing here are shown without a price instead of a wrong one.
_PRICES: Dict[str, Tuple[float, float]] = {
    # Anthropic
    "claude-fable-5-1": (0.010, 0.050),
    "claude-fable-5": (0.010, 0.050),
    "claude-opus-5-5": (0.004, 0.020),
    "claude-opus-5": (0.005, 0.025),
    "claude-opus-4-8": (0.005, 0.025),
    "claude-opus-4-7": (0.005, 0.025),
    "claude-opus-4-6": (0.005, 0.025),
    "claude-sonnet-5-5": (0.002, 0.010),
    "claude-sonnet-5": (0.002, 0.010),
    "claude-sonnet-4-6": (0.003, 0.015),
    "claude-sonnet-4": (0.003, 0.015),
    "claude-haiku-5-5": (0.0001, 0.0005),
    "claude-haiku-4-5": (0.001, 0.005),
    # OpenAI
    "gpt-5-nano": (0.00005, 0.0004),
    "gpt-5-mini": (0.00025, 0.002),
    "gpt-5": (0.00125, 0.010),
    "gpt-4.1-nano": (0.0001, 0.0004),
    "gpt-4.1-mini": (0.0004, 0.0016),
    "gpt-4.1": (0.002, 0.008),
    "gpt-4o-mini": (0.00015, 0.0006),
    "gpt-4o": (0.0025, 0.010),
    "o4-mini": (0.0011, 0.0044),
    "o3-mini": (0.0011, 0.0044),
    "o3": (0.002, 0.008),
    # Google
    "gemini-2.5-pro": (0.00125, 0.010),
    "gemini-2.5-flash": (0.0003, 0.0025),
    "gemini-2.5-flash-lite": (0.0001, 0.0004),
}


_SNAPSHOT_SUFFIX = re.compile(r"^-(\d{8}|\d{4}-\d{2}-\d{2})$")


def _price_for(model_id: str) -> Tuple[float, float]:
    """Exact match, or a dated snapshot of a known model. Anything else
    (e.g. gpt-5.1 vs gpt-5) is unknown rather than guessed."""
    if model_id in _PRICES:
        return _PRICES[model_id]
    for known, price in _PRICES.items():
        if model_id.startswith(known) and _SNAPSHOT_SUFFIX.match(model_id[len(known):]):
            return price
    return (0.0, 0.0)


def is_usable_key(api_key: Optional[str]) -> bool:
    """Reject empty keys and the placeholders from .env.example."""
    if not api_key or len(api_key) < 20:
        return False
    lowered = api_key.lower()
    return not any(p in lowered for p in ("your", "here", "xxxx", "change"))


# ─── OpenAI ─────────────────────────────────────────────────────────────────

_OPENAI_INCLUDE = re.compile(r"^(gpt-\d|o\d)")
# Non-chat or Chat-Completions-incompatible variants
_OPENAI_EXCLUDE = (
    "audio", "realtime", "tts", "transcribe", "image", "search", "embedding",
    "instruct", "moderation", "codex", "computer-use", "deep-research",
    "-pro", "chat-latest", "gpt-3.5", "gpt-4-", "gpt-4.5", "oss",
)
_DATE_SUFFIX = re.compile(r"-\d{4}-\d{2}-\d{2}$")


def is_openai_reasoning_model(model_id: str) -> bool:
    """o-series and GPT-5 family: no temperature, need max_completion_tokens."""
    return bool(re.match(r"^(o\d|gpt-5)", model_id))


def _openai_display_name(model_id: str) -> str:
    """gpt-5.1-mini -> GPT-5.1 Mini, o4-mini -> o4 Mini"""
    head, rest = ("GPT-", model_id[4:]) if model_id.startswith("gpt-") else ("", model_id)
    parts = rest.split("-")
    return head + parts[0] + "".join(" " + p.capitalize() for p in parts[1:])


def _openai_tier(model_id: str) -> str:
    if re.match(r"^o\d", model_id):
        return "reasoning"
    if "mini" in model_id or "nano" in model_id:
        return "efficient"
    return "flagship"


def _fetch_openai(api_key: str) -> List[ModelInfo]:
    from openai import OpenAI

    client = OpenAI(api_key=api_key, timeout=15.0)
    raw = [
        m for m in client.models.list()
        if _OPENAI_INCLUDE.match(m.id) and not any(x in m.id for x in _OPENAI_EXCLUDE)
    ]
    ids = {m.id for m in raw}
    # Hide dated snapshots when their alias is also listed
    raw = [m for m in raw if not (_DATE_SUFFIX.search(m.id) and _DATE_SUFFIX.sub("", m.id) in ids)]
    raw.sort(key=lambda m: getattr(m, "created", 0) or 0, reverse=True)

    models = []
    for m in raw[:MAX_OPENAI_MODELS]:
        cost_in, cost_out = _price_for(m.id)
        models.append(ModelInfo(
            provider="openai", model_id=m.id,
            display_name=_openai_display_name(m.id), tier=_openai_tier(m.id),
            max_tokens=128000, supports_streaming=True,
            supports_temperature=not is_openai_reasoning_model(m.id),
            cost_per_1k_input=cost_in, cost_per_1k_output=cost_out,
        ))
    return models


# ─── Anthropic ──────────────────────────────────────────────────────────────

# Older Claude models that still accept the temperature parameter. Newer models
# (Opus 4.7+, Sonnet 5+, Haiku 5.5, Fable) reject sampling parameters with a 400.
_ANTHROPIC_TEMPERATURE_PREFIXES = (
    "claude-3", "claude-opus-4-0", "claude-opus-4-1", "claude-opus-4-2025",
    "claude-sonnet-4-0", "claude-sonnet-4-2025", "claude-opus-4-5", "claude-sonnet-4-5",
    "claude-haiku-4-5", "claude-opus-4-6", "claude-sonnet-4-6",
)


def anthropic_supports_temperature(model_id: str) -> bool:
    return model_id.startswith(_ANTHROPIC_TEMPERATURE_PREFIXES)


def _fetch_anthropic(api_key: str) -> List[ModelInfo]:
    import anthropic

    client = anthropic.Anthropic(api_key=api_key, timeout=15.0, max_retries=1)
    models = []
    seen_names = set()
    # The API returns the newest models first
    for m in client.models.list():
        name = getattr(m, "display_name", None) or m.id
        if name in seen_names:
            continue
        seen_names.add(name)
        cost_in, cost_out = _price_for(m.id)
        models.append(ModelInfo(
            provider="anthropic", model_id=m.id, display_name=name,
            tier="efficient" if "haiku" in m.id else "flagship",
            max_tokens=getattr(m, "max_input_tokens", None) or 200000,
            supports_streaming=True,
            supports_temperature=anthropic_supports_temperature(m.id),
            cost_per_1k_input=cost_in, cost_per_1k_output=cost_out,
        ))
    return models


# ─── Google ─────────────────────────────────────────────────────────────────

_GEMINI_EXCLUDE = (
    "embedding", "tts", "image", "live", "audio", "computer-use", "robotics", "aqa", "gemma", "nano", "thinking", "latest",
)
# Pinned builds and dated previews of a model that is also listed under its plain name.
_GEMINI_VARIANT = re.compile(r"^-(\d{3}|latest|(preview|exp)(-\d{2}){1,3}(-\d{4})?)$")
_GEMINI_VERSION = re.compile(r"^gemini-(\d+(?:\.\d+)?)")
MAX_GEMINI_MODELS = 10


def _gemini_rank(model_id: str) -> tuple:
    """Newest version first, then Pro > Flash > Flash-Lite, then stable before preview."""
    m = _GEMINI_VERSION.match(model_id)
    version = float(m.group(1)) if m else 0.0
    size = 2 if "-pro" in model_id else 0 if "lite" in model_id else 1
    return (-version, -size, "preview" in model_id or "exp" in model_id, model_id)


def _pick_gemini(ids: List[str]) -> List[str]:
    """Chat-capable Gemini ids, without pinned/dated duplicates, best first."""
    ids = [i for i in ids if i.startswith("gemini-") and not any(x in i for x in _GEMINI_EXCLUDE)]
    plain = set(ids)
    keep = [
        i for i in ids
        if not any(i.startswith(base) and _GEMINI_VARIANT.match(i[len(base):]) for base in plain if base != i)
    ]
    return sorted(keep, key=_gemini_rank)[:MAX_GEMINI_MODELS]


def _fetch_google(api_key: str) -> List[ModelInfo]:
    from google import genai

    client = genai.Client(api_key=api_key, http_options={"timeout": 15_000})
    found = {
        (m.name or "").removeprefix("models/"): m
        for m in client.models.list()
        if "generateContent" in (m.supported_actions or [])
    }
    models = []
    for model_id in _pick_gemini(list(found)):
        m = found[model_id]
        cost_in, cost_out = _price_for(model_id)
        models.append(ModelInfo(
            provider="google", model_id=model_id,
            display_name=m.display_name or model_id,
            tier="flagship" if "-pro" in model_id else "efficient",
            max_tokens=m.input_token_limit or 1000000,
            supports_streaming=True, supports_temperature=True,
            cost_per_1k_input=cost_in, cost_per_1k_output=cost_out,
        ))
    return models


# ─── Ollama ─────────────────────────────────────────────────────────────────


def ollama_root() -> str:
    """The Ollama server (OLLAMA_BASE_URL may end in /v1, the OpenAI-compatible path)."""
    url = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434/v1").rstrip("/")
    return url[:-3] if url.endswith("/v1") else url


def _fetch_ollama(_key: str = "") -> List[ModelInfo]:
    # A server the user configured, not report content: no SSRF guard here, on purpose.
    resp = requests.get(f"{ollama_root()}/api/tags", timeout=3)
    resp.raise_for_status()
    return [
        ModelInfo(provider="ollama", model_id=m["name"], display_name=m["name"], tier="local",
                  max_tokens=128000, supports_temperature=True)
        for m in resp.json().get("models", [])
    ]


_FETCHERS = {"openai": _fetch_openai, "anthropic": _fetch_anthropic, "google": _fetch_google}


_STATIC = {
    "openai": [
        ModelInfo("openai", "gpt-5", "GPT-5", "flagship", 400000, True, False, 0.00125, 0.010),
        ModelInfo("openai", "gpt-5-mini", "GPT-5 Mini", "efficient", 400000, True, False, 0.00025, 0.002),
        ModelInfo("openai", "gpt-4.1-2025-04-14", "GPT-4.1", "flagship", 128000, True, True, 0.002, 0.008),
    ],
    "anthropic": [
        ModelInfo("anthropic", "claude-opus-5-5", "Claude Opus 5.5", "flagship", 1000000, True, False, 0.004, 0.020),
        ModelInfo("anthropic", "claude-sonnet-5-5", "Claude Sonnet 5.5", "flagship", 1000000, True, False, 0.002, 0.010),
        ModelInfo("anthropic", "claude-haiku-5-5", "Claude Haiku 5.5", "efficient", 1000000, True, False, 0.0001, 0.0005),
    ],
    "google": [
        ModelInfo("google", "gemini-2.5-pro", "Gemini 2.5 Pro", "flagship", 1000000, True, True, 0.00125, 0.010),
        ModelInfo("google", "gemini-2.5-flash", "Gemini 2.5 Flash", "efficient", 1000000, True, True, 0.0003, 0.0025),
        ModelInfo("google", "gemini-2.5-flash-lite", "Gemini 2.5 Flash-Lite", "efficient", 1000000, True, True, 0.0001, 0.0004),
    ],
    "ollama": [],
}


def _static_models(provider: str) -> List[ModelInfo]:
    return list(_STATIC.get(provider, []))


def get_models(provider: str, api_key: Optional[str] = None, force_refresh: bool = False) -> Tuple[List[ModelInfo], bool]:
    """
    Return (models, is_live) for a provider.
    Uses the given key, else the provider key from the environment.
    """
    if provider == "ollama":
        try:
            return _fetch_ollama(), True
        except Exception as e:
            logger.info(f"Ollama not reachable at {ollama_root()}: {e}")
            return [], False
    fetcher = _FETCHERS.get(provider)
    if not fetcher:
        return _static_models(provider), False

    key = api_key if is_usable_key(api_key) else os.environ.get(f"{provider.upper()}_API_KEY", "")
    if not is_usable_key(key):
        return _static_models(provider), False

    cache_key = f"{provider}:{hashlib.sha256(key.encode()).hexdigest()[:16]}"
    now = time.time()
    with _cache_lock:
        cached = _cache.get(cache_key)
        if cached and not force_refresh and now - cached[0] < CACHE_TTL_SECONDS:
            return cached[1], True

    try:
        models = fetcher(key)
    except Exception as e:
        logger.warning(f"Live model list for {provider} failed, using fallback: {e}")
        if cached:
            return cached[1], True
        return _static_models(provider), False

    if not models:
        return _static_models(provider), False

    with _cache_lock:
        _cache[cache_key] = (now, models)
    logger.info(f"Fetched {len(models)} live {provider} models")
    return models, True


# ─── Picker data ────────────────────────────────────────────────────────────

_PROVIDER_META = [
    ("openai", "OpenAI", "sk-"),
    ("anthropic", "Anthropic", "sk-ant-"),
    ("google", "Google Gemini", "AIza"),
    ("ollama", "Ollama (local)", ""),
]


def get_available_providers(api_keys: Optional[Dict[str, str]] = None, force_refresh: bool = False) -> List[Dict]:
    """
    Providers and their models for the UI: {provider, display_name, models, key_prefix, live}.
    `api_keys` (provider → key) lets a connected session fetch its provider's live list.
    """
    api_keys = api_keys or {}
    out = []
    for name, display_name, key_prefix in _PROVIDER_META:
        models, live = get_models(name, api_keys.get(name), force_refresh=force_refresh)
        fields = ("model_id", "display_name", "tier", "max_tokens", "supports_streaming", "cost_per_1k_input", "cost_per_1k_output")
        out.append({
            "provider": name,
            "display_name": display_name,
            "models": [{k: v for k, v in asdict(m).items() if k in fields} for m in models],
            "key_prefix": key_prefix,
            "live": live,
            "needs_key": name != "ollama",
        })
    return out
