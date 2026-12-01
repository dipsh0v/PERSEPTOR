"""Live model list filtering (no network)."""

from modules.ai.model_registry import _pick_gemini


def test_gemini_list_keeps_chat_models_newest_first():
    ids = [
        "gemini-2.0-flash", "gemini-2.0-flash-001", "gemini-2.5-flash", "gemini-2.5-flash-lite",
        "gemini-2.5-flash-preview-09-2025", "gemini-2.5-pro", "gemini-2.5-pro-preview-06-05",
        "gemini-3-pro-preview", "gemini-2.5-flash-image", "gemini-embedding-001", "gemini-flash-latest",
    ]
    assert _pick_gemini(ids) == [
        "gemini-3-pro-preview", "gemini-2.5-pro", "gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-2.0-flash",
    ]
