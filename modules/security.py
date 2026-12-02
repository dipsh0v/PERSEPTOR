"""
Input validation and response hardening.
Input validation, output sanitization, SSRF prevention, rate limiting helpers.
"""

import re
from typing import Tuple
from modules.logging_config import get_logger
from modules.net import BlockedURL, check_url

logger = get_logger("security")

# ─── Input Validation ─────────────────────────────────────────────────────────

# Maximum sizes for various inputs
MAX_URL_LENGTH = 2048
MAX_TEXT_LENGTH = 500_000  # 500KB of text
MAX_PROMPT_LENGTH = 10_000
MAX_API_KEY_LENGTH = 256

# Allowed URL schemes
ALLOWED_SCHEMES = {"http", "https"}


# Dangerous characters/patterns in user input
DANGEROUS_PATTERNS = [
    re.compile(r'<script', re.IGNORECASE),
    re.compile(r'javascript:', re.IGNORECASE),
    re.compile(r'on\w+\s*=', re.IGNORECASE),
    re.compile(r'data:\s*text/html', re.IGNORECASE),
    re.compile(r'vbscript:', re.IGNORECASE),
]


def validate_url(url: str) -> Tuple[bool, str]:
    """
    Validate a URL for safety. Returns (is_valid, error_message).
    Checks: length, scheme, SSRF (private IPs), DNS resolution.
    """
    if not url or not isinstance(url, str):
        return False, "URL is required"

    url = url.strip()

    if len(url) > MAX_URL_LENGTH:
        return False, f"URL exceeds maximum length of {MAX_URL_LENGTH} characters"

    try:
        check_url(url)
    except BlockedURL as e:
        return False, str(e)
    except Exception:
        return False, "Invalid URL format"
    return True, ""


def validate_api_key(api_key: str) -> Tuple[bool, str]:
    """Validate API key format."""
    if not api_key or not isinstance(api_key, str):
        return False, "API key is required"

    api_key = api_key.strip()

    if len(api_key) > MAX_API_KEY_LENGTH:
        return False, "API key exceeds maximum length"

    if len(api_key) < 10:
        return False, "API key is too short"

    # Check for common invalid patterns
    if any(p.search(api_key) for p in DANGEROUS_PATTERNS):
        logger.warning("Dangerous pattern detected in API key input")
        return False, "Invalid API key format"

    return True, ""


def validate_prompt(prompt: str) -> Tuple[bool, str]:
    """Validate prompt input."""
    if not prompt or not isinstance(prompt, str):
        return False, "Prompt is required"

    prompt = prompt.strip()

    if len(prompt) > MAX_PROMPT_LENGTH:
        return False, f"Prompt exceeds maximum length of {MAX_PROMPT_LENGTH} characters"

    if len(prompt) < 5:
        return False, "Prompt is too short"

    return True, ""


# ─── Output Sanitization ─────────────────────────────────────────────────────

def sanitize_for_json(obj):
    """Recursively sanitize an object for safe JSON output."""
    if isinstance(obj, str):
        # Remove null bytes and control characters
        cleaned = obj.replace('\x00', '')
        cleaned = re.sub(r'[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]', '', cleaned)
        return cleaned
    elif isinstance(obj, dict):
        return {sanitize_for_json(k): sanitize_for_json(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [sanitize_for_json(item) for item in obj]
    elif isinstance(obj, (int, float, bool, type(None))):
        return obj
    else:
        return str(obj)


# ─── Request Validation ──────────────────────────────────────────────────────

# ─── Security Headers ────────────────────────────────────────────────────────

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "X-XSS-Protection": "1; mode=block",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
}


def apply_security_headers(response):
    """Apply security headers to a Flask response object."""
    for header, value in SECURITY_HEADERS.items():
        response.headers[header] = value
    return response
