"""
Rendering a page in headless Chromium, for reports that only appear after JavaScript runs.

Every request the page makes goes through the same address check as the plain fetcher, so the
page cannot reach private or internal hosts. The rendered HTML is read by the same reader as a
static page.
"""

import asyncio
from urllib.parse import urlparse

from modules.logging_config import get_logger
from modules.net import USER_AGENT, host_is_public

logger = get_logger("reading.browser")

LOAD_TIMEOUT_MS = 45_000
SETTLE_MS = 3_000


async def _guard(context) -> None:
    """Abort requests to hosts that resolve to non-public addresses."""
    allowed: dict = {}

    async def handle(route):
        url = route.request.url
        if url.startswith(("data:", "blob:")):
            return await route.continue_()
        host = urlparse(url).hostname or ""
        if host not in allowed:
            allowed[host] = await asyncio.to_thread(host_is_public, host)
        if allowed[host]:
            await route.continue_()
        else:
            logger.warning(f"Browser request blocked: {url[:120]}")
            await route.abort()

    await context.route("**/*", handle)


async def _render(url: str) -> str:
    from playwright.async_api import async_playwright

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True, args=["--disable-dev-shm-usage"])
        try:
            context = await browser.new_context(user_agent=USER_AGENT, viewport={"width": 1366, "height": 900}, locale="en-US")
            await _guard(context)
            page = await context.new_page()
            try:
                await page.goto(url, wait_until="networkidle", timeout=LOAD_TIMEOUT_MS)
            except Exception:
                await page.goto(url, wait_until="domcontentloaded", timeout=LOAD_TIMEOUT_MS)
            # Lazy-loaded sections and images appear on scroll.
            await page.evaluate("async () => { for (let i = 0; i < 4; i++) { window.scrollBy(0, innerHeight); await new Promise(r => setTimeout(r, 400)); } }")
            await page.wait_for_timeout(SETTLE_MS)
            return await page.content()
        finally:
            await browser.close()


def render_html(url: str) -> str:
    """The page's HTML after scripts ran; empty when Playwright or its browser is missing or the load failed."""
    try:
        return asyncio.run(_render(url))
    except ImportError:
        logger.warning("Playwright is not installed; JavaScript-only pages cannot be read")
    except Exception as e:
        logger.warning(f"Browser rendering failed for {url}: {e}")
    return ""
