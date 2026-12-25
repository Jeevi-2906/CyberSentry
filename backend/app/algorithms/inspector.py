import ipaddress
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright
from app.config import settings
from app.utils.logging_config import logger

# Synthetic Fixture Registry
SAMPLE_FIXTURE_MAP: dict[str, Path] = {
    "invest-example.in": settings.sample_websites_dir / "invest_example" / "index.html",
    "quick-profit-example.in": settings.sample_websites_dir / "quick_profit_example" / "index.html",
    "secure-return-example.in": settings.sample_websites_dir / "secure_return_example" / "index.html",
}

BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "169.254.169.254"}


@dataclass
class InspectionResult:
    domain: str
    url: str
    html: str
    screenshot_filename: str
    screenshot_path: Path
    is_sample: bool
    source_mode: str
    duration_ms: int


def normalize_url_and_domain(raw_url: str) -> tuple[str, str]:
    cleaned = raw_url.strip()
    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Invalid URL. Only http and https URLs are permitted.")
    domain = parsed.hostname.lower() if parsed.hostname else ""
    if not domain:
        raise ValueError("Unable to extract valid hostname from URL.")
    return cleaned, domain


def _is_public_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_url_safety(raw_url: str) -> tuple[str, str, bool]:
    """SSRF Guard: blocks localhost, private IPs, and cloud metadata endpoints."""
    url, domain = normalize_url_and_domain(raw_url)
    if domain in SAMPLE_FIXTURE_MAP:
        return url, domain, True

    if domain in BLOCKED_HOSTNAMES or domain.endswith((".local", ".internal", ".localhost")):
        raise ValueError(f"Blocked internal or restricted hostname: {domain}")

    try:
        ip_literal = ipaddress.ip_address(domain)
        if not _is_public_ip(str(ip_literal)):
            raise ValueError(f"Blocked private or non-public IP address: {domain}")
    except ValueError as exc:
        if "Blocked" in str(exc):
            raise

    try:
        infos = socket.getaddrinfo(domain, None)
        for info in infos:
            resolved_ip = info[4][0]
            if not _is_public_ip(resolved_ip):
                raise ValueError(f"DNS resolved to restricted non-public IP ({resolved_ip}) for {domain}")
    except socket.gaierror as exc:
        raise ValueError(f"Domain resolution failed for {domain}: {exc}") from exc

    return url, domain, False


def inspect_website(raw_url: str) -> InspectionResult:
    """Isolated Read-Only Playwright Inspection (JS disabled, no form submit, no downloads)."""
    start_ts = time.perf_counter()
    url, domain, is_sample = validate_url_safety(raw_url)

    safe_slug = domain.replace(".", "_").replace(":", "_")
    screenshot_filename = f"{safe_slug}_{int(time.time())}.png"
    screenshot_path = settings.screenshots_dir / screenshot_filename

    if is_sample:
        fixture_path = SAMPLE_FIXTURE_MAP[domain]
        if not fixture_path.exists():
            raise FileNotFoundError(f"Sample fixture missing: {fixture_path}")
        html_content = fixture_path.read_text(encoding="utf-8")[: settings.max_html_bytes]
        source_mode = "synthetic_fixture"
    else:
        if not settings.enable_external_live_scan:
            raise ValueError("External live scanning is disabled by safety configuration.")
        html_content = ""
        source_mode = "isolated_live_sandbox"

    timeout_ms = settings.scan_timeout_seconds * 1000

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            viewport={"width": 1280, "height": 800},
            java_script_enabled=False,
            accept_downloads=False,
            ignore_https_errors=False,
        )
        page = context.new_page()
        page.set_default_timeout(timeout_ms)

        def _route_guard(route):
            req_url = route.request.url
            req_parsed = urlparse(req_url)
            req_host = (req_parsed.hostname or "").lower()

            if is_sample and req_host == domain and route.request.resource_type == "document":
                route.fulfill(status=200, content_type="text/html; charset=utf-8", body=html_content)
                return

            if is_sample:
                route.abort()
                return

            if req_parsed.scheme not in ("http", "https") or req_host in BLOCKED_HOSTNAMES:
                route.abort()
                return
            try:
                for info in socket.getaddrinfo(req_host, None):
                    if not _is_public_ip(info[4][0]):
                        route.abort()
                        return
            except Exception:
                route.abort()
                return

            if route.request.resource_type in ("media", "websocket", "eventsource"):
                route.abort()
                return
            route.continue_()

        page.route("**/*", _route_guard)
        page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)

        if not is_sample:
            html_content = page.content()[: settings.max_html_bytes]

        page.screenshot(path=str(screenshot_path), full_page=False)
        context.close()
        browser.close()

    duration_ms = int((time.perf_counter() - start_ts) * 1000)
    logger.info("Inspected %s (%s) in %dms", domain, source_mode, duration_ms)

    return InspectionResult(
        domain=domain,
        url=url,
        html=html_content,
        screenshot_filename=screenshot_filename,
        screenshot_path=screenshot_path,
        is_sample=is_sample,
        source_mode=source_mode,
        duration_ms=duration_ms,
    )
