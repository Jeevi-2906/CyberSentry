from datetime import datetime, timezone
import ipaddress
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from playwright.sync_api import sync_playwright
from app.config import settings
from app.utils.logging_config import logger

# Synthetic Fixture Registry
SAMPLE_FIXTURE_MAP: dict[str, Path] = {
    "invest-example.in": settings.sample_websites_dir / "invest_example" / "index.html",
    "quick-profit-example.in": settings.sample_websites_dir / "quick_profit_example" / "index.html",
    "secure-return-example.in": settings.sample_websites_dir / "secure_return_example" / "index.html",
    "tngov-relief-verify-example.in": settings.sample_websites_dir / "tngov_relief_verify_example" / "index.html",
    "invest-examp1e.in": settings.sample_websites_dir / "invest_examp1e" / "index.html",
    "chennai-library-benign-example.in": settings.sample_websites_dir / "chennai_library_benign_example" / "index.html",
}

BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "169.254.169.254"}


@dataclass
class InspectionResult:
    domain: str
    url: str
    original_url: str
    final_url: str
    redirect_history: list[str]
    http_status: int | None
    page_title: str
    html: str
    screenshot_filename: str
    screenshot_path: Path
    is_sample: bool
    source_mode: str
    duration_ms: int
    access_timestamp: str
    inspection_status: str = "completed"
    failure_reason: str | None = None
    forms_analysis: dict = field(default_factory=dict)
    page_metadata: dict = field(default_factory=dict)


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
        raise ValueError(f"dns_resolution_failure: Domain resolution failed for {domain}: {exc}") from exc

    return url, domain, False


def _analyze_forms_and_metadata(html: str, base_domain: str) -> tuple[dict, dict, str]:
    soup = BeautifulSoup(html or "", "html.parser")
    title = (soup.title.string or "").strip()[:250] if soup.title and soup.title.string else base_domain

    forms = soup.find_all("form")
    login_forms = 0
    registration_forms = 0
    payment_forms = 0
    all_fields: list[str] = []

    for f in forms:
        inputs = f.find_all(["input", "select", "textarea"])
        f_text = f.get_text(" ", strip=True).lower()
        types = [(inp.get("type") or "text").lower() for inp in inputs]
        names = [(inp.get("name") or inp.get("placeholder") or "").lower() for inp in inputs]
        all_fields.extend([n for n in names if n])
        joined = f"{f_text} {' '.join(names)}"

        if "password" in types or any(k in joined for k in ("login", "sign in", "pin", "otp")):
            login_forms += 1
        if any(k in joined for k in ("register", "signup", "create account", "join")):
            registration_forms += 1
        if any(k in joined for k in ("utr", "upi", "card", "payment", "deposit", "cvv", "pay")):
            payment_forms += 1

    payment_buttons = []
    for btn in soup.find_all(["button", "a"]):
        btxt = btn.get_text(" ", strip=True)
        if any(k in btxt.lower() for k in ("pay", "deposit", "upi", "activate", "confirm", "buy", "verify")):
            payment_buttons.append(btxt[:80])

    meta_desc = ""
    meta_tag = soup.find("meta", attrs={"name": "description"})
    if meta_tag and meta_tag.get("content"):
        meta_desc = meta_tag["content"][:300]

    ext_links = []
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith(("http://", "https://")):
            h_dom = (urlparse(href).hostname or "").lower()
            if h_dom and h_dom != base_domain:
                ext_links.append(href[:250])

    forms_analysis = {
        "total_forms": len(forms),
        "login_forms": login_forms,
        "registration_forms": registration_forms,
        "payment_forms": payment_forms,
        "payment_buttons": payment_buttons[:10],
        "input_fields": sorted(set(all_fields))[:20],
    }
    page_metadata = {
        "meta_description": meta_desc,
        "external_links": sorted(set(ext_links))[:15],
        "iframe_count": len(soup.find_all("iframe")),
    }
    return forms_analysis, page_metadata, title


def _classify_inspection_failure(err_msg: str, http_status: int | None) -> str:
    low = (err_msg or "").lower()
    if "dns_resolution_failure" in low or "err_name_not_resolved" in low:
        return "dns_resolution_failure"
    if "timeout" in low or "timed out" in low:
        return "connection_timeout"
    if "ssl" in low or "cert" in low or "err_cert" in low:
        return "ssl_tls_failure"
    if "captcha" in low or "cloudflare" in low or "verify you are human" in low:
        return "captcha_detected"
    if http_status in (401, 403):
        return "access_denied"
    if http_status and http_status >= 400:
        return "unavailable_website"
    return "unavailable_website"


def inspect_website(raw_url: str) -> InspectionResult:
    """Isolated Read-Only Playwright Inspection with Redirect/DNS Rebinding SSRF Guard."""
    start_ts = time.perf_counter()
    access_ts = datetime.now(timezone.utc).isoformat()
    original_url, domain = normalize_url_and_domain(raw_url)
    url, domain, is_sample = validate_url_safety(original_url)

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
    redirect_history: list[str] = [url]
    http_status: int | None = 200 if is_sample else None
    final_url = url
    inspection_status = "completed"
    failure_reason: str | None = None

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

            if req_parsed.scheme not in ("http", "https") or req_host in BLOCKED_HOSTNAMES or req_host.endswith((".local", ".internal", ".localhost")):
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

        def _on_response(response):
            if response.request.is_navigation_request():
                if response.url not in redirect_history:
                    redirect_history.append(response.url)

        page.route("**/*", _route_guard)
        page.on("response", _on_response)

        try:
            resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            if resp:
                http_status = resp.status
                final_url = resp.url
            if not is_sample:
                validate_url_safety(final_url)
                ctype = (resp.headers.get("content-type", "") if resp else "").lower()
                if ctype and "html" not in ctype and "text" not in ctype:
                    inspection_status = "unsupported_content"
                    failure_reason = f"Unsupported content-type: {ctype}"
                else:
                    html_content = page.content()[: settings.max_html_bytes]
                    if any(k in html_content.lower() for k in ("captcha", "verify you are human", "cf-turnstile")):
                        inspection_status = "captcha_detected"
                        failure_reason = "Anti-bot / CAPTCHA challenge detected; passive inspection stopped safely."
                    elif http_status and http_status >= 400:
                        inspection_status = _classify_inspection_failure("", http_status)
                        failure_reason = f"HTTP {http_status} returned by target."
            page.screenshot(path=str(screenshot_path), full_page=False)
        except Exception as exc:
            inspection_status = _classify_inspection_failure(str(exc), http_status)
            failure_reason = str(exc)[:300]
            logger.warning("Inspection failure on %s: %s (%s)", domain, inspection_status, failure_reason)
        finally:
            context.close()
            browser.close()

    forms_analysis, page_metadata, page_title = _analyze_forms_and_metadata(html_content, domain)
    duration_ms = int((time.perf_counter() - start_ts) * 1000)
    logger.info("Inspected %s (%s, status=%s) in %dms", domain, source_mode, inspection_status, duration_ms)

    return InspectionResult(
        domain=domain,
        url=url,
        original_url=original_url,
        final_url=final_url,
        redirect_history=redirect_history,
        http_status=http_status,
        page_title=page_title,
        html=html_content,
        screenshot_filename=screenshot_filename,
        screenshot_path=screenshot_path,
        is_sample=is_sample,
        source_mode=source_mode,
        duration_ms=duration_ms,
        access_timestamp=access_ts,
        inspection_status=inspection_status,
        failure_reason=failure_reason,
        forms_analysis=forms_analysis,
        page_metadata=page_metadata,
    )
