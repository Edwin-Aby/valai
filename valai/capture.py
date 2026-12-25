"""Recon agent: opens a site in an isolated browser, decides which pages matter, and preserves evidence."""

import asyncio
import io
import json
import re
from urllib.parse import urljoin, urlsplit

import zxingcpp
from PIL import Image
from playwright.async_api import Error as BrowserError
from playwright.async_api import TimeoutError as BrowserTimeout

from . import db
from .extract import PAYMENT_LINKS, PLATFORMS, split_host
from .proxy import LAB_SUFFIX

PAGE_BUDGET = 4  # first page plus at most three more
NAV_TIMEOUT = 15000
MAX_HEIGHT = 5000

READ_PAGE = r"""() => {
  const cut = (s, n) => (s || '').slice(0, n);
  const abs = u => { try { return new URL(u, location.href).href } catch { return '' } };
  return {
    title: cut(document.title, 300),
    site_name: cut(document.querySelector('meta[property="og:site_name"]')?.content || '', 200),
    heading: cut(document.querySelector('h1')?.innerText, 200),
    text: cut(document.body?.innerText, 30000),
    forms: [...document.querySelectorAll('form')].slice(0, 20).map(f => ({
      action: abs(f.getAttribute('action') || ''),
      fields: [...f.querySelectorAll('input,select,textarea')].slice(0, 40).map(i => ({
        name: cut(i.name || i.id, 80), type: cut(i.type, 30), hint: cut(i.placeholder || i.labels?.[0]?.innerText, 120)}))})),
    links: [...document.querySelectorAll('a[href]')].slice(0, 300).map(a => ({href: cut(a.href, 1000), text: cut(a.innerText.trim(), 120)})),
    scripts: [...document.scripts].slice(0, 80).map(s => ({src: s.src, code: s.src ? '' : cut(s.textContent, 20000)})),
    icon: abs(document.querySelector('link[rel~="icon"]')?.getAttribute('href') || '/favicon.ico'),
    tags: cut([...document.body?.querySelectorAll('*') || []].slice(0, 600).map(e => e.tagName + (e.classList[0] ? '.' + e.classList[0] : '')).join(' '), 20000),
  }}"""

FAILURE_TEXT = [
    ("captcha", r"captcha|verify you are (a )?human|checking your browser|unusual traffic"),
    ("account_suspended", r"account (has been )?suspended|site (has been )?suspended"),
    ("private_profile", r"(account|profile) is private"),
    ("domain_expired", r"domain (name )?(has )?expired|domain is (parked|for sale)|buy this domain"),
    ("geo_blocked", r"not available in your (country|region)"),
    ("login_required", r"(log|sign) ?in to (continue|view)|members only"),
]
STATUS_OUTCOME = {401: "login_required", 403: "access_denied", 429: "captcha", 451: "geo_blocked"}
OUTCOMES = {
    "ok": "Captured", "page_unavailable": "Page unavailable", "login_required": "Login required",
    "private_profile": "Private profile", "account_suspended": "Account suspended", "access_denied": "Access denied",
    "captcha": "CAPTCHA or bot protection", "geo_blocked": "Geo-blocked", "timeout": "Timeout",
    "domain_expired": "Domain expired or parked", "dns_failure": "DNS resolution failure",
    "private_address": "Refused: private network address", "unreachable": "Server unreachable",
    "offline": "Skipped: internet access is off", "error": "Capture error",
}
PAY = re.compile(r"\b(pay|payment|checkout|deposit|recharge|fee|donate|buy|apply|invest|recover)\b|செலுத்த", re.IGNORECASE)
INFO = re.compile(r"\b(contact|support|help|about|kyc|login|verify)\b", re.IGNORECASE)


def link_score(href, text):
    label = f"{text} {urlsplit(href).path}".replace("-", " ").replace("/", " ").replace("_", " ")
    return 3 * bool(PAY.search(label)) + bool(INFO.search(label))


def read_codes(png):
    """Decode every QR code visible in a screenshot."""
    with Image.open(io.BytesIO(png)) as im:
        codes = zxingcpp.read_barcodes(im.convert("RGB"), formats=zxingcpp.BarcodeFormat.QRCode)
    return sorted({c.text for c in codes if c.text})


def judge(status, page):
    """Name the outcome of a page load honestly."""
    if status in STATUS_OUTCOME:
        return STATUS_OUTCOME[status]
    text = page["text"]
    if len(text) < 700:
        for outcome, pattern in FAILURE_TEXT:
            if re.search(pattern, f"{page['title']} {text}", re.IGNORECASE):
                return outcome
    return "page_unavailable" if status >= 400 else "ok"


async def _open(context, proxy, url):
    """Load one page and preserve it. Returns the page record; 'outcome' says what happened."""
    record = {"url": url, "final_url": url, "at": db.now(), "status": None, "redirects": [], "requests": []}
    page = await context.new_page()
    page.on("dialog", lambda d: asyncio.ensure_future(d.dismiss()))
    page.on("request", lambda r: len(record["requests"]) < 200 and record["requests"].append(r.url[:1000]))
    host = (urlsplit(url).hostname or "").lower()
    try:
        try:
            response = await page.goto(url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT)
        except BrowserTimeout:
            return {**record, "outcome": "timeout"}
        except BrowserError as e:
            record["note"] = str(e).splitlines()[0][:200]
            return {**record, "outcome": proxy.errors.get(host, "unreachable")}
        if response is None:
            return {**record, "outcome": "error", "note": "No response"}
        blocked = response.headers.get("x-valai-blocked")
        if blocked:
            return {**record, "outcome": blocked if blocked in OUTCOMES else "error"}
        try:
            await page.wait_for_load_state("networkidle", timeout=4000)
        except BrowserTimeout:
            pass
        seen, request = [], response.request
        while request:
            seen.append(request.url)
            request = request.redirected_from
        record["redirects"] = seen[:0:-1]
        # A script may have moved the page on after the first response.
        record["final_url"], record["status"] = page.url, response.status
        if page.url.split("#")[0] != response.url.split("#")[0]:
            record["redirects"].append(response.url)
        record.update(await page.evaluate(READ_PAGE))
        height = await page.evaluate("Math.max(document.documentElement.scrollHeight, 720)")
        await page.set_viewport_size({"width": 1280, "height": min(int(height), MAX_HEIGHT)})
        shot = await page.screenshot(type="png", timeout=NAV_TIMEOUT)
        record["screenshot"] = db.store_evidence(shot, "screenshot", record["final_url"])
        record["html"] = db.store_evidence((await page.content()).encode(), "html", record["final_url"])
        record["qr"] = await asyncio.to_thread(read_codes, shot)
        record["outcome"] = judge(response.status, record)
        return record
    except BrowserTimeout:
        return {**record, "outcome": "timeout"}
    except BrowserError as e:
        return {**record, "outcome": "error", "note": str(e).splitlines()[0][:200]}
    finally:
        await page.close()


async def _favicon(context, url):
    try:
        r = await context.request.get(url, timeout=5000, max_redirects=2)
        body = await r.body()
        return db.store_evidence(body, "favicon", url) if r.ok and 0 < len(body) < 200000 else None
    except BrowserError:
        return None


async def capture(browser, proxy, url, say):
    """Visit a site passively. The agent picks follow-up pages from what it sees, within a page budget."""
    context = await browser.new_context(
        viewport={"width": 1280, "height": 720}, ignore_https_errors=True, accept_downloads=False,
        service_workers="block", permissions=[], locale="en-IN", timezone_id="Asia/Kolkata",
    )
    blocked, in_lab = [], (urlsplit(url).hostname or "").endswith(LAB_SUFFIX)

    async def guard(route):
        request = route.request
        if request.method not in ("GET", "HEAD"):
            blocked.append(f"{request.method} {request.url[:200]}")
            await route.abort("blockedbyclient")
        elif in_lab and not (urlsplit(request.url).hostname or "").endswith(LAB_SUFFIX) and request.url.startswith("http"):
            await route.abort("blockedbyclient")  # lab pages never reach the internet
        else:
            await route.continue_()

    try:
        await context.route("**/*", guard)
        await context.route_web_socket("**/*", lambda ws: ws.close())
        first = await _open(context, proxy, url)
        # Complainants often write the wrong scheme, and many scam sites answer on only one of them.
        other = "http://" + url[8:] if url.startswith("https://") else None if in_lab else "https://" + url[7:]
        if first["outcome"] in ("unreachable", "timeout") and other:
            retry = await _open(context, proxy, other)
            first = retry if retry["outcome"] not in ("unreachable", "timeout") else first
        pages = [first]
        say(f"Opened {first['final_url']}: {OUTCOMES[first['outcome']]}"
            + (f" (HTTP {first['status']})" if first["status"] else ""))
        if first["outcome"] == "ok":
            home = split_host(urlsplit(first["final_url"]).hostname or "")
            visited = {url.rstrip("/"), first["final_url"].rstrip("/")}
            while len(pages) < PAGE_BUDGET:
                options = {}
                for p in pages:
                    for link in p.get("links", []):
                        href = link["href"].split("#")[0]
                        target = split_host(urlsplit(href).hostname or "")
                        if not href.startswith("http") or href.rstrip("/") in visited or not target:
                            continue
                        score = link_score(href, link["text"])
                        # Off-site pages are opened only when they look like a payment step.
                        if target != home and (score < 3 or target in PLATFORMS or target in PAYMENT_LINKS):
                            continue
                        if score:
                            options[href] = max(score, options.get(href, 0))
                if not options:
                    break
                href = max(options, key=lambda h: (options[h], -len(h)))
                visited.add(href.rstrip("/"))
                say(f"Chose to follow {href} because it looks like a "
                    f"{'payment' if options[href] >= 3 else 'contact or login'} page")
                pages.append(await _open(context, proxy, href))
            icon = await _favicon(context, urljoin(first["final_url"], first["icon"]))
        else:
            icon = None
        if blocked:
            say(f"Blocked {len(blocked)} attempt(s) by the page to send data")
        return {"outcome": first["outcome"], "pages": pages, "favicon": icon, "blocked_writes": blocked[:20]}
    finally:
        await context.close()


def dump(facts):
    return json.dumps(facts, ensure_ascii=False)
