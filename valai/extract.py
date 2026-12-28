"""Finds cyber indicators in complaint text. Deterministic; the local LLM only adds to this (see llm.py)."""

import re
from functools import lru_cache

import tldextract

from .spelling import CHAR, SPELLED, refang, site_name

# Bundled public-suffix snapshot only: never fetch the list, so the app works offline.
_suffix = lru_cache(10_000)(tldextract.TLDExtract(suffix_list_urls=(), extra_suffixes=("example",), cache_dir=None))

PLATFORMS = {
    "instagram.com": "instagram", "facebook.com": "facebook", "fb.com": "facebook", "fb.me": "facebook",
    "t.me": "telegram", "telegram.me": "telegram", "telegram.org": "telegram",
    "wa.me": "whatsapp", "whatsapp.com": "whatsapp",
    "x.com": "social", "twitter.com": "social", "youtube.com": "social", "youtu.be": "social",
    "linkedin.com": "social", "snapchat.com": "social",
}
PAYMENT_LINKS = {"rzp.io", "razorpay.me", "cfre.in", "payu.in", "paytm.me", "paypal.me", "instamojo.com", "imjo.in"}
# Country codes that are also words: "lost money.In June" is not a domain.
WORDY_TLDS = {"in", "is", "it", "my", "to", "so", "me", "no", "at", "am", "be", "do", "as", "us"}

URL = re.compile(r"https?://[!-;=?-~]+", re.IGNORECASE)
DOMAIN = re.compile(
    r"(?<![a-z0-9@._-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![a-z0-9@])(/[!-;=?-~]*)?", re.IGNORECASE
)
EMAIL = re.compile(r"(?<![a-z0-9._%+-])[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,24}(?![a-z0-9])", re.IGNORECASE)
UPI = re.compile(r"(?<![a-z0-9._-])[a-z0-9][a-z0-9._-]{1,99}@[a-z][a-z0-9]{1,30}(?![a-z0-9]|\.[a-z])", re.IGNORECASE)
PHONE = re.compile(
    r"(?<![\d+])(?<!\d[ -])(?:\+?91[\s-]?|0)?([6-9]\d{4}[\s-]?\d{5}|[6-9]\d{2}[ -]\d{3}[ -]\d{4}|[6-9]\d{3}[ -]\d{3}[ -]\d{3}"
    r"|[6-9]\d(?:[ -]\d\d){4}|[6-9](?:[ -]\d){9})(?![ -]?\d)")
IFSC = re.compile(r"(?<![A-Z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Z0-9])")
ACCOUNT = re.compile(r"(?:a/c|\bacc(?:oun)?t\b|கணக்கு)[^\d\n]{0,30}(\d{9,18})(?!\d)", re.IGNORECASE)
CRYPTO = re.compile(
    r"(?<![A-Za-z0-9])(bc1[a-z0-9]{25,60}|0x[a-fA-F0-9]{40}|T[1-9A-HJ-NP-Za-km-z]{33}"
    r"|[13](?=[a-zA-Z0-9]*[a-zA-Z])[a-km-zA-HJ-NP-Z1-9]{25,34})(?![A-Za-z0-9])"
)
HANDLE = re.compile(r"(?<![a-z0-9._%+-])@([a-z][a-z0-9_.]{2,30}[a-z0-9_])(?![a-z0-9@])", re.IGNORECASE)
# "Telegram username profit_guru7", without the @. The name must contain a digit, dot or underscore to rule out plain words.
NAMED_HANDLE = re.compile(r"\b(instagram|insta|telegram|facebook)\s+(?:user\s?name|id|handle)\s*(?:is|was|:|-)?\s*(?=[a-z]*[\d._][a-z0-9_])([a-z][a-z0-9_.]{2,30}[a-z0-9_])(?![a-z0-9@])", re.IGNORECASE)

# Numbers that belong to the person complaining. "My friend gave me the number ..." must not match: that is the suspect's.
_OWNER = rf"(?<![{CHAR}])(?:my|victim'?s?|complainant'?s?|ennoda|en|என்|எனது|என்னுடைய|என்னோட)"
_FAMILY = (r"(?:husband|wife|father|mother|son|daughter|brother|sister|friend|amma|appa|அம்மா|அப்பா|கணவர்|மனைவி|நண்பர்)(?:'?s)?")
_NUMBER = r"(?:own|registered|personal|contact|mobile|phone|cell|whatsapp|gpay|number|no|num|மொபைல்|போன்|கைபேசி|அலைபேசி|எண்|நம்பர்)"
OWN_NUMBER = re.compile(rf"(?:{_OWNER}(?:(?:\s+{_FAMILY})?(?:\s+{_NUMBER})+)?|\bmine)[\s:.,(=-]*(?:(?:is|was)[\s:]*)?$", re.IGNORECASE)
OWN_NUMBER_AFTER = re.compile(rf"\s*(?:is|was)\s+my\s+{_NUMBER}", re.IGNORECASE)
OWN_ACCOUNT = re.compile(rf"{_OWNER}(?:\s+(?!(?:to|into|in|sent|paid|gave|transferred)\b)[{CHAR}.]+){{0,3}}\s*$", re.IGNORECASE)


def split_host(host):
    """Registrable domain for a host, or None when it is not a real public domain."""
    parts = _suffix(host.lower().rstrip("."))
    return f"{parts.domain}.{parts.suffix}" if parts.domain and parts.suffix else None


def split_site(host):
    """Like split_host, but on free hosting each customer is a site: offer.pages.dev, not pages.dev."""
    parts = _suffix(host.lower().rstrip("."), include_psl_private_domains=True)
    return f"{parts.domain}.{parts.suffix}" if parts.domain and parts.suffix else split_host(host)


def _platform(domain, host, path):
    kind = PLATFORMS.get(domain)
    if not kind:
        return None
    first = path.strip("/").split("?")[0].split("/")[0] if path else ""
    if kind == "whatsapp":
        digits = re.sub(r"\D", "", path or "")
        return kind, digits[-10:] if len(digits) >= 10 else (first and f"{host}{path}")
    if kind in ("instagram", "telegram") and first and first not in ("p", "reel", "joinchat", "s"):
        return kind, first.lower()
    return kind, f"{host}{path}".rstrip("/") if first else None


def extract(text, own_phones=()):
    """Return a list of indicators, each with the snippet of text it came from.

    An "unclear_site" is a website name that cannot be read with certainty. An officer settles it; it is never visited.
    """
    text = refang(text)
    found, order = {}, []

    def add(kind, value, span):
        if value and (kind, value) not in found:
            a, b = max(0, span[0] - 45), min(len(text), span[1] + 45)
            found[kind, value] = {
                "type": kind, "value": value, "context": " ".join(text[a:b].split()), "method": "pattern"
            }
            order.append((kind, value))

    masked = text

    def mask(span):
        nonlocal masked
        masked = masked[: span[0]] + " " * (span[1] - span[0]) + masked[span[1]:]

    def web(raw, span):
        raw = raw.rstrip(".,;:!?)]}'\"")
        bare = re.sub(r"^https?://", "", raw, flags=re.IGNORECASE)
        host = re.split(r"[/?#:]", bare, maxsplit=1)[0].rsplit("@", 1)[-1].lower()
        rest = bare[len(re.split(r"[/?#]", bare, maxsplit=1)[0]):]
        domain = split_host(host)
        if not domain:
            return False
        platform = _platform(domain, host, rest)
        if platform:
            add(*platform, span)
        elif domain in PAYMENT_LINKS:
            add("payment_link", host + rest, span)
        else:
            if re.match(r"https?://", raw, re.IGNORECASE) or rest.strip("/"):
                scheme = raw.split("://")[0].lower() if "://" in raw else "http"
                port = re.match(r"[^/?#]*?(:\d{1,5})?(?=[/?#]|$)", bare)[1] or ""
                add("url", f"{scheme}://{host}{port}{rest}", span)
            add("domain", host.removeprefix("www."), span)
        return True

    for m in URL.finditer(text):
        web(m[0], m.span())
        mask(m.span())
    for m in EMAIL.finditer(masked):
        add("email", m[0].lower(), m.span())
        mask(m.span())
    for m in NAMED_HANDLE.finditer(masked):
        add("instagram" if m[1].lower() == "insta" else m[1].lower(), m[2].lower(), m.span())
        mask(m.span(2))
    for m in UPI.finditer(masked):
        add("upi", m[0].lower(), m.span())
        mask(m.span())
    for m in DOMAIN.finditer(masked):
        tld = m[1].rsplit(".", 1)[-1]
        if tld.lower() in WORDY_TLDS and tld != tld.lower() and not m[2] and m[1] != m[1].upper():
            continue
        if web(m[0], m.span()):
            mask(m.span())
    for m in CRYPTO.finditer(masked):
        add("crypto", m[1], m.span())
        mask(m.span())
    for m in IFSC.finditer(masked):
        add("ifsc", m[0], m.span())
        mask(m.span())
    for m in ACCOUNT.finditer(masked):
        words = masked[m.start(): m.start(1)]
        if not OWN_ACCOUNT.search(masked[max(0, m.start() - 100): m.start()]) or re.search(r"\b(?:to|into)\b|க்கு", words, re.IGNORECASE):
            add("bank_account", m[1], m.span(1))
        mask(m.span(1))
    own = {re.sub(r"\D", "", str(p))[-10:] for p in own_phones if p}
    for m in PHONE.finditer(masked):
        number = re.sub(r"\D", "", m[1])
        if number in own or OWN_NUMBER.search(masked[max(0, m.start() - 100): m.start()]) or OWN_NUMBER_AFTER.match(masked[m.end(): m.end() + 40]):
            continue
        near = masked[max(0, m.start() - 40): m.end() + 25].lower()
        add("whatsapp" if "whatsapp" in near or "வாட்ஸ்" in near else "phone", number, m.span())
    for m in HANDLE.finditer(masked):
        near = masked[max(0, m.start() - 45): m.end() + 25].lower()
        kind = (
            "telegram" if "telegram" in near or "டெலிகிராம்" in near
            else "instagram" if "insta" in near or "இன்ஸ்டா" in near
            else "facebook" if "facebook" in near else "handle"
        )
        add(kind, m[1].lower(), m.span())
    named = {v.replace("-", "") for k, v in found if k == "domain"}
    for m in SPELLED.finditer(text):
        name = site_name(m)
        if name and name[0].replace("-", "") not in named:
            add("unclear_site", name[0], (name[2], m.end()))
    return [found[k] for k in order]


def distance(a, b):
    """Edit distance counting a swap of neighbours as one edit."""
    before, prev = None, list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        cur = [i]
        for j, y in enumerate(b, 1):
            cost = min(prev[j] + 1, cur[-1] + 1, prev[j - 1] + (x != y))
            if before and i > 1 and j > 1 and x == b[j - 2] and a[i - 2] == y:
                cost = min(cost, before[j - 2] + 1)
            cur.append(cost)
        before, prev = prev, cur
    return prev[-1]


@lru_cache(10_000)
def skeleton(label):
    """Collapse look-alike characters and separators."""
    label = label.lower().replace("rn", "m").replace("vv", "w")
    return re.sub(r"[-_.]", "", label.translate(str.maketrans("0135", "oles")))


def lookalike(domain, references):
    """Compare a domain with reference domains. Returns (reference, how) or None."""
    mine = _suffix(domain)
    for ref in references:
        other = _suffix(ref)
        if domain == ref or not other.domain or not mine.domain:
            continue
        a, b = mine.domain.lower(), other.domain.lower()
        if a == b:
            return ref, "same name with a different ending"
        sa, sb = skeleton(a), skeleton(b)
        if sa == sb:
            return ref, "look-alike characters or added hyphens"
        if len(sb) >= 5 and re.search(rf"(?:^|-){re.escape(b)}(?:-|$)", a) or len(sb) >= 8 and sb in sa:
            return ref, "protected name with extra words"
        if len(sb) >= 6 and abs(len(sa) - len(sb)) <= 1 and distance(sa, sb) == 1:
            return ref, "one-letter spelling change"
        if len(sb) >= 5 and re.sub(r"[-\d]+$", "", a) == re.sub(r"[-\d]+$", "", b):
            return ref, "same name with a different number"
    return None
