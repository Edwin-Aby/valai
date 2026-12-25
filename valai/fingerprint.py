"""Fingerprint agent: reads operator identifiers and payment facts from captured public pages."""

import hashlib
import re
from urllib.parse import parse_qs, unquote, urlsplit

from .extract import extract, split_host

# (type, provider, pattern). Group 1 is the identifier. Add a row to recognise another provider.
CODE_IDS = [
    ("merchant_key", "Razorpay", r"\b(rzp_(?:live|test)_[A-Za-z0-9]{8,24})\b"),
    ("merchant_key", "Stripe", r"\b(pk_(?:live|test)_[A-Za-z0-9]{16,120})\b"),
    ("merchant_key", "Cashfree", r"cashfree[\s\S]{0,300}?app_?id['\"]?\s*[:=]\s*['\"]([A-Za-z0-9]{10,60})"),
    ("merchant_key", "PayU", r"payu[\s\S]{0,300}?\bkey['\"]?\s*[:=]\s*['\"]([A-Za-z0-9]{5,20})['\"]"),
    ("chat_widget", "Tawk.to", r"embed\.tawk\.to/([a-f0-9]{24})"),
    ("chat_widget", "Crisp", r"CRISP_WEBSITE_ID\s*=\s*['\"]([a-f0-9-]{36})"),
    ("chat_widget", "LiveChat", r"__lc\.license\s*=\s*(\d{5,12})"),
    ("backend", "Firebase", r"projectId['\"]?\s*:\s*['\"]([a-z0-9-]{4,40})['\"]"),
    ("backend", "Supabase", r"https://([a-z0-9]{16,24})\.supabase\.co"),
    ("analytics", "Google", r"\b(G-[A-Z0-9]{8,12}|UA-\d{5,10}-\d{1,3}|GTM-[A-Z0-9]{5,9}|AW-\d{8,12})\b"),
    ("ad_pixel", "Meta", r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{12,18})"),
]
BOT_TOKEN = re.compile(r"(?<!\d)(\d{8,10}:[A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])")
MERCHANT_NAME = re.compile(r"Razorpay\(\s*\{[\s\S]{0,600}?\bname['\"]?\s*:\s*['\"]([^'\"]{2,80})")
ACCOUNT_NAME = re.compile(
    r"(?:account (?:holder|name)|a/c name|beneficiary(?: name)?|payee(?: name)?)\s*[:\-]\s*([A-Za-z][A-Za-z .&]{2,50})", re.IGNORECASE
)
MODES = [
    ("UPI", r"\bupi\b"), ("Bank transfer", r"\b(imps|neft|rtgs|bank transfer|account number)\b"),
    ("Debit/credit card", r"\b(credit|debit) card|visa|mastercard|rupay\b"), ("Net banking", r"\bnet ?banking\b"),
    ("Wallet", r"\b(paytm|phonepe|google pay|gpay|mobikwik)\b"),
    ("Cryptocurrency", r"\b(usdt|bitcoin|btc|ethereum|trc20|crypto)\b"),
    ("Gift card/voucher", r"\b(gift ?card|voucher code|google play card|amazon card)\b"),
    ("International payment", r"\b(paypal|western union|moneygram|swift code)\b"),
]


def parse_upi(uri):
    """Read a upi://pay link. Returns {'vpa', 'payee'} or None."""
    u = urlsplit(uri.strip())
    if u.scheme.lower() != "upi":
        return None
    q = {k.lower(): v[0] for k, v in parse_qs(u.query).items()}
    vpa = q.get("pa", "").strip().lower()
    return {"vpa": vpa, "payee": q.get("pn", "").strip()} if "@" in vpa else None


def short_hash(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def read(facts, gateways):
    """Return (fingerprints, payment) for a capture. Every item says which page it came from."""
    prints, order = {}, []
    pay = {"modes": set(), "gateways": {}, "upi": {}, "accounts": [], "crypto": [], "merchant_names": [],
           "links": [], "unknown_checkout": [], "upi_in_qr": [], "upi_in_text": []}

    def add(kind, value, detail, source):
        if value and (kind, value) not in prints:
            prints[kind, value] = {"type": kind, "value": value, "detail": detail, "source": source}
            order.append((kind, value))

    ok = [p for p in facts["pages"] if p.get("outcome") == "ok"]
    home = split_host(urlsplit(ok[0]["final_url"]).hostname or "") if ok else None
    for page in ok:
        src = page["final_url"]
        inline = "\n".join(s["code"] for s in page["scripts"])
        code = inline + "\n" + "\n".join([s["src"] for s in page["scripts"] if s["src"]] + page["requests"])
        for kind, provider, pattern in CODE_IDS:
            for m in re.finditer(pattern, code, re.IGNORECASE if provider in ("Cashfree", "PayU") else 0):
                add(kind, m[1], provider, src)
                if kind == "merchant_key":
                    pay["gateways"].setdefault(provider, set()).add(m[1])
        for m in BOT_TOKEN.finditer(code):
            # Recorded as a hash so it can link sites; the secret itself is never used.
            add("bot_token", "sha256:" + short_hash(m[1]), f"Telegram bot {m[1].split(':')[0]} (secret not kept here)", src)
        pay["merchant_names"] += [m[1] for m in MERCHANT_NAME.finditer(inline)]

        hosts = {urlsplit(u).hostname or "" for u in page["requests"] + [s["src"] for s in page["scripts"] if s["src"]]}
        for h in hosts:
            name = gateways.get(split_host(h) or "")
            if name:
                pay["gateways"].setdefault(name, set())
        if re.search(r"new\s+\w*(checkout|gateway|paymentpage)\w*\s*\(", inline, re.IGNORECASE):
            known = any(gateways.get(split_host(h) or "") for h in hosts)
            if not known:
                pay["unknown_checkout"].append(src)

        upi_links = [(link["href"], "link") for link in page["links"] if link["href"].lower().startswith("upi:")]
        for uri, how in upi_links + [(q, "qr") for q in page.get("qr", [])]:
            parsed = parse_upi(unquote(uri) if how == "link" and "%40" in uri else uri)
            if parsed:
                old = pay["upi"].get(parsed["vpa"], "")
                pay["upi"][parsed["vpa"]] = parsed["payee"] or old
                if how == "qr":
                    pay["upi_in_qr"].append({"vpa": parsed["vpa"], "payee": parsed["payee"]})
        text_items = extract(page["text"])
        names = [m[1].strip() for m in ACCOUNT_NAME.finditer(page["text"])]
        ifsc = next((i["value"] for i in text_items if i["type"] == "ifsc"), "")
        for item in text_items:
            kind, value = item["type"], item["value"]
            if kind == "upi":
                pay["upi"].setdefault(value, "")
                pay["upi_in_text"].append(value)
            elif kind == "bank_account":
                pay["accounts"].append({"number": value, "ifsc": ifsc, "name": names[0] if names else "", "source": src})
                add("bank_account", value, " ".join(filter(None, [ifsc, names[0] if names else ""])), src)
            elif kind == "crypto":
                pay["crypto"].append(value)
                add("crypto", value, "Wallet address", src)
            elif kind in ("phone", "whatsapp", "telegram"):
                add("contact", f"{kind if kind == 'telegram' else 'phone'}:{value}", kind.title(), src)
        for link in page["links"]:
            href = link["href"]
            if href.startswith("tel:"):
                digits = re.sub(r"\D", "", href)[-10:]
                if len(digits) == 10:
                    add("contact", "phone:" + digits, "Phone", src)
                continue
            if not href.startswith("http"):
                continue
            host = urlsplit(href).hostname or ""
            domain = split_host(host)
            for item in extract(href):
                if item["type"] in ("whatsapp", "telegram"):
                    kind = "telegram" if item["type"] == "telegram" else "phone"
                    add("contact", f"{kind}:{item['value']}", item["type"].title(), src)
                elif item["type"] == "payment_link":
                    pay["links"].append({"href": href, "domain": domain, "known": domain in gateways})
            if domain and domain != home and domain not in gateways and re.search(r"\b(pay|checkout|deposit)", f"{link['text']} {urlsplit(href).path}".lower()):
                pay["links"].append({"href": href, "domain": domain, "known": False})
        lower = page["text"].lower()
        pay["modes"] |= {name for name, pattern in MODES if re.search(pattern, lower)}

    for vpa, payee in pay["upi"].items():
        add("upi", vpa, payee, next((p["final_url"] for p in ok if vpa in p["text"].lower()
                                     or any(vpa in q.lower() for q in p.get("qr", []))), ok[0]["final_url"]))
    if ok:
        first = ok[0]
        if first["tags"].count(" ") >= 12:
            add("template", short_hash(first["tags"]), "Page structure", first["final_url"])
        if facts.get("favicon"):
            add("favicon", facts["favicon"][:16], "Site icon", first["final_url"])
    if pay["upi"]:
        pay["modes"].add("UPI")
    if pay["upi_in_qr"]:
        pay["modes"].add("UPI QR")
    if pay["accounts"]:
        pay["modes"].add("Bank transfer")
    if pay["crypto"]:
        pay["modes"].add("Cryptocurrency")
    if pay["gateways"]:
        pay["modes"].add("Payment gateway")
    if pay["links"]:
        pay["modes"].add("Payment link")
    pay["modes"] = sorted(pay["modes"])
    pay["gateways"] = {k: sorted(v) for k, v in pay["gateways"].items()}
    pay["merchant_names"] = sorted(set(pay["merchant_names"]))
    pay["links"] = list({x["href"]: x for x in pay["links"]}.values())
    pay["crypto"] = sorted(set(pay["crypto"]))
    pay["accounts"] = list({a["number"]: a for a in pay["accounts"]}.values())
    pay["upi_in_text"] = sorted(set(pay["upi_in_text"]))
    return [prints[k] for k in order], pay
