"""Intel agent: registration, DNS, hosting and certificate facts from public, authorised sources."""

import asyncio
import re
import socket
import ssl
from datetime import UTC, datetime

import dns.asyncresolver
import dns.exception
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from .proxy import Blocked, public_addresses

EMPTY = {
    "registrar": None, "created": None, "expires": None, "status": [], "abuse_email": None, "contact_email": None,
    "private": None, "nameservers": [], "mx": [], "ip": None, "hosting": None, "hosting_abuse": None, "asn": None, "cdn": None,
    "tls": None, "sources": [], "errors": [],
}
CDN = re.compile(r"cloudflare|akamai|fastly|cloudfront|sucuri|bunny", re.IGNORECASE)


def _entities(node):
    for e in node.get("entities", []):
        yield e
        yield from _entities(e)


def _vcard(entity, field):
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item[0] == field and isinstance(item[3], str) and item[3]:
            return item[3]
    return None


def parse_rdap(data):
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    found = {"created": events.get("registration"), "expires": events.get("expiration"),
             "status": data.get("status", []),
             "nameservers": sorted(n["ldhName"].lower().rstrip(".") for n in data.get("nameservers", []) if n.get("ldhName"))}
    holder = None
    for e in _entities(data):
        roles = e.get("roles", [])
        if "registrar" in roles:
            found["registrar"] = _vcard(e, "fn") or e.get("handle")
        if "abuse" in roles:
            found["abuse_email"] = found.get("abuse_email") or _vcard(e, "email")
        if "registrant" in roles:
            holder = _vcard(e, "org") or _vcard(e, "fn")
            found["contact_email"] = _vcard(e, "email")
    found["private"] = not holder or bool(re.search(r"redacted|privacy|proxy|withheld", holder, re.IGNORECASE))
    return found


def describe_cert(der, error=None):
    c = x509.load_der_x509_certificate(der)

    def name(n):
        for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME):
            if v := n.get_attributes_for_oid(oid):
                return str(v[0].value)
        return n.rfc4514_string()

    try:
        sans = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    return {"issuer": name(c.issuer), "valid_from": c.not_valid_before_utc.isoformat(),
            "valid_to": c.not_valid_after_utc.isoformat(), "names": sans[:30], "sha256": c.fingerprint(hashes.SHA256()).hex(), "valid": error is None, "error": error}


async def _certificate(host, address):
    async def fetch(context):
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(address, 443, ssl=context, server_hostname=host), 8)
        try:
            return writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        finally:
            writer.close()

    try:
        return describe_cert(await fetch(ssl.create_default_context()))
    except ssl.SSLCertVerificationError as e:
        # Read the bad certificate too: what is wrong with it is evidence.
        loose = ssl.create_default_context()
        loose.check_hostname, loose.verify_mode = False, ssl.CERT_NONE
        return describe_cert(await fetch(loose), e.verify_message)
    except (OSError, TimeoutError) as e:
        return {"issuer": None, "valid": False, "error": f"No HTTPS service ({type(e).__name__})", "names": []}


async def lookup(domain, host, internet=True, lab=None):
    """Collect domain facts. Anything unavailable stays None and is explained in 'errors'."""
    out = {k: (list(v) if isinstance(v, list) else v) for k, v in EMPTY.items()}
    if lab is not None:
        out.update(lab, sources=["Demo lab registry (synthetic)"] if lab else [], errors=[] if lab else ["Domain is not registered"])
        return out
    if not internet:
        out["errors"].append("Internet access is switched off")
        return out

    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 6

    async def records(name, kind):
        try:
            return [r.to_text().strip('"') for r in await resolver.resolve(name, kind)]
        except dns.exception.DNSException:
            return []

    async def registration(client):
        try:
            r = await client.get(f"https://rdap.org/domain/{domain}")
            if r.status_code == 200:
                out.update({k: v for k, v in parse_rdap(r.json()).items() if v not in (None, [])})
                out["sources"].append("RDAP")
            else:
                out["errors"].append(f"RDAP returned HTTP {r.status_code}")
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
            out["errors"].append(f"RDAP failed: {type(e).__name__}")

    async def hosting(client):
        try:
            address = (await public_addresses(host, 443))[0]
        except Blocked as e:
            out["errors"].append(f"Address lookup: {e.reason}")
            return
        out["ip"] = address
        out["tls"] = await _certificate(host, address)
        if ":" not in address:
            origin = await records(".".join(reversed(address.split("."))) + ".origin.asn.cymru.com", "TXT")
            if origin:
                number = origin[0].split("|")[0].split()[0]
                label = await records(f"AS{number}.asn.cymru.com", "TXT")
                out["asn"] = f"AS{number}" + (f" {label[0].split('|')[-1].strip()}" if label else "")
        try:
            r = await client.get(f"https://rdap.org/ip/{address}")
            if r.status_code == 200:
                data = r.json()
                holders = [e for e in _entities(data) if "registrant" in e.get("roles", [])]
                out["hosting"] = next((n for e in holders if (n := _vcard(e, "fn"))), None) or data.get("name")
                out["hosting_abuse"] = next(
                    (m for e in _entities(data) if "abuse" in e.get("roles", []) and (m := _vcard(e, "email"))), None)
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            pass
        out["hosting"] = out["hosting"] or out["asn"]

    async with httpx.AsyncClient(timeout=12, follow_redirects=True, headers={"User-Agent": "Mozilla/5.0"}) as client:
        results = await asyncio.gather(registration(client), hosting(client), records(domain, "MX"),
                                       records(domain, "NS"), return_exceptions=True)
    for r in results[:2]:
        if isinstance(r, Exception):
            out["errors"].append(f"Lookup error: {type(r).__name__}")
    out["mx"] = sorted(r.split()[-1].rstrip(".") for r in results[2]) if isinstance(results[2], list) else []
    if isinstance(results[3], list) and results[3]:
        out["nameservers"] = sorted(r.lower().rstrip(".") for r in results[3])
        out["sources"].append("DNS")
    if found := CDN.search(" ".join([out["hosting"] or "", out["asn"] or "", *out["nameservers"]])):
        out["cdn"] = found[0].title()
    return out


def age_days(intel):
    """Days since registration, or None when unknown."""
    try:
        created = datetime.fromisoformat(intel["created"])
    except (AttributeError, ValueError, TypeError, KeyError):
        return None
    return (datetime.now(UTC) - (created if created.tzinfo else created.replace(tzinfo=UTC))).days


def resolves(host):
    try:
        return bool(socket.getaddrinfo(host, 443))
    except (OSError, UnicodeError):
        return False
