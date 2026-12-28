"""Reads the newest website names from the public certificate logs. It contacts only the logs, never a website.

Format: https://c2sp.org/static-ct-api (a log is a long list of certificates, served in pages of 256).
"""

import asyncio
import struct
from datetime import UTC, datetime, timedelta

import httpx
from cryptography import x509

from .extract import split_host

LOG_LIST = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
PAGE = 256  # certificates on one page, fixed by the format
PAGES = 40  # about 10,000 certificates: a sample of under two minutes of the whole internet
AT_ONCE = 4
MAX_BYTES = 8_000_000  # a normal page is about 0.4 MB
LIFETIME = timedelta(days=45)  # logs are split by expiry date; a new certificate usually outlives this
TRIES = 3


class LogError(Exception):
    """No log could be read."""


def current_logs(listing: dict, now: datetime) -> list[tuple[str, str]]:
    """(name, address) of the logs that new certificates go into, from the official list."""
    expiry = now + LIFETIME
    out = []
    for operator in listing["operators"]:
        for log in operator.get("tiled_logs", []):
            span = log.get("temporal_interval")
            if "usable" in log["state"] and span and log["monitoring_url"].startswith("https://") and (
                    datetime.fromisoformat(span["start_inclusive"]) <= expiry < datetime.fromisoformat(span["end_exclusive"])):
                out.append((log["description"], log["monitoring_url"].rstrip("/") + "/"))
    return out


def page_path(n: int) -> str:
    """1234067 -> x001/x234/067, the way logs name their pages."""
    parts = [f"{n % 1000:03d}"]
    while n := n // 1000:
        parts.append(f"x{n % 1000:03d}")
    return "tile/data/" + "/".join(reversed(parts))


def read_page(data: bytes) -> tuple[list[bytes], int]:
    """The certificates on one page, and when the first was logged (milliseconds)."""
    at, out, first = 0, [], 0

    def block(size_bytes):
        nonlocal at
        size = int.from_bytes(data[at:at + size_bytes])
        at += size_bytes
        if at + size > len(data):
            raise ValueError("The page is cut short")
        at += size
        return data[at - size:at]

    while at < len(data):
        if at + 10 > len(data):
            raise ValueError("The page is cut short")
        time, kind = struct.unpack_from(">QH", data, at)
        at += 10
        first = first or time
        if kind == 0:  # a finished certificate
            cert = block(3)
            block(2)
        elif kind == 1:  # announced just before it is issued; the readable copy comes after
            at += 32
            block(3)
            block(2)
            cert = block(3)
        else:
            raise ValueError("Unknown kind of entry")
        block(2)
        out.append(cert)
    return out, first


def names_in(cert: bytes) -> set[str]:
    """Website names in one certificate. Damaged certificates give none."""
    try:
        found = x509.load_der_x509_certificate(cert).extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names = found.value.get_values_for_type(x509.DNSName)
    except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        return set()
    clean = {n.lower().removeprefix("*.").removeprefix("www.") for n in names}
    return {n for n in clean if len(n) <= 253 and split_host(n)}


async def _get(client: httpx.AsyncClient, url: str) -> bytes:
    async with client.stream("GET", url) as r:
        r.raise_for_status()
        out = bytearray()
        async for chunk in r.aiter_bytes():
            out += chunk
            if len(out) > MAX_BYTES:
                raise ValueError("The answer is too large")
        return bytes(out)


async def _read_log(client, base, pages):
    size = int((await _get(client, base + "checkpoint")).split(b"\n")[1])
    last = size // PAGE  # the page still being filled is skipped
    gate = asyncio.Semaphore(AT_ONCE)

    async def one(n):
        async with gate:
            return read_page(await _get(client, base + page_path(n)))

    read = await asyncio.gather(*(one(n) for n in range(max(0, last - pages), last)))
    certs = [c for page, _ in read for c in page]
    if not certs:
        raise ValueError("The log is empty")
    names = dict.fromkeys(n for c in certs for n in sorted(names_in(c)))
    return {"certificates": len(certs), "names": list(names),
            "from": datetime.fromtimestamp(read[0][1] / 1000, UTC).isoformat(timespec="seconds")}


async def newest_names(pages: int = PAGES, transport: httpx.AsyncBaseTransport | None = None) -> dict:
    """Read the newest pages of one public log: its name, how many certificates, and the website names in them."""
    async with httpx.AsyncClient(timeout=30, trust_env=False, transport=transport, headers={"User-Agent": "Mozilla/5.0"}) as client:
        try:
            r = await client.get(LOG_LIST)
            r.raise_for_status()
            logs = current_logs(r.json(), datetime.now(UTC))
        except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as e:
            raise LogError(f"The list of logs could not be read ({type(e).__name__})") from e
        for name, base in logs[:TRIES]:
            try:
                return {"log": name, **await _read_log(client, base, pages)}
            except (httpx.HTTPError, ValueError, IndexError):
                continue
    raise LogError("None of the logs answered properly")
