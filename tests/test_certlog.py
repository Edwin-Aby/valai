"""Reading a public certificate log, against a pretend log. Nothing here touches the internet."""

import asyncio
import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from valai import certlog, config, db, pipeline

LOG = "https://log.test/2027/"
NOW = datetime.now(UTC)


def cert(*names):
    key, who = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    c = x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key()).serial_number(1)
    c = c.not_valid_before(NOW).not_valid_after(NOW + timedelta(days=90))
    return c.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False).sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def block(data, size=3):
    return len(data).to_bytes(size) + data


def page(*certs, announced=()):
    """One page as a log serves it: finished certificates, then ones announced before they are issued."""
    head = lambda kind: (1_798_000_000_000).to_bytes(8) + kind.to_bytes(2)
    return b"".join(head(0) + block(c) + block(b"", 2) + block(b"x" * 32, 2) for c in certs) + b"".join(
        head(1) + b"i" * 32 + block(b"short form") + block(b"", 2) + block(c) + block(b"", 2) for c in announced)


def listing(*logs):
    span = {"start_inclusive": (NOW - timedelta(days=9)).isoformat(), "end_exclusive": (NOW + timedelta(days=200)).isoformat()}
    return {"operators": [{"tiled_logs": [{"description": u, "monitoring_url": u, "state": {s: {}}, "temporal_interval": span} for u, s in logs]}]}


@pytest.fixture
def internet(monkeypatch):
    """A pretend internet holding one log. Returns every address that was asked for."""
    asked = []
    data = page(cert("*.quickrupee-9.com", "www.quickrupee-9.com"), cert("offer-loan.pages.dev"), b"damaged",
                announced=[cert("plain-bakery.com", "sbi.co.in")])

    def answer(request):
        asked.append(str(request.url))
        if request.url.host == "www.gstatic.com":
            return httpx.Response(200, json=listing(("https://down.test/", "usable"), ("https://old.test/", "retired"), (LOG, "usable")))
        if request.url.host == "down.test":
            return httpx.Response(429)
        return httpx.Response(200, content=b"log.test\n600\nhash\n" if request.url.path.endswith("checkpoint") else data)

    real = certlog.newest_names
    monkeypatch.setattr(certlog, "newest_names", lambda: real(transport=httpx.MockTransport(answer)))
    return asked


def test_names_are_read_from_finished_and_announced_certificates(internet):
    r = asyncio.run(certlog.newest_names())
    assert r["names"] == ["quickrupee-9.com", "offer-loan.pages.dev", "plain-bakery.com", "sbi.co.in"]
    assert (r["log"], r["certificates"]) == (LOG, 8)  # two full pages; the third is still being filled
    assert internet[-2:] == [LOG + "tile/data/000", LOG + "tile/data/001"]


def test_real_names_are_ranked_but_never_visited(store, internet, monkeypatch):
    async def forbidden(*_):
        raise AssertionError("a site was visited")

    monkeypatch.setattr(pipeline.Patrol, "_scan", forbidden)
    db.conn().execute("INSERT INTO sites(host,domain,url,origin,operator_id,created_at) VALUES('quickrupee-1.com','quickrupee-1.com','http://q/','complaint',1,'')")
    asyncio.run(pipeline.Patrol()._names())
    r = pipeline.recall("real_names")
    assert [x["host"] for x in r["picked"]] == ["quickrupee-9.com", "offer-loan.pages.dev"]
    assert (r["strong"], r["clues"]) == (1, 2)
    assert r["names"] == 3  # the real bank is trusted, so it is left out
    assert db.one("SELECT COUNT(*) n FROM sites")["n"] == 1
    assert not db.rows("SELECT * FROM watch_seen")
    assert {httpx.URL(u).host for u in internet} == {"www.gstatic.com", "down.test", "log.test"}


def test_real_names_are_not_read_while_internet_access_is_off(store, internet):
    rules = config.load()
    rules["internet"] = False
    config.save(rules, "t")
    asyncio.run(pipeline.Patrol()._names())
    assert "off" in pipeline.recall("real_names")["error"]
    assert internet == []


@pytest.mark.parametrize("answer", [httpx.Response(500), httpx.Response(200, text="[]"), httpx.Response(200, json={"operators": []})])
def test_a_failed_read_says_so(answer):
    with pytest.raises(certlog.LogError):
        asyncio.run(certlog.newest_names(transport=httpx.MockTransport(lambda _: answer)))


@pytest.mark.parametrize("cut", [5, 11, 200])
def test_a_page_cut_short_is_refused(cut):
    with pytest.raises(ValueError, match="cut short"):
        certlog.read_page(page(cert("a.com"))[:cut])


def test_page_addresses_and_log_choice():
    assert [certlog.page_path(n) for n in (7, 1234067)] == ["tile/data/007", "tile/data/x001/x234/067"]
    text = json.dumps(listing(("https://a.test", "usable"), ("http://plain.test/", "usable"), ("https://b.test/", "readonly")))
    assert certlog.current_logs(json.loads(text), NOW) == [("https://a.test", "https://a.test/")]
