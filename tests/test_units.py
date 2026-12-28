"""Fast checks of the rules, without a browser."""

import asyncio
import io
import itertools
import json
import random
import sqlite3
import time

import pytest
from openpyxl import load_workbook
from pydantic import ValidationError

from lab import accuracy, newnames, reading
from lab.complaints import HEADERS, build
from valai import (
    assess,
    config,
    db,
    extract,
    fingerprint,
    graph,
    ingest,
    intel,
    llm,
    pipeline,
    proxy,
    reports,
    watch,
)


def found(text, **kw):
    return {(i["type"], i["value"]) for i in extract.extract(text, **kw)}


@pytest.mark.parametrize(("text", "want"), [
    ("see hxxps://Bad-Loan[.]co[.]in/pay.", ("url", "https://bad-loan.co.in/pay")),
    ("see bad-loan dot com today", ("domain", "bad-loan.com")),
    ("quickrupee புள்ளி காம் தளம்", ("domain", "quickrupee.com")),
    ("rapidcash.example-ல் கட்டினேன்", ("domain", "rapidcash.example")),
    ("paid to a.b-c@okaxis.", ("upi", "a.b-c@okaxis")),
    ("mail me@site.co.in", ("email", "me@site.co.in")),
    ("call +91 65000-12345", ("phone", "6500012345")),
    ("whatsapp 6500012345", ("whatsapp", "6500012345")),
    ("https://wa.me/916500012345", ("whatsapp", "6500012345")),
    ("join t.me/Tips_Daily now", ("telegram", "tips_daily")),
    ("instagram id @deal.shop", ("instagram", "deal.shop")),
    ("account number 123456789012 IFSC DEMO0123456", ("bank_account", "123456789012")),
    ("http://evil.com@real-bad.com/x", ("domain", "real-bad.com")),
])
def test_indicator_is_found(text, want):
    assert want in found(text)


@pytest.mark.parametrize("text", [
    "I lost money.In June they called", "UTR 412345678901 dated 01.12.2026", "Paid Rs.3000. No reply.", "my number is 9876543210",
    "version 1.2.3.4 of the app", "",
])
def test_nothing_is_invented(text):
    assert not found(text)


def test_reading_is_no_worse_than_before():
    """Tighten these numbers when reading improves. Never loosen them to make a change pass."""
    total = {name: part["total"] for name, part in reading.measure().items()}
    assert total["practice"]["right"] >= 13
    assert total["exam"]["right"] >= 10
    for t in total.values():
        assert t["wrong"] == 0
        assert t["missed"] == t["asked"] <= 3


@pytest.mark.parametrize(("text", "want"), [
    ("I applied on quick rupee dot com", {("unclear_site", "quickrupee.com")}),
    ("quick rupee [.] com cheated me", {("unclear_site", "quickrupee.com")}),
    ("easy loan dot com, that is https://easy-loan.com", {("url", "https://easy-loan.com"), ("domain", "easy-loan.com")}),
    ("open rapid-cash dot co dot in now", {("domain", "rapid-cash.co.in")}),
    ("mail ram at gmail dot com", {("email", "ram@gmail.com")}),
    ("He said open, com port failed. In June I paid.", set()),
    ("card 6500 1234 5678 9012", set()),
    ("my wife number 6500012345", set()),
    ("6500012345 is my number", set()),
    ("from my account to account number 650012341234", {("bank_account", "650012341234")}),
])
def test_unclear_text_is_asked_about_not_guessed(text, want):
    assert found(text) == want


def test_hostile_text_is_read_quickly():
    start = time.time()
    for unit in ("a", " ", "a-", "a.b_", "dot ", "6 ", "my ", "telegram id "):
        extract.extract((unit * 30000)[:30000])  # the most text kept from one page
    assert time.time() - start < 10


def test_complainants_own_phone_is_left_out():
    assert not found("They called 6500012345", own_phones=["+91 65000 12345"])


def test_demo_sheet_extraction_matches_ground_truth():
    rows, truth = build()
    for row in rows:
        text = "\n".join([row[7], *(f"{h}: {v}" for h, v in zip(HEADERS[8:], row[8:], strict=True) if v)])
        hosts = {v for t, v in found(text, own_phones=[row[5]]) if t == "domain"}
        assert hosts == ({truth[row[0]]} if truth[row[0]] else set()), text


@pytest.mark.parametrize(("a", "b", "match"), [
    ("rnarinabank.example", "marinabank.example", True), ("marina-bank-kyc.example", "marinabank.example", True), ("sbi.top", "sbi.co.in", True),
    ("hdfcbnak.com", "hdfcbank.com", True), ("amazon.in", "amazon.in", False), ("kaveri.com", "sbi.co.in", False), ("quickrupee-2.com", "quickrupee-1.com", True),
])
def test_lookalikes(a, b, match):
    assert bool(extract.lookalike(a, [b])) is match


@pytest.mark.parametrize("address", ["127.0.0.1", "10.1.2.3", "192.168.0.1", "169.254.169.254", "::1", "fe80::1", "::ffff:127.0.0.1", "0.0.0.0", "100.64.0.1", "224.0.0.1"])
def test_private_addresses_are_refused(address):
    assert not proxy.is_public(address)


def test_public_address_is_allowed():
    assert proxy.is_public("8.8.8.8")


def send(raw):
    async def run():
        async with proxy.GuardProxy() as p:
            reader, writer = await asyncio.open_connection("127.0.0.1", p.port)
            writer.write(raw)
            answer = await asyncio.wait_for(reader.read(), 10)
            writer.close()
            return answer.decode()
    return asyncio.run(run())


def test_proxy_refuses_writes_and_local_targets():
    assert "write_blocked" in send(b"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
    assert "private_address" in send(b"GET http://127.0.0.1:80/ HTTP/1.1\r\nHost: x\r\n\r\n")
    assert "private_address" in send(b"CONNECT localhost:443 HTTP/1.1\r\n\r\n")
    assert "dns_failure" in send(b"GET http://nothing.example/ HTTP/1.1\r\nHost: x\r\n\r\n")
    assert "bad_request" in send(b"nonsense\r\n\r\n")


def rows(**sites):
    return [{"site_id": int(s[1:]), "type": t, "value": v} for s, prints in sites.items() for t, v in prints]


STRENGTH = config.DEFAULTS["link_strength"]


def test_strong_identifier_links_and_weak_ones_do_not():
    clusters, possible = graph.link([1, 2, 3, 4], rows(s1=[("upi", "x"), ("ip", "9")], s2=[("upi", "x")], s3=[("ip", "9"), ("nameservers", "n")], s4=[("ip", "9"), ("nameservers", "n")]), STRENGTH)
    assert clusters == [[1, 2]]
    assert not possible


def test_medium_plus_another_is_only_suggested_until_an_officer_decides():
    prints = rows(s1=[("analytics", "G"), ("ip", "9")], s2=[("analytics", "G"), ("ip", "9")])
    clusters, possible = graph.link([1, 2], prints, STRENGTH)
    assert not clusters
    assert [(p["a"], p["b"]) for p in possible] == [(1, 2)]
    decision = {"kind": "sites", "a": "1", "b": "2"}
    assert graph.link([1, 2], prints, STRENGTH, [{**decision, "decision": "approve"}])[0] == [[1, 2]]
    assert graph.link([1, 2], prints, STRENGTH, [{**decision, "decision": "reject"}]) == ([], [])


def test_identifier_of_an_honest_site_never_links():
    prints = rows(s1=[("chat_widget", "c")], s2=[("chat_widget", "c")], s3=[("chat_widget", "c")])
    assert graph.link([1, 2, 3], prints, STRENGTH, excluded=[3]) == ([], [])


def test_rejected_and_test_identifiers_never_link():
    prints = rows(s1=[("upi", "x"), ("merchant_key", "rzp_test_1")], s2=[("upi", "x"), ("merchant_key", "rzp_test_1")])
    assert graph.link([1, 2], prints, STRENGTH, [{"kind": "fingerprint", "a": "upi", "b": "x", "decision": "reject"}]) == ([], [])


def test_different_merchant_accounts_are_not_joined_by_another_identifier():
    prints = rows(s1=[("merchant_key", "k1"), ("chat_widget", "c")], s2=[("merchant_key", "k1")], s3=[("merchant_key", "k2"), ("chat_widget", "c")])
    clusters, possible = graph.link([1, 2, 3], prints, STRENGTH)
    assert clusters == [[1, 2]]
    assert [(p["a"], p["b"], p["conflict"]) for p in possible] == [(1, 3, True)]
    decision = {"kind": "sites", "a": "1", "b": "3"}
    assert graph.link([1, 2, 3], prints, STRENGTH, [{**decision, "decision": "approve"}]) == ([[1, 2, 3]], [])
    assert graph.link([1, 2, 3], prints, STRENGTH, [{**decision, "decision": "reject"}]) == ([[1, 2]], [])


def test_one_newcomer_cannot_break_up_an_operator():
    prints = rows(s1=[("merchant_key", "new"), ("chat_widget", "c")], s2=[("merchant_key", "k"), ("chat_widget", "c")],
                  s3=[("merchant_key", "k"), ("chat_widget", "c")], s4=[("upi", "x"), ("chat_widget", "c")])
    assert graph.link([1, 2, 3, 4], prints, STRENGTH)[0] == [[2, 3, 4]]


def test_a_site_that_changes_its_merchant_account_stays_with_its_operator():
    prints = rows(s1=[("merchant_key", "k1"), ("chat_widget", "c")], s2=[("merchant_key", "k2"), ("chat_widget", "c")])
    assert graph.link([1, 2], prints, STRENGTH)[0] == []
    earlier = {"site_id": 2, "type": "merchant_key", "value": "k1", "current": 0}
    assert graph.link([1, 2], [*prints, earlier], STRENGTH)[0] == [[1, 2]]
    assert graph.link([1, 2], [prints[0], earlier], STRENGTH)[0] == []  # an old key alone joins nothing


def test_linking_does_not_depend_on_the_order_of_the_facts():
    rnd = random.Random(3)
    for _ in range(100):
        prints = [{"site_id": s, "type": t, "value": rnd.choice("ab")} for s in range(1, 8) for t in rnd.sample(["merchant_key", "upi", "chat_widget", "analytics", "ip"], 2)]
        want = graph.link(list(range(1, 8)), prints, STRENGTH)
        rnd.shuffle(prints)
        assert graph.link(list(range(1, 8)), prints, STRENGTH) == want


def test_sample_settings_never_link_but_similar_payment_ids_do():
    assert graph.link([1, 2], rows(s1=[("backend", "your-project-id")], s2=[("backend", "your-project-id")]), STRENGTH) == ([], [])
    for real in (("backend", "your-loan-desk"), ("upi", "my-app@okdemo")):
        assert graph.link([1, 2], rows(s1=[real], s2=[real]), STRENGTH)[0] == [[1, 2]]


def test_new_site_with_another_account_is_shown_to_an_officer(store):
    c = db.conn()
    for i, (host, origin, k) in enumerate([("a.example", "complaint", "k1"), ("b.example", "complaint", "k1"), ("c.example", "watch", "k2"), ("d.example", "watch", "k3")], 1):
        c.execute("INSERT INTO sites(id,host,domain,url,origin,state,created_at) VALUES(?,?,?,?,?,'done',?)", (i, host, host, "http://" + host, origin, db.now()))
        for t, v in [("merchant_key", k), ("chat_widget", "c" if i < 4 else "other")]:
            c.execute("INSERT INTO fingerprints(site_id,type,value,detail,source,first_seen,last_seen) VALUES(?,?,?,'','',?,?)", (i, t, v, db.now(), db.now()))
    pipeline.refresh()
    pipeline.refresh()
    assert [(a["kind"], a["site_id"]) for a in db.rows("SELECT * FROM alerts")] == [("possible_match", 3)]
    assert {i: r["possible"] for i, r in pipeline.records().items()} == {1: True, 2: False, 3: True, 4: False}


def test_explanation_is_the_shortest_chain_with_the_strongest_evidence():
    prints = rows(s1=[("merchant_key", "k"), ("chat_widget", "c")], s2=[("merchant_key", "k"), ("chat_widget", "c"), ("upi", "u")], s3=[("upi", "u")])
    why = graph.explain(1, 3, [1, 2, 3], prints, STRENGTH)
    assert [(s["a"], s["b"], [x["type"] for x in s["shared"]]) for s in why["steps"]] == [(1, 2, ["merchant_key", "chat_widget"]), (2, 3, ["upi"])]
    assert why["relies_on"] == [{"type": "upi", "value": "u"}]  # the first step has two identifiers, so neither decides it
    assert graph.explain(1, 4, [1, 2, 3, 4], prints, STRENGTH) is None


def test_explanation_names_the_officer_who_joined_two_sites():
    decision = {"kind": "sites", "a": "1", "b": "2", "decision": "approve", "by": "asha", "at": "2026-12-28"}
    why = graph.explain(2, 1, [1, 2], [], STRENGTH, [decision])
    assert why == {"steps": [{"a": 2, "b": 1, "shared": [], "officer": {"by": "asha", "at": "2026-12-28"}}], "relies_on": [{"officer": "asha"}]}


def test_explanations_agree_with_the_linking():
    rnd, chains = random.Random(5), 0
    for _ in range(150):
        sites = list(range(1, 8))
        prints = [{"site_id": s, "type": t, "value": rnd.choice("abc")} for s in sites for t in rnd.sample(["merchant_key", "upi", "chat_widget", "analytics"], 2)]
        benign = rnd.sample(sites, 1)
        decisions = [{"kind": "sites", "a": "1", "b": "5", "decision": rnd.choice(["approve", "reject"]), "by": "x", "at": ""}]
        clusters = graph.link(sites, prints, STRENGTH, decisions, benign)[0]
        holds = {(p["site_id"], p["type"], p["value"]) for p in prints}
        for a, b in itertools.combinations(sites, 2):
            why = graph.explain(a, b, sites, prints, STRENGTH, decisions, benign)
            group = next((c for c in clusters if a in c and b in c), None)
            assert bool(why) == bool(group)
            if not why:
                continue
            steps = why["steps"]
            chains += len(steps) > 1
            assert (steps[0]["a"], steps[-1]["b"]) == (a, b)
            assert all(x["b"] == y["a"] for x, y in itertools.pairwise(steps))
            for s in steps:
                assert {s["a"], s["b"]} <= set(group)
                assert s["shared"] or s["officer"]
                assert all({(s["a"], x["type"], x["value"]), (s["b"], x["type"], x["value"])} <= holds for x in s["shared"])
    assert chains > 50


def make(i, registrar="R", hosting="H", routes=(), credentials=False):
    return {"id": i, "host": f"s{i}", "registrar": registrar, "hosting": hosting, "routes": [{"kind": k, "provider": p, "value": v} for k, p, v in routes], "credentials": credentials}


def test_plan_prefers_payment_provider_when_it_stops_everything():
    p = graph.plan([make(i, f"R{i}", f"H{i}", [("gateway", "Pay", "k")]) for i in range(5)])
    assert [s["kind"] for s in p["steps"]] == ["gateway"]
    assert p["saved_percent"] == 80


def test_plan_does_not_count_a_site_with_another_open_payment_route():
    p = graph.plan([make(1, routes=[("gateway", "Pay", "k"), ("upi", "U", "a@b")])])
    assert [s["kind"] for s in p["steps"]] == ["hosting"] or [s["kind"] for s in p["steps"]] == ["registrar"]


@pytest.mark.parametrize("site", [make(1, routes=[("crypto", None, "w")]), make(1, routes=[("gateway", "Pay", "k")], credentials=True), make(1)])
def test_plan_takes_unblockable_and_phishing_sites_offline(site):
    assert graph.plan([site])["steps"][0]["kind"] in ("hosting", "registrar")


def brute(sites):
    """Independent check of the smallest number of notices, straight from the definition."""
    options = {("r", s["registrar"]) for s in sites} | {("h", s["hosting"]) for s in sites} | {("p", r["kind"], r["provider"]) for s in sites for r in s["routes"] if r["kind"] != "crypto"}
    for n in range(1, len(sites) + 1):
        for pick in itertools.combinations(options, n):
            if all(("r", s["registrar"]) in pick or ("h", s["hosting"]) in pick or (s["routes"] and not s["credentials"] and all(("p", r["kind"], r["provider"]) in pick for r in s["routes"])) for s in sites):
                return n
    return None


def test_plan_is_minimal_on_random_operators():
    rnd = random.Random(7)
    for _ in range(150):
        pool = [("gateway", "G1", "k1"), ("gateway", "G2", "k2"), ("upi", "U1", "a@u1"), ("bank", "B1", "111"), ("crypto", None, "w")]
        sites = [make(i, f"R{rnd.randrange(4)}", f"H{rnd.randrange(4)}", rnd.sample(pool, rnd.randrange(3)), rnd.random() < 0.2) for i in range(rnd.randrange(1, 7))]
        p = graph.plan(sites)
        assert len(p["steps"]) == brute(sites)
        assert p["steps"][-1]["total_stopped"] == len(sites)


def test_large_plan_falls_back_and_still_stops_everything():
    p = graph.plan([make(i, f"R{i}", f"H{i % 15}") for i in range(40)])
    assert p["method"] == "greedy"
    assert p["steps"][-1]["total_stopped"] == 40
    assert len(p["steps"]) == 15


def test_accuracy_counts_pairs_of_sites():
    owners = {1: "x", 2: "x", 3: "y", 4: "x", 5: "z"}
    assert accuracy.count(owners, [[1, 2, 3]], []) == {"right": 1, "wrong": 2, "missed": 2, "suggested": 0}
    assert accuracy.count(owners, [[1, 2]], [{"a": 2, "b": 4}]) == {"right": 1, "wrong": 0, "missed": 2, "suggested": 2}
    assert accuracy.count(owners, [], [{"a": 1, "b": 3}]) == {"right": 0, "wrong": 0, "missed": 3, "suggested": 0}
    assert accuracy.percent(0, 0) is None


def test_linking_is_no_less_accurate_than_before():
    """Tighten these numbers when linking improves. Never loosen them to make a change pass."""
    result = accuracy.measure()
    assert result["total"]["right"] >= 10
    assert result["total"]["wrong"] <= 1
    assert result["total"]["missed"] <= 7
    assert result["total"]["suggested"] >= 4
    solved = {c["title"] for c in result["cases"] if not c["wrong"] and not c["missed"]}
    assert solved >= {title for title, _, _ in accuracy.CASES[:4]}


def test_operator_letters():
    assert [graph.label(n) for n in (1, 26, 27, 53)] == ["A", "Z", "AA", "BA"]


def test_score_never_passes_100_and_grows_with_each_flag():
    assert assess.combine([]) == 0
    assert assess.combine([20]) == 20
    assert assess.combine([50, 50]) == 75
    assert assess.combine([40] * 30) <= 100


@pytest.mark.parametrize(("name", "person"), [("RAMESH K", True), ("Arun P", True), ("Sri Ventures", False), ("Kaveri Handlooms", False), ("ABC Pvt Ltd", False)])
def test_person_or_business(name, person):
    assert assess.is_person(name) is person


def test_upi_link_parsing():
    assert fingerprint.parse_upi("upi://pay?pa=A.b@okdemo&pn=Ram%20K&am=1") == {"vpa": "a.b@okdemo", "payee": "Ram K"}
    assert fingerprint.parse_upi("https://x.com") is None
    assert fingerprint.parse_upi("upi://pay?pn=x") is None


def test_rdap_parsing():
    card = ["vcard", [["fn", {}, "text", "Name Co"], ["email", {}, "text", "abuse@name.co"]]]
    out = intel.parse_rdap({"events": [{"eventAction": "registration", "eventDate": "2026-01-01T00:00:00Z"}], "nameservers": [{"ldhName": "NS1.X.COM"}],
                            "entities": [{"roles": ["registrar"], "vcardArray": card, "entities": [{"roles": ["abuse"], "vcardArray": card}]}]})
    assert (out["registrar"], out["abuse_email"], out["nameservers"], out["private"]) == ("Name Co", "abuse@name.co", ["ns1.x.com"], True)


def chooser():
    return watch.Chooser(config.DEFAULTS, ["quickrupee-1.com", "nila-loan.com", "nila-cash.com"])


@pytest.mark.parametrize(("host", "clue"), [
    ("quickrupee-9.in", "Almost the same name as quickrupee-1.com"), ("nila-traders.com", "Word used by known operators: nila"),
    ("free-emi.com", "Word common in scams: emi"), ("easy-loan.pages.dev", "Word common in scams: loan"),
    ("onlinesbi-kyc.workers.dev", "Resembles onlinesbi.sbi"), ("workfromhome.in", "Word common in scams: work from home")])
def test_a_name_is_chosen_for_a_stated_reason(host, clue):
    score, reasons = chooser().judge(host)
    assert score > 0
    assert any(r.startswith(clue) for r in reasons)


@pytest.mark.parametrize("host", ["sloane-interiors.com", "emirates-tailors.com", "madurai-bakery.com", "quickrupee-1.com", "manila-shop.com"])
def test_ordinary_names_carry_no_false_clue(host):
    assert not [r for r in chooser().judge(host)[1] if "loan" in r or "emi" in r or "nila" in r or "Almost" in r]


@pytest.mark.parametrize("host", [
    "quickrupee-9.com", "hdfcbank-login.com", "easy-loan.in", "casino-chennai.com", "satta-live.com", "crypto-profit.com", "nila-loan-help.com",
    "sbi-kyc.com", "securefacebook-login.com", "eb-cut-notice.com", "aadhaar-loan.com"])
def test_clues_of_different_kinds_make_a_strong_pick(host):
    assert chooser().judge(host)[0] >= watch.STRONG


@pytest.mark.parametrize("host", [
    "royal-casino.com", "bet-casino.com", "city-recruit.jp", "india-host.com", "madurai-bakery.in", "indianapolis-casino.com", "nila-bakery.com",
    "facebook-fans.com", "lic-agent-madurai.com", "aadhaar-centre.com", "foodbank-salem.com", "nova-42c9eb.com", "casino-bonus.com", "facebook.com"])
def test_one_kind_of_clue_is_only_a_weak_pick(host):
    """Each of these was, or could be, an honest site flagged by coincidence."""
    assert chooser().judge(host)[0] < watch.STRONG


def test_likeliest_names_are_visited_first_and_the_rest_wait():
    names = dict.fromkeys(["plain.com", "a.loan-emi.com", "b.loan-emi.com", "quickrupee-2.com", "job-one.com"], "feed")
    visit, waiting = watch.choose(names, 2, chooser())
    assert [x["host"] for x in visit] == ["quickrupee-2.com", "a.loan-emi.com"]
    assert [x["host"] for x in waiting] == ["b.loan-emi.com", "job-one.com"]  # one place per website, and no clue means no waiting
    assert "plain.com" in [x["host"] for x in watch.choose(names, 4, chooser())[0]]  # free places are still used


def test_choosing_new_names_is_no_worse_than_before():
    """Tighten these numbers when choosing improves. Never loosen them to make a change pass."""
    r = newnames.measure()
    assert r["chosen"] >= 21
    assert r["strong"]["scams"] >= 16
    assert r["strong"]["honest"] <= 2
    assert len(newnames.strong(newnames.PRACTICE_SCAMS)) >= 24
    assert len(newnames.strong(newnames.EXAM_SCAMS)) >= 20
    assert len(newnames.strong(newnames.EXAM_HONEST)) <= 2
    assert [group for group, missed in r["missed"].items() if missed] == ["gives no hint"]


def test_names_left_waiting_are_visited_next_time(store, monkeypatch):
    visited = []

    async def scan(self, ids):
        visited.append([r["host"] for r in db.rows("SELECT host FROM sites ORDER BY id") if r["host"]][-len(ids):])

    monkeypatch.setattr(pipeline.Patrol, "_scan", scan)
    rules = config.load()
    rules["watch"]["max_new_domains"], rules["internet"] = 1, False
    config.save(rules, "t")
    waiting = [{"host": h, "source": "feed"} for h in ("job-one.example", "loan-emi.example", "real-loan.com")]
    db.conn().execute("INSERT INTO config(key,value) VALUES('watch_round',?)", (json.dumps({"waiting": waiting}),))
    for _ in range(3):
        asyncio.run(pipeline.Patrol()._watch())
    assert visited == [["loan-emi.example"], ["job-one.example"]]  # never twice, and nothing real while internet access is off


def test_feed_formats():
    assert pipeline.parse_feed('["a.com","*.b.in"]', "list") == ["a.com", "b.in"]
    assert pipeline.parse_feed("# note\n127.0.0.1\tbad.com\nhttps://evil.org/x\n", "list") == ["bad.com", "evil.org"]
    assert pipeline.parse_feed('[{"name_value":"www.c.com\\n*.c.com"}]', "crtsh") == ["c.com"]


CSV = "Acknowledgement No,Crime Additional Information,Suspect Mobile\n1,went to bad-loan.com,6500012345\n2,\"two\nlines\",\n"


def test_csv_sheet_with_row_numbers():
    out = ingest.complaints(CSV.encode(), "x.csv")
    assert [(c["row"], c["ref"]) for c in out] == [(2, "1"), (3, "2")]
    assert "Suspect Mobile: 6500012345" in out[0]["narrative"]


@pytest.mark.parametrize(("data", "name"), [(b"a,b\n1,2", "x.csv"), (b"not a workbook", "x.xlsx"), (b"x", "x.pdf"), (b"", "x.csv"), (b"Acknowledgement No,Crime Additional Information\n", "x.csv")])
def test_bad_sheets_are_explained(data, name):
    with pytest.raises(ingest.BadFile):
        ingest.complaints(data, name)


def test_same_file_and_same_complaint_are_not_counted_twice(store):
    assert pipeline.import_complaints(CSV.encode(), "x.csv", "t")["added"] == 2
    with pytest.raises(ingest.BadFile):
        pipeline.import_complaints(CSV.encode(), "x.csv", "t")
    assert pipeline.import_complaints((CSV + "3,new\n").encode(), "y.csv", "t") == {"added": 1, "skipped": 2, "indicators": 0}


def test_audit_log_is_append_only_and_shows_tampering(store):
    db.audit("a", "one", x=1)
    db.audit("a", "two")
    sha = db.store_evidence(b"proof", "screenshot", "x")
    assert db.verify_integrity()["ok"]
    with pytest.raises(sqlite3.IntegrityError):
        db.conn().execute("UPDATE audit SET actor='b'")
    with pytest.raises(sqlite3.IntegrityError):
        db.conn().execute("DELETE FROM captures") if db.one("SELECT 1 FROM captures") else db.conn().execute("DELETE FROM audit")
    db.evidence_path(sha).write_bytes(b"changed")
    assert db.verify_integrity()["bad_evidence"][0]["problem"] == "altered"
    db.evidence_path(sha).write_bytes(b"proof")
    db.conn().execute("DROP TRIGGER audit_no_update")
    db.conn().execute("UPDATE audit SET detail='{}' WHERE id=1")
    assert db.verify_integrity()["broken_at"] == 1


def test_failed_transaction_leaves_nothing(store):
    with pytest.raises(RuntimeError), db.tx():
        db.audit("a", "one")
        raise RuntimeError
    assert not db.rows("SELECT * FROM audit")


def change(**kw):
    return {**json.loads(json.dumps(config.DEFAULTS)), **kw}


@pytest.mark.parametrize("bad", [
    change(levels={"medium": 60, "high": 50, "critical": 75}), change(flags={}), change(extra=1),
    change(llm={"enabled": True, "url": "https://api.example.com/v1", "model": ""}), change(llm={"enabled": True, "url": "http://127.0.0.1.evil.com/v1", "model": ""}),
    change(keyword_flags=[{"id": "k_x", "group": "content", "label": "x", "weight": 5, "patterns": ["("]}]), change(categories=[]),
])
def test_unsafe_rules_are_rejected(store, bad):
    with pytest.raises(ValidationError):
        config.save(bad, "t")
    assert config.load() == config.DEFAULTS


def test_default_rules_are_valid(store):
    config.save(config.DEFAULTS, "t")
    assert db.rows("SELECT action FROM audit") == [{"action": "rules_changed"}]


def test_local_ai_answers_must_be_grounded(monkeypatch):
    monkeypatch.setattr(llm, "_ask", lambda *a: {"values": ["fast loan dot example", "invented-site.com", 7]})
    out = llm.read_complaint({}, "m", "I used fast loan dot example yesterday")
    assert "invented-site.com" not in {i["value"] for i in out}
    monkeypatch.setattr(llm, "_ask", lambda *a: {"values": ["quick rupee dot example"]})
    out = llm.read_complaint({}, "m", "They sent me to a page called quick rupee dot example")
    assert {i["value"] for i in out if i["type"] == "domain"} == {"quickrupee.example"}
    monkeypatch.setattr(llm, "_ask", lambda *a: {"category": "made_up", "reason": "x"})
    assert llm.classify({}, "m", "text", config.DEFAULTS["categories"]) is None
    monkeypatch.setattr(llm, "_ask", lambda *a: {"category": "Fake loan website", "reason": "fee first"})
    assert llm.classify({}, "m", "text", config.DEFAULTS["categories"])["category"] == "loan"
    monkeypatch.setattr(llm, "_ask", lambda *a: ["not", "a", "dict"])
    assert llm.read_complaint({}, "m", "x") == []


def test_exports_cannot_run_formulas():
    row = ["=1+1", "@cmd", "\x07bell", 5, *[""] * (len(reports.FIELDS) - 4)]
    text = reports.to_csv([row]).decode("utf-8-sig")
    assert "'=1+1" in text
    assert "'@cmd" in text
    sheet = load_workbook(io.BytesIO(reports.to_xlsx([row]))).active
    assert (sheet["A2"].data_type, sheet["A2"].value, sheet["C2"].value, sheet["D2"].value) == ("s", "=1+1", "bell", 5)
