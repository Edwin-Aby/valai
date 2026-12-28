"""End-to-end checks: the real app, a real browser and the synthetic sites. Tests run in order on one shared case."""

import io
import json

import pytest
from docx import Document
from openpyxl import load_workbook

from lab import build_sites
from tests.conftest import PASSWORD, wait
from valai import db

TRUTH = build_sites()


def get(c, path):
    r = c.get("/api" + path)
    assert r.status_code == 200, r.text
    return r.json()


def by_host(c):
    return {s["host"]: s for s in get(c, "/sites")}


def test_every_site_was_visited_and_operators_match_the_truth(patrol):
    sites = by_host(patrol)
    assert not [s for s in sites.values() if s["outcome"] == "Waiting"]
    groups = {}
    for host, s in sites.items():
        if s["operator"]:
            groups.setdefault(s["operator"], set()).add(host)
    want = {}
    for host, s in TRUTH.items():
        if s["op"]:
            want.setdefault(s["op"], set()).add(host)
    assert groups == want
    assert sorted(len(g) for g in groups.values()) == [5, 7, 11]


def test_failures_are_named_honestly(patrol):
    sites = by_host(patrol)
    for host, outcome in {"trade-signal-vip": "CAPTCHA or bot protection", "loan-support-desk": "Account suspended", "vip-members-trade": "Login required",
                          "lucky-bet-chennai": "Geo-blocked", "slow-gift-offers": "Timeout", "old-loan-scheme": "DNS resolution failure"}.items():
        assert sites[host + ".example"]["outcome"] == outcome


def test_honest_sites_are_not_accused(patrol):
    sites = by_host(patrol)
    shop = sites["kaveri-handlooms.example"]
    assert (shop["level"], shop["operator"], shop["category"]) == ("Low", None, "Benign/legitimate website")
    assert sites["marinabank.example"]["state"] == "trusted"
    assert all(s["level"] == "Critical" for s in sites.values() if s["operator"])


def test_site_found_through_its_payment_link(patrol):
    assert by_host(patrol)["securepay-desk.example"]["origin"] == "referral"


def test_scam_pages_could_not_send_data(patrol):
    s = get(patrol, f"/sites/{by_host(patrol)['rnarinabank.example']['id']}")
    assert s["blocked_writes"]
    assert next(f for f in s["assessment"]["flags"] if f["id"] == "c_credentials")["state"] == "hit"


def test_leaked_secret_is_never_shown(patrol):
    from lab import BOT_C
    s = patrol.get(f"/api/sites/{by_host(patrol)['rnarinabank.example']['id']}").text
    assert "sha256:" in s
    assert BOT_C.split(":")[1] not in s


def test_plans_need_two_notices_each(patrol):
    ops = get(patrol, "/operators")["operators"]
    assert [(o["size"], len(o["plan"]["steps"]), o["plan"]["method"]) for o in ops] == [(11, 2, "exact"), (7, 2, "exact"), (5, 2, "exact")]
    first = ops[0]["plan"]["steps"][0]
    assert (first["target"], len(first["newly_stopped"])) == ("Razorpay", 9)


def test_notice_needs_an_officer_decision_first(patrol):
    op = get(patrol, "/operators")["operators"][0]
    r = patrol.post("/api/notices", json={"operator_id": op["id"], "step": 0})
    assert r.status_code == 409
    assert "verify" in r.json()["detail"]


def test_rejecting_a_flag_lowers_the_score(patrol):
    site = by_host(patrol)["fastcare-helpdesk.example"]
    url = f"/api/sites/{site['id']}/flag"
    assert patrol.post(url, json={"flag": "k_sensitive", "decision": "rejected"}).status_code == 200
    assert by_host(patrol)["fastcare-helpdesk.example"]["risk"] < site["risk"]
    patrol.post(url, json={"flag": "k_sensitive", "decision": "clear"})
    assert by_host(patrol)["fastcare-helpdesk.example"]["risk"] == site["risk"]
    assert patrol.post(url, json={"flag": "nope", "decision": "rejected"}).status_code == 404


def test_a_link_through_another_site_is_explained(patrol):
    ids = {h: s["id"] for h, s in by_host(patrol).items()}
    explain = lambda a, b: get(patrol, f"/links/explain?a={ids[a + '.example']}&b={ids[b + '.example']}")
    why = explain("kaasu-now", "securepay-desk")
    assert [s["shared"][0]["type"] for s in why["steps"]] == ["chat_widget", "merchant_key"]
    assert [x["type"] for x in why["relies_on"]] == ["chat_widget", "merchant_key"]
    assert explain("kaasu-now", "kaveri-handlooms") == {"linked": False, "steps": [], "relies_on": []}
    assert patrol.get("/api/links/explain?a=1&b=9999").status_code == 404


def test_rejecting_a_fingerprint_splits_the_operator_and_undo_restores_it(patrol):
    link = next(x for x in get(patrol, "/operators")["links"] if x["type"] == "backend")
    body = {"kind": "fingerprint", "a": link["type"], "b": link["value"]}
    patrol.post("/api/links", json={**body, "decision": "reject"})
    assert sorted(o["size"] for o in get(patrol, "/operators")["operators"]) == [3, 4, 5, 11]
    patrol.post("/api/links", json={**body, "decision": "undo"})
    ops = get(patrol, "/operators")["operators"]
    assert {o["label"]: o["size"] for o in ops} == {"A": 11, "B": 7, "C": 5}


def test_verified_operator_gets_notices_as_word_and_pdf(patrol):
    op = get(patrol, "/operators")["operators"][0]
    assert patrol.post("/api/reviews", json={"site_ids": op["sites"]}).status_code == 200
    assert patrol.post(f"/api/operators/{op['id']}/confirm", json={"remarks": "Same merchant key"}).status_code == 200
    ids = []
    for step in range(2):
        r = patrol.post("/api/notices", json={"operator_id": op["id"], "step": step})
        assert r.status_code == 200, r.text
        ids.append(r.json()["id"])
    word = patrol.get(f"/api/notices/{ids[0]}/docx")
    doc = Document(io.BytesIO(word.content))
    text = "\n".join(p.text for p in doc.paragraphs) + "\n".join(c.text for t in doc.tables for row in t.rows for c in row.cells)
    assert "NOT ISSUED" in text
    assert "Section 79(3)(b)" in text
    assert "rapidcash-loans.example" in text
    assert "freeze of a bank account is handled separately" in text
    assert patrol.get(f"/api/notices/{ids[0]}/pdf").content.startswith(b"%PDF")
    assert patrol.post(f"/api/notices/{ids[0]}/status", json={"status": "issued"}).status_code == 409
    for status in ("approved", "issued"):
        assert patrol.post(f"/api/notices/{ids[0]}/status", json={"status": status}).status_code == 200
    assert "NOT ISSUED" not in "\n".join(p.text for p in Document(io.BytesIO(patrol.get(f"/api/notices/{ids[0]}/docx").content)).paragraphs)
    assert by_host(patrol)["rapidcash-loans.example"]["status"] == "Previously Actioned"


def test_watch_flags_a_new_site_with_no_complaints(patrol):
    host = patrol.post("/api/demo/launch").json()["host"]
    wait(patrol)
    site = by_host(patrol)[host]
    assert (site["operator"], site["complaints"], site["origin"]) == ("A", 0, "watch")
    alert = next(a for a in get(patrol, "/alerts") if a["kind"] == "operator_match")
    assert host in alert["title"]
    assert "a confirmed operator" in alert["detail"]
    last = get(patrol, "/watch")
    assert last["new"] > 3000
    assert len(last["visited"]) == 25
    assert next(x for x in last["visited"] if x["host"] == host)["operator"] == "A"
    others = {x["host"] for x in last["visited"]} - {host}
    assert not [x for x in last["visited"] if x["host"] != host and (x["operator"] or x["possible"])]
    assert not others & set(by_host(patrol))  # visited, but shown nowhere as a suspect


def test_changed_payment_and_server_raise_an_alert(patrol):
    host = patrol.post("/api/demo/rotate").json()["host"]
    wait(patrol)
    alert = next(a for a in get(patrol, "/alerts") if a["kind"] == "change")
    assert host in alert["title"]
    assert "growth.desk@okdemo" in alert["detail"]
    assert "IP address" in alert["detail"]
    hits = {f["id"] for f in get(patrol, f"/sites/{by_host(patrol)[host]['id']}")["assessment"]["flags"] if f["state"] == "hit"}
    assert {"p_changing", "d_changing"} <= hits
    assert by_host(patrol)[host]["operator"] == "B"


def test_benign_decision_removes_a_site_from_its_operator(patrol):
    site = by_host(patrol)["wealth-chola.example"]
    patrol.post(f"/api/sites/{site['id']}/review", json={"decision": "benign"})
    after = by_host(patrol)["wealth-chola.example"]
    assert (after["operator"], after["verification"], after["status"]) == (None, "Rejected", "Whitelisted/Benign")
    patrol.post(f"/api/sites/{site['id']}/review", json={"decision": "modify", "category": "investment"})


def test_modify_needs_a_real_category(patrol):
    site = by_host(patrol)["mega-deal-bazaar.example"]
    assert patrol.post(f"/api/sites/{site['id']}/review", json={"decision": "modify", "category": "zzz"}).status_code == 400


def test_exports_hold_every_required_field(patrol):
    sheet = load_workbook(io.BytesIO(patrol.get("/api/export/xlsx").content)).active
    head, *rows = list(sheet.iter_rows(values_only=True))
    for field in ("Complaint ID", "Final URL", "Fraud Type", "Blacklist Status", "Payment Red Flags", "Red-Flag Percentage", "Risk Level", "Human Verification", "Action Recommended"):
        assert field in head
    assert {r[0] for r in rows if r[0].startswith("DEMO")} >= {"DEMO20260001", "DEMO20260036"}
    assert len(patrol.get("/api/export/csv").text.splitlines()) >= len(rows)


def test_accuracy_check_leaves_the_case_alone(patrol):
    before = by_host(patrol)
    result = get(patrol, "/demo/accuracy")
    assert result["total"]["right"] == sum(c["right"] for c in result["cases"]) > 0
    assert by_host(patrol) == before


def test_platform_notice_for_a_social_account(patrol):
    body = {"handle_type": "telegram", "handle": "nila_profit_demo", "category": "investment"}
    assert patrol.post("/api/notices", json=body).status_code == 200
    assert patrol.post("/api/notices", json={**body, "handle": "someone_else"}).status_code == 404
    assert patrol.post("/api/notices", json={**body, "category": None}).status_code == 400


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "not a site", "http://localhost:8400/", "file:///c:/x"])
def test_unsafe_addresses_cannot_be_added(patrol, url):
    assert patrol.post("/api/sites", json={"url": url}).status_code == 400


def test_typed_names_are_judged_but_not_kept(patrol):
    before = len(get(patrol, "/sites"))
    r = patrol.post("/api/names/try", json={"names": ["lakshmi-sweets", "SBI-kyc-update"]}).json()
    assert [(x["host"], x["strong"]) for x in r] == [("sbi-kyc-update", True), ("lakshmi-sweets", False)]
    assert len(get(patrol, "/sites")) == before
    for bad in ([], ["two words"], ["<b>"], ["a"] * 51):
        assert patrol.post("/api/names/try", json={"names": bad}).status_code == 422


def test_access_rules(patrol):
    from fastapi.testclient import TestClient
    outsider = TestClient(patrol.app, headers={"X-VALAI": "1"})
    for path in ("/sites", "/complaints", "/operators", "/notices", "/audit", "/rules", "/export/csv", "/status", "/evidence/abc", "/indicators", "/unclear", "/watch", "/names", "/links/explain?a=1&b=2", "/demo/accuracy"):
        assert outsider.get("/api" + path).status_code == 401, path
    assert outsider.post("/api/names/try", json={"names": ["a"]}).status_code == 401
    assert outsider.post("/api/setup", json={"username": "second", "password": PASSWORD}).status_code == 409
    assert TestClient(patrol.app).post("/api/login", json={"username": "chief", "password": PASSWORD}).status_code == 403
    assert TestClient(patrol.app, base_url="http://evil.com").get("/api/me").status_code == 400
    assert patrol.post("/api/users", json={"username": "officer1", "password": PASSWORD, "role": "officer"}).status_code == 200
    assert outsider.post("/api/login", json={"username": "officer1", "password": PASSWORD}).status_code == 200
    assert outsider.get("/api/sites").status_code == 200
    assert outsider.put("/api/rules", json={}).status_code == 403
    assert outsider.get("/api/users").status_code == 403
    nid = next(n["id"] for n in get(patrol, "/notices") if n["status"] == "draft")
    assert outsider.post(f"/api/notices/{nid}/status", json={"status": "approved"}).status_code == 403
    guest = TestClient(patrol.app, headers={"X-VALAI": "1"})
    codes = [guest.post("/api/login", json={"username": "officer1", "password": "wrong"}).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]


def test_rule_change_moves_scores(patrol):
    rules = get(patrol, "/rules")
    before = by_host(patrol)["mega-deal-bazaar.example"]["payment_risk"]
    rules["flags"]["p_gift_card"]["weight"] = 0
    assert patrol.put("/api/rules", json=rules).status_code == 200
    assert by_host(patrol)["mega-deal-bazaar.example"]["payment_risk"] < before
    assert patrol.post("/api/rules/reset").status_code == 200
    assert by_host(patrol)["mega-deal-bazaar.example"]["payment_risk"] == before


def test_intelligence_import_marks_a_site(patrol):
    data = b"type,value,status,source,reliability,reason\ndomain,fastcare-helpdesk.example,blacklisted,State list,High,Known\n"
    assert patrol.post("/api/intel/import", files={"file": ("i.csv", data)}).json() == {"added": 1}
    assert by_host(patrol)["fastcare-helpdesk.example"]["status"] == "Blacklisted"


def test_unclear_names_wait_for_an_officer(patrol):
    before = set(by_host(patrol))
    assert patrol.post("/api/demo/messy").json()["added"] == 4
    wait(patrol)
    assert set(by_host(patrol)) == before, "nothing may be visited on a guess"
    spelled, tamil = get(patrol, "/unclear")
    assert (spelled["value"], spelled["known"]) == ("rapidcashloans.example", "rapidcash-loans.example")
    settle = lambda value, url: patrol.post("/api/unclear", json={"value": value, "url": url})
    assert settle(spelled["value"], "rapid cash dot example").status_code == 400
    assert settle(spelled["value"], "http://127.0.0.1/").status_code == 400
    count = by_host(patrol)["rapidcash-loans.example"]["complaints"]
    r = settle(spelled["value"], spelled["known"])
    assert r.json()["id"] == by_host(patrol)["rapidcash-loans.example"]["id"]
    assert by_host(patrol)["rapidcash-loans.example"]["complaints"] == count + 1
    assert settle(spelled["value"], spelled["known"]).status_code == 404
    assert settle(tamil["value"], None).json() == {"id": None}
    assert get(patrol, "/unclear") == []
    wait(patrol)
    assert db.one("SELECT COUNT(*) n FROM audit WHERE action='site_name_settled'")["n"] == 2


def test_everything_is_logged_and_intact(patrol):
    assert get(patrol, "/audit/verify")["ok"]
    actions = {r["action"] for r in db.rows("SELECT action FROM audit")}
    assert {"complaints_imported", "site_captured", "site_reviewed", "operator_confirmed", "notice_drafted", "notice_approved", "notice_issued", "rules_changed", "login_failed"} <= actions
    assert "job_failed" not in actions
    assert not [s for s in db.rows("SELECT state FROM sites") if s["state"] == "failed"]
    assert json.loads(db.one("SELECT detail FROM audit ORDER BY id LIMIT 1")["detail"]) == {}
