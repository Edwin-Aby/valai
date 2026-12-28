"""The officer's whole journey, clicked through in a real browser against a real server.

Set VALAI_SHOTS=docs to refresh the README screenshots.
"""

import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest
from playwright.sync_api import expect, sync_playwright

from tests.conftest import PASSWORD

SHOTS = os.environ.get("VALAI_SHOTS")
PAGES = ("overview", "complaints", "sites", "operators", "accounts", "notices", "newsites", "alerts", "evidence", "settings")


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    data = tmp_path_factory.mktemp("ui")
    with open(data / "server.log", "w+") as log:
        process = subprocess.Popen([sys.executable, "-m", "valai", "--demo", "--no-browser", "--port", str(port), "--data", str(data / "store")],
                                   cwd=Path(__file__).parent.parent, stdout=log, stderr=log)
        try:
            for _ in range(150):
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/api/me", timeout=1)
                    break
                except OSError:
                    time.sleep(0.2)
            else:
                raise AssertionError((data / "server.log").read_text())
            yield f"http://127.0.0.1:{port}"
        finally:
            process.terminate()
            process.wait(10)


def test_officer_journey(server):
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1366, "height": 850})
        page.set_default_timeout(15000)
        problems = []
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.on("console", lambda m: problems.append(m.text) if m.type in ("error", "warning") else None)
        page.on("response", lambda r: problems.append(f"{r.status} {r.url}") if r.status >= 400 else None)

        def shot(name):
            if SHOTS:
                page.wait_for_timeout(300)
                page.screenshot(path=f"{SHOTS}/{name}.png")

        def go(name):
            page.goto(f"{server}/#/{name}")
            expect(page.locator("main h1")).to_be_visible()

        def click(name, **kw):
            page.get_by_role("button", name=name, **kw).first.click()

        def toast(text):
            expect(page.locator("#toast.on")).to_contain_text(text)

        def until(script, seconds=30):
            """Poll from here: the page's own security policy blocks Playwright's in-page wait."""
            for _ in range(seconds * 4):
                if page.evaluate(script):
                    return
                page.wait_for_timeout(250)
            raise AssertionError(f"Still false: {script}")

        page.goto(server)
        page.get_by_label("Username").fill("chief")
        page.get_by_label("Password").fill(PASSWORD)
        click("Create account")

        # Results must not depend on a local model that happens to be running on this computer
        expect(page.locator("main h1")).to_be_visible()
        page.evaluate("""async () => { const r = await (await fetch('/api/rules')).json(); r.llm.enabled = false;
            await fetch('/api/rules', {method: 'PUT', headers: {'X-VALAI': '1', 'Content-Type': 'application/json'}, body: JSON.stringify(r)}) }""")

        # A sheet becomes operators
        click("Load 50 demo complaints")
        toast("50 complaints added")
        expect(page.locator(".answer")).to_contain_text("notices needed instead of 23", timeout=120000)
        assert re.findall(r"\d+", page.locator(".answer").inner_text()) == ["50", "23", "3", "6", "23"]
        shot("overview")

        # The accuracy check shows its cases
        click("Measure linking accuracy")
        expect(page.locator("#accuracy tbody tr")).to_have_count(14)
        for width in (375, 1366):
            page.set_viewport_size({"width": width, "height": 850})
            assert page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth") <= 0

        # Typed remarks survive; the evidence is visible
        go("sites")
        page.get_by_label("Search sites").fill("easy-emi")
        expect(page.locator("tbody tr")).to_have_count(1)
        page.get_by_role("link", name="easy-emi-loan.example").click()
        expect(page.locator(".shot").first).to_be_visible()
        until("() => { const i = document.querySelector('.shot'); return i.complete && i.naturalWidth > 100 }")
        shot("site")
        page.locator("[data-d=rejected]").first.click()
        toast("Score updated")
        page.get_by_role("button", name="Undo").click()
        expect(page.get_by_role("button", name="Undo")).to_have_count(0)

        # Verify, confirm, draft, approve
        go("operators")
        expect(page.get_by_role("button", name="Draft notice").first).to_be_disabled()
        shot("operator")
        page.get_by_label("First site").select_option(label="kaasu-now.example")
        page.get_by_label("Second site").select_option(label="securepay-desk.example")
        expect(page.locator("#why")).to_contain_text("They are linked through")
        expect(page.locator("#why li")).to_have_count(2)
        expect(page.locator("#graph .used")).to_have_count(4)
        page.reload()
        expect(page.locator("#why li")).to_have_count(2)  # the choice is kept in the address
        if SHOTS:
            page.locator("#why").scroll_into_view_if_needed()
        shot("why")
        click("Confirm operator")
        page.locator("dialog").get_by_role("button", name="Cancel").click()
        expect(page.locator("dialog")).to_be_hidden()
        click("Confirm operator")
        page.locator("dialog textarea").fill("Same merchant key and chat account")
        page.locator("dialog").get_by_role("button", name="Confirm operator").click()
        toast("Operator confirmed")
        click("Tick all pending")
        click("Accept 11 suggestions")
        toast("Decisions saved")
        expect(page.get_by_role("button", name="Draft notice").first).to_be_enabled()
        if SHOTS:
            page.locator(".plan").last.scroll_into_view_if_needed()
        shot("plan")
        for n in range(2):
            go("operators")
            page.get_by_role("button", name="Draft notice").nth(n).click()
            expect(page).to_have_url(re.compile("#/notices"))
        expect(page.locator("main section.card")).to_have_count(2)
        for label, ending in (("Word file", ".docx"), ("PDF", ".pdf")):
            with page.expect_download() as d:
                click(label)
            assert d.value.suggested_filename.endswith(ending)
        click("Approve")
        page.locator("dialog").get_by_role("button", name="Approve").click()
        toast("Notice updated")
        shot("notices")

        # Predictive patrol
        go("overview")
        click("Put a new Operator A site online")
        toast("is online")
        expect(page.locator("#alert-count")).to_have_text("1", timeout=60000)
        go("overview")
        click("Change a payment ID on an Operator B site")
        expect(page.locator("#alert-count")).to_have_text("2", timeout=60000)
        go("alerts")
        expect(page.locator("main")).to_contain_text("a confirmed operator")
        go("newsites")
        page.get_by_text("See the names and why they were chosen").click()
        expect(page.locator("#round tbody tr").first).to_contain_text("Operator A")
        shot("newsites")
        expect(page.get_by_role("button", name="Read real names")).to_be_visible()  # not pressed: tests stay offline
        page.get_by_label("Invented names").fill("sbi-kyc-update\nlakshmi-sweets")
        click("Check these names")
        expect(page.locator("#tried tbody tr").first).to_contain_text("Strong")
        expect(page.locator("#tried tbody tr").last).to_contain_text("No clue")
        go("alerts")
        shot("alerts")

        # An unclear website name is settled by the officer
        go("overview")
        click("Add 4 messy complaints")
        toast("4 complaints added")
        page.get_by_role("link", name="2 website names in the complaints need an officer").click()
        expect(page.locator("[data-unclear]")).to_have_count(2)
        expect(page.get_by_label("Website address").first).to_have_value("rapidcash-loans.example")
        shot("unclear")
        page.set_viewport_size({"width": 375, "height": 800})
        assert page.get_by_label("Website address").first.bounding_box()["width"] > 200, "squeezed on a phone"
        page.set_viewport_size({"width": 1366, "height": 850})
        click("Use this address")
        toast("Website recorded")
        expect(page.locator("[data-unclear]")).to_have_count(1)

        # Enter submits a dialog, and a refused address explains itself
        go("sites")
        click("Add a website")
        page.locator("dialog input").fill("http://127.0.0.1/")
        page.locator("dialog input").press("Enter")
        expect(page.locator("#toast.bad")).to_be_visible()
        assert [x for x in problems if "400" in x], "the refused address should have reached the server"
        problems[:] = [x for x in problems if "400" not in x]
        with page.expect_download() as d:
            click("Export XLSX")
        assert d.value.suggested_filename.endswith(".xlsx")

        # A refresh in the background keeps half-typed text
        go("sites/1")
        click("Visit again")
        page.get_by_label("Remarks").fill("half typed")
        until("async () => { const s = await (await fetch('/api/status?after=0')).json(); return !s.job && !s.waiting.length }")
        page.wait_for_timeout(2500)
        assert page.get_by_label("Remarks").input_value() == "half typed"

        go("evidence")
        click("Check integrity")
        expect(page.locator("#result")).to_contain_text("Nothing has been altered")

        go("settings")
        page.locator("#weights button").click()
        toast("Weights saved")

        # Every page fits a phone, and nothing overflows sideways
        for width in (375, 768, 1366):
            page.set_viewport_size({"width": width, "height": 800})
            for name in (*PAGES, "sites/4"):
                go(name)
                page.wait_for_timeout(150)
                over = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                assert over <= 0, f"{name} is {over}px too wide at {width}px"
        page.set_viewport_size({"width": 375, "height": 800})
        go("sites")
        assert page.locator("tbody td").first.bounding_box()["width"] >= 130, "site names squeezed on a phone"
        assert page.locator(".side").bounding_box()["height"] < 130, "the menu takes up too much of a phone"
        go("settings")
        expect(page.get_by_role("link", name="Settings")).to_be_in_viewport()  # the sliding menu shows where you are
        go("overview")
        shot("phone")

        unlabelled = page.evaluate("[...document.querySelectorAll('button,a')].filter(x => !x.textContent.trim() && !x.ariaLabel && !x.querySelector('img[alt]')).length")
        assert not unlabelled
        page.set_viewport_size({"width": 1366, "height": 850})
        click("Sign out")
        expect(page.get_by_role("button", name="Sign in")).to_be_visible()
        browser.close()
    assert not problems
