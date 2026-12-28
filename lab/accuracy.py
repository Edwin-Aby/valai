"""Measures how well VALAI links sites, on invented cases where the right answer is known.

Run: python -m lab.accuracy

Each case is a small group of web pages. The real fingerprint and linking code reads them without seeing who
runs each site; the answers are compared afterwards. Several cases are meant to be hard, and VALAI gets some of
them wrong. The totals compare one version of VALAI with the next. They do not estimate accuracy on real complaints.
"""

from itertools import combinations

from lab import HEX, fake
from valai import config, fingerprint, graph

HONEST = "honest"  # owner prefix: each honest site has its own owner


def key(name: str) -> str:
    return "rzp_live_" + fake(name, 14)


def chat(name: str) -> str:
    return f"https://embed.tawk.to/{fake(name, 24, HEX)}/default"


def page(owner: str, *, text: str = "", code: str = "", src: str = "", layout: str = "", ip: str = "", outcome: str = "ok") -> dict:
    """One invented site: who really runs it, and what a visitor's browser would see."""
    return {"owner": owner, "text": text, "code": code, "src": src, "layout": layout, "ip": ip, "outcome": outcome}


def pay(k: str) -> str:
    return f"new Razorpay({{key:'{k}',amount:199900}})"


def firebase(project: str) -> str:
    return f"const firebaseConfig={{projectId:'{project}'}}"


# (what happens, why it is included, sites)
CASES = [
    ("One payment account on three differently named sites", "The basic case",
     [page("op1", code=pay(key("a"))) for _ in range(3)]),
    ("A chain: two share a payment account, two share a UPI ID", "No single identifier is on all three",
     [page("op1", code=pay(key("b"))), page("op1", code=pay(key("b")), text="Pay to chain.desk@okdemo"),
      page("op1", text="Pay to chain.desk@okdemo")]),
    ("Honest shops on the same server and payment company", "Neighbours are not partners",
     [page(f"{HONEST}{i}", code=pay(key(f"shop{i}")), ip="203.0.113.10") for i in range(3)]),
    ("Unrelated sites using a payment company's test key", "Test keys are copied from instructions",
     [page(f"{HONEST}{i}", code=pay("rzp_test_" + fake("docs", 14))) for i in range(2)]),
    ("UPI ID typed with spaces to avoid detection", "A simple way to hide",
     [page("op1", text="Pay to hidden.desk@okdemo"), page("op1", text="Pay to hidden.desk @ okdemo")]),
    ("New UPI ID on every site, same phone and page design", "Weaker clues only",
     [page("op1", text=f"Pay to fresh{i}@okdemo. Call 6500000071", layout="same") for i in range(3)]),
    ("Every identifier changed", "No clue is left to find",
     [page("op1", text=f"Pay to careful{i}@okdemo") for i in range(2)]),
    ("One of three sites blocks the visit with a CAPTCHA", "Nothing can be read from it",
     [page("op1", code=pay(key("c"))), page("op1", code=pay(key("c"))), page("op1", outcome="captcha")]),
    ("Two operators hired the same web designer", "Both use the designer's chat account",
     [page("op1", code=pay(key("d")), src=chat("designer")), page("op1", code=pay(key("d"))),
      page("op2", code=pay(key("e")), src=chat("designer")), page("op2", code=pay(key("e")))]),
    ("Two operators rent the same person's bank account", "Paid account holders serve several gangs",
     [page(op, text="Account number 650012345678 IFSC DEMO0000650", code=pay(key(op + "rent"))) for op in ("op1", "op2")]),
    ("A scammer copied an honest shop's page", "The shop's chat code came with it",
     [page(HONEST, code=pay(key("weaver")), src=chat("weaver")), page("op1", code=pay(key("f")), src=chat("weaver"))]),
    ("Unrelated sites left a sample setting unchanged", "Example text looks like a real identifier",
     [page(f"{HONEST}{i}", code=firebase("your-project-id")) for i in range(2)]),
    ("One operator with two payment accounts and one chat account", "Looks the same as a shared web designer",
     [page("op1", code=pay(key("g")), src=chat("busy")), page("op1", code=pay(key("h")), src=chat("busy"))]),
    ("Two operators using UPI IDs hired the same web designer", "No merchant accounts to tell them apart",
     [page(f"op{i}", text=f"Pay to gang{i}@okdemo", src=chat("designer2")) for i in range(2)]),
]


def prints_of(site_id: int, site: dict) -> list[dict]:
    """Read one invented site with the code that reads real captures."""
    facts = {"favicon": None, "pages": [{
        "outcome": site["outcome"], "final_url": f"http://site{site_id}.example/", "text": site["text"], "links": [],
        "requests": [], "scripts": [{"src": site["src"], "code": site["code"]}],
        "tags": " ".join([f"DIV.{site['layout']}"] * 20) if site["layout"] else ""}]}
    found = fingerprint.read(facts, config.DEFAULTS["gateways"])[0]
    if site["ip"]:
        found.append({"type": "ip", "value": site["ip"]})
    return [{**p, "site_id": site_id} for p in found]


def count(owners: dict[int, str], clusters: list[list[int]], possible: list[dict]) -> dict[str, int]:
    """Compare the groups VALAI made with the true owners, one pair of sites at a time."""
    linked = {pair for c in clusters for pair in combinations(sorted(c), 2)}
    group = {s: i for i, c in enumerate(clusters) for s in c}
    # A suggestion stands for the two whole groups it would join, and appears once for them.
    suggested = {frozenset((group.get(p["a"], f"s{p['a']}"), group.get(p["b"], f"s{p['b']}"))) for p in possible}
    out = {"right": 0, "wrong": 0, "missed": 0, "suggested": 0}
    for a, b in combinations(sorted(owners), 2):
        same = owners[a] == owners[b]
        if (a, b) in linked:
            out["right" if same else "wrong"] += 1
        elif same:
            out["missed"] += 1
            out["suggested"] += frozenset((group.get(a, f"s{a}"), group.get(b, f"s{b}"))) in suggested
    return out


def percent(part: int, whole: int) -> int | None:
    return round(100 * part / whole) if whole else None


def measure() -> dict:
    """Run every case with the default rules."""
    cases = []
    for title, why, sites in CASES:
        prints = [p for i, s in enumerate(sites, 1) for p in prints_of(i, s)]
        clusters, possible = graph.link(list(range(1, len(sites) + 1)), prints, config.DEFAULTS["link_strength"])
        cases.append({"title": title, "why": why, "sites": len(sites),
                      **count({i: s["owner"] for i, s in enumerate(sites, 1)}, clusters, possible)})
    total = {k: sum(c[k] for c in cases) for k in ("right", "wrong", "missed", "suggested")}
    return {"cases": cases, "total": total,
            "correct_percent": percent(total["right"], total["right"] + total["wrong"]),
            "found_percent": percent(total["right"], total["right"] + total["missed"])}


if __name__ == "__main__":
    result = measure()
    print(f"{'Right':>5} {'Wrong':>5} {'Missed':>6}  Case")
    for c in [*result["cases"], {"title": "TOTAL", **result["total"]}]:
        note = f" ({c['suggested']} missed shown as possible links)" if c["suggested"] else ""
        print(f"{c['right']:>5} {c['wrong']:>5} {c['missed']:>6}  {c['title']}{note}")
    print(f"\nOf the links VALAI made, {result['correct_percent']}% were correct.")
    print(f"Of the links it should have made, it found {result['found_percent']}%.")
