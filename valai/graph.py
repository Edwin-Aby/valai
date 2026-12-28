"""Graph analyst: groups sites into operators and finds the fewest notices that stop each operator."""

import heapq
import re
from collections import defaultdict
from itertools import combinations, pairwise

from . import db

EXACT_LIMIT = 24  # try every combination up to this many candidates, otherwise go greedy
EXACT_SIZE = 4
# Strong identifiers are used in this order: accounts that receive money first, services a supplier could provide last.
LINK_ORDER = ("merchant_key", "upi", "crypto", "bot_token", "backend", "bank_account", "chat_widget")
# Settings copied from instructions and never filled in. They say nothing about who runs a site.
SAMPLE = re.compile(r"_test_|placeholder|x{8,}|^(your|my|example|sample)-(firebase-)?(project|app)(-(id|name))?$", re.IGNORECASE)
CODE_SETTINGS = ("merchant_key", "backend", "chat_widget", "analytics", "ad_pixel")
# What sharing each strong identifier means, and the innocent explanation an officer should rule out.
MEANING = {
    "merchant_key": ("take card and online payments into the same merchant account", "The payment company knows who owns it."),
    "upi": ("ask for money to the same UPI ID", "The person behind it could be collecting for more than one group."),
    "crypto": ("ask for money to the same crypto wallet", "The wallet could belong to a service that several people use."),
    "bot_token": ("contain the access code of the same Telegram bot", "A scam kit sold to several people could contain the same bot."),
    "backend": ("are connected to the same online data project", "One developer could have built both sites for different clients."),
    "bank_account": ("ask for money to the same bank account", "The account could be rented out to more than one group."),
    "chat_widget": ("use the same customer chat account", "One web designer could have set it up for different clients, or a page could have been copied."),
}


class Groups:
    def __init__(self, items):
        self.parent = {i: i for i in items}

    def find(self, x):
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def join(self, a, b):
        a, b = self.find(a), self.find(b)
        if a != b:
            self.parent[max(a, b)] = min(a, b)

    def sets(self):
        out = defaultdict(list)
        for x in self.parent:
            out[self.find(x)].append(x)
        return list(out.values())


def _evidence(items, prints, decisions, excluded):
    """Identifiers that may link sites, as {(type, value): sites}, and the merchant keys each site uses or used."""
    by_print, accounts, honest = defaultdict(set), defaultdict(set), set()
    rejected = {(d["a"], d["b"]) for d in decisions if d["kind"] == "fingerprint" and d["decision"] == "reject"}
    for p in prints:
        key = (p["type"], p["value"])
        if p["site_id"] in excluded:
            if p.get("current", 1):
                honest.add(key)
        elif p["site_id"] in items:
            if p.get("current", 1):
                by_print[key].add(p["site_id"])
            if p["type"] == "merchant_key":
                accounts[p["site_id"]].add(key)

    def usable(key):
        return key not in honest and key not in rejected and not (key[0] in CODE_SETTINGS and SAMPLE.search(key[1]))

    return ({k: v for k, v in by_print.items() if len(v) > 1 and usable(k)},
            defaultdict(set, {s: {k for k in keys if usable(k)} for s, keys in accounts.items()}))


def link(site_ids, prints, strength, decisions=(), excluded=()):
    """Group sites. Strong shared identifiers join sites; weaker ones only suggest a possible link.

    Two groups that take money through different merchant accounts are never joined by another identifier alone,
    because a hired designer, a rented bank account or a copied page can put that identifier on both. They are
    suggested to an officer instead, with conflict=True.

    prints: rows with site_id, type, value, and current=0 for identifiers no longer on the site. Those never join
    sites, but an earlier merchant key still counts as the site's own. excluded: sites cleared as benign, whose identifiers are not
    evidence of a scam operator (a phishing page often copies the real site's analytics ID).
    """
    items = set(site_ids) - set(excluded)
    groups = Groups(sorted(items))
    pairs = {(int(d["a"]), int(d["b"])): d["decision"] for d in decisions if d["kind"] == "sites"}
    usable, accounts = _evidence(items, prints, decisions, set(excluded))

    def join(a, b):
        both = accounts[groups.find(a)] | accounts[groups.find(b)]
        groups.join(a, b)
        accounts[groups.find(a)] = both

    for (a, b), decision in pairs.items():
        if decision == "approve" and a in groups.parent and b in groups.parent:
            join(a, b)
    shared, conflicts = defaultdict(set), set()
    order = {kind: i for i, kind in enumerate(LINK_ORDER)}
    for key in sorted((k for k in usable if strength.get(k[0]) == "strong"), key=lambda k: (order.get(k[0], len(order)), k)):
        parts = defaultdict(list)
        for s in sorted(usable[key]):
            parts[groups.find(s)].append(s)
        # The group with the most sites on this identifier keeps it, so one newcomer cannot break up an operator.
        first, *rest = sorted(parts.values(), key=lambda p: (not accounts[groups.find(p[0])], -len(p), p))
        for other in rest:
            mine, theirs = accounts[groups.find(first[0])], accounts[groups.find(other[0])]
            if key[0] != "merchant_key" and mine and theirs and not mine & theirs:
                pair = tuple(sorted((first[0], other[0])))
                shared[pair].add(key)
                conflicts.add(pair)
            else:
                join(first[0], other[0])

    for key, members in usable.items():
        if strength.get(key[0]) in ("medium", "weak"):
            for a, b in combinations(sorted(members), 2):
                shared[a, b].add(key)
    possible, seen = [], set()
    for (a, b), keys in sorted(shared.items(), key=lambda kv: (kv[0] not in conflicts, -len(kv[1]), kv[0])):
        roots = tuple(sorted((groups.find(a), groups.find(b))))
        enough = len({k for k, _ in keys}) >= 2 and any(strength.get(k) == "medium" for k, _ in keys)
        if roots[0] == roots[1] or roots in seen or not (enough or (a, b) in conflicts):
            continue
        seen.add(roots)
        if pairs.get((a, b)) != "reject":
            possible.append({"a": a, "b": b, "conflict": (a, b) in conflicts, "shared": [{"type": t, "value": v} for t, v in sorted(keys)]})
    return sorted((sorted(s) for s in groups.sets() if len(s) > 1), key=lambda s: (-len(s), s)), possible


def explain(a: int, b: int, site_ids, prints, strength, decisions=(), excluded=()) -> dict | None:
    """Why link() put sites a and b in one group, or None when it did not. Takes the same facts as link().

    steps: the shortest chain from a to b, preferring stronger identifiers. Each step names two sites and what they
    share, or the officer who joined them. relies_on: steps the link cannot do without. Each is found by linking
    again without that one piece of evidence.
    """
    def group_of(decided):
        return next((set(c) for c in link(site_ids, prints, strength, decided, excluded)[0] if a in c and b in c), None)

    group = group_of(decisions)
    if a == b or not group:
        return None
    rank = {kind: i for i, kind in enumerate(LINK_ORDER)}
    shared = {k: v & group for k, v in _evidence(group, prints, decisions, set(excluded))[0].items() if strength.get(k[0]) == "strong"}
    joined = {(int(d["a"]), int(d["b"])): d for d in decisions if d["kind"] == "sites" and d["decision"] == "approve"}

    def neighbours(site):
        for key, members in shared.items():
            if site in members:
                yield from ((other, rank.get(key[0], len(rank))) for other in members - {site})
        for pair in joined:
            if site in pair and set(pair) <= group:
                yield pair[pair[0] == site], len(rank) + 1

    queue, seen = [(0, 0, (a,))], set()
    while queue:
        length, doubt, path = heapq.heappop(queue)
        here = path[-1]
        if here == b:
            break
        if here in seen:
            continue
        seen.add(here)
        for other, cost in neighbours(here):
            if other not in seen:
                heapq.heappush(queue, (length + 1, doubt + cost, (*path, other)))
    steps, relies_on = [], []
    for x, y in pairwise(path):
        keys = sorted((k for k, v in shared.items() if x in v and y in v), key=lambda k: (rank.get(k[0], len(rank)), k))
        officer = joined.get((min(x, y), max(x, y)))
        steps.append({"a": x, "b": y, "shared": [{"type": t, "value": v, "meaning": MEANING.get(t, ("share the same identifier", ""))[0],
                                                "doubt": MEANING.get(t, ("", "It has not been studied how often honest sites share this."))[1]} for t, v in keys],
                      "officer": {"by": officer["by"], "at": officer["at"]} if officer else None})
        without = [d for d in decisions if d is not officer]
        if officer and not group_of(without):
            relies_on.append({"officer": officer["by"]})
        for t, v in keys:
            if not group_of([*decisions, {"kind": "fingerprint", "a": t, "b": v, "decision": "reject"}]) and {"type": t, "value": v} not in relies_on:
                relies_on.append({"type": t, "value": v})
    return {"steps": steps, "relies_on": relies_on}


def assign_operators(clusters):
    """Keep operator numbers stable: a cluster inherits the number most of its sites already had."""
    with db.tx() as c:
        old = {r["id"]: r["operator_id"] for r in c.execute("SELECT id, operator_id FROM sites")}
        claims = []
        for i, members in enumerate(clusters):
            votes = defaultdict(int)
            for s in members:
                if old.get(s):
                    votes[old[s]] += 1
            claims += [(n, op, i) for op, n in votes.items()]
        taken, result = set(), {}
        for _, op, i in sorted(claims, key=lambda x: (-x[0], x[1], x[2])):
            if i not in result and op not in taken:
                result[i] = op
                taken.add(op)
        new = {}
        for i, members in enumerate(clusters):
            if i not in result:
                result[i] = c.execute("INSERT INTO operators(created_at) VALUES(?)", (db.now(),)).lastrowid
            new.update(dict.fromkeys(members, result[i]))
        for s, op in old.items():
            if op != new.get(s):
                c.execute("UPDATE sites SET operator_id=? WHERE id=?", (new.get(s), s))


def label(operator_id):
    """1 -> A, 26 -> Z, 27 -> AA."""
    out = ""
    while operator_id:
        operator_id, r = divmod(operator_id - 1, 26)
        out = chr(65 + r) + out
    return out


def plan(sites):
    """Choose the fewest notices that stop every site.

    sites: dicts with id, host, registrar, hosting, routes (payment routes) and credentials (bool).
    A site is stopped when it goes offline, or when every payment route on it is blocked. Sites that steal
    credentials or take crypto or gift cards have no payment route a provider can block, so they must go offline.
    """
    targets = {}

    def target(kind, name, contact=None):
        return targets.setdefault((kind, name), {"kind": kind, "target": name, "contact": contact,
                                                 "routes": set(), "offline": set(), "identifiers": set()})

    need = {}
    for s in sites:
        blockable = all(r["kind"] in ("gateway", "upi", "bank") for r in s["routes"])
        need[s["id"]] = {(r["kind"], r["value"]) for r in s["routes"]} if s["routes"] and blockable and not s["credentials"] else None
        t = target("registrar", s["registrar"] or f"Registrar of {s['host']} (not identified)", s.get("registrar_contact"))
        t["offline"].add(s["id"])
        t["identifiers"].add(s["host"])
        if s["hosting"]:
            t = target("hosting", s["hosting"], s.get("hosting_contact"))
            t["offline"].add(s["id"])
            t["identifiers"].add(s["host"])
        for r in s["routes"]:
            if r["kind"] in ("gateway", "upi", "bank"):
                t = target(r["kind"], r["provider"])
                t["routes"].add((r["kind"], r["value"]))
                t["identifiers"].add(r["value"])
    options = [targets[k] for k in sorted(targets)]

    def stopped(chosen):
        blocked = set().union(*(o["routes"] for o in chosen)) if chosen else set()
        offline = set().union(*(o["offline"] for o in chosen)) if chosen else set()
        return {s for s, routes in need.items() if s in offline or (routes is not None and routes <= blocked)}

    # Payment providers hold KYC for the account behind the money, and replacing an account is slow.
    value = {"gateway": 3, "bank": 3, "upi": 2, "hosting": 1, "registrar": 1}
    best, method = None, "exact"
    if len(options) <= EXACT_LIMIT:
        for size in range(1, EXACT_SIZE + 1):
            full = [c for c in combinations(options, size) if len(stopped(c)) == len(need)]
            if full:
                best = max(full, key=lambda c: (sum(value[o["kind"]] for o in c), sum(len(stopped([o])) for o in c)))
                break
    if best is None:
        method, best, done = "greedy", [], set()
        while len(done) < len(need):
            def gain(o, chosen=tuple(best), done=frozenset(done)):
                return len(stopped([*chosen, o]) - done), value[o["kind"]]
            best.append(max((o for o in options if o not in best), key=gain))
            done = stopped(best)
    steps, chosen, done = [], [], set()
    for o in sorted(best, key=lambda o: (-len(stopped([o])), -value[o["kind"]], o["target"])):
        chosen.append(o)
        after = stopped(chosen)
        relevant = o["offline"] | {s for s, routes in need.items() if routes and routes & o["routes"]}
        steps.append({"kind": o["kind"], "target": o["target"], "contact": o["contact"], "identifiers": sorted(o["identifiers"]),
                      "sites": sorted(relevant), "newly_stopped": sorted(after - done), "total_stopped": len(after)})
        done = after
    return {"steps": steps, "sites": len(need), "baseline": len(need), "method": method,
            "saved_percent": round(100 * (1 - len(steps) / len(need))) if need else 0}


