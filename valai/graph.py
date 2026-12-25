"""Graph analyst: groups sites into operators and finds the fewest notices that stop each operator."""

from collections import defaultdict
from itertools import combinations

from . import db

EXACT_LIMIT = 24  # try every combination up to this many candidates, otherwise go greedy
EXACT_SIZE = 4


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


def link(site_ids, prints, strength, decisions=(), excluded=()):
    """Group sites. Strong shared identifiers join sites; weaker ones only suggest a possible link.

    prints: rows with site_id, type, value. excluded: sites cleared as benign, whose identifiers are not
    evidence of a scam operator (a phishing page often copies the real site's analytics ID).
    """
    excluded = set(excluded)
    items = [s for s in site_ids if s not in excluded]
    groups, by_print, honest = Groups(items), defaultdict(set), set()
    rejected = {(d["a"], d["b"]) for d in decisions if d["kind"] == "fingerprint" and d["decision"] == "reject"}
    pairs = {(int(d["a"]), int(d["b"])): d["decision"] for d in decisions if d["kind"] == "sites"}
    for p in prints:
        key = (p["type"], p["value"])
        if p["site_id"] in excluded:
            honest.add(key)
        elif p["site_id"] in groups.parent:
            by_print[key].add(p["site_id"])
    usable = {k: v for k, v in by_print.items() if len(v) > 1 and k not in honest and k not in rejected
              and "_test_" not in k[1]}
    for (kind, _), members in usable.items():
        if strength.get(kind) == "strong":
            first, *rest = sorted(members)
            for other in rest:
                groups.join(first, other)
    for (a, b), decision in pairs.items():
        if decision == "approve" and a in groups.parent and b in groups.parent:
            groups.join(a, b)

    shared = defaultdict(set)
    for key, members in usable.items():
        if strength.get(key[0]) in ("medium", "weak"):
            for a, b in combinations(sorted(members), 2):
                shared[a, b].add(key)
    possible, seen = [], set()
    for (a, b), keys in sorted(shared.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        roots = tuple(sorted((groups.find(a), groups.find(b))))
        enough = len({k for k, _ in keys}) >= 2 and any(strength.get(k) == "medium" for k, _ in keys)
        if roots[0] == roots[1] or roots in seen or not enough:
            continue
        seen.add(roots)
        if pairs.get((a, b)) != "reject":
            possible.append({"a": a, "b": b, "shared": [{"type": t, "value": v} for t, v in sorted(keys)]})
    return sorted((sorted(s) for s in groups.sets() if len(s) > 1), key=lambda s: (-len(s), s)), possible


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


