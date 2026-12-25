"""Rules engine: explains every red flag, scores the site and recommends a category for the officer."""

import re
from collections import defaultdict
from urllib.parse import urlsplit

from .extract import lookalike, skeleton, split_host
from .intel import age_days

PAYMENT_PRINTS = ("merchant_key", "upi", "bank_account", "crypto")
NEGATED = re.compile(r"\b(never|do not|don't|does not|beware|avoid|will not ask)\b", re.IGNORECASE)
SECRET_FIELD = re.compile(r"\b(password|passwd|otp|cvv|pin|mpin|atm|card ?number)\b", re.IGNORECASE)
GIFT = re.compile(r"(buy|purchase|send|enter|redeem)[^.\n]{0,40}(gift ?card|voucher)|gift ?card code", re.IGNORECASE)
GENERIC = {"the", "a", "and", "of", "for", "in", "on", "to", "my", "your", "pvt", "ltd", "private", "limited", "llp", "india", "online", "official", "site", "website", "home", "welcome", "loan", "loans", "finance", "services", "service", "enterprises", "enterprise", "ventures", "traders", "solutions", "bank", "pay", "payment", "desk"}
BUSINESS = re.compile(r"\b(pvt|ltd|limited|llp|enterprises?|ventures?|traders?|stores?|solutions?|services?|industries|bank|company|co|corp|"
                      r"foundation|trust|agency|technologies|handlooms?|shop|mart|finance)\b", re.IGNORECASE)
LEVELS = ("critical", "high", "medium")


def words(name):
    return {w for w in re.findall(r"[a-z0-9]+", name.lower()) if len(w) > 2 and w not in GENERIC}


def related(a, b):
    """Whether two names plausibly belong to the same business."""
    a_words, b_words = words(a), words(b)
    if a_words & b_words:
        return True
    a_flat, b_flat = skeleton(re.sub(r"[^a-z0-9]", "", a.lower())), skeleton(re.sub(r"[^a-z0-9]", "", b.lower()))
    return any(len(w) > 3 and skeleton(w) in b_flat for w in a_words) or any(len(w) > 3 and skeleton(w) in a_flat for w in b_words)


def is_person(name):
    return bool(re.fullmatch(r"[A-Za-z]+(?:[ .]+[A-Za-z]+){0,3}\.?", name.strip())) and not BUSINESS.search(name)


def combine(weights):
    """Each flag closes its weight's share of the remaining gap to 100, so the score can never pass 100."""
    left = 1.0
    for w in weights:
        left *= 1 - w / 100
    return round(100 * (1 - left))


def level(score, levels):
    return next((name.title() for name in LEVELS if score >= levels[name]), "Low")


def shingles(text):
    w = re.findall(r"\w+", text.lower())
    return {" ".join(w[i:i + 4]) for i in range(len(w) - 3)}


def site_text(facts):
    return "\n".join(p.get("text", "") for p in facts["pages"] if p.get("outcome") == "ok") if facts else ""


def claimed_name(facts):
    first = facts["pages"][0]
    return (first.get("site_name") or re.split(r"\s[|–-]\s", first.get("title", ""))[0] or first.get("heading", "")).strip()


class Assessor:
    """Holds the cross-site indexes so each site is assessed against everything already known."""

    def __init__(self, cfg, records, intel_entries, confirmed_operators):
        self.cfg, self.records, self.confirmed = cfg, records, confirmed_operators
        self.brands = {d: b["name"] for b in cfg["protected_brands"] for d in b["domains"]}
        self.entries = defaultdict(list)
        for e in intel_entries:
            self.entries[e["type"], e["value"]].append(e)
        self.has_blacklist = any(e["status"] == "blacklisted" for e in intel_entries)
        # Large public feeds are matched exactly; look-alike checks use the smaller internal list.
        feeds = {s["name"] for s in cfg["blacklist_sources"]}
        self.bad_domains = [e["value"] for e in intel_entries if e["type"] == "domain" and e["source"] not in feeds
                            and e["status"] in ("blacklisted", "reported", "actioned")]
        self.by_print, self.by_ip = defaultdict(set), defaultdict(set)
        self.fraud = {r["id"] for r in records.values() if r["verdict"] == "fraud"}
        self.benign = {r["id"] for r in records.values() if r["verdict"] == "benign"}
        self.blacklisted = {r["id"] for r in records.values() if any(e["status"] == "blacklisted" for e in self._entries(r))}
        for r in records.values():
            if r["id"] in self.benign:
                continue
            for p in r["prints"]:
                if p["current"]:
                    self.by_print[p["type"], p["value"]].add(r["id"])
            if r["intel"].get("ip"):
                self.by_ip[r["intel"]["ip"]].add(r["id"])
        self.known_text = {i: shingles(site_text(records[i]["facts"])) for i in sorted(self.fraud | self.blacklisted)[:300]}
        self.base = {}

    def _entries(self, r):
        found = self.entries["domain", r["domain"]] + (self.entries["domain", r["host"]] if r["host"] != r["domain"] else [])
        return found

    def run(self):
        self.base = {i: self._one(r)["risk"] for i, r in self.records.items()}
        return {i: self._one(r) for i, r in self.records.items()}

    def _one(self, r):
        cfg, facts, intel, pay = self.cfg, r["facts"], r["intel"], r["payment"]
        captured = bool(facts) and facts["outcome"] == "ok"
        text = site_text(facts)
        name = claimed_name(facts) if captured else ""
        state = {}

        def flag(key, hit, reason=""):
            state[key] = (None if hit is None else bool(hit), reason)

        others = lambda key: self.by_print[key] - {r["id"]}
        host_of = lambda ids: ", ".join(self.records[i]["host"] for i in sorted(ids)[:4]) + (f" and {len(ids) - 4} more" if len(ids) > 4 else "")
        prints = [p for p in r["prints"] if p["current"]]
        entries = self._entries(r)

        # Domain and infrastructure
        age = age_days(intel)
        flag("d_new", None if age is None else age < cfg["new_domain_days"], f"Registered {age} days ago" if age is not None else "")
        flag("d_private", intel.get("private"), "The registration record does not name the holder")
        history = [h for h in r["history"] if h["intel"].get("ip")]
        ips, ns = {h["intel"]["ip"] for h in history}, {tuple(h["intel"].get("nameservers", [])) for h in history}
        flag("d_changing", len(ips) > 1 or len(ns) > 1 if len(history) > 1 else None, f"Seen on {len(ips)} IP addresses and {len(ns)} nameserver sets")
        ip = intel.get("ip")
        neighbours = self.by_ip[ip] - {r["id"]} if ip else set()
        flag("d_bad_host", bool(neighbours & self.blacklisted) if ip and not intel.get("cdn") else None, f"{ip} also serves {host_of(neighbours & self.blacklisted)}")
        bad_near = {n for n in neighbours if self.base.get(n, 0) >= cfg["levels"]["high"]}
        flag("d_shared_infra", len(bad_near) >= 2 if ip and not intel.get("cdn") else None, f"{ip} also serves {host_of(bad_near)}")
        like = lookalike(r["domain"], list(self.brands)) or lookalike(r["domain"], self.bad_domains)
        flag("d_lookalike", like, f"Resembles {like[0]}: {like[1]}" if like else "")
        listed = [e for e in entries if e["status"] == "blacklisted"]
        flag("d_blacklist", bool(listed) if self.has_blacklist else None, "Listed by " + ", ".join(f"{e['source']} ({e['reliability']} reliability)" for e in listed))
        tls = intel.get("tls")
        flag("d_tls", None if tls is None else not tls["valid"], (tls or {}).get("error") or "")

        # Content
        fields = [f"{f['name']} {f['hint']} {f['type']}".replace("_", " ") for p in facts["pages"] for form in p.get("forms", []) for f in form["fields"]] if captured else []
        secrets = sorted({m[0].lower() for f in fields if (m := SECRET_FIELD.search(f))})
        brand = next((b for b in cfg["protected_brands"] if captured and r["domain"] not in b["domains"]
                      and any(re.match(rf"{re.escape(b['name'])}\b", s.strip(), re.IGNORECASE) for s in (facts["pages"][0].get(k, "") for k in ("site_name", "title", "heading")))), None)
        credentials = bool(secrets) and bool(brand or like or (age is not None and age < cfg["new_domain_days"]))
        flag("c_credentials", credentials if captured else None, f"Form asks for {', '.join(secrets)}")
        flag("c_brand", bool(brand) if captured else None, f"Calls itself {brand['name']}; the real domain is {brand['domains'][0]}" if brand else "")
        final = split_host(urlsplit(facts["pages"][0]["final_url"]).hostname or "") if facts else None
        moved = captured and final and final != r["domain"]
        flag("c_redirect", moved if captured else None, f"Sends visitors to {final}")
        sentences = [s for s in re.split(r"[\n.!?]+", text) if s.strip() and not NEGATED.search(s)]
        risky = False
        for rule in cfg["keyword_flags"]:
            match = next(((s.strip(), m[0]) for s in sentences for p in rule["patterns"] if (m := re.search(p, s, re.IGNORECASE))), None)
            flag(rule["id"], bool(match) if captured else None, f"Page says: \u201c{match[0][:140]}\u201d" if match else "")
            risky = risky or bool(match) and rule["weight"] >= 20
        flag("c_new_risky", None if not captured or age is None else age < cfg["new_domain_days"] and (risky or credentials), f"{age} days old and already shows high-risk content")
        mine = shingles(text)
        copies = [i for i, s in self.known_text.items() if i != r["id"] and len(mine) >= 20 and s and len(mine & s) / len(mine | s) >= 0.6]
        flag("c_copy", bool(copies) if captured and self.known_text else None, f"Matches {host_of(set(copies))}" if copies else "")

        # Payment
        category = self._classify(r, text, name, bool(secrets) and (brand or like))
        payees = {v: n for v, n in pay["upi"].items() if n} | {a["number"]: a["name"] for a in pay["accounts"] if a["name"]}
        persons = {v: n for v, n in payees.items() if is_person(n) and not (name and related(n, name))}
        direct = bool(pay["upi"] or pay["accounts"])
        gift = GIFT.search(text)
        ident = {(p["type"], p["value"]) for p in prints if p["type"] in PAYMENT_PRINTS}
        P = lambda key, hit, reason="": flag(key, bool(hit) if captured else None, reason)
        P("p_anonymous", pay["crypto"] or gift, "Cryptocurrency wallet" if pay["crypto"] else "Gift card or voucher")
        P("p_personal", persons, "; ".join(f"{v} is held by {n}" for v, n in persons.items()))
        strangers = {v: n for v, n in payees.items() if v not in persons and name and not related(n, name)}
        P("p_third_party", strangers, "; ".join(f"{v} is held by {n}, not {name}" for v, n in strangers.items()))
        odd = [v for v in pay["upi"] if name and not related(re.sub(r"[._-]", " ", v.split("@")[0]), name)]
        P("p_upi_mismatch", odd, f"{', '.join(odd)} has no link to the name {name}")
        P("p_many_upi", len(pay["upi"]) + len(pay["accounts"]) > 1 and len(set(payees.values())) != 1, f"{len(pay['upi'])} UPI IDs and {len(pay['accounts'])} accounts")
        unknown = [x for x in pay["links"] if not x["known"]]
        P("p_link_unknown", unknown, f"Pay button opens {unknown[0]['domain']}" if unknown else "")
        P("p_unknown_gateway", pay["unknown_checkout"], "A checkout script runs, but no recognised gateway is loaded")
        keys = [k for k in ident if k[0] == "merchant_key"]
        aliens = {i for k in keys for i in others(k) if self.records[i]["facts"] and name and not related(claimed_name(self.records[i]["facts"]), name)}
        P("p_unauthorised", aliens, f"The same merchant key runs on {host_of(aliens)}. Requires verification with the gateway")
        wrong = [m for m in pay["merchant_names"] if name and not related(m, name)]
        P("p_gateway_mismatch", wrong, f"Checkout shows \u201c{wrong[0]}\u201d, the site calls itself \u201c{name}\u201d" if wrong else "")
        outside = [p for p in facts["pages"][1:] if p.get("outcome") == "ok" and split_host(urlsplit(p["final_url"]).hostname or "") not in (final, r["domain"])] if captured else []
        P("p_offsite", outside, f"Payment page is on {urlsplit(outside[0]['final_url']).hostname}" if outside else "")
        P("p_crypto_only", pay["crypto"] and not (pay["upi"] or pay["accounts"] or pay["gateways"]), "No other payment method is offered")
        P("p_gift_card", gift, f"Page says: \u201c{gift[0]}\u201d" if gift else "")
        P("p_qr_unknown", [q for q in pay["upi_in_qr"] if not q["payee"]], "The QR code holds a UPI ID but no payee name")
        P("p_inconsistent", category["bank_like"] and (persons or pay["crypto"] or gift), f"A {category['label'].lower()} would not collect money this way")
        old = [p for p in r["prints"] if p["type"] in PAYMENT_PRINTS and not p["current"]]
        flag("p_changing", bool(old) and bool(ident) if captured and len(r["history"]) > 1 else None, f"Earlier: {', '.join(p['value'] for p in old[:3])}")
        P("p_embedded", direct and not pay["gateways"], "UPI ID or account number is printed on the page or in a QR image")

        # Intelligence
        n = len(r["complaints"])
        flag("i_complaints", n > 1, f"{n} complaints name this site or its payment and contact details")
        reported = [e for e in entries if e["status"] in ("reported", "monitoring")]
        flag("i_reported", bool(reported), "; ".join(f"{e['source']}: {e['reason']}" for e in reported))
        actioned = [e for e in entries if e["status"] == "actioned"]
        flag("i_actioned", bool(actioned), "; ".join(e["reason"] for e in actioned))
        strong = [(p["type"], p["value"]) for p in prints if cfg["link_strength"].get(p["type"]) == "strong"]
        bad = {i for k in strong for i in others(k)} & self.blacklisted
        flag("i_bad_link", bool(bad), f"Shares an identifier with {host_of(bad)}")
        flag("i_operator", r["operator_id"] in self.confirmed, "Shares strong fingerprints with an operator an officer has confirmed")
        reuse = {i for k in ident for i in others(k)}
        flag("i_payment_reuse", bool(reuse) if captured else None, f"Also on {host_of(reuse)}")

        catalogue = cfg["flags"] | {k["id"]: k for k in cfg["keyword_flags"]}
        flags = []
        for key, (hit, reason) in state.items():
            rule = catalogue[key]
            flags.append({"id": key, "group": rule["group"], "label": rule["label"], "weight": rule["weight"],
                          "state": "unknown" if hit is None else "hit" if hit else "clear",
                          "reason": reason if hit else "", "review": r["flag_reviews"].get(key)})
        live = [f for f in flags if f["state"] == "hit" and f["review"] != "rejected"]
        applicable = [f for f in flags if f["state"] != "unknown" and f["weight"]]
        risk = combine(f["weight"] for f in live)
        payment_hits = [f for f in live if f["group"] == "payment"]
        total = sum(f["weight"] for f in applicable)
        if r["verdict"] == "benign" or (captured and risk < cfg["levels"]["medium"]):
            shown = {"id": "benign", "label": "Benign/legitimate website", "fraud_type": "None identified",
                     "confidence": min(90, 100 - risk), "why": "No significant red flags were found", "bank_like": False}
        elif category["id"] == "undetermined" and not captured and risk < cfg["levels"]["medium"]:
            shown = category | {"why": "The site could not be captured, so there is little to go on"}
        else:
            shown = category
        blacklist = ("Confirmed Blacklisted" if any(e["reliability"] == "High" for e in listed) else "Suspected" if listed or bad or like
                     else "Reported" if reported or actioned else "Not Found" if self.has_blacklist else "Unknown")
        live_ids = {f["id"] for f in live}
        return {
            "risk": risk, "level": level(risk, cfg["levels"]) if captured or risk >= cfg["levels"]["medium"] or r["verdict"] == "benign" else "Unrated", "flags": flags, "flag_count": len(live), "applicable": len(applicable),
            "flag_percent": round(100 * sum(f["weight"] for f in live if f["weight"]) / total) if total else 0,
            "category": shown, "name": name, "credentials": credentials, "blacklist": blacklist,
            "blacklist_sources": sorted({e["source"] for e in listed}), "age_days": age,
            "payment": {
                "modes": pay["modes"], "gateways": sorted(pay["gateways"]), "risk": combine(f["weight"] for f in payment_hits),
                "flags": len(payment_hits), "beneficiary": sorted(set(payees.values()) | set(pay["merchant_names"])),
                "anonymous": "p_anonymous" in live_ids, "suspicious": bool(payment_hits),
                "gateway_status": "Requires verification" if live_ids & {"p_unauthorised", "p_unknown_gateway"} else "No",
                "identifiers": sorted(v for _, v in ident)},
        }

    def _classify(self, r, text, name, phishing):
        lower, title = text.lower(), name.lower()
        story = " ".join(r["narratives"]).lower()
        scores = []
        for c in self.cfg["categories"]:
            hits = [k for k in c["keywords"] if re.search(rf"(?<![a-z0-9]){re.escape(k)}", lower)]
            score = sum(min(len(re.findall(rf"(?<![a-z0-9]){re.escape(k)}", lower)), 3) + 2 * (k in title) for k in hits)
            told = [k for k in c["keywords"] if re.search(rf"(?<![a-z0-9]){re.escape(k)}", story)]
            score += min(len(told), 3)
            if c.get("phishing"):
                score = score + 6 if phishing and score else score * 0.4
            scores.append((score, c, hits or told))
        scores.sort(key=lambda s: -s[0])
        (top, best, why), second = scores[0], scores[1][0]
        if top < 1:
            result = {"id": "undetermined", "label": "Suspicious website - category undetermined", "fraud_type": "Undetermined",
                      "confidence": 20, "why": "No category keywords were found", "bank_like": False}
        else:
            confidence = round(100 * (top / (top + second)) * min(1, 0.5 + top / 16) * (1 if text else 0.6))
            result = {"id": best["id"], "label": best["label"], "fraud_type": best["fraud_type"], "confidence": min(95, confidence),
                      "why": "Matched " + ", ".join(why[:6]) + ("; collects login details" if phishing and best.get("phishing") else ""),
                      "bank_like": best.get("bank_like", False)}
        ai = (r["facts"] or {}).get("ai")
        if ai:
            result["ai"] = ai
            if ai["category"] == result["id"]:
                result["confidence"] = min(95, result["confidence"] + 10)
        return result
