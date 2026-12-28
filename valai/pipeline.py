"""Orchestrator: turns complaints into captured, linked and scored sites, one background job at a time."""

import asyncio
import hashlib
import json
import queue
import re
import threading
import traceback
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import httpx
from playwright.async_api import async_playwright

from . import assess, capture, certlog, config, db, fingerprint, graph, ingest, intel, llm, watch
from .extract import extract, split_host
from .proxy import LAB_SUFFIX, GuardProxy

PARALLEL = 4
MAX_WAITING = 500  # names kept for the next look for new sites
WATCHED = {"ip": "IP address", "nameservers": "Nameservers", "registrar": "Registrar", "hosting": "Hosting provider"}
_refresh_lock = threading.Lock()


def possible_links():
    """Pairs of sites the last refresh suggested to an officer."""
    row = db.one("SELECT value FROM config WHERE key='possible_links'")
    return json.loads(row["value"]) if row else []


def records():
    """Everything known about each site, ready for the rules engine."""
    out, possible = {}, {i for x in possible_links() for i in (x["a"], x["b"])}
    for s in db.rows("SELECT * FROM sites"):
        out[s["id"]] = {**s, "possible": s["id"] in possible, "facts": None, "intel": {}, "payment": fingerprint.read({"pages": []}, {})[1], "history": [], "prints": [],
                        "complaints": set(), "narratives": [], "flag_reviews": {}, "review": None,
                        "verdict": "benign" if s["state"] == "trusted" else None}
    for c in db.rows("SELECT id, site_id, at, outcome, intel FROM captures ORDER BY id"):
        out[c["site_id"]]["history"].append({"id": c["id"], "at": c["at"], "outcome": c["outcome"], "intel": json.loads(c["intel"])})
    for c in db.rows("SELECT site_id, facts FROM captures WHERE id IN (SELECT MAX(id) FROM captures GROUP BY site_id)"):
        r = out[c["site_id"]]
        r["facts"], r["intel"] = json.loads(c["facts"]), r["history"][-1]["intel"]
        r["payment"] = r["facts"].get("payment") or r["payment"]
    holders = {}
    for p in db.rows("SELECT * FROM fingerprints ORDER BY first_seen, type, value"):
        out[p["site_id"]]["prints"].append(p)
        value = p["value"].split(":")[-1] if p["type"] == "contact" else p["value"]
        holders.setdefault(value, set()).add(p["site_id"])
    for i in db.rows("SELECT i.complaint_id, i.site_id, i.value, c.narrative FROM indicators i JOIN complaints c ON c.id=i.complaint_id"):
        if i["site_id"]:
            r = out[i["site_id"]]
            if i["complaint_id"] not in r["complaints"]:
                r["narratives"].append(i["narrative"])
            r["complaints"].add(i["complaint_id"])
    for i in db.rows("SELECT complaint_id, value FROM indicators WHERE site_id IS NULL"):
        for site_id in holders.get(i["value"], ()):
            out[site_id]["complaints"].add(i["complaint_id"])
    for f in db.rows("SELECT * FROM flag_reviews"):
        out[f["site_id"]]["flag_reviews"][f["flag"]] = f["decision"]
    for v in db.rows("SELECT * FROM reviews ORDER BY id"):
        r = out[v["site_id"]]
        r["review"] = v
        if r["state"] != "trusted":
            r["verdict"] = {"accept": "fraud", "modify": "fraud", "benign": "benign"}.get(v["decision"])
    return out


def rules(lab=None):
    cfg = config.load()
    if lab:
        from lab import BRANDS
        cfg["protected_brands"] = cfg["protected_brands"] + BRANDS
        cfg["watch"]["feeds"] = [*cfg["watch"]["feeds"], {"name": "Demo certificate feed", "url": lab.feed_url, "format": "list", "enabled": True}]
    return cfg


def link_facts(recs, cfg):
    """Everything graph.link needs, from stored facts."""
    return (list(recs), [p for r in recs.values() for p in r["prints"]], cfg["link_strength"],
            db.rows("SELECT * FROM link_decisions"), [i for i, r in recs.items() if r["verdict"] == "benign"])


def refresh(lab=None):
    """Rebuild operators and scores from stored facts. Safe to call after any change."""
    with _refresh_lock:
        cfg, recs = rules(lab), records()
        clusters, possible = graph.link(*link_facts(recs, cfg))
        graph.assign_operators(clusters)
        for s in db.rows("SELECT id, operator_id FROM sites"):
            if s["id"] in recs:
                recs[s["id"]]["operator_id"] = s["operator_id"]
        confirmed = {o["id"] for o in db.rows("SELECT id FROM operators WHERE confirmed_at IS NOT NULL")}
        done = assess.Assessor(cfg, recs, db.rows("SELECT * FROM intel_entries"), confirmed).run()
        with db.tx() as c:
            for i, a in done.items():
                text = json.dumps(a, ensure_ascii=False)
                if text != recs[i]["assessment"]:
                    c.execute("UPDATE sites SET assessment=? WHERE id=?", (text, i))
            c.execute("INSERT INTO config(key,value) VALUES('possible_links',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (json.dumps(possible),))
            for i, r in recs.items():
                known = c.execute("SELECT 1 FROM alerts WHERE kind='operator_match' AND site_id=?", (i,)).fetchone()
                if r["origin"] == "watch" and r["operator_id"] and not known:
                    name = graph.label(r["operator_id"])
                    state = "a confirmed operator" if r["operator_id"] in confirmed else "an operator not yet confirmed"
                    db.alert("operator_match", f"New site by Operator {name}: {r['host']}",
                             f"Known operator, new site, no complaints yet. It shares strong fingerprints with {state}.", i)
            for x in possible:
                for i, other in ((x["a"], x["b"]), (x["b"], x["a"])):
                    r, op = recs[i], recs[other]["operator_id"]
                    if (x["conflict"] and r["origin"] == "watch" and op and not r["operator_id"]
                            and not c.execute("SELECT 1 FROM alerts WHERE kind='possible_match' AND site_id=?", (i,)).fetchone()):
                        db.alert("possible_match", f"New site may belong to Operator {graph.label(op)}: {r['host']}",
                                 "It shares a strong fingerprint with that operator but takes money through a different merchant account. "
                                 "An officer should decide under Possible links on the Operators page.", i)


def trusted(domain, cfg):
    return domain in cfg["whitelist"] or any(domain in b["domains"] for b in cfg["protected_brands"])


def add_site(host, url, origin, detail, cfg):
    """Find or create a site. Trusted domains are recorded but never captured."""
    host = host.lower().removeprefix("www.").rstrip(".")
    domain = split_host(host)
    if not domain:
        return None
    row = db.one("SELECT id FROM sites WHERE host=?", host)
    if row:
        return row["id"]
    state = "trusted" if trusted(domain, cfg) else "queued"
    return db.conn().execute(
        "INSERT INTO sites(host,domain,url,origin,origin_detail,state,created_at) VALUES(?,?,?,?,?,?,?)",
        (host, domain, url or f"http://{host}/", origin, detail, state, db.now())).lastrowid


def add_indicators(complaint_id, items, cfg):
    urls = {}
    for i in items:
        if i["type"] == "url":
            urls.setdefault((urlsplit(i["value"]).hostname or "").removeprefix("www."), i["value"])
    added = 0
    for i in items:
        site_id = None
        if i["type"] in ("url", "domain"):
            host = urlsplit(i["value"]).hostname if i["type"] == "url" else i["value"]
            site_id = add_site(host, urls.get(host.removeprefix("www.")), "complaint", None, cfg)
        added += db.conn().execute(
            "INSERT OR IGNORE INTO indicators(complaint_id,type,value,context,method,site_id) VALUES(?,?,?,?,?,?)",
            (complaint_id, i["type"], i["value"], i["context"], i["method"], site_id)).rowcount
    return added


def unclear_sites():
    """Website names an officer still has to settle, each with the known site it most likely means."""
    known = {h["host"].replace("-", ""): h["host"] for h in db.rows("SELECT host FROM sites WHERE origin!='watch' ORDER BY id DESC")}
    rows = db.rows("SELECT i.value, MIN(i.context) context, COUNT(*) complaints, GROUP_CONCAT(c.ref, ', ') refs FROM indicators i "
                   "JOIN complaints c ON c.id=i.complaint_id WHERE i.type='unclear_site' GROUP BY i.value ORDER BY complaints DESC, MIN(i.id)")
    return [{**r, "known": known.get(r["value"])} for r in rows]


def settle_site(value, address, actor, cfg):
    """Record what an officer decided an unclear name means. address: indicators for the website, or [] for none.

    Returns the site's id, or None. Raises LookupError when the name is not waiting for a decision.
    """
    with db.tx() as c:
        rows = db.rows("SELECT id, complaint_id, context FROM indicators WHERE type='unclear_site' AND value=?", value)
        if not rows:
            raise LookupError(value)
        for r in rows:
            c.execute("DELETE FROM indicators WHERE id=?", (r["id"],))
            add_indicators(r["complaint_id"], [{**a, "context": r["context"], "method": "officer"} for a in address], cfg)
        host = next((a["value"] for a in address if a["type"] == "domain"), None)
        db.audit(actor, "site_name_settled", written=value, website=host or "none", complaints=len(rows))
    return db.one("SELECT id FROM sites WHERE host=?", host)["id"] if host else None


def changes(before, after):
    """Describe what changed between two captures of one site."""
    a, b, out = before["intel"], after["intel"], []
    for key, name in WATCHED.items():
        if a.get(key) and b.get(key) and a[key] != b[key]:
            show = lambda v: ", ".join(v) if isinstance(v, list) else v
            out.append(f"{name}: {show(a[key])} \u2192 {show(b[key])}")
    issuer = lambda x: (x.get("tls") or {}).get("issuer")
    if issuer(a) and issuer(b) and issuer(a) != issuer(b):
        out.append(f"Certificate issuer: {issuer(a)} \u2192 {issuer(b)}")
    if before["outcome"] != after["outcome"]:
        out.append(f"Availability: {capture.OUTCOMES[before['outcome']]} \u2192 {capture.OUTCOMES[after['outcome']]}")
    fa, fb = before["facts"], after["facts"]
    if before["outcome"] == after["outcome"] == "ok":
        pa, pb = fa["payment"], fb["payment"]
        ids = lambda p: set(p["upi"]) | set(p["crypto"]) | {x["number"] for x in p["accounts"]} | {k for v in p["gateways"].values() for k in v}
        if ids(pa) != ids(pb):
            out.append(f"Payment identifiers: {', '.join(sorted(ids(pa))) or 'none'} \u2192 {', '.join(sorted(ids(pb))) or 'none'}")
        if set(pa["gateways"]) != set(pb["gateways"]):
            out.append(f"Payment gateway: {', '.join(pa['gateways']) or 'none'} \u2192 {', '.join(pb['gateways']) or 'none'}")
        sa, sb = assess.shingles(assess.site_text(fa)), assess.shingles(assess.site_text(fb))
        if sa and sb and len(sa & sb) / len(sa | sb) < 0.7:
            out.append("Page text changed substantially")
    return out


def recall(key):
    """A saved report: 'watch_round' (the last look for new sites) or 'real_names' (the last read of a public log)."""
    row = db.one("SELECT value FROM config WHERE key=?", key)
    return json.loads(row["value"]) if row else None


def remember(key, report):
    db.conn().execute("INSERT INTO config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (key, json.dumps({"at": db.now(), **report}, ensure_ascii=False)))


def chooser(cfg):
    return watch.Chooser(cfg, [r["domain"] for r in db.rows("SELECT DISTINCT domain FROM sites WHERE operator_id IS NOT NULL")])


def variants(domain):
    """Likely next names for a known scam domain: other endings and the next few numbers."""
    name, _, tld = domain.partition(".")
    out = {f"{name}.{t}" for t in ("com", "in", "co.in", "net", "org", "online", "site", "xyz", "shop", "info", "top")}
    out |= {f"{name.replace('-', '')}.{tld}"}
    if m := re.search(r"\d+$", name):
        out |= {f"{name[:m.start()]}{int(m[0]) + i}.{tld}" for i in range(1, 6)}
    return sorted(out - {domain})


class Patrol:
    """Runs jobs in one background thread and reports live progress."""

    def __init__(self, lab=None):
        self.lab, self.jobs, self.job = lab, queue.Queue(), None
        self.waiting = []
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._work, daemon=True)

    def start(self):
        if db.one("SELECT 1 FROM sites WHERE state='queued'"):
            self.submit("scan", "Patrol unfinished sites")
        self.thread.start()
        threading.Thread(target=self._clock, daemon=True).start()

    def stop(self):
        self.stopping.set()
        self.jobs.put(None)
        self.thread.join(20)

    def submit(self, kind, title, **args):
        self.waiting.append(title)
        self.jobs.put((kind, title, args))

    def status(self):
        return {"job": self.job, "waiting": list(self.waiting)}

    def idle(self):
        return self.job is None and not self.waiting and self.jobs.empty()

    def _clock(self):
        while not self.stopping.wait(60):
            for kind, section, title in (("monitor", "monitor", "Scheduled re-check"), ("watch", "watch", "Scheduled watch for new sites")):
                last = db.one("SELECT value FROM config WHERE key=?", f"last_{kind}")
                due = last and datetime.fromisoformat(last["value"]) + timedelta(hours=config.load()[section]["interval_hours"])
                if not last:
                    self._mark(kind)
                elif due <= datetime.now(UTC) and self.idle():
                    self.submit(kind, title)

    @staticmethod
    def _mark(kind):
        db.conn().execute("INSERT INTO config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (f"last_{kind}", db.now()))

    def _work(self):
        while (item := self.jobs.get()) is not None:
            kind, title, args = item
            self.job = {"title": title, "done": 0, "total": 0}
            self.waiting.remove(title)
            try:
                asyncio.run(self._run(kind, args))
                db.audit("system", "job_finished", job=title, sites=self.job["done"])
            except Exception as e:
                traceback.print_exc()
                db.step("Orchestrator", f"{title} stopped: {type(e).__name__}: {str(e)[:300]}")
                db.audit("system", "job_failed", job=title, error=f"{type(e).__name__}: {str(e)[:300]}")
            finally:
                self.job = None

    async def _run(self, kind, args):
        def quiet(loop, context):
            # Windows reports a visitor or scam server dropping its connection as a loop error; it is routine here.
            if not isinstance(context.get("exception"), ConnectionError):
                loop.default_exception_handler(context)

        asyncio.get_running_loop().set_exception_handler(quiet)
        await getattr(self, "_" + kind)(**args)

    # Jobs ----------------------------------------------------------------------------------------------------
    async def _scan(self, site_ids=None):
        cfg = rules(self.lab)
        model = await asyncio.to_thread(llm.find_model, cfg["llm"])
        if model and site_ids is None:
            await self._read_with_ai(cfg, model)
        if site_ids is not None:
            await self._capture_all(site_ids, cfg, model)
        for _ in range(3):  # captures can reveal further sites
            queued = [r["id"] for r in db.rows("SELECT id FROM sites WHERE state='queued' ORDER BY id")]
            if not queued:
                break
            await self._capture_all(queued, cfg, model)
        db.step("Graph analyst", "Linking sites by shared fingerprints and scoring risk")
        await asyncio.to_thread(refresh, self.lab)
        n = db.one("SELECT COUNT(DISTINCT operator_id) n, COUNT(operator_id) s FROM sites")
        db.step("Graph analyst", f"{n['s']} sites belong to {n['n']} operators")

    async def _read_with_ai(self, cfg, model):
        """Send only complaints where patterns found no website, clear or unclear, but the story mentions one."""
        todo = db.rows("SELECT id, ref, narrative FROM complaints c WHERE NOT EXISTS (SELECT 1 FROM indicators i WHERE i.complaint_id=c.id AND (i.site_id IS NOT NULL OR i.method='local AI' OR i.type='unclear_site'))")
        todo = [c for c in todo if re.search(r"web|site|link|\bapp\b|page|online|dot|insta|telegram|இணைய|தளம்", c["narrative"], re.IGNORECASE)][:50]
        for c in todo:
            items = await asyncio.to_thread(llm.read_complaint, cfg["llm"], model, c["narrative"])
            added = add_indicators(c["id"], items, cfg)
            db.step("Intake", f"Local AI read complaint {c['ref']}: {added} new indicator(s)")

    async def _capture_all(self, ids, cfg, model):
        self.job["total"] += len(ids)
        limit = asyncio.Semaphore(PARALLEL)
        async with GuardProxy(self.lab, cfg["internet"]) as proxy, async_playwright() as p:
            browser = await p.chromium.launch(proxy={"server": f"http://127.0.0.1:{proxy.port}", "bypass": "<-loopback>"},
                                              args=["--force-webrtc-ip-handling-policy=disable_non_proxied_udp"])

            async def one(site_id):
                async with limit:
                    if self.stopping.is_set():
                        return
                    try:
                        await self._capture_one(browser, proxy, site_id, cfg, model)
                    except Exception as e:
                        traceback.print_exc()
                        db.step("Recon", f"Capture failed: {type(e).__name__}: {str(e)[:200]}", site_id)
                        db.conn().execute("UPDATE sites SET state='failed' WHERE id=?", (site_id,))
                    self.job["done"] += 1

            try:
                await asyncio.gather(*(one(i) for i in ids))
            finally:
                await browser.close()

    async def _capture_one(self, browser, proxy, site_id, cfg, model):
        site = db.one("SELECT * FROM sites WHERE id=?", site_id)
        in_lab = site["domain"].endswith(LAB_SUFFIX)
        lab_record = (self.lab and self.lab.registry(site["domain"]) or {}) if in_lab else None
        facts, domain = await asyncio.gather(
            capture.capture(browser, proxy, site["url"], lambda m: db.step("Recon", m, site_id)),
            intel.lookup(site["domain"], site["host"], cfg["internet"], lab_record))
        age = intel.age_days(domain)
        db.step("Intel", f"Registrar {domain['registrar'] or 'unknown'}, "
                f"{f'registered {age} days ago' if age is not None else 'registration date unknown'}, IP {domain['ip'] or 'unknown'}", site_id)
        prints, facts["payment"] = fingerprint.read(facts, cfg["gateways"])
        text = assess.site_text(facts)
        if model and len(text) > 80:
            facts["ai"] = await asyncio.to_thread(llm.classify, cfg["llm"], model, text, cfg["categories"])
        if domain["ip"] and not domain["cdn"]:
            prints.append({"type": "ip", "value": domain["ip"], "detail": domain["hosting"] or "", "source": "DNS"})
        if domain["nameservers"]:
            prints.append({"type": "nameservers", "value": ", ".join(domain["nameservers"]), "detail": "", "source": "DNS"})
        if serial := (domain["tls"] or {}).get("sha256"):
            prints.append({"type": "certificate", "value": serial, "detail": domain["tls"]["issuer"] or "", "source": "TLS"})
        last = db.one("SELECT outcome, facts, intel FROM captures WHERE site_id=? ORDER BY id DESC LIMIT 1", site_id)
        with db.tx() as c:
            at = db.now()
            c.execute("INSERT INTO captures(site_id,at,outcome,facts,intel) VALUES(?,?,?,?,?)",
                      (site_id, at, facts["outcome"], capture.dump(facts), json.dumps(domain, ensure_ascii=False)))
            if facts["outcome"] == "ok":  # a failed visit says nothing about which identifiers are still in use
                c.execute("UPDATE fingerprints SET current=0 WHERE site_id=?", (site_id,))
            for p in prints:
                c.execute("INSERT INTO fingerprints(site_id,type,value,detail,source,first_seen,last_seen) VALUES(?,?,?,?,?,?,?) "
                          "ON CONFLICT(site_id,type,value) DO UPDATE SET current=1, last_seen=excluded.last_seen, detail=excluded.detail",
                          (site_id, p["type"], p["value"], p["detail"], p["source"], at, at))
            c.execute("UPDATE sites SET state='done' WHERE id=?", (site_id,))
            db.audit("system", "site_captured", site=site["host"], outcome=facts["outcome"],
                     screenshots=[p["screenshot"] for p in facts["pages"] if p.get("screenshot")])
            strong = [p for p in prints if cfg["link_strength"].get(p["type"]) == "strong"]
            if strong:
                db.step("Fingerprint", "Found " + ", ".join(f"{p['detail'] or p['type']} {p['type'].replace('_', ' ')}" for p in strong), site_id)
            if site["origin"] in ("complaint", "watch"):
                self._follow(site, facts, cfg)
            if last:
                diff = changes({"outcome": last["outcome"], "facts": json.loads(last["facts"]), "intel": json.loads(last["intel"])},
                               {"outcome": facts["outcome"], "facts": facts, "intel": domain})
                if diff:
                    db.alert("change", f"{site['host']} changed", "\n".join(diff), site_id)

    def _follow(self, site, facts, cfg):
        """Queue sites this one sends its visitors to."""
        home, found = split_host(site["host"]), {}
        for p in facts["pages"]:
            if p.get("outcome") == "ok":
                found.setdefault(split_host(urlsplit(p["final_url"]).hostname or ""), p["final_url"])
        for link in facts["payment"]["links"]:
            if not link["known"]:
                found.setdefault(link["domain"], link["href"])
        for domain, url in list(found.items())[:5]:
            if domain and domain != home and domain not in cfg["gateways"] and not db.one("SELECT 1 FROM sites WHERE domain=?", domain):
                add_site(urlsplit(url).hostname, url, "referral", site["host"], cfg)
                db.step("Orchestrator", f"Added {domain}: {site['host']} sends visitors there", site["id"])

    async def _monitor(self):
        self._mark("monitor")
        ids = [r["id"] for r in db.rows("SELECT id FROM sites WHERE monitored=1 AND state!='trusted' ORDER BY id")]
        db.step("Monitor", f"Re-checking {len(ids)} monitored site(s)")
        if ids:
            await self._scan(ids)

    async def _watch(self):
        """Predictive patrol: visit newly seen domains and keep those that match a known operator."""
        self._mark("watch")
        cfg = rules(self.lab)
        fresh = {}
        async with httpx.AsyncClient(timeout=30, follow_redirects=True, trust_env=False, headers={"User-Agent": "Mozilla/5.0"}) as client:
            for feed in cfg["watch"]["feeds"]:
                local = self.lab and feed["url"] == self.lab.feed_url
                if not feed["enabled"] or not (cfg["internet"] or local):
                    continue
                try:
                    r = await client.get(feed["url"])
                    r.raise_for_status()
                    names = parse_feed(r.text, feed["format"])
                    db.step("Watch", f"{feed['name']}: {len(names)} domain(s) listed")
                    fresh.update(dict.fromkeys(names, feed["name"]))
                except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
                    db.step("Watch", f"{feed['name']} could not be read: {type(e).__name__}")
        if cfg["watch"]["lookalikes"] and cfg["internet"]:
            for s in db.rows("SELECT DISTINCT domain FROM sites WHERE operator_id IS NOT NULL"):
                if not s["domain"].endswith(LAB_SUFFIX):
                    names = variants(s["domain"])
                    live = await asyncio.gather(*(asyncio.to_thread(intel.resolves, n) for n in names))
                    fresh.update({n: f"Look-alike of {s['domain']}" for n, up in zip(names, live, strict=True) if up})
        # Names with a clue that did not fit into the last round; a live list may no longer show them.
        for x in (recall("watch_round") or {}).get("waiting", []):
            if cfg["internet"] or x["host"].endswith(LAB_SUFFIX):
                fresh.setdefault(x["host"], x["source"])
        seen = {r["domain"] for r in db.rows("SELECT domain FROM watch_seen UNION SELECT host FROM sites")}
        new = {h: s for h, s in fresh.items() if h not in seen and not trusted(split_host(h), cfg)}
        visit, waiting = watch.choose(new, cfg["watch"]["max_new_domains"], chooser(cfg))
        with db.tx() as c:
            c.executemany("INSERT INTO watch_seen(domain,at) VALUES(?,?)", [(x["host"], db.now()) for x in visit])
            ids = [add_site(x["host"], None, "watch", x["source"], cfg) for x in visit]
            remember("watch_round", {"listed": len(fresh), "new": len(new), "visited": visit, "waiting": waiting[:MAX_WAITING]})
        db.step("Watch", f"{len(new)} new name(s). Visiting {len(ids)}, the likeliest first")
        if ids:
            await self._scan(ids)

    async def _names(self):
        """Read real names from a public log and rank them. Nothing is visited, and no site is added."""
        cfg = rules(self.lab)
        try:
            if not cfg["internet"]:
                raise certlog.LogError("Internet access is off in the rules")
            r = await certlog.newest_names()
        except certlog.LogError as e:
            db.step("Watch", f"Real names were not read: {e}")
            return remember("real_names", {"error": str(e)})
        names = {n: r["log"] for n in r["names"] if not trusted(split_host(n), cfg)}
        picked, waiting = watch.choose(names, cfg["watch"]["max_new_domains"], chooser(cfg))
        picked = [x for x in picked if x["score"]]
        remember("real_names", {"log": r["log"], "since": r["from"], "certificates": r["certificates"], "names": len(names),
                                "clues": len(picked) + len(waiting), "strong": sum(x["strong"] for x in picked + waiting), "picked": picked})
        db.step("Watch", f"{r['log']}: {len(names)} real names read, none visited")

    async def _blacklists(self):
        cfg = rules(self.lab)
        if not cfg["internet"]:
            db.step("Intel", "Blacklists were not updated: internet access is off")
            return
        async with httpx.AsyncClient(timeout=60, follow_redirects=True, headers={"User-Agent": "Mozilla/5.0"}) as client:
            for source in cfg["blacklist_sources"]:
                if not source["enabled"]:
                    continue
                try:
                    r = await client.get(source["url"])
                    r.raise_for_status()
                    names = parse_feed(r.text, "list")
                except (httpx.HTTPError, ValueError) as e:
                    db.step("Intel", f"{source['name']} could not be read: {type(e).__name__}")
                    continue
                with db.tx() as c:
                    c.execute("DELETE FROM intel_entries WHERE source=?", (source["name"],))
                    c.executemany("INSERT OR IGNORE INTO intel_entries(type,value,status,source,reliability,reason,at) VALUES('domain',?,'blacklisted',?,?,?,?)",
                                  [(n, source["name"], source["reliability"], source["reason"], db.now()) for n in names])
                    db.audit("system", "blacklist_updated", source=source["name"], entries=len(names))
                db.step("Intel", f"{source['name']}: {len(names)} entries loaded")
        await asyncio.to_thread(refresh, self.lab)


def parse_feed(text, form):
    """Read domains from a JSON list, a crt.sh answer, a host file, or a plain list of domains or URLs."""
    if form == "crtsh":
        lines = [n for row in json.loads(text) for n in row["name_value"].split("\n")]
    elif text.lstrip().startswith("["):
        lines = [x for x in json.loads(text) if isinstance(x, str)]
    else:
        lines = [x.split("#")[0].split()[-1] for x in text.splitlines() if x.split("#")[0].strip()]
    out = {}
    for line in lines[:200_000]:
        line = line.strip().lower()
        host = (urlsplit(line).hostname if "://" in line else line.split("/")[0]) or ""
        host = host.removeprefix("*.").removeprefix("www.")
        if host and split_host(host):
            out[host] = True
    return list(out)


def import_complaints(content, filename, actor, lab=None):
    """Store a complaint sheet and its indicators in one transaction."""
    sha = hashlib.sha256(content).hexdigest()
    if db.one("SELECT 1 FROM imports WHERE sha256=?", sha):
        raise ingest.BadFile("This exact file was imported before")
    items, cfg = ingest.complaints(content, filename), rules(lab)
    found = [extract(c["narrative"], [c["own_phone"]]) for c in items]
    added = skipped = indicators = 0
    with db.tx() as c:
        db.store_evidence(content, "complaint sheet", filename)
        import_id = c.execute("INSERT INTO imports(filename,sha256,rows,by,at) VALUES(?,?,?,?,?)", (filename, sha, len(items), actor, db.now())).lastrowid
        for item, hits in zip(items, found, strict=True):
            row = c.execute("INSERT OR IGNORE INTO complaints(import_id,row,ref,date,category,district,amount,narrative) VALUES(?,?,?,?,?,?,?,?)",
                            (import_id, item["row"], item["ref"], item["date"], item["category"], item["district"], item["amount"], item["narrative"]))
            if not row.rowcount:
                skipped += 1
                continue
            added += 1
            indicators += add_indicators(row.lastrowid, hits, cfg)
        db.audit(actor, "complaints_imported", file=filename, sha256=sha, added=added, already_known=skipped, indicators=indicators)
        db.step("Intake", f"{filename}: {added} complaints read, {indicators} indicators extracted")
    return {"added": added, "skipped": skipped, "indicators": indicators}
