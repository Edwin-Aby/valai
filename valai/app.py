"""Local web application: accounts, access control and the officer-facing API."""

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Cookie, Depends, FastAPI, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import capture, config, db, extract, graph, ingest, llm, pipeline, reports, watch

IDLE_SECONDS = 30 * 60
STATIC = Path(__file__).parent / "static"
_failures = {}


def hash_password(password):
    salt = secrets.token_bytes(16)
    return salt.hex() + ":" + hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=2**26).hex()


def check_password(password, stored):
    salt, digest = stored.split(":")
    got = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**15, r=8, p=1, maxmem=2**26)
    return hmac.compare_digest(got.hex(), digest)


_DUMMY = hash_password("not a real password")


def token_key(token):
    return hashlib.sha256(token.encode()).hexdigest()


def current_user(valai_session: Annotated[str | None, Cookie()] = None):
    row = db.one("SELECT u.id, u.username, u.role, s.seen FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?", token_key(valai_session or ""))
    if not row or row["seen"] < time.time() - IDLE_SECONDS:
        raise HTTPException(401, "Sign in to continue")
    return row


def active_user(user: Annotated[dict, Depends(current_user)], valai_session: Annotated[str, Cookie()]):
    """For requests a person makes; background polling uses current_user so it never keeps a session alive."""
    db.conn().execute("UPDATE sessions SET seen=? WHERE token=?", (time.time(), token_key(valai_session)))
    return user


def admin_user(user: Annotated[dict, Depends(active_user)]):
    if user["role"] != "admin":
        raise HTTPException(403, "Only an administrator can do this")
    return user


User = Annotated[dict, Depends(active_user)]
Admin = Annotated[dict, Depends(admin_user)]
Poll = Annotated[dict, Depends(current_user)]


class Credentials(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,40}$")
    password: str = Field(min_length=10, max_length=200)


class Login(BaseModel):
    username: str = Field(max_length=100)
    password: str = Field(max_length=200)


class NewUser(Credentials):
    role: Literal["admin", "officer"]


class PasswordChange(BaseModel):
    current: str = Field(max_length=200)
    new: str = Field(min_length=10, max_length=200)


class Review(BaseModel):
    decision: Literal["accept", "modify", "reject", "further", "benign"]
    category: str | None = None
    remarks: str = Field("", max_length=2000)


class BulkReview(BaseModel):
    site_ids: list[int] = Field(min_length=1, max_length=200)


class FlagReview(BaseModel):
    flag: str
    decision: Literal["confirmed", "rejected", "clear"]


class NameList(BaseModel):
    names: list[Annotated[str, Field(pattern=r"^[A-Za-z0-9.-]{1,253}$")]] = Field(min_length=1, max_length=50)


class Toggle(BaseModel):
    on: bool


class LinkDecision(BaseModel):
    kind: Literal["fingerprint", "sites"]
    a: str = Field(max_length=40)
    b: str = Field(max_length=500)
    decision: Literal["approve", "reject", "undo"]


class Remarks(BaseModel):
    remarks: str = Field("", max_length=2000)


class NewSite(BaseModel):
    url: str = Field(min_length=4, max_length=2000)


class SiteName(BaseModel):
    value: str = Field(max_length=300)
    url: str | None = Field(None, max_length=2000)  # None: the words do not name a website


class NewNotice(BaseModel):
    operator_id: int | None = None
    step: int | None = Field(None, ge=0)
    site_id: int | None = None
    kind: Literal["registrar", "hosting"] | None = None
    handle_type: Literal["instagram", "facebook", "telegram", "whatsapp", "social"] | None = None
    handle: str | None = Field(None, max_length=300)
    category: str | None = None


class NoticeStatus(BaseModel):
    status: Literal["approved", "issued"]


def create_app(lab=None):
    patrol = pipeline.Patrol(lab)

    @asynccontextmanager
    async def lifespan(_):
        db.init()
        patrol.start()
        yield
        patrol.stop()

    app = FastAPI(title="VALAI", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.patrol = patrol
    # Rejecting other host names stops a web page elsewhere from reaching this server through DNS rebinding.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])

    @app.middleware("http")
    async def protect(request: Request, call_next):
        if request.method not in ("GET", "HEAD") and request.headers.get("x-valai") != "1":
            return JSONResponse({"detail": "Request refused"}, 403)
        response = await call_next(request)
        response.headers.update({
            "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
        return response

    @app.exception_handler(ingest.BadFile)
    async def bad_file(_, error):
        return JSONResponse({"detail": str(error)}, 400)

    def refresh():
        pipeline.refresh(lab)

    def record(site_id):
        r = pipeline.records().get(site_id)
        if not r:
            raise HTTPException(404, "Site not found")
        return r

    # Accounts ------------------------------------------------------------------------------------------------
    def open_session(user_id, response):
        token = secrets.token_urlsafe(32)
        db.conn().execute("DELETE FROM sessions WHERE seen<?", (time.time() - IDLE_SECONDS,))
        db.conn().execute("INSERT INTO sessions(token,user_id,seen) VALUES(?,?,?)", (token_key(token), user_id, time.time()))
        response.set_cookie("valai_session", token, httponly=True, samesite="strict", path="/")

    @app.get("/api/me")
    def me(valai_session: Annotated[str | None, Cookie()] = None):
        try:
            user = current_user(valai_session)
        except HTTPException:
            user = None
        return {"user": user and {"username": user["username"], "role": user["role"]}, "demo": bool(lab),
                "setup": not db.one("SELECT 1 FROM users")}

    @app.post("/api/setup")
    def setup(body: Credentials, response: Response):
        with db.tx() as c:
            if db.one("SELECT 1 FROM users"):
                raise HTTPException(409, "An administrator already exists")
            uid = c.execute("INSERT INTO users(username,password,role,created_at) VALUES(?,?,'admin',?)", (body.username, hash_password(body.password), db.now())).lastrowid
            db.audit(body.username, "administrator_created")
        open_session(uid, response)
        return {"ok": True}

    @app.post("/api/login")
    def login(body: Login, response: Response):
        key = body.username.lower()
        count, last = _failures.get(key, (0, 0))
        if count >= 5 and time.time() - last < 60:
            raise HTTPException(429, "Too many attempts. Wait one minute and try again")
        row = db.one("SELECT * FROM users WHERE username=?", body.username)
        good = check_password(body.password, row["password"] if row else _DUMMY)
        if not row or not good:
            if len(_failures) > 1000:
                _failures.clear()
            _failures[key] = (count + 1, time.time())
            db.audit(body.username, "login_failed")
            raise HTTPException(401, "The username or password is wrong")
        _failures.pop(key, None)
        db.audit(row["username"], "login")
        open_session(row["id"], response)
        return {"ok": True}

    @app.post("/api/logout")
    def logout(response: Response, valai_session: Annotated[str | None, Cookie()] = None):
        db.conn().execute("DELETE FROM sessions WHERE token=?", (token_key(valai_session or ""),))
        response.delete_cookie("valai_session", path="/")
        return {"ok": True}

    @app.post("/api/password")
    def change_password(body: PasswordChange, user: User, valai_session: Annotated[str, Cookie()]):
        row = db.one("SELECT password FROM users WHERE id=?", user["id"])
        if not check_password(body.current, row["password"]):
            raise HTTPException(400, "The current password is wrong")
        with db.tx() as c:
            c.execute("UPDATE users SET password=? WHERE id=?", (hash_password(body.new), user["id"]))
            c.execute("DELETE FROM sessions WHERE user_id=? AND token!=?", (user["id"], token_key(valai_session)))
            db.audit(user["username"], "password_changed")
        return {"ok": True}

    @app.get("/api/users")
    def users(_: Admin):
        return db.rows("SELECT id, username, role, created_at FROM users ORDER BY username")

    @app.post("/api/users")
    def add_user(body: NewUser, user: Admin):
        with db.tx() as c:
            try:
                c.execute("INSERT INTO users(username,password,role,created_at) VALUES(?,?,?,?)", (body.username, hash_password(body.password), body.role, db.now()))
            except sqlite3.IntegrityError:
                raise HTTPException(409, "That username is taken") from None
            db.audit(user["username"], "user_added", username=body.username, role=body.role)
        return {"ok": True}

    @app.delete("/api/users/{user_id}")
    def remove_user(user_id: int, user: Admin):
        if user_id == user["id"]:
            raise HTTPException(400, "You cannot remove your own account")
        with db.tx() as c:
            row = db.one("SELECT username FROM users WHERE id=?", user_id)
            if not row:
                raise HTTPException(404, "User not found")
            c.execute("DELETE FROM users WHERE id=?", (user_id,))
            db.audit(user["username"], "user_removed", username=row["username"])
        return {"ok": True}

    # Overview and progress -----------------------------------------------------------------------------------
    @app.get("/api/status")
    def status(_: Poll, after: int = 0):
        steps = db.rows("SELECT t.*, s.host FROM steps t LEFT JOIN sites s ON s.id=t.site_id WHERE t.id>? ORDER BY t.id DESC LIMIT 60", after)
        return {**patrol.status(), "steps": steps, "alerts": db.one("SELECT COUNT(*) n FROM alerts WHERE seen_by IS NULL")["n"]}

    @app.get("/api/overview")
    def overview(_: User):
        recs = [r for r in pipeline.records().values() if shown(r)]
        levels = {k: 0 for k in ("Critical", "High", "Medium", "Low", "Unrated")}
        for r in recs:
            if r["assessment"] and r["state"] != "trusted":
                levels[json.loads(r["assessment"])["level"]] += 1
        ops = operator_list(recs)
        active = [r for r in recs if r["state"] != "trusted"]
        return {"complaints": db.one("SELECT COUNT(*) n FROM complaints")["n"], "indicators": db.one("SELECT COUNT(*) n FROM indicators")["n"],
                "sites": len(active), "levels": levels, "pending": sum(1 for r in active if r["assessment"] and reports.verification(r) == "Pending"),
                "linked": sum(o["size"] for o in ops), "operators": ops, "notices_planned": sum(len(o["plan"]["steps"]) for o in ops),
                "captured": sum(1 for r in active if r["facts"] and r["facts"]["outcome"] == "ok"),
                "failed": sum(1 for r in active if r["facts"] and r["facts"]["outcome"] != "ok"),
                "unclear": len(pipeline.unclear_sites()), "drafts": db.one("SELECT COUNT(*) n FROM notices WHERE status='draft'")["n"],
                "unread": db.one("SELECT COUNT(*) n FROM alerts WHERE seen_by IS NULL")["n"], "alerts": db.rows("SELECT * FROM alerts ORDER BY id DESC LIMIT 5"), "ai": llm.find_model(config.load()["llm"])}

    # Complaints ----------------------------------------------------------------------------------------------
    @app.post("/api/complaints/import")
    def import_file(file: UploadFile, user: User):
        name = re.sub(r"[^\w .()-]", "_", Path(file.filename or "upload").name)[:120]
        result = pipeline.import_complaints(file.file.read(ingest.MAX_BYTES + 1), name, user["username"], lab)
        patrol.submit("scan", f"Patrol sites from {name}")
        return result

    @app.get("/api/complaints")
    def complaints(_: User):
        out = {c["id"]: {**c, "indicators": []} for c in db.rows("SELECT c.*, i.filename FROM complaints c JOIN imports i ON i.id=c.import_id ORDER BY c.id DESC")}
        for i in db.rows("SELECT * FROM indicators ORDER BY id"):
            out[i["complaint_id"]]["indicators"].append(i)
        return list(out.values())

    @app.get("/api/unclear")
    def unclear(_: User):
        return pipeline.unclear_sites()

    @app.post("/api/unclear")
    def settle_unclear(body: SiteName, user: User):
        address = web_address(body.url) if body.url is not None else []
        try:
            site_id = pipeline.settle_site(body.value, address, user["username"], pipeline.rules(lab))
        except LookupError:
            raise HTTPException(404, "That name has already been settled") from None
        visit_or_refresh(site_id)
        return {"id": site_id}

    @app.get("/api/indicators")
    def indicators(_: User):
        return db.rows("SELECT i.type, i.value, COUNT(DISTINCT i.complaint_id) complaints, MIN(i.site_id) site_id, GROUP_CONCAT(DISTINCT c.ref) refs, "
                       "(SELECT status FROM intel_entries e WHERE e.value=i.value LIMIT 1) known "
                       "FROM indicators i JOIN complaints c ON c.id=i.complaint_id GROUP BY i.type, i.value ORDER BY complaints DESC, i.type, i.value")

    # Sites ---------------------------------------------------------------------------------------------------
    def shown(r):
        """Sites found by the watch stay hidden unless they belong, or may belong, to a known operator."""
        return r["origin"] != "watch" or r["operator_id"] or r["review"] or r["possible"]

    def intelligence_status(r):
        found = {e["status"] for e in db.rows("SELECT status FROM intel_entries WHERE value IN (?,?)", r["domain"], r["host"])}
        if r["verdict"] == "benign":
            return "Whitelisted/Benign"
        for key, text in (("blacklisted", "Blacklisted"), ("actioned", "Previously Actioned"), ("monitoring", "Under Monitoring"), ("reported", "Previously Reported"), ("whitelisted", "Whitelisted/Benign")):
            if key in found:
                return text
        if r["monitored"]:
            return "Under Monitoring"
        return "Previously Reported" if imports_of(r["id"]) > 1 else "New"

    def imports_of(site_id):
        return db.one("SELECT COUNT(DISTINCT c.import_id) n FROM indicators i JOIN complaints c ON c.id=i.complaint_id WHERE i.site_id=?", site_id)["n"]

    def summary(r):
        a = json.loads(r["assessment"]) if r["assessment"] else None
        return {"id": r["id"], "host": r["host"], "state": r["state"], "origin": r["origin"], "monitored": bool(r["monitored"]),
                "operator": graph.label(r["operator_id"]) if r["operator_id"] else None, "operator_id": r["operator_id"], "status": intelligence_status(r),
                "outcome": capture.OUTCOMES[r["facts"]["outcome"]] if r["facts"] else "Trusted, not visited" if r["state"] == "trusted" else "Waiting",
                "captured": bool(r["facts"]) and r["facts"]["outcome"] == "ok", "complaints": len(r["complaints"]), "verification": reports.verification(r),
                "risk": a and a["risk"], "level": a and a["level"], "category": a and a["category"]["label"], "confidence": a and a["category"]["confidence"],
                "payment_risk": a and a["payment"]["risk"]}

    @app.get("/api/sites")
    def sites(_: User):
        return sorted((summary(r) for r in pipeline.records().values() if shown(r)), key=lambda s: (-(s["risk"] or 0), s["host"]))

    def web_address(text):
        """Indicators for the one website an officer typed."""
        hits = [i for i in extract.extract(text) if i["type"] in ("url", "domain")]
        if sum(i["type"] == "domain" for i in hits) != 1:
            raise HTTPException(400, "That is not one public web address")
        return hits

    def visit_or_refresh(site_id):
        queued = db.one("SELECT host FROM sites WHERE id=? AND state='queued'", site_id)
        if queued:
            patrol.submit("scan", f"Patrol {queued['host']}", site_ids=[site_id])
        else:
            refresh()

    @app.post("/api/sites")
    def new_site(body: NewSite, user: User):
        found = {i["type"]: i["value"] for i in web_address(body.url)}
        host = found["domain"]
        site_id = pipeline.add_site(host, found.get("url"), "officer", user["username"], pipeline.rules(lab))
        db.audit(user["username"], "site_added", site=host)
        visit_or_refresh(site_id)
        return {"id": site_id}

    @app.get("/api/sites/{site_id}")
    def site(site_id: int, _: User):
        r = record(site_id)
        facts = r["facts"]
        pages = [{k: p.get(k) for k in ("url", "final_url", "status", "outcome", "at", "title", "redirects", "screenshot", "html", "qr", "note")}
                 | {"outcome": capture.OUTCOMES[p["outcome"]], "text": (p.get("text") or "")[:3000], "forms": len(p.get("forms") or [])} for p in facts["pages"]] if facts else []
        shared = {}
        for p in db.rows("SELECT f.type, f.value, s.id, s.host FROM fingerprints f JOIN sites s ON s.id=f.site_id WHERE f.current=1 AND f.site_id!=?", site_id):
            shared.setdefault((p["type"], p["value"]), []).append({"id": p["id"], "host": p["host"]})
        strength = config.load()["link_strength"]
        return {**summary(r), "url": r["url"], "domain": r["domain"], "origin_detail": r["origin_detail"], "assessment": json.loads(r["assessment"]) if r["assessment"] else None,
                "intel": r["intel"], "pages": pages, "blocked_writes": facts["blocked_writes"] if facts else [], "payment": r["payment"],
                "fingerprints": [{**p, "strength": strength.get(p["type"], "ignore"), "shared": shared.get((p["type"], p["value"]), [])} for p in r["prints"]],
                "review": r["review"], "reviews": db.rows("SELECT * FROM reviews WHERE site_id=? ORDER BY id DESC", site_id),
                "history": [{"at": h["at"], "outcome": capture.OUTCOMES[h["outcome"]], "ip": h["intel"].get("ip"), "registrar": h["intel"].get("registrar")} for h in r["history"]],
                "alerts": db.rows("SELECT * FROM alerts WHERE site_id=? ORDER BY id DESC", site_id),
                "complaint_list": db.rows(f"SELECT id, ref, date, district, amount, narrative FROM complaints WHERE id IN ({','.join('?' * len(r['complaints']))}) ORDER BY id", *sorted(r["complaints"])) if r["complaints"] else [],
                "categories": [{"id": c["id"], "label": c["label"]} for c in config.load()["categories"]]}

    def save_review(r, decision, category, remarks, user):
        a, cfg = json.loads(r["assessment"]) if r["assessment"] else None, config.load()
        if not a or r["state"] == "trusted":
            raise HTTPException(409, f"{r['host']} has not been assessed yet" if not a else f"{r['host']} is on the trusted list")
        known = {c["id"] for c in cfg["categories"]}
        if decision == "accept":
            category = a["category"]["id"]
            if category == "benign":
                decision = "benign"
            elif category not in known:
                raise HTTPException(400, f"The AI could not decide a category for {r['host']}. Choose one instead")
        elif decision == "modify" and category not in known:
            raise HTTPException(400, "Choose a category")
        elif decision in ("reject", "further", "benign"):
            category = "benign" if decision == "benign" else a["category"]["id"]
        with db.tx() as c:
            c.execute("INSERT INTO reviews(site_id,decision,category,remarks,capture_id,by,at) VALUES(?,?,?,?,?,?,?)",
                      (r["id"], decision, category, remarks, r["history"][-1]["id"] if r["history"] else None, user["username"], db.now()))
            if decision in ("accept", "modify"):
                c.execute("UPDATE sites SET monitored=1 WHERE id=?", (r["id"],))
            db.audit(user["username"], "site_reviewed", site=r["host"], decision=decision, category=category, ai_suggested=a["category"]["id"], remarks=remarks)

    @app.post("/api/sites/{site_id}/review")
    def review(site_id: int, body: Review, user: User):
        save_review(record(site_id), body.decision, body.category, body.remarks, user)
        refresh()
        return {"ok": True}

    @app.post("/api/reviews")
    def bulk_review(body: BulkReview, user: User):
        """Accept the AI category for sites the officer ticked one by one."""
        recs = pipeline.records()
        with db.tx():
            for i in dict.fromkeys(body.site_ids):
                if i not in recs:
                    raise HTTPException(404, "Site not found")
                save_review(recs[i], "accept", None, "Accepted from the operator list", user)
        refresh()
        return {"ok": True}

    @app.post("/api/sites/{site_id}/flag")
    def flag(site_id: int, body: FlagReview, user: User):
        r = record(site_id)
        if body.flag not in {f["id"] for f in json.loads(r["assessment"] or '{"flags":[]}')["flags"]}:
            raise HTTPException(404, "Flag not found")
        with db.tx() as c:
            if body.decision == "clear":
                c.execute("DELETE FROM flag_reviews WHERE site_id=? AND flag=?", (site_id, body.flag))
            else:
                c.execute("INSERT INTO flag_reviews(site_id,flag,decision,by,at) VALUES(?,?,?,?,?) ON CONFLICT(site_id,flag) DO UPDATE SET decision=excluded.decision, by=excluded.by, at=excluded.at",
                          (site_id, body.flag, body.decision, user["username"], db.now()))
            db.audit(user["username"], "flag_reviewed", site=r["host"], flag=body.flag, decision=body.decision)
        refresh()
        return {"ok": True}

    @app.post("/api/sites/{site_id}/monitor")
    def monitor(site_id: int, body: Toggle, user: User):
        r = record(site_id)
        db.conn().execute("UPDATE sites SET monitored=? WHERE id=?", (body.on, site_id))
        db.audit(user["username"], "monitoring_changed", site=r["host"], on=body.on)
        return {"ok": True}

    @app.post("/api/sites/{site_id}/recapture")
    def recapture(site_id: int, user: User):
        r = record(site_id)
        if r["state"] == "trusted":
            raise HTTPException(409, "Trusted sites are not captured")
        db.audit(user["username"], "recapture_requested", site=r["host"])
        patrol.submit("scan", f"Re-check {r['host']}", site_ids=[site_id])
        return {"ok": True}

    # Operators -----------------------------------------------------------------------------------------------
    def operator_list(recs):
        groups = {}
        for r in recs:
            if r["operator_id"]:
                groups.setdefault(r["operator_id"], []).append(r)
        out = []
        for op in db.rows("SELECT * FROM operators ORDER BY id"):
            members = groups.get(op["id"])
            if members:
                out.append({**op, "label": graph.label(op["id"]), "size": len(members), "complaints": len(set().union(*(m["complaints"] for m in members))),
                            "plan": reports.plan_for(members), "members": members})
        for o in out:
            o["sites"] = [m["id"] for m in o.pop("members")]
        return out

    @app.get("/api/operators")
    def operators(_: User):
        recs, strength = pipeline.records(), config.load()["link_strength"]
        decisions = db.rows("SELECT * FROM link_decisions ORDER BY id DESC")
        links = {}
        for r in recs.values():
            for p in r["prints"]:
                if r["operator_id"] and p["current"] and strength.get(p["type"]) in ("strong", "medium"):
                    links.setdefault((r["operator_id"], p["type"], p["value"]), {"detail": p["detail"], "sites": []})["sites"].append(r["id"])
        rejected = {(d["a"], d["b"]) for d in decisions if d["kind"] == "fingerprint" and d["decision"] == "reject"}
        return {"operators": operator_list(list(recs.values())), "sites": [summary(r) for r in recs.values() if shown(r)],
                "links": [{"operator_id": o, "type": t, "value": v, "strength": strength[t], "rejected": (t, v) in rejected, **x} for (o, t, v), x in links.items() if len(x["sites"]) > 1],
                "possible": pipeline.possible_links(), "decisions": decisions, "kinds": reports.KINDS}

    @app.post("/api/operators/{operator_id}/confirm")
    def confirm(operator_id: int, body: Remarks, user: User):
        if not db.one("SELECT 1 FROM sites WHERE operator_id=?", operator_id):
            raise HTTPException(404, "Operator not found")
        with db.tx() as c:
            c.execute("UPDATE operators SET confirmed_by=?, confirmed_at=?, remarks=? WHERE id=?", (user["username"], db.now(), body.remarks, operator_id))
            db.audit(user["username"], "operator_confirmed", operator=graph.label(operator_id), remarks=body.remarks)
        refresh()
        return {"ok": True}

    @app.get("/api/links/explain")
    def explain_link(a: int, b: int, _: User):
        recs = pipeline.records()
        if a not in recs or b not in recs or a == b:
            raise HTTPException(404, "Choose two different sites")
        found = graph.explain(a, b, *pipeline.link_facts(recs, config.load()))
        return {"linked": bool(found), **(found or {"steps": [], "relies_on": []})}

    @app.post("/api/links")
    def decide_link(body: LinkDecision, user: User):
        a, b = body.a, body.b
        if body.kind == "sites":
            ids = {str(r["id"]) for r in db.rows("SELECT id FROM sites")}
            if a not in ids or b not in ids or a == b:
                raise HTTPException(404, "Site not found")
            a, b = sorted((a, b), key=int)
        elif not db.one("SELECT 1 FROM fingerprints WHERE type=? AND value=?", a, b):
            raise HTTPException(404, "Fingerprint not found")
        with db.tx() as c:
            if body.decision == "undo":
                c.execute("DELETE FROM link_decisions WHERE kind=? AND a=? AND b=?", (body.kind, a, b))
            else:
                c.execute("INSERT INTO link_decisions(kind,a,b,decision,by,at) VALUES(?,?,?,?,?,?) ON CONFLICT(kind,a,b) DO UPDATE SET decision=excluded.decision, by=excluded.by, at=excluded.at",
                          (body.kind, a, b, body.decision, user["username"], db.now()))
            db.audit(user["username"], "link_decided", kind=body.kind, a=a, b=b, decision=body.decision)
        refresh()
        return {"ok": True}

    # Notices -------------------------------------------------------------------------------------------------
    @app.get("/api/notices")
    def notices(_: User):
        out = db.rows("SELECT * FROM notices ORDER BY id DESC")
        for n in out:
            content = json.loads(n.pop("content"))
            n.update(subject=content["subject"], sites=[s["url"] for s in content["sites"]], identifiers=content["identifiers"], kind_label=content["kind"],
                     operator=graph.label(n["operator_id"]) if n["operator_id"] else None)
        return out

    @app.post("/api/notices")
    def new_notice(body: NewNotice, user: User):
        cfg, recs, handle = config.load(), pipeline.records(), None
        if body.operator_id is not None and body.step is not None:
            members = [r for r in recs.values() if r["operator_id"] == body.operator_id]
            steps = reports.plan_for(members)["steps"] if members else []
            if body.step >= len(steps):
                raise HTTPException(404, "That step is no longer in the plan. Reload the page")
            s = steps[body.step]
            kind, target, contact, identifiers, chosen = s["kind"], s["target"], s["contact"], s["identifiers"], [recs[i] for i in s["sites"]]
        elif body.site_id is not None and body.kind:
            r = record(body.site_id)
            who = "registrar" if body.kind == "registrar" else "hosting"
            if not r["intel"].get(who):
                raise HTTPException(409, f"The {'registrar' if who == 'registrar' else 'hosting provider'} of this site is not known")
            kind, target, contact = body.kind, r["intel"][who], r["intel"].get("abuse_email" if who == "registrar" else "hosting_abuse")
            identifiers, chosen = [r["host"]], [r]
        elif body.handle_type and body.handle:
            hit = db.one("SELECT COUNT(DISTINCT complaint_id) n FROM indicators WHERE type=? AND value=?", body.handle_type, body.handle)
            category = next((c for c in cfg["categories"] if c["id"] == body.category), None)
            if not hit["n"]:
                raise HTTPException(404, "That account is not in any complaint")
            if not category:
                raise HTTPException(400, "Choose the category you have verified for this account")
            kind, target, contact, identifiers, chosen = "platform", body.handle_type.title(), None, [body.handle], []
            handle = {"type": body.handle_type, "value": body.handle, "justification": category["justification"], "verified_by": user["username"], "complaints": hit["n"]}
        else:
            raise HTTPException(400, "Choose what the notice is about")
        waiting = [r["host"] for r in chosen if r["verdict"] != "fraud"]
        if waiting:
            raise HTTPException(409, f"An officer must verify these sites first: {', '.join(waiting)}")
        content = reports.notice_content(kind, target, contact, identifiers, chosen, cfg, handle)
        with db.tx() as c:
            nid = c.execute("INSERT INTO notices(operator_id,kind,target,content,by,at) VALUES(?,?,?,?,?,?)",
                            (body.operator_id, kind, target, json.dumps(content, ensure_ascii=False), user["username"], db.now())).lastrowid
            c.executemany("INSERT INTO notice_sites(notice_id,site_id) VALUES(?,?)", [(nid, r["id"]) for r in chosen])
            db.audit(user["username"], "notice_drafted", notice=nid, target=target, sites=[r["host"] for r in chosen])
        return {"id": nid}

    @app.post("/api/notices/{notice_id}/status")
    def notice_status(notice_id: int, body: NoticeStatus, user: Admin):
        with db.tx() as c:
            n = db.one("SELECT * FROM notices WHERE id=?", notice_id)
            if not n:
                raise HTTPException(404, "Notice not found")
            if (n["status"], body.status) not in (("draft", "approved"), ("approved", "issued")):
                raise HTTPException(409, f"A notice that is {n['status']} cannot become {body.status}")
            recs = pipeline.records()
            chosen = [recs[r["site_id"]] for r in db.rows("SELECT site_id FROM notice_sites WHERE notice_id=?", notice_id)]
            if changed := [r["host"] for r in chosen if r["verdict"] != "fraud"]:
                raise HTTPException(409, f"The officer's finding has changed for: {', '.join(changed)}. Draft a new notice")
            c.execute("UPDATE notices SET status=?, approved_by=?, approved_at=? WHERE id=?", (body.status, user["username"], db.now(), notice_id))
            if body.status == "issued":
                for r in chosen:
                    c.execute("INSERT OR REPLACE INTO intel_entries(type,value,status,source,reliability,reason,at) VALUES('domain',?,'actioned','VALAI notices','High',?,?)",
                              (r["host"], f"Notice {notice_id} issued to {n['target']}", db.now()))
            db.audit(user["username"], f"notice_{body.status}", notice=notice_id, target=n["target"])
        refresh()
        return {"ok": True}

    @app.get("/api/notices/{notice_id}/{kind}")
    def notice_file(notice_id: int, kind: Literal["docx", "pdf"], user: User):
        n = db.one("SELECT * FROM notices WHERE id=?", notice_id)
        if not n:
            raise HTTPException(404, "Notice not found")
        make = reports.notice_docx if kind == "docx" else reports.notice_pdf
        data = make(json.loads(n["content"]), n["status"])
        db.audit(user["username"], "notice_downloaded", notice=notice_id, format=kind, sha256=hashlib.sha256(data).hexdigest())
        media = "application/pdf" if kind == "pdf" else "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        return Response(data, media_type=media, headers={"Content-Disposition": f'attachment; filename="VALAI-notice-{notice_id}-{n["status"]}.{kind}"'})

    # Alerts, jobs, exports, evidence -------------------------------------------------------------------------
    @app.get("/api/alerts")
    def alerts(_: User):
        return db.rows("SELECT a.*, s.host FROM alerts a LEFT JOIN sites s ON s.id=a.site_id ORDER BY a.id DESC LIMIT 300")

    @app.get("/api/watch")
    def last_watch(_: User):
        """The names chosen in the last look for new sites, why, and what each visit showed."""
        last = pipeline.recall("watch_round")
        if not last:
            return None
        now = {s["host"]: s for s in db.rows("SELECT id, host, operator_id, state FROM sites WHERE origin='watch'")}
        possible = {i for x in pipeline.possible_links() for i in (x["a"], x["b"])}
        for x in last["visited"]:
            s = now.get(x["host"], {})
            x["site_id"], x["checked"] = s.get("id"), s.get("state") != "queued"
            x["operator"] = graph.label(s["operator_id"]) if s.get("operator_id") else None
            x["possible"] = s.get("id") in possible
        return {**last, "waiting": len(last["waiting"])}

    @app.get("/api/names")
    def real_names(_: User):
        """The last sample of real names. None of them was visited."""
        return pipeline.recall("real_names")

    @app.post("/api/names/try")
    def try_names(body: NameList, _: User):
        """Judge names someone typed. Nothing is saved and nothing is visited."""
        return watch.rank(dict.fromkeys((n.lower() for n in body.names), "Typed"), pipeline.chooser(pipeline.rules(lab)))

    @app.post("/api/alerts/seen")
    def alerts_seen(user: User):
        db.conn().execute("UPDATE alerts SET seen_by=? WHERE seen_by IS NULL", (user["username"],))
        return {"ok": True}

    @app.post("/api/jobs/{kind}")
    def run_job(kind: Literal["monitor", "watch", "names", "blacklists"], user: User):
        title = {"monitor": "Re-check monitored sites", "watch": "Look for new sites by known operators",
                 "names": "Read real names from a public log", "blacklists": "Update blacklists"}[kind]
        if title in patrol.waiting:
            raise HTTPException(409, "That job is already waiting")
        db.audit(user["username"], "job_started", job=title)
        patrol.submit(kind, title)
        return {"ok": True}

    @app.get("/api/export/{kind}")
    def export(kind: Literal["csv", "xlsx"], user: User):
        rows = list(reports.consolidated({i: r for i, r in pipeline.records().items() if shown(r)}, config.load()))
        data = reports.to_csv(rows) if kind == "csv" else reports.to_xlsx(rows)
        db.audit(user["username"], "records_exported", format=kind, rows=len(rows), sha256=hashlib.sha256(data).hexdigest())
        media = "text/csv" if kind == "csv" else "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        return Response(data, media_type=media, headers={"Content-Disposition": f'attachment; filename="VALAI-records.{kind}"'})

    @app.get("/api/evidence/{sha}")
    def evidence(sha: str, _: User):
        row = db.one("SELECT * FROM evidence WHERE sha256=?", sha)
        if not row or not db.evidence_path(row["sha256"]).exists():
            raise HTTPException(404, "Evidence not found")
        if row["kind"] == "screenshot":
            return FileResponse(db.evidence_path(row["sha256"]), media_type="image/png")
        # Captured page code is untrusted: hand it over as a plain-text download, never as a page.
        return FileResponse(db.evidence_path(row["sha256"]), media_type="text/plain; charset=utf-8", filename=f"{sha[:16]}.txt")

    @app.get("/api/audit")
    def audit_log(_: User):
        return db.rows("SELECT * FROM audit ORDER BY id DESC LIMIT 300")

    @app.get("/api/audit/verify")
    def verify(user: User):
        result = db.verify_integrity()
        db.audit(user["username"], "integrity_checked", ok=result["ok"])
        return result

    # Settings ------------------------------------------------------------------------------------------------
    @app.get("/api/rules")
    def get_rules(_: User):
        return config.load()

    @app.put("/api/rules")
    def put_rules(body: dict, user: Admin):
        try:
            clean = config.save(body, user["username"])
        except ValidationError as e:
            first = e.errors()[0]
            raise HTTPException(400, f"{' > '.join(str(x) for x in first['loc'])}: {first['msg']}".removeprefix(": ")) from None
        refresh()
        return clean

    @app.post("/api/rules/reset")
    def reset_rules(user: Admin):
        clean = config.save(config.DEFAULTS, user["username"])
        refresh()
        return clean

    @app.get("/api/intel")
    def intel_list(_: User):
        return {"entries": db.rows("SELECT * FROM intel_entries ORDER BY id DESC LIMIT 300"), "total": db.one("SELECT COUNT(*) n FROM intel_entries")["n"]}

    @app.post("/api/intel/import")
    def intel_import(file: UploadFile, user: Admin):
        items = ingest.intelligence(file.file.read(ingest.MAX_BYTES + 1), file.filename or "")
        with db.tx() as c:
            c.executemany("INSERT INTO intel_entries(type,value,status,source,reliability,reason,at) VALUES(:type,:value,:status,:source,:reliability,:reason,:at) "
                          "ON CONFLICT(type,value,source) DO UPDATE SET status=excluded.status, reliability=excluded.reliability, reason=excluded.reason, at=excluded.at",
                          [{**i, "at": db.now()} for i in items])
            db.audit(user["username"], "intelligence_imported", entries=len(items))
        refresh()
        return {"added": len(items)}

    # Demo ----------------------------------------------------------------------------------------------------
    if lab:
        from lab.accuracy import measure
        from lab.complaints import messy, write

        @app.get("/api/demo/accuracy")
        def demo_accuracy(_: User):
            return measure()

        @app.post("/api/demo/sheet")
        def demo_sheet(user: User):
            path = db.DATA / "ncrp_demo.xlsx"
            if not path.exists():
                write(path)
            result = pipeline.import_complaints(path.read_bytes(), path.name, user["username"], lab)
            patrol.submit("scan", f"Patrol sites from {path.name}")
            return result

        @app.post("/api/demo/messy")
        def demo_messy(user: User):
            path = db.DATA / "messy_demo.xlsx"
            if not path.exists():
                write(path, messy())
            result = pipeline.import_complaints(path.read_bytes(), path.name, user["username"], lab)
            patrol.submit("scan", f"Patrol sites from {path.name}")
            return result

        @app.post("/api/demo/launch")
        def demo_launch(user: User):
            host = lab.launch()
            if not host:
                raise HTTPException(409, "Both prepared demo sites are already online")
            db.audit(user["username"], "demo_site_launched", site=host)
            patrol.submit("watch", "Look for new sites by known operators")
            return {"host": host}

        @app.post("/api/demo/rotate")
        def demo_rotate(user: User):
            host = lab.rotate()
            row = db.one("SELECT id FROM sites WHERE host=?", host)
            if not row:
                raise HTTPException(409, "Load the demo complaints first")
            db.audit(user["username"], "demo_site_changed", site=host)
            patrol.submit("scan", f"Re-check {host}", site_ids=[row["id"]])
            return {"host": host}

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    return app


