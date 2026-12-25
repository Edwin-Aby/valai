"""Notice drafter and exports. Everything produced here is a draft; the application never sends anything."""

import csv
import io
import json
import re
from datetime import datetime, timedelta, timezone
from html import escape

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Pt
from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Font
from playwright.sync_api import sync_playwright

from . import capture, db, graph

KINDS = {"gateway": "Payment gateway", "upi": "UPI service provider", "bank": "Bank", "hosting": "Hosting provider",
         "registrar": "Domain registrar", "platform": "Social media or messaging platform"}
MONEY = ("gateway", "upi", "bank")
FIELDS = ["Complaint ID", "URL", "Final URL", "Domain", "Website Type", "Fraud Type", "Blacklist Status", "Blacklist Source", "Domain Age (days)",
          "Hosting/IP", "Registrar", "Operator", "Payment Mode", "Payment Gateway", "Anonymous Transfer", "Suspicious Payment Indicator",
          "Payment Red Flags", "Payment Risk %", "Website Red Flags", "Red-Flag Percentage", "Risk Score %", "Risk Level", "AI Confidence %",
          "Evidence Available", "Screenshot SHA-256", "Human Verification", "Verified Type", "Reviewer Remarks", "Action Recommended", "Date/Time"]


IST = timezone(timedelta(hours=5, minutes=30))


def ist(stamp: str) -> str:
    """A stored UTC time as an officer in India reads it. Text that is not a time passes through."""
    try:
        return datetime.fromisoformat(stamp).astimezone(IST).strftime("%d %b %Y, %H:%M:%S IST")
    except ValueError:
        return stamp


def plural(n: int, noun: str) -> str:
    return f"{n} {noun}{'' if n == 1 else 's'}"


def routes(record):
    """Payment routes on a site, in the form the takedown planner needs."""
    pay, out = record["payment"], []
    for provider, keys in pay["gateways"].items():
        out += [{"kind": "gateway", "provider": provider, "value": k} for k in keys or [f"checkout on {record['host']}"]]
    out += [{"kind": "gateway", "provider": x["domain"], "value": x["href"]} for x in pay["links"] if x["known"]]
    out += [{"kind": "upi", "provider": "UPI provider for @" + v.split("@")[1], "value": v} for v in pay["upi"]]
    out += [{"kind": "bank", "provider": f"Bank with IFSC {a['ifsc'][:4]}" if a["ifsc"] else f"Bank holding {a['number']}", "value": a["number"]} for a in pay["accounts"]]
    out += [{"kind": "crypto", "provider": None, "value": v} for v in pay["crypto"]]
    if "Gift card/voucher" in pay["modes"]:
        out.append({"kind": "gift card", "provider": None, "value": "gift card"})
    return out


def plan_for(records):
    """Takedown plan for an operator's sites, leaving out any the officer cleared."""
    return graph.plan([{
        "id": r["id"], "host": r["host"], "registrar": r["intel"].get("registrar"), "registrar_contact": r["intel"].get("abuse_email"),
        "hosting": r["intel"].get("hosting"), "hosting_contact": r["intel"].get("hosting_abuse"), "routes": routes(r),
        "credentials": bool(r["assessment"] and json.loads(r["assessment"])["credentials"]),
    } for r in records if r["verdict"] != "benign"])


def verified_category(record, cfg):
    """The category an officer confirmed, or None. Notices use only this, never the AI suggestion."""
    if record["verdict"] != "fraud":
        return None
    by_id = {c["id"]: c for c in cfg["categories"]}
    return by_id.get(record["review"]["category"], by_id["other"])


def notice_content(kind, target, contact, identifiers, records, cfg, handle=None):
    """Build the text of a notice from human-verified facts."""
    n, today = cfg["notice"], datetime.now().astimezone().strftime("%d %B %Y")
    sites = []
    for r in records:
        c, page = verified_category(r, cfg), r["facts"]["pages"][0] if r["facts"] else {}
        flags = [f for f in json.loads(r["assessment"])["flags"] if f["state"] == "hit" and f["review"] != "rejected" and f["weight"]]
        sites.append({"url": r["url"], "final_url": page.get("final_url", r["url"]), "category": c["label"], "justification": c["justification"],
                      "captured": page.get("at", "Not captured"), "sha256": page.get("screenshot"), "ip": r["intel"].get("ip"),
                      "verified_by": r["review"]["by"], "verified_at": r["review"]["at"], "complaints": len(r["complaints"]),
                      "reasons": [f"{f['label']}: {f['reason']}" for f in sorted(flags, key=lambda f: -f["weight"])[:4]]})
    subject = handle["value"] if handle else plural(len(sites), "fraudulent website")
    body = [(f"This office is examining complaints of online fraud received through the National Cyber Crime Reporting Portal. "
            f"The {'account' if handle else 'website' if len(sites) == 1 else 'websites'} listed below {'was' if handle or len(sites) == 1 else 'were'} examined by an officer and found to be used for the purpose stated against each.")]
    asks = []
    if kind in MONEY:
        body.append("The payment identifiers listed below, which your organisation services, are published on these websites to receive money from victims: "
                    + ", ".join(identifiers) + ".")
        asks.append(f"Under {n['information_basis']}, provide the account holder's name, KYC record, contact details, settlement account and transaction "
                    "statement for each identifier, and preserve all related records.")
        asks.append(f"Under {n['takedown_basis']}, disable the merchant link or payment identifier so that it can no longer be used on the listed websites.")
    else:
        action = {"registrar": "suspend the listed domain names", "hosting": "disable access to the listed websites on your servers",
                  "platform": "disable access to the listed account"}[kind]
        asks.append(f"Under {n['takedown_basis']}, {action} within {n['time_limit']}, without damaging the evidence in any manner.")
        asks.append(f"Under {n['information_basis']}, provide and preserve the customer's registration details, payment records and access logs.")
    asks.append("Confirm the action taken in writing to the contact below.")
    return {"subject": f"Notice regarding {subject}", "date": today, "kind": KINDS[kind], "target": target, "contact": contact,
            "identifiers": identifiers, "body": body, "asks": asks, "sites": sites, "handle": handle, "offences": n["offences"],
            "office": n["office"], "address": n["address"], "office_contact": n["contact"]}


CHECKS = ["The listed facts match the evidence.", "The legal provisions and time limit are current and apply to this recipient.",
          "The signatory is specially authorised to issue this notice under the IT Rules, 2021.",
          "Any freeze of a bank account is handled separately, under the procedure the courts require."]


def notice_docx(content, status):
    doc = Document()
    doc.styles["Normal"].font.name, doc.styles["Normal"].font.size = "Calibri", Pt(11)
    if status == "draft":
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.add_run("DRAFT FOR OFFICER REVIEW. NOT ISSUED").bold = True
    doc.add_heading(content["office"], 1)
    doc.add_paragraph(f"{content['address']}\nDate: {content['date']}\nReference: [case or CSR number]")
    doc.add_paragraph(f"To\nThe Grievance/Nodal Officer\n{content['target']}\n({content['kind']})" + (f"\n{content['contact']}" if content["contact"] else ""))
    doc.add_paragraph().add_run(f"Subject: {content['subject']}").bold = True
    for text in content["body"]:
        doc.add_paragraph(text)
    if content["handle"]:
        doc.add_paragraph(f"Account: {content['handle']['value']} ({content['handle']['type']}). It {content['handle']['justification']}. "
                          f"Verified by {content['handle']['verified_by']}. Named in {plural(content['handle']['complaints'], 'complaint')}.")
    if content["sites"]:
        table = doc.add_table(rows=1, cols=4)
        table.style = "Table Grid"
        for c, title in zip(table.rows[0].cells, ("URL", "Verified finding", "Captured", "Main grounds"), strict=True):
            c.paragraphs[0].add_run(title).bold = True
        for s in content["sites"]:
            values = (s["url"], f"{s['category']}. The site {s['justification']}.", ist(s["captured"]), "\n".join(s["reasons"]))
            for c, v in zip(table.add_row().cells, values, strict=True):
                c.text = xml_safe(v)
    doc.add_paragraph()
    doc.add_paragraph(f"The acts described appear to be offences under {content['offences']}.")
    doc.add_paragraph("You are requested to:")
    for ask in content["asks"]:
        doc.add_paragraph(ask, style="List Number")
    doc.add_paragraph(f"\n\n[Name, rank and signature of the authorised officer]\n{content['office']}\n{content['office_contact']}")
    if content["sites"]:
        doc.add_heading("Annexure: evidence record", 2)
        for s in content["sites"]:
            doc.add_paragraph(f"{s['url']}\nFinal URL: {s['final_url']}\nIP address: {s['ip'] or 'not available'}\nScreenshot SHA-256: {s['sha256'] or 'no screenshot'}\n"
                              f"Verified by {s['verified_by']} at {ist(s['verified_at'])}")
    if status == "draft":
        doc.add_heading("Before issue, confirm that:", 2)
        for c in CHECKS:
            doc.add_paragraph(c, style="List Bullet")
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


def notice_html(content, status):
    e = lambda v: escape(str(v)).replace("\n", "<br>")
    parts = [("<!doctype html><meta charset=utf-8><style>@page{size:A4;margin:20mm}body{font:11pt/1.5 'Segoe UI','Nirmala UI',sans-serif;color:#111}"
             "h1{font-size:15pt;margin:0}h2{font-size:12pt;margin-top:22px}table{border-collapse:collapse;width:100%;font-size:9pt}td,th{border:1px solid #666;padding:5px;"
             "text-align:left;vertical-align:top;overflow-wrap:anywhere}tr{break-inside:avoid}.d{text-align:center;border:1.5px solid #a00;color:#a00;font-weight:700;padding:5px;margin-bottom:16px}"
             ".s{margin-top:50px}.ev{font-size:9pt;overflow-wrap:anywhere;break-inside:avoid}</style>")]
    if status == "draft":
        parts.append("<div class=d>DRAFT FOR OFFICER REVIEW. NOT ISSUED</div>")
    parts.append(f"<h1>{e(content['office'])}</h1><p>{e(content['address'])}<br>Date: {e(content['date'])}<br>Reference: [case or CSR number]</p>"
                 f"<p>To<br>The Grievance/Nodal Officer<br>{e(content['target'])}<br>({e(content['kind'])})" + (f"<br>{e(content['contact'])}" if content["contact"] else "")
                 + f"</p><p><b>Subject: {e(content['subject'])}</b></p>" + "".join(f"<p>{e(t)}</p>" for t in content["body"]))
    if h := content["handle"]:
        parts.append(f"<p>Account: <b>{e(h['value'])}</b> ({e(h['type'])}). It {e(h['justification'])}. Verified by {e(h['verified_by'])}. Named in {plural(h['complaints'], 'complaint')}.</p>")
    if content["sites"]:
        parts.append("<table><tr><th style='width:24%'>URL<th style='width:24%'>Verified finding<th style='width:13%'>Captured<th>Main grounds</tr>" + "".join(
            f"<tr><td>{e(s['url'])}<td>{e(s['category'])}. The site {e(s['justification'])}.<td>{e(ist(s['captured']))}<td>{'<br>'.join(e(r) for r in s['reasons'])}</tr>" for s in content["sites"]) + "</table>")
    parts.append(f"<p>The acts described appear to be offences under {e(content['offences'])}.</p><p>You are requested to:</p><ol>" + "".join(f"<li>{e(a)}</li>" for a in content["asks"])
                 + f"</ol><p class=s>[Name, rank and signature of the authorised officer]<br>{e(content['office'])}<br>{e(content['office_contact'])}</p>")
    if content["sites"]:
        parts.append("<h2>Annexure: evidence record</h2>" + "".join(
            f"<p class=ev><b>{e(s['url'])}</b><br>Final URL: {e(s['final_url'])}<br>IP address: {e(s['ip'] or 'not available')}<br>Screenshot SHA-256: {e(s['sha256'] or 'no screenshot')}"
            f"<br>Verified by {e(s['verified_by'])} at {e(ist(s['verified_at']))}</p>" for s in content["sites"]))
    if status == "draft":
        parts.append("<h2>Before issue, confirm that:</h2><ul>" + "".join(f"<li>{e(c)}</li>" for c in CHECKS) + "</ul>")
    return "".join(parts)


def notice_pdf(content, status):
    with sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            page = browser.new_page(java_script_enabled=False)
            page.set_content(notice_html(content, status))
            return page.pdf(format="A4", print_background=True)
        finally:
            browser.close()


# Exports -----------------------------------------------------------------------------------------------------
def action(a, verdict, review):
    """Recommended next step for one site."""
    if verdict == "benign":
        return "None"
    if verdict == "fraud":
        return "Notice"
    if review and review["decision"] == "reject":
        return "Monitor"
    return {"Critical": "Verify, then notice", "High": "Verify", "Medium": "Monitor"}.get(a["level"], "Other")


def verification(record):
    review = record["review"]
    if not review or review["decision"] == "further":
        return "Pending"
    return "Confirmed" if record["verdict"] == "fraud" else "Rejected"


def consolidated(records, cfg):
    """One row per complaint and website, with every field Section C of the problem statement lists."""
    refs = {c["id"]: c["ref"] for c in db.rows("SELECT id, ref FROM complaints")}
    named = {}
    for i in db.rows("SELECT DISTINCT site_id, complaint_id FROM indicators WHERE site_id IS NOT NULL"):
        named.setdefault(i["site_id"], []).append(refs[i["complaint_id"]])
    yes = lambda v: "Yes" if v else "No"
    for r in records.values():
        if not r["assessment"]:
            continue
        a = json.loads(r["assessment"])
        page = r["facts"]["pages"][0] if r["facts"] else {}
        hits = [f for f in a["flags"] if f["state"] == "hit" and f["review"] != "rejected"]
        category = verified_category(r, cfg)
        for ref in named.get(r["id"], [""]):
            yield [ref or f"None ({r['origin']})", r["url"], page.get("final_url", ""), r["domain"], a["category"]["label"], a["category"]["fraud_type"],
                   {"Not Found": "No", "Unknown": "Unknown"}.get(a["blacklist"], "Yes") if a["blacklist"] in ("Not Found", "Unknown", "Confirmed Blacklisted") else a["blacklist"],
                   ", ".join(a["blacklist_sources"]), "" if a["age_days"] is None else a["age_days"],
                   " / ".join(filter(None, [r["intel"].get("hosting"), r["intel"].get("ip")])), r["intel"].get("registrar") or "",
                   f"Operator {graph.label(r['operator_id'])}" if r["operator_id"] else "", ", ".join(a["payment"]["modes"]), ", ".join(a["payment"]["gateways"]),
                   yes(a["payment"]["anonymous"]), yes(a["payment"]["suspicious"]), "; ".join(f["label"] for f in hits if f["group"] == "payment"), a["payment"]["risk"],
                   "; ".join(f["label"] for f in hits if f["group"] != "payment"), a["flag_percent"], a["risk"], a["level"], a["category"]["confidence"],
                   yes(page.get("screenshot")), page.get("screenshot", ""), verification(r), category["label"] if category else "",
                   r["review"]["remarks"] if r["review"] else "", action(a, r["verdict"], r["review"]),
                   page.get("at", "") + ("" if not r["facts"] or r["facts"]["outcome"] == "ok" else f" ({capture.OUTCOMES[r['facts']['outcome']]})")]


def xml_safe(value):
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", str(value))


def to_csv(rows):
    """CSV with a BOM for Excel. Cells that could run as formulas are quoted as text."""
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(FIELDS)
    for row in rows:
        w.writerow(["'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" and v else v for v in row])
    return out.getvalue().encode("utf-8-sig")


def to_xlsx(rows):
    book = Workbook(write_only=True)
    sheet = book.create_sheet("VALAI records")
    sheet.freeze_panes = "A2"

    def cell(value, bold=False):
        c = WriteOnlyCell(sheet, value=xml_safe(value)[:32000] if isinstance(value, str) else value)
        if isinstance(value, str):
            c.data_type = "s"  # never a formula
        if bold:
            c.font = Font(bold=True)
        return c

    sheet.append([cell(f, True) for f in FIELDS])
    for row in rows:
        sheet.append([cell(v) for v in row])
    out = io.BytesIO()
    book.save(out)
    return out.getvalue()
