"""Intake agent: reads the daily NCRP sheet and any intelligence list the officer imports."""

import csv
import io
import re
import zipfile
from datetime import date, datetime

from openpyxl import load_workbook

MAX_BYTES, MAX_ROWS, MAX_UNPACKED = 20_000_000, 50_000, 300_000_000
# First matching header wins; headers are compared in lower case.
COLUMNS = {
    "narrative": r"additional info|narrative|description|crime details|complaint details",
    "ref": r"acknowledg|complaint (id|no|number)|\backn?\b|reference",
    "date": r"\bdate\b", "category": r"^category|crime category", "district": r"district|police station",
    "amount": r"amount|loss", "own_phone": r"complainant.*(mobile|phone)|victim.*(mobile|phone)",
}
SUSPECT = re.compile(r"suspect|accused|fraudster", re.IGNORECASE)


class BadFile(ValueError):
    """The upload cannot be used; the message is shown to the officer."""


def cell(value):
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.date().isoformat() if value.time() == datetime.min.time() else value.isoformat(sep=" ")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def table(content, filename):
    """Return the sheet as rows of text."""
    if len(content) > MAX_BYTES:
        raise BadFile("The file is larger than 20 MB")
    if filename.lower().endswith((".xlsx", ".xlsm")):
        try:
            if sum(i.file_size for i in zipfile.ZipFile(io.BytesIO(content)).infolist()) > MAX_UNPACKED:
                raise BadFile("The workbook is too large when unpacked")
            book = load_workbook(io.BytesIO(content), read_only=True, data_only=True)
        except BadFile:
            raise
        except Exception:
            raise BadFile("This is not a readable XLSX workbook") from None
        source = book.worksheets[0].iter_rows(values_only=True)
    elif filename.lower().endswith(".csv"):
        for encoding in ("utf-8-sig", "utf-16", "cp1252"):
            if encoding == "utf-16" and content[:2] not in (b"\xff\xfe", b"\xfe\xff"):
                continue
            try:
                text = content.decode(encoding)
                break
            except UnicodeDecodeError:
                continue
        else:
            raise BadFile("The CSV text encoding is not recognised. Save it as UTF-8")
        csv.field_size_limit(1_000_000)
        source = csv.reader(io.StringIO(text, newline=""))
    else:
        raise BadFile("Use an XLSX or CSV file")
    out = []
    try:
        for row in source:
            out.append([cell(v) for v in row])
            if len(out) > MAX_ROWS:
                raise BadFile(f"The sheet has more than {MAX_ROWS} rows")
    except csv.Error as e:
        raise BadFile(f"The CSV cannot be read: {e}") from None
    return out


def complaints(content, filename):
    """Return complaint dicts. Row numbers match the sheet, so every fact can be traced back."""
    data = table(content, filename)
    for start, header in enumerate(data[:15]):
        columns = {}
        for i, title in enumerate(header):
            for key, pattern in COLUMNS.items():
                if key not in columns and not SUSPECT.search(title) and re.search(pattern, title, re.IGNORECASE):
                    columns[key] = i
                    break
        if "narrative" in columns and "ref" in columns:
            break
    else:
        raise BadFile("No header row with a complaint number and a 'Crime Additional Information' column was found")
    suspects = [(i, t) for i, t in enumerate(header) if SUSPECT.search(t)]

    out, seen = [], set()
    for number, row in enumerate(data[start + 1:], start + 2):
        get = lambda key: row[columns[key]] if key in columns and columns[key] < len(row) else ""  # noqa: B023
        details = [(t, row[i]) for i, t in suspects if i < len(row) and row[i]]
        if not get("narrative") and not details:
            continue
        ref = get("ref") or f"{filename} row {number}"
        if ref in seen:
            continue
        seen.add(ref)
        # Suspect columns are added as labelled lines, so a bare number keeps its meaning.
        extra = "\n".join(f"{t}: {v}" for t, v in details)
        out.append({"row": number, "ref": ref, "narrative": "\n".join(filter(None, [get("narrative"), extra])),
                    "own_phone": get("own_phone"), **{k: get(k) for k in ("date", "category", "district", "amount")}})
    if not out:
        raise BadFile("The sheet has no complaint rows")
    return out


STATUSES = ("blacklisted", "reported", "monitoring", "actioned", "whitelisted")


def intelligence(content, filename):
    """Read an intelligence list with columns: type, value, status, source, reliability, reason."""
    data = table(content, filename)
    if not data:
        raise BadFile("The file is empty")
    header = [h.lower() for h in data[0]]
    if missing := {"value", "status", "source"} - set(header):
        raise BadFile(f"Missing columns: {', '.join(sorted(missing))}")
    out = []
    for number, row in enumerate(data[1:], 2):
        r = dict(zip(header, row, strict=False))
        if not r.get("value"):
            continue
        status = r.get("status", "").lower()
        if status not in STATUSES:
            raise BadFile(f"Row {number}: status must be one of {', '.join(STATUSES)}")
        out.append({"type": (r.get("type") or "domain").lower(), "value": r["value"].lower().removeprefix("www."), "status": status,
                    "source": r.get("source") or "Internal", "reliability": (r.get("reliability") or "Medium").title(),
                    "reason": r.get("reason", "")})
    if not out:
        raise BadFile("The file has no entries")
    return out
