"""Rules the Cyber Crime Wing can edit. Defaults live in rules.json; saved changes live in the database."""

import copy
import ipaddress
import json
import re
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import db

DEFAULTS = json.loads((Path(__file__).parent / "rules.json").read_text(encoding="utf-8"))
Weight = Field(ge=0, le=100)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Levels(Strict):
    medium: int = Field(ge=1, le=99)
    high: int = Field(ge=1, le=99)
    critical: int = Field(ge=1, le=100)

    @model_validator(mode="after")
    def ordered(self):
        if not self.medium < self.high < self.critical:
            raise ValueError("Levels must rise: medium, then high, then critical")
        return self


class Flag(Strict):
    group: Literal["domain", "content", "payment", "intelligence"]
    label: str = Field(min_length=1, max_length=200)
    weight: int = Weight


class KeywordFlag(Flag):
    id: str = Field(pattern=r"^k_[a-z0-9_]{1,40}$")
    patterns: list[str] = Field(min_length=1, max_length=50)

    @field_validator("patterns")
    @classmethod
    def compiles(cls, value):
        for p in value:
            try:
                re.compile(p)
            except re.error as e:
                raise ValueError(f"Pattern '{p}' is not valid: {e}") from None
        return value


class Category(Strict):
    id: str = Field(pattern=r"^[a-z0-9_]{1,40}$")
    label: str = Field(min_length=1, max_length=120)
    fraud_type: str = Field(min_length=1, max_length=120)
    keywords: list[str]
    justification: str = Field(min_length=1, max_length=600)
    phishing: bool = False
    bank_like: bool = False


class Brand(Strict):
    name: str = Field(min_length=2, max_length=100)
    domains: list[str] = Field(min_length=1)


class Feed(Strict):
    name: str = Field(min_length=1, max_length=100)
    url: str
    format: Literal["list", "crtsh"] = "list"
    enabled: bool = True


class BlacklistSource(Strict):
    name: str = Field(min_length=1, max_length=100)
    url: str = Field(pattern=r"^https://")
    reliability: Literal["High", "Medium", "Low"]
    reason: str = Field(max_length=200)
    enabled: bool


class Watch(Strict):
    interval_hours: int = Field(ge=1, le=720)
    max_new_domains: int = Field(ge=1, le=500)
    lookalikes: bool
    feeds: list[Feed]


class Monitor(Strict):
    interval_hours: int = Field(ge=1, le=720)


class LLM(Strict):
    enabled: bool
    url: str
    model: str = ""

    @field_validator("url")
    @classmethod
    def local_only(cls, value):
        """Complaint text must never leave the machine, so only a loopback model server is accepted."""
        u = urlsplit(value)
        try:
            local = u.hostname == "localhost" or ipaddress.ip_address(u.hostname or "").is_loopback
        except ValueError:
            local = False
        if u.scheme != "http" or not local:
            raise ValueError("The AI model must run on this computer (http://127.0.0.1:port/v1)")
        return value.rstrip("/")


class Notice(Strict):
    office: str
    address: str
    contact: str
    takedown_basis: str
    information_basis: str
    offences: str
    time_limit: str


class Rules(Strict):
    levels: Levels
    flags: dict[str, Flag]
    keyword_flags: list[KeywordFlag]
    categories: list[Category]
    gateways: dict[str, str]
    protected_brands: list[Brand]
    whitelist: list[str]
    link_strength: dict[str, Literal["strong", "medium", "weak", "ignore"]]
    watch: Watch
    monitor: Monitor
    blacklist_sources: list[BlacklistSource]
    internet: bool
    new_domain_days: int = Field(ge=1, le=3650)
    llm: LLM
    notice: Notice

    @model_validator(mode="after")
    def complete(self):
        if missing := set(DEFAULTS["flags"]) ^ set(self.flags):
            raise ValueError(f"Built-in red flags cannot be added or removed: {', '.join(sorted(missing))}")
        for what, ids in (("keyword flag", [k.id for k in self.keyword_flags]), ("category", [c.id for c in self.categories])):
            if len(ids) != len(set(ids)):
                raise ValueError(f"Two entries use the same {what} id")
        if "other" not in {c.id for c in self.categories}:
            raise ValueError("The 'other' category is required")
        return self


def load():
    row = db.one("SELECT value FROM config WHERE key='rules'")
    return json.loads(row["value"]) if row else copy.deepcopy(DEFAULTS)


def save(data, actor):
    """Validate, store and log a full set of rules."""
    clean = Rules.model_validate(data).model_dump()
    old = load()
    changed = sorted(k for k in clean if clean[k] != old.get(k))
    with db.tx() as c:
        c.execute("INSERT INTO config(key,value) VALUES('rules',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (json.dumps(clean, ensure_ascii=False),))
        db.audit(actor, "rules_changed", sections=changed)
    return clean
