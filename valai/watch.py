"""Chooses which newly seen websites to visit first. It judges by the name alone, before any site is opened.

A clue in a name is a reason to look, never evidence: the visit decides whether a site matches a known operator.
"""

import re
from collections import Counter

from .extract import lookalike, skeleton, split_site

IMITATION, TOPIC, HABIT = 5, 2, 1  # how much each kind of clue counts
MAX_TOPIC_WORDS = 2  # a name stuffed with scam words must not outrank an imitation
WHOLE_WORD_ONLY = 3  # "emi" must stand alone, or "emirates" would match
MIN_HABIT_WORD = 4


def _label(domain: str) -> str:
    return domain.split(".")[0].lower()


def _words(domain: str) -> list[str]:
    return re.findall(r"[a-z]+", _label(domain))


def _stem(domain: str) -> str:
    """The name without numbers and hyphens, so quickrupee-1 and quickrupee-7 are the same."""
    return skeleton(re.sub(r"\d", "", _label(domain)))


def _uses(word: str, words: list[str]) -> bool:
    """True when word is one of words, or starts or ends one: "loan" is in "quickloan" but not in "sloane"."""
    if len(word) <= WHOLE_WORD_ONLY:
        return word in words
    return any(w.startswith(word) or w.endswith(word) for w in words)


class Chooser:
    """Compares new names with protected names, scam topics and the sites of known operators."""

    def __init__(self, cfg: dict, operator_domains: list[str]):
        self.protected = [d for b in cfg["protected_brands"] for d in b["domains"]]
        self.known = {_stem(d): d for d in operator_domains if len(_stem(d)) > 4}
        keywords = [k.lower() for c in cfg["categories"] for k in c["keywords"] if re.fullmatch(r"[a-zA-Z -]+", k)]
        self.topics = {k for k in keywords if k.isalpha() and len(k) >= WHOLE_WORD_ONLY}
        self.phrases = {re.sub("[ -]", "", k): k for k in keywords if not k.isalpha()}
        seen = Counter(w for d in set(operator_domains) for w in set(_words(d)))
        self.habits = {w for w, n in seen.items() if n > 1 and len(w) >= MIN_HABIT_WORD}

    def _topic_words(self, words: list[str]) -> list[str]:
        joined = "".join(words)
        return sorted({t for t in self.topics if _uses(t, words)} | {k for p, k in self.phrases.items() if p in joined})

    def judge(self, host: str) -> tuple[int, list[str]]:
        """Score one name, with a plain reason for each clue."""
        domain, score, reasons = split_site(host) or host, 0, []
        if like := lookalike(domain if domain in self.protected else f"{_label(domain)}.com", self.protected):
            score += IMITATION
            reasons.append(f"Resembles {like[0]}: {like[1]}")
        if (twin := self.known.get(_stem(domain))) and twin != domain:
            score += IMITATION
            reasons.append(f"Almost the same name as {twin}, a site of a known operator")
        words = _words(domain)
        if topics := self._topic_words(words):
            score += TOPIC * min(len(topics), MAX_TOPIC_WORDS)
            reasons.append(f"Word common in scams: {', '.join(topics)}")
        if habits := sorted(self.habits & set(words)):
            score += HABIT
            reasons.append(f"Word used by known operators: {', '.join(habits)}")
        return score, reasons


def choose(names: dict[str, str], limit: int, chooser: Chooser) -> tuple[list[dict], list[dict]]:
    """Pick up to limit names to visit. names: host -> where it was listed.

    Returns (visit, waiting). Names without any clue only fill places left over, and are not kept waiting.
    One website address gets one place per round, so a flood of subdomains cannot use up the visits.
    """
    judged = [{"host": h, "source": s, "score": score, "reasons": reasons}
              for h, s in names.items() for score, reasons in [chooser.judge(h)]]
    judged.sort(key=lambda x: -x["score"])  # stable: equal names keep the order of the list
    visit, waiting, domains = [], [], set()
    for x in judged:
        domain = split_site(x["host"])
        if len(visit) < limit and domain not in domains:
            domains.add(domain)
            visit.append(x)
        elif x["score"]:
            waiting.append(x)
    return visit, waiting
