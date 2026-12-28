"""Undoes the ways people write a web address or UPI ID in a complaint: "rapidcash dot com", "name @ okaxis".

A name written as several words is never guessed. "quick rupee dot com" could mean quickrupee.com, quick-rupee.com or
rupee.com, and visiting the wrong one could accuse an innocent site. Those are left for an officer to settle.
"""

import re
import unicodedata

CHAR = r"A-Za-z0-9\u0b80-\u0bff"  # letters and digits, including Tamil with its vowel signs
_END = rf"(?![{CHAR}@])"
_WORD = rf"(?!(?:dot|புள்ளி|டாட்){_END})[{CHAR}-]+"
_DOT = r"(?:[ \t]*(?:புள்ளி|டாட்)[ \t]*|[ \t]+dot[ \t]*)"
_TAMIL_ENDINGS = {"காம்": "com", "இன்": "in", "நெட்": "net", "ஆர்க்": "org", "கோ": "co", "எக்ஸாம்பிள்": "example"}
_LONG_ENDINGS = r"com|co\.in|net|org|online|site|xyz|info|shop|top|app|live|club|store|example"
_ENDINGS = rf"(?:co|கோ){_DOT}(?:in|இன்)|{_LONG_ENDINGS}|in|co|{'|'.join(_TAMIL_ENDINGS)}"

# Up to four words, a written-out or misplaced dot, and an ending. Fewer endings are allowed where the dot could
# also be ordinary punctuation, so "I paid. In June" is not a website.
SPELLED = re.compile(
    rf"(?<![{CHAR}.@-])(?P<words>(?:{_WORD}[ \t]+){{0,3}}{_WORD})"
    rf"(?:{_DOT}(?P<a>{_ENDINGS})|[ \t]+\.[ \t]?(?P<b>{_LONG_ENDINGS})|\.[ \t]+(?P<c>com|co\.in|xyz)|,(?P<d>com|co\.in|net|org|xyz)){_END}",
    re.IGNORECASE)
_WWW = re.compile(rf"\bwww[ \t.]+((?:[a-z0-9-]+[ \t]+){{0,2}}[a-z0-9-]+)[ \t]+(com|net|org|xyz|example){_END}", re.IGNORECASE)
_EMAIL = re.compile(rf"(?<![a-z0-9._-])([a-z0-9._-]{{1,64}})[ \t]+at[ \t]+(gmail|yahoo|outlook|hotmail|rediffmail)(?:[ \t]+dot[ \t]+|\.)com{_END}", re.IGNORECASE)

# Words that come before a website name and are not part of it.
_PLACE = {
    "website", "websites", "site", "link", "url", "page", "app", "web", "portal", "www", "at", "on", "named",
    "called", "opened", "visited",
}
_BEFORE = _PLACE | {
    "a", "an", "the", "in", "to", "of", "for", "from", "by", "with", "via", "and", "or", "but", "is", "was", "are",
    "were", "be", "this", "that", "it", "its", "name", "address", "visit", "open", "see", "saw", "applied",
    "apply", "registered", "register", "paid", "through", "using", "used", "said", "told", "they", "he", "she",
    "we", "i", "me", "us", "as", "into", "then", "when", "there", "here", "near", "whatsapp", "facebook",
    "instagram", "telegram", "google", "chrome", "sms", "message", "clicked", "login", "logged", "checked", "la",
    "ku", "nu", "oru", "indha", "antha", "naan", "avanga", "illa", "panam", "pannen", "kattinen",
}
_BEFORE_TAMIL = {"நான்", "என்ற", "ஒரு", "இந்த", "அந்த", "இணையதளம்", "தளம்", "இணையதளத்தில்", "தளத்தில்", "பணம்"}

# UPI endings, needed because "@ shop" or "at sbi" is usually ordinary text.
_UPI_CODES = r"ok[a-z]{3,12}|ybl|ibl|axl|apl|pt(?:yes|sbi|axis|hdfc)"
_UPI = re.compile(
    rf"(?<![\w.@-])(?P<name>(?=[a-z0-9._-]*[a-z]|\d{{10}})[a-z0-9][a-z0-9._-]{{1,99}})"
    rf"(?:[ \t]*@[ \t]*(?P<a>{_UPI_CODES}|paytm|upi|yapl|sbi|icici|hdfcbank|axisbank|kotak)|[ \t]+at[ \t]+(?P<b>{_UPI_CODES}))(?![\w@]|\.\w)",
    re.IGNORECASE)
_NOT_UPI = _BEFORE | {"gpay", "phonepe", "paytm", "upi", "id", "money", "amount"}


def _is_tamil(word: str) -> bool:
    return bool(re.search(r"[\u0b80-\u0bff]", word))


def site_name(m: re.Match) -> tuple[str, bool, int] | None:
    """Read a SPELLED match as (address, certain, where the name starts), or None when it names no website."""
    words = [(w[0], w.start() + m.start("words")) for w in re.finditer(_WORD, m["words"])]
    plain = [w.lower() for w, _ in words]
    outside = lambda w: w in _BEFORE or w in _BEFORE_TAMIL
    first, last = len(words) - 1, plain[-1]
    if outside(last) and not (last in _PLACE and first and not outside(plain[-2])):
        return None
    if "-" not in last:  # a hyphenated name is already complete
        while first and len(words) - first < 3 and not outside(plain[first - 1]) and _is_tamil(plain[first - 1]) == _is_tamil(last):
            first -= 1
    ending = re.sub(rf"{_DOT}", ".", (m["a"] or m["b"] or m["c"] or m["d"]).lower())
    ending = ".".join(_TAMIL_ENDINGS.get(part, part) for part in ending.split("."))
    certain = first == len(words) - 1 and not _is_tamil(last)
    if ending == "in" and re.search(r"dot[ \t]*in$", m[0], re.IGNORECASE) and first and "-" not in last and plain[first - 1] not in _PLACE:
        certain = False  # "saw a red dot in the message"
    return "".join(plain[first:]).strip("-") + "." + ending, certain, words[first][1]


def refang(text: str) -> str:
    """Restore addresses that can be read with certainty. Unclear names stay as written."""
    text = "".join(str(unicodedata.decimal(c)) if c > "\x7f" and c.isdecimal() else c for c in text)
    text = re.sub(r"\bhxxp", "http", text, flags=re.IGNORECASE)
    text = re.sub(r"(\s{0,3})(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))(\s{0,3})", lambda m: " dot " if m[1] or m[2] else ".", text, flags=re.IGNORECASE)
    text = _EMAIL.sub(r"\1@\2.com", text)
    text = _UPI.sub(lambda m: m[0] if m["name"].lower() in _NOT_UPI else f"{m['name']}@{m['a'] or m['b']}", text)
    text = _WWW.sub(r"www: \1 .\2", text)

    def join(m):
        name = site_name(m)
        return text[m.start(): name[2]] + name[0] if name and name[1] else m[0]
    return SPELLED.sub(join, text)
