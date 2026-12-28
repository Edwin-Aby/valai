"""Measures how well VALAI reads messy complaints, on invented text where the right answer is known.

Run: python -m lab.reading

PRACTICE cases were used while improving the reader. EXAM cases were written before that work and no rule was changed
to suit them afterwards, so they are the fairer test. Even so, one author wrote both sets and the reader, and had seen
which exam cases the old version failed. Neither set shows the accuracy on real complaints.
"""

from valai.extract import extract

UNCLEAR = "unclear_site"
Case = tuple[str, set[tuple[str, str]]]

PRACTICE: list[Case] = [
    ("I applied on quick rupee dot com and paid 1999.", {("domain", "quickrupee.com")}),
    ("quick rupee dot com la loan apply pannen, panam pochu.", {("domain", "quickrupee.com")}),
    ("They told me to open the website rapidcash dot com and pay.", {("domain", "rapidcash.com")}),
    ("குயிக்ரூபி டாட் காம் தளத்தில் பணம் கட்டினேன்.", {("domain", "quickrupee.com")}),
    ("rapidcash புள்ளி கோ புள்ளி இன் தளத்தில் கட்டினேன்.", {("domain", "rapidcash.co.in")}),
    ("Paid money in rapidcash,com yesterday.", {("domain", "rapidcash.com")}),
    ("Website name is rapidcash .com they cheated me.", {("domain", "rapidcash.com")}),
    ("www rapidcash com la form fill pannen.", {("domain", "rapidcash.com")}),
    ("Gpay pannen rapid.help @ okaxis ku 5000.", {("upi", "rapid.help@okaxis")}),
    ("UPI id was rapid.help at okaxis.", {("upi", "rapid.help@okaxis")}),
    ("My friend gave me the number 6500012345 and they cheated me.", {("phone", "6500012345")}),
    ("என் நண்பர் கொடுத்த எண் 6500012345 க்கு பணம் அனுப்பினேன்.", {("phone", "6500012345")}),
    ("My mobile number is 6500099999. They called from 6500012345.", {("phone", "6500012345")}),
    ("என் மொபைல் எண் 6500099999. அழைத்த எண் ௬௫௦௦௦௧௨௩௪௫.", {("phone", "6500012345")}),
    ("Money was taken from my SBI account 650099998888.", set()),
    ("Caller number 650-001-2345, he asked for OTP.", {("phone", "6500012345")}),
    ("Instagram id deal.shop took money for a saree.", {("instagram", "deal.shop")}),
    ("I paid Rs.500 at paytm shop, no website involved.", set()),
]

EXAM: list[Case] = [
    ("Saw an ad for easy cash loans dot in and filled the form.", {("domain", "easycashloans.in")}),
    ("Link sent on WhatsApp was fastloan dotcom.", {("domain", "fastloan.com")}),
    ("nila finance dot com nu oru site la 3000 kattinen.", {("domain", "nilafinance.com")}),
    ("ஈசி லோன் டாட் இன் என்ற இணையதளம் மூலம் ஏமாற்றினார்கள்.", {("domain", "easyloan.in")}),
    ("sakthiloan டாட் காம் என்ற தளம்.", {("domain", "sakthiloan.com")}),
    ("The site was profitclub. com and it is closed now.", {("domain", "profitclub.com")}),
    ("Send to growth_desk @ ybl they said.", {("upi", "growth_desk@ybl")}),
    ("Amount transferred to help99 at oksbi in two parts.", {("upi", "help99@oksbi")}),
    ("My brother received a call from 6500054321.", {("phone", "6500054321")}),
    ("Ennoda number 6500099999, avanga number 6500054321.", {("phone", "6500054321")}),
    ("They called my number from 65000 54321 many times.", {("phone", "6500054321")}),
    ("Amma phone la irundhu 6 5 0 0 0 5 4 3 2 1 ku call pannom.", {("phone", "6500054321")}),
    ("Telegram username profit_guru7 promised double money.", {("telegram", "profit_guru7")}),
    ("There was a dot in the message and then nothing. I lost 9000.", set()),
    ("Paid 4000 by gpay @ shop near bus stand.", set()),
    ("Rs 2000 debited from my savings account number 650099997777.", set()),
]

# A small sheet for the demo. Every website in it exists in the lab.
DEMO = [
    "I applied on rapidcash loans dot example. They asked for a fee and stopped replying.",
    "ராபிட்கேஷ் லோன்ஸ் டாட் எக்ஸாம்பிள் தளத்தில் கட்டணம் கட்டினேன். கடன் வரவில்லை.",
    "kaasu-now dot example la loan apply pannen. rapid.helpdesk @ okdemo ku 1999 anuppinen.",
    "My friend gave me the number 6500000011. He sent the link cashmitra-loan .example and I paid.",
]


def score(text: str, want: set[tuple[str, str]]) -> dict:
    """Compare what the reader found in one complaint with the known answer."""
    found = {(i["type"], i["value"]) for i in extract(text)}
    asked = {f for f in found if f[0] == UNCLEAR}
    found = {f for f in found - asked if f[0] != "url"}  # a link's website is already counted as a domain
    missed = want - found
    asks_rightly = bool(asked) and any(kind == "domain" for kind, _ in missed)
    return {"text": text, "right": len(want & found), "wrong": len(found - want) + (bool(asked) and not asks_rightly),
            "missed": len(missed), "asked": int(asks_rightly), "found": sorted(v for _, v in found | asked)}


def measure() -> dict:
    """Read every case. 'asked' counts missed websites that are put to an officer."""
    out = {}
    for name, cases in (("practice", PRACTICE), ("exam", EXAM)):
        rows = [score(text, want) for text, want in cases]
        out[name] = {"cases": rows, "total": {k: sum(r[k] for r in rows) for k in ("right", "wrong", "missed", "asked")}}
    return out


if __name__ == "__main__":
    for name, part in measure().items():
        print(f"\n{name.upper()}: {part['total']}")
        for r in part["cases"]:
            if r["wrong"] or r["missed"]:
                print(f"  right {r['right']} wrong {r['wrong']} missed {r['missed']} asked {r['asked']}  {r['text']}  -> {r['found']}")
