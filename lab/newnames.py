"""A long pretend list of new website names, to test which ones VALAI chooses to visit.

Run: python -m lab.newnames

Most names belong to ordinary new businesses. A few are scams, and some of those give no hint in their name.
Every name is invented and uses the reserved .example ending, so none of them can exist on the internet.
"""

import random

from lab import BRANDS, build_sites
from valai import config
from valai.watch import STRONG, Chooser, choose

TOWNS = ("madurai", "kovai", "salem", "trichy", "nellai", "vellore", "erode", "karur", "theni", "hosur", "ooty", "thanjai",
         "kumbakonam", "dindigul", "sivakasi", "cuddalore", "nagercoil", "pollachi", "ambur", "chennai")
TRADES = ("bakery", "cycles", "tutors", "textiles", "dental", "travels", "florist", "catering", "opticals", "pharmacy", "furniture",
          "printers", "yoga", "nursery", "electricals", "jewellers", "photography", "motors", "sweets", "tailors", "granites",
          "architects", "clinic", "stationery", "pets", "music", "hostel", "organics", "plumbing", "interiors")
EXTRAS = ("", "sri-", "new-", "royal-", "green-")

# Honest names that look a little like scams.
HONEST_HARD = ("trichy-home-loans", "salem-credit-society", "nila-bakery", "cashew-house-panruti", "marina-beach-cafe",
               "powerhouse-gym-erode", "profit-and-loss-tuition", "daily-fresh-milk", "kovai-job-fair", "sloane-interiors",
               "emirates-tailors-ambur", "quick-lunch-karur", "bankside-books", "kaveri-gold-loan-office", "easy-english-class",
               "trade-fair-chennai", "stock-room-textiles", "smart-kids-school")

# Scam names, grouped by the hint they give.
SCAMS = {
    "imitates a protected name": ("marinabank-login", "marina-bank-reward", "nilapower-refund", "rnarina-bank", "nila-power-dues"),
    "follows a known scam site": ("quickrupee-3", "quickrupee-4", "rapid-cash-loans", "loan-in-20min", "stock-guru-vip2", "daily-returns-pro7"),
    "uses a scam topic": ("instant-loan-tamil", "loan5minutes", "emi-free-money", "usdt-double-daily", "crypto-profit-now",
                          "aadhaar-kyc-update", "work-from-home-job99", "bitcoin-tripler", "easyloan-approve", "sure-profit-trading"),
    "gives no hint": ("blue-lotus-desk", "kr-services-24", "sakthi-support-hub", "vv-online-point", "suriya-plus"),
}


# More invented names, for the question "is this name a strong pick?". The practice names shaped the word list in
# valai/watch.py. The exam names were written before it and used once, but by the same author, so they are not fully fair.
PRACTICE_SCAMS = (
    "mudra-loan-fast", "paisa-loan-app", "loan-approval-chennai", "cibil-score-repair", "tamil-invest-club",
    "doubling-invest-plan", "trading-tips-kovai", "vip-trading-signal", "crypto-staking-india",
    "usdt-earn-tamil", "bank-kyc-verify", "pan-kyc-expire", "pm-yojana-apply", "echallan-pay-tn",
    "eb-bill-electricity-pay", "part-time-job-whatsapp", "airport-job-chennai", "data-entry-salary-daily",
    "railway-recruit-2027", "rummy-cash-tamil", "casino-win-chennai", "ipl-bet-tamil", "satta-king-kovai",
    "parcel-courier-customs", "customer-helpline-refund", "netbank-login-update")
EXAM_SCAMS = (
    "sbi-pan-link", "sbi-yono-block", "customercare-gpay", "phonepe-cashback-win", "paytm-kyc-help",
    "whatsapp-video-job", "fb-lottery-kbc", "kbc-lottery-winner", "pm-kisan-apply", "lic-bonus-claim",
    "epfo-withdraw-online", "electricity-bill-cut-tonight", "fastag-recharge-kyc", "indiapost-parcel-hold",
    "telegram-task-income", "youtube-like-earn", "insta-verify-badge", "aadhar-loan-2lakh",
    "gold-loan-zero-interest", "traffic-echallan-pay", "army-olx-scooter", "jio-lucky-draw",
    "flipkart-bigsale90", "upi-refund-desk", "share-market-tips-vip", "customs-parcel-fine",
    "income-tax-refund-now", "credit-card-limit-increase")
EXAM_HONEST = (
    "foodbank-salem", "riverbank-resort", "verify-lab-instruments", "refund-policy-templates",
    "erode-credit-union", "parcel-packing-supplies", "lucky-tailors-theni", "update-magazine",
    "taxi-chennai-airport", "income-tax-consultant-kovai", "bonus-fitness-trichy", "task-force-security",
    "lottery-history-museum", "electricity-board-exam-guide", "link-road-dental", "insurance-advisor-hosur",
    "gold-jewellers-karur", "card-printing-sivakasi", "recharge-cafe-ooty", "secure-locks-vellore")


def strong(names: tuple[str, ...]) -> list[str]:
    """Which of these invented names are strong picks."""
    chooser = make_chooser()
    return [n for n in names if chooser.judge(f"{n}.example")[0] >= STRONG]


def make_chooser() -> Chooser:
    """A chooser that knows only the sites of the demo's operators."""
    cfg = {**config.DEFAULTS, "protected_brands": config.DEFAULTS["protected_brands"] + BRANDS}
    return Chooser(cfg, [h for h, s in build_sites().items() if s["op"]])


def build(seed: int = 1) -> dict[str, bool]:
    """Every name in a repeatable shuffled order, and whether it is a scam."""
    names = {f"{extra}{town}-{trade}": False for extra in EXTRAS for town in TOWNS for trade in TRADES}
    names |= dict.fromkeys(HONEST_HARD, False) | {n: True for group in SCAMS.values() for n in group}
    order = sorted(names)
    random.Random(seed).shuffle(order)
    return {f"{n}.example": names[n] for n in order}


def measure(limit: int = 25) -> dict:
    """Let VALAI choose from the pretend list, knowing only the sites of the demo's operators."""
    names = build()
    visit, waiting = choose(dict.fromkeys(names, "Pretend list"), limit, make_chooser())
    chosen = {x["host"] for x in visit}
    return {"names": len(names), "scams": sum(names.values()), "limit": limit,
            "first_on_list": sum(list(names.values())[:limit]), "chosen": sum(names[h] for h in chosen),
            "honest_visited": sorted(h for h in chosen if not names[h]), "waiting": len(waiting),
            "strong": {kind: sum(x["strong"] and names[x["host"]] is scam for x in visit + waiting) for kind, scam in (("scams", True), ("honest", False))},
            "missed": {group: [n for n in hosts if f"{n}.example" not in chosen] for group, hosts in SCAMS.items()}, "visit": visit}


if __name__ == "__main__":
    r = measure()
    print(f"{r['names']} names, {r['scams']} of them scams, {r['limit']} visits")
    print(f"Scams visited: {r['chosen']} (taking the first {r['limit']} on the list: {r['first_on_list']})")
    print("Honest sites visited:", ", ".join(r["honest_visited"]) or "none")
    for title, group in (("practice scams", PRACTICE_SCAMS), ("exam scams", EXAM_SCAMS), ("exam honest names", EXAM_HONEST)):
        print(f"Strong picks, {title}: {len(strong(group))} of {len(group)}")
    print(f"Strong clues: {r['strong']['scams']} scams, {r['strong']['honest']} honest sites")
    for group, hosts in r["missed"].items():
        print(f"Missed, {group}: {', '.join(hosts) or 'none'}")
