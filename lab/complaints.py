"""Builds the synthetic NCRP complaint sheet used in the demo. Run: python -m lab.complaints"""

import sys
from datetime import date, timedelta
from pathlib import Path

from openpyxl import Workbook

from lab.reading import DEMO

HEADERS = ["Acknowledgement No", "Complaint Date", "Category", "Sub Category", "District", "Complainant Mobile",
           "Amount Lost", "Crime Additional Information", "Suspect Name", "Suspect Mobile", "Suspect Website / URL",
           "Suspect Account / UPI"]
DISTRICTS = ["Chennai", "Coimbatore", "Madurai", "Salem", "Tiruchirappalli", "Tirunelveli", "Vellore", "Erode"]

LOAN = [
    "I applied for a loan at {d}. They said it was approved and asked for a processing fee of Rs.1999. After I paid they asked for more money and stopped replying.",
    "Saw an advertisement on Facebook for instant loan. Link was https://{d}/apply. I paid the fee and got nothing. Their WhatsApp number is 6500000011.",
    "நான் {d} என்ற இணையதளத்தில் கடன் விண்ணப்பித்தேன். கட்டணம் ரூ.1999 கட்டினேன். கடன் வரவில்லை.",
    "Loan fraud. Website {x} took insurance deposit twice. My number is 6500009999 and they keep calling me.",
]
INVEST = [
    "A Telegram channel https://t.me/nila_profit_demo told me to invest on {d}. I put Rs.25000 and the site shows profit but does not allow withdrawal.",
    "Added to a group by a lady trader. She made me register at {x} and deposit daily. Total loss is large.",
    "{d} இணையதளத்தில் முதலீடு செய்தால் தினமும் லாபம் என்றார்கள். டெலிகிராம் @nila_profit_demo மூலம் பேசினார்கள். பணம் திரும்ப வரவில்லை.",
]
BANK = [
    "Got SMS that my Marina Bank account will be blocked. Opened http://{d}/kyc and entered my details and OTP. Rs.48000 was debited.",
    "Fake bank page {x} took my card details. Caller number 65000 00033.",
]
POWER = [
    "Message said electricity will be cut tonight. I opened {d} and paid Rs.10 to bill.desk@okdemo, then money was debited many times.",
    "மின் இணைப்பு துண்டிக்கப்படும் என்று குறுஞ்செய்தி வந்தது. {d} தளத்தில் பணம் செலுத்தினேன். அழைத்த எண் 6500000033.",
]
OTHER = {
    "mega-deal-bazaar.example": ["Ordered a phone from {d} at 90 percent discount. They wanted a gift card code. No delivery."],
    "fastcare-helpdesk.example": ["Searched for refund number and found {d}. They made me install AnyDesk and took Rs.12000. Phone 6500000055."],
    "kaveri-handlooms.example": ["Ordered a saree from {d}, delivery is ten days late and nobody answers the phone."],
    "trade-signal-vip.example": ["Paid for stock tips on {d}. Group was deleted after payment."],
    "loan-support-desk.example": ["{x} collected my Aadhaar copy and a fee for loan support."],
    "vip-members-trade.example": ["Trading members site {d} took deposit of Rs.8000."],
    "lucky-bet-chennai.example": ["My son lost money on betting site {d}."],
    "slow-gift-offers.example": ["Won a lucky draw on {d}, paid customs charge and never got the gift."],
    "old-loan-scheme.example": ["Paid a fee at {d} last month. The website does not open now."],
    "marinabank.example": ["Caller claimed to be from Marina Bank and told me to check www.{d} for proof. I shared the OTP by phone."],
}
SITES = [
    (LOAN, ["rapidcash-loans", "quickrupee-1", "quickrupee-2", "easy-emi-loan", "nila-instant-loan", "nila-loan-offer",
            "loan-in-10min", "cashmitra-loan", "kaasu-now", "loan-express-help"], 16),
    (INVEST, ["nila-profit-club", "daily-returns-pro", "usdt-mining-hub", "stock-guru-vip", "wealth-chola",
              "trade-smart-daily", "crypto-double-plan"], 10),
    (BANK, ["marina-bank-kyc", "rnarinabank", "marinabank-update"], 6),
    (POWER, ["nilapower-bill", "nila-power-bill"], 4),
]


def disguise(domain):
    """The ways complainants write a link so it cannot be clicked."""
    return domain.replace(".", "[.]") if len(domain) % 2 else domain.replace(".", " dot ")


def build():
    """Return (rows, truth). truth maps each complaint number to the site it is about."""
    rows, truth = [], {}

    def add(domain, text, category, sub, amount, **suspect):
        n = len(rows) + 1
        ref = f"DEMO{20260000 + n}"
        truth[ref] = domain
        rows.append([ref, (date(2026, 12, 1) + timedelta(days=n % 24)).isoformat(), category, sub, DISTRICTS[n % 8],
                     f"65000099{n:02d}", amount, text.format(d=domain, x=disguise(domain or "")), suspect.get("name", ""),
                     suspect.get("mobile", ""), suspect.get("url", ""), suspect.get("account", "")])

    for texts, names, count in SITES:
        for i in range(count):
            domain = names[i % len(names)] + ".example"
            text = texts[(i + i // len(names)) % len(texts)]
            extra = {"account": "rapid.helpdesk@okdemo"} if domain in ("kaasu-now.example", "loan-express-help.example") else {}
            add(domain, text, "Online Financial Fraud", "Internet Banking Related Fraud", 1999 + 1500 * i, **extra)
    for domain, texts in OTHER.items():
        add(domain, texts[0], "Online Financial Fraud", "E-commerce Related Fraud", 4500)
    # Complaints without a website must not invent one.
    for text in ("Unknown person called from 6500000077 and said he is from courier office. Paid Rs.3000 to parcel.clear@okdemo.",
                 "Instagram account @fashion_deals_demo took Rs.2500 for a dress and blocked me.",
                 "Money sent by mistake to account number 650012345678 IFSC DEMO0000650. Please help to get it back.",
                 "Lost money.In December the caller asked for OTP. No website involved."):
        add(None, text, "Online Financial Fraud", "UPI Related Frauds", 3000)
    return rows, truth


def messy():
    """Rows for a few complaints written the way people really type."""
    return [[f"MESSY{n:04d}", "2026-12-27", "Online Financial Fraud", "Internet Banking Related Fraud", DISTRICTS[n], f"650000980{n}", 1999, text, "", "", "", ""]
            for n, text in enumerate(DEMO, 1)]


def write(path, rows=None):
    book = Workbook()
    sheet = book.active
    sheet.title = "NCRP"
    sheet.append(HEADERS)
    for row in rows or build()[0]:
        sheet.append(row)
    for col, width in zip("ABCDEFGHIJKL", (20, 14, 24, 28, 16, 18, 12, 90, 16, 16, 28, 28), strict=True):
        sheet.column_dimensions[col].width = width
    book.save(path)


if __name__ == "__main__":
    target = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent / "ncrp_demo.xlsx")
    write(target)
    print(f"Wrote {len(build()[0])} synthetic complaints to {target}")
