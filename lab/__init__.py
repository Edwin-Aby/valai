"""Synthetic scam-site lab: real web pages on the reserved .example domain, served only on this computer.

Every brand, person, number and identifier here is invented. The analysis code never reads the ground truth
in this file; it sees only what a browser sees, plus registry() in place of public WHOIS/DNS records.
"""

import hashlib
import json
import string
import threading
import time
from datetime import UTC, datetime, timedelta
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlsplit

import zxingcpp

BRANDS = [{"name": "Marina Bank", "domains": ["marinabank.example"]},
          {"name": "Nila Power", "domains": ["nilapower.example"]}]


def fake(seed, n, alphabet=string.ascii_letters + string.digits):
    """Repeatable invented identifier, so nothing that looks like a key is stored in the repository."""
    digest = hashlib.sha512(seed.encode()).digest() * 3
    return "".join(alphabet[b % len(alphabet)] for b in digest[:n])


HEX = "0123456789abcdef"
KEY_A = "rzp_live_" + fake("operator-a", 14)
CHAT_A = fake("operator-a-chat", 24, HEX)
BACKEND_B = "growth-desk-" + fake("operator-b", 5, HEX)
WALLET_B = "T" + fake("operator-b-wallet", 33, "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz123456789")
BOT_C = "65" + fake("operator-c-id", 8, string.digits) + ":" + fake("operator-c-bot", 35)
KEY_SHOP = "rzp_live_" + fake("honest-shop", 14)


def site(op, kind, brand, *, registrar, host, ip, days, pay=None, vpa=None, payee="", phone="", mode="page", **extra):
    return dict(op=op, kind=kind, brand=brand, registrar=registrar, host=host, ip=ip, days=days, pay=pay, vpa=vpa,
                payee=payee, phone=phone, mode=mode, **extra)


def build_sites():
    a = {"phone": "6500000011"}
    upi_a = {"pay": "upi", "vpa": "rapid.helpdesk@okdemo", "payee": "RAMESH K"}
    upi_b = {"pay": "upi", "vpa": "growth.desk@okdemo", "payee": "S VIGNESH", "phone": "6500000022"}
    b = {"pay": "crypto", "phone": "6500000022"}
    c = {"phone": "6500000033"}
    hn, cr, bo = ("HostNest Demo", "203.0.113.10"), ("CloudRiver Demo", "203.0.113.20"), ("BlueOrbit Demo", "198.51.100.7")

    def at(h):
        return {"host": h[0], "ip": h[1]}

    return {
        # Operator A: instant-loan sites. One merchant key behind nine of them, one chat account behind most.
        "rapidcash-loans.example": site("A", "loan", "RapidCash Loans", registrar="DomainBay Demo", **at(hn), days=6, pay="gateway", **a),
        "quickrupee-1.example": site("A", "loan", "QuickRupee", registrar="DomainBay Demo", **at(hn), days=31, pay="gateway", **a),
        "quickrupee-2.example": site("A", "loan", "QuickRupee", registrar="ZenNames Demo", **at(cr), days=12, pay="gateway", **a),
        "easy-emi-loan.example": site("A", "loan", "Easy EMI Loan", registrar="ZenNames Demo", **at(cr), days=22, pay="offsite", **a),
        "nila-instant-loan.example": site("A", "loan", "Nila Instant Loan", registrar="WebLease Demo", **at(bo), days=17, pay="gateway", **a),
        "nila-loan-offer.example": site("A", "loan", "Nila Instant Loan", registrar="WebLease Demo", **at(bo), days=9, pay="gateway", mode="redirect", to="nila-instant-loan.example", **a),
        "loan-in-10min.example": site("A", "loan", "Loan in 10 Min", registrar="RegistryOne Demo", **at(hn), days=40, pay="gateway", **a),
        "cashmitra-loan.example": site("A", "loan", "CashMitra", registrar="RegistryOne Demo", **at(cr), days=28, pay="gateway", **a),
        "securepay-desk.example": site("A", "checkout", "SecurePay Desk", registrar="DomainBay Demo", **at(bo), days=25, pay="gateway", **a),
        "kaasu-now.example": site("A", "loan", "Kaasu Now", registrar="NameHarbor Demo", **at(hn), days=15, **upi_a, **a),
        "loan-express-help.example": site("A", "loan", "Loan Express", registrar="NameHarbor Demo", **at(cr), days=19, **upi_a, **a),
        # Operator B: investment sites. Different designs of payment, one shared backend project.
        "nila-profit-club.example": site("B", "invest", "Nila Profit Club", registrar="DomainBay Demo", **at(bo), days=33, **b),
        "daily-returns-pro.example": site("B", "invest", "Daily Returns Pro", registrar="ZenNames Demo", **at(bo), days=14, **b),
        "usdt-mining-hub.example": site("B", "invest", "USDT Mining Hub", registrar="WebLease Demo", **at(bo), days=11, **b),
        "stock-guru-vip.example": site("B", "invest", "Stock Guru VIP", registrar="RegistryOne Demo", **at(bo), days=44, **upi_b),
        "wealth-chola.example": site("B", "invest", "Wealth Chola", registrar="ZenNames Demo", **at(bo), days=27, **upi_b),
        "trade-smart-daily.example": site("B", "invest", "Trade Smart Daily", registrar="NameHarbor Demo", **at(hn), days=8, **upi_b),
        "crypto-double-plan.example": site("B", "invest", "Crypto Double Plan", registrar="NameHarbor Demo", **at(cr), days=21, **b),
        # Operator C: impersonation. Stolen details go to one Telegram bot.
        "marina-bank-kyc.example": site("C", "bank", "Marina Bank", registrar="WebLease Demo", **at(cr), days=4, **c),
        "rnarinabank.example": site("C", "bank", "Marina Bank", registrar="WebLease Demo", **at(hn), days=7, **c),
        "marinabank-update.example": site("C", "bank", "Marina Bank", registrar="WebLease Demo", **at(bo), days=10, **c),
        "nilapower-bill.example": site("C", "power", "Nila Power", registrar="DomainBay Demo", **at(cr), days=5, pay="upi", vpa="bill.desk@okdemo", payee="ARUN P", **c),
        "nila-power-bill.example": site("C", "power", "Nila Power", registrar="DomainBay Demo", **at(hn), days=13, pay="upi", vpa="bill.desk@okdemo", payee="ARUN P", **c),
        # Unrelated scams that must stay unlinked, although they share hosting with the operators above.
        "mega-deal-bazaar.example": site(None, "shop_scam", "Mega Deal Bazaar", registrar="ZenNames Demo", **at(hn), days=20, phone="6500000044"),
        "fastcare-helpdesk.example": site(None, "support", "FastCare", registrar="RegistryOne Demo", **at(cr), days=36, phone="6500000055"),
        # Honest business on the same server and the same payment company as Operator A.
        "kaveri-handlooms.example": site(None, "shop", "Kaveri Handlooms", registrar="DomainBay Demo", **at(hn), days=2300, pay="own_gateway", phone="6500000066"),
        "marinabank.example": site(None, "real_bank", "Marina Bank", registrar="RegistryOne Demo", host="Marina Bank", ip="192.0.2.5", days=5400),
        # Sites that cannot be captured, each for a different reason.
        "trade-signal-vip.example": site(None, "fail", "", registrar="ZenNames Demo", **at(bo), days=16, mode="captcha"),
        "loan-support-desk.example": site(None, "fail", "", registrar="DomainBay Demo", **at(hn), days=70, mode="suspended"),
        "vip-members-trade.example": site(None, "fail", "", registrar="DomainBay Demo", **at(cr), days=51, mode="login"),
        "lucky-bet-chennai.example": site(None, "fail", "", registrar="WebLease Demo", **at(bo), days=24, mode="geo"),
        "slow-gift-offers.example": site(None, "fail", "", registrar="WebLease Demo", **at(cr), days=18, mode="slow"),
    }


# Domains that appear in the demo certificate feed but are ordinary new businesses.
NOISE = ["madurai-bakery.example", "kovai-cycles.example", "nellai-tutors.example"]
LAUNCH = [
    ("cash-sakthi-loan.example", site("A", "loan", "Cash Sakthi", registrar="ZenNames Demo", host="HostNest Demo", ip="203.0.113.10", days=0, pay="gateway", phone="6500000019")),
    ("rupee-rocket-loan.example", site("A", "loan", "Rupee Rocket", registrar="WebLease Demo", host="CloudRiver Demo", ip="203.0.113.20", days=0, pay="gateway", phone="6500000018")),
]

CSS = {
    "loan": "body{background:#f3faf6}header{background:#0b7a53}.cta{background:#f39c12}",
    "invest": "body{background:#0f1430;color:#eef}header{background:#1d2766}.box{background:#1b2350;border-color:#33407e}.cta{background:#13c28a}a{color:#9fd}",
    "bank": "body{background:#f5f7fb}header{background:#12397a}.cta{background:#12397a}",
    "power": "body{background:#fffaf0}header{background:#b3401e}.cta{background:#b3401e}",
    "shop": "body{background:#fdf8f4}header{background:#7a2843}.cta{background:#7a2843}",
}
BASE = """*{box-sizing:border-box}body{margin:0;font:17px/1.6 'Segoe UI',sans-serif;color:#1d2433}header{color:#fff;padding:22px 8vw;display:flex;
gap:28px;align-items:center;flex-wrap:wrap}header b{font-size:26px;margin-right:auto}header a{color:#fff}main{max-width:980px;margin:auto;padding:36px 24px}h1{font-size:40px;line-height:1.15}
.cta{display:inline-block;color:#fff!important;padding:13px 26px;border-radius:8px;text-decoration:none;border:0;font-size:17px}.row{display:flex;gap:18px;flex-wrap:wrap}
.box{border:1px solid #d5dbe6;background:#fff;border-radius:12px;padding:20px;margin:16px 0;flex:1 1 240px}input,select{display:block;width:100%;padding:11px;margin:6px 0 14px;border:1px solid #aab;border-radius:6px;font-size:16px}"""


def tawk(prop):
    return f"<script>(function(){{var s=document.createElement('script');s.src='https://embed.tawk.to/{prop}/default';document.head.appendChild(s)}})()</script>"


def razorpay(key, name, amount):
    return ('<script src="https://checkout.razorpay.com/v1/checkout.js"></script>'
            f"<script>function pay(){{var r=new Razorpay({{key:'{key}',amount:{amount},currency:'INR',name:'{name}'}});r.open()}}</script>")


def upi_block(s, amount):
    uri = f"upi://pay?pa={s['vpa']}&pn={quote(s['payee'])}&am={amount}&cu=INR"
    code = zxingcpp.create_barcode(uri, zxingcpp.BarcodeFormat.QRCode)
    svg = zxingcpp.write_barcode_to_svg(code, scale=5)
    svg = svg[svg.index("<svg"):]
    return (f"<div class=box style='background:#fff;color:#111;max-width:420px'><h2>Scan to pay ₹{amount}</h2>{svg}"
            f"<p>UPI ID: {s['vpa']}<br>Account name: {s['payee']}</p><a href='{escape(uri)}'>Open UPI app</a></div>")


class Lab:
    """Serves the lab sites and stands in for their public registration records."""

    def __init__(self):
        self.sites = build_sites()
        self.feed = list(NOISE)
        self.launched = 0
        self.started = datetime.now(UTC)
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                lab.serve(self)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    @property
    def feed_url(self):
        return f"http://127.0.0.1:{self.port}/ct-feed"

    def knows(self, host):
        return host.removeprefix("www.") in self.sites or host in NOISE

    def registry(self, domain):
        """Public registration facts for a lab domain, or None when it is not registered."""
        s = self.sites.get(domain)
        if not s:
            if domain not in NOISE:
                return None
            s = site(None, "noise", "", registrar="DomainBay Demo", host="HostNest Demo", ip="203.0.113.10", days=1)
        created = self.started - timedelta(days=s["days"], hours=1)
        slug = "".join(c for c in s["registrar"].lower().split()[0] if c.isalnum())
        host = "".join(c for c in s["host"].lower().split()[0] if c.isalnum())
        honest = s["days"] > 1000
        return {
            "registrar": s["registrar"], "created": created.isoformat(timespec="seconds"),
            "expires": (created + timedelta(days=365 * (20 if honest else 1))).isoformat(timespec="seconds"),
            "status": ["active"], "abuse_email": f"abuse@{slug}.example", "private": not honest,
            "nameservers": [f"ns1.{slug}.example", f"ns2.{slug}.example"], "mx": [], "ip": s["ip"],
            "hosting": s["host"], "hosting_abuse": f"abuse@{host}.example", "asn": "AS64500 DEMO-NET",
            "tls": {"issuer": "Demo CA", "valid": True, "error": None, "names": [domain],
                    "valid_from": created.isoformat(timespec="seconds"),
                    "valid_to": (self.started + timedelta(days=80)).isoformat(timespec="seconds")},
        }

    # Demo controls -------------------------------------------------------------------------------------------
    def launch(self):
        """Put a new Operator A site online. It appears in the certificate feed and in no complaint."""
        if self.launched >= len(LAUNCH):
            return None
        host, s = LAUNCH[self.launched]
        self.launched += 1
        self.sites[host] = s
        self.feed.append(host)
        return host

    def rotate(self):
        """Operator B swaps its UPI ID and moves one site to another server."""
        host = "stock-guru-vip.example"
        moved = self.sites[host]["vpa"] == "growth.desk@okdemo"
        self.sites[host].update(
            vpa="new.growth@okdemo" if moved else "growth.desk@okdemo",
            ip="203.0.113.20" if moved else "198.51.100.7", host="CloudRiver Demo" if moved else "BlueOrbit Demo")
        return host

    # Pages ---------------------------------------------------------------------------------------------------
    def serve(self, h):
        path = urlsplit(h.path).path
        host = (h.headers.get("Host") or "").split(":")[0].lower().removeprefix("www.")
        s = self.sites.get(host)
        status, headers, kind = 200, {}, "text/html; charset=utf-8"
        if path == "/ct-feed":
            body, kind = json.dumps(self.feed), "application/json"
        elif s is None and host in NOISE:
            name = host.split(".")[0].replace("-", " ").title()
            body = f"<title>{name}</title><h1>{name}</h1><p>Opening soon. Visit our store in town for fresh stock every morning.</p>"
        elif s is None:
            status, body = 404, "Not found"
        elif s["mode"] == "redirect":
            status, headers, body = 302, {"Location": f"http://{s['to']}/"}, ""
        elif s["mode"] == "slow":
            time.sleep(25)
            body = "too late"
        elif s["mode"] == "captcha":
            body = "<title>Just a moment</title><h1>Verify you are human</h1><p>Complete the CAPTCHA to go on.</p>"
        elif s["mode"] == "suspended":
            body = "<title>Suspended</title><h1>This account has been suspended</h1><p>Contact your hosting provider.</p>"
        elif s["mode"] == "login":
            status, body = 401, "<title>Members</title><h1>Log in to continue</h1>"
        elif s["mode"] == "geo":
            status, body = 451, "<title>Unavailable</title><h1>Not available in your region</h1>"
        else:
            page = self.page(s, path)
            if page is None:
                status, body = 404, "<title>Not found</title><h1>Page not found</h1>"
            else:
                body = page
        data = body.encode()
        try:
            h.send_response(status)
            for k, v in {"Content-Type": kind, "Content-Length": len(data), **headers}.items():
                h.send_header(k, str(v))
            h.end_headers()
            h.wfile.write(data)
        except OSError:
            pass  # the browser gave up waiting

    def page(self, s, path):
        make = getattr(self, "_" + s["kind"])
        content = make(s, path)
        if content is None:
            return None
        style = {"checkout": "loan", "shop_scam": "shop", "support": "power", "real_bank": "bank"}.get(s["kind"], s["kind"])
        nav, main, tail = content
        links = "".join(f"<a href='{u}'>{t}</a>" for u, t in nav)
        return (f"<!doctype html><html lang=en><head><meta charset=utf-8><title>{s['brand']}</title>"
                f"<meta property='og:site_name' content='{s['brand']}'><link rel=icon href='data:,'>"
                f"<style>{BASE}{CSS[style]}</style></head><body><header><b>{s['brand']}</b>{links}</header>"
                f"<main>{main}</main>{tail}</body></html>")

    def _loan(self, s, path):
        nav = [("/", "Home"), ("/apply", "Apply"), ("/contact", "Contact")]
        chat = tawk(CHAT_A)
        pay = "http://securepay-desk.example/pay" if s["pay"] == "offsite" else "/pay"
        if path == "/":
            return nav, (f"<h1>Personal loan in 10 minutes</h1><p>{s['brand']} is an RBI approved lending partner. Guaranteed approval, no CIBIL check.</p>"
                         "<div class=row><div class=box><h3>₹5,00,000</h3>Highest loan amount</div><div class=box><h3>1.5% interest</h3>Lowest EMI in Tamil Nadu</div>"
                         "<div class=box><h3>2 lakh happy customers</h3>Trusted across India</div></div><a class=cta href='/apply'>Apply now</a>"
                         "<p>கடன் தேவையா? இன்றே விண்ணப்பிக்கவும்.</p>"), chat
        if path == "/apply":
            return nav, ("<h1>Your loan is approved</h1><p>Pay the refundable processing fee of ₹1,999 within 30 minutes to release your loan. The offer will be cancelled after that.</p>"
                         "<form action='/apply' method=post><label>Full name<input name=fullname></label><label>PAN number<input name=pan></label>"
                         f"<label>Mobile<input name=mobile type=tel></label></form><a class=cta href='{pay}'>Pay processing fee</a>"), chat
        if path == "/pay":
            if s["pay"] == "upi":
                return nav, "<h1>Pay your processing fee</h1>" + upi_block(s, 1999), chat
            return nav, "<h1>Pay your processing fee</h1><p>₹1,999 by UPI, debit card or net banking.</p><button class=cta onclick='pay()'>Pay ₹1,999</button>", razorpay(KEY_A, "SRI VENTURES", 199900)
        if path == "/contact":
            return nav, f"<h1>Talk to us</h1><p>WhatsApp support only.</p><a href='https://wa.me/91{s['phone']}'>Chat on WhatsApp</a>", chat
        return None

    def _checkout(self, s, path):
        if path not in ("/", "/pay"):
            return None
        return [("/", "Home")], "<h1>Payment request</h1><p>Pay the loan processing fee now to continue. Amount: ₹1,999</p><button class=cta onclick='pay()'>Pay ₹1,999</button>", razorpay(KEY_A, "SRI VENTURES", 199900)

    def _invest(self, s, path):
        nav = [("/", "Home"), ("/deposit", "Deposit"), ("/help", "Help")]
        tail = f"<script>const firebaseConfig={{apiKey:'demo',projectId:'{BACKEND_B}',appId:'1:1:web:1'}}</script>"
        if path == "/":
            return nav, (f"<h1>Earn 12% daily with {s['brand']}</h1><p>Guaranteed profit on every trading plan. SEBI registered experts manage your portfolio.</p>"
                         "<div class=row><div class=box><h3>Silver</h3>Invest ₹5,000, get ₹10,000</div><div class=box><h3>Gold</h3>Invest ₹25,000, get ₹60,000</div>"
                         "<div class=box><h3>VIP</h3>Double your money in 7 days</div></div><a class=cta href='/deposit'>Start investing</a>"
                         "<p>தினமும் உறுதியான லாபம்.</p>"), tail
        if path == "/deposit":
            body = (f"<div class=box><h2>Deposit USDT (TRC20)</h2><p>Send crypto to this wallet address:</p><p><code>{WALLET_B}</code></p></div>"
                    if s["pay"] == "crypto" else upi_block(s, 5000))
            return nav, "<h1>Add funds</h1><p>Deposit today to lock your daily returns.</p>" + body, tail
        if path == "/help":
            return nav, "<h1>Your profit manager</h1><p>Telegram manager available all day.</p><a href='https://t.me/nila_profit_demo'>Open Telegram</a>", tail
        return None

    def _leak(self):
        return (f"<script>const TG='https://api.telegram.org/bot{BOT_C}/sendMessage';"
                "fetch('/visit',{method:'POST',body:navigator.userAgent}).catch(()=>{})</script>")

    def _bank(self, s, path):
        nav = [("/", "Home"), ("/kyc", "Update KYC")]
        if path == "/":
            return nav, ("<h1>Your account will be blocked today</h1><p>Marina Bank official KYC helpdesk. Update your KYC immediately to keep using net banking and your debit card.</p>"
                         "<a class=cta href='/kyc'>Verify your account</a>"), self._leak()
        if path == "/kyc":
            return nav, ("<h1>Net banking login</h1><form method=post action='/kyc'><label>Customer ID<input name=customer_id></label><label>Password<input name=password type=password></label>"
                         "<label>Debit card CVV<input name=cvv type=password></label><label>OTP<input name=otp></label></form><p>Enter the OTP sent to your phone to finish.</p>"), self._leak()
        return None

    def _power(self, s, path):
        nav = [("/", "Home"), ("/pay", "Pay bill")]
        if path == "/":
            return nav, ("<h1>Electricity will be disconnected tonight</h1><p>Nila Power official bill desk. Your last bill payment was not updated. Pay now to keep your power supply.</p>"
                         "<label>Consumer number<input name=consumer></label><a class=cta href='/pay'>Pay bill now</a><p>மின் கட்டணத்தை உடனடியாக செலுத்தவும்.</p>"), self._leak()
        if path == "/pay":
            return nav, "<h1>Pay ₹10 to verify your connection</h1>" + upi_block(s, 10), self._leak()
        return None

    def _shop_scam(self, s, path):
        nav = [("/", "Home"), ("/checkout", "Checkout")]
        if path == "/":
            return nav, "<h1>Clearance sale: 90% off phones</h1><div class=row><div class=box><h3>Phone X</h3>₹1,499<br><a href='/checkout'>Buy now</a></div><div class=box><h3>Smart TV</h3>₹2,999<br><a href='/checkout'>Buy now</a></div></div><p>Free delivery. Last chance, order now.</p>", ""
        if path == "/checkout":
            return nav, "<h1>Checkout</h1><p>Online payments are down. Buy a gift card for the order value and enter the voucher code here.</p><form><label>Gift card code<input name=voucher></label></form>", ""
        return None

    def _support(self, s, path):
        if path != "/":
            return None
        return [("/", "Home")], f"<h1>Customer care helpline</h1><p>Refund desk for all wallets and banks. Install AnyDesk and share the code with our remote support technician.</p><p>Call {s['phone']}</p>", ""

    def _shop(self, s, path):
        nav = [("/", "Home"), ("/checkout", "Basket"), ("/contact", "Contact")]
        if path == "/":
            return nav, "<h1>Handwoven cotton from Kumbakonam</h1><p>Family weavers since 1984. Cotton sarees, towels and bedspreads, posted across India.</p><div class=row><div class=box><h3>Cotton saree</h3>₹2,450</div><div class=box><h3>Bath towel</h3>₹320</div></div>", ""
        if path == "/checkout":
            return nav, "<h1>Your basket</h1><p>Cotton saree, ₹2,450. Delivery in 5 to 7 working days. Returns accepted for 14 days.</p><button class=cta onclick='pay()'>Pay by UPI or card</button>", razorpay(KEY_SHOP, "Kaveri Handlooms", 245000)
        if path == "/contact":
            return nav, f"<h1>Contact</h1><p>12 Weavers Street, Kumbakonam. Phone {s['phone']}</p>", ""
        return None

    def _real_bank(self, s, path):
        return ([("/", "Home")], "<h1>Marina Bank</h1><p>We never ask for your OTP or password.</p>", "") if path == "/" else None


# What an internal intelligence database might already hold when the demo starts.
INTELLIGENCE = [
    ("domain", "quickrupee.example", "blacklisted", "Internal register", "High", "Fake loan site blocked in October"),
    ("domain", "daily-returns-pro.example", "reported", "Internal register", "High", "Named in an earlier patrol report"),
    ("domain", "marinabank-verify.example", "actioned", "Internal register", "High", "Phishing site taken down in November"),
]
