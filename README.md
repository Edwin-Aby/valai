# VALAI (வலை)

**From scam websites to scam operators.**

VALAI is a cyber-patrolling prototype for the TN Police Hackathon 2026, Problem Statement 2. It reads the daily NCRP complaint sheet, visits every website named in it, and works out which sites are likely run by the same people. It then finds the fewest notices that would stop all of them.

Taking down one scam site at a time does not work, because the operator can simply open another. But operators reuse things that are expensive to change: a payment merchant key, a UPI ID, a chat account, a Telegram bot. VALAI links sites through those.

On the built-in demo, 50 complaints lead to 23 linked sites, 3 operators and **6 notices instead of 23**.

![Overview: 50 complaints, 23 linked scam sites, 3 operators, 6 notices needed instead of 23](docs/overview.png)

## Run it

You need [uv](https://docs.astral.sh/uv/getting-started/installation/) and about 1 GB of disk space. VALAI is tested on Windows and Linux.

```
git clone https://github.com/Edwin-Aby/valai
cd valai
uv sync
uv run playwright install chromium
uv run python -m valai --demo
```

Your browser opens at `http://127.0.0.1:8400`. Create the administrator account, then press **Load 50 demo complaints**. The patrol takes under a minute.

For real complaint sheets, leave out `--demo`. Real and demo data are kept in separate folders.

## Five-minute demo

1. **Overview**: load the demo complaints and watch the agents work.
2. **Operators**: Operator A has 11 sites. The graph shows the merchant key and chat account they share. Choose any two sites to see, in plain sentences, the chain that links them and what would break it.
3. **Takedown plan**: a notice to one payment gateway stops 9 sites, and a second to a UPI provider stops the other 2.
4. Press **Confirm operator**, tick and accept the sites, then draft and approve the notices. Download them as Word or PDF.
5. **Overview, Put a new Operator A site online**: VALAI picks 25 names from about 3,000 invented ones, finds it, and raises an alert **before anyone has complained**. **New sites** shows why each name was picked.
6. **Overview, Change a payment ID**: VALAI spots the new UPI ID and server on an Operator B site.
7. **Evidence log, Check integrity**: every screenshot and log entry is checked against its hash.

| The people behind the sites | The fewest notices |
|---|---|
| ![Graph of 11 sites joined by shared payment and chat accounts](docs/operator.png) | ![Takedown plan with two notices](docs/plan.png) |
| **Every score is explained** | **Alerts before the first complaint** |
| ![Site page with the reason for each red flag](docs/site.png) | ![Alerts for a new site and a changed payment ID](docs/alerts.png) |

## How it works

```mermaid
flowchart LR
  A[NCRP sheet] --> B[Intake<br>find sites, UPI IDs, handles]
  B --> C[Recon<br>sealed browser, evidence]
  C --> D[Intel<br>registrar, DNS, certificate]
  D --> E[Fingerprint<br>payment, chat, bot, code]
  E --> F[Graph analyst<br>link, score, plan]
  F --> G{Officer decides}
  G --> H[Draft notices]
  G --> I[Watch and re-check]
  I --> C
```

- **Linking.** One shared strong identifier (merchant key, UPI ID, bank account, wallet, chat account, bot) joins two sites. Weak ones such as a shared IP address or nameserver never do, since strangers share those. Medium ones are shown as *possible links* for an officer to decide. An identifier also seen on a site marked benign is ignored. Two groups that use different merchant keys are never joined by another identifier alone, since a hired designer or a copied page can put it on both; they too become possible links.
- **Takedown plan.** A site counts as stopped when it goes offline or when every payment route on it is blocked. VALAI searches every combination of up to four notices, so the plan is the true minimum. Larger operators use a largest-effect-first plan, and the page says so.
- **Risk score.** `100 × (1 − Π(1 − weight/100))` over the flags that apply. Every weight can be edited in Settings, and each flag shows its reason.
- **Local AI (optional).** Rules and patterns do all the work without a model. If a local OpenAI-compatible server such as LM Studio is running on `127.0.0.1:1234`, VALAI uses it to read complaints that the patterns could not, and to give a second opinion on the website type. It only accepts identifiers that appear in the complaint, and it cannot change a risk score.

Python, FastAPI, SQLite, Playwright and plain JavaScript. Nothing goes to a cloud AI service.

## Problem Statement 2 coverage

| | Requirement | In VALAI |
|---|---|---|
| a, b | Read XLSX/CSV, extract indicators | English, Tamil and mixed text, including `site[.]com` and "site dot com" |
| c | Compare with existing intelligence | Six statuses, look-alike and other-TLD domains, repeated identifiers |
| d | Visit sites and keep evidence | Screenshot with SHA-256, final URL, redirects, text, forms. Failures are named (CAPTCHA, geo-block, timeout and others) |
| e | Domain intelligence | RDAP, DNS, MX, hosting, ASN, CDN, TLS certificate. DNS history is VALAI's own past visits only |
| f | Blacklists | Imported lists, plus URLhaus and OpenPhish feeds (off until switched on) |
| g, h | Payment modes and 16 payment flags | UPI, QR codes, gateways, bank, crypto, gift cards, with a separate payment risk % |
| i, j | Website risk profile | Four flag groups, configurable weights, a reason for each flag |
| k, l | Classification with human check | Accept, reject, change, examine further, benign, remarks, per-flag decisions |
| m | Infrastructure correlation | Operators, shared IP, nameservers, certificates and payment accounts |
| n | Evidence | Hashed files and an append-only, hash-chained log |
| o | Draft Section 79(3)(b) notices | DOCX and PDF, only from officer-verified findings |
| p | Periodic monitoring | IP, DNS, hosting, registrar, certificate, content, payment and availability changes |
| C | Consolidated record | CSV and XLSX export |

## Safety

- **It never pays, signs in or submits a form.** The browser goes through a local proxy that allows only GET and HEAD requests over HTTP. On HTTPS pages, the browser itself blocks the rest. The proxy also refuses private and local network addresses.
- **It never sends a notice.** It drafts them. An officer verifies the facts, and an administrator approves.
- **It runs on one computer.** The server listens on `127.0.0.1` only, there is no default password, and passwords are stored hashed.
- **Found secrets stay secret.** A leaked bot token is shown and matched only as a hash. The saved page evidence still contains the original, so keep the data folder private.
- **Reading real names is separate from visiting.** It runs only when someone presses the button, and contacts only Google's list of logs and the logs on it. Those services see this computer's internet address.
- **The demo is synthetic.** All sites use the reserved `.example` domain and never leave the computer. All complaints, people and accounts are invented. Where a real payment company is named, the account is made up and implies nothing about that company.

## Honest limits

- The demo result shows the method works on synthetic data made for it. Accuracy on real NCRP data has not been measured.
- On 14 small invented cases, many of them hard on purpose, VALAI makes 10 right links and 1 wrong one, and misses 7, of which 4 are shown to the officer as possible links. The linking rules were improved using these same cases, so new cases may do worse. Run `uv run python -m lab.accuracy` to see each case.
- An operator who shares no identifier between two sites will not be linked.
- A site name written as several words, such as "quick rupee dot com", or in Tamil letters is never guessed. It is not visited until an officer confirms the address. A name typed as "quick rupee.com" is still read as `rupee.com`, so officers should compare each site with the complaint text shown beside it.
- On 16 invented messy sentences kept aside as a test, VALAI finds 10 of 13 details, asks an officer about the other 3, and adds none that are wrong. Real complaints are messier. Run `uv run python -m lab.reading` to see each one.
- The local AI was tried with Gemma 4 E4B on 7 demo pages. It told the 6 scam pages from the honest shop, though it sometimes chose a neighbouring category, such as phishing for a fake bank. It took about 10 to 13 seconds a page on a 4 GB graphics card.
- **New sites, Read real names** reads about 10,000 of the newest certificates from a public log and shows which names VALAI would visit. It visits none and adds none to the case. That is under two minutes of the internet, many are renewals, and most names with a clue are probably harmless. Names count as strong only when they imitate a known name or have two different kinds of clue. On 23,940 fresh names that leaves 10 strong sites. On 28 invented scams written before the rule it picks 20, and on 20 tricky honest names it wrongly picks 2. No real site was visited, so nobody knows how many of the strong ones are scams. **Test your own names** on the same page judges names you type. The automatic watch does not use this source; it needs a feed added under Settings. VALAI visits at most 25 new names per round, picked by clues in the name. On 3,044 invented names it visits 21 of the 26 scams, where taking the first 25 finds none. It misses the 5 whose names give no hint. The list and the rule have the same author, so real lists will be harder. Run `uv run python -m lab.newnames` to see it.
- **Notices need a legal check before use.** The time limit under Rule 3(1)(d) [was cut from 36 to 3 hours in February 2026](https://www.deccanherald.com/india/india-cuts-timeline-to-remove-unlawful-content-from-36-hours-to-3-hours-4102314), and the signing officer must be authorised. High Courts differ on freezing bank accounts without a magistrate ([Bombay](https://www.livelaw.in/amp/high-court/bombay-high-court/bombay-high-court-ruling-freezing-of-bank-accounts-and-section-106-bnss-310931), [Karnataka](https://www.livelaw.in/high-court/karnataka-high-court/karnataka-high-court-rules-debit-freeze-require-prior-magistrate-approval-545521)), so VALAI never asks for a freeze.

This is an independent hackathon prototype, not an official Tamil Nadu Police product.

## Tests

```
uv run pytest
```

This runs 182 tests. They cover the rules, the whole pipeline against the synthetic sites in a real browser, and a click-through of the officer's journey at phone, tablet and desktop widths. The takedown planner is checked against an independent brute-force search on 150 random operators.

| Folder | Contents |
|---|---|
| `valai/` | The application |
| `lab/` | Synthetic scam sites and complaints, and the accuracy checks |
| `tests/` | Tests |

[MIT licence](LICENSE)
