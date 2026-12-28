# How VALAI works

A beginner's guide. It follows one complaint through the real system, from the complaint sheet to a drafted notice. You do not need to know programming. Each technical term is explained where it first appears.

The numbers come from a real run of the demo. Every site, person and account in it is invented.

## The idea in one minute

A scammer can replace a blocked website in minutes. Replacing the payment account behind it is much harder, so the same account often sits behind many sites. VALAI looks for those shared parts, groups the sites, and works out the fewest official notices that would stop the whole group.

```
complaint sheet → find the website → visit it safely → collect its identifiers
      → link it to other sites → score the risk → plan the notices
      → an officer checks → notice drafted → an administrator approves
```

Computers do the collecting and counting. People make the decisions.

## Our example

Row 2 of the demo sheet is complaint `DEMO20260001`:

> I applied for a loan at rapidcash-loans.example. They said it was approved and asked for a processing fee of Rs.1999. After I paid they asked for more money and stopped replying.

`.example` is a web ending reserved for documentation, so it can never be a real site. The demo's fake sites live in [`lab/__init__.py`](../lab/__init__.py) and its complaints in [`lab/complaints.py`](../lab/complaints.py). They are served only on your own computer.

## Step 1: Read the sheet

**File:** [`valai/ingest.py`](../valai/ingest.py), function `complaints`

**What it does.** Opens the Excel or CSV file (a CSV is a plain-text table), finds the header row, and works out which column holds the complaint number and which holds the story. It remembers the row number of each complaint.

**Why.** Sheets do not always use the same column names. Keeping the row number means every later fact can be traced back to where it came from.

The complaints go into a **database**, an organised file the program can search. VALAI uses SQLite, which keeps everything in one file on your computer. The tables are listed in [`valai/db.py`](../valai/db.py). If the same file or complaint number is imported again, it is not counted twice.

## Step 2: Find the clues in the story

**File:** [`valai/extract.py`](../valai/extract.py), function `extract`

**What it does.** Searches the text for **indicators**: websites, UPI IDs, phone numbers, bank accounts, crypto wallets and social accounts. It also undoes disguises, so `site[.]com` and `site dot com` both become `site.com`. Common Tamil spellings such as `புள்ளி காம்` are handled too. The rules for this are in [`valai/spelling.py`](../valai/spelling.py).

It does this with **patterns** (also called regular expressions): exact descriptions of what a thing looks like. A phone number, for example, is ten digits starting with 6 to 9.

**Why patterns and not AI?** The same text always gives the same answer, and anyone can check why.

**In our example** it finds one indicator: the website `rapidcash-loans.example`. That address joins the queue of sites to visit. Addresses on the trusted list, such as a real bank's, are recorded but never visited.

**When the name is unclear, it asks.** "quick rupee dot com" could mean `quickrupee.com`, `quick-rupee.com` or `rupee.com`. Visiting the wrong one could accuse an innocent site. So VALAI visits nothing and shows the sentence on the **Complaints** page under *Which website is meant?*. An officer types or confirms the address, or presses **Not a website**. If an already reported site has almost the same name, VALAI suggests it. Names in Tamil letters are handled the same way, because one Tamil spelling can match several English ones.

**Whose number is it?** The victim's own details must not end up among the suspects. "My number is ..." and "my SBI account ..." are left out. "My friend gave me the number ..." is kept, because that number is the caller's.

**How well does it read?** [`lab/reading.py`](../lab/reading.py) holds 34 invented messy sentences: 18 for practice and 16 kept aside as an exam. Of the 13 details in the exam that it should find:

| | Before | Now |
|---|---|---|
| Found | 3 | 10 |
| Missed, but put to an officer | 0 | 3 |
| Missed silently | 10 | 0 |
| Wrong details added | 5 | 0 |

The exam was written before the rules were improved, but by the same author, who had also seen which exam sentences the old version failed. Real complaints are messier, so expect worse. Run it with `uv run python -m lab.reading`.

## Step 3: Visit the site in a sealed browser

**Files:** [`valai/capture.py`](../valai/capture.py) and [`valai/proxy.py`](../valai/proxy.py), run by [`valai/pipeline.py`](../valai/pipeline.py)

**What it does.** Opens the site in an invisible browser controlled by code, using a tool called Playwright. From the first page it chooses up to three more, preferring payment pages, then contact and login pages.

**In our example** it opens the home page, then `/apply`, `/pay` and `/contact`.

**Why sealed?** Scam sites are hostile. There are two guards:

- All traffic goes through a **proxy**, a gatekeeper between the browser and the internet. It refuses addresses inside your own home or office network. On unencrypted pages it allows only requests that *read* a page.
- The browser itself blocks requests that would *send* data. This also covers HTTPS pages, which are encrypted so the proxy cannot see inside them.

So VALAI cannot pay, sign in or submit a form. If a site cannot be opened, VALAI records why: CAPTCHA, timeout, blocked region and so on.

## Step 4: Save the evidence

**File:** [`valai/db.py`](../valai/db.py), functions `store_evidence`, `audit` and `verify_integrity`

**What it does.** Saves a screenshot and the code of each page, each named by its **hash**. A hash (here SHA-256) is a long fingerprint calculated from a file. Change one dot in the picture and the hash becomes completely different.

Every important action also goes into a log. Each entry contains the hash of the entry before it, which makes a **hash chain**. Changing an old entry breaks the chain from that point.

**Why.** It lets an officer show that nothing was altered after capture. **Check integrity** on the Evidence log page recalculates everything. It also shows one final hash to write in the case diary. That matters because someone with full control of the computer could rebuild the whole chain, but it would no longer match the value written on paper.

## Step 5: Look up the domain

**File:** [`valai/intel.py`](../valai/intel.py), function `lookup`

**What it does.** While the page is being visited, VALAI looks up public records about the **domain** (the site's name):

| Term | Meaning |
|---|---|
| Registrar | The company that sold the name |
| Hosting provider | The company whose computers serve the site |
| IP address | The numeric address of the server |
| DNS | The internet's phone book, which turns a name into an IP address |
| RDAP | The public service that says who registered a name, and when |
| TLS certificate | The document behind the padlock in a browser |

**In our example** the site was registered 6 days ago through "DomainBay Demo" and is hosted by "HostNest Demo". In the demo these records come from the lab, not the internet.

**Why.** A lender with a six-day-old website is suspicious. The registrar and host are also companies that could receive a notice.

## Step 6: Collect fingerprints

**File:** [`valai/fingerprint.py`](../valai/fingerprint.py), function `read`

**What it does.** Reads the captured pages for **fingerprints**, meaning identifiers that hint at who runs the site. Some are visible, like a UPI ID or a QR code. Others are inside the page code.

**In our example:**

| Fingerprint | Strength | Other sites with it |
|---|---|---|
| Razorpay **merchant key**, which tells the payment company whose account gets the money | Strong | 8 |
| Tawk.to **chat account**, behind the "chat with us" box | Strong | 9 |
| WhatsApp number | Medium | 9 |
| IP address, nameservers, page structure | Weak | Many |

**Why different strengths?** Thousands of unrelated sites can share one server, just as strangers share a street. They do not normally share a payment account. The strengths are listed under `link_strength` in [`valai/rules.json`](../valai/rules.json).

If a page leaks a Telegram bot's secret password, the fingerprint holds only a hash of it, which is enough to spot the same bot elsewhere. The secret does remain in the saved copy of the page, because that copy is evidence and is kept as captured. So the data folder must be kept private.

## Step 7: Link sites into operators

**File:** [`valai/graph.py`](../valai/graph.py), functions `link` and `assign_operators`

**What it does.** Joins two sites when they share a **strong** fingerprint. If A links to B and B links to C, all three form one group, called an **operator**.

- **Medium** fingerprints never join sites. If a pair shares at least two weaker kinds, including a medium one, it appears under *Possible links* for an officer to decide.
- **Weak** fingerprints alone do nothing.
- An identifier also found on a site cleared as benign is ignored.
- Sample settings that a developer copied and never filled in, such as `your-project-id`, are ignored.

**One important exception.** Two groups that take money through *different merchant accounts* are never joined by another shared identifier alone. A payment company checks who owns a merchant account. A chat account could come from a web designer who served both, or from a copied page. So VALAI shows the pair under *Possible links*, says what conflicts, and lets an officer choose **Join** or **Dismiss**.

If a site simply switches to a new merchant account, VALAI remembers the old one, so the site stays with its operator.

This is a **graph**: dots (sites) joined by lines (shared identifiers).

**Why are two sites linked?** Two sites in a group may share nothing directly. On the **Operators** page you can choose any two, and VALAI shows the chain between them (function `explain`). For example:

1. `kaasu-now.example` and `rapidcash-loans.example` use the same customer chat account.
2. `rapidcash-loans.example` and `securepay-desk.example` take payments into the same merchant account.

So `kaasu-now` and `securepay-desk` are linked *through* `rapidcash-loans`. To find the chain, VALAI starts at the first site and spreads outwards one step at a time until it reaches the second. This is called a **shortest path** search, the same idea a map app uses to find a route. When two chains are equally short, it picks the one with stronger identifiers.

A chain is only as strong as its weakest step. So each step also names an innocent explanation to rule out, and VALAI says what the link **depends on**. It finds this by removing one identifier and linking everything again. If the two sites come apart, the link depended on it.

**In our example** the site joins **Operator A**, with 11 sites. Nine share the merchant key. The other two take money through a UPI ID, but use the same chat account as the rest. Without that account the group would split.

The honest shop `kaveri-handlooms.example` uses the same server and the same payment company, but its own merchant key. It stays out.

**Remember:** a link is a strong hint, not proof. Two scammers who use only UPI IDs could hire the same web designer, and VALAI would still join them. That is why an officer can press **Not evidence** on any identifier.

## Step 8: Score the risk

**File:** [`valai/assess.py`](../valai/assess.py), class `Assessor`

**What it does.** Checks a list of **red flags**. Each has a **weight** from 0 to 100, and each one that applies shows its reason. Our site has 13, including:

| Weight | Red flag | Reason shown |
|---|---|---|
| 30 | One merchant key used by differently named sites | The same key runs on 8 other sites |
| 25 | Unrealistic returns or offers | "Personal loan in 10 minutes" |
| 22 | Domain registered recently | Registered 6 days ago |
| 22 | Fee demanded before any service | "Pay the refundable processing fee of ₹1,999…" |

**How weights combine.** They are not simply added. Each flag closes part of the gap that is left to 100:

- Start at 0. A flag of 30 takes the score to 30.
- The gap is now 70. A flag of 25 closes a quarter of it, 17.5, so the score is 47.5.
- And so on. The score can never pass 100.

**In our example** the result is **92%, Critical**, before any officer decision. It can rise later, for example when similar sites are confirmed as fraud. This number is a way to sort the work. It does *not* mean "92% likely to be a scam", because it has never been checked against real cases.

The same file suggests a category by counting keywords, here "Fake loan website". Weights, categories and keywords come from [`valai/rules.json`](../valai/rules.json) and can be changed in Settings.

**Where is the AI?** In [`valai/llm.py`](../valai/llm.py), and it is optional. If a language model is running on your own computer, it reads complaints in which the patterns found no website, clear or unclear, and gives a second opinion on the category. It cannot change the risk score. VALAI works fully without it.

## Step 9: Plan the fewest notices

**File:** [`valai/graph.py`](../valai/graph.py), function `plan`

**What it does.** Works out which companies to write to. A site counts as stopped when either:

- it goes offline, through its registrar or host, or
- every way of paying on it is blocked.

Sites that steal passwords, or take crypto or gift cards, must go offline, because no payment company can block those.

VALAI tries one notice, then every pair, then every three, up to four. The first size that stops everything is therefore the smallest possible. For very large groups it instead picks the most useful notice each time, and the page says so.

**In our example**, Operator A needs 2 notices instead of 11:

1. Razorpay, about the merchant key: stops 9 sites.
2. The UPI provider for `@okdemo`: stops the other 2.

This assumes each company acts on the notice. The operator can also open a new account later, which is why VALAI keeps watching (step 11).

## Step 10: A person decides, then the notice is drafted

**Files:** [`valai/app.py`](../valai/app.py) (functions `save_review`, `new_notice`, `notice_status`) and [`valai/reports.py`](../valai/reports.py)

**What it does.**

1. An **officer** reviews each site and accepts, changes or rejects the suggestion.
2. **Draft notice** works only when every site in that notice is verified. Otherwise the server refuses, even if someone gets around the button.
3. VALAI fills in the letter from the verified facts, as a Word file or PDF marked *DRAFT FOR OFFICER REVIEW. NOT ISSUED*.
4. An **administrator** approves it, which removes the draft marking.

**In our example** the first notice is addressed to Razorpay and lists 9 websites. It cites Section 79(3)(b) of the IT Act, the provision under which a company can lose its legal protection if it ignores an official notice about unlawful content. A legal expert must check the wording before any real use.

VALAI never sends anything. After the signed letter goes out by official channels, the administrator records it as issued.

## Step 11: Keep watching

**File:** [`valai/pipeline.py`](../valai/pipeline.py), class `Patrol`

- **Re-check.** Sites confirmed as fraud are visited again every 24 hours, and an alert shows what changed.
- **Watch.** Every 6 hours VALAI reads lists of new domains and visits up to 25 of them, the likeliest first. If one carries a known operator's fingerprint, it raises an alert, even before anyone has complained. If that site uses a different merchant account, the alert says it *may* belong to the operator. The demo has a pretend list. No real list is connected to this automatic watch yet.

Both run only while VALAI is running.

**Which 25?** ([`valai/watch.py`](../valai/watch.py), class `Chooser`) Almost every new website gets a security certificate, and each certificate is written into a public log. So new scam sites can be seen there early, but among a huge number of honest ones. VALAI has to choose from the name alone:

| Clue in the name | Points | Example |
|---|---|---|
| Imitates a protected name | 5 | `rnarina-bank` |
| Almost the same as a known operator's site | 5 | `quickrupee-3` |
| One changed letter in a name with a hyphen, which is often a coincidence | 3 | `nila-powar` |
| A word common in scams, or a brand scammers copy; two if they are of different kinds | 2 each | `crypto-profit-now`, `sbi-kyc-update` |
| A scam word plus a sign the site is meant for India | 2 more | `instant-loan-tamil` |
| A word known operators have used more than once (1 if it is also the scam word) | 2 | `nila-...` |

4 points or more is a strong pick.

It sorts by points and visits from the top. Names with a clue that do not fit wait for the next round. This is called **triage**: like a hospital, it cannot see everyone at once, so it decides who goes first. A clue only earns a visit. Whether a site belongs to an operator is still decided by its fingerprint.

**Does it work?** On a pretend list of 3,044 names with 26 scams ([`lab/newnames.py`](../lab/newnames.py)), taking the first 25 finds 0 scams. Choosing finds 21. The other 4 visits go to honest names such as `trichy-home-loans`, and the 5 scams it misses have names that give no hint, such as `blue-lotus-desk`. The same person invented the list and the rule, so expect less on real names.

**Trying it on real names, without visits** ([`valai/certlog.py`](../valai/certlog.py)). On the **New sites** page, **Read real names** opens the newest pages of a public certificate log. Think of a notebook that anyone may read: VALAI copies out the website names and ranks them, but it never goes to the websites. Only the log service sees your computer's internet address.

In one try it read 10,592 names, logged within about two minutes. 68 had a clue. That taught us three things:

- **Most clues are false alarms.** Many names were foreign betting sites. One ordinary-looking name was flagged only because it is one letter away from "indiapost". Honest names far outnumber scams, so even a good rule mostly finds honest ones. This is called the **base rate** problem.
- **Free hosting hides names.** On `offer.pages.dev`, the telling part is `offer`, not `pages.dev`. VALAI now looks at the right part.
- **A certificate is not always a new site.** Old sites renew theirs every few weeks or months, and the log does not say which is which.

**Fewer false alarms: clues must add up.** One common word used to be enough to flag a name. That is like stopping everyone who wears a hat. Now a name is a **strong** pick only if it imitates a known name, or has clues of two different kinds:

| Clue | Example | Strong? |
|---|---|---|
| One scam word | `royal-casino.com` | No |
| Two words about the same thing | `bet-casino.com` | No, it is one clue said twice |
| A scam word and a sign of India | `easy-loan.in` | Yes |
| Scam words about two different things | `crypto-profit.com` | Yes |
| Looks like a protected name | `hdfcbank-login.com` | Yes |
| A copied brand and nothing else | `facebook-fans.com` | No, fans and shops use brand names too |
| A copied brand and a scam word | `sbi-kyc.com` | Yes |

The rule was built using one set of real names, then tested once on 21,578 others. The old rule flagged 145 of those. This one gave 5 strong picks and 140 weak ones.

**What it costs.** On the pretend list, 16 of the 26 scams are strong. Another 5 are weak and 5 give no hint. Two honest names are strong too, such as `trichy-home-loans`, because an honest local lender looks like a fake one by name alone. Weak names go lower on the list but are not thrown away, so the 25 visits still reach the same 21 scams.

**What the numbers do not say.** Nobody opened these real sites, so we know the list is shorter, not how many scams are on it or were left off. One gap we could see: several names that look like imitations of Facebook or Instagram got no strong clue.

**Catching more: a word list made for names.** That gap had a simple cause. VALAI was using its list for reading *pages*, and pages and names do not talk alike. A page says "verify your account", but a name says `bank-kyc-verify`. So `NAME_WORDS` in [`valai/watch.py`](../valai/watch.py) is a second list, with brands scammers copy (SBI, LIC, Facebook, WhatsApp), account words (KYC, verify, block), papers (PAN, Aadhaar), rewards, refunds and more.

| Test | Before | Now |
|---|---|---|
| 28 invented scams, written before the change and used once | 5 strong | 20 strong |
| 20 invented honest names that are hard to judge | 0 strong | 2 strong |
| 23,940 real names not seen before | 8 strong sites | 10 strong sites |

This trade has a name. **Recall** is how many of the scams you catch. **Precision** is how many of your picks really are scams. Catching more usually means more mistakes, so both must be measured. Here the mistakes include `income-tax-consultant-kovai`, which could be an honest accountant.

Two things went wrong on the way. "Bonus" beside "casino" looked like two clues, but casinos always offer a bonus, so now they count as one. And "eb" (electricity board) appeared by accident inside computer codes such as `5eb`, so a one- or two-letter word must now stand alone.

The same author wrote the exam and the rule, so your own names are a fairer test. Try them under **New sites**, *Test your own names*.

## How accurate is the linking?

**File:** [`lab/accuracy.py`](../lab/accuracy.py)

To measure accuracy you need cases where the true answer is already known. This file holds 14 small invented ones. The real fingerprint and linking code (steps 6 and 7) reads them without seeing who runs each site, and the answers are compared afterwards.

It looks at every pair of sites in a case:

| Result | Meaning | Before the exception in step 7 | Now |
|---|---|---|---|
| Right link | Same operator, and VALAI joined them | 10 | 10 |
| Wrong link | Different people, but VALAI joined them | 8 | 1 |
| Missed link | Same operator, but VALAI did not join them | 7 | 7 |

Two percentages come from this:

- **Precision:** of the links VALAI made, how many were correct? It was 10 of 18 (56%). It is now 10 of 11 (91%).
- **Recall:** of the links it should have made, how many did it find? It was 10 of 17 (59%). It is still 10 of 17 (59%).

They pull against each other. Linking on weaker clues finds more, but makes more mistakes. For police work a wrong link is worse, because it can point at an innocent person.

**What it shows.** The exception removed almost all wrong links, at the price of one right link: an operator who really has two merchant accounts looks exactly like two operators with one designer. That link is not lost: it is shown as a possible link. Better reading later won one link back, because a UPI ID typed with spaces is now recognised. Of the 7 missed links, 4 reach an officer as *possible links*. The others happen when the operator changes or hides every strong identifier, or blocks the visit. The one wrong link left is two operators who share a designer and use only UPI IDs.

**What it does not show.** Many cases were chosen because they are hard, and there are only 14. The exception was also designed by looking at these same cases, like a student who has seen the exam paper. So 91% is not VALAI's accuracy on real complaints. Its use is comparison: after a change to the linking code, the numbers should get better, not worse. An automatic test checks that they never get worse.

## How the parts fit together

| File | Job |
|---|---|
| `valai/__main__.py` | Starts VALAI |
| `valai/app.py` | The **server**: answers the web page's requests and checks who is allowed to do what |
| `valai/static/` | The pages you see in your browser |
| `valai/pipeline.py` | The conductor: runs steps 2 to 8 in order, visiting four sites at a time |
| `valai/watch.py`, `valai/certlog.py` | Choose which new names to visit first, and read real names from a public log |
| `valai/config.py`, `valai/rules.json` | The editable rules, checked before they are saved |
| `tests/` | Automatic checks that the program still does what it should |

When an officer changes a decision, `refresh` in `pipeline.py` rebuilds the links and scores from the saved facts. No site has to be visited again.

## Try it yourself

Start VALAI with `uv run python -m valai --demo`, create an account, and load the demo complaints.

1. **See why linking matters.** Open **Operators**, choose **Operator A**, and find *Chat widget account* under *Evidence for each link*. Press **Not evidence**. The 11 sites split into 9 and 2. Then press **Undo** under *Link decisions*.
2. **See a score change.** Open `rapidcash-loans.example` under **Sites** and press **Reject** on the top red flag. The score drops. Press **Undo**.
3. **See the watch work.** On **Overview**, press **Put a new Operator A site online** and wait for the alert. Then open **New sites** and *See the names and why they were chosen*.
4. **Measure the linking.** At the bottom of **Overview**, press **Measure linking accuracy** and look at which cases go wrong.
5. **Settle an unclear name.** On **Overview**, press **Add 4 messy complaints**, then open **Complaints**. Two are read without help. Two ask you which website is meant.
6. **Follow a chain.** On **Operators**, under *Why are two sites linked?*, choose `kaasu-now.example` and `securepay-desk.example`. Which step would you check first?
7. **Look at the real internet, safely.** On **New sites**, press **Read real names**. Which names would you skip, and why? Do not open any of them.
8. **Beat the rule.** On **New sites**, under *Test your own names*, type five scam names and five honest ones. Which scams get through? Which honest names are picked?

## What VALAI cannot do yet

- **Its real-world accuracy is unknown.** It has only been measured on invented data.
- **It misses sites that share nothing.** An operator with a new account for every site will not be linked.
- **It can link too much.** When no merchant accounts conflict, one shared strong identifier is enough to join sites, even if it belongs to an innocent supplier. An officer has to notice and reject it.
- **It overlooks new scam sites with ordinary names.** The watch chooses by name, so `blue-lotus-desk` is unlikely to be visited until someone complains.
- **It can misread messy text.** "quick rupee.com", with a real dot, is still read as `rupee.com`. Spellings nobody has thought of yet will be missed.
- **Notices need a legal check** before any real use.
