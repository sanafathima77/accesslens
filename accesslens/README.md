# AccessLens — IAM Access Risk & Segregation-of-Duties Analyzer

> Give it an access export. It tells you who can defraud you, who has too much, and who shouldn't have access at all.

AccessLens reads a list of users and their granted entitlements and flags the
three risks that drive almost every identity-governance audit finding:

| Risk | What it catches | Why it matters |
|------|-----------------|----------------|
| **Segregation-of-Duties (SoD) violations** | One person holding a *toxic combination* of entitlements (e.g. create a vendor **and** approve payments to it) | A single insider can commit and conceal fraud |
| **Over-privileged accounts** | Users holding far more entitlements than peers in the same role | Least-privilege erodes silently over time ("access creep") |
| **Dormant / orphaned accounts** | Active accounts unused for 90+ days, and disabled accounts that *still* carry access | Unused and un-deprovisioned access is a prime attack surface |

It outputs a console summary and a self-contained **HTML risk report** with a
0–100 score and severity band per identity.

## The problem it solves
In any enterprise, entitlements accumulate faster than they're cleaned up.
The dangerous part isn't a single permission — it's *combinations*. SoD is the
control that says "the person who raises a payment cannot also approve it."
AccessLens encodes those rules and checks every identity against them
automatically, instead of an analyst eyeballing a spreadsheet.

## How it works
1. **Load** — parse the access export (`sample_data/access_export.csv`).
2. **SoD check** — a violation fires when a user holds *every* entitlement in a
   toxic-combination rule (`sod_rules.json`).
3. **Peer baseline** — compute the median entitlement count per role; flag users
   exceeding `median × 1.75` as over-privileged.
4. **Lifecycle check** — dormant active accounts and orphaned disabled accounts;
   dormancy on a *privileged* account is escalated.
5. **Score** — sum severity weights (CRITICAL 40 / HIGH 25 / MEDIUM 12 / LOW 5),
   cap at 100, assign a band, and rank.

The SoD rules live in a separate JSON file on purpose — in the real world a
governance team owns those rules, so they should be editable without touching code.

## Run it
```bash
python analyze.py                       # uses the bundled sample data
python analyze.py --input my_export.csv --rules sod_rules.json --out report.html
python -m unittest discover -s tests    # run the tests
```
No third-party dependencies — Python standard library only.

## Input format
One row per user; entitlements are `;`-separated:
```
user_id,full_name,department,role,status,last_login,entitlements
U1002,Daniel Roy,Finance,AP Clerk,active,2026-05-18,payment.create;payment.approve;vendor.create
```

## Sample output
```
  Identities analyzed : 15
  Identities flagged  : 10
     CRITICAL : 1
  TOP RISKS
  [CRITICAL]  80  U1002  Daniel Roy  (2 findings)   # create + approve payments
```

## Honest limitations
- The SoD rule set here is illustrative; a production deployment would import the
  organisation's real entitlement catalogue and rule library.
- Over-privilege detection is a statistical heuristic (peer comparison), not a
  substitute for a proper access-review workflow.
- It analyses a point-in-time export; continuous monitoring would consume live
  IGA / directory data.

## Where this would sit in a real stack
A lightweight, transparent layer that complements an IGA platform (SailPoint,
Saviynt) — useful for ad-hoc audits, pre-recertification triage, and catching
SoD gaps between formal review cycles.
