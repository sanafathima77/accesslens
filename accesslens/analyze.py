#!/usr/bin/env python3
"""
AccessLens — IAM Access Risk & Segregation-of-Duties (SoD) Analyzer
===================================================================

Reads an access export (one row per user, with their granted entitlements)
and flags three classes of identity risk that every IAM / access-governance
team cares about:

  1. Segregation-of-Duties (SoD) violations
        A user holds a "toxic combination" of entitlements that, together,
        let one person commit and conceal fraud (e.g. create a vendor AND
        approve payments to it). SoD is the single most common audit finding
        in IAM.

  2. Over-privileged accounts ("access creep")
        A user holds far more entitlements than the typical person in the
        same role. This is how least-privilege quietly erodes over time.

  3. Dormant / orphaned accounts
        Active accounts that have not logged in for a long time, and disabled
        accounts that STILL carry entitlements (a deprovisioning failure).

It produces a console summary and a self-contained HTML report.

Run:
    python analyze.py --input sample_data/access_export.csv \
                      --rules sod_rules.json --out report.html

No third-party dependencies — standard library only.
"""

from __future__ import annotations
import argparse
import csv
import json
import html
import statistics
from collections import defaultdict
from datetime import datetime, date

# --- severity weights used to turn findings into a 0-100 risk score ----------
SEVERITY_WEIGHT = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 12, "LOW": 5}
DORMANT_DAYS = 90          # active account with no login in this many days = dormant
OVERPRIV_FACTOR = 1.75     # entitlements > role_median * factor  -> over-privileged
OVERPRIV_MIN_GAP = 3       # ...and at least this many extra entitlements


# =============================================================================
# Loading
# =============================================================================
def load_users(path: str) -> list[dict]:
    """Read the CSV export into a list of normalised user records."""
    users = []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            ents = {e.strip() for e in row.get("entitlements", "").split(";") if e.strip()}
            users.append({
                "user_id": row["user_id"].strip(),
                "name": row.get("full_name", "").strip(),
                "department": row.get("department", "").strip(),
                "role": row.get("role", "").strip(),
                "status": row.get("status", "active").strip().lower(),
                "last_login": _parse_date(row.get("last_login", "")),
                "entitlements": ents,
            })
    return users


def _parse_date(value: str):
    value = (value or "").strip()
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%m/%d/%Y"):
        try:
            return datetime.strptime(value, fmt).date()
        except ValueError:
            continue
    return None


# =============================================================================
# Detection rules
# =============================================================================
def check_sod(user: dict, rules: list[dict]) -> list[dict]:
    """A violation fires when the user holds EVERY entitlement in a rule's set."""
    findings = []
    held = user["entitlements"]
    for rule in rules:
        required = set(rule["entitlements"])
        if required.issubset(held):
            findings.append({
                "type": "SoD Violation",
                "severity": rule.get("severity", "HIGH"),
                "detail": f"{rule['name']}: {rule['description']}",
                "evidence": ", ".join(sorted(required)),
            })
    return findings


def check_over_privileged(user: dict, role_median: dict) -> list[dict]:
    """Flag users holding far more entitlements than their role's median."""
    n = len(user["entitlements"])
    median = role_median.get(user["role"], 0)
    if median and n > median * OVERPRIV_FACTOR and (n - median) >= OVERPRIV_MIN_GAP:
        return [{
            "type": "Over-Privileged",
            "severity": "MEDIUM",
            "detail": (f"Holds {n} entitlements vs role median of {median} "
                       f"for '{user['role']}' (possible access creep)."),
            "evidence": f"{n} entitlements",
        }]
    return []


def check_lifecycle(user: dict, today: date) -> list[dict]:
    """Dormant active accounts and orphaned (disabled-but-entitled) accounts."""
    findings = []
    has_admin = any(e.startswith("admin.") for e in user["entitlements"])

    if user["status"] == "disabled" and user["entitlements"]:
        findings.append({
            "type": "Orphaned Account",
            "severity": "HIGH",
            "detail": "Account is disabled but still carries entitlements "
                      "(deprovisioning incomplete).",
            "evidence": f"{len(user['entitlements'])} entitlements remain",
        })

    if user["status"] == "active" and user["last_login"]:
        idle = (today - user["last_login"]).days
        if idle >= DORMANT_DAYS:
            sev = "HIGH" if has_admin else "MEDIUM"
            note = " — PRIVILEGED account" if has_admin else ""
            findings.append({
                "type": "Dormant Account",
                "severity": sev,
                "detail": f"No login for {idle} days{note}. Candidate for review/disable.",
                "evidence": f"last login {user['last_login']}",
            })
    return findings


# =============================================================================
# Scoring
# =============================================================================
def score(findings: list[dict]) -> int:
    """Sum severity weights, capped at 100."""
    return min(100, sum(SEVERITY_WEIGHT.get(f["severity"], 0) for f in findings))


def band(value: int) -> str:
    if value >= 60:
        return "CRITICAL"
    if value >= 35:
        return "HIGH"
    if value >= 15:
        return "MEDIUM"
    return "LOW"


# =============================================================================
# Orchestration
# =============================================================================
def analyze(users: list[dict], rules: list[dict], today: date | None = None) -> list[dict]:
    today = today or date.today()

    # Baseline: median entitlement count per role (peer comparison for access creep)
    by_role = defaultdict(list)
    for u in users:
        by_role[u["role"]].append(len(u["entitlements"]))
    role_median = {r: int(statistics.median(c)) for r, c in by_role.items()}

    results = []
    for u in users:
        findings = (check_sod(u, rules)
                    + check_over_privileged(u, role_median)
                    + check_lifecycle(u, today))
        s = score(findings)
        results.append({**u, "findings": findings, "risk_score": s, "risk_band": band(s)})

    results.sort(key=lambda r: r["risk_score"], reverse=True)
    return results


# =============================================================================
# Output
# =============================================================================
def print_summary(results: list[dict]) -> None:
    total = len(results)
    flagged = [r for r in results if r["findings"]]
    by_band = defaultdict(int)
    for r in flagged:
        by_band[r["risk_band"]] += 1

    print("\n" + "=" * 60)
    print("  ACCESSLENS — ACCESS RISK SUMMARY")
    print("=" * 60)
    print(f"  Identities analyzed : {total}")
    print(f"  Identities flagged  : {len(flagged)}")
    for b in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if by_band[b]:
            print(f"     {b:<9}: {by_band[b]}")
    print("-" * 60)
    print("  TOP RISKS")
    for r in flagged[:8]:
        print(f"  [{r['risk_band']:^8}] {r['risk_score']:>3}  "
              f"{r['user_id']:<10} {r['name']:<18} ({len(r['findings'])} findings)")
    print("=" * 60 + "\n")


def write_html(results: list[dict], path: str) -> None:
    flagged = [r for r in results if r["findings"]]
    counts = defaultdict(int)
    for r in flagged:
        counts[r["risk_band"]] += 1

    def esc(x):  # short alias
        return html.escape(str(x))

    cards = "".join(
        f'<div class="card {b.lower()}"><div class="n">{counts[b]}</div>'
        f'<div class="l">{b}</div></div>'
        for b in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    )

    rows = []
    for r in flagged:
        items = "".join(
            f'<li><span class="sev {f["severity"].lower()}">{esc(f["severity"])}</span>'
            f'<b>{esc(f["type"])}</b> — {esc(f["detail"])}'
            f'<code>{esc(f["evidence"])}</code></li>'
            for f in r["findings"]
        )
        rows.append(
            f'<tr class="{r["risk_band"].lower()}">'
            f'<td class="score">{r["risk_score"]}<span>{esc(r["risk_band"])}</span></td>'
            f'<td><b>{esc(r["name"])}</b><br><small>{esc(r["user_id"])} · '
            f'{esc(r["role"])} · {esc(r["department"])}</small></td>'
            f'<td><ul>{items}</ul></td></tr>'
        )

    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>AccessLens Report</title><style>
:root{{--bg:#0e1117;--c:#e6e8ec;--mut:#8b919e;--line:#222a36;
--crit:#ff5c6c;--high:#ff9f43;--med:#ffd24d;--low:#6fcf97;}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--c);
font:15px/1.55 system-ui,sans-serif;padding:32px}}
h1{{font-size:1.5rem;margin:0 0 4px}}.sub{{color:var(--mut);margin-bottom:24px;font-size:.9rem}}
.cards{{display:flex;gap:14px;margin-bottom:26px;flex-wrap:wrap}}
.card{{flex:1;min-width:120px;border:1px solid var(--line);border-radius:12px;
padding:16px 18px;background:#141a23}}.card .n{{font-size:2rem;font-weight:700}}
.card .l{{color:var(--mut);font-size:.72rem;letter-spacing:.12em;text-transform:uppercase}}
.card.critical{{border-left:4px solid var(--crit)}}.card.high{{border-left:4px solid var(--high)}}
.card.medium{{border-left:4px solid var(--med)}}.card.low{{border-left:4px solid var(--low)}}
table{{width:100%;border-collapse:collapse}}td{{border-top:1px solid var(--line);
padding:14px 12px;vertical-align:top}}
.score{{font-size:1.5rem;font-weight:700;text-align:center;width:90px}}
.score span{{display:block;font-size:.6rem;letter-spacing:.1em;color:var(--mut)}}
tr.critical .score{{color:var(--crit)}}tr.high .score{{color:var(--high)}}
tr.medium .score{{color:var(--med)}}tr.low .score{{color:var(--low)}}
ul{{margin:0;padding-left:0;list-style:none}}li{{margin-bottom:8px}}
.sev{{display:inline-block;font-size:.62rem;font-weight:700;letter-spacing:.06em;
padding:2px 7px;border-radius:4px;margin-right:8px;color:#0e1117}}
.sev.critical{{background:var(--crit)}}.sev.high{{background:var(--high)}}
.sev.medium{{background:var(--med)}}.sev.low{{background:var(--low)}}
code{{display:block;color:var(--mut);font-size:.78rem;margin-top:3px}}
small{{color:var(--mut)}}</style></head><body>
<h1>AccessLens — Access Risk Report</h1>
<div class="sub">{len(flagged)} of {len(results)} identities flagged · generated {date.today()}</div>
<div class="cards">{cards}</div>
<table><tbody>{''.join(rows)}</tbody></table>
</body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


# =============================================================================
def main() -> None:
    p = argparse.ArgumentParser(description="AccessLens — IAM access risk analyzer")
    p.add_argument("--input", default="sample_data/access_export.csv")
    p.add_argument("--rules", default="sod_rules.json")
    p.add_argument("--out", default="report.html")
    args = p.parse_args()

    users = load_users(args.input)
    rules = json.load(open(args.rules, encoding="utf-8"))["sod_rules"]
    results = analyze(users, rules)

    print_summary(results)
    write_html(results, args.out)
    print(f"  HTML report written to: {args.out}\n")


if __name__ == "__main__":
    main()
