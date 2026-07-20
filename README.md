# Phishing Triage Analyzer

A Python tool that automates non-expert phishing triage: it scans an email
against 11 red flags, scores it, and classifies it using a three-tier
decision tree — turning a manual checklist into a repeatable, auditable
process.

## Why this exists

Security awareness training often gives non-technical staff a checklist of
things to look for in a suspicious email, then leaves the actual judgment
call ("is this bad enough to report?") up to individual interpretation.
This tool encodes that checklist and judgment call into consistent,
explainable logic — the same email always gets the same verdict, and the
report shows exactly which signals drove that verdict.

## The 11 red flags

| # | Flag | What it catches |
|---|------|------------------|
| 1 | Sender display-name / domain mismatch | Display name claims to be a known org, but the actual sending domain doesn't match |
| 2 | Urgency / fear / authority language | Phrases like "act now," "account suspended," "final notice" used to short-circuit careful reading |
| 3 | Requests credentials or MFA/OTP code | Asks for a password, username, or one-time security code |
| 4 | Requests payment or banking details | Asks for wire transfers, gift cards, account/routing numbers, crypto |
| 5 | Shortened URL hides destination | Uses bit.ly, tinyurl, etc. to obscure where a link actually goes |
| 6 | Link points to a raw IP address | Link target is a bare IP instead of a domain name — almost never legitimate |
| 7 | Lookalike / typosquatted domain | Link domain uses tricks like `paypa1.com` or extra hyphens to mimic a real brand |
| 8 | Dangerous attachment extension | Attachment is a `.exe`, `.scr`, `.js`, `.iso`, or similar executable type |
| 9 | Generic greeting | "Dear Customer" instead of the recipient's actual name — a mass-phishing signal |
| 10 | Grammar / phrasing anomalies | Awkward templated phrasing common in phishing kits |
| 11 | Reply-To differs from From | A common spoofing trick: the visible sender and the actual reply address don't match |

Each flag is implemented as its own function, so any single check can be
read, tested, or tuned independently of the others.

## How scoring and the decision tree work

Each triggered flag adds points to a running score (weighted 1–3 depending
on severity). Three flags — **credential requests**, **payment requests**,
and **dangerous attachments** — are marked "critical" because they
represent direct, high-consequence asks.

```
                    ┌─────────────────────┐
                    │   Run all 11 checks  │
                    └──────────┬──────────┘
                               │
                    ┌──────────▼──────────┐
              Yes   │ 2+ critical flags?  │
        ┌───────────┤                     │
        │           └──────────┬──────────┘
        │                      │ No
        ▼                      ▼
   MALICIOUS          ┌─────────────────────┐
   Block & Escalate    │ Score >= 10?        │──Yes──▶ MALICIOUS
                       └──────────┬──────────┘         Block & Escalate
                                  │ No
                       ┌──────────▼──────────┐
                       │ Score >= 3?         │──Yes──▶ SUSPICIOUS
                       └──────────┬──────────┘         Warn User
                                  │ No
                                  ▼
                              SAFE
                              Close
```

The critical-combo override exists because two dangerous asks together
(e.g. "give us your password" *and* "open this .exe") are malicious
regardless of how the point total shakes out — that combination isn't
something a normal legitimate email would ever contain.

| Verdict | Trigger condition | Action |
|---|---|---|
| **Safe** | Score < 3, fewer than 2 critical flags | Close |
| **Suspicious** | Score 3–9, fewer than 2 critical flags | Warn User |
| **Malicious** | Score ≥ 10, OR 2+ critical flags | Block & Escalate |

## Sample output

```
### SAMPLE 1 (expected: Malicious) ###
================================================================
PHISHING TRIAGE REPORT
================================================================
From:     PayPal Security <security@paypa1-verify-support.com>
Subject:  URGENT: Your account will be suspended within 24 hours
----------------------------------------------------------------
RED FLAG CHECKLIST
----------------------------------------------------------------
[FLAGGED] Sender display-name / domain mismatch
                 -> Domain 'paypa1-verify-support.com' does not match
                    expected organization domain(s) ['paypal.com']
[FLAGGED] Urgency / fear / authority language
                 -> Urgency/fear language found: ['urgent', 'immediately', 'suspended']
[FLAGGED] Requests credentials or MFA/OTP code
[FLAGGED] Dangerous attachment extension
                 -> Dangerous attachment type(s): ['account_details.exe']
...
----------------------------------------------------------------
Score: 16   |   Critical flags: 2
VERDICT: Malicious
ACTION:  Block & Escalate
Why:     2 critical red flags triggered together (e.g. credential/payment
         request + dangerous element) — escalated regardless of point total.
================================================================
```

Full run output for four test cases (Malicious, Suspicious, Safe, and a
Netflix-billing-style phishing sample) is included in `triage_output_all4.txt`.

## How to run it

Requires Python 3.7+ (standard library only — no installs needed).

```bash
python phishing_triage_analyzer.py
```

To save output to a file:

```bash
python phishing_triage_analyzer.py > triage_output.txt
```

To test your own email, open `phishing_triage_analyzer.py`, find the
`_demo()` function near the bottom, and add a new `EmailSample(...)` block
following the existing examples, then re-run the script.

## Running the tests

Unit tests cover all 11 detectors individually (one hit case + one clean
case each) plus the decision-tree boundaries (safe/suspicious/malicious
thresholds and the critical-flag override).

```bash
pip install -r requirements-dev.txt
pytest tests/
```

## Limitations / future work

- Keyword and pattern lists (urgency phrases, grammar anomalies) are
  illustrative, not exhaustive — a production version would draw from a
  maintained threat-intel feed.
- Link analysis is done on raw URL strings; it doesn't follow redirects
  or check a live reputation database (e.g. Google Safe Browsing).
- Thresholds (`SUSPICIOUS_THRESHOLD`, `MALICIOUS_THRESHOLD`) are tunable
  constants — an organization would calibrate these against their own
  historical phishing reports rather than using the defaults as-is.
