"""
Phishing Triage Analyzer
=========================
A non-expert triage checklist + decision tree, automated.

Scans an email sample against 11 red flags and classifies it using:

    Safe        -> Close
    Suspicious  -> Warn User
    Malicious   -> Block & Escalate

Usage:
    python phishing_triage_analyzer.py            # runs built-in demo emails
    (or import EmailSample / TriageAnalyzer into your own script)
"""

from dataclasses import dataclass, field
from typing import List, Tuple
from urllib.parse import urlparse
import re
import sys

# Force UTF-8 output so redirecting to a file (>) on Windows doesn't crash
# on any non-ASCII characters (Windows consoles default to cp1252).
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. Input structure
# ---------------------------------------------------------------------------

@dataclass
class EmailSample:
    """A normalized representation of one email to be triaged."""
    display_name: str          # e.g. "IT Support Desk"
    from_address: str          # e.g. "it-support@paypa1-secure.com"
    reply_to: str = ""         # often blank; flag if it differs from from_address
    subject: str = ""
    body: str = ""
    links: List[str] = field(default_factory=list)
    attachments: List[str] = field(default_factory=list)
    expected_domains: List[str] = field(default_factory=list)  # trusted domains for this org


# ---------------------------------------------------------------------------
# 2. Reference data used by the detectors
# ---------------------------------------------------------------------------

URGENCY_KEYWORDS = [
    "urgent", "immediately", "act now", "verify your account", "suspended",
    "unauthorized access", "final notice", "action required", "within 24 hours",
    "your account will be locked", "limited time", "failure to comply",
    "legal action", "confirm your identity",
]

CREDENTIAL_REQUEST_PATTERNS = [
    r"\bpassword\b", r"\busername\b", r"\blogin\s?credentials\b",
    r"\bmfa\s?code\b", r"\bone[-\s]?time\s?(pass)?code\b", r"\botp\b",
    r"\bsecurity code\b", r"\bverify your (account|identity)\b",
]

PAYMENT_REQUEST_PATTERNS = [
    r"\bwire transfer\b", r"\bgift card\b", r"\bpayment\b", r"\binvoice attached\b",
    r"\brouting number\b", r"\baccount number\b", r"\bbitcoin\b", r"\bcrypto\b",
    r"\bupdate your billing\b", r"\bpayroll\b",
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
]

DANGEROUS_EXTENSIONS = [
    ".exe", ".scr", ".js", ".iso", ".vbs", ".bat", ".cmd", ".jar", ".msi", ".ps1", ".hta",
]

GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear valued customer", "dear account holder",
    "dear sir/madam", "dear member", "hello user",
]

# very small illustrative sample; a real tool would use a maintained list / API
GRAMMAR_ANOMALY_PATTERNS = [
    r"\bkindly\b.{0,15}\brevert\b", r"\bplease to inform\b", r"\bdo the needful\b",
    r"\byour account is[a-z\s]{0,10}suspend\b", r"\bwe are regret to\b",
]


# ---------------------------------------------------------------------------
# 3. Red flag detectors — one function per check, each isolated & testable
# ---------------------------------------------------------------------------

def check_display_name_domain_mismatch(email: EmailSample) -> Tuple[bool, str]:
    """Flag 1: Display name implies a known org, but the domain doesn't match it."""
    name = email.display_name.lower()
    domain = email.from_address.split("@")[-1].lower() if "@" in email.from_address else ""
    if not email.expected_domains:
        # No org context given — fall back to a weaker heuristic: does the display
        # name contain a brand word not found anywhere in the domain?
        brand_words = re.findall(r"[a-zA-Z]{4,}", name)
        if brand_words and domain and not any(w in domain for w in brand_words):
            return True, f"Display name '{email.display_name}' shares no words with domain '{domain}'"
        return False, ""
    if domain and all(domain != d.lower() and not domain.endswith("." + d.lower())
                       for d in email.expected_domains):
        return True, f"Domain '{domain}' does not match expected organization domain(s) {email.expected_domains}"
    return False, ""


def check_urgency_language(email: EmailSample) -> Tuple[bool, str]:
    """Flag 2: Urgency / fear / authority trigger phrases."""
    text = f"{email.subject} {email.body}".lower()
    hits = [kw for kw in URGENCY_KEYWORDS if kw in text]
    if hits:
        return True, f"Urgency/fear language found: {hits[:3]}"
    return False, ""


def check_credential_request(email: EmailSample) -> Tuple[bool, str]:
    """Flag 3: Requests for credentials, passwords, or MFA/OTP codes."""
    text = f"{email.subject} {email.body}".lower()
    hits = [p for p in CREDENTIAL_REQUEST_PATTERNS if re.search(p, text)]
    if hits:
        return True, "Email asks for login credentials or a security/MFA code"
    return False, ""


def check_payment_request(email: EmailSample) -> Tuple[bool, str]:
    """Flag 4: Requests for payment, banking details, or gift cards."""
    text = f"{email.subject} {email.body}".lower()
    hits = [p for p in PAYMENT_REQUEST_PATTERNS if re.search(p, text)]
    if hits:
        return True, "Email references payment, wire transfer, or financial details"
    return False, ""


def check_url_shorteners(email: EmailSample) -> Tuple[bool, str]:
    """Flag 5: Links use URL-shortening services that hide the real destination."""
    hits = [l for l in email.links if any(s in l.lower() for s in URL_SHORTENERS)]
    if hits:
        return True, f"Shortened URL(s) found: {hits}"
    return False, ""


def check_raw_ip_links(email: EmailSample) -> Tuple[bool, str]:
    """Flag 6: Links point directly to a raw IP address instead of a domain."""
    ip_pattern = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    hits = []
    for l in email.links:
        try:
            host = urlparse(l if "://" in l else "http://" + l).hostname or ""
        except ValueError:
            host = ""
        if ip_pattern.match(host):
            hits.append(l)
    if hits:
        return True, f"Link(s) resolve to raw IP addresses: {hits}"
    return False, ""


def check_lookalike_domains(email: EmailSample) -> Tuple[bool, str]:
    """Flag 7: Links use lookalike/typosquatted domains (0 for o, 1 for l, extra hyphens, etc.)."""
    suspicious_markers = [r"\d(?=[a-z])", r"-secure", r"-verify", r"-support\d*\.", r"[a-z]{6,}-[a-z]{3,}\."]
    hits = []
    for l in email.links:
        try:
            host = urlparse(l if "://" in l else "http://" + l).hostname or ""
        except ValueError:
            host = ""
        if any(re.search(pat, host) for pat in suspicious_markers):
            hits.append(l)
    if hits:
        return True, f"Link(s) resemble typosquatted/lookalike domains: {hits}"
    return False, ""


def check_dangerous_attachments(email: EmailSample) -> Tuple[bool, str]:
    """Flag 8: Attachment has a dangerous/executable extension."""
    hits = [a for a in email.attachments if any(a.lower().endswith(ext) for ext in DANGEROUS_EXTENSIONS)]
    if hits:
        return True, f"Dangerous attachment type(s): {hits}"
    return False, ""


def check_generic_greeting(email: EmailSample) -> Tuple[bool, str]:
    """Flag 9: Generic greeting instead of the recipient's actual name (mass-phishing indicator)."""
    text = email.body.lower()
    hits = [g for g in GENERIC_GREETINGS if g in text]
    if hits:
        return True, f"Generic greeting used: '{hits[0]}'"
    return False, ""


def check_grammar_anomalies(email: EmailSample) -> Tuple[bool, str]:
    """Flag 10: Awkward phrasing / grammar patterns common in phishing templates."""
    text = f"{email.subject} {email.body}".lower()
    hits = [p for p in GRAMMAR_ANOMALY_PATTERNS if re.search(p, text)]
    if hits:
        return True, "Awkward/non-native phrasing typical of templated phishing text"
    return False, ""


def check_reply_to_mismatch(email: EmailSample) -> Tuple[bool, str]:
    """Flag 11: Reply-To address is set and differs from the From address (common spoofing trick)."""
    if email.reply_to and email.reply_to.strip().lower() != email.from_address.strip().lower():
        return True, f"Reply-To ('{email.reply_to}') differs from From ('{email.from_address}')"
    return False, ""


# Registry: (name, function, weight, is_critical)
# Critical flags contribute extra weight and can trigger an override to Malicious
# when combined with any other flag, because they represent high-consequence asks.
DETECTORS = [
    ("Sender display-name / domain mismatch", check_display_name_domain_mismatch, 2, False),
    ("Urgency / fear / authority language", check_urgency_language, 1, False),
    ("Requests credentials or MFA/OTP code", check_credential_request, 3, True),
    ("Requests payment or banking details", check_payment_request, 3, True),
    ("Shortened URL hides destination", check_url_shorteners, 1, False),
    ("Link points to raw IP address", check_raw_ip_links, 2, False),
    ("Lookalike / typosquatted domain", check_lookalike_domains, 2, False),
    ("Dangerous attachment extension", check_dangerous_attachments, 3, True),
    ("Generic greeting (mass phishing)", check_generic_greeting, 1, False),
    ("Grammar/phrasing anomalies", check_grammar_anomalies, 1, False),
    ("Reply-To differs from From address", check_reply_to_mismatch, 2, False),
]


# ---------------------------------------------------------------------------
# 4. Scoring + decision tree
# ---------------------------------------------------------------------------

@dataclass
class TriageResult:
    results: List[Tuple[str, bool, str]]  # (flag name, triggered, evidence)
    score: int
    critical_count: int
    verdict: str
    action: str
    rationale: str


class TriageAnalyzer:
    """Runs all detectors, scores the email, and applies the decision tree."""

    # Thresholds — tune these to your organization's risk tolerance
    SUSPICIOUS_THRESHOLD = 3    # score >= this -> at least Suspicious
    MALICIOUS_THRESHOLD = 10    # score >= this -> Malicious

    def analyze(self, email: EmailSample) -> TriageResult:
        results = []
        score = 0
        critical_count = 0

        for name, func, weight, is_critical in DETECTORS:
            triggered, evidence = func(email)
            results.append((name, triggered, evidence))
            if triggered:
                score += weight
                if is_critical:
                    critical_count += 1

        verdict, action, rationale = self._classify(score, critical_count)

        return TriageResult(
            results=results,
            score=score,
            critical_count=critical_count,
            verdict=verdict,
            action=action,
            rationale=rationale,
        )

    def _classify(self, score: int, critical_count: int) -> Tuple[str, str, str]:
        """
        Decision tree (matches slide):

            Safe        -> Close
            Suspicious  -> Warn User
            Malicious   -> Block & Escalate

        Override rule: two or more "critical" flags together (e.g. credential
        request + dangerous attachment) escalate straight to Malicious even if
        the raw point total is below the normal threshold, because that
        combination has high real-world consequence.
        """
        if critical_count >= 2:
            return (
                "Malicious",
                "Block & Escalate",
                f"{critical_count} critical red flags triggered together "
                "(e.g. credential/payment request + dangerous element) — "
                "escalated regardless of point total.",
            )
        if score >= self.MALICIOUS_THRESHOLD:
            return (
                "Malicious",
                "Block & Escalate",
                f"Score {score} meets/exceeds malicious threshold "
                f"({self.MALICIOUS_THRESHOLD}).",
            )
        if score >= self.SUSPICIOUS_THRESHOLD:
            return (
                "Suspicious",
                "Warn User",
                f"Score {score} meets/exceeds suspicious threshold "
                f"({self.SUSPICIOUS_THRESHOLD}) but is below malicious threshold.",
            )
        return (
            "Safe",
            "Close",
            f"Score {score} is below suspicious threshold "
            f"({self.SUSPICIOUS_THRESHOLD}); no critical flags triggered.",
        )


# ---------------------------------------------------------------------------
# 5. Report rendering
# ---------------------------------------------------------------------------

def render_report(email: EmailSample, result: TriageResult) -> str:
    lines = []
    lines.append("=" * 64)
    lines.append("PHISHING TRIAGE REPORT")
    lines.append("=" * 64)
    lines.append(f"From:     {email.display_name} <{email.from_address}>")
    lines.append(f"Subject:  {email.subject}")
    lines.append("-" * 64)
    lines.append("RED FLAG CHECKLIST")
    lines.append("-" * 64)
    for name, triggered, evidence in result.results:
        mark = "FLAGGED" if triggered else "clear  "
        lines.append(f"[{mark}] {name}")
        if triggered and evidence:
            lines.append(f"                 -> {evidence}")
    lines.append("-" * 64)
    lines.append(f"Score: {result.score}   |   Critical flags: {result.critical_count}")
    lines.append(f"VERDICT: {result.verdict}")
    lines.append(f"ACTION:  {result.action}")
    lines.append(f"Why:     {result.rationale}")
    lines.append("=" * 64)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 6. Demo — run this file directly to see it work on sample emails
# ---------------------------------------------------------------------------

def _demo():
    analyzer = TriageAnalyzer()

    malicious_sample = EmailSample(
        display_name="PayPal Security",
        from_address="security@paypa1-verify-support.com",
        reply_to="reply@totally-different-domain.ru",
        subject="URGENT: Your account will be suspended within 24 hours",
        body=(
            "Dear Customer,\n\n"
            "We detected unauthorized access to your account. To avoid suspension, "
            "kindly verify your identity immediately by confirming your password and "
            "one-time code at the link below. Failure to comply will result in "
            "permanent account closure.\n\n"
            "We are regret to inform you this is your final notice.\n\n"
            "Thanks,\nPayPal Security Team"
        ),
        links=["http://bit.ly/pp-verify-now", "http://192.168.44.10/login"],
        attachments=["account_details.exe"],
        expected_domains=["paypal.com"],
    )

    suspicious_sample = EmailSample(
        display_name="HR Department",
        from_address="hr@company-payroll-updates.com",
        subject="Action required: update your payroll details",
        body=(
            "Dear Employee,\n\n"
            "Please update your billing information for payroll to continue "
            "without interruption. Click the secure link below.\n\n"
            "Regards,\nHR"
        ),
        links=["http://payroll-update-secure.com/form"],
        attachments=[],
        expected_domains=["company.com"],
    )

    safe_sample = EmailSample(
        display_name="Priya Sharma",
        from_address="priya.sharma@company.com",
        subject="Notes from today's planning meeting",
        body=(
            "Hi Ahmed,\n\n"
            "Attaching my notes from today's sprint planning meeting. Let me know "
            "if I missed anything before I share it with the wider team.\n\n"
            "Thanks,\nPriya"
        ),
        links=[],
        attachments=["sprint_notes.pdf"],
        expected_domains=["company.com"],
    )

    my_test = EmailSample(
        display_name="Netflix Billing",
        from_address="billing@netflix-account-verify.com",
        subject="Your payment failed - update now",
        body=(
            "Dear Customer,\n\n"
            "Your subscription payment failed. Please verify your billing details "
            "immediately to avoid suspension of your account.\n\n"
            "Netflix Billing Team"
        ),
        links=["http://bit.ly/netflix-update"],
        attachments=[],
        expected_domains=["netflix.com"],
    )

    for label, sample in [
        ("SAMPLE 1 (expected: Malicious)", malicious_sample),
        ("SAMPLE 2 (expected: Suspicious)", suspicious_sample),
        ("SAMPLE 3 (expected: Safe)", safe_sample),
        ("SAMPLE 4 - MY TEST EMAIL", my_test),
    ]:
        print(f"\n### {label} ###")
        result = analyzer.analyze(sample)
        print(render_report(sample, result))


if __name__ == "__main__":
    _demo()
