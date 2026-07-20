"""
Unit tests for phishing_triage_analyzer.py

Run with:
    pytest tests/

Covers:
  - Each of the 11 red-flag detectors (one clean hit + one clean miss)
  - Decision-tree boundaries (safe/suspicious/malicious thresholds,
    and the critical-flag override)
  - Robustness against malformed link input
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishing_triage_analyzer import (
    EmailSample,
    TriageAnalyzer,
    check_display_name_domain_mismatch,
    check_urgency_language,
    check_credential_request,
    check_payment_request,
    check_url_shorteners,
    check_raw_ip_links,
    check_lookalike_domains,
    check_dangerous_attachments,
    check_generic_greeting,
    check_grammar_anomalies,
    check_reply_to_mismatch,
)


def make_email(**overrides):
    base = dict(
        display_name="Jane Doe",
        from_address="jane.doe@company.com",
        reply_to="",
        subject="Hello",
        body="Hi, just checking in.",
        links=[],
        attachments=[],
        expected_domains=["company.com"],
    )
    base.update(overrides)
    return EmailSample(**base)


# ---------------------------------------------------------------------------
# Individual detectors: one clean flag, one clean pass, per check
# ---------------------------------------------------------------------------

def test_display_name_domain_mismatch_flags_wrong_domain():
    email = make_email(from_address="jane.doe@totally-unrelated.com")
    triggered, _ = check_display_name_domain_mismatch(email)
    assert triggered is True


def test_display_name_domain_mismatch_clears_matching_domain():
    email = make_email(from_address="jane.doe@company.com")
    triggered, _ = check_display_name_domain_mismatch(email)
    assert triggered is False


def test_urgency_language_flags_keyword():
    email = make_email(body="Act now, your account will be suspended!")
    triggered, _ = check_urgency_language(email)
    assert triggered is True


def test_urgency_language_clears_neutral_text():
    email = make_email(body="Here are the notes from our meeting.")
    triggered, _ = check_urgency_language(email)
    assert triggered is False


def test_credential_request_flags_password_ask():
    email = make_email(body="Please confirm your password to continue.")
    triggered, _ = check_credential_request(email)
    assert triggered is True


def test_credential_request_clears_no_ask():
    email = make_email(body="No action needed, just an FYI.")
    triggered, _ = check_credential_request(email)
    assert triggered is False


def test_payment_request_flags_wire_transfer():
    email = make_email(body="Please process the wire transfer today.")
    triggered, _ = check_payment_request(email)
    assert triggered is True


def test_payment_request_clears_no_money_mention():
    email = make_email(body="Attaching the slide deck from today.")
    triggered, _ = check_payment_request(email)
    assert triggered is False


def test_url_shortener_flagged():
    email = make_email(links=["http://bit.ly/abc123"])
    triggered, _ = check_url_shorteners(email)
    assert triggered is True


def test_url_shortener_clear_for_normal_link():
    email = make_email(links=["https://company.com/portal"])
    triggered, _ = check_url_shorteners(email)
    assert triggered is False


def test_raw_ip_link_flagged():
    email = make_email(links=["http://10.0.0.5/login"])
    triggered, _ = check_raw_ip_links(email)
    assert triggered is True


def test_raw_ip_link_clear_for_domain():
    email = make_email(links=["https://company.com/login"])
    triggered, _ = check_raw_ip_links(email)
    assert triggered is False


def test_lookalike_domain_flagged():
    email = make_email(links=["http://paypa1-secure.com/login"])
    triggered, _ = check_lookalike_domains(email)
    assert triggered is True


def test_lookalike_domain_clear_for_normal_domain():
    email = make_email(links=["https://company.com/login"])
    triggered, _ = check_lookalike_domains(email)
    assert triggered is False


def test_lookalike_domain_handles_malformed_url_without_crashing():
    # A malformed URL (bad port) should be skipped, not raise ValueError.
    email = make_email(links=["http://example.com:notaport/path"])
    triggered, _ = check_lookalike_domains(email)
    assert triggered is False


def test_dangerous_attachment_flagged():
    email = make_email(attachments=["invoice.exe"])
    triggered, _ = check_dangerous_attachments(email)
    assert triggered is True


def test_dangerous_attachment_clear_for_pdf():
    email = make_email(attachments=["invoice.pdf"])
    triggered, _ = check_dangerous_attachments(email)
    assert triggered is False


def test_generic_greeting_flagged():
    email = make_email(body="Dear Customer, please review the attached.")
    triggered, _ = check_generic_greeting(email)
    assert triggered is True


def test_generic_greeting_clear_for_named_recipient():
    email = make_email(body="Hi Ahmed, please review the attached.")
    triggered, _ = check_generic_greeting(email)
    assert triggered is False


def test_grammar_anomaly_flagged():
    email = make_email(body="Kindly revert on this matter urgently.")
    triggered, _ = check_grammar_anomalies(email)
    assert triggered is True


def test_grammar_anomaly_clear_for_normal_text():
    email = make_email(body="Let me know if you have questions.")
    triggered, _ = check_grammar_anomalies(email)
    assert triggered is False


def test_reply_to_mismatch_flagged():
    email = make_email(
        from_address="hr@company.com", reply_to="someone@external.ru"
    )
    triggered, _ = check_reply_to_mismatch(email)
    assert triggered is True


def test_reply_to_mismatch_clear_when_same_or_blank():
    email = make_email(from_address="hr@company.com", reply_to="")
    triggered, _ = check_reply_to_mismatch(email)
    assert triggered is False


# ---------------------------------------------------------------------------
# Decision tree boundaries
# ---------------------------------------------------------------------------

def test_verdict_safe_for_clean_email():
    analyzer = TriageAnalyzer()
    email = make_email()
    result = analyzer.analyze(email)
    assert result.verdict == "Safe"
    assert result.action == "Close"


def test_verdict_suspicious_between_thresholds():
    analyzer = TriageAnalyzer()
    # One critical flag (payment) + one non-critical (urgency) = score 4,
    # only 1 critical flag -> Suspicious, not Malicious.
    email = make_email(
        body="Action required: please process the wire transfer today."
    )
    result = analyzer.analyze(email)
    assert result.critical_count == 1
    assert result.verdict == "Suspicious"
    assert result.action == "Warn User"


def test_verdict_malicious_via_score_threshold():
    analyzer = TriageAnalyzer()
    email = make_email(
        from_address="security@totally-unrelated.com",
        body=(
            "Urgent action required: your account will be suspended. "
            "Kindly revert immediately, we are regret to inform you of "
            "unauthorized access. Dear Customer, please process the wire "
            "transfer today to avoid suspension."
        ),
        reply_to="someone@external.ru",
    )
    result = analyzer.analyze(email)
    assert result.score >= TriageAnalyzer.MALICIOUS_THRESHOLD
    assert result.verdict == "Malicious"
    assert result.action == "Block & Escalate"


def test_verdict_malicious_via_critical_override_even_with_low_score():
    analyzer = TriageAnalyzer()
    # Only two critical flags triggered (credential request + dangerous
    # attachment) with nothing else -> score is well below the malicious
    # threshold, but the 2-critical override should still force Malicious.
    email = make_email(
        body="Please confirm your password to continue.",
        attachments=["details.exe"],
    )
    result = analyzer.analyze(email)
    assert result.critical_count == 2
    assert result.score < TriageAnalyzer.MALICIOUS_THRESHOLD
    assert result.verdict == "Malicious"
    assert result.action == "Block & Escalate"
