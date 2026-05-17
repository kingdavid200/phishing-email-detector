"""Unit tests for header parsing and authentication analysis."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.header_analyzer import parse_headers


PHISHING_HEADERS = """\
From: PayPal Security <security@paypa1-fake.xyz>
Reply-To: harvest@evil.tk
Return-Path: <bounce@malicious.gq>
Subject: URGENT: Verify your account
Date: Sat, 16 May 2026 10:00:00 +0000
Received-SPF: fail (domain of paypa1-fake.xyz does not designate 1.2.3.4 as permitted sender)
Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail

Body goes here.
"""

LEGIT_HEADERS = """\
From: HR Team <hr@company.com>
Reply-To: hr@company.com
Return-Path: <hr@company.com>
Subject: Interview Confirmation
Date: Sat, 16 May 2026 09:00:00 +0000
Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass

Body goes here.
"""


def test_phishing_spf_fail():
    result = parse_headers(PHISHING_HEADERS)
    assert result["spf"].lower() in ("fail", "softfail")


def test_phishing_dkim_fail():
    result = parse_headers(PHISHING_HEADERS)
    assert result["dkim"].lower() in ("fail", "missing")


def test_phishing_dmarc_fail():
    result = parse_headers(PHISHING_HEADERS)
    assert result["dmarc"].lower() == "fail"


def test_phishing_sender_mismatch():
    result = parse_headers(PHISHING_HEADERS)
    assert result["sender_mismatch"] is True


def test_phishing_flags_populated():
    result = parse_headers(PHISHING_HEADERS)
    assert result["flag_count"] > 0


def test_legit_spf_pass():
    result = parse_headers(LEGIT_HEADERS)
    assert result["spf"].lower() == "pass"


def test_legit_dkim_pass():
    result = parse_headers(LEGIT_HEADERS)
    assert result["dkim"].lower() == "pass"


def test_legit_no_sender_mismatch():
    result = parse_headers(LEGIT_HEADERS)
    assert result["sender_mismatch"] is False


def test_from_domain_extracted():
    result = parse_headers(PHISHING_HEADERS)
    assert "paypa1-fake.xyz" in result["from_domain"]


def test_empty_email_does_not_crash():
    result = parse_headers("")
    assert isinstance(result, dict)
