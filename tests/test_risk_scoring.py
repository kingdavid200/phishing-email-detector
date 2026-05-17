"""Unit tests for risk score computation."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.risk_scoring import compute_risk_score


PHISHING_CONTENT = {
    "has_urgent_language": True,
    "urgent_phrases": ["act now", "immediate action"],
    "has_credential_request": True,
    "credential_phrases": ["enter your password"],
    "has_threat_language": True,
    "threat_phrases": ["legal action"],
    "has_suspicious_keywords": True,
    "suspicious_keywords": ["free", "winner"],
    "has_spelling_errors": True,
    "spelling_errors": 5,
    "has_html_form": True,
    "url_mismatches": [{"display": "paypal.com", "actual_href": "evil.com"}],
}

LEGIT_CONTENT = {
    "has_urgent_language": False,
    "urgent_phrases": [],
    "has_credential_request": False,
    "credential_phrases": [],
    "has_threat_language": False,
    "threat_phrases": [],
    "has_suspicious_keywords": False,
    "suspicious_keywords": [],
    "has_spelling_errors": False,
    "spelling_errors": 0,
    "has_html_form": False,
    "url_mismatches": [],
}

PHISHING_URLS = [
    {"is_shortened": True, "is_ip_based": True, "has_suspicious_tld": True,
     "ssl_valid": False, "risk_flags": ["Shortened", "IP"], "domain": "bit.ly"},
]

LEGIT_URLS = [
    {"is_shortened": False, "is_ip_based": False, "has_suspicious_tld": False,
     "ssl_valid": True, "risk_flags": [], "domain": "github.com"},
]

PHISHING_HEADERS = {
    "spf": "fail", "dkim": "fail", "dmarc": "fail",
    "sender_mismatch": True, "from_domain": "fake.xyz", "reply_domain": "evil.tk",
}

LEGIT_HEADERS = {
    "spf": "pass", "dkim": "pass", "dmarc": "pass",
    "sender_mismatch": False, "from_domain": "company.com", "reply_domain": "company.com",
}


def test_phishing_score_above_60():
    result = compute_risk_score(PHISHING_CONTENT, PHISHING_URLS, PHISHING_HEADERS, 0.95, True)
    assert result.score > 60
    assert result.verdict == "Phishing"


def test_legit_score_below_30():
    result = compute_risk_score(LEGIT_CONTENT, LEGIT_URLS, LEGIT_HEADERS, 0.05, True)
    assert result.score < 30
    assert result.verdict == "Legitimate"


def test_score_between_0_and_100():
    result = compute_risk_score(PHISHING_CONTENT, PHISHING_URLS, PHISHING_HEADERS, 0.99, True)
    assert 0 <= result.score <= 100


def test_breakdown_populated_for_phishing():
    result = compute_risk_score(PHISHING_CONTENT, PHISHING_URLS, PHISHING_HEADERS, 0.9, True)
    assert len(result.breakdown) > 0


def test_verdict_colour_red_for_phishing():
    result = compute_risk_score(PHISHING_CONTENT, PHISHING_URLS, PHISHING_HEADERS, 0.9, True)
    assert result.verdict_colour == "red"


def test_verdict_colour_green_for_legit():
    result = compute_risk_score(LEGIT_CONTENT, LEGIT_URLS, LEGIT_HEADERS, 0.05, True)
    assert result.verdict_colour == "green"


def test_no_ml_model_still_scores():
    result = compute_risk_score(PHISHING_CONTENT, PHISHING_URLS, PHISHING_HEADERS, 0.5, False)
    assert isinstance(result.score, int)
    assert result.score >= 0
