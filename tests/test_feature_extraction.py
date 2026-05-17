"""Unit tests for feature extraction."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.feature_extraction import extract_content_features


PHISHING_EMAIL = """
URGENT: Your account has been suspended!
Dear Customer, verify your account immediately or it will be permanently deleted.
Click here to verify your password and credit card details: http://bit.ly/fake
Failure to comply within 24 hours will result in legal action.
You have won a free iPhone! Congratulations! Act now! Limited time offer!
"""

LEGIT_EMAIL = """
Hi Sarah,
Just wanted to confirm our meeting tomorrow at 2pm in Conference Room B.
Please bring the Q1 report and the project timeline slides.
Let me know if anything changes.
Best regards, James
"""


def test_phishing_urgent_language():
    features = extract_content_features(PHISHING_EMAIL)
    assert features["has_urgent_language"] is True
    assert len(features["urgent_phrases"]) > 0


def test_phishing_credential_request():
    features = extract_content_features(PHISHING_EMAIL)
    assert features["has_credential_request"] is True


def test_phishing_threat_language():
    features = extract_content_features(PHISHING_EMAIL)
    assert features["has_threat_language"] is True


def test_phishing_suspicious_keywords():
    features = extract_content_features(PHISHING_EMAIL)
    assert features["has_suspicious_keywords"] is True
    assert len(features["suspicious_keywords"]) > 0


def test_legit_no_urgent_language():
    features = extract_content_features(LEGIT_EMAIL)
    assert features["has_urgent_language"] is False


def test_legit_no_credential_request():
    features = extract_content_features(LEGIT_EMAIL)
    assert features["has_credential_request"] is False


def test_legit_no_threat_language():
    features = extract_content_features(LEGIT_EMAIL)
    assert features["has_threat_language"] is False


def test_word_count_positive():
    features = extract_content_features(PHISHING_EMAIL)
    assert features["word_count"] > 0


def test_exclamation_count():
    features = extract_content_features(PHISHING_EMAIL)
    assert features["exclamation_count"] >= 3


def test_html_form_detection():
    html_email = "<html><body><form action='evil.com'><input type='password'/></form></body></html>"
    features = extract_content_features(html_email)
    assert features["has_html_form"] is True


def test_no_html_form_in_plain_text():
    features = extract_content_features(LEGIT_EMAIL)
    assert features["has_html_form"] is False
