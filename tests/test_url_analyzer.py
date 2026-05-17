"""Unit tests for URL extraction and analysis."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.url_analyzer import analyse_url, extract_urls, detect_url_mismatches


def test_extract_urls_plain_text():
    text = "Visit http://example.com or https://google.com for more info."
    urls = extract_urls(text)
    assert "http://example.com" in urls
    assert "https://google.com" in urls


def test_extract_urls_html():
    html = '<a href="http://evil.xyz/phish">Click here</a>'
    urls = extract_urls(html)
    assert any("evil.xyz" in u for u in urls)


def test_extract_urls_empty():
    assert extract_urls("No URLs here.") == []


def test_shortened_url_detected():
    result = analyse_url("https://bit.ly/abc123")
    assert result["is_shortened"] is True
    assert any("shortened" in f.lower() for f in result["risk_flags"])


def test_ip_based_url_detected():
    result = analyse_url("http://192.168.1.1/login")
    assert result["is_ip_based"] is True


def test_suspicious_tld_detected():
    result = analyse_url("http://malware.xyz/payload")
    assert result["has_suspicious_tld"] is True


def test_clean_https_url():
    result = analyse_url("https://github.com/user/repo")
    assert result["is_shortened"] is False
    assert result["is_ip_based"] is False
    assert result["suspicious_chars"] is False


def test_url_mismatch_detection():
    html = '<a href="http://evil.com/steal">http://paypal.com/login</a>'
    mismatches = detect_url_mismatches(html)
    assert len(mismatches) > 0
    assert mismatches[0]["href_domain"] != mismatches[0]["display_domain"]


def test_no_mismatch_plain_text():
    mismatches = detect_url_mismatches("No HTML here. Just plain text.")
    assert mismatches == []
