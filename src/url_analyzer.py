"""URL extraction and analysis."""

import re
import socket
from typing import Any
from urllib.parse import urlparse

import requests
import tldextract

from .indicators import URL_SHORTENERS, SUSPICIOUS_TLDS


_URL_PATTERN = re.compile(
    r"https?://[^\s<>\"']+|www\.[^\s<>\"']+",
    re.IGNORECASE,
)

_IP_PATTERN = re.compile(
    r"https?://(\d{1,3}\.){3}\d{1,3}",
    re.IGNORECASE,
)


def extract_urls(text: str) -> list[str]:
    """Extract all URLs from plain text or HTML."""
    from bs4 import BeautifulSoup

    urls: list[str] = []

    # Anchor hrefs from HTML
    if "<" in text and ">" in text:
        soup = BeautifulSoup(text, "lxml")
        for tag in soup.find_all("a", href=True):
            href = tag["href"].strip()
            if href.startswith(("http", "www")):
                urls.append(href)
        for tag in soup.find_all(["img", "form", "script", "iframe"], src=True):
            src = tag.get("src", "").strip()
            if src.startswith(("http", "www")):
                urls.append(src)

    # Regex pass over raw text
    urls.extend(_URL_PATTERN.findall(text))

    # Deduplicate while preserving order
    seen: set[str] = set()
    deduped: list[str] = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            deduped.append(u)
    return deduped


def analyse_url(url: str, timeout: int = 5) -> dict[str, Any]:
    """Return analysis result for a single URL."""
    parsed = urlparse(url if "://" in url else f"https://{url}")
    domain = parsed.netloc or parsed.path
    extracted = tldextract.extract(url)
    registered_domain = f"{extracted.domain}.{extracted.suffix}" if extracted.suffix else extracted.domain

    is_shortened = any(s in domain for s in URL_SHORTENERS)
    is_ip_based = bool(_IP_PATTERN.match(url))
    has_suspicious_tld = any(url.lower().endswith(tld) or f"{tld}/" in url.lower() for tld in SUSPICIOUS_TLDS)

    ssl_valid = _check_ssl(url, timeout)

    suspicious_chars = bool(re.search(r"[@%]", domain))
    excessive_subdomains = domain.count(".") > 3

    risk_flags: list[str] = []
    if is_shortened:
        risk_flags.append("Shortened URL — real destination hidden")
    if is_ip_based:
        risk_flags.append("IP address used instead of domain name")
    if has_suspicious_tld:
        risk_flags.append(f"Suspicious TLD: {extracted.suffix}")
    if not ssl_valid:
        risk_flags.append("No valid SSL certificate")
    if suspicious_chars:
        risk_flags.append("Suspicious characters in domain (@, %)")
    if excessive_subdomains:
        risk_flags.append("Excessive number of subdomains")

    return {
        "url": url,
        "domain": domain,
        "registered_domain": registered_domain,
        "is_shortened": is_shortened,
        "is_ip_based": is_ip_based,
        "has_suspicious_tld": has_suspicious_tld,
        "ssl_valid": ssl_valid,
        "suspicious_chars": suspicious_chars,
        "excessive_subdomains": excessive_subdomains,
        "risk_flags": risk_flags,
        "risk_count": len(risk_flags),
    }


def analyse_urls(urls: list[str], timeout: int = 5) -> list[dict[str, Any]]:
    return [analyse_url(url, timeout) for url in urls]


def detect_url_mismatches(text: str) -> list[dict[str, str]]:
    """Identify anchor tags where displayed text differs from href domain."""
    from bs4 import BeautifulSoup

    mismatches: list[dict[str, str]] = []
    if "<" not in text:
        return mismatches

    soup = BeautifulSoup(text, "lxml")
    for tag in soup.find_all("a", href=True):
        href = tag["href"].strip()
        display = tag.get_text(strip=True)
        if not href.startswith("http"):
            continue
        href_domain = tldextract.extract(href).registered_domain
        if re.search(r"https?://", display):
            display_domain = tldextract.extract(display).registered_domain
            if href_domain and display_domain and href_domain != display_domain:
                mismatches.append({
                    "display": display,
                    "actual_href": href,
                    "display_domain": display_domain,
                    "href_domain": href_domain,
                })
    return mismatches


def _check_ssl(url: str, timeout: int) -> bool:
    try:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        host = parsed.netloc.split(":")[0]
        resp = requests.head(f"https://{host}", timeout=timeout, allow_redirects=True)
        return resp.url.startswith("https://")
    except Exception:
        return False
