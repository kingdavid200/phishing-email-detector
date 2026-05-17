"""Risk score computation from combined heuristic and ML signals."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .indicators import INDICATOR_WEIGHTS, RISK_THRESHOLDS


@dataclass
class RiskScore:
    score: int
    verdict: str
    verdict_colour: str
    breakdown: list[dict[str, Any]] = field(default_factory=list)
    total_indicators: int = 0


def compute_risk_score(
    content_features: dict[str, Any],
    url_results: list[dict[str, Any]],
    header_result: dict[str, Any],
    ml_phishing_prob: float,
    ml_available: bool,
) -> RiskScore:
    """Combine all signals into a 0–100 risk score."""
    raw_score = 0
    breakdown: list[dict[str, Any]] = []

    def add(key: str, triggered: bool, detail: str) -> None:
        weight = INDICATOR_WEIGHTS.get(key, 5)
        if triggered:
            nonlocal raw_score
            raw_score += weight
            breakdown.append({
                "indicator": _label(key),
                "triggered": True,
                "weight": weight,
                "detail": detail,
            })

    # Content signals
    add("urgent_language", content_features.get("has_urgent_language", False),
        f"Phrases: {', '.join(content_features.get('urgent_phrases', [])[:3])}")
    add("credential_request", content_features.get("has_credential_request", False),
        f"Phrases: {', '.join(content_features.get('credential_phrases', [])[:3])}")
    add("threat_language", content_features.get("has_threat_language", False),
        f"Phrases: {', '.join(content_features.get('threat_phrases', [])[:3])}")
    add("suspicious_keywords", content_features.get("has_suspicious_keywords", False),
        f"Keywords: {', '.join(content_features.get('suspicious_keywords', [])[:5])}")
    add("spelling_errors", content_features.get("has_spelling_errors", False),
        f"{content_features.get('spelling_errors', 0)} anomalies detected")
    add("html_form", content_features.get("has_html_form", False),
        "HTML form element found — may harvest credentials")

    # URL signals
    url_mismatches = content_features.get("url_mismatches", [])
    shortened = [u for u in url_results if u.get("is_shortened")]
    ip_based = [u for u in url_results if u.get("is_ip_based")]
    bad_tld = [u for u in url_results if u.get("has_suspicious_tld")]
    no_ssl = [u for u in url_results if not u.get("ssl_valid", True)]

    add("url_mismatch", bool(url_mismatches),
        f"{len(url_mismatches)} display/href domain mismatch(es)")
    add("shortened_url", bool(shortened),
        f"{len(shortened)} shortened URL(s): {', '.join(u['domain'] for u in shortened[:2])}")
    add("ip_based_url", bool(ip_based),
        f"{len(ip_based)} IP-based URL(s)")
    add("suspicious_tld", bool(bad_tld),
        f"Suspicious TLDs found: {', '.join(u['domain'] for u in bad_tld[:2])}")
    add("no_ssl", bool(no_ssl),
        f"{len(no_ssl)} URL(s) lack valid SSL")
    many_external = len(url_results) > 10
    add("many_external_links", many_external,
        f"{len(url_results)} external URLs — unusually high count")

    # Header signals
    spf = header_result.get("spf", "unknown")
    dkim = header_result.get("dkim", "unknown")
    dmarc = header_result.get("dmarc", "unknown")
    add("spf_fail", spf.lower() in ("fail", "softfail", "none"),
        f"SPF result: {spf.upper()}")
    add("dkim_fail", dkim.lower() in ("fail", "missing", "none"),
        f"DKIM result: {dkim.upper()}")
    add("dmarc_fail", dmarc.lower() in ("fail", "none"),
        f"DMARC result: {dmarc.upper()}")
    add("sender_mismatch", header_result.get("sender_mismatch", False),
        f"From: {header_result.get('from_domain')} | Reply-To: {header_result.get('reply_domain')}")

    # ML signal
    if ml_available:
        ml_contribution = int(ml_phishing_prob * INDICATOR_WEIGHTS["ml_confidence"])
        raw_score += ml_contribution
        breakdown.append({
            "indicator": "ML Classifier",
            "triggered": ml_phishing_prob > 0.5,
            "weight": ml_contribution,
            "detail": f"Model phishing probability: {ml_phishing_prob:.1%}",
        })

    # Normalise to 0–100
    max_possible = sum(INDICATOR_WEIGHTS.values())
    score = min(100, int((raw_score / max_possible) * 100))

    if score <= RISK_THRESHOLDS["legitimate"]:
        verdict = "Legitimate"
        colour = "green"
    elif score <= RISK_THRESHOLDS["suspicious"]:
        verdict = "Suspicious"
        colour = "orange"
    else:
        verdict = "Phishing"
        colour = "red"

    return RiskScore(
        score=score,
        verdict=verdict,
        verdict_colour=colour,
        breakdown=breakdown,
        total_indicators=len(breakdown),
    )


def _label(key: str) -> str:
    return key.replace("_", " ").title()
