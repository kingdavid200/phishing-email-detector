"""Feature extraction from email content for heuristic analysis."""

import re
from typing import Any
from .indicators import (
    URGENT_PHRASES,
    CREDENTIAL_PHRASES,
    THREAT_PHRASES,
    SUSPICIOUS_KEYWORDS,
)
from .preprocessing import clean_text, count_spelling_errors


def extract_content_features(raw_text: str) -> dict[str, Any]:
    """Return a dict of boolean/count features extracted from email body text."""
    lower = raw_text.lower()
    cleaned = clean_text(raw_text)

    urgent_hits = [p for p in URGENT_PHRASES if p in lower]
    credential_hits = [p for p in CREDENTIAL_PHRASES if p in lower]
    threat_hits = [p for p in THREAT_PHRASES if p in lower]
    keyword_hits = [p for p in SUSPICIOUS_KEYWORDS if p in lower]

    word_count = len(raw_text.split())
    exclamation_count = raw_text.count("!")
    caps_ratio = sum(1 for c in raw_text if c.isupper()) / max(len(raw_text), 1)
    spelling_errors = count_spelling_errors(raw_text)

    has_html_form = bool(re.search(r"<form", raw_text, re.IGNORECASE))
    has_javascript = bool(re.search(r"<script", raw_text, re.IGNORECASE))

    return {
        "urgent_phrases": urgent_hits,
        "has_urgent_language": len(urgent_hits) > 0,
        "credential_phrases": credential_hits,
        "has_credential_request": len(credential_hits) > 0,
        "threat_phrases": threat_hits,
        "has_threat_language": len(threat_hits) > 0,
        "suspicious_keywords": keyword_hits,
        "has_suspicious_keywords": len(keyword_hits) > 0,
        "word_count": word_count,
        "exclamation_count": exclamation_count,
        "caps_ratio": round(caps_ratio, 3),
        "spelling_errors": spelling_errors,
        "has_spelling_errors": spelling_errors > 2,
        "has_html_form": has_html_form,
        "has_javascript": has_javascript,
        "cleaned_text": cleaned,
    }
