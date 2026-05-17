"""Phishing indicator definitions and constants."""

URGENT_PHRASES = [
    "act now", "urgent", "immediate action", "account suspended", "verify immediately",
    "action required", "limited time", "expires soon", "respond immediately",
    "your account will be", "unusual activity", "suspicious activity", "unauthorized access",
    "confirm your identity", "validate your account", "reactivate your account",
    "security alert", "breach detected", "compromised", "locked out",
]

CREDENTIAL_PHRASES = [
    "enter your password", "confirm your password", "update your password",
    "click here to verify", "verify your account", "validate your credentials",
    "login to confirm", "sign in to verify", "provide your details",
    "username and password", "bank account", "credit card", "social security",
    "date of birth", "billing information", "payment information",
]

THREAT_PHRASES = [
    "will be terminated", "will be deleted", "permanently disabled",
    "legal action", "report to authorities", "fined", "arrested",
    "failure to comply", "consequences", "violation", "penalty",
]

SUSPICIOUS_KEYWORDS = [
    "free", "winner", "won", "prize", "lottery", "claim", "reward",
    "offer", "discount", "deal", "bonus", "gift", "cash", "money",
    "investment", "profit", "earn", "income", "opportunity",
    "congratulations", "selected", "chosen", "exclusive",
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
    "is.gd", "soo.gd", "adf.ly", "cutt.ly", "rb.gy", "shorturl.at",
    "tiny.cc", "bl.ink", "snip.ly", "clck.ru", "su.pr", "tr.im",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".click", ".loan", ".win", ".gq", ".ml", ".cf",
    ".tk", ".buzz", ".review", ".country", ".kim", ".men", ".work",
    ".party", ".download", ".racing", ".science", ".date",
}

RISK_THRESHOLDS = {
    "legitimate": 30,
    "suspicious": 60,
    "phishing": 61,
}

INDICATOR_WEIGHTS = {
    "urgent_language": 10,
    "credential_request": 15,
    "threat_language": 12,
    "suspicious_keywords": 5,
    "url_mismatch": 20,
    "shortened_url": 8,
    "ip_based_url": 15,
    "suspicious_tld": 10,
    "no_ssl": 8,
    "spf_fail": 12,
    "dkim_fail": 10,
    "dmarc_fail": 10,
    "sender_mismatch": 15,
    "reply_to_mismatch": 12,
    "html_form": 8,
    "many_external_links": 6,
    "spelling_errors": 5,
    "ml_confidence": 30,
}
