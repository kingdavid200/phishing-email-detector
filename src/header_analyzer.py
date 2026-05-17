"""Email header parsing and authentication analysis."""

import email
import re
from email.message import Message
from typing import Any

import tldextract


def parse_headers(raw_email: str) -> dict[str, Any]:
    """Parse a raw email string and extract security-relevant headers."""
    try:
        msg: Message = email.message_from_string(raw_email)
    except Exception:
        return {"error": "Failed to parse email headers"}

    from_addr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    received_spf = msg.get("Received-SPF", "")
    dkim_sig = msg.get("DKIM-Signature", "")
    auth_results = msg.get("Authentication-Results", "")
    subject = msg.get("Subject", "")
    date = msg.get("Date", "")
    message_id = msg.get("Message-ID", "")
    x_mailer = msg.get("X-Mailer", "")
    x_originating_ip = msg.get("X-Originating-IP", "")

    spf_result = _extract_auth_result(received_spf, auth_results, "spf")
    dkim_result = _extract_auth_result("", auth_results, "dkim")
    dmarc_result = _extract_auth_result("", auth_results, "dmarc")

    from_domain = _extract_domain(from_addr)
    reply_domain = _extract_domain(reply_to) if reply_to else None
    return_domain = _extract_domain(return_path) if return_path else None

    flags: list[str] = []

    if spf_result and spf_result.lower() in ("fail", "softfail", "none"):
        flags.append(f"SPF {spf_result.upper()}: sender not authorised by domain")
    if dkim_result and dkim_result.lower() in ("fail", "none"):
        flags.append(f"DKIM {dkim_result.upper()}: message signature invalid or missing")
    if dmarc_result and dmarc_result.lower() in ("fail", "none"):
        flags.append(f"DMARC {dmarc_result.upper()}: policy check failed")
    if reply_domain and from_domain and reply_domain != from_domain:
        flags.append(f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain})")
    if return_domain and from_domain and return_domain != from_domain:
        flags.append(f"Return-Path domain ({return_domain}) differs from From domain ({from_domain})")
    if not dkim_sig:
        flags.append("No DKIM-Signature header present")

    return {
        "from": from_addr,
        "from_domain": from_domain,
        "reply_to": reply_to,
        "reply_domain": reply_domain,
        "return_path": return_path,
        "return_domain": return_domain,
        "subject": subject,
        "date": date,
        "message_id": message_id,
        "x_mailer": x_mailer,
        "x_originating_ip": x_originating_ip,
        "spf": spf_result or "unknown",
        "dkim": dkim_result or ("present" if dkim_sig else "missing"),
        "dmarc": dmarc_result or "unknown",
        "auth_results_raw": auth_results,
        "flags": flags,
        "flag_count": len(flags),
        "sender_mismatch": bool(reply_domain and from_domain and reply_domain != from_domain),
    }


def _extract_domain(address: str) -> str:
    """Pull the registered domain from an email address or angle-bracket address."""
    match = re.search(r"@([\w.\-]+)", address)
    if not match:
        return ""
    raw_domain = match.group(1).strip(">").lower()
    extracted = tldextract.extract(raw_domain)
    return f"{extracted.domain}.{extracted.suffix}" if extracted.suffix else extracted.domain


def _extract_auth_result(header_value: str, auth_results: str, check: str) -> str:
    """Extract pass/fail result for spf, dkim, or dmarc from Authentication-Results."""
    combined = f"{header_value} {auth_results}".lower()
    pattern = re.search(rf"{check}=(\w+)", combined)
    return pattern.group(1) if pattern else ""
