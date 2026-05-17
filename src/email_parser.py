"""Parse .eml files and raw email strings into structured data."""

import email
import email.policy
from email.message import EmailMessage, Message
from typing import Any


def parse_eml_bytes(raw_bytes: bytes) -> dict[str, Any]:
    """Parse a .eml file's bytes into structured components."""
    try:
        msg: Message = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    except Exception as exc:
        return {"error": str(exc), "raw": raw_bytes.decode("utf-8", errors="replace")}

    return _extract_from_message(msg)


def parse_eml_string(raw_string: str) -> dict[str, Any]:
    """Parse a raw email string into structured components."""
    try:
        msg: Message = email.message_from_string(raw_string, policy=email.policy.default)
    except Exception as exc:
        return {"error": str(exc), "raw": raw_string}

    return _extract_from_message(msg)


def _extract_from_message(msg: Message) -> dict[str, Any]:
    plain_body = ""
    html_body = ""
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = str(part.get("Content-Disposition", ""))

            if "attachment" in disposition:
                attachments.append({
                    "filename": part.get_filename() or "unknown",
                    "content_type": content_type,
                    "size": len(part.get_payload(decode=True) or b""),
                })
            elif content_type == "text/plain" and not plain_body:
                plain_body = _decode_part(part)
            elif content_type == "text/html" and not html_body:
                html_body = _decode_part(part)
    else:
        content_type = msg.get_content_type()
        if content_type == "text/html":
            html_body = _decode_part(msg)
        else:
            plain_body = _decode_part(msg)

    body = plain_body or html_body
    has_html = bool(html_body)

    return {
        "subject": msg.get("Subject", ""),
        "from": msg.get("From", ""),
        "to": msg.get("To", ""),
        "date": msg.get("Date", ""),
        "plain_body": plain_body,
        "html_body": html_body,
        "body": body,
        "has_html": has_html,
        "attachments": attachments,
        "raw_headers": dict(msg.items()),
        "raw_string": msg.as_string(),
    }


def _decode_part(part: Message) -> str:
    payload = part.get_payload(decode=True)
    if not payload:
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except (LookupError, UnicodeDecodeError):
        return payload.decode("utf-8", errors="replace")
