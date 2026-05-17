"""Text preprocessing utilities for email analysis."""

import re
import string
from typing import Optional


def clean_text(text: str) -> str:
    """Lowercase, strip HTML tags, collapse whitespace."""
    text = re.sub(r"<[^>]+>", " ", text)
    text = text.lower()
    text = re.sub(r"http\S+|www\.\S+", " URL ", text)
    text = re.sub(r"\S+@\S+", " EMAIL ", text)
    text = re.sub(r"\d+", " NUM ", text)
    text = text.translate(str.maketrans(string.punctuation, " " * len(string.punctuation)))
    text = re.sub(r"\s+", " ", text).strip()
    return text


def extract_plain_text(raw_email: str) -> str:
    """Pull readable text from a raw email string (plain or HTML body)."""
    from bs4 import BeautifulSoup

    if "<html" in raw_email.lower() or "<body" in raw_email.lower():
        soup = BeautifulSoup(raw_email, "lxml")
        return soup.get_text(separator=" ", strip=True)
    return raw_email


def count_spelling_errors(text: str) -> int:
    """Rough spelling error count using common misspelling heuristics."""
    # Intentionally lightweight — avoids heavy NLP dependency.
    double_letters = re.findall(r"(.)\1{2,}", text)  # aaa, eee etc.
    missing_space = re.findall(r"[a-z]{25,}", text)  # suspiciously long tokens
    return len(double_letters) + len(missing_space)


def normalise_whitespace(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def truncate_for_display(text: str, max_chars: int = 500) -> str:
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + "..."
