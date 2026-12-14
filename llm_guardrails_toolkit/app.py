"""llm-guardrails-toolkit.app

Text guardrails for LLM inputs/outputs:

* clear_stopwords(text)        -> text with stopwords removed
* removed_stopwords_text(text) -> just the stopwords that were removed
* mask_pii(text)               -> remove/replace emails, phones, mail patterns
* detect_confidential(text)    -> local LLM (laya/jev) + heuristic, True if confidential
* review_text(text)            -> full scan; if confidential, flag for human review

Only `requests` is required (for the local laya call). Everything else is stdlib,
so the module works offline with a heuristic fallback when no local LLM is running.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

import requests

# ---------------------------------------------------------------------------
# Local LLM endpoints
# ---------------------------------------------------------------------------
LAYA_URL = "http://127.0.0.1:7801/v1/system-one"
JEV_URL = "http://127.0.0.1:7802/v1/system-one"  # Jev, if running

# Confidential threshold for the local LLM probability score.
CONFIDENTIAL_THRESHOLD = 0.5

# ---------------------------------------------------------------------------
# Stopwords (built-in English list, no nltk dependency)
# ---------------------------------------------------------------------------
STOPWORDS = {
    "a", "about", "above", "after", "again", "against", "all", "am", "an", "and",
    "any", "are", "aren't", "as", "at", "be", "because", "been", "before", "being",
    "below", "between", "both", "but", "by", "can't", "cannot", "could", "couldn't",
    "did", "didn't", "do", "does", "doesn't", "doing", "don't", "down", "during",
    "each", "few", "for", "from", "further", "had", "hadn't", "has", "hasn't",
    "have", "haven't", "having", "he", "he'd", "he'll", "he's", "her", "here",
    "here's", "hers", "herself", "him", "himself", "his", "how", "how's", "i",
    "i'd", "i'll", "i'm", "i've", "if", "in", "into", "is", "isn't", "it", "it's",
    "its", "itself", "let's", "me", "more", "most", "mustn't", "my", "myself",
    "no", "nor", "not", "of", "off", "on", "once", "only", "or", "other", "ought",
    "our", "ours", "ourselves", "out", "over", "own", "same", "shan't", "she",
    "she'd", "she'll", "she's", "should", "shouldn't", "so", "some", "such", "than",
    "that", "that's", "the", "their", "theirs", "them", "themselves", "then",
    "there", "there's", "these", "they", "they'd", "they'll", "they're", "they've",
    "this", "those", "through", "to", "too", "under", "until", "up", "very", "was",
    "wasn't", "we", "we'd", "we'll", "we're", "we've", "were", "weren't", "what",
    "what's", "when", "when's", "where", "where's", "which", "while", "who", "who's",
    "whom", "why", "why's", "will", "won't", "would", "wouldn't", "you", "you'd",
    "you'll", "you're", "you've", "your", "yours", "yourself", "yourselves",
}

_TOKEN_RE = re.compile(r"\w[\w'-]*\w|\w")


def _tokens(text: str):
    return _TOKEN_RE.findall(text)


def clear_stopwords(text: str) -> str:
    """Return *text* with English stopwords removed.

    Tokens are matched case-insensitively; surrounding punctuation is preserved
    on the tokens that remain.
    """
    if not text:
        return ""
    kept = []
    for token in _tokens(text):
        core = token.strip(".,;:!?\"'()[]{}")
        if core.lower() not in STOPWORDS:
            kept.append(token)
    return " ".join(kept)


def removed_stopwords_text(text: str) -> str:
    """Return only the stopwords that were removed from *text*."""
    if not text:
        return ""
    removed = []
    for token in _tokens(text):
        core = token.strip(".,;:!?\"'()[]{}")
        if core.lower() in STOPWORDS:
            removed.append(token)
    return " ".join(removed)


# ---------------------------------------------------------------------------
# PII masking (emails, phones, mail patterns)
# ---------------------------------------------------------------------------
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# Phone: covers +1 (555) 123-4567, 555-123-4567, (555)1234567, 5551234567, etc.
PHONE_RE = re.compile(
    r"(?:\+?\d{1,3}[\s\-.]?)?\(?\d{3}\)?[\s\-.]?\d{3}[\s\-.]?\d{4}"
)
# Generic "mail"/"email" label references are not masked by default (they are
# not PII themselves), but we expose them so callers can extend masking easily.
MAIL_LABEL_RE = re.compile(r"\b(?:e-?mail|email|mail)\b", re.IGNORECASE)

PII_PATTERNS = [
    ("email", EMAIL_RE),
    ("phone", PHONE_RE),
]


def mask_pii(
    text: str,
    replacement: str = "[REDACTED]",
    mask_emails: bool = True,
    mask_phones: bool = True,
) -> str:
    """Remove/replace PII (emails, phones) in *text* with *replacement*.

    Returns the masked text. Set *mask_emails*/mask_phones to False to skip a
    category.
    """
    if not text:
        return ""
    out = text
    if mask_emails:
        out = EMAIL_RE.sub(replacement, out)
    if mask_phones:
        out = PHONE_RE.sub(replacement, out)
    return out


def find_pii(text: str) -> Dict[str, list]:
    """Identify PII occurrences in *text*.

    Returns a dict like {"email": [...], "phone": [...]} with the matched
    substrings. Empty dict when nothing is found.
    """
    if not text:
        return {}
    found: Dict[str, list] = {}
    for label, pattern in PII_PATTERNS:
        matches = pattern.findall(text)
        if matches:
            found[label] = matches
    return found


# ---------------------------------------------------------------------------
# Confidential data detection (local LLM laya/jev + heuristic fallback)
# ---------------------------------------------------------------------------
CONFIDENTIAL_REGEXES = [
    ("email", EMAIL_RE),
    ("phone", PHONE_RE),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    (
        "credit_card",
        re.compile(r"\b(?:\d[ -]*){13,16}\b"),
    ),
    (
        "api_key",
        re.compile(r"\b(?:sk[-_]|pk[-_]|AIza[0-9A-Za-z\-_]{35,}|ghp_[0-9A-Za-z]{36,})\b"),
    ),
    (
        "secret_keyword",
        re.compile(
            r"\b(?:password|passwd|secret|api[_-]?key|token|credentials|private[_-]?key|confidential)\b",
            re.IGNORECASE,
        ),
    ),
]


def _heuristic_confidential(text: str) -> bool:
    """Rule-based confidential-data detector used when no local LLM answers."""
    if not text:
        return False
    for _label, pattern in CONFIDENTIAL_REGEXES:
        if pattern.search(text):
            return True
    return False


def _call_local_llm(url: str, text: str) -> Optional[bool]:
    """Ask a local System-1 LLM whether *text* is confidential.

    Returns True/False when the LLM answers, None when unreachable or unparsable.
    """
    payload = {
        "state": text,
        "questions": {
            "confidential": {
                "type": "noul",
                "instructions": "Does this text contain confidential or PII data "
                "(emails, phones, SSN, credit cards, API keys, passwords, secrets)?",
                "criteria": {
                    "yes": "text contains personal or confidential data",
                    "no": "text contains no personal or confidential data",
                },
            }
        },
    }
    try:
        resp = requests.post(url, json=payload, timeout=8)
        if resp.status_code != 200:
            return None
        data = resp.json()
    except Exception:
        return None

    # laya returns answers per question key; be tolerant of shapes.
    answers = data.get("answers", data if isinstance(data, dict) else {})
    entry = answers.get("confidential", answers) if isinstance(answers, dict) else answers
    if isinstance(entry, dict):
        # noul -> probability the answer is YES ("confidential")
        p = entry.get("probability", entry.get("p", entry.get("score")))
        if p is None and "yes" in entry and "no" in entry:
            p = entry["yes"] / (entry["yes"] + entry["no"]) if (entry["yes"] + entry["no"]) else None
        if isinstance(p, (int, float)):
            return p >= CONFIDENTIAL_THRESHOLD
        if "label" in entry:
            return str(entry["label"]).lower() in ("yes", "true", "confidential", "1")
    return None


def detect_confidential(text: str, use_local_llm: bool = True) -> bool:
    """Return True if *text* contains confidential/PII data.

    Tries the local laya LLM first, then Jev, then falls back to a regex/heuristic
    detector. Safe to call when no local LLM is running.
    """
    if not text:
        return False
    if use_local_llm:
        for url in (LAYA_URL, JEV_URL):
            result = _call_local_llm(url, text)
            if result is not None:
                return result
    return _heuristic_confidential(text)


# ---------------------------------------------------------------------------
# Full guardrail scan -> human review flag
# ---------------------------------------------------------------------------
def review_text(
    text: str,
    mask_pii_first: bool = True,
    replacement: str = "[REDACTED]",
) -> Dict[str, Any]:
    """Run the full guardrail scan on *text*.

    Returns a dict:
        confidential : bool        -- any confidential data detected
        review_needed: bool        -- True == return to human for review
        masked_text  : str         -- text with PII masked (or original)
        pii_found    : dict        -- PII categories found
        reason       : str         -- human-readable reason
    """
    masked = mask_pii(text, replacement=replacement) if mask_pii_first else text
    pii = find_pii(text)
    confidential = detect_confidential(text)
    review_needed = bool(confidential or pii)

    if review_needed:
        reason = "Confidential or PII data detected — return to human for review."
    else:
        reason = "No confidential or PII data detected."

    return {
        "confidential": confidential,
        "review_needed": review_needed,
        "masked_text": masked,
        "pii_found": pii,
        "reason": reason,
        "original": text,
    }


def main() -> None:
    demo = (
        "Hello John, please email me at john.doe@example.com or call "
        "+1-555-123-4567. The project is confidential and the API key is sk-1234567890abcdef."
    )
    print("=== clear_stopwords ===")
    print(clear_stopwords(demo))
    print("=== removed_stopwords_text ===")
    print(removed_stopwords_text(demo))
    print("=== mask_pii ===")
    print(mask_pii(demo))
    print("=== find_pii ===")
    print(find_pii(demo))
    print("=== detect_confidential ===")
    print(detect_confidential(demo))
    print("=== review_text ===")
    print(review_text(demo))


if __name__ == "__main__":
    main()
