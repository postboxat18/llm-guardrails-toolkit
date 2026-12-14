# llm-guardrails-toolkit

LLM input/output guardrails: stopword removal, PII masking (emails, phones),
and confidential-data detection using a local LLM (laya / Jev) with a regex/
heuristic fallback. Returns `True`/`False` for confidential data; when `True`
the text is flagged for human review.

## Install

```bash
pip install -e .
# or
pip install requests
```

## Usage

```python
from llm_guardrails_toolkit import (
    clear_stopwords,
    removed_stopwords_text,
    mask_pii,
    detect_confidential,
    review_text,
)

text = "Hello John, email me at john.doe@example.com or call +1-555-123-4567. API key: sk-1234567890abcdef."

# 1. Stopwords
print(clear_stopwords(text))                      # text without stopwords
print(removed_stopwords_text(text))               # just the removed stopwords

# 2. PII masking (regex: email, phone)
print(mask_pii(text))                             # [REDACTED] for emails/phones
print(find_pii(text))                             # {"email": [...], "phone": [...]}

# 3. Confidential detection -> True/False (local LLM laya/Jev, else heuristic)
print(detect_confidential(text))                  # True / False

# 4. Full scan -> review flag (True == return to human for review)
result = review_text(text)
print(result["review_needed"])                    # bool
print(result["reason"])
print(result["masked_text"])
```

## Functions

| Function | Purpose |
|---|---|
| `clear_stopwords(text)` | Return text with English stopwords removed |
| `removed_stopwords_text(text)` | Return only the stopwords that were removed |
| `mask_pii(text, replacement="[REDACTED]")` | Mask emails & phone numbers with regex |
| `find_pii(text)` | Identify PII categories present (`{"email": [...], "phone": [...]}`) |
| `detect_confidential(text)` | Local LLM (laya/Jev) + heuristic fallback; `True` if confidential |
| `review_text(text)` | Full scan; `review_needed=True` means return to human for review |

## Local LLM

`detect_confidential` posts to `http://127.0.0.1:7801/v1/system-one` (laya) and
`http://127.0.0.1:7802/v1/system-one` (Jev). If neither is reachable it falls
back to a built-in regex/heuristic detector, so the module works offline.

## License

MIT
