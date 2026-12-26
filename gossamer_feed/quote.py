"""Quote path: sanitize display-only text from an OSV record.

Facts and quote are strictly separated: the quote has no effect on any
decision. If sanitization fails, the quote is omitted and its raw hash
recorded as omitted; the fact entry still publishes.
"""
from __future__ import annotations

import hashlib
import html
import re
import unicodedata
from typing import Optional

# Control chars, bidi overrides, zero-width chars to strip.
_STRIP_CHARS = set("\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
                   "\u2060\u2061\u2062\u2063\u2064\ufeff")
# HTML tags (rough).
_TAG_RE = re.compile(r"<[^>]+>", re.DOTALL)
# Collapse whitespace.
_WS_RE = re.compile(r"\s+")

QUOTE_BYTE_CAP = 4096


def _strip_html(text: str) -> str:
    # Remove script/style blocks entirely.
    text = re.sub(r"<script[^>]*>.*?</script>", " ", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<style[^>]*>.*?</style>", " ", text, flags=re.DOTALL | re.IGNORECASE)
    # Drop links but keep their text.
    text = re.sub(r"<a[^>]*>(.*?)</a>", r"\1", text, flags=re.DOTALL | re.IGNORECASE)
    # Drop images entirely.
    text = re.sub(r"<img[^>]*/?>", " ", text, flags=re.IGNORECASE)
    # Strip remaining tags.
    text = _TAG_RE.sub(" ", text)
    # Unescape HTML entities.
    text = html.unescape(text)
    return text


def sanitize(raw: Optional[str]) -> Optional[dict]:
    """Return {'text': ..., 'raw_sha256': ...} or None if raw is empty/None.

    On any failure, returns {'text': None, 'raw_sha256': ..., 'omitted': True}.
    """
    if raw is None:
        return None
    if not isinstance(raw, str):
        return None
    raw_hash = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
    text = raw
    try:
        text = _strip_html(text)
        # Normalize unicode.
        text = unicodedata.normalize("NFC", text)
        # Strip controls, bidi, zero-width.
        text = "".join(ch for ch in text if ch not in _STRIP_CHARS and not (ord(ch) < 0x20 and ch not in "\t\n\r"))
        # Collapse whitespace.
        text = _WS_RE.sub(" ", text).strip()
        # Byte cap.
        encoded = text.encode("utf-8")
        if len(encoded) > QUOTE_BYTE_CAP:
            # Trim to cap on char boundary.
            text = encoded[:QUOTE_BYTE_CAP].decode("utf-8", "ignore")
            text = text.rstrip()
        if not text:
            return {"text": None, "raw_sha256": raw_hash, "omitted": True, "reason": "empty after sanitization"}
        return {"text": text, "raw_sha256": raw_hash, "sanitizer": "v1"}
    except Exception as exc:
        return {"text": None, "raw_sha256": raw_hash, "omitted": True, "reason": str(exc)[:200]}