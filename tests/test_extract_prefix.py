"""Exercise plain-text truncation through the offline extraction transport."""

import hashlib
import re

import pytest

from server.errors import SubcentError
from server.tools.extract import _normalize, extract


def _extract(body, codec="utf-8-sig", limit=200):
    return extract(
        {"url": "https://example.org/", "max_chars": limit},
        resolver=lambda *_: ["1.1.1.1"],
        connect_fn=lambda *_: (200, {"Content-Type": f"text/plain; charset={codec}"}, body),
    )


@pytest.mark.parametrize("text,codec", [
    ("snow \u96ea \U0001f4d7\r\n" * 150, "utf-8-sig"),
    ("\u201cRead\u201d \u20ac\r\n" * 150, "windows-1252"),
    ("caf\xe9\x85" * 300, "iso-8859-1"),
    ("a\u2028b\u2029c\fd\r\n" * 150, "utf8"),
    ("\t " * 600 + "  words\t" * 300, "us-ascii"),
    ("x" * 200 + "  \n" * 400, "utf-8"),
    ("x" * 200 + "  \n" * 400 + "y", "utf-8"),
    ("x" * 199 + "  \n" * 400, "utf-8"),
    ("x" * 2000, "utf-8"),
    ("x" * 249 + "\r\n" + "more" * 300, "utf-8"),
    ("x" * 196 + "\n" + " " * 50 + "```literal" + "x" * 800, "utf-8"),
    ("```\n" + "x" * 190 + "\n" + " " * 53 + "```\n" + "x" * 800, "utf-8"),
    ("```\n  code\t\n" * 100, "utf-8"),
])
def test_plain_matches_full_normalization(text, codec):
    content = _normalize(text)
    expected = content[:200]
    result = _extract(text.encode(codec), codec)
    assert result["markdown"] == expected
    assert result["char_count"] == len(expected)
    assert result["truncated"] == (len(content) > 200)
    assert result["word_count"] == len(re.findall(r"\b\w+\b", expected))
    assert result["content_sha256"] == hashlib.sha256(expected.encode()).hexdigest()


@pytest.mark.parametrize("tail", [b"\0", b"\x08", b"\x0b", b"\x0e", b"\x1f", b"\x7f", b"\xff"])
def test_entire_body_is_checked_before_truncation(tail):
    with pytest.raises(SubcentError, match="E_UPSTREAM_FETCH_FAILED"):
        _extract(b"valid text\n" * 100 + tail)
