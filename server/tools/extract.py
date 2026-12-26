"""Bounded HTTPS extraction with a streaming, non-executing HTML parser."""

import hashlib
import re
from html.parser import HTMLParser

from .. import ssrf
from ..errors import SubcentError
from ..jcs_strict import enforce_schema_latch

_IGNORE = set("script style noscript svg iframe nav footer aside form template object embed canvas".split())
_VOID = set("area base br col embed hr img input link meta param source track wbr".split())
_ROLES = {"navigation", "banner", "contentinfo", "complementary"}
_NOISE = ("cookie-banner", "consent-banner", "sidebar", "nav-menu", "advertisement", "ad-slot")
_BLOCK = set("p div section article main header ul ol table figure figcaption".split())
_HEADINGS = {f"h{i}": "#" * i + " " for i in range(1, 7)}
_META = {
    "description": "description", "og:description": "description", "og:title": "title",
    "author": "author", "article:author": "author", "article:published_time": "published_at",
    "datepublished": "published_at", "date": "published_at", "pubdate": "published_at",
    "published_at": "published_at", "publishdate": "published_at",
}


def _clean(text):
    return " ".join(text.split())


def _href(value):
    value = value.strip()
    if re.match(r"^(?:javascript|data|vbscript):", re.sub(r"[\s\x00-\x1f]+", "", value), re.I):
        return ""
    return value.replace("\n", "").replace("\r", "").replace(" ", "%20").replace(")", "%29")


def _failed():
    return SubcentError("E_UPSTREAM_FETCH_FAILED", "Unsupported or malformed upstream text")


class _Markdown(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.metadata = dict.fromkeys(("title", "description", "canonical_url", "lang",
                                      "author", "published_at"), "")
        self.stack = []
        self.parts = []
        self.title = []
        self.skip = self.head = self.in_title = self.pre = 0
        self.headings = self.links = 0

    def handle_starttag(self, tag, attrs):
        if len(self.stack) >= 256:
            raise _failed()
        a = {k: v or "" for k, v in attrs}
        classes = (a.get("class", "") + " " + a.get("id", "")).lower()
        hidden = (self.skip or tag in _IGNORE or _ROLES.intersection(a.get("role", "").lower().split())
                  or any(keyword in classes for keyword in _NOISE))
        suffix = ""
        if hidden:
            if tag not in _VOID:
                self.skip += 1
        elif tag == "html":
            self.metadata["lang"] = _clean(a.get("lang", ""))
        elif tag == "head":
            self.head += 1
        elif tag == "title":
            self.in_title += 1
        elif tag == "meta":
            key = (a.get("name") or a.get("property") or a.get("itemprop", "")).lower()
            field = _META.get(key)
            if field and (not self.metadata[field] or key in ("description", "author")):
                self.metadata[field] = _clean(a.get("content", ""))
        elif tag == "link" and "canonical" in a.get("rel", "").lower().split():
            self.metadata["canonical_url"] = _href(a.get("href", ""))
        elif not self.head and not self.in_title:
            prefix = ""
            if tag == "pre":
                self.pre += 1
                prefix, suffix = "\n\n```\n", "\n```\n\n"
            elif self.pre:
                if tag == "br":
                    prefix = "\n"
            elif tag in _HEADINGS:
                self.headings += 1
                prefix, suffix = "\n\n" + _HEADINGS[tag], "\n\n"
            elif tag == "p" and self.stack and self.stack[-1][0] in ("li", "blockquote", "td", "th"):
                suffix = " "
            elif tag in _BLOCK:
                prefix = suffix = "\n\n"
            elif tag == "br":
                prefix = "\n"
            elif tag == "li":
                prefix, suffix = "\n- ", "\n"
            elif tag == "blockquote":
                prefix, suffix = "\n\n> ", "\n\n"
            elif tag == "code":
                prefix = suffix = "`"
            elif tag == "a" and (url := _href(a.get("href", ""))):
                self.links += 1
                prefix, suffix = "[", "](" + url + ")"
            elif tag == "tr":
                prefix, suffix = "\n|", "\n"
            elif tag in ("td", "th"):
                prefix, suffix = " ", " |"
            self.parts.append(prefix)
        if tag not in _VOID:
            self.stack.append((tag, bool(hidden), suffix))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in _VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                while len(self.stack) > i:
                    name, hidden, suffix = self.stack.pop()
                    if hidden:
                        self.skip -= 1
                        continue
                    if name == "head":
                        self.head -= 1
                    elif name == "title":
                        self.in_title -= 1
                    elif name == "pre" and suffix:
                        self.pre -= 1
                    self.parts.append(suffix)
                break

    def handle_data(self, data):
        if self.skip:
            return
        if self.in_title:
            self.title.append(data)
        elif not self.head:
            self.parts.append(data if self.pre else re.sub(r"\s+", " ", data))

    def render(self):
        while self.stack:
            self.handle_endtag(self.stack[-1][0])
        self.metadata["title"] = _clean("".join(self.title)) or self.metadata["title"]
        return _normalize("".join(self.parts))


def _normalize(text):
    lines = []
    fenced = False
    for line in text.splitlines():
        if line.strip() == "```":
            fenced = not fenced
        lines.append(line.rstrip() if fenced else _clean(line))
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def _plain_prefix(text, limit):
    # Allow for whitespace folding. Skip the extra pass on short inputs.
    if len(text) > 4 * limit:
        prefix = _normalize(text[:limit + limit // 4])
        # An unfinished fence delimiter can still change the last line's
        # indentation. Otherwise only trailing whitespace can change.
        if len(prefix) > limit and not prefix.endswith("`"):
            return prefix
    return _normalize(text)


def extract(args: dict, *, resolver=None, connect_fn=None) -> dict:
    from . import EXTRACT_OUTPUT_SCHEMA, EXTRACT_SCHEMA_SHA256

    if (type(args) is not dict or args.keys() - {"url", "max_chars"}
            or type(args.get("url")) is not str or not args["url"].strip()):
        raise SubcentError("E_INVALID_INPUT", "Expected a URL and optional character limit")
    limit = args.get("max_chars", 20000)
    if type(limit) is not int or not 200 <= limit <= 50000:
        raise SubcentError("E_INVALID_INPUT", "Invalid character limit")
    page = ssrf.safe_https_fetch(args["url"], max_bytes=1_048_576, timeout_sec=8.0,
                                 max_redirects=3, resolver=resolver, connect_fn=connect_fn)
    content_type = page["headers"].get("content-type", "").lower()
    mime = content_type.partition(";")[0].strip()
    if mime not in ("text/html", "application/xhtml+xml", "text/plain", ""):
        raise _failed()
    charset = re.search(r'charset\s*=\s*["\x27]?([\w.-]+)', content_type)
    codec = charset[1] if charset else "utf-8-sig"
    if codec not in ("utf-8", "utf-8-sig", "utf8", "us-ascii", "iso-8859-1", "windows-1252"):
        raise _failed()
    parser = _Markdown()
    try:
        text = page["body"].decode(codec)
        if re.search(r"[\x00-\x08\x0b\x0e-\x1f\x7f]", text):
            raise _failed()
        if mime == "text/plain":
            content = _plain_prefix(text, limit)
        else:
            parser.feed(text)
            parser.close()
            content = parser.render()
    except (ValueError, AssertionError) as exc:
        raise _failed() from exc
    markdown = content[:limit]
    output = {
        "tool": "extract", "schema_sha256": EXTRACT_SCHEMA_SHA256, "fetched_status": page["status"],
        "final_host": page["final_host"], "redirects": page["redirects"], **parser.metadata,
        "word_count": len(re.findall(r"\b\w+\b", markdown)), "heading_count": parser.headings,
        "link_count": parser.links, "char_count": len(markdown), "truncated": len(content) > limit,
        "content_sha256": hashlib.sha256(markdown.encode()).hexdigest(), "markdown": markdown,
    }
    enforce_schema_latch(output, EXTRACT_OUTPUT_SCHEMA, EXTRACT_SCHEMA_SHA256)
    return output
