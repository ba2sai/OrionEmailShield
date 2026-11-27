"""Offline HTML-to-text sanitizer blocking remote loads, scripts, and XSS vectors (S05/S06/S07)."""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit

_STRIP_CONTENT_TAGS = frozenset(
    {"script", "style", "noscript", "iframe", "object", "embed", "svg", "template", "math"}
)
_BLOCK_BREAK_TAGS = frozenset({"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"})
_REMOTE_RESOURCE_TAGS = frozenset({"img", "link", "script", "iframe", "source", "video", "audio"})
_REMOTE_ATTR_NAMES = ("src", "href", "srcset", "poster", "background", "action")
_ALLOWED_URL_SCHEMES = frozenset({"http", "https", "mailto"})


@dataclass(slots=True)
class HtmlSanitizationResult:
    """Sanitized plain text and extracted href links without executing or fetching anything."""

    plain_text: str
    extracted_urls: list[str] = field(default_factory=list)
    blocked_remote_resources: int = 0
    stripped_dangerous_elements: int = 0
    truncated: bool = False


class _OfflineHtmlExtractor(HTMLParser):
    def __init__(self, max_text_chars: int, max_urls: int) -> None:
        super().__init__(convert_charrefs=True)
        self._max_text_chars = max_text_chars
        self._max_urls = max_urls
        self._skip_depth = 0
        self._text_chunks: list[str] = []
        self._text_len = 0
        self.extracted_urls: list[str] = []
        self.blocked_remote_resources = 0
        self.stripped_dangerous_elements = 0
        self.truncated = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        for attr_name in attr_map:
            if attr_name.startswith("on"):
                self.stripped_dangerous_elements += 1

        if tag_lower in _REMOTE_RESOURCE_TAGS or any(
            attr in attr_map for attr in ("srcset", "poster", "background", "action")
        ):
            for attr_name in _REMOTE_ATTR_NAMES:
                attr_val = attr_map.get(attr_name, "").strip().lower()
                if attr_val.startswith(("http://", "https://", "//")):
                    self.blocked_remote_resources += 1
                    break

        if tag_lower in _STRIP_CONTENT_TAGS:
            self._skip_depth += 1
            self.stripped_dangerous_elements += 1
            return

        if tag_lower == "a" and "href" in attr_map:
            href = attr_map["href"].strip()
            has_ctrl = any(ord(ch) < 32 for ch in href)
            scheme = urlsplit(href).scheme.lower()
            if not has_ctrl and scheme in _ALLOWED_URL_SCHEMES:
                if len(self.extracted_urls) < self._max_urls:
                    self.extracted_urls.append(href)
            elif href:
                self.stripped_dangerous_elements += 1

        if self._skip_depth == 0 and tag_lower in _BLOCK_BREAK_TAGS:
            self._append_text("\n")

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in _STRIP_CONTENT_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif self._skip_depth == 0 and tag_lower in _BLOCK_BREAK_TAGS:
            self._append_text("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        self._append_text(data)

    def _append_text(self, chunk: str) -> None:
        if self._text_len >= self._max_text_chars:
            self.truncated = True
            return
        remaining = self._max_text_chars - self._text_len
        if len(chunk) > remaining:
            self._text_chunks.append(chunk[:remaining])
            self._text_len += remaining
            self.truncated = True
        else:
            self._text_chunks.append(chunk)
            self._text_len += len(chunk)

    def get_plain_text(self) -> str:
        raw_text = "".join(self._text_chunks)
        lines = [" ".join(line.split()) for line in raw_text.splitlines()]
        return "\n".join(line for line in lines if line)


def sanitize_html_offline(
    html_text: str,
    *,
    max_html_bytes: int,
    max_text_chars: int,
    max_urls: int,
) -> HtmlSanitizationResult:
    """Convert untrusted HTML into safe plain text and bounded URL list without network calls."""
    encoded = html_text.encode("utf-8", errors="replace")
    truncated = False
    if len(encoded) > max_html_bytes:
        encoded = encoded[:max_html_bytes]
        truncated = True

    bounded_html = encoded.decode("utf-8", errors="replace")
    parser = _OfflineHtmlExtractor(max_text_chars=max_text_chars, max_urls=max_urls)
    parser.feed(bounded_html)
    parser.close()

    return HtmlSanitizationResult(
        plain_text=parser.get_plain_text(),
        extracted_urls=parser.extracted_urls,
        blocked_remote_resources=parser.blocked_remote_resources,
        stripped_dangerous_elements=parser.stripped_dangerous_elements,
        truncated=truncated or parser.truncated,
    )
