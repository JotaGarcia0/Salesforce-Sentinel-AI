"""Structure extraction from captured HTML documents (scripts, login form hints). Never keeps field values."""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser


@dataclass
class ScriptTag:
    src: str | None
    inline: bool
    in_head: bool
    integrity: bool
    crossorigin: bool


@dataclass
class HtmlFacts:
    scripts: list[ScriptTag] = field(default_factory=list)
    password_inputs: int = 0
    form_actions: list[tuple[str, str]] = field(default_factory=list)  # (method, action)
    link_hrefs: list[str] = field(default_factory=list)
    link_texts: list[str] = field(default_factory=list)


class _Scanner(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.facts = HtmlFacts()
        self._in_head = False
        self._in_link = False
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "head":
            self._in_head = True
        elif tag == "body":
            self._in_head = False
        elif tag == "script":
            src = a.get("src") or None
            self.facts.scripts.append(
                ScriptTag(src=src, inline=src is None, in_head=self._in_head, integrity="integrity" in a, crossorigin="crossorigin" in a)
            )
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.facts.password_inputs += 1
        elif tag == "form":
            self.facts.form_actions.append((a.get("method", "get").upper(), a.get("action", "")))
        elif tag == "a":
            self._in_link = True
            self._text = []
            if a.get("href"):
                self.facts.link_hrefs.append(a["href"])

    def handle_endtag(self, tag: str) -> None:
        if tag == "head":
            self._in_head = False
        elif tag == "a" and self._in_link:
            self._in_link = False
            text = " ".join("".join(self._text).split())
            if text:
                self.facts.link_texts.append(text[:80])

    def handle_data(self, data: str) -> None:
        if self._in_link:
            self._text.append(data)


def scan_html(body: str) -> HtmlFacts:
    scanner = _Scanner()
    try:
        scanner.feed(body[:2_000_000])
        scanner.close()
    except Exception:  # malformed markup must not stop the analysis
        pass
    return scanner.facts
