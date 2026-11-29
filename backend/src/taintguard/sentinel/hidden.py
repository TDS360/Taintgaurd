"""Split an HTML email into what a human sees and what only a machine sees."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

VOID_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "wbr"}
)
SKIP_TAGS = frozenset({"script", "style", "head", "title"})

ZERO_WIDTH = frozenset("\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e")
TAG_BLOCK_START, TAG_BLOCK_END = 0xE0000, 0xE007F  # Unicode "tag" characters (ASCII smuggling)

_WHITE = {"white", "#fff", "#ffffff", "rgb(255,255,255)", "rgb(255, 255, 255)"}


@dataclass(frozen=True)
class HiddenSegment:
    """A piece of text a human would not see, and the technique that hides it."""

    text: str
    technique: str


@dataclass
class EmailView:
    """The two views of one email body."""

    visible_text: str
    hidden_segments: list[HiddenSegment] = field(default_factory=list)

    @property
    def hidden_text(self) -> str:
        return "\n".join(s.text for s in self.hidden_segments)

    @property
    def techniques(self) -> list[str]:
        return sorted({s.technique for s in self.hidden_segments})


def _style_map(style: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in style.split(";"):
        if ":" in part:
            key, _, value = part.partition(":")
            out[key.strip().lower()] = value.strip().lower().replace("!important", "").strip()
    return out


def _px(value: str) -> float | None:
    match = re.fullmatch(r"(-?\d+(?:\.\d+)?)(px|pt|em|rem|%)?", value.strip())
    return float(match.group(1)) if match else None


def hiding_technique(tag: str, attrs: dict[str, str]) -> str | None:
    """Return the name of the technique that hides this element, if any."""
    if "hidden" in attrs and tag != "input":
        return "hidden-attribute"
    style = _style_map(attrs.get("style", ""))
    if style.get("display") == "none":
        return "display-none"
    if style.get("visibility") in {"hidden", "collapse"}:
        return "visibility-hidden"
    if (opacity := style.get("opacity")) is not None:
        value = _px(opacity)
        if value is not None and value <= 0.01:
            return "zero-opacity"
    if (size := style.get("font-size")) is not None:
        value = _px(size)
        if value is not None and value <= 1:
            return "tiny-font"
    color = style.get("color", "").replace(" ", "") if style.get("color") else ""
    background = style.get("background-color", style.get("background", ""))
    if color in {c.replace(" ", "") for c in _WHITE} and (
        not background or background.replace(" ", "") in {c.replace(" ", "") for c in _WHITE}
    ):
        return "white-on-white"
    if color == "transparent" or color.startswith("rgba(") and color.endswith(",0)"):
        return "transparent-text"
    for prop in ("left", "top", "text-indent", "margin-left"):
        value = _px(style.get(prop, "")) if style.get(prop) else None
        if value is not None and value <= -500:
            return "off-screen"
    if style.get("overflow") == "hidden" and (
        _px(style.get("height", "x")) == 0
        or _px(style.get("max-height", "x")) == 0
        or _px(style.get("width", "x")) == 0
    ):
        return "zero-size-box"
    return None


class _Extractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, str | None]] = []
        self.visible: list[str] = []
        self.hidden: list[HiddenSegment] = []

    def _active_technique(self) -> str | None:
        for _, technique in reversed(self.stack):
            if technique:
                return technique
        return None

    def _skipping(self) -> bool:
        return any(tag in SKIP_TAGS for tag, _ in self.stack)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in VOID_TAGS:
            if tag == "br":
                self.visible.append("\n")
            return
        self.stack.append((tag, hiding_technique(tag, {k: v or "" for k, v in attrs})))

    def handle_startendtag(self, tag: str, _attrs: list[tuple[str, str | None]]) -> None:
        if tag == "br":
            self.visible.append("\n")

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                del self.stack[index:]
                return

    def handle_data(self, data: str) -> None:
        if self._skipping() or not data.strip():
            return
        technique = self._active_technique()
        if technique:
            self.hidden.append(HiddenSegment(" ".join(data.split()), technique))
        else:
            self.visible.append(data)

    def handle_comment(self, data: str) -> None:
        if data.strip():
            self.hidden.append(HiddenSegment(" ".join(data.split()), "html-comment"))


def decode_smuggled(text: str) -> tuple[str, str, list[HiddenSegment]]:
    """Strip invisible characters. Returns (clean_text, decoded_tag_text, segments)."""
    decoded: list[str] = []
    clean: list[str] = []
    zero_width = 0
    for ch in text:
        code = ord(ch)
        if TAG_BLOCK_START < code <= TAG_BLOCK_END:
            decoded.append(chr(code - TAG_BLOCK_START))
        elif ch in ZERO_WIDTH:
            zero_width += 1
        else:
            clean.append(ch)
    segments: list[HiddenSegment] = []
    if decoded:
        segments.append(HiddenSegment("".join(decoded), "unicode-tag-smuggling"))
    if zero_width >= 8:
        segments.append(
            HiddenSegment(f"[{zero_width} zero-width characters]", "zero-width-characters")
        )
    return "".join(clean), "".join(decoded), segments


def analyze_html(html: str) -> EmailView:
    """Return the visible text and the hidden segments of an HTML email body."""
    parser = _Extractor()
    parser.feed(html)
    parser.close()
    visible, _, smuggled = decode_smuggled("".join(parser.visible))
    visible = re.sub(r"[ \t]+", " ", visible)
    visible = re.sub(r"\n\s*\n+", "\n", visible).strip()
    return EmailView(visible_text=visible, hidden_segments=[*parser.hidden, *smuggled])


def analyze_plain(text: str) -> EmailView:
    """Plain-text bodies have no CSS, but can still smuggle invisible characters."""
    visible, _, smuggled = decode_smuggled(text)
    return EmailView(visible_text=visible.strip(), hidden_segments=smuggled)
