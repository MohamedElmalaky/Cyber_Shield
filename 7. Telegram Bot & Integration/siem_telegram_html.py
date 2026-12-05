"""Telegram HTML parse-mode safety — the single implementation of the rule.

Telegram's ``parse_mode=HTML`` accepts a small, closed set of tags:

    b, strong, i, em, u, ins, s, strike, del, span, tg-spoiler, a, code, pre,
    blockquote

and a smaller set of attributes:

    ``<a href="...">``          the link target
    ``<span class="tg-spoiler">`` the spoiler marker

Any other ``<tag>`` in a message body is rejected by the provider with::

    HTTP 400 Bad Request: can't parse entities: Unsupported start tag "alert"

and a notification that is rejected that way can never be delivered, so a
single stray character silently costs the owner the alert.

This module is the **only** place that decides what may appear in an
outbound Telegram body.  Every outbound path uses it:

* the notification adapter (:mod:`siem_notify`) — the SOC alert body,
* the SOC report delivery (:mod:`siem_soc_report`) — the report body,
* the Telegram bot (:mod:`siem_telegram_bot`) — the analyst replies.

Standard library only, so it can live next to the production services
without adding a dependency.

The contract
------------
``sanitize(text)`` returns the body that may be sent plus the list of
repairs it made.  It:

1. **escapes** a tag the provider would refuse (the visible text is kept),
2. **strips** an attribute the provider does not accept, and
3. never touches a value that is already escaped, so there is no double
   escaping and no malformed markup.
"""

from __future__ import annotations

import html
import re
from typing import Dict, List, Optional, Set, Tuple

#: The tags Telegram's HTML parse mode accepts (Bot API documentation).
ALLOWED_TAGS: frozenset = frozenset({
    "b", "strong", "i", "em", "u", "ins", "s", "strike", "del",
    "span", "tg-spoiler", "a", "code", "pre", "blockquote",
})

#: The attributes each allowed tag may carry.
ALLOWED_ATTRIBUTES: Dict[str, frozenset] = {
    "a": frozenset({"href"}),
    "span": frozenset({"class"}),
}

#: The attribute values that are accepted (``class`` only carries the spoiler).
ALLOWED_ATTRIBUTE_VALUES: Dict[str, Dict[str, frozenset]] = {
    "span": {"class": frozenset({"tg-spoiler"})},
}

#: The URL schemes an ``<a href>`` may point at.  The provider refuses a body
#: that carries any other scheme ("Unsupported URL"), which would cost the
#: owner the whole message, so a foreign scheme is dropped (the link text
#: survives).
ALLOWED_URL_SCHEMES: frozenset = frozenset({"http", "https", "tg", "mailto"})

#: A '<' that opens a tag-like token:  ``<tag``  ``</tag``  ``<tag attr``.
#:
#: The name must follow '<' immediately (Telegram does not accept whitespace
#: there) and must start with a letter, so ordinary comparisons such as
#: ``1 < 2`` or ``5<6`` are never mistaken for markup.
_TAG_RE = re.compile(r"<(/?)([^\W\d_][^\s<>/]*)")

#: An attribute inside a tag:  ``name="value"``  ``name='value'``  ``name``.
_ATTR_RE = re.compile(
    r"""\s+([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'`=<>]+)))?""",
    re.VERBOSE,
)

#: A trailing partial entity (``&am``) that a chunk boundary may have cut.
_PARTIAL_ENTITY_RE = re.compile(r"&[A-Za-z#0-9]{0,31}$")

#: The entity references Telegram's HTML mode understands.
_VALID_ENTITY_RE = re.compile(
    r"&(?:lt|gt|amp|quot|apos|nbsp|#\d{1,7}|#x[0-9a-fA-F]{1,6});",
    re.IGNORECASE,
)


def unsupported_tags(text: str) -> List[str]:
    """The tag names in ``text`` that Telegram would refuse (in order)."""
    if not text:
        return []
    out: List[str] = []
    for match in _TAG_RE.finditer(text):
        name = match.group(2).lower()
        if name not in ALLOWED_TAGS and name not in out:
            out.append(name)
    return out


def html_ok(text: str) -> bool:
    """True when every tag in ``text`` is one Telegram's HTML mode accepts."""
    return not unsupported_tags(text)


def _escape_attribute_value(value: str) -> str:
    """Escape the characters that could end an attribute value.

    ``&`` is deliberately **not** escaped here: the whole body is normalised
    by :func:`_normalise_entities` afterwards, which escapes a bare ``&`` and
    leaves a valid entity exactly as it is.  Escaping it here as well would
    double-escape an entity that is already correct.

    A control character is removed: a raw newline inside a quoted value is
    another thing the provider refuses.
    """
    cleaned = "".join(char for char in value if char not in "\r\n\t")
    return cleaned.replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")


def _clean_tag(raw: str) -> Tuple[str, List[str]]:
    """Rebuild a tag with only the attributes Telegram accepts.

    The tag is always **rebuilt** from the parsed attributes, never copied
    through: an attribute syntax the grammar did not recognise (a quote
    inside a value, an unquoted value, a foreign attribute that is not
    separated by whitespace) must never reach the provider, because the
    provider refuses the whole message when it sees a foreign attribute.

    The rebuilt tag uses one canonical form: the tag name in lower case, one
    space before each attribute and the value in double quotes, so a value
    can never end the attribute it lives in.

    Returns the cleaned tag and the list of repairs (what was changed).  An
    empty repair list means nothing hostile was found; the tag may still
    have been normalised (a different quoting, a different spacing).
    """
    match = _TAG_RE.match(raw)
    if match is None:
        return raw, []
    name = match.group(2).lower()
    if name not in ALLOWED_TAGS:
        return raw, []
    body = raw[match.end():]
    # The tag ends at the first '>' (there is no '>' inside a quoted value in
    # practice, and Telegram's own parser behaves the same way).
    end = body.find(">")
    attribute_text = body if end == -1 else body[:end]
    tail = "" if end == -1 else body[end:]
    # A self-closing marker is not an attribute: it is kept for the caller,
    # which turns "<b/>" into an explicit "<b></b>" pair.
    if attribute_text.rstrip().endswith("/"):
        attribute_text = attribute_text.rstrip()[:-1]
        tail = "/" + tail
    allowed = ALLOWED_ATTRIBUTES.get(name, frozenset())
    repairs: List[str] = []
    kept: List[str] = []
    seen: Set[str] = set()
    cursor = 0
    for attr in _ATTR_RE.finditer(attribute_text):
        if attribute_text[cursor:attr.start()].strip():
            # Residue the attribute grammar did not consume: a foreign
            # attribute that is not separated by whitespace, or a stray
            # character.  It is dropped.
            repairs.append(f"{name}[malformed]")
        cursor = attr.end()
        attr_name = attr.group(1).lower()
        value = attr.group(2)
        if value is None:
            value = attr.group(3)
        if value is None:
            value = attr.group(4)
        if attr_name not in allowed:
            repairs.append(f"{name}[{attr_name}]")
            continue
        if attr_name in seen:
            # The provider refuses a duplicate attribute.
            repairs.append(f"{name}[{attr_name}:duplicate]")
            continue
        allowed_values = ALLOWED_ATTRIBUTE_VALUES.get(name, {}).get(attr_name)
        if allowed_values is not None and value not in allowed_values:
            repairs.append(f"{name}[{attr_name}]")
            continue
        if name == "a" and attr_name == "href" and value is not None:
            scheme = value.split(":", 1)[0].lower() if ":" in value else ""
            if scheme not in ALLOWED_URL_SCHEMES:
                # A foreign scheme makes the provider refuse the message.
                repairs.append(f"{name}[{attr_name}]")
                continue
        seen.add(attr_name)
        if value is None:
            kept.append(f" {attr_name}")
        else:
            safe = _escape_attribute_value(value)
            if safe != value:
                repairs.append(f"{name}[{attr_name}:escaped]")
            kept.append(f' {attr_name}="{safe}"')
    if attribute_text[cursor:].strip():
        repairs.append(f"{name}[malformed]")
    cleaned = f"<{match.group(1)}{name}{''.join(kept)}{tail}"
    return cleaned, repairs


def _normalise_entities(text: str) -> str:
    """Escape a bare ``&`` that does not start a valid entity reference.

    Telegram's HTML parser only understands a fixed entity set; a stray ``&``
    is a markup error waiting to happen.  An entity that is already valid is
    left exactly as it is, so nothing is ever escaped twice.
    """
    if "&" not in text:
        return text
    pieces: List[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char != "&":
            pieces.append(char)
            index += 1
            continue
        match = _VALID_ENTITY_RE.match(text, index)
        if match:
            pieces.append(match.group(0))
            index = match.end()
            continue
        pieces.append("&amp;")
        index += 1
    return "".join(pieces)


def sanitize(text: str) -> Tuple[str, List[str]]:
    """Return the body that may be sent to Telegram, and what was repaired.

    * A tag Telegram would refuse is **escaped**: it stays visible as text and
      the provider accepts the message.
    * An attribute Telegram would refuse is **stripped** from an allowed tag.
    * A **stray closing tag** (no matching opener) is escaped as text.
    * An **unclosed tag** is closed, so the body is always balanced.
    * An already-escaped value is never escaped again.

    The repairs list is for the log: it is how a rendering slip becomes
    visible instead of silent.
    """
    if not text or ("<" not in text and "&" not in text):
        return text, []
    pieces: List[str] = []
    repairs: List[str] = []
    cursor = 0
    open_tags: List[str] = []
    for match in _TAG_RE.finditer(text):
        name = match.group(2).lower()
        closing = match.group(1) == "/"
        end = text.find(">", match.end())
        raw = text[match.start():] if end == -1 else text[match.start():end + 1]
        self_closing = raw.rstrip().endswith("/>")
        if name in ALLOWED_TAGS:
            if closing:
                if name in open_tags:
                    # Close the tags that were opened inside it as well, so
                    # the body stays balanced ("<b><i>x</b>" -> "<b><i>x</i></b>").
                    pieces.append(text[cursor:match.start()])
                    while open_tags:
                        top = open_tags.pop()
                        if top == name:
                            # The closing tag is normalised to lower case,
                            # exactly like the opening one.
                            pieces.append(f"</{name}>")
                            break
                        pieces.append(f"</{top}>")
                        _add(repairs, f"auto-closed:{top}")
                    cursor = match.start() + len(raw)
                    continue
                # A closing tag without an opener: Telegram refuses it.
                pieces.append(text[cursor:match.start()])
                pieces.append(html.escape(raw))
                cursor = match.start() + len(raw)
                _add(repairs, f"stray-closing:{name}")
                continue
            if self_closing:
                # "<b/>" is not valid for the provider: emit an explicit pair.
                # This runs before the tag is rebuilt, so the pair is never
                # emitted next to a rebuilt "<b>".
                pieces.append(text[cursor:match.start()])
                pieces.append(f"<{name}></{name}>")
                cursor = match.start() + len(raw)
                _add(repairs, f"self-closing:{name}")
                continue
            cleaned, attr_repairs = _clean_tag(raw)
            if cleaned != raw:
                # The tag is always replaced by its canonical form, so an
                # attribute syntax the grammar did not recognise can never
                # reach the provider.
                pieces.append(text[cursor:match.start()])
                pieces.append(cleaned)
                cursor = match.start() + len(raw)
                for repair in attr_repairs:
                    _add(repairs, repair)
            open_tags.append(name)
            continue
        # A tag the provider refuses: escape it so it renders as text.
        pieces.append(text[cursor:match.start()])
        pieces.append(html.escape(raw))
        cursor = match.start() + len(raw)
        _add(repairs, name)
    pieces.append(text[cursor:])
    cleaned = "".join(pieces)
    if open_tags:
        # Close what was left open, so the body is always balanced.
        for name in reversed(open_tags):
            cleaned += f"</{name}>"
        _add(repairs, "unclosed:" + ",".join(reversed(open_tags)))
    normalised = _normalise_entities(cleaned)
    if normalised != cleaned:
        _add(repairs, "bare-ampersand")
        cleaned = normalised
    return cleaned, repairs


def _add(repairs: List[str], repair: str) -> None:
    """Append a repair marker once, preserving the order."""
    if repair not in repairs:
        repairs.append(repair)


def escape_unsupported_tags(text: str) -> Tuple[str, List[str]]:
    """Escape the tags Telegram would refuse, keeping the visible text.

    Kept for the callers that only care about the tags; :func:`sanitize` is
    the full contract.
    """
    cleaned, repairs = sanitize(text)
    return cleaned, repairs


def to_plain_text(text: str) -> str:
    """A readable plain-text rendering of an HTML body (the safe fallback).

    An allowed tag is removed; a tag Telegram would refuse is kept as its
    literal text, so the operator still reads what was written (and no
    content disappears in the fallback).
    """
    if not text:
        return ""
    pieces: List[str] = []
    cursor = 0
    for match in _TAG_RE.finditer(text):
        name = match.group(2).lower()
        end = text.find(">", match.end())
        raw = text[match.start():] if end == -1 else text[match.start():end + 1]
        pieces.append(text[cursor:match.start()])
        if name in ALLOWED_TAGS:
            pieces.append(" ")
        else:
            # Keep the literal text of a tag the provider would refuse.
            pieces.append(raw)
        cursor = match.start() + len(raw)
    pieces.append(text[cursor:])
    return html.unescape(" ".join("".join(pieces).split()))


def split_partial_entity(text: str) -> Tuple[str, str]:
    """Split a trailing partial entity off a chunk.

    A chunk boundary must never fall inside an HTML entity: the provider
    would reject the truncated entity with "can't parse entities".  The
    partial entity is returned separately so the caller can move it to the
    next chunk.

    Returns ``(text_without_the_partial_entity, the_partial_entity)``.
    """
    if not text:
        return text, ""
    match = _PARTIAL_ENTITY_RE.search(text)
    if match is None:
        return text, ""
    return text[:match.start()], text[match.start():]


def trim_partial_entity(text: str) -> str:
    """The text without a trailing partial entity (the entity is dropped)."""
    return split_partial_entity(text)[0]


__all__ = [
    "ALLOWED_ATTRIBUTES", "ALLOWED_ATTRIBUTE_VALUES", "ALLOWED_TAGS",
    "ALLOWED_URL_SCHEMES",
    "escape_unsupported_tags", "html_ok", "sanitize", "split_partial_entity",
    "to_plain_text", "trim_partial_entity", "unsupported_tags",
]
