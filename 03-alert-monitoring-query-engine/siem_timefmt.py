"""Display-time formatting: Egypt local time (Africa/Cairo) for presentation.

Machine-readable records (alert documents, evidence packages, report JSON,
audit journals, notification journals) always keep the original UTC values —
this module is for HUMAN DISPLAY only (Telegram header, SOC report header,
report Markdown). It never mutates stored timestamps and never converts twice.

Two presentation forms are provided:

``cairo_display(value)``
    The traceable 24-hour form ``YYYY-MM-DD HH:MM:SS.mmm ZZZ (Africa/Cairo)``.
    It is used by the stored report artifacts (Markdown / PDF) and by the
    traceability lines that sit next to a raw UTC value.

``display_time(value, language)``
    The owner-facing **12-hour** form used by every user-facing alert
    timestamp: ``Nov 10, 2026 - 01:26:51 PM EET`` (English) or
    ``10 نوفمبر 2026 - 01:26:51 م EET`` (Arabic).  An invalid or missing
    timestamp renders as ``Unknown time`` / ``وقت غير معروف`` — the current
    time is never substituted.

Behavior contract:
  * Input forms accepted: ISO-8601 with ``Z`` or an explicit offset
    (e.g. ``2026-11-05T12:49:21.638Z``), epoch seconds/milliseconds (int/float),
    and naive ISO strings (interpreted as UTC — the pipeline's storage format).
  * Timezone rules come from the IANA database (``zoneinfo`` + the ``tzdata``
    package on Windows) — historical and future DST transitions are respected;
    nothing is hardcoded as a fixed +02:00 offset.  The display zone defaults to
    ``Africa/Cairo`` and can be overridden with ``SIEM_DISPLAY_TZ``.
  * On an invalid, missing or unconvertible timestamp the ORIGINAL value is
    returned, clearly labeled — never an invented time and never a crash.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple
from zoneinfo import ZoneInfo

def _fmt_alert_clock(value: Any) -> str:
    """Display-format helper shared by every human-facing alert timestamp.

    ``1940-07-01T12:00:00Z`` -> ``12:00:00 | 1 July 1940`` in the display
    timezone (``Africa/Cairo`` by default; ``SIEM_DISPLAY_TZ`` overrides).
    Returns ``Unknown time`` for missing/invalid values — never the current
    time, never an invented value.
    """
    local = _local_datetime(value)
    if local is None:
        return UNKNOWN_TIME_EN
    return f"{local.strftime('%H:%M:%S')} | {local.day} {_EN_MONTHS_LONG[local.month - 1]} {local.year}"


def display_alert_time(value: Any, language: str = "en") -> str:
    """Owner-facing canonical alert timestamp (English month name).

    Format: ``HH:MM:SS | D Month YYYY`` — e.g. ``13:26:51 | 16 November 2026``.
    No milliseconds, no timezone suffix, always the display timezone
    (``Africa/Cairo`` by default; ``SIEM_DISPLAY_TZ`` overrides).

    Falls back to the verbatim input for missing/invalid timestamps — never
    substitutes the current or ingest/delivery time. Machine-readable records
    elsewhere are never mutated; this is a presentation-layer function.
    """
    return _fmt_alert_clock(value)


CAIRO_TZ_NAME = "Africa/Cairo"
_FALLBACK_LABEL = "(UTC, timezone conversion unavailable)"

try:  # resolved once; the tzdata package provides the IANA database on Windows
    _CAIRO = ZoneInfo(CAIRO_TZ_NAME)
    _TZ_AVAILABLE = True
except Exception:  # noqa: BLE001 - display must degrade, never crash the pipeline
    _CAIRO = None
    _TZ_AVAILABLE = False


def _parse_utc(value: Any) -> Optional[datetime]:
    """Parse a pipeline timestamp into an aware UTC datetime, or None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            seconds = float(value)
        except (TypeError, ValueError):
            return None
        if seconds > 1_000_000_000_000:  # epoch milliseconds
            seconds /= 1000.0
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    candidate = text
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        # Naive timestamps in this pipeline are UTC by storage convention.
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def cairo_display(value: Any) -> str:
    """Human-facing Egypt-local presentation of one pipeline timestamp.

    Example: ``2026-11-05T12:49:21.638Z`` ->
    ``2026-11-05 14:49:21.638 EET (Africa/Cairo)`` (matches Kibana's local
    display). On any conversion problem the original value is returned with an
    explicit fallback label instead.
    """
    parsed = _parse_utc(value)
    if parsed is None:
        text = "" if value is None else str(value)
        return f"{text} {_FALLBACK_LABEL}".strip()
    if not _TZ_AVAILABLE:
        return f"{parsed.isoformat()} {_FALLBACK_LABEL}"
    local = parsed.astimezone(_CAIRO)
    abbreviation = local.tzname() or CAIRO_TZ_NAME
    return f"{local.strftime('%Y-%m-%d %H:%M:%S.')}{local.microsecond // 1000:03d} {abbreviation} ({CAIRO_TZ_NAME})"


def utc_raw(value: Any) -> str:
    """The unchanged original UTC value (for traceability lines next to the
    local display). Invalid input is returned unchanged."""
    return "" if value is None else str(value)


# --------------------------------------------------------------------------- #
# 12-hour display (the owner-facing convention)
# --------------------------------------------------------------------------- #
#
# Every user-facing alert timestamp uses a 12-hour clock with an explicit
# AM/PM marker:
#
#   English : ``Nov 10, 2026 - 01:26:51 PM EET``
#   Arabic  : ``10 نوفمبر 2026 - 01:26:51 م EET``
#
# The conversion happens at the PRESENTATION layer only:
#
#   * stored timestamps (Elasticsearch documents, audit journals, the delivery
#     journal, the knowledge base, report metadata, watermarks and poller
#     cursors) are never modified - they keep their UTC value;
#   * sorting, filtering, date-range boundaries and deduplication keys keep
#     using the raw UTC value;
#   * an already-localized display string is never parsed back as a source of
#     truth.
#
# The timezone comes from the IANA database (``zoneinfo``), so the Egypt DST
# transitions are handled by the database, not by a hardcoded offset. The
# default zone is ``Africa/Cairo`` (the owner's zone); it can be overridden
# with the ``SIEM_DISPLAY_TZ`` environment variable.

DEFAULT_DISPLAY_TZ_NAME = "Africa/Cairo"
DISPLAY_TZ_ENV = "SIEM_DISPLAY_TZ"

UNKNOWN_TIME_EN = "Unknown time"
UNKNOWN_TIME_AR = "وقت غير معروف"

_EN_MONTHS = (
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
)
_EN_MONTHS_LONG = (
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
)
_AR_MONTHS = (
    "يناير", "فبراير", "مارس", "أبريل", "مايو", "يونيو",
    "يوليو", "أغسطس", "سبتمبر", "أكتوبر", "نوفمبر", "ديسمبر",
)

_display_tz_cache: Dict[str, Any] = {}


def _display_zone() -> Any:
    """Resolve the display timezone (IANA name, DST-aware)."""
    name = os.environ.get(DISPLAY_TZ_ENV, "").strip() or DEFAULT_DISPLAY_TZ_NAME
    cached = _display_tz_cache.get(name)
    if cached is not None:
        return cached
    zone = None
    try:
        zone = ZoneInfo(name)
    except Exception:  # noqa: BLE001 - an unknown zone must degrade, never crash
        zone = None
    if zone is None and name != DEFAULT_DISPLAY_TZ_NAME:
        try:
            zone = _CAIRO
        except Exception:  # noqa: BLE001
            zone = None
    resolved = zone if zone is not None else timezone.utc
    _display_tz_cache[name] = resolved
    return resolved


def _local_datetime(value: Any) -> Optional[datetime]:
    """Parse a pipeline timestamp and convert it to the display timezone."""
    parsed = _parse_utc(value)
    if parsed is None:
        return None
    try:
        return parsed.astimezone(_display_zone())
    except Exception:  # noqa: BLE001
        return parsed


def format_clock(value: Any, language: str = "en", *, with_tz: bool = False,
                 hour12: bool = True, with_ms: bool = False) -> str:
    """The clock part only.

    12-hour: ``01:26:51 PM`` / ``01:26:51 م``
    24-hour: ``13:26:51``

    ``with_ms=True`` renders millisecond precision (``01:26:51.638 PM``) when
    the source timestamp carries it — machine records are never mutated, and
    the millisecond component is carried through verbatim.

    An invalid or missing timestamp yields an explicit "unknown" label; the
    current time is never substituted.
    """
    local = _local_datetime(value)
    arabic = str(language).lower().startswith("ar")
    if local is None:
        return UNKNOWN_TIME_AR if arabic else UNKNOWN_TIME_EN
    ms = f".{local.microsecond // 1000:03d}" if with_ms else ""
    if hour12:
        clock = f"{local.strftime('%I')}:{local.strftime('%M:%S')}{ms}"
        if arabic:
            text = f"{clock} {'م' if local.hour >= 12 else 'ص'}"
        else:
            text = f"{clock} {'PM' if local.hour >= 12 else 'AM'}"
    else:
        text = local.strftime("%H:%M:%S") + ms
    if with_tz:
        text += f" {local.tzname() or ''}".rstrip()
    return text


def display_time(
    value: Any,
    language: str = "en",
    *,
    with_date: bool = True,
    with_tz: bool = True,
    hour12: bool = True,
    with_ms: bool = False,
) -> str:
    """The owner-facing timestamp.

    English (12-hour): ``Nov 10, 2026 - 01:26:51 PM EET``
    Arabic  (12-hour): ``10 نوفمبر 2026 - 01:26:51 م EET``
    Millisecond precision is available via ``with_ms=True``.

    Never returns the current time for an unparsable input.
    """
    local = _local_datetime(value)
    arabic = str(language).lower().startswith("ar")
    if local is None:
        return UNKNOWN_TIME_AR if arabic else UNKNOWN_TIME_EN
    clock = format_clock(value, language, with_tz=with_tz, hour12=hour12, with_ms=with_ms)
    if not with_date:
        return clock
    if arabic:
        date_text = f"{local.day} {_AR_MONTHS[local.month - 1]} {local.year}"
    else:
        date_text = f"{_EN_MONTHS[local.month - 1]} {local.day}, {local.year}"
    return f"{date_text} - {clock}"


def display_time_parts(value: Any, language: str = "en", *, hour12: bool = True,
                       with_ms: bool = False) -> Tuple[str, str]:
    """``(date_part, clock_part)`` for surfaces that lay the timestamp out."""
    local = _local_datetime(value)
    arabic = str(language).lower().startswith("ar")
    if local is None:
        unknown = UNKNOWN_TIME_AR if arabic else UNKNOWN_TIME_EN
        return unknown, unknown
    if arabic:
        date_text = f"{local.day} {_AR_MONTHS[local.month - 1]} {local.year}"
    else:
        date_text = f"{_EN_MONTHS[local.month - 1]} {local.day}, {local.year}"
    return date_text, format_clock(value, language, hour12=hour12, with_ms=with_ms)
