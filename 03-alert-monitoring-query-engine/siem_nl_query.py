"""Deterministic Arabic/English natural-language query parser for the SOC alert inventory.

Parses the mission's query classes (Arabic + English) into a structured
``AlertQuery`` consumed by the Telegram handler:

    kind:        "list" | "count"
    limit_n:     latest-N (0 = no limit)
    since/until: ISO-8601 UTC bounds (None = unbounded)
    severity:    critical|high|medium|low
    verdict:     FALSE_POSITIVE|TRUE_POSITIVE|INCONCLUSIVE
    status:      pending|investigated|needs_analyst_review
    host:        substring/token
    rule:        rule-name substring
    event_id:    exact
    raw:         original text (for diagnostics)

Timezone: Africa/Cairo (configurable) — absolute dates are interpreted in local
time and converted to UTC. All parsing is deterministic; nothing is AI-guessed.
If a date expression cannot be resolved, the query carries no date bounds and
the caller is expected to say so or ask for clarification (never substitute a
silent 72h window).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

try:
    from zoneinfo import ZoneInfo

    CAIRO = ZoneInfo("Africa/Cairo")
except Exception:  # pragma: no cover - extremely defensive
    CAIRO = timezone(timedelta(hours=2))

_AR_DIACRITICS = re.compile(r"[\u0610-\u061a\u064b-\u065f\u0670]")
_TATWEEL = "ـ"

_MONTHS_AR = {
    "يناير": 1, "فبراير": 2, "مارس": 3, "ابريل": 4, "أبريل": 4, "مايو": 5, "يونيو": 6,
    "يوليو": 7, "اغسطس": 8, "أغسطس": 8, "سبتمبر": 9, "اكتوبر": 10, "أكتوبر": 10,
    "نوفمبر": 11, "ديسمبر": 12,
}
_MONTHS_EN = {
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5, "june": 6,
    "july": 7, "august": 8, "september": 9, "october": 10, "november": 11, "december": 12,
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "jun": 6, "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}


def _norm(text: str) -> str:
    value = _AR_DIACRITICS.sub("", str(text or ""))
    value = value.replace(_TATWEEL, "")
    value = re.sub(r"[أإآٱا]", "ا", value)
    value = value.replace("ى", "ي").replace("ؤ", "و").replace("ئ", "ي").replace("ة", "ه")
    return value.lower().strip()


def _to_utc(dt_local: datetime) -> str:
    if dt_local.tzinfo is None:
        dt_local = dt_local.replace(tzinfo=CAIRO)
    return dt_local.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cairo_day(year: int, month: int, day: int, hour: int = 0, minute: int = 0, second: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, second, tzinfo=CAIRO)


def _end_of_day(dt_local: datetime) -> datetime:
    """Exclusive upper bound: the next local midnight.

    Using 23:59:59 would drop events with fractional seconds in the last
    second. Callers must treat ``until`` as exclusive (ES ``lt``).
    """
    day = dt_local.replace(hour=0, minute=0, second=0, microsecond=0)
    return day + timedelta(days=1)


@dataclass
class AlertQuery:
    kind: str = "list"
    limit_n: int = 0
    page: int = 1
    since: Optional[str] = None
    until: Optional[str] = None
    severity: str = ""
    verdict: str = ""
    status: str = ""
    host: str = ""
    rule: str = ""
    event_id: str = ""
    delivery_status: str = ""
    raw: str = ""

    @property
    def is_empty(self) -> bool:
        return not any([self.limit_n, self.since, self.until, self.severity,
                        self.verdict, self.status, self.host, self.rule,
                        self.event_id, self.delivery_status])

    def describe(self) -> str:
        parts = []
        if self.limit_n:
            parts.append(f"latest {self.limit_n}")
        if self.since or self.until:
            parts.append(f"from {self.since or '…'} to {self.until or '…'}")
        if self.severity:
            parts.append(f"severity={self.severity}")
        if self.verdict:
            parts.append(f"verdict={self.verdict}")
        if self.status:
            parts.append(f"status={self.status}")
        if self.host:
            parts.append(f"host~{self.host}")
        if self.rule:
            parts.append(f"rule~{self.rule}")
        if self.event_id:
            parts.append(f"event_id={self.event_id}")
        if self.delivery_status:
            parts.append(f"delivery={self.delivery_status}")
        return ", ".join(parts) if parts else "all alerts"


# English word numerals used by natural phrasing ("last five alerts")
_EN_WORD_NUM = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
    "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
    "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
    "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
}
# Arabic word numerals (normalized: alef variants folded to ا already)
_AR_WORD_NUM = {
    "واحد": 1, "اثنان": 2, "اثنين": 2, "اتنين": 2, "ثلاثة": 3, "تلاتة": 3, "اربعة": 4,
    "اربعه": 4, "خمسة": 5, "خمسه": 5, "ستة": 6, "سته": 6, "سبعة": 7, "سبعه": 7,
    "ثمانية": 8, "تمنية": 8, "تمانيه": 8, "تسعة": 9, "تسعه": 9, "عشرة": 10, "عشره": 10,
    "عشر": 10, "احد عشر": 11, "احدى عشر": 11, "احد عشره": 11, "احدى عشره": 11,
    "اثنا عشر": 12, "اثنى عشر": 12, "ثلاثة عشر": 13, "تلاتة عشر": 13, "اربعة عشر": 14,
    "اربعه عشر": 14, "خمسة عشر": 15, "خمسه عشر": 15, "ستة عشر": 16, "سته عشر": 16,
    "سبعة عشر": 17, "سبعه عشر": 17, "ثمانية عشر": 18, "تمنية عشر": 18, "تسعة عشر": 19,
    "تسعه عشر": 19, "عشرون": 20, "عشرين": 20, "ثلاثون": 30, "ثلاثين": 30,
    "اربعون": 40, "اربعين": 40, "خمسون": 50, "خمسين": 50,
}
_AR_DIGIT_MAP = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")

def _to_ascii_digits(text: str) -> str:
    return str(text or "").translate(_AR_DIGIT_MAP)


def _word_number(text: str) -> int:
    """Return the largest single number literal found, or 0 when none exists."""
    norm = text
    best = 0
    for table in (_AR_WORD_NUM, _EN_WORD_NUM):
        for word, value in table.items():
            if re.search(r"(?<!\w)" + re.escape(word) + r"(?!\w)", norm):
                if value > best:
                    best = value
    return best


_ALERT_NOUN = re.compile(r"(alerts?|detections?|attacks?|(?:ال)?رت(?:ات)?|(?:ال)?تنبيه(?:ات)?|(?:ال)?انذار(?:ات)?|(?:ال)?اكتشاف(?:ات)?|(?:ال)?كشف(?:ات)?)", re.IGNORECASE)
_NUM = re.compile(r"\d{1,3}")

_RELATIVE_DAYS = [
    (re.compile(r"(آخر|اخر)\s*24\s*(ساع|hours?|ساعة|ساعات)", re.I), 1),
    (re.compile(r"last\s*24\s*hours?", re.I), 1),
    (re.compile(r"(آخر|اخر)\s*(يوم|يومين)", re.I), 1),
    (re.compile(r"last\s*(day|24h)\b", re.I), 1),
    (re.compile(r"(آخر|اخر)\s*(7\s*ايام|اسبوع|7d|سبع)", re.I), 7),
    (re.compile(r"last\s*(7\s*days?|week|7d)", re.I), 7),
    (re.compile(r"(آخر|اخر)\s*(شهر|30\s*يوم|30d)", re.I), 30),
    (re.compile(r"last\s*(30\s*days?|month|30d)", re.I), 30),
]

_SEV_MAP = {
    "critical": "critical", "crit": "critical", "crits": "critical",
    "حرج": "critical", "حرجه": "critical", "حرجة": "critical", "حريجة": "critical",
    "كريتيكال": "critical", "criticalts": "critical",
    # The definite article "ال" is attached in normal Arabic speech; \\b does
    # not create a boundary before an Arabic letter, so include the definite
    # forms explicitly instead of silently losing the severity filter.
    "الحرجة": "critical", "الحرج": "critical", "الحرجه": "critical",
    "high": "high", "highs": "high", "هاي": "high",
    "عالي": "high", "عاليه": "high", "عالية": "high",
    "العالية": "high", "العالي": "high",
    "مرتفع": "high", "مرتفعه": "high", "مرتفعتين": "high",
    "المرتفعة": "high",
    "medium": "medium", "med": "medium", "meds": "medium",
    "متوسط": "medium", "متوسطه": "medium", "متوسطة": "medium",
    "المتوسطة": "medium",
    "ميديم": "medium", "ميدم": "medium", "ميديوم": "medium",
    "low": "low", "lows": "low",
    "منخفض": "low", "منخفضه": "low", "منخفضتين": "low",
    "لور": "low", "لو": "low",
}

_FP_AR = ("false positive", "ايجابي كاذب", "ايجابية كاذبة", "ايجابي كاذبه", "ايجابية كاذبه", "fp")
_TP_AR = ("true positive", "ايجابي حقيقي", "ايجابية حقيقية", "ايجابي حقيقيه", "ايجابية حقيقيه", "tp")

_STATUS_PENDING = ("pending", "pending investigation", "محتاجه تحقيق", "محتاج تحقيق", "بانتظار التحقيق", "بانتظار تحقيق", "غير المحققه", "بدون تحقيق", "بانتظار", "محتاجه investigation", "محتاج investigation", "محتاجه invs")
_STATUS_REVIEW = ("analyst review", "محتاجه مراجعه", "محتاج مراجعه", "محتاجه مراجعه analyst", "تحت المراجعه", "محتجزه", "review", "مراجعه محلل")
_STATUS_INVESTIGATED = ("investigated", "المحققه", "محققه", "اتعمله تحقيق", "اتعمله investigation", "investigations complete", "investigations done", "investigations are complete", "investigation complete")
_STATUS_FAILED = ("فشل", "failed", "failure", "fail", "send failed", "delivery failed", "فشل ارساله", "فشل ارسالها", "فشل الارسال")


MAX_EXACT_ALERTS = 100

_FULL_ID = re.compile(r"[0-9a-fA-F]{16,64}")
_DATE_LIKE = re.compile(r"\d{4}-\d{2}-\d{2}|\d{2}:\d{2}")


def _parse_latest_n(text: str) -> int:
    norm = _to_ascii_digits(_norm(text))
    if not norm:
        return 0
    if _FULL_ID.search(norm):  # an explicit Alert ID always wins over a count
        return 0
    # severity-only form: "آخر 10 Critical" (alerts implied, no noun) is still a count request
    sev_implied = False
    lowered = norm.lower().replace("_", " ")
    for token, sev in _SEV_MAP.items():
        if token in lowered:
            sev_implied = True
            break
    bare_recent_count = re.search(r"(?:اخر|last|latest|newest|recent)\s*\d{1,2}\b", norm)
    if not _ALERT_NOUN.search(norm) and not sev_implied and not bare_recent_count:
        return 0
    # drop ISO timestamps/date-times so their digits cannot be mistaken for a count
    scrubbed = _DATE_LIKE.sub(" ", norm)
    keyword = re.search(
        r"(?:اخر|اخر|last|latest|newest|recent|latest)\s*(\d{1,3})\b",
        scrubbed,
    )
    if keyword:
        remainder = scrubbed[keyword.end():].lstrip()
        if re.match(r"(hours?|minutes?|days?|weeks?|months?|ساعات?|ساعه|دقايق|دقيقة|دقيقه|يوم|ايام|شهر|اسبوع|اسبوعين)\b", remainder):
            return 0
        n = int(keyword.group(1))
        return 0 if n <= 0 else min(n, MAX_EXACT_ALERTS)
    # word numbers: "آخر عشر تنبيهات" / "last five alerts"
    word_n = _word_number(scrubbed)
    if word_n and re.search(r"(?:اخر|اخر|last|latest|newest|recent)", scrubbed):
        return word_n
    flipped = re.search(
        r"\b(\d{1,2})\s+(?:newest|latest|recent|اخر|اخر)\b",
        scrubbed,
    )
    if flipped:
        n = int(flipped.group(1))
        return 0 if n <= 0 else min(n, MAX_EXACT_ALERTS)
    adjacency = re.search(
        r"(\d{1,2})\s*(?:alerts?|detections?|attacks?|(?:ال)?رت(?:ات)?|(?:ال)?تنبيه(?:ات)?|(?:ال)?انذار(?:ات)?|(?:ال)?اكتشاف(?:ات)?)",
        scrubbed,
    )
    if adjacency:
        n = int(adjacency.group(1))
        return 0 if n <= 0 else min(n, MAX_EXACT_ALERTS)
    return 0


def requests_latest_without_number(text: str) -> bool:
    """True when the text asks for a latest-N list but carries no count.

    Used by callers to ask 'how many?' instead of dumping the whole inventory.
    """
    norm = _to_ascii_digits(_norm(text))
    if not norm:
        return False
    if _FULL_ID.search(norm):
        return False
    if not re.search(r"(?:اخر|اخر|last|latest|newest|recent)\b", norm):
        return False
    if _parse_latest_n(text):
        return False
    # time windows ("آخر 24 ساعة" / "last 48 hours") are not a count request
    if re.search(r"\d{1,3}\s*(?:ساعت?|ساعات?|hour|h\b|minute|min|دقيق(?:ه|ة)?|دقايق|يوم|يومين|ايام|days?|week|اسبوع|اسبوعين|month|شهر|شهور|d\b)", norm):
        return False
    return True


def _parse_date_range(text: str, now: Optional[datetime] = None) -> Tuple[Optional[str], Optional[str]]:
    now_local = now or datetime.now(CAIRO)
    norm = _norm(text)

    for pattern, days in _RELATIVE_DAYS:
        if pattern.search(norm):
            start = now_local - timedelta(days=days)
            return _to_utc(start), _to_utc(now_local)

    # Arbitrary relative windows: "آخر 3 ساعات", "last 5 days".
    generic = re.search(
        r"(?:آخر|اخر|last)\s*(\d{1,3})\s*(ساعات?|ساع|hours?|h\b|ايام|يوم|days?|d\b|دقائق|دقايق|minutes?|min\b)",
        norm, re.I,
    )
    if generic:
        count = int(generic.group(1))
        unit = generic.group(2).lower()
        if "دقي" in unit or "min" in unit:
            delta = timedelta(minutes=count)
        elif "ساع" in unit or "hour" in unit or unit.startswith("h"):
            delta = timedelta(hours=count)
        else:
            delta = timedelta(days=count)
        return _to_utc(now_local - delta), _to_utc(now_local)

    # Single explicit date: ISO YYYY-MM-DD, DD/MM/YYYY, or Arabic day + month.
    single_iso = re.search(r"\d{4}-\d{2}-\d{2}", text)
    if single_iso and not re.search(r"\d{4}-\d{2}-\d{2}.*\d{4}-\d{2}-\d{2}", text):
        try:
            day = datetime.strptime(single_iso.group(0), "%Y-%m-%d").replace(tzinfo=CAIRO)
            return _to_utc(day), _to_utc(_end_of_day(day))
        except ValueError:
            return None, None
    numeric_day = re.search(r"(?<!\d)(\d{1,2})[/-](\d{1,2})[/-](\d{4})(?!\d)", text)
    if numeric_day:
        d, m, y = (int(x) for x in numeric_day.groups())
        try:
            day = _cairo_day(y, m, d)
            return _to_utc(day), _to_utc(_end_of_day(day))
        except ValueError:
            return None, None
    arabic_day = re.search(r"(?:يوم\s*)?(\d{1,2})\s*([A-Za-z]+|[\u0621-\u064A]+)\s*(\d{4})?", norm)
    range_marker = re.search(r"(من|from).*(ليوم|إلى|الى|إلي|to|حتى|لغاية|-).*(\d{1,2})", norm)
    if arabic_day and not range_marker and _ALERT_NOUN.search(norm):
        d = int(arabic_day.group(1))
        month = _month_num(arabic_day.group(2))
        if month:
            try:
                year = int(arabic_day.group(3)) if arabic_day.group(3) else now_local.year
                day = _cairo_day(year, month, d)
                return _to_utc(day), _to_utc(_end_of_day(day))
            except ValueError:
                return None, None

    # "from the start of the month" / "من أول الشهر"
    if re.search(r"(من اول الشهر|من بداية الشهر|from the (start|beginning) of the month|since the start of the month)", norm):
        start = _cairo_day(now_local.year, now_local.month, 1)
        return _to_utc(start), _to_utc(now_local)

    if re.search(r"(today|اليوم|النهاردة|النهارده)", norm):
        start = _cairo_day(now_local.year, now_local.month, now_local.day)
        return _to_utc(start), _to_utc(now_local)

    # "yesterday / امبارح / أمس": full previous day (Cairo), until start of today
    if re.search(r"(yesterday|امبارح|مبارح|البارحة|أمس)", norm):
        y = (now_local - timedelta(days=1))
        start = _cairo_day(y.year, y.month, y.day)
        end = _cairo_day(now_local.year, now_local.month, now_local.day)
        return _to_utc(start), _to_utc(end)

    # Explicit range: "من يوم 1 نوفمبر إلى يوم 10 نوفمبر"
    m = re.search(
        r"(?:من|from|between)\s*(?:يوم\s*)?(\d{1,2})\s*([A-Za-z]+|[\u0621-\u064A]+)?\s*(?:(?:ل|الي|إلى|الى|إلي|to|حتى|لغاية|-)\s*)*(?:يوم\s*)?(\d{1,2})\s*([A-Za-z]+|[\u0621-\u064A]+)?",
        norm,
    )
    if m and _ALERT_NOUN.search(norm):
        d1, mon1, d2, mon2 = m.groups()
        month1 = _month_num(mon1) if mon1 else now_local.month
        month2 = _month_num(mon2) if mon2 else month1
        if month1 and month2:
            try:
                start = _cairo_day(now_local.year, month1, int(d1))
                end = _cairo_day(now_local.year, month2, int(d2))
                if end < start:
                    end = _cairo_day(now_local.year + 1, month2, int(d2))
                return _to_utc(start), _to_utc(_end_of_day(end))
            except ValueError:
                return None, None

    # ISO range: "2026-11-01 to 2026-11-10" / "between ... and ..."
    iso = re.findall(r"\d{4}-\d{2}-\d{2}", text)
    if len(iso) >= 2:
        try:
            start = datetime.strptime(iso[0], "%Y-%m-%d").replace(tzinfo=CAIRO)
            end = datetime.strptime(iso[1], "%Y-%m-%d").replace(tzinfo=CAIRO)
            if end < start:
                start, end = end, start
            return _to_utc(start), _to_utc(_end_of_day(end))
        except ValueError:
            return None, None

    return None, None


def _month_num(token: str) -> Optional[int]:
    if not token:
        return None
    key = _norm(token)
    if key in _MONTHS_AR:
        return _MONTHS_AR[key]
    if key in _MONTHS_EN:
        return _MONTHS_EN[key]
    return None


def parse_query(text: str, now: Optional[datetime] = None) -> AlertQuery:
    query = AlertQuery(raw=str(text or ""))
    norm = _norm(text)
    if not norm:
        return query

    query.limit_n = _parse_latest_n(text)

    # Count vs list
    if re.search(r"(كام|كم\s*عدد|how many|count of|count)", norm):
        query.kind = "count"

    # Date bounds
    since, until = _parse_date_range(text, now=now)
    if since:
        query.since, query.until = since, until

    # Severity
    for token, sev in _SEV_MAP.items():
        if re.search(rf"\b{re.escape(token)}\b", norm):
            query.severity = sev
            break

    # Verdict
    for token in _FP_AR:
        if token in norm:
            query.verdict = "FALSE_POSITIVE"
            break
    for token in _TP_AR:
        if token in norm:
            query.verdict = "TRUE_POSITIVE"
            break
    if re.search(r"\binconclusive\b|غير حاسم|غير حاسمة", norm):
        query.verdict = "INCONCLUSIVE"

    # Investigation status / analyst review / delivery failure
    for token in _STATUS_PENDING:
        if token in norm and not query.status:
            query.status = "pending"
            break
    for token in _STATUS_REVIEW:
        if token in norm and not query.status:
            query.status = "needs_analyst_review"
            break
    for token in _STATUS_INVESTIGATED:
        if token in norm and not query.status:
            query.status = "investigated"
            break
    for token in _STATUS_FAILED:
        if token in norm:
            query.delivery_status = "failed"
            break

    # Host: explicit "host x", "بتاعة x", "للجهاز x", "الجهاز X"
    m = re.search(r"\bhost[:=\s]+([A-Za-z0-9][A-Za-z0-9._-]{1,40})", norm)
    if m:
        query.host = m.group(1)
    else:
        m = re.search(r"(?:بتاعة|للجهاز|بتاعه|خاص بالجهاز|على جهاز|الجهاز|جهاز)\s+([A-Za-z0-9][A-Za-z0-9._-]{1,40})", norm)
        if m:
            query.host = m.group(1)
        else:
            # "latest alerts from mr-robot" — accept ONLY host-like tokens
            # (contain '-', '_', '.' or a digit) so "from today" is never a host.
            m = re.search(r"\bfrom\s+([A-Za-z0-9][A-Za-z0-9._-]{1,40})", norm)
            if m and re.search(r"[-._0-9]", m.group(1)):
                query.host = m.group(1)

    # Rule name: "قاعدة Service Installation" or a literal known-rule phrase
    m = re.search(r"(?:rule|قاعدة|قاعده|rule name)\s*[:\-]?\s*([A-Za-z0-9][A-Za-z0-9 \-–—]{3,60})", norm)
    if m:
        query.rule = m.group(1).strip()
    else:
        for known in ("service installation", "base64", "archive compression", "shadow copy", "powershell", "event log clearing", "credential dumping", "local user", "defender"):
            if known in norm:
                query.rule = known
                break

    # Event ID
    m = re.search(r"\b(?:event(?:_?id)?|(?:ال)?event|ا?vent)\s*(?:id)?\s*([0-9]{2,5})\b", norm)
    if m:
        query.event_id = m.group(1)

    return query


def apply_filters(items, query: AlertQuery):
    """Filter an inventory list by the parsed query (exact + substring rules)."""
    out = []
    for item in items:
        ts = str(item.get("ts") or "")
        if query.since and ts and ts < query.since:
            continue
        if query.until and ts and ts >= query.until:
            continue
        if query.severity:
            if str(item.get("severity") or "").lower() != query.severity.lower():
                continue
        if query.verdict:
            verdict = str(item.get("verdict") or "").upper()
            if query.verdict == "FALSE_POSITIVE":
                if verdict not in {"FALSE_POSITIVE", "FP"}:
                    continue
            elif query.verdict == "TRUE_POSITIVE":
                if verdict not in {"TRUE_POSITIVE", "TP"}:
                    continue
            elif query.verdict not in verdict:
                continue
        if query.status:
            if query.status == "investigated":
                if item.get("status") != "investigated":
                    continue
            elif query.status == "pending":
                if str(item.get("analysis_status") or "") not in {"pending"} and item.get("status") != "pending":
                    continue
            elif query.status == "needs_analyst_review":
                if str(item.get("analysis_status") or "") != "needs_analyst_review":
                    continue
        if query.delivery_status == "failed":
            if str(item.get("delivery_status") or "").lower() != "failed":
                continue
        if query.host:
            if query.host.lower() not in str(item.get("host") or "").lower():
                continue
        if query.rule:
            if query.rule.lower() not in str(item.get("rule") or "").lower():
                continue
        if query.event_id:
            if str(item.get("event_id") or "") != query.event_id:
                continue
        out.append(item)
    return out
