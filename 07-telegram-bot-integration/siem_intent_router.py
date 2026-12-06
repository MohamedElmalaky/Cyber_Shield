#!/usr/bin/env python3
"""Natural-language intent router for the DEPI SIEM SOC Telegram bot.

Design (mission D):

* Deterministic, testable patterns (Arabic / English / mixed) run FIRST and
  cover every example the owner provided — with no model involved. Arabic
  text is normalized (diacritics removed, alef/ya unified, tatweel dropped)
  before matching so variant spellings route the same.
* A controlled local-model intent resolver (Ollama) is used only as a
  second stage for messages that do NOT match deterministic patterns. The
  model may ONLY return a small JSON object that matches the strict schema
  below; anything else is rejected fail-closed to the conversational path.
* Nothing the model produces is executed, evaluated, or sent anywhere. It
  is interpreted purely as an *intent declaration*; all data retrieval and
  every action go through deterministic backend functions with the same
  owner-authorization gate as the slash commands.

The module is intentionally dependency-free: it can be imported without
Ollama, without network, and without Elastic — useful for tests and for
failing safely inside the bot process.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Optional

ALLOWED_INTENTS = frozenset({
    "list_alerts",
    "alert_detail",
    "investigate",
    "latest_investigation",
    "get_investigation",
    "compare_investigations",
    "export_report",
    "explain_verdict",
    "explain_evidence",
    "explain_recommendations",
    "show_mitre",
    "help",
    "get_findings",
    "get_recommendations",
    "get_evidence",
    # Conversational follow-up intents (Phase 3)
    "ask_evidence",          # "إيه الدليل؟", "show me the evidence"
    "ask_verdict_reasoning", # "ليه False Positive؟", "why this verdict?"
    "ask_timeline",          # "إيه اللي حصل؟", "walk me through"
    "ask_missing_telemetry", # "إيه اللي ناقص؟", "what telemetry is missing?"
    "ask_summary",           # "اعمل ملخص", "summarize this investigation"
    "latest_alert",          # "اشرحلي آخر تنبيه عندي", "tell me about the latest alert"
    "kb_analyst_review",     # "التنبيهات اللي محتاجة مراجعة", "alerts needing analyst review"
    "inventory_count",       # "كام Alert اكتشفت؟", "how many alerts?"
    "inventory_pending",     # "اعرض التنبيهات غير المحققة", "uninvestigated alerts"
    "inventory_query",       # date/filter/combined inventory queries ("Critical Alerts آخر أسبوع")
    "latest_n_alerts",       # "هاتلي آخر 4 Alerts", "latest 4 alerts"
    "multi_report",          # "تقارير آخر 4 Alerts", "send me the reports for the latest N alerts"
    "system_status",         # "وريني حالة النظام", "هل كل الخدمات شغالة؟", "فيه alerts واقفة؟"
    "delivery_diagnosis",    # "ليه الـalert ده موصلش؟ <id>"
    "file_delivery_status",  # "اعرض حالة إرسال الملفات", "Show delivery status"
    "report_inventory",      # "قائمة التقارير", "list reports"
    "unknown",
})

ALLOWED_FORMATS = frozenset({"json", "md", "html", "pdf"})

_UUID_RE = re.compile(r"\b([0-9a-fA-F]{8,64})\b")
_PAGE_RE = re.compile(r"(?:page|صفحة|صفحه|صحفة)\s*(\d{1,2})", re.IGNORECASE)
_REPORT_ID_RE = re.compile(r"\b(rpt-[0-9a-fA-F]{10,32})\b")

_AR_DIACRITICS = re.compile(r"[\u0610-\u061a\u064b-\u065f\u0670]")
_TATWEEL = "ـ"


def normalize_arabic(text: str) -> str:
    value = _AR_DIACRITICS.sub("", str(text or ""))
    value = value.replace(_TATWEEL, "")
    value = re.sub(r"[أإآٱا]", "ا", value)
    value = value.replace("ى", "ي").replace("ؤ", "و").replace("ئ", "ي")
    value = value.replace("ة", "ه")
    return value.strip()


@dataclass
class Intent:
    intent: str = "unknown"
    alert_id: str = ""          # raw hint (full or prefix id); resolved by backend
    ambiguous_alert_ids: str = ""  # several distinct full ids in one message
    format: str = ""            # json|md|html|pdf for export_report
    page: int = 1
    severity: str = ""          # critical|high|medium|low for list_alerts
    host: str = ""              # host substring filter
    hours: int = 0              # lookback hours for list_alerts (0 = default)
    confidence: float = 0.0
    source: str = "default"     # deterministic|model|default|model_rejected
    report_id: str = ""
    question_type: str = ""     # evidence|verdict|timeline|missing_telemetry|summary|followup


def _clip(text: Any, limit: int = 400) -> str:
    return str(text or "")[:limit]


#: A complete alert id: 64 hexadecimal characters.
_FULL_ALERT_ID_RE = re.compile(r"^[0-9a-f]{64}$")


def is_full_alert_id(value: Any) -> bool:
    """True when ``value`` is a complete 64-character alert id."""
    return bool(_FULL_ALERT_ID_RE.match(str(value or "").strip().lower()))


def _exact_entity_intent(intent: "Intent", text: str, has) -> str:
    """The exact-entity intent for a request that carries a complete alert id.

    Returns an empty string when the message does not carry a complete alert
    id (the caller then keeps its own routing).
    """
    if not is_full_alert_id(intent.alert_id):
        return ""
    intent.alert_id = intent.alert_id.strip().lower()
    # Several distinct ids in one message are ambiguous: the console asks
    # which one, instead of silently answering for the first.
    distinct = extract_alert_ids(text)
    if len(distinct) > 1:
        intent.ambiguous_alert_ids = ",".join(distinct[:5])
    if has("الفايندنج", "الفايندينج", "فايندنج", "النتائج", "findings", "finding"):
        return "get_findings"
    if has("التوصيات", "توصيات", "recommendations", "recommendation"):
        return "get_recommendations"
    if has("دليل", "أدلة", "الدلة", "الدللة", "الأدلة", "evidence", "proof", "برهان"):
        return "ask_evidence"
    if has("تقرير", "تقارير", "report", "ملف", "file", "pdf", "json", "markdown", "export"):
        return "export_report"
    if has("ورين", "اعرض", "هات", "show", "get", "display") and \
            has("تحقيق", "investig", "انفستج"):
        return "get_investigation"
    if has("تحقيق", "انفستج", "investigate", "فحص", "افحص"):
        return "investigate"
    if has("ليش", "ليه", "لماذا", "why", "reason", "سبب", "قرار", "verdict"):
        return "ask_verdict_reasoning"
    return "alert_detail"


def extract_alert_id_hint(text: str) -> str:
    full = _UUID_RE.search(text or "")
    if full:
        return full.group(1).lower()
    return ""


def extract_alert_ids(text: str) -> List[str]:
    """Every distinct complete alert id in the text, in order of appearance."""
    seen: List[str] = []
    for match in _UUID_RE.finditer(text or ""):
        candidate = match.group(1).lower()
        if is_full_alert_id(candidate) and candidate not in seen:
            seen.append(candidate)
    return seen


def _extract_report_id(text: str) -> str:
    m = _REPORT_ID_RE.search(text or "")
    return m.group(1) if m else ""


def _extract_severity(text: str) -> str:
    lowered = normalize_arabic(text or "").lower()
    for token, sev in {
        "critical": "critical", "crit": "critical", "crits": "critical",
        "حرج": "critical", "حرجه": "critical", "حرجة": "critical", "حريجة": "critical",
        "كريتيكال": "critical", "criticalts": "critical", "CRITICAL": "critical", "CRITICALITY": "critical",
        "high": "high", "highs": "high", "هاي": "high", "الهاي": "high",
        "عالي": "high", "عاليه": "high", "عالية": "high",
        "مرتفع": "high", "مرتفعه": "high",
        "medium": "medium", "med": "medium", "meds": "medium", "MEDIUM": "medium",
        "متوسط": "medium", "متوسطه": "medium", "متوسطة": "medium",
        "ميديم": "medium", "ميدم": "medium", "ميديوم": "medium",
        "low": "low", "lows": "low", "LOW": "low",
        "منخفض": "low", "منخفضه": "low", "منخفضتين": "low",
        "لور": "low", "لو": "low",
    }.items():
        if token.lower() in lowered:
            return sev
    return ""


_HOURS_RE = re.compile(r"(?:اخر|آخر|last|past|خلال)\s*(\d{1,3})\s*(?:ساع|h|hour)", re.IGNORECASE)
_DAYS_RE = re.compile(r"(?:اخر|آخر|last|past|خلال)\s*(\d{1,2})\s*(?:يوم|ايام|day)", re.IGNORECASE)


def _extract_hours(text: str) -> int:
    t = normalize_arabic(text or "").lower()
    m = _HOURS_RE.search(t)
    if m:
        return max(1, min(int(m.group(1)), 24 * 30))
    m = _DAYS_RE.search(t)
    if m:
        return max(1, min(int(m.group(1)) * 24, 24 * 30))
    return 0


def _extract_page(text: str) -> int:
    m = _PAGE_RE.search(text or "")
    return max(1, min(int(m.group(1)), 99)) if m else 1


def _extract_host(text: str) -> str:
    normalized = normalize_arabic(text or "").lower()
    m = re.search(r"(?:host|هوست|الهوست|الجهاز|جهاز)\s*[:=]?\s*([a-zA-Z0-9_.\-]{2,40})", normalized, re.IGNORECASE)
    if m:
        return m.group(1)[:40]
    # "latest alerts from mr-robot" — host-like tokens only (contain '-', '_',
    # '.' or a digit), so "from today" is never a host.
    m = re.search(r"\bfrom\s+([a-z0-9][a-z0-9._-]{1,40})", normalized)
    if m and re.search(r"[-._0-9]", m.group(1)):
        return m.group(1)[:40]
    return ""


# English word numerals accepted for "last five alerts" phrasing.
_EN_WORD_NUM = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
    "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
    "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16,
    "seventeen": 17, "eighteen": 18, "nineteen": 19, "twenty": 20,
}
# Arabic word numerals (input text is normalized: ة->ه, alef variants folded).
_AR_WORD_NUM = {
    "واحد": 1, "اثنان": 2, "اتنين": 2, "ثلاثة": 3, "تلاتة": 3,
    "اربعة": 4, "اربعه": 4, "خمسة": 5, "خمسه": 5, "ستة": 6, "سته": 6,
    "سبعة": 7, "سبعه": 7, "ثمانية": 8, "تمنية": 8, "تسعة": 9, "تسعه": 9,
    "عشرة": 10, "عشره": 10, "عشر": 10,
}


def _word_number(text: str) -> int:
    """Return the largest single number literal found, or 0 when none exists."""
    best = 0
    for table in (_EN_WORD_NUM, _AR_WORD_NUM):
        for word, value in table.items():
            if re.search(r"(?<!\w)" + re.escape(word) + r"(?!\w)", text):
                if value > best:
                    best = value
    return best


_VERB_LIST = r"(?:ورين|اعرض|هات|جيب|show|list|display|get|اظهر)"
_NOUN_ALERT = r"(?:ال?انذارات|ال?تنبيهات|ا?لر?تات|alerts?|ا?ل?ال?رت|ال?تنبيه)"


def _norm_needle(needle: str) -> str:
    """Normalize a match needle exactly like input text but PRESERVE edge spaces.

    ``normalize_arabic`` strips the value; needles deliberately carry edge
    spaces (e.g. ``" ليه"`` so it does not match inside ``عاليه``), so stripping
    would reintroduce the false positives those spaces exist to prevent.
    """
    value = _AR_DIACRITICS.sub("", str(needle or ""))
    value = value.replace(_TATWEEL, "")
    value = re.sub(r"[أإآٱا]", "ا", value)
    value = value.replace("ى", "ي").replace("ؤ", "و").replace("ئ", "ي").replace("ة", "ه")
    return value.lower()


#: Markers that identify a pipeline / service health question.
#:
#: The markers are deliberately specific: a bare "pending" or "failed" would
#: steal the established inventory intents ("list pending alerts" ->
#: ``inventory_pending``, "show pending review alerts" -> ``kb_analyst_review``).
_STATUS_MARKERS = (
    "حالة النظام",
    "حالة الخدمات",
    "كل الخدمات",
    "الخدمات",
    "system status",
    "service status",
    "services status",
    "are all services",
    "queue",
    "طابور",
    "backlog",
    "واقفة",
    "واقفه",
    "فشلت",
    "فاشلة",
    "مستنية",
    "مستنيه",
    "معلقة",
    "اتسحب",
    "اتحقق",
    "failed investigation",
    "investigations failed",
    "not delivered",
    "delivery status",
    "delivered to telegram",
    "موصلش",
    "موصلتش",
    "امتي",
    "when did",
    "when was",
)

#: Markers for a per-file delivery-status question. These are answered from
#: the stored artifact manifest / delivery journal only — never by the model
#: and never by inventing a status. They are checked before the broader
#: system_status / delivery_diagnosis rules so the four-artifact question is
#: not mistaken for a general service-health question.
_DELIVERY_STATUS_MARKERS = (
    "حالة الإرسال",
    "حالة إرسال",
    "حاله الإرسال",
    "حاله إرسال",
    "حالة التحقيق والإرسال",
    "الملفات اتبعت",
    "الملفات ات بعتت",
    "اتبعت",
    "وصل التقرير",
    "وصلت التقارير",
    "ملفات التنبيه وصلت",
    "هل وصلت",
    "حالة الملفات",
    "delivery status",
    "reports delivered",
    "were the reports delivered",
    "files delivered",
    "have the reports been delivered",
)


def _deterministic_parse(text: str) -> Intent:
    norm = normalize_arabic(text or "").lower()
    intent = Intent(source="deterministic")
    intent.alert_id = extract_alert_id_hint(text)
    intent.report_id = _extract_report_id(text)
    intent.severity = _extract_severity(text)
    intent.host = _extract_host(text)
    intent.hours = _extract_hours(text)
    intent.page = _extract_page(text)

    def has(*needles: str) -> bool:
        # Needles are normalized the same way the input text is, so Arabic
        # variants (إ/أ/ا، ة/ه، ى/ي) match the normalized haystack. Edge spaces
        # on needles are preserved deliberately (see _norm_needle).
        return any(_norm_needle(n) in norm for n in needles)

    # file_delivery_status — per-artifact status from the durable manifest.
    # This must win before the broader system_status rule and before any
    # report/explain pattern. It never consults the model (no Ollama call).
    if has(*_DELIVERY_STATUS_MARKERS):
        intent.intent = "file_delivery_status"
        intent.confidence = 0.95
        return intent

    # system_status / delivery_diagnosis — pipeline & service health questions.
    # These are answered from persisted state only (audit journal, delivery
    # journal, report index); no value is estimated and nothing is invented.
    # The rule runs BEFORE latest_alert so "آخر Alert اتسحب إمتى؟" is
    # answered as a pipeline question rather than as an alert listing.
    if has(*_STATUS_MARKERS) and not (
        intent.alert_id
        and has("تفاصيل", "التفاصيل", "detail", "investigation", "تحقيق", "انفستجيشن")
    ):
        if intent.alert_id and has("ليه", "لماذا", "why", "موصلش", "موصلتش", "not deliver"):
            intent.intent = "delivery_diagnosis"
        else:
            intent.intent = "system_status"
        intent.confidence = 0.9
        return intent

    if has("قائمة التقارير", "التقارير المتاحة", "جرد التقارير",
           "list reports", "report inventory", "available reports"):
        intent.intent = "report_inventory"
        intent.confidence = 0.93
        return intent

    # --- exact entity resolution -------------------------------------------
    # A complete 64-character alert id identifies exactly ONE alert.  The
    # request is a detail, report, findings, evidence or investigation request
    # for that alert — it must never be answered with the whole inventory.
    # The specific rules below keep their own precedence; this only forbids
    # the generic listing fallback.
    exact_intent = _exact_entity_intent(intent, text, has)

    # latest_alert: "اشرحلي آخر تنبيه عندي", "tell me about the latest alert"
    # MUST run before general explain/investigate patterns so it wins for these
    # phrasings. Establishes the production data access path (recent_alerts).
    if not re.search(r"(اخر|آخر|last|latest|newest)\s*\d", norm) and \
       has("اخر", "latest", "last", "newest", "most recent") and \
       has("تنبيه", "انذار", "الرت", "التنبيه", "alert") and \
       not has("تنبيهات", "التنبيهات", "انذارات", "الرتات", "alerts"):
        intent.intent = "latest_alert"
        intent.confidence = 0.92
        return intent

    # kb_analyst_review: "التنبيهات اللي محتاجة مراجعة محلل",
    # "which alerts need analyst review?", "pending review"
    if (has("مراجعة", "مراجع", "analyst review", "analyst_review", "pending review", "needs review", "تحت المراجعة", "محتجزة") and
        has("تنبيه", "تنبيهات", "alert", "alerts", "report", "reports")) or \
       (has("محتجزة", "معلقة للمراجعة", "معلقا للمراجعة") and has("تنبيه", "alert")):
        intent.intent = "kb_analyst_review"
        intent.confidence = 0.9
        return intent

    # inventory_pending: "اعرض التنبيهات غير المحققة", "uninvestigated alerts"
    if has("غير المحققة", "غير محققه", "بدون تحقيق", "غير محقق", "uninvestigated", "awaiting investigation", "pending_alerts", "pending alerts", "alerts pending") and \
       has("تنبيه", "تنبيهات", "alert", "alerts", "الالرت", "الرت"):
        intent.intent = "inventory_pending"
        intent.confidence = 0.9
        return intent

    # inventory_count: "كام Alert اكتشفت؟", "how many alerts?", "كم عدد التنبيهات؟"
    if has("كام", "كم", "كم عدد", "how many", "count") and \
       has("تنبيه", "تنبيهات", "alert", "alerts", "الالرت", "الرت"):
        intent.intent = "inventory_count"
        intent.confidence = 0.9
        return intent

    # multi_report: "تقارير آخر 4 Alerts", "send me the reports for the latest N alerts",
    # "هاتلي تقارير التنبيهات دي" — never competes with export_report (which requires a format word)
    if has("تقارير", "reports") and (re.search(r"\d", norm) or
                                       has("آخر", "اخر", "last", "latest", "كل", "دي", "هذه", "the last", "each")):
        if not has("pdf", "json", "markdown", "md", "html"):
            # A complete alert id names ONE alert: its report, not the reports
            # of the latest N alerts.
            if exact_intent:
                intent.intent = exact_intent
                intent.confidence = 0.95
                return intent
            intent.intent = "multi_report"
            intent.confidence = 0.9
            return intent

    # latest_n_alerts: "هاتلي آخر 4 Alerts", "اخر 6 الارتات", "latest 6 alerts",
    # "هات 6 تنبيهات", "show me 6 newest alerts" — full Alert IDs win instead
    time_tail = re.compile(r"\b(hours?|minutes?|days?|weeks?|months?|ساعات?|ساعه|دقايق|دقيقه|يوم|ايام|شهر|اسبوع|اسبوعين)\b")
    recent_mark = r"(?:آخر|اخر|last|latest|newest|recent)"
    if not re.search(r"[0-9a-fA-F]{16,64}", norm) and not time_tail.search(norm) and re.search(
            r"(آخر|اخر|last|latest|newest|recent)\s*\d{1,2}\b(?:\s*(?:ال?|ه)?\s*(?:alerts?|ال?الر?ت|الرتات|الارتات|تنبيه|تنبيهات|انذار|انذارات))?"
            r"|(\d{1,2})\s*(?:alerts?|ال?الر?ت|الرتات|الارتات|تنبيه|تنبيهات|انذار|انذارات)"
            r"|\d{1,2}\s+(?:newest|latest|recent)\s*(?:alerts?|تنبيهات?|انذارات?)?",
            norm):
        intent.intent = "latest_n_alerts"
        intent.confidence = 0.9
        return intent
    # word-number form: "آخر عشرة تنبيهات" / "last three alerts" / "آخر 3"
    if (_word_number(norm) and re.search(recent_mark, norm)
            and re.search(r"(?:alert|detections?|attacks?|تنبيه|تنبيهات|انذار|انذارات|اكتشاف|كشف|الرت|ارت)", norm)
            and not re.search(r"[0-9a-fA-F]{16,64}", norm)
            and not time_tail.search(norm)):
        intent.intent = "latest_n_alerts"
        intent.confidence = 0.9
        return intent

    # export_report: explicit report + explicit format keyword
    # (bare "هات التقرير" without a format stays with the report-explain path)
    if has("تقرير", "report"):
        m = re.search(r"\b(pdf|markdown|md|json|html|htm)\b", text or "", re.IGNORECASE)
        if m:
            fmt = m.group(1).lower()
            intent.format = {"markdown": "md", "htm": "html"}.get(fmt, fmt)
            intent.intent = "export_report"
            intent.confidence = 0.95
            return intent

    # "send me the (full) report" / "هاتلي ملف التقرير" — delivery verbs bound
    # to a report request: export intent with PDF default (before explain paths).
    if has("ابع", "هات", "ارسل", "أرسل", "send", "attach", "download") and has("تقرير", "report"):
        m = re.search(r"\b(pdf|markdown|md|json|html|htm)\b", text or "", re.IGNORECASE)
        fmt = m.group(1).lower() if m else "pdf"
        intent.format = {"markdown": "md", "htm": "html"}.get(fmt, fmt)
        intent.intent = "export_report"
        intent.confidence = 0.9
        return intent

    # alert detail FIRST (before list: "هات تفاصيل الالرت" must not list)
    if has("تفاصيل", "التفاصيل", "detail"):
        intent.intent = "alert_detail"
        intent.confidence = 0.9
        return intent

    # compare investigations
    if (has("قارن") and has("تحقيق", "investig", "انفستج")) or ("compare" in norm and has("investig")):
        intent.intent = "compare_investigations"
        intent.confidence = 0.95
        return intent

    # latest investigation
    if has("اخر", "latest", "last") and has("تحقيق", "investig"):
        intent.intent = "latest_investigation"
        intent.confidence = 0.9
        return intent

    # bound-to-investigation evidence / recommendations — must run BEFORE the
    # general explain_* fallbacks (otherwise "وريني التوصيات بتاعة الالرت" is
    # swallowed by the general recommendations explainer).
    _INVESTIGATION_CONTEXT = ("investig", "التحقيق", "انفستج", "الفايند", "للتحقيق", "الالرت", "التنبيه", "للتنبيه", "الانفستيج", "انفستيجستا")
    def _in_investigation_context() -> bool:
        return any(n in norm for n in _INVESTIGATION_CONTEXT)

    # findings — bound to investigation/alert context
    if has("findings", "finding", "الفايندنج", "الفايندينج", "فايندنج", "النتائج") \
            and _in_investigation_context():
        intent.intent = "get_findings"
        intent.confidence = 0.9
        return intent
    # ===== Conversational follow-up intents (checked before general fallbacks) =====
    # These run BEFORE general explain_* and investigate so a follow-up like
    # "show me the evidence" is not swallowed by explain_evidence, and
    # "summarize this investigation" is not swallowed by investigate.
    # Alert context (session or explicit) is resolved in the handler; the intent
    # classifier here only identifies the question type.

    _FOLLOWUP_Q = (
        "ايه", "إيه", "what", "ليه", "why", "لماذا", "كيف", "how", "اشرح", "explain",
        "برجاء", "رجاء", "please", "walk me",
    )
    def _is_followup_question() -> bool:
        return any(n in norm for n in _FOLLOWUP_Q)

    # ask_summary: "اعمل ملخص", "summarize", "ملخص التحقيق"
    if has("ملخص", "summary", "خلاصة") \
            and (_is_followup_question() or "ملخص" in norm or "summary" in norm):
        intent.intent = "ask_summary"
        intent.question_type = "summary"
        intent.confidence = 0.9
        return intent

    # ask_evidence: "إيه الدليل؟", "وريني الدليل", "show me the evidence",
    # "إيه الـ fields اللي أثبتت كلامك؟", "source document supports this"
    if (_is_followup_question() or has("وريني", "اعرض", "هات", "show", "display"))             and has("دليل", "دلائل", "إثبات", "supporting", "source document", "orig", "الأصلي", "المصدر", "fields", "evidence"):
        intent.intent = "ask_evidence"
        intent.question_type = "evidence"
        intent.confidence = 0.9
        return intent

    # ask_verdict_reasoning: "ليه False Positive؟", "why this verdict?",
    # "إيه اللي غير الحكم؟", "what would change this?"
    if (_is_followup_question() or has("ليه", "why", "لماذا"))             and has("حكم", "verdict", "تصنيف", "classification", "false positive", "فالس بوزيتف", "تحيز", "false_positive", "fp"):
        intent.intent = "ask_verdict_reasoning"
        intent.question_type = "verdict"
        intent.confidence = 0.9
        return intent

    # ask_timeline: "إيه اللي حصل؟", "walk me through", "من البداية للنهاية"
    if (has("إيه اللي حصل", "ايه اللي حصل", "what happened", "walk me through", "timeline", "الخط الزمني", "من البداية", "from the beginning", "walk me")) \
            and (has("الرت", "التنبيه", "التحقيق", "انفستج", "alert", "investig", "case", "الحدث", "السجل", "log") or _is_followup_question()):
        intent.intent = "ask_timeline"
        intent.question_type = "timeline"
        intent.confidence = 0.9
        return intent

    # ask_missing_telemetry: "إيه اللي ناقص؟", "what telemetry is missing?",
    # "هل فيه network؟", "هل فيه parent process؟"
    if (has("ناقص", "missing", "مفقود", "غير متوفر", "not available")) \
            and (has("telemetry", "تليمتري", "process", "بروسس", "network", "شبكة", "authentication", "تثبيت", "signature", "توقيع", "parent", "برنت", "telemetry", "data", "بيانات", "سجل", "سجلات") or _is_followup_question()):
        intent.intent = "ask_missing_telemetry"
        intent.question_type = "missing_telemetry"
        intent.confidence = 0.9
        return intent

    # ask_summary: "اعمل ملخص", "summarize", "ملخص التحقيق"
    if has("ملخص", "summary", "خلاصة") and (_is_followup_question() or "ملخص" in norm or "summary" in norm) \
            and (has("التحقيق", "الرت", "التنبيه", "انفستج", "investig", "alert", "case", "الحدث") or _is_followup_question()):
        intent.intent = "ask_summary"
        intent.question_type = "summary"
        intent.confidence = 0.9
        return intent

    # recommendations
    # recommendations
    # recommendations
    if has("توصيات", "recommend"):
        intent.intent = "explain_recommendations"
        intent.confidence = 0.95
        return intent

    # evidence
    if has("الادل", "ادلة", "evidenc"):
        intent.intent = "explain_evidence"
        intent.confidence = 0.9
        return intent

    # MITRE — only when bound to the incident/investigation, not a general "what is MITRE T1059" question
    if (has("تقنيه", "تقنيات", "تقنية", "تقني", "تكنيك", "technique", "techniques") or re.search(r"t1[0-9]{3}", norm)) \
            and has("mitre", "att&ck", "attck", "miter", "الميتر", "تقنيات", "تقنيه") \
            and has("المرتبط", "مرتبطه", "المرتبطه", "التحقيق", "الحادثه", "الحادث", "incident", "التحقيق ده", "تحقيق", "الحادثه دي"):
        intent.intent = "show_mitre"
        intent.confidence = 0.9
        return intent

    # verdict reasoning — " ليه" is deliberately space-prefixed so it does not
    # match inside "عاليه" (high) etc.
    if has(" ليه", "why", "لماذا", "شرح", "explain") and has("high", "critical", "severity", "التحقيق", "verdict", "التصنيف", "الحكم", "خطير", "اخطوره", "alert", "انذار", "الرت", "تنبيه"):
        intent.intent = "explain_verdict"
        intent.confidence = 0.9
        return intent

    # inventory_query: alert noun + date and/or filter markers, or an explicit
    # verdict/category query ("هاتلي كل False Positives").
    # "Critical Alerts آخر أسبوع", "True Positives from the last 7 days",
    # "Show all pending alerts", "وريني التنبيهات اللي محتاجة Investigation"
    # Severity-only requests ("هاتلي كل ال Critical", "وريني الألرتات الحرجة")
    # also belong here — severity is already extracted above.
    inv_date = ("آخر أسبوع", "اخر اسبوع", "آخر شهر", "اخر شهر", "من اليوم", "من النهارده", "النهارده", "النهاردة", "اليوم",
                "امبارح", "مبارح", "البارحه", "امس", "today", "yesterday",
                "من أول", "من اول", "من يوم", "2026-", "نوفمبر", "اكتوبر", "ديسمبر",
                "last 7 days", "last 24 hours", "last 30 days", "last week", "last month",
                "last 7d", "last 24h", "last 30d", "january", "february", "march", "april",
                "may", "june", "july", "august", "september", "october", "november", "december")
    inv_filter = ("critical", "high", "medium", "low", "false positive", "true positive", "inconclusive",
                  "ايجابية حقيقية", "ايجابيه حقيقية", "ايجابية كاذبة", "ايجابيه كاذبه",
                  "محتاجة", "محتاجه", "غير المحققة", "غير المحققه",
                  "pending", "reviewed", "investigated", "analyst review",
                  "قاعده", "قاعدة", "rule", "host", "بتاعة", "بتاعه", "خاص بالجهاز", "بتاعت")
    has_alert_noun = has("alert", "alerts", "detection", "detections", "attack", "attacks",
                         "تنبيه", "تنبيهات", "انذار", "انذارات", "اكتشاف", "اكتشافات", "كشف",
                         "الرت", "الرتات", "aert")
    has_verdict = has("false positive", "true positive", "inconclusive",
                      "ايجابية كاذبة", "ايجابيه كاذبه", "ايجابية حقيقية", "ايجابيه حقيقية")
    has_severity = bool(intent.severity)
    explain_words = has("ليه", "why", "لماذا", "اشرحلي", "شرح", "explain", "تحليل")
    if (any(m in norm for m in inv_date + inv_filter) and (has_alert_noun or has_verdict)
            and not explain_words):
        intent.intent = "inventory_query"
        intent.confidence = 0.9
        return intent

    # Date-window or host-scoped request with an alert noun — route to
    # inventory_query so the ORIGINAL text reaches the NL parser (the
    # list_alerts path only forwards the page number and would drop the
    # window/host). severity+hours keeps the pinned list_alerts path.
    time_tail = re.compile(r"\b(hours?|minutes?|days?|weeks?|months?|ساعات?|ساعه|دقايق|دقيقة|دقيقه|يوم|ايام|شهر|اسبوع|اسبوعين|24\s*ساع)\b")
    if has_alert_noun and not intent.severity and (intent.hours or intent.host or time_tail.search(norm)):
        if not explain_words:
            intent.intent = "inventory_query"
            intent.confidence = 0.9
            return intent

    # Severity-or-verdict filter with an alert-flavored verb, or no other
    # deterministic match — never fall through to "unknown". Utterances
    # carrying an explicit lookback ("آخر 24 ساعة") stay on the list_alerts
    # path, which already handles severity + hours (existing test-pinned
    # behavior). A bare severity-only query ("CRITICAL") is an inventory
    # request, never a fallthrough to generic AI.
    if not intent.hours and has_severity:
        intent.intent = "inventory_query"
        intent.confidence = 0.85
        return intent
    if not intent.hours and has_verdict and (has_alert_noun or
        any(v in norm for v in ("هات", "ورين", "ابع", "عايز", "show", "get", "list",
                                "tell", "give", "send", "جيب", "ناول", "اعرض"))):
        intent.intent = "inventory_query"
        intent.confidence = 0.85
        return intent

    # get investigation (show/get the investigation) — before generic investigate
    if has("ورين", "اعرض", "هات", "show", "get", "display") and has("تحقيق", "investig", "انفستج"):
        intent.intent = "get_investigation"
        intent.confidence = 0.9
        return intent

    # investigation: explicit verb+investigation noun
    if has("investig", "تحقيق", "انفستج") or (has("اعمل", "ابدا", "نفذ", "سوى") and has("alert", "انذار", "الرت", "تنبيه")):
        intent.intent = "investigate"
        intent.confidence = 0.9
        return intent

    # list alerts: verb + noun(ish), or bare "alerts?"
    if re.search(_VERB_LIST + r".{0,30}" + _NOUN_ALERT, norm) or re.fullmatch(r"(alerts?|ا?لر?تات|الانذارات)\s*[?!.]*", norm):
        # A complete alert id names ONE alert: never answer it with the
        # whole inventory.
        if exact_intent:
            intent.intent = exact_intent
            intent.confidence = 0.95
            return intent
        intent.intent = "list_alerts"
        intent.confidence = 0.95
        return intent

    # help
    if has("help", "مساعده", "ساعدني", "what can you do"):
        intent.intent = "help"
        intent.confidence = 0.9
        return intent

    # A complete alert id on its own is an exact-entity request: the console
    # must answer for that alert, never fall back to an inventory listing and
    # never silently do nothing.
    if exact_intent:
        intent.intent = exact_intent
        intent.confidence = 0.95
        return intent

    return intent


def _coerce_model_intent(obj: dict, raw_text: str) -> Intent:
    """Validate a model-proposed intent against the strict schema. Fail closed."""
    intent = str(obj.get("intent") or "").strip().lower()
    if intent not in ALLOWED_INTENTS:
        return Intent(source="model_rejected")
    out = Intent(source="model", confidence=0.6)
    out.intent = intent

    alert_id = str(obj.get("alert_id") or "").strip().lower()
    if alert_id:
        if not re.fullmatch(r"[0-9a-f]{8,64}", alert_id):
            return Intent(source="model_rejected")
        out.alert_id = alert_id

    fmt = str(obj.get("format") or "").strip().lower()
    if fmt:
        if fmt not in ALLOWED_FORMATS:
            return Intent(source="model_rejected")
        out.format = fmt

    severity = str(obj.get("severity") or "").strip().lower()
    if severity:
        if severity not in {"critical", "high", "medium", "low"}:
            return Intent(source="model_rejected")
        out.severity = severity

    host = str(obj.get("host") or "").strip().lower()
    if host:
        if not re.fullmatch(r"[a-z0-9_.\-]{1,40}", host):
            return Intent(source="model_rejected")
        out.host = host

    try:
        hours = int(obj.get("hours") or 0)
    except (TypeError, ValueError):
        return Intent(source="model_rejected")
    if hours:
        if hours < 1 or hours > 24 * 30:
            return Intent(source="model_rejected")
        out.hours = hours

    try:
        page = int(obj.get("page") or 1)
    except (TypeError, ValueError):
        return Intent(source="model_rejected")
    if page < 1 or page > 99:
        return Intent(source="model_rejected")
    out.page = page

    report_id = str(obj.get("report_id") or "").strip()
    if report_id:
        if not re.fullmatch(r"rpt-[0-9a-f]{10,32}", report_id):
            return Intent(source="model_rejected")
        out.report_id = report_id

    return out


_MODEL_PROMPT = (
    "You classify a Telegram message from an authorized SOC operator to a SIEM bot. "
    "Return ONLY a single JSON object with EXACTLY these keys: "
    '{"intent": one of ["list_alerts","alert_detail","investigate","latest_investigation",'
    '"get_investigation","compare_investigations","export_report","explain_verdict",'
    '"explain_evidence","explain_recommendations","show_mitre","help",'
    '"get_findings","get_recommendations","get_evidence","latest_alert","kb_analyst_review","inventory_count","inventory_pending","inventory_query","latest_n_alerts","multi_report","unknown"],'
    '"alert_id": "" or a lowercase hex id (8-64 hex chars),'
    '"format": "" or one of ["json","md","html","pdf"],'
    '"severity": "" or one of ["critical","high","medium","low"],'
    '"host": "" or a short host/name token,'
    '"hours": 0 or integer 1..720,'
    '"page": 1,'
    '"report_id": "" or rpt-<hex>}. '
    "Never invent an alert id — copy it only if the operator wrote one. "
    "If you are not sure, answer with intent \"unknown\". No prose, no markdown fences."
)


def model_intent(text: str, chat_fn: Callable[[str], str]) -> Intent:
    """Second-stage resolver. `chat_fn(prompt) -> str` is injected for testability.

    The model never executes anything. Its output is parsed defensively and
    validated against ALLOWED_INTENTS + field-level rules; any deviation returns
    ``unknown`` with source='model_rejected'.
    """
    schema_prompt = f"{_MODEL_PROMPT}\n\nOperator message: {_clip(text, 600)}"
    try:
        raw = chat_fn(schema_prompt)
    except Exception:
        return Intent(source="model_unavailable")
    cleaned = (raw or "").strip()
    if not cleaned:
        return Intent(source="model_rejected")
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.MULTILINE).strip()
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start == -1 or end <= start:
        return Intent(source="model_rejected")
    try:
        obj = json.loads(cleaned[start:end + 1])
    except json.JSONDecodeError:
        return Intent(source="model_rejected")
    if not isinstance(obj, dict):
        return Intent(source="model_rejected")
    return _coerce_model_intent(obj, text)


def resolve_intent(
    text: str,
    *,
    chat_fn: Optional[Callable[[str], str]] = None,
    use_model: bool = True,
) -> Intent:
    """Resolve natural-language text to a validated Intent.

    Deterministic patterns always win (no model). The model is consulted only
    when deterministics fail AND ``chat_fn`` is provided AND ``use_model`` is
    true. Falls back to ``unknown`` (source='default') so the caller can keep
    the existing conversational AI path.
    """
    lowered = (text or "").strip()
    if not lowered:
        return Intent(source="default")
    det = _deterministic_parse(lowered)
    if det.intent != "unknown":
        return det
    if use_model and chat_fn is not None:
        mdl = model_intent(lowered, chat_fn)
        if mdl.intent != "unknown":
            return mdl
    return Intent(source="default")
