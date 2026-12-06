#!/usr/bin/env python3
"""Multi-channel SIEM alert notification subsystem.

Delivers formatted SIEM alert summaries from the append-only audit log
(``audit.jsonl``) to the authorized recipients through independent adapters:

* email   - authenticated SMTP with TLS (stdlib ``smtplib``)
* telegram - official Telegram Bot API (outbound ``sendMessage`` calls)
* sms     - provider-neutral HTTP adapter (disabled until a provider is
            explicitly approved and configured; WhatsApp Cloud API can be
            plugged in through the same generic adapter)

Safety model
------------
* ``dry-run`` is the default mode: messages are rendered and recorded, never
  sent.  Producing a message in dry-run mode is not delivery.
* ``test`` mode only contacts recipients whose profile carries
  ``"test_target": true``.
* ``production`` mode requires ``NOTIFICATION_PRODUCTION_CONFIRMED=1``;
  otherwise the run degrades to dry-run and records why.
* Delivery attempts are recorded per recipient and channel in an append-only
  JSONL journal with idempotency keys (alert + recipient + channel), bounded
  exponential backoff with jitter for retryable failures, and a
  ``--retry-failed`` operator command.
* No exactly-once guarantee: an external provider can accept a message and the
  client can time out before seeing the response.  Retries therefore always
  re-use the same idempotency key, and the journal records every attempt.

The module never prints or logs secrets: bot tokens and SMTP passwords are
redacted from any error text before it is stored.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import http.client
import json
import logging
import os
import random
import re
import smtplib
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
import siem_telegram_html  # Telegram HTML parse-mode safety (one implementation)
import siem_timefmt as timefmt  # display-only Egypt local time (never mutates UTC)

# Files default to living beside this module so the project is relocatable.
_APP_DIR = Path(__file__).resolve().parent

SCHEMA_VERSION = "1.0"

DEFAULT_RECIPIENTS_FILE = os.environ.get(
    "NOTIFY_RECIPIENTS", str(_APP_DIR / "notify_recipients.json")
)
DEFAULT_JOURNAL_FILE = os.environ.get(
    "NOTIFY_JOURNAL", str(_APP_DIR / "notify.delivery.jsonl")
)
DEFAULT_AUDIT_LOG = os.environ.get("SIEM_AUDIT_LOG", str(_APP_DIR / "audit.jsonl"))
DEFAULT_REGISTRATIONS_FILE = os.environ.get(
    "TELEGRAM_REGISTRATIONS",
    str(_APP_DIR / "telegram.registrations.json"),
)
DEFAULT_KIBANA_URL = os.environ.get("KIBANA_URL", "http://localhost:5601")
DEFAULT_SMTP_CONFIG_FILE = os.environ.get(
    "SMTP_CONFIG_FILE",
    os.path.join(os.path.expanduser("~"), ".cybershield", "smtp_config.json"),
)

VALID_MODES = ("dry-run", "test", "production", "real-telegram")
VALID_CHANNELS = ("email", "telegram", "sms", "whatsapp")
SEVERITY_RANK = {
    "informational": 1,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
AI_LABEL = "unverified AI recommendation"
TELEGRAM_MESSAGE_LIMIT = 4096
# Safe per-message target. Retained for backward compatibility with the SOC
# preview tooling (siem_soc_report) and older tests. The notification builder
# deliberately does NOT compress the detailed seven-section body to fit this;
# the delivery layer splits the body at section/line boundaries (every part
# carries the PART i/N label and the Alert ID — see siem_reporting_upgrade_
# render.split_telegram_message) well below TELEGRAM_MESSAGE_LIMIT.
TELEGRAM_SAFE_LIMIT = 3800

def _resolve_reports_index_default() -> str:
    """Resolve the default report-index path from configured reports location.

    Precedence:
    1. Explicit ``SIEM_REPORTS_INDEX``.
    2. ``<SIEM_REPORTS_DIR>/report.index.jsonl`` when a reports directory is
       configured (this is the writer's location and the production state
       layout).
    3. Legacy relocatable default under the application directory.

    Empty/whitespace-only values are treated as absent so a cleared variable
    cannot silently become a relative ``report.index.jsonl`` path.
    """
    index_override = os.environ.get("SIEM_REPORTS_INDEX", "").strip()
    if index_override:
        return index_override
    reports_dir = os.environ.get("SIEM_REPORTS_DIR", "").strip()
    if reports_dir:
        return str(Path(reports_dir) / "report.index.jsonl")
    return str(_APP_DIR / "reports" / "report.index.jsonl")


REPORTS_INDEX_DEFAULT = _resolve_reports_index_default()
REPORT_ATTACHMENT_MAX_BYTES = int(
    os.environ.get("SIEM_NOTIFY_REPORT_ATTACHMENT_MAX_BYTES", str(2 * 1024 * 1024))
)

DEFAULT_WHATSAPP_CONFIG_FILE = os.environ.get(
    "WHATSAPP_CONFIG_FILE",
    os.path.join(os.path.expanduser("~"), ".cybershield", "whatsapp_config.json"),
)

TELEGRAM_TOKEN_FILE = Path(
    os.environ.get(
        "TELEGRAM_BOT_TOKEN_FILE",
        os.path.join(os.path.expanduser("~"), ".cybershield", "telegram_bot_token.txt"),
    )
)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^\+\d{8,15}$")
TOKEN_RE = re.compile(r"\d{6,12}:[A-Za-z0-9_-]{30,}")

# Terminal statuses: once recorded for an idempotency key, the alert is not
# delivered again for that recipient/channel unless the operator forces a
# replay.  "skipped_not_configured" is terminal for automated runs (prevents
# per-cycle retries against missing credentials) but operators can re-deliver
# specific alerts with --replay once a channel is configured.
TERMINAL_STATUSES = {
    "sent",
    "dry_run",
    "test_captured",
    "skipped_below_threshold",
    "skipped_channel_disabled",
    "skipped_recipient_disabled",
    "skipped_no_contact",
    "skipped_not_configured",
    "skipped_already_delivered",
}
RETRYABLE_STATUSES = {"failed_retryable"}
SENT_STATUSES = {"sent", "dry_run", "test_captured"}
#: The provider may have accepted the message but the response never arrived.
#: Such a delivery is NOT retried automatically (a blind retry would produce a
#: duplicate alert message); it stays visible and reconcilable instead.
AMBIGUOUS_STATUSES = {"failed_ambiguous"}


def report_gate_status(report: Optional[Dict[str, Any]]) -> Tuple[bool, str]:
    """Round 6 delivery gate: exactly what may leave the pipeline.

    A notification is only deliverable once a completed, evidence-aware
    incident report carries a VALIDATED investigation. When the report is
    degraded (e.g. Ollama was unavailable at report time), the alert must be
    kept pending or marked for analyst review — never delivered with a
    misleading completed-investigation message.
    Returns (allowed, hold_reason).
    """
    if not isinstance(report, dict) or not report.get("report_id"):
        return False, "report metadata missing (report generation did not complete)"
    analysis = report.get("analysis_status")
    report_status = report.get("report_status")
    investigation = report.get("investigation_status")
    if analysis == "completed" and report_status == "completed" and investigation == "completed":
        return True, ""
    return False, (
        "report not validated: "
        f"analysis_status={analysis} report_status={report_status} "
        f"investigation_status={investigation} "
        "(delivery held for analyst review; replay the SOC report flow once "
        "the validated investigation completes)"
    )


def report_validated(record: Any) -> bool:
    """True when the audited record's attached report passes the delivery gate."""
    report = record.get("report") if isinstance(record, dict) else None
    return report_gate_status(report)[0]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def redact_secret(text: str) -> str:
    """Best-effort removal of Telegram-style tokens from arbitrary text."""
    return TOKEN_RE.sub("<redacted-token>", str(text))


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _load_smtp_file(path: Path) -> Dict[str, Any]:
    """Load the ACL-restricted SMTP config written by setup_smtp_credentials.ps1.

    Never logs or echoes any loaded value; a malformed file is ignored so a
    corrupt credential store can never break notification configuration.
    """
    try:
        raw = path.read_text(encoding="utf-8-sig")
        data = json.loads(raw)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return data


def _read_secret_file(path: Path) -> str:
    """Read an ACL-restricted plain-text secret file; the value is never logged."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""
    return text.strip() or ""


def _load_whatsapp_file(path: Path) -> Dict[str, Any]:
    """Load the ACL-restricted WhatsApp config written by setup_whatsapp_credentials.ps1.

    Same protection rules as the SMTP store; malformed files are ignored.
    """
    try:
        raw = path.read_text(encoding="utf-8-sig")
        data = json.loads(raw)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return data


# --------------------------------------------------------------------------- #
# Recipient directory
# --------------------------------------------------------------------------- #


class ConfigError(RuntimeError):
    """Recipient or notification configuration is invalid."""


class AmbiguousDeliveryError(ConnectionError):
    """The request was sent but the outcome could not be observed.

    Telegram may already have accepted and delivered the message, so the
    delivery must never be retried blindly.  It is journaled as
    ``failed_ambiguous`` and surfaced to the owner for a decision.
    """


@dataclass
class Recipient:
    id: str
    name: str
    email: str
    phone: str
    channels: Dict[str, bool] = field(default_factory=dict)
    test_target: bool = False
    enabled: bool = True

    def channel_enabled(self, channel: str) -> bool:
        return bool(self.channels.get(channel, False)) and self.enabled


def load_recipients(path: Path) -> List[Recipient]:
    """Load and strictly validate the recipient directory.

    Values are preserved exactly as configured; nothing is normalized,
    guessed or replaced.
    """
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"recipient directory not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"recipient directory is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("recipients"), list):
        raise ConfigError("recipient directory must be an object with a 'recipients' list")
    recipients: List[Recipient] = []
    seen_ids: set = set()
    for index, item in enumerate(raw["recipients"]):
        label = f"recipients[{index}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{label} must be an object")
        for key in ("id", "name", "email", "phone"):
            if not isinstance(item.get(key), str) or not item[key].strip():
                raise ConfigError(f"{label}.{key} is required")
        rid = item["id"]
        if rid in seen_ids:
            raise ConfigError(f"duplicate recipient id '{rid}'")
        seen_ids.add(rid)
        email = item["email"]
        if not EMAIL_RE.match(email):
            raise ConfigError(f"{label}.email is not a valid address: {email!r}")
        phone = item["phone"]
        if not PHONE_RE.match(phone):
            raise ConfigError(f"{label}.phone must be in +<digits> form")
        channels_raw = item.get("channels", {})
        if not isinstance(channels_raw, dict):
            raise ConfigError(f"{label}.channels must be an object")
        channels = {}
        for channel in VALID_CHANNELS:
            value = channels_raw.get(channel, False)
            if not isinstance(value, bool):
                raise ConfigError(f"{label}.channels.{channel} must be a boolean")
            channels[channel] = value
        test_target = item.get("test_target", False)
        if not isinstance(test_target, bool):
            raise ConfigError(f"{label}.test_target must be a boolean")
        enabled = item.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ConfigError(f"{label}.enabled must be a boolean")
        recipients.append(
            Recipient(
                id=rid,
                name=item["name"],
                email=email,
                phone=phone,
                channels=channels,
                test_target=test_target,
                enabled=enabled,
            )
        )
    if not recipients:
        raise ConfigError("recipient directory contains no recipients")
    return recipients


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #


@dataclass
class NotifyConfig:
    mode: str = "dry-run"
    min_severity: str = "low"
    max_sends_per_min: int = 60
    max_sends_per_day: int = 2000
    recipients_path: Path = field(default_factory=lambda: Path(DEFAULT_RECIPIENTS_FILE))
    journal_path: Path = field(default_factory=lambda: Path(DEFAULT_JOURNAL_FILE))
    audit_path: Path = field(default_factory=lambda: Path(DEFAULT_AUDIT_LOG))
    registrations_path: Path = field(
        default_factory=lambda: Path(DEFAULT_REGISTRATIONS_FILE)
    )
    kibana_url: str = DEFAULT_KIBANA_URL

    email_enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_starttls: bool = True

    telegram_token: str = ""
    telegram_api_base: str = "https://api.telegram.org"

    sms_provider: str = "none"
    sms_api_url: str = ""
    sms_api_key: str = ""
    sms_api_key_header: str = "Authorization"

    whatsapp_api_base: str = "https://graph.facebook.com"
    whatsapp_api_version: str = "v21.0"
    whatsapp_phone_number_id: str = ""
    whatsapp_api_token: str = ""

    timeout: int = 20
    max_attempts: int = 3
    backoff_base: float = 0.5
    backoff_factor: float = 2.0
    backoff_jitter: float = 0.25

    production_confirmed: bool = False
    real_telegram_confirmed: bool = False
    downgraded_from: Optional[str] = None

    @classmethod
    def from_env(cls, mode: Optional[str] = None) -> "NotifyConfig":
        config = cls()
        config.recipients_path = Path(
            os.environ.get("NOTIFY_RECIPIENTS", DEFAULT_RECIPIENTS_FILE)
        )
        config.journal_path = Path(
            os.environ.get("NOTIFY_JOURNAL", DEFAULT_JOURNAL_FILE)
        )
        config.audit_path = Path(os.environ.get("SIEM_AUDIT_LOG", DEFAULT_AUDIT_LOG))
        config.registrations_path = Path(
            os.environ.get("TELEGRAM_REGISTRATIONS", DEFAULT_REGISTRATIONS_FILE)
        )
        config.kibana_url = os.environ.get("KIBANA_URL", DEFAULT_KIBANA_URL)

        config.min_severity = os.environ.get("NOTIFY_MIN_SEVERITY", "low").lower()
        if config.min_severity not in SEVERITY_RANK:
            raise ConfigError(
                f"NOTIFY_MIN_SEVERITY must be one of {sorted(SEVERITY_RANK)}"
            )

        smtp_host = os.environ.get("SMTP_HOST", "")
        smtp_username = os.environ.get("SMTP_USERNAME", "")
        smtp_password = os.environ.get("SMTP_PASSWORD", "")
        smtp_from = os.environ.get("SMTP_FROM", "")
        smtp_port = int(os.environ.get("SMTP_PORT", "587"))
        smtp_starttls = _env_bool("SMTP_USE_STARTTLS", True)
        if not (smtp_host and smtp_username and smtp_password and smtp_from):
            stored = _load_smtp_file(
                Path(os.environ.get("SMTP_CONFIG_FILE", DEFAULT_SMTP_CONFIG_FILE))
            )
            if stored:
                smtp_host = smtp_host or stored.get("smtp_host", "")
                smtp_username = smtp_username or stored.get("smtp_username", "")
                smtp_password = smtp_password or stored.get("smtp_password", "")
                smtp_from = smtp_from or stored.get("smtp_from", "")
                if stored.get("smtp_port"):
                    smtp_port = int(stored["smtp_port"])
                if isinstance(stored.get("smtp_use_starttls"), bool) and "SMTP_USE_STARTTLS" not in os.environ:
                    smtp_starttls = stored["smtp_use_starttls"]
        smtp_ready = bool(smtp_host and smtp_username and smtp_password and smtp_from)
        config.email_enabled = _env_bool("EMAIL_ENABLED", smtp_ready)
        config.smtp_host = smtp_host
        config.smtp_port = smtp_port
        config.smtp_username = smtp_username
        config.smtp_password = smtp_password
        config.smtp_from = smtp_from
        config.smtp_starttls = smtp_starttls

        token_env = os.environ.get("TELEGRAM_BOT_TOKEN", "")
        if not token_env:
            token_env = _read_secret_file(Path(TELEGRAM_TOKEN_FILE))
        config.telegram_token = token_env
        config.telegram_api_base = os.environ.get(
            "TELEGRAM_API_BASE", "https://api.telegram.org"
        )

        config.sms_provider = os.environ.get("SMS_PROVIDER", "none").strip().lower()
        config.sms_api_url = os.environ.get("SMS_API_URL", "")
        config.sms_api_key = os.environ.get("SMS_API_KEY", "")
        config.sms_api_key_header = os.environ.get(
            "SMS_API_KEY_HEADER", "Authorization"
        )

        wa_base = os.environ.get("WHATSAPP_API_BASE", "")
        wa_version = os.environ.get("WHATSAPP_API_VERSION", "")
        wa_phone_id = os.environ.get("WHATSAPP_PHONE_NUMBER_ID", "")
        wa_token = os.environ.get("WHATSAPP_API_TOKEN", "")
        if not (wa_phone_id and wa_token):
            wa_file = (
                os.environ.get("WHATSAPP_CONFIG_FILE", "").strip()
                or DEFAULT_WHATSAPP_CONFIG_FILE
            )
            stored = _load_whatsapp_file(Path(wa_file))
            if stored:
                wa_base = wa_base or str(stored.get("api_base") or "")
                wa_version = wa_version or str(stored.get("api_version") or "")
                wa_phone_id = wa_phone_id or str(stored.get("phone_number_id") or "")
                wa_token = wa_token or str(stored.get("api_token") or "")
        config.whatsapp_api_base = wa_base or "https://graph.facebook.com"
        _wa_version = wa_version.strip() if wa_version else "v21.0"
        _wa_version = _wa_version if _wa_version.startswith("v") else f"v{_wa_version}"
        config.whatsapp_api_version = _wa_version
        config.whatsapp_phone_number_id = wa_phone_id
        config.whatsapp_api_token = wa_token

        config.timeout = int(os.environ.get("NOTIFY_TIMEOUT_SECONDS", "20"))
        config.max_sends_per_min = max(1, int(os.environ.get("NOTIFY_MAX_SENDS_PER_MIN", "60")))
        config.max_sends_per_day = max(1, int(os.environ.get("NOTIFY_MAX_SENDS_PER_DAY", "2000")))
        config.max_attempts = max(
            1, int(os.environ.get("NOTIFY_MAX_ATTEMPTS", "3"))
        )
        config.backoff_base = float(os.environ.get("NOTIFY_BACKOFF_BASE", "0.5"))
        config.backoff_factor = float(os.environ.get("NOTIFY_BACKOFF_FACTOR", "2.0"))
        config.backoff_jitter = float(os.environ.get("NOTIFY_BACKOFF_JITTER", "0.25"))
        config.production_confirmed = _env_bool(
            "NOTIFICATION_PRODUCTION_CONFIRMED", False
        )
        config.real_telegram_confirmed = _env_bool(
            "NOTIFICATION_REAL_TELEGRAM_CONFIRMED", False
        )

        resolved = (mode or os.environ.get("NOTIFICATION_MODE", "dry-run")).strip().lower()
        if resolved not in VALID_MODES:
            raise ConfigError(f"NOTIFICATION_MODE must be one of {VALID_MODES}")
        if resolved == "production" and not config.production_confirmed:
            config.downgraded_from = "production"
            resolved = "dry-run"
        if resolved == "real-telegram" and not config.real_telegram_confirmed:
            config.downgraded_from = "real-telegram"
            resolved = "dry-run"
        config.mode = resolved
        return config

    def effective_backoff(self, attempt: int) -> float:
        base = self.backoff_base * (self.backoff_factor ** max(0, attempt - 1))
        jitter = base * self.backoff_jitter
        if jitter <= 0:
            return base
        return max(0.0, base + random.uniform(-jitter, jitter))


# --------------------------------------------------------------------------- #
# Delivery journal (append-only JSONL)
# --------------------------------------------------------------------------- #


def append_journal(path: Path, entry: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())


# --------------------------------------------------------------------------- #
# Alert-link ledger (Telegram message_id -> canonical alert_id), durable across
# bot restarts so the assistant can answer "reply to this alert" correctly.
# --------------------------------------------------------------------------- #

DEFAULT_ALERT_LINKS_FILE = os.environ.get(
    "TELEGRAM_ALERT_LINKS",
    str(_APP_DIR / "telegram.alert_links.json"),
)
ALERT_LINKS_MAX_ENTRIES = 5000


def alert_links_path() -> Path:
    return Path(os.environ.get("TELEGRAM_ALERT_LINKS", DEFAULT_ALERT_LINKS_FILE))


def record_alert_link(path: Optional[Path], chat_id: Any, message_id: Any,
                      alert_id: Any, kind: str, fmt: Optional[str] = None) -> None:
    """Record a (chat_id, message_id) -> alert_id mapping. Never raises."""
    try:
        if not chat_id or message_id in (None, ""):
            return
        p = Path(path) if path is not None else alert_links_path()
        try:
            data = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        except Exception:
            data = {}
        if not isinstance(data, dict):
            data = {}
        links = data.get("links")
        if not isinstance(links, dict):
            links = {}
        links[f"{chat_id}:{message_id}"] = {
            "alert_id": str(alert_id or ""),
            "kind": str(kind),
            "fmt": (str(fmt) if fmt else None),
            "recorded_at": utc_now(),
        }
        if len(links) > ALERT_LINKS_MAX_ENTRIES:
            items = sorted(links.items(), key=lambda kv: str(kv[1].get("recorded_at", "")))
            links = dict(items[-ALERT_LINKS_MAX_ENTRIES:])
        data = {"schema_version": "1.0", "links": links}
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, p)
    except Exception:
        pass


def find_alert_link(path: Optional[Path], chat_id: Any, message_id: Any) -> Optional[str]:
    """Resolve (chat_id, message_id) -> canonical alert_id, or None."""
    try:
        if not chat_id or message_id in (None, ""):
            return None
        p = Path(path) if path is not None else alert_links_path()
        if not p.exists():
            return None
        data = json.loads(p.read_text(encoding="utf-8"))
        links = data.get("links") if isinstance(data, dict) else None
        entry = links.get(f"{chat_id}:{message_id}") if isinstance(links, dict) else None
        if isinstance(entry, dict) and entry.get("alert_id"):
            return str(entry["alert_id"])
        return None
    except Exception:
        return None


def load_sent_parts(journal_path: Any, idempotency_key: str) -> Dict[str, Any]:
    """Return {part_index: message_id} for parts already recorded as sent.

    Used so a retried notification never re-sends an already-delivered part.
    Never raises.
    """
    try:
        p = Path(journal_path)
        if not p.exists():
            return {}
        out: Dict[str, Any] = {}
        for row in iter_journal(p):
            if row.get("idempotency_key") != idempotency_key:
                continue
            part = row.get("part")
            if part is None:
                continue
            if str(row.get("status")) == "sent":
                out[str(part)] = row.get("message_id")
        return out
    except Exception:
        return {}


def append_part_journal(journal_path: Any, *, idem: str, event: "NotificationEvent",
                        index: int, parts_total: int, message_id: Any,
                        status: str, error: Optional[str],
                        recipient_id: Optional[str] = None,
                        recipient_name: Optional[str] = None) -> None:
    """Journal one part of a (possibly multi-part) Telegram notification."""
    try:
        entry = {
            "schema_version": SCHEMA_VERSION,
            "ts": utc_now(),
            "event": "attempt",
            "idempotency_key": idem,
            "alert_id": event.alert_id,
            "alert_uuid": event.alert_uuid,
            "rule_name": event.rule_name,
            "severity": event.severity,
            "report_id": event.report_id or None,
            "recipient_id": recipient_id,
            "recipient_name": recipient_name,
            "channel": "telegram",
            "mode": "production",
            "status": status,
            "attempt": 1,
            "error": error,
            "message_id": message_id,
            "part": index,
            "parts_total": parts_total,
            "subject": None,
            "message_preview": None,
            "ambiguous": status == "failed_ambiguous",
            "next_attempt_utc": next_retry_at(1) if status == "failed_retryable" else None,
        }
        append_journal(Path(journal_path), entry)
    except Exception:
        pass


def iter_journal(path: Path) -> Iterable[Dict[str, Any]]:
    """Yield journal entries, skipping malformed lines (never modifying the file)."""
    if not path.exists():
        return
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                logging.warning("skipping malformed journal line %d in %s", line_number, path)
                continue
            if isinstance(entry, dict):
                yield entry


def load_journal_index(path: Path) -> Dict[str, Dict[str, Any]]:
    """Latest journal entry per idempotency key."""
    index: Dict[str, Dict[str, Any]] = {}
    for entry in iter_journal(path):
        key = entry.get("idempotency_key")
        if key:
            index[str(key)] = entry
    return index


def _parse_utc(value: Any) -> Optional[float]:
    """Parse an ISO-8601 UTC timestamp (``...Z``) into an epoch float."""
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def retry_due(entry: Dict[str, Any], now: Optional[float] = None) -> bool:
    """True when a retryable journal row may be retried again.

    Rows without a ``next_attempt_utc`` are due immediately.  Rows with one
    are held back until that moment, which implements bounded exponential
    backoff across restarts (the schedule lives in the durable journal).
    """
    due_at = _parse_utc(entry.get("next_attempt_utc"))
    if due_at is None:
        return True
    return (now if now is not None else time.time()) >= due_at


def next_retry_at(attempt: int, base: float = 30.0, factor: float = 2.0, cap: float = 900.0) -> str:
    """UTC timestamp of the next retry for ``attempt`` (1-based)."""
    delay = min(cap, base * (factor ** max(0, attempt - 1)))
    moment = datetime.fromtimestamp(time.time() + delay, timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def pending_attachment_retries(
    journal_path: Path,
    *,
    now: Optional[float] = None,
    respect_schedule: bool = True,
) -> List[Dict[str, Any]]:
    """Report attachments whose last attempt failed and that are due again.

    Each attachment has its own idempotency key, so a failed attachment is
    selected independently of the (already delivered) alert message.

    ``respect_schedule`` is True for the automatic background retry (the
    durable backoff schedule is honoured) and False for an explicit operator
    retry (the operator asked for it now).
    """
    out: List[Dict[str, Any]] = []
    for key, entry in load_journal_index(journal_path).items():
        if entry.get("event") != "document_attempt":
            continue
        if entry.get("status") not in RETRYABLE_STATUSES:
            continue
        if respect_schedule and not retry_due(entry, now=now):
            continue
        out.append({
            "idempotency_key": key,
            "alert_id": entry.get("alert_id"),
            "recipient_id": entry.get("recipient_id"),
            "channel": entry.get("channel"),
            "attachment_format": entry.get("attachment_format"),
            "report_id": entry.get("report_id"),
            "status": entry.get("status"),
            "error": entry.get("error"),
        })
    return out


def pending_message_retries(
    journal_path: Path,
    *,
    now: Optional[float] = None,
    respect_schedule: bool = True,
) -> List[Dict[str, Any]]:
    """Alert messages whose last attempt failed and that are due again.

    ``respect_schedule`` is True for the automatic background retry (the
    durable backoff schedule is honoured) and False for an explicit operator
    retry (the operator asked for it now).
    """
    out: List[Dict[str, Any]] = []
    for key, entry in load_journal_index(journal_path).items():
        if entry.get("event") != "attempt":
            continue
        if entry.get("status") not in RETRYABLE_STATUSES:
            continue
        if respect_schedule and not retry_due(entry, now=now):
            continue
        out.append({
            "idempotency_key": key,
            "alert_id": entry.get("alert_id"),
            "recipient_id": entry.get("recipient_id"),
            "channel": entry.get("channel"),
            "report_id": entry.get("report_id"),
            "status": entry.get("status"),
            "error": entry.get("error"),
            "attempt": entry.get("attempt"),
        })
    return out


# --------------------------------------------------------------------------- #
# Event contract
# --------------------------------------------------------------------------- #


@dataclass
class NotificationEvent:
    alert_id: str
    alert_uuid: str
    space: str
    rule_name: str
    rule_id: str
    severity: str
    risk_score: Any
    host: str
    event_time: str
    alert_status: Any
    workflow_status: Any
    collected_at: str
    triage_status: str
    triage_classification: Optional[str]
    triage_confidence: Optional[float]
    triage_reasoning: str
    triage_steps: List[str]
    report_id: str = ""
    report_status: str = ""
    report_state: str = ""
    investigation_status: str = ""
    investigation_class: str = ""
    investigation_confidence: Any = None
    investigation_risk: str = ""
    report_summary: str = ""
    finding_lines: List[str] = field(default_factory=list)
    confirmed_findings: int = 0
    suspicious_indicators: int = 0
    requires_analyst_review: bool = True
    label: str = AI_LABEL
    kibana_url: str = ""
    # Canonical investigation object (investigation.canonical.v3) when the
    # caller ran the canonical pipeline (SIEM_CANONICAL_REPORT=1). The
    # Telegram renderer consumes it directly — the same object the full
    # report renderers consume — instead of rebuilding its own summary.
    # Absent for the legacy path (byte-identical behavior).
    canonical: Optional[Dict[str, Any]] = None

    def idempotency_key(self, recipient_id: str, channel: str) -> str:
        material = f"{self.alert_id}|{recipient_id}|{channel}"
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]

    def attachment_idempotency_key(self, recipient_id: str, channel: str, fmt: str) -> str:
        """Idempotency key for one report attachment.

        Attachments deliberately live in their own key namespace.  When they
        shared the alert message's key, a failed attachment replaced the
        terminal ``sent`` row of that key, so the next delivery attempt for
        the same alert re-sent the whole message (duplicate delivery).
        """
        material = f"{self.alert_id}|{recipient_id}|{channel}|attachment:{fmt}"
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]

    def severity_rank(self) -> int:
        return SEVERITY_RANK.get(str(self.severity or "").lower(), 0)

    def alert_link(self, kibana_url: str) -> Optional[str]:
        base = (kibana_url or "").rstrip("/")
        if not base.startswith(("http://", "https://")):
            return None
        document_id = self.alert_uuid or self.alert_id
        if not document_id:
            return None
        prefix = ""
        if self.space and self.space != "default":
            prefix = f"/s/{self.space}"
        return (
            f"{base}{prefix}/app/security/alerts/redirect/{document_id}"
            "?index=.alerts-security.alerts-default"
        )


def build_event(record: Dict[str, Any], kibana_url: str = "") -> NotificationEvent:
    """Build a notification event from a ``siem_alert_triage`` audit record.

    Only facts from the record are used; AI output is clearly labelled as an
    unverified recommendation, never as evidence an investigation occurred.
    """
    rule = record.get("rule") if isinstance(record.get("rule"), dict) else {}
    host = record.get("host") if isinstance(record.get("host"), dict) else {}
    triage = record.get("triage") if isinstance(record.get("triage"), dict) else {}
    analysis = triage.get("analysis") if isinstance(triage.get("analysis"), dict) else {}
    reasoning = analysis.get("reasoning") or ""
    if not isinstance(reasoning, str):
        reasoning = str(reasoning)
    steps = analysis.get("recommended_next_steps") or []
    if not isinstance(steps, list):
        steps = [str(steps)]
    confidence = analysis.get("confidence")
    if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
        confidence = None
    report = record.get("report") if isinstance(record.get("report"), dict) else {}
    if not report:
        report = _report_for_alert(str(record.get("alert_id") or ""))
    report_summary = report.get("summary") or ""
    if not isinstance(report_summary, str):
        report_summary = str(report_summary)
    inv_confidence = report.get("investigation_confidence")
    if not isinstance(inv_confidence, (int, float)) or isinstance(inv_confidence, bool):
        inv_confidence = None
    return NotificationEvent(
        alert_id=str(record.get("alert_id") or ""),
        alert_uuid=str(record.get("alert_uuid") or ""),
        space=str(record.get("space") or "default"),
        rule_name=str(rule.get("name") or "unknown rule"),
        rule_id=str(rule.get("rule_id") or rule.get("id") or ""),
        severity=str(rule.get("severity") or "unknown").lower(),
        risk_score=rule.get("risk_score"),
        host=str(host.get("name") or "unknown host"),
        event_time=str(record.get("alert_timestamp") or ""),
        alert_status=record.get("status"),
        workflow_status=record.get("workflow_status"),
        collected_at=str(record.get("collected_at") or ""),
        triage_status=str(triage.get("status") or "unknown"),
        triage_classification=analysis.get("classification"),
        triage_confidence=confidence,
        triage_reasoning=reasoning[:600],
        triage_steps=[str(step)[:200] for step in steps[:5]],
        report_id=str(report.get("report_id") or ""),
        report_status=str(report.get("analysis_status") or ""),
        report_state=str(report.get("report_status") or ""),
        investigation_status=str(report.get("investigation_status") or ""),
        investigation_class=str(report.get("investigation_class") or ""),
        investigation_confidence=inv_confidence,
        investigation_risk=str(report.get("investigation_risk") or ""),
        report_summary=re.sub(r"\s+", " ", report_summary).strip()[:600],
        finding_lines=[
            str(line)[:160]
            for line in (report.get("finding_lines") or [])
            if isinstance(line, str) and line.strip()
        ],
        confirmed_findings=(
            int(report.get("confirmed_findings")) if isinstance(report.get("confirmed_findings"), int) else 0
        ),
        suspicious_indicators=(
            int(report.get("suspicious_indicators")) if isinstance(report.get("suspicious_indicators"), int) else 0
        ),
        requires_analyst_review=bool(report.get("requires_analyst_review", True)),
        kibana_url=kibana_url,
        canonical=(report.get("canonical") if isinstance(report, dict) else None),
    )


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #


def _findings_block(event: NotificationEvent) -> List[str]:
    """All findings, always — never a subset or a silently truncated list."""
    lines: List[str] = []
    if event.finding_lines or event.confirmed_findings or event.suspicious_indicators:
        lines.append(
            f"Findings: {event.confirmed_findings} confirmed / "
            f"{event.suspicious_indicators} suspicious (unverified AI)"
        )
        lines.extend(f"  - {line}" for line in event.finding_lines)
    return lines


def _severity_banner(event: NotificationEvent) -> str:
    return str(event.severity or "unknown").upper()


def _triage_block(event: NotificationEvent) -> List[str]:
    lines: List[str] = []
    if event.triage_status == "completed":
        lines = [
            f"AI triage (unverified recommendation): {event.triage_classification}"
            f" (confidence {event.triage_confidence if event.triage_confidence is not None else 'n/a'})"
        ]
        if event.triage_reasoning:
            lines.append(f"  reasoning: {event.triage_reasoning}")
        for step in event.triage_steps:
            lines.append(f"  suggested step: {step}")
        lines.append("  This is an unverified AI recommendation; a human must confirm it.")
    elif event.triage_status == "failed":
        lines.append("AI triage: failed (the original alert is preserved; see audit record)")
    else:
        lines.append(f"AI triage: {event.triage_status}")
    if event.investigation_status == "completed" and event.investigation_class:
        confidence = (
            event.investigation_confidence
            if event.investigation_confidence is not None
            else "n/a"
        )
        lines.append(
            f"Investigation verdict (unverified AI): {event.investigation_class}"
            f" | assessed severity: {event.investigation_risk or 'n/a'}"
            f" | confidence: {confidence} (uncalibrated)"
        )
    return lines


def render_email(event: NotificationEvent, recipient: Recipient, *, mode: str = "production") -> Tuple[str, str]:
    subject = f"[SIEM][{_severity_banner(event)}] {event.rule_name} on {event.host}"
    if event.report_id:
        subject += f" ({event.report_id})"
    if mode == "test":
        subject = f"[TEST] {subject}"
    link = event.alert_link(event.kibana_url)
    lines = [
        "SIEM alert notification",
        "",
        f"Severity        : {_severity_banner(event)} (risk score {event.risk_score})",
        f"Detection rule  : {event.rule_name}",
        f"Rule id         : {event.rule_id}",
        f"Host            : {event.host}",
        f"Event time (UTC): {event.event_time}",
        f"Alert status    : {event.alert_status} / workflow: {event.workflow_status}",
        f"Alert id        : {event.alert_id}",
        "",
        *_triage_block(event),
        "",
    ]
    if event.report_id:
        state = f", report state: {event.report_state}" if event.report_state else ""
        lines += [
            f"Incident report : {event.report_id}"
            + (f" (analysis: {event.report_status}{state})" if event.report_status else ""),
        ]
        if event.report_summary:
            lines.append(f"Report summary  : {event.report_summary}")
        lines += _findings_block(event)
        lines.append("Analyst review required: YES — AI-assisted analysis; verify before acting.")
        lines.append(f"Report retrieval: /report_explain {event.report_id}")
        lines.append("")
        lines.append("The report is stored in the local SOC reports directory.")
        lines.append("")
    if link:
        lines.append(f"View in Kibana: {link}")
        lines.append("")
    lines += [
        "This is an automated notification from the local SIEM pipeline.",
        f"Recipient: {recipient.name}",
    ]
    return subject, "\n".join(lines)


def render_telegram_html(event: NotificationEvent, *, mode: str = "production", language: Optional[str] = None) -> str:
    """Render the alert notification body.

    Language is English only by owner requirement. ``language`` is accepted
    for backward compatibility and ignored — notifications never switch to
    Arabic because of a stale registration preference.
    """
    esc = html.escape
    if event.canonical is not None:
        # Canonical pipeline: render from the same investigation object the
        # full report renderers consume — never an independently composed
        # summary. Message-length enforcement lives in the delivery layer
        # (siem_notify splits at section boundaries with the Alert ID carried
        # in every part), so this renderer never discards content to fit
        # an arbitrary per-message budget.
        import siem_reporting_upgrade_render as _upgrade_render

        canon = dict(event.canonical)
        canon["_event"] = {
            "investigation_status": getattr(event, "investigation_status", None),
            "investigation_class": getattr(event, "investigation_class", None),
            "investigation_confidence": getattr(event, "investigation_confidence", None),
        }
        import os as _os
        composer = (_os.environ.get("SIEM_NOTIFICATION_COMPOSER") or "v3").strip().lower()
        if composer == "v2":
            message = _upgrade_render.compose_telegram_v2(canon, language="en")
        else:
            message = _upgrade_render.compose_telegram_v3(canon, language="en")
        header = "TEST - " if mode == "test" else ""
        return header + message
    header = "TEST - " if mode == "test" else ""
    parts = [
        f"{header}<b>[SIEM][{esc(_severity_banner(event))}] {esc(event.rule_name)}</b>",
        f"Host: <code>{esc(event.host)}</code>",
        f"Time: {esc(timefmt.display_alert_time(event.event_time))}",
        f"Rule id: <code>{esc(event.rule_id)}</code>",
        f"Status: {esc(str(event.alert_status))} / {esc(str(event.workflow_status))}",
    ]
    if event.triage_status == "completed":
        confidence = (
            event.triage_confidence if event.triage_confidence is not None else "n/a"
        )
        parts.append(
            f"AI triage (unverified): <b>{esc(str(event.triage_classification))}</b> "
            f"(confidence {esc(str(confidence))})"
        )
        if event.triage_reasoning:
            parts.append(f"Evidence: {esc(event.triage_reasoning[:300])}")
    elif event.triage_status == "failed":
        parts.append("AI triage: failed (alert preserved)")
    if event.investigation_status == "completed" and event.investigation_class:
        inv_confidence = (
            event.investigation_confidence
            if event.investigation_confidence is not None
            else "n/a"
        )
        parts.append(
            f"Investigation (unverified): <b>{esc(event.investigation_class)}</b>"
            f" | assessed severity: {esc(event.investigation_risk or 'n/a')}"
            f" | confidence: {esc(str(inv_confidence))} (uncalibrated)"
        )
    parts.extend(esc(line) for line in _findings_block(event))
    if event.report_id:
        parts.append(
            f"Report: <code>{esc(event.report_id)}</code>"
            + (f" ({esc(event.report_status)})" if event.report_status else "")
        )
        if event.report_summary:
            parts.append(f"Summary: {esc(event.report_summary[:300])}")
        parts.append(f"Report retrieval: /report_explain {esc(event.report_id)}")
    if event.requires_analyst_review:
        parts.append("Analyst review required: YES (AI-assisted; unverified until reviewed)")
    link = event.alert_link(event.kibana_url)
    if link:
        parts.append(f'<a href="{esc(link)}">Open alert in Kibana</a>')
    parts.append(f"Alert id: <code>{esc(event.alert_id)}</code>")
    return "\n".join(parts)


def render_sms(event: NotificationEvent) -> str:
    short_id = event.alert_id[:12]
    text = (
        f"[SIEM] {_severity_banner(event)} {event.rule_name} on {event.host} "
        f"at {event.event_time}. Alert {short_id}."
    )
    if event.triage_status == "completed":
        text += f" AI triage (unverified): {event.triage_classification}."
    if event.report_id:
        text += f" Report {event.report_id}."
    text += " See audit log."
    return text[:320]


def chunk_telegram(text: str, limit: int = TELEGRAM_MESSAGE_LIMIT) -> List[str]:
    if not text:
        return [""]
    if len(text) <= limit:
        return [text]
    chunks: List[str] = []
    remaining = text
    while remaining:
        if len(remaining) <= limit:
            chunks.append(remaining)
            break
        split_at = remaining.rfind("\n", 0, limit)
        if split_at <= 0:
            split_at = limit
        chunks.append(remaining[:split_at])
        remaining = remaining[split_at:].lstrip("\n")
    return chunks


def _entity_safe_cut(text: str, cap: int) -> str:
    """Cut an ALREADY-ESCAPED text at `cap` characters without splitting an entity."""
    if cap <= 0:
        return ""
    if len(text) <= cap:
        return text
    cut = text[:cap]
    amp = cut.rfind("&")
    semi = cut.rfind(";")
    if amp > semi:
        cut = cut[:amp]  # drop the incomplete trailing HTML entity
    return cut.rstrip()


def shrink_escaped_line(line: str, prefix: str, cap: int) -> Optional[str]:
    """Shrink one rendered line of the form `prefix<payload>` to `cap` payload chars.

    Returns None when cap <= 0 (the caller decides to drop the line)."""
    if cap <= 0:
        return None
    raw = line[len(prefix):]
    if len(raw) <= cap:
        return f"{prefix}{raw}"
    return f"{prefix}{_entity_safe_cut(raw, cap)}..."


def compact_telegram_html(text: str, limit: int = TELEGRAM_SAFE_LIMIT) -> Optional[str]:
    """Legacy one-message compactor, retained for backward compatibility.

    NOT used by the delivery path: the 2026-11-16 owner requirement is a
    detailed seven-section notification that is split at section/line
    boundaries (see siem_reporting_upgrade_render.split_telegram_message and
    TelegramAdapter.send). Kept because the SOC preview tooling and older
    tests reference it. Findings, report references and the alert identity
    are never removed by this function.
    """
    if len(text) <= limit:
        return text
    for reasoning_cap, summary_cap in ((200, 200), (120, 120), (80, 80), (0, 0)):
        condensed: List[str] = []
        for line in text.splitlines():
            if line.startswith("Evidence: "):
                shrunk = shrink_escaped_line(line, "Evidence: ", reasoning_cap)
                if shrunk is not None:
                    condensed.append(shrunk)
            elif line.startswith("Summary: "):
                shrunk = shrink_escaped_line(line, "Summary: ", summary_cap)
                if shrunk is not None:
                    condensed.append(shrunk)
            else:
                condensed.append(line)
        candidate = "\n".join(condensed)
        if len(candidate) <= limit:
            return candidate
    return None



@dataclass
class DeliveryResult:
    status: str
    channel: str
    recipient_id: str
    error: Optional[str] = None
    provider_status: Any = None
    attempts: int = 1
    subject: Optional[str] = None
    message_preview: Optional[str] = None
    message_id: Optional[Any] = None


def _preview(text: str, limit: int = 1200) -> str:
    return text[:limit]


def _is_entity_parse_error(status_code: Any, parsed: Any) -> bool:
    """True when the provider refused the *markup* (not the request).

    Telegram answers a body that contains an unsupported tag with
    ``HTTP 400 ... can't parse entities: Unsupported start tag "..."``.  The
    request was rejected before anything was delivered, so re-sending the same
    content as plain text is safe.
    """
    if status_code != 400 or not isinstance(parsed, dict):
        return False
    description = str(parsed.get("description") or "").lower()
    return "can't parse entities" in description or "unsupported start tag" in description


def _report_for_alert(alert_id: str, index_path: Optional[str] = None) -> Dict[str, Any]:
    """Resolve the newest indexed incident-report metadata for an alert id.

    Best-effort: any unreadable index yields ``{}``. Used when a standalone
    notify run starts from audit records that predate report linkage, so
    journal rows and messages still carry ``report_id``.
    """
    try:
        index_file = Path(index_path or REPORTS_INDEX_DEFAULT)
        if not index_file.is_file():
            return {}
        found: Dict[str, Any] = {}
        for line in index_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(entry, dict) and entry.get("alert_id") == str(alert_id):
                found = entry  # newest row for the alert wins
        meta = found.get("meta") if isinstance(found.get("meta"), dict) else {}
        inv_confidence = meta.get("confidence")
        if not isinstance(inv_confidence, (int, float)) or isinstance(inv_confidence, bool):
            inv_confidence = None
        return {
            "report_id": str(found.get("report_id") or ""),
            "analysis_status": str(found.get("analysis_status") or ""),
            "report_status": str(found.get("report_status") or meta.get("report_status") or ""),
            "investigation_status": str(
                found.get("investigation_status") or meta.get("investigation_status") or ""
            ),
            "investigation_class": str(found.get("investigation_class") or ""),
            "investigation_confidence": inv_confidence,
            "investigation_risk": str(meta.get("risk_severity") or ""),
            "summary": str(meta.get("summary") or ""),
        }
    except Exception:  # noqa: BLE001 - best effort, never blocks delivery
        return {}


def _report_attachment_bytes(
    report_id: str, index_path: Optional[str] = None
) -> Optional[bytes]:
    """Resolve a completed report's markdown file for email attachment.

    Never raises: any mismatch, missing file or oversize artifact returns
    None and the alert email still goes out without the attachment.
    """
    try:
        import siem_report

        reports_dir = Path(os.environ.get("SIEM_REPORTS_DIR", siem_report.DEFAULT_REPORTS_DIR))
        index_file = Path(index_path or REPORTS_INDEX_DEFAULT)
        if not index_file.is_file():
            return None
        md_rel: Optional[str] = None
        for line in index_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if (
                isinstance(entry, dict)
                and entry.get("report_id") == report_id
                and entry.get("analysis_status") == "completed"
                and entry.get("md_path")
            ):
                md_rel = str(entry["md_path"])  # last completed write wins
        if not md_rel:
            return None
        candidate = (reports_dir / md_rel).resolve()
        # path containment within the reports directory
        if reports_dir.resolve() not in candidate.parents:
            return None
        if not candidate.is_file() or candidate.suffix.lower() != ".md":
            return None
        size = candidate.stat().st_size
        if size <= 0 or size > REPORT_ATTACHMENT_MAX_BYTES:
            return None
        return candidate.read_bytes()
    except Exception:  # noqa: BLE001 - attachment is best-effort, never blocks
        return None


def _report_attachments_bytes(
    report_id: str, index_path: Optional[str] = None
) -> Dict[str, bytes]:
    """Resolve a completed report's PDF, HTML, JSON, Markdown files for delivery.

    Returns a dict mapping format -> bytes for every artifact that exists and
    passes validation. Never raises: any missing or invalid artifact is simply
    omitted from the result so the alert message can still go out.
    """
    try:
        import siem_report
        from siem_artifact_manifest import ARTIFACT_FORMATS, ARTIFACT_EXT, _validate_artifact

        reports_dir = Path(os.environ.get("SIEM_REPORTS_DIR", siem_report.DEFAULT_REPORTS_DIR))
        index_file = Path(index_path or REPORTS_INDEX_DEFAULT)
        if not index_file.is_file():
            return {}
        entry: Optional[Dict[str, Any]] = None
        for line in index_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                cand = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(cand, dict) and cand.get("report_id") == report_id:
                entry = cand  # last completed write wins
        if not entry or not isinstance(entry, dict):
            return {}
        if (
            entry.get("analysis_status") != "completed"
            or entry.get("report_status") != "completed"
        ):
            return {}
        reports_root = reports_dir.resolve()
        result: Dict[str, bytes] = {}
        for fmt in ARTIFACT_FORMATS:
            rel = entry.get(f"{fmt}_path")
            if not rel:
                continue
            candidate = (reports_dir / rel).resolve()
            if reports_root not in candidate.parents:
                continue
            if not candidate.is_file() or candidate.suffix.lower() != ARTIFACT_EXT[fmt]:
                continue
            size = candidate.stat().st_size
            if size <= 0 or size > REPORT_ATTACHMENT_MAX_BYTES:
                continue
            valid, _errors = _validate_artifact(fmt, candidate)
            if valid != "valid":
                continue  # corrupt artifact: send the rest, never claim completeness
            result[fmt] = candidate.read_bytes()
        # Read-only fallback: when a legacy index row does not reference an
        # artifact (rows written before pdf/html persistence existed), resolve
        # the persisted canonical artifact by the naming contract instead.
        # The same containment and _validate_artifact checks apply; nothing is
        # written and the index is never modified.
        if any(fmt not in result for fmt in ARTIFACT_FORMATS):
            try:
                import siem_artifact_names as _names
                json_rel = str(entry.get("json_path") or "").replace("\\", "/")
                day = json_rel.split("/", 1)[0] if "/" in json_rel else ""
                rule_name = str(entry.get("rule_name") or "")
                alert_id = str(entry.get("alert_id") or "")
                base = _names.canonical_artifact_basename(rule_name, alert_id) if (day and rule_name and alert_id) else None
                if base:
                    for fmt in ARTIFACT_FORMATS:
                        if fmt in result:
                            continue
                        rel = f"{day}/{base}{ARTIFACT_EXT[fmt]}"
                        candidate = (reports_dir / rel).resolve()
                        if reports_root not in candidate.parents:
                            continue
                        if not candidate.is_file() or candidate.suffix.lower() != ARTIFACT_EXT[fmt]:
                            continue
                        size = candidate.stat().st_size
                        if size <= 0 or size > REPORT_ATTACHMENT_MAX_BYTES:
                            continue
                        valid, _errors = _validate_artifact(fmt, candidate)
                        if valid != "valid":
                            continue
                        result[fmt] = candidate.read_bytes()
            except Exception:
                pass
        return result
    except Exception:  # noqa: BLE001 - attachment is best-effort, never blocks
        return {}

class EmailAdapter:
    channel = "email"

    def __init__(self, config: NotifyConfig, transport: Optional[Callable[..., Dict[str, Any]]] = None) -> None:
        self.config = config
        self._transport = transport

    def configured(self) -> bool:
        return bool(
            self.config.email_enabled
            and self.config.smtp_host
            and self.config.smtp_username
            and self.config.smtp_password
            and self.config.smtp_from
        )

    def send(self, event: NotificationEvent, recipient: Recipient, *, mode: str = "production") -> DeliveryResult:
        if not self.configured():
            return DeliveryResult(
                status="skipped_not_configured",
                channel=self.channel,
                recipient_id=recipient.id,
                error="SMTP is not configured (SMTP_HOST/USERNAME/PASSWORD/FROM or EMAIL_ENABLED)",
            )
        if not recipient.email:
            return DeliveryResult(
                status="skipped_no_contact",
                channel=self.channel,
                recipient_id=recipient.id,
                error="recipient has no email address",
            )
        subject, body = render_email(event, recipient, mode=mode)
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = self.config.smtp_from
        message["To"] = recipient.email
        message["Date"] = formatdate(localtime=True)
        message["Message-ID"] = make_msgid(domain="siem.local")
        message.set_content(body)
        if event.report_id:
            # Sprint 3 P1-E: email now prepares the same five artifacts as the
            # Telegram path, with the correct MIME type and canonical filename
            # for each. Fail-closed: missing/invalid artifacts are simply not
            # attached; no invented names; no real network send.
            from siem_artifact_manifest import ARTIFACT_FORMATS, ARTIFACT_MIME

            attachments = _report_attachments_bytes(event.report_id)
            for fmt in ARTIFACT_FORMATS:
                attachment = attachments.get(fmt)
                if not attachment:
                    continue
                try:
                    from siem_artifact_names import artifact_filename

                    attachment_name = artifact_filename(event.rule_name, event.alert_id, fmt)
                except Exception:  # never invent a filename; skip this artifact
                    continue
                if not attachment_name:
                    continue
                mime_main, _, mime_sub = ARTIFACT_MIME[fmt].split(";", 1)[0].partition("/")
                message.add_attachment(
                    attachment,
                    maintype=mime_main or "application",
                    subtype=mime_sub or "octet-stream",
                    filename=attachment_name,
                )
        try:
            if self._transport is not None:
                provider = self._transport(message, recipient.email)
            else:
                provider = self._send_smtp(message, recipient.email)
        except smtplib.SMTPAuthenticationError as exc:
            return DeliveryResult(
                status="failed_permanent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=redact_secret(f"SMTP authentication failed: {exc}"),
                subject=subject,
                message_preview=_preview(body),
            )
        except smtplib.SMTPRecipientsRefused as exc:
            return DeliveryResult(
                status="failed_permanent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=redact_secret(f"recipient refused: {exc}"),
                subject=subject,
                message_preview=_preview(body),
            )
        except smtplib.SMTPSenderRefused as exc:
            return DeliveryResult(
                status="failed_permanent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=redact_secret(f"sender refused: {exc}"),
                subject=subject,
                message_preview=_preview(body),
            )
        except smtplib.SMTPDataError as exc:
            code = getattr(exc, "smtp_code", None)
            status = "failed_retryable" if code and 400 <= int(code) < 500 else "failed_permanent"
            return DeliveryResult(
                status=status,
                channel=self.channel,
                recipient_id=recipient.id,
                error=redact_secret(f"SMTP data error: {exc}"),
                provider_status=code,
                subject=subject,
                message_preview=_preview(body),
            )
        except (
            smtplib.SMTPServerDisconnected,
            smtplib.SMTPConnectError,
            smtplib.SMTPHeloError,
            TimeoutError,
            ConnectionError,
            OSError,
        ) as exc:
            return DeliveryResult(
                status="failed_retryable",
                channel=self.channel,
                recipient_id=recipient.id,
                error=redact_secret(f"{type(exc).__name__}: {exc}"),
                subject=subject,
                message_preview=_preview(body),
            )
        except smtplib.SMTPException as exc:
            return DeliveryResult(
                status="failed_retryable",
                channel=self.channel,
                recipient_id=recipient.id,
                error=redact_secret(f"SMTP error: {exc}"),
                subject=subject,
                message_preview=_preview(body),
            )
        refused = (provider or {}).get("refused_recipients") or []
        if refused:
            return DeliveryResult(
                status="failed_permanent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=f"recipient refused by provider: {refused}",
                provider_status=refused,
                subject=subject,
                message_preview=_preview(body),
            )
        return DeliveryResult(
            status="sent",
            channel=self.channel,
            recipient_id=recipient.id,
            provider_status=(provider or {}).get("code"),
            subject=subject,
            message_preview=_preview(body),
        )

    def _send_smtp(self, message: EmailMessage, recipient_email: str) -> Dict[str, Any]:
        host = self.config.smtp_host
        port = self.config.smtp_port
        if port == 465:
            server: smtplib.SMTP = smtplib.SMTP_SSL(
                host, port, timeout=self.config.timeout, context=ssl.create_default_context()
            )
        else:
            server = smtplib.SMTP(host, port, timeout=self.config.timeout)
            server.ehlo()
            if self.config.smtp_starttls:
                server.starttls(context=ssl.create_default_context())
                server.ehlo()
        try:
            server.login(self.config.smtp_username, self.config.smtp_password)
            refused = server.send_message(message, from_addr=self.config.smtp_from, to_addrs=[recipient_email])
        finally:
            try:
                server.quit()
            except (smtplib.SMTPException, OSError):
                pass
        return {"refused_recipients": list((refused or {}).keys()), "code": None}


def smtp_selftest(
    config: NotifyConfig,
    *,
    to_override: Optional[str] = None,
    journal_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Operator-initiated REAL email self-test to the owner's own address.

    Sends one clearly-labeled message through the configured SMTP adapter and
    records the attempt in the delivery journal. Never logs credentials.
    Returns a dict with "status" in {sent, failed_retryable, not_configured,
    invalid_target}.
    """
    adapter = EmailAdapter(config)
    if not adapter.configured():
        return {
            "status": "not_configured",
            "detail": (
                "SMTP is not configured; run setup_smtp_credentials.ps1 "
                "or set SMTP_HOST/USERNAME/PASSWORD/FROM first"
            ),
        }
    target = to_override or ""
    if not target:
        stored = _load_smtp_file(
            Path(os.environ.get("SMTP_CONFIG_FILE", DEFAULT_SMTP_CONFIG_FILE))
        )
        target = stored.get("selftest_recipient", "") or config.smtp_from
    if not EMAIL_RE.match(target):
        return {
            "status": "invalid_target",
            "detail": "self-test target must be one valid email address (--to owner@example.com)",
        }

    timestamp = utc_now()
    message = EmailMessage()
    message["From"] = config.smtp_from
    message["To"] = target
    message["Subject"] = "[Cyber Shield SIEM] SMTP self-test (operator initiated)"
    message.set_content(
        "Real SMTP self-test from Cyber Shield SIEM.\n"
        f"Sent at: {timestamp}\n"
        f"Host: {config.smtp_host}:{config.smtp_port}\n"
        "If you can read this message, SMTP delivery works.\n"
        "No credentials or sensitive data are included."
    )
    try:
        provider = adapter._send_smtp(message, target)
        if provider.get("refused_recipients"):
            status = "failed_retryable"
            error = f"recipient refused by provider: {provider['refused_recipients']}"
        else:
            status = "sent"
            error = None
    except smtplib.SMTPException as exc:
        status = "failed_retryable"
        provider = {}
        error = redact_secret(str(exc))
    except OSError as exc:
        status = "failed_retryable"
        provider = {}
        error = redact_secret(str(exc))
    entry = {
        "schema_version": SCHEMA_VERSION,
        "ts": timestamp,
        "event": "smtp_selftest",
        "alert_id": "smtp-selftest",
        "recipient_id": "selftest",
        "channel": "email",
        "mode": "operator-selftest",
        "status": status,
        "to": target,
        "host": config.smtp_host,
        "port": config.smtp_port,
        "provider": provider,
        "error": error,
    }
    append_journal(Path(journal_path or config.journal_path), entry)
    return {"status": status, "to": target, "error": error}


def _urllib_transport(url: str, payload: Any, headers: Dict[str, str], timeout: int,
                      *, ipv4_only: bool = False) -> Tuple[int, Any]:
    """The one HTTP transport for DEPI SIEM.

    Two payload kinds are accepted:

    * a ``dict`` — encoded as a JSON body with ``Content-Type:
      application/json`` (the message path);
    * ``bytes`` — sent as-is, i.e. a pre-built multipart body (the document
      path, which already carries its own ``Content-Type:
      multipart/form-data; boundary=…`` header).

    Nothing else is accepted; passing any other payload type is a caller
    error and raises before any network I/O.  Before this fix the function
    blindly ran ``json.dumps`` on whatever it was given, so the document path
    raised ``TypeError`` in front of every multipart upload.

    ``ipv4_only=True`` (Telegram destinations only) routes the connection
    through the IPv4-pinned opener in :mod:`siem_telegram_net`. IPv6 is never
    globally disabled; TLS verification and SNI are unchanged; every other
    channel (email/SMS/WhatsApp) keeps the default path.
    """
    if isinstance(payload, dict):
        data = json.dumps(payload).encode("utf-8")
    elif isinstance(payload, (bytes, bytearray)):
        data = bytes(payload)
    else:
        raise TypeError(
            f"the transport only accepts dict payloads (JSON messages) or "
            f"bytes payloads (pre-built multipart documents); got {type(payload).__name__}"
        )
    request = urllib.request.Request(url, data=data, method="POST", headers=headers)
    try:
        if ipv4_only:
            import siem_telegram_net as _tg_net

            response_cm = _tg_net.telegram_urlopen(request, timeout=timeout)
        else:
            response_cm = urllib.request.urlopen(request, timeout=timeout)
        with response_cm as response:
            raw = response.read().decode("utf-8", errors="replace")
            try:
                return response.status, json.loads(raw)
            except json.JSONDecodeError:
                return response.status, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, raw
    except urllib.error.URLError as exc:
        # Connection phase: urllib wraps connection establishment and the
        # request write in URLError, so a refused connection, an unresolvable
        # name, a failed TLS handshake or a connect timeout all arrive here.
        # The classification is safe to retry because the provider processes
        # nothing until it has received a complete, framed HTTP request.
        _log_transport_class(exc)
        raise ConnectionError(f"connection failed: {exc}") from exc
    except http.client.HTTPException as exc:
        # Response phase: the request was written and the answer was lost.
        raise AmbiguousDeliveryError(
            f"delivery outcome unknown (the request may have been accepted): {exc}"
        ) from exc
    except (TimeoutError, socket.timeout) as exc:
        # Response phase: a read timeout after the request was written.
        raise AmbiguousDeliveryError(
            f"delivery outcome unknown (the request may have been accepted): {exc}"
        ) from exc
    except OSError as exc:
        # Response phase: a reset or a broken pipe after the request was
        # written.
        raise AmbiguousDeliveryError(
            f"delivery outcome unknown (the request may have been accepted): {exc}"
        ) from exc


def _log_transport_class(exc: BaseException) -> None:
    """Log a coarse, secret-free transport failure class for diagnostics."""
    try:
        import siem_telegram_net as _tg_net

        logging.warning("telegram transport failure class=%s reason=%s",
                        _tg_net.classify_urllib_error(exc), _tg_net._reason(exc))
    except Exception:
        _log_safe = logging.getLogger(__name__)
        _log_safe.warning("telegram transport failure class=network")


def _preferred_language(config: NotifyConfig, recipient: Recipient) -> Optional[str]:
    """Deprecated: alert notifications are English-only by owner requirement.

    Retained only for API compatibility; always returns English.
    """
    return "en"


class TelegramAdapter:
    channel = "telegram"

    def __init__(
        self,
        config: NotifyConfig,
        transport: Optional[Callable[[str, Dict[str, Any], Dict[str, str], int], Tuple[int, Any]]] = None,
    ) -> None:
        self.config = config
        if transport is None:
            self._transport = _urllib_transport
            # Telegram destinations only: pin to IPv4 (every unrelated channel keeps the default family)
            self._telegram_kwargs: Dict[str, Any] = {"ipv4_only": True}
        else:
            # Injected test transports keep the historical 4-arg contract.
            self._transport = transport
            self._telegram_kwargs = {}

    def configured(self) -> bool:
        return bool(self.config.telegram_token)

    def chat_id_for(self, recipient: Recipient) -> Optional[str]:
        try:
            registered = load_registrations(self.config.registrations_path)
        except ConfigError:
            return None
        for user_id, meta in registered.get("approved", {}).items():
            if isinstance(meta, dict) and meta.get("recipient_id") == recipient.id:
                return str(user_id)
        return None

    def recipient_language(self, recipient: Recipient) -> Optional[str]:
        """Deprecated: alert notifications are English-only by owner requirement.

        Retained for API compatibility; always returns English.
        """
        return "en"

    def send(self, event: NotificationEvent, recipient: Recipient, *, mode: str = "production") -> DeliveryResult:
        if not self.configured():
            return DeliveryResult(
                status="skipped_not_configured",
                channel=self.channel,
                recipient_id=recipient.id,
                error="TELEGRAM_BOT_TOKEN is not set",
            )
        chat_id = self.chat_id_for(recipient)
        if not chat_id:
            return DeliveryResult(
                status="skipped_not_configured",
                channel=self.channel,
                recipient_id=recipient.id,
                error="recipient is not registered with the Telegram bot (see registration flow)",
            )
        esc = html.escape
        # English-only detailed seven-section composer (owner requirement).
        text = render_telegram_html(event, mode=mode, language="en")
        # Telegram's HTML parse mode refuses any tag outside its closed set
        # with HTTP 400; a body refused that way can never be delivered.
        # The offending tag is neutralised here (the visible text is
        # preserved), so a rendering slip can never cost the owner an alert.
        text, repaired_tags = siem_telegram_html.sanitize(text)
        if repaired_tags:
            logging.warning(
                "neutralised unsupported Telegram HTML tag(s) %s in the alert body "
                "for alert %s",
                ",".join(repaired_tags), event.alert_id,
            )
        import siem_reporting_upgrade_render as _upgrade_render
        try:
            parts = _upgrade_render.split_telegram_message(
                text, _upgrade_render.TELEGRAM_SPLIT_LIMIT,
                alert_id=event.alert_id,
            )
        except Exception as exc:
            return DeliveryResult(
                status="failed_permanent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=f"message split failed: {exc}",
                message_preview=_preview(text),
            )
        nparts = len(parts)
        # De-duplicate parts that already reached the owner before sending
        # any new part.  A retried notification must never duplicate a part.
        try:
            idem = event.idempotency_key(recipient.id, self.channel)
            already_sent = load_sent_parts(self.config.journal_path, idem)
        except Exception:
            idem = None
            already_sent = {}
        url = f"{self.config.telegram_api_base.rstrip('/')}/bot{self.config.telegram_token}/sendMessage"
        headers = {"Content-Type": "application/json"}
        message_ids: List[Any] = []
        failure: Optional[DeliveryResult] = None
        for index, part in enumerate(parts, 1):
            prior = already_sent.get(str(index))
            if prior is not None:
                message_ids.append(prior)
                continue
            part_result = self._send_part(
                url,
                {"chat_id": chat_id, "text": part,
                 "parse_mode": "HTML", "disable_web_page_preview": True},
                headers, event, recipient,
                index=index, parts_total=nparts, idem=idem,
            )
            if part_result.status == "sent":
                message_ids.append(part_result.message_id)
            else:
                message_ids.append(None)
                failure = part_result
                break
        if failure is not None:
            failure.channel = self.channel
            failure.recipient_id = recipient.id
            delivered_ids = [mid for mid in message_ids if mid is not None]
            if delivered_ids:
                failure.message_id = delivered_ids[0]
                base = failure.provider_status if isinstance(failure.provider_status, dict) else {"provider": failure.provider_status}
                failure.provider_status = {**base, "message_ids": delivered_ids, "parts": nparts}
                failure.message_preview = _preview(parts[0])
            return failure
        return DeliveryResult(
            status="sent",
            channel=self.channel,
            recipient_id=recipient.id,
            error=None,
            provider_status={"http": 200, "message_id": message_ids[0] if message_ids else None,
                             "message_ids": message_ids, "parts": nparts},
            message_id=message_ids[0] if message_ids else None,
            message_preview=_preview(parts[0]) if parts else "",
        )

    def _send_part(
        self,
        url: str,
        payload: Dict[str, Any],
        headers: Dict[str, str],
        event: NotificationEvent,
        recipient: Recipient,
        *,
        index: int,
        parts_total: int,
        idem: Optional[str],
    ) -> "DeliveryResult":
        part_label = f"ALERT NOTIFICATION — PART {index}/{parts_total}" if parts_total > 1 else "ALERT NOTIFICATION"
        preview = _preview(payload.get("text", ""))

        def _part_fail(exc: Exception) -> "DeliveryResult":
            if isinstance(exc, AmbiguousDeliveryError):
                status = "failed_ambiguous"
                error = redact_secret(f"ambiguous: {exc}")
            else:
                status = "failed_retryable"
                error = redact_secret(f"{type(exc).__name__}: {exc}")
            append_part_journal(self.config.journal_path, idem=idem, event=event,
                                index=index, parts_total=parts_total,
                                message_id=None, status=status, error=error,
                                recipient_id=recipient.id, recipient_name=recipient.name)
            return DeliveryResult(status=status, channel=self.channel,
                                  recipient_id=recipient.id, error=error,
                                  message_preview=preview)

        try:
            status_code, parsed = self._transport(
                url, payload, headers, self.config.timeout, **self._telegram_kwargs
            )
        except (AmbiguousDeliveryError, ConnectionError, TimeoutError, OSError) as exc:
            return _part_fail(exc)

        if _is_entity_parse_error(status_code, parsed):
            logging.warning(
                "Telegram rejected the markup of %s for alert %s; re-sending as plain text",
                part_label, event.alert_id,
            )
            plain_payload = dict(payload)
            plain_payload["text"] = siem_telegram_html.to_plain_text(payload["text"])
            plain_payload.pop("parse_mode", None)
            try:
                status_code, parsed = self._transport(
                    url, plain_payload, headers, self.config.timeout, **self._telegram_kwargs
                )
            except (AmbiguousDeliveryError, ConnectionError, TimeoutError, OSError) as exc:
                return _part_fail(exc)

        if status_code == 200 and isinstance(parsed, dict) and parsed.get("ok"):
            result = parsed.get("result") if isinstance(parsed.get("result"), dict) else {}
            message_id: Any = None
            if result.get("message_id") is not None:
                try:
                    message_id = int(result["message_id"])
                except (TypeError, ValueError):
                    message_id = result["message_id"]
            if message_id is None:
                append_part_journal(self.config.journal_path, idem=idem, event=event,
                                    index=index, parts_total=parts_total,
                                    message_id=None, status="failed_permanent",
                                    error="ok=true without a message id — delivery unconfirmed",
                                    recipient_id=recipient.id, recipient_name=recipient.name)
                return DeliveryResult(
                    status="failed_permanent",
                    channel=self.channel,
                    recipient_id=recipient.id,
                    error="Telegram returned ok=true without a message id; the delivery cannot be confirmed and is not recorded as sent",
                    provider_status={"http": 200, "message_id": None},
                    message_preview=preview,
                )
            append_part_journal(self.config.journal_path, idem=idem, event=event,
                                index=index, parts_total=parts_total,
                                message_id=message_id, status="sent", error=None,
                                recipient_id=recipient.id, recipient_name=recipient.name)
            try:
                record_alert_link(None, self.chat_id_for(recipient), message_id,
                                   event.alert_id, "notification" if parts_total == 1 else "notification_part")
            except Exception:
                pass
            return DeliveryResult(
                status="sent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=None,
                provider_status={"http": 200, "message_id": message_id,
                                    "part": index, "parts_total": parts_total},
                message_id=message_id,
                message_preview=preview,
            )
        if status_code == 429:
            retry_after = None
            if isinstance(parsed, dict):
                params = parsed.get("parameters") or {}
                retry_after = params.get("retry_after")
            error = f"rate limited (retry_after={retry_after})"
            status = "failed_retryable"
            provider: Any = {"http": 429, "retry_after": retry_after}
        elif status_code in (401, 404):
            error = f"Telegram rejected the bot token (HTTP {status_code})"
            status = "failed_permanent"
            provider = status_code
        elif status_code in (400, 403):
            description = str((parsed or {}).get("description", "")) if isinstance(parsed, dict) else ""
            error = redact_secret(f"HTTP {status_code}: {description}")
            status = "failed_permanent"
            provider = status_code
        elif 400 <= status_code < 500:
            description = str((parsed or {}).get("description", "")) if isinstance(parsed, dict) else ""
            error = redact_secret(f"HTTP {status_code}: {description}")
            status = "failed_permanent"
            provider = status_code
        else:
            error = f"Telegram API error HTTP {status_code}"
            status = "failed_retryable"
            provider = status_code
        append_part_journal(self.config.journal_path, idem=idem, event=event,
                            index=index, parts_total=parts_total,
                            message_id=None, status=status, error=error,
                            recipient_id=recipient.id, recipient_name=recipient.name)
        return DeliveryResult(
            status=status, channel=self.channel, recipient_id=recipient.id,
            error=error, provider_status=provider, message_preview=preview,
        )

    def send_document(
        self,
        event: NotificationEvent,
        recipient: Recipient,
        fmt: str,
        data: bytes,
        *,
        mode: str = "production",
    ) -> DeliveryResult:
        """Send one report artifact as a Telegram document via sendDocument.

        Validates the Telegram API response (ok=true + message_id present)
        before reporting success. One attempt only — no retry loop here; the
        caller decides whether to retry.
        """
        if not self.configured():
            return DeliveryResult(
                status="skipped_not_configured",
                channel=self.channel,
                recipient_id=recipient.id,
                error="TELEGRAM_BOT_TOKEN is not set",
            )
        chat_id = self.chat_id_for(recipient)
        if not chat_id:
            return DeliveryResult(
                status="skipped_not_configured",
                channel=self.channel,
                recipient_id=recipient.id,
                error="recipient is not registered with the Telegram bot",
            )
        if not data or not isinstance(data, (bytes, bytearray)):
            return DeliveryResult(
                status="failed_permanent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=f"attachment {fmt} is empty or invalid",
            )
        if len(data) > 20 * 1024 * 1024:
            return DeliveryResult(
                status="failed_permanent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=f"attachment {fmt} exceeds 20 MB limit",
            )
        import hashlib as _hashlib
        import secrets as _secrets

        boundary = "----CyberShieldDocBoundary" + _secrets.token_hex(16)
        lines: List[bytes] = []

        def field(name: str, value: Any) -> None:
            lines.append(f"--{boundary}".encode("ascii"))
            lines.append(f'Content-Disposition: form-data; name="{name}"'.encode("ascii"))
            lines.append(b"")
            lines.append(str(value).encode("utf-8"))
            lines.append(b"")

        from siem_artifact_manifest import ARTIFACT_EXT, ARTIFACT_MIME

        ext = ARTIFACT_EXT.get(fmt, ".bin")
        from siem_artifact_names import ArtifactNamingError, artifact_filename
        try:
            upload_name = artifact_filename(event.rule_name, event.alert_id, fmt)
        except ArtifactNamingError as exc:
            return DeliveryResult(
                status="failed_permanent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=f"document {fmt} cannot be named canonically: {exc}",
                message_preview=f"document {fmt}",
            )
        field("chat_id", chat_id)
        caption = f"{fmt.upper()} report — alert {str(event.alert_id)[:24]} ({event.rule_name or 'detection'})"
        field("caption", caption[:1024])
        lines.append(f"--{boundary}".encode("ascii"))
        lines.append(
            f'Content-Disposition: form-data; name="document"; filename="{upload_name}"'.encode(
                "utf-8"
            )
        )
        content_type = ARTIFACT_MIME.get(fmt, "application/octet-stream")
        lines.append(f"Content-Type: {content_type}".encode("utf-8"))
        lines.append(b"")
        lines.append(bytes(data))
        lines.append(b"")
        lines.append(f"--{boundary}--".encode("ascii"))
        lines.append(b"")
        body = b"\r\n".join(lines)
        headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
        url = f"{self.config.telegram_api_base.rstrip('/')}/bot{self.config.telegram_token}/sendDocument"
        try:
            status_code, parsed = self._transport(url, body, headers, self.config.timeout, **self._telegram_kwargs)
        except AmbiguousDeliveryError as exc:
            # The upload may already have been accepted by the provider, so
            # the outcome is unknown: it is NEVER retried (a retry could
            # deliver the document twice).
            return DeliveryResult(
                status="failed_ambiguous",
                channel=self.channel,
                recipient_id=recipient.id,
                error=redact_secret(f"document {fmt} ambiguous: {exc}"),
                message_preview=f"document {fmt}",
            )
        except (ConnectionError, TimeoutError, OSError) as exc:
            return DeliveryResult(
                status="failed_retryable",
                channel=self.channel,
                recipient_id=recipient.id,
                error=f"document {fmt} network: {type(exc).__name__}: {exc}",
            )
        if status_code == 200 and isinstance(parsed, dict) and parsed.get("ok"):
            result = parsed.get("result") if isinstance(parsed.get("result"), dict) else {}
            message_id = None
            if result.get("message_id") is not None:
                try:
                    message_id = int(result["message_id"])
                except (TypeError, ValueError):
                    message_id = result["message_id"]
            if message_id is None:
                return DeliveryResult(
                    status="failed_permanent",
                    channel=self.channel,
                    recipient_id=recipient.id,
                    error=f"document {fmt}: Telegram accepted but no message_id returned",
                )
            doc = result.get("document") if isinstance(result.get("document"), dict) else {}
            return DeliveryResult(
                status="sent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=None,
                provider_status={
                    "http": 200,
                    "message_id": message_id,
                    "file_name": doc.get("file_name"),
                    "file_size": doc.get("file_size"),
                    "sha256": _hashlib.sha256(bytes(data)).hexdigest(),
                },
                message_id=message_id,
                message_preview=f"document {fmt} ({len(data)} bytes)",
            )
        if status_code == 429:
            retry_after = None
            if isinstance(parsed, dict):
                params = parsed.get("parameters") or {}
                retry_after = params.get("retry_after")
            return DeliveryResult(
                status="failed_retryable",
                channel=self.channel,
                recipient_id=recipient.id,
                error=f"document {fmt} rate limited (retry_after={retry_after})",
                provider_status={"http": status_code, "retry_after": retry_after},
                message_preview=f"document {fmt}",
            )
        if status_code in (401, 404):
            return DeliveryResult(
                status="failed_permanent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=f"Telegram rejected the bot token (HTTP {status_code})",
                provider_status=status_code,
                message_preview=f"document {fmt}",
            )
        if status_code in (400, 403):
            description = ""
            if isinstance(parsed, dict):
                description = str(parsed.get("description") or "")
            return DeliveryResult(
                status="failed_permanent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=redact_secret(f"document {fmt} HTTP {status_code}: {description}"),
                provider_status=status_code,
                message_preview=f"document {fmt}",
            )
        if 400 <= status_code < 500:
            # Every remaining 4xx is a deterministic client error: the same
            # document will always be refused, so retrying it is pointless.
            # A 408 (Request Timeout) belongs here as well.
            description = ""
            if isinstance(parsed, dict):
                description = str(parsed.get("description") or "")
            return DeliveryResult(
                status="failed_permanent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=redact_secret(f"document {fmt} HTTP {status_code}: {description}"),
                provider_status=status_code,
                message_preview=f"document {fmt}",
            )
        # 5xx (and any other server-side answer) is retryable.
        return DeliveryResult(
            status="failed_retryable",
            channel=self.channel,
            recipient_id=recipient.id,
            error=f"document {fmt} Telegram API error HTTP {status_code}",
            provider_status=status_code,
            message_preview=f"document {fmt}",
        )


class SmsAdapter:
    """Provider-neutral SMS/WhatsApp adapter.

    ``SMS_PROVIDER=none`` (the default) records the message as not configured.
    ``SMS_PROVIDER=generic_http`` posts a JSON body to ``SMS_API_URL`` with the
    API key in ``SMS_API_KEY_HEADER``.  No paid provider is enabled by default;
    activation requires explicit operator approval and configuration.
    """

    channel = "sms"

    def __init__(
        self,
        config: NotifyConfig,
        transport: Optional[Callable[[str, Dict[str, Any], Dict[str, str], int], Tuple[int, Any]]] = None,
    ) -> None:
        self.config = config
        self._transport = transport or _urllib_transport

    def configured(self) -> bool:
        return self.config.sms_provider not in ("", "none") and bool(self.config.sms_api_url)

    def send(self, event: NotificationEvent, recipient: Recipient, *, mode: str = "production") -> DeliveryResult:
        if self.config.sms_provider in ("", "none"):
            return DeliveryResult(
                status="skipped_not_configured",
                channel=self.channel,
                recipient_id=recipient.id,
                error="no SMS/WhatsApp provider approved and configured (SMS_PROVIDER=none)",
            )
        if self.config.sms_provider != "generic_http":
            return DeliveryResult(
                status="skipped_not_configured",
                channel=self.channel,
                recipient_id=recipient.id,
                error=f"unsupported SMS_PROVIDER '{self.config.sms_provider}'",
            )
        if not self.config.sms_api_url:
            return DeliveryResult(
                status="skipped_not_configured",
                channel=self.channel,
                recipient_id=recipient.id,
                error="SMS_API_URL is not set",
            )
        if not recipient.phone:
            return DeliveryResult(
                status="skipped_no_contact",
                channel=self.channel,
                recipient_id=recipient.id,
                error="recipient has no phone number",
            )
        text = render_sms(event)
        if mode == "test":
            text = "[TEST] " + text
        payload = {"to": recipient.phone, "text": text, "sender_id": "SIEM"}
        headers = {"Content-Type": "application/json"}
        if self.config.sms_api_key:
            headers[self.config.sms_api_key_header] = (
                f"Bearer {self.config.sms_api_key}"
                if self.config.sms_api_key_header.lower() == "authorization"
                and not self.config.sms_api_key.lower().startswith("bearer ")
                else self.config.sms_api_key
            )
        try:
            status_code, parsed = self._transport(
                self.config.sms_api_url, payload, headers, self.config.timeout
            )
        except (ConnectionError, TimeoutError, OSError) as exc:
            return DeliveryResult(
                status="failed_retryable",
                channel=self.channel,
                recipient_id=recipient.id,
                error=redact_secret(f"{type(exc).__name__}: {exc}"),
                message_preview=_preview(text),
            )
        if 200 <= int(status_code) < 300:
            return DeliveryResult(
                status="sent",
                channel=self.channel,
                recipient_id=recipient.id,
                provider_status=status_code,
                message_preview=_preview(text),
            )
        if int(status_code) == 429 or int(status_code) >= 500:
            return DeliveryResult(
                status="failed_retryable",
                channel=self.channel,
                recipient_id=recipient.id,
                error=f"provider HTTP {status_code}",
                provider_status=status_code,
                message_preview=_preview(text),
            )
        return DeliveryResult(
            status="failed_permanent",
            channel=self.channel,
            recipient_id=recipient.id,
            error=f"provider HTTP {status_code}",
            provider_status=status_code,
            message_preview=_preview(text),
        )


class WhatsappAdapter:
    """WhatsApp adapter for the WhatsApp Business Cloud API style.

    Provider-independent contract used by the tests:
    * POST ``{api_base}/{api_version}/{phone_number_id}/messages`` with
      ``Authorization: Bearer <token>``, ``messaging_product=whatsapp``,
      ``to=<phone>``, ``type=text``, ``text.body=<plain text>``.
    * 2xx WITHOUT a provider message id is treated as ambiguous -> retryable
      (the provider may still have delivered; the journal records that).
    * 401/403 -> ``failed_permanent``; 429/5xx/network -> ``failed_retryable``.
    Activation requires the operator to store credentials explicitly; the
    channel stays disabled (skipped_not_configured) otherwise.
    """

    channel = "whatsapp"

    def __init__(
        self,
        config: NotifyConfig,
        transport: Optional[Callable[[str, Dict[str, Any], Dict[str, str], int], Tuple[int, Any]]] = None,
    ) -> None:
        self.config = config
        self._transport = transport or _urllib_transport

    def configured(self) -> bool:
        return bool(self.config.whatsapp_phone_number_id and self.config.whatsapp_api_token)

    def send(self, event: NotificationEvent, recipient: Recipient, *, mode: str = "production") -> DeliveryResult:
        if not self.configured():
            return DeliveryResult(
                status="skipped_not_configured",
                channel=self.channel,
                recipient_id=recipient.id,
                error="WHATSAPP_PHONE_NUMBER_ID/WHATSAPP_API_TOKEN not configured",
            )
        if not recipient.phone:
            return DeliveryResult(
                status="skipped_no_contact",
                channel=self.channel,
                recipient_id=recipient.id,
                error="recipient has no phone number",
            )
        text = render_sms(event)
        if mode == "test":
            text = "[TEST] " + text
        url = (
            f"{self.config.whatsapp_api_base.rstrip('/')}/"
            f"{self.config.whatsapp_api_version}/{self.config.whatsapp_phone_number_id}/messages"
        )
        payload = {
            "messaging_product": "whatsapp",
            "to": recipient.phone,
            "type": "text",
            "text": {"body": text, "preview_url": False},
        }
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.config.whatsapp_api_token}",
        }
        try:
            status_code, parsed = self._transport(
                url, payload, headers, self.config.timeout
            )
        except (ConnectionError, TimeoutError, OSError) as exc:
            return DeliveryResult(
                status="failed_retryable",
                channel=self.channel,
                recipient_id=recipient.id,
                error=redact_secret(f"{type(exc).__name__}: {exc}"),
                message_preview=_preview(text),
            )
        if 200 <= int(status_code) < 300:
            message_id = None
            if isinstance(parsed, dict):
                try:
                    message_id = parsed["messages"][0].get("id")
                except (KeyError, IndexError, TypeError, AttributeError):
                    message_id = None
            if message_id:
                return DeliveryResult(
                    status="sent",
                    channel=self.channel,
                    recipient_id=recipient.id,
                    provider_status={"http": status_code, "message_id": message_id},
                    message_preview=_preview(text),
                )
            return DeliveryResult(
                status="failed_retryable",
                channel=self.channel,
                recipient_id=recipient.id,
                error="provider accepted the request but returned no message id",
                provider_status={"http": status_code, "message_id": None},
                message_preview=_preview(text),
            )
        if int(status_code) in (401, 403):
            return DeliveryResult(
                status="failed_permanent",
                channel=self.channel,
                recipient_id=recipient.id,
                error=f"WhatsApp rejected the credentials (HTTP {status_code})",
                provider_status=status_code,
                message_preview=_preview(text),
            )
        if int(status_code) == 429 or int(status_code) >= 500:
            return DeliveryResult(
                status="failed_retryable",
                channel=self.channel,
                recipient_id=recipient.id,
                error=f"provider HTTP {status_code}",
                provider_status=status_code,
                message_preview=_preview(text),
            )
        return DeliveryResult(
            status="failed_permanent",
            channel=self.channel,
            recipient_id=recipient.id,
            error=f"provider HTTP {status_code}",
            provider_status=status_code,
            message_preview=_preview(text),
        )


# --------------------------------------------------------------------------- #
# Registration store (written by the Telegram bot, read here)
# --------------------------------------------------------------------------- #


def load_registrations(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {"schema_version": SCHEMA_VERSION, "approved": {}, "pending": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"registrations file is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("registrations file must be a JSON object")
    data.setdefault("schema_version", SCHEMA_VERSION)
    data.setdefault("approved", {})
    data.setdefault("pending", {})
    return data


# --------------------------------------------------------------------------- #
# Orchestrator
# --------------------------------------------------------------------------- #


class BurstCircuitBreaker:
    """Per-recipient outbound rate limiter.

    Prevents uncontrolled notification fan-out if the delivery gate ever
    misfires again (2026-11-17 incident: ~5,700 messages over two days from
    a high-rate natural event source, ~6–7 messages per completed alert).
    The limiter is per (recipient, channel) and per rolling minute and per
    rolling calendar day; when the cap is reached the result is parked as
    ``circuit_open`` — visible in the journal, never silently dropped — and
    the job is preserved for owner review.

    Defaults deliberately preserve current production behavior for the
    owner's single registered recipient (60/min ≫ observed ~3/min; 2,000/day
    is below one 4698-heavy day but configurable via environment).
    """

    def __init__(self, max_per_min: int = 60, max_per_day: int = 2000, window_s: float = 60.0) -> None:
        self.max_per_min = max_per_min
        self.max_per_day = max_per_day
        self.window_s = window_s
        self._hits: Dict[str, List[float]] = {}
        self._day_counts: Dict[str, int] = {}

    def allow(self, key: str, now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        minute_hits = [t for t in self._hits.get(key, []) if now - t < self.window_s]
        day_count = self._day_counts.get(day, 0)
        if len(minute_hits) >= self.max_per_min or day_count >= self.max_per_day:
            return False
        minute_hits.append(now)
        self._hits[key] = minute_hits
        self._day_counts[day] = day_count + 1
        return True


class NotificationOrchestrator:
    def __init__(
        self,
        config: Optional[NotifyConfig] = None,
        *,
        recipients: Optional[List[Recipient]] = None,
        adapters: Optional[Dict[str, Any]] = None,
        journal_path: Optional[Path] = None,
    ) -> None:
        self.config = config or NotifyConfig.from_env()
        self.recipients = recipients if recipients is not None else load_recipients(
            self.config.recipients_path
        )
        self.adapters = adapters or {
            "email": EmailAdapter(self.config),
            "telegram": TelegramAdapter(self.config),
            "sms": SmsAdapter(self.config),
            "whatsapp": WhatsappAdapter(self.config),
        }
        self.journal_path = Path(journal_path or self.config.journal_path)
        self._breaker = BurstCircuitBreaker(
            max_per_min=int(getattr(self.config, "max_sends_per_min", 60)),
            max_per_day=int(getattr(self.config, "max_sends_per_day", 2000)),
        )

    # -- helpers ----------------------------------------------------------- #

    def _journal(self, **fields: Any) -> Dict[str, Any]:
        entry = {"schema_version": SCHEMA_VERSION, "ts": utc_now(), **fields}
        append_journal(self.journal_path, entry)
        return entry

    def _attempt_send(
        self,
        adapter: Any,
        event: NotificationEvent,
        recipient: Recipient,
        *,
        mode: str,
        key: str,
        retry: bool,
    ) -> DeliveryResult:
        attempts = self.config.max_attempts if retry else 1
        last: Optional[DeliveryResult] = None
        for attempt in range(1, attempts + 1):
            limit_key = f"{recipient.id}:{adapter.channel}"
            if not self._breaker.allow(limit_key):
                # Fan-out guard: park the job, journal as circuit_open,
                # never silently drop and never call the provider.
                result = DeliveryResult(
                    status="circuit_open",
                    channel=adapter.channel,
                    recipient_id=recipient.id,
                    error=(
                        f"rate limit reached for {limit_key} "
                        f"(max {self.config.max_sends_per_min}/min or "
                        f"{self.config.max_sends_per_day}/day); "
                        "job parked for owner review — not sent"
                    ),
                )
            else:
                result = adapter.send(event, recipient, mode=mode)
            if result.status == "sent" and mode == "test":
                result.status = "test_captured"
            part_info = result.provider_status if isinstance(result.provider_status, dict) else {}
            parts_total = part_info.get("parts") or 1
            part_message_ids = part_info.get("message_ids")
            if adapter.channel == "telegram" and result.status in ("sent", "test_captured"):
                try:
                    for _mid in (part_message_ids if isinstance(part_message_ids, list) else [result.message_id]):
                        if _mid is not None:
                            record_alert_link(None, adapter.chat_id_for(recipient), _mid,
                                              event.alert_id,
                                              "notification" if parts_total == 1 else "notification_part")
                except Exception:
                    pass
            append_journal(
                self.journal_path,
                {
                    "schema_version": SCHEMA_VERSION,
                    "ts": utc_now(),
                    "event": "attempt",
                    "idempotency_key": key,
                    "alert_id": event.alert_id,
                    "alert_uuid": event.alert_uuid,
                    "rule_name": event.rule_name,
                    "severity": event.severity,
                    "report_id": event.report_id or None,
                    "recipient_id": recipient.id,
                    "recipient_name": recipient.name,
                    "channel": adapter.channel,
                    "mode": mode,
                    "status": result.status,
                    "attempt": attempt,
                    "error": result.error,
                    "provider_status": result.provider_status,
                    "message_id": result.message_id,
                    "ambiguous": result.status in AMBIGUOUS_STATUSES,
                    # The orchestrator row is an AGGREGATE of the whole send,
                    # not a part of it. Per-part rows are written only by
                    # _send_part / append_part_journal. Stamping part=1 here
                    # double-counted part 1 for every telegram send (396
                    # duplicated journal groups since 2026-10-18). part=None
                    # keeps the aggregate visible to reconciliation without
                    # forging a part identity.
                    "part": None,
                    "parts_total": parts_total if adapter.channel == "telegram" else None,
                    "part_message_ids": part_message_ids,
                    "subject": result.subject,
                    "message_preview": result.message_preview,
                    "next_attempt_utc": (
                        next_retry_at(attempt) if result.status == "failed_retryable" else None
                    ),
                },
            )
            last = result
            if result.status != "failed_retryable":
                # An ambiguous outcome is never retried here: the message may
                # already have been delivered.
                break
            if attempt < attempts:
                time.sleep(self.config.effective_backoff(attempt))
        assert last is not None
        return last

    def _send_document_with_retry(
        self,
        adapter: Any,
        event: NotificationEvent,
        recipient: Recipient,
        fmt: str,
        data: bytes,
        *,
        mode: str,
        key: str,
    ) -> DeliveryResult:
        """Send one document with bounded retry for transient (429/network) failures.

        One bounded retry for 429 rate limits only. Returns the last result.
        """
        attempts = self.config.max_attempts
        last: Optional[DeliveryResult] = None
        for attempt in range(1, attempts + 1):
            result = adapter.send_document(event, recipient, fmt, data, mode=mode)
            if adapter.channel == "telegram" and result.status == "sent":
                try:
                    record_alert_link(None, adapter.chat_id_for(recipient), result.message_id,
                                      event.alert_id, "attachment", fmt)
                except Exception:
                    pass
            append_journal(
                self.journal_path,
                {
                    "schema_version": SCHEMA_VERSION,
                    "ts": utc_now(),
                    "event": "document_attempt",
                    "idempotency_key": key,
                    "alert_id": event.alert_id,
                    "alert_uuid": event.alert_uuid,
                    "rule_name": event.rule_name,
                    "severity": event.severity,
                    "report_id": event.report_id or None,
                    "recipient_id": recipient.id,
                    "recipient_name": recipient.name,
                    "channel": adapter.channel,
                    "mode": mode,
                    "status": result.status,
                    "attempt": attempt,
                    "error": result.error,
                    "attachment_format": fmt,
                    "attachment_bytes": len(data),
                    "provider_status": result.provider_status,
                    "message_id": result.message_id,
                    "ambiguous": result.status in AMBIGUOUS_STATUSES,
                    "message_preview": result.message_preview,
                    "next_attempt_utc": (
                        next_retry_at(attempt) if result.status == "failed_retryable" else None
                    ),
                },
            )
            last = result
            if result.status != "failed_retryable":
                # An ambiguous outcome is never retried here.
                break
            if attempt < attempts:
                time.sleep(self.config.effective_backoff(attempt))
        assert last is not None
        return last

    # -- public API -------------------------------------------------------- #

    def notify_record(
        self,
        record: Dict[str, Any],
        *,
        mode: Optional[str] = None,
        recipient_ids: Optional[Sequence[str]] = None,
        channels: Optional[Sequence[str]] = None,
        retry: bool = False,
        force: bool = False,
        count_skips: bool = True,
        require_valid_report: bool = False,
        hold_reason: str = "",
    ) -> Dict[str, Any]:
        event = build_event(record, self.config.kibana_url)
        effective_mode = (mode or self.config.mode).strip().lower()
        downgraded_from = None
        if effective_mode == "production" and not self.config.production_confirmed:
            downgraded_from = "production"
            effective_mode = "dry-run"
        if effective_mode == "real-telegram" and not self.config.real_telegram_confirmed:
            downgraded_from = "real-telegram"
            effective_mode = "dry-run"
        if effective_mode not in VALID_MODES:
            raise ConfigError(f"mode must be one of {VALID_MODES}")

        index = {} if force else load_journal_index(self.journal_path)
        selected_channels = [c for c in (channels or list(VALID_CHANNELS)) if c in VALID_CHANNELS]
        outcomes: List[Dict[str, Any]] = []
        counts: Dict[str, int] = {}

        def record_outcome(outcome: Dict[str, Any]) -> None:
            outcomes.append(outcome)
            status = outcome["status"]
            counts[status] = counts.get(status, 0) + 1

        for recipient in self.recipients:
            if recipient_ids and recipient.id not in recipient_ids:
                continue
            if not recipient.enabled:
                if count_skips:
                    record_outcome(
                        {
                            "recipient_id": recipient.id,
                            "channel": None,
                            "status": "skipped_recipient_disabled",
                        }
                    )
                continue
            if effective_mode == "test" and not recipient.test_target:
                # Keep the test-target guard, but never silently drop the recipient.
                # Callers opt in per-recipient in memory by passing an in-memory
                # copy with test_target=True; persisted recipients are never changed.
                self._journal(
                    event="attempt",
                    idempotency_key=event.idempotency_key(recipient.id, ""),
                    alert_id=event.alert_id,
                    alert_uuid=event.alert_uuid,
                    rule_name=event.rule_name,
                    severity=event.severity,
                    report_id=event.report_id or None,
                    recipient_id=recipient.id,
                    recipient_name=recipient.name,
                    channel=None,
                    mode=effective_mode,
                    status="skipped_test_target",
                    attempt=0,
                    error="mode='test' requires recipient.test_target=True (use a non-persistent in-memory copy for one authorized recipient)",
                )
                record_outcome(
                    {
                        "recipient_id": recipient.id,
                        "channel": None,
                        "status": "skipped_test_target",
                    }
                )
                continue
            for channel in selected_channels:
                key = event.idempotency_key(recipient.id, channel)
                prior = index.get(key)
                if prior and prior.get("status") in TERMINAL_STATUSES and not force:
                    if count_skips:
                        record_outcome(
                            {
                                "recipient_id": recipient.id,
                                "channel": channel,
                                "status": "skipped_already_delivered",
                                "prior_status": prior.get("status"),
                            }
                        )
                    continue
                if not recipient.channel_enabled(channel):
                    if count_skips:
                        record_outcome(
                            {
                                "recipient_id": recipient.id,
                                "channel": channel,
                                "status": "skipped_channel_disabled",
                            }
                        )
                    continue
                if event.severity_rank() < SEVERITY_RANK.get(self.config.min_severity, 1):
                    self._journal(
                        event="attempt",
                        idempotency_key=key,
                        alert_id=event.alert_id,
                        recipient_id=recipient.id,
                        recipient_name=recipient.name,
                        channel=channel,
                        mode=effective_mode,
                        report_id=event.report_id or None,
                        status="skipped_below_threshold",
                        attempt=0,
                        error=f"severity '{event.severity}' below threshold '{self.config.min_severity}'",
                    )
                    record_outcome(
                        {
                            "recipient_id": recipient.id,
                            "channel": channel,
                            "status": "skipped_below_threshold",
                        }
                    )
                    continue
                # Round 6 delivery gate: a degraded/unvalidated report never
                # leaves the pipeline as a completed-investigation message;
                # it is recorded for analyst review and stays replayable.
                if require_valid_report and not report_validated(record):
                    reason = (hold_reason or report_gate_status(record.get("report"))[1])[:300]
                    self._journal(
                        event="attempt",
                        idempotency_key=key,
                        alert_id=event.alert_id,
                        alert_uuid=event.alert_uuid,
                        rule_name=event.rule_name,
                        severity=event.severity,
                        report_id=event.report_id or None,
                        recipient_id=recipient.id,
                        recipient_name=recipient.name,
                        channel=channel,
                        mode=effective_mode,
                        status="needs_analyst_review",
                        attempt=0,
                        error=reason,
                    )
                    record_outcome(
                        {
                            "recipient_id": recipient.id,
                            "channel": channel,
                            "status": "needs_analyst_review",
                            "error": reason,
                        }
                    )
                    continue
                if effective_mode == "dry-run":
                    if channel == "email":
                        subject, body = render_email(event, recipient, mode="dry-run")
                    elif channel == "telegram":
                        subject, body = None, render_telegram_html(event, mode="dry-run", language=_preferred_language(self.config, recipient))
                    elif channel == "whatsapp":
                        subject, body = None, render_sms(event)
                    else:
                        subject, body = None, render_sms(event)
                    self._journal(
                        event="attempt",
                        idempotency_key=key,
                        alert_id=event.alert_id,
                        alert_uuid=event.alert_uuid,
                        rule_name=event.rule_name,
                        severity=event.severity,
                        report_id=event.report_id or None,
                        recipient_id=recipient.id,
                        recipient_name=recipient.name,
                        channel=channel,
                        mode="dry-run",
                        status="dry_run",
                        attempt=0,
                        subject=subject,
                        message_preview=_preview(body),
                    )
                    record_outcome(
                        {
                            "recipient_id": recipient.id,
                            "channel": channel,
                            "status": "dry_run",
                        }
                    )
                    continue
                adapter = self.adapters.get(channel)
                if adapter is None or not adapter.configured():
                    error = "adapter not configured"
                    if adapter is None:
                        error = f"no adapter for channel '{channel}'"
                    self._journal(
                        event="attempt",
                        idempotency_key=key,
                        alert_id=event.alert_id,
                        recipient_id=recipient.id,
                        recipient_name=recipient.name,
                        channel=channel,
                        mode=effective_mode,
                        report_id=event.report_id or None,
                        status="skipped_not_configured",
                        attempt=0,
                        error=error,
                    )
                    record_outcome(
                        {
                            "recipient_id": recipient.id,
                            "channel": channel,
                            "status": "skipped_not_configured",
                            "error": error,
                        }
                    )
                    continue
                result = self._attempt_send(
                    adapter,
                    event,
                    recipient,
                    mode=effective_mode,
                    key=key,
                    retry=retry,
                )
                record_outcome(
                    {
                        "recipient_id": recipient.id,
                        "channel": channel,
                        "status": result.status,
                        "error": result.error,
                    }
                )
                # --- Attach PDF + HTML + JSON + Markdown for every validated report ---
                if (
                    channel == "telegram"
                    and result.status in ("sent", "test_captured")
                    and event.report_id
                    and effective_mode != "dry-run"
                ):
                    from siem_artifact_manifest import ARTIFACT_FORMATS

                    attachments = _report_attachments_bytes(event.report_id)
                    for fmt in ARTIFACT_FORMATS:
                        data = attachments.get(fmt)
                        if not data:
                            continue
                        doc_result = self._send_document_with_retry(
                            adapter,
                            event,
                            recipient,
                            fmt,
                            data,
                            mode=effective_mode,
                            key=event.attachment_idempotency_key(recipient.id, channel, fmt),
                        )
                        record_outcome(
                            {
                                "recipient_id": recipient.id,
                                "channel": channel,
                                "status": doc_result.status,
                                "error": doc_result.error,
                                "attachment_format": fmt,
                                "attachment_bytes": len(data),
                                "attachment_sha256": (
                                    doc_result.provider_status.get("sha256")
                                    if isinstance(doc_result.provider_status, dict)
                                    else None
                                ),
                                "message_id": doc_result.message_id,
                                "part": 2 if doc_result.status == "sent" else None,
                                "parts_total": 5 if doc_result.status == "sent" else None,
                            }
                        )

        summary = {
            "schema_version": SCHEMA_VERSION,
            "ts": utc_now(),
            "event": "notification_batch",
            "alert_id": event.alert_id,
            "rule_name": event.rule_name,
            "severity": event.severity,
            "report_id": event.report_id or None,
            "mode": effective_mode,
            "downgraded_from": downgraded_from,
            "counts": counts,
            "outcomes": outcomes,
        }
        return summary

    def retry_failed(
        self,
        *,
        records_by_id: Dict[str, Dict[str, Any]],
        mode: Optional[str] = None,
        recipient_ids: Optional[Sequence[str]] = None,
        channels: Optional[Sequence[str]] = None,
        now: Optional[float] = None,
        respect_schedule: bool = False,
    ) -> List[Dict[str, Any]]:
        """Re-attempt deliveries that failed with a transient error.

        By default an explicit call retries immediately; the automatic
        background retry passes ``respect_schedule=True`` so the durable
        bounded-backoff schedule is honoured.

        The round-6 report gate is applied here exactly as on the first
        delivery attempt (``require_valid_report=True``).  The previous
        behaviour let a degraded report leave the pipeline on the replay
        path, which defeated the safety gate.
        """
        pending = pending_message_retries(
            self.journal_path, now=now, respect_schedule=respect_schedule
        )
        pending_alerts: List[str] = []
        for entry in pending:
            alert_id = str(entry.get("alert_id") or "")
            if alert_id and alert_id not in pending_alerts:
                pending_alerts.append(alert_id)
        results: List[Dict[str, Any]] = []
        for alert_id in pending_alerts:
            record = records_by_id.get(alert_id)
            if record is None:
                results.append(
                    {
                        "alert_id": alert_id,
                        "status": "skipped_no_source_record",
                        "error": "alert not found in the audit log; cannot rebuild the notification",
                    }
                )
                continue
            # Poller audit rows contain the original triage payload, while the
            # report metadata is persisted separately in report.index.jsonl.
            # Rebuild the exact alert's report linkage before applying the
            # same fail-closed gate used by the first send. Without this, every
            # retry reconstructed from the audit journal is held for analyst
            # review even when a completed report already exists.
            retry_record = dict(record)
            if not isinstance(retry_record.get("report"), dict) or not retry_record.get("report"):
                indexed_report = _report_for_alert(alert_id)
                if indexed_report.get("report_id"):
                    retry_record["report"] = indexed_report
            results.append(
                self.notify_record(
                    retry_record,
                    mode=mode,
                    recipient_ids=recipient_ids,
                    channels=channels,
                    retry=True,
                    count_skips=False,
                    require_valid_report=True,
                )
            )
        return results

    def retry_failed_attachments(
        self,
        *,
        records_by_id: Dict[str, Dict[str, Any]],
        mode: Optional[str] = None,
        now: Optional[float] = None,
        respect_schedule: bool = False,
    ) -> List[Dict[str, Any]]:
        """Re-send only the attachments that never made it to Telegram.

        The alert message itself is *not* re-sent: it already carries a
        terminal ``sent`` row, so a missing PDF never causes a duplicate
        alert message.
        """
        results: List[Dict[str, Any]] = []
        for pending in pending_attachment_retries(
            self.journal_path, now=now, respect_schedule=respect_schedule
        ):
            alert_id = str(pending.get("alert_id") or "")
            fmt = str(pending.get("attachment_format") or "")
            record = records_by_id.get(alert_id)
            if record is None:
                results.append({
                    "alert_id": alert_id,
                    "attachment_format": fmt,
                    "status": "skipped_no_source_record",
                    "error": "alert not found in the audit log; cannot rebuild the attachment",
                })
                continue
            event = build_event(record, self.config.kibana_url)
            recipient = self._recipient_by_id(str(pending.get("recipient_id") or ""))
            if recipient is None:
                results.append({
                    "alert_id": alert_id,
                    "attachment_format": fmt,
                    "status": "skipped_no_source_record",
                    "error": "recipient is no longer configured",
                })
                continue
            channel = str(pending.get("channel") or "telegram")
            adapter = self.adapters.get(channel)
            if adapter is None or not adapter.configured():
                results.append({
                    "alert_id": alert_id,
                    "attachment_format": fmt,
                    "status": "skipped_not_configured",
                    "error": f"channel '{channel}' is not configured",
                })
                continue
            attachments = _report_attachments_bytes(str(pending.get("report_id") or event.report_id or ""))
            data = attachments.get(fmt)
            if not data:
                results.append({
                    "alert_id": alert_id,
                    "attachment_format": fmt,
                    "status": "skipped_missing_artifact",
                    "error": "the report artifact is no longer available on disk",
                })
                continue
            effective_mode = (mode or self.config.mode).strip().lower()
            result = self._send_document_with_retry(
                adapter,
                event,
                recipient,
                fmt,
                data,
                mode=effective_mode,
                key=event.attachment_idempotency_key(recipient.id, channel, fmt),
            )
            results.append({
                "alert_id": alert_id,
                "attachment_format": fmt,
                "status": result.status,
                "message_id": result.message_id,
                "error": result.error,
            })
        return results

    def _recipient_by_id(self, recipient_id: str) -> Optional[Recipient]:
        for recipient in self.recipients:
            if recipient.id == recipient_id:
                return recipient
        return None

    def summary_report(self) -> Dict[str, Any]:
        index = load_journal_index(self.journal_path)
        per_key = []
        counts: Dict[str, int] = {}
        for key, entry in sorted(index.items()):
            status = str(entry.get("status"))
            counts[status] = counts.get(status, 0) + 1
            per_key.append(
                {
                    "idempotency_key": key,
                    "alert_id": entry.get("alert_id"),
                    "report_id": entry.get("report_id"),
                    "recipient_id": entry.get("recipient_id"),
                    "channel": entry.get("channel"),
                    "status": status,
                    "mode": entry.get("mode"),
                    "ts": entry.get("ts"),
                    "error": entry.get("error"),
                }
            )
        return {
            "schema_version": SCHEMA_VERSION,
            "journal": str(self.journal_path),
            "keys": len(index),
            "counts": counts,
            "entries": per_key,
        }


# --------------------------------------------------------------------------- #
# Audit helpers (reading the poller's audit log)
# --------------------------------------------------------------------------- #


def load_audit_records(path: Path, *, record_type: str = "siem_alert_triage") -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    records: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(entry, dict) and entry.get("record_type") == record_type:
                records.append(entry)
    return records


def records_by_alert_id(records: Iterable[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    result: Dict[str, Dict[str, Any]] = {}
    for record in records:
        alert_id = str(record.get("alert_id") or "")
        if alert_id:
            result[alert_id] = record
    return result


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Send SIEM alert notifications (dry-run by default)"
    )
    parser.add_argument("--mode", choices=VALID_MODES, help="Delivery mode (default: NOTIFICATION_MODE env or dry-run)")
    parser.add_argument("--alert-id", help="Notify for one audit alert id")
    parser.add_argument("--from-audit-last", type=int, help="Notify for the last N audit triage records")
    parser.add_argument("--retry-failed", action="store_true", help="Retry journal entries in failed_retryable state")
    parser.add_argument("--summary", action="store_true", help="Show the delivery journal summary")
    parser.add_argument("--force", action="store_true", help="Re-send even if a terminal status exists (operator override)")
    parser.add_argument("--recipient", action="append", help="Restrict to a recipient id (repeatable)")
    parser.add_argument("--channel", action="append", choices=VALID_CHANNELS, help="Restrict to a channel (repeatable)")
    parser.add_argument("--min-severity", choices=sorted(SEVERITY_RANK), help="Override NOTIFY_MIN_SEVERITY")
    parser.add_argument("--journal", help="Override journal path")
    parser.add_argument("--recipients-file", help="Override recipient directory path")
    parser.add_argument("--render-dir", help="In dry-run mode also write .eml previews here")
    parser.add_argument(
        "--smtp-selftest",
        action="store_true",
        help="Send one real, clearly-labeled self-test email to the owner's own address",
    )
    parser.add_argument("--to", help="Self-test target override (single email address)")
    parser.add_argument("--log-level", default="INFO")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(message)s",
    )
    try:
        config = NotifyConfig.from_env(mode=args.mode)
        if args.min_severity:
            config.min_severity = args.min_severity
        if args.journal:
            config.journal_path = Path(args.journal)
        if args.recipients_file:
            config.recipients_path = Path(args.recipients_file)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2

    if config.downgraded_from:
        logging.warning(
            "mode 'production' requested but NOTIFICATION_PRODUCTION_CONFIRMED=1 is not set; running dry-run instead"
        )

    if args.smtp_selftest:
        result = smtp_selftest(config, to_override=args.to)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result.get("status") == "sent" else 3

    try:
        recipients = load_recipients(config.recipients_path)
    except ConfigError as exc:
        print(f"recipient configuration error: {exc}", file=sys.stderr)
        return 2

    orchestrator = NotificationOrchestrator(config, recipients=recipients)

    if args.summary:
        report = orchestrator.summary_report()
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    audit_records = load_audit_records(config.audit_path)
    by_id = records_by_alert_id(audit_records)

    if args.retry_failed:
        results = orchestrator.retry_failed(
            records_by_id=by_id,
            mode=args.mode,
            recipient_ids=args.recipient,
            channels=args.channel,
            # An explicit operator retry ignores the automatic backoff
            # schedule; the operator asked for it now.
            respect_schedule=False,
        )
        attachment_results = orchestrator.retry_failed_attachments(
            records_by_id=by_id,
            mode=args.mode,
            respect_schedule=False,
        )
        print(json.dumps(
            {"retried": results, "retried_attachments": attachment_results},
            indent=2, ensure_ascii=False,
        ))
        return 0

    records: List[Dict[str, Any]] = []
    if args.alert_id:
        record = by_id.get(str(args.alert_id))
        if record is None:
            print(f"alert id not found in audit log: {args.alert_id}", file=sys.stderr)
            return 2
        records = [record]
    elif args.from_audit_last:
        records = audit_records[-args.from_audit_last:]
    if not records:
        print("nothing to notify: pass --alert-id or --from-audit-last", file=sys.stderr)
        return 2

    summaries = []
    retry_enabled = config.mode != "dry-run"
    for record in records:
        summary = orchestrator.notify_record(
            record,
            mode=args.mode,
            recipient_ids=args.recipient,
            channels=args.channel,
            force=args.force,
            retry=retry_enabled,
        )
        summaries.append(summary)
        if args.render_dir and summary["mode"] == "dry-run":
            render_dir = Path(args.render_dir)
            render_dir.mkdir(parents=True, exist_ok=True)
            safe_alert = re.sub(r"[^A-Za-z0-9_-]+", "_", summary["alert_id"])[:40]
            for recipient in recipients:
                if args.recipient and recipient.id not in args.recipient:
                    continue
                subject, body = render_email(
                    build_event(record, config.kibana_url), recipient, mode="dry-run"
                )
                eml = EmailMessage()
                eml["Subject"] = subject
                eml["From"] = config.smtp_from or "siem@localhost"
                eml["To"] = recipient.email
                eml.set_content(body)
                (render_dir / f"{safe_alert}-{recipient.id}.eml").write_bytes(eml.as_bytes())
    delivered = sum(
        1 for s in summaries for outcome in s["outcomes"] if outcome["status"] in ("sent", "dry_run", "test_captured")
    )
    print(
        json.dumps(
            {
                "batches": len(summaries),
                "delivered_or_rendered": delivered,
                "mode": summaries[0]["mode"] if summaries else None,
                "counts": [
                    {"alert_id": s["alert_id"], "counts": s["counts"]} for s in summaries
                ],
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
