#!/usr/bin/env python3
"""Telegram bot for the Cyber Shield SOC (@CyberShieldSOCMonitorBot).

Responsibilities
----------------
* Interactive registration: a recipient opens the bot, sends ``/start`` and
  receives a one-time pairing code.  The operator validates the code with
  ``--approve CODE --recipient RECIPIENT_ID`` and only then is the Telegram
  chat id associated with the recipient profile.  An arbitrary Telegram user
  can never grant themselves another recipient's notifications.
* Commands: /start, /help, /status, /whoami, /language, /ask, /alerts,
  /alert <id>, /investigate.  Ordinary text messages from authorized users are
  answered by the local AI (Ollama).  Unauthorized users receive a safe
  onboarding message only.
* Arabic/English support: language preference per user plus automatic
  detection of the incoming message.
* Single-instance lock, per-user rate limiting, tallied polling with a
  persisted offset, graceful shutdown via SIGINT or a stop file.
* Outbound alert delivery is done by ``siem_notify.py`` through the Telegram
  Bot API; this process handles conversations, read-only SIEM queries and
  status.  No command executes shell commands, changes detection rules or
  performs remediation.

Secrets: the bot token is read from ``TELEGRAM_BOT_TOKEN`` or from a protected
local token file (see ``setup_telegram_token.ps1``) and is never logged,
echoed or written to disk by this program.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import html
import json
import logging
import os
import re
import threading
import unicodedata

import siem_artifact_names as _artifact_names
import secrets
import signal
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

import siem_telegram_html  # Telegram HTML parse-mode safety (shared with siem_notify)
import siem_timefmt as timefmt  # display-only 12-hour local time (never mutates UTC)

try:
    import siem_soc_assistant as soc
except ImportError:  # pragma: no cover - allow running from other directories
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import siem_soc_assistant as soc

SCHEMA_VERSION = "1.0"

# Files default to living beside this module so the project is relocatable.
_APP_DIR = Path(__file__).resolve().parent

DEFAULT_REGISTRATIONS_FILE = os.environ.get(
    "TELEGRAM_REGISTRATIONS",
    str(_APP_DIR / "telegram.registrations.json"),
)
DEFAULT_STATE_FILE = os.environ.get(
    "TELEGRAM_BOT_STATE", str(_APP_DIR / "telegram.bot.state.json")
)
DEFAULT_RECIPIENTS_FILE = os.environ.get(
    "NOTIFY_RECIPIENTS", str(_APP_DIR / "notify_recipients.json")
)
DEFAULT_JOURNAL_FILE = os.environ.get(
    "NOTIFY_JOURNAL", str(_APP_DIR / "notify.delivery.jsonl")
)
DEFAULT_AUDIT_FILE = os.environ.get("SIEM_AUDIT_LOG", str(_APP_DIR / "audit.jsonl"))
DEFAULT_AUDIT_STATE_FILE = os.environ.get(
    "SIEM_STATE_FILE", str(_APP_DIR / "audit.state.json")
)
DEFAULT_LOCK_FILE = os.environ.get(
    "TELEGRAM_LOCK_FILE", str(_APP_DIR / "telegram.bot.lock")
)
DEFAULT_STOP_FILE = os.environ.get(
    "TELEGRAM_STOP_FILE", str(_APP_DIR / "telegram.bot.stop")
)
DEFAULT_TOKEN_FILE = os.environ.get(
    "TELEGRAM_BOT_TOKEN_FILE", str(Path.home() / ".cybershield" / "telegram_bot_token.txt")
)
DEFAULT_API_BASE = os.environ.get("TELEGRAM_API_BASE", "https://api.telegram.org")
MAX_PENDING = 50
PAIR_CODE_LENGTH = 6
MESSAGE_LIMIT = 3900
PAIRING_CODE_TTL_HOURS = max(0.5, float(os.environ.get("BOT_PAIRING_CODE_TTL_HOURS", "24")))

# Shared-login (read-only SOC access) configuration
DEFAULT_SHARED_AUTH_FILE = os.environ.get("TELEGRAM_SHARED_AUTH_FILE", str(_APP_DIR / "telegram.shared_auth.json"))
SHARED_AUTH_MAX_ATTEMPTS = max(1, int(os.environ.get("SHARED_AUTH_MAX_ATTEMPTS", "5")))
SHARED_AUTH_LOCKOUT_SECONDS = max(30, int(os.environ.get("SHARED_AUTH_LOCKOUT_SECONDS", "300")))
SHARED_SESSION_TTL_SECONDS = max(300, int(os.environ.get("SHARED_SESSION_TTL_SECONDS", "86400")))
SHARED_SESSION_IDLE_SECONDS = max(60, int(os.environ.get("SHARED_SESSION_IDLE_SECONDS", "3600")))
RATE_LIMIT_PER_MINUTE = int(os.environ.get("BOT_RATE_LIMIT_PER_MINUTE", "20"))
AI_RATE_LIMIT_PER_MINUTE = int(os.environ.get("BOT_AI_RATE_LIMIT_PER_MINUTE", "6"))


def parse_ts(value: Any) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def is_pairing_code_expired(meta: Dict[str, Any], *, now: Optional[datetime] = None) -> bool:
    """Pairing codes expire after ``PAIRING_CODE_TTL_HOURS`` (honest revoke)."""
    if PAIRING_CODE_TTL_HOURS <= 0:
        return False
    created = parse_ts((meta or {}).get("created_at"))
    if created is None:
        return False  # legacy entries without timestamps keep prior behavior
    now = now or datetime.now(timezone.utc)
    return (now - created).total_seconds() > PAIRING_CODE_TTL_HOURS * 3600


def purge_expired_codes(registrations: Dict[str, Any]) -> List[str]:
    pending = registrations.get("pending")
    if not isinstance(pending, dict) or not pending:
        return []
    expired = [code for code, meta in pending.items() if is_pairing_code_expired(meta)]
    for code in expired:
        pending.pop(code, None)
    return expired


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def mask_id(value: Any) -> str:
    text = str(value)
    if len(text) <= 4:
        return "*" * len(text)
    return f"{text[:2]}***{text[-2:]}"


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def t(language: str, en: str, ar: str) -> str:
    return ar if language == "ar" else en


# --------------------------------------------------------------------------- #
# Token resolution (never logs or returns the token in diagnostics)
# --------------------------------------------------------------------------- #


def resolve_bot_token() -> Tuple[str, str]:
    """Return (token, source). Source is 'environment', 'token file' or 'missing'."""
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    if token:
        return token, "environment"
    token_path = Path(os.environ.get("TELEGRAM_BOT_TOKEN_FILE", DEFAULT_TOKEN_FILE))
    try:
        if token_path.exists():
            value = token_path.read_text(encoding="utf-8").strip()
            if value:
                return value, "token file"
    except OSError:
        pass
    return "", "missing"


# --------------------------------------------------------------------------- #
# Single-instance lock and stop-file graceful shutdown
# --------------------------------------------------------------------------- #


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(0x1000, False, int(pid))  # QUERY_LIMITED_INFORMATION
        if handle:
            kernel32.CloseHandle(handle)
            return True
        return False
    except Exception:  # noqa: BLE001 - non-Windows fallback
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False


class SingleInstanceLock:
    """Exclusive lock file guarding against duplicate bot instances."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._owned = False

    def acquire(self) -> bool:
        for _ in range(2):
            try:
                descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                if not self._is_stale():
                    return False
                try:
                    self.path.unlink()
                except OSError:
                    return False
                continue
            payload = json.dumps({"pid": os.getpid(), "started_at": utc_now()}).encode()
            try:
                os.write(descriptor, payload)
            finally:
                os.close(descriptor)
            self._owned = True
            return True
        return False

    def _is_stale(self) -> bool:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            pid = int(data.get("pid", 0))
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            return True
        return not _pid_alive(pid)

    def release(self) -> None:
        if self._owned:
            try:
                self.path.unlink()
            except OSError:
                pass
            self._owned = False


class RateLimiter:
    """Simple sliding-window limiter; used to prevent abuse and brute force."""

    def __init__(
        self,
        max_calls: int,
        window_seconds: float = 60.0,
        time_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_calls = max(1, int(max_calls))
        self.window = float(window_seconds)
        self._time = time_fn
        self._events: Dict[str, Deque[float]] = {}

    def allow(self, key: Any) -> bool:
        now = self._time()
        bucket = self._events.setdefault(str(key), deque())
        while bucket and now - bucket[0] > self.window:
            bucket.popleft()
        if len(bucket) >= self.max_calls:
            return False
        bucket.append(now)
        return True


def _iter_blocks(text: str) -> List[str]:
    """Group lines into paragraph blocks for size-aware chunking.

    Block boundaries are: blank lines, Markdown headings (``#``) and fenced
    code markers (`` ``` ``).  A fenced block always ends at its closing
    marker so a fence is never broken across blocks by grouping.
    """
    blocks: List[str] = []
    current: List[str] = []
    in_fence = False

    def emit() -> None:
        if current:
            blocks.append("\n".join(current))
            current.clear()

    for line in text.split("\n"):
        is_fence_marker = line.lstrip().startswith("```")
        if is_fence_marker:
            if not in_fence:
                emit()
                current.append(line)
                in_fence = True
            else:
                current.append(line)
                emit()
                in_fence = False
            continue
        if in_fence:
            current.append(line)
            continue
        if not line.strip():
            current.append(line)
            emit()
            continue
        if line.lstrip().startswith("#") and current:
            emit()
        current.append(line)
    emit()
    return blocks


def _split_plain_block(block: str, limit: int) -> List[str]:
    """Split an oversized plain text block line-by-line, preserving the
    original ``\\n`` separators exactly (the piece list rejoins to the block
    without loss); a single line longer than the limit is hard-sliced."""
    pieces: List[str] = []
    current = ""
    for line in block.split("\n"):
        candidate = f"{current}\n{line}" if current else line
        if len(candidate) <= limit:
            current = candidate
            continue
        if current:
            pieces.append(current)
        while len(line) > limit:
            pieces.append(line[:limit])
            line = line[limit:]
        current = line
    if current or not pieces:
        pieces.append(current)
    return pieces


def _split_fenced(block: str, limit: int) -> List[str]:
    """Split an oversized fenced block WITHOUT corrupting it: every emitted
    piece keeps its own opening/closing fence so each chunk is structurally
    valid Markdown/HTML rendering on its own."""
    lines = block.split("\n")
    opener = lines[0]
    has_closer = lines[-1].lstrip().startswith("```")
    inner = lines[1:-1] if has_closer else lines[1:]
    closer = lines[-1] if has_closer else "```"
    reopen = opener if opener.strip() != "```" else "```"
    inner_limit = max(1, limit - len(reopen) - len(closer) - 4)
    pieces: List[str] = []
    current: List[str] = []
    size = 0
    for line in inner:
        while len(line) > inner_limit:  # oversized single inner line
            if current:
                pieces.append(current[:])
                current, size = [], 0
            # hard split one inner line, wrapped in fences to stay valid
            head = line[:inner_limit]
            line = line[inner_limit:]
            pieces.append([head])
        if size + len(line) + 1 <= inner_limit or not current:
            current.append(line)
            size += len(line) + 1
        else:
            pieces.append(current)
            current, size = [line], len(line) + 1
    if current:
        pieces.append(current)
    return [reopen + "\n" + "\n".join(p) + "\n" + closer for p in pieces]


def split_message(text: str, limit: int = MESSAGE_LIMIT) -> List[str]:
    """Split a reply into Telegram-safe chunks.

    Prefers paragraph/heading boundaries, never breaks inside a fenced code
    block (oversized fences are closed and reopened per piece), and breaks
    over-long plain blocks at word boundaries.  Chunks are produced in order
    and their concatenation covers the original text exactly once, so no
    content is dropped or duplicated.
    """
    if not text:
        return [text]
    if len(text) <= limit:
        return [text]
    chunks: List[str] = []
    current = ""
    for block in _iter_blocks(text):
        if len(block) > limit:
            if current:
                chunks.append(current)
                current = ""
            if block.lstrip().startswith("```"):
                chunks.extend(_split_fenced(block, limit))
            else:
                chunks.extend(_split_plain_block(block, limit))
            continue
        if not current:
            current = block
        elif len(current) + 1 + len(block) <= limit:
            current = f"{current}\n{block}"
        else:
            chunks.append(current)
            current = block
    if current or not chunks:
        chunks.append(current)
    chunks = [c for c in chunks if c] or [chunks[0]]
    return _move_partial_entities(chunks)


def _move_partial_entities(chunks: List[str]) -> List[str]:
    """Never let a chunk boundary fall inside an HTML entity.

    A truncated entity (``&am``) makes the provider refuse the whole
    message with "can't parse entities", so the fragment is moved to the
    start of the next chunk.
    """
    out = list(chunks)
    for index in range(len(out) - 1):
        trimmed, fragment = siem_telegram_html.split_partial_entity(out[index])
        if fragment:
            out[index] = trimmed
            out[index + 1] = fragment + out[index + 1]
    return out


def user_language(registrations: Dict[str, Any], user_id: Any, text: str = "") -> str:
    pref = str(registrations.get("preferences", {}).get(str(user_id), {}).get("language") or "").lower()
    if pref in {"ar", "en"}:
        return pref
    return soc.detect_language(text)


def set_user_language(registrations: Dict[str, Any], user_id: Any, language: str) -> None:
    prefs = registrations.setdefault("preferences", {})
    prefs.setdefault(str(user_id), {})["language"] = language


LANGUAGE_ALIASES = {
    "ar": "ar", "arabic": "ar", "عربي": "ar", "العربية": "ar", "عربى": "ar",
    "en": "en", "english": "en", "انجليزي": "en", "إنجليزي": "en", "انكليزي": "en",
}


# --------------------------------------------------------------------------- #
# Persistence
# --------------------------------------------------------------------------- #


def load_registrations(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {"schema_version": SCHEMA_VERSION, "approved": {}, "pending": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"registrations file {path} is corrupt: {exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError("registrations file must be a JSON object")
    data.setdefault("schema_version", SCHEMA_VERSION)
    if not isinstance(data.get("approved"), dict):
        data["approved"] = {}
    if not isinstance(data.get("pending"), dict):
        data["pending"] = {}
    return data


def save_registrations(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def load_bot_state(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {"schema_version": SCHEMA_VERSION, "offset": 0, "started_at": utc_now()}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    data.setdefault("schema_version", SCHEMA_VERSION)
    data.setdefault("offset", 0)
    data.setdefault("started_at", utc_now())
    return data


def save_bot_state(path: Path, state: Dict[str, Any]) -> None:
    save_registrations(path, state)


def load_recipient_ids(recipients_path: Path) -> List[Dict[str, str]]:
    try:
        data = json.loads(recipients_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    recipients = data.get("recipients") if isinstance(data, dict) else None
    if not isinstance(recipients, list):
        return []
    return [
        {"id": str(item.get("id")), "name": str(item.get("name"))}
        for item in recipients
        if isinstance(item, dict) and item.get("id")
    ]


# --------------------------------------------------------------------------- #
# Telegram Bot API client
# --------------------------------------------------------------------------- #


class TelegramNetworkError(RuntimeError):
    """Transient network-layer failure reaching the Telegram API.

    Distinct from TelegramAPIError: no HTTP response was received at all
    (e.g. SSL handshake timeout, connection refused, DNS failure, reset).
    These are typically safe to retry once for interactive replies, unlike
    HTTP-level errors which already carry their own retry semantics (429,
    400-parse-entities).

    **Only** raised when the request provably never left the process (the
    connection was refused, or the name did not resolve).  A transmission
    whose outcome is unknown raises :class:`TelegramAmbiguousError`.
    """


def _never_transmitted(exc: BaseException) -> bool:
    """True when the request provably never reached Telegram.

    The distinction decides whether a transmission may be retried:

    * **never sent** — the connection phase failed: the connection was
      refused, the name did not resolve, the TLS handshake failed or the
      connect timed out.  The provider processes nothing until it has a
      complete framed request, so a retry cannot duplicate anything.
    * **outcome unknown** — the request was written and the response was lost
      (a read timeout, a reset, a broken pipe).  The provider may already
      have delivered the message, so the transmission is never retried.

    The decision is taken from the *shape* of the exception, because urllib
    reports the two phases differently:

    * ``urllib.error.URLError`` is raised by ``urllib.request.do_open`` while
      the connection is established or the request body is written.  The
      provider never received a complete request.
    * a bare ``OSError`` is raised by ``http.client.getresponse`` while the
      *response* is read.  The request body was already written.

    The classification is never derived from the wording of an error message,
    so it cannot be fooled by the text of a failure.
    """
    return (
        isinstance(exc, urllib.error.URLError)
        and not isinstance(exc, urllib.error.HTTPError)
    )


class TelegramAmbiguousError(RuntimeError):
    """The request was transmitted but its outcome cannot be observed.

    The provider may already have accepted and delivered the message, so the
    transmission is **never** retried blindly: a retry could duplicate the
    message.  The failure is logged and surfaced to the owner instead.

    This is the bot's counterpart of ``siem_notify.AmbiguousDeliveryError``.
    """


class TelegramAPIError(RuntimeError):
    def __init__(self, status: int, description: str) -> None:
        super().__init__(f"Telegram API HTTP {status}: {description}")
        self.status = status
        self.description = description


class BotReply(str):
    """A text reply that may also carry an inline keyboard and/or documents.

    Subclassing ``str`` preserves the existing ``handle_message`` contract for
    callers/tests that expect plain text, while ``run_bot`` can attach
    ``reply_markup`` / ``attachments`` without changing the legacy signature.
    """

    def __new__(
        cls,
        text: str,
        reply_markup: Optional[Dict[str, Any]] = None,
        attachments: Optional[List[Dict[str, Any]]] = None,
        *,
        edit_message_id: Optional[Any] = None,
        view_token: Optional[str] = None,
    ) -> "BotReply":
        obj = super().__new__(cls, text)
        obj.text = str(text)
        obj.reply_markup = reply_markup
        obj.attachments = list(attachments or [])
        obj.edit_message_id = edit_message_id
        obj.view_token = str(view_token) if view_token else None
        return obj


_SENT_DOCUMENT_CACHE: Dict[str, Any] = {}


# Conversation context: maps Telegram session_key -> active alert_id for
# follow-up questions (e.g. "إيه الدليل؟", "ليه استبعدت دي؟"). Kept in memory
# only; never persisted to state directories.
SESSION_ALERT_CONTEXT: Dict[str, str] = {}
_BOT_STATE_LOCK = threading.RLock()


def set_session_alert(session_key: str, alert_id: str) -> None:
    """Bind a session to an alert for follow-up Q&A."""
    with _BOT_STATE_LOCK:
        SESSION_ALERT_CONTEXT[str(session_key)] = str(alert_id)


def get_session_alert(session_key: str) -> Optional[str]:
    """Return the active alert_id for a session, or None."""
    with _BOT_STATE_LOCK:
        return SESSION_ALERT_CONTEXT.get(str(session_key))


def clear_session_alert(session_key: str) -> None:
    """Clear the active alert for a session."""
    with _BOT_STATE_LOCK:
        SESSION_ALERT_CONTEXT.pop(str(session_key), None)


# Alert-link ledger (Telegram chat_id + message_id -> canonical alert_id).
# Written durably by the delivery pipeline (siem_notify) and the on-demand
# report sender (this module) so the assistant can answer "reply to this
# alert" correctly even after a restart.
DEFAULT_ALERT_LINKS_FILE = os.environ.get("TELEGRAM_ALERT_LINKS", str(_APP_DIR / "telegram.alert_links.json"))


def _alert_links_file() -> Path:
    try:
        import siem_notify as _sn
        return _sn.alert_links_path()
    except Exception:
        return Path(os.environ.get("TELEGRAM_ALERT_LINKS", DEFAULT_ALERT_LINKS_FILE))


def _find_alert_link(chat_id: Any, message_id: Any) -> Optional[str]:
    """Resolve (chat_id, message_id) -> canonical alert_id, or None."""
    try:
        import siem_notify as _sn
        return _sn.find_alert_link(_alert_links_file(), chat_id, message_id)
    except Exception:
        return None


def _record_alert_link(chat_id: Any, message_id: Any, alert_id: Any, kind: str,
                       fmt: Optional[str] = None) -> None:
    """Record (chat_id, message_id) -> alert_id. Never breaks delivery."""
    try:
        import siem_notify as _sn
        _sn.record_alert_link(_alert_links_file(), chat_id, message_id, alert_id, kind, fmt)
    except Exception:
        pass


def sanitize_document_filename(filename: str, max_len: int = 110) -> str:
    """Unicode-safe outgoing filename: no paths/controls, extension preserved."""
    name = str(filename or "document").replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f]+", "_", name)
    name = unicodedata.normalize("NFKC", name)
    name = re.sub(r"[^\w.\-]+", "_", name, flags=re.UNICODE)
    name = re.sub(r"\.{2,}", ".", name)
    name = re.sub(r"[-_]{2,}", "_", name).strip("._-")
    if not name:
        name = "document"
    base, ext = os.path.splitext(name)
    if not ext:
        name = f"{name}.txt"
        base, ext = os.path.splitext(name)
    limit = max(24, int(max_len))
    if len(name.encode("utf-8")) > limit:
        # Preserve the trailing canonical Alert ID when present; shorten only
        # the human-readable rule part, by UTF-8 bytes, never the extension.
        match = re.search(r"_([0-9A-Za-z._-]{8,128})$", base)
        tail = match.group(0) if match else ""
        head = base[:match.start()] if tail else base
        budget = limit - len(ext.encode("utf-8")) - len(tail.encode("utf-8"))
        head = _artifact_names._truncate_utf8_grapheme_safe(head, max(0, budget))
        name = f"{head}{tail}{ext}" if (head or tail) else f"document{ext}"
        while len(name.encode("utf-8")) > limit and head:
            head = head[:-1].rstrip("._-")
            name = f"{head}{tail}{ext}" if (head or tail) else f"document{ext}"
    if name.split(".", 1)[0].upper() in _artifact_names._WINDOWS_RESERVED:
        name = "_" + name
    return name


def _validate_attachment_bytes(filename: str, data: bytes,
                               content_type: Optional[str] = None) -> str:
    """Fail-closed check that extension, declared MIME and magic bytes agree.

    Errors are type-only; payload bytes, URLs and tokens are never included.
    """
    import json as _json
    import os as _os
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise TelegramAPIError(400, "attachment: empty_or_non_bytes")
    payload = bytes(data)
    if len(payload) > 20 * 1024 * 1024:
        raise TelegramAPIError(400, "attachment: oversize")
    ext = _os.path.splitext(sanitize_document_filename(filename))[1].lower()
    if payload.startswith(b"%PDF-"):
        detected = "application/pdf"
    elif payload.startswith(b"PK\x03\x04") and b"word/document.xml" in payload:
        detected = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    else:
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            raise TelegramAPIError(400, "attachment: non_utf8")
        head = text.lstrip().lower()
        if head.startswith("<!doctype html") or "<html" in head[:512]:
            detected = "text/html"
        else:
            try:
                obj = _json.loads(text)
                detected = "application/json" if isinstance(obj, dict) else "text/plain"
            except (TypeError, ValueError):
                detected = "text/markdown" if head.startswith("# ") else "text/plain"
    expected = {
        ".pdf": "application/pdf",
        ".html": "text/html", ".htm": "text/html",
        ".json": "application/json",
        ".md": "text/markdown",
        ".csv": "text/csv", ".txt": "text/plain",
    }.get(ext)
    if expected and detected != expected:
        if not (ext in {".csv", ".md", ".txt"} and detected == "text/plain"):
            raise TelegramAPIError(400, f"{ext}: magic_mismatch")
    declared = str(content_type or detected).split(";", 1)[0].strip().lower()
    if declared == "application/octet-stream":
        declared = detected
    if expected and declared != expected and not (ext in {".csv", ".md", ".txt"} and declared == "text/plain"):
        raise TelegramAPIError(400, f"{ext}: mime_mismatch")
    return declared


class TelegramAPI:
    def __init__(
        self,
        token: str,
        base_url: str = DEFAULT_API_BASE,
        timeout: int = 35,
        transport: Optional[Callable[[str, Optional[Dict[str, Any]], int], Tuple[int, Any]]] = None,
        document_transport: Optional[Callable[[str, bytes, Dict[str, str], int], Tuple[int, Any]]] = None,
    ) -> None:
        if not token:
            raise ValueError("a bot token is required to talk to the Telegram API")
        self.token = token
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._transport = transport or self._urllib_transport
        self._document_transport = document_transport or self._urllib_multipart_transport

    def _call(self, method: str, payload: Optional[Dict[str, Any]] = None) -> Any:
        url = f"{self.base_url}/bot{self.token}/{method}"
        status, parsed = self._transport(url, payload, self.timeout)
        if status != 200 or not isinstance(parsed, dict) or not parsed.get("ok"):
            description = ""
            if isinstance(parsed, dict):
                description = str(parsed.get("description") or "")
            raise TelegramAPIError(status, description)
        return parsed.get("result")

    @staticmethod
    def _urllib_transport(
        url: str, payload: Optional[Dict[str, Any]], timeout: int
    ) -> Tuple[int, Any]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = urllib.request.Request(
            url,
            data=data,
            method="POST" if data is not None else "GET",
            headers={"Content-Type": "application/json"} if data is not None else {},
        )
        try:
            import siem_telegram_net as _tg_net

            with _tg_net.telegram_urlopen(request, timeout=timeout) as response:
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
            # Connection phase: refused connection, unresolvable name,
            # failed TLS handshake, connect timeout.  The provider processes
            # nothing until it has a complete framed request, so retrying
            # cannot duplicate a delivery.
            raise TelegramNetworkError(f"{type(exc).__name__}: {exc}") from exc
        except http.client.HTTPException as exc:
            # Response phase: the request was written and the answer was
            # lost.  The provider may already have delivered the message, so
            # the transmission is NEVER retried.
            raise TelegramAmbiguousError(
                f"delivery outcome unknown (the request may have been accepted): "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        except OSError as exc:
            # Response phase: a read timeout or a reset after the request was
            # written.  The outcome is unknown -> never retried.
            raise TelegramAmbiguousError(
                f"delivery outcome unknown (the request may have been accepted): "
                f"{type(exc).__name__}: {exc}"
            ) from exc

    @staticmethod
    def _urllib_multipart_transport(
        url: str, body: bytes, headers: Dict[str, str], timeout: int
    ) -> Tuple[int, Any]:
        request = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers=headers or {},
        )
        try:
            import siem_telegram_net as _tg_net

            with _tg_net.telegram_urlopen(request, timeout=timeout) as response:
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
            # Connection phase: refused connection, unresolvable name,
            # failed TLS handshake, connect timeout.  The provider processes
            # nothing until it has a complete framed request, so retrying
            # cannot duplicate a delivery.
            raise TelegramNetworkError(f"{type(exc).__name__}: {exc}") from exc
        except http.client.HTTPException as exc:
            # Response phase: the request was written and the answer was
            # lost.  The provider may already have delivered the message, so
            # the transmission is NEVER retried.
            raise TelegramAmbiguousError(
                f"delivery outcome unknown (the request may have been accepted): "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        except OSError as exc:
            # Response phase: a read timeout or a reset after the request was
            # written.  The outcome is unknown -> never retried.
            raise TelegramAmbiguousError(
                f"delivery outcome unknown (the request may have been accepted): "
                f"{type(exc).__name__}: {exc}"
            ) from exc

    def get_updates(self, offset: int, wait: int = 30) -> List[Dict[str, Any]]:
        result = self._call(
            "getUpdates",
            {"offset": offset, "timeout": wait, "allowed_updates": ["message", "callback_query"]},
        )
        return result if isinstance(result, list) else []

    def send_message(
        self,
        chat_id: Any,
        text: str,
        parse_mode: Optional[str] = "HTML",
        reply_markup: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "chat_id": chat_id,
            "text": text,
            "disable_web_page_preview": True,
        }
        if parse_mode:
            payload["parse_mode"] = parse_mode
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        return self._call("sendMessage", payload)

    def edit_message_text(
        self,
        chat_id: Any,
        message_id: Any,
        text: str,
        parse_mode: Optional[str] = "HTML",
        reply_markup: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Edit a bot-owned text message without creating a new message."""
        payload: Dict[str, Any] = {
            "chat_id": chat_id,
            "message_id": message_id,
            "text": text,
            "disable_web_page_preview": True,
        }
        if parse_mode:
            payload["parse_mode"] = parse_mode
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        result = self._call("editMessageText", payload)
        return result if isinstance(result, dict) else {}

    def send_document(
        self,
        chat_id: Any,
        filename: str,
        data: bytes,
        caption: Optional[str] = None,
        content_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Send one generated file with Telegram ``sendDocument`` multipart.

        This is the ONLY multipart path in the bot. Normal text delivery still
        uses the untouched JSON ``sendMessage`` transport. The filename is
        sanitized; token values never appear in errors (TelegramAPIError only
        carries provider status/description).
        """
        safe_name = sanitize_document_filename(filename)
        file_bytes = bytes(data or b"")
        checked_content_type = _validate_attachment_bytes(safe_name, file_bytes, content_type)
        boundary = "----CyberShieldBoundary" + secrets.token_hex(16)
        lines: List[bytes] = []

        def field(name: str, value: Any) -> None:
            lines.append(f"--{boundary}".encode("ascii"))
            lines.append(f'Content-Disposition: form-data; name="{name}"'.encode("ascii"))
            lines.append(b"")
            lines.append(str(value).encode("utf-8"))
            lines.append(b"")

        field("chat_id", chat_id)
        if caption:
            field("caption", str(caption)[:1024])
        field("disable_content_type_detection", "true")
        lines.append(f"--{boundary}".encode("ascii"))
        lines.append(
            f'Content-Disposition: form-data; name="document"; filename="{safe_name}"'.encode("utf-8")
        )
        lines.append(f"Content-Type: {checked_content_type}".encode("utf-8"))
        lines.append(b"")
        lines.append(file_bytes)
        lines.append(b"")
        lines.append(f"--{boundary}--".encode("ascii"))
        lines.append(b"")
        body = b"\r\n".join(lines)
        url = f"{self.base_url}/bot{self.token}/sendDocument"
        headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
        status, parsed = self._document_transport(url, body, headers, self.timeout)
        if status != 200 or not isinstance(parsed, dict) or not parsed.get("ok"):
            description = ""
            if isinstance(parsed, dict):
                description = str(parsed.get("description") or "")
            raise TelegramAPIError(status, description)
        result = parsed.get("result")
        return result if isinstance(result, dict) else {}

    def get_me(self) -> Dict[str, Any]:
        result = self._call("getMe")
        return result if isinstance(result, dict) else {}

    def delete_message(self, chat_id: Any, message_id: Any) -> Any:
        """Delete a message (used to remove a password from chat history)."""
        return self._call("deleteMessage", {"chat_id": chat_id, "message_id": message_id})

    def answer_callback_query(self, callback_query_id: str, text: Optional[str] = None) -> Any:
        """Acknowledge an inline-button press (stops the client spinner)."""
        payload: Dict[str, Any] = {"callback_query_id": callback_query_id}
        if text:
            payload["text"] = str(text)[:200]
        return self._call("answerCallbackQuery", payload)


# --------------------------------------------------------------------------- #
# Registration helpers
# --------------------------------------------------------------------------- #


def find_approved(registrations: Dict[str, Any], user_id: Any) -> Optional[Dict[str, Any]]:
    entry = registrations.get("approved", {}).get(str(user_id))
    return entry if isinstance(entry, dict) else None


# --------------------------------------------------------------------------- #
# Shared login helpers (read-only SOC access for authenticated users)
# --------------------------------------------------------------------------- #


def load_shared_auth(path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    p = Path(path or DEFAULT_SHARED_AUTH_FILE)
    try:
        if not p.exists():
            return None
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None
        if not all(k in data for k in ("username", "salt", "hash", "n", "r", "p", "dklen")):
            return None
        return data
    except (OSError, json.JSONDecodeError):
        return None


def verify_shared_password(password: str, store: Dict[str, Any]) -> bool:
    if not isinstance(store, dict) or not password:
        return False
    try:
        salt = base64.b64decode(store["salt"])
        expected = base64.b64decode(store["hash"])
        dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(store["n"]),
            r=int(store["r"]),
            p=int(store["p"]),
            dklen=int(store["dklen"]),
        )
        return hmac.compare_digest(dk, expected)
    except (KeyError, ValueError, TypeError):
        return False


def get_auth_record(registrations: Dict[str, Any], user_id: Any) -> Dict[str, Any]:
    auth = registrations.setdefault("auth", {})
    if not isinstance(auth, dict):
        auth = {}
        registrations["auth"] = auth
    rec = auth.get(str(user_id))
    if not isinstance(rec, dict):
        rec = {"state": "UNAUTHENTICATED", "failed_attempts": 0}
        auth[str(user_id)] = rec
    rec.setdefault("state", "UNAUTHENTICATED")
    rec.setdefault("failed_attempts", 0)
    return rec


def is_shared_authenticated(registrations: Dict[str, Any], user_id: Any, *, now: Optional[datetime] = None) -> bool:
    rec = get_auth_record(registrations, user_id)
    if rec.get("state") != "AUTHENTICATED":
        return False
    now = now or datetime.now(timezone.utc)
    auth_at = parse_ts(rec.get("authenticated_at"))
    if auth_at is None:
        return False
    if (now - auth_at).total_seconds() > SHARED_SESSION_TTL_SECONDS:
        rec["state"] = "UNAUTHENTICATED"
        return False
    last = parse_ts(rec.get("last_activity"))
    if last is not None and (now - last).total_seconds() > SHARED_SESSION_IDLE_SECONDS:
        rec["state"] = "UNAUTHENTICATED"
        return False
    rec["last_activity"] = utc_now()
    return True


def is_owner_user(user_id: Any, registrations: Dict[str, Any], allowed_user_ids: Optional[set] = None) -> bool:
    allowed = allowed_user_ids or set()
    if user_id is not None and str(user_id) in {str(x) for x in allowed}:
        return True
    admins = set(str(item) for item in registrations.get("admins", []) if item is not None)
    if user_id is not None and str(user_id) in admins:
        return True
    return find_approved(registrations, user_id) is not None


def shared_login_state(registrations: Dict[str, Any], user_id: Any) -> str:
    rec = get_auth_record(registrations, user_id)
    return str(rec.get("state") or "UNAUTHENTICATED")


def find_pending_code(registrations: Dict[str, Any], user_id: Any) -> Optional[str]:
    for code, meta in registrations.get("pending", {}).items():
        if isinstance(meta, dict) and str(meta.get("user_id")) == str(user_id):
            return str(code)
    return None


def generate_pair_code(registrations: Dict[str, Any]) -> str:
    pending = registrations.setdefault("pending", {})
    if len(pending) >= MAX_PENDING:
        oldest = min(
            pending.items(),
            key=lambda item: str(item[1].get("created_at", "")),
        )
        pending.pop(oldest[0], None)
    for _ in range(10):
        code = "".join(secrets.choice("ABCDEF0123456789") for _ in range(PAIR_CODE_LENGTH))
        if code not in pending:
            return code
    raise RuntimeError("could not allocate a pairing code")


def approve_pending(
    registrations: Dict[str, Any],
    code: str,
    recipient_id: str,
    recipients_path: Path,
) -> Dict[str, Any]:
    code = code.strip().upper()
    purge_expired_codes(registrations)
    pending = registrations.get("pending", {})
    meta = pending.get(code)
    if not isinstance(meta, dict):
        raise RuntimeError(f"unknown, expired, or already-used pairing code: {code}")
    valid_recipients = {item["id"] for item in load_recipient_ids(recipients_path)}
    if recipient_id not in valid_recipients:
        raise RuntimeError(
            f"recipient id '{recipient_id}' is not in the recipient directory "
            f"({', '.join(sorted(valid_recipients)) or 'none found'})"
        )
    for existing_user, existing in registrations.get("approved", {}).items():
        if isinstance(existing, dict) and existing.get("recipient_id") == recipient_id:
            raise RuntimeError(
                f"recipient '{recipient_id}' is already bound to Telegram user {mask_id(existing_user)}; "
                "revoke that binding first"
            )
    user_id = str(meta.get("user_id"))
    registrations.setdefault("approved", {})[user_id] = {
        "recipient_id": recipient_id,
        "username": meta.get("username"),
        "approved_at": utc_now(),
    }
    pending.pop(code, None)
    return {"user_id": user_id, "recipient_id": recipient_id}


def revoke_binding(registrations: Dict[str, Any], user_id: Any) -> Dict[str, Any]:
    approved = registrations.get("approved", {})
    entry = approved.pop(str(user_id), None)
    if entry is None:
        raise RuntimeError(f"no approved binding for user {mask_id(user_id)}")
    return entry


def latest_delivery_for(recipient_id: str, journal_path: Path) -> Optional[Dict[str, Any]]:
    if not journal_path.exists():
        return None
    latest: Optional[Dict[str, Any]] = None
    try:
        with journal_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(entry, dict) and entry.get("recipient_id") == recipient_id:
                    latest = entry
    except OSError:
        return None
    return latest


_DELIVERY_STATUS_LABELS = {
    "sent": "provider accepted",
    "dry_run": "dry-run (not sent)",
    "failed": "failed",
    "skipped_not_configured": "skipped (not configured)",
    "skipped_already_delivered": "skipped (already delivered)",
}


def delivery_counts_for(journal_path: Path, recipient_id: Optional[str] = None) -> Dict[str, Dict[str, int]]:
    """Aggregate the delivery journal by channel: attempted vs outcomes.

    Returns ``{channel: {attempted, sent, failed, dry_run, skipped}}`` so
    /status can distinguish configured / attempted / provider-accepted /
    failed per channel instead of collapsing them into one number. Human
    read receipts are not tracked and are reported as such.
    """
    counts: Dict[str, Dict[str, int]] = {}
    if not journal_path.exists():
        return counts
    try:
        with journal_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(entry, dict) or (recipient_id and entry.get("recipient_id") != recipient_id):
                    continue
                channel = str(entry.get("channel") or "unknown")
                bucket = counts.setdefault(
                    channel, {"attempted": 0, "sent": 0, "failed": 0, "dry_run": 0, "skipped": 0}
                )
                bucket["attempted"] += 1
                status = str(entry.get("status") or "")
                if status in ("sent", "failed", "dry_run"):
                    bucket[status] += 1
                elif status.startswith("skipped"):
                    bucket["skipped"] += 1
    except OSError:
        return counts
    return counts


def _delivery_summary_line(counts: Dict[str, Dict[str, int]], language: str) -> str:
    if not counts:
        return t(language, "Deliveries: none recorded yet.", "الإرسال: لا يوجد سجل بعد.")
    parts = []
    for channel in sorted(counts):
        bucket = counts[channel]
        outcome = (
            f"{bucket['sent']} provider-accepted"
            if bucket["sent"]
            else (f"{bucket['failed']} failed" if bucket["failed"]
                  else (f"{bucket['dry_run']} dry-run" if bucket["dry_run"] else f"{bucket['skipped']} skipped"))
        )
        parts.append(f"{channel}: {bucket['attempted']} attempted, {outcome}")
    return t(language, "Deliveries: ", "الإرسال: ") + "; ".join(parts)


# --------------------------------------------------------------------------- #
# Update handling
# --------------------------------------------------------------------------- #


def _help_text(language: str = "en", approved: bool = False) -> str:
    if language == "ar":
        lines = [
            "<b>مساعد Cyber Shield SOC</b>",
            "الأوامر المتاحة:",
            "/start - التسجيل واستلام تنبيهات SIEM",
            "/whoami - معرّف تيليجرام الخاص بك وحالة التصريح",
            "/status - فحص صحة الخدمات وآخر التنبيهات",
            "/language - تغيير اللغة (ar / en)",
            "/login - تسجيل الدخول بحساب SOC المشترك",
            "/logout - إنهاء جلستك",
            "/help - هذه القائمة",
        ]
        if approved:
            lines += [
                "/ask سؤال - حقائق مضبوطة محلياً + شرح من الذكاء الاصطناعي",
                "/alerts [صفحة] - أحدث التنبيهات من Elastic",
                "/alert id - تفاصيل تنبيه محدد",
                "/select id - اختيار تنبيه للمتابعة",
                "/investigate [id] - تحقيق مرتبط بالتنبيه المحدد",
                "/reinvestigate - إعادة التحقيق للتنبيه الحالي",
                "/compare - مقارنة التحقيق الحالي بالسابق",
                "/orig - عرض الحدث الأصلي للتنبيه المحدد",
                "/neighborhood - أحداث قبل/بعد التنبيه",
                "/reports - جرد التقارير وأحدث معرّف تقرير",
                "/report_file json|md|html|pdf - إرسال تقرير التحقيق كملف",
                "/clear - مسح التنبيه/التحقيق المحدد",
                "/report_explain rpt-&lt;id&gt; - شرح التقرير كاملاً بالعربي",
                "أو أرسل سؤالك مباشرة بدون أمر وسيتم الرد عليه.",
            ]
        else:
            lines.append("هذه المحادثة غير مصرح لها بعد؛ أرسل /start للبدء.")
        return "\n".join(lines)
    lines = [
        "<b>Cyber Shield SOC assistant</b>",
        "Commands:",
        "/start - register this chat for SIEM alert notifications",
        "/whoami - your Telegram numeric ID and authorization status",
        "/status - service health and latest alert intake",
        "/language - switch language (ar / en)",
        "/login - authenticate with the shared SOC account",
        "/logout - end your authenticated session",
        "/help - this message",
    ]
    if approved:
        lines += [
            "/ask &lt;question&gt; - verified local-KB facts + local AI elaboration",
            "/alerts [page] - recent alerts from Elastic (paginated)",
            "/alert &lt;id&gt; - details for one alert",
            "/select &lt;id&gt; - select an alert for follow-ups",
            "/investigate [alert_id] - alert-bound evidence investigation",
            "/reinvestigate - re-run the current alert investigation",
            "/compare - compare current investigation with the previous one",
            "/orig - show the original event document for the selected alert",
            "/neighborhood - before/after events around the selected alert",
            "/reports - report inventory and latest report ID",
            "/report_file json|md|html|pdf - send the investigation report as a document",
            "/clear - clear the selected alert/investigation context",
            "/report_explain &lt;rpt-id&gt; - complete Arabic explanation of a saved report",
            "You can also just type your question without any command.",
        ]
    else:
        lines.append("This chat is not authorized yet; send /start to begin.")
    return "\n".join(lines)


def _unauthorized_reply(language: str) -> str:
    return t(
        language,
        "This chat is not registered yet, so SIEM data and AI answers are not available. "
        "Send /start to begin registration (the operator must approve the pairing). "
        "Use /whoami to see your own Telegram ID and /help for the command list.",
        "هذه المحادثة غير مسجلة بعد، لذلك لا تتوفر بيانات SIEM أو إجابات الذكاء الاصطناعي. "
        "أرسل /start لبدء التسجيل (ويجب أن يوافق المشغّل على الاقتران). "
        "استخدم /whoami لعرض معرّف تيليجرام الخاص بك و/help لقائمة الأوامر.",
    )


def _throttled_reply(language: str) -> str:
    return t(
        language,
        "Too many requests in a short time. Please wait a minute and try again.",
        "طلبات كثيرة في وقت قصير. يرجى الانتظار دقيقة ثم المحاولة مجدداً.",
    )


def _ai_error_reply(language: str, error: Exception) -> str:
    detail = html.escape(str(error)[:160])
    return t(
        language,
        f"The local AI is currently unavailable ({detail}). "
        "No answer was generated; nothing was invented.",
        f"الذكاء الاصطناعي المحلي غير متاح حالياً ({detail}). "
        "لم يتم توليد أي إجابة ولم يتم اختراع أي معلومة.",
    )


def _ai_empty_reply(language: str) -> str:
    """Return a safe, honest message when the AI returns an empty answer."""
    return t(
        language,
        "The local AI returned an empty response; no answer was generated. Nothing was invented.",
        "أعاد الذكاء الاصطناعي المحلي استجابة فارغة؛ لم يتم توليد أي إجابة ولم يتم اختراع أي معلومة.",
    )


def _escape_ai_answer(language: str, answer: Any) -> str:
    """Escape an AI answer for HTML delivery; never return an empty message."""
    raw = "" if answer is None else str(answer)
    if not raw.strip():
        return _ai_empty_reply(language)
    return html.escape(raw)


def _alert_status_map(assistant: Optional["soc.SocAssistant"]) -> Dict[str, List[str]]:
    """alert_id -> investigation/report tags from the authoritative records.

    The "investigated" tag is awarded **only** when an authoritative record
    proves the investigation ran (the report-index row or the KB record).
    A triage record proves that the alert was *captured and classified*, not
    that an investigation completed — so an alert whose investigation failed
    or is still pending is never presented to the owner as investigated.

    Bounded: reads at most the documented journals; any failure yields an
    empty map (never raises, never blocks the listing).
    """
    tags: Dict[str, List[str]] = {}
    if assistant is None:
        return tags
    try:
        import siem_inventory as _inventory
    except Exception:  # noqa: BLE001 - the helper is optional
        _inventory = None
    audit_path = getattr(assistant, "audit_path", None)
    try:
        if audit_path and Path(audit_path).is_file():
            with open(audit_path, encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    record_type = str(record.get("record_type") or "")
                    if record_type and record_type != "siem_alert_triage":
                        continue
                    alert_id = str(record.get("alert_id") or "").strip()
                    if not alert_id:
                        continue
                    # The alert was captured and triaged.  That is a fact; it
                    # is not proof that an investigation completed.
                    triage = record.get("triage") if isinstance(record.get("triage"), dict) else {}
                    triage_status = str(triage.get("status") or "").strip().lower()
                    if triage_status == "failed":
                        tags.setdefault(alert_id, []).append("investigation_failed")
                    else:
                        tags.setdefault(alert_id, []).append("captured")
    except OSError:
        pass
    try:
        from siem_soc_report import REPORTS_INDEX_DEFAULT  # lazy import

        index_path = Path(REPORTS_INDEX_DEFAULT)
        if index_path.is_file():
            with index_path.open(encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    alert_id = str(record.get("alert_id") or "").strip()
                    if not alert_id:
                        continue
                    tags.setdefault(alert_id, []).append("report")
                    proven = (
                        _inventory.investigation_proven(record)
                        if _inventory is not None
                        else str(record.get("investigation_status") or "") == "completed"
                    )
                    if proven:
                        tags.setdefault(alert_id, []).append("investigated")
                    elif "investigation_failed" not in tags.get(alert_id, []):
                        tags.setdefault(alert_id, []).append("investigation_failed")
    except Exception:  # noqa: BLE001 - status tags are best-effort only
        pass
    for alert_id in tags:
        tags[alert_id] = list(dict.fromkeys(tags[alert_id]))
    return tags


def _status_suffix(tags: List[str], language: str) -> str:
    markers: List[str] = []
    for tag in tags:
        if tag == "investigated" and "investigated" not in markers:
            markers.append("investigated" if language == "en" else "مُحقَّق")
        elif tag == "report" and "report" not in markers:
            markers.append("report" if language == "en" else "تقرير")
        elif tag == "investigation_failed" and "investigation_failed" not in markers:
            markers.append(
                "investigation failed" if language == "en" else "فشل التحقيق"
            )
        elif tag == "captured" and "captured" not in markers:
            markers.append("captured" if language == "en" else "مُلتقط")
    return f" [{'|'.join(markers)}]" if markers else ""


def _host_display(value) -> str:
    import siem_inventory
    normalized = siem_inventory._normalize_host(value)
    return normalized or "unknown host"


def _render_latest_n(
    language: str,
    filtered: List[Dict[str, Any]],
    requested_n: int,
    *,
    note: str = "",
    statuses: Optional[Dict[str, List[str]]] = None,
) -> "BotReply":
    """Shared renderer for "latest N alerts" requests (EN/AR).

    Used by both the /alerts-style slash path and the NL inventory path so a
    numeric limit is honoured everywhere.
    """
    shown_n = len(filtered)
    lines = [
        t(language,
          f"<b>Latest {requested_n} alert(s)</b> — showing {shown_n} (newest first), "
          "numbered by result position, source: reconciled inventory",
          f"<b>آخر {requested_n} تنبيهًا</b> — عدد {shown_n} (الأحدث أولاً)، "
          "الترقيم حسب موضع النتيجة، المصدر: reconciled inventory"),
    ]
    if shown_n < requested_n:
        lines.append(t(language,
                       f"Note: only {shown_n} unique alert(s) exist in the current inventory; fewer than the requested {requested_n}.",
                       f"ملاحظة: لا يوجد إلا {shown_n} تنبيهًا فريدًا في الجرد الحالي؛ أقل من العدد المطلوب {requested_n}."))
    if note:
        lines.append(f"Note: {html.escape(note)}" if language == "en" else f"ملاحظة: {html.escape(note)}")
    for index, alert in enumerate(filtered, 1):
        severity = html.escape(str(alert.get("severity") or "?"))
        rule = html.escape(str(alert.get("rule") or "unknown rule"))
        host = html.escape(_host_display(alert.get("host")))
        ts = html.escape(timefmt.display_time(alert.get("ts"), language))
        alert_id = html.escape(str(alert.get("alert_id") or "?"))
        statuses_here = (statuses or {}).get(str(alert.get("alert_id") or ""), [])
        suffix = _status_suffix(statuses_here, language)
        lines.append(f"{index}. [{severity}] {rule}{html.escape(suffix)}")
        lines.append(f"   host: {host} | {ts}")
        lines.append(f"   id: <code>{alert_id}</code>")
    lines.append(t(language,
                   "Tap an alert or use /select &lt;id&gt;, then /investigate.",
                   "اضغط على تنبيه أو استخدم /select &lt;id&gt; ثم /investigate."))
    return BotReply("\n".join(lines))


def _format_alert_lines(
    alerts: List[Dict[str, Any]],
    language: str,
    statuses: Optional[Dict[str, List[str]]] = None,
    start_index: int = 1,
) -> List[str]:
    """Render one page of alerts.

    ``start_index`` is the 1-based global ordinal of the first row in the
    *displayed result set*, so the item numbers always agree with the page
    heading ("51-60" -> items 51 .. 60).  It defaults to 1 for views that are
    not paged (for example the exact-N result list).
    """
    lines: List[str] = []
    statuses = statuses or {}
    for offset, alert in enumerate(alerts):
        index = int(start_index) + offset
        severity = html.escape(str(alert.get("severity") or "?"))
        rule = html.escape(str(alert.get("rule") or "unknown rule"))
        host = html.escape(_host_display(alert.get("host")))
        ts = html.escape(timefmt.display_time(alert.get("ts"), language))
        alert_id = html.escape(str(alert.get("alert_id") or "?"))
        suffix = _status_suffix(statuses.get(str(alert.get("alert_id") or ""), []), language)
        lines.append(f"{index}. [{severity}] {rule}{html.escape(suffix)}")
        lines.append(f"   host: {host} | {ts}")
        lines.append(f"   id: <code>{alert_id}</code>")
    return lines


def _format_alert_detail(alert: Dict[str, Any], language: str) -> str:
    fields = [
        ("id", alert.get("alert_id")),
        ("rule", alert.get("rule")),
        ("severity", alert.get("severity")),
        ("risk score", alert.get("risk_score")),
        ("host", alert.get("host")),
        ("user", alert.get("user")),
        ("event time", timefmt.display_time(alert.get("ts"), language)),
        ("status", alert.get("status")),
    ]
    title = t(language, "Alert details", "تفاصيل التنبيه")
    lines = [f"<b>{title}</b>"]
    for label, value in fields:
        if value not in (None, ""):
            lines.append(f"{html.escape(label)}: <code>{html.escape(str(value))}</code>")
    reason = alert.get("reason")
    if reason:
        lines.append("")
        lines.append(html.escape(str(reason)))
    return "\n".join(lines)


ALERT_PAGE_SIZE = 10
ALERT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _looks_like_alert_id(value: str) -> bool:
    return bool(ALERT_ID_RE.match(str(value or "").strip()))


def _alert_callback_data(alert_id: str) -> Optional[str]:
    value = str(alert_id or "").strip()
    if not value or not _looks_like_alert_id(value):
        return None
    data = f"sel:{value}"
    return data if len(data.encode("utf-8")) <= 64 else None


def _alerts_reply_markup(
    alerts_page: List[Dict[str, Any]],
    page: int,
    has_more: bool,
    language: str,
    start_index: int = 1,
    view_token: str = "",
) -> Optional[Dict[str, Any]]:
    """Inline keyboard for one alert page (stable Alert IDs only).

    The button labels carry the same global ordinal as the list rows, so the
    owner sees one consistent numbering.
    """
    rows: List[List[Dict[str, str]]] = []
    for offset, alert in enumerate(alerts_page):
        index = int(start_index) + offset
        data = _alert_callback_data(str(alert.get("alert_id") or ""))
        if not data:
            continue
        rule = str(alert.get("rule") or alert.get("alert_id") or "alert")[:32]
        rows.append([{"text": f"{index}. {rule}", "callback_data": data}])
    nav: List[Dict[str, str]] = []
    if page > 1:
        callback = f"ipg:{view_token}:{page - 1}" if view_token else f"alerts:{page - 1}"
        nav.append({"text": "← Prev" if language == "en" else "→ السابق", "callback_data": callback})
    if has_more:
        callback = f"ipg:{view_token}:{page + 1}" if view_token else f"alerts:{page + 1}"
        nav.append({"text": "Next →" if language == "en" else "التالي ←", "callback_data": callback})
    if nav:
        rows.append(nav)
    return {"inline_keyboard": rows} if rows else None


def _has_tappable_alerts(markup: Optional[Dict[str, Any]]) -> bool:
    """True when the inline keyboard carries at least one per-alert button.

    The canonical Alert IDs are 64 hex characters, so the stable
    ``sel:<alert_id>`` callback payload (68 bytes) exceeds Telegram's 64-byte
    ``callback_data`` limit and those buttons cannot be rendered.  The UI
    must not promise a button that is not there.
    """
    if not markup:
        return False
    for row in markup.get("inline_keyboard") or []:
        for button in row:
            if str(button.get("callback_data") or "").startswith("sel:"):
                return True
    return False


def _parse_alerts_page(argument: str) -> int:
    text = str(argument or "").strip()
    if not text:
        return 1
    token = text.split()[0]
    try:
        page = int(token)
    except (TypeError, ValueError):
        return 1
    return max(1, page)


def _format_alerts_page(
    alerts: List[Dict[str, Any]],
    source: str,
    problem: Optional[str],
    page: int,
    language: str,
    statuses: Optional[Dict[str, List[str]]] = None,
    view_token: str = "",
) -> BotReply:
    page = _parse_alerts_page(str(page))
    total = len(alerts)
    page_count = max(1, (total + ALERT_PAGE_SIZE - 1) // ALERT_PAGE_SIZE)
    requested = page
    page = min(page, page_count)
    start = (page - 1) * ALERT_PAGE_SIZE
    page_alerts = alerts[start : start + ALERT_PAGE_SIZE]
    has_more = page < page_count
    range_end = start + len(page_alerts)
    title = t(
        language,
        f"<b>Alerts</b> — showing {start + (1 if page_alerts else 0)}-{range_end} of {total} (page {page}/{page_count}, source: {html.escape(source)})",
        f"<b>التنبيهات</b> — عرض {start + (1 if page_alerts else 0)}-{range_end} من إجمالي {total} تنبيهًا (صفحة {page}/{page_count}، المصدر: {html.escape(source)})",
    )
    if requested > page_count:
        title += t(
            language,
            f" — requested page {requested} does not exist; showing the last page.",
            f" — الصفحة {requested} غير موجودة؛ عُرضت آخر صفحة.",
        )
    lines = [title]
    markup = _alerts_reply_markup(
        page_alerts, page, has_more, language, start_index=start + 1, view_token=view_token
    )
    tappable = _has_tappable_alerts(markup)
    if page_alerts:
        lines.extend(_format_alert_lines(page_alerts, language, statuses, start_index=start + 1))
        if tappable:
            lines.append(
                t(
                    language,
                    "Tap an alert or use <code>/select &lt;id&gt;</code>, then <code>/investigate</code>. "
                    "Use <code>/alerts 2</code>, <code>/alerts pending</code>, <code>/alerts reviewed</code> or <code>/alerts all</code>.",
                    "اضغط على تنبيه أو استخدم <code>/select &lt;المعرّف&gt;</code> ثم <code>/investigate</code>. "
                    "استخدم <code>/alerts 2</code> للصفحة التالية.",
                )
            )
        else:
            # The canonical Alert IDs are 64 hex characters, so the stable
            # "sel:<id>" callback payload does not fit into Telegram's 64-byte
            # callback_data limit and no per-alert button can be rendered.
            # The hint must therefore not promise a button that is not there.
            lines.append(
                t(
                    language,
                    "Use <code>/select &lt;id&gt;</code> with the id shown above, then <code>/investigate</code>. "
                    "Use <code>/alerts 2</code>, <code>/alerts pending</code>, <code>/alerts reviewed</code> or <code>/alerts all</code>.",
                    "استخدم <code>/select &lt;المعرّف&gt;</code> بالمعرّف الظاهر أعلاه ثم <code>/investigate</code>. "
                    "استخدم <code>/alerts 2</code> للصفحة التالية.",
                )
            )
    else:
        lines.append(t(language, "No alerts found.", "لا توجد تنبيهات."))
    if problem:
        lines.append(t(language, f"Note: {html.escape(problem)}", f"ملاحظة: {html.escape(problem)}"))
    markup = _alerts_reply_markup(
        page_alerts, page, has_more, language, start_index=start + 1, view_token=view_token
    )
    return BotReply("\n".join(lines), reply_markup=markup, view_token=view_token or None)


def _wants_es_backed_alerts(text: str) -> bool:
    """True when the user asked for all alerts or a specific date/window.

    The legacy ``/alerts <page>`` flow keeps using the reconciled inventory;
    only these explicit requests need an ES-backed total and range query.
    """
    value = str(text or "").lower()
    # Colloquial Arabic frequently doubles the definite article
    # ("الالرتات" instead of "الرتات"/"التنبيهات").  Normalise it once so the
    # exact phrase a user types cannot silently fall through to the small
    # reconciled inventory and miss the real ES pagination/export path.
    value = re.sub(r"الال", "ال", value)
    if re.search(r"(\d{4}-\d{2}-\d{2}|\d{1,2}[/-]\d{1,2}[/-]\d{4}|تاريخ|يوم\s+\d|date\s)", value):
        return True
    if re.search(
        r"(كل|جميع|الكل|all|every)\s*(ال)?\s*"
        r"(alerts?|تنبيهات?|انذارات?|الرتات|الارتات|الارت|رتات)",
        value,
    ):
        return True
    # Exact-N and relative date requests must use the same authoritative live
    # source as "all alerts"; the reconciled inventory may be smaller/stale.
    import siem_nl_query as _nlq
    parsed = _nlq.parse_query(value)
    if parsed and (getattr(parsed, "limit_n", 0) or parsed.since or parsed.until):
        return True
    if getattr(parsed, "severity", "") and not getattr(parsed, "limit_n", 0):
        return True
    return False


_ES_PAGE_STATES: Dict[str, Dict[str, Any]] = {}
_INVENTORY_PAGE_STATES: Dict[str, Dict[str, Any]] = {}
_ACTIVE_ALERT_VIEWS: Dict[str, Tuple[str, str]] = {}
_PENDING_INVESTIGATIONS: Dict[str, Dict[str, Any]] = {}
_PENDING_INVESTIGATION_TTL_S = 300
_EXPLICIT_INVESTIGATION_RE = re.compile(
    r"(?:investig\w*|analy[sz]\w*.{0,40}(?:alert|تنبيه|إنذار|انذار)|"
    r"(?:اعمل|اعملي|ابدأ|ابدا|نفذ|سوي|سوى|حلل|حللي|افحص|افحصي).{0,30}(?:تحقيق|تنبيه|إنذار|انذار|alert)|"
    r"(?:تحقيق|تحقق).{0,30}(?:تنبيه|إنذار|انذار|alert))", re.I,
)
_ES_STATE_TTL_S = 1800
_ES_PAGE_SIZE = 10
_ES_FETCH_SIZE = 500  # largest page proven safe against Kibana signals search
_ES_EXPORT_BYTE_CAP = 5 * 1024 * 1024
_ES_EXPORT_DEADLINE_S = 120  # ~22 pages x ~2s at 500/page, 2.6x headroom


def _es_fingerprint(query: Any, severity: str = "", host: str = "",
                    sort_order: str = "desc") -> str:
    parts = [
        str(getattr(query, "since", "") or ""),
        str(getattr(query, "until", "") or ""),
        str(severity or ""), str(host or ""),
        str(getattr(query, "rule", "") or ""),
        str(getattr(query, "event_id", "") or ""),
        f"@timestamp:{sort_order}|kibana.alert.uuid:{sort_order}",
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def _telegram_view_key(identity: Any, chat_id: Any) -> str:
    return f"{str(identity or '')}\x1f{str(chat_id or '')}"


def _extract_alert_id_candidates(text: str) -> List[str]:
    """Extract exact supported hex IDs, keeping UUIDs as one identifier."""
    value = str(text or "")
    # Kibana alert IDs can be UUIDs; match them before the hex groups so a UUID
    # is never misreported as four or five independent IDs.
    uuid_pattern = r"(?<![A-Za-z0-9])[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}(?![A-Za-z0-9])"
    values = re.findall(uuid_pattern, value)
    without_uuids = re.sub(uuid_pattern, " ", value)
    values.extend(re.findall(r"(?<![A-Za-z0-9])[0-9a-fA-F]{8,64}(?![A-Za-z0-9])", without_uuids))
    return list(dict.fromkeys(values))


def _pending_investigation_start(key: str) -> None:
    import time as _time
    now = _time.time()
    with _BOT_STATE_LOCK:
        for old, state in list(_PENDING_INVESTIGATIONS.items()):
            if not isinstance(state, dict) or float(state.get("expires") or 0) < now:
                _PENDING_INVESTIGATIONS.pop(old, None)
        if len(_PENDING_INVESTIGATIONS) >= 512 and key not in _PENDING_INVESTIGATIONS:
            oldest = min(_PENDING_INVESTIGATIONS, key=lambda item: float(_PENDING_INVESTIGATIONS[item].get("created") or 0))
            _PENDING_INVESTIGATIONS.pop(oldest, None)
        _PENDING_INVESTIGATIONS[str(key)] = {"created": now, "expires": now + _PENDING_INVESTIGATION_TTL_S}


def _pending_investigation_get(key: str) -> bool:
    import time as _time
    with _BOT_STATE_LOCK:
        state = _PENDING_INVESTIGATIONS.get(str(key))
        if not isinstance(state, dict):
            return False
        if _time.time() > float(state.get("expires") or 0):
            _PENDING_INVESTIGATIONS.pop(str(key), None)
            return False
        return True


def _pending_investigation_clear(key: str) -> bool:
    with _BOT_STATE_LOCK:
        return _PENDING_INVESTIGATIONS.pop(str(key), None) is not None


def _es_state_create(query: Any, raw_text: str, severity: str, host: str,
                     identity: str, chat_id: Any = None) -> str:
    import secrets as _secrets
    import time as _time
    token = _secrets.token_hex(6)
    now = _time.time()
    with _BOT_STATE_LOCK:
        for old_token, old_state in list(_ES_PAGE_STATES.items()):
            if not isinstance(old_state, dict) or float(old_state.get("expires") or 0) < now:
                _ES_PAGE_STATES.pop(old_token, None)
        while len(_ES_PAGE_STATES) >= 512:
            oldest = min(_ES_PAGE_STATES, key=lambda key: float(_ES_PAGE_STATES[key].get("created") or 0))
            _ES_PAGE_STATES.pop(oldest, None)
        sort_order = "desc"
        _ES_PAGE_STATES[token] = {
            "token": token, "raw": str(raw_text or ""), "identity": str(identity or ""),
            "chat_id": str(chat_id or ""),
            "fingerprint": _es_fingerprint(query, severity, host, sort_order),
            "severity": str(severity or ""), "host": str(host or ""),
            "sort_order": sort_order, "cursors": {1: None}, "total": 0,
            "current_page": 1, "message_id": None,
            "created": now, "expires": now + _ES_STATE_TTL_S,
        }
        _ACTIVE_ALERT_VIEWS[_telegram_view_key(identity, chat_id)] = ("es", token)
        return _ES_PAGE_STATES[token]


def _es_state_get(token: str, identity: Any = None, chat_id: Any = None) -> Optional[Dict[str, Any]]:
    import time as _time
    with _BOT_STATE_LOCK:
        state = _ES_PAGE_STATES.get(str(token or ""))
        if not isinstance(state, dict):
            return None
        if _time.time() > float(state.get("expires") or 0):
            _ES_PAGE_STATES.pop(str(token), None)
            return None
        if identity is not None and state.get("identity") not in {"", str(identity)}:
            return None
        if chat_id is not None and state.get("chat_id") not in {"", str(chat_id)}:
            return None
        state["expires"] = _time.time() + _ES_STATE_TTL_S
        return state


def _inventory_state_create(
    alerts: List[Dict[str, Any]], source: str, problem: Optional[str], language: str,
    statuses: Optional[Dict[str, List[str]]], identity: Any, chat_id: Any,
) -> str:
    import secrets as _secrets
    import time as _time
    token = _secrets.token_hex(6)
    now = _time.time()
    key = _telegram_view_key(identity, chat_id)
    with _BOT_STATE_LOCK:
        for old, state in list(_INVENTORY_PAGE_STATES.items()):
            if not isinstance(state, dict) or float(state.get("expires") or 0) < now:
                _INVENTORY_PAGE_STATES.pop(old, None)
        while len(_INVENTORY_PAGE_STATES) >= 512:
            oldest = min(_INVENTORY_PAGE_STATES, key=lambda item: float(_INVENTORY_PAGE_STATES[item].get("created") or 0))
            _INVENTORY_PAGE_STATES.pop(oldest, None)
        _INVENTORY_PAGE_STATES[token] = {
            "token": token, "alerts": list(alerts), "source": str(source or "inventory"),
            "problem": problem, "language": language, "statuses": dict(statuses or {}),
            "identity": str(identity or ""), "chat_id": str(chat_id or ""),
            "total": len(alerts), "current_page": 1, "message_id": None,
            "created": now, "expires": now + _ES_STATE_TTL_S,
        }
        _ACTIVE_ALERT_VIEWS[key] = ("inventory", token)
    return token


def _inventory_state_get(token: str, identity: Any = None, chat_id: Any = None) -> Optional[Dict[str, Any]]:
    import time as _time
    with _BOT_STATE_LOCK:
        state = _INVENTORY_PAGE_STATES.get(str(token or ""))
        if not isinstance(state, dict):
            return None
        if _time.time() > float(state.get("expires") or 0):
            _INVENTORY_PAGE_STATES.pop(str(token), None)
            return None
        if identity is not None and state.get("identity") not in {"", str(identity)}:
            return None
        if chat_id is not None and state.get("chat_id") not in {"", str(chat_id)}:
            return None
        state["expires"] = _time.time() + _ES_STATE_TTL_S
        return state


def _inventory_render_page(token: str, identity: Any, chat_id: Any, page: int) -> Optional[BotReply]:
    state = _inventory_state_get(token, identity, chat_id)
    if state is None:
        return None
    reply = _format_alerts_page(
        state["alerts"], state["source"], state.get("problem"), page,
        state["language"], state.get("statuses"), view_token=token,
    )
    state["current_page"] = _parse_alerts_page(str(page))
    reply.edit_message_id = state.get("message_id")
    return reply


def _active_alert_view(identity: Any, chat_id: Any) -> Optional[Tuple[str, str, Dict[str, Any]]]:
    key = _telegram_view_key(identity, chat_id)
    with _BOT_STATE_LOCK:
        item = _ACTIVE_ALERT_VIEWS.get(key)
    if not item:
        return None
    kind, token = item
    state = _es_state_get(token, identity, chat_id) if kind == "es" else _inventory_state_get(token, identity, chat_id)
    if state is None:
        with _BOT_STATE_LOCK:
            if _ACTIVE_ALERT_VIEWS.get(key) == item:
                _ACTIVE_ALERT_VIEWS.pop(key, None)
        return None
    return kind, token, state


def _bind_view_message(token: str, chat_id: Any, message_id: Any) -> bool:
    with _BOT_STATE_LOCK:
        state = _ES_PAGE_STATES.get(str(token)) or _INVENTORY_PAGE_STATES.get(str(token))
        if not isinstance(state, dict) or str(state.get("chat_id") or "") not in {"", str(chat_id)}:
            return False
        state["chat_id"] = str(chat_id or "")
        state["message_id"] = message_id
        return True


def _es_markup(token: str, page: int, total: int, has_more: bool,
               alerts: List[Dict[str, Any]], language: str) -> Optional[Dict[str, Any]]:
    rows: List[List[Dict[str, str]]] = []
    for offset, alert in enumerate(alerts):
        aid = str(alert.get("alert_id") or "")
        callback = _alert_callback_data(aid)
        if not callback:
            continue
        rows.append([{
            "text": f"{offset + 1}. {str(alert.get('rule') or aid)[:32]}",
            "callback_data": callback,
        }])
    nav: List[Dict[str, str]] = []
    nav.append({"text": "↻ Refresh" if language == "en" else "↻ تحديث",
                "callback_data": f"arf:{token}"})
    if page > 1:
        nav.append({"text": "← Prev" if language == "en" else "→ السابق",
                    "callback_data": f"apg:{token}:{page - 1}"})
    if has_more:
        nav.append({"text": "Next →" if language == "en" else "التالي ←",
                    "callback_data": f"apg:{token}:{page + 1}"})
    nav.append({"text": "Export CSV" if language == "en" else "تصدير CSV",
                "callback_data": f"aexp:{token}"})
    rows.append(nav)
    return {"inline_keyboard": rows}


def _es_export_csv(language: str, assistant: "soc.SocAssistant",
                   state: Dict[str, Any]) -> Dict[str, Any]:
    """Stream a bounded CSV export using keyset pages; no fixed 10k cap."""
    import csv as _csv
    import io as _io
    import time as _time
    import siem_nl_query as _nlq
    query = _nlq.parse_query(state.get("raw", ""))
    buf = _io.StringIO()
    writer = _csv.writer(buf)
    writer.writerow(["alert_id", "timestamp_utc", "severity", "host", "rule", "status",
                     "event_category", "event_code", "details", "report_id"])
    cursor = None
    written = 0
    truncated = False
    started = _time.monotonic()
    limit_n = int(getattr(query, "limit_n", 0) or 0)
    while True:
        remaining = limit_n - written if limit_n else _ES_FETCH_SIZE
        if limit_n and remaining <= 0:
            break
        result = assistant.search_alert_page(
            size=min(_ES_FETCH_SIZE, remaining), since=query.since if query else None,
            until=query.until if query else None, severity=(query.severity if query else ""),
            host=(query.host if query else ""), rule=(query.rule if query else ""),
            event_id=(query.event_id if query else ""), search_after=cursor,
            sort_order=str(state.get("sort_order") or "desc"),
        )
        if result.get("error"):
            truncated = True
            break
        batch = result.get("alerts") or []
        for alert in batch[:remaining]:
            writer.writerow([
                alert.get("alert_id") or "", alert.get("ts") or alert.get("timestamp") or "",
                alert.get("severity") or "", alert.get("host") or "",
                alert.get("rule") or alert.get("rule_name") or "", alert.get("status") or "",
                alert.get("event_category") or "", alert.get("event_code") or "",
                alert.get("reason") or alert.get("message") or "", alert.get("report_id") or "",
            ])
            written += 1
        if _time.monotonic() - started > _ES_EXPORT_DEADLINE_S or buf.tell() > _ES_EXPORT_BYTE_CAP:
            truncated = True
            break
        cursor = result.get("next_sort")
        if not batch or not cursor or (limit_n and written >= limit_n):
            break
    caption = t(language,
                f"Verified alert export ({written} rows" + ("; PARTIAL" if truncated else "") + ")",
                f"تصدير التنبيهات المؤكد ({written} صف" + ("؛ جزئي" if truncated else "") + ")")
    return {"filename": f"alerts_export_{state['token']}.csv",
            "data": buf.getvalue().encode("utf-8"),
            "content_type": "text/csv", "caption": caption}


def _es_render_page(language: str, assistant: "soc.SocAssistant",
                    state: Dict[str, Any], page: int, *, include_export: bool) -> BotReply:
    import siem_nl_query as _nlq
    query = _nlq.parse_query(state.get("raw", ""))
    page = max(1, int(page or 1))
    limit_n = int(getattr(query, "limit_n", 0) or 0) if query else 0
    remaining_limit = max(0, limit_n - (page - 1) * _ES_PAGE_SIZE) if limit_n else _ES_PAGE_SIZE
    requested_size = min(_ES_PAGE_SIZE, remaining_limit) if limit_n else _ES_PAGE_SIZE
    cursor = state["cursors"].get(page)
    result = assistant.search_alert_page(
        size=max(1, requested_size), since=query.since if query else None,
        until=query.until if query else None, severity=(query.severity if query else ""),
        host=(query.host if query else ""), rule=(query.rule if query else ""),
        event_id=(query.event_id if query else ""), search_after=cursor,
        sort_order=str(state.get("sort_order") or "desc"),
    )
    if result.get("error"):
        return BotReply(t(language, f"Elastic query failed: {result['error']}. Partial result; nothing was silently substituted.",
                          f"فشل استعلام Elastic: {result['error']}. النتيجة جزئية ولم يتم استبدال المصدر بصمت."))
    if page == 1 or not state.get("total"):
        state["total"] = max(0, int(result.get("total") or 0))
    source_total = max(0, int(state.get("total") or 0))
    total = min(source_total, limit_n) if limit_n else source_total
    batch = result.get("alerts") or []
    page_count = max(1, (total + _ES_PAGE_SIZE - 1) // _ES_PAGE_SIZE)
    if page > page_count:
        return BotReply(t(language,
                          f"Page {page} is outside this result (1-{page_count}); refresh the search.",
                          f"الصفحة {page} خارج النتيجة (1-{page_count})؛ حدّث البحث."))
    first_row = (page - 1) * _ES_PAGE_SIZE + 1 if batch else 0
    last_row = (page - 1) * _ES_PAGE_SIZE + len(batch) if batch else 0
    fetched = min(total, last_row)
    has_more = bool(result.get("next_sort")) and fetched < total
    with _BOT_STATE_LOCK:
        if has_more:
            state["cursors"][page + 1] = result.get("next_sort")
        else:
            state["cursors"].pop(page + 1, None)
        state["current_page"] = page
    remaining = max(0, total - fetched)
    heading = t(
        language,
        f"Page {page}/{page_count} | Matching: {source_total} | Displaying: {first_row}-{last_row} of {total} | Remaining: {remaining}",
        f"صفحة {page}/{page_count} | إجمالي المطابق: {source_total} | عرض {first_row}-{last_row} من {total} | المتبقي: {remaining}",
    )
    if limit_n:
        heading += t(language, f" | Requested latest: {limit_n}; found: {total}",
                     f" | المطلوب من الأحدث: {limit_n}؛ الموجود: {total}")
    window = ""
    if query and (query.since or query.until):
        window = t(language,
                   f" | UTC range [{query.since or '…'} , {query.until or '…'}) (Africa/Cairo)",
                   f" | النطاق UTC [{query.since or '…'} , {query.until or '…'}) (القاهرة)")
    from datetime import datetime, timezone
    checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    latest_event = (batch[0].get("ts") or batch[0].get("timestamp")) if batch else ""
    source_update = next((a.get("source_updated_at") for a in batch if a.get("source_updated_at")), None)
    freshness = t(language,
                  f" | Checked: {checked_at}" + (f" | Latest matching event: {latest_event}" if latest_event else ""),
                  f" | آخر فحص للمصدر: {checked_at}" + (f" | أحدث حدث مطابق: {latest_event}" if latest_event else ""))
    update_note = (t(language, f" | Source update: {source_update}", f" | تحديث المصدر: {source_update}")
                   if source_update else
                   t(language, " | Source update timestamp: not provided by the alert index",
                     " | وقت تحديث المصدر غير متاح في فهرس التنبيهات"))
    lines = [heading + window + freshness + update_note]
    if not batch:
        lines.append(t(language, "0 alerts in this page/range.", "لا توجد تنبيهات في هذه الصفحة/النطاق."))
    for offset, alert in enumerate(batch):
        aid = str(alert.get("alert_id") or "unknown")
        rule = _bounded_text(alert.get("rule") or alert.get("rule_name") or "unknown rule", 96)
        severity = _bounded_text(alert.get("severity") or "unknown", 24)
        event_time = _bounded_text(alert.get("ts") or alert.get("timestamp") or "unknown", 40)
        host = _bounded_text(alert.get("host") or "unknown host", 80)
        lines.append(
            f"<b>{first_row + offset}.</b> <code>{html.escape(aid[:80])}</code> | "
            f"{html.escape(rule)} | {html.escape(severity)} | {html.escape(event_time)} UTC | {html.escape(host)}"
        )
        extras = []
        category = alert.get("event_category")
        event_code = alert.get("event_code")
        status = alert.get("status")
        report_id = alert.get("report_id")
        details = alert.get("reason") or alert.get("message")
        if category or event_code:
            source = "/".join(str(x) for x in (category, event_code) if x)
            extras.append(t(language, "Source/Event: ", "المصدر/الحدث: ") + _bounded_text(source, 72))
        if status:
            extras.append(t(language, "Status: ", "الحالة: ") + _bounded_text(status, 32))
        if report_id:
            extras.append(t(language, "Report: ", "التقرير: ") + _bounded_text(report_id, 64))
        if details:
            extras.append(t(language, "Details: ", "التفاصيل: ") + _bounded_text(details, 140))
        if extras:
            lines.append("   " + " | ".join(html.escape(part) for part in extras))
    if batch:
        lines.append(t(language,
                       "Use <code>/select ID</code> to open an alert; Refresh reloads the result and Export CSV is optional.",
                       "استخدم <code>/select ID</code> لفتح التنبيه؛ زر التحديث يعيد البحث وتصدير CSV اختياري."))
    markup = _es_markup(state["token"], page, total, has_more, batch, language)
    attachments = [_es_export_csv(language, assistant, state)] if include_export else []
    return BotReply("\n".join(lines), reply_markup=markup, attachments=attachments or None,
                    edit_message_id=state.get("message_id"), view_token=state.get("token"))


def _bounded_text(value: Any, limit: int) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    return text if len(text) <= limit else text[: max(1, limit - 1)] + "…"


def _es_alerts_page_reply(
    language: str,
    assistant: "soc.SocAssistant",
    raw_text: str,
    severity: str = "",
    host: str = "",
    identity: str = "",
    chat_id: Any = None,
) -> BotReply:
    """ES-backed alert pages with a reliable, per-session pagination state."""
    import siem_nl_query as _nlq
    query = _nlq.parse_query(str(raw_text or ""))
    date_mentioned = bool(re.search(
        r"(\d{4}-\d{2}-\d{2}|\d{1,2}[/-]\d{1,2}[/-]\d{4}|تاريخ|date\s|يوم\s+\d)",
        str(raw_text or ""), re.I))
    if date_mentioned and not (query and (query.since or query.until)):
        return BotReply(t(language,
                          "The date or date range is invalid or unclear; use YYYY-MM-DD and resend the request.",
                          "التاريخ أو النطاق غير صحيح أو غير واضح؛ استخدم YYYY-MM-DD وأعد الطلب."))
    page = max(1, _parse_alerts_page(raw_text) or 1)
    state = _es_state_create(query, raw_text, severity or (query.severity if query else ""),
                             host or (query.host if query else ""), identity, chat_id=chat_id)
    return _es_render_page(language, assistant, state, page, include_export=False)


def _has_live_alert_page_source(assistant: Any) -> bool:
    """True only when the configured backend supports authoritative paging."""
    if assistant is None or not callable(getattr(assistant, "search_alert_page", None)):
        return False
    backend = getattr(assistant, "kibana", None)
    if backend is not None and not callable(getattr(backend, "search_alert_page", None)):
        return False
    return True


def _alerts_page_reply(
    language: str,
    assistant: Optional["soc.SocAssistant"],
    raw_argument: str,
    *,
    severity: str = "",
    host: str = "",
    hours: int = 0,
    identity: str = "",
    chat_id: Any = None,
) -> BotReply:
    """Shared /alerts implementation for the slash command and NL intent.

    Served from the reconciled inventory (canonical manifest union reports
    index [union KB when SIEM_KB_DIR is set] union optional live Kibana
    signals), deduplicated by exact alert_id — never from a single live
    window alone.
    """
    mode = "all"
    argument_text = str(raw_argument or "").strip().lower()
    local_status_view = (argument_text in {"pending", "uninvestigated", "pending-review", "reviewed", "review", "needs_review", "investigated"}
                         or argument_text.startswith("pending"))
    if not local_status_view and _has_live_alert_page_source(assistant):
        if re.fullmatch(r"\d+", argument_text) and int(argument_text) > 1:
            return BotReply(t(language,
                              "Start with /alerts, then use Next or /next to move through pages.",
                              "ابدأ بـ /alerts ثم استخدم التالي أو /next للتنقل بين الصفحات."))
        return _es_alerts_page_reply(language, assistant, str(raw_argument or ""),
                                     severity=severity, host=host, identity=identity, chat_id=chat_id)
    if argument_text in {"pending", "uninvestigated", "pending-review"} or argument_text.startswith("pending"):
        mode = "pending"
    elif argument_text in {"reviewed", "review", "needs_review"}:
        mode = "reviewed"
    elif argument_text == "investigated":
        mode = "investigated"
    import siem_nl_query as _nlq
    nl_query = _nlq.parse_query(str(raw_argument or ""))
    page = _parse_alerts_page(raw_argument)
    hours = hours if hours > 0 else 72
    live_alerts: List[Dict[str, Any]] = []
    live_problem: Optional[str] = None
    if assistant is not None:
        try:
            live_alerts, _live_source, live_problem = assistant.recent_alerts(limit=20, hours=hours)
        except Exception as exc:  # noqa: BLE001 - surface the failure honestly
            live_alerts = []
            live_problem = f"Elastic query failed: {str(exc)[:160]}"
    try:
        import siem_inventory
        inventory = siem_inventory.load_inventory(live_alerts=live_alerts)
    except Exception as exc:  # noqa: BLE001 - inventory failure must be surfaced, never silently swapped
        LOG.warning("inventory load failed: %s", exc)
        return BotReply(t(language,
                          f"Alert inventory unavailable: {html.escape(str(exc)[:120])}. "
                          "The live data source was NOT used as a silent fallback; "
                          "please retry later.",
                          f"تعذر تحميل جرد التنبيهات: {html.escape(str(exc)[:120])}. "
                          "لم يتم استبدال المصدر بتدفق حي بصمت؛ يرجى إعادة المحاولة لاحقًا."))
    if mode != "all":
        inventory = siem_inventory.filter_inventory(inventory, mode=mode)
    if nl_query and (nl_query.since or nl_query.until):
        inventory = [a for a in inventory
                     if (not nl_query.since or str(a.get("ts") or "") >= nl_query.since)
                     and (not nl_query.until or str(a.get("ts") or "") < nl_query.until)]
    if nl_query and nl_query.severity and not severity:
        severity = nl_query.severity
    if nl_query and nl_query.host and not host:
        host = nl_query.host
    if nl_query and nl_query.verdict:
        import siem_nl_query as _nlq2
        inventory = _nlq2.apply_filters(inventory, _nlq2.AlertQuery(verdict=nl_query.verdict, raw=nl_query.raw))
    if nl_query and nl_query.event_id:
        inventory = [a for a in inventory if str(a.get("event_id") or "") == nl_query.event_id]
    problem: Optional[str] = None
    if not inventory:
        problem = ("no alerts in the reconciled inventory" if mode == "all"
                   else f"no alerts with mode={mode}")
        if live_problem:
            problem += f"; {live_problem}"
    elif live_problem:
        problem = live_problem
    source = "reconciled inventory (manifest + reports index)"
    filtered = inventory
    if severity:
        needle = severity.lower()
        filtered = [a for a in filtered if needle in str(a.get("severity") or "").lower()]
    if host:
        needle = host.lower()
        filtered = [a for a in filtered if needle in str(a.get("host") or "").lower()]
    note_parts = []
    if nl_query and (nl_query.since or nl_query.until):
        note_parts.append(f"range (UTC): {nl_query.since or '…'} -> {nl_query.until or '…'}")
    if nl_query and nl_query.verdict:
        note_parts.append(f"verdict={nl_query.verdict}")
    if severity or host:
        label = []
        if severity:
            label.append(f"severity={severity}")
        if host:
            label.append(f"host~{host}")
        note_parts.append("filter: " + ", ".join(label))
    if not filtered and not problem:
        problem = "no alerts matched the filter"
    if note_parts:
        problem = ((problem + "; ") if problem else "") + "; ".join(note_parts)
    import siem_nl_query as _nlq2
    if _nlq2.requests_latest_without_number(str(raw_argument or "")):
        return BotReply(t(language,
                          "How many alerts would you like to see? "
                          "For example: <code>last 5 alerts</code> or <code>/alerts pending</code>.",
                          "كام تنبيهًا عايز تشوف؟ مثال: <code>آخر 5 تنبيهات</code> أو <code>/alerts pending</code>."))
    statuses = _alert_status_map(assistant)
    if nl_query and nl_query.limit_n:
        limited = filtered[: int(nl_query.limit_n)]
        note = "; ".join(note_parts)
        return _render_latest_n(
            language,
            limited,
            int(nl_query.limit_n),
            note=note,
            statuses=statuses,
        )
    token = _inventory_state_create(filtered, source, problem, language, statuses, identity, chat_id)
    reply = _inventory_render_page(token, identity, chat_id, page)
    return reply or BotReply(t(language, "This alerts view expired; resend the query.",
                              "انتهت صلاحية عرض التنبيهات؛ أعد إرسال الطلب."))


def _alert_detail_reply(
    language: str,
    assistant: Optional["soc.SocAssistant"],
    raw_argument: str,
    ambiguous_ids: str = "",
) -> str:
    if ambiguous_ids:
        # Several complete alert ids in one message: the request is ambiguous,
        # so the console asks which one instead of silently answering for the
        # first (and never falls back to the whole inventory).
        short = [f"<code>{html.escape(a[:12])}…</code>"
                 for a in str(ambiguous_ids).split(",") if a]
        listed = ", ".join(short)
        return t(
            language,
            f"Your message contains several alert IDs ({listed}). "
            f"Which one do you mean? Send the full 64-character ID.",
            f"رسالتك تحتوي على عدة معرّفات تنبيه ({listed}). "
            f"أي تنبيه تقصد؟ أرسل المعرّف الكامل (64 حرفًا).",
        )
    if assistant is None:
        return t(language, "Elastic queries are not configured in this process.",
                 "استعلامات Elastic غير مهيأة في هذه العملية.")
    try:
        alert, source, note = assistant.alert_detail(raw_argument)
    except Exception as exc:  # noqa: BLE001
        return t(language, f"Alert lookup failed: {html.escape(str(exc)[:160])}",
                 f"فشل البحث عن التنبيه: {html.escape(str(exc)[:160])}")
    if alert is None:
        return t(language, f"Alert <code>{html.escape(raw_argument)}</code> was not found ({html.escape(source)}).",
                 f"لم يتم العثور على التنبيه <code>{html.escape(raw_argument)}</code> ({html.escape(source)}).")
    body = _format_alert_detail(alert, language)
    raw_tags = _alert_status_map(assistant).get(str(alert.get("alert_id") or ""), [])
    tags = list(dict.fromkeys(raw_tags))
    if tags:
        body += "\n" + t(language, f"Investigation status: {', '.join(html.escape(s) for s in tags)}",
                        f"حالة التحقيق: {'، '.join(html.escape(s) for s in tags)}")
    if note:
        body += "\n\n" + t(language, f"Note: {html.escape(note)}", f"ملاحظة: {html.escape(note)}")
    return body


def _latest_alert_reply(
    language: str,
    assistant: Optional["soc.SocAssistant"],
    session_key: str,
    original_text: str = "",
) -> str:
    """Retrieve the ACTUAL latest available alert (production path: Kibana then audit trail).

    Never invents or substitutes an alert; when retrieval fails or no alert exists,
    the truth is stated explicitly.
    """
    import siem_soc_assistant as soc

    if assistant is None:
        return t(language, "Elastic queries are not configured in this process.",
                 "استعلامات Elastic غير مهيأة في هذه العملية.")
    try:
        alerts, source, problem = assistant.recent_alerts(limit=1, hours=24 * 30)
    except Exception as exc:  # noqa: BLE001 - backend failure must be truthful, never faked
        return t(
            language,
            f"The latest alert could not be retrieved ({html.escape(str(exc)[:160])}). No alert is shown.",
            f"تعذر استرجاع آخر تنبيه ({html.escape(str(exc)[:160])}). لا يمكن عرض تنبيه.",
        )
    if not alerts:
        if problem:
            return t(language, f"No alert is available right now ({html.escape(problem)}).",
                     f"لا يوجد تنبيه متاح حاليًا ({html.escape(problem)}).")
        return t(language, "No alerts are available right now (Elastic or local audit trail returned none).",
                 "لا توجد تنبيهات متاحة حاليًا (لم تُرجع Elastic أو سجل التدقيق أي تنبيه).")
    first = alerts[0]
    alert_id = str(first.get("alert_id") or "").strip()
    if not alert_id:
        return t(language, "The latest alert was retrieved but it carries no alert identifier; cannot proceed.",
                 "تم استرجاع آخر تنبيه لكنه لا يحمل معرّف تنبيه؛ لا يمكن المتابعة.")
    set_session_alert(session_key, alert_id)
    stored = soc.stored_investigation_for_alert(alert_id)
    if stored is not None:
        inv, _ctx = stored
        verdict = str(inv.get("verdict") or "INCONCLUSIVE").upper()
        verdict_conf = inv.get("verdict_confidence")
        conf_txt = f"{verdict_conf}%" if verdict_conf is not None else t(language, "not recorded", "غير موثقة")
        verdict_line = t(
            language,
            f"• Audited verdict: {verdict} (confidence {conf_txt} — audited analyst triage, preserved verbatim)",
            f"• الحكم المُراجع: {verdict} (ثقة {conf_txt} — قرار المحلل المدقق، محفوظ كما هو بدون تغيير)",
        )
    else:
        verdict_line = t(language, "• Stored investigation: none (not yet investigated).",
                         "• التحقيق المخزن: غير متوفر بعد.")
    lines = [
        t(language, "<b>Latest available alert</b>", "<b>آخر تنبيه متاح</b>") + f" <i>({html.escape(source)})</i>",
        f"• {t(language, 'Alert ID', 'المعرّف')}: <code>{html.escape(alert_id)}</code>",
        f"• {t(language, 'Rule', 'القاعدة')}: {html.escape(str(first.get('rule') or 'Not Available'))}",
        f"• {t(language, 'Severity / risk', 'الخطورة / المخاطر')}: "
        f"{html.escape(str(first.get('severity') or '—'))} / {html.escape(str(first.get('risk_score') or '—'))}",
        f"• {t(language, 'Host', 'المضيف')}: {html.escape(str(first.get('host') or 'Not Available'))}",
        f"• {t(language, 'Timestamp', 'الوقت')}: "
        + html.escape(timefmt.display_time(first.get("ts"), language)
                      if first.get("ts") else "Not Available"),
        verdict_line,
    ]
    if problem:
        lines.append(t(language, f"Note: {html.escape(problem)}", f"ملاحظة: {html.escape(problem)}"))
    lines.append(
        t(language, "Ask about the same alert: e.g. «why this verdict?» / «show evidence» / «timeline».",
          "اسأل عن نفس التنبيه: مثل «ليه الحكم ده؟» / «وريني الدليل» / «إيه اللي حصل؟».")
    )
    return "\n".join(lines)


def _kb_analyst_review_reply(language: str, limit: int = 10) -> str:
    """List investigations held for analyst review.

    Source: the KB (SIEM_KB_DIR) when configured, else the reports index
    (same underlying data today); never Ollama, never a new investigation.
    """
    import siem_investigation_kb as kb

    rows: List[Dict[str, Any]] = []
    source_note = "knowledge base"
    try:
        store = kb.KBStore()
        rows = store.search(analysis_status="needs_analyst_review", latest_only=True, limit=limit)
    except kb.KbNotConfigured:
        try:
            import siem_soc_report as sr
            index_path = Path(sr.sn.REPORTS_INDEX_DEFAULT)
        except Exception:
            index_path = None
        source_note = "reports index (KB not configured)"
        if index_path is not None and index_path.is_file():
            best: Dict[str, Dict[str, Any]] = {}
            for line in index_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(row, dict):
                    continue
                if str(row.get("analysis_status") or "") != "needs_analyst_review":
                    continue
                key = str(row.get("alert_id") or "")
                prior = best.get(key)
                if prior is None or str(row.get("ts") or "") >= str(prior.get("ts") or ""):
                    best[key] = row
            rows = sorted(best.values(), key=lambda r: str(r.get("ts") or ""), reverse=True)[:limit]

    header = t(
        language,
        f"<b>Alerts held for analyst review</b> ({html.escape(source_note)})",
        f"<b>التنبيهات المحتجزة للمراجعة</b> ({html.escape(source_note)})",
    )
    if not rows:
        return header + "\n" + t(
            language,
            "No alerts currently require analyst review.",
            "لا توجد تنبيهات حاليًا تحتاج مراجعة محلل.",
        )
    lines = [header]
    for row in rows:
        lines.append(
            f"• <code>{html.escape(str(row.get('alert_id') or '')[:16])}…</code> — "
            f"{html.escape(str(row.get('rule_name') or 'Not Available')[:80])}\n"
            f"   {t(language, 'Host', 'المضيف')} {html.escape(str(row.get('host') or '—'))} · "
            f"{html.escape(str(row.get('severity') or '—'))} · "
            f"<code>{html.escape(str(row.get('report_id') or ''))}</code>"
        )
    return "\n".join(lines)
def _delivery_failed_count() -> Optional[int]:
    """Best-effort count of failed delivery attempts from the journal; None if unreadable."""
    import os
    candidates = [os.environ.get("NOTIFY_JOURNAL", "").strip(),
                  "/opt/cybershield-siem/state/notify.delivery.jsonl"]
    path = next((p for p in candidates if p and Path(p).is_file()), None)
    if path is None:
        return None
    failed = 0
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if str(row.get("status") or "").lower() in {
                    "failed_retryable", "failed", "telegram_send_failed", "delivery_failed",
                }:
                    failed += 1
        return failed
    except OSError:
        return None


def _pipeline_state_paths() -> Dict[str, Path]:
    """Resolve the durable state paths used by the status views.

    The production deployment keeps them in the protected state directory; a
    local run keeps them next to the modules.  Nothing here writes.
    """
    import os

    def _first_env(*names: str) -> str:
        for name in names:
            value = os.environ.get(name, "").strip()
            if value:
                return value
        return ""

    def _resolve(env_names, production_path, local_path) -> str:
        """An explicitly configured path always wins.

        Falling back to another file when the operator configured one would
        show the wrong numbers, so a configured path is used verbatim even
        when it cannot be read (the reply then says so honestly).
        """
        configured = _first_env(*env_names)
        if configured:
            return configured
        if production_path and Path(production_path).is_file():
            return production_path
        return str(local_path)

    audit = _resolve(("SIEM_AUDIT_LOG",), None, _APP_DIR / "audit.jsonl")
    journal = _resolve(
        ("NOTIFY_JOURNAL",),
        "/opt/cybershield-siem/state/notify.delivery.jsonl",
        _APP_DIR / "notify.delivery.jsonl",
    )
    reports_dir = _resolve(("SIEM_REPORTS_DIR",), None, _APP_DIR / "reports")
    report_index = _resolve(
        ("SIEM_REPORTS_INDEX",),
        None,
        Path(reports_dir) / "report.index.jsonl",
    )
    return {
        "audit": Path(audit),
        "journal": Path(journal),
        "report_index": Path(report_index),
    }


def _system_status_reply(language: str, assistant: Optional["soc.SocAssistant"], raw_text: str = "") -> str:
    """Pipeline + service status built strictly from persisted state."""
    import siem_pipeline_state as pipeline

    paths = _pipeline_state_paths()
    lines = [t(language, "<b>System status</b>", "<b>حالة النظام</b>")]
    missing = [
        name for name in ("audit", "journal", "report_index")
        if not paths[name].is_file()
    ]
    if missing:
        lines.append(
            t(language,
              "Warning: the durable state could not be read from: "
              + ", ".join(str(paths[name]) for name in missing)
              + " — the counters below are therefore incomplete.",
              "تحذير: تعذّرت قراءة الحالة المحفوظة من: "
              + ", ".join(str(paths[name]) for name in missing)
              + " — الأعداد أدناه غير مكتملة.")
        )
    try:
        counters = pipeline.pipeline_counters(
            paths["audit"], paths["journal"], paths["report_index"]
        )
        statuses = pipeline.reconcile(
            paths["audit"], paths["journal"], paths["report_index"]
        )
    except Exception as exc:  # noqa: BLE001 - report honestly, never crash the bot
        lines.append(
            t(language,
              f"Could not read the durable pipeline state: {html.escape(str(exc)[:160])}",
              f"تعذّرت قراءة حالة المسار المحفوظة: {html.escape(str(exc)[:160])}")
        )
        return "\n".join(lines)

    def _row(en_caption: str, ar_caption: str, value: str) -> str:
        return t(language, en_caption, ar_caption) + f" <b>{html.escape(str(value))}</b>"

    lines.append(_row("Alerts captured: ", "التنبيهات الملتقطه: ", counters.get("alerts_captured", 0)))
    lines.append(_row("Reports generated: ", "التقارير المُولَّدة: ", counters.get("reports_generated", 0)))
    lines.append(_row(
        "Investigations completed: ", "التحقيقات المكتملة: ",
        counters.get("investigations_completed", 0)))
    lines.append(_row(
        "Awaiting analyst review: ", "بانتظار مراجعة المحلل: ",
        counters.get("investigations_awaiting_review", 0)))
    lines.append(_row(
        "Notifications delivered: ", "الإشعارات المُرسَلة: ",
        counters.get("notifications_delivered", 0)))
    lines.append(_row(
        "Notifications pending: ", "الإشعارات المعلّقة: ",
        counters.get("notifications_pending", 0)))
    lines.append(_row(
        "Notifications failed: ", "الإشعارات الفاشلة: ",
        counters.get("notifications_failed", 0)))
    lines.append(_row(
        "Alerts with retryable failures: ", "تنبيهات فيها أخطاء قابلة لإعادة المحاولة: ",
        counters.get("alerts_retryable_failures", 0)))

    lines.append("")
    lines.append(t(language, "<b>Last activity</b>", "<b>آخر نشاط</b>"))
    lines.append(_row("Last alert captured (UTC): ", "آخر تنبيه تم التقاطه (UTC): ",
                      counters.get("last_capture_utc") or "never"))
    lines.append(_row("Last investigation (UTC): ", "آخر تحقيق (UTC): ",
                      counters.get("last_investigation_utc") or "never"))
    lines.append(_row("Last confirmed delivery (UTC): ", "آخر إرسال مؤكد (UTC): ",
                      counters.get("last_delivery_utc") or "never"))

    queued = [s for s in statuses if s.lifecycle == "PIPELINE_PENDING"]
    review = [s for s in statuses if s.lifecycle == "NEEDS_ANALYST_REVIEW"]
    retry = [s for s in statuses if s.lifecycle == "RETRY_WAIT"]
    stranded = [s for s in statuses if s.stranded]

    lines.append("")
    lines.append(t(language, "<b>Outstanding work</b>", "<b>أعمال معلّقة</b>"))
    lines.append(_row("Alerts waiting for the pipeline: ", "تنبيهات بانتظار المسار: ", len(queued)))
    lines.append(_row("Alerts awaiting analyst review: ", "تنبيهات بانتظار مراجعة المحلل: ", len(review)))
    lines.append(_row("Alerts in retry: ", "تنبيهات في إعادة محاولة: ", len(retry)))
    lines.append(_row(
        "Captured but never reported or delivered: ",
        "ملتقط لكن لم يُبلَّغ عنه ولم يُسلَّم: ", len(stranded)))
    if stranded:
        for status in stranded[:5]:
            lines.append(
                "• <code>" + html.escape(status.alert_id[:24]) + "</code> "
                + html.escape(status.rule_name or status.triage_status or "no rule")
            )
    if review:
        for status in review[:5]:
            lines.append(
                "• <code>" + html.escape(status.alert_id[:24]) + "</code> "
                + html.escape(status.delivery_status or "needs_analyst_review")
            )

    if assistant is not None:
        try:
            health = assistant.health()
        except Exception as exc:  # noqa: BLE001
            health = {}
            lines.append(
                t(language,
                  f"Dependency health check failed: {html.escape(str(exc)[:140])}",
                  f"فشل فحص الاعتماديات: {html.escape(str(exc)[:140])}")
            )
        es = (health or {}).get("elasticsearch") or {}
        ollama = (health or {}).get("ollama") or {}
        if es:
            lines.append(_row("Elasticsearch: ", "إيلاستيكسيرش: ", es.get("status") or es.get("error") or "unknown"))
        if ollama:
            lines.append(_row("Ollama: ", "أولمّا: ", ollama.get("status") or ollama.get("error") or "unknown"))
    else:
        lines.append(t(
            language,
            "Dependency health: not configured in this process",
            "حالة الاعتماديات: غير مهيأة في هذه العملية",
        ))

    lines.append("")
    lines.append(t(
        language,
        "All numbers above come from the persisted audit journal, delivery journal and report index.",
        "كل الأرقام أعلاه مأخوذة من سجل التدقيق وسجل التسليم وفهرس التقارير المحفوظة.",
    ))
    return "\n".join(lines)


def _delivery_diagnosis_reply(language: str, assistant: Optional["soc.SocAssistant"], alert_id: str) -> str:
    """Explain, from persisted state, why an alert was or was not delivered."""
    import siem_pipeline_state as pipeline

    paths = _pipeline_state_paths()
    wanted = str(alert_id or "").strip()
    lines = [t(language, "<b>Delivery diagnosis</b>", "<b>تشخيص التسليم</b>")]
    if not wanted:
        lines.append(t(language, "No Alert ID was provided.", "لم يتم توفير Alert ID."))
        return "\n".join(lines)
    try:
        statuses = pipeline.reconcile(paths["audit"], paths["journal"], paths["report_index"])
        journal_rows = [
            row for row in pipeline.read_journal_records(paths["journal"])
            if str(row.get("alert_id") or "").startswith(wanted)
        ]
    except Exception as exc:  # noqa: BLE001
        lines.append(
            t(language,
              f"Could not read the durable state: {html.escape(str(exc)[:160])}",
              f"تعذّرت قراءة الحالة المحفوظة: {html.escape(str(exc)[:160])}")
        )
        return "\n".join(lines)

    match = next((s for s in statuses if s.alert_id.startswith(wanted)), None)
    if match is None and not journal_rows:
        lines.append(
            t(language,
              f"No stored alert matches <code>{html.escape(wanted[:24])}</code>.",
              f"لا يوجد تنبيه محفوظ يطابق <code>{html.escape(wanted[:24])}</code>.")
        )
        return "\n".join(lines)

    if match is not None:
        lines.append(
            t(language, "Alert ID: ", "معرف التنبيه: ")
            + "<code>" + html.escape(match.alert_id) + "</code>"
        )
        lines.append(t(language, "Rule: ", "القاعدة: ") + html.escape(match.rule_name or "-"))
        lines.append(t(language, "Severity: ", "الخطورة: ") + html.escape(match.severity or "-"))
        lines.append(t(language, "Collected: ", "وقت الالتقاط: ")
                     + html.escape(timefmt.display_time(match.collected_at, language)
                                   if match.collected_at else "-"))
        lines.append(t(language, "Triage status: ", "حالة الفرز: ")
                     + html.escape(match.triage_status or "-"))
        lines.append(t(language, "Report: ", "التقرير: ") + html.escape(match.report_id or "-"))
        lines.append(t(language, "Report status: ", "حالة التقرير: ")
                     + html.escape(match.report_status or "-"))
        lines.append(t(language, "Investigation status: ", "حالة التحقيق: ")
                     + html.escape(match.investigation_status or "-"))
        lines.append(t(language, "Delivery status: ", "حالة التسليم: ")
                     + html.escape(match.delivery_status or "no delivery attempt"))
        lines.append(t(language, "Pipeline state: ", "حالة المسار: ")
                     + html.escape(match.pipeline_state or "-"))
        if match.message_id is not None:
            lines.append(t(language, "Telegram message id: ", "معرف رسالة تليجرام: ")
                         + html.escape(str(match.message_id)))
        if match.pipeline_detail:
            lines.append(t(language, "Detail: ", "التفاصيل: ")
                         + html.escape(match.pipeline_detail[:300]))

    if journal_rows:
        lines.append("")
        lines.append(t(language, "<b>Delivery journal</b>", "<b>سجل التسليم</b>"))
        for row in journal_rows[-8:]:
            lines.append(
                "• {ts} · {channel} · {status} · {fmt}{mid}".format(
                    ts=html.escape(timefmt.display_time(row.get("ts"), language)
                                   if row.get("ts") else ""),
                    channel=html.escape(str(row.get("channel") or "")),
                    status=html.escape(str(row.get("status") or "")),
                    fmt=html.escape(str(row.get("attachment_format") or "")),
                    mid=("" if row.get("message_id") is None
                         else " · id=" + html.escape(str(row.get("message_id")))),
                )
            )
    return "\n".join(lines)


#: The four artifacts agreed for Telegram delivery (DOCX is outside the
#: operational four-file contract and is never reported by this command).
_DELIVERY_STATUS_FORMATS = ("pdf", "html", "json", "md")


def _latest_report_row(alert_id: str = "", session_key: str = "") -> Optional[Dict[str, Any]]:
    """Return the newest persisted report-index row, or None.

    Order of preference: an explicit Alert ID, then the alert bound to this
    chat session, then the newest stored row. Nothing is inferred beyond the
    stored index.
    """
    import siem_report as _report

    index_path = _pipeline_state_paths()["report_index"]
    if not index_path.is_file():
        return None
    wanted = str(alert_id or "").strip().lower()
    if not wanted:
        wanted = str(get_session_alert(str(session_key or "")) or "").strip().lower()
    rows: List[Dict[str, Any]] = []
    try:
        for line in index_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict):
                continue
            if wanted and str(row.get("alert_id") or "").lower() != wanted:
                continue
            rows.append(row)
    except OSError:
        return None
    if not rows:
        return None
    return max(rows, key=lambda r: str(r.get("ts") or ""))


def _file_delivery_status_reply(
    language: str,
    assistant: Optional["soc.SocAssistant"],
    session_key: str = "",
    alert_id: str = "",
) -> str:
    """Per-artifact delivery status from stored state only. Never calls Ollama.

    The four statuses are derived from the artifact manifest (generation and
    validation) and from the durable document-attempt journal (queue/send).
    A test-transport capture or a dry-run entry is **never** reported as a real
    delivery, and an absent record is reported as pending — never invented.
    """
    import siem_artifact_manifest as manifest
    import siem_notify

    title = t(language, "<b>File delivery status</b>", "<b>حالة إرسال الملفات</b>")
    row = _latest_report_row(alert_id, session_key)
    if row is None:
        return "\n".join([
            title,
            t(language,
              "No stored report was found for this request. No status was invented.",
              "لا يوجد تقرير محفوظ يطابق هذا الطلب. لم تُختلق أي حالة."),
        ])

    report_id = str(row.get("report_id") or "")
    paths = _pipeline_state_paths()
    try:
        art = manifest.build_artifact_manifest(
            report_id,
            reports_dir=paths["report_index"].parent,
            index_path=paths["report_index"],
            journal_path=paths["journal"],
        )
    except Exception as exc:  # noqa: BLE001 - surface, never invent
        return "\n".join([title,
                          t(language, f"Could not read the artifact manifest: {html.escape(str(exc)[:160])}",
                            f"تعذّرت قراءة قائمة الملفات: {html.escape(str(exc)[:160])}")])

    # Latest real document-attempt row per format from the durable journal.
    attempts: Dict[str, Dict[str, Any]] = {}
    try:
        for entry in siem_notify.iter_journal(paths["journal"]):
            if entry.get("event") != "document_attempt":
                continue
            if str(entry.get("report_id") or "") != report_id:
                continue
            fmt = str(entry.get("attachment_format") or "")
            if fmt in _DELIVERY_STATUS_FORMATS:
                attempts[fmt] = entry
    except Exception:
        attempts = {}

    lines = [
        title,
        t(language, "Alert ID: ", "معرف التنبيه: ")
        + "<code>" + html.escape(str(art.get("alert_id") or row.get("alert_id") or "-")) + "</code>",
        t(language, "Investigation / Report ID: ", "معرف التحقيق/التقرير: ")
        + "<code>" + html.escape(report_id or "-") + "</code>",
        t(language, "Last update (UTC): ", "آخر تحديث (UTC): ")
        + html.escape(str(art.get("generated_at") or row.get("ts") or "-")),
    ]
    last_ts = ""
    for entry in attempts.values():
        ts = str(entry.get("ts") or "")
        if ts > last_ts:
            last_ts = ts
    if last_ts:
        lines.append(t(language, "Last delivery update (UTC): ", "آخر تحديث للتسليم (UTC): ")
                     + html.escape(last_ts))

    for fmt in _DELIVERY_STATUS_FORMATS:
        info = (art.get("artifacts") or {}).get(fmt) or {}
        gen = str(info.get("generation_status") or "missing")
        validation = str(info.get("validation_status") or "unverified")
        if gen == "stored":
            generated = "Generated"
        elif gen == "empty":
            generated = "Failed (empty file)"
        else:
            generated = "Pending (not generated)"

        if validation == "valid":
            validated = "Validated"
        elif gen == "stored":
            validated = "Failed (invalid artifact)"
        else:
            validated = "Pending"

        entry = attempts.get(fmt) or {}
        mode = str(entry.get("mode") or "")
        status = str(entry.get("status") or "")
        if status == "sent" and entry.get("message_id") is not None and mode == "production":
            delivered = "Delivered (confirmed production)"
        elif status in {"test_captured", "test", "dry_run"} or mode in {"test", "dry-run", "dry_run"}:
            delivered = "Test transport only — NOT a real delivery"
        elif status in {"failed", "failed_retryable", "failed_permanent", "failed_ambiguous"}:
            delivered = "Failed"
        elif status in {"queued", "pending", "retry_scheduled"}:
            delivered = "Queued"
        else:
            delivered = "Pending (no confirmation)"
        detail = f"{generated} → {validated} → {delivered}"
        lines.append(f"• {fmt.upper()}: {html.escape(detail)}")
        error = str(entry.get("error") or "")
        if error:
            lines.append("  " + t(language, "Reason: ", "السبب: ") + html.escape(error[:240]))

    lines.append("")
    lines.append(t(
        language,
        "Statuses come only from the stored artifact manifest and delivery journal. "
        "No AI was used and no delivery was assumed without a provider confirmation.",
        "الحالات مأخوذة فقط من قائمة الملفات وسجل التسليم المحفوظ. "
        "لم يُستخدم الذكاء الاصطناعي ولم يُفترض وصول أي ملف دون تأكيد من المزود.",
    ))
    return "\n".join(lines)


def _inventory_count_reply(language: str, raw_text: "Optional[str]" = None) -> str:
    """Counts over the reconciled inventory (never invented; delivery count is honest)."""
    import siem_nl_query as nlq
    import siem_inventory

    try:
        items = siem_inventory.load_inventory()
    except Exception as exc:  # noqa: BLE001
        return t(language,
                 f"Inventory unavailable: {html.escape(str(exc)[:120])}",
                 f"تعذر تحميل الجرد: {html.escape(str(exc)[:120])}")
    query = nlq.parse_query(str(raw_text or "")) if raw_text else None
    matched = nlq.apply_filters(items, query) if query else list(items)
    c_all = siem_inventory.counts(items)
    c_match = siem_inventory.counts(matched)

    lines = [t(language, "<b>Alert inventory</b> (reconciled)", "<b>جرد التنبيهات</b> (موحّد)")]
    if query and query.describe() != "all alerts":
        lines.append(f"• {t(language, 'Filters', 'الفلاتر')}: <code>{html.escape(query.describe())}</code>")
        lines.append(f"• {t(language, 'Matching', 'المطابق')}: <b>{c_match['total']}</b>")
    else:
        lines.append(f"• {t(language, 'Total alerts', 'إجمالي التنبيهات')}: <b>{c_all['total']}</b>")
    lines.append(f"• {t(language, 'Investigated (stored)', 'مُحقَّقة (مخزّنة)')}: {c_all['investigated']}")
    lines.append(f"• {t(language, 'Awaiting investigation', 'بانتظار التحقيق')}: {c_all['pending']}")
    lines.append(f"• {t(language, 'Held for analyst review', 'محتجزة لمراجعة المحلل')}: {c_all['needs_analyst_review']}")
    failed = _delivery_failed_count()
    if failed is None:
        lines.append(t(language,
                       "• Delivery failures: unavailable (journal not readable in this process)",
                       "• فشل الإرسال: غير متاح (السجل غير مقروء في هذه العملية)"))
    else:
        lines.append(f"• {t(language, 'Delivery failures', 'فشل الإرسال')}: {failed}")
    lines.append(t(language,
                   "Use /alerts, /alerts 2, /alerts pending, /alerts critical, /alerts last 7d, /inventory.",
                   "استخدم /alerts أو /alerts 2 أو /alerts pending أو /alerts critical أو /alerts last 7d أو /inventory."))
    return "\n".join(lines)


def discover_reports(root: Optional[pathlib.Path] = None) -> Dict[str, Any]:
    """One authoritative report discovery service used by every report command.

    Reads the report index and checks the filesystem for each declared artifact;
    no stale in-memory cache is used, so newly generated reports are visible
    immediately. Paths are contained under the reports root.
    """
    paths = _pipeline_state_paths()
    index_path = paths["report_index"]
    reports_root = pathlib.Path(root) if root is not None else index_path.parent
    rows: List[Dict[str, Any]] = []
    health = {"index_readable": index_path.is_file(), "entries": 0,
              "malformed": 0, "missing_files": 0, "orphans": 0}
    if index_path.is_file():
        for line in index_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            health["entries"] += 1
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                health["malformed"] += 1
                continue
            if not isinstance(row, dict):
                health["malformed"] += 1
                continue
            rid = str(row.get("report_id") or "")
            if not re.fullmatch(r"rpt-[0-9a-zA-Z_-]{6,64}", rid):
                health["malformed"] += 1
                continue
            available = []
            for fmt in ("pdf", "html", "json", "md"):
                rel = row.get(f"{fmt}_path")
                if not rel:
                    continue
                candidate = (reports_root / str(rel)).resolve()
                try:
                    contained = candidate == reports_root.resolve() or reports_root.resolve() in candidate.parents
                except OSError:
                    contained = False
                if contained and candidate.is_file() and candidate.stat().st_size > 0:
                    available.append(fmt)
                else:
                    health["missing_files"] += 1
            rows.append({"report_id": rid, "alert_id": row.get("alert_id"),
                         "ts": row.get("ts") or row.get("generated_at"),
                         "formats": available})
    rows.sort(key=lambda r: str(r.get("ts") or ""), reverse=True)
    by_date: Dict[str, int] = {}
    for row in rows:
        day = str(row.get("ts") or "")[:10]
        if day:
            by_date[day] = by_date.get(day, 0) + 1
    return {"reports": rows, "total": len(rows), "by_date": by_date,
            "latest_report_id": rows[0]["report_id"] if rows else "",
            "latest_ts": rows[0].get("ts") if rows else "",
            "health": health}


def _report_inventory_reply(language: str) -> str:
    data = discover_reports()
    h = data["health"]
    lines = [t(language, "<b>Report inventory</b>", "<b>جرد التقارير</b>")]
    lines.append(f"• {t(language, 'Total reports', 'إجمالي التقارير')}: <b>{data['total']}</b>")
    lines.append(f"• {t(language, 'Latest report ID', 'آخر معرّف تقرير')}: "
                 f"<code>{html.escape(data['latest_report_id'] or '-')}</code>")
    lines.append(f"• {t(language, 'Latest creation (UTC)', 'آخر إنشاء (UTC)')}: "
                 f"{html.escape(str(data['latest_ts'] or '-'))}")
    for day, count in sorted(data["by_date"].items(), reverse=True)[:7]:
        lines.append(f"• {html.escape(day)}: {count}")
    lines.append(f"• {t(language, 'Formats', 'الصيغ')}: PDF, HTML, JSON, Markdown")
    lines.append(f"• {t(language, 'Index health', 'صحة الفهرس')}: "
                 f"{h['entries']} entries, {h['malformed']} malformed, "
                 f"{h['missing_files']} missing files")
    lines.append(t(language, "Use /report_file pdf for the latest report.",
                   "استخدم /report_file pdf لأحدث تقرير."))
    return "\n".join(lines)


def _inventory_summary_reply(language: str, assistant, raw_argument: str = "") -> str:
    base = _inventory_count_reply(language, raw_argument or None)
    try:
        import siem_inventory
        items = siem_inventory.load_inventory()
        sev = {}
        for item in items:
            key = str(item.get("severity") or "unknown").lower()
            sev[key] = sev.get(key, 0) + 1
    except Exception:
        sev = {}
    if sev:
        parts = " · ".join(f"{html.escape(k)}={v}" for k, v in sorted(sev.items()))
        extra = f"• {t(language, 'By severity', 'حسب الخطورة')}: {parts}"
        return base + "\n" + extra
    return base


def _inventory_query_reply(language: str, assistant, raw_text: str, page: int = 1) -> "BotReply":
    """Arabic/English inventory queries (date ranges, severity/verdict/status/host/rule)."""
    import siem_nl_query as nlq
    import siem_inventory

    if nlq.requests_latest_without_number(str(raw_text or "")):
        return BotReply(t(language,
                          "How many alerts would you like to see? "
                          "For example: <code>last 5 alerts</code>.",
                          "كام تنبيهًا عايز تشوف؟ مثال: <code>آخر 5 تنبيهات</code>."))
    query = nlq.parse_query(str(raw_text or ""))
    live_alerts: List[Dict[str, Any]] = []
    live_problem: Optional[str] = None
    if assistant is not None:
        try:
            live_alerts, _src, live_problem = assistant.recent_alerts(limit=20, hours=720)
        except Exception as exc:  # noqa: BLE001
            live_alerts = []
            live_problem = f"Elastic query failed: {str(exc)[:120]}"
    try:
        items = siem_inventory.load_inventory(live_alerts=live_alerts)
    except Exception as exc:  # noqa: BLE001
        LOG.warning("inventory load failed: %s", exc)
        items = list(live_alerts)
    filtered = nlq.apply_filters(items, query)
    if query.limit_n:
        limited = filtered[: query.limit_n]
        statuses = _alert_status_map(assistant)
        return _render_latest_n(
            language,
            limited,
            int(query.limit_n),
            statuses=statuses,
        )
    notes = []
    if query.describe() != "all alerts":
        notes.append("filters: " + query.describe())
    if query.since or query.until:
        notes.append(f"range (UTC): {query.since or '…'} → {query.until or '…'}")
    if live_problem:
        notes.append(live_problem)
    source = "reconciled inventory"
    if query.describe() != "all alerts":
        source += f" ({query.describe()})"
    statuses = _alert_status_map(assistant)
    return _format_alerts_page(filtered, source, ("; ".join(notes) or None), page, language, statuses)


def _kb_attachments_for(alert_id: str) -> "Tuple[List[Dict[str, Any]], Optional[str]]":
    """PDF/HTML/JSON/MD attachments from the KB for one alert (artifact-verified bytes)."""
    try:
        import siem_investigation_kb as kb
        store = kb.KBStore()
    except Exception:
        return [], "KB not configured"
    try:
        latest = store.load(str(alert_id))
    except Exception as exc:  # noqa: BLE001
        return [], f"KB read failed: {str(exc)[:120]}"
    if not latest:
        return [], "no KB record for this alert"
    directory = Path(latest["dir"])
    meta = latest.get("meta") if isinstance(latest.get("meta"), dict) else {}
    rule_name = meta.get("rule_name")
    from siem_artifact_names import ArtifactNamingError, artifact_filename
    try:
        out_filenames = {
            fmt: artifact_filename(rule_name, str(alert_id), fmt)
            for fmt in ("pdf", "html", "json", "md")
        }
    except ArtifactNamingError as exc:
        return [], f"cannot name KB artifacts canonically: {exc}"
    types = {"pdf": "application/pdf", "json": "application/json", "md": "text/markdown",
             "html": "text/html",
             }
    out: List[Dict[str, Any]] = []
    for fmt, ctype in types.items():
        path = directory / f"investigation.{fmt}"
        if path.is_file():
            data = path.read_bytes()
            if data:
                out.append({
                    "filename": out_filenames[fmt],
                    "data": data,
                    "content_type": ctype,
                    "caption": f"{fmt.upper()} — investigation {str(alert_id)[:16]}…",
                })
    if not out:
        return [], "KB record has no artifacts"
    return out, None


def _multi_report_reply(language: str, assistant, raw_text: str) -> "BotReply":
    """Reports (summary + attachments) for the N latest alerts, grouped per alert."""
    import siem_nl_query as nlq
    import siem_soc_assistant as soc

    text_norm = str(raw_text or "").lower()
    query = nlq.parse_query(str(raw_text or ""))
    limit = query.limit_n or (5 if ("اسبوع" in text_norm or "week" in text_norm) else 4)
    live_alerts: List[Dict[str, Any]] = []
    live_problem: Optional[str] = None
    if assistant is not None:
        try:
            live_alerts, _src, live_problem = assistant.recent_alerts(limit=20, hours=720)
        except Exception:  # noqa: BLE001
            live_alerts, live_problem = [], "live Elastic unavailable"
    try:
        import siem_inventory
        items = siem_inventory.load_inventory(live_alerts=live_alerts)
    except Exception:
        items = list(live_alerts)
    if query.since or query.until:
        items = [a for a in items
                 if (not query.since or str(a.get("ts") or "") >= query.since)
                 and (not query.until or str(a.get("ts") or "") < query.until)]
    limit = max(1, min(int(limit), 20))
    capped = items[:limit]
    ATTACH_CAP = 4

    lines = [t(language,
               f"<b>Reports for the latest {len(capped)} alert(s)</b>",
               f"<b>تقارير آخر {len(capped)} تنبيهًا</b>")]
    attachments: List[Dict[str, Any]] = []
    import siem_investigation_kb as kb_module
    try:
        kb_store = kb_module.KBStore()
    except Exception:
        kb_store = None
    for i, a in enumerate(capped, 1):
        aid = str(a.get("alert_id") or "")
        verdict, report_id, inv_status = "—", "—", "pending (no stored investigation)"
        try:
            stored = soc.stored_investigation_for_alert(aid)
        except Exception:
            stored = None
        if stored:
            inv, _ctx = stored
            verdict = str(inv.get("verdict") or "—")
            report_id = str(inv.get("report_id") or "—")
            inv_status = str(inv.get("investigation_status") or inv.get("analysis_status") or "investigated")
        elif kb_store is not None:
            try:
                latest = kb_store.load(aid)
            except Exception:
                latest = None
            if latest and latest.get("meta"):
                meta = latest["meta"]
                verdict = str(meta.get("verdict") or "—") or "—"
                report_id = str(meta.get("report_id") or "—")
                inv_status = str(meta.get("analysis_status") or "pending")
        lines.append(f"{i}. <code>{html.escape(aid)}</code>")
        lines.append(
            f"   • {t(language, 'Rule', 'القاعدة')}: {html.escape(str(a.get('rule') or '—'))} | "
            f"{t(language, 'Sev', 'الخطورة')}: {html.escape(str(a.get('severity') or '—'))} | "
            f"{t(language, 'Host', 'المضيف')}: {html.escape(str(a.get('host') or '—'))}")
        lines.append(
            f"   • {t(language, 'Time', 'الوقت')}: {html.escape(str(a.get('ts') or '—'))} | "
            f"{t(language, 'Status', 'الحالة')}: {html.escape(inv_status)} | "
            f"{t(language, 'Verdict', 'الحكم')}: {html.escape(verdict)} | "
            f"<code>{html.escape(report_id)}</code>")
        if i <= ATTACH_CAP:
            if stored:
                per_attach, note = _report_attachments_from_investigation(stored[0], aid)
            else:
                per_attach, note = _kb_attachments_for(aid)
            if per_attach:
                attachments.extend(per_attach)
                lines.append(f"   • {t(language, 'Artifacts', 'الملفات')}: PDF/HTML/JSON/MD ✓")
            else:
                lines.append(f"   • {t(language, 'Artifacts', 'الملفات')}: {html.escape(str(note or 'unavailable'))}")
        else:
            lines.append(t(language,
                           f"   • Artifacts: not attached (cap {ATTACH_CAP}) — use /report {html.escape(aid[:16])}…",
                           f"   • الملفات: غير مرفقة (الحد {ATTACH_CAP}) — استخدم /report {html.escape(aid[:16])}…"))
    lines.append(t(language,
                   f"Showing up to {min(len(capped), ATTACH_CAP)} attachment set(s); use /report &lt;alert_id&gt; for any single alert.",
                   f"تظهر ملفات كاملة حتى {min(len(capped), ATTACH_CAP)}؛ استخدم /report &lt;معرّف&gt; لأي تنبيه مفرد."))
    if live_problem:
        lines.append(f"Note: {html.escape(live_problem)}")
    return BotReply("\n".join(lines), attachments=attachments or None)


def _compare_two_investigations_reply(language: str, assistant, first: str, second: str) -> str:
    import siem_soc_assistant as soc

    lines = [t(language, "<b>Investigation comparison</b>", "<b>مقارنة التحقيقات</b>")]
    for alert_id in (first, second):
        hint = str(alert_id).strip().lower()
        stored = None
        try:
            stored = soc.stored_investigation_for_alert(hint)
        except Exception:
            stored = None
        if not stored:
            lines.append(f"• {html.escape(hint[:20])}… — {t(language, 'no stored investigation (pending)', 'لا يوجد تحقيق مخزّن (معلّق)')}")
            continue
        inv, _ctx = stored
        fields = [
            ("verdict", inv.get("verdict")),
            ("confidence", inv.get("verdict_confidence")),
            ("severity", inv.get("severity")),
            ("host", inv.get("hostname") or inv.get("host")),
            ("event", inv.get("event_id")),
            ("rule", inv.get("detection_rule") or inv.get("rule_name")),
            ("status", inv.get("investigation_status") or inv.get("analysis_status")),
            ("report", inv.get("report_id")),
        ]
        lines.append(f"• <code>{html.escape(hint[:16])}…</code>")
        for label, value in fields:
            if value not in (None, ""):
                lines.append(f"   {html.escape(label)}: {html.escape(str(value))}")
    return "\n".join(lines)


def _investigate_reply(
    language: str,
    assistant: Optional["soc.SocAssistant"],
    raw_argument: str,
    session_key: str,
) -> Union[str, BotReply]:
    if assistant is None:
        return _ai_error_reply(language, RuntimeError("assistant not configured"))
    if hasattr(assistant, "investigate_alert"):
        raw = str(raw_argument or "").strip()
        candidates = _extract_alert_id_candidates(raw)
        if len(candidates) > 1:
            return t(language, "Several Alert IDs were supplied. Investigate one ID at a time.",
                     "أُرسلت عدة معرّفات تنبيه. أرسل معرّفًا واحدًا للتحقيق في كل مرة.")
        hint = candidates[0] if candidates else (raw if _looks_like_alert_id(raw) else "")
        if not hint and raw:
            return t(language, "Send one valid Alert ID, or use /select first and then /investigate.",
                     "أرسل معرّف تنبيه صحيحًا، أو استخدم /select أولاً ثم /investigate.")
        try:
            result = assistant.investigate_alert(hint, language, session_key)
        except Exception as exc:  # noqa: BLE001
            return _ai_error_reply(language, exc)
        if not isinstance(result, dict):
            return t(language, "Investigation returned no structured result; no report was created.",
                     "لم يُرجع التحقيق نتيجة منظمة؛ لم يتم إنشاء تقرير.")
        answer_text = str(result.get("answer_text") or "").strip()
        if not result.get("found"):
            return html.escape(answer_text or t(language, "The alert was not found; no investigation was created.",
                                                 "لم يتم العثور على التنبيه؛ لم يُنشأ تحقيق."))
        resolved_alert = str(result.get("alert_id") or hint or "").strip()
        if hint and resolved_alert.lower() != hint.lower():
            return t(language, "The investigation result did not match the requested Alert ID; it was not delivered.",
                     "نتيجة التحقيق لا تطابق معرّف التنبيه المطلوب؛ لم يتم إرسالها.")
        if resolved_alert:
            # The exact alert was found even when a later AI/report stage is
            # incomplete, so follow-up commands can remain bound to this case.
            set_session_alert(session_key, resolved_alert)
        investigation = result.get("investigation")
        if not isinstance(investigation, dict) or not investigation:
            return html.escape(answer_text + "\n\n" + t(
                language, "Investigation is incomplete: structured investigation data is missing.",
                "التحقيق غير مكتمل: بيانات التحقيق المنظمة غير متاحة."))
        answer = html.escape(answer_text or t(language, "Investigation completed.", "اكتمل التحقيق."))
        attachments, note = _report_attachments_from_investigation(investigation, resolved_alert)
        if len(attachments) == 4:
            filenames = [html.escape(str(item.get("filename") or "artifact")) for item in attachments]
            answer += "\n\n" + t(language, "Four report files are attached: ", "أُرفقت ملفات التقرير الأربعة: ") + ", ".join(filenames)
        elif attachments:
            answer += "\n\n" + t(language, f"Partial report delivery: {len(attachments)}/4 files attached.",
                                       f"إرسال جزئي للتقرير: أُرفق {len(attachments)} من 4 ملفات.")
        else:
            answer += "\n\n" + t(language, "Report files could not be generated.", "تعذر إنشاء ملفات التقرير.")
        if note:
            answer = f"{answer}\n\n{html.escape(note)}"
        if attachments:
            return BotReply(answer, attachments=attachments)
        return answer
    if _extract_alert_id_candidates(raw_argument) or _looks_like_alert_id(str(raw_argument or "").strip()):
        return t(language, "Alert investigation is unavailable in this bot instance; no generic analysis was substituted.",
                 "مسار التحقيق غير متاح في نسخة البوت هذه؛ لم أستبدله بتحليل عام.")
    if not raw_argument:
        return t(language, "Usage: /investigate &lt;alert_id|question&gt;",
                 "الاستخدام: /investigate &lt;معرّف التنبيه|سؤال&gt;")
    try:
        result = assistant.investigate(raw_argument, language)
    except Exception as exc:  # noqa: BLE001
        return _ai_error_reply(language, exc)
    lines = [html.escape(str(result.get("answer", "")))]
    evidence = result.get("evidence_used") or []
    lines.append("")
    lines.append(t(language, "<b>Evidence used:</b>", "<b>الأدلة المستخدمة:</b>"))
    if evidence:
        lines += [f"- {html.escape(str(item))}" for item in evidence[:8]]
    else:
        lines.append(t(language, "- (no stored evidence matched)", "- (لا توجد أدلة مخزنة مطابقة)"))
    limitations = result.get("limitations") or []
    if limitations:
        lines.append(t(language, "<b>Limitations:</b>", "<b>القيود:</b>"))
        lines += [f"- {html.escape(str(item))}" for item in limitations[:6]]
    return "\n".join(lines)


def _compare_investigations_reply(
    language: str,
    assistant: Optional["soc.SocAssistant"],
    session_key: str,
) -> str:
    if assistant is None:
        return _ai_error_reply(language, RuntimeError("assistant not configured"))
    if not hasattr(assistant, "compare_investigations"):
        return t(language, "Investigation comparison is not available in this process.",
                 "مقارنة التحقيقات غير متاحة في هذه العملية.")
    try:
        result = assistant.compare_investigations(language, session_key)
    except Exception as exc:  # noqa: BLE001
        return _ai_error_reply(language, exc)
    return html.escape(str(result.get("answer_text") or ""))


def _stored_investigation_for(
    assistant: Optional["soc.SocAssistant"],
    session_key: str,
    alert_hint: str = "",
):
    """Return (inv, context) for an Alert ID, else None (callers fall back to the assistant)."""
    import siem_soc_assistant as soc

    hint = (alert_hint or "").strip().lower() or ""
    if not hint:
        # Resolve the alert from the session (bot map first, then the
        # assistant's own selection store) instead of giving up.
        hint = str(get_session_alert(session_key) or "").strip().lower()
        if not hint and assistant is not None and hasattr(assistant, "selected_alert_id"):
            try:
                hint = str(assistant.selected_alert_id(session_key) or "").strip().lower()
            except Exception:  # noqa: BLE001 - context lookup is best-effort
                hint = ""
    if not hint:
        return None
    if re.fullmatch(r"[0-9a-fA-F]{8,64}", hint):
        return soc.stored_investigation_for_alert(hint)
    return None


def _latest_index_alert_id() -> Optional[str]:
    """Return the alert_id from the LAST resolvable row of the report index, or None."""
    import siem_soc_report as sr

    index_path = Path(sr.sn.REPORTS_INDEX_DEFAULT)
    if not index_path.is_file():
        return None
    try:
        lines = index_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        alert_id = str(record.get("alert_id") or "").strip()
        if alert_id:
            return alert_id
    return None


def _report_attachment_from_investigation(
    investigation: Any,
    fmt: str = "pdf",
    alert_hint: str = "",
) -> "Tuple[Optional[Dict[str, Any]], Optional[str]]":
    """Build a verified report attachment (PDF preferred, MD fallback) from a view.

    Returns ``(attachment, failure_note)`` — exactly one is non-None unless the
    view is unusable. The attachment dict matches the BotReply contract used by
    the /report_file path. The file is generated in-memory; no files touch
    state directories and the bytes are non-empty by construction. For PDF a
    ``%PDF`` magic and non-empty size are verified; for text formats the
    rendered bytes must contain the Alert ID, proving the artifact corresponds
    to the requested case.
    """
    import siem_soc_assistant as soc
    import siem_soc_report as soc_report_mod

    if not isinstance(investigation, dict) or not investigation:
        return None, "no investigation object available for the report artifact"
    fmt = {"markdown": "md", "htm": "html"}.get(str(fmt or "pdf").strip().lower(), str(fmt or "pdf").strip().lower())
    if fmt not in {"json", "md", "html", "pdf"}:
        fmt = "pdf"
    view = investigation
    alert_id = str(view.get("alert_id") or alert_hint or "")
    # Stored v2 artifacts are incomplete at the top level; bind the merged view
    # from persistent storage whenever this is a stored report so the attachment
    # carries host/detection/verdict consistently with the chat rendering.
    if alert_id and (
        view.get("investigation_schema") == "investigation.v2"
        or not str(view.get("hostname") or "").strip()
        or not str(view.get("detection_rule") or "").strip()
    ):
        stored = soc.stored_investigation_for_alert(alert_id)
        if stored:
            view = stored[0]

    def _render(fmt_name: str):
        data, filename, content_type = soc_report_mod.render_investigation_report(view, fmt_name)
        if not data:
            raise ValueError("renderer returned empty bytes")
        if fmt_name == "pdf":
            if not data.startswith(b"%PDF"):
                raise ValueError("renderer output is not a PDF document")
        else:
            if alert_id and alert_id.encode("utf-8") not in data:
                raise ValueError("rendered artifact does not reference the alert_id (correspondence check failed)")
        return data, filename, content_type

    try:
        data, filename, content_type = _render(fmt)
    except Exception as exc:  # noqa: BLE001 - report first, never mask
        logging.warning("%s attachment generation failed: %s: %s", fmt, exc.__class__.__name__, str(exc)[:200])
        if fmt == "pdf":
            try:
                data, filename, content_type = _render("md")
            except Exception as md_exc:  # noqa: BLE001
                logging.error("Markdown fallback attachment generation failed: %s: %s", md_exc.__class__.__name__, str(md_exc)[:200])
                return None, f"report attachment failed: PDF ({exc.__class__.__name__}) then Markdown ({md_exc.__class__.__name__})"
            return {
                "filename": filename,
                "data": data,
                "content_type": content_type,
                "caption": f"{filename} — investigation report (alert {alert_id})",
            }, f"PDF generation failed ({exc.__class__.__name__}); attached the Markdown report instead."
        return None, f"report attachment failed: {exc.__class__.__name__}: {str(exc)[:120]}"

    return {
        "filename": filename,
        "data": data,
        "content_type": content_type,
        "caption": f"{filename} — investigation report (alert {alert_id})",
    }, None


def _index_entry_for_report(report_id: str) -> "Optional[Dict[str, Any]]":
    """Last row wins for ``report_id`` in the report index (append-only index)."""
    if not report_id:
        return None
    try:
        from pathlib import Path
        import siem_notify as _sn
        index_path = Path(str(getattr(_sn, "REPORTS_INDEX_DEFAULT", "")))
        if not index_path.is_file():
            return None
        chosen: "Optional[Dict[str, Any]]" = None
        for raw in index_path.read_text(encoding="utf-8").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                cand = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(cand, dict) and str(cand.get("report_id") or "") == report_id:
                chosen = cand
        return chosen
    except Exception:
        return None


def _persisted_artifact_basenames(report_id: str) -> Dict[str, str]:
    """Actual on-disk basenames for the persisted artifacts (canonical post-migration)."""
    entry = _index_entry_for_report(report_id)
    names: Dict[str, str] = {}
    if not entry:
        return names
    for fmt in ("pdf", "html", "json", "md"):
        rel = entry.get(f"{fmt}_path")
        if isinstance(rel, str) and rel.strip():
            names[fmt] = str(rel).replace("\\", "/").split("/")[-1]
    return names


def _canonical_or_skip(view: Any, alert_id: str, fmt: str) -> "Optional[str]":
    """Canonical fallback filename for a format, else None (never a fake name)."""
    try:
        from siem_artifact_names import ArtifactNamingError, artifact_filename
        rule_name = None
        if isinstance(view, dict):
            for key in ("detection_rule", "rule_name", "alert_name"):
                value = view.get(key)
                if value:
                    rule_name = str(value)
                    break
            if not rule_name:
                source_alert = view.get("source_alert") if isinstance(view.get("source_alert"), dict) else {}
                rule_name = str(source_alert.get("rule_name") or "")
        return artifact_filename(rule_name, alert_id, fmt)
    except Exception:
        return None


def _report_attachments_from_investigation(
    investigation: Any,
    alert_hint: str = "",
) -> "Tuple[List[Dict[str, Any]], Optional[str]]":
    """Build all four report attachments (PDF, HTML, JSON, Markdown) from a view.

    Returns ``(attachments, failure_note)``. Each attachment is a dict matching
    the BotReply contract. PDF is generated first; JSON and Markdown are always
    attempted even if PDF fails. A per-format note is logged but never masks
    successful attachments.
    """
    import siem_soc_assistant as soc
    import siem_soc_report as soc_report_mod

    if not isinstance(investigation, dict) or not investigation:
        return [], "no investigation object available for the report artifacts"
    view = investigation
    alert_id = str(view.get("alert_id") or alert_hint or "")
    report_id = str(view.get("report_id") or "").strip() or None
    if alert_id and (
        view.get("investigation_schema") == "investigation.v2"
        or not str(view.get("hostname") or "").strip()
        or not str(view.get("detection_rule") or "").strip()
    ):
        stored = soc.stored_investigation_for_alert(alert_id)
        if stored:
            view = stored[0]
            report_id = report_id or str(view.get("report_id") or "").strip() or None

    # Prefer the persisted, validated canonical artifacts (the exact same
    # identity/validation used by the delivery pipeline). Falling back to
    # re-rendering is only correct when the persisted artifacts are missing.
    if report_id:
        try:
            import siem_notify as _sn
            persisted = _sn._report_attachments_bytes(report_id)
        except Exception:  # never escalate; fall back to re-rendering below
            persisted = {}
        if persisted:
            persisted_names = _persisted_artifact_basenames(report_id)
            attachments = []
            missing = []
            for fmt in ("pdf", "html", "json", "md"):
                data = persisted.get(fmt)
                if not data:
                    missing.append(fmt)
                    continue
                # The visible filename follows the canonical naming contract; the
                # persisted on-disk basename is only a fallback for legacy stores.
                filename = _canonical_or_skip(view, alert_id, fmt) or persisted_names.get(fmt)
                if not filename:
                    missing.append(fmt)
                    continue
                from siem_artifact_manifest import ARTIFACT_MIME
                attachments.append(
                    {
                        "filename": filename,
                        "data": data,
                        "content_type": ARTIFACT_MIME.get(fmt, "application/octet-stream"),
                        "caption": f"{filename} — investigation report (alert {alert_id})",
                    }
                )
            if attachments:
                note = None
                if missing:
                    note = "Some report formats could not be generated: " + ", ".join(sorted(missing))
                return attachments, note

    attachments: List[Dict[str, Any]] = []
    notes: List[str] = []

    def _render(fmt_name: str):
        data, filename, content_type = soc_report_mod.render_investigation_report(view, fmt_name)
        if not data:
            raise ValueError("renderer returned empty bytes")
        if fmt_name == "pdf":
            if not data.startswith(b"%PDF"):
                raise ValueError("renderer output is not a PDF document")
        else:
            if alert_id and alert_id.encode("utf-8") not in data:
                raise ValueError("rendered artifact does not reference the alert_id")
        return data, filename, content_type

    for fmt in ("pdf", "html", "json", "md"):
        try:
            data, filename, content_type = _render(fmt)
            attachments.append(
                {
                    "filename": filename,
                    "data": data,
                    "content_type": content_type,
                    "caption": f"{filename} — investigation report (alert {alert_id})",
                }
            )
        except Exception as exc:  # noqa: BLE001 - report first, never mask
            logging.warning("%s attachment generation failed: %s: %s", fmt, exc.__class__.__name__, str(exc)[:200])
            notes.append(f"{fmt}: {exc.__class__.__name__}")

    if not attachments:
        return [], f"report attachments failed: {'; '.join(notes) if notes else 'no artifacts generated'}"
    note = None
    if notes:
        note = "Some report formats could not be generated: " + "; ".join(notes)
    return attachments, note

def _stored_investigation_reply(
    language: str,
    assistant: Optional["soc.SocAssistant"],
    session_key: str,
    mode: str,  # "latest" | "get" | "findings" | "recommendations" | "evidence" | "verdict" | "mitre"
    alert_hint: str = "",
    original_text: str = "",
) -> str:
    """Render the STORED investigation — never re-runs the model."""
    import siem_soc_assistant as soc

    stored = _stored_investigation_for(assistant, session_key, alert_hint)
    if stored is not None:
        # Bind this session to the resolved alert so conversational follow-ups
        # ("ليه False Positive؟", "إيه الدليل؟") stay on the same alert.
        _resolved = stored[1] if isinstance(stored, (tuple, list)) else {}
        _alert = str((_resolved or {}).get("alert_id") or (alert_hint or "").strip())
        if _alert and session_key:
            set_session_alert(session_key, _alert)
    if stored is None:
        # No stored investigation. If a model assistant is configured and we have
        # original text, fall back to it (backward compatibility for general
        # questions like "What is the verdict for this alert?").
        if assistant is not None and getattr(assistant, "ask", None) is not None and original_text:
            try:
                answer = assistant.ask(
                    original_text,
                    language,
                    session=session_key,
                )
                return _escape_ai_answer(language, answer)
            except Exception as exc:  # noqa: BLE001 - report provider failure honestly
                return _ai_error_reply(language, exc)
        return t(language,
                 "No saved investigation found for this alert. Ask me to investigate it, or browse with /alerts then pick one.",
                 "لا يوجد تحقيق محفوظ لهذا التنبيه. اطلب التحقيق فيه أولاً، أو استعرض عبر /alerts ثم اختر.")
    current, context = stored
    try:
        if mode == "findings":
            answer = _render_findings_section(current, context, language)
        elif mode == "recommendations":
            answer = _render_recommendations_section(current, context, language)
        elif mode == "evidence":
            answer = _render_evidence_section(current, context, language)
        elif mode == "verdict":
            answer = _render_verdict_section(current, context, language)
        elif mode == "mitre":
            answer = _render_mitre_section(current, context, language)
        else:
            answer = soc.format_investigation_chat(current, context, language)
    except Exception as exc:  # noqa: BLE001
        logging.warning("stored investigation render failed: %s", exc)
        answer = json.dumps(current, ensure_ascii=False)[:1500]
    text = html.escape(str(answer))
    if mode in ("get", "latest"):
        alert_id_ctx = str(context.get("alert_id") or "")
        kb_attachments, kb_note = _kb_attachments_for(alert_id_ctx)
        if kb_attachments:
            return BotReply(text, attachments=kb_attachments)
        attachments, note = _report_attachments_from_investigation(
            current, alert_id_ctx
        )
        if note:
            text = f"{text}\n\n{html.escape(note)}"
        if attachments:
            return BotReply(text, attachments=attachments)
        if kb_note:
            text += "\n\n" + html.escape(str(kb_note))
    return text


def _render_findings_section(current: Dict[str, Any], context: Dict[str, Any], language: str) -> str:
    import siem_soc_assistant as soc

    inv = current if isinstance(current, dict) else {}
    lines = ["🔎 KEY FINDINGS", f"Alert: {context.get('alert_id') or ''}", ""]
    found = 0
    for key in ("confirmed_findings", "suspicious_indicators"):
        entries = inv.get(key)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            found += 1
            status = str(entry.get("status") or "potential").upper()
            title = soc._fmt_value(entry.get("title") or "Untitled finding", 180)
            refs = entry.get("evidence_refs") or entry.get("event_refs") or []
            why = soc._fmt_value(entry.get("why_it_matters") or entry.get("description") or "", 260)
            lines.append(f"FND-{found:03d} [{status}] {title}")
            if refs:
                lines.append(f"   Evidence: {', '.join(str(r) for r in refs[:4])}")
            if why:
                lines.append(f"   {why}")
    if found == 0:
        lines.append("No findings stored for this investigation (insufficient evidence to enumerate).")
    lines += ["", "Type /orig for the original event, or /report_file pdf for the full report."]
    return "\n".join(lines)


def _render_recommendations_section(current: Dict[str, Any], context: Dict[str, Any], language: str) -> str:
    import siem_soc_assistant as soc

    inv = current if isinstance(current, dict) else {}
    rec_block = ""
    try:
        answer = soc.format_investigation_chat(inv, context, language)
        i = answer.find("7. Recommendations")
        j = answer.find("8. Investigation Limitations")
        rec_block = answer[i:j].rstrip() if i >= 0 and j > i else ""
    except Exception:  # noqa: BLE001
        rec_block = ""
    if not rec_block:
        verdict = str(inv.get("verdict") or "INCONCLUSIVE").upper()
        if verdict == "FALSE_POSITIVE":
            rec_block = (
                "7. Recommendations\n"
                "REC-001 · P2 · Verify the service Authenticode signature, publisher, and signer against expected inventory.\n"
                "REC-002 · P2 · Identify the requesting account/process (Security IDs 4697/7045); match against the change window.\n"
                "REC-003 · P3 · Confirm the service image path/hash match a signed, expected component; flag mismatch.\n"
                "REC-004 · P3 · Tune the SIGMA rule (publisher/path allowlist) if the benign pattern is confirmed."
            )
        elif verdict == "TRUE_POSITIVE":
            rec_block = (
                "7. Recommendations\n"
                "REC-001 · P1 · Isolate the host; preserve volatile evidence.\n"
                "REC-002 · P1 · Disable/remove the suspect service via approved change procedure; sweep IOCs enterprise-wide.\n"
                "REC-003 · P2 · Engage IR to scope credential access, persistence, and lateral movement."
            )
        else:
            rec_block = (
                "7. Recommendations\n"
                "REC-001 · P2 · Gather additional context (publisher, installer provenance, deployment record) before classifying.\n"
                "REC-002 · P2 · Correlate with change/deployment tickets for the host around the event time.\n"
                "REC-003 · P3 · Review the SIGMA rule tuning for false-positive reduction."
            )
    return "\n".join([
        f"🔎 RECOMMENDATIONS — alert {context.get('alert_id') or ''}",
        "",
        rec_block,
        "",
        "No action was taken by the pipeline; every recommendation requires human authorization.",
    ])


def _render_evidence_section(current: Dict[str, Any], context: Dict[str, Any], language: str) -> str:
    import siem_soc_assistant as soc

    inv = current if isinstance(current, dict) else {}
    lines = [f"🔎 EVIDENCE — alert {context.get('alert_id') or ''}", ""]
    refs: List[str] = []
    for key in ("confirmed_findings", "suspicious_indicators"):
        for entry in (inv.get(key) or []):
            if isinstance(entry, dict):
                for ref in (entry.get("evidence_refs") or entry.get("event_refs") or []):
                    refs.append(str(ref))
    raw = inv.get("evidence") or inv.get("supporting_evidence") or inv.get("supporting")
    if isinstance(raw, list):
        for item in raw[:8]:
            lines.append(f"EV · {item}")
    elif isinstance(raw, str) and raw.strip():
        lines.append(f"EV · {raw.strip()}")
    for i, ref in enumerate(sorted(set(refs))[:8], 1):
        lines.append(f"EV-{i:03d} · document {ref}")
    if not refs and not raw:
        lines.append("No evidence refs stored for this investigation.")
    lines += ["", "Limitations: bounded search; zero results ≠ absence; provenance preserved as stored."]
    return "\n".join(lines)


def _render_verdict_section(current: Dict[str, Any], context: Dict[str, Any], language: str) -> str:
    """Render just the verdict section from the stored investigation."""
    inv = current if isinstance(current, dict) else {}
    verdict = str(inv.get("verdict") or "INCONCLUSIVE").upper()
    verdict_conf = inv.get("verdict_confidence")
    conf_txt = f"{verdict_conf}%" if verdict_conf is not None else "Not Available"
    verdict_source = _val_helper(inv, "verdict_source")
    audited_cls = _val_helper(inv, "audited_classification")
    audited_conf = _val_helper(inv, "audited_confidence")
    analyst_status = _val_helper(inv, "analyst_verification_status")
    verdict_reason = _val_helper(inv, "verdict_reason")

    # Live read-only lookup of the audited triage record (audit.jsonl).
    # The stored artifact usually carries no audited fields; the journal is
    # the only place the audited classification provably exists. The lookup
    # is strictly read-only, caches by (path, mtime), and returns None
    # honestly when no record links to this alert.
    audited = None
    try:
        import siem_audit_lookup as _audit_lookup
        audited = _audit_lookup.audited_verdict_for_alert(str((context or {}).get("alert_id") or ""))
    except Exception:  # noqa: BLE001 - audit unavailable must never break rendering
        audited = None
    if audited:
        audited_conf_pct = _audit_lookup.format_confidence(audited.get("confidence"))
        audited_source = (
            f"audit.jsonl siem_alert_triage · model={audited.get('model') or 'unknown'}"
            f" · collected={audited.get('collected_at') or 'unknown'}"
        )
        audited_support = len(audited.get("supporting_evidence") or [])
        if audited_cls == "Not Available":
            audited_cls = str(audited.get("classification") or "NOT_AVAILABLE")
        if audited_conf == "Not Available":
            audited_conf = audited_conf_pct
    else:
        audited_source = "no audit.jsonl siem_alert_triage record links to this alert"
        audited_support = 0
        if audited_cls == "Not Available":
            audited_cls = "Not Available"
        if audited_conf == "Not Available":
            audited_conf = "Not Available"

    def _pct(v):
        s = str(v)
        return s if (s.endswith("%") or s == "Not Available") else s + "%"

    audited_conf_disp = _pct(audited_conf)

    lines: List[str] = []
    lines.append(t(
        language,
        "<b>1. Direct answer</b>",
        "<b>1. الإجابة المباشرة</b>",
    ))
    lines.append(t(
        language,
        f"The canonical verdict is {verdict} with confidence {conf_txt}. "
        f"This is the audited triage verdict — it is preserved verbatim and not silently reclassified.",
        f"الحكم المعياري هو {verdict} بثقة {verdict_conf}. "
        f"هذا حكم التقييم المدقق — يتم حفظه كما هو دون إعادة تصنيف صامت.",
    ))
    lines.append("")
    lines.append(t(
        language,
        "<b>2. Evidence</b>",
        "<b>2. الأدلة</b>",
    ))
    lines.append(f"• Audited classification: {audited_cls} at {audited_conf_disp} ({audited_source})")
    if audited and audited_support:
        lines.append(f"• Audit support: {audited_support} supporting-evidence item(s) in the audit record (verbatim)")
    lines.append(f"• Decision card: {_val_helper(inv, 'decision_classification', 'n/a')} @ {_val_helper(inv, 'decision_confidence', 'n/a')}% (post-investigation synthesis)")
    lines.append(f"• Source document: {_val_helper(inv, 'document_id')} (Event ID {_val_helper(inv, 'event_id')}, provider: {_val_helper(inv, 'event_provider')})")
    lines.append("")
    lines.append(t(
        language,
        "<b>3. Reasoning</b>",
        "<b>3. الاستدلال</b>",
    ))
    if verdict_reason != "Not Available":
        lines.append(verdict_reason)
    elif audited and audited.get("reasoning"):
        lines.append(f"[audit.jsonl triage reasoning — verbatim] {audited['reasoning']}")
    else:
        lines.append(t(
            language,
            "No separate rationale stored; the audited triage record is the authoritative source.",
            "لا يوجد تبرير مخزّن بشكل منفصل؛ سجل التقييم المدقق هو المصدر الموثوق.",
        ))
    lines.append("")
    lines.append(t(
        language,
        "<b>4. Confidence and limitations</b>",
        "<b>4. الثقة والقيود</b>",
    ))
    lines.append(f"• Audited verdict: {audited_cls} at {audited_conf_disp} ({audited_source}; preserved verbatim)")
    lines.append(f"• Independent benign verification: PENDING ANALYST REVIEW")
    lines.append(f"• Analyst verification status: {analyst_status}")
    lines.append(t(
        language,
        "• A HIGH-severity detection does not establish confirmed compromise; benign legitimacy requires publisher/signature verification.",
        "• اكتشاف بدرجة خطورة عالية لا يُثبت وقوع اختراق مؤكد؛ شرعية البريء تتطلب التحقق من الناشر/التوقيع.",
    ))
    lines.append("")
    lines.append(t(
        language,
        "<b>5. Analyst next step</b>",
        "<b>5. الخطوة التالية للمحلل</b>",
    ))
    lines.append(t(
        language,
        "Verify the service binary's Authenticode signature, publisher, and hash against the deployment inventory.",
        "تحقق من توقيع Authenticode والناشر والهاش الخاص بملف الخدمة التجاري مقارنة مع مخزون النشر.",
    ))
    return html.escape("\n".join(lines))


def _render_mitre_section(current: Dict[str, Any], context: Dict[str, Any], language: str) -> str:
    """Render just the MITRE section from the stored investigation."""
    inv = current if isinstance(current, dict) else {}
    mitre_entries = inv.get("mitre") if isinstance(inv.get("mitre"), list) else []

    lines: List[str] = []
    lines.append(t(
        language,
        "<b>1. Direct answer</b>",
        "<b>1. الإجابة المباشرة</b>",
    ))
    if mitre_entries:
        lines.append(t(
            language,
            "The following MITRE ATT&CK mappings were identified from the detection rule metadata. "
            "Rule-declared mappings are NOT independently confirmed.",
            "تم تحديد التعيينات التالية من MITRE ATT&CK من بيانات تعريف قاعدة الكشف. "
            "التعيينات المقرة من القاعدة ليست مؤكدة بشكل مستقل.",
        ))
        lines.append("")
        lines.append(t(
            language,
            "<b>2. Evidence</b>",
            "<b>2. الأدلة</b>",
        ))
        for entry in mitre_entries:
            if isinstance(entry, dict):
                tid = entry.get("technique_id") or "?"
                name = entry.get("name") or ""
                verification = entry.get("verification") or "UNVERIFIED"
                refs = entry.get("evidence_refs") or []
                ref_txt = ", ".join(str(r) for r in refs[:3]) or "rule metadata only"
                lines.append(f"• {tid} {name} — {verification}")
                lines.append(f"  Evidence: {ref_txt}")
    else:
        lines.append(t(
            language,
            "No MITRE ATT&CK techniques were identified.",
            "لم يتم تحديد أي تقنيات MITRE ATT&CK.",
        ))
    lines.append("")
    lines.append(t(
        language,
        "<b>3. Reasoning</b>",
        "<b>3. الاستدلال</b>",
    ))
    lines.append(t(
        language,
        "MITRE mappings come from detection rule metadata. Rule declarations are NOT independent confirmations of adversary behavior.",
        "تعيينات MITRE تأتي من بيانات تعريف قاعدة الكشف. التعيينات المقرة من القاعدة ليست تأكيدات مستقلة على السلوك المعادي.",
    ))
    lines.append("")
    lines.append(t(
        language,
        "<b>4. Confidence and limitations</b>",
        "<b>4. الثقة والقيود</b>",
    ))
    lines.append(t(
        language,
        "• T1003 (OS Credential Dumping) is explicitly excluded unless independently supported by evidence.",
        "• T1003 (إزالة بيانات اعتماد نظام التشغيل) مستبعدة صراحةً ما لم تكن مدعومة بدليل مستقل.",
        ))
    lines.append(t(
        language,
        "• Rule-declared mappings require analyst validation before being treated as confirmed.",
        "• التعيينات المقرة من القاعدة تتطلب التحقق من المحلل قبل اعتبارها مؤكدة.",
    ))
    lines.append("")
    lines.append(t(
        language,
        "<b>5. Analyst next step</b>",
        "<b>5. الخطوة التالية للمحلل</b>",
    ))
    lines.append(t(
        language,
        "Validate any rule-declared technique against observed process/network behavior before accepting it.",
        "تحقق من أي تقنية مقرة من القاعدة مقابل السلوك العملي/الشبكي المرصود قبل قبولها.",
    ))
    return html.escape("\n".join(lines))


def _val_helper(inv: Dict[str, Any], key: str, default: str = "Not Available") -> str:
    v = inv.get(key) if isinstance(inv, dict) else None
    return str(v) if v is not None and str(v).strip() else default


def _export_report_reply(
    language: str,
    assistant: Optional["soc.SocAssistant"],
    fmt: str,
    alert_hint: str,
    session_key: str,
) -> "Union[str, BotReply]":
    """Shared /report_file implementation for the slash command and NL intent."""
    if assistant is None:
        return _ai_error_reply(language, RuntimeError("assistant not configured"))
    if not hasattr(assistant, "investigations"):
        return t(language, "Report file generation is not available in this process.",
                 "توليد ملفات التقرير غير متاح في هذه العملية.")
    fmt = (fmt or "pdf").lower()
    if fmt not in {"json", "md", "html", "pdf", "all"}:
        fmt = "pdf"
    if fmt != "all":
        fmt = {"markdown": "md", "htm": "html"}.get(fmt, fmt)
    import siem_soc_assistant as soc

    investigation: Optional[Dict[str, Any]] = None
    try:
        # 1) session-bound current investigation (legacy path)
        context = (assistant.investigations or {}).get(session_key) or {}
        if isinstance(context, dict) and isinstance(context.get("current"), dict):
            investigation = context["current"]
        # 2) fall back to the PERSISTED investigation for the requested Alert ID
        if investigation is None and alert_hint:
            stored = soc.stored_investigation_for_alert(alert_hint)
            if stored:
                investigation = stored[0]
        # 3) no hint: resolve the latest completed investigation from the persistent index
        if investigation is None and not alert_hint:
            latest_id = _latest_index_alert_id()
            if latest_id:
                stored = soc.stored_investigation_for_alert(latest_id)
                if stored:
                    investigation = stored[0]
        # 4) last resort: investigate now (only if a hint was provided)
        if investigation is None and alert_hint and hasattr(assistant, "investigate_alert"):
            result = assistant.investigate_alert(alert_hint, language, session_key)
            if isinstance(result.get("investigation"), dict):
                investigation = result["investigation"]
    except Exception as exc:  # noqa: BLE001
        return _ai_error_reply(language, exc)
    if investigation is None:
        return t(
            language,
            "No persisted investigation found for this Alert ID (or for the latest indexed report). "
            "Run /investigate &lt;alert_id&gt; first.",
            "لا يوجد تحقيق محفوظ لهذا المعرّف (أو لأحدث تقرير مفهرس). "
            "نفّذ /investigate &lt;معرّف التنبيه&gt; أولاً.",
        )
    # "all" format: send PDF + JSON + Markdown together
    if fmt == "all":
        attachments, note = _report_attachments_from_investigation(investigation, alert_hint)
        if not attachments:
            return t(
                language,
                f"Report attachments failed: {note or 'unknown error'}.",
                f"فشل مرفقات التقارير: {note or 'خطأ غير معروف'}.",
            )
        text = t(
            language,
            "All report files ready (PDF + JSON + Markdown). Delivery is verified against Telegram's API response before success is logged.",
            "جميع ملفات التقارير جاهزة (PDF + JSON + Markdown). يُتحقق من التسليم عبر استجابة Telegram قبل تسجيل النجاح.",
        )
        if note:
            text = f"{html.escape(note)}\n{text}"
        return BotReply(text, attachments=attachments)
    attachment, note = _report_attachment_from_investigation(investigation, fmt, alert_hint)
    if attachment is None:
        return t(
            language,
            f"Report attachment failed: {note or 'unknown error'}.",
            f"فشل مرفق التقرير: {note or 'خطأ غير معروف'}.",
        )
    text = t(
        language,
        f"Report file ready: <code>{html.escape(attachment['filename'])}</code> ({html.escape(attachment['content_type'])}). " "Delivery is verified against Telegram's API response before success is logged.",
        f"ملف التقرير جاهز: <code>{html.escape(attachment['filename'])}</code> ({html.escape(attachment['content_type'])}). " "يُتحقق من التسليم عبر استجابة Telegram قبل تسجيل النجاح.",
    )
    if note:
        text = f"{html.escape(note)}\n{text}"
    return BotReply(text, attachments=[attachment])


def _explain_from_investigation(
    language: str,
    assistant: Optional["soc.SocAssistant"],
    session_key: str,
    kind: str,  # "verdict" | "evidence" | "recommendations" | "mitre"
) -> str:
    """Answer a targeted question strictly from the STORED investigation (no fresh model run)."""
    if assistant is None:
        return _ai_error_reply(language, RuntimeError("assistant not configured"))
    question_map = {
        "verdict": (
            "Why is this alert classified the way it is? Explain the verdict strictly from the stored investigation evidence: "
            "what was observed, what was not established, evidence refs, and the analyst-review status. Do not invent facts.",
            "لماذا صُنّف هذا التنبيه بهذا الشكل؟ اشرح الحكم بدقة من التحقيق المخزن: ما لوحظ، ما لم يُثبت، مراجع الأدلة، وحالة مراجعة المحلل. لا تخترع حقائق.",
        ),
        "evidence": (
            "Summarize the evidence supporting this investigation, item by item, with evidence IDs and their retrieval methods/reliability. "
            "State explicitly what was searched and returned zero results — do NOT claim absence. Do not invent evidence.",
            "لخص الأدلة الداعمة لهذا التحقيق عنصرًا عنصرًا مع معرفات الأدلة وطريقة استرجاعها وموثوقيتها. "
            "اذكر بوضوح ما تم البحث عنه ولم يُرجع نتائج — لا تدّعِ غيابًا. لا تخترع أدلة.",
        ),
        "recommendations": (
            "List the recommendations from the stored investigation with their priorities and justification, "
            "and state that no action was taken by the pipeline. Do not invent actions.",
            "اذكر التوصيات من التحقيق المخزن مع أولوياتها ومبرراتها، ووضّح أن الـ pipeline لم ينفذ أي إجراء. لا تخترع إجراءات.",
        ),
        "mitre": (
            "List the MITRE ATT&CK mappings in the stored investigation: which are rule-declared (with source), "
            "which AI proposals were rejected and why, and what still needs analyst validation. Do not invent techniques.",
            "اذكر تعيينات MITRE ATT&CK في التحقيق المخزن: ما هو مُعلن من القاعدة (مع المصدر)، وما الذي رفضه الـ model ولماذا، وما الذي يحتاج تحقق المحلل. لا تخترع تقنيات.",
        ),
    }
    question = question_map[kind][0 if language == "en" else 1]
    extra: Optional[str] = None
    try:
        if hasattr(assistant, "investigation_followup_evidence"):
            extra = assistant.investigation_followup_evidence(question, session_key) or None
    except Exception:  # noqa: BLE001 - evidence is best-effort; never break the answer
        extra = None
    try:
        answer = assistant.ask(question, language, session=session_key, extra_context=extra or None)
    except Exception as exc:  # noqa: BLE001
        return _ai_error_reply(language, exc)
    return _escape_ai_answer(language, answer)


def _answer_investigation_question(
    language: str,
    assistant: Optional["soc.SocAssistant"],
    session_key: str,
    question_type: str,
    alert_hint: str = "",
    original_text: str = "",
) -> str:
    """Answer a conversational follow-up question strictly from stored evidence.

    Never runs the model for fact generation; facts come only from the stored
    investigation. If a local model assistant is available it may be used only
    to phrase the answer in the user's language, never to invent evidence.

    Returns HTML-escaped text.
    """
    import siem_soc_assistant as soc

    # Resolve the alert: explicit hint > bot session map > assistant selection > none.
    if not alert_hint and assistant is not None and hasattr(assistant, "selected_alert_id"):
        try:
            alert_hint = str(assistant.selected_alert_id(session_key) or "").strip()
        except Exception:  # noqa: BLE001 - context lookup is best-effort
            alert_hint = ""
    alert_id = (alert_hint or "").strip() or get_session_alert(session_key) or ""
    if not alert_id:
        # Alert-bound questions must never fall back to unbound model answers.
        # Say exactly what is missing instead of inventing a context.
        return t(
            language,
            "I don't have a specific alert in context yet. Please name the Alert ID "
            "(e.g. <code>/investigate &lt;ALERT_ID&gt;</code> or select it with "
            "<code>/select &lt;ALERT_ID&gt;</code>), then ask your question again.",
            "لا يوجد تنبيه محدد في السياق الآن. حدّد معرّف التنبيه "
            "(مثال: <code>/investigate &lt;المعرّف&gt;</code> أو اختره بـ <code>/select &lt;المعرّف&gt;</code>)، ثم اسأل مرة أخرى.",
        )

    stored = soc.stored_investigation_for_alert(alert_id)
    if stored is None:
        return t(
            language,
            f"No stored investigation found for alert {alert_id}.",
            f"لا يوجد تحقيق مخزن للتنبيه {alert_id}.",
        )
    inv, ctx = stored

    # Bind this session to the alert so subsequent follow-ups know the context.
    set_session_alert(session_key, alert_id)

    def _val(key: Any, default: str = "Not Available") -> str:
        v = inv.get(key) if isinstance(key, str) else key
        return str(v) if v is not None and str(v).strip() else default

    # Build the answer based on question type
    if question_type == "evidence":
        evidence_items = inv.get("evidence") if isinstance(inv.get("evidence"), list) else []
        document_id = _val("document_id")
        es_index = _val("es_index")
        record_id = inv.get("record_id")

        lines: List[str] = []
        lines.append(t(
            language,
            "<b>1. Direct answer</b>",
            "<b>1. الإجابة المباشرة</b>",
        ))
        lines.append(t(
            language,
            "The investigation is based on stored evidence retrieved from Elasticsearch/Kibana. "
            "Every claim below cites its source document.",
            "التحقيق مبني على أدلة مخزنة تم استرجاعها من Elasticsearch/Kibana. كل مطالبة أدناه تذكر مستند مصدرها.",
        ))
        lines.append("")
        lines.append(t(
            language,
            "<b>2. Evidence</b>",
            "<b>2. الأدلة</b>",
        ))
        if evidence_items:
            for item in evidence_items:
                lines.append(f"• {item}")
        else:
            lines.append(t(
                language,
                "No evidence items stored.",
                "لا توجد عناصر أدلة مخزنة.",
            ))
        if document_id:
            lines.append(f"• Source document: {document_id} (index: {es_index}" + (f", record_id: {record_id}" if record_id != "Not Available" else "") + ")")
        lines.append("")
        lines.append(t(
            language,
            "<b>3. Reasoning</b>",
            "<b>3. الاستدلال</b>",
        ))
        lines.append(t(
            language,
            "Each evidence item above is retrieved from the original source event (exact ancestor fetch via kibana.alert.ancestors). "
            "No model-generated text is used as evidence.",
            "كل عنصر أدلة أعلاه تم استرجاعه من حدث المصدر الأصلي (استرجاع دقيق عبر kibana.alert.ancestors). لا يُستخدم نص تم إنشاؤه بواسطة النموذج كأدلة.",
        ))
        lines.append("")
        lines.append(t(
            language,
            "<b>4. Confidence and limitations</b>",
            "<b>4. الثقة والقيود</b>",
        ))
        verdict = str(inv.get("verdict") or "INCONCLUSIVE").upper()
        verdict_conf = inv.get("verdict_confidence")
        conf_txt = f"{verdict_conf}%" if verdict_conf is not None else "Not Available"
        lines.append(f"• Verdict: {verdict} (confidence: {conf_txt}, source: {_val('verdict_source', 'audited triage')})")
        lines.append(t(
            language,
            "• Zero-result contextual search means no documents matched in the bounded window — it is NOT proof of absence.",
            "• نتيجة البحث السياقي بصفر وثائق تعني أن لا وثائق تطابقت في النافذة المحددة — هذا ليس دليلاً على العدم.",
        ))
        lines.append("")
        lines.append(t(
            language,
            "<b>5. Analyst next step</b>",
            "<b>5. الخطوة التالية للمحلل</b>",
        ))
        lines.append(t(
            language,
            "Review the source document and verify publisher/signature/provenance independently.",
            "راجع مستند المصدر وتحقق من الناشر/التوقيع/المصدر بشكل مستقل.",
        ))
        return html.escape("\n".join(lines))

    elif question_type == "verdict":
        # Single canonical renderer — the audited triage record is surfaced
        # here via siem_audit_lookup when it exists (verbatim), otherwise
        # Not Available. Both call sites stay identical by construction.
        return _render_verdict_section(inv, ctx, language)

    elif question_type == "timeline":
        timeline = inv.get("timeline") if isinstance(inv.get("timeline"), list) else []
        original_time = _val("original_event_time")
        detection_time = _val("timestamp")
        triage_time = ""
        if isinstance(inv.get("evidence_bundle"), dict):
            at = inv["evidence_bundle"].get("audit_and_triage")
            if isinstance(at, dict):
                triage_time = str(
                    timefmt.display_time(at.get("collected_at"), language)
                    if at.get("collected_at") else ""
                )

        lines: List[str] = []
        lines.append(t(
            language,
            "<b>1. Direct answer</b>",
            "<b>1. الإجابة المباشرة</b>",
        ))
        lines.append(t(
            language,
            "Here is the chronological sequence of observed events for this investigation:",
            "إليك التسلسل الزمني للأحداث الملاحظة لهذا التحقيق:",
        ))
        lines.append("")
        lines.append(t(
            language,
            "<b>2. Evidence</b>",
            "<b>2. الأدلة</b>",
        ))
        if timeline:
            for entry in timeline:
                ts = str(
                    timefmt.display_time(
                        entry.get("ts") or entry.get("timestamp"), language
                    ) if (entry.get("ts") or entry.get("timestamp")) else ""
                )
                evt = str(entry.get("event") or "")
                src_ = str(entry.get("source") or "")
                lines.append(f"• {ts} — {evt}" + (f" (source: {src_})" if src_ else ""))
        else:
            lines.append(t(
                language,
                "No stored timeline entries.",
                "لا توجد إدخالات خط زمني مخزنة.",
            ))
        lines.append(
            f"• Original event time: "
            + (timefmt.display_time(original_time, language) if original_time else "Not Available")
        )
        lines.append(
            f"• Detection time: "
            + (timefmt.display_time(detection_time, language) if detection_time else "Not Available")
        )
        if triage_time:
            lines.append(f"• Triage recorded: {triage_time}")
        lines.append("")
        lines.append(t(
            language,
            "<b>3. Reasoning</b>",
            "<b>3. الاستدلال</b>",
        ))
        lines.append(t(
            language,
            "Timestamps come from stored evidence only. No causality is implied beyond observed ordering.",
            "الطوابع الزمنية تأتي من الأدلة المخزنة فقط. لا يُستدل بالسببية إلى ما وراء الترتيب المرصود.",
        ))
        lines.append("")
        lines.append(t(
            language,
            "<b>4. Confidence and limitations</b>",
            "<b>4. الثقة والقيود</b>",
        ))
        lines.append(t(
            language,
            "• Zero-result contextual search means no documents matched — NOT proof of absence.",
            "• نتيجة البحث بصفر وثائق تعني أن لا وثائق تطابقت — وليس دليلاً على العدم.",
        ))
        lines.append("")
        lines.append(t(
            language,
            "<b>5. Analyst next step</b>",
            "<b>5. الخطوة التالية للمحلل</b>",
        ))
        lines.append(t(
            language,
            "Correlate with any additional process/authentication events in a wider window if available.",
            "اربط مع أي أحداث معالجة/مصادقة إضافية في نافذة أوسع إذا كانت متاحة.",
        ))
        return html.escape("\n".join(lines))

    elif question_type == "missing_telemetry":
        limitations = inv.get("limitations") if isinstance(inv.get("limitations"), list) else []
        missing = [l for l in limitations if str(l).lower().startswith("missing evidence:")]
        other_limits = [l for l in limitations if not str(l).lower().startswith("missing evidence:")]

        lines: List[str] = []
        lines.append(t(
            language,
            "<b>1. Direct answer</b>",
            "<b>1. الإجابة المباشرة</b>",
        ))
        lines.append(t(
            language,
            "The following telemetry is NOT available for this investigation:",
            "التالي غير متوفر من بيانات التليمتري لهذا التحقيق:",
        ))
        lines.append("")
        lines.append(t(
            language,
            "<b>2. Evidence</b>",
            "<b>2. الأدلة</b>",
        ))
        if missing:
            for m in missing:
                lines.append(f"• {m}")
        else:
            lines.append(t(
                language,
                "No specific missing-evidence items recorded.",
                "لا توجد عناصر مفقودة مسجلة.",
            ))
        if other_limits:
            lines.append("")
            lines.append(t(
                language,
                "<b>Additional limitations</b>",
                "<b>قيود إضافية</b>",
            ))
            for l in other_limits[:6]:
                lines.append(f"• {l}")
        lines.append("")
        lines.append(t(
            language,
            "<b>3. Reasoning</b>",
            "<b>3. الاستدلال</b>",
        ))
        lines.append(t(
            language,
            "Missing items are reported explicitly — they are not treated as evidence of absence or as confirmation of any hypothesis.",
            "يتم الإبلاغ عن العناصر المفقودة بشكل صريح — لا تُعامل كدليل على العدم ولا كتأكيد لأي فرضية.",
        ))
        lines.append("")
        lines.append(t(
            language,
            "<b>4. Confidence and limitations</b>",
            "<b>4. الثقة والقيود</b>",
        ))
        lines.append(t(
            language,
            "• Without process-tree, network, and signature telemetry, maliciousness cannot be independently established.",
            "• بدون بيانات التليمتري لشجرة العمليات والشبكة والتوقيع، لا يمكن إثبات الخبيثية بشكل مستقل.",
        ))
        lines.append("")
        lines.append(t(
            language,
            "<b>5. Analyst next step</b>",
            "<b>5. الخطوة التالية للمحلل</b>",
        ))
        lines.append(t(
            language,
            "Collect Sysmon/EDR telemetry, Authenticode signature data, and deployment inventory before final classification.",
            "اجمع بيانات تليمتري Sysmon/EDR وبيانات توقيع Authenticode ومخزون النشر قبل التصنيف النهائي.",
        ))
        return html.escape("\n".join(lines))

    elif question_type == "summary":
        exec_summary = _val("executive_summary") or _val("short_summary")
        verdict = str(inv.get("verdict") or "INCONCLUSIVE").upper()
        verdict_conf = inv.get("verdict_confidence")
        conf_txt = f"{verdict_conf}%" if verdict_conf is not None else "Not Available"

        lines: List[str] = []
        lines.append(t(
            language,
            "<b>1. Direct answer</b>",
            "<b>1. الإجابة المباشرة</b>",
        ))
        lines.append(exec_summary if exec_summary != "Not Available" else t(
            language,
            "No executive summary stored for this investigation.",
            "لا يوجد ملخص تنفيذي مخزّن لهذا التحقيق.",
        ))
        lines.append(f"Verdict: {verdict} (confidence: {conf_txt})")
        lines.append("")
        lines.append(t(
            language,
            "<b>2. Evidence</b>",
            "<b>2. الأدلة</b>",
        ))
        evidence_items = inv.get("evidence") if isinstance(inv.get("evidence"), list) else []
        if evidence_items:
            for item in evidence_items[:6]:
                lines.append(f"• {item}")
        else:
            lines.append(t(
                language,
                "No evidence items stored.",
                "لا توجد عناصر أدلة مخزنة.",
            ))
        lines.append("")
        lines.append(t(
            language,
            "<b>3. Reasoning</b>",
            "<b>3. الاستدلال</b>",
        ))
        lines.append(t(
            language,
            "Summary is derived from the stored investigation narrative and audited triage record only.",
            "الملخص مشتق من سرد التحقيق المخزن وسجل التقييم المدقق فقط.",
        ))
        lines.append("")
        lines.append(t(
            language,
            "<b>4. Confidence and limitations</b>",
            "<b>4. الثقة والقيود</b>",
        ))
        lines.append(f"• Analyst verification: {_val('analyst_verification_status')}")
        lines.append(t(
            language,
            "• Independent benign verification: PENDING ANALYST REVIEW",
            "• التحقق المستقل من شرعية البريء: قيد انتظار مراجعة المحلل",
        ))
        lines.append("")
        lines.append(t(
            language,
            "<b>5. Analyst next step</b>",
            "<b>5. الخطوة التالية للمحلل</b>",
        ))
        lines.append(t(
            language,
            "Review the full report (PDF/JSON/Markdown) and verify the service binary independently.",
            "راجع التقرير الكامل (PDF/JSON/Markdown) وتحقق من ملف الخدمة التجاري بشكل مستقل.",
        ))
        return html.escape("\n".join(lines))

    else:
        return t(
            language,
            "I can answer questions about evidence, verdict reasoning, timeline, missing telemetry, or a summary. "
            "Ask something like: 'إيه الدليل؟' or 'Why is this False Positive?'",
            "يمكنني الإجابة على أسئلة عن الأدلة، أو سبب الحكم، أو الخط الزمني، أو البيانات الناقصة، أو الملخص. "
            "اسأل شيئًا مثل: 'إيه الدليل؟' أو 'ليه ده False Positive؟'",
        )


LOG = logging.getLogger("siem.bot")  # module logger for NL-intent observability



def _nl_handler_map(chat_id: Any = None) -> Dict[str, Any]:
    return {
        "list_alerts": lambda language, assistant, intent, session_key, original_text="":
            _alerts_page_reply(language, assistant, original_text or str(intent.page),
                               severity=intent.severity, host=intent.host, hours=intent.hours,
                               identity=str(session_key or ""), chat_id=chat_id),
        "alert_detail": lambda language, assistant, intent, session_key, original_text="":
            _alert_detail_reply(language, assistant,
                                intent.alert_id or (assistant.selected_alert_id(session_key)
                                                   if hasattr(assistant, "selected_alert_id") else ""),
                                ambiguous_ids=getattr(intent, "ambiguous_alert_ids", "")),
        "investigate": lambda language, assistant, intent, session_key, original_text="":
            _investigate_reply(language, assistant, intent.alert_id, session_key),
        "latest_investigation": lambda language, assistant, intent, session_key, original_text="":
            _stored_investigation_reply(language, assistant, session_key, "latest", intent.alert_id, original_text),
        "latest_alert": lambda language, assistant, intent, session_key, original_text="":
            _latest_alert_reply(language, assistant, session_key, original_text),
        "kb_analyst_review": lambda language, assistant, intent, session_key, original_text="":
            _kb_analyst_review_reply(language),
        "system_status": lambda language, assistant, intent, session_key, original_text="":
            _system_status_reply(language, assistant, original_text),
        "delivery_diagnosis": lambda language, assistant, intent, session_key, original_text="":
            _delivery_diagnosis_reply(language, assistant, intent.alert_id),
        "file_delivery_status": lambda language, assistant, intent, session_key, original_text="":
            _file_delivery_status_reply(language, assistant, session_key, intent.alert_id),
        "inventory_count": lambda language, assistant, intent, session_key, original_text="":
            _inventory_count_reply(language, original_text),
        "report_inventory": lambda language, assistant, intent, session_key, original_text="":
            _report_inventory_reply(language),
        "inventory_query": lambda language, assistant, intent, session_key, original_text="":
            _inventory_query_reply(language, assistant, original_text),
        "latest_n_alerts": lambda language, assistant, intent, session_key, original_text="":
            _inventory_query_reply(language, assistant, original_text),
        "multi_report": lambda language, assistant, intent, session_key, original_text="":
            _multi_report_reply(language, assistant, original_text),
        "inventory_pending": lambda language, assistant, intent, session_key, original_text="":
            _alerts_page_reply(language, assistant, "pending",
                               severity=intent.severity, host=intent.host, hours=intent.hours,
                               identity=str(session_key or ""), chat_id=chat_id),
        "get_investigation": lambda language, assistant, intent, session_key, original_text="":
            _stored_investigation_reply(language, assistant, session_key, "get", intent.alert_id, original_text),
        "get_findings": lambda language, assistant, intent, session_key, original_text="":
            _stored_investigation_reply(language, assistant, session_key, "findings", intent.alert_id, original_text),
        "get_recommendations": lambda language, assistant, intent, session_key, original_text="":
            _stored_investigation_reply(language, assistant, session_key, "recommendations", intent.alert_id, original_text),
        "get_evidence": lambda language, assistant, intent, session_key, original_text="":
            _stored_investigation_reply(language, assistant, session_key, "evidence", intent.alert_id, original_text),
        "export_investigation": lambda language, assistant, intent, session_key, original_text="":
            _export_report_reply(language, assistant, intent.format or "pdf", intent.alert_id, session_key),
        "compare_investigations": lambda language, assistant, intent, session_key, original_text="":
            _compare_investigations_reply(language, assistant, session_key),
        "export_report": lambda language, assistant, intent, session_key, original_text="":
            _export_report_reply(language, assistant, intent.format or "pdf", intent.alert_id, session_key),
        "explain_verdict": lambda language, assistant, intent, session_key, original_text="":
            _stored_investigation_reply(language, assistant, session_key, "verdict", intent.alert_id, original_text),
        "explain_evidence": lambda language, assistant, intent, session_key, original_text="":
            _stored_investigation_reply(language, assistant, session_key, "evidence", intent.alert_id, original_text),
        "explain_recommendations": lambda language, assistant, intent, session_key, original_text="":
            _stored_investigation_reply(language, assistant, session_key, "recommendations", intent.alert_id, original_text),
        "show_mitre": lambda language, assistant, intent, session_key, original_text="":
            _stored_investigation_reply(language, assistant, session_key, "mitre", intent.alert_id, original_text),
        # Conversational follow-up handlers
        "ask_evidence": lambda language, assistant, intent, session_key, original_text="":
            _answer_investigation_question(language, assistant, session_key, "evidence", intent.alert_id, original_text),
        "ask_verdict_reasoning": lambda language, assistant, intent, session_key, original_text="":
            _answer_investigation_question(language, assistant, session_key, "verdict", intent.alert_id, original_text),
        "ask_timeline": lambda language, assistant, intent, session_key, original_text="":
            _answer_investigation_question(language, assistant, session_key, "timeline", intent.alert_id, original_text),
        "ask_missing_telemetry": lambda language, assistant, intent, session_key, original_text="":
            _answer_investigation_question(language, assistant, session_key, "missing_telemetry", intent.alert_id, original_text),
        "ask_summary": lambda language, assistant, intent, session_key, original_text="":
            _answer_investigation_question(language, assistant, session_key, "summary", intent.alert_id, original_text),
        "help": lambda language, assistant, intent, session_key, original_text="":
            _help_text(language, approved=True),
    }


def _natural_language_reply(
    language: str,
    assistant: Optional["soc.SocAssistant"],
    user_id: Any,
    text: str,
    chat_id: Any = None,
) -> Optional[Union[str, BotReply]]:
    """Route an owner's natural-language message to an approved handler.

    Returns None for "unknown" intents so the caller falls back to the
    existing conversational AI path. Authorization and throttling are applied
    by the caller before this runs. The local model is only a second-stage
    classifier; every action goes through the same deterministic handlers as
    the slash commands.
    """
    try:
        import siem_intent_router as intent_router
    except Exception as exc:  # noqa: BLE001
        LOG.warning("intent router unavailable: %s", exc)
        if _EXPLICIT_INVESTIGATION_RE.search(str(text or "")):
            candidates = _extract_alert_id_candidates(text)
            if len(candidates) == 1:
                return _investigate_reply(language, assistant, candidates[0], str(user_id or "unknown"))
            if len(candidates) > 1:
                return t(language, "Several Alert IDs were supplied. Investigate one ID at a time.",
                         "أُرسلت عدة معرّفات تنبيه. أرسل معرّفًا واحدًا للتحقيق في كل مرة.")
            _pending_investigation_start(_telegram_view_key(user_id, chat_id))
            return t(language, "Send the Alert ID in your next message, or /cancel to stop. No analysis has run yet.",
                     "أرسل معرّف التنبيه في رسالتك التالية، أو /cancel للإلغاء. لم يبدأ التحليل بعد.")
        return None

    def chat_fn(prompt: str) -> str:
        if assistant is None or getattr(assistant, "ollama", None) is None:
            raise RuntimeError("ollama not configured")
        return assistant.ollama.chat(
            [{"role": "user", "content": prompt}],
            temperature=0.1,
            num_predict=250,
            format="json",
        )

    resolved = intent_router.resolve_intent(text, chat_fn=chat_fn, use_model=True)
    if resolved.intent == "investigate":
        candidates = _extract_alert_id_candidates(text)
        if len(candidates) > 1:
            return t(language, "Several Alert IDs were supplied. Investigate one ID at a time.",
                     "أُرسلت عدة معرّفات تنبيه. أرسل معرّفًا واحدًا للتحقيق في كل مرة.")
        if len(candidates) == 1:
            resolved.alert_id = candidates[0]
        if not resolved.alert_id:
            _pending_investigation_start(_telegram_view_key(user_id, chat_id))
            return t(language, "Send the Alert ID in your next message, or /cancel to stop. No analysis has run yet.",
                     "أرسل معرّف التنبيه في رسالتك التالية، أو /cancel للإلغاء. لم يبدأ التحليل بعد.")
    LOG.info("NL intent=%s source=%s confidence=%.2f alert=%s",
             resolved.intent, resolved.source, resolved.confidence,
             (resolved.alert_id or "")[:12])
    handler = _nl_handler_map(chat_id=chat_id).get(resolved.intent)
    if handler is None:
        return None
    session_key = str(user_id or "unknown")
    try:
        return handler(language, assistant, resolved, session_key, text)
    except Exception as exc:  # noqa: BLE001 - never break the conversation
        LOG.warning("NL handler failed intent=%s: %s", resolved.intent, exc)
        return _ai_error_reply(language, exc)


def _format_status(assistant: Optional["soc.SocAssistant"], registrations: Dict[str, Any],
                   approved: Optional[Dict[str, Any]], language: str,
                   journal_path: Path) -> str:
    title = t(language, "<b>Status</b>", "<b>الحالة</b>")
    lines = [title]
    if approved:
        recipient_id = str(approved.get("recipient_id"))
        lines.append(
            t(language, "Registered recipient: ", "المستلم المسجل: ")
            + f"<b>{html.escape(recipient_id)}</b>"
        )
        lines.append(
            t(language, "Linked since: ", "مرتبط منذ: ")
            + html.escape(str(approved.get("approved_at")))
        )
        last = latest_delivery_for(recipient_id, journal_path)
        if last:
            lines.append(
                t(language, "Last delivery: ", "آخر إرسال: ")
                + f"{html.escape(str(last.get('channel')))} - {html.escape(str(last.get('status')))} "
                + f"at {html.escape(str(last.get('ts')))}"
            )
    channels_summary = delivery_counts_for(
        journal_path, str(approved.get("recipient_id")) if approved else None
    )
    lines.append(_delivery_summary_line(channels_summary, language))
    lines.append(
        t(
            language,
            "Human read receipts: not tracked (provider API does not expose them).",
            "إشعار القراءة: غير متتبع (واجهة المزود لا توفره).",
        )
    )
    if assistant is None:
        lines.append(t(language, "AI/Elastic checks: not configured in this process",
                       "فحوصات الذكاء الاصطناعي/Elastic: غير مهيأة في هذه العملية"))
        return "\n".join(lines)
    try:
        health = assistant.health()
    except Exception as exc:  # noqa: BLE001 - report honestly, never crash the bot
        lines.append(t(language,
                       f"health check failed: {html.escape(str(exc)[:160])}",
                       f"فشل فحص الحالة: {html.escape(str(exc)[:160])}"))
        return "\n".join(lines)
    ollama = health.get("ollama", {})
    lines.append(
        t(language, "Ollama: ", "Ollama: ")
        + (("reachable" if ollama.get("reachable") else "DOWN")
           + (f", model {'OK' if ollama.get('model_present') else 'MISSING'}"
              if ollama.get("reachable") else ""))
    )
    kibana = health.get("kibana", {})
    lines.append(
        "Kibana: " + (f"available ({html.escape(str(kibana.get('level')))}, v{html.escape(str(kibana.get('version')))})"
                      if kibana.get("reachable") else f"DOWN ({html.escape(str(kibana.get('error') or 'unreachable'))})")
    )
    es = health.get("elasticsearch", {})
    lines.append(
        "Elasticsearch: " + (f"reachable ({html.escape(str(es.get('status')))})"
                             if es.get("reachable") and not es.get("error")
                             else f"DOWN ({html.escape(str(es.get('error') or 'unreachable'))})")
    )
    port = health.get("port")
    if port:
        lines.append(
            t(language, "SSH port: ", "منفذ SSH: ")
            + str(port)
        )
    collector = health.get("collector", {})
    lines.append(
        t(language, "Collector last alert (from local state files): ",
          "آخر تنبيه للمُجمّع (من الملفات المحلية): ")
        + html.escape(str(collector.get("last_alert_ts") or "none"))
        + t(language, f" | processed: {html.escape(str(collector.get('processed_alerts')))} (local state count)",
            f" | تمت معالجته: {html.escape(str(collector.get('processed_alerts')))} (عدد من الحالة المحلية)")
    )
    notifications = health.get("notifications", {})
    lines.append(
        t(language, "Notifications: ", "الإشعارات: ")
        + f"mode={html.escape(str(notifications.get('mode')))}, "
        + f"email={'configured' if notifications.get('email_ready') else 'not configured'}, "
        + f"telegram_token={'present' if notifications.get('telegram_token_present') else 'missing'}, "
        + f"sms={html.escape(str(notifications.get('sms_provider')))}"
    )
    if approved:
        recipient_id = str(approved.get("recipient_id"))
        lines.append(
            t(language, "You are registered as ", "أنت مسجل باسم ")
            + f"<b>{html.escape(recipient_id)}</b>"
        )
    return "\n".join(lines)


def _retrieve_evidence(text: str, assistant: Any, user_id: Any) -> str:
    """Best-effort evidence retrieval for natural-language questions.

    Returns a compact structured evidence string (or "" when no retrieval is
    applicable / the source is unavailable). Never raises.
    """
    lowered = (text or "").lower()
    context_report_id = ""
    try:
        ctx = (assistant.report_contexts or {}).get(str(user_id or "unknown")) or {}
        if isinstance(ctx, dict):
            context_report_id = str(ctx.get("report_id") or "")
    except Exception as exc:  # noqa: BLE001 - context lookup is best-effort
        LOG.debug("report context lookup failed for user %s: %s", user_id, exc)
        context_report_id = ""

    # Health / status
    if any(tok in lowered for tok in ("health", "حالة", "status", "SIEM دلوقتي", "النظام", "الخدمات")):
        try:
            health = assistant.health()
        except Exception as exc:
            return f"SOURCE: health\nERROR: {exc}"
        lines = ["SOURCE: service health"]
        if isinstance(health, dict):
            ollama = health.get("ollama", {})
            kibana = health.get("kibana", {})
            es = health.get("elasticsearch", {})
            collector = health.get("collector", {})
            lines.append(f"Ollama: reachable={ollama.get('reachable')} model_present={ollama.get('model_present')} models={ollama.get('models')}")
            lines.append(f"Kibana: reachable={kibana.get('reachable')} level={kibana.get('level')} version={kibana.get('version')}")
            lines.append(f"Elasticsearch: reachable={es.get('reachable')} status={es.get('status')}")
            lines.append(f"Collector: last_alert_ts={collector.get('last_alert_ts')} processed={collector.get('processed_alerts')}")
            notif = health.get("notifications", {})
            lines.append(f"Notifications: mode={notif.get('mode')}")
        return "\n".join(lines)

    # Alert-scoping: when this session is bound to an alert and the question
    # is NOT a listing ask, ground strictly in the bound alert — never spray
    # the newest 5 alerts into the context (that leaked wrong context).
    listing = bool(re.search(
        r"(اعرض|show|list|اظهر|عرض|آخر|اخر|latest|recent|new|log|all alerts|كل التنبيهات|اللي حصل|what happened|اللي موجودة)",
        lowered))
    bound = ""
    try:
        bound = str(get_session_alert(str(user_id or "unknown")) or "").strip()
    except Exception:
        bound = ""
    if bound and not listing:
        try:
            alert, source, note = assistant.alert_detail(bound)
        except Exception as exc:  # noqa: BLE001 - best effort, never fatal
            return f"SOURCE: bound_alert_detail\nERROR: {exc}"
        if alert is None:
            return f"SOURCE: bound_alert_detail\nnot found: {bound}"
        lines = [f"SOURCE: bound alert detail ({source})"]
        if note:
            lines.append(f"note: {note}")
        for key in ("alert_id", "rule", "severity", "risk_score", "host", "ts", "status"):
            if alert.get(key) is not None:
                lines.append(f"{key}: {alert.get(key)}")
        return "\n".join(lines)

    # Recent alerts — only for explicit listing asks (or when no alert is bound)
    if any(tok in lowered for tok in ("آخر", "latest", "recent", "alerts", "تنبيه", "إيه اللي حصل", "what happened")):
        if not listing:
            # Question not bound to a listing ask and no alert is selected:
            # answer honestly instead of dumping the newest five.
            return "SOURCE: none\nno alert is selected; no context retrieved"
        try:
            alerts, source, problem = assistant.recent_alerts(limit=5)
        except Exception as exc:
            return f"SOURCE: recent_alerts\nERROR: {exc}"
        lines = [f"SOURCE: recent alerts ({source})"]
        if problem:
            lines.append(f"note: {problem}")
        if not alerts:
            lines.append("no alerts returned")
        for alert in (alerts or [])[:5]:
            def val(key: str) -> str:
                v = alert.get(key)
                return "not in this source" if v in (None, "", "?") else str(v)
            lines.append(
                f"- alert_id={val('alert_id')} rule={val('rule')} "
                f"severity={val('severity')} risk={val('risk_score')} "
                f"host={val('host')} ts={val('ts')} status={val('status')}"
            )
        lines.append(
            "note: fields marked 'not in this source' are unavailable in this "
            "retrieval source/window; missing data is NOT evidence of benignity."
        )
        return "\n".join(lines)

    # Specific alert detail (hex uuid in text)
    import re as _re
    m = _re.search(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", text or "")
    if m:
        alert_id = m.group(0)
        try:
            alert, source, note = assistant.alert_detail(alert_id)
        except Exception as exc:
            return f"SOURCE: alert_detail\nERROR: {exc}"
        if alert is None:
            return f"SOURCE: alert_detail\nnot found: {alert_id}"
        lines = [f"SOURCE: alert detail ({source})"]
        if note:
            lines.append(f"note: {note}")
        for key in ("alert_id", "rule", "severity", "risk_score", "host", "ts", "status"):
            if alert.get(key) is not None:
                lines.append(f"{key}: {alert.get(key)}")
        return "\n".join(lines)

    # Saved report (explicit id)
    import re as _re2
    rpt = _re2.search(r"(rpt-[0-9a-fA-F]{10,32})", text or "")
    if rpt:
        report = assistant.load_report(rpt.group(1))
        if report is None:
            return f"SOURCE: report\nnot found: {rpt.group(1)}"
        try:
            from siem_soc_assistant import build_report_evidence_context

            context = build_report_evidence_context(report, max_events=5)
        except Exception:  # noqa: BLE001 - fall back to the compact legacy context
            context = ""
        if context:
            return context
        inv = report.get("investigation") if isinstance(report.get("investigation"), dict) else {}
        decision = report.get("decision") if isinstance(report.get("decision"), dict) else {}
        source_alert = report.get("source_alert") if isinstance(report.get("source_alert"), dict) else {}
        lines = [f"SOURCE: saved report {rpt.group(1)}"]
        lines.append(f"rule: {source_alert.get('rule_name')}")
        lines.append(f"host: {source_alert.get('host')}")
        lines.append(f"severity: {source_alert.get('severity')}")
        lines.append(f"risk_score: {source_alert.get('risk_score')}")
        lines.append(f"verdict: {inv.get('verdict') or inv.get('classification') or decision.get('classification')}")
        lines.append(f"confidence: {inv.get('verdict_confidence') if inv.get('verdict_confidence') is not None else decision.get('confidence')}")
        lines.append(f"executive_summary: {str(inv.get('executive_summary') or inv.get('short_summary') or '')[:600]}")
        return "\n".join(lines)

    # Context-bound follow-up: if a report context exists, attach its id
    if context_report_id:
        return f"SOURCE: report context\nreport_id: {context_report_id}\n(note: follow-up question about this report)"

    return ""

def _handle_shared_auth(
    registrations: Dict[str, Any],
    user_id: Any,
    text: str,
    command: str,
    language: str,
    allowed_user_ids: Optional[set] = None,
    message: Optional[Dict[str, Any]] = None,
    api: Optional["TelegramAPI"] = None,
) -> Optional[str]:
    """Shared-login state machine. Returns a reply string, or None to proceed."""
    if is_owner_user(user_id, registrations, allowed_user_ids):
        return None

    store = load_shared_auth()
    if store is None:
        return t(
            language,
            "Shared login is not configured. Contact the administrator.",
            "تسجيل الدخول المشترك غير مهيأ. تواصل مع المسؤول.",
        )

    rec = get_auth_record(registrations, user_id)
    state = str(rec.get("state") or "UNAUTHENTICATED")
    now = datetime.now(timezone.utc)

    locked_until = parse_ts(rec.get("locked_until"))
    if state == "LOCKED" and locked_until is not None and now < locked_until:
        remaining = int((locked_until - now).total_seconds())
        return t(
            language,
            f"Account locked due to repeated failed attempts. Try again in {remaining}s.",
            f"الحساب مغلق مؤقتاً بسبب محاولات فاشلة متكررة. حاول بعد {remaining} ثانية.",
        )
    if state == "LOCKED" and (locked_until is None or now >= locked_until):
        rec["state"] = "UNAUTHENTICATED"
        rec["failed_attempts"] = 0
        rec.pop("locked_until", None)
        state = "UNAUTHENTICATED"

    if command == "/whoami":
        return None

    if command == "/logout":
        rec["state"] = "UNAUTHENTICATED"
        rec.pop("authenticated_at", None)
        rec.pop("last_activity", None)
        rec["failed_attempts"] = 0
        return t(language, "You have been logged out.", "تم تسجيل خروجك.")

    if command == "/help":
        return None

    if command in {"/start", "/login"}:
        rec["state"] = "AWAITING_USERNAME"
        rec["pending_username"] = ""
        rec["failed_attempts"] = int(rec.get("failed_attempts") or 0)
        return t(
            language,
            "Welcome to Cyber Shield SOC. Please enter the shared username:",
            "أهلاً بك في Cyber Shield SOC. الرجاء إدخال اسم المستخدم المشترك:",
        )

    if state == "AWAITING_USERNAME":
        if text.startswith("/"):
            # Never let a slash command be swallowed as a username.
            return t(
                language,
                "Login in progress. Send the shared username to log in, or /login to restart.",
                "تسجيل الدخول جارٍ. أرسل اسم المستخدم المشترك للدخول، أو /login لإعادة البدء.",
            )
        rec["pending_username"] = text.strip()
        rec["state"] = "AWAITING_PASSWORD"
        return t(
            language,
            "Please enter the password:",
            "الرجاء إدخال كلمة المرور:",
        )

    if state == "AWAITING_PASSWORD":
        # Password hygiene: treat any non-command text sent at this step as a
        # credential candidate. Never echo, log, forward to AI, or keep it in
        # chat history (best-effort deleteMessage; failures are ignored).
        msg = message if isinstance(message, dict) else {}
        msg_id = msg.get("message_id")
        if api is not None and text and not text.startswith("/"):
            try:
                chat_obj = msg.get("chat") if isinstance(msg.get("chat"), dict) else {}
                chat_id_value = chat_obj.get("id")
                if chat_id_value is not None and msg_id is not None:
                    api.delete_message(chat_id_value, msg_id)
            except Exception:  # noqa: BLE001 - deletion is best-effort hygiene
                pass
        expected_username = str(store.get("username") or "")
        pending_username = str(rec.get("pending_username") or "")
        ok = (
            pending_username == expected_username
            and verify_shared_password(text, store)
        )
        if ok:
            rec["state"] = "AUTHENTICATED"
            rec["authenticated_at"] = utc_now()
            rec["last_activity"] = utc_now()
            rec["failed_attempts"] = 0
            rec.pop("pending_username", None)
            rec.pop("locked_until", None)
            return t(
                language,
                "Login successful. You now have read-only SOC access. Type /help for commands.",
                "تم تسجيل الدخول بنجاح. لديك صلاحية قراءة SOC. اكتب /help للقائمة.",
            )
        rec["failed_attempts"] = int(rec.get("failed_attempts") or 0) + 1
        rec["state"] = "AWAITING_USERNAME"
        rec.pop("pending_username", None)
        if rec["failed_attempts"] >= SHARED_AUTH_MAX_ATTEMPTS:
            rec["state"] = "LOCKED"
            lock_ts = datetime.now(timezone.utc).timestamp() + SHARED_AUTH_LOCKOUT_SECONDS
            rec["locked_until"] = datetime.fromtimestamp(lock_ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")
            rec["failed_attempts"] = 0
            return t(
                language,
                "Too many failed attempts. Account locked temporarily.",
                "محاولات فاشلة كثيرة. تم قفل الحساب مؤقتاً.",
            )
        return t(
            language,
            "Invalid credentials. Please try again: /login",
            "بيانات دخول غير صحيحة. حاول مرة أخرى: /login",
        )

    if state == "AUTHENTICATED":
        if not is_shared_authenticated(registrations, user_id, now=now):
            rec["state"] = "UNAUTHENTICATED"
            return t(
                language,
                "Your session has expired. Please /login again.",
                "انتهت جلستك. الرجاء /login مرة أخرى.",
            )
        return None

    return t(
        language,
        "Please log in first with /login or /start.",
        "الرجاء تسجيل الدخول أولاً عبر /login أو /start.",
    )


def handle_message(
    message: Dict[str, Any],
    *,
    registrations: Dict[str, Any],
    recipients_path: Path,
    journal_path: Path,
    allowed_user_ids: Optional[set] = None,
    assistant: Optional["soc.SocAssistant"] = None,
    throttle: Optional[RateLimiter] = None,
    ai_throttle: Optional[RateLimiter] = None,
    api: Optional[TelegramAPI] = None,
) -> Optional[str]:
    """Return the reply text for one Telegram message, or None to stay silent."""
    allowed_user_ids = allowed_user_ids or set()
    admins = set(str(item) for item in registrations.get("admins", []) if item is not None) | {
        str(item) for item in allowed_user_ids
    }
    chat = message.get("chat") if isinstance(message.get("chat"), dict) else {}
    sender = message.get("from") if isinstance(message.get("from"), dict) else {}
    user_id = sender.get("id", chat.get("id"))
    username = sender.get("username") or sender.get("first_name") or ""
    text = str(message.get("text") or "").strip()
    chat_id = chat.get("id")
    approved = find_approved(registrations, user_id)
    is_admin = user_id is not None and str(user_id) in admins
    language = user_language(registrations, user_id, text)
    session_key = str(user_id) if user_id is not None else "unknown"
    view_identity = _telegram_view_key(user_id, chat_id)
    # Reply-to-message context: durably bind the replied message to its alert
    # when one exists; remember the outcome for the free-text path below.
    reply_to = message.get("reply_to_message") if isinstance(message.get("reply_to_message"), dict) else None
    reply_context_alert = None
    if reply_to is not None:
        reply_context_alert = _find_alert_link(chat_id, reply_to.get("message_id"))
        if reply_context_alert:
            set_session_alert(session_key, reply_context_alert)
            if chat_id is not None and str(chat_id) != session_key:
                set_session_alert(str(chat_id), reply_context_alert)
    if not text:
        # Never burn an AI call on an empty message.
        return t(language, "Please send a message, or use /help to see what I can do.",
                 "أرسل رسالة، أو استخدم /help لمعرفة ما يمكنني فعله.")

    lowered = text.lower()
    command, _, argument = lowered.partition(" ")
    command = command.split("@", 1)[0]
    raw_argument = text.partition(" ")[2].strip()
    known_commands = {"/start", "/whoami", "/language", "/help", "/status",
                      "/login", "/logout", "/ask", "/alerts", "/alert", "/select",
                      "/investigate", "/reinvestigate", "/compare", "/orig", "/original",
                      "/next", "/prev", "/previous", "/cancel",
                      "/neighborhood", "/timeline", "/clear", "/report_file",
                      "/report_explain", "/explain", "/report",
                      "/inventory", "/inventory_count", "/pending", "/reports"}

    # Shared login gate (read-only SOC access for authenticated shared users).
    shared_ok = is_shared_authenticated(registrations, user_id)
    auth_reply = _handle_shared_auth(
        registrations, user_id, text, command, language, allowed_user_ids,
        message=message, api=api,
    )
    if auth_reply is not None:
        return auth_reply
    shared_ok = is_shared_authenticated(registrations, user_id)
    if shared_ok and approved is None:
        approved = {"recipient_id": "shared (read-only)"}

    if command == "/start":
        purge_expired_codes(registrations)
        if approved:
            return (
                t(language,
                  f"You are registered as <b>{html.escape(str(approved.get('recipient_id')))}</b>. ",
                  f"أنت مسجل باسم <b>{html.escape(str(approved.get('recipient_id')))}</b>. ")
                + "\n\n" + _help_text(language, approved=True)
            )
        code = find_pending_code(registrations, user_id)
        if not code:
            code = generate_pair_code(registrations)
            registrations.setdefault("pending", {})[code] = {
                "user_id": str(user_id),
                "username": str(username),
                "created_at": utc_now(),
            }
        return t(
            language,
            "Welcome. To link this chat to a SIEM recipient profile, give this "
            f"one-time pairing code to the operator:\n\n<code>{code}</code>\n\n"
            "The operator must approve it with:\n"
            f"<code>python siem_telegram_bot.py --approve {code} --recipient &lt;recipient_id&gt;</code>\n"
            "You will not receive alerts or AI answers until the operator approves the pairing.",
            "أهلاً بك. لربط هذه المحادثة بملف مستلم تنبيهات SIEM، أعطِ رمز الاقتران "
            f"للمشغّل:\n\n<code>{code}</code>\n\n"
            "يجب أن يوافق المشغّل بالأمر:\n"
            f"<code>python siem_telegram_bot.py --approve {code} --recipient &lt;recipient_id&gt;</code>\n"
            "لن تصلك تنبيهات أو إجابات حتى تتم الموافقة على الاقتران.",
        )

    # /whoami is always answered, for any user, never exposing other users.
    if command == "/whoami":
        status = t(language, "not registered", "غير مسجل")
        if approved:
            status = t(language, f"approved as recipient '{approved.get('recipient_id')}'",
                       f"مصرح كمستلم '{approved.get('recipient_id')}'")
        elif find_pending_code(registrations, user_id):
            status = t(language, "registration pending operator approval",
                       "التسجيل بانتظار موافقة المشغّل")
        if is_admin:
            status += t(language, " | admin/operator", " | مشرف/مشغّل")
        return (
            f"<b>/whoami</b>\n"
            + t(language, "Telegram ID: ", "معرّف تيليجرام: ") + f"<code>{html.escape(str(user_id))}</code>\n"
            + t(language, "Username: ", "اسم المستخدم: ") + html.escape(str(username or "-")) + "\n"
            + t(language, "Status: ", "الحالة: ") + status + "\n"
            + t(language, "Language: ", "اللغة: ") + language
        )

    if command == "/language":
        target = LANGUAGE_ALIASES.get(argument.lower().strip(), "")
        if target:
            set_user_language(registrations, user_id, target)
            language = target
            return t(language, "Language set to English.", "تم ضبط اللغة على العربية.")
        current = user_language(registrations, user_id, text)
        return t(
            current,
            f"Current language: {current}. Use /language ar or /language en.",
            f"اللغة الحالية: {current}. استخدم /language ar أو /language en.",
        )

    if command.startswith("/help") or (text.startswith("/") and command not in known_commands):
        return _help_text(language, approved=bool(approved))

    if throttle is not None and user_id is not None and not throttle.allow(user_id):
        return _throttled_reply(language)

    if not approved:
        return _unauthorized_reply(language)

    ai_command = command in {"/ask", "/investigate", "/reinvestigate", "/report_file"} or not text.startswith("/")

    if command == "/status":
        reply = _format_status(assistant, registrations, approved, language, journal_path)
        if is_admin:
            pending = registrations.get("pending", {})
            approved_count = registrations.get("approved", {})
            reply += t(
                language,
                f"\nOperator view: {len(approved_count)} approved user(s), "
                f"{len(pending)} pending pairing code(s)",
                f"\nعرض المشغّل: {len(approved_count)} مستخدم مصرح، "
                f"{len(pending)} رمز اقتران معلق",
            )
        return reply

    if ai_throttle is not None and user_id is not None and ai_command and not ai_throttle.allow(user_id):
        return _throttled_reply(language)

    if command in {"/cancel", "cancel"}:
        cleared = _pending_investigation_clear(view_identity)
        return t(language, "Pending investigation cancelled." if cleared else "No investigation is waiting for an Alert ID.",
                 "تم إلغاء طلب التحقيق المعلّق." if cleared else "لا يوجد تحقيق ينتظر معرّف تنبيه.")

    if command in {"/next", "next", "التالي", "التالي؟"}:
        return _navigate_alert_view(language, assistant, user_id, chat_id, direction=1)
    if command in {"/prev", "/previous", "prev", "previous", "السابق", "قبل"}:
        return _navigate_alert_view(language, assistant, user_id, chat_id, direction=-1)

    if command == "/ask":
        if not argument:
            return t(language, "Usage: /ask &lt;your question&gt;", "الاستخدام: /ask سؤالك")
        if assistant is None:
            return _ai_error_reply(language, RuntimeError("assistant not configured"))
        try:
            extra = _retrieve_evidence(raw_argument, assistant, user_id)
            answer = assistant.ask(raw_argument, language, session=str(user_id or "unknown"), extra_context=extra or None)
        except Exception as exc:  # noqa: BLE001 - report honestly
            return _ai_error_reply(language, exc)
        return _escape_ai_answer(language, answer)

    if command == "/alerts":
        if re.fullmatch(r"\d+", raw_argument.strip()):
            active = _active_alert_view(user_id, chat_id)
            if active:
                return _navigate_alert_view(language, assistant, user_id, chat_id, page=int(raw_argument.strip()))
        return _alerts_page_reply(language, assistant, raw_argument,
                                  identity=str(user_id or ""), chat_id=chat_id)

    if command == "/inventory":
        return _inventory_summary_reply(language, assistant, raw_argument)

    if command == "/inventory_count":
        return _inventory_count_reply(language, raw_argument)

    if command == "/reports":
        return _report_inventory_reply(language)

    if command == "/pending":
        return _alerts_page_reply(language, assistant, "pending",
                                  identity=str(user_id or ""), chat_id=chat_id)

    if command == "/report":
        if not raw_argument:
            return t(language, "Usage: /report &lt;alert_id&gt; — sends PDF + JSON + Markdown.",
                     "الاستخدام: /report &lt;معرّف التنبيه&gt; — ترسل PDF + JSON + Markdown.")
        tokens = [item for item in re.split(r"\s+", raw_argument.strip()) if item]
        alert_hint = next((item for item in tokens if _looks_like_alert_id(item)), "")
        if not alert_hint:
            return t(language, "Usage: /report &lt;alert_id&gt;", "الاستخدام: /report &lt;معرّف التنبيه&gt;")
        return _export_report_reply(language, assistant, "all", alert_hint, str(user_id or "unknown"))

    if command == "/alert":
        if not raw_argument:
            return t(language, "Usage: /alert &lt;alert_id&gt;", "الاستخدام: /alert &lt;معرّف التنبيه&gt;")
        return _alert_detail_reply(language, assistant, raw_argument)

    if command == "/select":
        if not argument:
            return t(language, "Usage: /select &lt;alert_id&gt;", "الاستخدام: /select &lt;معرّف التنبيه&gt;")
        if assistant is None:
            return t(language, "Elastic queries are not configured in this process.",
                     "استعلامات Elastic غير مهيأة في هذه العملية.")
        session_key = str(user_id or "unknown")
        try:
            if hasattr(assistant, "select_alert"):
                alert, source, note = assistant.select_alert(raw_argument, session_key)
            else:
                alert, source, note = assistant.alert_detail(raw_argument)
        except Exception as exc:  # noqa: BLE001
            return t(language, f"Alert selection failed: {html.escape(str(exc)[:160])}",
                     f"فشل اختيار التنبيه: {html.escape(str(exc)[:160])}")
        if alert is None:
            return t(
                language,
                f"Alert <code>{html.escape(raw_argument)}</code> was not found ({html.escape(source)}); "
                "no alert was selected.",
                f"لم يتم العثور على التنبيه <code>{html.escape(raw_argument)}</code> ({html.escape(source)})؛ "
                "لم يتم اختيار أي تنبيه.",
            )
        # Keep the bot-level session map coherent with the assistant store.
        set_session_alert(session_key, str(alert.get("alert_id") or alert.get("alert_uuid") or raw_argument))
        body = _format_alert_detail(alert, language)
        body += "\n\n" + t(
            language,
            "Selected for follow-ups. Use <code>/investigate</code> to investigate it, "
            "or <code>/clear</code> to clear the selection.",
            "تم الاختيار للمتابعة. استخدم <code>/investigate</code> للتحقيق، أو <code>/clear</code> لمسح الاختيار.",
        )
        if note:
            body += "\n\n" + t(language, f"Note: {html.escape(note)}", f"ملاحظة: {html.escape(note)}")
        return body

    if command == "/investigate":
        if not raw_argument.strip():
            selected = ""
            if assistant is not None and hasattr(assistant, "selected_alert_id"):
                try:
                    selected = str(assistant.selected_alert_id(session_key) or "").strip()
                except Exception:
                    selected = ""
            if selected and _looks_like_alert_id(selected):
                _pending_investigation_clear(view_identity)
                return _investigate_reply(language, assistant, selected, session_key)
            _pending_investigation_start(view_identity)
            return t(language, "Send the Alert ID in your next message, or /cancel to stop. No analysis has run yet.",
                     "أرسل معرّف التنبيه في رسالتك التالية، أو /cancel للإلغاء. لم يبدأ التحليل بعد.")
        _pending_investigation_clear(view_identity)
        return _investigate_reply(language, assistant, raw_argument, session_key)

    if command == "/reinvestigate":
        if assistant is None:
            return _ai_error_reply(language, RuntimeError("assistant not configured"))
        if not hasattr(assistant, "reinvestigate_alert"):
            return t(language, "Re-investigation is not available in this process.",
                     "إعادة التحقيق غير متاحة في هذه العملية.")
        try:
            result = assistant.reinvestigate_alert(language, str(user_id or "unknown"))
        except Exception as exc:  # noqa: BLE001
            return _ai_error_reply(language, exc)
        return html.escape(str(result.get("answer_text") or ""))

    if command == "/compare":
        compare_tokens = [item for item in re.split(r"\s+", raw_argument.strip()) if item]
        if len(compare_tokens) >= 2 and _looks_like_alert_id(compare_tokens[0]) and _looks_like_alert_id(compare_tokens[1]):
            return _compare_two_investigations_reply(language, assistant, compare_tokens[0], compare_tokens[1])
        return _compare_investigations_reply(language, assistant, str(user_id or "unknown"))

    if command in {"/orig", "/original"}:
        if assistant is None:
            return _ai_error_reply(language, RuntimeError("assistant not configured"))
        if not hasattr(assistant, "original_event_bundle"):
            return t(language, "Original-event lookup is not available in this process.",
                     "البحث عن الحدث الأصلي غير متاح في هذه العملية.")
        try:
            bundle = assistant.original_event_bundle(raw_argument, str(user_id or "unknown"))
        except Exception as exc:  # noqa: BLE001
            return _ai_error_reply(language, exc)
        return html.escape(str(bundle or ""))

    if command in {"/neighborhood", "/timeline"}:
        if assistant is None:
            return _ai_error_reply(language, RuntimeError("assistant not configured"))
        if not hasattr(assistant, "event_neighborhood"):
            return t(language, "Before/after event lookup is not available in this process.",
                     "البحث عن الأحداث قبل/بعد غير متاح في هذه العملية.")
        minutes = 30
        if raw_argument:
            try:
                minutes = max(1, min(120, int(raw_argument.split()[0])))
            except (TypeError, ValueError):
                minutes = 30
        try:
            bundle = assistant.event_neighborhood("", str(user_id or "unknown"), minutes=minutes)
        except Exception as exc:  # noqa: BLE001
            return _ai_error_reply(language, exc)
        return html.escape(str(bundle or ""))

    if command == "/clear":
        if assistant is None:
            return t(language, "No investigation context is configured.",
                     "لا توجد سياق تحقيق مهيأ.")
        session_key = str(user_id or "unknown")
        # Clear both stores — the bot-level map must not keep a stale alert.
        clear_session_alert(session_key)
        cleared_selection = False
        cleared_investigation = False
        if hasattr(assistant, "clear_selection"):
            cleared_selection = bool(assistant.clear_selection(session_key))
        if hasattr(assistant, "clear_investigation"):
            cleared_investigation = bool(assistant.clear_investigation(session_key))
        if cleared_selection or cleared_investigation:
            return t(language, "Selected alert/investigation context cleared.",
                     "تم مسح سياق التنبيه/التحقيق المحدد.")
        return t(language, "No selected alert/investigation context to clear.",
                 "لا يوجد سياق تنبيه/تحقيق محدد لمسحه.")

    if command == "/report_file":
        tokens = [item for item in re.split(r"\s+", raw_argument.strip()) if item]
        fmt = "pdf"
        alert_hint = ""
        for token in tokens:
            lower = token.lower()
            if lower in {"pdf", "json", "html", "md", "markdown", "htm", "all"}:
                fmt = "html" if lower in {"html", "htm"} else ("md" if lower in {"md", "markdown"} else lower)
            elif _looks_like_alert_id(token):
                alert_hint = token
        return _export_report_reply(language, assistant, fmt, alert_hint, str(user_id or "unknown"))

    # Stage-2 natural-language routing before the report-explain gateway:
    # deterministic patterns first, local model fallback (schema-validated);
    # unknown -> fall through to the report-explain / conversational paths.
    if not text.startswith("/") and _pending_investigation_get(view_identity):
        candidates = _extract_alert_id_candidates(text)
        if len(candidates) == 1:
            _pending_investigation_clear(view_identity)
            return _investigate_reply(language, assistant, candidates[0], str(user_id or "unknown"))
        if len(candidates) > 1:
            return t(language, "Several Alert IDs were supplied. Send one ID, or /cancel to stop.",
                     "أُرسلت عدة معرّفات. أرسل معرّفًا واحدًا أو /cancel للإلغاء.")
        if _EXPLICIT_INVESTIGATION_RE.search(text) or re.fullmatch(r"[A-Za-z0-9._-]{8,128}", text.strip()):
            return t(language, "This investigation is waiting for one valid Alert ID. Send the ID or /cancel; no generic analysis was run.",
                     "طلب التحقيق ينتظر معرّف تنبيه صحيحًا. أرسله أو استخدم /cancel؛ لم يتم تشغيل تحليل عام.")
        # An unrelated next request should not be swallowed by a stale pending
        # investigation. Clear it and let the normal deterministic router run.
        _pending_investigation_clear(view_identity)

    if not text.startswith("/"):
        if reply_to is not None and reply_context_alert is None:
            # The user replied to a message we cannot bind to an alert:
            # ask for the alert ID instead of risking a wrong-alert answer.
            return t(language,
                     "I could not identify which alert you replied to. Reply to the alert notification or report message itself, or share the Alert ID (a 64-character code).",
                     "لم أتمكن من تحديد التنبيه الذي رددت عليه. ارد على رسالة التنبيه أو ملف التقرير نفسه، أو أرسل معرّف التنبيه (64 حرفًا).")
        nl_reply = _natural_language_reply(language, assistant, user_id, text, chat_id=chat_id)
        if nl_reply is not None:
            return nl_reply

    report_command = command in {"/report_explain", "/explain", "/report"}
    report_intent = report_command or bool(_REPORT_EXPLAIN_INTENT_RE.search(text))

    if report_intent and approved and assistant is not None:
        # Arabic / English owner request: explain a saved report (in Arabic).
        ref = str(raw_argument or "").strip()
        resolved_ref = ""
        explicit_ref = False
        found = re.search(r"(rpt-[0-9a-fA-F]{10,32})", text or "")
        if found:
            resolved_ref = found.group(1)
            explicit_ref = True
        elif re.fullmatch(r"rpt-[0-9a-fA-F]{10,32}", ref):
            resolved_ref = ref
            explicit_ref = True
        came_from_context = False
        if not resolved_ref and not explicit_ref:
            # No explicit id: fall back to the most recent report delivered to
            # this authorized chat during this bot session, if any context exists.
            context_report_id = ""
            try:
                context_entry = (assistant.report_contexts or {}).get(str(user_id or "unknown")) or {}
                context_report_id = str(context_entry.get("report_id") or "") if isinstance(context_entry, dict) else ""
            except Exception as exc:  # noqa: BLE001 - context lookup is best-effort
                LOG.debug("report context lookup failed for user %s: %s", user_id, exc)
                context_report_id = ""
            resolved_ref = context_report_id
            if resolved_ref:
                came_from_context = True
        if not re.fullmatch(r"rpt-[0-9a-fA-F]{10,32}", resolved_ref or ""):
            return t(
                language,
                "Please provide a valid report id (e.g. /report_explain &lt;rpt-…&gt;) or ask about your most recent delivered report.",
                "الرجاء تزويد التقرير بمعرّف صحيح (مثال: /report_explain &lt;rpt-…&gt;) أو اسأل عن آخر تقرير تم إرساله لك.",
            )
        session_key = str(user_id or "unknown")
        if explicit_ref or report_command or came_from_context:
            result = assistant.explain_report(resolved_ref, "ar", session=session_key)
            if not result.get("found"):
                return t(
                    language,
                    f"Report <code>{html.escape(resolved_ref)}</code> was not found.",
                    f"لم يتم العثور على التقرير <code>{html.escape(resolved_ref)}</code>.",
                )
            answer = str(result.get("answer_arabic") or "").strip()
            if not answer:
                answer = t(language, "The report could not be explained.", "تعذّر شرح التقرير.")
            return html.escape(answer) + "\n\n" + t(
                language,
                "\n\n[Arabic report explanation — verify against the original English report]",
                "\n\n[شرح التقرير العربي — تحقق مقابل التقرير الإنجليزي الأصلي]",
            )
        # Context-bound follow-up question for the current session's report.
        try:
            answer = assistant.ask_report_followup(text, language, session=session_key)
        except Exception as exc:  # noqa: BLE001 - report honestly, never crash
            return _ai_error_reply(language, exc)
        return _escape_ai_answer(language, answer)

    if not text.startswith("/"):
        # NL routing already ran above (before report-explain). Ordinary message
        # -> conversational AI answer (bounded report/investigation context if any).
        if assistant is None:
            return _ai_error_reply(language, RuntimeError("assistant not configured"))
        session_key = str(user_id or "unknown")
        context_report_id = ""
        try:
            context_entry = (assistant.report_contexts or {}).get(session_key) or {}
            context_report_id = str(context_entry.get("report_id") or "") if isinstance(context_entry, dict) else ""
        except Exception as exc:  # noqa: BLE001 - context lookup is best-effort
            LOG.debug("report context lookup failed for session %s: %s", session_key, exc)
            context_report_id = ""
        investigation_context = None
        if hasattr(assistant, "investigation_context"):
            try:
                investigation_context = assistant.investigation_context(session_key)
            except Exception:  # noqa: BLE001 - context must never break answers
                investigation_context = None
        elif hasattr(assistant, "investigations"):
            try:
                investigation_context = (assistant.investigations or {}).get(session_key)
            except Exception:  # noqa: BLE001
                investigation_context = None

        # Original-event and before/after intents are answered from source
        # evidence directly (no AI summary substitution) when an investigation
        # is bound to this owner.
        if investigation_context is not None:
            lowered_text = text.lower()
            if re.search(r"(original (windows )?event|original event|الحدث الأصلي|الحدث الاصلي|الأصلي|الاصلي|show the original)", lowered_text):
                if hasattr(assistant, "original_event_bundle"):
                    try:
                        return html.escape(str(assistant.original_event_bundle("", session_key) or ""))
                    except Exception as exc:  # noqa: BLE001
                        return _ai_error_reply(language, exc)
            if re.search(r"(before|after|previous events|next events|قبل|بعد|اللي حصل قبل|اللي حصل بعد)", lowered_text):
                if hasattr(assistant, "event_neighborhood"):
                    try:
                        return html.escape(str(assistant.event_neighborhood("", session_key, minutes=30) or ""))
                    except Exception as exc:  # noqa: BLE001
                        return _ai_error_reply(language, exc)

        question_text = text
        if context_report_id and not soc.detect_continuation_intent(text):
            question_text = (
                f"[Report context: report_id={context_report_id}. The analyst asks a follow-up "
                "question about this same report. Answer strictly from this report's verified "
                f"content; do not switch reports and do not invent facts.] The owner asked: {text}"
            )
        elif isinstance(investigation_context, dict) and not soc.detect_continuation_intent(text):
            inv_alert = str(investigation_context.get("alert_id") or "")
            inv_id = str(investigation_context.get("investigation_id") or "")
            if inv_alert:
                question_text = (
                    f"[Investigation context: alert_id={inv_alert}; investigation_id={inv_id}. "
                    "The analyst asks a follow-up question about this same investigation. "
                    "Answer strictly from the stored investigation and retrieved evidence; "
                    f"do not switch alerts and do not invent facts.] The owner asked: {text}"
                )
        extra_parts: List[str] = []
        retrieved = _retrieve_evidence(text, assistant, user_id)
        if retrieved:
            extra_parts.append(retrieved)
        if isinstance(investigation_context, dict) and hasattr(assistant, "investigation_followup_evidence"):
            try:
                inv_evidence = assistant.investigation_followup_evidence(text, session_key)
                if inv_evidence:
                    extra_parts.append(inv_evidence)
            except Exception:  # noqa: BLE001 - evidence must never break answers
                pass
        extra = "\n\n".join(extra_parts) if extra_parts else ""
        # Pass fresh evidence only through extra_context; embedding it in the
        # question text pollutes KB keyword matching with evidence keywords.
        # extra_context flows through the assistant's <evidence> channel.
        try:
            answer = assistant.ask(question_text, language, session=session_key, extra_context=extra or None)
        except Exception as exc:  # noqa: BLE001
            return _ai_error_reply(language, exc)
        return _escape_ai_answer(language, answer)

    return _help_text(language, approved=bool(approved))


def _navigate_alert_view(
    language: str, assistant: Optional["soc.SocAssistant"], identity: Any, chat_id: Any,
    *, direction: int = 0, page: Optional[int] = None,
) -> BotReply:
    view = _active_alert_view(identity, chat_id)
    if view is None:
        return BotReply(t(language, "No active alert list. Start with /alerts.",
                          "لا توجد قائمة تنبيهات مفتوحة. ابدأ بـ /alerts."))
    kind, token, state = view
    current = int(state.get("current_page") or 1)
    total = max(0, int(state.get("total") or 0))
    if kind == "es":
        import siem_nl_query as _nlq
        query = _nlq.parse_query(state.get("raw", ""))
        limit_n = int(getattr(query, "limit_n", 0) or 0) if query else 0
        if limit_n:
            total = min(total, limit_n)
    page_count = max(1, (total + _ES_PAGE_SIZE - 1) // _ES_PAGE_SIZE) if kind == "es" else max(1, (total + ALERT_PAGE_SIZE - 1) // ALERT_PAGE_SIZE)
    target = int(page) if page is not None else current + int(direction)
    target = max(1, min(page_count, target))
    if target == current:
        return BotReply(t(language,
                          "You are already at the first/last page.",
                          "أنت بالفعل في الصفحة الأولى/الأخيرة."))
    if state.get("message_id") is None:
        return BotReply(t(language, "The original list message is unavailable; start a new /alerts view.",
                          "رسالة القائمة الأصلية غير متاحة؛ ابدأ عرض /alerts جديدًا."))
    if kind == "es":
        if assistant is None or not callable(getattr(assistant, "search_alert_page", None)):
            return BotReply(t(language, "The alert source is unavailable; the existing list was not changed.",
                              "مصدر التنبيهات غير متاح؛ لم أغيّر القائمة الحالية."))
        if target not in state.get("cursors", {}):
            return BotReply(t(language, "That page cursor is unavailable. Use Next/Previous from the current page.",
                              "مؤشر هذه الصفحة غير متاح. استخدم التالي/السابق من الصفحة الحالية."))
        reply = _es_render_page(language, assistant, state, target, include_export=False)
    else:
        reply = _inventory_render_page(token, identity, chat_id, target)
        if reply is None:
            return BotReply(t(language, "This alerts list expired; start a new /alerts view.",
                              "انتهت صلاحية قائمة التنبيهات؛ ابدأ عرض /alerts جديدًا."))
    reply.edit_message_id = state.get("message_id")
    return reply


def _callback_edit_target(reply: Optional[Union[str, BotReply]], message_id: Any) -> Optional[Union[str, BotReply]]:
    if reply is None or message_id is None:
        return reply
    if isinstance(reply, BotReply):
        if not reply.attachments:
            reply.edit_message_id = message_id
        return reply
    return BotReply(str(reply), edit_message_id=message_id)


def _deliver_callback_reply(api: TelegramAPI, chat_id: Any, callback: Dict[str, Any],
                            reply: Optional[Union[str, BotReply]]) -> bool:
    callback_id = str(callback.get("id") or "")
    answer = getattr(api, "answer_callback_query", None)
    try:
        if isinstance(reply, BotReply) and reply.edit_message_id is not None:
            ok = _send_reply(api, chat_id, reply)
            if callable(answer):
                answer(callback_id, None if ok else "Could not update this message. Start a new list with /alerts.")
            return ok
        if isinstance(reply, BotReply) and reply.attachments:
            ok = _send_reply(api, chat_id, reply)
            if callable(answer):
                answer(callback_id, None if ok else "The requested file could not be sent.")
            return ok
        if callable(answer):
            answer(callback_id, str(reply or "This button is no longer available.")[:200])
        return False
    except Exception as exc:  # noqa: BLE001 - callback acknowledgement is best-effort
        logging.warning("callback response failed: %s", str(exc)[:200])
        return False


def handle_callback_query(
    callback: Dict[str, Any],
    *,
    registrations: Dict[str, Any],
    recipients_path: Path,
    journal_path: Path,
    allowed_user_ids: Optional[set] = None,
    assistant: Optional["soc.SocAssistant"] = None,
    throttle: Optional[RateLimiter] = None,
    ai_throttle: Optional[RateLimiter] = None,
    api: Optional[TelegramAPI] = None,
) -> Optional[Union[str, BotReply]]:
    """Handle one inline-button callback with the same authorization as text.

    Supported payloads:
    * ``sel:<alert_id>`` — select a stable Alert ID and show its details.
    * ``alerts:<page>`` — render another alerts page.

    Callback data never encodes a list position. The alert id is always
    resolved by stable id inside the assistant; stale ids produce an honest
    not-found reply. The caller is responsible for answering the callback
    query (button spinner) after delivery.
    """
    allowed_user_ids = allowed_user_ids or set()
    sender = callback.get("from") if isinstance(callback.get("from"), dict) else {}
    callback_message = callback.get("message") if isinstance(callback.get("message"), dict) else {}
    chat = callback_message.get("chat") if isinstance(callback_message.get("chat"), dict) else {}
    user_id = sender.get("id")
    chat_id = chat.get("id")
    if user_id is None or chat_id is None:
        return None
    language = user_language(registrations, user_id, "")
    if throttle is not None and not throttle.allow(user_id):
        return _throttled_reply(language)
    approved = find_approved(registrations, user_id)
    shared_ok = is_shared_authenticated(registrations, user_id)
    if shared_ok and approved is None:
        approved = {"recipient_id": "shared (read-only)"}
    if not approved:
        return _unauthorized_reply(language)
    data = str(callback.get("data") or "")
    if data.startswith("apg:"):
        parts = data.split(":")
        if len(parts) != 3:
            return t(language, "Malformed pagination button; resend the query.",
                     "زر صفحات غير صالح؛ أعد إرسال الطلب.")
        state = _es_state_get(parts[1], user_id, chat_id)
        callback_message_id = callback_message.get("message_id")
        if state is None or state.get("message_id") is None:
            return t(language, "This alerts page has expired. Resend the original query.",
                     "انتهت صلاحية صفحة التنبيهات. أعد إرسال الطلب الأصلي.")
        if str(state.get("message_id")) != str(callback_message_id):
            return t(language, "This button belongs to an older list message.",
                     "هذا الزر تابع لرسالة قائمة أقدم.")
        try:
            import siem_nl_query as _nlq
            page = max(1, int(parts[2]))
            current = _nlq.parse_query(state.get("raw", ""))
            expected = _es_fingerprint(current, state.get("severity", ""), state.get("host", ""),
                                       state.get("sort_order", "desc"))
            if expected != state.get("fingerprint"):
                return t(language, "The query changed; this button is no longer valid. Resend it.",
                         "تغير الطلب؛ هذا الزر لم يعد صالحًا. أعد إرساله.")
            reply = _es_render_page(language, assistant, state, page, include_export=False)
            reply.edit_message_id = state.get("message_id")
            return reply
        except (TypeError, ValueError):
            return t(language, "Invalid pagination page; resend the query.",
                     "رقم صفحة غير صالح؛ أعد إرسال الطلب.")
    if data.startswith("arf:") or data.startswith("aexp:"):
        parts = data.split(":")
        expected_parts = 2
        if len(parts) != expected_parts:
            return t(language, "Malformed alert action; resend the query.",
                     "إجراء التنبيهات غير صالح؛ أعد إرسال الطلب.")
        state = _es_state_get(parts[1], user_id, chat_id)
        if state is None:
            return t(language, "This alerts session has expired. Resend the original query.",
                     "انتهت جلسة التنبيهات. أعد إرسال الطلب الأصلي.")
        if state.get("message_id") is None or str(state.get("message_id")) != str(callback_message.get("message_id")):
            return t(language, "This button belongs to an older list message.",
                     "هذا الزر تابع لرسالة قائمة أقدم.")
        import siem_nl_query as _nlq
        current = _nlq.parse_query(state.get("raw", ""))
        expected = _es_fingerprint(current, state.get("severity", ""), state.get("host", ""),
                                   state.get("sort_order", "desc"))
        if expected != state.get("fingerprint"):
            return t(language, "The query changed; this action is no longer valid. Resend it.",
                     "تغير الطلب؛ هذا الإجراء لم يعد صالحًا. أعد إرساله.")
        if data.startswith("arf:"):
            with _BOT_STATE_LOCK:
                state["cursors"] = {1: None}
                state["total"] = 0
                state["current_page"] = 1
                state["refreshed"] = __import__("time").time()
            reply = _es_render_page(language, assistant, state, 1, include_export=False)
            reply.edit_message_id = state.get("message_id")
            return reply
        if not callable(getattr(assistant, "search_alert_page", None)):
            return t(language, "The alert source is currently unavailable.",
                     "مصدر التنبيهات غير متاح حاليًا.")
        export = _es_export_csv(language, assistant, state)
        return BotReply(str(export.get("caption") or "Alert export"), attachments=[export])
    if data.startswith("ipg:"):
        parts = data.split(":")
        if len(parts) != 3:
            return t(language, "Malformed pagination button; resend the query.",
                     "زر صفحات غير صالح؛ أعد إرسال الطلب.")
        state = _inventory_state_get(parts[1], user_id, chat_id)
        if state is None:
            return t(language, "This alerts list has expired. Resend the original query.",
                     "انتهت صلاحية قائمة التنبيهات. أعد إرسال الطلب الأصلي.")
        if state.get("message_id") is None or str(state.get("message_id")) != str(callback_message.get("message_id")):
            return t(language, "This button belongs to an older list message.",
                     "هذا الزر تابع لرسالة قائمة أقدم.")
        try:
            reply = _inventory_render_page(parts[1], user_id, chat_id, int(parts[2]))
        except (TypeError, ValueError):
            reply = None
        if reply is None:
            return t(language, "This alerts list has expired. Resend the original query.",
                     "انتهت صلاحية قائمة التنبيهات. أعد إرسال الطلب الأصلي.")
        reply.edit_message_id = state.get("message_id")
        return reply
    if data.startswith("alerts:"):
        page = _parse_alerts_page(data.split(":", 1)[1])
        return _navigate_alert_view(language, assistant, user_id, chat_id, page=page)
    if data.startswith("sel:"):
        alert_id = data[4:]
        if not alert_id:
            return t(language, "This button does not contain a valid alert id.",
                     "هذا الزر لا يحتوي على معرّف تنبيه صحيح.")
        synthetic = {
            "text": f"/select {alert_id}",
            "from": sender,
            "chat": chat,
        }
        reply = handle_message(
            synthetic,
            registrations=registrations,
            recipients_path=recipients_path,
            journal_path=journal_path,
            allowed_user_ids=allowed_user_ids,
            assistant=assistant,
            throttle=None,
            ai_throttle=ai_throttle,
            api=api,
        )
        return _callback_edit_target(reply, callback_message.get("message_id"))
    return t(language, "This button is no longer valid. Send /alerts to browse again.",
             "هذا الزر لم يعد صالحاً. أرسل /alerts للاستعراض مرة أخرى.")


# --------------------------------------------------------------------------- #
# Bot loop
# --------------------------------------------------------------------------- #


_REPORT_EXPLAIN_INTENT_RE = re.compile(
    r"(تقرير|ترجم|الأدلة|افهم|ايه سبب|شرح التقرير|اشرح التقرير|explain|what happened|what is this report|explain this report|translate the report|explain the alert)",
    re.IGNORECASE,
)


def _retry_after_seconds(description: str, default: float = 5.0) -> float:
    match = re.search(r"retry after (\d+)", description or "", re.IGNORECASE)
    if match:
        return min(60.0, max(1.0, float(match.group(1))))
    return default


#: Kept for backwards compatibility; the canonical allowlist lives in
#: :mod:`siem_telegram_html` (shared with the notification adapter).
_TELEGRAM_ALLOWED_TAGS = set(siem_telegram_html.ALLOWED_TAGS)


def telegram_html_ok(text: str) -> bool:
    """True when every '<tag>' in the text is one Telegram's HTML mode accepts.

    Used to decide whether an HTML parse can succeed before sending, so a
    reply with an accidental unescaped tag degrades to plain text instead of
    being silently rejected by the provider (HTTP 400 is invisible to users).

    The rule itself lives in :mod:`siem_telegram_html`, which the notification
    adapter uses as well — one implementation, one audit.
    """
    return siem_telegram_html.html_ok(text)


def _send_reply(api: TelegramAPI, chat_id: Any, text: Union[str, BotReply]) -> bool:
    if isinstance(text, BotReply) and text.edit_message_id is not None:
        if text.attachments:
            logging.error("message edit refused because it cannot deliver attachments; no sendMessage fallback")
            return False
        chunks = split_message(str(text))
        if len(chunks) != 1:
            logging.error("message edit refused because the page exceeds one Telegram text message; no fallback")
            return False
        chunk, repairs = siem_telegram_html.sanitize(chunks[0])
        if repairs:
            logging.warning("repaired HTML in editMessageText: %s", ",".join(repairs))
        parse_mode = "HTML" if telegram_html_ok(chunk) else None
        try:
            api.edit_message_text(
                chat_id, text.edit_message_id, chunk, parse_mode=parse_mode,
                reply_markup=text.reply_markup,
            )
        except TelegramAPIError as exc:
            description = (exc.description or "").lower()
            if exc.status == 400 and "message is not modified" in description:
                logging.info("editMessageText was already current (message_id=%s)", text.edit_message_id)
                return True
            if exc.status == 400 and "can't parse entities" in description and parse_mode == "HTML":
                try:
                    api.edit_message_text(
                        chat_id, text.edit_message_id, siem_telegram_html.to_plain_text(chunk),
                        parse_mode=None, reply_markup=text.reply_markup,
                    )
                    return True
                except Exception as retry_exc:  # noqa: BLE001 - never send a replacement message
                    logging.error("editMessageText plain-text retry failed; no sendMessage fallback: %s", retry_exc)
                    return False
            logging.error("editMessageText failed (message_id=%s); no sendMessage fallback: %s",
                          text.edit_message_id, exc)
            return False
        except Exception as exc:  # noqa: BLE001 - an edit failure must not create a duplicate message
            logging.error("editMessageText error (message_id=%s); no sendMessage fallback: %s",
                          text.edit_message_id, str(exc)[:200])
            return False
        if text.view_token:
            _bind_view_message(text.view_token, chat_id, text.edit_message_id)
        return True

    ok = True
    reply_markup: Optional[Dict[str, Any]] = None
    attachments: List[Dict[str, Any]] = []
    plain_text = str(text)
    if isinstance(text, BotReply):
        reply_markup = text.reply_markup
        attachments = list(text.attachments or [])
    chunks = split_message(plain_text)
    logging.info(
        "sending reply chat=%s chunks=%d chars=%d attachments=%d",
        mask_id(chat_id), len(chunks), len(plain_text), len(attachments),
    )
    for chunk_index, chunk in enumerate(chunks):
        # The body is sanitised with the one shared rule before it is sent:
        # an unsupported tag is escaped and a disallowed attribute is
        # stripped, so the reply keeps its formatting instead of degrading
        # to plain text.
        safe_chunk, repairs = siem_telegram_html.sanitize(chunk)
        if repairs:
            logging.warning(
                "repaired the outbound reply markup (chat=%s): %s",
                mask_id(chat_id), ",".join(repairs),
            )
        chunk = safe_chunk
        pre_ok = telegram_html_ok(chunk)
        # Preferred parse mode; fall back to plain text once on a markup error
        # so a reply is never silently dropped because one tag was unescaped.
        preferred = "HTML" if pre_ok else None
        attempts = 0
        mode = preferred
        markup_for_chunk = reply_markup if chunk_index == 0 else None
        while True:
            try:
                send_kwargs: Dict[str, Any] = {"parse_mode": mode}
                if markup_for_chunk is not None:
                    send_kwargs["reply_markup"] = markup_for_chunk
                result = api.send_message(chat_id, chunk, **send_kwargs)
                if chunk_index == 0 and isinstance(text, BotReply) and text.view_token:
                    message_id = (result or {}).get("message_id") if isinstance(result, dict) else None
                    if message_id is not None:
                        _bind_view_message(text.view_token, chat_id, message_id)
                    else:
                        logging.error("alert list was sent without a message_id; pagination cannot be bound safely")
                try:
                    _session_alert = get_session_alert(str(chat_id))
                    if _session_alert:
                        _record_alert_link(chat_id, (result or {}).get("message_id"), _session_alert, "bot_reply")
                except Exception:
                    pass
                break
            except TelegramAPIError as exc:
                attempts += 1
                if exc.status == 429 and attempts <= 1:
                    delay = _retry_after_seconds(exc.description)
                    logging.warning("Telegram rate limit hit; waiting %.0fs before retry", delay)
                    time.sleep(delay)
                    continue
                if exc.status == 413:
                    # A 413 is a pre-accept refusal: no message was delivered.
                    # Never resend the same oversized bytes. Split the text
                    # once (bounded) and send the halves as separate messages.
                    if len(chunk.encode("utf-8")) > 1024 and attempts <= 2:
                        mid = len(chunk) // 2
                        logging.warning(
                            "Telegram 413 for sendMessage; splitting once into two bounded parts"
                        )
                        for part in (chunk[:mid], chunk[mid:]):
                            try:
                                api.send_message(chat_id, part, parse_mode=None)
                            except Exception as inner:  # noqa: BLE001 - surfaced below
                                logging.error("split message part failed: %s", inner)
                                ok = False
                        break
                    logging.error("Telegram 413 for sendMessage: payload too large; not retried")
                    ok = False
                    break
                if 500 <= exc.status <= 599:
                    # A 5xx may have been accepted before the provider failed,
                    # so a blind retry could duplicate the message. Surface it
                    # honestly instead of claiming delivery.
                    logging.error("Telegram 5xx for sendMessage (outcome unknown): %s", exc)
                    ok = False
                    break
                parse_error = exc.status == 400 and "can't parse entities" in (exc.description or "").lower()
                if parse_error and mode == "HTML":
                    # The provider refused the MARKUP before accepting
                    # anything: the same content can be re-sent once as plain
                    # text without any risk of a duplicate message.
                    logging.warning(
                        "Telegram rejected HTML entities (chat=%s); retrying as plain text: %s",
                        mask_id(chat_id), exc,
                    )
                    mode = None
                    chunk = siem_telegram_html.to_plain_text(chunk)
                    continue
                logging.error("sendMessage failed: %s", exc)
                ok = False
                break
            except TelegramAmbiguousError as exc:
                # The request may already have been delivered: the outcome is
                # unknown, so it is NEVER retried (a retry could duplicate the
                # message).  The failure is reported instead.
                logging.error(
                    "sendMessage outcome unknown (chat=%s); not retried: %s",
                    mask_id(chat_id), exc,
                )
                ok = False
                break
            except TelegramNetworkError as exc:
                # The request provably never left the process (the connection
                # was refused or the name did not resolve) — retrying is safe.
                attempts += 1
                if attempts <= 1:
                    logging.warning(
                        "sendMessage network error (chat=%s); retrying once: %s",
                        mask_id(chat_id), exc,
                    )
                    time.sleep(1.0)
                    continue
                logging.error("sendMessage network failure (chat=%s): %s", mask_id(chat_id), exc)
                ok = False
                break

    for attachment in attachments:
        filename = sanitize_document_filename(str(attachment.get("filename") or "document"))
        data = attachment.get("data")
        if not isinstance(data, (bytes, bytearray)):
            logging.error("document attachment skipped: data is not bytes")
            ok = False
            continue
        size = len(data)
        if size > 20 * 1024 * 1024:
            logging.error("document attachment skipped: size %d exceeds limit", size)
            ok = False
            continue
        dedupe_key = f"{chat_id}:{filename}:{hashlib.sha256(bytes(data)).hexdigest()}"
        with _BOT_STATE_LOCK:
            if dedupe_key in _SENT_DOCUMENT_CACHE:
                logging.info("document already sent in this process; skipping duplicate %s", filename)
                continue
        attempts = 0
        while True:
            try:
                result = api.send_document(
                    chat_id,
                    filename,
                    bytes(data),
                    caption=str(attachment.get("caption") or "")[:1024] or None,
                    content_type=str(attachment.get("content_type") or "application/octet-stream"),
                )
                # Telegram accepted the upload — verify the API response BEFORE
                # recording success. A bare transport success is not enough.
                message_id = result.get("message_id") if isinstance(result, dict) else None
                chat_echo = None
                reported_name = None
                reported_size = None
                if isinstance(result, dict):
                    chat_echo = (result.get("chat") or {}).get("id") if isinstance(result.get("chat"), dict) else None
                    doc = result.get("document") if isinstance(result.get("document"), dict) else {}
                    reported_name = doc.get("file_name")
                    reported_size = doc.get("file_size")
                if message_id is None:
                    logging.error(
                        "sendDocument returned ok but no message_id; treating as failure (chat=%s filename=%s): %r",
                        mask_id(chat_id), filename, str(result)[:300],
                    )
                    ok = False
                    break
                with _BOT_STATE_LOCK:
                    _SENT_DOCUMENT_CACHE[dedupe_key] = True
                try:
                    _session_alert = get_session_alert(str(chat_id))
                    if _session_alert:
                        _fmt = str(attachment.get("fmt") or (filename.rsplit(".", 1)[-1].lower() if "." in filename else "")).lower()
                        _record_alert_link(chat_id, message_id, _session_alert, "attachment", _fmt)
                except Exception:
                    pass
                logging.info(
                    "sendDocument accepted message_id=%s chat=%s filename=%s size=%d reported_name=%s reported_size=%s sha256=%s",
                    message_id, mask_id(chat_echo or chat_id), filename, size,
                    reported_name if reported_name is not None else "-",
                    reported_size if reported_size is not None else "-",
                    hashlib.sha256(bytes(data)).hexdigest(),
                )
                break
            except TelegramAPIError as exc:
                attempts += 1
                if exc.status == 429 and attempts <= 1:
                    delay = _retry_after_seconds(exc.description)
                    logging.warning("Telegram rate limit hit on sendDocument; waiting %.0fs", delay)
                    time.sleep(delay)
                    continue
                if exc.status == 413:
                    # The file payload was refused before acceptance. Never
                    # resend the same bytes and never mark the file delivered.
                    logging.error(
                        "Telegram 413 on sendDocument (filename=%s size=%d): payload too large; "
                        "not retried, not recorded as delivered",
                        filename, size,
                    )
                    ok = False
                    break
                if 500 <= exc.status <= 599:
                    # 5xx is ambiguous for an upload: a blind retry could
                    # duplicate the document. Surface it, do not claim success.
                    logging.error("Telegram 5xx on sendDocument (outcome unknown): %s", exc)
                    ok = False
                    break
                logging.error("sendDocument failed: %s", exc)
                ok = False
                break
            except TelegramAmbiguousError as exc:
                # The upload may already have been delivered: never retried.
                logging.error(
                    "sendDocument outcome unknown (chat=%s filename=%s); not retried: %s",
                    mask_id(chat_id), filename, exc,
                )
                ok = False
                break
            except TelegramNetworkError as exc:
                attempts += 1
                if attempts <= 1:
                    logging.warning(
                        "sendDocument network error (chat=%s); retrying once: %s",
                        mask_id(chat_id), exc,
                    )
                    time.sleep(1.0)
                    continue
                logging.error("sendDocument network failure (chat=%s): %s", mask_id(chat_id), exc)
                ok = False
                break
            except Exception as exc:  # noqa: BLE001 - never crash bot loop on bad attachment
                logging.error("sendDocument failed: %s", str(exc)[:200])
                ok = False
                break
    return ok


def run_bot(
    api: TelegramAPI,
    *,
    registrations_path: Path,
    state_path: Path,
    recipients_path: Path,
    journal_path: Path,
    allowed_user_ids: Optional[set] = None,
    poll_timeout: int = 30,
    assistant: Optional["soc.SocAssistant"] = None,
    lock_path: Optional[str] = None,
    stop_file: Optional[str] = None,
    throttle: Optional[RateLimiter] = None,
    ai_throttle: Optional[RateLimiter] = None,
) -> int:
    lock = SingleInstanceLock(Path(lock_path or DEFAULT_LOCK_FILE))
    if not lock.acquire():
        message = f"Another bot instance already holds {lock.path}; refusing to start a duplicate."
        logging.error(message)
        print(message, file=sys.stderr)
        return 3
    stop_path = Path(stop_file or DEFAULT_STOP_FILE)
    if stop_path.exists():
        logging.info("removing stale stop file %s from a previous shutdown", stop_path)
        try:
            stop_path.unlink()
        except OSError:
            pass

    throttle = throttle or RateLimiter(RATE_LIMIT_PER_MINUTE)
    ai_throttle = ai_throttle or RateLimiter(AI_RATE_LIMIT_PER_MINUTE)

    stop_requested = {"flag": False}

    def request_stop(_signum: int, _frame: Any) -> None:
        stop_requested["flag"] = True
        logging.info("Shutdown requested; finishing the current poll")

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)

    bot_state = load_bot_state(state_path)
    logging.info("Telegram bot started (single instance, lock=%s)", lock.path)
    backoff = 1.0
    while not stop_requested["flag"]:
        if stop_path.exists():
            logging.info("stop file detected; shutting down gracefully")
            break
        try:
            updates = api.get_updates(int(bot_state.get("offset", 0)), wait=poll_timeout)
            backoff = 1.0
        except TelegramAPIError as exc:
            logging.error("getUpdates failed: %s", exc)
            time.sleep(backoff)
            backoff = min(backoff * 2, 60)
            continue
        except Exception as exc:  # noqa: BLE001 - keep the bot alive on network errors
            logging.error("getUpdates error: %s", str(exc)[:200])
            time.sleep(backoff)
            backoff = min(backoff * 2, 60)
            continue
        if not updates:
            continue
        registrations = load_registrations(registrations_path)
        for update in updates:
            update_id = int(update.get("update_id", 0))
            bot_state["offset"] = max(int(bot_state.get("offset", 0)), update_id + 1)
            callback = update.get("callback_query")
            if isinstance(callback, dict):
                callback_message = callback.get("message") if isinstance(callback.get("message"), dict) else {}
                callback_chat = callback_message.get("chat") if isinstance(callback_message.get("chat"), dict) else {}
                callback_chat_id = callback_chat.get("id")
                if callback_chat_id is None:
                    continue
                try:
                    reply = handle_callback_query(
                        callback,
                        registrations=registrations,
                        recipients_path=recipients_path,
                        journal_path=journal_path,
                        allowed_user_ids=allowed_user_ids,
                        assistant=assistant,
                        throttle=throttle,
                        ai_throttle=ai_throttle,
                        api=api,
                    )
                    _deliver_callback_reply(api, callback_chat_id, callback, reply)
                    logging.info("handled callback update %s", update_id)
                except TelegramAPIError as exc:
                    logging.error("reply failed for callback update %s: %s", update_id, exc)
                except Exception as exc:  # noqa: BLE001 - a bad callback must not kill the bot
                    logging.error("callback update %s failed: %s", update_id, str(exc)[:200])
                continue
            message = update.get("message")
            if not isinstance(message, dict):
                continue
            chat = message.get("chat") if isinstance(message.get("chat"), dict) else {}
            chat_id = chat.get("id")
            if chat_id is None:
                continue
            try:
                reply = handle_message(
                    message,
                    registrations=registrations,
                    recipients_path=recipients_path,
                    journal_path=journal_path,
                    allowed_user_ids=allowed_user_ids,
                    assistant=assistant,
                    throttle=throttle,
                    ai_throttle=ai_throttle,
                    api=api,
                )
                if reply:
                    _send_reply(api, chat_id, reply)
                    logging.info("handled update %s (reply sent)", update_id)
            except TelegramAPIError as exc:
                logging.error("reply failed for update %s: %s", update_id, exc)
            except Exception as exc:  # noqa: BLE001 - a bad message must not kill the bot
                logging.error("update %s failed: %s", update_id, str(exc)[:200])
        save_registrations(registrations_path, registrations)
        save_bot_state(state_path, bot_state)
    save_bot_state(state_path, bot_state)
    lock.release()
    logging.info("Telegram bot stopped")
    return 0


# --------------------------------------------------------------------------- #
# Operator CLI
# --------------------------------------------------------------------------- #


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Cyber Shield SOC Telegram bot")
    parser.add_argument("--run", action="store_true", help="Run the long-polling bot loop")
    parser.add_argument("--list-pending", action="store_true", help="List pending pairing codes")
    parser.add_argument("--list-approved", action="store_true", help="List approved bindings (masked)")
    parser.add_argument("--approve", metavar="CODE", help="Approve a pairing code")
    parser.add_argument("--recipient", help="Recipient id to bind when approving")
    parser.add_argument("--revoke", metavar="USER_ID", help="Revoke an approved Telegram user")
    parser.add_argument("--add-admin", metavar="USER_ID",
                        help="Grant operator/admin view to a Telegram numeric user id (local bootstrap)")
    parser.add_argument("--remove-admin", metavar="USER_ID", help="Remove an operator/admin")
    parser.add_argument("--check", action="store_true", help="Check bot token and connectivity (getMe)")
    parser.add_argument("--stop", action="store_true", help="Ask a running bot to stop gracefully (stop file)")
    parser.add_argument("--registrations", default=str(DEFAULT_REGISTRATIONS_FILE))
    parser.add_argument("--state", default=str(DEFAULT_STATE_FILE))
    parser.add_argument("--recipients-file", default=str(DEFAULT_RECIPIENTS_FILE))
    parser.add_argument("--journal", default=str(DEFAULT_JOURNAL_FILE))
    parser.add_argument("--lock-file", default=str(DEFAULT_LOCK_FILE))
    parser.add_argument("--stop-file", default=str(DEFAULT_STOP_FILE))
    parser.add_argument("--poll-timeout", type=int, default=30)
    parser.add_argument("--log-level", default="INFO")
    return parser.parse_args(argv)


def _build_assistant() -> Optional["soc.SocAssistant"]:
    """Build the SOC assistant from environment; degrade honestly if unconfigured."""
    password = os.environ.get("KIBANA_PASSWORD", "")
    ollama: Optional["soc.OllamaChatClient"] = None
    kibana: Optional["soc.KibanaReadClient"] = None
    try:
        ollama = soc.OllamaChatClient(
            base_url=os.environ.get("OLLAMA_URL", soc.DEFAULT_OLLAMA_URL),
            model=os.environ.get("OLLAMA_MODEL", soc.DEFAULT_OLLAMA_MODEL),
            timeout=int(os.environ.get("OLLAMA_TIMEOUT_SECONDS", str(soc.DEFAULT_OLLAMA_TIMEOUT))),
        )
    except ValueError as exc:
        logging.warning("Ollama client not created: %s", exc)
    try:
        kibana = soc.KibanaReadClient(
            base_url=os.environ.get("KIBANA_URL", soc.DEFAULT_KIBANA_URL),
            username=os.environ.get("KIBANA_USERNAME", soc.DEFAULT_KIBANA_USERNAME),
            password=password,
        )
    except ValueError as exc:
        logging.warning("Kibana client not created: %s", exc)
    return soc.SocAssistant(
        ollama=ollama,
        kibana=kibana,
        audit_path=os.environ.get("SIEM_AUDIT_LOG", DEFAULT_AUDIT_FILE),
        state_path=os.environ.get("SIEM_STATE_FILE", DEFAULT_AUDIT_STATE_FILE),
        es_url=os.environ.get("ES_URL", soc.DEFAULT_ES_URL),
        es_username=os.environ.get("KIBANA_USERNAME", soc.DEFAULT_KIBANA_USERNAME),
        es_password=password,
    )


def _print_startup_diagnostics(token_source: str, assistant: Optional["soc.SocAssistant"]) -> None:
    lines = [f"token source: {token_source} (value never shown)"]
    if assistant is not None:
        lines.append(f"ollama: {assistant.ollama.base_url if assistant.ollama else 'not configured'}"
                     f" model={assistant.ollama.model if assistant.ollama else '-'}")
        lines.append(f"kibana: {assistant.kibana.base_url if assistant.kibana else 'not configured'}"
                     f" (credentials {'present' if os.environ.get('KIBANA_PASSWORD') else 'missing'})")
        lines.append(f"audit: {assistant.audit_path}")
    for line in lines:
        print(line)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(message)s",
    )
    registrations_path = Path(args.registrations)
    recipients_path = Path(args.recipients_file)
    journal_path = Path(args.journal)
    token, token_source = resolve_bot_token()
    allowed_user_ids = {
        item.strip()
        for item in os.environ.get("TELEGRAM_ALLOWED_USER_IDS", "").split(",")
        if item.strip()
    }

    def require_api() -> Optional[TelegramAPI]:
        if not token:
            print(
                "No bot token found. Run setup_telegram_token.ps1 (stores the token in a "
                "protected local file) or set TELEGRAM_BOT_TOKEN in the environment. "
                "The token is never printed. See NOTIFICATIONS.md / OPERATIONS.md.",
                file=sys.stderr,
            )
            return None
        return TelegramAPI(token, base_url=os.environ.get("TELEGRAM_API_BASE", DEFAULT_API_BASE))

    if args.list_pending:
        registrations = load_registrations(registrations_path)
        expired = purge_expired_codes(registrations)
        if expired:
            save_registrations(registrations_path, registrations)
            print("purged expired pairing codes:", ", ".join(expired))
        pending = sorted(registrations.get("pending", {}).items())
        if not pending:
            print("No pending pairing codes.")
            return 0
        for code, meta in pending:
            print(
                f"{code}  user={mask_id(meta.get('user_id'))}  "
                f"username={meta.get('username') or '-'}  created={meta.get('created_at')}"
            )
        return 0

    if args.list_approved:
        registrations = load_registrations(registrations_path)
        approved = sorted(registrations.get("approved", {}).items())
        if not approved:
            print("No approved Telegram users.")
            return 0
        for user_id, meta in approved:
            print(
                f"user={mask_id(user_id)}  recipient={meta.get('recipient_id')}  "
                f"approved_at={meta.get('approved_at')}"
            )
        return 0

    if args.add_admin or args.remove_admin:
        registrations = load_registrations(registrations_path)
        admins = registrations.setdefault("admins", [])
        if not isinstance(admins, list):
            admins = []
            registrations["admins"] = admins
        user_id = str(args.add_admin or args.remove_admin)
        if args.add_admin:
            if user_id not in admins:
                admins.append(user_id)
            save_registrations(registrations_path, registrations)
            print(f"Admin view granted to user {mask_id(user_id)} (local bootstrap; no auto-grant).")
        else:
            if user_id in admins:
                admins.remove(user_id)
                save_registrations(registrations_path, registrations)
                print(f"Admin view removed from user {mask_id(user_id)}.")
            else:
                print(f"User {mask_id(user_id)} is not in the admin list.")
        return 0

    if args.stop:
        stop_path = Path(args.stop_file)
        stop_path.write_text(utc_now() + "\n", encoding="utf-8")
        print(f"Stop file written: {stop_path}. A running bot exits after the current poll.")
        return 0

    if args.approve:
        if not args.recipient:
            print("--approve requires --recipient &lt;recipient_id&gt;", file=sys.stderr)
            return 2
        registrations = load_registrations(registrations_path)
        try:
            result = approve_pending(
                registrations, args.approve, args.recipient, recipients_path
            )
        except RuntimeError as exc:
            print(f"approval failed: {exc}", file=sys.stderr)
            return 2
        save_registrations(registrations_path, registrations)
        print(
            f"Approved: Telegram user {mask_id(result['user_id'])} is now bound to "
            f"recipient '{result['recipient_id']}'. The user should send /status to confirm."
        )
        return 0

    if args.revoke:
        registrations = load_registrations(registrations_path)
        try:
            entry = revoke_binding(registrations, args.revoke)
        except RuntimeError as exc:
            print(f"revoke failed: {exc}", file=sys.stderr)
            return 2
        save_registrations(registrations_path, registrations)
        print(f"Revoked binding for user {mask_id(args.revoke)} (was '{entry.get('recipient_id')}').")
        return 0

    if args.check:
        if not token:
            print(
                "No bot token configured. Run setup_telegram_token.ps1 or set TELEGRAM_BOT_TOKEN.",
                file=sys.stderr,
            )
            return 2
        print(f"Interpreter: {sys.executable}")
        if not re.fullmatch(r"\d{6,12}:[A-Za-z0-9_-]{30,}", token):
            print(
                "Note: the configured token does not match Telegram's usual format "
                "(digits:35-symbol suffix). If getMe fails below, generate a fresh token "
                "with @BotFather and re-run setup_telegram_token.ps1.",
                file=sys.stderr,
            )
        api = TelegramAPI(token, base_url=os.environ.get("TELEGRAM_API_BASE", DEFAULT_API_BASE))
        try:
            me = api.get_me()
        except TelegramAPIError as exc:
            print(f"Telegram API rejected the request: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:  # noqa: BLE001 - network and TLS failures
            reason = getattr(exc, "reason", exc)
            if isinstance(reason, ssl.SSLCertVerificationError):
                detail = getattr(reason, "verify_message", None) or str(reason)
                print(
                    "TLS certificate verification FAILED for the Telegram API "
                    f"({detail}). Verification was NOT bypassed. This usually means a local "
                    "HTTPS-inspecting antivirus or proxy is breaking the certificate chain; "
                    "fix the interception (or trust its root certificate) and retry. "
                    f"Interpreter: {sys.executable}",
                    file=sys.stderr,
                )
            else:
                print(
                    f"Network error reaching the Telegram API: {type(exc).__name__}: {str(exc)[:200]} "
                    f"(interpreter: {sys.executable})",
                    file=sys.stderr,
                )
            return 1
        print(f"Bot OK: @{me.get('username')} (id {mask_id(me.get('id'))}); token source: {token_source}")
        return 0

    if args.run:
        api = require_api()
        if api is None:
            return 2
        assistant = _build_assistant()
        _print_startup_diagnostics(token_source, assistant)
        return run_bot(
            api,
            registrations_path=registrations_path,
            state_path=Path(args.state),
            recipients_path=recipients_path,
            journal_path=journal_path,
            allowed_user_ids=allowed_user_ids,
            poll_timeout=args.poll_timeout,
            assistant=assistant,
            lock_path=args.lock_file,
            stop_file=args.stop_file,
        )

    print("Nothing to do. Use --run, --check, --list-pending, --approve, --revoke, "
          "--add-admin, --remove-admin or --stop.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
