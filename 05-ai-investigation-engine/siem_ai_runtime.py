"""On-demand local Ollama runtime lifecycle for the SIEM poller.

The poller starts with Windows via the existing scheduled task. Ollama is NOT
kept running and NOT expected to be started manually: the pipeline starts the
local Ollama runtime only when an eligible alert actually needs AI
investigation, reuses an already-running runtime, and stops it afterwards
ONLY IF this workflow started it (ownership).

Phase 1A lifecycle contract (implemented here):

  * A runtime that answers on the API before this workflow tried to start one
    belongs to the user — it is REUSED and NEVER terminated.
  * A runtime this workflow started is tracked by its subprocess handle
    (Popen) plus a Job Object handle on Windows (or a process-group id on
    POSIX) — the ONLY identities used for shutdown. We never kill a process
    merely because of its name, its port, or because it is an Ollama process
    we did not start.
  * Windows containment: the owned ``ollama.exe`` is spawned CREATE_SUSPENDED,
    assigned to a Job Object with ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``
    BEFORE its first thread ever runs, and only then resumed. Because job
    membership is inherited by every descendant, a model runner
    (``llama-server.exe``) spawned later is structurally inside the job —
    there is no runner-escape race. ``stop()`` terminates the WHOLE owned
    tree; the runner cannot survive as an orphan.
  * Fail-closed: if Job Object creation or assignment fails, the still-
    suspended process (which provably cannot have spawned anything yet) is
    terminated and the owned runtime is NOT started. There is no fallback to
    unsafe global process killing.
  * Idempotent shutdown: ``stop()`` is safe to call repeatedly; a cleanup
    that cannot be verified is surfaced as an explicit operational error
    instead of being silently ignored.
  * Startup, model verification and model warm-up are bounded by explicit
    deadlines; on timeout the caller receives a diagnostic and the alert
    stays in its retry state.
  * The installed model list is verified against the configured model
    (``qwen2.5:3b``). Models are never downloaded here.
  * Model residency after each investigation is bounded and configurable via
    ``SIEM_OLLAMA_KEEP_ALIVE`` (default ``5m``; keep this small so VRAM is
    released when the poller is idle).
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

DEFAULT_OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
DEFAULT_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5:3b")
DEFAULT_KEEP_ALIVE = "5m"
_HEALTH_TIMEOUT_S = 2.0
_OLLAMA_CANDIDATES = (
    r"%LOCALAPPDATA%\Programs\Ollama\ollama.exe",
    r"%ProgramFiles%\Ollama\ollama.exe",
)

# Injection seams for isolated tests (no real process/network in unit tests).
Transport = Callable[[str, Dict[str, Any], int], Tuple[int, Any]]
# Spawn seam: (cmd, env) -> (process, containment-identity or None). The
# DEFAULT factory is :func:`_spawn_contained` (fail-closed Job Object /
# process-group containment). Tests may inject their own factory.
SpawnFactory = Callable[[List[str], Dict[str, str]], Tuple[Any, Optional[Tuple[str, int]]]]


def _default_transport(url: str, payload: Optional[Dict[str, Any]], timeout: int) -> Tuple[int, Any]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8") if payload is not None else None,
        method="POST" if payload is not None else "GET",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            return response.status, (json.loads(raw.decode("utf-8")) if raw else None)
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except Exception:  # noqa: BLE001 - probe must degrade to "unavailable"
        return 0, None


# ---------------------------------------------------------------------------
# Windows Job Object containment (stdlib ctypes only — no new dependency).
#
# Root cause fixed here (Phase 0.1 audit): ``ollama serve`` used to be spawned
# WITHOUT containment, so its model-runner children (llama-server.exe) survived
# every stop() that terminated only the parent, and one orphan accumulated per
# poll cycle. The fix is precise, ownership-based containment — never
# name-based, never global, never touching processes we did not start.
#
# Race elimination: the process is spawned CREATE_SUSPENDED, assigned to the
# job, and only then resumed. A suspended process has executed zero
# instructions, so it cannot have spawned a runner before assignment; after
# assignment every descendant joins the job automatically.
#
# Job semantics: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE terminates every member
# when the LAST handle to the job is closed (including on poller crash/kill —
# the handle table of the dying poller process releases the job handle and the
# owned tree dies with it).
# ---------------------------------------------------------------------------
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9   # JobObjectExtendedLimitInformation
_JOB_OBJECT_BASIC_PROCESS_ID_LIST_CLASS = 3        # JobObjectBasicProcessIdList
_PROCESS_TERMINATE = 0x0001
_PROCESS_QUERY_INFORMATION = 0x0400
_PROCESS_SET_QUOTA = 0x0100
_CREATE_SUSPENDED = 0x00000004
_THREADS_SUSPEND_RESUME = 0x0002
_TH32CS_SNAPTHREAD = 0x00000004
_ERROR_INSUFFICIENT_BUFFER = 122
_JOB_MEMBER_SETTLE_S = 2.0


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    # winnt.h layout (authoritative): two LARGE_INTEGER time limits, LimitFlags,
    # working-set sizes, ActiveProcessLimit, Affinity, priority/scheduling.
    # x64 native size = 64 bytes (cached from the win32defs/Go offsets:
    # LimitFlags@16, MinimumWorkingSetSize@24, MaximumWorkingSetSize@32,
    # ActiveProcessLimit@40, Affinity@48, PriorityClass@56, SchedulingClass@60).
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    # winnt.h x64: Basic(64) + IO_COUNTERS(48) + 4x SIZE_T(32) = 144 bytes;
    # ProcessMemoryLimit@112, JobMemoryLimit@120, PeakProcessMemoryUsed@128,
    # PeakJobMemoryUsed@136 (verified empirically against SetInformationJobObject).
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


_SIZEOF_EXTENDED_LIMIT_INFORMATION = ctypes.sizeof(_JOBOBJECT_EXTENDED_LIMIT_INFORMATION)


class _THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ThreadID", ctypes.c_uint32),
        ("th32OwnerProcessID", ctypes.c_uint32),
        ("tpBasePri", ctypes.c_long),
        ("tpDeltaPri", ctypes.c_long),
        ("dwFlags", ctypes.c_uint32),
    ]


class ContainmentUnavailable(RuntimeError):
    """Reliable child-process containment could not be established.

    :func:`ensure_ollama` treats this as FAIL-CLOSED: no owned runtime is
    started, the caller gets a diagnostic, and the alert stays in its durable
    retry state. Containment is never bypassed by killing arbitrary
    processes.
    """


_kernel32_cache: Optional[Any] = None


def _kernel32() -> Any:
    """Load kernel32 with explicit prototypes (Windows only)."""
    global _kernel32_cache
    if _kernel32_cache is None:
        k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        k32.CreateJobObjectW.restype = ctypes.c_void_p
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        k32.SetInformationJobObject.restype = ctypes.c_int
        k32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        k32.QueryInformationJobObject.restype = ctypes.c_int
        k32.QueryInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
        k32.AssignProcessToJobObject.restype = ctypes.c_int
        k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.TerminateJobObject.restype = ctypes.c_int
        k32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.OpenThread.restype = ctypes.c_void_p
        k32.OpenThread.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.ResumeThread.restype = ctypes.c_uint32
        k32.ResumeThread.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        k32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
        k32.Thread32First.restype = ctypes.c_int
        k32.Thread32First.argtypes = [ctypes.c_void_p, ctypes.POINTER(_THREADENTRY32)]
        k32.Thread32Next.restype = ctypes.c_int
        k32.Thread32Next.argtypes = [ctypes.c_void_p, ctypes.POINTER(_THREADENTRY32)]
        k32.GetExitCodeProcess.restype = ctypes.c_int
        k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        _kernel32_cache = k32
    return _kernel32_cache


def _win_create_kill_on_close_job() -> int:
    """Create a Job Object where closing the handle kills every member.

    Returns the raw HANDLE (int), or 0 on failure (caller must fail closed).
    No memory/job-wide resource limits are imposed — the job is used purely
    as a lifetime/scope containment for processes we own.
    """
    k32 = _kernel32()
    job = k32.CreateJobObjectW(None, None)
    if not job:
        return 0
    limits = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not k32.SetInformationJobObject(
        job, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS, ctypes.byref(limits), ctypes.sizeof(limits)
    ):
        _win_close_handle(job)
        return 0
    return int(job)


def _win_close_handle(handle: int) -> bool:
    if not handle:
        return False
    try:
        return bool(_kernel32().CloseHandle(ctypes.c_void_p(handle)))
    except Exception:  # noqa: BLE001 - close failures must not crash the caller
        return False


def _win_assign_process_to_job(job_handle: int, pid: int) -> None:
    """Assign an EXISTING process to the job (not name-based; pid-precise).

    Raises :class:`ContainmentUnavailable` on failure. The target must be a
    process this workflow just started — we never assign or terminate
    externally owned processes.
    """
    k32 = _kernel32()
    hproc = k32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE | _PROCESS_QUERY_INFORMATION, 0, int(pid))
    if not hproc:
        raise ContainmentUnavailable(
            f"OpenProcess(pid={pid}) for job assignment failed (winerror={ctypes.get_last_error()})"
        )
    try:
        if not k32.AssignProcessToJobObject(ctypes.c_void_p(job_handle), ctypes.c_void_p(hproc)):
            raise ContainmentUnavailable(
                f"AssignProcessToJobObject(pid={pid}) failed (winerror={ctypes.get_last_error()})"
            )
    finally:
        _win_close_handle(int(hproc))


def _win_resume_main_threads(pid: int) -> int:
    """Resume the threads of a CREATE_SUSPENDED process; returns resumed count.

    Must be called only AFTER the process is contained in the job, so no
    instruction (and in particular no model-runner spawn) has run prior to
    containment.
    """
    k32 = _kernel32()
    snapshot = k32.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
    invalid = (None, 0, ctypes.c_void_p(-1).value)
    if snapshot in invalid:
        return 0
    entry = _THREADENTRY32()
    entry.dwSize = ctypes.sizeof(_THREADENTRY32)
    resumed = 0
    try:
        ok = bool(k32.Thread32First(snapshot, ctypes.byref(entry)))
        while ok:
            if entry.th32OwnerProcessID == int(pid):
                hthread = k32.OpenThread(_THREADS_SUSPEND_RESUME, 0, entry.th32ThreadID)
                if hthread:
                    try:
                        previous = k32.ResumeThread(ctypes.c_void_p(int(hthread)))
                        if previous != 0xFFFFFFFF:  # DWORD(-1) == ResumeThread error
                            resumed += 1
                    finally:
                        _win_close_handle(int(hthread))
            ok = bool(k32.Thread32Next(snapshot, ctypes.byref(entry)))
    finally:
        _win_close_handle(int(snapshot))
    return resumed


def _win_job_member_count(job_handle: int) -> Optional[int]:
    """Number of live members in the job, or None when it cannot be queried.

    Used to VERIFY cleanup after termination — membership is tracked by the
    kernel job itself, not by scanning process names.
    """
    k32 = _kernel32()

    class _PidList(ctypes.Structure):
        _fields_ = [
            ("NumberOfAssignedProcesses", ctypes.c_uint32),
            ("NumberOfProcessIdsInList", ctypes.c_uint32),
            ("ProcessIdList", ctypes.c_size_t * 256),
        ]

    buf = _PidList()
    if k32.QueryInformationJobObject(
        ctypes.c_void_p(job_handle),
        _JOB_OBJECT_BASIC_PROCESS_ID_LIST_CLASS,
        ctypes.byref(buf),
        ctypes.sizeof(buf),
        None,
    ):
        return int(buf.NumberOfProcessIdsInList)
    return None


def _win_poll_job_members_zero(job_handle: int, settle_wait_s: float) -> Optional[int]:
    """Bounded poll until the job member count reaches 0; returns last count."""
    deadline = time.time() + max(0.0, settle_wait_s)
    last: Optional[int] = None
    while True:
        last = _win_job_member_count(job_handle)
        if last == 0 or (last is None):
            return last
        if time.time() >= deadline:
            return last
        time.sleep(0.1)


def _terminate_suspended_process(process: Any) -> None:
    """Kill a still-suspended spawned process (it has no children, provably:
    it has not executed a single instruction)."""
    try:
        process.kill()
        try:
            process.wait(timeout=2.0)
        except Exception:  # noqa: BLE001 - best effort; the process was suspended
            pass
    except Exception:  # noqa: BLE001 - never mask the original failure
        pass


def _spawn_contained(cmd: List[str], env: Dict[str, str]) -> Tuple[Any, Optional[Tuple[str, int]]]:
    """Start ``cmd`` so the WHOLE process tree dies with our cleanup handle.

    Windows: Job Object (KILL_ON_JOB_CLOSE) assigned BEFORE first run.
    POSIX:   a private session/process group (os.setsid) — same guarantee:
             the tree is killable via its process-group id.

    Returns ``(process, ("win_job", job_handle))`` /
            ``(process, ("posix_group", pgid))``.

    Raises :class:`ContainmentUnavailable` when reliable containment cannot
    be established — callers must fail closed and NOT start the runtime.
    The spawned process is cleaned up completely before this raises.
    """
    if os.name == "nt":
        job = _win_create_kill_on_close_job()
        if not job:
            raise ContainmentUnavailable(
                "Job Object creation failed; refusing to start an uncontained owned Ollama runtime"
            )
        try:
            try:
                process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) | _CREATE_SUSPENDED,
                    env=env,
                )
            except OSError:
                raise  # nothing started; the job handle is closed below
            try:
                _win_assign_process_to_job(job, process.pid)
                resumed = _win_resume_main_threads(process.pid)
            except ContainmentUnavailable:
                _terminate_suspended_process(process)
                raise
            except Exception as exc:  # noqa: BLE001 - any containment bug fails closed
                _terminate_suspended_process(process)
                raise ContainmentUnavailable(
                    f"job assignment/resume failed: {type(exc).__name__}: {exc}"[:200]
                ) from exc
            if resumed == 0 and process.poll() is None:
                # Could not bring the process out of suspension; clean up.
                _terminate_suspended_process(process)
                raise ContainmentUnavailable(
                    "could not resume the suspended owned runtime main thread (fail-closed)"
                )
        except Exception:
            _win_close_handle(job)
            raise  # NOTE: Popen OSError propagates unchanged to the caller
        return process, ("win_job", int(job))

    # POSIX path: private session + process group -> whole tree reachable
    # by pgid for shutdown (equivalent containment primitive).
    try:
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            start_new_session=True,
        )
    except Exception as exc:  # OSError -> fail closed as well
        raise ContainmentUnavailable(f"could not start contained runtime: {type(exc).__name__}: {exc}"[:200]) from exc
    return process, ("posix_group", int(process.pid))


@dataclass
class OwnedOllama:
    """A runtime this workflow started; the ONLY handle used for shutdown.

    ``containment`` (``("win_job", handle)`` / ``("posix_group", pgid)``)
    is the identity that guarantees the entire owned process tree dies with
    ``stop()`` — the model runner cannot survive as an orphan.
    """

    process: Any
    pid: int
    executable: str
    started_utc: str
    stopped: bool = False
    stop_note: str = ""
    containment: Optional[Tuple[str, int]] = None
    containment_warning: str = ""  # set when cleanup could not be fully verified

    def is_alive(self) -> bool:
        try:
            return self.process.poll() is None
        except Exception:  # noqa: BLE001 - assume alive when unprovable
            return True

    def stop(self, wait_s: float = 5.0) -> bool:
        """Terminate the owned runtime **and every descendant it spawned**.

        Idempotent. Windows: kills through the Job Object (KILL_ON_JOB_CLOSE).
        POSIX: SIGTERM then SIGKILL on the owned process group. Without any
        containment (only reachable with an explicitly injected uncontained
        spawn), falls back to the legacy parent-only stop and records an
        explicit warning for callers to surface.
        """
        if self.stopped:
            return True
        containment = self.containment
        kind = containment[0] if containment else ""

        if kind == "win_job":
            try:
                terminated = _win_terminate_job(containment[1])
                terminated_note = "" if terminated else f"; TerminateJobObject winerror={_win_last_error()}"
                members_after = _win_poll_job_members_zero(containment[1], _JOB_MEMBER_SETTLE_S)
                closed = _win_close_handle(containment[1])
                self.containment = None
                try:
                    self.process.wait(timeout=wait_s)
                except Exception:  # noqa: BLE001 - job termination already covers the tree
                    pass
                if members_after == 0 and (terminated or closed):
                    self.stopped = True
                    self.stop_note = (
                        "terminated whole owned runtime tree via Job Object "
                        f"(KILL_ON_JOB_CLOSE; members_after=0{terminated_note})"
                    )
                    return True
                if closed:
                    # Last job handle closed -> every remaining member dies.
                    self.stopped = True
                    if members_after is None:
                        self.containment_warning = (
                            "job member count unavailable; termination guaranteed by KILL_ON_JOB_CLOSE close"
                        )
                        self.stop_note = "terminated owned runtime tree via Job close (member verification unavailable)"
                    else:
                        self.containment_warning = f"{members_after} member(s) survived the explicit terminate"
                        self.stop_note = (
                            "terminated owned runtime tree via Job close "
                            "(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE); members had to be force-closed"
                        )
                    return True
                # Neither terminate nor close succeeded: cleanup failed.
                self.containment_warning = "owned job handle close failed; owned members may still be running"
                self.stop_note = f"job containment cleanup FAILED{terminated_note}"
                return False
            except Exception as exc:  # noqa: BLE001 - surface, never silently ignore
                self.containment_warning = f"job cleanup error: {type(exc).__name__}: {exc}"[:180]
                self.stop_note = f"job containment cleanup FAILED: {type(exc).__name__}: {exc}"[:200]
                return False

        if kind == "posix_group":
            pgid = containment[1]
            import signal as _signal

            group_exists = True
            try:
                os.killpg(pgid, _signal.SIGTERM)
            except ProcessLookupError:
                group_exists = False  # tree already gone
            except Exception as exc:  # noqa: BLE001
                self.stop_note = f"process-group cleanup failed: {type(exc).__name__}: {exc}"[:200]
                return False
            exited = True
            try:
                self.process.wait(timeout=wait_s)
            except Exception:  # noqa: BLE001

                exited = False
            if group_exists and not exited:
                try:
                    os.killpg(pgid, _signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except Exception as exc:  # noqa: BLE001
                    self.stop_note = f"process-group escalation failed: {type(exc).__name__}: {exc}"[:200]
                    return False
            self.stopped = True
            self.stop_note = "terminated owned runtime tree via process group (SIGTERM->SIGKILL)"
            return True

        # Legacy parent-only path: only reachable when an explicitly injected
        # spawn factory returned no containment. Never used by the default
        # fail-closed factory. Ownership stays handle-based; NO name-based
        # process killing happens here.
        try:
            self.process.terminate()
            try:
                self.process.wait(timeout=wait_s)
                self.stopped = True
                self.stop_note = "terminated gracefully (parent-only; no containment)"
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=wait_s)
                self.stopped = True
                self.stop_note = "killed after terminate timeout (parent-only; no containment)"
        except Exception as exc:  # noqa: BLE001 - never corrupt delivery state
            self.stop_note = f"stop failed: {type(exc).__name__}: {exc}"[:200]
            return False
        self.containment_warning = "no containment available: owned descendants could not be verified/killed"
        return self.stopped


def _win_terminate_job(job_handle: int) -> bool:
    """Terminate every member of the job now (explicit, all-owner-precise)."""
    if not job_handle:
        return False
    try:
        return bool(_kernel32().TerminateJobObject(ctypes.c_void_p(job_handle), 1))
    except Exception:  # noqa: BLE001
        return False


@dataclass
class EnsureResult:
    client: Any = None            # ready-to-use OllamaClient (poller class), or None
    owned: bool = False           # True only when THIS call started the runtime
    handle: Optional[OwnedOllama] = None  # ownership identity for later shutdown
    diagnostic: str = ""
    reused: bool = False
    elapsed_s: float = 0.0
    details: Dict[str, Any] = field(default_factory=dict)


def probe_ollama(base_url: str, transport: Transport = _default_transport, timeout: int = 2) -> Tuple[bool, List[str]]:
    """(healthy, installed_model_names) via GET /api/tags. Never raises."""
    status, body = transport(base_url.rstrip("/") + "/api/tags", None, timeout)
    if status != 200 or not isinstance(body, dict):
        return False, []
    models = []
    for entry in body.get("models") or []:
        name = str((entry or {}).get("name") or "")
        if name:
            models.append(name.split(":")[0] + (":" + name.split(":", 1)[1] if ":" in name else ""))
    return True, models


def model_available(models: List[str], model: str) -> bool:
    wanted = model.strip().lower()
    for name in models:
        candidate = str(name).strip().lower()
        if candidate == wanted or candidate.split(":")[0] == wanted.split(":")[0]:
            return True
    return False


def find_ollama_executable() -> Optional[str]:
    """Locate the installed Ollama executable (PATH first, then known paths)."""
    found = shutil.which("ollama")
    if found:
        return found
    for candidate in _OLLAMA_CANDIDATES:
        expanded = os.path.expandvars(candidate)
        if expanded and os.path.isfile(expanded):
            return expanded
    return None


def warm_model(
    base_url: str,
    model: str,
    transport: Transport = _default_transport,
    timeout_s: int = 120,
    keep_alive: Optional[str] = None,
) -> Tuple[bool, str]:
    """Load the model into memory (bounded). A 1-token generation is enough.

    ``keep_alive`` bounds VRAM/pinned-RAM residency after the investigation.
    Defaults to ``SIEM_OLLAMA_KEEP_ALIVE`` env or ``5m`` — configurable and
    bounded; the empty-cycle lifecycle never warms Ollama without pending AI
    work, so this slot exists to release VRAM while the poller idles.
    """
    if keep_alive is None:
        keep_alive = (os.environ.get("SIEM_OLLAMA_KEEP_ALIVE", "") or "").strip() or DEFAULT_KEEP_ALIVE
    deadline = time.time() + max(5, timeout_s)
    last = ""
    while time.time() < deadline:
        status, body = transport(
            base_url.rstrip("/") + "/api/generate",
            {"model": model, "prompt": "", "keep_alive": keep_alive, "options": {"num_predict": 1}, "stream": False},
            min(30, max(5, int(deadline - time.time()))),
        )
        if status == 200:
            return True, f"model loaded (keep_alive={keep_alive})"
        last = f"HTTP {status}"
        time.sleep(1.0)
    return False, f"model warm-up timed out ({last})"


def wait_healthy(base_url: str, deadline_s: float, transport: Transport = _default_transport) -> Tuple[bool, List[str], float]:
    deadline = time.time() + deadline_s
    models: List[str] = []
    while time.time() < deadline:
        healthy, models = probe_ollama(base_url, transport, timeout=_HEALTH_TIMEOUT_S)
        if healthy:
            return True, models, deadline_s - (deadline - time.time())
        time.sleep(1.0)
    return False, models, deadline_s


def ensure_ollama(
    base_url: str = DEFAULT_OLLAMA_URL,
    model: str = DEFAULT_MODEL,
    *,
    client_factory: Optional[Callable[[str], Any]] = None,
    transport: Transport = _default_transport,
    startup_deadline_s: float = 90.0,
    warmup_timeout_s: int = 120,
    keep_alive: Optional[str] = None,
    logger: Optional[Callable[[str], None]] = None,
    runtime_env: Optional[Dict[str, str]] = None,
    spawn_factory: Optional[SpawnFactory] = None,
) -> EnsureResult:
    """Ensure a healthy Ollama runtime with the model available.

    Returns an :class:`EnsureResult`. ``owned`` is True only when THIS call
    started the runtime; the caller holds :attr:`EnsureResult.handle` and
    stops the runtime only when it decides to end the owned session (the
    poller's persistent-owned policy stops it on graceful shutdown, never
    per cycle).

    An already-running server is REUSED and NEVER terminated (not owned).
    Fail-closed containment: when Job Object/process-group containment cannot
    be established, NOTHING is started — the diagnostic explains why and the
    alert pipeline keeps exploiting its durable retry queue.
    """
    started = time.time()

    def log(message: str) -> None:
        if logger:
            logger(message)

    # 1. Already running -> reuse; never owned, never stopped by us.
    healthy, models = probe_ollama(base_url, transport)
    if healthy:
        if not model_available(models, model):
            return EnsureResult(diagnostic=f"Ollama is running but model '{model}' is not installed (installed: {models[:5]})", reused=True)
        client = client_factory(base_url) if client_factory else None
        return EnsureResult(client=client, reused=True, diagnostic="reused already-running Ollama")

    # 2. Not running -> start OUR runtime (bounded, tracked, contained).
    executable = find_ollama_executable()
    if not executable:
        return EnsureResult(diagnostic="Ollama not running and no ollama executable found (PATH / %LOCALAPPDATA%\\Programs\\Ollama)")

    log(f"Ollama not running; starting OWNED, contained runtime: {executable} serve")
    child_env = dict(os.environ)
    if runtime_env:
        child_env.update(runtime_env)
    spawn = spawn_factory or _spawn_contained
    try:
        process, containment = spawn([executable, "serve"], child_env)
    except ContainmentUnavailable as exc:
        # Fail-closed: refuse to run an uncontained owned Ollama. Anything
        # the spawn already created was cleaned up inside the factory.
        log(f"owned Ollama startup REFUSED (fail-closed containment): {exc}")
        return EnsureResult(
            diagnostic=f"owned Ollama not started - fail-closed containment: {exc}"[:300],
            details={"fail_closed": True, "containment": "unavailable"},
        )
    except OSError as exc:
        return EnsureResult(diagnostic=f"failed to start Ollama runtime: {type(exc).__name__}: {exc}"[:200])
    if process is None:  # defensive: a broken factory must not crash the caller
        return EnsureResult(diagnostic="spawn factory returned no process")

    owned = OwnedOllama(
        process=process,
        pid=process.pid,
        executable=executable,
        started_utc=datetime.now(timezone.utc).isoformat(),
        containment=containment,
    )

    healthy, models, waited = wait_healthy(base_url, startup_deadline_s, transport)
    if not healthy:
        owned.stop(wait_s=2.0)
        if not owned.stopped or owned.containment_warning:
            log(f"ERROR: owned Ollama cleanup after failed startup was incomplete: {owned.stop_note} {owned.containment_warning}".strip())
        return EnsureResult(owned=True, handle=owned, elapsed_s=time.time() - started, diagnostic=f"started Ollama but API did not become healthy within {startup_deadline_s:.0f}s")

    if not model_available(models, model):
        owned.stop(wait_s=2.0)
        if not owned.stopped or owned.containment_warning:
            log(f"ERROR: owned Ollama cleanup after model verification was incomplete: {owned.stop_note} {owned.containment_warning}".strip())
        return EnsureResult(
            owned=True,
            handle=owned,
            elapsed_s=time.time() - started,
            diagnostic=f"Ollama started but model '{model}' is not installed (installed: {models[:5]})",
        )

    ok, warm_note = warm_model(base_url, model, transport, timeout_s=warmup_timeout_s, keep_alive=keep_alive)
    if not ok:
        owned.stop(wait_s=2.0)
        if not owned.stopped or owned.containment_warning:
            log(f"ERROR: owned Ollama cleanup after warm-up failure was incomplete: {owned.stop_note} {owned.containment_warning}".strip())
        return EnsureResult(owned=True, handle=owned, elapsed_s=time.time() - started, diagnostic=f"model warm-up failed: {warm_note}")

    client = client_factory(base_url) if client_factory else None
    log(f"owned Ollama runtime ready (pid {owned.pid}, waited {waited:.1f}s, model {model}, containment={owned.containment[0] if owned.containment else 'none'})")
    return EnsureResult(client=client, owned=True, handle=owned, reused=False, elapsed_s=time.time() - started, details={"pid": owned.pid})
