"""Security helpers for Zoya AI Windows 11 Desktop Bridge.

Provides:
- Origin allowlist checks (replaces wildcard CORS + unconditional PNA reflection)
- Rate limiting and temporary lockout for failed pairing-token attempts
- Persistent JSONL audit log with size rotation and basic secret redaction
"""

import json
import os
import re
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

DEFAULT_ALLOWED_ORIGIN_PATTERNS = (
    r"^https?://localhost(:\d+)?$",
    r"^https?://127\.0\.0\.1(:\d+)?$",
    r"^https://ais-dev-[a-z0-9-]+\.[a-z0-9-]+\.run\.app$",
    r"^https://ais-pre-[a-z0-9-]+\.[a-z0-9-]+\.run\.app$",
)

_SECRET_RE = re.compile(r"(api[-_]?key|token|secret|password|authorization)", re.IGNORECASE)


def load_allowed_origins(cfg: Optional[Dict[str, Any]] = None) -> List[str]:
    origins: List[str] = []
    if isinstance(cfg, dict):
        raw_cfg = cfg.get("allowed_origins", [])
        if isinstance(raw_cfg, list):
            for item in raw_cfg:
                if isinstance(item, str) and item.strip():
                    origins.append(item.strip().rstrip("/").lower())
    env_raw = os.environ.get("ZOYA_ALLOWED_ORIGINS", "")
    for item in env_raw.split(","):
        cleaned = item.strip().rstrip("/").lower()
        if cleaned:
            origins.append(cleaned)
    return list(dict.fromkeys(origins))


def is_allowed_origin(
    origin: Optional[str],
    extra_origins: Optional[Iterable[str]] = None,
) -> bool:
    """Return True if request Origin is permitted to talk to the local bridge.

    Missing Origin headers (local CLI tools / PowerShell / health probes) are
    allowed because token auth still protects every sensitive endpoint.
    """
    if not origin or not origin.strip():
        return True
    cleaned = origin.strip().rstrip("/").lower()
    try:
        parsed = urlparse(cleaned)
    except Exception:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False

    if extra_origins:
        for allowed in extra_origins:
            if cleaned == allowed.strip().rstrip("/").lower():
                return True

    for pattern in DEFAULT_ALLOWED_ORIGIN_PATTERNS:
        if re.match(pattern, cleaned, re.IGNORECASE):
            return True

    return False


class TokenRateLimiter:
    """Tracks request rates and failed pairing-token attempts per client key."""

    def __init__(
        self,
        max_requests_per_min: int = 180,
        max_failures_per_min: int = 8,
        lockout_seconds: int = 60,
    ) -> None:
        self.max_requests_per_min = max(10, max_requests_per_min)
        self.max_failures_per_min = max(3, max_failures_per_min)
        self.lockout_seconds = max(10, lockout_seconds)
        self._lock = threading.Lock()
        self._requests: Dict[str, Deque[float]] = defaultdict(deque)
        self._failures: Dict[str, Deque[float]] = defaultdict(deque)
        self._locked_until: Dict[str, float] = {}

    def _prune(self, bucket: Deque[float], cutoff: float) -> None:
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

    def check_request(self, client_key: str, now: Optional[float] = None) -> Tuple[bool, int]:
        ts = time.monotonic() if now is None else now
        with self._lock:
            lock_end = self._locked_until.get(client_key, 0.0)
            if lock_end > ts:
                return False, int(max(1, lock_end - ts))
            q = self._requests[client_key]
            self._prune(q, ts - 60.0)
            if len(q) >= self.max_requests_per_min:
                return False, 15
            q.append(ts)
            return True, 0

    def is_locked(self, client_key: str, now: Optional[float] = None) -> Tuple[bool, int]:
        ts = time.monotonic() if now is None else now
        with self._lock:
            lock_end = self._locked_until.get(client_key, 0.0)
            if lock_end > ts:
                return True, int(max(1, lock_end - ts))
            return False, 0

    def record_failure(self, client_key: str, now: Optional[float] = None) -> int:
        ts = time.monotonic() if now is None else now
        with self._lock:
            q = self._failures[client_key]
            self._prune(q, ts - 60.0)
            q.append(ts)
            if len(q) >= self.max_failures_per_min:
                self._locked_until[client_key] = ts + self.lockout_seconds
                q.clear()
                return self.lockout_seconds
            return 0

    def record_success(self, client_key: str) -> None:
        with self._lock:
            self._failures.pop(client_key, None)
            self._locked_until.pop(client_key, None)


def _redact_detail(text: str) -> str:
    if _SECRET_RE.search(text):
        return re.sub(r"([A-Za-z0-9_-]{8,})", "[redacted]", text)
    return text[:240]


class AuditLogWriter:
    """Append-only JSONL audit log with simple size rotation."""

    def __init__(self, log_path: Path, max_bytes: int = 1_048_576) -> None:
        self.log_path = log_path
        self.max_bytes = max_bytes
        self._lock = threading.Lock()

    def write(self, entry: Dict[str, Any]) -> None:
        safe_entry = dict(entry)
        if isinstance(safe_entry.get("detail"), str):
            safe_entry["detail"] = _redact_detail(safe_entry["detail"])
        line = json.dumps(safe_entry, ensure_ascii=False) + "\n"
        with self._lock:
            try:
                if self.log_path.exists() and self.log_path.stat().st_size > self.max_bytes:
                    rotated = self.log_path.with_suffix(".jsonl.1")
                    if rotated.exists():
                        rotated.unlink()
                    self.log_path.replace(rotated)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
            except Exception:
                # Never crash bridge actions if audit file is temporarily unwritable
                pass
