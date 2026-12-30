import json
import sys
import tempfile
from pathlib import Path

BRIDGE_DIR = Path(__file__).resolve().parents[2] / "windows-bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

from permissions.security import (  # noqa: E402
    AuditLogWriter,
    TokenRateLimiter,
    is_allowed_origin,
    load_allowed_origins,
)


def run_tests() -> None:
    # Origin allowlist
    extras = load_allowed_origins({"allowed_origins": ["https://custom.zoya.app/"]})
    assert "https://custom.zoya.app" in extras
    assert is_allowed_origin(None, extras) is True
    assert is_allowed_origin("http://localhost:3000", extras) is True
    assert is_allowed_origin("http://127.0.0.1:8000", extras) is True
    assert (
        is_allowed_origin(
            "https://ais-dev-pqmn3mwnroeuyycnntn4ye-1036882581342.asia-southeast1.run.app",
            extras,
        )
        is True
    )
    assert is_allowed_origin("https://custom.zoya.app", extras) is True
    assert is_allowed_origin("https://malicious.example.com", extras) is False
    assert is_allowed_origin("javascript:alert(1)", extras) is False

    # Token rate limiter & lockout
    limiter = TokenRateLimiter(max_requests_per_min=10, max_failures_per_min=3, lockout_seconds=60)
    assert limiter.check_request("c1", now=100.0)[0] is True
    assert limiter.record_failure("c1", now=101.0) == 0
    assert limiter.record_failure("c1", now=102.0) == 0
    assert limiter.record_failure("c1", now=103.0) == 60
    assert limiter.is_locked("c1", now=110.0)[0] is True
    assert limiter.check_request("c1", now=110.0)[0] is False
    assert limiter.is_locked("c1", now=170.0)[0] is False
    limiter.record_success("c1")

    # Audit log redaction + rotation
    with tempfile.TemporaryDirectory() as td:
        log_path = Path(td) / "audit.jsonl"
        writer = AuditLogWriter(log_path, max_bytes=120)
        writer.write({"action": "auth", "detail": "bad token=SECRET123456789"})
        content = log_path.read_text(encoding="utf-8")
        entry = json.loads(content.strip())
        assert "SECRET123456789" not in entry["detail"]
        assert "[redacted]" in entry["detail"]
        # Trigger rotation
        writer.write({"action": "open", "detail": "x" * 150})
        writer.write({"action": "open", "detail": "y" * 20})
        assert log_path.with_suffix(".jsonl.1").exists()

    print("BRIDGE_SECURITY_TESTS_PASSED")


if __name__ == "__main__":
    run_tests()
