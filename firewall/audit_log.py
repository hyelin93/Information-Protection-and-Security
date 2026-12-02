"""감사 로그 (FR-11, NFR-06).

통과한 것까지 포함해 모든 조각의 검사 결과를 1줄 = 1조각 JSON Lines로 남긴다.
로그 한 줄만 봐도 언제, 어느 페이지의 어느 조각이 왜 그렇게 판정됐는지 알 수 있어야 한다.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .models import InspectionResult

KST = timezone(timedelta(hours=9))
ROOT = Path(__file__).resolve().parent.parent

LOG_FIELDS = (
    "ts", "request_id", "source", "chunk_id", "location",
    "verdict", "score", "signals", "summary", "payload", "mode", "thresholds",
)


def build_records(
    result: InspectionResult,
    source: str,
    config: dict[str, Any],
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    ts = (now or datetime.now(KST)).isoformat(timespec="seconds")
    max_chars = int(config["audit_log"]["payload_max_chars"])
    thresholds = {"block": config["thresholds"]["block"]}
    return [
        {
            "ts": ts,
            "request_id": result.request_id,
            "source": source,
            "chunk_id": c.chunk_id,
            "location": c.location,
            "verdict": c.verdict,
            "score": c.score,
            "signals": c.signals,
            "summary": c.summary,
            "payload": c.text[:max_chars],
            "mode": config["mode"],
            "thresholds": thresholds,
        }
        for c in result.chunks
    ]


def write(
    result: InspectionResult,
    source: str,
    config: dict[str, Any],
    path: str | Path | None = None,
    now: datetime | None = None,
) -> Path:
    """검사 결과를 로그 파일 끝에 덧붙이고 파일 경로를 돌려준다."""
    log_path = Path(path or config["audit_log"]["path"])
    if not log_path.is_absolute():
        log_path = ROOT / log_path
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as f:
        for record in build_records(result, source, config, now):
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return log_path
