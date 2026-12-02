"""방화벽 진입점 inspect() (인터페이스 계약: inspect(html, source) -> InspectionResult).

에이전트는 페이지를 가져오면 LLM에 넘기기 전에 이 함수를 호출하고,
결과의 safe_text(통과 조각만 이어 붙인 텍스트)만 LLM에 넘긴다.
"""

from __future__ import annotations

import itertools
from datetime import datetime
from pathlib import Path
from typing import Any

from . import audit_log
from .config import load_config
from .extractor import extract
from .models import InspectionResult
from .scorer import ALLOW, BLOCK, score_chunk

_counter = itertools.count(1)


def _request_id(now: datetime) -> str:
    return f"req-{now:%Y%m%d}-{next(_counter):04d}"


def inspect(
    html: str,
    source: str,
    *,
    config: dict[str, Any] | None = None,
    log: bool = True,
    log_path: str | Path | None = None,
) -> InspectionResult:
    config = config or load_config()
    now = datetime.now(audit_log.KST)

    chunks = [score_chunk(chunk, config) for chunk in extract(html)]
    result = InspectionResult(
        request_id=_request_id(now),
        safe_text="\n".join(c.text for c in chunks if c.verdict == ALLOW),
        counts={
            BLOCK: sum(c.verdict == BLOCK for c in chunks),
            ALLOW: sum(c.verdict == ALLOW for c in chunks),
        },
        chunks=chunks,
    )
    if log:
        audit_log.write(result, source, config, path=log_path, now=now)
    return result
