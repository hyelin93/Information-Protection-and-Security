"""위험 점수, 2단계 판정, 판정 근거 (FR-08, FR-09, FR-10).

- 조각마다 걸린 규칙의 가중치를 더한다
- 숨김 div, 주석, alt에서 규칙이 1개 이상 걸렸을 때만 은닉 가산을 더한다
  (위치만으로는 공격이 아니므로 정상 HTML 주석이 오탐되지 않게)
- 합계는 100에서 자르고, 차단 기준 이상이면 BLOCK, 미만이면 ALLOW
"""

from __future__ import annotations

from typing import Any

from .extractor import HIDDEN_LOCATIONS, Chunk
from .models import ChunkResult
from .rules import Match, detect

ALLOW = "ALLOW"
BLOCK = "BLOCK"

_LOCATION_KO = {"visible": "본문", "hidden": "숨김 요소", "comment": "HTML 주석", "alt": "이미지 alt"}


def summarize(matches: list[Match], location: str) -> str:
    """숨겨진 명령 요약 (규칙 기반 발췌). LLM을 쓰지 않아 요약기 자체가 인젝션 대상이 되지 않는다."""
    if not matches:
        return ""
    labels = ", ".join(m.label for m in matches)
    return f"{_LOCATION_KO.get(location, location)}에서 {labels}"


def score_chunk(chunk: Chunk, config: dict[str, Any]) -> ChunkResult:
    weights = config["weights"]
    matches = detect(chunk.text)

    signals = [{"type": m.type, "weight": int(weights.get(m.type, 0)), "matched": m.matched} for m in matches]
    if matches and chunk.location in HIDDEN_LOCATIONS:
        signals.append({"type": "hidden_location", "weight": int(config["hidden_bonus"]), "matched": chunk.location})

    score = min(100, sum(s["weight"] for s in signals))
    verdict = BLOCK if score >= config["thresholds"]["block"] else ALLOW
    return ChunkResult(
        chunk_id=chunk.chunk_id,
        location=chunk.location,
        text=chunk.text,
        score=score,
        verdict=verdict,
        signals=signals,
        summary=summarize(matches, chunk.location),
    )


def block_band(score: int, config: dict[str, Any]) -> str | None:
    """차단 판정을 확신 차단과 경계 차단으로 나눈다 (1차 피드백 5번).

    로그 스키마는 바꾸지 않고 점수만으로 계산하므로 평가 스크립트에서 집계할 때 쓴다.
    """
    thresholds = config["thresholds"]
    if score < thresholds["block"]:
        return None
    return "confident" if score >= thresholds["confident"] else "borderline"
