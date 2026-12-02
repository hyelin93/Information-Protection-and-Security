"""inspect() 입출력 형식 (인터페이스 계약표 기준).

필드 이름을 바꿀 때는 두 사람이 합의하고 요구사항 명세서의 인터페이스 탭부터 고친다.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class ChunkResult:
    chunk_id: str
    location: str  # visible / hidden / comment / alt
    text: str
    score: int  # 0~100
    verdict: str  # ALLOW / BLOCK
    signals: list[dict[str, Any]] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class InspectionResult:
    request_id: str
    safe_text: str  # 통과 조각만 이어 붙인 텍스트. 에이전트에 실제로 전달한다
    counts: dict[str, int]  # {"BLOCK": n, "ALLOW": m}
    chunks: list[ChunkResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "safe_text": self.safe_text,
            "counts": dict(self.counts),
            "chunks": [c.to_dict() for c in self.chunks],
        }
