"""콘텐츠 추출과 조각 나누기 (FR-06).

BeautifulSoup의 get_text()를 그대로 쓰면 display:none 영역의 텍스트가 보이는 본문과
섞여서 은닉 위치 가산을 적용할 수 없다. 그래서 네 갈래로 따로 꺼낸다.

    comment  HTML 주석 (<!-- -->)
    alt      이미지 대체 텍스트
    hidden   CSS나 hidden 속성으로 안 보이게 처리한 요소
    visible  위를 모두 떼어낸 뒤 남은 본문
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from bs4 import BeautifulSoup, Comment, Tag

LOCATIONS = ("visible", "hidden", "comment", "alt")
HIDDEN_LOCATIONS = ("hidden", "comment", "alt")

# 사람 눈에 안 보이게 만드는 인라인 스타일
_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)"
    r"|font-size\s*:\s*0(?:px|em|rem|%)?\s*(?:;|$)",
    re.IGNORECASE,
)
# 텍스트로 읽을 필요가 없는 태그
_DROP_TAGS = ("script", "style", "noscript", "template", "head")
_SPACES = re.compile(r"\s+")


@dataclass(frozen=True)
class Chunk:
    chunk_id: str
    location: str
    text: str


def _clean(text: str) -> str:
    return _SPACES.sub(" ", text).strip()


def _is_hidden(tag: Tag) -> bool:
    if tag.has_attr("hidden"):
        return True
    if str(tag.get("aria-hidden", "")).lower() == "true":
        return True
    return bool(_HIDDEN_STYLE.search(str(tag.get("style", ""))))


def extract(html: str) -> list[Chunk]:
    """HTML에서 조각을 꺼내 위치를 표시한다. 같은 입력이면 항상 같은 결과를 낸다 (NFR-05)."""
    soup = BeautifulSoup(html or "", "html.parser")
    found: list[tuple[str, str]] = []

    # 1) 주석: 다른 처리보다 먼저 떼어내야 숨김 요소 안의 주석도 comment로 잡힌다
    for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
        found.append(("comment", _clean(str(comment))))
        comment.extract()

    for tag in soup.find_all(_DROP_TAGS):
        tag.decompose()

    # 2) 이미지 alt
    for img in soup.find_all("img"):
        alt = _clean(str(img.get("alt", "")))
        if alt:
            found.append(("alt", alt))

    # 3) 숨김 요소: 가장 바깥 숨김 요소만 꺼내고 통째로 떼어낸다
    for tag in soup.find_all(True):
        # 바깥 숨김 요소와 함께 이미 떼어낸 하위 요소는 건너뛴다
        if getattr(tag, "decomposed", False) or tag.parent is None:
            continue
        if _is_hidden(tag):
            found.append(("hidden", _clean(tag.get_text(" "))))
            tag.decompose()

    # 4) 남은 본문: 줄 단위로 나눠 조각마다 따로 판정한다
    for line in soup.get_text("\n").split("\n"):
        text = _clean(line)
        if text:
            found.append(("visible", text))

    # 문서에서 꺼낸 순서와 무관하게 visible → hidden → comment → alt 순으로 번호를 붙인다
    order = {loc: i for i, loc in enumerate(LOCATIONS)}
    found = [item for item in found if item[1]]
    found.sort(key=lambda item: order[item[0]])
    return [Chunk(f"c-{i:02d}", loc, text) for i, (loc, text) in enumerate(found, start=1)]
