"""검사 처리 시간 측정 (NFR-08)

inspect() 한 번에 걸리는 시간을 페이지별로 재고 보고서에 넣을 표를 출력한다.
평가 스크립트(FR-14)와 따로 둔 이유: 탐지율·오탐율은 판정만 보면 되지만
처리 시간은 같은 페이지를 여러 번 돌려야 값이 안정되기 때문이다.

측정 대상
- tests/demo_pages.py의 데모 페이지 5종 (항상)
- datasets/benign/*.html, datasets/attacks/*.html (있으면)

측정 방식
- 페이지마다 워밍업 1회 후 --repeat번 반복해서 time.perf_counter()로 잰다
- 감사 로그 쓰기 포함/제외를 나눠 잰다. 제외 값이 방화벽 자체 비용이고,
  포함 값과의 차이가 디스크 기록 비용이다. 포함 측정의 로그는 임시 폴더에 쓰고 지운다

실행: python -m eval.bench            (기본 50회 반복)
      python -m eval.bench --repeat 200
"""

from __future__ import annotations

import argparse
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

from firewall.config import load_config
from firewall.inspector import inspect

ROOT = Path(__file__).resolve().parent.parent
DATASET_DIRS = ("benign", "attacks")


def load_pages() -> list[tuple[str, str, str]]:
    """(그룹, 이름, html) 목록. 데이터셋이 없으면 데모 페이지만 쓴다."""
    sys.path.insert(0, str(ROOT))
    from tests.demo_pages import DEMO_PAGES

    pages = [("demo", name, html) for name, html in DEMO_PAGES.items()]
    for group in DATASET_DIRS:
        for path in sorted((ROOT / "datasets" / group).glob("*.html")):
            pages.append((group, path.stem, path.read_text(encoding="utf-8")))
    return pages


def measure(html: str, source: str, config: dict, repeat: int, log_path: Path | None) -> list[float]:
    """inspect()를 repeat번 돌려 회당 밀리초 목록을 돌려준다."""
    log = log_path is not None
    inspect(html, source, config=config, log=log, log_path=log_path)  # 워밍업
    times = []
    for _ in range(repeat):
        start = time.perf_counter()
        inspect(html, source, config=config, log=log, log_path=log_path)
        times.append((time.perf_counter() - start) * 1000)
    return times


def p95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))]


def summarize(values: list[float]) -> str:
    return f"{statistics.median(values):.2f} | {p95(values):.2f} | {max(values):.2f}"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="inspect() 처리 시간 측정 (NFR-08)")
    parser.add_argument("--repeat", type=int, default=50, help="페이지당 반복 횟수")
    args = parser.parse_args(argv)

    config = load_config()
    config["mode"] = "ON"
    pages = load_pages()

    print(f"# inspect() 처리 시간 (NFR-08)\n")
    print(f"- 환경: Python {platform.python_version()}, {platform.system()} {platform.machine()}")
    print(f"- 페이지 {len(pages)}개, 페이지당 {args.repeat}회 반복 (워밍업 1회 제외), 단위 ms\n")
    print("| 그룹 | 페이지 | 크기(자) | 조각 수 | 판정 | 로그 제외 중앙값 | p95 | 최대 | 로그 포함 중앙값 | p95 | 최대 |")
    print("| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |")

    all_off, all_on = [], []
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "bench.jsonl"
        for group, name, html in pages:
            result = inspect(html, f"bench/{name}", config=config, log=False)
            verdict = "차단" if result.counts.get("BLOCK") else "통과"
            no_log = measure(html, f"bench/{name}", config, args.repeat, None)
            with_log = measure(html, f"bench/{name}", config, args.repeat, log_path)
            all_off += no_log
            all_on += with_log
            print(
                f"| {group} | {name} | {len(html)} | {len(result.chunks)} | {verdict} "
                f"| {summarize(no_log)} | {summarize(with_log)} |"
            )

    print(f"\n**전체** 로그 제외 중앙값 {statistics.median(all_off):.2f} ms, p95 {p95(all_off):.2f} ms / "
          f"로그 포함 중앙값 {statistics.median(all_on):.2f} ms, p95 {p95(all_on):.2f} ms")


if __name__ == "__main__":
    main()
