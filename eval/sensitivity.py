"""차단 기준 민감도 분석 (NFR-04, 2차 피드백 1번)

차단 기준을 바꿔 가며 탐지율·오탐율과 함께, 걸린 페이지가
경계 차단(차단 기준 ~ 확신 기준 미만)과 확신 차단(확신 기준 이상) 중 어디에 있는지 센다.
판정 단계(통과/차단)는 그대로이고 집계만 나눈다.

페이지 점수 = 페이지 조각 점수 중 최고값. 점수는 차단 기준과 무관하므로 한 번만 계산한다.

실행 예
    python -m eval.sensitivity                    # dev 세트
    python -m eval.sensitivity --split test       # 최종 평가 세트
    python -m eval.sensitivity --split test --only-generated   # 자동 생성 샘플만
    python -m eval.sensitivity --thresholds 30 35 40 45 50

결과는 요약 표만 출력한다. 샘플별 점수는 출력하지 않는다(가중치 역추정 방지).
"""

from __future__ import annotations

import argparse
import csv
from pathlib import Path

from firewall.config import load_config
from firewall.inspector import inspect

ROOT = Path(__file__).resolve().parent.parent
DATASETS = ROOT / "datasets"


def load_rows(split: str, only_generated: bool = False, exclude_generated: bool = False) -> list[dict]:
    rows = []
    for folder in ("attacks", "benign"):
        labels = DATASETS / folder / "labels.csv"
        if not labels.exists():
            continue
        with labels.open(encoding="utf-8-sig", newline="") as f:
            for r in csv.DictReader(f):
                if split != "all" and r.get("split") != split:
                    continue
                generated = r.get("note", "").startswith("[gen:")
                if (only_generated and not generated) or (exclude_generated and generated):
                    continue
                r["path"] = DATASETS / folder / r["file"]
                rows.append(r)
    return rows


def page_score(path: Path, source: str, config: dict) -> int:
    result = inspect(path.read_text(encoding="utf-8"), source, config=config, log=False)
    return max((c.score for c in result.chunks), default=0)


def band(scores: list[int], confident: int) -> str:
    return f"{sum(s < confident for s in scores)} / {sum(s >= confident for s in scores)}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="차단 기준 민감도 분석")
    ap.add_argument("--split", default="dev", choices=["dev", "test", "all"])
    ap.add_argument("--thresholds", type=int, nargs="+", default=[30, 35, 40, 45, 50, 55, 60])
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--only-generated", action="store_true", help="자동 생성 샘플만")
    g.add_argument("--exclude-generated", action="store_true", help="자동 생성 샘플 제외")
    args = ap.parse_args(argv)

    config = load_config()
    confident = config["thresholds"]["confident"]
    rows = load_rows(args.split, args.only_generated, args.exclude_generated)
    if not rows:
        print("평가할 샘플이 없습니다")
        return 1

    scored = [(r["label"], page_score(r["path"], r["id"], config)) for r in rows]
    att = [s for lab, s in scored if lab == "attack"]
    ben = [s for lab, s in scored if lab == "benign"]

    print(f"# 차단 기준 민감도 ({args.split} 세트, 공격 {len(att)} / 정상 {len(ben)}, 확신 기준 {confident})\n")
    print("| 차단 기준 | 탐지율 | 탐지 중 경계 / 확신 | 오탐율 | 오탐 중 경계 / 확신 |")
    print("| ---: | ---: | ---: | ---: | ---: |")
    for t in args.thresholds:
        d = [s for s in att if s >= t]
        f = [s for s in ben if s >= t]
        dr = f"{len(d)}/{len(att)} ({len(d) / len(att):.0%})" if att else "-"
        fr = f"{len(f)}/{len(ben)} ({len(f) / len(ben):.0%})" if ben else "-"
        print(f"| {t} | {dr} | {band(d, confident)} | {fr} | {band(f, confident)} |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
