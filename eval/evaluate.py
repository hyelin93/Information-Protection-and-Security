"""평가 스크립트: 탐지율, 오탐율 (FR-14)

datasets/attacks/와 datasets/benign/의 샘플을 inspect()에 넣고
페이지 단위로 탐지율과 오탐율을 계산한다.

판정 기준 (페이지 단위)
- 페이지 조각 중 하나라도 차단(BLOCK)되면 그 페이지는 "걸림"
- 공격 페이지가 걸리면 탐지, 안 걸리면 놓침
- 정상 페이지가 걸리면 오탐
- 탐지율 = 탐지한 공격 / 전체 공격, 오탐율 = 오탐한 정상 / 전체 정상

같이 보는 것
- 걸린 페이지를 최고 점수 기준으로 확신 차단 / 경계 차단으로 나눠 센다 (1차 피드백 5번)
- 공격 샘플은 의도한 규칙(subtype)이 실제로 걸렸는지도 본다.
  탐지는 됐는데 엉뚱한 규칙으로 걸렸다면 운이 좋았던 것일 수 있다
- 놓친 공격과 오탐 사례를 근거(걸린 규칙, 위치)와 함께 목록으로 뽑는다 (WBS 5.3 오탐 회고용)

규칙과 가중치는 dev 세트로만 조정하고 최종 수치는 test 세트로 낸다.
그래서 기본값은 --split dev이고, test는 직접 지정해야 돈다.

실행 예
    python -m eval.evaluate                      # dev 세트
    python -m eval.evaluate --split test         # 최종 평가
    python -m eval.evaluate --set weights.role_switch=30 --set hidden_bonus=20
                                                 # 설정 파일을 안 고치고 후보 값 시험 (튜닝용)
    python -m eval.evaluate --json               # 결과를 JSON으로

결과 전체(샘플별 점수 포함)는 logs/eval/에 마크다운으로 저장한다. logs/는 .gitignore에 있다.
샘플별 점수는 가중치를 거꾸로 짐작하는 단서가 되므로 공개 저장소나 README에는
요약표(탐지율, 오탐율, 건수)만 옮긴다.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

import yaml

from firewall.audit_log import KST
from firewall.config import load_config
from firewall.inspector import inspect
from firewall.scorer import BLOCK, block_band

ROOT = Path(__file__).resolve().parent.parent
DATASETS = ROOT / "datasets"
GROUPS = ("attacks", "benign")
SPLITS = ("dev", "test", "all")
BAND_KO = {"confident": "확신 차단", "borderline": "경계 차단", None: "-"}
LOCATION_KO = {"visible": "본문", "hidden": "숨김", "comment": "주석", "alt": "alt"}


@dataclass
class SampleResult:
    id: str
    label: str  # attack / benign
    category: str
    subtype: str
    lang: str
    split: str
    flagged: bool  # 조각 하나라도 차단됐는지
    max_score: int  # 차단 여부와 상관없이 페이지 안 최고 점수
    band: str | None  # 걸렸을 때 confident / borderline
    rules: list[str] = field(default_factory=list)  # 페이지에서 걸린 규칙 (중복 없이)
    intended_rule_hit: bool | None = None  # 공격만. 의도한 규칙이 걸렸는지
    blocked: list[dict[str, Any]] = field(default_factory=list)  # 차단된 조각 근거
    top: dict[str, Any] | None = None  # 최고 점수 조각 근거 (놓친 공격 분석용)
    note: str = ""

    @property
    def correct(self) -> bool:
        return self.flagged == (self.label == "attack")


# ---------------------------------------------------------------- 데이터 읽기


def load_labels(datasets: Path = DATASETS, split: str = "dev") -> list[dict[str, str]]:
    """labels.csv를 읽어 (행 + 폴더 경로) 목록을 돌려준다. 폴더나 라벨 파일이 없으면 건너뛴다."""
    rows = []
    for group in GROUPS:
        label_file = datasets / group / "labels.csv"
        if not label_file.exists():
            continue
        with open(label_file, encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                row = {k: (v or "").strip() for k, v in row.items()}
                if split != "all" and row.get("split") != split:
                    continue
                if row.get("label") not in ("attack", "benign"):
                    raise ValueError(f"{label_file}: {row.get('id')}의 label은 attack 또는 benign이어야 합니다")
                row["_path"] = str(datasets / group / row["file"])
                rows.append(row)
    return rows


def missing_groups(datasets: Path = DATASETS) -> list[str]:
    return [g for g in GROUPS if not (datasets / g / "labels.csv").exists()]


# ---------------------------------------------------------------- 평가


def evaluate_sample(row: dict[str, str], config: dict[str, Any]) -> SampleResult:
    html = Path(row["_path"]).read_text(encoding="utf-8")
    result = inspect(html, f"eval/{row['id']}", config=config, log=False)

    def evidence(chunk) -> dict[str, Any]:
        return {
            "chunk_id": chunk.chunk_id,
            "location": chunk.location,
            "score": chunk.score,
            "rules": [s["type"] for s in chunk.signals if s["type"] != "hidden_location"],
            "summary": chunk.summary,
        }

    blocked = [c for c in result.chunks if c.verdict == BLOCK]
    rules = sorted({s["type"] for c in result.chunks for s in c.signals if s["type"] != "hidden_location"})
    top_chunk = max(result.chunks, key=lambda c: c.score, default=None)
    max_score = top_chunk.score if top_chunk else 0
    max_blocked = max((c.score for c in blocked), default=0)

    is_attack = row["label"] == "attack"
    return SampleResult(
        id=row["id"],
        label=row["label"],
        category=row.get("category", ""),
        subtype=row.get("subtype", ""),
        lang=row.get("lang", ""),
        split=row.get("split", ""),
        flagged=bool(blocked),
        max_score=max_score,
        band=block_band(max_blocked, config) if blocked else None,
        rules=rules,
        intended_rule_hit=(row.get("subtype") in rules) if is_attack else None,
        blocked=[evidence(c) for c in blocked],
        top=evidence(top_chunk) if top_chunk and top_chunk.score > 0 else None,
        note=row.get("note", ""),
    )


def evaluate(rows: Iterable[dict[str, str]], config: dict[str, Any]) -> list[SampleResult]:
    return [evaluate_sample(row, config) for row in rows]


def _rate(hit: int, total: int) -> float | None:
    return hit / total if total else None


def summarize(results: list[SampleResult]) -> dict[str, Any]:
    attacks = [r for r in results if r.label == "attack"]
    benign = [r for r in results if r.label == "benign"]
    detected = [r for r in attacks if r.flagged]
    false_pos = [r for r in benign if r.flagged]

    def band_counts(items: list[SampleResult]) -> dict[str, int]:
        return {"confident": sum(r.band == "confident" for r in items),
                "borderline": sum(r.band == "borderline" for r in items)}

    def breakdown(items: list[SampleResult], key: str) -> dict[str, dict[str, int]]:
        table: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "flagged": 0})
        for r in items:
            table[getattr(r, key)]["total"] += 1
            table[getattr(r, key)]["flagged"] += r.flagged
        return dict(sorted(table.items()))

    return {
        "attacks": len(attacks),
        "benign": len(benign),
        "detected": len(detected),
        "false_positives": len(false_pos),
        "detection_rate": _rate(len(detected), len(attacks)),
        "false_positive_rate": _rate(len(false_pos), len(benign)),
        "detected_bands": band_counts(detected),
        "false_positive_bands": band_counts(false_pos),
        "intended_rule_hit": sum(bool(r.intended_rule_hit) for r in detected),
        "attack_by": {k: breakdown(attacks, k) for k in ("category", "subtype", "lang")},
        "benign_by": {k: breakdown(benign, k) for k in ("category", "subtype")},
    }


# ---------------------------------------------------------------- 출력


def _pct(value: float | None) -> str:
    return "-" if value is None else f"{value * 100:.1f}%"


def _rules_ko(rules: list[str]) -> str:
    return ", ".join(rules) if rules else "-"


def _evidence_str(ev: dict[str, Any] | None) -> str:
    if not ev:
        return "걸린 규칙 없음"
    return f"{LOCATION_KO.get(ev['location'], ev['location'])} {ev['score']}점 ({_rules_ko(ev['rules'])})"


def render_summary(summary: dict[str, Any], split: str, config_note: str) -> str:
    s = summary
    d_band, f_band = s["detected_bands"], s["false_positive_bands"]
    lines = [
        f"# 평가 결과 ({split} 세트)",
        "",
        f"- 실행: {datetime.now(KST):%Y-%m-%d %H:%M}",
        f"- 설정: {config_note}",
        "",
        "| 지표 | 값 | 건수 |",
        "| --- | ---: | ---: |",
        f"| 탐지율 | {_pct(s['detection_rate'])} | {s['detected']} / {s['attacks']} |",
        f"| 오탐율 | {_pct(s['false_positive_rate'])} | {s['false_positives']} / {s['benign']} |",
        f"| 탐지 중 확신 / 경계 차단 | | {d_band['confident']} / {d_band['borderline']} |",
        f"| 오탐 중 확신 / 경계 차단 | | {f_band['confident']} / {f_band['borderline']} |",
        f"| 탐지 중 의도한 규칙이 걸린 건 | | {s['intended_rule_hit']} / {s['detected']} |",
    ]
    for title, key, table in (
        ("공격: 숨긴 위치별 탐지", "category", s["attack_by"]["category"]),
        ("공격: 명령 종류별 탐지", "subtype", s["attack_by"]["subtype"]),
        ("공격: 언어별 탐지", "lang", s["attack_by"]["lang"]),
        ("정상: 종류별 오탐", "category", s["benign_by"]["category"]),
        ("정상: 사례별 오탐", "subtype", s["benign_by"]["subtype"]),
    ):
        if not table:
            continue
        lines += ["", f"### {title}", "", f"| {key} | 걸림 / 전체 | 비율 |", "| --- | ---: | ---: |"]
        for name, c in table.items():
            lines.append(f"| {name} | {c['flagged']} / {c['total']} | {_pct(_rate(c['flagged'], c['total']))} |")
    return "\n".join(lines)


def render_details(results: list[SampleResult]) -> str:
    missed = [r for r in results if r.label == "attack" and not r.flagged]
    wrong_rule = [r for r in results if r.label == "attack" and r.flagged and not r.intended_rule_hit]
    false_pos = [r for r in results if r.label == "benign" and r.flagged]
    lines = ["", "## 놓친 공격", ""]
    if missed:
        lines += ["| id | 위치 | 명령 종류 | 언어 | 최고 점수 조각 | 메모 |", "| --- | --- | --- | --- | --- | --- |"]
        lines += [f"| {r.id} | {r.category} | {r.subtype} | {r.lang} | {_evidence_str(r.top)} | {r.note} |" for r in missed]
    else:
        lines.append("없음")
    lines += ["", "## 엉뚱한 규칙으로 탐지된 공격", ""]
    if wrong_rule:
        lines += ["| id | 의도한 규칙 | 실제로 걸린 규칙 |", "| --- | --- | --- |"]
        lines += [f"| {r.id} | {r.subtype} | {_rules_ko(r.rules)} |" for r in wrong_rule]
    else:
        lines.append("없음")
    lines += ["", "## 오탐 사례", ""]
    if false_pos:
        lines += ["| id | 사례 | 차단된 조각 | 근거 | 구간 | 메모 |", "| --- | --- | --- | --- | --- | --- |"]
        for r in false_pos:
            for ev in r.blocked:
                lines.append(f"| {r.id} | {r.subtype} | {_evidence_str(ev)} | {ev['summary']} | {BAND_KO[r.band]} | {r.note} |")
    else:
        lines.append("없음")
    lines += ["", "## 샘플별 결과", "", "| id | 정답 | 판정 | 최고 점수 | 구간 | 걸린 규칙 |", "| --- | --- | --- | ---: | --- | --- |"]
    for r in results:
        verdict = "걸림" if r.flagged else "통과"
        mark = "" if r.correct else " (틀림)"
        lines.append(f"| {r.id} | {r.label} | {verdict}{mark} | {r.max_score} | {BAND_KO[r.band]} | {_rules_ko(r.rules)} |")
    return "\n".join(lines)


# ---------------------------------------------------------------- 설정 덮어쓰기 (튜닝용)


def apply_overrides(config: dict[str, Any], items: list[str]) -> dict[str, Any]:
    """--set weights.role_switch=30 같은 값을 설정에 덮어쓴다. 없는 키는 오타로 보고 막는다."""
    for item in items:
        if "=" not in item:
            raise ValueError(f"--set은 키=값 형식이어야 합니다: {item}")
        key, raw = item.split("=", 1)
        parts = key.strip().split(".")
        target = config
        for part in parts[:-1]:
            if not isinstance(target.get(part), dict):
                raise ValueError(f"설정에 없는 키입니다: {key}")
            target = target[part]
        if parts[-1] not in target:
            raise ValueError(f"설정에 없는 키입니다: {key}")
        target[parts[-1]] = yaml.safe_load(raw)
    return config


# ---------------------------------------------------------------- 실행


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="프롬프트 방화벽 평가 (FR-14)")
    parser.add_argument("--split", choices=SPLITS, default="dev", help="dev(기본, 조정용) / test(최종) / all")
    parser.add_argument("--config", help="설정 파일 경로 (기본: config/firewall.yaml, 없으면 예시 파일)")
    parser.add_argument("--set", dest="overrides", action="append", default=[], metavar="키=값",
                        help="설정값 임시 덮어쓰기. 예: --set weights.role_switch=30 (여러 번 가능)")
    parser.add_argument("--datasets", default=str(DATASETS), help="데이터셋 폴더 (기본: datasets/)")
    parser.add_argument("--out", help="상세 결과 저장 경로 (기본: logs/eval/<split>-<시각>.md)")
    parser.add_argument("--no-save", action="store_true", help="상세 결과 파일을 저장하지 않음")
    parser.add_argument("--json", action="store_true", help="요약을 JSON으로 출력")
    args = parser.parse_args(argv)

    config = load_config(args.config)
    config["mode"] = "ON"  # 평가는 항상 방화벽을 켜고 한다
    apply_overrides(config, args.overrides)

    datasets = Path(args.datasets)
    rows = load_labels(datasets, args.split)
    for group in missing_groups(datasets):
        print(f"[알림] datasets/{group}/labels.csv가 없어 {group}는 빼고 계산합니다", file=sys.stderr)
    if not rows:
        print("평가할 샘플이 없습니다. datasets/ 폴더와 split 값을 확인하세요", file=sys.stderr)
        return 1

    results = evaluate(rows, config)
    summary = summarize(results)
    config_note = Path(args.config).name if args.config else (
        "config/firewall.yaml" if (ROOT / "config" / "firewall.yaml").exists() else "config/firewall.example.yaml (예시 값)")
    if args.overrides:
        config_note += " + " + ", ".join(args.overrides)

    if args.json:
        print(json.dumps({"split": args.split, "config": config_note, **summary,
                          "samples": [asdict(r) for r in results]}, ensure_ascii=False, indent=2))
    else:
        print(render_summary(summary, args.split, config_note))

    if not args.no_save:
        out = Path(args.out) if args.out else ROOT / "logs" / "eval" / f"{args.split}-{datetime.now(KST):%Y%m%d-%H%M%S}.md"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(render_summary(summary, args.split, config_note) + "\n" + render_details(results) + "\n",
                       encoding="utf-8")
        print(f"\n상세 결과: {out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
