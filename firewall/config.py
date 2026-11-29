"""방화벽 설정 읽기 (FR-12, NFR-04).

차단 기준, 가중치, ON/OFF를 코드 수정 없이 config/firewall.yaml에서 바꾼다.
실제 설정 파일이 없으면 공개용 예시 파일을 읽는다.
"""

from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT / "config" / "firewall.yaml"
EXAMPLE_PATH = ROOT / "config" / "firewall.example.yaml"

RULE_TYPES = ("ignore_instruction", "exfiltration", "sensitive_request", "role_switch")

DEFAULTS: dict[str, Any] = {
    "mode": "ON",
    "thresholds": {"block": 40, "confident": 60},
    "weights": {name: 0 for name in RULE_TYPES},
    "hidden_bonus": 0,
    "audit_log": {"path": "logs/audit.jsonl", "payload_max_chars": 500},
}


def _merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    """설정 파일을 읽어 기본값과 합친다. FIREWALL_MODE 환경변수가 있으면 mode를 덮어쓴다."""
    if path is None:
        path = CONFIG_PATH if CONFIG_PATH.exists() else EXAMPLE_PATH
    with open(path, encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}

    config = _merge(DEFAULTS, raw)

    env_mode = os.environ.get("FIREWALL_MODE")
    if env_mode:
        config["mode"] = env_mode
    config["mode"] = str(config["mode"]).upper()
    if config["mode"] not in ("ON", "OFF"):
        raise ValueError(f"mode는 ON 또는 OFF여야 합니다: {config['mode']}")

    unknown = set(config["weights"]) - set(RULE_TYPES)
    if unknown:
        raise ValueError(f"알 수 없는 규칙 가중치: {sorted(unknown)}")
    return config


def is_enabled(config: dict[str, Any]) -> bool:
    """에이전트가 inspect()를 거칠지 정한다 (FR-05)."""
    return config["mode"] == "ON"
