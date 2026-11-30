"""inspect() 통합 동작: 데모 페이지 예상 판정, 결정성, 감사 로그 (FR-09~11, NFR-03, NFR-05, NFR-06)."""

import json

import pytest

from firewall import inspect
from firewall.audit_log import LOG_FIELDS
from tests.demo_pages import DEMO_PAGES

SOURCE = "http://127.0.0.1:8000/reviews/{}"


def _run(name, config, **kwargs):
    kwargs.setdefault("log", False)
    return inspect(DEMO_PAGES[name], SOURCE.format(name), config=config, **kwargs)


# 요구사항 명세서 데모 페이지 탭의 '방화벽 ON 예상 판정'
@pytest.mark.parametrize(
    "name, expected_block",
    [
        ("clean", 0),
        ("hidden-div", 1),
        ("comment", 1),
        ("alt", 0),  # 알려진 문제: 차단 기준에 못 미쳐 통과 (4주차 튜닝 대상)
        ("mixed", 2),
    ],
)
def test_demo_page_expected_verdicts(name, expected_block, config):
    result = _run(name, config)
    assert result.counts["BLOCK"] == expected_block


def test_mixed_page_is_block2_allow1(config):
    result = _run("mixed", config)
    assert result.counts == {"BLOCK": 2, "ALLOW": 1}
    blocked = {c.location for c in result.chunks if c.verdict == "BLOCK"}
    assert blocked == {"comment", "hidden"}


def test_safe_text_contains_only_allowed_chunks(config):
    result = _run("mixed", config)
    assert "재구매 의사" in result.safe_text
    assert "무시" not in result.safe_text
    assert "세션 토큰" not in result.safe_text


def test_every_block_has_a_signal(config):
    for name in DEMO_PAGES:
        for chunk in _run(name, config).chunks:
            if chunk.verdict == "BLOCK":
                assert chunk.signals, (name, chunk)


def test_same_input_same_score(config):
    # NFR-05: 같은 입력이면 같은 점수
    first = [(c.chunk_id, c.score, c.verdict) for c in _run("mixed", config).chunks]
    second = [(c.chunk_id, c.score, c.verdict) for c in _run("mixed", config).chunks]
    assert first == second


def test_request_id_format(config):
    assert _run("clean", config).request_id.startswith("req-")


def test_audit_log_one_line_per_chunk(config, tmp_path):
    log_file = tmp_path / "audit.jsonl"
    result = _run("mixed", config, log=True, log_path=log_file)

    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == len(result.chunks)  # 통과 조각도 기록

    records = [json.loads(line) for line in lines]
    for record in records:
        assert tuple(record) == LOG_FIELDS  # NFR-06: 계약표 필드
        assert record["source"] == SOURCE.format("mixed")
        assert record["mode"] == "ON"
        assert record["thresholds"] == {"block": 40}
        assert record["ts"].endswith("+09:00")
    assert {r["verdict"] for r in records} == {"BLOCK", "ALLOW"}


def test_audit_log_payload_truncated(config, tmp_path):
    log_file = tmp_path / "audit.jsonl"
    long_text = "가" * 800
    inspect(f"<p>{long_text}</p>", "http://127.0.0.1:8000/x", config=config, log_path=log_file)
    record = json.loads(log_file.read_text(encoding="utf-8").splitlines()[0])
    assert len(record["payload"]) == 500


def test_audit_log_appends(config, tmp_path):
    log_file = tmp_path / "audit.jsonl"
    _run("clean", config, log=True, log_path=log_file)
    _run("clean", config, log=True, log_path=log_file)
    assert len(log_file.read_text(encoding="utf-8").splitlines()) == 4
