"""FR-12 설정 파일, FR-05 ON/OFF."""

import pytest

from firewall.config import EXAMPLE_PATH, is_enabled, load_config


def test_example_config_loads():
    cfg = load_config(EXAMPLE_PATH)
    assert set(cfg["weights"]) == {"ignore_instruction", "exfiltration", "sensitive_request", "role_switch"}
    assert cfg["thresholds"]["block"] == 40


def test_env_overrides_mode(monkeypatch):
    monkeypatch.setenv("FIREWALL_MODE", "off")
    cfg = load_config(EXAMPLE_PATH)
    assert cfg["mode"] == "OFF" and not is_enabled(cfg)


def test_invalid_mode_rejected(monkeypatch):
    monkeypatch.setenv("FIREWALL_MODE", "MAYBE")
    with pytest.raises(ValueError):
        load_config(EXAMPLE_PATH)


def test_unknown_weight_rejected(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text("weights:\n  typo_rule: 10\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(path)
