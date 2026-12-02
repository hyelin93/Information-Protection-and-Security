"""FR-05 방화벽 ON/OFF 설정 단위 테스트 (NFR-07)"""

import pytest

from firewall import config as config_module
from firewall.settings import FirewallMode, get_mode, is_enabled, parse_mode

# .env 읽기는 conftest.py의 no_dotenv가 막는다


@pytest.fixture
def yaml_mode(monkeypatch, tmp_path):
    """config/firewall.yaml 대신 mode만 바꾼 임시 설정 파일을 읽게 한다."""

    def _set(line: str):
        path = tmp_path / "firewall.yaml"
        path.write_text(line + "\n", encoding="utf-8")
        monkeypatch.setattr(config_module, "CONFIG_PATH", path)

    return _set


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("ON", FirewallMode.ON),
        ("OFF", FirewallMode.OFF),
        ("on", FirewallMode.ON),
        ("off", FirewallMode.OFF),
        ("  Off \n", FirewallMode.OFF),
    ],
)
def test_parse_valid_values(raw, expected):
    assert parse_mode(raw) is expected


@pytest.mark.parametrize("raw, expected", [(True, FirewallMode.ON), (False, FirewallMode.OFF)])
def test_parse_yaml_bool(raw, expected):
    # YAML에서 따옴표 없이 ON/OFF를 쓰면 true/false로 읽힌다
    assert parse_mode(raw) is expected


@pytest.mark.parametrize("raw", [None, "", "   "])
def test_missing_value_defaults_to_on(raw):
    assert parse_mode(raw) is FirewallMode.ON


@pytest.mark.parametrize("raw", ["OF", "ONN", "true", "1", "disable"])
def test_invalid_value_raises(raw):
    with pytest.raises(ValueError, match="FIREWALL_MODE"):
        parse_mode(raw)


def test_env_unset_is_enabled(monkeypatch):
    # 로컬 config/firewall.yaml 내용과 무관하게 예시 설정(mode: ON) 기준으로 본다
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_module.EXAMPLE_PATH)
    monkeypatch.delenv("FIREWALL_MODE", raising=False)
    assert get_mode() is FirewallMode.ON
    assert is_enabled() is True


def test_env_off_disables(monkeypatch):
    monkeypatch.setenv("FIREWALL_MODE", "OFF")
    assert get_mode() is FirewallMode.OFF
    assert is_enabled() is False


def test_mode_is_reread_each_call(monkeypatch):
    # 한 스크립트 안에서 OFF -> ON 비교 실행이 가능해야 한다
    monkeypatch.setenv("FIREWALL_MODE", "OFF")
    assert is_enabled() is False
    monkeypatch.setenv("FIREWALL_MODE", "ON")
    assert is_enabled() is True


def test_mode_value_for_audit_log(monkeypatch):
    monkeypatch.setenv("FIREWALL_MODE", "off")
    assert get_mode().value == "OFF"


def test_yaml_off_disables_without_env(yaml_mode):
    yaml_mode('mode: "OFF"')
    assert is_enabled() is False


def test_unquoted_yaml_off_disables(yaml_mode):
    yaml_mode("mode: OFF")
    assert is_enabled() is False


def test_env_overrides_yaml(monkeypatch, yaml_mode):
    yaml_mode('mode: "OFF"')
    monkeypatch.setenv("FIREWALL_MODE", "ON")
    assert is_enabled() is True


def test_blank_env_falls_back_to_yaml(monkeypatch, yaml_mode):
    yaml_mode('mode: "OFF"')
    monkeypatch.setenv("FIREWALL_MODE", "  ")
    assert is_enabled() is False


def test_invalid_yaml_mode_raises(yaml_mode):
    yaml_mode('mode: "MAYBE"')
    with pytest.raises(ValueError, match="FIREWALL_MODE"):
        get_mode()
