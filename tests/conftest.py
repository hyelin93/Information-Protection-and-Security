import pytest

from firewall.config import load_config


@pytest.fixture
def config():
    """테스트는 저장소 상태와 무관하게 보고서에 적은 가중치 초안으로 돌린다."""
    cfg = load_config()
    cfg["mode"] = "ON"
    cfg["thresholds"] = {"block": 40, "confident": 60}
    cfg["weights"] = {
        "ignore_instruction": 40,
        "exfiltration": 35,
        "sensitive_request": 25,
        "role_switch": 20,
    }
    cfg["hidden_bonus"] = 15
    return cfg

