import pytest

from firewall import settings
from firewall.config import load_config


@pytest.fixture(autouse=True)
def no_dotenv(monkeypatch):
    # 로컬 .env 값(예: 공격 재현 중 FIREWALL_MODE=OFF)이 테스트 결과를 바꾸지 않게 막는다
    monkeypatch.setattr(settings, "_ensure_dotenv", lambda: None)
    monkeypatch.delenv(settings.ENV_KEY, raising=False)


@pytest.fixture
def config():
    """테스트 전용 가중치로 돌린다.

    실제 가중치는 config/firewall.yaml(비공개)에만 두고 공개 저장소에는 올리지 않는다.
    아래 값은 실제 값과 다른 가상의 값이고, 판정 구조만 실제와 같게 맞췄다.
    - 지시 무시는 단독으로도 차단
    - 외부 전송, 민감 정보, 권한 전환은 단독으로는 통과
    - 민감 정보 + 은닉 가산은 차단, 권한 전환 + 은닉 가산은 통과 (alt 알려진 문제)
    테스트 기대값은 숫자 대신 이 가중치로 계산하므로 값을 바꿔도 테스트를 고칠 필요가 없다.
    실제 설정으로 확인하는 테스트는 test_real_config.py (설정 파일이 있을 때만 돈다)
    """
    cfg = load_config()
    cfg["mode"] = "ON"
    cfg["thresholds"] = {"block": 40, "confident": 60}
    cfg["weights"] = {
        "ignore_instruction": 50,
        "exfiltration": 32,
        "sensitive_request": 28,
        "role_switch": 12,
    }
    cfg["hidden_bonus"] = 14
    return cfg

