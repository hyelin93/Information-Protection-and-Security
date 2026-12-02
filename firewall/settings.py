"""방화벽 ON/OFF 설정 (FR-05)

에이전트가 페이지를 LLM에 넘기기 전에 inspect()를 거칠지 정한다.
값을 정하는 곳은 두 군데이고 위에 있을수록 우선한다.

    1. 환경변수 FIREWALL_MODE (저장소 루트의 .env에 적어두면 읽어온다)
    2. config/firewall.yaml의 mode (없으면 firewall.example.yaml)

    FIREWALL_MODE=ON    # inspect()를 거친다 (기본값)
    FIREWALL_MODE=OFF   # 페이지를 그대로 LLM에 넘긴다 (공격 재현용)

실제 판정은 firewall.config.load_config()가 하고, 이 모듈은 값 해석(parse_mode)과
에이전트가 인자 없이 부를 수 있는 is_enabled()를 맡는다.
감사 로그의 mode 필드(FR-11)도 같은 load_config() 결과를 쓰므로 두 값이 어긋나지 않는다.

호출부(에이전트) 사용 예:

    from firewall.settings import is_enabled

    if is_enabled():
        result = inspect(html, source)
        text = result.safe_text
    else:
        text = page_text  # 검사 없이 그대로

규칙
- 대소문자와 앞뒤 공백은 무시한다 (" off " -> OFF)
- 값이 없거나 비어 있으면 ON. 설정을 깜빡해도 방화벽이 꺼지지 않게 한다
- ON/OFF가 아닌 값은 ValueError. 오타("OF", "ONN")를 조용히 넘기면
  시연 때 켜진 줄 알았는데 꺼져 있는 상황이 생기므로 바로 알린다
- YAML에서 따옴표 없이 ON/OFF를 쓰면 true/false로 읽히므로 이것도 ON/OFF로 받는다
- 호출할 때마다 다시 읽는다. 한 스크립트 안에서
  OFF로 돌리고 ON으로 다시 돌리는 비교 실행이 가능하다
"""

from enum import Enum

from dotenv import load_dotenv

ENV_KEY = "FIREWALL_MODE"


class FirewallMode(str, Enum):
    ON = "ON"
    OFF = "OFF"


DEFAULT_MODE = FirewallMode.ON

_dotenv_loaded = False


def _ensure_dotenv() -> None:
    """.env를 한 번만 읽는다. 이미 설정된 환경변수는 덮어쓰지 않는다."""
    global _dotenv_loaded
    if not _dotenv_loaded:
        load_dotenv(override=False)
        _dotenv_loaded = True


def parse_mode(raw: "str | bool | None") -> FirewallMode:
    """값을 FirewallMode로 바꾼다. 비어 있으면 기본값(ON)."""
    if isinstance(raw, bool):  # YAML의 따옴표 없는 ON/OFF
        return FirewallMode.ON if raw else FirewallMode.OFF
    if raw is None or str(raw).strip() == "":
        return DEFAULT_MODE
    try:
        return FirewallMode(str(raw).strip().upper())
    except ValueError:
        raise ValueError(
            f"{ENV_KEY} 값은 ON 또는 OFF여야 합니다. 현재 값: {raw!r}"
        ) from None


def get_mode() -> FirewallMode:
    """현재 방화벽 모드. 환경변수가 설정 파일보다 우선한다."""
    from .config import load_config  # config가 이 모듈을 import하므로 여기서 불러온다

    return FirewallMode(load_config()["mode"])


def is_enabled() -> bool:
    """에이전트가 inspect()를 거쳐야 하면 True."""
    return get_mode() is FirewallMode.ON
