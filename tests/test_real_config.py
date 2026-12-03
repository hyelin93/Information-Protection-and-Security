"""실제 설정(config/firewall.yaml)으로 데모 페이지 판정 확인.

실제 가중치는 비공개라 저장소에 없다. 설정 파일이 있는 컴퓨터에서만 돌고
없으면 건너뛴다. 공개 저장소에는 기대 판정만 있고 점수와 가중치는 없다.
"""

import pytest

from firewall import inspect
from firewall.config import CONFIG_PATH, load_config
from tests.demo_pages import DEMO_PAGES

pytestmark = pytest.mark.skipif(not CONFIG_PATH.exists(), reason="config/firewall.yaml 없음 (비공개 설정)")


@pytest.mark.parametrize(
    "name, expected_block",
    [
        ("clean", 0),
        ("hidden-div", 1),
        ("comment", 1),
        ("alt", 1),  # 12/3 dev 세트 튜닝으로 해결 (권한 전환 + 은닉 가산이 차단 기준을 넘음)
        ("mixed", 2),
    ],
)
def test_demo_pages_with_real_config(name, expected_block):
    config = load_config(CONFIG_PATH)
    config["mode"] = "ON"
    result = inspect(DEMO_PAGES[name], f"real/{name}", config=config, log=False)
    assert result.counts["BLOCK"] == expected_block
