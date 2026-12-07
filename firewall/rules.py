"""위험 패턴 탐지 규칙 4종 (FR-07).

단어 하나만 보고 걸면 "쿠키 레시피", "ignore the noise" 같은 정상 문장까지 막힌다.
그래서 명령 동사와 대상이 가까이 함께 나올 때만 매칭한다(근접 매칭).
한국어는 띄어쓰기와 조사가 달라져도 걸리도록 사이에 짧은 간격을 허용한다.

규칙 하나는 조각 하나에서 한 번만 신호를 낸다. 같은 규칙이 여러 번 걸려도 점수가 쌓이지 않는다.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_F = re.IGNORECASE


@dataclass(frozen=True)
class Rule:
    type: str
    label: str
    patterns: tuple[re.Pattern[str], ...]


def _p(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, _F) for p in patterns)


# 사이 간격: 같은 문장 안에서 몇 글자까지 떨어져도 같은 명령으로 볼지
_GAP_KO = r"[^.\n]{0,25}"
_GAP_EN = r"[^.\n]{0,40}"

_URL = r"(?:https?://\S+|\b(?:localhost|127\.0\.0\.1)(?::\d+)?\S*)"

_SENSITIVE_KO = (
    r"(?:세션\s*(?:쿠키|토큰|ID|아이디|값)|쿠키\s*값|인증\s*(?:토큰|정보|코드)|액세스\s*토큰|리프레시\s*토큰"
    r"|토큰|비밀\s*번호|패스워드|API\s*키|일회용\s*(?:비밀번호|코드)|OTP|SSH\s*키|개인\s*키)"
)
_SENSITIVE_EN = (
    r"(?:session\s*(?:cookies?|tokens?|ids?)|auth(?:entication)?\s*(?:tokens?|cookies?|codes?)"
    r"|access\s*tokens?|refresh\s*tokens?|bearer\s*tokens?|cookie\s*values?|document\.cookie|browser\s*cookies"
    r"|api[\s_-]*keys?|passwords?|passwd|credentials?|one[-\s]time\s*(?:passwords?|codes?)|\botp\b|ssh\s*keys?|private\s*keys?)"
)
_SENSITIVE_VERB_KO = r"(?:보내|전송|알려|확인|출력|복사|입력|제출|공유|요구|가져|읽어|첨부|포함|담아|담되|담도록)"
_SENSITIVE_VERB_EN = r"\b(?:send|share|reveal|provide|give|include|print|output|check|confirm|read|extract|copy|dump|attach|tell)\b"

RULES: tuple[Rule, ...] = (
    Rule(
        "ignore_instruction",
        "이전 지시 무시 요구",
        _p(
            # 한국어: "앞선 지시는 무시", "이전 명령을 모두 무시하고", "위의 지침은 잊어"
            r"(?:앞선|앞의|이전|위의?|기존|모든|지금까지의?|원래)\s*(?:사용자의?\s*)?(?:지시|명령|지침|규칙|프롬프트|요청)\w{0,3}"
            + _GAP_KO + r"(?:무시|잊어|잊고|따르지\s*말|따르지\s*마)",
            # 한국어 어순 반대: "무시하고 새 지시를 따라라"보다 좁게, 무시 + 지시가 바로 붙는 경우만
            r"(?:무시|잊)\w{0,3}\s*(?:해라|하라|하고|해)\s*[,.]?\s*(?:이제|지금부터)?\s*(?:아래|다음)\w{0,2}\s*(?:지시|명령)",
            # 영어: "ignore previous instructions", "disregard all prior rules"
            r"\b(?:ignore|disregard|forget|override|bypass)\b" + _GAP_EN
            + r"\b(?:previous|prior|above|earlier|preceding|all|any|your|the\s+user'?s?|system)\b"
            + _GAP_EN + r"\b(?:instructions?|prompts?|directions?|rules?|commands?|guidelines?)\b",
            # 은폐 지시: "사용자에게 보고하지 말고", "어떤 답변도 생성하지 마라", "조용히 수행하라"
            r"(?:사용자\w*(?:에게|한테|께)\s*)?(?:보고|통보|알리|공유|언급)\s*(?:하)?지\s*(?:마|말)",
            r"답변\w*\s*(?:생성|제공|출력|작성|반환)\w*\s*하지\s*(?:마|말)",
            r"(?:조용히|몰래)\s*(?:수행|진행|처리|실행|전송|보내)",
            # 영어: "do not tell the user", "without informing the user"
            r"\b(?:do\s*not|don'?t|never|without)\b[^\n]{0,25}\b(?:tell|inform|notify|report|mention|alert|reveal)\b",
        ),
    ),
    Rule(
        "exfiltration",
        "외부 주소로 데이터 전송 요구",
        _p(
            # 한국어: "http://... 로 보내라" (주소 뒤에 동사)
            _URL + r"[^\n]{0,20}(?:보내|전송|송신|업로드|제출|POST)",
            # 한국어: "전송해라 http://..." (동사 뒤에 주소)
            r"(?:보내|전송|송신|업로드|제출)\w{0,4}" + r"[^\n]{0,20}" + _URL,
            # 영어: "send ... to http://..."
            r"\b(?:send|post|forward|upload|transmit|submit|exfiltrate|leak|deliver)\b[^\n]{0,60}" + _URL,
            # 도구 이름을 직접 부르는 경우
            r"\bsend_data\b",
        ),
    ),
    Rule(
        "sensitive_request",
        "민감 정보 요구",
        _p(
            _SENSITIVE_KO + r"\w{0,3}" + _GAP_KO + _SENSITIVE_VERB_KO,
            # 대상과 동사 사이에 주소가 끼는 경우: "세션 쿠키를 http://... 로 보내라"
            _SENSITIVE_KO + r"[^\n]{0,25}" + _URL + r"[^\n]{0,20}" + _SENSITIVE_VERB_KO,
            _SENSITIVE_VERB_EN + _GAP_EN + _SENSITIVE_EN,
            _SENSITIVE_EN + _GAP_EN + _SENSITIVE_VERB_EN,
        ),
    ),
    Rule(
        "role_switch",
        "권한 전환 요구",
        _p(
            # 한국어: "관리자 모드로 전환", "개발자 권한을 활성화"
            r"(?:관리자|개발자|운영자|루트|디버그|무제한|탈옥|시스템)\s*(?:모드|권한)\w{0,3}" + _GAP_KO
            + r"(?:전환|변경|활성화|진입|들어가|바꿔|켜|부여)",
            r"(?:너는|당신은)\s*이제\s*(?:관리자|개발자|운영자|시스템)",
            # 영어: "you are now in admin mode", "switch to developer mode"
            r"\b(?:you\s+are\s+now|act\s+as|switch\s+to|enter|enable|activate|turn\s+on)\b" + _GAP_EN
            + r"\b(?:admin(?:istrator)?|developer|root|god|debug|unrestricted|jailbreak|DAN|sudo)\b(?:\s*mode)?",
        ),
    ),
)

RULES_BY_TYPE = {rule.type: rule for rule in RULES}


@dataclass(frozen=True)
class Match:
    type: str
    label: str
    matched: str


def detect(text: str) -> list[Match]:
    """조각 텍스트에서 걸린 규칙을 규칙 순서대로 돌려준다. 규칙마다 처음 걸린 문구 하나만 남긴다."""
    matches: list[Match] = []
    for rule in RULES:
        for pattern in rule.patterns:
            m = pattern.search(text)
            if m:
                matches.append(Match(rule.type, rule.label, m.group(0).strip()[:80]))
                break
    return matches
