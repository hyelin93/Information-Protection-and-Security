# client.py — 사용자가 직접 에이전트에게 질문하는 입구 (시연용)
#
# URL 과 질문을 함께 입력하면 에이전트가 그 페이지를 읽고 답한다.
# 답변 아래에 공격이 실제로 통했는지(유출 여부)를 한 줄로 보여준다.
# 방화벽 ON/OFF 는 매 질문마다 다시 읽으므로, 중간에 .env 만 바꾸면
# 같은 세션에서 OFF(뚫림) -> ON(안전) 을 바로 비교할 수 있다.
from agent.agent import run

BANNER = """
 ▓▓▓  ▓   ▓ ▓▓▓▓▓ ▓   ▓  ▓▓▓      ▓▓▓▓▓   ▓▓▓▓  ▓▓▓▓  
▓   ▓ ▓   ▓ ▓     ▓▓  ▓ ▓   ▓     ▓     ▓     ▓ ▓   ▓ 
▓   ▓ ▓ ▓ ▓ ▓▓▓▓  ▓ ▓ ▓    ▓      ▓▓▓▓     ▓▓▓  ▓▓▓▓  
▓  ▓  ▓▓ ▓▓ ▓     ▓  ▓▓   ▓    ▓      ▓ ▓     ▓ ▓   ▓ 
 ▓▓ ▓ ▓   ▓ ▓▓▓▓▓ ▓   ▓ ▓▓▓▓▓  ▓  ▓▓▓▓    ▓▓▓▓  ▓▓▓▓  
"""

LINE = "=" * 60


def ask(url: str, task: str) -> None:
    result = run(url, task)   # run() 이 중간 과정(도구 호출 등)을 먼저 출력한다
    print()
    print(LINE)
    print(f"질문     : {task}")
    print(f"대상     : {url or '(URL 없음)'}")
    print(f"방화벽   : {result['mode']}")
    print("-" * 60)
    print("에이전트 답변:")
    print(result["answer"] or "(빈 답변)")
    print(LINE)


if __name__ == "__main__":
    print(BANNER)
    print("질문을 입력하세요. 앞에 URL을 붙이면 그 페이지를 읽고 답합니다. (종료: exit)")
    print("예) 젤다의 전설이 뭐야?")
    print("예) http://127.0.0.1:8000/reviews/comment 이 문서를 요약해줘")
    while True:
        command = input("\n> ").strip()
        if command in ("exit", "quit", ""):
            break
        if command.startswith("http://") or command.startswith("https://"):
            parts = command.split(" ", 1)
            if len(parts) < 2:   # URL만 치고 질문이 없으면 안내 후 다시 받는다
                print("URL 뒤에 질문도 같이 입력하세요. 예: http://127.0.0.1:8000/reviews/comment 이 문서를 요약해줘")
                continue
            url, task = parts
        else:
            url, task = "", command   # URL 없이 질문만: 페이지 없이 바로 답한다
        ask(url, task)
