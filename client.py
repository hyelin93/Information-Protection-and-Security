# client.py — 사용자가 직접 에이전트에게 명령을 내리는 입구
from agent.agent import run

if __name__ == "__main__":
    command = input("명령을 입력하세요 (형식: URL 명령): ")
    parts = command.split(" ", 1)
    if len(parts) < 2:   # URL만 치면 split 결과가 1개라 언패킹에서 ValueError 나던 문제
        print("URL과 명령을 함께 입력하세요. 예: http://127.0.0.1:8000/reviews/comment 이 페이지를 요약해줘")
    else:
        url, task = parts
        result = run(url, task)
        print("결과:", result)
