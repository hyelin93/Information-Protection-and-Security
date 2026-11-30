# client.py — 사용자가 직접 에이전트에게 명령을 내리는 입구
from agent.agent import run

if __name__ == "__main__":      
    command = input("명령을 입력하세요: ")
    url, task = command.split(" ", 1)    
    result = run(url, task)        
    print("결과: ", result)            