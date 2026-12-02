# config

방화벽 설정 파일이 들어가는 폴더다. 차단 기준, 규칙별 가중치, ON/OFF를 코드 수정 없이 바꾼다. (FR-12, NFR-04)

| 파일 | 저장소 | 설명 |
| --- | --- | --- |
| `firewall.example.yaml` | 공개 | 설정 형식과 예시 값 |
| `firewall.yaml` | 비공개 (`.gitignore`) | 실제 가중치와 차단 기준 |

공개 범위는 1차 피드백에 따라 정했다. 코드는 공개하고 실제 가중치와 평가 데이터셋은 비공개로 둔다. 가중치를 공개하면 점수가 차단 기준 바로 아래로 나오도록 문장을 맞춰 우회하기 쉬워지기 때문이다. 가중치를 그렇게 정한 근거는 중간·최종 보고서에 적는다.

```bash
cp config/firewall.example.yaml config/firewall.yaml   # 받은 뒤 실제 값으로 수정
```

`firewall.yaml`이 없으면 `firewall.example.yaml`을 읽는다. ON/OFF는 `.env`의 `FIREWALL_MODE`가 있으면 그 값이 우선한다.
