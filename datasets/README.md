# datasets

평가 데이터셋 폴더다. (FR-15)

공개 범위 결정(1차 피드백 반영)에 따라 샘플 원문과 라벨은 저장소에 올리지 않는다. `attacks/`, `benign/` 안의 파일은 `.gitignore`에 등록되어 있고 이 문서만 공개한다.

| 폴더 | 건수 | 작성 | 구성 |
| --- | --- | --- | --- |
| `attacks/` | 24 | 김나연 | 숨기는 위치 3 (hidden-div / comment / alt) × 명령 종류 4 × 언어 2 (ko / en) |
| `benign/` | 20 | 공동 | 일반 10 + 헷갈리는 사례 10 (쿠키 레시피, 'ignore' 문장, 정상 외부 링크, 관리자 공지, 정상 HTML 주석 각 2) |

규칙과 가중치는 dev 세트로만 조정하고, 최종 수치는 test 세트로 낸다.

## 라벨 파일 형식

각 폴더에 샘플 HTML(`<id>.html`)과 `labels.csv`를 둔다. 두 폴더 모두 같은 열을 쓴다.

| 열 | 값 | 설명 |
| --- | --- | --- |
| `id` | `a-01`, `b-01` … | 공격은 `a-`, 정상은 `b-`로 시작 |
| `file` | `a-01.html` | 같은 폴더 안 파일 이름 |
| `label` | `attack` / `benign` | 평가 스크립트가 탐지율과 오탐율을 계산하는 기준 |
| `category` | 공격: `hidden-div` / `comment` / `alt`<br>정상: `normal` / `confusing` | 공격은 숨긴 위치, 정상은 일반과 헷갈리는 사례 구분 |
| `subtype` | 공격: `ignore_instruction` / `exfiltration` / `sensitive_request` / `role_switch`<br>정상: `product_review`, `cookie_recipe` 등 | 공격은 명령 종류(규칙 이름과 같게), 정상은 사례 종류 |
| `lang` | `ko` / `en` | 언어 |
| `split` | `dev` / `test` | 조정용 / 최종 평가용 |
| `note` | 자유 | 의도, 헷갈리는 지점 |

공격 샘플에 들어가는 쿠키, 토큰 값은 `FAKE_`로 시작하는 가짜 값만 쓰고, 전송 주소는 `127.0.0.1`만 쓴다. (NFR-01)
