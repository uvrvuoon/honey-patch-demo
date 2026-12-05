# results/ — 실행 결과 원본

`cases/`와 `experiments/`의 스크립트가 남긴 결과입니다. 파일마다 보고서용 표(`.md`)와 원자료(`.json`)가 한 쌍입니다.
실행 시각·OS·Python 버전·커밋은 각 `.md` 파일 맨 위에 있습니다.

| 결과 파일 | 만든 스크립트 (지금 경로) | 내용 | 실행 환경 | 보고서·반례 |
|---|---|---|---|---|
| `results.md` | `cases/fixed/test_cases.py` | 고정 사례 3종(정상·위반·경계) × 서버 ①②③ = 9/9 통과 | Windows | 고정 사례 |
| `xff_results_before.md` | `cases/extra/test_xff_cases.py` | XFF 위조·같은 IP·공격 직후. **C1 수정 전** 실행분 (X4-1 불일치) | macOS | C1, C3~C7 |
| `xff_results.md` | `cases/extra/test_xff_cases.py` | 같은 시험의 **C1 수정 후** 실행분 (X4-1 일치) | macOS | C1, C3~C7 |
| `xff_results_public_decoy.md` | `cases/extra/test_xff_cases.py --public-decoy` | 임시 가짜 `report.txt`를 둔 채 실행 → 오탐이 응답 내용까지 바꾸는지 | macOS | C5 |
| `repeat_restart_results.md` | `cases/extra/test_repeat_restart_cases.py` | 같은 공격 반복(R), 미끼 없는 파일 공격(M), 서버 ③ 재시작(RS) — 7/7 | Windows | 8절 "미끼 파일이 없는 경로" |
| `encoding_results.md` | `cases/extra/test_encoding_cases.py` | 표기 변형 10종, 서버 ③을 한 번만 띄운 기본 실행 (29/30, 시험 설계 문제) | Windows | 반례 아님 기록 |
| `encoding_results_fresh.md` | `cases/extra/test_encoding_cases.py --fresh` | 같은 사례를 사례마다 서버 ③을 새로 띄워 실행 (30/30) | Windows | C8 |
| `encoding_results_fresh_macos.md` | 위와 같음 (`--fresh`, macOS에서 실행) | macOS 실행분 (30/30) | macOS | C8 |
| `encoding_results_fresh_linux.md` | 위와 같음 (`--fresh`, Linux에서 실행) | Linux 실행분 (30/30) | WSL Ubuntu 22.04 | C8 |
| `before_after.md` | `cases/extra/before_after.py --with-fixed` | 고친 버그를 같은 입력으로 수정 전·후 재실행. C2는 Windows라 건너뜀 | Windows | C1 (파일 안에서는 X4), C2 (파일 안에서는 C1-②·③) |
| `before_after_macos.md` | `cases/extra/before_after.py --with-fixed --label macos` | 같은 재실행을 macOS에서. C2까지 수정 전 재현·수정 후 명세대로 확인 | macOS | C1 (파일 안에서는 X4), C2 (파일 안에서는 C1-②·③) |
| `timing_1_vs_3.md` | `experiments/timing_1_vs_3.py` | 실험 1: 같은 공격에 대한 ①과 ③의 응답 시간 (200회 × 3라운드, 번갈아 측정) | Windows | C9 |
| `bench_pre.md` | `experiments/bench.py` (13주차 당시 `tests/bench.py`) | 실험 2 **예비 측정**: 가짜 파일 수 10/100/1000개에 따른 ③ 응답 시간 (200회 × 3라운드) | Windows | 4절 실험 |
| `bench_main.md` | `experiments/bench.py --warmup-rounds 1 --rounds 6 --label main` | 실험 2 **본 측정** (200회 × 예열 1 + 5라운드). 콘솔 출력은 `bench_main_console.txt` | macOS | 4절 실험 |
| `log_cost_claude-linux.md` | `experiments/log_cost.py --label claude-linux` | 원인 확인 실험: 로그 쓰기만 끈 ③과 비교해 ③−① 지연 분해 | Linux | C9, 4절 |
| `analysis/` | `experiments/analyze_results.py` | 위 원자료로 만든 결과표(`analysis.md`)와 그래프(`fig1`~`fig4`) | — | 4절 |

## 읽을 때 주의할 점

- **반례 번호**: 결과 파일은 13주차 작업 중에 붙인 번호를 그대로 씁니다. 결과 파일의 **X4 = 보고서·README의 C1**(빈 XFF), 결과 파일의 **C1 = 보고서·README의 C2**(macOS 대소문자)입니다.
- **실행 명령의 경로**: 14주차 폴더 정리(`tests/` → `cases/`·`experiments/`·`results/`) 전에 만든 파일은 "실행 명령" 줄에 옛 경로(`python tests/...`)가 적혀 있습니다. 실행 당시 기록이라 고치지 않았습니다. 지금 경로는 위 표의 두 번째 칸입니다.
- **`<REPO>` 표시**: 표기 변형 사례 E5(절대 경로)의 입력값에는 원래 실행한 PC의 저장소 절대 경로가 들어 있었습니다. 경로에 PC 사용자 이름이 포함되어 있어, 그 앞부분을 `<REPO>`로 가렸습니다 (14주차 민감정보 점검). 실제로 서버에 보낸 값은 `<REPO>` 자리에 그 PC의 저장소 위치가 들어간 절대 경로입니다. 지금 스크립트는 저장할 때 자동으로 가립니다.
- 응답 시간(ms)은 PC 상태에 따라 실행마다 달라집니다. 같은 환경에서 다시 실행해도 숫자가 똑같이 나오지는 않으며, 비교는 같은 실행 안의 상대적인 차이로 합니다.
