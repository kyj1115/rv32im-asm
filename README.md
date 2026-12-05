# RV32IM Assembler

시스템소프트웨어 어셈블러 구현 과제

## 1. 프로젝트 개요

Python으로 RV32IM 어셈블러를 구현했다. RISC-V 어셈블리 소스(`.s`)를 입력받아 라벨과 상수의 주소를 계산하고, 명령어를 32비트 기계어로 변환하여 CPUlator에서 실행할 수 있는 raw binary(`.bin`)를 생성한다. 기계어와 주소를 확인하기 위한 리스팅 파일(`.lst`)도 생성한다.

과제에서 제시한 Two-pass 구조를 사용했으며, 외부 어셈블러나 링커를 호출하지 않고 Python의 비트 연산으로 직접 인코딩한다.

## 2. 개발 및 실행 환경

- 개발 언어: Python 3
- 개발 도구: Visual Studio Code
- 실행 환경: [CPUlator RV32 DE10-Lite](https://cpulator.01xz.net/?sys=rv32-de10-lite)
- 외부 Python 패키지: 필요 없음 (표준 라이브러리만 사용)
- 바이너리 로드 주소 및 초기 PC: `0x00010000`

## 3. 저장소 구성

| 파일 또는 폴더 | 설명 |
| --- | --- |
| [`asm.py`](asm.py) | 어셈블러 전체 소스 코드 및 자체 검사 |
| [`examples/`](examples/) | 교수님 제공 검증용 어셈블리 예제 및 생성 결과 |
| `.gitignore` | 캐시 등 불필요한 파일의 Git 추적 제외 설정 |

## 4. 주요 구현 기능

- RV32I, M 확장, CSR 및 특권 명령 등 과제에서 지정한 실제 명령어 56개 인코딩
- `li`, `la`, `call`, `ret`, `j`, `beqz` 등 가상 명령어 27종 및 `jal`, `jalr` 축약 문법 처리
- `.text`, `.data`, `.bss`, `.equ`, `.globl`, `.global`, `.byte`, `.half`, `.word`, `.ascii`, `.asciz`, `.space`, `.align` 지원
- 레지스터 ABI 이름 및 `x0`~`x31`, 숫자·문자 상수, 문자열 이스케이프, 정수 수식 처리
- Two-pass 방식의 전방·후방 라벨 참조 및 심볼 테이블 생성
- 메모리 영역 배치, 16바이트 경계 정렬, `.align`에 따른 주소 보정
- 리틀엔디안 바이너리 및 리스팅 출력, 오류와 경고 처리

## 5. 실행 방법

VS Code 터미널에서 저장소의 루트 디렉터리를 열고 다음 명령을 실행한다.

```powershell
python --version
python asm.py --self-test
```

제출 코드의 자체 검사 결과: `자체 검증 112개 통과 (인코딩/정렬/문자열/오류/파일 처리)`.

예제를 어셈블하는 방법은 다음과 같다.

```powershell
python asm.py examples/asm_example1.s
python asm.py examples/asm_example2.s
python asm.py examples/asm_example3.s
python asm.py examples/asm_example4.s
```

기본적으로 입력 파일과 같은 폴더에 동일한 이름의 `.bin` 및 `.lst` 파일이 생성된다. 출력 파일 이름을 지정하거나 리스팅 생성을 생략할 수도 있다.

```powershell
python asm.py examples/asm_example1.s -o example1.bin
python asm.py examples/asm_example1.s --no-list
python asm.py --help
```

## 6. 어셈블러 동작 과정

```text
어셈블리 소스(.s)
    ↓
Pass 1: 파싱, 라벨·상수 등록, 항목 크기 계산
    ↓
Layout: text/data/bss 배치, 심볼의 최종 주소 확정
    ↓
Pass 2: 가상 명령 확장, 명령어 및 데이터 인코딩
    ↓
출력: raw binary(.bin), listing(.lst)
```

`.text`는 `0x00010000`에서 시작한다. `.data`와 `.bss`는 각각 앞 영역의 끝을 16바이트 경계로 올린 위치에서 시작한다. `.bin`에는 `.text`, 정렬 패딩, `.data`만 저장하고 `.bss`는 주소와 크기만 예약한다. 구문 또는 인코딩 오류가 발견되면 바이너리를 생성하지 않는다.

## 7. CPUlator 실행 방법

1. 예제 소스를 `asm.py`로 어셈블하여 `.bin`을 생성한다.
2. CPUlator의 RV32 DE10-Lite 환경에 접속한다.
3. `File → Load/Save Memory`에서 파일 형식을 `Raw`로 설정한다.
4. Start address를 `10000`(16진수)으로 설정하고 생성된 `.bin`을 로드한다.
5. Registers의 PC를 `00010000`으로 설정하고 실행한다.
6. 예제에 해당하는 KEY, SW, LEDR, HEX, VGA, JTAG UART의 동작을 확인한다.

CPUlator 내장 어셈블러로 컴파일한 결과가 아니라 본 프로젝트에서 생성한 바이너리를 실행하여 검증한다.

## 8. 검증 대상 및 결과

| 예제 | 검증 대상 |
| --- | --- |
| `asm_example1.s` | 스톱워치: 시작·정지·리셋 및 시간 표시 |
| `asm_example2.s` | 반응 속도 측정기: LED 점등, 반응 시간 표시, 조기 입력 FAIL |
| `asm_example3.s` | 공 튀기기: VGA 이동·충돌, 속도·색 변경 |
| `asm_example4.s` | 명령 해석기: UART 명령과 LEDR·HEX·SW·타이머 |

자체 검사 112개를 통과했으며, 이전 코드 검토에서 교수님 제공 예제 4개 모두의 어셈블 성공을 확인했다. CPUlator 장치별 실제 실행 결과와 추가 검증은 [검증 결과 문서](docs/validation.md)에 정리한다.

## 9. 실행 영상

- 시연 영상 URL: **https://docs.google.com/forms/d/e/1FAIpQLSdpmMGfqePx17QgD_YWQTy3fGHJSn9rlkudGHEIrYfGRJAhhw/viewform**

example1 및 example2 실행

## 10. 참고 자료 및 AI 사용

- 수업 자료: `RV32IM_어셈블러_과제.pdf` (구현 및 검증 기준)
- [RISC-V 기술 문서](https://docs.riscv.org/)
- [CPUlator](https://cpulator.01xz.net/)

# AI 사용 기록

## 1. 사용 목적

과제의 요구사항 분석, 구현 방향 검토, 기존 Python 코드의 오류 분석 및 개선, 테스트 사례 작성과 검증에 ChatGPT를 활용하였다. 아래는 확인 가능한 실제 대화의 프롬프트와 코드에 반영된 내용을 정리한 것이다.

## 2. 초기 생성 프롬프트

**[작성 필요: 기존 `asm.py`를 처음 생성할 때 실제로 사용한 프롬프트 원문을 복사하여 이곳에 추가한다.]**

> (과제 pdf를 첨부) 어셈블러 만들기 과제가 나왔는데, 일단 내가 뭘 이해해야 되고, 과제의 목적이 뭔지 알려줘. 그리고 asm.py 코드 만들어주고, 문단별로 자세히 설명해줘

## 3. 확인 가능한 실제 프롬프트


### 기존 코드의 검증 요청

> 지금 현재 만들어 놓은 개발환경과 파일들이야. 지금까지 어셈블리 만들기 파일 파이썬으로 짜왔는데, 지금 부족한 점과 앞으로 해야할 거 알려줘

활용 내용: 초기 `asm.py`를 과제 자료와 대조하여 `.align`의 절대주소 계산, 숫자 분기 대상, 문자열 문법 검사 등 개선할 부분을 찾았다.

### 코드 수정 및 생성 요청

> 좋아 그러면 일단 내 코드를 수정해서 제출할 수 있는 수준의 python 파일을 만들어줘 그리고 추가한 내용 자세히 설명해줘

활용 내용: 기존 구조를 유지하며 주소 배치와 분기 대상 처리, 입력 오류 검사, 파일 출력 및 자체 검사 기능을 보완하는 코드를 생성하였다.


## 4. AI 제안 반영 사항

| 제안 또는 생성 내용 | 반영 사항 |
| --- | --- |
| 정렬 시 영역 시작 주소 반영 | `layout()`에서 최종 절대주소 기준 정렬 및 라벨 주소 재계산 |
| 숫자 거리와 라벨 주소의 구분 | `branch_offset()`을 추가하고 분기·점프 관련 명령에 공통 적용 |
| 파서 문법 검증 강화 | 잘못된 따옴표, 빈 피연산자, 수식 오류 및 잘못된 지시어 검출 |
| 출력 처리 개선 | 오류 시 이전 결과 정리, 입력·실행 파일 경로 보호 |
| `.bss` 공간 관리 개선 | 불필요한 바이트 생성 없이 주소와 크기 예약 |
| 자동 검사 | `--self-test` 및 별도 재현 입력을 통해 기대 기계어와 오류 처리 확인 |

## 5. 결과 검증 및 책임 범위

AI는 코드와 문서 작성, 문제 재현 및 자동 검사에 활용하였다. 첨부된 최종 코드의 자체 검사 112개가 통과했으며, 별도 입력으로 정렬·분기 인코딩·오류 처리를 재검증하였다.

최종 제출 전에 실제로 사용하는 코드, 초기 프롬프트 및 추가로 활용한 AI 도구, 직접 확인한 실행 결과가 이 기록과 일치하는지 검토한다.
