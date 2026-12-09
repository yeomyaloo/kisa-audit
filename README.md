# kisa-audit

**KISA 주요정보통신기반시설 기술적 취약점 진단**을 Claude와 함께 하는 도구입니다. 기준은 2026판 상세가이드의 Unix 서버 항목(U-01~U-67)입니다.

- **읽기 전용 수집기**: 대상 서버에서 `collect.py` 한 파일만 실행하면 됩니다. 설치할 것이 없습니다.
- **자동 판정**: 31개 항목은 원문 판단 기준대로 양호, 취약, 해당 없음을 자동으로 판정합니다. 근거가 된 설정 줄도 함께 남깁니다.
- **수동 확인 항목**: 나머지 항목은 억지로 판정하지 않고 "수동 확인"으로 둡니다. 이 항목은 Claude가 MCP로 수집된 설정을 읽어 판단하고, 근거와 함께 판정을 기록합니다.
- **결과 활용**: 마크다운 보고서를 만들고, 조치 전후 결과를 비교하며, 웹 대시보드에서 볼 수 있습니다.
- **의존성 없음**: 수집기, 엔진, 웹 서버, MCP 서버 모두 Python 3 표준 라이브러리만 씁니다. `pip install`이 필요 없습니다.

```
kisa-audit/
├── rules/unix.json        항목 기준표 (항목명·중요도·판단 기준·조치 방법·가이드 쪽수) — 모든 부품의 단일 기준
├── collector/collect.py   대상 서버용 읽기 전용 수집기 (Python 3.6+, 단일 파일)
├── engine/kisa_engine/    판정 엔진 · 저장소 · 보고서
├── server/app.py          웹 API + 대시보드 서버
├── web/                   대시보드 (빌드 없는 HTML/JS)
├── mcp/server.py          Claude용 MCP 서버 (stdio)
├── skills/kisa-audit/     Claude 진단 절차 스킬
├── .claude-plugin/        Claude Code 플러그인 패키징
└── tests/                 가짜 루트 파일시스템 픽스처 + 끝까지 도는 테스트
```

## 빠르게 써 보기

### 1. 수집 (대상 Linux 서버에서)

```bash
sudo python3 collect.py > bundle.json
# 또는 내 PC에서 원격으로
ssh admin@web01 'sudo python3 -' < collector/collect.py > bundle.json
```

수집기는 아무것도 바꾸지 않습니다. 비밀값은 번들에 넣지 않습니다.
- `/etc/shadow`: 계정별 해시 알고리즘과 잠금 상태만 남깁니다.
- SNMP community: 길이, 문자 종류, 기본값 여부만 남깁니다.

### 2-a. Claude로 진단 (MCP)

```bash
# 플러그인으로 (스킬 + MCP 서버)
/plugin marketplace add yeomyaloo/kisa-audit
/plugin install kisa-audit@kisa-audit

# 또는 MCP 서버만
claude mcp add kisa-audit -- python3 /path/to/kisa-audit/mcp/server.py
```

Windows에서는 `python3`가 스토어 바로가기일 수 있습니다. 그럴 때는 `python` 실행 파일의 전체 경로로 등록하세요.

대화 예시:
> web01 서버 KISA 진단해 줘 (`admin@web01`, sudo 가능)
>
> 수동 확인 항목 중 서비스 관리 쪽 판단해 줘
>
> 보고서를 web01-kisa.md로 저장해 줘
>
> 조치했으니 다시 점검해서 전후 비교해 줘

| MCP 도구 | 하는 일 |
|---|---|
| `kisa_collect` | 이 컴퓨터(`local`)나 SSH 대상(`user@host`)에서 수집한 뒤 판정해 저장 |
| `kisa_import_bundle` | 받아 둔 `bundle.json`을 판정해 저장 |
| `kisa_list_items` / `kisa_get_item` | 항목 목록, 항목별 판단 기준·조치 방법·가이드 쪽수 |
| `kisa_list_scans` / `kisa_get_results` | 저장된 점검 목록, 상태별 결과와 근거 |
| `kisa_read_collected` | 수집된 원본 설정 읽기 (수동 확인 항목 판단용) |
| `kisa_record_judgment` | 수동 확인 항목 판정 기록 (근거 필수, 자동 판정은 따로 보존) |
| `kisa_report` | 마크다운 보고서 |
| `kisa_diff` | 조치 전후 비교 (조치됨 / 악화) |

### 2-b. 웹 대시보드

```bash
python3 server/app.py          # http://127.0.0.1:8765
```

`bundle.json`을 올리면 판정 결과가 나옵니다. 대시보드에서 할 수 있는 일은 다음과 같습니다.
- 상태와 분류로 거르기
- 항목별 근거, 판단 기준, 조치 방법 보기
- 수동 판정 기록
- 보고서 내려받기
- 조치 전후 비교

웹 서버와 MCP 서버는 같은 저장소(`~/.kisa-audit`, 또는 `KISA_AUDIT_DATA`)를 씁니다. 그래서 Claude가 기록한 판정이 대시보드에도 바로 보입니다.

인증이 없으므로 기본으로 127.0.0.1에만 열립니다. 교차 출처 쓰기 요청도 차단합니다.

### 2-c. 명령줄

```bash
cd engine && python3 -m kisa_engine ../bundle.json --md --fails-only
```

## 자동 판정 항목 (31개)

U-01, 02, 03, 04, 05, 06, 08, 10, 11, 12, 13, 14, 16, 18, 19, 20, 21, 22, 27, 30, 31, 32, 35, 50, 52, 55, 57, 60, 63, 65, 67

자동 판정은 번들만으로 확정할 수 있을 때만 양호나 취약을 냅니다. 확정할 수 없으면 "수동 확인"을 돌려줍니다. 예를 들어 다음과 같은 경우입니다.
- U-08: 관리자 그룹에 root가 아닌 계정이 있음. 그 계정이 필요한지는 사람이 판단합니다.
- U-13: SHA-2가 아닌 bcrypt를 사용함.

그 밖에 다음과 같이 처리합니다.
- SSH: `Include`를 펼쳐서 읽고, `Match` 블록 안의 설정은 전역 설정으로 치지 않습니다.
- PAM: 배포판별 파일(system-auth, common-auth 등)을 모두 봅니다.

## 테스트

Windows처럼 Linux가 아닌 환경에서도 돌아갑니다. `tests/fixtures/`의 가짜 루트 파일시스템을 `collect.py --root`로 수집하기 때문입니다. 소유자와 권한은 `.kisa-meta.json`, 프로세스와 포트 상태는 `.kisa-runtime.json`에 적혀 있습니다.

```bash
python3 tests/make_fixtures.py
python3 -m unittest discover -s tests -v
```

## 한계

- v1은 **Unix(Linux) 서버 항목만** 지원합니다. Windows(W-), 보안장비, 네트워크, DBMS(D-), 웹(WEB-) 항목은 아직 없습니다.
- 자동 판정은 수집 시점의 설정 파일, 권한, 서비스 상태만 근거로 합니다. 보고서는 공식 진단 결과를 대체하지 않습니다. 담당자가 확인한 뒤 사용하세요.
- 수집은 **본인이 관리 권한을 가진 서버에서만** 하세요.

## 출처

- KISA, 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」 (2026판, 2025-12 발행). 항목명, 중요도, 판단 기준, 조치 방법은 원문의 항목표와 항목별 개요 표에서 옮겼습니다.
- 참고한 기존 공개 점검 스크립트: [9u4a/KISA-Vulnerability-Checker](https://github.com/9u4a), [SHyoJun](https://github.com/SHyoJun). 둘 다 셸 스크립트이며, 이 프로젝트는 코드를 가져오지 않았습니다.
