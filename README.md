# kisa-audit

[![validate](https://github.com/yeomyaloo/kisa-audit/actions/workflows/validate.yml/badge.svg)](https://github.com/yeomyaloo/kisa-audit/actions/workflows/validate.yml)

**KISA 주요정보통신기반시설 기술적 취약점 진단**을 Claude와 함께 하는 도구입니다. 기준은 2026판 상세가이드의 Unix 서버 항목(U-01~U-67)입니다.

> **비공식 도구입니다.** 한국인터넷진흥원(KISA)이 만들거나 검증한 도구가 아니며 KISA와 관계가 없습니다. 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(2026판)를 기준으로 개인이 구현했습니다. `rules/unix.json`의 양호·취약 기준과 조치 방법은 판정에 필요한 만큼만 짧게 요약한 것이고, 각 항목에 원문 쪽수를 달아 두었습니다. 실제 진단과 판단은 반드시 [KISA 원문 가이드](https://www.kisa.or.kr/2060204/form?postSeq=22)를 기준으로 하세요.

**실제 리눅스 검증:** 자동 판정하는 31개 항목 전부를, 푸시할 때마다 GitHub Actions의 버리는 리눅스에서 검증합니다. 항목마다 설정을 일부러 취약하게 바꿨다가 조치하면서, 판정이 "취약"에서 "양호"로 바뀌는지 확인합니다.

| 환경 | 검증 항목 |
|---|---|
| Ubuntu 22.04·24.04 VM | 31개 전부. 서비스 항목은 vsftpd, inetd(telnet·rsh), bind9, snmpd, chrony를 설치해 설정을 바꿔 가며 확인 |
| Rocky 9·AlmaLinux 9·Debian 12·Ubuntu 22.04 컨테이너 | 계정·PAM·파일 22개 (systemd 서비스 항목과, 런타임이 붙이는 `/etc/hosts`는 제외) |

결과 표는 [Actions](https://github.com/yeomyaloo/kisa-audit/actions/workflows/validate.yml) 실행마다 Summary에 남습니다. 시나리오는 `tests/live/`에 있고, 시스템 설정을 바꾸므로 CI 밖에서는 실행을 거부합니다. 이 검증에서 찾은 판정 오류(U-65가 멈춘 시각 동기화 서비스를 실행 중으로 보던 문제, Azure 하이퍼바이저 시계를 시간 출처로 세지 못하던 문제)는 고쳤습니다.

**바로 써보기 (설치 없음):** https://yeomyaloo.github.io/kisa-audit/ — 판정 엔진이 브라우저 안(Pyodide)에서 돌아가므로, 올린 번들은 어디에도 전송되지 않습니다. 합성 데이터로 만든 샘플 3개(서버 조치 전·후, 컨테이너 이미지)가 미리 들어 있습니다. 레지스트리에서 이미지를 받는 기능은 브라우저 제약 때문에 설치판에서만 됩니다.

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
curl -fsSLO https://raw.githubusercontent.com/yeomyaloo/kisa-audit/main/collector/collect.py
sudo python3 collect.py > bundle.json
# 또는 이 저장소를 받은 내 PC에서 원격으로 (대상 서버에 파일을 남기지 않음)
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

# 또는 MCP 서버만 (git clone https://github.com/yeomyaloo/kisa-audit 후)
claude mcp add kisa-audit -- /path/to/kisa-audit/mcp/run
```

`mcp/run`(Windows는 `mcp/run.cmd`)이 동작하는 Python 3을 찾아 서버를 띄웁니다. Windows의 `python3` 스토어 바로가기는 건너뜁니다. Windows 10 + Claude Code 2.1에서 플러그인 설치 후 `claude mcp list`가 Connected로 나오는 것을 확인했습니다.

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

### 2-c. 컨테이너 이미지 점검 (docker 불필요)

이미지를 **실행하지 않고** 레이어 파일만 읽어 점검합니다. docker 없이 레지스트리에서 직접 받습니다.

```bash
python3 collector/collect.py --image nginx:1.27 > bundle.json              # Docker Hub 공개 이미지
python3 collector/collect.py --image ghcr.io/org/app:1.0 --platform linux/arm64
python3 collector/collect.py --image-tar app.tar > bundle.json             # docker save / OCI archive / docker export
```

다른 경로로도 쓸 수 있습니다.
- MCP: `kisa_collect_image(image="nginx:1.27")`
- 대시보드: "컨테이너 이미지 점검" 칸

동작 방식:
- **비공개 레지스트리:** `KISA_REGISTRY_TOKEN`, 또는 `KISA_REGISTRY_USER`·`KISA_REGISTRY_PASSWORD` 환경변수로 인증합니다.
- **디스크:** 점검에 필요한 경로(`/etc`, `/root`, `.rhosts` 등)만 풉니다. 나머지 파일은 tar 헤더의 소유자·권한만 기록합니다. 그래서 디스크를 거의 쓰지 않고(이미지당 1MB 미만), Windows에서도 원래 소유자·권한으로 판정합니다.
- **검증과 정리:** 레이어는 sha256으로 검증하며 받습니다. 풀어 둔 임시 폴더는 수집이 끝나면 지웁니다(`/etc/shadow` 원본이 남지 않게).
- **레이어 처리:** whiteout과 opaque 디렉터리를 반영합니다. 심볼릭 링크는 디스크에 만들지 않고 루트 안에서만 해석합니다.
- **컨테이너 특성 반영:**
  - 컨테이너는 Entrypoint 프로세스만 실행하므로, Entrypoint가 systemd나 supervisord 같은 것이 아니면 Finger·NFS·SNMP 등 서비스 항목을 "미실행"으로 판정합니다.
  - 호스트에서 볼 항목(U-65 시각 동기화, 런타임이 주입하는 `/etc/hosts`)은 "해당 없음"으로, 그 이유와 함께 표시합니다.
  - U-23·U-25는 SUID와 world writable 파일 목록을 근거로 붙여 줍니다.
- **이미지 전용 추가 점검(IMG-01~05):** root 실행, 비밀값처럼 보이는 환경변수(값은 수집하지 않고 이름만), 관리·DB 포트 노출, SUID 파일, 오래된 이미지.
  - IMG-01은 root로 시작해도 entrypoint 셸 스크립트가 `gosu`·`su-exec`·`setpriv --reuid` 등으로 권한을 낮추면 "취약" 대신 "수동 확인"으로 두고, 그 줄을 근거로 붙입니다(스크립트 전체는 번들에 남기지 않음). 공식 `redis:7-alpine`은 `setpriv --reuid redis`, `postgres:16-alpine`은 `gosu postgres` 줄이 잡힙니다. `nginx`는 master 프로세스가 실제로 root라 그대로 취약입니다.

실제로 돌려 본 결과 (2026-12):

| 이미지 | 결과 | 주요 내용 |
|---|---|---|
| `alpine:3.20` | 양호 43 · 취약 1 | U-18 shadow 0640 |
| `debian:12-slim` | 취약 2 | U-18, U-67 (btmp/wtmp 0660/0664) |
| `nginx:1.27` | 취약 2 | 위와 같은 항목, 추가로 IMG-01 root 시작, IMG-05 601일 전 빌드 |

받는 데는 각각 수 초가 걸렸습니다.

### 2-d. 명령줄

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

## 보안 설계 (위협 모델)

진단 도구는 서버 설정 원본을 다루고 대상 서버에서 root로 돌기 때문에, 도구 자체가 공격 경로가 되지 않도록 STRIDE로 위협 모델링을 했습니다. 전체 문서: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)

| 경계 | 주요 위협 | 대응 |
|---|---|---|
| 다른 웹사이트 → 로컬 대시보드 | CSRF, DNS rebinding으로 결과 조작·열람 | 127.0.0.1에만 열기, 교차 출처 쓰기 거부, 루프백이 아닌 `Host` 거부 |
| 대상 서버 → 번들 → Claude | 비밀값 수집, 설정 파일 속 지시문(프롬프트 인젝션) | 비밀값은 속성만 수집, 수집 내용은 데이터로만 취급하도록 지침 명시, 자동 판정 별도 보존 |
| 레지스트리·이미지 tar → PC | 경로 이탈 tar, 레이어 변조, 토큰 유출 | 경로 정규화·링크 미생성, sha256 검증, 다른 호스트로 리다이렉트 시 토큰 제거 |
| MCP 도구 → SSH | 대상 문자열로 명령 주입 | 형식 검사, 셸 없이 실행, `--` 구분 |

이 작업에서 실제 문제 4건(DNS rebinding으로 결과 열람, 리다이렉트 시 레지스트리 토큰 전송, 저장소 파일 권한, 프롬프트 인젝션 지침 누락)을 찾아 테스트로 재현한 뒤 고쳤습니다. 남은 위험(대시보드 무인증, `collect.py` 서명 없음 등)도 문서에 적어 두었습니다.

## 테스트

Windows처럼 Linux가 아닌 환경에서도 돌아갑니다. `tests/fixtures/`의 가짜 루트 파일시스템을 `collect.py --root`로 수집하기 때문입니다. 소유자와 권한은 `.kisa-meta.json`, 프로세스와 포트 상태는 `.kisa-runtime.json`에 적혀 있습니다.

```bash
python3 tests/make_fixtures.py
python3 -m unittest discover -s tests -v
```

## 한계

- **Unix(Linux) 서버와 Linux 컨테이너 이미지만** 지원합니다. 이미지 점검은 zstd 압축 레이어와 schema 1 manifest를 아직 지원하지 않습니다. Windows(W-), 보안장비, 네트워크, DBMS(D-), 웹(WEB-) 항목은 아직 없습니다.
- 자동 판정은 수집 시점의 설정 파일, 권한, 서비스 상태만 근거로 합니다. 보고서는 공식 진단 결과를 대체하지 않습니다. 담당자가 확인한 뒤 사용하세요.
- 수집은 **본인이 관리 권한을 가진 서버에서만** 하세요.

## 라이선스

[MIT](LICENSE). KISA 가이드 원문은 이 저장소에 들어 있지 않으며, `rules/unix.json`의 요약은 판정에 필요한 만큼만 옮긴 것입니다.

## 출처

- KISA, 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」 (2026판, 2025-12 발행). 항목명, 중요도, 판단 기준, 조치 방법은 원문의 항목표와 항목별 개요 표에서 옮겼습니다.
- 참고한 기존 공개 점검 스크립트: [9u4a/KISA-Vulnerability-Checker](https://github.com/9u4a), [SHyoJun](https://github.com/SHyoJun). 둘 다 셸 스크립트이며, 이 프로젝트는 코드를 가져오지 않았습니다.
