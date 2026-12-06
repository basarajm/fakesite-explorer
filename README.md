# FakeSite Explorer — 신영증권 사칭 사이트 탐지 프로세스 (v2)

신영증권(`shinyoung.com`) 명의를 도용해 고객에게 입금·앱 설치·리딩방 가입 등을 유도하는 사칭 사이트를
사전에 탐지하고 검증·증적화하기 위한 스크립트 모음. **이 도구는 탐지·정밀 검증·리포팅·신고서 초안
패키징까지만 수행한다.** 최종 차단 신고(KISA/KrCERT-CC, 등록기관·호스팅사 abuse 신고 등)는 리포트와
증거 패키지를 검토한 담당자가 수동으로 진행한다.

> **v2 주요 개선 (2026-11-29 적용 — 무가입·무인증·무비용 즉시 운영)**
> - 342만 개 미등록 후보를 9~10시간 두드리던 기존 브루트포스(v1) 중심에서, **실제 신규 인증서(CT 로그)·전 세계 신규 등록 도메인(NRD)·웹 색인 흔적(`urlscan.io`)**에서 실존 후보만 수 분 내 수집하는 구조로 전환
> - 일반 한국 고객 **PC + 스마트폰(iPhone) 이중 접속**(모바일 클로킹 감지), **RDAP 도메인 개설일·등록기관 조회**, **TLS 인증서 SAN(형제 도메인) 추출**, **PC/모바일 화면 자동 촬영**, **로컬 dHash·파비콘 유사도 비교**, **0~100점 위험도 점수화** 지원
> - 고위험(`CRITICAL`/`HIGH`) 도메인에 대해 **화면 캡처 + KISA(118) 국문 / 해외 등록기관 영문 신고서 초안**을 폴더 단위로 자동 패키징
> - 상세 배경 및 비교 검토 문서는 [`docs/v2_update_summary_for_fcp.md`](docs/v2_update_summary_for_fcp.md), [`docs/alternatives_review.md`](docs/alternatives_review.md) 참고

## 목차

1. [전체 프로세스 개요](#전체-프로세스-개요)
2. [설치](#설치)
3. [사용 방법](#사용-방법)
4. [v2 파이프라인 상세 설명](#v2-파이프라인-상세-설명)
5. [v1 (기존 브루트포스 · 검색엔진) 상세 설명](#v1-기존-브루트포스--검색엔진-상세-설명)
6. [출력 파일과 컬럼 설명](#출력-파일과-컬럼-설명)
7. [실제로 발견된 한계 사항 — 반드시 읽을 것](#실제로-발견된-한계-사항-반드시-읽을-것)
8. [설정 파일 및 문서 구조](#설정-파일-및-문서-구조)
9. [정기 실행 가이드](#정기-실행-가이드)
10. [리포트 이후 절차 (수동)](#리포트-이후-절차-수동)

## 전체 프로세스 개요

### v2 통합 일일 탐지 파이프라인 (권장 · 약 5분 이내)

별도 가입이나 API 키 없이 공개 인프라 데이터만으로 실존 후보를 수집·검증·증적화한다.

```
[수집 계층 — 실존 후보만 빠르게 포착]
1) src/ct_scan.py         CT 로그(crt.sh)에서 신영증권 관련 신규 TLS 인증서 발급 도메인 수집
2) src/nrd_scan.py        전 세계 신규 등록 도메인(NRD) 일일 피드 로컬 대조 (오타/유사문자 포함)
3) src/urlscan_hunt.py    urlscan.io 공개 색인에서 페이지 제목("신영증권")·고객센터("1588-8588") 등
                          비도메인 흔적 역추적
                          ↓  (output/fakesite.db에 최초 발견·출처·이력 누적)
[정밀 검증 · 증적화 계층]
4) src/verify_suspects.py 수집 후보(+ 기존 domain_scan의 NEW_SUSPECT)를 일반 고객 PC/모바일 환경으로
                          이중 접속 → RDAP/TLS 조회 → 화면 촬영 → 로컬 dHash/파비콘 비교 →
                          0~100점 위험도 점수화 → CRITICAL/HIGH 신고서 초안 패키지 자동 생성
                          ↓
[리포팅 계층]
5) src/report.py          v2 정밀 검증 결과(최상단, 썸네일·신고서 링크 포함)와 기존 브루트포스·
                          검색 결과를 병합해 최종 리포트(HTML / MD / CSV) 생성
```

### v1 보조 스캔 (기존 방식 · 필요 시 병행)

```
- src/domain_scan.py      브루트포스: shinyoung.com의 오타/유사/복합어/한글 변형 도메인 대량 생성·조회
                          (국내 .kr 보완 및 기적발 도메인 재확인 `--blacklist-only`에 유용)
- src/search_scan.py      검색엔진: Google/Bing 키워드 검색 (CAPTCHA 차단 이슈로 저빈도/참고용)
```

## 설치

```bash
pip install -r requirements.txt
python -m playwright install chromium   # search_scan.py 사용 시 필요 (v2 화면 촬영은 Edge/Chrome 헤드리스 활용)
```

## 사용 방법

### v2 통합 일일 실행 (권장)

```bash
# 1~5단계(CT 로그 → NRD → urlscan → 스텔스 정밀 검증/촬영/신고서 → 통합 리포트) 일괄 실행
python src/run_all.py

# 주요 옵션 예시
python src/run_all.py --ct-days 90 --nrd-days 3 --max-verify 60 --workers 6
python src/run_all.py --no-screenshots   # 화면 촬영 생략 (초고속 텍스트/메타 검증만)
```

### v2 개별 모듈 실행

```bash
python src/ct_scan.py --days 180                          # CT 로그 단독 스캔
python src/nrd_scan.py --days 3                           # 최근 3일치 NRD 피드 대조
python src/nrd_scan.py --feed-file path/to/nrd.zip        # 로컬 NRD 파일 오프라인 대조
python src/urlscan_hunt.py --size 50                      # urlscan.io 공개 색인 헌팅
python src/verify_suspects.py --workers 6                 # 최신 후보 일괄 정밀 검증
python src/verify_suspects.py --domains example.com ...   # 특정 도메인 수동 정밀 검증
python src/verify_suspects.py --all-listed --max-candidates 3000   # 리포트 목록의 등록 도메인 전체 재검증
python src/report.py                                      # 최신 결과 파일 병합 리포트 재생성
```

### v1 보조 실행 (기존 브루트포스 · 검색엔진)

```bash
# 기적발 도메인만 빠르게 재확인 (몇 초, 매일 돌려도 부담 없음)
python src/domain_scan.py --blacklist-only

# 접미사/TLD 사전을 넓혀 후보가 크게 늘었을 때, 새로 추가된 후보만 증분 확인
python src/domain_scan.py --only-new

# 브루트포스 전체 스캔 (기본 설정 기준 약 363만 개 후보, 약 10~11시간 소요)
python src/domain_scan.py --workers 20

# 검색엔진 스캔 (CAPTCHA 주의, 저빈도 실행)
python src/search_scan.py

# 특정 날짜의 스캔 결과로 리포트만 다시 생성
python src/report.py --domain-scan output/domain_scan_20261127.csv --search-scan output/search_scan_20261127.csv
```

### 결과 확인

`output/report_YYYYMMDD.html`을 브라우저로 열면 최상단 **"★ 0. v2 정밀 검증 결과"** 표에서 위험도 배지,
PC·모바일 화면 썸네일(클릭 시 확대), 도메인 개설일, 한글 요약, **[신고서 열기]** 버튼을 바로 확인할 수 있다.

주요 결과 파일 (`output/` — 용량 및 실행 산출물 특성상 Git 추적 제외):

- `output/fakesite.db` — 발견 도메인·위험도·상태 변화 이력 SQLite 저장소
- `output/ct_scan_YYYYMMDD.csv` — CT 로그 신규 인증서 탐지 결과
- `output/nrd_scan_YYYYMMDD.csv` — NRD 일일 신규 등록 도메인 매칭 결과
- `output/urlscan_hunt_YYYYMMDD.csv` — urlscan.io 비도메인 사칭 흔적 헌팅 결과
- `output/verified_YYYYMMDD.csv` — 스텔스 PC/모바일 정밀 검증 및 위험도 점수 결과
- `output/screenshots/YYYYMMDD/` — 의심 사이트 PC·모바일 화면 캡처 이미지
- `output/evidence/YYYYMMDD/<도메인>/` — 고위험(`CRITICAL`/`HIGH`) 신고서 초안(`신고서_초안_KISA_및_등록기관.md`)·메타데이터(`evidence_meta.json`)·캡처 패키지
- `output/report_YYYYMMDD.html` / `.md` / `.csv` — 통합 최종 리포트
- *(v1)* `output/domain_scan_YYYYMMDD.csv`, `output/blacklist_recheck_*.csv`, `output/search_scan_YYYYMMDD.csv`

## v2 파이프라인 상세 설명

### 1) CT 로그 감시 (`src/ct_scan.py`)

전 세계 공개 CA(Let's Encrypt, ZeroSSL, Cloudflare 등)가 HTTPS 인증서를 발급할 때 자동 기록되는
Certificate Transparency 공개 장부(`crt.sh`)에서 신영증권 브랜드 표기(`%shinyoung%`, `%shinyeong%`,
`%sinyeong%`, `%sinyoung%`, `%shinyong%`, `%shlnyong%`, `%shlnyoung%`, `%shinyoun%` 등)를 조회한다.
2026-12-04에 나머지 로마자 표기(`%shinyung%`, `%sinyong%` 등)와 오타(`%shinyoug%`, `%shinnyoung%`), 한글 도메인 punycode
(`신영증권`=`xn--zf0bl81bxicv3e`, `신영`·`신영투자`=`xn--zv4b80d…`, `신영금융`, `신영자산운용`)를 더해 23개로 늘렸다. 기존에 쓰던
`%xn--9i1b86k%`는 신영증권의 punycode가 아니어서 교체했다. 미등록 도메인에 대한 불필요한 DNS 질의가 0건이며, 사전(dictionary)에 없는 신조어·모든 TLD·서브도메인까지 포착한다.

### 2) 전 세계 신규 등록 도메인(NRD) 일일 대조 (`src/nrd_scan.py`)

`whoisds.com`의 무료 일일 NRD 피드(하루 약 7만~14만 건)를 내려받아 `src/common.py`의 `match_brand_domain()`으로
로컬 메모리에서 수 초 만에 전수 대조한다. 아직 HTTPS 인증서를 발급받지 않았거나 사기범이 선점만 해둔 도메인도 조기 포착할 수 있다.
- **매칭 규칙 (`src/common.py`)**: 한글 브랜드명(IDNA 디코딩) 포함, 핵심 어근·로마자 변형 포함, 유사문자(ASCII `0/1/l/rn/vv/cl` + 키릴·그리스 문자) 스켈레톤 정규화 매칭, Damerau-Levenshtein 편집거리 1 이내 오타 매칭.

### 3) 비도메인 웹 흔적 역추적 (`src/urlscan_hunt.py`)

도메인 이름에 `shinyoung` 계열이 전혀 없는 사칭 사이트라도 페이지 `<title>`이나 본문에 신영증권 흔적을 남기는 경우가 많다.
`urlscan.io` 공개 검색 API로 `page.title:"신영증권"`, `page.title:"Shinyoung Securities"`, `"1588-8588"`,
`domain:shinyoung*` 등을 조회하고(2026-12-04: `page.title:"SHINYOUNG"`, MTS/HTS 제목, 로마자·유사문자·한글 도메인 접두,
`"www.shinyoung.com"`을 언급하는 비공식 페이지 등 7개 쿼리 추가, 합계 12개), 정상 포털·언론·공공기관(`BENIGN_MAJOR_DOMAINS`)을 제외한 비공식 후보를 추출한다.

### 4) 스텔스 PC/모바일 검증 · 위험도 스코어링 · 신고서 패키징 (`src/verify_suspects.py`)

수집된 후보와 기존 브루트포스의 `NEW_SUSPECT`를 병합해(화이트리스트·기검토 무관 제외) 아래 항목을 자동 검증한다:

- **스텔스 이중 접속**: 일반 한국 PC(`Chrome 131`)와 스마트폰(`iPhone iOS 18 Safari`) User-Agent 및 `Accept-Language: ko-KR`로 각각 접속해 **모바일 전용 클로킹** 여부를 감지
- **RDAP & TLS 인증서 검사**: `rdap.org`로 도메인 등록일·경과일·등록기관·Abuse 이메일을 조회하고, 443 포트의 TLS 인증서에서 발급기관·발급일·SAN(동일 인증서에 묶인 형제 도메인)을 직접 추출
- **화면 자동 촬영 & 로컬 시각 비교**: Edge/Chrome 헤드리스(`--headless=new`)로 PC(`1280x800`)·모바일(`390x844`) 화면을 촬영하고, 공식 홈페이지 기준(`output/_baseline/baseline.json`)과 **파비콘 SHA-256** 및 **Pillow 64비트 dHash 시각 유사도**를 로컬에서 비교 (외부 AI 반출 0%)
- **위험도 점수 (0~100점)**:

| 신호 | 가중치 |
|---|---|
| 기적발 사칭 도메인 (`ALREADY_CONFIRMED`) | +40 |
| 공식 홈페이지와 동일한 파비콘(로고 아이콘) | +35 |
| 화면 내 신영증권/1588-8588 핵심 문구 표기 (일반 `SHINYOUNG` 표기는 +22) | +35 / +22 |
| 공식 화면 시각 유사도 80% 이상 / APK·비공식 앱 유도 / 모바일 클로킹 의심 | 각 +25 |
| 카카오톡 오픈채팅·텔레그램·주식 리딩방 유도 / 도메인 초신규 개설(30일 이내) | 각 +20 |
| 비밀번호·계좌번호·입금 등 민감 정보 입력 폼 | +18 |
| 도메인명 신영 핵심 유사 (`exact_substring`, `lookalike_substring`, `hangul_match`) | +12 |
| 최근 개설(31~90일) / HTTPS 보안접속 미지원·깨짐 | 각 +10 |
| 최근 TLS 인증서 발급(14일 이내) | +8 |
| 도메인 판매/파킹 페이지 추정 | -25 |

- **등급 분류**: `CRITICAL` (70점 이상), `HIGH` (45~69점), `MEDIUM` (20~44점), `LOW` (0~19점)
- **증거 패키지 자동 생성**: `CRITICAL`/`HIGH` 판정 시 `output/evidence/YYYYMMDD/<도메인>/`에 `desktop.png`, `mobile.png`, `evidence_meta.json`, `신고서_초안_KISA_및_등록기관.md`(KISA 118 국문 초안 + 해외 등록기관 Abuse 영문 초안)를 자동 생성한다.

### 5) SQLite 상태 저장소 (`src/storage.py`) 및 통합 리포트 (`src/report.py`)

- `src/storage.py`는 `output/fakesite.db`에 `domains`, `scan_runs`, `domain_events` 테이블을 유지해 최초 발견 시각, 출처 누적, 상태 변화(`STATUS_CHANGED`), 위험도 급상승(`RISK_INCREASED`, +20점 이상) 이벤트를 기록한다.
- `src/report.py`는 최신 `verified_*.csv`를 최상단 **0번 섹션**으로 배치하고, 기존 브루트포스·검색 결과를 하위 섹션으로 통합해 HTML/MD/CSV 리포트를 생성한다.

## v1 (기존 브루트포스 · 검색엔진) 상세 설명

### 1) 브루트포스 유사 도메인 탐지 (`domain_scan.py`)

기적발 사칭 도메인 9개를 분석하면 공통 패턴이 보인다: 하이픈 삽입/제거, 오타(글자 탈락 등), 그리고
`web`/`home`/`invest`/`funds`/`wap`/`cvs` 같은 금융/웹 키워드 접미사 조합. 이후 실제 운영 중
`shinyoungfamilyheritagetrust.com`처럼 신탁·자산관리 업계의 여러 단어를 이어붙인 복합 브랜드명도
확인되어 패턴을 계속 넓혀가고 있다. 이 스크립트는 이 패턴들을 반영해 네 단계로 후보를 만든다.

1. `dnstwist`(typosquatting 탐지 표준 오픈소스 라이브러리)로 표준 오타 변형(글자
   탈락/전치/반복/삽입/치환/비트오류/추가/모음교체/복수형/하이픈/서브도메인화/TLD교체) +
   접미사 사전 조합을 생성한다. 유니코드 혼동문자(homoglyph)는 후보가 수만 개 더 늘어나는 데
   비해 한국어 금융사기 사례에서는 실사용이 드물어 제외했다.
2. **(1의 빈틈 보완)** dnstwist의 dictionary 퍼저(접미사 결합)는 항상 원본 TLD(`.com`)에만
   접미사를 붙이고, tld-swap 퍼저(TLD 교체)는 접미사 없는 원본 이름에만 적용된다 — 두 퍼저가
   서로 조합되지 않아 `shinyoung-trust.co.kr`처럼 "깨끗한 이름 + 접미사 + 다른 TLD" 조합이
   통째로 빠지는 게 실사례로 확인됐다. 이 조합을 별도로 채운다 (`dictionary+tld`).
3. 오타 변형과 `combosquat_suffixes`(핵심 접미사)를 체이닝해 `shinyoun`(g 탈락) + `cvs` →
   `shinyouncvs.com` 같은 **2단계 조합**까지 커버한다 (`typo+suffix`) — dnstwist 자체 dictionary
   퍼저는 원본 이름에만 접미사를 붙이고 오타 변형과는 체이닝하지 않기 때문에 별도 로직을 추가했다.
4. 오타 변형과 `extended_suffixes`(폭넓은 예상 접미사)도 같은 방식으로 체이닝한다 (`typo+extended_suffix`,
   2026-09-19 추가). 원래는 비용 문제로 5단계처럼 원본 이름에만 저비용으로 붙였지만, 지난주 스캔에서
   검토하지 않았던 범위를 넓혀달라는 요청에 따라 타이포 체이닝까지 확장했다 — 대신 `combosquat_suffixes`
   만큼 확신도가 높지 않은 단어들이라 소스(source)를 구분해 리포트에서 알아볼 수 있게 했다.
5. 신탁·자산관리 계열 단어(`family`/`heritage`/`trust`/`wealth` 등, `config/keywords.yaml`의
   `compound_suffix_words`)에서 2~3단어 순열 조합을 생성해 `familytrust`, `familyheritagetrust`
   같은 **복합 접미사**까지 커버한다 (`compound_dictionary`). 전체 접미사 사전으로 순열을 돌리면
   조합이 너무 커져서, 이런 복합 브랜드명에 자주 쓰이는 단어만 추린 작은 부분집합에서만 조합한다.
6. 확신도는 낮지만 폭넓게 커버하려는 예상 접미사(`config/keywords.yaml`의 `extended_suffixes` —
   투자/증권 일반 용어, 회사 조직 표현, 로그인/보안 관련 단어, 코인/가상자산 관련 단어 등)를
   원본 이름에만 결합한다 (`extended_dictionary`). 이쪽은 여전히 오타 변형과 체이닝하지 않으므로
   아무리 늘려도 후보 수가 선형으로만 증가한다 — 접미사 사전 확장은 대부분 여기서 하면 된다.

`combosquat_suffixes`(확신도 높은 핵심 단어)와 `extended_suffixes`(폭넓은 예상 단어)를 나눈 이유는
오타 변형과 체이닝하는 3~5단계가 "타이포 변형 개수(약 240개) x 접미사 수 x TLD 수"로 후보가
곱해지는 반면, 6단계는 원본 이름 하나에만 붙어서 선형으로만 늘어나기 때문이다. 4단계에서
`extended_suffixes`도 체이닝하게 되면서 두 사전의 "선형이냐 곱해지냐" 구분은 예전만큼 뚜렷하지
않아졌지만(둘 다 어느 정도는 곱해지는 항에 들어간다), `combosquat_suffixes`가 여전히 더 많은
TLD 조합(1b단계)과 우선순위를 갖는 핵심 사전이라는 위상은 유지된다 — 새로운 사칭 패턴을 넓게
실험해보고 싶으면 `extended_suffixes`에 먼저 추가하고, 실사례로 여러 차례 확인되면
`combosquat_suffixes`로 승격하는 흐름을 권장한다.

이렇게 만든 후보(기본 설정 기준 약 3,633,000개, `--only-new`로 이전 스캔 대비 새로 늘어난 부분만
골라 확인 가능 — 아래 [자주 쓰는 변형 실행](#자주-쓰는-변형-실행) 참고) 각각에 대해:

1. 공용 DNS 리졸버(8.8.8.8, 1.1.1.1)에 직접 A/AAAA 레코드를 질의해 실제 등록 여부 확인 (미등록
   도메인이 대부분이라 이 단계에서 빠르게 걸러짐)
2. 주소를 받았으면 HTTP(S)로 접속해 페이지 내용에서 "신영증권" 등 판정 키워드 포함 여부 확인
3. 위 판정을 종합해 `status`를 부여 (아래 [컬럼 설명](#출력-파일과-컬럼-설명) 참고)

다중 스레드로 병렬 확인하며, 검증 시 실제 신영증권 공식 사이트(shinyoung.com)와 존재하지 않는
임의 도메인을 대조군으로 사용해 판정 로직이 올바르게 동작함을 확인했다.

**조정 가능한 항목** (`src/domain_scan.py` 상단 상수, `config/keywords.yaml`):

- `CHAIN_FUZZER_CATEGORIES`, `CHAIN_TLDS` — 체이닝 대상 오타 카테고리·TLD 범위 (2026-09-19에 4개 →
  5개로, 2026-09-30에 5개 → 8개, 2026-10-06에 8개 → 11개, 2026-10-30에 11개 → 12개(`.biz` 추가), 2026-11-06에 12개 → 18개(`.top`/`.vip`/`.online`/`.store`/`.co`/`.app` 추가, `tlds` 전체)로 확장: `.com`, `.net`, `.co.kr`, `.kr`, `.com.kr`,
  `.org`, `.info`, `.site`, `.xyz`, `.cc`, `.shop`, `.biz`, `.top`, `.vip`, `.online`, `.store`, `.co`, `.app`. 유사문자 후보도 같은 18개 TLD 전체에 적용. TLD 1개당 후보 약 14만 개)
- `config/keywords.yaml`의 `combosquat_suffixes`(핵심 접미사, 오타 체이닝까지 전부 적용됨),
  `extended_suffixes`(폭넓은 예상 접미사 — 2026-09-19부터 오타 체이닝에도 함께 쓰임),
  `compound_suffix_words`(복합 접미사 조합용 부분집합), `romanization_variants`("신영"의 다른 로마자 표기), `combosquat_prefixes`(접두사), `number_suffixes`(숫자 접미사), `hyphenated_names`(하이픈 표기 이름), `second_suffixes`(두 번째 접미사), `tlds`, `extended_tlds`(확장 TLD 대역), `hangul_names`/`hangul_tlds`(한글 도메인), `page_keywords`, `search_queries` —
  코드 변경 없이 이 파일만 수정하면 됨. **새로운 사칭 패턴(업종·브랜드명 키워드)을 발견하면 우선
  `extended_suffixes`에 추가하는 걸 권장** — 실제로 여러 차례 사칭 도메인에서 확인된 확신도 높은
  단어만 `combosquat_suffixes`로 승격하면 된다
- 후보 수가 부담스러우면 `combosquat_suffixes`나 `extended_suffixes`를 줄이는 게 효과적이다(둘 다
  오타 변형 약 240개, `CHAIN_TLDS` 18개와 곱해지는 항이라 단어 하나당 영향이 큼). `CHAIN_TLDS`를
  줄이는 것도 두 사전 모두에 곱으로 영향을 준다. `compound_suffix_words`도 2~3단어 순열이라 단어
  하나 늘 때마다 조합이 크게 늘어난다

### 2) 검색엔진 기반 탐지 (`search_scan.py`)

Playwright(headless Chromium)로 Google/Bing에 `config/keywords.yaml`의 `search_queries`를 검색해,
결과 URL 중 공식 도메인(whitelist)이 아닌 것을 후보로 수집한다. 검색결과 자체가 이미 "신영증권"
키워드로 걸러진 것이므로, 브루트포스와 달리 페이지 내용을 다시 검증하지는 않는다 — 대신 whitelist/
blacklist가 아니면 전부 `NEW_SUSPECT`로 잠정 표시하므로 **사람이 직접 걸러야 하는 오탐이 섞여
있을 수 있다** (뉴스기사, 무관한 정부/공공기관 사이트가 검색결과에 우연히 걸리는 경우 등 — 실제
운영 중 확인된 사례).

CAPTCHA로 막힌 쿼리는 "결과 0건"과 구분해서 `CAPTCHA_BLOCKED` 상태로 명시적으로 기록된다 (자세한
내용은 [아래 한계 사항](#실제로-발견된-한계-사항-반드시-읽을-것) 참고).

### 3) 리포트 생성 (`report.py`)

두 스캔 결과를 도메인 기준으로 병합한다. 같은 도메인이 두 방법 모두에서 잡히면 한 줄로 합치고
근거는 모두 보존한다. 브루트포스 쪽의 `NOT_REGISTERED`(미등록) 후보와 검색엔진 쪽의
`CAPTCHA_BLOCKED`/`SCAN_ERROR` 이벤트는 "구체적인 도메인 발견"이 아니므로 리포트 표에서는 빼고
개수만 상단 요약에 남긴다 — 전체 원본은 각각 `domain_scan_*.csv`, `search_scan_*.csv`에 그대로
있다.

리포트는 위험도 순으로 정렬된 섹션으로 구성된다: **0. 탐지회피 의심** (최우선) → **1. 신규 의심
도메인** → **2. 기적발 도메인 재확인** → **3. 무관한 도메인 (참고용)** → **4. 다음 단계 체크리스트**
→ **5. 용어 설명**.

## 출력 파일과 컬럼 설명

### `domain_scan_YYYYMMDD.csv` (브루트포스 스캔 — 생성한 후보 전체)

| 컬럼 | 의미 |
|---|---|
| `domain` | 검사한 후보 도메인 |
| `status` | 판정 결과 (아래 표) |
| `dns_resolved` | 공용 DNS 리졸버(8.8.8.8, 1.1.1.1)에 직접 질의해 A/AAAA 레코드를 받았는지. `True`여야 HTTP 접속을 시도함 |
| `domain_registered` | 도메인이 실제로 등록·위임(NS/SOA 존재)되어 있는지. `dns_resolved`가 `False`여도 이 값이 `True`면 "미등록"이 아니라 **탐지회피(클로킹) 의심** — 다만 아래 `www_checked` 참고 |
| `www_checked` | apex 도메인에 주소가 없어 `www.<도메인>`도 확인을 시도했는지. `False`/빈 값이면 www는 아예 확인하지 않은 것(이 컬럼 자체가 없던 예전 스캔 데이터 포함) |
| `www_fallback_used` | `www_checked=True`였고 실제로 www 서브도메인에서 주소를 찾아 그쪽으로 접속했는지. `shinyouncvs.com` 실사례: apex는 주소 없음, `www.shinyouncvs.com`은 정상 접속됨 |
| `https_ok` | `https://`로 접속이 성공했는지. `False`인데 `http_status`가 채워져 있으면 **https는 실패(타임아웃/인증서 오류 등)하고 http로만 접속된 것** |
| `scheme_used` | 실제 접속에 성공한 스킴(`https` 또는 `http`, https 우선 시도) |
| `http_status` | `scheme_used`로 접속했을 때의 HTTP 응답 코드(200, 404 등). 응답이 없으면 빈 값 |
| `is_forbidden` | 403 Forbidden이 확인됐는지. `scheme_used`의 응답이 403이거나, 검증된 https는 실패했지만 그 뒤에(인증서 미검증 상태로) 403이 숨어 있는 경우도 잡는다 |
| `final_url` | 리다이렉트를 따라간 최종 도달 URL — 리포트의 "접속 링크" 열에 클릭 가능한 링크로 표시됨 |
| `keyword_match` | 페이지 안에 "신영증권" 등 판정 키워드가 있었는지 (`True`/`False`) |
| `matched_keyword` | 실제로 매치된 키워드 문자열 (`config/keywords.yaml`의 `page_keywords` 중 하나) |
| `page_title` | 페이지 `<title>` 태그 내용 (최대 200자) |
| `source` | 이 후보가 어떤 방식으로 만들어졌는지 (아래 표) |
| `checked_at` | 검사 시각 (UTC, ISO 8601) |

**`status` 값** (리포트에서 위쪽에 노출되는 우선순위 순):

| 값 | 의미 |
|---|---|
| `NEW_SUSPECT` | 응답이 있고 페이지에 판정 키워드가 포함됨, whitelist/blacklist 어디에도 없는 **신규 발견** — 최우선 검토 대상 |
| `POSSIBLE_CLOAKING` | 도메인은 등록·NS 위임되어 있으나(`domain_registered=True`) 이 스캔 환경에는 A/AAAA가 응답하지 않음 — **탐지회피(클로킹) 의심**. 자동 콘텐츠 확인이 불가능해 최우선 수동 확인 대상 |
| `ALREADY_CONFIRMED` | 이미 적발된 케이스(`config/known_domains.yaml`의 `blacklist_confirmed`에 있음) — **DNS/HTTP 검사와 무관하게** 이 상태로 표시됨. blacklist 대조가 다른 판정보다 먼저 이뤄지기 때문에, 지금 그 도메인이 살아있든 죽었든(또는 클로킹 중이든) 상태값은 항상 `ALREADY_CONFIRMED` — 실제 생존/클로킹 여부는 evidence 텍스트로 확인 |
| `NO_MATCH` | 실제로 접속은 되지만 페이지에 판정 키워드가 없음 — 운영 중이지만 신영증권과 무관해 보임 (참고용) |
| `NO_HTTP_RESPONSE` | DNS는 등록돼 있지만(누군가 도메인만 사둠) 웹서버가 응답하지 않음 — 파킹된 도메인 등 |
| `WHITELISTED` | `known_domains.yaml`의 `whitelist`(공식 도메인)에 있음 — 오탐 제외용 |
| `REVIEWED_UNRELATED` | `known_domains.yaml`의 `reviewed_unrelated`에 있음 — 사람이 이미 직접 열람해 신영증권과 무관하다고 확인한 도메인(동명 계열사/업체 등). `whitelist`(우리 소유 공식 도메인)와도, `blacklist_confirmed`(사칭 확정)와도 다르며 "검토 끝, 사칭 아님"만 의미. 리포트에서는 제외하고 개수만 요약에 표시 — 재검토가 필요해진 경우 `known_domains.yaml`에서 해당 줄을 지우면 다시 노출됨 |
| `NOT_REGISTERED` | DNS 조회(NXDOMAIN) 결과 진짜 미등록. `domain_registered=False`도 함께 확인됨. 후보 대부분이 여기 해당하며 리포트에서는 제외하고 개수만 요약에 표시 |

**`source`(생성출처) 값** — dnstwist 표준 오타 카테고리 + 자체 로직:

| 값 | 의미 | 예시 |
|---|---|---|
| `dictionary` | 원본 이름 + 접미사 사전 조합 | `shinyoungweb.com` |
| `hyphenation` | 하이픈 삽입/제거 | `shin-young.com` |
| `omission` | 글자 하나 탈락 | `shinyoun.com` |
| `insertion` | 중간에 글자 삽입 | `shinmyoung.com` |
| `addition` | 끝에 글자 하나 추가 | `shinyoungi.com` |
| `repetition` | 글자 중복 | `shinyoungg.com` |
| `transposition` | 인접 글자 순서 바꿈 | `shinyuong.com` |
| `replacement` | 인접 키보드 키로 오타 치환 | `shinyiung.com` |
| `bitsquatting` | 비트 반전 오류(하드웨어 오류 시뮬레이션) | `shanyoung.com` |
| `vowel-swap` | 모음 교체 | `shinyeung.com` |
| `plural` | 복수형(-s 등) | `shinyoungs.com` |
| `subdomain` | 원본 이름을 서브도메인처럼 분리 | `shi.nyoung.com` |
| `tld-swap` | TLD만 교체 | `shinyoung.net`, `shinyoung.co.kr` |
| `typo+suffix` | (자체 추가 로직) 오타 변형 + `combosquat_suffixes`(핵심 접미사) 2단계 체이닝 | `shinyoun`(g 탈락) + `cvs` → `shinyouncvs.com` |
| `typo+extended_suffix` | (자체 추가 로직, 2026-09-19 추가) 오타 변형 + `extended_suffixes`(폭넓은 예상 접미사) 2단계 체이닝 — `typo+suffix`와 같은 방식이지만 확신도가 더 낮은 사전에서 나온 후보임을 구분 | `shinyoun`(g 탈락) + `market` → `shinyounmarket.com` |
| `dictionary+tld` | (자체 추가 로직) 깨끗한 원본 이름 + 접미사 + 원본이 아닌 TLD — dnstwist의 dictionary/tld-swap 퍼저가 서로 조합 안 되는 빈틈을 메움 | `shinyoung-trust.co.kr` |
| `compound_dictionary` | (자체 추가 로직) `compound_suffix_words`에서 2~3단어 순열로 만든 복합 접미사 | `shinyoungfamilytrust.com`, `shinyoungfamilyheritagetrust.com` |
| `extended_dictionary` | (자체 추가 로직) 폭넓은 예상 접미사(`extended_suffixes`) + 깨끗한 원본 이름, 오타 변형과는 체이닝 안 함 | `shinyoungcrypto.com`, `shinyoungpb.com` |
| `lookalike` | (자체 추가 로직, 2026-10-16) 시각적으로 헷갈리는 문자로 치환 — ASCII(`i↔l↔1`, `m→rn`, `d→cl`, `w→vv` 등), 키릴·그리스 문자(`а`, `α` 등, punycode로 변환). 원본 이름에 1~2곳 치환 | `shlnyoung.com`, `xn--...`(αshinyoung 류) |
| `typo+lookalike` / `typo+lookalike2` | (자체 추가 로직) 오타 변형(글자 탈락 등) 후 유사문자를 1곳 / 2곳 치환 | `shinyong`(u 탈락) + `i→l` → `shlnyong.com` |
| `lookalike+suffix` | (자체 추가 로직) 유사문자 치환한 이름 + 접미사 | `shlnyoung-web.com` |
| `homoglyph` | dnstwist의 유니코드 유사문자 퍼저(약 6천 개)를 `CHAIN_TLDS` 전체로 확장 | `xn--...` |
| `romanization` / `romanization+suffix` | (자체 추가 로직, 2026-11-13) "신영"의 다른 로마자 표기(`romanization_variants`) 단독 / + 접미사 | `sinyeong.com`, `shinyeong-sec.co.kr` |
| `romanization+typo` / `romanization+lookalike` | (자체 추가 로직) 로마자 표기 변형의 오타 변형 / 유사문자 1곳 치환 | `sinyeon.com`, `slnyeong.com` |
| `prefix` | (자체 추가 로직, 2026-11-13) 접두사(`combosquat_prefixes`) + 원본·로마자 표기·오타 변형 이름 | `my-shinyoung.com`, `m-shinyoun.kr` |
| `number` | (자체 추가 로직, 2026-11-27) 원본·로마자 표기 이름 + 숫자(0~99, 연도 등) | `shinyoung1.com`, `sinyeong-2026.xyz` |
| `hyphenated` / `hyphenated+suffix` / `hyphenated+prefix` | (자체 추가 로직, 2026-12-04) 음절 경계에 하이픈을 넣은 이름(`hyphenated_names` 12개) 단독·접미사·접두사 조합 | `shin-young-securities.com`, `my-sin-yeong.kr` |
| `reverse_suffix` | (자체 추가 로직, 2026-12-04) 핵심 접미사 단어를 원본·로마자 표기 이름 앞에 붙인 역순 조합 | `securities-shinyoung.com`, `invest-sinyeong.kr` |
| `double_suffix` | (자체 추가 로직, 2026-12-04) 원본 이름 + 핵심 접미사 + 두 번째 접미사(`second_suffixes` 21개) | `shinyoung-invest-login.com` |
| `prefix+suffix` | (자체 추가 로직, 2026-11-23) 접두사 + 원본 이름 + 핵심 접미사 | `m-shinyoung-login.com` |
| `extended_tld` | (자체 추가 로직, 2026-11-23) 확장 TLD 대역(`extended_tlds` 86개)에 원본·로마자 표기·오타 단독, 원본+접미사, 접두사+원본, 유사문자 1곳 치환 | `shinyoung.finance`, `shinyoung-trade.or.kr` |
| `hangul` | (자체 추가 로직, 2026-11-23) 한글 도메인(`hangul_names` × `hangul_tlds`, punycode 변환) | `신영증권.com`, `신영증권.한국` |
| `blacklist_recheck` | 기적발 도메인이라 생성 범위와 무관하게 강제로 후보에 포함시켜 재확인한 것 | — |
| `*original` | 원본 도메인 자체 (`shinyoung.com`) | 보통 whitelist라 리포트에는 안 보임 |

### `search_scan_YYYYMMDD.csv` (검색엔진 스캔)

| 컬럼 | 의미 |
|---|---|
| `engine` | 검색을 수행한 엔진 (`bing` 또는 `google`) |
| `query` | 검색에 사용한 쿼리 (`config/keywords.yaml`의 `search_queries` 중 하나) |
| `rank` | 해당 쿼리 검색결과 내 순위 (1부터). 차단/오류 행은 빈 값 |
| `domain` | 결과 URL의 도메인 (검색엔진 클릭추적 리다이렉트를 해제한 실제 대상). 차단/오류 행은 빈 값 |
| `url` | 실제 대상 URL (리다이렉트 해제 후) |
| `title` | 검색결과에 표시된 제목 |
| `status` | `WHITELISTED` / `ALREADY_CONFIRMED` / `NEW_SUSPECT` 중 하나. 검색결과 자체가 이미 키워드로 걸러진 것들이라 whitelist/blacklist가 아니면 전부 `NEW_SUSPECT`로 잠정 표시(사람 검토 필요). 해당 엔진/쿼리가 CAPTCHA에 막혔으면 `CAPTCHA_BLOCKED`, 그 외 오류(타임아웃 등)면 `SCAN_ERROR`로 별도 표시 — **"결과 0건"과 "확인 자체를 못함"을 구분하기 위함**. 이 두 상태는 `report.py`의 병합 리포트 표에서는 제외되고 개수만 상단 요약에 표시됨 |
| `block_reason` | `CAPTCHA_BLOCKED`/`SCAN_ERROR`일 때 실제 예외 메시지. 정상 결과 행은 빈 값 |
| `checked_at` | 수집 시각 (UTC, ISO 8601) |

### `report_YYYYMMDD.csv` / `.md` / `.html` (병합 리포트)

| 컬럼 | 의미 |
|---|---|
| `domain` | 도메인 |
| `status` | 두 방법에서 같은 도메인이 서로 다른 상태로 잡히면 더 우선순위 높은 쪽을 채택 (우선순위는 위 `domain_scan.csv`의 `status` 표 순서와 동일: `NEW_SUSPECT` > `POSSIBLE_CLOAKING` > `ALREADY_CONFIRMED` > `NO_MATCH` > `WHITELISTED`) |
| `methods` | 어느 방법으로 발견됐는지 (`brute_force`, `search_engine`, 또는 둘 다 콤마로) |
| `evidence` | 근거 텍스트. brute_force는 `URL (HTTP 상태) (매치 키워드, 생성출처)` 형식(https 실패 시 ※ 경고 추가), search_engine은 `URL (검색엔진, 쿼리, 제목)` 형식이며 두 방법 모두 잡혔으면 `\|`로 이어붙임 |
| `url` | 접속 성공한 실제 URL(brute_force는 `final_url`, 없으면 search_engine의 `url`) — HTML 리포트에서는 이 값이 클릭 가능한 링크로 렌더링되고, Markdown에서는 `[URL](URL)` 형식으로 표시됨. 접속 자체가 안 됐으면(탐지회피 의심 등) `-` |
| `is_forbidden` | 403 Forbidden이 확인됐는지 — 링크 옆에 별도로 `Forbidden(403)` 배지/문구가 표시됨 |

리포트의 "0. 탐지회피 의심" 섹션은 `POSSIBLE_CLOAKING` 상태 도메인을, "1. 신규 의심 도메인"은
`NEW_SUSPECT`를, "2. 기적발 도메인 재확인"은 `ALREADY_CONFIRMED`를, "3. 참고: 무관한 도메인"은
`NO_MATCH`를 모아서 보여준다.

## 실제로 발견된 한계 사항 — 반드시 읽을 것

개발·운영 과정에서 사용자 제보로 실제 조사해 확인된 문제들이다. 자동 스캔 결과를 그대로 믿지 말고
아래 내용을 감안해서 검토할 것.

### ⚠️ DNS 클로킹(탐지회피) — 및 www 서브도메인 확인 누락

사용자가 브라우저로 `shinyouncvs.com`에 정상 접속되는데 이 도구는 "미등록"으로 잘못 판정하는 문제를
조사한 결과, **기적발 도메인 9개 중 다수**가 다음과 같은 상태임을 확인했다:

- NS/SOA 레코드는 Cloudflare 네임서버로 정상 위임되어 있음 (즉 도메인은 살아있고 등록되어 있음)
- 그런데 시스템 기본 리졸버, Google(8.8.8.8), Cloudflare(1.1.1.1) 등 **어떤 리졸버로 질의해도 apex(원)
  도메인의 A/AAAA 레코드가 비어서(NoAnswer) 응답**함

처음에는 "이 스캔 환경(데이터센터 IP)만 걸러내는 DNS 클로킹"으로 추정했으나, 추가 조사 결과 **더
근본적인 원인은 이 도구가 `www.` 없는 apex 도메인만 확인하고 있었다는 것**이었다 —
`www.shinyouncvs.com`을 직접 질의해보니 Cloudflare IP(104.21.x.x / 172.67.x.x)로 정상 응답했고,
실제로 접속하면 피싱으로 보이는 페이지("A-InvestPRO")가 그대로 떠 있었다. 즉 IP 기반 클로킹이
전혀 아니었고, **apex 도메인에는 애초에 A 레코드가 설정되어 있지 않고 www 서브도메인에만 실제
콘텐츠가 연결된, 흔한 DNS 구성**이었을 뿐이다 (나머지 도메인 중에는 www는 Cloudflare에 연결되어
있지만 실제 오리진 서버가 응답하지 않아 접속이 타임아웃되는 경우도 있었다 — 이 경우는 진짜로 비활성
상태일 가능성이 높다).

`domain_scan.py`는 이제 apex 도메인에 주소가 없지만 NS 위임(등록)은 확인되는 경우 `www.<도메인>`도
자동으로 함께 확인한다 (`www_checked`/`www_fallback_used` 컬럼 참고). 그래도 apex와 www 둘 다
주소가 없는 극소수 경우는 여전히 `POSSIBLE_CLOAKING`으로 표시되며, 이때는 정말 IP 기반 클로킹이거나
아직 콘텐츠가 연결 안 된 사전 확보 도메인일 수 있다 — **자동화로는 페이지 내용을 확인할 수 없으니
`POSSIBLE_CLOAKING`으로 표시된 도메인은 일반 네트워크 환경에서 사람이 직접 브라우저로 열어
확인해야 한다.**

### ⚠️ HTTPS 미지원/실패 — "신규 의심"인데도 브라우저에서 안 열리는 경우

사용자가 `NEW_SUSPECT` 도메인(`shinyoung.co.kr`, `shinyoung.kr`, `shinyoungi.com`)을 직접
`https://`로 열었을 때 "사이트에 연결할 수 없음"(앞의 두 개) 또는 "Forbidden" 오류(마지막 하나)가
뜨는 것을 조사한 결과:

- `shinyoung.co.kr`, `shinyoung.kr`: **443(HTTPS) 포트 자체가 열려 있지 않아 연결이 타임아웃**된다.
  80(HTTP) 포트만 서비스 중. 브라우저로 `https://`를 직접 열거나 브라우저가 자동으로 HTTPS를
  우선 시도하면 그대로 연결 실패로 이어진다.
- `shinyoungi.com`: 443 포트는 열려 있지만 **인증서 체인이 깨져 있어(자체서명 등) TLS 검증에
  실패**한다. 인증서 경고를 무시하고 넘어가면 Apache 기본 vhost의 "403 Forbidden" 페이지가 뜬다 —
  이 도메인의 HTTPS 쪽에는 실제 콘텐츠가 아예 연결되어 있지 않다는 뜻.
- 반면 세 도메인 모두 **HTTP(80포트)로는 정상 접속되고 "SHINYOUNG" 키워드도 매치**된다. 이 스크립트는
  https 실패 시 http로 자동 폴백하기 때문에 리포트에는 `NEW_SUSPECT`(정상 접속됨)로 표시되지만,
  사람이 브라우저 주소창에 `https://`를 직접 입력하거나 브라우저가 HTTPS를 우선 시도하면 실패를
  겪게 된다.

정상적인 금융기관 사이트는 항상 유효한 HTTPS 인증서를 제공하므로, **HTTPS가 아예 안 되거나 인증서가
깨져 있다는 것 자체가 사칭을 뒷받침하는 추가 정황**이다. `https_ok`/`scheme_used` 컬럼으로 이를
구분해서 남기고, 리포트 근거란과 접속 링크에도 명시적으로 표시된다 (위 [컬럼 설명](#출력-파일과-컬럼-설명) 참고).

### ⚠️ 검색엔진 CAPTCHA 차단

`search_scan.py`는 Playwright(headless Chromium)로 실제 검색결과 페이지를 열어 스크래핑한다. 실제
운영 중 다음이 확인되었다:

- **Bing은 자동화 트래픽을 Cloudflare Turnstile CAPTCHA로 차단한다.** 짧은 시간에 반복 요청하면
  결과 페이지 대신 CAPTCHA 화면이 뜬다.
- **Google도 반복 요청 시 "비정상적인 트래픽" reCAPTCHA를 띄운다.** 실제 운영에서 6개 쿼리를 전부
  차단당한 사례도 있었다 — Google 쪽이 Bing보다 훨씬 공격적으로 차단하는 편이다.
- 이 도구는 CAPTCHA를 우회하지 않는다 (Google/Bing의 이용약관과 자동화 방지 정책을 존중). 대신
  차단이 발생하면 해당 쿼리를 건너뛰고 `CAPTCHA_BLOCKED` 상태로 **명시적으로 기록**해, "검색해봤는데
  결과가 0건"과 "애초에 확인을 못함"을 구분할 수 있게 했다.
- 따라서 이 방식은 **가끔, 낮은 빈도로(예: 하루 1회 이하, 쿼리 간 3~7초 랜덤 딜레이)** 실행해야
  안정적으로 결과를 얻을 수 있고, 정기 자동화로 자주 돌리면 대부분 CAPTCHA로 막힐 수 있다.
- 검색결과 링크는 각 검색엔진의 클릭추적 리다이렉트(Bing `bing.com/ck/a?...&u=...`, Google
  `/url?q=...`)로 감싸져 있어, 실제 대상 도메인을 얻으려면 디코딩이 필요하다 (`resolve_redirect`
  함수에서 처리).
- 검색결과 페이지의 HTML 구조(CSS 클래스명 등)는 검색엔진이 수시로 바꾸므로 이 스크립트의 선택자
  (`li.b_algo`, `div.g` 등)는 시간이 지나면 깨질 수 있다. 정기적으로 1회 실행해 결과가 정상적으로
  나오는지 점검할 것.

**안정적인 운영이 중요하다면** Bing Web Search API(Azure Cognitive Services, 월 1,000건 무료 티어)
또는 Google Programmable Search Engine(Custom Search JSON API, 일 100건 무료) 같은 **공식 API로
전환하는 것을 권장한다.** CAPTCHA 문제 자체가 사라지고 더 안정적으로 자주 돌릴 수 있다.
`search_queries` 설정, whitelist 필터링, CSV 출력 로직은 그대로 재사용하고 `search_google`/
`search_bing` 함수만 API 호출로 교체하면 된다.

### ⚠️ 검색엔진 결과의 오탐 가능성

검색엔진 기반 탐지는 페이지 내용을 재검증하지 않으므로, 실제 운영 중 무관한 정부/공공기관
사이트(나라장터 등)나 해외 은행 사이트가 "신영증권" 관련 쿼리 결과에 우연히 포함되어
`NEW_SUSPECT`로 잘못 분류된 사례가 확인되었다. 브루트포스 쪽 결과(사칭 패턴의 도메인명 + 페이지
키워드 매치까지 확인됨)보다 신뢰도가 낮으므로, 검색엔진 출처 항목은 반드시 사람이 도메인명과
페이지 내용을 함께 확인해야 한다.

### ⚠️ 유사문자(lookalike) 치환 우회 (2026-10-16)

`shlnyong.com`(`i` 대신 소문자 `l`, `young`의 `u` 탈락, 첫 화면에서 "신영증권"을 직접 사칭)이 기존
후보에 없어 놓친 사례가 있었다. 오타 변형과 유사문자 치환을 한 번에 조합하는 로직이 없었기 때문이다.
해외 사례(`αmazon.com`의 그리스 α, `rnicrosoft.com`의 `rn`→`m`)와 같은 유형이다. 이제 다음을 생성한다:
원본 이름 1~2곳 치환(`lookalike`), 오타 변형 + 치환 1곳/2곳(`typo+lookalike`, `typo+lookalike2`),
치환한 이름 + 접미사(`lookalike+suffix`), dnstwist 유니코드 퍼저 확장(`homoglyph`). 비ASCII 문자는
punycode(`xn--`)로 변환해 조회하고, 리포트에는 원래 글자 형태를 괄호로 함께 표시한다. 치환표는
`src/domain_scan.py`의 `build_confusable_table`/`GREEK_LOOKALIKES`에 있다. **한계**: 오타 2회 이상 +
치환 조합, 표에 없는 글자 쌍은 여전히 놓칠 수 있다 — 새 사례를 발견하면 치환표를 보강한다.

### ⚠️ 로마자 표기 변형과 접두사 (2026-11-13)

"신영"은 현행 로마자 표기법으로 `sinyeong`이고 `shinyeong`, `sinyung`, `shinyong` 등 관용 표기도 많다. 이 중 상당수는 원본
`shinyoung`에서 오타 2회 이상 떨어져 있어 기존 오타 규칙으로는 생기지 않았다. `config/keywords.yaml`의
`romanization_variants`에 표기 11개를 두고, 각각을 별도 기준 이름으로 삼아 단독(전체 `tlds`), 접미사 조합,
자체 오타 변형, 유사문자 1곳 치환 후보를 만든다. 또 `my-`, `m-`, `login-`, `mts-` 같은 앞쪽 콤보스쿼팅을 잡기 위해
`combosquat_prefixes` 20개를 원본·로마자 표기·오타 변형 이름 앞에 붙인다. 증권사 도메인에 흔한 약어 `sec`도
핵심 접미사에 추가했다. 이번 확장으로 후보가 약 27만 개 늘었다.

### ⚠️ 확장 TLD 대역, 앞뒤 결합, 한글 도메인 (2026-11-23)

- **확장 TLD 대역**: `.finance`, `.money`, `.or.kr`, `.live`, `.click`, `.io` 등 46개를 `extended_tlds`에 두었다. 기존 18개처럼
  오타 × 접미사 전체와 곱하면 TLD 1개당 약 14만 건이 늘어나므로, 여기에는 핵심 조합만 붙인다(TLD 1개당 약 2,400건).
- **접두사 + 이름 + 접미사**: `m-shinyoung-login.com`처럼 앞뒤에 모두 말을 붙이는 패턴. 원본 이름에만 적용한다.
- **한글 도메인**: `신영증권.com`, `신영증권.한국`, 모양·발음이 비슷한 `신엉증권`, `신용증권` 등. `.co.kr`/`.com.kr`은 한글 등록이 되지 않아 제외한다.
- **TLD 글자 접미사**: `shinyoung-com.net`, `shinyoungcokr.xyz`처럼 공식 주소를 흉내 내는 `com`, `cokr`를 예상 접미사에 추가했다.

이번 확장으로 후보가 약 24만 개 늘어 합계 3,050,591개다.

### ⚠️ 2026-12-04 추가 확장

- 하이픈 표기 이름 12개(`shin-young`, `sin-yeong` 등)를 별도 기준 이름으로 삼아 단독·접미사·접두사 조합
- 핵심 접미사 단어를 이름 앞에 붙인 역순 조합(`securities-shinyoung.com`)
- 이름 + 핵심 접미사 + 로그인·고객 응대 단어 21개(`shinyoung-invest-login.com`)
- 검색엔진 검색어 12개 추가(`신영증권 리딩방`, `신영증권 이벤트`, `신영증권 앱 설치` 등, 합계 18개)

후보가 약 21만 개 늘어 합계 3,633,200개다.

### ⚠️ 2026-11-27 추가 확장

- 접두사 16개 추가(`cs`, `help`, `event`, `ir`, `pay`, `auth`, `account`, `bank`, `stock`, `invest` 등, 합계 36개)
- 확장 TLD 40개 추가(`.ai`, `.de`, `.eu`, `.sg`, `.bank`, `.cash`, `.sbs`, `.cfd`, `.win` 등, 합계 86개, 와일드카드 DNS인 `.ws`/`.ph`는 제외)
- 숫자 접미사(`number_suffixes`: 0~99, 연도 등)를 원본·로마자 표기 이름에 결합
- 한글 이름 20개 추가(`신영증권계좌`, `신영증권이벤트`, `신영펀드` 등, 합계 45개)

후보가 약 37만 개 늘어 합계 3,420,554개다.

### ⚠️ 브루트포스 접미사 사전의 커버리지 한계

`shinyounginvestment.com`, `shinyoung-trust.co.kr`, `shinyoungfamilytrust.com`,
`shinyoungfamilyheritagetrust.com` 등 실제 존재하는 사칭 후보 8개가 처음에는 브루트포스 후보
5만 개에 하나도 없었던 문제를 조사한 결과, 두 가지 원인이 확인됐다:

1. **접미사 사전 자체의 누락**: `trust`, `investment` 같은 단어가 애초에 `combosquat_suffixes`에
   없었다. 사전은 기적발 사례에서 역산한 목록이라, 아직 안 걸린 새로운 업종·브랜드 키워드는
   구조적으로 못 잡는다.
2. **다단어 복합 접미사 미지원**: `familyheritagetrust`처럼 여러 단어를 이어붙인 이름은 "접미사
   하나를 원본 이름에 붙이는" 기존 로직으로는 애초에 생성이 불가능했다.
3. (부수적으로 발견) dnstwist의 dictionary 퍼저(접미사 결합)와 tld-swap 퍼저(TLD 교체)가 서로
   조합되지 않아 "깨끗한 이름 + 접미사 + 원본이 아닌 TLD" 조합도 통째로 빠져 있었다.

세 가지 모두 코드/설정에 반영해 후보가 약 49,800개 → 약 94,000개로 늘었고, 이어서 예상 가능한
접미사를 광범위하게 확장(회사 조직 표현, 로그인/보안 단어, 코인/가상자산 단어 등
`extended_suffixes`)해 약 131,000개까지, 그중 투자/증권 일반 용어(investing/trading/market/etf/
forex 등 22개)는 신영증권 업종과 직결되는 확신도 높은 단어라 `combosquat_suffixes`(오타 체이닝까지
전부 적용)로 승격해 약 174,000개까지 늘었다. 2026-09-19에는 `extended_suffixes`도 오타 체이닝에
포함시키고 `CHAIN_TLDS`를 4개→5개(`.com.kr` 추가)로 넓혀 약 323,000개까지, 2026-09-30에는
`CHAIN_TLDS`를 5개→8개(`.org`/`.info`/`.site` 추가)로 약 515,000개까지, 2026-10-06에는 8개→11개(`.xyz`/`.cc`/`.shop` 추가)로 **약 707,000개**까지 늘었다 — 매번
`--only-new` 플래그로 그 시점까지 이미 확인한 도메인은 다시 검사하지 않고 새로 추가된 부분만
골라 확인했다 (자세한 내용은 위
["브루트포스 유사 도메인 탐지"](#v1-기존-브루트포스--검색엔진-상세-설명) 절 참고). **다만 이 접근은 근본적으로
"이미 알려진 단어를 모아둔 사전 기반"이라는 한계가 있다** — 완전히 새로운 업종 키워드(예: 지금까지
안 나온 생소한 금융상품명)를 쓴 사칭 사이트는 여전히 놓칠 수 있다. 새로운 사칭 도메인을 발견하면
그 도메인명에서 쓰인 단어를 `config/keywords.yaml`의 `extended_suffixes`(우선, 저비용)나
`combosquat_suffixes`(확신도 높은 핵심 단어로 승격 시), 복합 브랜드명 패턴이면
`compound_suffix_words`에 추가해 사전을 계속 넓혀가는 것이 이 방식의 정상적인 운영 방법이다.

### ⚠️ v2(1차 무가입·무인증 버전)의 한계 및 2차 확장 예정

- **국내 도메인(`.kr`, `.co.kr`) 커버리지 보완 필요**: `whoisds.com` 무료 NRD 피드와 `rdap.org`는
  글로벌 gTLD(`.com`, `.xyz`, `.top` 등)에 강점이 있으나, `.kr` 계열은 등록 명단·RDAP 개설일 조회에서
  누락될 수 있다. 국내 주소는 CT 로그(`ct_scan.py`)와 기존 브루트포스(`domain_scan.py`)의 `.kr` 결과를
  병행해 보완한다.
- **외부 서비스 일시 장애·레이트 리밋**: `crt.sh`, `whoisds.com`, `urlscan.io`는 공용 무료 엔드포인트이므로
  일시적인 HTTP 429/5xx 응답이 발생할 수 있으며, 재시도 및 요청 간 딜레이를 두어 대응한다.
- **2차 확장 예정 (내부 협의 후 적용)**: 메타(페이스북·인스타그램) 광고 라이브러리 감시, 네이버·구글 공식
  검색 API 전환, AI(VLM) 화면 정밀 판별, 공식 홈페이지 복제 감지 태그(카나리 토큰) — 상세 비교는
  [`docs/alternatives_review.md`](docs/alternatives_review.md) 참고.

## 설정 파일 및 문서 구조

- `config/known_domains.yaml` — `whitelist`(공식 도메인, 오탐 제거용), `blacklist_confirmed`(기적발
  사칭 도메인), `reviewed_unrelated`(사람이 열람해 무관하다고 확인한 도메인 — 도메인: 확인 근거 형태).
  새로 확인된 사칭 사이트는 리포트 검토 후 `blacklist_confirmed`에, 사칭이 아닌 무관한 사이트로
  확인되면 `reviewed_unrelated`에 직접 추가한다. `reviewed_unrelated`는 CSV에 저장된 status 값과
  무관하게 `report.py`와 v2 스캐너가 매번 새로 대조하므로, 과거에 생성된 스캔 CSV를 그대로
  써도(전체 재스캔 없이) 즉시 리포트에서 제외된다.
- `config/keywords.yaml` — 콤보스쿼팅 접미사 사전, TLD 목록, 페이지 판정 키워드, 검색 쿼리 목록.
  공격 패턴이 바뀌면(새로운 접미사 유행 등) 이 파일만 수정하면 된다.
- `docs/v2_update_summary_for_fcp.md` (`.html`, `.pdf`) — 금융소비자보호팀 대상 v2 1차 개선 요약 안내서.
- `docs/alternatives_review.md` (`.html`, `.pdf`) — 탐지 고도화 대안 9종(A~I) 비교 검토 보고서 및 시나리오별 도입 전략.
- `domain_expansion_criteria.html` — 브루트포스 후보 확장 기준 정리 문서.

## 정기 실행 가이드

이 저장소 자체는 스케줄러를 등록하지 않는다. Windows 작업 스케줄러(`schtasks`)나 cron으로 아래
배치를 원하는 주기로 등록해서 쓴다.

| 작업 | 권장 주기 | 이유 |
|---|---|---|
| **`python src/run_all.py`** *(v2 권장)* | **매일 1회** | CT 로그·NRD·urlscan·스텔스 검증·화면 촬영·신고서 초안·리포트를 5분 이내 일괄 완료 |
| `python src/domain_scan.py --blacklist-only` | 매일 (또는 필요 시) | 기적발 도메인 생존 여부만 몇 초 내 재확인 |
| `python src/domain_scan.py` (v1 전체) | 월 1회 등 저빈도 (선택) | 약 363만 개 후보 확인에 약 10~11시간 소요 (평소엔 v2 일일 실행 + 필요 시 `--only-new` 권장) |
| `python src/search_scan.py` | 수동/참고용 | Google/Bing CAPTCHA 차단 이슈 (2차 개선 시 공식 API 전환 예정) |

**기적발 도메인 전용 재확인**: `--blacklist-only`는 전체 후보를 생성하지 않고
`config/known_domains.yaml`의 `blacklist_confirmed`만 DNS/HTTP로 재확인한다. 결과는
`output/blacklist_recheck_YYYYMMDD_HHMMSS.csv`로 매 실행마다 이력이 남는다.

## 리포트 이후 절차 (수동)

`output/report_YYYYMMDD.html`(또는 `.md`) 최상단의 **"★ 0. v2 정밀 검증 결과"**(PC·모바일 캡처 썸네일,
개설일, 위험도 점수, 한글 요약)와 기존 브루트포스 섹션을 검토한 뒤:

1. 리포트에 첨부된 **PC·모바일 화면 캡처**로 사칭 여부를 1차 판별하고, 추가 확인이 필요할 때만 실제
   사이트 열람 (탐지회피 의심 도메인은 일반 네트워크/모바일 회선, `http://` 전용 링크는 `http://`로 확인)
2. `CRITICAL`/`HIGH` 사칭 확정 시 `output/evidence/YYYYMMDD/<도메인>/신고서_초안_KISA_및_등록기관.md`
   (리포트의 **[신고서 열기]** 버튼)와 첨부된 `desktop.png`, `mobile.png`를 활용해 즉시 신고:
   - KISA/KrCERT-CC(118, https://www.krcert.or.kr) 피싱사이트 차단 신고 (국문 초안 활용)
   - 해외 등록기관(Registrar)·호스팅사 Abuse 신고 (영문 초안 및 RDAP 추출 Abuse 메일 활용)
   - Google Safe Browsing 등 브라우저사 위험사이트 등록 신청
3. 확인된 사칭 도메인은 `config/known_domains.yaml`의 `blacklist_confirmed`에 추가해 다음 스캔부터
   중복 검토되지 않도록 관리
4. 검토 결과 사칭이 아닌 무관한 사이트(동명 계열사/업체 등)로 확인되면 `config/known_domains.yaml`의
   `reviewed_unrelated`에 도메인과 확인 근거를 추가 — 이후 스캔·리포트에서 자동으로 제외된다
