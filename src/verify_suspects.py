"""[대안 H + G 일부] 스텔스 듀얼 검증, RDAP, TLS 인증서 피벗, 화면 촬영, 위험도 점수화 및 신고 패키지 생성.

가입·API 키·외부 AI 없이 100% 로컬/공개 프로토콜로 동작한다:
1. 일반 고객 PC + 한국 스마트폰(iPhone) 환경으로 이중 접속 (모바일 전용 클로킹 탐지)
2. RDAP(rdap.org)로 도메인 등록일(신규 개설 여부)·등록기관·Abuse 신고 이메일 자동 조회
3. TLS 인증서 직접 검사로 발급기관·발급일·SAN(동일 인증서에 묶인 형제 도메인) 자동 추출
4. Playwright(설치 시) 또는 Microsoft Edge/Chrome 헤드리스로 PC/모바일 화면 사진 자동 촬영
5. Pillow dHash 기반 로컬 화면 유사도 비교 + 파비콘 해시 비교 (외부 AI 반출 0%)
6. 피싱 행위 신호(로그인/계좌 폼, .apk 설치 링크, 카카오톡/텔레그램 유도, 모바일 클로킹) 추출
7. 0~100점 위험도 스코어링 + 금융소비자보호팀용 쉬운 한글 요약
8. 고위험(45점 이상) 사이트는 KISA(118) & 해외 등록기관 신고서 초안 + 화면 사진 자동 패키징
"""

import argparse
import concurrent.futures
import csv
import datetime
import glob
import hashlib
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.parse
from pathlib import Path

import requests
import urllib3
from PIL import Image

from common import (
    DESKTOP_UA,
    MOBILE_UA,
    OUTPUT_DIR,
    display_domain,
    load_known_domains,
    match_brand_domain,
    normalize_domain,
    tag_known_status,
)
from storage import init_db, record_run, update_verification

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

HTTP_TIMEOUT = 8.0
RDAP_TIMEOUT = 8.0

# 공식 사이트 비교용 기준 파일 저장 위치
BASELINE_DIR = OUTPUT_DIR / "_baseline"
OFFICIAL_URL = "https://www.shinyoung.com"

# 피싱 행위 신호 정규식
BRAND_TEXT_PATTERNS = [
    ("신영증권", re.compile(r"신영증권", re.I)),
    ("Shinyoung Securities", re.compile(r"shinyoung\s*securities", re.I)),
    ("SHINYOUNG", re.compile(r"shinyoung", re.I)),
    ("고객센터 1588-8588", re.compile(r"1588[-\s]?8588")),
    ("신영자산운용/헤리티지", re.compile(r"신영자산운용|패밀리\s*헤리티지|family\s*heritage", re.I)),
]

FORM_LURE_PATTERNS = [
    re.compile(r'<input[^>]+type=["\']?password', re.I),
    re.compile(r"계좌번호|입금계좌|출금신청|비밀번호|보안카드|본인인증|비대면\s*계좌", re.I),
]

MESSENGER_LURE_PATTERNS = [
    ("카카오톡 오픈채팅/채널", re.compile(r"open\.kakao\.com|pf\.kakao\.com|kakaotalk://", re.I)),
    ("텔레그램 유도", re.compile(r"https?://t\.me/|telegram\.me/|tg://", re.I)),
    ("네이버 밴드/라인 유도", re.compile(r"band\.us/|line\.me/", re.I)),
    ("주식 리딩방/VIP 유도 문구", re.compile(r"리딩방|무료\s*추천주|급등주|VIP\s*방|공모주\s*청약|비상장\s*주식", re.I)),
]

APP_LURE_PATTERNS = [
    ("APK 직접 설치 링크", re.compile(r"\.apk\b", re.I)),
    ("iOS 비공식 앱 설치(Enterprise/TestFlight)", re.compile(r"itms-services://|testflight\.apple\.com", re.I)),
    ("MTS/앱 다운로드 유도", re.compile(r"앱\s*다운로드|앱\s*설치|MTS\s*다운로드", re.I)),
]

PARKING_PATTERNS = re.compile(
    r"buy this domain|domain is for sale|hugedomains|sedoparking|dan\.com|afternic|godaddy\.com/forsale|도메인\s*판매",
    re.I,
)


def find_browser_exe() -> str | None:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for path in candidates:
        if Path(path).exists():
            return path
    return shutil.which("msedge") or shutil.which("chrome") or shutil.which("chromium")


BROWSER_EXE = find_browser_exe()


def compute_dhash(image_path: Path, hash_size: int = 8) -> int | None:
    """Pillow로 64비트 차이 해시(dHash)를 계산해 로컬 화면 시각 유사도를 비교한다."""
    try:
        with Image.open(image_path) as img:
            gray = img.convert("L").resize((hash_size + 1, hash_size), Image.Resampling.LANCZOS)
            pixels = list(gray.getdata())
            bits = 0
            for row in range(hash_size):
                row_start = row * (hash_size + 1)
                for col in range(hash_size):
                    bits = (bits << 1) | (1 if pixels[row_start + col] > pixels[row_start + col + 1] else 0)
            return bits
    except Exception:
        return None


def dhash_similarity_pct(h1: int | None, h2: int | None) -> int:
    if h1 is None or h2 is None:
        return 0
    dist = (h1 ^ h2).bit_count()
    return max(0, int(round((64 - dist) / 64 * 100)))


def fetch_favicon_sha256(base_url: str) -> str | None:
    try:
        parsed = urllib.parse.urlparse(base_url)
        fav_url = f"{parsed.scheme}://{parsed.netloc}/favicon.ico"
        resp = requests.get(fav_url, headers={"User-Agent": DESKTOP_UA}, timeout=5, verify=False)
        if resp.status_code == 200 and 100 <= len(resp.content) <= 500_000:
            return hashlib.sha256(resp.content).hexdigest()
    except requests.RequestException:
        pass
    return None


def capture_screenshot(url: str, out_path: Path, mobile: bool = False, timeout: int = 18) -> bool:
    """Microsoft Edge/Chrome 헤드리스로 안전하게(다운로드 차단) 화면을 촬영한다."""
    if not BROWSER_EXE or not url:
        return False
    out_path.parent.mkdir(parents=True, exist_ok=True)
    ua = MOBILE_UA if mobile else DESKTOP_UA
    win_size = "390,844" if mobile else "1280,800"
    cmd = [
        BROWSER_EXE,
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--disable-extensions",
        "--disable-background-networking",
        "--disable-sync",
        "--ignore-certificate-errors",
        "--lang=ko-KR",
        f"--user-agent={ua}",
        f"--window-size={win_size}",
        "--virtual-time-budget=4000",
        f"--screenshot={out_path}",
        url,
    ]
    try:
        subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        return out_path.exists() and out_path.stat().st_size > 1500
    except Exception:
        return False


def ensure_official_baseline() -> dict:
    """공식 신영증권 사이트의 기준 화면 dHash와 파비콘 SHA256을 1회 생성·캐시한다."""
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)
    meta_path = BASELINE_DIR / "baseline.json"
    shot_path = BASELINE_DIR / "official_desktop.png"

    if meta_path.exists() and shot_path.exists():
        try:
            return json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            pass

    fav_hash = fetch_favicon_sha256(OFFICIAL_URL)
    dhash_val = None
    if capture_screenshot(OFFICIAL_URL, shot_path, mobile=False):
        dhash_val = compute_dhash(shot_path)

    meta = {
        "url": OFFICIAL_URL,
        "favicon_sha256": fav_hash,
        "desktop_dhash": dhash_val,
        "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return meta


def lookup_rdap(domain: str) -> dict:
    """IANA RDAP(rdap.org)으로 도메인 등록일·등록기관·Abuse 이메일을 무료 조회한다."""
    info = {
        "rdap_created": "",
        "domain_age_days": None,
        "registrar": "",
        "abuse_email": "",
    }
    # 서브도메인인 경우 apex 도메인으로 RDAP 조회
    parts = domain.split(".")
    two_level = {"co", "com", "or", "ne", "pe", "re", "go", "ac", "org", "net"}
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in two_level:
        apex = ".".join(parts[-3:])
    elif len(parts) >= 2:
        apex = ".".join(parts[-2:])
    else:
        apex = domain

    try:
        resp = requests.get(
            f"https://rdap.org/domain/{apex}",
            headers={"User-Agent": DESKTOP_UA, "Accept": "application/rdap+json, application/json"},
            timeout=RDAP_TIMEOUT,
        )
        if resp.status_code != 200:
            return info
        data = resp.json()

        for ev in data.get("events", []) or []:
            if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                raw_dt = str(ev["eventDate"])
                info["rdap_created"] = raw_dt[:10]
                try:
                    dt = datetime.datetime.fromisoformat(raw_dt.replace("Z", "+00:00"))
                    age = (datetime.datetime.now(datetime.timezone.utc) - dt).days
                    info["domain_age_days"] = max(0, age)
                except ValueError:
                    pass
                break

        def walk_entities(entities):
            for ent in entities or []:
                roles = ent.get("roles") or []
                vcard = ent.get("vcardArray") or []
                entries = vcard[1] if len(vcard) > 1 and isinstance(vcard[1], list) else []
                fn_val = ""
                email_val = ""
                for item in entries:
                    if not isinstance(item, list) or len(item) < 4:
                        continue
                    if item[0] == "fn" and item[3]:
                        fn_val = str(item[3])
                    elif item[0] == "email" and item[3]:
                        email_val = str(item[3])
                if "registrar" in roles and fn_val and not info["registrar"]:
                    info["registrar"] = fn_val
                if "abuse" in roles and email_val and not info["abuse_email"]:
                    info["abuse_email"] = email_val
                elif "registrar" in roles and email_val and not info["abuse_email"]:
                    info["abuse_email"] = email_val
                walk_entities(ent.get("entities"))

        walk_entities(data.get("entities"))
    except (requests.RequestException, ValueError):
        pass
    return info


def inspect_tls_cert(host: str) -> dict:
    """443 포트의 TLS 인증서를 직접 읽어 발급기관·발급일·SAN(형제 도메인)을 추출한다."""
    info = {
        "cert_issuer": "",
        "cert_not_before": "",
        "cert_age_days": None,
        "cert_sans": [],
    }
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, 443), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                # verify_mode=CERT_NONE에서는 getpeercert()가 빈 dict이므로 검증 모드로 한 번 더 시도
                pass
        ctx_v = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=4) as sock:
            with ctx_v.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                issuer_parts = []
                for rdn in cert.get("issuer", []):
                    for k, v in rdn:
                        if k in ("organizationName", "commonName"):
                            issuer_parts.append(str(v))
                info["cert_issuer"] = " / ".join(dict.fromkeys(issuer_parts))
                nb = cert.get("notBefore")
                if nb:
                    dt = datetime.datetime.strptime(nb, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=datetime.timezone.utc
                    )
                    info["cert_not_before"] = dt.strftime("%Y-%m-%d")
                    info["cert_age_days"] = max(0, (datetime.datetime.now(datetime.timezone.utc) - dt).days)
                sans = [
                    normalize_domain(v)
                    for k, v in (cert.get("subjectAltName") or [])
                    if k == "DNS"
                ]
                info["cert_sans"] = sorted({s for s in sans if s and s != normalize_domain(host)})[:20]
    except Exception:
        pass
    return info


def resolve_ip(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except OSError:
        return ""


def fetch_page(domain: str, ua: str) -> dict:
    """스텔스 UA로 HTTPS -> HTTP 순으로 접속하고 apex 실패 시 www. 폴백을 시도한다."""
    targets = [domain] if domain.startswith("www.") else [domain, f"www.{domain}"]
    for target in targets:
        for scheme in ("https", "http"):
            try:
                resp = requests.get(
                    f"{scheme}://{target}",
                    headers={
                        "User-Agent": ua,
                        "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7",
                        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    },
                    timeout=HTTP_TIMEOUT,
                    allow_redirects=True,
                )
                text = resp.content.decode(resp.apparent_encoding or "utf-8", errors="ignore")
                title_m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
                title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:200] if title_m else ""
                return {
                    "ok": True,
                    "https_ok": scheme == "https",
                    "scheme": scheme,
                    "target_host": target,
                    "http_status": resp.status_code,
                    "final_url": resp.url,
                    "title": title,
                    "text": text[:150_000],
                    "text_len": len(text),
                }
            except requests.RequestException:
                continue
    return {"ok": False, "https_ok": False, "scheme": "", "target_host": domain, "http_status": None, "final_url": "", "title": "", "text": "", "text_len": 0}


def extract_signals(text: str) -> dict:
    brand_hits = [name for name, pat in BRAND_TEXT_PATTERNS if pat.search(text)]
    has_form = any(pat.search(text) for pat in FORM_LURE_PATTERNS)
    messenger_hits = [name for name, pat in MESSENGER_LURE_PATTERNS if pat.search(text)]
    app_hits = [name for name, pat in APP_LURE_PATTERNS if pat.search(text)]
    is_parking = bool(PARKING_PATTERNS.search(text))
    return {
        "brand_hits": brand_hits,
        "has_form": has_form,
        "messenger_hits": messenger_hits,
        "app_hits": app_hits,
        "is_parking": is_parking,
    }


def write_evidence_package(
    record: dict,
    today_str: str,
    desktop_shot: Path | None,
    mobile_shot: Path | None,
) -> Path:
    """고위험 도메인에 대해 KISA(118) 및 해외 등록기관 신고서 초안 + 화면 사진 패키지를 생성한다."""
    safe_dir_name = re.sub(r"[^a-zA-Z0-9._-]", "_", record["domain"])
    ev_dir = OUTPUT_DIR / "evidence" / today_str / safe_dir_name
    ev_dir.mkdir(parents=True, exist_ok=True)

    if desktop_shot and desktop_shot.exists():
        shutil.copy2(desktop_shot, ev_dir / "desktop.png")
    if mobile_shot and mobile_shot.exists():
        shutil.copy2(mobile_shot, ev_dir / "mobile.png")

    (ev_dir / "evidence_meta.json").write_text(
        json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    abuse_to = record.get("abuse_email") or "(WHOIS/등록기관 홈페이지에서 Abuse 메일 확인 필요)"
    registrar = record.get("registrar") or "미확인"
    age_str = f"{record['domain_age_days']}일 전 ({record['rdap_created']})" if record.get("domain_age_days") is not None else "미확인"
    signals_str = ", ".join(record.get("signals", [])) or "없음"

    draft = f"""# 신영증권 사칭 의심 사이트 신고서 초안

- **대상 도메인**: `{display_domain(record['domain'])}`
- **최종 접속 URL**: {record.get('final_url') or '(미접속)'}
- **위험도 판정**: **{record['risk_level']} ({record['risk_score']}점 / 100점)**
- **탐지 요약**: {record.get('summary_ko')}
- **확인된 IP**: {record.get('ip') or '미확인'}
- **도메인 개설일**: {age_str}
- **등록기관(Registrar)**: {registrar}
- **등록기관 신고 메일**: {abuse_to}
- **포착된 위험 신호**: {signals_str}
- **첨부 증거 파일**: `desktop.png` (PC 화면), `mobile.png` (스마트폰 화면), `evidence_meta.json` (기술 메타데이터)

---

## 1. KISA / KrCERT-CC (118) 신고용 국문 초안

- **신고 유형**: 금융기관(신영증권) 사칭 피싱 사이트 차단 요청
- **사칭 대상**: 신영증권 주식회사 (공식 홈페이지: https://www.shinyoung.com)
- **의심 URL**: {record.get('final_url') or 'https://' + record['domain']}
- **발견 일시**: {record.get('checked_at')}
- **상세 내용**:
  신영증권 명의를 도용한 것으로 의심되는 사칭 사이트({record['domain']})가 확인되었습니다.
  {record.get('summary_ko')}
  금융소비자 피해 예방을 위해 신속한 검토 및 접속 차단 조치를 요청드립니다.
  (PC·모바일 화면 캡처 이미지 첨부)

---

## 2. 해외 등록기관(Registrar) Abuse 신고용 영문 초안

- **To**: {abuse_to}
- **Subject**: [URGENT] Phishing / Brand Impersonation Takedown Request — {record['domain']} (Impersonating Shinyoung Securities)

Dear Abuse Team ({registrar}),

We are writing to report a domain registered through your service that is suspected of impersonating **Shinyoung Securities Co., Ltd.** (official website: https://www.shinyoung.com), a licensed financial institution in South Korea.

- **Reported Domain**: {record['domain']}
- **Observed URL**: {record.get('final_url') or 'https://' + record['domain']}
- **Resolved IP**: {record.get('ip') or 'N/A'}
- **Domain Creation Date**: {record.get('rdap_created') or 'N/A'}
- **Observed Indicators**: {signals_str}

Screenshots and technical metadata are attached as evidence. To protect financial consumers from potential fraud, we kindly request your prompt investigation and suspension of this domain.

Sincerely,
Financial Consumer Protection Team, Shinyoung Securities Co., Ltd.
"""
    (ev_dir / "신고서_초안_KISA_및_등록기관.md").write_text(draft, encoding="utf-8")
    return ev_dir


def verify_one(
    domain: str,
    sources: list[str],
    baseline: dict,
    today_str: str,
    take_screenshots: bool,
    whitelist: set[str],
    blacklist: set[str],
    reviewed: dict[str, str],
) -> dict:
    d = normalize_domain(domain)
    known_status = tag_known_status(d, whitelist, blacklist, reviewed)

    ip = resolve_ip(d) or resolve_ip(f"www.{d}")
    desktop = fetch_page(d, DESKTOP_UA)
    mobile = fetch_page(d, MOBILE_UA)

    rdap = lookup_rdap(d)
    tls = inspect_tls_cert(desktop["target_host"] if desktop["ok"] else d)

    # 모바일 전용 클로킹 감지: PC는 실패/403/빈 화면인데 모바일은 200 OK이거나, 제목/길이가 크게 다름
    mobile_cloaking = False
    if mobile["ok"] and not desktop["ok"]:
        mobile_cloaking = True
    elif mobile["ok"] and desktop["ok"]:
        if desktop["http_status"] in (403, 404, 500, 503) and mobile["http_status"] == 200:
            mobile_cloaking = True
        elif mobile["title"] and desktop["title"] and mobile["title"] != desktop["title"]:
            if any(p.search(mobile["title"]) for _, p in BRAND_TEXT_PATTERNS):
                mobile_cloaking = True

    combined_text = (desktop.get("text") or "") + "\n" + (mobile.get("text") or "")
    sig = extract_signals(combined_text)

    primary = mobile if (mobile_cloaking and mobile["ok"]) else (desktop if desktop["ok"] else mobile)
    final_url = primary.get("final_url") or ""
    http_status = primary.get("http_status")
    https_ok = bool(desktop.get("https_ok") or mobile.get("https_ok"))

    # 파비콘 & 로컬 화면 유사도 비교
    favicon_match = False
    if final_url and baseline.get("favicon_sha256"):
        cand_fav = fetch_favicon_sha256(final_url)
        if cand_fav and cand_fav == baseline["favicon_sha256"]:
            favicon_match = True

    desktop_shot_path: Path | None = None
    mobile_shot_path: Path | None = None
    visual_sim_pct = 0
    if take_screenshots and final_url:
        shot_dir = OUTPUT_DIR / "screenshots" / today_str
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", d)
        dp = shot_dir / f"{safe_name}_desktop.png"
        mp = shot_dir / f"{safe_name}_mobile.png"
        if capture_screenshot(final_url, dp, mobile=False):
            desktop_shot_path = dp
            visual_sim_pct = dhash_similarity_pct(compute_dhash(dp), baseline.get("desktop_dhash"))
        if capture_screenshot(final_url, mp, mobile=True):
            mobile_shot_path = mp

    # 다중 신호 위험도 점수 계산 (0~100)
    score = 0
    signals: list[str] = []
    reasons_ko: list[str] = []

    matched_brand, match_type, sim_score, _ = match_brand_domain(d)

    if known_status == "ALREADY_CONFIRMED":
        score += 40
        signals.append("기적발 사칭 도메인")
        reasons_ko.append("이미 사칭으로 확정된 도메인")

    if sig["brand_hits"]:
        pts = 35 if any(k in sig["brand_hits"] for k in ("신영증권", "Shinyoung Securities", "고객센터 1588-8588")) else 22
        score += pts
        signals.append(f"화면 내 신영 표기({', '.join(sig['brand_hits'][:2])})")
        reasons_ko.append(f"페이지에 '{sig['brand_hits'][0]}' 문구가 포함됨")

    if favicon_match:
        score += 35
        signals.append("공식 파비콘(로고 아이콘) 동일")
        reasons_ko.append("신영증권 공식 홈페이지와 동일한 로고 아이콘(파비콘) 사용")

    if visual_sim_pct >= 80:
        score += 25
        signals.append(f"공식 화면 시각 유사({visual_sim_pct}%)")
        reasons_ko.append(f"공식 홈페이지 화면 구조와 {visual_sim_pct}% 유사")

    if sig["has_form"]:
        score += 18
        signals.append("로그인/계좌·입금 입력 폼")
        reasons_ko.append("비밀번호·계좌번호 등 민감 정보 입력 화면 존재")

    if sig["messenger_hits"]:
        score += 20
        signals.append(f"메신저/리딩방 유도({', '.join(sig['messenger_hits'][:2])})")
        reasons_ko.append(f"{sig['messenger_hits'][0]} 링크/문구 포착")

    if sig["app_hits"]:
        score += 25
        signals.append(f"가짜 앱/APK 유도({', '.join(sig['app_hits'][:2])})")
        reasons_ko.append(f"{sig['app_hits'][0]} 확인")

    if mobile_cloaking:
        score += 25
        signals.append("모바일 전용 숨김(클로킹) 의심")
        reasons_ko.append("PC와 스마트폰에서 다른 화면/응답을 보여주는 숨바꼭질 정황")

    if rdap["domain_age_days"] is not None:
        if rdap["domain_age_days"] <= 30:
            score += 20
            signals.append(f"초신규 개설({rdap['domain_age_days']}일차)")
            reasons_ko.append(f"도메인이 불과 {rdap['domain_age_days']}일 전({rdap['rdap_created']})에 새로 개설됨")
        elif rdap["domain_age_days"] <= 90:
            score += 10
            signals.append(f"최근 개설({rdap['domain_age_days']}일차)")
            reasons_ko.append(f"최근 3개월 이내({rdap['rdap_created']}) 개설된 도메인")

    if tls["cert_age_days"] is not None and tls["cert_age_days"] <= 14:
        score += 8
        signals.append(f"최근 인증서 발급({tls['cert_age_days']}일차)")

    if primary["ok"] and not https_ok:
        score += 10
        signals.append("보안접속(HTTPS) 미지원/깨짐")
        reasons_ko.append("정상 금융사와 달리 HTTPS 보안 접속이 안 됨")

    if matched_brand and match_type in ("exact_substring", "lookalike_substring", "hangul_match"):
        score += 12
        signals.append(f"도메인명 신영 유사({match_type})")

    if sig["is_parking"]:
        score = max(0, score - 25)
        signals.append("도메인 판매/파킹 화면")
        reasons_ko.append("도메인 판매·파킹 페이지로 추정됨")

    if not primary["ok"] and not ip:
        score = min(score, 25)
        reasons_ko.append("현재 웹 접속 불가(미연결 또는 차단 상태)")

    score = max(0, min(100, score))

    if score >= 70:
        risk_level = "CRITICAL"
    elif score >= 45:
        risk_level = "HIGH"
    elif score >= 20:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    if known_status:
        final_status = known_status
    elif risk_level in ("CRITICAL", "HIGH"):
        final_status = "NEW_SUSPECT"
    elif not primary["ok"] and not ip:
        final_status = "INACTIVE"
    elif sig["brand_hits"]:
        final_status = "NEW_SUSPECT"
    else:
        final_status = "NO_MATCH"

    summary_ko = "; ".join(reasons_ko) if reasons_ko else "특이 사칭 신호 미확인 (단순 등록 또는 무관 사이트)"

    record = {
        "domain": d,
        "status": final_status,
        "risk_score": score,
        "risk_level": risk_level,
        "sources": ", ".join(sorted(set(sources))),
        "ip": ip,
        "final_url": final_url,
        "http_status": http_status,
        "https_ok": https_ok,
        "mobile_cloaking": mobile_cloaking,
        "page_title": primary.get("title") or "",
        "rdap_created": rdap["rdap_created"],
        "domain_age_days": rdap["domain_age_days"],
        "registrar": rdap["registrar"],
        "abuse_email": rdap["abuse_email"],
        "cert_issuer": tls["cert_issuer"],
        "cert_not_before": tls["cert_not_before"],
        "cert_sans": ", ".join(tls["cert_sans"]),
        "favicon_match": favicon_match,
        "visual_sim_pct": visual_sim_pct,
        "signals": signals,
        "signals_text": " | ".join(signals),
        "summary_ko": summary_ko,
        "desktop_screenshot": str(desktop_shot_path.relative_to(OUTPUT_DIR)).replace("\\", "/") if desktop_shot_path else "",
        "mobile_screenshot": str(mobile_shot_path.relative_to(OUTPUT_DIR)).replace("\\", "/") if mobile_shot_path else "",
        "evidence_dir": "",
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }

    if risk_level in ("CRITICAL", "HIGH") and known_status not in ("WHITELISTED", "REVIEWED_UNRELATED"):
        ev_dir = write_evidence_package(record, today_str, desktop_shot_path, mobile_shot_path)
        record["evidence_dir"] = str(ev_dir.relative_to(OUTPUT_DIR)).replace("\\", "/")

    update_verification(d, record)
    return record


def latest_csv(pattern: str) -> Path | None:
    matches = sorted(glob.glob(str(OUTPUT_DIR / pattern)))
    return Path(matches[-1]) if matches else None


def collect_candidates(
    include_domain_scan: bool = True, max_candidates: int = 80, all_listed: bool = False
) -> dict[str, list[str]]:
    """최신 CT·NRD·urlscan·(선택)domain_scan 결과에서 정밀 검증할 후보 도메인을 모은다."""
    whitelist, blacklist, reviewed = load_known_domains()
    cand_map: dict[str, list[str]] = {}

    def add(domain: str, src: str):
        d = normalize_domain(domain)
        if not d or "." not in d:
            return
        known = tag_known_status(d, whitelist, blacklist, reviewed)
        if known in ("WHITELISTED", "REVIEWED_UNRELATED"):
            return
        cand_map.setdefault(d, [])
        if src not in cand_map[d]:
            cand_map[d].append(src)

    # 1) CT 로그
    p_ct = latest_csv("ct_scan_*.csv")
    if p_ct:
        with open(p_ct, encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                if row.get("status") in ("NEW_CANDIDATE", "ALREADY_CONFIRMED"):
                    add(row["domain"], "ct_log")

    # 2) NRD 신규 등록 피드
    p_nrd = latest_csv("nrd_scan_*.csv")
    if p_nrd:
        with open(p_nrd, encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                if row.get("status") in ("NEW_CANDIDATE", "ALREADY_CONFIRMED"):
                    add(row["domain"], "nrd_feed")

    # 3) urlscan.io 자산 헌팅
    p_us = latest_csv("urlscan_hunt_*.csv")
    if p_us:
        with open(p_us, encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                if row.get("status") in ("NEW_CANDIDATE", "ALREADY_CONFIRMED"):
                    add(row["domain"], f"urlscan:{row.get('hunt_tag', 'hunt')}")

    # 4) 기존 domain_scan의 NEW_SUSPECT만 (305만 건 전체를 읽지 않고 상단 상태만 빠르게 필터)
    if include_domain_scan:
        p_ds = latest_csv("domain_scan_*.csv")
        if p_ds:
            with open(p_ds, encoding="utf-8-sig") as f:
                for row in csv.DictReader(f):
                    st = row.get("status")
                    # all_listed(2026-12-04): 리포트에 오르는 등록 도메인 전체를 다시 정밀 검증
                    if st == "NEW_SUSPECT" or (all_listed and st not in ("NOT_REGISTERED", "DNS_ERROR")):
                        add(row["domain"], "brute_force")
                    elif st == "NOT_REGISTERED":
                        # domain_scan CSV는 STATUS_ORDER 순 정렬되어 있으므로 NOT_REGISTERED 나오면 종료
                        break

    # 5) all_listed: 검색엔진 스캔 결과 도메인도 포함
    if all_listed:
        p_ss = latest_csv("search_scan_*.csv")
        if p_ss:
            with open(p_ss, encoding="utf-8-sig") as f:
                for row in csv.DictReader(f):
                    if row.get("status") == "NEW_SUSPECT" and row.get("domain"):
                        add(row["domain"], "search_engine")

    # 기적발 도메인 중 활성 여부 추적용으로 후보가 너무 많지 않으면 제한 적용
    if len(cand_map) > max_candidates:
        # urlscan / nrd / brute_force 우선, 그 다음 ct_log
        ordered = sorted(
            cand_map.items(),
            key=lambda kv: (
                0 if any(s.startswith("urlscan") or s in ("nrd_feed", "brute_force") for s in kv[1]) else 1,
                kv[0],
            ),
        )[:max_candidates]
        cand_map = dict(ordered)

    return cand_map


def run_verify(
    domains: list[str] | None = None,
    workers: int = 6,
    take_screenshots: bool = True,
    max_candidates: int = 80,
    all_listed: bool = False,
) -> Path:
    init_db()
    whitelist, blacklist, reviewed = load_known_domains()
    today_str = datetime.date.today().strftime("%Y%m%d")

    if domains:
        cand_map = {normalize_domain(d): ["manual"] for d in domains if normalize_domain(d)}
    else:
        cand_map = collect_candidates(include_domain_scan=True, max_candidates=max_candidates, all_listed=all_listed)

    print(
        f"[verify_suspects] 정밀 검증 대상 {len(cand_map)}개 "
        f"(브라우저 촬영: {'ON - ' + Path(BROWSER_EXE).name if (take_screenshots and BROWSER_EXE) else 'OFF'})",
        file=sys.stderr,
    )

    baseline = ensure_official_baseline() if take_screenshots else {}

    results: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(
                verify_one,
                d,
                srcs,
                baseline,
                today_str,
                take_screenshots,
                whitelist,
                blacklist,
                reviewed,
            ): d
            for d, srcs in cand_map.items()
        }
        done = 0
        for fut in concurrent.futures.as_completed(futs):
            done += 1
            rec = fut.result()
            results.append(rec)
            if done % 10 == 0 or done == len(futs):
                print(
                    f"[verify_suspects] {done}/{len(futs)} 완료 "
                    f"(최근: {rec['domain']} -> {rec['risk_level']} {rec['risk_score']}점)",
                    file=sys.stderr,
                )

    results.sort(key=lambda r: (-r["risk_score"], r["domain"]))

    OUTPUT_DIR.mkdir(exist_ok=True)
    out_path = OUTPUT_DIR / f"verified_{today_str}.csv"
    fieldnames = [
        "domain", "status", "risk_score", "risk_level", "sources", "ip", "final_url",
        "http_status", "https_ok", "mobile_cloaking", "page_title",
        "rdap_created", "domain_age_days", "registrar", "abuse_email",
        "cert_issuer", "cert_not_before", "cert_sans", "favicon_match", "visual_sim_pct",
        "signals_text", "summary_ko", "desktop_screenshot", "mobile_screenshot", "evidence_dir", "checked_at",
    ]
    with open(out_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            writer.writerow({k: r.get(k, "") for k in fieldnames})

    high_cnt = sum(1 for r in results if r["risk_level"] in ("CRITICAL", "HIGH"))
    record_run("verify_suspects", len(cand_map), high_cnt, 0, note=f"screenshots={take_screenshots}")
    print(
        f"[verify_suspects] 완료: {len(results)}개 정밀 검증 -> "
        f"CRITICAL/HIGH {high_cnt}건 (증거 패키지 자동 생성됨) -> {out_path}"
    )
    return out_path


def main():
    parser = argparse.ArgumentParser(description="사칭 의심 도메인 스텔스 듀얼 검증·촬영·위험도 점수화")
    parser.add_argument("--domains", nargs="+", help="직접 지정한 도메인만 검증")
    parser.add_argument("--workers", type=int, default=6, help="동시 검증 스레드 수 (기본 6)")
    parser.add_argument("--no-screenshots", action="store_true", help="화면 촬영 생략 (속도 우선)")
    parser.add_argument("--max-candidates", type=int, default=80, help="최대 검증 후보 수 (기본 80)")
    parser.add_argument(
        "--all-listed",
        action="store_true",
        help="NEW_SUSPECT뿐 아니라 리포트 목록의 등록 도메인 전체(클로킹 의심·키워드 불일치·무응답·기적발,"
        " 검색엔진 결과 포함)를 다시 정밀 검증. --max-candidates를 충분히 크게 함께 지정할 것",
    )
    args = parser.parse_args()

    run_verify(
        domains=args.domains,
        workers=args.workers,
        take_screenshots=not args.no_screenshots,
        max_candidates=args.max_candidates,
        all_listed=args.all_listed,
    )


if __name__ == "__main__":
    main()
