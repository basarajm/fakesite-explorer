"""[대안 A] Certificate Transparency (CT) 로그 기반 사칭 도메인 탐지 (가입/API 키 불필요).

전 세계 공개 인증기관(Let's Encrypt, ZeroSSL, Cloudflare 등)이 HTTPS 인증서를 발급할 때
자동 기록되는 공개 CT 로그(crt.sh)에서 신영증권 관련 패턴이 포함된 도메인을 실시간/일배치로 수집한다.
미등록 도메인에 대한 불필요한 DNS 질의가 0건이며, 전 세계 모든 TLD·서브도메인·복합어를 포착한다.
"""

import argparse
import csv
import datetime
import sys
import time
from pathlib import Path

import requests

from common import (
    DESKTOP_UA,
    OUTPUT_DIR,
    load_known_domains,
    match_brand_domain,
    normalize_domain,
    tag_known_status,
)
from storage import init_db, record_run, upsert_discovery

CRTSH_URL = "https://crt.sh/"

# crt.sh LIKE 검색 패턴 (가입/인증 불필요). 핵심 표기 + 로마자 변형 + 기적발 오타 계열
DEFAULT_PATTERNS = [
    "%shinyoung%",
    "%shinyeong%",
    "%sinyeong%",
    "%sinyoung%",
    "%shinyong%",
    "%shlnyong%",
    "%shlnyoung%",
    "%shinyoun%",
    # 2026-12-04 확장: 나머지 로마자 표기·기적발 유사 표기·한글 도메인(punycode)
    "%shinyung%",
    "%sinyung%",
    "%sinyong%",
    "%shinyeoung%",
    "%sinyeoung%",
    "%shinyeung%",
    "%shlnyeong%",
    "%shinyoug%",
    "%shinnyoung%",
    "%shinyouung%",
    "%xn--zf0bl81bxicv3e%",  # 신영증권 (기존 xn--9i1b86k는 신영증권의 punycode가 아니어서 교체)
    "%xn--zv4b80d%",          # 신영, 신영투자(xn--zv4b80dh8anyw) 등 "신영"으로 시작하는 이름
    "%xn--jj0b780bxici9a%",   # 신영금융
    "%xn--zf4b13bx3ditavbw5f%",  # 신영자산운용
]


def query_crtsh(pattern: str, timeout: int = 20, retries: int = 2) -> list[dict]:
    """crt.sh JSON 엔드포인트에서 패턴과 일치하는 인증서 목록을 조회한다."""
    for attempt in range(1, retries + 1):
        try:
            resp = requests.get(
                CRTSH_URL,
                params={"q": pattern, "output": "json", "deduplicate": "Y"},
                headers={"User-Agent": DESKTOP_UA, "Accept": "application/json"},
                timeout=timeout,
            )
            if resp.status_code == 200:
                if not resp.text.strip():
                    return []
                return resp.json()
            if resp.status_code in (429, 502, 503, 504):
                wait = 3 * attempt
                print(f"[ct_scan] crt.sh '{pattern}' HTTP {resp.status_code}, {wait}초 후 재시도...", file=sys.stderr)
                time.sleep(wait)
                continue
            print(f"[ct_scan] crt.sh '{pattern}' HTTP {resp.status_code} (건너뜀)", file=sys.stderr)
            return []
        except (requests.RequestException, ValueError) as exc:
            wait = 3 * attempt
            print(f"[ct_scan] crt.sh '{pattern}' 오류 ({attempt}/{retries}): {exc}", file=sys.stderr)
            if attempt < retries:
                time.sleep(wait)
    return []


def parse_ct_date(raw: str | None) -> datetime.datetime | None:
    if not raw:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.datetime.strptime(raw.split("+")[0].rstrip("Z"), fmt).replace(
                tzinfo=datetime.timezone.utc
            )
        except ValueError:
            continue
    return None


def run_ct_scan(patterns: list[str], days: int | None = 90) -> Path:
    init_db()
    whitelist, blacklist, reviewed = load_known_domains()
    cutoff = None
    if days is not None and days > 0:
        cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)

    found: dict[str, dict] = {}
    total_certs = 0

    for idx, pattern in enumerate(patterns, start=1):
        print(f"[ct_scan] ({idx}/{len(patterns)}) crt.sh 조회 중: {pattern}", file=sys.stderr)
        entries = query_crtsh(pattern)
        total_certs += len(entries)

        for entry in entries:
            logged_dt = parse_ct_date(entry.get("entry_timestamp") or entry.get("not_before"))
            if cutoff and logged_dt and logged_dt < cutoff:
                continue

            issuer = str(entry.get("issuer_name") or "").strip()
            not_before = str(entry.get("not_before") or "").strip()
            not_after = str(entry.get("not_after") or "").strip()
            cert_id = str(entry.get("id") or "")

            name_value = str(entry.get("name_value") or "")
            common_name = str(entry.get("common_name") or "")
            raw_names = set(name_value.splitlines()) | ({common_name} if common_name else set())

            for raw in raw_names:
                domain = normalize_domain(raw)
                if not domain or "." not in domain or " " in domain:
                    continue

                known_status = tag_known_status(domain, whitelist, blacklist, reviewed)
                matched, match_type, sim_score, matched_term = match_brand_domain(domain)
                # 패턴 조회로 잡혔더라도 실제 브랜드 매칭이거나 기적발/화이트리스트인 것만 유지
                if not matched and known_status is None:
                    continue

                status = known_status or "NEW_CANDIDATE"
                prev = found.get(domain)
                if prev is None or (not_before and not_before > (prev.get("not_before") or "")):
                    found[domain] = {
                        "domain": domain,
                        "status": status,
                        "match_type": match_type or "ct_pattern",
                        "similarity_score": sim_score,
                        "matched_term": matched_term or pattern.strip("%"),
                        "cert_id": cert_id,
                        "issuer": issuer[:200],
                        "not_before": not_before,
                        "not_after": not_after,
                        "query_pattern": pattern,
                        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    }

        if idx < len(patterns):
            time.sleep(1.5)  # 공용 crt.sh 서버 부하 배려

    new_count = 0
    for d, row in found.items():
        if row["status"] in ("WHITELISTED", "REVIEWED_UNRELATED"):
            continue
        is_new = upsert_discovery(
            d,
            source="ct_log",
            status=row["status"],
            detail=f"issuer={row['issuer'][:60]}; not_before={row['not_before']}",
        )
        if is_new:
            new_count += 1

    OUTPUT_DIR.mkdir(exist_ok=True)
    out_path = OUTPUT_DIR / f"ct_scan_{datetime.date.today():%Y%m%d}.csv"
    fieldnames = [
        "domain", "status", "match_type", "similarity_score", "matched_term",
        "cert_id", "issuer", "not_before", "not_after", "query_pattern", "checked_at",
    ]
    rows = sorted(
        found.values(),
        key=lambda r: (
            0 if r["status"] == "NEW_CANDIDATE" else (1 if r["status"] == "ALREADY_CONFIRMED" else 2),
            -(r["similarity_score"] or 0),
            r["domain"],
        ),
    )
    with open(out_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    active_candidates = sum(1 for r in rows if r["status"] in ("NEW_CANDIDATE", "ALREADY_CONFIRMED"))
    record_run("ct_scan", total_certs, active_candidates, new_count, note=f"days={days}")
    print(
        f"[ct_scan] 완료: 인증서 {total_certs}건 분석 -> 고유 도메인 {len(rows)}개 "
        f"(검토 대상 {active_candidates}개, DB 신규 {new_count}개) -> {out_path}"
    )
    return out_path


def main():
    parser = argparse.ArgumentParser(description="CT 로그(crt.sh) 기반 신영증권 사칭 도메인 탐지")
    parser.add_argument(
        "--days",
        type=int,
        default=180,
        help="최근 N일 이내 발급/기록된 인증서만 수집 (0이면 전체 기간, 기본 180일)",
    )
    args = parser.parse_args()
    run_ct_scan(DEFAULT_PATTERNS, days=args.days if args.days > 0 else None)


if __name__ == "__main__":
    main()
