"""[대안 D] urlscan.io 공개 웹 색인 기반 '비(非)도메인 자산 흔적' 역추적 (가입/API 키 불필요).

도메인 이름에 'shinyoung'이 전혀 없는 사칭 사이트(무작위 도메인, 무료 호스팅 등)라도
페이지 제목("신영증권"), 고객센터 번호("1588-8588"), 공식 사이트 파비콘 등 내부 흔적을
그대로 복사해 쓰는 경우가 많다. urlscan.io 공개 검색 API로 이러한 흔적이 발견된 비공식 사이트를 발굴한다.
"""

import argparse
import csv
import datetime
import sys
import time
from pathlib import Path

import requests

from common import (
    BENIGN_MAJOR_DOMAINS,
    DESKTOP_UA,
    OUTPUT_DIR,
    is_subdomain_of,
    load_known_domains,
    normalize_domain,
    tag_known_status,
)
from storage import init_db, record_run, upsert_discovery

URLSCAN_SEARCH_API = "https://urlscan.io/api/v1/search/"

# 가입/API 키 없이 공개 검색 가능한 고신호 쿼리 목록 (선행 와일드카드 *foo*는 익명 403이므로 후행 와일드카드 사용)
DEFAULT_QUERIES = [
    ("title_kr", 'page.title:"신영증권"'),
    ("title_en", 'page.title:"Shinyoung Securities"'),
    ("domain_prefix", "domain:shinyoung*"),
    ("domain_roman", "domain:shinyeong* OR domain:sinyeong* OR domain:sinyoung*"),
    ("cs_phone", '"1588-8588"'),
    # 2026-12-04 확장
    ("title_upper", 'page.title:"SHINYOUNG"'),
    ("title_kr_short", 'page.title:"신영" AND page.title:"증권"'),
    ("title_mts", 'page.title:"신영증권 MTS" OR page.title:"신영증권 HTS"'),
    ("domain_roman2", "domain:shinyong* OR domain:sinyong* OR domain:shinyung* OR domain:sinyung*"),
    ("domain_lookalike", "domain:shlnyong* OR domain:shlnyoung* OR domain:shinyoun*"),
    ("domain_hangul", "domain:xn--zf0bl81bxicv3e* OR domain:xn--zv4b80d*"),
    ("ref_official", '"www.shinyoung.com" AND NOT domain:shinyoung.com'),
]


def query_urlscan(query: str, size: int = 50, timeout: int = 20) -> list[dict]:
    try:
        resp = requests.get(
            URLSCAN_SEARCH_API,
            params={"q": query, "size": size},
            headers={"User-Agent": DESKTOP_UA, "Accept": "application/json"},
            timeout=timeout,
        )
        if resp.status_code != 200:
            print(f"[urlscan_hunt] 쿼리 '{query}' HTTP {resp.status_code}", file=sys.stderr)
            return []
        data = resp.json()
        return data.get("results", []) or []
    except (requests.RequestException, ValueError) as exc:
        print(f"[urlscan_hunt] 쿼리 '{query}' 오류: {exc}", file=sys.stderr)
        return []


def run_urlscan_hunt(size: int = 50) -> Path:
    init_db()
    whitelist, blacklist, reviewed = load_known_domains()

    found: dict[str, dict] = {}
    total_results = 0

    for idx, (tag, query) in enumerate(DEFAULT_QUERIES, start=1):
        print(f"[urlscan_hunt] ({idx}/{len(DEFAULT_QUERIES)}) urlscan.io 조회 중: {query}", file=sys.stderr)
        results = query_urlscan(query, size=size)
        total_results += len(results)

        for item in results:
            page = item.get("page") or {}
            task = item.get("task") or {}
            raw_url = page.get("url") or task.get("url") or ""
            raw_domain = page.get("domain") or task.get("domain") or raw_url
            domain = normalize_domain(raw_domain)
            if not domain or "." not in domain:
                continue

            # 대표 정상 포털/언론/정부/앱스토어는 오탐 제외
            if is_subdomain_of(domain, BENIGN_MAJOR_DOMAINS):
                continue

            known_status = tag_known_status(domain, whitelist, blacklist, reviewed)
            status = known_status or "NEW_CANDIDATE"

            scan_time = str(task.get("time") or "")
            title = str(page.get("title") or "").strip()[:200]
            ip = str(page.get("ip") or "")
            country = str(page.get("country") or "")
            server = str(page.get("server") or "")
            screenshot_url = str(item.get("screenshot") or "")
            result_url = str(item.get("result") or "")

            prev = found.get(domain)
            if prev is None or scan_time > (prev.get("scan_time") or ""):
                found[domain] = {
                    "domain": domain,
                    "status": status,
                    "hunt_tag": tag,
                    "query": query,
                    "url": raw_url,
                    "page_title": title,
                    "ip": ip,
                    "country": country,
                    "server": server,
                    "scan_time": scan_time,
                    "urlscan_screenshot": screenshot_url,
                    "urlscan_result": result_url,
                    "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                }

        if idx < len(DEFAULT_QUERIES):
            time.sleep(1.5)

    new_count = 0
    for d, row in found.items():
        if row["status"] in ("WHITELISTED", "REVIEWED_UNRELATED"):
            continue
        is_new = upsert_discovery(
            d,
            source=f"urlscan:{row['hunt_tag']}",
            status=row["status"],
            detail=f"title={row['page_title'][:60]}; ip={row['ip']}",
        )
        if is_new:
            new_count += 1

    OUTPUT_DIR.mkdir(exist_ok=True)
    out_path = OUTPUT_DIR / f"urlscan_hunt_{datetime.date.today():%Y%m%d}.csv"
    fieldnames = [
        "domain", "status", "hunt_tag", "query", "url", "page_title",
        "ip", "country", "server", "scan_time", "urlscan_screenshot", "urlscan_result", "checked_at",
    ]
    rows = sorted(
        found.values(),
        key=lambda r: (
            0 if r["status"] == "NEW_CANDIDATE" else (1 if r["status"] == "ALREADY_CONFIRMED" else 2),
            r["domain"],
        ),
    )
    with open(out_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    active_candidates = sum(1 for r in rows if r["status"] in ("NEW_CANDIDATE", "ALREADY_CONFIRMED"))
    record_run("urlscan_hunt", total_results, active_candidates, new_count)
    print(
        f"[urlscan_hunt] 완료: 공개 색인 {total_results}건 조회 -> 고유 도메인 {len(rows)}개 "
        f"(검토 대상 {active_candidates}개, DB 신규 {new_count}개) -> {out_path}"
    )
    return out_path


def main():
    parser = argparse.ArgumentParser(description="urlscan.io 공개 색인 기반 신영증권 비도메인 사칭 헌팅")
    parser.add_argument("--size", type=int, default=50, help="쿼리당 최대 조회 건수 (기본 50)")
    args = parser.parse_args()
    run_urlscan_hunt(size=args.size)


if __name__ == "__main__":
    main()
