"""[대안 B] 전 세계 신규 등록 도메인(NRD) 일일 명단 로컬 매칭 (가입/API 키 불필요).

매일 전 세계에서 새로 등록된 도메인 목록(whoisds.com 무료 일일 피드 또는 로컬 파일)을 내려받아,
로컬 메모리에서 신영증권 브랜드 어근·로마자 변형·유사문자 스켈레톤·편집거리(오타 1회) 매칭을 수행한다.
305만 개의 빈 주소를 매주 9시간 두드리는 대신, 어제 실제 등록된 도메인만 수 초 만에 전수 검사한다.
"""

import argparse
import base64
import csv
import datetime
import io
import sys
import zipfile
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

WHOISDS_URL_TMPL = "https://www.whoisds.com//whois-database/newly-registered-domains/{b64}/nrd"


def download_whoisds_day(target_date: datetime.date, timeout: int = 30) -> list[str]:
    """whoisds.com에서 특정 날짜의 신규 등록 도메인 ZIP을 내려받아 도메인 리스트로 반환한다."""
    filename = f"{target_date:%Y-%m-%d}.zip"
    b64 = base64.b64encode(filename.encode("utf-8")).decode("ascii")
    url = WHOISDS_URL_TMPL.format(b64=b64)
    try:
        resp = requests.get(url, headers={"User-Agent": DESKTOP_UA}, timeout=timeout)
        if resp.status_code != 200:
            print(f"[nrd_scan] {target_date} 피드 HTTP {resp.status_code} (건너뜀)", file=sys.stderr)
            return []
        if len(resp.content) < 100:
            print(f"[nrd_scan] {target_date} 피드 비어 있음 (건너뜀)", file=sys.stderr)
            return []
        with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
            domains = []
            for name in zf.namelist():
                with zf.open(name) as f:
                    for raw_line in f:
                        d = raw_line.decode("utf-8", errors="ignore").strip().lower()
                        if d and "." in d:
                            domains.append(d)
            return domains
    except (requests.RequestException, zipfile.BadZipFile) as exc:
        print(f"[nrd_scan] {target_date} 피드 다운로드/해제 실패: {exc}", file=sys.stderr)
        return []


def load_local_feed(path: Path) -> list[str]:
    if path.suffix.lower() == ".zip":
        domains = []
        with zipfile.ZipFile(path) as zf:
            for name in zf.namelist():
                with zf.open(name) as f:
                    for raw_line in f:
                        d = raw_line.decode("utf-8", errors="ignore").strip().lower()
                        if d and "." in d:
                            domains.append(d)
        return domains
    return [
        line.strip().lower()
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip() and "." in line
    ]


def run_nrd_scan(days: int = 3, feed_file: Path | None = None) -> Path:
    init_db()
    whitelist, blacklist, reviewed = load_known_domains()

    dated_domains: list[tuple[str, list[str]]] = []
    if feed_file:
        print(f"[nrd_scan] 로컬 피드 파일 로드 중: {feed_file}", file=sys.stderr)
        dated_domains.append((feed_file.name, load_local_feed(feed_file)))
    else:
        today = datetime.date.today()
        for delta in range(1, days + 1):
            target = today - datetime.timedelta(days=delta)
            print(f"[nrd_scan] {target} 신규 등록 도메인 피드 다운로드 중...", file=sys.stderr)
            doms = download_whoisds_day(target)
            print(f"[nrd_scan] {target}: {len(doms):,}개 도메인 수신", file=sys.stderr)
            if doms:
                dated_domains.append((str(target), doms))

    total_scanned = 0
    found: dict[str, dict] = {}

    for feed_date, doms in dated_domains:
        total_scanned += len(doms)
        for raw_domain in doms:
            domain = normalize_domain(raw_domain)
            if not domain:
                continue
            matched, match_type, sim_score, matched_term = match_brand_domain(domain)
            if not matched:
                continue
            known_status = tag_known_status(domain, whitelist, blacklist, reviewed)
            status = known_status or "NEW_CANDIDATE"
            if domain not in found:
                found[domain] = {
                    "domain": domain,
                    "status": status,
                    "match_type": match_type,
                    "similarity_score": sim_score,
                    "matched_term": matched_term,
                    "registered_feed_date": feed_date,
                    "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                }

    new_count = 0
    for d, row in found.items():
        if row["status"] in ("WHITELISTED", "REVIEWED_UNRELATED"):
            continue
        is_new = upsert_discovery(
            d,
            source="nrd_feed",
            status=row["status"],
            detail=f"feed_date={row['registered_feed_date']}; match={row['match_type']}({row['matched_term']})",
        )
        if is_new:
            new_count += 1

    OUTPUT_DIR.mkdir(exist_ok=True)
    out_path = OUTPUT_DIR / f"nrd_scan_{datetime.date.today():%Y%m%d}.csv"
    fieldnames = [
        "domain", "status", "match_type", "similarity_score", "matched_term",
        "registered_feed_date", "checked_at",
    ]
    rows = sorted(
        found.values(),
        key=lambda r: (
            0 if r["status"] == "NEW_CANDIDATE" else 1,
            -(r["similarity_score"] or 0),
            r["domain"],
        ),
    )
    with open(out_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    active_candidates = sum(1 for r in rows if r["status"] in ("NEW_CANDIDATE", "ALREADY_CONFIRMED"))
    record_run("nrd_scan", total_scanned, active_candidates, new_count, note=f"days={days}")
    print(
        f"[nrd_scan] 완료: 신규 등록 도메인 {total_scanned:,}건 대조 -> "
        f"후보 {len(rows)}개 (검토 대상 {active_candidates}개, DB 신규 {new_count}개) -> {out_path}"
    )
    return out_path


def main():
    parser = argparse.ArgumentParser(description="신규 등록 도메인(NRD) 일일 피드 기반 사칭 후보 탐지")
    parser.add_argument("--days", type=int, default=3, help="최근 며칠 치 일일 피드를 조회할지 (기본 3일)")
    parser.add_argument("--feed-file", type=Path, default=None, help="오프라인/사용자 지정 NRD txt 또는 zip 파일")
    args = parser.parse_args()
    run_nrd_scan(days=args.days, feed_file=args.feed_file)


if __name__ == "__main__":
    main()
