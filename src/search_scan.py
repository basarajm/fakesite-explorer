"""신영증권 사칭 의심 사이트 탐지 (검색엔진 기반).

Playwright(headless Chromium)로 Google/Bing에서 "신영증권" 관련 키워드를 검색하고,
결과 URL 중 공식 도메인(whitelist)을 제외한 나머지를 검토 대상으로 CSV에 남긴다.

주의: 검색엔진 결과 페이지를 자동으로 스크래핑하는 것은 각 검색엔진의 이용약관(ToS)에
저촉될 소지가 있고, 반복 실행 시 CAPTCHA로 차단될 수 있다. 이 스크립트는 요청 간
딜레이를 두고 한 엔진이 막히면 건너뛰도록 만들었지만, 안정적인 운영을 위해서는
Bing Web Search API 등 공식 API로 교체하는 것을 권장한다 (README 참고).
"""

import argparse
import csv
import datetime
import random
import sys
import time
import urllib.parse
from pathlib import Path

import yaml
from playwright.sync_api import sync_playwright

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
OUTPUT_DIR = BASE_DIR / "output"

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)
RESULTS_PER_QUERY = 20
MIN_DELAY_SEC = 3.0
MAX_DELAY_SEC = 7.0


def load_yaml(name):
    with open(CONFIG_DIR / name, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def resolve_redirect(url):
    """검색결과 링크가 검색엔진 자체의 클릭추적 리다이렉트(예: Bing의
    bing.com/ck/a?...&u=a1<base64>, Google의 /url?q=...)인 경우 실제 대상 URL을 복원한다.
    복원에 실패하면 원본 URL을 그대로 반환한다."""
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query)

    if "bing.com" in parsed.netloc and "u" in qs:
        raw = qs["u"][0]
        if raw.startswith("a1"):
            raw = raw[2:]
        try:
            padded = raw + "=" * (-len(raw) % 4)
            import base64

            return base64.urlsafe_b64decode(padded).decode("utf-8", errors="ignore")
        except Exception:
            return url

    if "google.com" in parsed.netloc and "q" in qs:
        return qs["q"][0]

    return url


def domain_of(url):
    real_url = resolve_redirect(url)
    netloc = urllib.parse.urlparse(real_url).netloc.lower()
    return netloc[4:] if netloc.startswith("www.") else netloc


def search_google(page, query, limit):
    url = f"https://www.google.com/search?q={urllib.parse.quote(query)}&num={limit}&hl=ko"
    page.goto(url, timeout=20000, wait_until="domcontentloaded")
    if page.locator("text=unusual traffic").count() or page.locator("#captcha-form").count():
        raise RuntimeError("Google에서 자동화 트래픽으로 감지되어 CAPTCHA가 표시됨")

    results = []
    for block in page.locator("div.g").all()[:limit]:
        link = block.locator("a").first
        title_el = block.locator("h3").first
        href = link.get_attribute("href") if link.count() else None
        title = title_el.inner_text() if title_el.count() else ""
        if href and href.startswith("http") and title.strip():
            results.append((href, title))
    return results


def search_bing(page, query, limit):
    url = f"https://www.bing.com/search?q={urllib.parse.quote(query)}&count={limit}&mkt=ko-KR"
    page.goto(url, timeout=20000, wait_until="domcontentloaded")
    if page.locator("div.captcha, #turnstile-widget").count():
        raise RuntimeError("Bing에서 자동화 트래픽으로 감지되어 CAPTCHA(Turnstile)가 표시됨")

    results = []
    for block in page.locator("li.b_algo").all()[:limit]:
        link = block.locator("h2 a").first
        href = link.get_attribute("href") if link.count() else None
        title = link.inner_text() if link.count() else ""
        # b_algo에는 "관련 검색어" 등 제목 없는 비-organic 블록도 섞여 나와 title 없는 항목은 제외
        if href and href.startswith("http") and title.strip():
            results.append((href, title))
    return results


ENGINES = {
    "google": search_google,
    "bing": search_bing,
}


def run_scan(engines, queries, limit):
    rows = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        context = browser.new_context(user_agent=USER_AGENT, locale="ko-KR")
        page = context.new_page()

        for engine_name in engines:
            search_fn = ENGINES[engine_name]
            for query in queries:
                try:
                    results = search_fn(page, query, limit)
                except Exception as exc:  # 한 엔진/쿼리 실패가 전체 스캔을 막지 않도록
                    # "결과 없음"과 "CAPTCHA에 막혀서 확인을 못함"은 전혀 다른 의미인데 예전에는
                    # 둘 다 그냥 건너뛰어서 CSV에 아무 흔적도 안 남았다 - 이제 별도 행으로
                    # 명시적으로 기록한다. search_google/search_bing은 CAPTCHA를 감지하면
                    # RuntimeError를 던지도록 만들어져 있어 이걸로 CAPTCHA 차단과 그 외
                    # 오류(타임아웃 등)를 구분한다.
                    block_status = "CAPTCHA_BLOCKED" if isinstance(exc, RuntimeError) else "SCAN_ERROR"
                    print(f"[search_scan] {engine_name} / '{query}' 실패({block_status}): {exc}", file=sys.stderr)
                    rows.append(
                        {
                            "engine": engine_name,
                            "query": query,
                            "rank": None,
                            "url": None,
                            "domain": "",
                            "title": None,
                            "status": block_status,
                            "block_reason": str(exc),
                        }
                    )
                    time.sleep(random.uniform(MIN_DELAY_SEC, MAX_DELAY_SEC))
                    continue

                for rank, (link, title) in enumerate(results, start=1):
                    real_url = resolve_redirect(link)
                    rows.append(
                        {
                            "engine": engine_name,
                            "query": query,
                            "rank": rank,
                            "url": real_url,
                            "domain": domain_of(link),
                            "title": title.strip(),
                            "block_reason": None,
                        }
                    )
                print(f"[search_scan] {engine_name} / '{query}': {len(results)}건 수집", file=sys.stderr)
                time.sleep(random.uniform(MIN_DELAY_SEC, MAX_DELAY_SEC))

        browser.close()
    return rows


def tag_status(domain, whitelist, blacklist, reviewed_unrelated):
    if domain in whitelist:
        return "WHITELISTED"
    if domain in blacklist:
        return "ALREADY_CONFIRMED"
    if domain in reviewed_unrelated:
        # 사람이 이미 직접 열람해 신영증권과 무관하다고 확인한 도메인 - 검색결과에 다시 잡혀도
        # 신규 의심으로 띄우지 않는다 (config/known_domains.yaml의 reviewed_unrelated 참고).
        return "REVIEWED_UNRELATED"
    return "NEW_SUSPECT"


def main():
    parser = argparse.ArgumentParser(description="신영증권 사칭 의심 사이트 검색엔진 기반 탐지")
    parser.add_argument("--engines", nargs="+", default=["bing", "google"], choices=list(ENGINES))
    parser.add_argument("--limit", type=int, default=RESULTS_PER_QUERY, help="쿼리당 수집할 결과 수")
    args = parser.parse_args()

    known = load_yaml("known_domains.yaml")
    keywords_cfg = load_yaml("keywords.yaml")
    whitelist = set(known.get("whitelist", []))
    blacklist = set(known.get("blacklist_confirmed", []))
    reviewed_unrelated = set(known.get("reviewed_unrelated", {}).keys())
    queries = keywords_cfg["search_queries"]

    rows = run_scan(args.engines, queries, args.limit)
    for row in rows:
        if "status" not in row:  # CAPTCHA_BLOCKED/SCAN_ERROR 행은 run_scan에서 이미 상태를 정해둠
            row["status"] = tag_status(row["domain"], whitelist, blacklist, reviewed_unrelated)
        row["checked_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()

    OUTPUT_DIR.mkdir(exist_ok=True)
    out_path = OUTPUT_DIR / f"search_scan_{datetime.date.today():%Y%m%d}.csv"
    fieldnames = ["engine", "query", "rank", "domain", "url", "title", "status", "block_reason", "checked_at"]
    with open(out_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in sorted(rows, key=lambda r: (r["status"] != "NEW_SUSPECT", r["domain"] or "")):
            writer.writerow({k: row.get(k) for k in fieldnames})

    suspects = {r["domain"] for r in rows if r["status"] == "NEW_SUSPECT"}
    blocked = [r for r in rows if r["status"] in ("CAPTCHA_BLOCKED", "SCAN_ERROR")]
    captcha_blocked = sum(1 for r in blocked if r["status"] == "CAPTCHA_BLOCKED")
    print(
        f"[search_scan] 완료: 결과 {len(rows)}건, 신규 의심 도메인 {len(suspects)}개, "
        f"CAPTCHA 차단 {captcha_blocked}건(그 외 오류 {len(blocked) - captcha_blocked}건) -> {out_path}"
    )


if __name__ == "__main__":
    main()
