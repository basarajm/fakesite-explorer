"""탐지 결과를 병합해 금융소비자보호팀 검토용 리포트(HTML / MD / CSV)를 생성한다.

v2 무가입 탐지 결과(verified_*.csv, ct_scan_*.csv, nrd_scan_*.csv, urlscan_hunt_*.csv)와
기존 브루트포스/검색 결과(domain_scan_*.csv, search_scan_*.csv)를 모두 통합한다.
"""

import argparse
import datetime
import glob
import html
from pathlib import Path

import pandas as pd
import yaml

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
OUTPUT_DIR = BASE_DIR / "output"

STATUS_ORDER = {
    "NEW_SUSPECT": 0,
    "POSSIBLE_CLOAKING": 1,
    "ALREADY_CONFIRMED": 2,
    "NO_MATCH": 3,
    "WHITELISTED": 4,
    "REVIEWED_UNRELATED": 5,
}

RISK_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def latest_file(pattern):
    matches = sorted(glob.glob(str(OUTPUT_DIR / pattern)))
    return Path(matches[-1]) if matches else None


def load_reviewed_unrelated():
    known_path = CONFIG_DIR / "known_domains.yaml"
    if not known_path.exists():
        return {}
    with open(known_path, encoding="utf-8") as f:
        known = yaml.safe_load(f) or {}
    return known.get("reviewed_unrelated", {}) or {}


def load_domain_scan(path):
    if path is None:
        return pd.DataFrame(columns=["domain", "status", "source", "final_url", "matched_keyword"])
    df = pd.read_csv(path, encoding="utf-8-sig", low_memory=False)
    df["method"] = "brute_force"
    return df


def overlay_blacklist_recheck(domain_df_full):
    recheck_path = latest_file("blacklist_recheck_*.csv")
    if recheck_path is None or domain_df_full.empty:
        return domain_df_full, recheck_path

    recheck_df = pd.read_csv(recheck_path, encoding="utf-8-sig")
    recheck_df["method"] = "brute_force"
    overridden = domain_df_full["domain"].isin(recheck_df["domain"])
    combined = pd.concat([domain_df_full[~overridden], recheck_df], ignore_index=True)
    return combined, recheck_path


def summarize_domain_scan(domain_df_full, reviewed_unrelated):
    if domain_df_full.empty:
        return domain_df_full, {"total": 0, "not_registered": 0, "reviewed_unrelated": 0, "dns_error": 0}

    total = len(domain_df_full)
    not_registered = int((domain_df_full["status"] == "NOT_REGISTERED").sum())
    is_reviewed_unrelated = domain_df_full["domain"].isin(reviewed_unrelated) | (
        domain_df_full["status"] == "REVIEWED_UNRELATED"
    )
    reviewed_unrelated_count = int(is_reviewed_unrelated.sum())
    dns_error = int((domain_df_full["status"] == "DNS_ERROR").sum())
    reviewed = domain_df_full[
        ~domain_df_full["status"].isin(["NOT_REGISTERED", "DNS_ERROR"]) & ~is_reviewed_unrelated
    ]
    return reviewed, {
        "total": total,
        "not_registered": not_registered,
        "reviewed_unrelated": reviewed_unrelated_count,
        "dns_error": dns_error,
    }


def load_search_scan(path):
    if path is None:
        return pd.DataFrame(columns=["domain", "status", "query", "engine", "url", "title"])
    df = pd.read_csv(path, encoding="utf-8-sig")
    df["method"] = "search_engine"
    return df


def load_verified(path, reviewed_unrelated):
    if path is None or not path.exists():
        return pd.DataFrame()
    df = pd.read_csv(path, encoding="utf-8-sig")
    if df.empty:
        return df
    df = df[~df["domain"].isin(reviewed_unrelated) & ~df["status"].isin(["WHITELISTED", "REVIEWED_UNRELATED"])]
    return df


def summarize_search_scan(search_df_full, reviewed_unrelated):
    if search_df_full.empty:
        return search_df_full, {"captcha_blocked": 0, "scan_error": 0, "reviewed_unrelated": 0}

    captcha_blocked = int((search_df_full["status"] == "CAPTCHA_BLOCKED").sum())
    scan_error = int((search_df_full["status"] == "SCAN_ERROR").sum())
    is_reviewed_unrelated = search_df_full["domain"].isin(reviewed_unrelated) | (
        search_df_full["status"] == "REVIEWED_UNRELATED"
    )
    reviewed_unrelated_count = int(is_reviewed_unrelated.sum())
    results = search_df_full[
        ~search_df_full["status"].isin(["CAPTCHA_BLOCKED", "SCAN_ERROR"]) & ~is_reviewed_unrelated
    ]
    return results, {
        "captcha_blocked": captcha_blocked,
        "scan_error": scan_error,
        "reviewed_unrelated": reviewed_unrelated_count,
    }


def display_domain(domain):
    domain = str(domain)
    if "xn--" not in domain:
        return domain
    try:
        unicode_form = domain.encode("ascii").decode("idna")
    except UnicodeError:
        return domain
    return f"{domain} ({unicode_form})" if unicode_form != domain else domain


def clean(value, default=""):
    return default if pd.isna(value) else value


def is_true(value):
    return value is True or str(value).lower() == "true"


def markdown_link(url, is_forbidden):
    url = clean(url)
    if not url:
        return "-"
    link = f"[{url}]({url})"
    if is_forbidden:
        link += " **⚠ Forbidden(403) 확인됨**"
    return link


def markdown_table(rows_df, empty_message):
    if rows_df.empty:
        return [empty_message]
    lines = ["| 도메인 | 접속 링크 | 탐지 방법 | 근거 |", "|---|---|---|---|"]
    for _, row in rows_df.iterrows():
        link = markdown_link(row.get("url"), row.get("is_forbidden"))
        lines.append(f"| {display_domain(row['domain'])} | {link} | {row['methods']} | {row['evidence'][:300]} |")
    return lines


def html_link(url, is_forbidden):
    url = clean(url)
    if not url:
        return '<span class="empty">-</span>'
    safe_href = html.escape(str(url), quote=True)
    label = html.escape(str(url))
    out = f'<a href="{safe_href}" target="_blank" rel="noopener noreferrer">{label}</a>'
    if is_forbidden:
        out += ' <span class="badge badge-forbidden">Forbidden(403)</span>'
    return out


def domain_scan_evidence(row):
    http_status = clean(row.get("http_status"))
    if http_status != "":
        http_status = int(http_status)
    final_url = clean(row.get("final_url"))
    matched_keyword = clean(row.get("matched_keyword"))
    source = clean(row.get("source"), "-")
    www_fallback = is_true(row.get("www_fallback_used"))
    www_note = " (www 서브도메인에서 확인됨 - apex 도메인 자체에는 주소 없음)" if www_fallback else ""

    if final_url:
        liveness = f"{final_url} (HTTP {http_status}){www_note}"
        if not is_true(row.get("https_ok")):
            liveness += " ※ HTTPS 실패 - http로만 접속됨"
    elif is_true(row.get("dns_resolved")):
        liveness = f"DNS는 등록되어 있으나 웹서버 응답 없음{www_note}"
    elif is_true(row.get("domain_registered")):
        www_checked_note = "(www 서브도메인 포함 확인) " if is_true(row.get("www_checked")) else ""
        liveness = f"도메인 등록/NS 위임 확인됨 {www_checked_note}- A/AAAA 미응답 (탐지회피 의심)"
    else:
        liveness = "DNS 미확인/미등록 (NS 위임도 없음)"

    keyword_note = f"매치 키워드: {matched_keyword}" if matched_keyword else "매치 키워드 없음"
    return f"{liveness} ({keyword_note}, 생성출처: {source})"


def merge_results(domain_df, search_df):
    merged = []

    for _, row in domain_df.iterrows():
        merged.append(
            {
                "domain": row["domain"],
                "status": row["status"],
                "method": "brute_force",
                "evidence": domain_scan_evidence(row),
                "url": clean(row.get("final_url")) or None,
                "is_forbidden": is_true(row.get("is_forbidden")),
            }
        )

    for _, row in search_df.iterrows():
        merged.append(
            {
                "domain": row["domain"],
                "status": row["status"],
                "method": "search_engine",
                "evidence": f"{row.get('url', '')} (검색엔진: {row.get('engine', '')}, 쿼리: '{row.get('query', '')}', 제목: {row.get('title', '')})",
                "url": clean(row.get("url")) or None,
                "is_forbidden": False,
            }
        )

    if not merged:
        return pd.DataFrame(columns=["domain", "status", "methods", "evidence", "url", "is_forbidden"])

    df = pd.DataFrame(merged)
    grouped = (
        df.groupby("domain")
        .agg(
            status=("status", lambda s: min(s, key=lambda x: STATUS_ORDER.get(x, 99))),
            methods=("method", lambda s: ", ".join(sorted(set(s)))),
            evidence=("evidence", lambda s: " | ".join(sorted(set(s)))),
            url=("url", lambda s: next((u for u in s if u), None)),
            is_forbidden=("is_forbidden", "any"),
        )
        .reset_index()
    )
    grouped["priority"] = grouped["status"].map(STATUS_ORDER).fillna(99)
    return grouped.sort_values(["priority", "domain"]).drop(columns="priority")


def verified_markdown_section(verified_df):
    if verified_df.empty:
        return ["_정밀 검증 결과 없음 (`python src/run_all.py` 또는 `python src/verify_suspects.py` 실행 필요)._"]

    lines = [
        "| 위험도 | 도메인 | 출처 | 개설일(경과) | 주요 위험 신호 및 요약 | 신고서 초안 |",
        "|---|---|---|---|---|---|",
    ]
    for _, r in verified_df.iterrows():
        level = clean(r.get("risk_level"), "LOW")
        score = int(clean(r.get("risk_score"), 0))
        dom = display_domain(r["domain"])
        url = clean(r.get("final_url"))
        dom_cell = f"[{dom}]({url})" if url else dom
        src = clean(r.get("sources"), "-")
        age = clean(r.get("domain_age_days"))
        created = clean(r.get("rdap_created"))
        age_cell = f"{created} ({int(age)}일차)" if age != "" else (created or "-")
        summary = clean(r.get("summary_ko"), "-")
        ev_dir = clean(r.get("evidence_dir"))
        ev_cell = f"[신고서 초안]({ev_dir}/신고서_초안_KISA_및_등록기관.md)" if ev_dir else "-"
        lines.append(f"| **{level} ({score}점)** | {dom_cell} | {src} | {age_cell} | {summary[:220]} | {ev_cell} |")
    return lines


def render_markdown(
    merged, verified_df, domain_scan_path, search_scan_path, verified_path,
    domain_stats, search_stats, today, recheck_path=None,
):
    cloaking = merged[merged["status"] == "POSSIBLE_CLOAKING"]
    new_suspects = merged[merged["status"] == "NEW_SUSPECT"]
    reconfirmed = merged[merged["status"] == "ALREADY_CONFIRMED"]
    no_match = merged[merged["status"] == "NO_MATCH"]
    v_crit = int((verified_df["risk_level"].isin(["CRITICAL", "HIGH"])).sum()) if not verified_df.empty else 0

    lines = [
        f"# 신영증권 사칭 사이트 탐지 통합 리포트 ({today:%Y-%m-%d})",
        "",
        f"- **v2 정밀 검증(CT 로그·신규도메인·urlscan·화면촬영)**: `{verified_path.name if verified_path else '없음'}` "
        f"(총 {len(verified_df)}건 검증, **고위험 CRITICAL/HIGH {v_crit}건**)",
        f"- 기존 브루트포스 스캔: `{domain_scan_path.name if domain_scan_path else '없음'}`"
        + (f" (기적발 재확인: `{recheck_path.name}`)" if recheck_path else ""),
        f"- 기존 검색엔진 스캔: `{search_scan_path.name if search_scan_path else '없음'}`",
        "",
        "## ★ 0. v2 정밀 검증 결과 (위험도 순 · 금융소비자보호팀 우선 검토)",
        "",
        "가입·API 키 없이 수집된 **신규 인증서(CT 로그)·전 세계 신규 등록 도메인(NRD)·웹 흔적(urlscan.io)** 후보를 "
        "일반 고객 PC/스마트폰 환경으로 접속·촬영하고 도메인 개설일(RDAP)·위험 신호를 종합 점수화한 결과입니다.",
        "",
    ]
    lines += verified_markdown_section(verified_df)

    lines += [
        "",
        "## 1. 기존 브루트포스 — 신규 의심 도메인",
        "",
    ]
    lines += markdown_table(new_suspects, "_해당 없음._")

    lines += [
        "",
        "## 2. 기존 브루트포스 — 탐지회피 의심 (수동 확인 필요)",
        "",
    ]
    lines += markdown_table(cloaking, "_해당 없음._")

    lines += [
        "",
        "## 3. 기적발 도메인 재확인 현황",
        "",
    ]
    lines += markdown_table(reconfirmed, "_해당 없음._")

    lines += [
        "",
        "## 4. 참고: 응답은 있었으나 무관한 도메인 (기존 브루트포스)",
        "",
    ]
    lines += markdown_table(no_match, "_해당 없음._")
    return "\n".join(lines)


HTML_STYLE = """
body { font-family: -apple-system, "Malgun Gothic", "Segoe UI", sans-serif; max-width: 1180px;
       margin: 1.8rem auto; padding: 0 1.2rem 3rem; color: #1a1a1a; line-height: 1.55; }
h1 { font-size: 1.55rem; border-bottom: 2px solid #1a1a1a; padding-bottom: 0.5rem; }
h2 { font-size: 1.18rem; margin-top: 2rem; border-bottom: 1px solid #ddd; padding-bottom: 0.25rem; }
.summary { background: #f4f7fb; border-radius: 8px; padding: 1rem 1.4rem; border-left: 4px solid #1a5fb4; }
.summary ul { margin: 0; padding-left: 1.2rem; }
table { border-collapse: collapse; width: 100%; margin: 0.75rem 0 1.5rem; font-size: 0.86rem; }
th, td { border: 1px solid #d8dee4; padding: 0.5rem 0.55rem; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
th { background: #f6f8fa; font-weight: 600; }
tr:nth-child(even) { background: #fafbfc; }
code { background: #eef1f4; padding: 0.1rem 0.3rem; border-radius: 3px; font-size: 0.88em; }
.badge { display: inline-block; padding: 0.16rem 0.5rem; border-radius: 4px; font-size: 0.78rem; font-weight: 700; color: #fff; white-space: nowrap; }
.badge-CRITICAL { background: #b71c1c; }
.badge-HIGH { background: #d84315; }
.badge-MEDIUM { background: #ef6c00; }
.badge-LOW { background: #607d8b; }
.badge-new { background: #c0392b; }
.badge-cloaking { background: #6c1a9c; }
.badge-confirmed { background: #d68910; }
.badge-nomatch { background: #7f8c8d; }
.badge-forbidden { background: #922b21; }
.empty { color: #888; font-style: italic; }
.thumbs { display: flex; gap: 6px; flex-wrap: wrap; }
.thumbs img { width: 130px; height: 82px; object-fit: cover; border: 1px solid #ccc; border-radius: 4px; }
.thumbs img.mob { width: 52px; height: 82px; }
.sig { display: inline-block; background: #fff3e0; color: #bf360c; border: 1px solid #ffcc80; border-radius: 3px;
       padding: 0.05rem 0.35rem; margin: 0.1rem 0.15rem 0.1rem 0; font-size: 0.76rem; }
a { color: #1a5fb4; word-break: break-all; }
.btn-draft { display: inline-block; background: #1a5fb4; color: #fff !important; padding: 0.2rem 0.5rem;
             border-radius: 4px; font-size: 0.78rem; text-decoration: none; }
"""


def html_verified_table(verified_df):
    if verified_df.empty:
        return '<p class="empty">정밀 검증 결과가 없습니다. <code>python src/run_all.py</code>를 실행해 주세요.</p>'

    out = [
        "<table>",
        "<tr>"
        "<th style='width:9%'>위험도</th>"
        "<th style='width:18%'>도메인 / 접속링크</th>"
        "<th style='width:12%'>탐지 출처 / 개설일</th>"
        "<th style='width:29%'>위험 신호 및 쉬운 요약</th>"
        "<th style='width:22%'>화면 캡처 (PC / 모바일)</th>"
        "<th style='width:10%'>신고서 초안</th>"
        "</tr>",
    ]
    for _, r in verified_df.iterrows():
        level = str(clean(r.get("risk_level"), "LOW"))
        score = int(clean(r.get("risk_score"), 0))
        dom = html.escape(display_domain(r["domain"]))
        url = clean(r.get("final_url"))
        link_html = f'<br><a href="{html.escape(str(url), quote=True)}" target="_blank" rel="noopener noreferrer">{html.escape(str(url)[:65])}</a>' if url else ""
        src = html.escape(str(clean(r.get("sources"), "-")))
        age = clean(r.get("domain_age_days"))
        created = html.escape(str(clean(r.get("rdap_created"), "")))
        age_html = f"{created}<br><b>({int(age)}일차)</b>" if age != "" else (created or "-")
        reg = html.escape(str(clean(r.get("registrar"), "")))
        if reg:
            age_html += f"<br><span style='color:#666;font-size:0.78rem'>{reg[:28]}</span>"

        sigs_raw = str(clean(r.get("signals_text"), ""))
        sigs_html = "".join(f'<span class="sig">{html.escape(s.strip())}</span>' for s in sigs_raw.split("|") if s.strip())
        summary = html.escape(str(clean(r.get("summary_ko"), "-")))

        d_shot = clean(r.get("desktop_screenshot"))
        m_shot = clean(r.get("mobile_screenshot"))
        thumbs = []
        if d_shot:
            s_esc = html.escape(str(d_shot), quote=True)
            thumbs.append(f'<a href="{s_esc}" target="_blank" title="PC 화면 크게 보기"><img src="{s_esc}" alt="PC"></a>')
        if m_shot:
            s_esc = html.escape(str(m_shot), quote=True)
            thumbs.append(f'<a href="{s_esc}" target="_blank" title="모바일 화면 크게 보기"><img class="mob" src="{s_esc}" alt="Mobile"></a>')
        thumb_html = f'<div class="thumbs">{"".join(thumbs)}</div>' if thumbs else '<span class="empty">촬영 없음</span>'

        ev_dir = clean(r.get("evidence_dir"))
        ev_html = (
            f'<a class="btn-draft" href="{html.escape(str(ev_dir), quote=True)}/신고서_초안_KISA_및_등록기관.md" target="_blank">신고서 열기</a>'
            if ev_dir
            else '<span class="empty">-</span>'
        )

        out.append(
            "<tr>"
            f'<td><span class="badge badge-{level}">{level}<br>{score}점</span></td>'
            f"<td><code>{dom}</code>{link_html}</td>"
            f"<td><code>{src}</code><br>{age_html}</td>"
            f"<td>{sigs_html}<div style='margin-top:4px'>{summary}</div></td>"
            f"<td>{thumb_html}</td>"
            f"<td>{ev_html}</td>"
            "</tr>"
        )
    out.append("</table>")
    return "\n".join(out)


def html_table(rows, badge_class):
    if not rows:
        return '<p class="empty">해당 없음.</p>'
    out = [
        "<table>",
        "<tr><th>도메인</th><th>상태</th><th>접속 링크</th><th>탐지 방법</th><th>근거</th></tr>",
    ]
    for row in rows:
        out.append(
            "<tr>"
            f"<td><code>{html.escape(display_domain(row['domain']))}</code></td>"
            f'<td><span class="badge {badge_class}">{html.escape(str(row["status"]))}</span></td>'
            f"<td>{html_link(row.get('url'), row.get('is_forbidden'))}</td>"
            f"<td>{html.escape(str(row['methods']))}</td>"
            f"<td>{html.escape(str(row['evidence'])[:300])}</td>"
            "</tr>"
        )
    out.append("</table>")
    return "\n".join(out)


def render_html(
    merged, verified_df, domain_scan_path, search_scan_path, verified_path,
    domain_stats, search_stats, today, recheck_path=None,
):
    cloaking = merged[merged["status"] == "POSSIBLE_CLOAKING"].to_dict("records")
    new_suspects = merged[merged["status"] == "NEW_SUSPECT"].to_dict("records")
    reconfirmed = merged[merged["status"] == "ALREADY_CONFIRMED"].to_dict("records")
    no_match = merged[merged["status"] == "NO_MATCH"].to_dict("records")
    v_crit = int((verified_df["risk_level"].isin(["CRITICAL", "HIGH"])).sum()) if not verified_df.empty else 0

    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8">
<title>신영증권 사칭 사이트 탐지 통합 리포트 ({today:%Y-%m-%d})</title>
<style>{HTML_STYLE}</style></head>
<body>
<h1>신영증권 사칭 사이트 탐지 통합 리포트 ({today:%Y-%m-%d})</h1>

<div class="summary">
<ul>
<li><b>v2 무가입·무인증 정밀 검증</b>: <code>{html.escape(verified_path.name if verified_path else '없음')}</code> — 총 <b>{len(verified_df)}건</b> 검증 / <b style="color:#b71c1c">고위험(CRITICAL·HIGH) {v_crit}건</b> (화면 사진·신고서 초안 자동 생성)</li>
<li>기존 브루트포스 스캔: <code>{html.escape(domain_scan_path.name if domain_scan_path else '없음')}</code> (후보 {domain_stats['total']:,}건 중 미등록 {domain_stats['not_registered']:,}건 제외)</li>
<li>기존 검색엔진 스캔: <code>{html.escape(search_scan_path.name if search_scan_path else '없음')}</code></li>
<li>기적발 도메인 재확인: {len(reconfirmed)}건</li>
</ul>
</div>

<h2>★ 0. v2 정밀 검증 결과 (위험도 순 · 금융소비자보호팀 우선 검토)</h2>
<p>신규 보안인증서(CT 로그), 전 세계 신규 등록 도메인(NRD), 공개 웹 흔적(urlscan.io)에서 포착된 후보를 일반 고객 PC·스마트폰 화면으로 촬영하고 개설일과 위험 신호를 종합 점수화했습니다. 썸네일을 클릭하면 원본 크기로 확인할 수 있습니다.</p>
{html_verified_table(verified_df)}

<h2>1. 기존 브루트포스 — 신규 의심 도메인 ({len(new_suspects)}건)</h2>
{html_table(new_suspects, "badge-new")}

<h2>2. 기존 브루트포스 — 탐지회피 의심 ({len(cloaking)}건)</h2>
{html_table(cloaking, "badge-cloaking")}

<h2>3. 기적발 도메인 재확인 현황 ({len(reconfirmed)}건)</h2>
{html_table(reconfirmed, "badge-confirmed")}

<h2>4. 참고: 응답은 있었으나 무관한 도메인 ({len(no_match)}건)</h2>
{html_table(no_match, "badge-nomatch")}

</body></html>
"""


def generate_report(domain_scan=None, search_scan=None, verified_scan=None):
    domain_scan_path = Path(domain_scan) if domain_scan else latest_file("domain_scan_*.csv")
    search_scan_path = Path(search_scan) if search_scan else latest_file("search_scan_*.csv")
    verified_path = Path(verified_scan) if verified_scan else latest_file("verified_*.csv")

    reviewed_unrelated = load_reviewed_unrelated()

    domain_df_full = load_domain_scan(domain_scan_path)
    domain_df_full, recheck_path = overlay_blacklist_recheck(domain_df_full)
    domain_df, domain_stats = summarize_domain_scan(domain_df_full, reviewed_unrelated)
    search_df_full = load_search_scan(search_scan_path)
    search_df, search_stats = summarize_search_scan(search_df_full, reviewed_unrelated)
    verified_df = load_verified(verified_path, reviewed_unrelated)
    merged = merge_results(domain_df, search_df)

    OUTPUT_DIR.mkdir(exist_ok=True)
    today = datetime.date.today()
    csv_path = OUTPUT_DIR / f"report_{today:%Y%m%d}.csv"
    md_path = OUTPUT_DIR / f"report_{today:%Y%m%d}.md"
    html_path = OUTPUT_DIR / f"report_{today:%Y%m%d}.html"

    merged.to_csv(csv_path, index=False, encoding="utf-8-sig")
    md_path.write_text(
        render_markdown(
            merged, verified_df, domain_scan_path, search_scan_path, verified_path,
            domain_stats, search_stats, today, recheck_path,
        ),
        encoding="utf-8",
    )
    html_path.write_text(
        render_html(
            merged, verified_df, domain_scan_path, search_scan_path, verified_path,
            domain_stats, search_stats, today, recheck_path,
        ),
        encoding="utf-8",
    )

    print(
        f"[report] 완료: v2 정밀검증 {len(verified_df)}건 + 기존 병합 {len(merged)}건 -> "
        f"{html_path.name}, {md_path.name}, {csv_path.name}"
    )
    return html_path, md_path, csv_path


def main():
    parser = argparse.ArgumentParser(description="탐지 결과 통합 리포트 생성")
    parser.add_argument("--domain-scan", help="사용할 domain_scan CSV 경로")
    parser.add_argument("--search-scan", help="사용할 search_scan CSV 경로")
    parser.add_argument("--verified-scan", help="사용할 verified CSV 경로")
    args = parser.parse_args()
    generate_report(args.domain_scan, args.search_scan, args.verified_scan)


if __name__ == "__main__":
    main()
