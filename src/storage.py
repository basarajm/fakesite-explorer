"""SQLite 기반 경량 상태 저장소 (output/fakesite.db).

422MB CSV를 매번 통째로 다시 쓰는 대신, 발견된 의심 도메인(살아있거나 신규 등록/인증서 발급된 후보)의
최초 발견 시각, 출처, 위험도 점수, 검증 결과, 상태 변화 이력만 누적 관리한다.
"""

import datetime
import json
import sqlite3
from pathlib import Path

from common import OUTPUT_DIR, normalize_domain

DB_PATH = OUTPUT_DIR / "fakesite.db"


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def get_conn(db_path: Path = DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    with get_conn(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS domains (
                domain TEXT PRIMARY KEY,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                first_source TEXT NOT NULL,
                sources_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'DISCOVERED',
                risk_score INTEGER DEFAULT 0,
                risk_level TEXT DEFAULT 'UNVERIFIED',
                rdap_created TEXT,
                domain_age_days INTEGER,
                registrar TEXT,
                abuse_email TEXT,
                cert_issuer TEXT,
                cert_not_before TEXT,
                final_url TEXT,
                http_status INTEGER,
                https_ok INTEGER DEFAULT 0,
                mobile_cloaking INTEGER DEFAULT 0,
                signals_json TEXT,
                summary_ko TEXT,
                desktop_screenshot TEXT,
                mobile_screenshot TEXT,
                evidence_dir TEXT
            );

            CREATE TABLE IF NOT EXISTS scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_at TEXT NOT NULL,
                module TEXT NOT NULL,
                total_scanned INTEGER DEFAULT 0,
                candidates_found INTEGER DEFAULT 0,
                new_domains INTEGER DEFAULT 0,
                note TEXT
            );

            CREATE TABLE IF NOT EXISTS domain_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                event_at TEXT NOT NULL,
                event_type TEXT NOT NULL,
                detail TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_events_domain ON domain_events(domain);
            CREATE INDEX IF NOT EXISTS idx_domains_risk ON domains(risk_score DESC);
            """
        )


def upsert_discovery(
    domain: str,
    source: str,
    status: str = "DISCOVERED",
    detail: str = "",
    db_path: Path = DB_PATH,
) -> bool:
    """발견된 후보 도메인을 저장한다. 최초 발견이면 True를 반환."""
    d = normalize_domain(domain)
    if not d:
        return False
    now = utc_now()
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT sources_json, status FROM domains WHERE domain = ?", (d,)).fetchone()
        if row is None:
            conn.execute(
                """
                INSERT INTO domains (domain, first_seen_at, last_seen_at, first_source, sources_json, status)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (d, now, now, source, json.dumps([source], ensure_ascii=False), status),
            )
            conn.execute(
                "INSERT INTO domain_events (domain, event_at, event_type, detail) VALUES (?, ?, ?, ?)",
                (d, now, "FIRST_SEEN", f"source={source}; {detail}".strip("; ")),
            )
            return True

        sources = json.loads(row["sources_json"] or "[]")
        if source not in sources:
            sources.append(source)
        conn.execute(
            "UPDATE domains SET last_seen_at = ?, sources_json = ? WHERE domain = ?",
            (now, json.dumps(sources, ensure_ascii=False), d),
        )
        return False


def update_verification(domain: str, data: dict, db_path: Path = DB_PATH) -> None:
    """정밀 검증 결과를 DB에 반영하고, 위험도나 상태가 의미 있게 변하면 이벤트를 기록한다."""
    d = normalize_domain(domain)
    if not d:
        return
    now = utc_now()
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT status, risk_score, risk_level FROM domains WHERE domain = ?", (d,)
        ).fetchone()
        if row is None:
            upsert_discovery(d, data.get("source", "verify"), data.get("status", "VERIFIED"), db_path=db_path)
            old_status, old_score = None, 0
        else:
            old_status, old_score = row["status"], row["risk_score"] or 0

        new_status = data.get("status", "VERIFIED")
        new_score = int(data.get("risk_score", 0) or 0)
        new_level = data.get("risk_level", "LOW")

        conn.execute(
            """
            UPDATE domains SET
                last_seen_at = ?,
                status = ?,
                risk_score = ?,
                risk_level = ?,
                rdap_created = ?,
                domain_age_days = ?,
                registrar = ?,
                abuse_email = ?,
                cert_issuer = ?,
                cert_not_before = ?,
                final_url = ?,
                http_status = ?,
                https_ok = ?,
                mobile_cloaking = ?,
                signals_json = ?,
                summary_ko = ?,
                desktop_screenshot = ?,
                mobile_screenshot = ?,
                evidence_dir = ?
            WHERE domain = ?
            """,
            (
                now,
                new_status,
                new_score,
                new_level,
                data.get("rdap_created"),
                data.get("domain_age_days"),
                data.get("registrar"),
                data.get("abuse_email"),
                data.get("cert_issuer"),
                data.get("cert_not_before"),
                data.get("final_url"),
                data.get("http_status"),
                1 if data.get("https_ok") else 0,
                1 if data.get("mobile_cloaking") else 0,
                json.dumps(data.get("signals", []), ensure_ascii=False),
                data.get("summary_ko"),
                data.get("desktop_screenshot"),
                data.get("mobile_screenshot"),
                data.get("evidence_dir"),
                d,
            ),
        )

        if old_status and old_status != new_status:
            conn.execute(
                "INSERT INTO domain_events (domain, event_at, event_type, detail) VALUES (?, ?, ?, ?)",
                (d, now, "STATUS_CHANGED", f"{old_status} -> {new_status} (score {old_score} -> {new_score})"),
            )
        elif new_score >= old_score + 20:
            conn.execute(
                "INSERT INTO domain_events (domain, event_at, event_type, detail) VALUES (?, ?, ?, ?)",
                (d, now, "RISK_INCREASED", f"score {old_score} -> {new_score} ({new_level})"),
            )


def record_run(
    module: str,
    total_scanned: int,
    candidates_found: int,
    new_domains: int,
    note: str = "",
    db_path: Path = DB_PATH,
) -> None:
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT INTO scan_runs (run_at, module, total_scanned, candidates_found, new_domains, note)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (utc_now(), module, total_scanned, candidates_found, new_domains, note),
        )
