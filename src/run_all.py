"""v2 통합 실행 스크립트 (가입/API 키 불필요 대안 일괄 실행).

한 번의 명령으로 아래 파이프라인을 순서대로 실행한다:
  1. [대안 A] ct_scan.py        — CT 로그(crt.sh) 기반 신규 인증서 발급 도메인 탐지
  2. [대안 B] nrd_scan.py       — 전 세계 신규 등록 도메인(NRD) 일일 피드 로컬 매칭
  3. [대안 D] urlscan_hunt.py   — urlscan.io 공개 색인 기반 비도메인 사칭 흔적 추적
  4. [대안 H] verify_suspects.py — 스텔스 PC/모바일 이중 검증·RDAP·화면 촬영·위험도 점수·신고서 패키지
  5. report.py                  — 금융소비자보호팀용 최종 HTML/MD/CSV 리포트 생성
"""

import argparse
import sys
import time

import ct_scan
import nrd_scan
import report
import urlscan_hunt
import verify_suspects


def main():
    parser = argparse.ArgumentParser(description="FakeSite Explorer v2 (무가입·무인증) 통합 일일 탐지 실행")
    parser.add_argument("--ct-days", type=int, default=180, help="CT 로그 조회 기간(일, 기본 180, 0=전체)")
    parser.add_argument("--nrd-days", type=int, default=3, help="NRD 신규 등록 피드 조회 일수 (기본 3일)")
    parser.add_argument("--urlscan-size", type=int, default=50, help="urlscan 쿼리당 최대 결과 수 (기본 50)")
    parser.add_argument("--max-verify", type=int, default=60, help="정밀 검증 최대 후보 수 (기본 60)")
    parser.add_argument("--workers", type=int, default=6, help="정밀 검증 동시 스레드 수 (기본 6)")
    parser.add_argument("--no-screenshots", action="store_true", help="화면 촬영 생략")
    args = parser.parse_args()

    t0 = time.time()
    print("=" * 68, file=sys.stderr)
    print("[run_all] FakeSite Explorer v2 (무가입·무인증 통합 탐지) 시작", file=sys.stderr)
    print("=" * 68, file=sys.stderr)

    print("\n[1/5] CT 로그(crt.sh) 스캔...", file=sys.stderr)
    ct_scan.run_ct_scan(ct_scan.DEFAULT_PATTERNS, days=args.ct_days if args.ct_days > 0 else None)

    print("\n[2/5] 전 세계 신규 등록 도메인(NRD) 피드 매칭...", file=sys.stderr)
    nrd_scan.run_nrd_scan(days=args.nrd_days)

    print("\n[3/5] urlscan.io 공개 색인 자산 헌팅...", file=sys.stderr)
    urlscan_hunt.run_urlscan_hunt(size=args.urlscan_size)

    print("\n[4/5] 스텔스 PC/모바일 검증·RDAP·화면 촬영·신고서 패키지 생성...", file=sys.stderr)
    verify_suspects.run_verify(
        workers=args.workers,
        take_screenshots=not args.no_screenshots,
        max_candidates=args.max_verify,
    )

    print("\n[5/5] 통합 리포트 생성...", file=sys.stderr)
    report.generate_report()

    elapsed = time.time() - t0
    print("=" * 68, file=sys.stderr)
    print(f"[run_all] 전체 완료 (소요 시간: {elapsed:.1f}초)", file=sys.stderr)
    print("=" * 68, file=sys.stderr)


if __name__ == "__main__":
    main()
