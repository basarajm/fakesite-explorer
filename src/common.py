"""FakeSite Explorer v2 공통 유틸리티.

도메인 정규화, 유사문자 스켈레톤 변환, 편집거리(Damerau-Levenshtein) 기반 브랜드 매칭,
설정 파일 로딩, 스텔스 User-Agent 상수 등을 제공한다.
"""

import re
from pathlib import Path

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
OUTPUT_DIR = BASE_DIR / "output"

# 일반 고객(한국 PC/모바일)과 동일한 브라우저 User-Agent 사용 — 스캐너 정체 노출 방지
DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
MOBILE_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
)

# 시각적으로 혼동되는 문자(ASCII + 키릴 + 그리스)를 표준 라틴 문자로 정규화
CONFUSABLE_MULTI = [
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("ii", "u"),
]
CONFUSABLE_SINGLE = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "l": "i",
        "!": "i",
        "|": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "$": "s",
        "7": "t",
        "8": "b",
        # 키릴 유사문자
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "һ": "h",
        "ԁ": "d",
        "ԝ": "w",
        # 그리스 유사문자
        "α": "a",
        "ο": "o",
        "ν": "v",
        "ι": "i",
        "ρ": "p",
        "κ": "k",
        "τ": "t",
        "γ": "y",
        "υ": "u",
        "η": "n",
        "χ": "x",
        "ε": "e",
    }
)

# urlscan / 검색 등에서 신영증권 사칭이 아닌 대표 정상 포털·언론·공공·앱스토어 도메인
BENIGN_MAJOR_DOMAINS = {
    "google.com", "google.co.kr", "bing.com", "naver.com", "daum.net", "kakao.com",
    "youtube.com", "youtu.be", "wikipedia.org", "namu.wiki", "tistory.com",
    "krx.co.kr", "fss.or.kr", "fsc.go.kr", "kofia.or.kr", "ksd.or.kr", "krcert.or.kr",
    "apple.com", "apps.apple.com", "play.google.com", "github.com", "linkedin.com",
    "bloomberg.com", "reuters.com", "wsj.com", "ft.com", "yahoo.com",
    "mk.co.kr", "hankyung.com", "edaily.co.kr", "yna.co.kr", "chosun.com",
    "joongang.co.kr", "donga.com", "sedaily.com", "fnnews.com", "mt.co.kr",
    "asiae.co.kr", "heraldcorp.com", "etnews.com", "newsis.com", "news1.kr",
    "jobkorea.co.kr", "saramin.co.kr", "wanted.co.kr", "catch.co.kr", "jobplanet.co.kr",
    "saramin.co.kr", "nicebizinfo.com", "kised.or.kr", "go.kr",
}

# 핵심 브랜드 어근 (오탐이 적은 고유 어근)
CORE_BRAND_ROOTS = [
    "shinyoung",
    "shinyeong",
    "sinyeong",
    "sinyoung",
    "shinyung",
    "sinyung",
    "shinyong",
    "sinyong",
    "shinyeoung",
    "sinyeoung",
    "shinyeung",
    "sinyeung",
]

# 한글 브랜드 키워드
HANGUL_BRAND_ROOTS = [
    "신영증권",
    "신영투자",
    "신영금융",
    "신영자산",
    "신엉증권",
    "신영중권",
    "신영증귄",
    "신영증건",
    # 2026-12-04 확장
    "싄영증권",
    "산영증권",
    "선영증권",
    "신양증권",
    "신영증궈",
    "신영펀드",
    "신영주식",
    "신영트레이딩",
    "신영신탁",
    "신영패밀리오피스",
    "신영인베스트",
]


def load_yaml(name: str) -> dict:
    path = CONFIG_DIR / name
    if not path.exists():
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def load_known_domains() -> tuple[set[str], set[str], dict[str, str]]:
    known = load_yaml("known_domains.yaml")
    whitelist = {normalize_domain(d) for d in known.get("whitelist", []) if d}
    blacklist = {normalize_domain(d) for d in known.get("blacklist_confirmed", []) if d}
    reviewed_raw = known.get("reviewed_unrelated", {}) or {}
    reviewed = {normalize_domain(k): str(v) for k, v in reviewed_raw.items() if k}
    return whitelist, blacklist, reviewed


def load_keywords() -> dict:
    return load_yaml("keywords.yaml")


def normalize_domain(raw: str) -> str:
    if not raw:
        return ""
    d = str(raw).strip().lower()
    if "://" in d:
        d = d.split("://", 1)[1]
    d = d.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    d = d.split(":", 1)[0]
    d = d.lstrip("*.").strip(".")
    if d.startswith("www."):
        d = d[4:]
    return d


def extract_apex_label(domain: str) -> str:
    """도메인에서 SLD(주요 이름 부분)를 추출한다. 예: a.b.shinyoung.co.kr -> shinyoung."""
    d = normalize_domain(domain)
    if not d:
        return ""
    parts = d.split(".")
    if len(parts) <= 1:
        return d
    # 한국/영국/일본 등 2단계 ccTLD 처리
    two_level = {"co", "com", "or", "ne", "pe", "re", "go", "ac", "org", "net"}
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in two_level:
        return parts[-3]
    return parts[-2]


def is_subdomain_of(domain: str, domain_set: set[str]) -> bool:
    d = normalize_domain(domain)
    if not d:
        return False
    if d in domain_set:
        return True
    for base in domain_set:
        if d.endswith("." + base):
            return True
    return False


def decode_idna_safe(domain: str) -> str:
    d = str(domain)
    if "xn--" not in d:
        return d
    try:
        return d.encode("ascii").decode("idna")
    except UnicodeError:
        return d


def display_domain(domain: str) -> str:
    d = str(domain)
    if "xn--" not in d:
        return d
    u = decode_idna_safe(d)
    return f"{d} ({u})" if u != d else d


def confusable_skeleton(text: str) -> str:
    s = decode_idna_safe(text).lower()
    s = s.translate(CONFUSABLE_SINGLE)
    for src, dst in CONFUSABLE_MULTI:
        s = s.replace(src, dst)
    return s


def damerau_levenshtein(a: str, b: str, max_dist: int = 2) -> int:
    """최대 편집거리(max_dist) 초과 시 조기 종료하는 빠른 Damerau-Levenshtein 거리."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return max_dist + 1
    prev2 = None
    prev1 = list(range(lb + 1))
    for i in range(1, la + 1):
        curr = [i] + [0] * lb
        row_min = i
        ai = a[i - 1]
        for j in range(1, lb + 1):
            cost = 0 if ai == b[j - 1] else 1
            val = min(
                prev1[j] + 1,      # deletion
                curr[j - 1] + 1,   # insertion
                prev1[j - 1] + cost,  # substitution
            )
            if i > 1 and j > 1 and ai == b[j - 2] and a[i - 2] == b[j - 1]:
                val = min(val, prev2[j - 2] + 1)  # transposition
            curr[j] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
        prev2 = prev1
        prev1 = curr
    return prev1[lb]


_PRIMARY_SKELETON = confusable_skeleton("shinyoung")
_VARIANT_SKELETONS = [(v, confusable_skeleton(v)) for v in CORE_BRAND_ROOTS]


def match_brand_domain(domain: str) -> tuple[bool, str, int, str]:
    """도메인명이 신영증권 사칭 후보인지 판별한다.

    반환: (matched, match_type, similarity_score, matched_term)
    오탐을 막기 위해:
    1) 정확한 브랜드 어근(shinyoung / 로마자 변형) 포함 여부 (하이픈 제거 포함)
    2) 유사문자 스켈레톤 정규화 후 포함 여부 (예: shlnyong -> shinyong)
    3) 한글 브랜드명(IDN punycode 디코딩 후) 포함 여부
    4) 주요 라벨과 shinyoung 간 편집거리 <= 1 (오타 1회) 또는 접두/접미사 분리 토큰과 편집거리 <= 1
    """
    d = normalize_domain(domain)
    if not d:
        return False, "", 0, ""

    decoded = decode_idna_safe(d)
    for kw in HANGUL_BRAND_ROOTS:
        if kw in decoded:
            return True, "hangul_match", 95, kw

    # 전체 호스트명에서 점/하이픈 제거 버전과 SLD 라벨 추출
    label = extract_apex_label(d)
    label_compact = re.sub(r"[-_]", "", label)
    host_compact = re.sub(r"[-_.]", "", d.rsplit(".", 1)[0])

    # 1) 핵심 어근 직접 포함 (shinyoung 최우선)
    if "shinyoung" in host_compact:
        return True, "exact_substring", 95, "shinyoung"

    for variant in CORE_BRAND_ROOTS[1:]:
        if variant in label_compact:
            return True, "romanization_substring", 85, variant

    # 2) 유사문자 스켈레톤 정규화 매칭 (예: shlnyong.com -> shinyong, sh1nyoung -> shinyoung)
    skel_label = confusable_skeleton(label_compact)
    skel_host = confusable_skeleton(host_compact)
    if _PRIMARY_SKELETON in skel_host:
        return True, "lookalike_substring", 90, "shinyoung"
    for variant, vskel in _VARIANT_SKELETONS[1:]:
        if vskel in skel_label:
            return True, "lookalike_romanization", 80, variant

    # 3) 편집거리 매칭 (라벨 단독 또는 하이픈 분리 토큰이 shinyoung과 거리 1 이내)
    tokens = [t for t in re.split(r"[-_.]", label) if len(t) >= 7]
    if label_compact not in tokens and len(label_compact) >= 7:
        tokens.append(label_compact)

    for tok in tokens:
        tok_skel = confusable_skeleton(tok)
        dist = damerau_levenshtein(tok_skel, _PRIMARY_SKELETON, max_dist=1)
        if dist <= 1:
            return True, "typo_edit1", 85, f"shinyoung(d={dist})"

    # 4) shinyoung 앞뒤에 접미사가 붙은 상태에서 오타 1회 (예: shinyouncvs -> 앞 8글자 shinyoun)
    if len(skel_label) >= 10:
        for prefix_len in (8, 9, 10):
            head = skel_label[:prefix_len]
            dist = damerau_levenshtein(head, _PRIMARY_SKELETON, max_dist=1)
            if dist <= 1:
                return True, "typo_prefix_combo", 80, f"shinyoung+suffix(d={dist})"

    return False, "", 0, ""


def tag_known_status(
    domain: str,
    whitelist: set[str],
    blacklist: set[str],
    reviewed_unrelated: dict[str, str],
) -> str | None:
    d = normalize_domain(domain)
    if is_subdomain_of(d, whitelist):
        return "WHITELISTED"
    if d in blacklist:
        return "ALREADY_CONFIRMED"
    if d in reviewed_unrelated:
        return "REVIEWED_UNRELATED"
    return None
