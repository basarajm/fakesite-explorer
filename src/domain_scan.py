"""신영증권 사칭 의심 도메인 탐지 (브루트포스 방식).

dnstwist로 공식 도메인의 오타/유사 변형을 생성하고, 기적발 사칭 도메인 패턴
(오타 + 금융 키워드 접미사, 예: shinyoun[g 탈락]+cvs -> shinyouncvs.com)을 반영한
추가 조합을 생성한 뒤, 실제 등록/운영 여부와 페이지 내 "신영증권" 키워드 포함 여부를
확인해 사칭 의심 사이트를 CSV로 출력한다.
"""

import argparse
import concurrent.futures
import csv
import datetime
import sys
from itertools import permutations
from pathlib import Path

import dns.exception
import dns.resolver
import dnstwist
import requests
import urllib3
import yaml

# 인증서가 깨진 도메인의 https 응답 코드를 참고용으로 확인할 때(verify=False) 뜨는 경고를
# 억제한다 - 검증되지 않은 응답이라는 건 알고 쓰는 것이라 매 요청마다 로그를 남길 필요 없음.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
OUTPUT_DIR = BASE_DIR / "output"

# 일반 브라우저와 동일한 User-Agent 사용 (기존 'ShinyoungBrandProtection' 노출 시 공격자 WAF/클로커에 차단됨)
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
DNS_TIMEOUT = 2.0
HTTP_TIMEOUT = 5.0

# 시스템 기본 리졸버 대신 공용 리졸버에 직접 질의한다. shinyouncvs.com 실사례에서 시스템
# 리졸버/8.8.8.8/1.1.1.1 모두 A/AAAA에는 NoAnswer를 주면서 NS/SOA는 정상 응답하는 걸 확인했다 -
# 즉 도메인은 등록·위임되어 있는데 이 스캔 환경(데이터센터 IP)에만 주소 레코드를 안 주는
# 클로킹(위장)으로 의심되는 상황이라, 시스템 리졸버 하나에만 의존하면 "미등록"으로 오판하게 된다.
DNS_RESOLVER_IPS = ["8.8.8.8", "1.1.1.1"]


DNS_RETRIES = 2  # 리졸버 과부하로 인한 일시적 타임아웃과 "진짜 미등록"을 구분하기 위한 재시도 횟수


def make_resolver():
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = DNS_RESOLVER_IPS
    resolver.timeout = DNS_TIMEOUT
    # lifetime이 timeout과 같으면 첫 번째 리졸버(8.8.8.8)가 응답을 안 줄 때 timeout을 다 써버려
    # 두 번째 리졸버(1.1.1.1)로 넘어가 보지도 못한다. 2026-10-06 스캔에서 8.8.8.8이 20스레드
    # 부하에 질의의 70% 이상을 버리자(1.1.1.1은 정상) 도메인당 수 초씩 걸려 속도가 초당 약
    # 8건으로 떨어졌다. 리졸버 수만큼 lifetime을 주고, rotate로 질의를 두 리졸버에 분산한다.
    resolver.lifetime = DNS_TIMEOUT * len(DNS_RESOLVER_IPS)
    resolver.rotate = True
    return resolver


def resolve_with_retry(resolver, domain, rtype):
    """NXDOMAIN/NoAnswer는 확정 답이므로 그대로 올리고, 타임아웃/SERVFAIL 같은 일시적 오류만
    재시도한다. 동시 실행 스레드가 많을 때 공용 리졸버가 일시적으로 응답을 못 주는 경우가 실제로
    관측되어(신규 의심 도메인 7개가 재시도 없이는 전부 "미등록"으로 오분류됨) 재시도가 꼭 필요하다."""
    for attempt in range(DNS_RETRIES + 1):
        try:
            # UDP 53이 이 네트워크에서 서버 종류와 무관하게 초당 7~10건 수준으로 제한되는 것이 실측으로
            # 확인됨(2026-10-07: UDP 질의 96% 이상 타임아웃, 같은 서버에 TCP는 초당 90건 이상 전부 성공)
            # - 전송 방식만 TCP로 바꿔 같은 질의를 보낸다.
            return resolver.resolve(domain, rtype, tcp=True)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            raise
        except dns.exception.DNSException:
            if attempt == DNS_RETRIES:
                raise
            continue


def check_dns(domain):
    """A/AAAA 레코드 보유 여부와 도메인 자체의 등록(NS 위임) 여부를 구분해서 반환한다.

    반환: (has_address, domain_registered, dns_error)
    - has_address=True: 정상적으로 접속 가능한 주소를 얻음
    - has_address=False, domain_registered=True: 도메인은 등록/위임되어 있으나 이 환경에는
      주소 레코드가 응답하지 않음 (탐지회피/클로킹 의심 - shinyouncvs.com에서 실제 확인된 패턴)
    - has_address=False, domain_registered=False: NXDOMAIN, 진짜 미등록
    - dns_error=True: 재시도까지 전부 타임아웃이라 등록 여부를 판정하지 못함 (미등록으로 단정하면
      리졸버 과부하 때 실제 등록된 도메인을 놓치므로 NOT_REGISTERED와 구분해서 표시)
    """
    resolver = make_resolver()
    has_address = False

    for rtype in ("A", "AAAA"):
        try:
            resolve_with_retry(resolver, domain, rtype)
            has_address = True
            break
        except dns.resolver.NXDOMAIN:
            return False, False, False
        except dns.resolver.NoAnswer:
            continue  # 이 타입은 없지만 도메인 자체는 존재 - 다음 타입 시도
        except dns.exception.DNSException:
            continue  # 재시도까지 다 실패 - 판정 보류하고 다음 타입 시도

    if has_address:
        return True, True, False

    # A/AAAA 둘 다 응답이 없었다 - NS로 도메인이 실제 등록/위임되어 있는지 확인.
    # 여기서 예외가 나면(NXDOMAIN이든 타임아웃/SERVFAIL이든) 등록 여부를 확신할 수 없으므로
    # 미등록으로 보수적으로 처리한다 - 리졸버 과부하로 인한 타임아웃을 전부 "클로킹 의심"으로
    # 오분류하는 버그가 실제로 있었던 지점이라 여기서 명시적으로 False를 반환한다.
    try:
        resolve_with_retry(resolver, domain, "NS")
        return False, True, False
    except dns.exception.Timeout:
        return False, False, True
    except dns.exception.DNSException:
        return False, False, False

# homoglyph(유니코드 혼동문자)만 제외하고 dnstwist의 오타 카테고리 전부를 접미사와
# 체이닝한다. homoglyph까지 포함하면 후보가 수백만 개로 더 늘어나는데 비해(6천여개의
# 유니코드 유사문자 베이스 x 접미사 x TLD) 실사용 사례가 드물어 계속 제외한다.
# TLD는 관리 가능한 선으로 제한한다 (2026-09-19: 신영증권이 .com.kr도 함께 쓰는 국내
# 금융사라 사칭 가능성이 높다고 판단해 4개 -> 5개로 확장. 2026-09-30: 커버리지를 더
# 넓혀달라는 요청에 따라 .org/.info/.site 3개를 추가로 확장해 8개로. 2026-10-06: 약 20만 건
# 추가 확장 요청에 따라 피싱에 흔한 .xyz/.cc/.shop 3개를 더해 11개로. 2026-10-30: 후보를 더
# 넓혀달라는 요청에 따라 .biz까지 더해 tlds 목록 12개 전부를 체이닝에 사용. 2026-11-06: 탐색 범위를
# 더 넓혀달라는 요청에 따라 피싱 악용 빈도가 높은 신규 gTLD .top/.vip/.online/.store와 .co/.app을
# 더해 18개로 - TLD 1개당 후보 약 14만 개).
CHAIN_FUZZER_CATEGORIES = {
    "omission", "transposition", "repetition", "insertion",
    "replacement", "bitsquatting", "addition", "vowel-swap", "plural",
}
CHAIN_TLDS = [
    ".com", ".net", ".co.kr", ".kr", ".com.kr", ".org", ".info", ".site",
    ".xyz", ".cc", ".shop", ".biz",
    ".top", ".vip", ".online", ".store", ".co", ".app",
]


# 시각적으로 헷갈리는 문자 치환 (2026-10-16: shlnyong.com - i 대신 l + young의 u 탈락 - 이 후보에
# 아예 없던 실사례, 해외 사례로 αmazon.com(a 대신 그리스 α), rnicrosoft.com(m 대신 rn)).
# dnstwist의 ASCII 유사문자 표(i<->l<->1, m->rn, d->cl, w->vv 등)와 키릴 문자 표에 그리스 문자를
# 더한다. 비ASCII 후보는 DNS 조회를 위해 punycode(xn--)로 변환해서 쓴다.
GREEK_LOOKALIKES = {
    "a": "α", "o": "ο", "v": "ν", "i": "ι", "p": "ρ", "k": "κ",
    "t": "τ", "y": "γ", "u": "υ", "n": "η", "x": "χ", "e": "ε",
}
# 2026-10-30: 핵심 5개 -> 체이닝 TLD 전체(12개)로 확장 (후보 +약 50만 개). 2026-11-06: 18개로 함께 확장
LOOKALIKE_TLDS = list(CHAIN_TLDS)


def build_confusable_table(fuzzer):
    table = {}
    sources = (
        {k: list(v) for k, v in fuzzer.glyphs_ascii.items()},
        {k: [v] for k, v in fuzzer.latin_to_cyrillic.items()},
        {k: [v] for k, v in GREEK_LOOKALIKES.items()},
    )
    for src in sources:
        for key, alts in src.items():
            bucket = table.setdefault(key, [])
            bucket.extend(a for a in alts if a not in bucket)
    return table


def substitute_once(label, table):
    """label에서 유사문자 표의 키 하나(여러 글자 가능: rn, cl ...)를 한 곳만 바꾼 모든 변형."""
    out = set()
    for key, alts in table.items():
        start = 0
        while True:
            idx = label.find(key, start)
            if idx < 0:
                break
            for alt in alts:
                out.add(label[:idx] + alt + label[idx + len(key):])
            start = idx + 1
    out.discard(label)
    return out


def to_ascii_label(label):
    try:
        return label.encode("idna").decode("ascii")
    except UnicodeError:
        return None


def load_yaml(name):
    with open(CONFIG_DIR / name, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def latest_previous_scan():
    """가장 최근 domain_scan_*.csv 경로를 찾는다 (--only-new에서 "이미 확인한 도메인" 판단용)."""
    matches = sorted(OUTPUT_DIR.glob("domain_scan_*.csv"))
    return matches[-1] if matches else None


def generate_candidates(base_domain, keywords_cfg):
    suffixes = keywords_cfg["combosquat_suffixes"]
    separators = keywords_cfg["separators"]
    tlds = keywords_cfg["tlds"]

    candidates = {}  # domain -> 생성 출처(fuzzer 이름)

    # 1) dnstwist 표준 퍼저 + 접미사 사전 + TLD 변형 (homoglyph 제외 - 유니코드 혼동문자
    #    후보만 수천 개라 실행 시간 대비 실익이 낮음)
    fuzzer = dnstwist.Fuzzer(base_domain, dictionary=suffixes, tld_dictionary=[t.lstrip(".") for t in tlds])
    fuzzer.generate()
    homoglyph_labels = []
    for p in fuzzer.permutations():
        if p["fuzzer"] == "homoglyph":
            # 원본 TLD(.com)에만 붙어서 나오므로 아래 4단계에서 다른 TLD에도 붙인다
            homoglyph_labels.append(p["domain"].rsplit(".", 1)[0])
            continue
        candidates.setdefault(p["domain"], p["fuzzer"])

    # 1b) dnstwist의 dictionary 퍼저는 접미사를 항상 원본 TLD(.com)에만 붙이고, tld-swap
    #     퍼저는 접미사 없는 원본 이름에만 TLD를 바꾼다 - 두 퍼저가 서로 조합되지 않아
    #     "shinyoung-trust.co.kr" 같은 "깨끗한 이름 + 접미사 + 다른 TLD" 조합이 통째로
    #     빠지는 게 실사례로 확인됐다. 여기서 직접 채운다 (원본 이름 하나뿐이라 비용이 작음).
    base_name = base_domain.split(".", 1)[0]
    for suffix in suffixes:
        for sep in separators:
            for tld in tlds:
                candidates.setdefault(f"{base_name}{sep}{suffix}{tld}", "dictionary+tld")

    # 1c) extended_suffixes(확신도는 낮지만 폭넓게 커버하려는 예상 접미사)는 원본 이름에만
    #     결합한다 - 오타 변형과 체이닝하지 않으므로 아무리 늘려도 후보 수가 선형으로만 늘어난다.
    extended_suffixes = keywords_cfg.get("extended_suffixes", [])
    for suffix in extended_suffixes:
        for sep in separators:
            for tld in tlds:
                candidates.setdefault(f"{base_name}{sep}{suffix}{tld}", "extended_dictionary")

    # 2) 오타(typo) 변형 + 접미사 체이닝 (예: shinyoung -> shinyoun + cvs -> shinyouncvs.com)
    base_fuzzer = dnstwist.Fuzzer(base_domain, dictionary=[])
    base_fuzzer.generate()
    original_tld = "." + base_domain.split(".", 1)[1]
    typo_bases = set()
    for p in base_fuzzer.permutations():
        if p["fuzzer"] not in CHAIN_FUZZER_CATEGORIES:
            continue
        d = p["domain"]
        if d.endswith(original_tld):
            typo_bases.add(d[: -len(original_tld)])

    for base in typo_bases:
        for suffix in suffixes:
            for sep in separators:
                for tld in CHAIN_TLDS:
                    candidates.setdefault(f"{base}{sep}{suffix}{tld}", "typo+suffix")

    # 2b) extended_suffixes도 오타 변형과 체이닝 (2026-09-19: 지난 스캔에서 검토하지 않았던
    #     범위를 넓혀 커버리지를 확장해달라는 요청 반영 - 지금까지는 1c에서 "원본 이름 + 접미사"
    #     조합에만 저비용으로 썼지만, 오타 변형까지 결합해야 shinyoun[g탈락]+market.com 같은
    #     패턴도 잡을 수 있다. combosquat_suffixes와는 소스(typo+extended_suffix)를 구분해
    #     확신도가 낮은 쪽에서 나온 후보임을 리포트에서 알아볼 수 있게 한다.
    for base in typo_bases:
        for suffix in extended_suffixes:
            for sep in separators:
                for tld in CHAIN_TLDS:
                    candidates.setdefault(f"{base}{sep}{suffix}{tld}", "typo+extended_suffix")

    # 3) 복합(다단어) 접미사 조합 - shinyoungfamilytrust.com, shinyoungfamilyheritagetrust.com
    #    실사례에서 확인된 패턴. 단일 단어 접미사 사전(1번)만으로는 "family"+"trust"처럼 여러
    #    단어를 붙인 신탁/자산관리 업계 브랜드명(패밀리트러스트, 패밀리헤리티지트러스트 등)을
    #    못 잡는다. combosquat_suffixes 전체가 아니라 이런 복합 브랜드명에 자주 쓰이는 단어만
    #    추린 compound_suffix_words(대개 10~15개)에서 2~3단어 순열을 생성해 커버한다 - 전체
    #    사전으로 하면 조합 수가 너무 커진다(예: 40단어 기준 3단어 순열만 5만 개 이상).
    compound_words = keywords_cfg.get("compound_suffix_words", [])
    compound_suffixes = set()
    for word_count in (2, 3):
        for combo in permutations(compound_words, word_count):
            compound_suffixes.add("".join(combo))

    for suffix in compound_suffixes:
        for sep in separators:
            for tld in CHAIN_TLDS:
                candidates.setdefault(f"{base_name}{sep}{suffix}{tld}", "compound_dictionary")

    # 4) 시각적 유사문자 치환 - 오타 변형과 조합해야 shlnyong.com 같은 "글자 탈락 + i->l" 유형이 잡힌다.
    table = build_confusable_table(fuzzer)
    extended = keywords_cfg.get("extended_suffixes", [])

    def add_labels(labels, tld_list, source):
        for label in labels:
            ascii_label = to_ascii_label(label)
            if ascii_label is None:
                continue
            for tld in tld_list:
                candidates.setdefault(f"{ascii_label}{tld}", source)

    one = substitute_once(base_name, table)
    two = set()
    for v in one:
        two |= substitute_once(v, table)
    two -= one
    two.discard(base_name)
    add_labels(one | two, CHAIN_TLDS, "lookalike")
    add_labels(homoglyph_labels, LOOKALIKE_TLDS, "homoglyph")

    # 유사문자 치환한 이름 + 접미사 (예: shlnyong-web.com). 원본 이름 한 번 치환분에만 붙인다
    suffix_labels = [
        f"{v}{sep}{suffix}" for v in one for suffix in list(suffixes) + list(extended) for sep in separators
    ]
    add_labels(suffix_labels, LOOKALIKE_TLDS, "lookalike+suffix")

    typo_one = set()
    for tb in typo_bases:
        typo_one |= substitute_once(tb, table)
    add_labels(typo_one, CHAIN_TLDS, "typo+lookalike")
    typo_two = set()
    for v in typo_one:
        typo_two |= substitute_once(v, table)
    typo_two -= typo_one
    add_labels(typo_two, LOOKALIKE_TLDS, "typo+lookalike2")

    # 5) "신영"의 다른 로마자 표기 (2026-11-13). sinyeong(현행 표기법)이나 shinyeong은 원본에서
    #    오타 2회 이상 떨어져 있어 위 규칙으로는 생기지 않는다. 표기마다 단독, 접미사 조합,
    #    자체 오타 변형, 유사문자 1회 치환을 만든다.
    variant_names = set(keywords_cfg.get("romanization_variants", [])) - {base_name}
    variant_typos = set()
    for v in variant_names:
        for tld in tlds:
            candidates.setdefault(f"{v}{tld}", "romanization")
        for suffix in list(suffixes) + list(extended):
            for sep in separators:
                for tld in CHAIN_TLDS:
                    candidates.setdefault(f"{v}{sep}{suffix}{tld}", "romanization+suffix")
        vf = dnstwist.Fuzzer(f"{v}{original_tld}", dictionary=[])
        vf.generate()
        for p in vf.permutations():
            d = p["domain"]
            if p["fuzzer"] in CHAIN_FUZZER_CATEGORIES and d.endswith(original_tld):
                variant_typos.add(d[: -len(original_tld)])
        add_labels(substitute_once(v, table), CHAIN_TLDS, "romanization+lookalike")
    variant_typos -= variant_names | {base_name}
    add_labels(variant_typos, CHAIN_TLDS, "romanization+typo")

    # 6) 접두사 조합 (2026-11-13). my-shinyoung.com, login-shinyoung.com처럼 앞에 붙는 패턴.
    #    원본 이름, 로마자 표기 변형, 오타 변형 모두에 붙인다.
    prefixes = keywords_cfg.get("combosquat_prefixes", [])
    for name in {base_name} | variant_names | typo_bases:
        for prefix in prefixes:
            for sep in separators:
                for tld in CHAIN_TLDS:
                    candidates.setdefault(f"{prefix}{sep}{name}{tld}", "prefix")

    # 6b) 숫자 접미사 (2026-11-27). shinyoung1.com, sinyeong-2026.xyz 등. 원본 이름과 로마자 표기 변형에만.
    num_cfg = keywords_cfg.get("number_suffixes") or {}
    numbers = set(num_cfg.get("extra", []))
    if num_cfg.get("range"):
        lo, hi = num_cfg["range"]
        numbers |= {str(n) for n in range(lo, hi + 1)}
    for name in {base_name} | variant_names:
        for num in numbers:
            for sep in separators:
                for tld in CHAIN_TLDS:
                    candidates.setdefault(f"{name}{sep}{num}{tld}", "number")

    # 7) 접두사 + 원본 이름 + 핵심 접미사 (2026-11-23). m-shinyoung-login.com, my-shinyoung-trade.xyz처럼
    #    앞뒤에 모두 말을 붙이는 패턴. 원본 이름에만 적용해 후보 폭발을 막는다.
    for prefix in prefixes:
        for sep1 in separators:
            for suffix in suffixes:
                for sep2 in separators:
                    for tld in CHAIN_TLDS:
                        candidates.setdefault(f"{prefix}{sep1}{base_name}{sep2}{suffix}{tld}", "prefix+suffix")

    # 8) 확장 TLD 대역 (2026-11-23). 오타 x 접미사 전체 곱셈 없이 핵심 조합만 붙인다.
    ext_tlds = keywords_cfg.get("extended_tlds", [])
    ext_labels = {base_name} | variant_names | typo_bases | one
    ext_labels |= {f"{base_name}{sep}{s}" for s in list(suffixes) + list(extended) for sep in separators}
    ext_labels |= {f"{v}{sep}{s}" for v in variant_names for s in suffixes for sep in separators}
    ext_labels |= {f"{p}{sep}{base_name}" for p in prefixes for sep in separators}
    add_labels(ext_labels, ext_tlds, "extended_tld")

    # 9) 한글 도메인 (2026-11-23). 신영증권.com, 신영증권.한국 등. 라벨과 TLD 모두 punycode로 변환.
    for name in keywords_cfg.get("hangul_names", []):
        label = to_ascii_label(name)
        if label is None:
            continue
        for tld in keywords_cfg.get("hangul_tlds", []):
            parts = [to_ascii_label(p) for p in tld.lstrip(".").split(".")]
            if None in parts:
                continue
            candidates.setdefault(f"{label}.{'.'.join(parts)}", "hangul")

    # 10) 하이픈 표기 이름 (2026-12-04). shin-young-securities.com, my-sin-yeong.kr 등.
    hyphen_names = set(keywords_cfg.get("hyphenated_names", []))
    for name in hyphen_names:
        add_labels([name], list(tlds) + list(ext_tlds), "hyphenated")
        for suffix in list(suffixes) + list(extended):
            for sep in separators:
                for tld in CHAIN_TLDS:
                    candidates.setdefault(f"{name}{sep}{suffix}{tld}", "hyphenated+suffix")
        for prefix in prefixes:
            for sep in separators:
                for tld in CHAIN_TLDS:
                    candidates.setdefault(f"{prefix}{sep}{name}{tld}", "hyphenated+prefix")

    # 11) 접미사 단어를 이름 앞에 붙인 역순 조합 (2026-12-04). securities-shinyoung.com, invest-sinyeong.kr 등.
    for name in {base_name} | variant_names:
        for word in suffixes:
            for sep in separators:
                for tld in CHAIN_TLDS:
                    candidates.setdefault(f"{word}{sep}{name}{tld}", "reverse_suffix")

    # 12) 이름 + 핵심 접미사 + 두 번째 접미사 (2026-12-04). shinyoung-invest-login.com 등. 원본 이름에만.
    for suffix in suffixes:
        for second in keywords_cfg.get("second_suffixes", []):
            if second == suffix:
                continue
            for sep1 in separators:
                for sep2 in separators:
                    for tld in CHAIN_TLDS:
                        candidates.setdefault(f"{base_name}{sep1}{suffix}{sep2}{second}{tld}", "double_suffix")

    candidates.pop(base_domain, None)
    return candidates


def check_domain(domain, page_keywords):
    result = {
        "domain": domain,
        "dns_resolved": False,
        "domain_registered": False,
        "dns_error": False,
        "www_checked": False,
        "www_fallback_used": False,
        "https_ok": False,
        "scheme_used": None,
        "http_status": None,
        "is_forbidden": False,
        "final_url": None,
        "keyword_match": False,
        "matched_keyword": None,
        "page_title": None,
    }

    has_address, domain_registered, dns_error = check_dns(domain)
    result["dns_resolved"] = has_address
    result["domain_registered"] = domain_registered
    result["dns_error"] = dns_error

    target_domain = domain
    if not has_address and domain_registered and not domain.startswith("www."):
        # 원(apex) 도메인에는 A/AAAA가 없지만 NS 위임(등록)은 확인된 경우 - www.shinyouncvs.com
        # 실사례에서 apex는 주소가 아예 없고 www 서브도메인에만 실제 콘텐츠가 연결되어 있었다.
        # "이 환경만 차단당하는 클로킹"으로 오판하지 않도록 www. 서브도메인도 확인해본다.
        www_has_address, _, _ = check_dns(f"www.{domain}")
        result["www_checked"] = True  # 결과와 무관하게 www도 실제로 확인은 했다는 표시
        if www_has_address:
            has_address = True
            target_domain = f"www.{domain}"
            result["www_fallback_used"] = True
            result["dns_resolved"] = True

    if not has_address:
        return result  # 주소 없음 - HTTP 시도 불가. domain_registered로 진짜 미등록인지 구분됨

    # https를 먼저 시도해 안 되면 http로 넘어간다. 실제 사례에서 http는 정상 응답하는데
    # https만 타임아웃(포트 443 미개방)되거나 인증서 검증 실패(자체서명 등)로 막히는 사칭
    # 후보들이 발견됐다 - 정상적인 금융기관은 항상 유효한 HTTPS를 제공하므로 https_ok=False
    # 자체가 하나의 신호이고, 브라우저에서 "사이트에 연결할 수 없음"/인증서 경고가 뜨는
    # 이유이기도 하다(이 스크립트는 http로 자동 폴백해 접속에는 성공하므로 구분해서 남긴다).
    # scheme_used/final_url로 실제 접속에 성공한 스킴이 무엇인지 리포트에서 명확히 구분한다.
    for scheme in ("https", "http"):
        try:
            resp = requests.get(
                f"{scheme}://{target_domain}",
                timeout=HTTP_TIMEOUT,
                headers={"User-Agent": USER_AGENT},
                allow_redirects=True,
            )
        except requests.RequestException:
            continue

        if scheme == "https":
            result["https_ok"] = True
        result["scheme_used"] = scheme
        result["http_status"] = resp.status_code
        result["is_forbidden"] = resp.status_code == 403
        result["final_url"] = resp.url
        # 서버가 Content-Type에 charset을 안 실어주면 requests가 ISO-8859-1로
        # 잘못 추정해 한글이 깨진다 (신영증권 실사이트에서 실제 확인된 문제) -
        # apparent_encoding(콘텐츠 기반 추정)으로 명시적으로 디코딩한다.
        text = resp.content.decode(resp.apparent_encoding or "utf-8", errors="ignore")
        text_lower = text.lower()
        for kw in page_keywords:
            if kw.lower() in text_lower:
                result["keyword_match"] = True
                result["matched_keyword"] = kw
                break

        lower = text.lower()
        title_start = lower.find("<title>")
        if title_start != -1:
            title_end = lower.find("</title>", title_start)
            if title_end != -1:
                result["page_title"] = text[title_start + 7 : title_end].strip()[:200]
        break  # 하나의 스킴에서 응답을 받으면 다른 스킴은 재시도하지 않음

    # 검증된(verify=True) https가 실패했다면, 인증서 오류 뒤에 숨은 실제 상태코드를 참고용으로
    # 확인한다 (shinyoungi.com 실사례: 인증서가 깨져 있었지만 그 뒤에 Apache 기본 vhost의
    # 403 Forbidden이 있었음 - 이런 경우도 "Forbidden"으로 따로 표시해야 한다는 요청 반영).
    if has_address and not result["https_ok"]:
        try:
            resp = requests.get(
                f"https://{target_domain}",
                timeout=HTTP_TIMEOUT,
                headers={"User-Agent": USER_AGENT},
                allow_redirects=True,
                verify=False,
            )
            if resp.status_code == 403:
                result["is_forbidden"] = True
        except requests.RequestException:
            pass

    return result


# 리포트에서 위쪽에 노출할 우선순위 (작을수록 우선). POSSIBLE_CLOAKING은 자동 스캔을 피하면서
# 실사용자에게는 접속되는, 오히려 더 적극적인 회피 정황이라 ALREADY_CONFIRMED보다도 위에 둔다.
STATUS_ORDER = {
    "NEW_SUSPECT": 0,
    "POSSIBLE_CLOAKING": 1,
    "ALREADY_CONFIRMED": 2,
    "NO_MATCH": 3,
    "NO_HTTP_RESPONSE": 4,
    "WHITELISTED": 5,
    "REVIEWED_UNRELATED": 6,
    "DNS_ERROR": 7,
    "NOT_REGISTERED": 8,
}


def tag_status(result, whitelist, blacklist, reviewed_unrelated):
    domain = result["domain"]
    if domain in whitelist:
        return "WHITELISTED"
    if domain in blacklist:
        return "ALREADY_CONFIRMED"
    if domain in reviewed_unrelated:
        # 사람이 이미 직접 열람해 신영증권과 무관하다고 확인한 도메인 (예: 동명 계열사/업체).
        # DNS/HTTP 상태와 무관하게 매번 같은 결론이므로 다시 신규 의심으로 띄우지 않는다.
        return "REVIEWED_UNRELATED"
    if not result["dns_resolved"]:
        if result.get("dns_error"):
            return "DNS_ERROR"  # 타임아웃으로 판정 불가 - 다음 --only-new 실행에서 다시 확인 대상
        if result["domain_registered"]:
            # NS/SOA는 있는데 이 환경에는 A/AAAA를 안 줌 - shinyouncvs.com에서 실제 확인된
            # 클로킹 패턴. "미등록"이 아니라 사람이 직접 접속해서 확인해야 하는 최우선 항목
            return "POSSIBLE_CLOAKING"
        return "NOT_REGISTERED"  # NXDOMAIN - 진짜 미등록
    if result["http_status"] is None:
        return "NO_HTTP_RESPONSE"  # DNS는 등록되어 있으나 웹서버 응답 없음 (파킹된 도메인 등)
    if result["keyword_match"]:
        return "NEW_SUSPECT"
    return "NO_MATCH"


def main():
    parser = argparse.ArgumentParser(description="신영증권 사칭 의심 도메인 브루트포스 탐지")
    parser.add_argument("--domain", default="shinyoung.com", help="기준이 되는 공식 도메인")
    parser.add_argument(
        "--workers", type=int, default=20,
        help="동시 확인 스레드 수. 공용 DNS 리졸버(8.8.8.8/1.1.1.1)에 직접 질의하기 때문에 너무"
        " 높이면(40 이상) 리졸버가 일시적으로 응답을 못 줘 실제 등록된 도메인을 재시도 후에도"
        " 놓치는 현상이 실측으로 확인됨 - 15~20에서는 재현되지 않아 기본값을 20으로 낮춤",
    )
    parser.add_argument("--limit", type=int, default=None, help="디버그용: 확인할 후보 수 제한")
    parser.add_argument(
        "--blacklist-only",
        action="store_true",
        help="전체 브루트포스 후보(수만 개)를 생성하지 않고 known_domains.yaml의 blacklist_confirmed만"
        " 재확인한다. 몇 초면 끝나므로 매일 등 자주 재확인하는 용도로 쓰고, 전체 후보 스캔은"
        " 주 1회 등 더 낮은 빈도로 별도 실행한다 (README '정기 실행' 참고).",
    )
    parser.add_argument(
        "--only-new",
        action="store_true",
        help="가장 최근 domain_scan_*.csv에 이미 있던 도메인은 다시 확인하지 않고(그 결과를 그대로"
        " 이어붙이고), 이번에 새로 생성된 후보(예: 접미사/TLD 사전 확장으로 새로 추가된 조합)만"
        " DNS/HTTP로 확인한다. blacklist_confirmed는 이전 결과에 있어도 항상 다시 확인한다"
        " (여전히 살아있는지 추적 목적). 사전을 넓혀 후보가 크게 늘었을 때 이미 검토한 부분을"
        " 반복 검사하지 않고 늘어난 부분만 빠르게 확인하는 용도.",
    )
    args = parser.parse_args()

    known = load_yaml("known_domains.yaml")
    keywords_cfg = load_yaml("keywords.yaml")
    whitelist = set(known.get("whitelist", []))
    blacklist = set(known.get("blacklist_confirmed", []))
    reviewed_unrelated = set(known.get("reviewed_unrelated", {}).keys())
    page_keywords = keywords_cfg["page_keywords"]

    if args.blacklist_only:
        candidates = {bd: "blacklist_recheck" for bd in blacklist}
    else:
        candidates = generate_candidates(args.domain, keywords_cfg)
        # 기적발 도메인은 지금은 우연히 퍼저 조합 범위 안에 있어서 후보에 포함되지만, 접미사/카테고리
        # 설정이 바뀌면 생성 범위를 벗어나 체크 자체가 누락될 수 있다. blacklist는 항상 강제로 후보에
        # 넣어 DNS/HTTP 상태를 매번 다시 확인한다 (여전히 살아있는지, 이미 내려갔는지 추적 목적).
        for bd in blacklist:
            candidates.setdefault(bd, "blacklist_recheck")

    domain_list = list(candidates.keys())

    prev_rows = []
    if args.only_new and not args.blacklist_only:
        prev_path = latest_previous_scan()
        if prev_path:
            with open(prev_path, encoding="utf-8-sig") as f:
                prev_rows = list(csv.DictReader(f))
            prev_rows = [r for r in prev_rows if r.get("status") != "DNS_ERROR"]
            previously_checked = {r["domain"] for r in prev_rows}
            before = len(domain_list)
            domain_list = [
                d for d in domain_list
                if d not in previously_checked or candidates[d] == "blacklist_recheck"
            ]
            print(
                f"[domain_scan] --only-new: 이전 스캔({prev_path.name}) {len(previously_checked)}개 중 "
                f"{before - len(domain_list)}개는 재확인 생략, {len(domain_list)}개만 새로 확인",
                file=sys.stderr,
            )
        else:
            print("[domain_scan] --only-new: 이전 domain_scan_*.csv가 없어 전체를 새로 확인합니다.", file=sys.stderr)

    if args.limit:
        domain_list = domain_list[: args.limit]

    print(f"[domain_scan] 후보 {len(domain_list)}개 생성 완료. 접속 확인 시작...", file=sys.stderr)

    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(check_domain, d, page_keywords): d for d in domain_list}
        done = 0
        for future in concurrent.futures.as_completed(futures):
            done += 1
            if done % 500 == 0:
                print(f"[domain_scan] {done}/{len(domain_list)} 확인 완료", file=sys.stderr)
            result = future.result()
            result["source"] = candidates[futures[future]]
            result["status"] = tag_status(result, whitelist, blacklist, reviewed_unrelated)
            result["checked_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            rows.append(result)

    if prev_rows:
        # --only-new: 이번에 다시 확인한 도메인(블랙리스트 재확인 포함)은 최신 결과를 쓰고,
        # 나머지는 이전 스캔 결과를 그대로 이어붙인다 - 재확인하지 않았으니 상태/근거도
        # 그때 확인한 그대로 두는 것이 정확하다(재태깅하면 문자열로 로드된 값이라 오판 위험).
        checked_this_run = {r["domain"] for r in rows}
        carried_over = [r for r in prev_rows if r["domain"] not in checked_this_run]
        print(
            f"[domain_scan] --only-new: 이전 결과 {len(carried_over)}개를 그대로 이어붙여 "
            f"총 {len(rows) + len(carried_over)}개로 병합",
            file=sys.stderr,
        )
        rows = rows + carried_over

    # 검토한 후보 전체(미등록 도메인 포함)를 그대로 남겨 실제로 무엇을 확인했는지 감사(audit)할 수
    # 있게 한다. NOT_REGISTERED가 대부분(생성된 후보 대부분은 미등록 상태)이므로 실무 검토 시에는
    # status로 필터링해서 보면 된다.
    OUTPUT_DIR.mkdir(exist_ok=True)
    if args.blacklist_only:
        # 자주(예: 매일) 반복 실행되는 용도이므로 날짜만으로는 겹칠 수 있어 시:분:초까지 파일명에 넣어
        # 매 실행마다 별도 이력으로 남긴다. domain_scan_*.csv와 접두어를 달리해 report.py가 전체
        # 브루트포스 결과로 착각해 집계하지 않도록 한다.
        out_path = OUTPUT_DIR / f"blacklist_recheck_{datetime.datetime.now():%Y%m%d_%H%M%S}.csv"
    else:
        out_path = OUTPUT_DIR / f"domain_scan_{datetime.date.today():%Y%m%d}.csv"
    fieldnames = [
        "domain", "status", "dns_resolved", "domain_registered", "dns_error", "www_checked", "www_fallback_used",
        "https_ok", "scheme_used", "http_status", "is_forbidden", "final_url", "keyword_match",
        "matched_keyword", "page_title", "source", "checked_at",
    ]
    # 임시 파일에 먼저 쓰고 교체(replace)한다 - 이전 결과 파일이 다른 프로그램(엑셀,
    # 백신/동기화 클라이언트 등)에 의해 잠겨 있어도 수 분짜리 스캔 결과를 잃지 않기 위함.
    tmp_path = out_path.with_suffix(".csv.tmp")
    with open(tmp_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in sorted(rows, key=lambda r: (STATUS_ORDER.get(r["status"], 99), r["domain"])):
            writer.writerow({k: row.get(k) for k in fieldnames})
    try:
        tmp_path.replace(out_path)
    except OSError as exc:
        print(f"[domain_scan] 경고: {out_path.name}이(가) 잠겨 있어 교체 실패 ({exc}). "
              f"결과는 {tmp_path.name}에 저장됨 - 잠금 해제 후 수동으로 이름을 바꿔주세요.", file=sys.stderr)
        out_path = tmp_path

    from collections import Counter

    counts = Counter(r["status"] for r in rows)
    breakdown = ", ".join(f"{status}={counts.get(status, 0)}" for status in STATUS_ORDER)
    print(f"[domain_scan] 완료: 전체 후보 {len(rows)}개 검토 ({breakdown}) -> {out_path}")


if __name__ == "__main__":
    main()
