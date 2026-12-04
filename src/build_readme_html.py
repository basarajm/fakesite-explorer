"""README.md를 사람이 읽기 편한 README.html로 변환한다.

README.md는 프로젝트가 바뀔 때마다 함께 갱신되므로, 한 번 손으로 옮겨 적는 대신 이 스크립트로
필요할 때마다 재생성한다.
"""

import html as html_module
import re
from pathlib import Path

try:
    import markdown as _md_lib
except ImportError:
    _md_lib = None
    from markdown_it import MarkdownIt


def slugify(value, sep="-"):
    # toc 확장의 기본 slugify는 한글을 다뤄본 적 없는 정규식이라 em-dash/괄호 등 구두점을
    # 그대로 남긴다 - 목차 링크(href="#...")와 실제 헤딩 id가 어긋나지 않도록 구두점을 지우고
    # 공백만 구분자로 바꾸는 단순한 규칙으로 통일한다.
    value = re.sub(r"[^\w\s-]", "", value, flags=re.UNICODE)
    return re.sub(r"\s+", sep, value.strip())


def render_markdown(text: str) -> str:
    if _md_lib is not None:
        return _md_lib.markdown(
            text,
            extensions=["tables", "fenced_code", "toc", "sane_lists"],
            extension_configs={"toc": {"slugify": slugify}},
        )

    md = MarkdownIt("commonmark", {"html": True}).enable("table")
    rendered = md.render(text)

    # 헤딩에 GitHub/toc 호환 id 속성 부여 (중복 시 -1, -2 접미사)
    seen: dict[str, int] = {}

    def add_heading_id(match: re.Match) -> str:
        tag, inner = match.group(1), match.group(2)
        plain = re.sub(r"<[^>]+>", "", inner)
        plain = html_module.unescape(plain)
        base = slugify(plain, "-").lower()
        count = seen.get(base, 0)
        seen[base] = count + 1
        hid = f"{base}-{count}" if count else base
        return f'<{tag} id="{html_module.escape(hid, quote=True)}">{inner}</{tag}>'

    return re.sub(r"<(h[1-6])>(.*?)</\1>", add_heading_id, rendered, flags=re.S)

BASE_DIR = Path(__file__).resolve().parent.parent
README_MD = BASE_DIR / "README.md"
README_HTML = BASE_DIR / "README.html"

STYLE = """
body { font-family: -apple-system, "Malgun Gothic", "Segoe UI", sans-serif; max-width: 900px;
       margin: 2rem auto; padding: 0 1.5rem 4rem; color: #1a1a1a; line-height: 1.65; }
h1 { font-size: 1.7rem; border-bottom: 2px solid #1a1a1a; padding-bottom: 0.5rem; }
h2 { font-size: 1.3rem; margin-top: 2.5rem; border-bottom: 1px solid #ddd; padding-bottom: 0.3rem; }
h3 { font-size: 1.05rem; margin-top: 1.8rem; color: #922b21; }
p, li { font-size: 0.95rem; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0; font-size: 0.88rem; }
th, td { border: 1px solid #ddd; padding: 0.5rem 0.6rem; text-align: left; vertical-align: top; }
th { background: #fafafa; }
tr:nth-child(even) { background: #fafafa; }
code { background: #eee; padding: 0.1rem 0.35rem; border-radius: 3px; font-size: 0.88em; }
pre { background: #1e1e1e; color: #e8e8e8; padding: 1rem; border-radius: 6px; overflow-x: auto; }
pre code { background: none; color: inherit; padding: 0; }
a { color: #1a5fb4; }
blockquote { border-left: 4px solid #ccc; margin: 0; padding-left: 1rem; color: #555; }
ul, ol { padding-left: 1.4rem; }
.toc { background: #f5f5f5; border-radius: 6px; padding: 1rem 1.5rem; }
"""


def convert():
    text = README_MD.read_text(encoding="utf-8")
    body = render_markdown(text)
    title = "FakeSite Explorer — 신영증권 사칭 사이트 탐지 프로세스 (v2)"
    html_doc = f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8">
<title>{html_module.escape(title)}</title>
<style>{STYLE}</style></head>
<body>
{body}
</body></html>
"""
    README_HTML.write_text(html_doc, encoding="utf-8")
    print(f"[build_readme_html] 완료: {README_MD} -> {README_HTML}")


if __name__ == "__main__":
    convert()
