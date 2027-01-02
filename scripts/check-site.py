#!/usr/bin/env python3
"""Fail when the homepage in site/ says an old number, names a file that is missing, or runs a script of another host.

The numbers come from the generated table of README.zh-CN.md, so a new attack scenario or product makes this fail until
the page says the new number. site/ is published as it is (.github/workflows/pages.yml), without a build that could notice.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
# What the page says, and the row of the README that knows it.
NUMBERS = ((r"(\d+) 个真实攻击场景", r"\| (\d+) 个场景，"), (r"(\d+) 个真实产品", r"真实产品 \| (\d+) 个，"))


def main() -> int:
    page, readme = (SITE / "index.html").read_text(), (ROOT / "README.zh-CN.md").read_text()
    wrong = []
    for said, known in NUMBERS:
        ours, theirs = re.findall(said, page), re.findall(known, readme)
        if len(theirs) != 1 or not ours or set(ours) != set(theirs):
            wrong.append(f"site/index.html says {ours} for {said!r}, README.zh-CN.md says {theirs}")
    used = [(SITE, name) for name in re.findall(r'(?:src|href)="([^"#]+)"|url\(([^)]+)\)', page) for name in name if name]
    for script in SITE.rglob("*.js"):
        used += [(script.parent, name) for name in re.findall(r'(?:from|import)\s*\(?"([^"]+)"', script.read_text())]
    wrong += [f"site/ has no {name}" for folder, name in used if "://" not in name and not (folder / name).is_file()]
    wrong += [f"site/index.html runs a script of another host: {url}" for url in
              re.findall(r'<script[^>]+src="(\w+:[^"]+|//[^"]+)"|import\s*[\'"](\w+:[^\'"]+)', page)]
    print("\n".join(wrong) or f"check-site: {len(used)} links and {len(NUMBERS)} numbers OK")
    return int(bool(wrong))


if __name__ == "__main__":
    sys.exit(main())
