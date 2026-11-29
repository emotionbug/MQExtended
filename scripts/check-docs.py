#!/usr/bin/env python3
"""Check the documentation tree.

1. Every relative Markdown link in README.md, README.ko.md, AGENTS.md and docs/
   resolves to an existing file and, when it has a fragment, to a heading.
2. docs/ko/ mirrors docs/: one Korean page per English page with the same
   heading levels, fenced code blocks, table rows, list items, inline code and
   link targets. README.ko.md mirrors README.md.

Run from anywhere: python3 scripts/check-docs.py
"""

import re
import sys
import unicodedata
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
KO = DOCS / "ko"
LINK = re.compile(r'(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)')
EXTERNAL = re.compile(r"^(https?:|mailto:)")
INLINE = re.compile(r"`[^`\n]+`")


def split(text):
    """Return the fenced code blocks and the remaining prose."""
    blocks, block, prose, fenced = [], [], [], False
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            block.append(line)
            if fenced:
                blocks.append("\n".join(block))
                block = []
            fenced = not fenced
            prose.append("")
        elif fenced:
            block.append(line)
        else:
            prose.append(line)
    return blocks, "\n".join(prose)


def slug(heading):
    """GitHub's anchor for a heading."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading.strip().lower())
    kept = (
        ch
        for ch in text.replace("`", "")
        if ch in "-_ " or unicodedata.category(ch)[0] in "LNM"
    )
    return "".join(kept).replace(" ", "-")


def anchors(path):
    seen, found = Counter(), set()
    for match in re.finditer(r"^#{1,6}\s+(.*?)\s*$", split(path.read_text())[1], re.M):
        name = slug(match.group(1))
        found.add(name if not seen[name] else f"{name}-{seen[name]}")
        seen[name] += 1
    return found


def links(prose):
    return [m.group(1) for m in LINK.finditer(INLINE.sub("", prose))]


def pages():
    english = [ROOT / "README.md"] + sorted(
        p for p in DOCS.rglob("*.md") if KO not in p.parents
    )
    return english, sorted(KO.rglob("*.md")) + [ROOT / "README.ko.md"]


def korean(page):
    if page == ROOT / "README.md":
        return ROOT / "README.ko.md"
    return KO / page.relative_to(DOCS)


def check_links(files):
    errors, cache = [], {}
    for page in files:
        for target in links(split(page.read_text())[1]):
            if EXTERNAL.match(target):
                continue
            path, _, fragment = target.partition("#")
            dest = page if not path else (page.parent / path).resolve()
            where = f"{page.relative_to(ROOT)}: {target}"
            if not dest.exists():
                errors.append(f"{where}: no such file")
            elif fragment and dest.suffix == ".md":
                if dest not in cache:
                    cache[dest] = anchors(dest)
                if fragment not in cache[dest]:
                    errors.append(f"{where}: no such heading")
    return errors


def mirrored_target(page, target):
    """The path a Korean page must use where the English page uses `target`."""
    if EXTERNAL.match(target):
        return target
    path = target.partition("#")[0]
    if not path:
        return "#"
    dest = (page.parent / path).resolve()
    if page == ROOT / "README.md":
        if dest == ROOT / "README.ko.md":
            return "README.md"
        return f"docs/ko/{dest.relative_to(DOCS)}" if DOCS in dest.parents else path
    if dest == KO / "README.md":
        return "../README.md"
    return path if DOCS in dest.parents else f"../{path}"


def check_mirror(english, translated):
    errors = []
    expected = {korean(page) for page in english}
    for stray in sorted(set(translated) - expected):
        errors.append(f"{stray.relative_to(ROOT)}: no English page")
    for page in english:
        ko = korean(page)
        name = ko.relative_to(ROOT)
        if not ko.exists():
            errors.append(f"{name}: missing")
            continue
        en_code, en = split(page.read_text())
        ko_code, kr = split(ko.read_text())
        if en_code != ko_code:
            errors.append(f"{name}: fenced code blocks differ from the English page")
        for what, pattern in (
            ("heading levels", r"^#{1,6}(?=\s)"),
            ("table rows", r"^\s*\|.*\|\s*$"),
            ("list items", r"^\s*(?:[-*]|\d+\.)\s"),
        ):
            a, b = re.findall(pattern, en, re.M), re.findall(pattern, kr, re.M)
            same = a == b if what == "heading levels" else len(a) == len(b)
            if not same:
                errors.append(f"{name}: {what} differ ({len(a)} vs {len(b)})")
        missing = Counter(INLINE.findall(en)) - Counter(INLINE.findall(kr))
        if missing:
            errors.append(f"{name}: inline code missing: {' '.join(sorted(missing))}")
        want = Counter(mirrored_target(page, t) for t in links(en))
        have = Counter(
            t if EXTERNAL.match(t) else t.partition("#")[0] or "#" for t in links(kr)
        )
        if want != have:
            diff = sorted((want - have) + (have - want))
            errors.append(f"{name}: link targets differ: {' '.join(diff)}")
    return errors


def main():
    english, translated = pages()
    errors = check_links(english + translated + [ROOT / "AGENTS.md"])
    errors += check_mirror(english, translated)
    for error in errors:
        print(error)
    print(f"{len(english)} English pages, {len(translated)} Korean pages, {len(errors)} problems")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
