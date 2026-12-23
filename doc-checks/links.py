#!/usr/bin/env python3
"""Checks that relative links and anchors in the tracked Markdown files resolve.

Uses no network: links to other sites aren't checked.
"""

import posixpath
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
FENCE = re.compile(r"^ *(```+|~~~+).*?^ *\1[`~]* *$", re.S | re.M)
CODE = re.compile(r"(`+)(?!`)(?:(?!\n\n).)*?(?<!`)\1(?!`)", re.S)
LINK = re.compile(
    r"\]\(\s*<?([^\s()<>]+(?:\([^\s()]*\)[^\s()<>]*)*)"  # [text](target)
    r"|^ {0,3}\[[^\]]+\]:\s+<?([^\s<>]+)"  # [label]: target
    r"|<(?:a|img)\s[^>]*?(?:href|src)=\"([^\"]+)\"",
    re.M,
)


def blank(match):
    return re.sub(r"[^\n]", " ", match[0])


def anchors(text):
    """The anchors that GitHub gives the headings, and explicit ones."""
    found = set(re.findall(r"<\w+\s[^>]*?(?:id|name)=\"([^\"]+)\"", text))
    for heading in re.findall(r"^#{1,6} +(.+?)[ #]*$", FENCE.sub(blank, text), re.M):
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
        anchor = base = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        repeat = 0
        while anchor in found:
            repeat += 1
            anchor = f"{base}-{repeat}"
        found.add(anchor)
    return found


def main():
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True)
    files = set(listed.stdout.decode().rstrip("\0").split("\0"))
    folders = {str(parent) for file in files for parent in Path(file).parents}
    texts = {file: (ROOT / file).read_text() for file in files if file.endswith(".md")}
    count, broken = 0, []
    for file, text in sorted(texts.items()):
        text = CODE.sub(blank, FENCE.sub(blank, text))
        for match in LINK.finditer(text):
            target = next(filter(None, match.groups()))
            if re.match(r"[a-z][a-z0-9+.-]*:|//", target, re.I):
                continue
            count += 1
            path, _, anchor = unquote(target).partition("#")
            folder = posixpath.dirname(file)
            path = posixpath.normpath(posixpath.join(folder, path)) if path else file
            page = posixpath.normpath(f"{path}/README.md") if path in folders else path
            if path not in files and path not in folders:
                problem = "no such tracked file"
            elif anchor and page in texts and anchor not in anchors(texts[page]):
                problem = f"no such heading in {page}"
            else:
                continue
            line = text.count("\n", 0, match.start()) + 1
            broken.append(f"{file}:{line}: {target}: {problem}")
    if broken:
        sys.exit("\n".join(["error: these links are broken:", *broken]))
    print(f"{count} relative links in {len(texts)} files resolve")


if __name__ == "__main__":
    main()
