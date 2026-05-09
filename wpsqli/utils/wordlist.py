"""
Wordlist loader & filter. Supports tag-based filtering on the [TAG] header style
used in wpsqli/wordlists/sqli_payloads.txt.
"""
import os
import re
from pathlib import Path


DEFAULT_WORDLIST = Path(__file__).parent.parent / "wordlists" / "sqli_payloads.txt"
TAG_RE = re.compile(r"^#\s*\[([A-Z0-9-]+)\]")


def load(path=None, tags=None):
    """Load payloads from a wordlist file.
    Args:
        path: file path (default: bundled sqli_payloads.txt)
        tags: list of tag names to keep (e.g. ["BOOLEAN","UNION"]); None = all
    Returns:
        list[(tag, payload)]
    """
    p = Path(path) if path else DEFAULT_WORDLIST
    if not p.exists():
        return []
    out = []
    current_tag = "UNTAGGED"
    for line in p.read_text(errors="ignore").splitlines():
        m = TAG_RE.match(line)
        if m:
            current_tag = m.group(1)
            continue
        if not line or line.startswith("#"):
            continue
        if tags and current_tag not in tags:
            continue
        out.append((current_tag, line))
    return out


def list_tags(path=None):
    p = Path(path) if path else DEFAULT_WORDLIST
    if not p.exists():
        return []
    seen = []
    for line in p.read_text(errors="ignore").splitlines():
        m = TAG_RE.match(line)
        if m and m.group(1) not in seen:
            seen.append(m.group(1))
    return seen


def stats(path=None):
    items = load(path=path)
    counts = {}
    for tag, _ in items:
        counts[tag] = counts.get(tag, 0) + 1
    return {"total": len(items), "by_tag": counts}
