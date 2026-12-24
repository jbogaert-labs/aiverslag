#!/usr/bin/env python3
"""Release notes of the current version, taken from CHANGELOG.md (used by .github/workflows/release-draft.yml).

    python3 release/release_notes.py             the section of the version in aiverslag/kern/over.py
    python3 release/release_notes.py --version   only the version number
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/jbogaert-labs/labsentry/blob"


def version():
    found = re.search(r'^RELEASE = "(\d+\.\d+\.\d+)"', (ROOT / "aiverslag/kern/over.py").read_text(encoding="utf-8"), re.M)
    if not found:
        sys.exit("no RELEASE in aiverslag/kern/over.py")
    return found.group(1)


def notes(number, changelog):
    """The text under '## [number]', with links to files in the repository made absolute (a release page has no relative links)."""
    found = re.search(rf"^## \[{re.escape(number)}\][^\n]*\n(.*?)(?=^## \[|\Z)", changelog, re.M | re.S)
    if not found or not found.group(1).strip():
        sys.exit(f"CHANGELOG.md has no text for {number}")
    # a release page shows every line break, so lines that were wrapped in the file are joined again
    text = re.sub(r"(?<=\S)\n(?=  \S|[^\s#-])", " ", found.group(1).strip())
    text = re.sub(r" {2,}", " ", text)
    text = re.sub(r"\]\((?!https?://|#|mailto:)(?:\./)?([^)\s]+)\)", rf"]({REPO}/v{number}/\1)", text)
    return f"{text}\n\nAll versions: [CHANGELOG]({REPO}/main/CHANGELOG.md)\n"


if __name__ == "__main__":
    number = version()
    sys.stdout.write(number + "\n" if "--version" in sys.argv[1:] else notes(number, (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")))
