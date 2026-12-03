#!/usr/bin/env python3
"""Regenerate CHANGELOG.md from the git history of feed/.

An entry is listed under the date of the commit that added its README.md.
The file is rebuilt from scratch on every run, so there is no state to keep.
"""
import re
import subprocess
import sys
from pathlib import Path

ENTRY = re.compile(r"^feed/(cve-\d{4}-\d+)/README\.md$")
NAME = re.compile(r"^\s*artifactName:\s*(.+)$")
HEADER = "# Changelog\n\nEntries added to the feed, by release date. Newest first.\n"


def git(*args):
    return subprocess.run(("git",) + args, check=True, capture_output=True, text=True).stdout


def added_entries():
    """Yield (date, entry) for every feed entry, in the order they were added."""
    log = git("log", "--first-parent", "--reverse", "--diff-filter=A", "--name-only",
              "--format=@%cs", "--", "feed")
    date, seen = "", set()
    for line in log.splitlines():
        if line.startswith("@"):
            date = line[1:]
            continue
        match = ENTRY.match(line)
        if match and match.group(1) not in seen:
            seen.add(match.group(1))
            yield date, match.group(1)


def title(entry):
    """Return the artifactName of the entry, from the README frontmatter."""
    for line in Path("feed", entry, "README.md").read_text(encoding="utf-8").splitlines():
        match = NAME.match(line)
        if match:
            return match.group(1).strip().strip("\"'")
    return ""


def main():
    releases = {}
    for date, entry in added_entries():
        if Path("feed", entry, "README.md").is_file():  # skip entries removed or renamed since
            releases.setdefault(date, []).append(entry)

    out = [HEADER]
    for date in sorted(releases, reverse=True):
        out.append(f"## {date}\n")
        for entry in sorted(releases[date]):
            name = title(entry)
            out.append(f"- [{entry.upper()}](feed/{entry})" + (f": {name}" if name else ""))
        out.append("")
    Path("CHANGELOG.md").write_text("\n".join(out), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
