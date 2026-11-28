#!/usr/bin/env bash
# Cut a ferroacs release:
#   1. Validate clean git state on master/main and semver tag availability
#   2. Bump [workspace.package] version in Cargo.toml & refresh Cargo.lock
#   3. Update CHANGELOG.md (promotes ## [Unreleased] or generates entries from git log)
#   4. Commit "Release vX.Y.Z", create annotated tag vX.Y.Z, and push (triggers release.yml)
#
# Usage:
#   scripts/release.sh <version> [--dry-run] [--no-push] [--edit] [--yes]
#
# Examples:
#   scripts/release.sh 0.1.0 --dry-run
#   scripts/release.sh 0.1.0 --edit
#   scripts/release.sh 0.2.0 --no-push
set -euo pipefail

usage() {
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
}

if [ $# -lt 1 ]; then
  usage >&2
  exit 2
fi

RAW_VERSION=""
DRY_RUN=false
NO_PUSH=false
EDIT_CHANGELOG=false
AUTO_YES=false

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --dry-run)
      DRY_RUN=true
      ;;
    --no-push)
      NO_PUSH=true
      ;;
    --edit)
      EDIT_CHANGELOG=true
      ;;
    -y|--yes)
      AUTO_YES=true
      ;;
    -*)
      echo "error: unknown flag: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [ -n "$RAW_VERSION" ]; then
        echo "error: unexpected positional argument: $1" >&2
        exit 2
      fi
      RAW_VERSION="$1"
      ;;
  esac
  shift
done

if [ -z "$RAW_VERSION" ]; then
  echo "error: missing <version>" >&2
  usage >&2
  exit 2
fi

VERSION="${RAW_VERSION#v}"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
  echo "error: '$RAW_VERSION' is not a valid semver version (expected e.g. 0.1.0 or 0.2.0-rc.1)" >&2
  exit 2
fi
TAG="v${VERSION}"

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

BRANCH="$(git rev-parse --abbrev-ref HEAD)"
if [ "$DRY_RUN" = false ]; then
  if [ "$BRANCH" != "master" ] && [ "$BRANCH" != "main" ]; then
    echo "error: releases must be cut from master or main (currently on '$BRANCH')" >&2
    exit 1
  fi
  if [ -n "$(git status --porcelain)" ]; then
    echo "error: working tree is not clean; commit or stash changes first" >&2
    git status --short >&2
    exit 1
  fi
  echo "Fetching origin tags and branch state..."
  git fetch origin --tags --quiet
  BEHIND="$(git rev-list --count "HEAD..origin/${BRANCH}" 2>/dev/null || echo 0)"
  if [ "$BEHIND" -gt 0 ]; then
    echo "error: local '$BRANCH' is $BEHIND commit(s) behind origin/$BRANCH; run 'git pull --ff-only' first" >&2
    exit 1
  fi
fi

if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null; then
  echo "error: tag '${TAG}' already exists" >&2
  exit 1
fi

PREV_TAG="$(git tag -l 'v*' --sort=-v:refname | head -n 1 || true)"
RELEASE_DATE="$(date -u +%Y-%m-%d)"

# Derive HTTPS GitHub repo URL from origin remote (falls back to upstream URL).
REMOTE_URL="$(git remote get-url origin 2>/dev/null || echo 'https://github.com/jarlah/ferroacs')"
REPO_URL="$(python3 - "$REMOTE_URL" <<'PY'
import re, sys
url = sys.argv[1].strip()
m = re.match(r'^git@([^:]+):(.+?)(?:\.git)?$', url)
if m:
    print(f"https://{m.group(1)}/{m.group(2)}")
else:
    print(re.sub(r'\.git$', '', url))
PY
)"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
NEW_CHANGELOG="$TMP_DIR/CHANGELOG.md"
RELEASE_NOTES="$TMP_DIR/RELEASE_NOTES.md"

python3 - "$VERSION" "$TAG" "$PREV_TAG" "$RELEASE_DATE" "$REPO_URL" "$NEW_CHANGELOG" "$RELEASE_NOTES" <<'PY'
import pathlib
import re
import shutil
import subprocess
import sys

version, tag, prev_tag, release_date, repo_url, out_changelog, out_notes = sys.argv[1:8]

changelog_path = pathlib.Path("CHANGELOG.md")
text = changelog_path.read_text(encoding="utf-8")

# Split off trailing markdown reference links ([Unreleased]: ..., [0.1.0]: ...)
link_re = re.compile(r'^\[[^\]]+\]:\s+\S+\s*$', re.MULTILINE)
lines = text.splitlines()
ref_start = len(lines)
while ref_start > 0 and (lines[ref_start - 1].strip() == "" or link_re.match(lines[ref_start - 1])):
    ref_start -= 1

body_text = "\n".join(lines[:ref_start]).rstrip() + "\n"
existing_refs = [l.strip() for l in lines[ref_start:] if link_re.match(l)]

unreleased_re = re.compile(r'^## \[Unreleased\]\s*$', re.MULTILINE)
m_unrel = unreleased_re.search(body_text)
if not m_unrel:
    sys.exit("error: CHANGELOG.md is missing an '## [Unreleased]' heading")

next_heading_re = re.compile(r'^## \[', re.MULTILINE)
m_next = next_heading_re.search(body_text, m_unrel.end())

header_part = body_text[:m_unrel.start()]
if m_next:
    unreleased_body = body_text[m_unrel.end():m_next.start()].strip()
    older_sections = body_text[m_next.start():].lstrip("\n")
else:
    unreleased_body = body_text[m_unrel.end():].strip()
    older_sections = ""


def generate_from_git(prev: str) -> str:
    rev_range = f"{prev}..HEAD" if prev else "HEAD"
    raw = subprocess.check_output(
        ["git", "log", "--no-merges", "--format=%H\x1f%h\x1f%s", rev_range],
        text=True,
    )
    sections = {
        "Added": [],
        "Fixed": [],
        "Performance": [],
        "Documentation": [],
        "Changed": [],
    }
    conv_re = re.compile(r'^([a-zA-Z]+)(?:\(([^)]+)\))?(!)?:\s*(.+)$')
    for row in raw.splitlines():
        if not row.strip():
            continue
        full_sha, short_sha, subject = row.split("\x1f", 2)
        if re.match(r'^Release v[0-9]', subject):
            continue

        category = "Changed"
        display = subject.strip()
        mc = conv_re.match(display)
        if mc:
            kind, scope, breaking, desc = mc.groups()
            k = kind.lower()
            if k in ("feat", "add"):
                category = "Added"
            elif k in ("fix", "bug", "hotfix"):
                category = "Fixed"
            elif k == "perf":
                category = "Performance"
            elif k in ("docs", "doc"):
                category = "Documentation"
            prefix = f"**{scope}:** " if scope else ""
            if breaking:
                prefix = f"**BREAKING** {prefix}"
            display = f"{prefix}{desc[0].upper() + desc[1:] if desc else desc}"
        else:
            low = display.lower()
            if re.match(r'^(add|implement|introduce|support|create)\b', low):
                category = "Added"
            elif re.match(r'^(fix|resolve|repair|patch|prevent)\b', low):
                category = "Fixed"
            elif re.match(r'^(perf|optimiz|speed)\b', low):
                category = "Performance"
            elif re.match(r'^(docs?|readme)\b', low):
                category = "Documentation"

        sections[category].append(f"- {display} ([`{short_sha}`]({repo_url}/commit/{full_sha}))")

    blocks = []
    for heading in ("Added", "Changed", "Fixed", "Performance", "Documentation"):
        if sections[heading]:
            blocks.append(f"### {heading}\n" + "\n".join(sections[heading]))
    if not blocks:
        blocks.append("### Changed\n- Maintenance release.")
    return "\n\n".join(blocks)


def generate_with_cliff(tag_name: str) -> str:
    raw = subprocess.check_output(
        ["git-cliff", "--config", "cliff.toml", "--unreleased", "--tag", tag_name, "--strip", "all"],
        text=True,
    )
    # Strip the top `## [x.y.z] - YYYY-MM-DD` heading emitted by cliff.toml (we add it ourselves)
    lines = raw.strip().splitlines()
    if lines and lines[0].startswith("## ["):
        lines = lines[1:]
    body = "\n".join(lines).strip()
    return body if body else "### Changed\n- Maintenance release."


if unreleased_body:
    release_notes = unreleased_body
    source = "promoted from ## [Unreleased]"
elif shutil.which("git-cliff") and pathlib.Path("cliff.toml").exists():
    release_notes = generate_with_cliff(tag)
    source = f"generated via git-cliff ({prev_tag + '..HEAD' if prev_tag else 'HEAD'})"
else:
    release_notes = generate_from_git(prev_tag)
    source = f"generated from git log ({prev_tag + '..HEAD' if prev_tag else 'HEAD'})"

parts = [
    header_part.rstrip(),
    "",
    "## [Unreleased]",
    "",
    f"## [{version}] - {release_date}",
    "",
    release_notes,
]
if older_sections.strip():
    parts.extend(["", older_sections.rstrip()])

# Rebuild reference links cleanly without duplicating [Unreleased] or [version]
filtered_refs = [
    r for r in existing_refs
    if not r.startswith("[Unreleased]:") and not r.startswith(f"[{version}]:")
]
new_refs = [f"[Unreleased]: {repo_url}/compare/{tag}...HEAD"]
if prev_tag:
    new_refs.append(f"[{version}]: {repo_url}/compare/{prev_tag}...{tag}")
else:
    new_refs.append(f"[{version}]: {repo_url}/releases/tag/{tag}")
new_refs.extend(filtered_refs)

parts.extend(["", "\n".join(new_refs), ""])

pathlib.Path(out_changelog).write_text("\n".join(parts), encoding="utf-8")
pathlib.Path(out_notes).write_text(f"Release {tag}\n\n{release_notes}\n", encoding="utf-8")
print(f"Changelog section for {tag} ({source})")
PY

CURRENT_VERSION="$(python3 - <<'PY'
import pathlib, re
text = pathlib.Path("Cargo.toml").read_text(encoding="utf-8")
m = re.search(r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', text)
if not m:
    raise SystemExit("error: could not locate [workspace.package] version in Cargo.toml")
print(m.group(1))
PY
)"

echo "Version:  ${CURRENT_VERSION} -> ${VERSION} (tag: ${TAG}, previous tag: ${PREV_TAG:-none})"

if [ "$DRY_RUN" = true ]; then
  echo ""
  echo "=== Preview: CHANGELOG.md diff ==="
  diff -u CHANGELOG.md "$NEW_CHANGELOG" || true
  echo ""
  echo "=== Dry run complete (no files modified, no commit/tag created) ==="
  exit 0
fi

cp "$NEW_CHANGELOG" CHANGELOG.md

if [ "$CURRENT_VERSION" != "$VERSION" ]; then
  python3 - "$VERSION" <<'PY'
import pathlib, re, sys
version = sys.argv[1]
p = pathlib.Path("Cargo.toml")
text = p.read_text(encoding="utf-8")
pattern = re.compile(r'(?ms)(^\[workspace\.package\].*?^version\s*=\s*")([^"]+)(")')
new_text, count = pattern.subn(rf'\g<1>{version}\g<3>', text, count=1)
if count != 1:
    raise SystemExit("error: failed to update [workspace.package] version in Cargo.toml")
p.write_text(new_text, encoding="utf-8")
PY
  echo "Refreshing Cargo.lock..."
  cargo update --workspace --offline >/dev/null
fi

if [ "$EDIT_CHANGELOG" = true ]; then
  "${EDITOR:-vi}" CHANGELOG.md
  # Re-extract release notes after manual edits for the annotated tag message.
  python3 - "$VERSION" "$TAG" "$RELEASE_NOTES" <<'PY'
import pathlib, re, sys
version, tag, out_notes = sys.argv[1:4]
text = pathlib.Path("CHANGELOG.md").read_text(encoding="utf-8")
m = re.search(rf'(?m)^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|^\[[^\]]+\]:|\Z)', text, re.S)
body = m.group(1).strip() if m else ""
pathlib.Path(out_notes).write_text(f"Release {tag}\n\n{body}\n", encoding="utf-8")
PY
fi

echo ""
echo "=== Changes to be committed ==="
git diff --stat Cargo.toml Cargo.lock CHANGELOG.md
echo ""
cat "$RELEASE_NOTES"
echo ""

if [ "$AUTO_YES" = false ]; then
  if [ "$NO_PUSH" = true ]; then
    PROMPT="Commit release and create local tag ${TAG}? [y/N] "
  else
    PROMPT="Commit release, create tag ${TAG}, and push to origin? [y/N] "
  fi
  read -r -p "$PROMPT" REPLY
  if [[ ! "$REPLY" =~ ^[Yy]$ ]]; then
    echo "Aborted. Resetting modified files..."
    git checkout -- Cargo.toml Cargo.lock CHANGELOG.md
    exit 1
  fi
fi

git add Cargo.toml Cargo.lock CHANGELOG.md
git commit -m "Release ${TAG}"
git tag -a "$TAG" -F "$RELEASE_NOTES"

echo "Created commit $(git rev-parse --short HEAD) and annotated tag ${TAG}."

if [ "$NO_PUSH" = false ]; then
  git push origin "$BRANCH" "$TAG"
  echo ""
  echo "Pushed ${BRANCH} and ${TAG}."
  echo "Release workflow: ${REPO_URL}/actions/workflows/release.yml"
else
  echo "Skipped push (--no-push). Push when ready with:"
  echo "  git push origin ${BRANCH} ${TAG}"
fi
