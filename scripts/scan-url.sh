#!/usr/bin/env bash
# ScanFirst — Scan a skill from URL (GitHub, GitLab, ClawHub, zip/tar.gz)
# Usage: bash scan-url.sh <url>
set -euo pipefail

VERSION="1.0.0"
URL="${1:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MAX_DOWNLOAD_MB=50

if [[ -z "$URL" ]] || [[ "$URL" == "--help" ]] || [[ "$URL" == "-h" ]]; then
  echo "ScanFirst — Scan a skill from URL" >&2
  echo "Usage: bash scan-url.sh <url>" >&2
  echo "" >&2
  echo "Supported URLs:" >&2
  echo "  https://github.com/user/repo" >&2
  echo "  https://gitlab.com/user/repo" >&2
  echo "  https://clawhub.ai/author/skill-name" >&2
  echo "  https://example.com/skill.zip" >&2
  echo "  https://example.com/skill.tar.gz" >&2
  echo "" >&2
  echo "Max download size: ${MAX_DOWNLOAD_MB}MB" >&2
  exit 0
fi

if [[ "$URL" == "--version" ]] || [[ "$URL" == "-v" ]]; then
  echo "ScanFirst scan-url $VERSION" >&2
  exit 0
fi

# Dependency check
command -v jq >/dev/null 2>&1 || { echo '{"error":"jq is required but not installed"}'; exit 1; }

TMPDIR=$(mktemp -d)
trap "rm -rf '$TMPDIR'" EXIT

# Helper: verify no files escaped the target directory (zip-slip / tar-slip protection)
check_path_traversal() {
  local target_dir="$1"
  local real_target
  real_target=$(cd "$target_dir" && pwd -P)
  while IFS= read -r extracted_file; do
    local real_path
    real_path=$(cd "$(dirname "$extracted_file")" 2>/dev/null && echo "$(pwd -P)/$(basename "$extracted_file")")
    if [[ "$real_path" != "$real_target"* ]]; then
      echo '{"error":"Archive contains path traversal — aborting"}'; exit 1
    fi
  done < <(find "$target_dir" -type f -o -type l 2>/dev/null)
}

# Detect URL type and clone/download
if [[ "$URL" == *"github.com"* ]] || [[ "$URL" == *"gitlab.com"* ]]; then
  echo "Cloning from Git..." >&2
  git clone --depth 1 "$URL" "$TMPDIR/skill" 2>/dev/null || {
    echo '{"error":"Failed to clone repository"}'; exit 1
  }
  SCAN_DIR="$TMPDIR/skill"
elif [[ "$URL" == *"clawhub"* ]]; then
  echo "Fetching from ClawHub..." >&2
  SKILL_PATH=$(echo "$URL" | sed 's|.*clawhub\.[^/]*/||')
  git clone --depth 1 "https://github.com/$SKILL_PATH" "$TMPDIR/skill" 2>/dev/null || \
  git clone --depth 1 "https://github.com/$SKILL_PATH-skill" "$TMPDIR/skill" 2>/dev/null || {
    echo '{"error":"Could not resolve ClawHub URL. Try the GitHub URL directly."}'; exit 1
  }
  SCAN_DIR="$TMPDIR/skill"
elif [[ "$URL" == *.zip ]]; then
  echo "Downloading zip..." >&2
  curl -sL --max-filesize $((MAX_DOWNLOAD_MB * 1024 * 1024)) "$URL" -o "$TMPDIR/skill.zip" || {
    echo '{"error":"Download failed or file exceeds '"${MAX_DOWNLOAD_MB}"'MB limit"}'; exit 1
  }
  mkdir -p "$TMPDIR/skill"
  unzip -q "$TMPDIR/skill.zip" -d "$TMPDIR/skill" 2>/dev/null || {
    echo '{"error":"Failed to extract zip"}'; exit 1
  }
  check_path_traversal "$TMPDIR/skill"
  SCAN_DIR="$TMPDIR/skill"
elif [[ "$URL" == *.tar.gz ]] || [[ "$URL" == *.tgz ]]; then
  echo "Downloading tarball..." >&2
  curl -sL --max-filesize $((MAX_DOWNLOAD_MB * 1024 * 1024)) "$URL" -o "$TMPDIR/skill.tar.gz" || {
    echo '{"error":"Download failed or file exceeds '"${MAX_DOWNLOAD_MB}"'MB limit"}'; exit 1
  }
  mkdir -p "$TMPDIR/skill"
  tar -xzf "$TMPDIR/skill.tar.gz" -C "$TMPDIR/skill" 2>/dev/null || {
    echo '{"error":"Failed to extract tarball"}'; exit 1
  }
  check_path_traversal "$TMPDIR/skill"
  SCAN_DIR="$TMPDIR/skill"
else
  echo '{"error":"Unsupported URL format. Use GitHub, GitLab, ClawHub, .zip, or .tar.gz"}'; exit 1
fi

# Run the scanner
bash "$SCRIPT_DIR/scan.sh" "$SCAN_DIR"
