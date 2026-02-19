#!/usr/bin/env bash
# ScanFirst — Scan a skill from URL without downloading executables
# Uses GitHub/GitLab API to read file contents as text — never runs git clone.
# Usage: bash scan-url.sh <url>
set -euo pipefail

VERSION="1.0.0"
URL="${1:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MAX_FILES=200
MAX_FILE_SIZE_KB=500

if [[ -z "$URL" ]] || [[ "$URL" == "--help" ]] || [[ "$URL" == "-h" ]]; then
  cat >&2 <<'EOF'
ScanFirst — Scan a skill from URL (no download, API-only)

Usage: bash scan-url.sh <url>

Supported URLs:
  https://github.com/user/repo
  https://github.com/user/repo/tree/branch
  https://gitlab.com/user/repo

How it works:
  Reads file contents via GitHub/GitLab REST API.
  No git clone, no files downloaded, no executables on disk.
  Text-only file contents are written to a temp dir for scanning,
  then deleted immediately after.

Requires: bash 3.2+, jq, curl
EOF
  exit 0
fi

if [[ "$URL" == "--version" ]] || [[ "$URL" == "-v" ]]; then
  echo "ScanFirst scan-url $VERSION" >&2
  exit 0
fi

# Dependency checks
command -v jq >/dev/null 2>&1 || { echo '{"error":"jq is required but not installed"}'; exit 1; }
command -v curl >/dev/null 2>&1 || { echo '{"error":"curl is required but not installed"}'; exit 1; }

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

# Sandbox: restrict temp dir permissions (owner-only, no execute)
chmod 700 "$TMPDIR"

# Safety: resolve absolute path for traversal checks
TMPDIR_REAL=$(cd "$TMPDIR" && pwd -P)

# Helper: detect binary files (POSIX-compatible, no grep -P)
is_binary_file() {
  local filepath="$1"
  local mime
  mime=$(file -b --mime-encoding "$filepath" 2>/dev/null)
  [[ "$mime" == "binary" ]] && return 0
  return 1
}

# Helper: sanitize a file path from API response (blocks injection + traversal)
# Only allows: a-zA-Z0-9 . - _ / (space)
# Returns sanitized path on stdout, returns 1 if path is rejected
sanitize_path() {
  local input="$1"
  # Block path traversal
  if [[ "$input" == *".."* ]] || [[ "$input" == /* ]]; then
    return 1
  fi
  # Block empty
  if [[ -z "$input" ]]; then
    return 1
  fi
  # Block any character outside the safe set
  if echo "$input" | grep -qE '[^a-zA-Z0-9._/ -]'; then
    return 1
  fi
  echo "$input"
}

# Helper: validate a file path is inside the sandbox (blocks path traversal)
assert_inside_sandbox() {
  local filepath="$1"
  # Sanitize first — reject dangerous characters
  local safe_path
  safe_path=$(sanitize_path "$filepath") || {
    echo "Warning: Skipping file with unsafe path" >&2
    return 1
  }
  # Double check traversal (redundant with sanitize_path but defense in depth)
  if [[ "$safe_path" == *".."* ]] || [[ "$safe_path" == /* ]]; then
    echo "Warning: Skipping file with traversal path" >&2
    return 1
  fi
  return 0
}

# Helper: verify written file is actually inside sandbox (post-write check)
verify_in_sandbox() {
  local file="$1"
  # Reject symlinks — content should never be a symlink
  if [[ -L "$file" ]]; then
    echo "SECURITY: Symlink detected in sandbox, removing: $file" >&2
    rm -f "$file" 2>/dev/null
    return 1
  fi
  local real_path
  real_path=$(cd "$(dirname "$file")" 2>/dev/null && echo "$(pwd -P)/$(basename "$file")") || return 1
  if [[ "$real_path" != "$TMPDIR_REAL"* ]]; then
    echo "SECURITY: File escaped sandbox, removing: $file" >&2
    rm -f "$file" 2>/dev/null
    return 1
  fi
  return 0
}

# ── Parse URL ──────────────────────────────────────────────────────

parse_github_url() {
  local url="$1"
  # Remove trailing slash and .git
  url="${url%/}"
  url="${url%.git}"
  
  # Extract owner/repo and optional branch
  # Formats:
  #   https://github.com/owner/repo
  #   https://github.com/owner/repo/tree/branch
  local path
  path=$(echo "$url" | sed -E 's|https?://github\.com/||')
  
  OWNER=$(echo "$path" | cut -d/ -f1)
  REPO=$(echo "$path" | cut -d/ -f2)
  BRANCH=""
  
  # Check for /tree/branch
  if echo "$path" | grep -q '/tree/'; then
    BRANCH=$(echo "$path" | sed -E 's|.*/tree/||' | cut -d/ -f1)
  fi
  
  if [[ -z "$OWNER" ]] || [[ -z "$REPO" ]]; then
    echo '{"error":"Could not parse GitHub URL. Expected: https://github.com/owner/repo"}'; exit 1
  fi
}

parse_gitlab_url() {
  local url="$1"
  url="${url%/}"
  url="${url%.git}"
  
  local path
  path=$(echo "$url" | sed -E 's|https?://gitlab\.com/||')
  
  OWNER=$(echo "$path" | cut -d/ -f1)
  REPO=$(echo "$path" | cut -d/ -f2)
  BRANCH=""
  
  if echo "$path" | grep -q '/-/tree/'; then
    BRANCH=$(echo "$path" | sed -E 's|.*/-/tree/||' | cut -d/ -f1)
  fi
  
  if [[ -z "$OWNER" ]] || [[ -z "$REPO" ]]; then
    echo '{"error":"Could not parse GitLab URL. Expected: https://gitlab.com/owner/repo"}'; exit 1
  fi
}

# ── GitHub API fetch ───────────────────────────────────────────────

fetch_github() {
  local owner="$1" repo="$2" branch="${3:-}"
  
  # Auth (avoids 60 req/h unauthenticated rate limit)
  local -a curl_auth=()
  local gh_token=""
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    gh_token="$GITHUB_TOKEN"
  elif [[ -n "${GH_TOKEN:-}" ]]; then
    gh_token="$GH_TOKEN"
  elif command -v gh >/dev/null 2>&1; then
    gh_token=$(gh auth token 2>/dev/null) || true
  fi
  if [[ -n "$gh_token" ]]; then
    curl_auth=(-H "Authorization: token $gh_token")
  fi
  
  # Get default branch if not specified
  if [[ -z "$branch" ]]; then
    branch=$(curl -sf "${curl_auth[@]}" \
      "https://api.github.com/repos/${owner}/${repo}" 2>/dev/null \
      | jq -r '.default_branch // "main"') || branch="main"
  fi
  
  echo "Fetching file tree from GitHub (${owner}/${repo}@${branch})..." >&2
  
  # Get recursive tree
  local tree_response
  tree_response=$(curl -sf "${curl_auth[@]}" \
    "https://api.github.com/repos/${owner}/${repo}/git/trees/${branch}?recursive=1" 2>/dev/null) || {
    echo '{"error":"Failed to fetch repository tree. Check URL and permissions."}'; exit 1
  }
  
  # Check truncation
  local truncated
  truncated=$(echo "$tree_response" | jq -r '.truncated')
  if [[ "$truncated" == "true" ]]; then
    echo "Warning: Repository tree is truncated (very large repo). Some files may be missed." >&2
  fi
  
  # Filter to scannable text files, skip binary/large files
  local file_list
  file_list=$(echo "$tree_response" | jq -r '
    .tree[]
    | select(.type == "blob")
    | select(.size < (500 * 1024))
    | select(
        (.path | test("\\.(md|txt|sh|bash|py|js|ts|json|yaml|yml|toml|cfg|ini|env|dockerfile|makefile|rb|go|rs|php|pl|lua|r|jl|swift|kt|java|c|cpp|h|hpp|cs|zig|nim|ps1|bat|cmd|fish|zsh)$"; "i"))
        or (.path | test("^(Dockerfile|Makefile|Procfile|Gemfile|Rakefile|Justfile|Taskfile|SKILL\\.md|README|LICENSE|AGENTS|SOUL)"; "i"))
        or (.path | test("^\\.env"; "i"))
        or (.path | test("/\\.[a-z]"; "i") | not)  
      )
    | .path + "\t" + .sha
  ')
  
  local file_count
  file_count=$(echo "$file_list" | grep -c . 2>/dev/null || echo "0")
  
  if [[ "$file_count" -eq 0 ]]; then
    echo '{"error":"No scannable files found in repository"}'; exit 1
  fi
  
  if [[ "$file_count" -gt "$MAX_FILES" ]]; then
    echo "Warning: ${file_count} files found, scanning first ${MAX_FILES} only." >&2
    file_list=$(echo "$file_list" | head -n "$MAX_FILES")
  fi
  
  echo "Reading ${file_count} files via API (no download)..." >&2
  
  # Create skill name file for scan.sh
  local skill_name="${repo}"
  mkdir -p "$TMPDIR/skill"
  
  # Fetch each file's content via blob API (base64 → decode to text)
  local fetched=0
  while IFS=$'\t' read -r filepath sha; do
    [[ -z "$filepath" ]] && continue
    
    # SECURITY: block path traversal before touching filesystem
    assert_inside_sandbox "$filepath" || continue
    
    # Create directory structure
    local dir
    dir=$(dirname "$filepath")
    mkdir -p "$TMPDIR/skill/$dir"
    
    # Fetch blob content (base64 encoded)
    local blob
    blob=$(curl -sf "${curl_auth[@]}" \
      "https://api.github.com/repos/${owner}/${repo}/git/blobs/${sha}" 2>/dev/null) || continue
    
    local encoding
    encoding=$(echo "$blob" | jq -r '.encoding')
    
    if [[ "$encoding" == "base64" ]]; then
      echo "$blob" | jq -r '.content' | base64 -d > "$TMPDIR/skill/$filepath" 2>/dev/null || continue
    elif [[ "$encoding" == "utf-8" ]]; then
      echo "$blob" | jq -r '.content' > "$TMPDIR/skill/$filepath" 2>/dev/null || continue
    else
      continue
    fi
    
    # Reject binary files (null bytes, non-text)
    if is_binary_file "$TMPDIR/skill/$filepath"; then
      echo "Warning: Skipping binary file: $filepath" >&2
      rm -f "$TMPDIR/skill/$filepath"
      continue
    fi
    
    # SECURITY: verify file didn't escape sandbox + strip execute bits
    verify_in_sandbox "$TMPDIR/skill/$filepath" || continue
    chmod 600 "$TMPDIR/skill/$filepath" 2>/dev/null || true
    
    fetched=$((fetched + 1))
  done <<< "$file_list"
  
  echo "Fetched ${fetched} files. Scanning..." >&2
}

# ── GitLab API fetch ───────────────────────────────────────────────

fetch_gitlab() {
  local owner="$1" repo="$2" branch="${3:-}"
  local project_id
  project_id=$(printf '%s' "${owner}/${repo}" | jq -sRr @uri)
  
  local -a curl_auth=()
  if [[ -n "${GITLAB_TOKEN:-}" ]]; then
    curl_auth=(-H "PRIVATE-TOKEN: $GITLAB_TOKEN")
  fi
  
  if [[ -z "$branch" ]]; then
    branch=$(curl -sf "${curl_auth[@]}" \
      "https://gitlab.com/api/v4/projects/${project_id}" 2>/dev/null \
      | jq -r '.default_branch // "main"') || branch="main"
  fi
  
  echo "Fetching file tree from GitLab (${owner}/${repo}@${branch})..." >&2
  
  # GitLab tree API (paginated, recursive)
  local tree_response
  tree_response=$(curl -sf "${curl_auth[@]}" \
    "https://gitlab.com/api/v4/projects/${project_id}/repository/tree?recursive=true&per_page=100&ref=${branch}" 2>/dev/null) || {
    echo '{"error":"Failed to fetch repository tree from GitLab."}'; exit 1
  }
  
  # Warn about pagination limit
  local tree_count
  tree_count=$(echo "$tree_response" | jq 'length')
  if [[ "$tree_count" -ge 100 ]]; then
    echo "Warning: GitLab returned ${tree_count} items (API page limit). Some files may be missed." >&2
  fi
  
  local file_list
  file_list=$(echo "$tree_response" | jq -r '
    .[]
    | select(.type == "blob")
    | select(
        (.path | test("\\.(md|txt|sh|bash|py|js|ts|json|yaml|yml|toml|cfg|ini|env|dockerfile|makefile)$"; "i"))
        or (.path | test("^(Dockerfile|Makefile|SKILL\\.md|README|LICENSE)"; "i"))
      )
    | .path
  ')
  
  local file_count
  file_count=$(echo "$file_list" | grep -c . 2>/dev/null || echo "0")
  
  if [[ "$file_count" -eq 0 ]]; then
    echo '{"error":"No scannable files found in GitLab repository"}'; exit 1
  fi
  
  echo "Reading ${file_count} files via GitLab API..." >&2
  mkdir -p "$TMPDIR/skill"
  
  local fetched=0
  while IFS= read -r filepath; do
    [[ -z "$filepath" ]] && continue
    
    # SECURITY: block path traversal
    assert_inside_sandbox "$filepath" || continue
    
    local dir
    dir=$(dirname "$filepath")
    mkdir -p "$TMPDIR/skill/$dir"
    
    local encoded_path
    encoded_path=$(printf '%s' "$filepath" | jq -sRr @uri)
    
    curl -sf "${curl_auth[@]}" \
      "https://gitlab.com/api/v4/projects/${project_id}/repository/files/${encoded_path}/raw?ref=${branch}" \
      -o "$TMPDIR/skill/$filepath" 2>/dev/null || continue
    
    # Reject binary files (POSIX-compatible, no grep -P)
    if is_binary_file "$TMPDIR/skill/$filepath"; then
      echo "Warning: Skipping binary file: $filepath" >&2
      rm -f "$TMPDIR/skill/$filepath"
      continue
    fi
    
    # SECURITY: verify file didn't escape sandbox + strip execute bits
    verify_in_sandbox "$TMPDIR/skill/$filepath" || continue
    chmod 600 "$TMPDIR/skill/$filepath" 2>/dev/null || true
    fetched=$((fetched + 1))
  done <<< "$file_list"
  
  echo "Fetched ${fetched} files. Scanning..." >&2
}

# ── Main ───────────────────────────────────────────────────────────

if [[ "$URL" == *"github.com"* ]]; then
  parse_github_url "$URL"
  fetch_github "$OWNER" "$REPO" "$BRANCH"
elif [[ "$URL" == *"gitlab.com"* ]]; then
  parse_gitlab_url "$URL"
  fetch_gitlab "$OWNER" "$REPO" "$BRANCH"
elif [[ "$URL" == *"clawhub.com"* ]] || [[ "$URL" == *"clawhub.ai"* ]]; then
  # ClawHub skills are on GitHub — resolve and use GitHub API
  SKILL_PATH=$(echo "$URL" | sed 's|.*clawhub\.[^/]*/||')
  OWNER=$(echo "$SKILL_PATH" | cut -d/ -f1)
  REPO=$(echo "$SKILL_PATH" | cut -d/ -f2)
  if [[ -z "$OWNER" ]] || [[ -z "$REPO" ]]; then
    echo '{"error":"Could not parse ClawHub URL"}'; exit 1
  fi
  fetch_github "$OWNER" "$REPO" ""
else
  echo '{"error":"Unsupported URL. Use GitHub, GitLab, or ClawHub URLs. Direct zip/tar.gz downloads are not supported for security reasons."}'; exit 1
fi

# ── Sandboxed scan execution ───────────────────────────────────────
# Run scan.sh inside an OS-level sandbox that blocks network access
# and restricts filesystem writes. Falls back gracefully if no sandbox
# tool is available, but warns the user.

run_sandboxed_scan() {
  local scan_script="$SCRIPT_DIR/scan.sh"
  local scan_target="$TMPDIR/skill"
  local os_type
  os_type=$(uname -s 2>/dev/null || echo "Unknown")

  case "$os_type" in

    # ── macOS: sandbox-exec (Seatbelt) ──────────────────────────
    Darwin)
      if command -v sandbox-exec >/dev/null 2>&1; then
        local profile="$TMPDIR/scanfirst.sb"
        # Resolve symlinks for sandbox paths (macOS: /var → /private/var)
        local actual_tmpbase tmpdir_real home_dir
        # Resolve symlinks without python3: use cd+pwd -P (POSIX), perl as fallback
        resolve_real() {
          (cd "$1" 2>/dev/null && pwd -P) || \
          perl -MCwd -e 'print Cwd::realpath($ARGV[0])' "$1" 2>/dev/null || \
          echo "$1"
        }
        actual_tmpbase=$(resolve_real "$(dirname "$(mktemp -u)")") || actual_tmpbase="/private/var/folders"
        tmpdir_real=$(resolve_real "$TMPDIR") || tmpdir_real="$TMPDIR"
        home_dir="${HOME}"
        cat > "$profile" <<SBEOF
(version 1)
(deny default)
(allow process-fork process-exec)

;; Read: allow broad MINUS sensitive directories
(allow file-read*)
(deny file-read* (subpath "${home_dir}/.ssh"))
(deny file-read* (subpath "${home_dir}/.aws"))
(deny file-read* (subpath "${home_dir}/.gnupg"))
(deny file-read* (subpath "${home_dir}/.docker"))
(deny file-read* (subpath "${home_dir}/.kube"))
(deny file-read* (subpath "${home_dir}/.config"))
(deny file-read* (subpath "${home_dir}/.netrc"))
(deny file-read* (subpath "${home_dir}/.npmrc"))
(deny file-read* (subpath "${home_dir}/.pypirc"))
(deny file-read* (subpath "${home_dir}/.bash_history"))
(deny file-read* (subpath "${home_dir}/.zsh_history"))
(deny file-read* (subpath "${home_dir}/.password-store"))
(deny file-read* (subpath "${home_dir}/.local/share"))
(deny file-read* (subpath "${home_dir}/Library/Keychains"))
(deny file-read* (subpath "${home_dir}/Library/Messages"))
(deny file-read* (subpath "${home_dir}/Library/Mail"))
(deny file-read* (subpath "${home_dir}/Library/Application Support/Google/Chrome"))
(deny file-read* (subpath "${home_dir}/Library/Application Support/Firefox"))

;; Write: only temp directories (symlink-resolved)
(allow file-write* (subpath "${tmpdir_real}"))
(allow file-write* (subpath "${actual_tmpbase}"))
(allow file-write* (subpath "/dev"))

;; Process and system
(allow sysctl-read)
(allow mach-lookup)

;; BLOCK all network
(deny network*)
SBEOF
        echo "Sandbox: macOS sandbox-exec (network blocked, sensitive dirs denied)" >&2
        sandbox-exec -f "$profile" bash "$scan_script" "$scan_target"
        return $?
      fi
      ;;

    # ── Linux: bwrap (bubblewrap) > firejail > unshare ──────────
    Linux)
      # Option 1: bwrap (bubblewrap) — most common, used by Flatpak
      if command -v bwrap >/dev/null 2>&1; then
        echo "Sandbox: Linux bubblewrap (network + filesystem restricted)" >&2
        bwrap \
          --unshare-net \
          --unshare-pid \
          --die-with-parent \
          --ro-bind /usr /usr \
          --ro-bind /bin /bin \
          --ro-bind-try /lib /lib \
          --ro-bind-try /lib64 /lib64 \
          --ro-bind-try /etc /etc \
          --ro-bind-try /sbin /sbin \
          --ro-bind-try /usr/local /usr/local \
          --ro-bind "$SCRIPT_DIR" "$SCRIPT_DIR" \
          --ro-bind "$scan_target" "$scan_target" \
          --bind "$TMPDIR" "$TMPDIR" \
          --tmpfs /tmp \
          --dev /dev \
          --proc /proc \
          bash "$scan_script" "$scan_target"
        return $?
      fi

      # Option 2: firejail
      if command -v firejail >/dev/null 2>&1; then
        echo "Sandbox: Linux firejail (network blocked)" >&2
        firejail --quiet --noprofile \
          --net=none \
          --noroot \
          --read-only=/ \
          --read-write="$TMPDIR" \
          --blacklist="${HOME}/.ssh" \
          --blacklist="${HOME}/.aws" \
          --blacklist="${HOME}/.gnupg" \
          --blacklist="${HOME}/.docker" \
          --blacklist="${HOME}/.kube" \
          --blacklist="${HOME}/.config" \
          --blacklist="${HOME}/.bash_history" \
          --blacklist="${HOME}/.zsh_history" \
          --blacklist="${HOME}/.password-store" \
          bash "$scan_script" "$scan_target"
        return $?
      fi

      # Option 3: unshare (requires root or user namespaces enabled)
      if command -v unshare >/dev/null 2>&1; then
        if unshare --net true 2>/dev/null; then
          echo "Sandbox: Linux unshare (network namespace isolated)" >&2
          unshare --net bash "$scan_script" "$scan_target"
          return $?
        fi
      fi
      ;;

    # ── Windows (Git Bash / MSYS2 / WSL) ────────────────────────
    MINGW*|MSYS*|CYGWIN*)
      # Windows doesn't have a lightweight CLI sandbox.
      # Best effort: use PowerShell's network isolation if available.
      if command -v powershell.exe >/dev/null 2>&1; then
        # Disable network adapters temporarily? Too invasive.
        # Instead, run in a restricted PowerShell job — but scan.sh is bash.
        # Fallback: just warn and run without sandbox.
        echo "Sandbox: Not available on Windows (Git Bash). Running without network isolation." >&2
        echo "  → Consider using WSL2 for sandboxed scanning." >&2
        bash "$scan_script" "$scan_target"
        return $?
      fi
      ;;

  esac

  # ── Fallback: no sandbox available ────────────────────────────
  echo "Warning: No sandbox available. Running scan without network isolation." >&2
  echo "  → Install bubblewrap (Linux) or use macOS for sandboxed scanning." >&2
  echo "  → scan.sh is read-only and makes zero network calls, but sandboxing adds defense-in-depth." >&2
  bash "$scan_script" "$scan_target"
}

run_sandboxed_scan
