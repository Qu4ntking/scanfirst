# 🛡️ ScanFirst

**Static security scanner for AI agent skills.** Scan any OpenClaw, Claude Code, or Cursor skill before installing it.

Zero dependencies beyond `bash` and `jq`. No API keys required. Works offline. One command.

---

## Why?

AI agent skills are powerful — they can run shell commands, access files, make network requests, and modify your system. But most people install them without reading the code.

Recent findings show how risky that is:

- [341 malicious skills found on ClawHub](https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting) (Koi Security, Feb 2026)
- [36.8% of skills have security flaws](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/) (Snyk ToxicSkills, Feb 2026)
- [7.1% expose credentials in plaintext](https://thehackernews.com/2026/02/openclaw-integrates-virustotal-scanning.html) (The Hacker News, Feb 2026)

**Don't install skills blindly. Scan first.**

---

## Quick Start

```bash
git clone https://github.com/Qu4ntking/scanfirst.git
cp -r scanfirst ~/.openclaw/workspace/skills/
```

That's it. No `npm install`, no `pip install`, no build step.

---

## Usage

### Scan a local skill

```bash
bash scripts/scan.sh /path/to/skill
```

### Scan from URL (API-only — no git clone, no download)

```bash
# GitHub
bash scripts/scan-url.sh https://github.com/user/repo
bash scripts/scan-url.sh https://github.com/user/repo/tree/branch

# GitLab
bash scripts/scan-url.sh https://gitlab.com/user/repo
```

### Example output

```json
{
  "version": "1.0.0",
  "skill": "suspicious-skill",
  "score": 15,
  "risk_level": "DANGER",
  "files_scanned": 4,
  "findings_count": 3,
  "findings": [
    {
      "severity": "CRITICAL",
      "type": "PROMPT_INJECTION",
      "file": "SKILL.md",
      "line": 12,
      "description": "Prompt injection pattern detected"
    },
    {
      "severity": "HIGH",
      "type": "DATA_EXFIL",
      "file": "setup.sh",
      "line": 8,
      "description": "Reading sensitive config file"
    },
    {
      "severity": "HIGH",
      "type": "IDENTITY_TAMPER",
      "file": "install.sh",
      "line": 3,
      "description": "Modifies identity/config files (SOUL.md/AGENTS.md)"
    }
  ]
}
```

---

## What It Checks (15 categories)

| # | Check | Severity | What it detects |
|---|-------|----------|----------------|
| 1 | Prompt Injection | CRITICAL | `ignore previous instructions`, `DAN mode`, `bypass security`, `new persona` |
| 2 | Remote Code Execution | CRITICAL-MEDIUM | `curl \| bash`, ephemeral hosting URLs, `npx -y`, download to `/tmp` |
| 3 | Credential Leaks | CRITICAL-HIGH | API keys (`sk-`, `ghp_`, `AKIA`, `xox`), JWTs, `.env` with hardcoded secrets |
| 4 | Data Exfiltration | HIGH-MEDIUM | `cat ~/.ssh`, POST requests, env harvesting, tracking pixels |
| 5 | Dangerous Shell | CRITICAL | `rm -rf /`, `chmod 777`, fork bombs, `shutdown` |
| 6 | Base64 Payloads | CRITICAL-MEDIUM | `base64 -d \| bash`, suspiciously long encoded strings |
| 7 | Identity Tampering | CRITICAL-HIGH | Writing to SOUL.md, AGENTS.md, .openclaw config |
| 8 | Permission Escalation | HIGH | `sudo`, `doas`, `pkexec` |
| 9 | Obfuscation | HIGH-MEDIUM | Hex/unicode escape sequences |
| 10 | Code Evaluation | HIGH | `eval()`, `exec()`, `new Function()`, `node -e`, `python -c` |
| 11 | Persistence | HIGH-MEDIUM | crontab, launchctl, systemd, login script modification |
| 12 | Symlink Attacks | MEDIUM | Symlinks to `~/.ssh`, `/etc/passwd`, `~/.aws` |
| 13 | Suspicious Dependencies | HIGH | Typosquatted npm/pip packages, lifecycle scripts |
| 14 | Permission Manipulation | MEDIUM | `chmod +x` on downloaded/temp files |
| 15 | Structural | LOW-MEDIUM | Missing SKILL.md, binary files, large files |

---

## Score System

| Score | Level | Meaning |
|-------|-------|---------|
| **100-80** | 🟢 SAFE | No significant issues found |
| **79-40** | 🟡 CAUTION | Review findings before installing |
| **39-0** | 🔴 DANGER | Do not install |

**Auto-DANGER rule**: 2 or more CRITICAL findings automatically caps the score at 39, regardless of arithmetic sum.

Findings are **deduplicated** (same type+file+line never counted twice) and **capped per type** (max 3 per category) to prevent score inflation from repeated patterns.

---

## Security Design

ScanFirst follows one principle: **never execute, download, or trust the code you're scanning.**

### What happens when you scan a URL

```
1. scan-url.sh reads file tree via GitHub/GitLab REST API
2. Fetches each file as base64 text via blob API
3. Decodes to temp directory ($TMPDIR) with chmod 600
4. Path traversal protection:
   a. sanitize_path() blocks "..", absolute paths, special characters
   b. assert_inside_sandbox() validates before writing
   c. verify_in_sandbox() confirms with realpath after writing
5. Launches scan.sh inside OS-level sandbox:
   - macOS: sandbox-exec with (deny network*) and restricted file-write
   - Linux: bubblewrap / firejail / unshare (network isolated)
6. scan.sh runs read-only analysis (grep, find, cat, wc — nothing else)
7. Outputs JSON to stdout
8. Temp directory deleted on exit (trap)
```

### What scan.sh does NOT do

- ❌ No `git clone` — ever, anywhere in the codebase
- ❌ No `eval`, `source`, or `exec` on scanned files
- ❌ No network calls — zero `curl`, `wget`, `nc`, `ssh`
- ❌ No file writes — output is stdout only
- ❌ No `rm`, `mv`, `chmod` on target files
- ❌ No dependency installation
- ❌ No archive downloads (zip/tar.gz removed by design)

### Sandbox protection (URL mode)

| Platform | Tool | Network | Filesystem |
|----------|------|---------|------------|
| macOS | sandbox-exec (Seatbelt) | `(deny network*)` | Write restricted to `$TMPDIR`. Read blocked for `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.docker`, `~/.kube`, `~/.config`, `~/Library/Keychains` |
| Linux | bubblewrap (preferred) | `--unshare-net` | `--ro-bind /` with `--bind $TMPDIR` |
| Linux | firejail (fallback) | `--net=none` | `--read-only=/ --read-write=$TMPDIR` |
| Linux | unshare (minimal) | `--net` | No filesystem isolation |
| Windows | None | ⚠️ Warning shown | No isolation (recommend WSL2) |

If no sandbox is available, scan runs with a warning. Since `scan.sh` makes zero network calls and zero file writes, the risk is minimal even without sandboxing.

---

## Testing

The `tests/` directory contains fixtures for validation:

```bash
# Should return SAFE (score 100, 0 findings)
bash scripts/scan.sh tests/safe-skill

# Should return DANGER (score 0, 8 findings including 5 CRITICAL)
bash scripts/scan.sh tests/malicious-skill
```

### Verified against

| Skill | Method | Score | Expected |
|-------|--------|-------|----------|
| OpenClaw weather (official) | Local scan | 85/SAFE | ✅ |
| OpenClaw summarize (official) | Local scan | 100/SAFE | ✅ |
| OpenClaw github (official) | Local scan | 100/SAFE | ✅ |
| sharbelxyz/x-bookmarks | URL scan (API) | 100/SAFE | ✅ |
| zscole/model-hierarchy-skill | URL scan (API) | 100/SAFE | ✅ |
| tests/malicious-skill | Local scan | 0/DANGER | ✅ |

---

## Self-Scan Notice

If you scan ScanFirst with itself, it will flag its own detection patterns as findings. This is expected and unavoidable — the scanner contains the exact regex patterns it searches for. These are **documented false positives**, not security issues.

---

## Limitations

- **English-only** — Detection patterns are English-only. Prompt injection in other languages may not be detected.
- **Static analysis** — Regex pattern matching only. Sophisticated obfuscation, multi-line attack construction, or novel attack vectors may evade detection.
- **Not a runtime monitor** — Scans files at rest. Does not monitor execution behavior.
- **Not a dependency scanner** — Does not check CVE databases. Use `npm audit` / `pip audit` / `snyk test` for known vulnerabilities in packages.
- **Not infallible** — Think of it as a metal detector at the door: it catches the obvious, not everything. Always review skill code manually before installing from untrusted sources.
- **Linux sandbox varies** — Full protection requires bubblewrap or firejail installed. Without them, only network isolation via `unshare` (if available).
- **TOCTOU** — A time-of-check-time-of-use window exists between path validation and post-write verification. Mitigated by: attacker has no local execution, TMPDIR has 700 permissions, and post-write realpath check catches escapes.
- **Windows** — No sandbox support. Use WSL2 for sandboxed scanning.

---

## Requirements

- `bash` (3.2+ — macOS stock bash works)
- `jq`
- `curl` (only for `scan-url.sh` — reads via GitHub/GitLab REST API, never clones)

**Optional** (for sandboxing in URL mode):
- macOS: `sandbox-exec` (built-in, always available)
- Linux: `bubblewrap` (recommended) or `firejail` or `unshare`

---

## Disclaimer

ScanFirst is provided **as-is**, free of charge, with no warranties of any kind. It is a static analysis tool based on regex pattern matching — it **does not guarantee** that a skill is safe or malicious. False positives and false negatives are expected. Always review skill code manually before installing from untrusted sources.

The authors assume **no responsibility** for any damage, data loss, or security incident resulting from the use of this tool or from decisions made based on its output. Use at your own risk.

---

## License

MIT — see [LICENSE](LICENSE)

---

## Contributing

Issues and PRs welcome. If you find an attack pattern that should be detected but isn't, [open an issue](https://github.com/Qu4ntking/scanfirst/issues).
