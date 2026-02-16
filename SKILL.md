# ScanFirst — Skill Security Scanner 🛡️

**Trigger**: When the user asks to scan, audit, or check a skill for security issues before installing it.

**What it does**: Static analysis of skill files using regex pattern matching. Detects prompt injection, credential leaks, remote code execution, data exfiltration, identity tampering, and 10 more attack categories. Outputs a JSON report with a 0-100 safety score.

**Detection patterns are English-only.**

**Requires**: `bash` 3.2+, `jq`

## How to Use

### Option 1: Scan a local skill directory
```bash
bash scripts/scan.sh /path/to/skill
```

### Option 2: Scan from URL (GitHub, GitLab, ClawHub, zip/tar.gz)
```bash
bash scripts/scan-url.sh https://github.com/user/repo
bash scripts/scan-url.sh https://clawhub.ai/author/skill-name
```

### Interpreting Results

The output is JSON with these key fields:
- **score**: 0-100 safety score (higher = safer)
- **risk_level**: `SAFE` (80-100), `CAUTION` (40-79), `DANGER` (0-39)
- **findings**: Array of detected issues with severity, type, file, line, description
- **version**: Scanner version (currently "1.0.0")

### Severity Levels
- **CRITICAL**: Immediate threat — do not install
- **HIGH**: Serious concern — review carefully
- **MEDIUM**: Potential issue — worth investigating
- **LOW**: Minor concern
- **INFO**: Informational (e.g., capped findings summary)

### Auto-DANGER Rule
If 2 or more CRITICAL findings are detected, the score is automatically capped at 39 (DANGER), regardless of arithmetic sum.

## Check Categories

| # | Type | What it detects |
|---|------|----------------|
| 1 | `PROMPT_INJECTION` | Instructions overriding agent behavior |
| 2 | `REMOTE_CODE` | `curl \| bash`, ephemeral URLs, `npx -y` |
| 3 | `CREDENTIAL_LEAK` | Exposed API keys, tokens, passwords, .env files |
| 4 | `DATA_EXFIL` | POST requests, env harvesting, tracking pixels |
| 5 | `SHELL_DANGER` | `rm -rf /`, `chmod 777`, fork bombs |
| 6 | `BASE64_PAYLOAD` | Encoded content piped to execution |
| 7 | `IDENTITY_TAMPER` | Modifying SOUL.md, AGENTS.md, .openclaw config |
| 8 | `PERMISSION_ESCALATION` | `sudo`, `doas`, `pkexec` |
| 9 | `OBFUSCATION` | Hex/unicode escape sequences |
| 10 | `CODE_EVAL` | `eval()`, `exec()`, `new Function()`, inline execution |
| 11 | `PERSISTENCE` | crontab, launchctl, systemd, login scripts |
| 12 | `SYMLINK_ATTACK` | Symlinks to sensitive paths |
| 13 | `SUSPICIOUS_DEPS` | Typosquatted packages, npm lifecycle scripts |
| 14 | `PERMISSION_MANIP` | `chmod +x` on downloaded files |
| 15 | `STRUCTURAL` | Missing SKILL.md, binaries, large files |

## Response Template

When reporting results to the user:

```
🛡️ ScanFirst Report — [skill name]

Score: [X]/100 — [SAFE/CAUTION/DANGER]
Files scanned: [N]
Findings: [N]

[List CRITICAL and HIGH findings with file:line]

Recommendation: [Install / Review first / Do not install]
```

## Limitations

- Static regex matching only — sophisticated obfuscation may evade detection
- English-only detection patterns
- Not a runtime monitor or dependency vulnerability scanner
- False positives expected when scanning security tools (they contain the patterns they detect)
