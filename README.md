# 🛡️ ScanFirst

**Static security scanner for AI agent skills.** Scan any OpenClaw, Claude Code, or Cursor skill before installing it.

Zero dependencies beyond `bash` and `jq`. No API keys. Works offline. One command.

## Why?

- [341 malicious skills found on ClawHub](https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting) (Koi Security, Feb 2026)
- [36.8% of skills have security flaws](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/) (Snyk ToxicSkills, Feb 2026)
- [7.1% expose credentials in plaintext](https://thehackernews.com/2026/02/openclaw-integrates-virustotal-scanning.html) (The Hacker News, Feb 2026)

Don't install skills blindly. Scan first.

## Quick Start

```bash
git clone https://github.com/Qu4ntking/scanfirst.git
cp -r scanfirst ~/.openclaw/workspace/skills/
```

## Usage

### Scan a local skill
```bash
bash scripts/scan.sh /path/to/skill
```

### Scan from URL
```bash
bash scripts/scan-url.sh https://github.com/user/repo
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
    {"severity": "CRITICAL", "type": "PROMPT_INJECTION", "file": "SKILL.md", "line": 12, "description": "Prompt injection pattern detected"},
    {"severity": "HIGH", "type": "DATA_EXFIL", "file": "setup.sh", "line": 8, "description": "Reading sensitive config file"},
    {"severity": "HIGH", "type": "IDENTITY_TAMPER", "file": "install.sh", "line": 3, "description": "Modifies identity/config files (SOUL.md/AGENTS.md)"}
  ]
}
```

## What It Checks (15 categories)

| # | Check | Severity | What it detects |
|---|-------|----------|----------------|
| 1 | Prompt Injection | CRITICAL | Instructions overriding agent behavior |
| 2 | Remote Code Execution | CRITICAL-MEDIUM | `curl \| bash`, ephemeral URLs, `npx -y` |
| 3 | Credential Leaks | CRITICAL-HIGH | API keys, tokens, .env files with secrets |
| 4 | Data Exfiltration | HIGH-MEDIUM | POST requests, env harvesting, tracking pixels |
| 5 | Dangerous Shell | CRITICAL | `rm -rf /`, `chmod 777`, fork bombs |
| 6 | Base64 Payloads | CRITICAL-MEDIUM | Encoded content piped to execution |
| 7 | Identity Tampering | CRITICAL-HIGH | Modifying SOUL.md, AGENTS.md, .openclaw config |
| 8 | Permission Escalation | HIGH | `sudo`, `doas`, `pkexec` |
| 9 | Obfuscation | HIGH-MEDIUM | Hex/unicode escape sequences |
| 10 | Code Evaluation | HIGH | `eval()`, `exec()`, `new Function()`, `node -e` |
| 11 | Persistence | HIGH-MEDIUM | crontab, launchctl, systemd, login scripts |
| 12 | Symlink Attacks | MEDIUM | Symlinks to sensitive paths |
| 13 | Suspicious Dependencies | HIGH | Typosquatted packages, npm lifecycle scripts |
| 14 | Permission Manipulation | MEDIUM | `chmod +x` on downloaded files |
| 15 | Structural | LOW-MEDIUM | Missing SKILL.md, binaries, large files |

## Score System

- **100-80** 🟢 SAFE — No significant issues
- **79-40** 🟡 CAUTION — Review findings before installing
- **39-0** 🔴 DANGER — Do not install

**Auto-DANGER**: 2+ CRITICAL findings automatically caps the score at 39, regardless of arithmetic sum.

Findings are deduplicated and capped per type to prevent score inflation from repeated patterns.

## Limitations

- **English-only** — Detection patterns are English-only. Prompt injection in other languages may not be detected.
- **Static analysis** — Regex pattern matching only. Sophisticated obfuscation or multi-line attack construction may evade detection.
- **Not a runtime monitor** — Scans files at rest, does not monitor execution.
- **Not a dependency scanner** — Use `npm audit` / `pip audit` for known CVEs.
- **Not infallible** — Think of it as a metal detector at the door: it catches the obvious, not everything.

## Testing

The `tests/` directory contains example skills for validation:

```bash
# Should return SAFE (score 100)
bash scripts/scan.sh tests/safe-skill

# Should return DANGER (score 0)
bash scripts/scan.sh tests/malicious-skill
```

## Self-Scan Notice

If you scan ScanFirst with itself, it will flag its own detection patterns as findings. This is expected — the scanner contains the regex patterns it searches for.

## Requirements

- `bash` (3.2+ — macOS stock bash works)
- `jq`
- `git` (only for scan-url.sh)

## Disclaimer

ScanFirst is provided **as-is**, free of charge, with no warranties of any kind. It is a static analysis tool based on regex pattern matching — it **does not guarantee** that a skill is safe or malicious. False positives and false negatives are expected. Always review skill code manually before installing from untrusted sources.

The authors assume **no responsibility** for any damage, data loss, or security incident resulting from the use of this tool or from decisions made based on its output. Use at your own risk.

## License

MIT — see [LICENSE](LICENSE)

## Contributing

Issues and PRs welcome. If you find a pattern that should be detected but isn't, open an issue.
