# UNIX Hardening Audit Tool

Automated security auditing tool for Linux/UNIX systems.

## Features

- 6 security checks (SUID/SGID, world-writable, sudoers, ports, cron, packages)
- Scoring system (0-100)
- HTML report generation
- Automated remediation with user approval

## Requirements

- Linux/UNIX system
- Python 3.6+
- Sudo access for remediation

## Usage

```bash
python3 audit_tool.py