# 🗂️ SecretSniffer

**Git History Secret Scanner**

Scans every commit in your git repository for accidentally committed secrets.

## Usage

```bash
# Scan current directory
python secretsniffer.py

# Scan a specific repo
python secretsniffer.py C:\path\to\repo

# JSON output
python secretsniffer.py . --json
```

## Detects 18 secret types

| Type | Example Pattern |
|------|----------------|
| AWS Access Key | `AKIA...` |
| GitHub Token | `ghp_...` |
| Stripe Secret | `sk_live_...` |
| Slack Token | `xoxb-...` |
| JWT Token | `eyJ...` |
| Private Keys | `-----BEGIN PRIVATE KEY-----` |
| Database URLs | `mysql://user:pass@host` |
| Generic passwords | `password = "..."` |
| + 10 more | |

> ⚠️ Deleting a file doesn't remove it from git history. SecretSniffer finds what's hiding.
