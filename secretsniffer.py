"""
SecretSniffer — Git History Secret Scanner
Scans every commit in a git repo for accidentally committed secrets.
Usage: python secretsniffer.py <repo_path> [--branch main] [--json]
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

BANNER = r"""
  ____                    _   ____        _  __  __
 / ___|  ___  ___ _ __ ___| |_/ ___| _ __ (_)/ _|/ _| ___ _ __
 \___ \ / _ \/ __| '__/ _ \ __\___ \| '_ \| | |_| |_ / _ \ '__|
  ___) |  __/ (__| | |  __/ |_ ___) | | | | |  _|  _|  __/ |
 |____/ \___|\___|_|  \___|\__|____/|_| |_|_|_| |_|  \___|_|

  🗂️  SecretSniffer v1.0 — Git History Secret Scanner
"""

SECRET_PATTERNS = [
    ("AWS Access Key",      re.compile(r"AKIA[0-9A-Z]{16}")),
    ("AWS Secret Key",      re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]")),
    ("Google API Key",      re.compile(r"AIza[0-9A-Za-z\\-_]{35}")),
    ("Google OAuth",        re.compile(r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com")),
    ("GitHub Token",        re.compile(r"ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82}")),
    ("Stripe Secret Key",   re.compile(r"sk_live_[0-9a-zA-Z]{24}")),
    ("Stripe Publishable",  re.compile(r"pk_live_[0-9a-zA-Z]{24}")),
    ("Slack Token",         re.compile(r"xox[baprs]-[0-9a-zA-Z\-]{10,48}")),
    ("Slack Webhook",       re.compile(r"https://hooks\.slack\.com/services/[A-Z0-9/]+")),
    ("Twilio API Key",      re.compile(r"SK[0-9a-fA-F]{32}")),
    ("SendGrid API Key",    re.compile(r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}")),
    ("Mailgun API Key",     re.compile(r"key-[0-9a-zA-Z]{32}")),
    ("JWT Token",           re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("Private Key",         re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("Generic Password",    re.compile(r'(?i)(?:password|passwd|pwd)\s*[:=]\s*["\'][^"\']{6,}["\']')),
    ("Generic Secret",      re.compile(r'(?i)(?:secret|api_?key|auth_?token)\s*[:=]\s*["\'][^"\']{6,}["\']')),
    ("Database URL",        re.compile(r"(?:mysql|postgresql|postgres|mongodb|redis)://[^@\s]+:[^@\s]+@")),
    ("Heroku API Key",      re.compile(r"[hH]eroku.*[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")),
]

SKIP_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff",
                   ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".zip", ".tar",
                   ".gz", ".lock", ".sum"}


def run_git(args: list, cwd: str) -> str:
    result = subprocess.run(
        ["git"] + args, cwd=cwd,
        capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    return result.stdout


def get_commits(repo: str, branch: str) -> list:
    out = run_git(["log", "--format=%H %s", branch, "--"], repo)
    commits = []
    for line in out.strip().splitlines():
        if " " in line:
            sha, msg = line.split(" ", 1)
            commits.append((sha, msg))
    return commits


def get_diff(repo: str, sha: str) -> list:
    out = run_git(["show", sha, "--unified=0", "--diff-filter=A"], repo)
    lines = []
    current_file = None
    for line in out.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            if current_file:
                ext = Path(current_file).suffix.lower()
                if ext not in SKIP_EXTENSIONS:
                    lines.append((current_file, line[1:]))
    return lines


def scan_repo(repo: str, branch: str = "HEAD") -> list:
    commits = get_commits(repo, branch)
    if not commits:
        return []

    findings = []
    for sha, msg in commits:
        diff_lines = get_diff(repo, sha)
        for file_path, line_content in diff_lines:
            for secret_type, pattern in SECRET_PATTERNS:
                match = pattern.search(line_content)
                if match:
                    # Redact the matched value
                    matched = match.group(0)
                    redacted = matched[:6] + "***" + matched[-3:] if len(matched) > 10 else "***"
                    findings.append({
                        "commit": sha[:8],
                        "message": msg[:60],
                        "file": file_path,
                        "type": secret_type,
                        "redacted_value": redacted,
                        "line_preview": line_content.strip()[:80],
                    })
    return findings


def print_findings(findings: list):
    if not findings:
        print("\n  ✅ No secrets found in git history!\n")
        return

    print(f"\n  🚨 Found {len(findings)} secret(s) in git history!\n")
    for f in findings:
        print(f"  🔴 [{f['type']}]")
        print(f"     Commit  : {f['commit']} — {f['message']}")
        print(f"     File    : {f['file']}")
        print(f"     Value   : {f['redacted_value']}")
        print(f"     Preview : {f['line_preview'][:70]}")
        print()
    print("  ⚠️  Rotate ALL found credentials immediately!")
    print("  💡 Use: git filter-branch or BFG Repo Cleaner to purge history\n")


def main():
    parser = argparse.ArgumentParser(prog="secretsniffer")
    parser.add_argument("repo", nargs="?", default=".",
                        help="Path to git repository (default: current dir)")
    parser.add_argument("--branch", default="HEAD",
                        help="Branch to scan (default: HEAD)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    print(BANNER)

    repo = str(Path(args.repo).resolve())
    if not Path(repo, ".git").exists():
        print(f"  ❌ Not a git repository: {repo}")
        sys.exit(1)

    print(f"  Scanning: {repo}")
    print(f"  Branch  : {args.branch}\n")

    findings = scan_repo(repo, args.branch)

    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        print_findings(findings)


if __name__ == "__main__":
    main()
