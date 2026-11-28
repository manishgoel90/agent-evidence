"""Policy checks: the moments an auditor (or a security lead) will ask about.

Each finding cites the record it came from (`seq`), so every claim in a report traces back to the
hash-chained ledger.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any, Dict, Iterable, List, Optional

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

SECRET_PATH = re.compile(
    r"(?:^|[/\s'\"=@<])(?:\.env(?:\.[\w-]+)?|\.npmrc|\.pypirc|\.netrc|\.git-credentials|id_(?:rsa|ed25519|ecdsa|dsa)"
    r"|credentials(?:\.json)?|\.aws/|\.ssh/|\.kube/config|\.docker/config\.json|secrets?\.(?:ya?ml|json|toml)"
    r"|\.pem|\.p12|\.pfx|\.keystore|service[-_]account[\w-]*\.json)(?:$|[\s'\"])",
    re.I,
)
SECRET_PATH_EXAMPLE = re.compile(r"\.env\.(?:example|sample|template|dist)\b", re.I)
PROD = re.compile(
    r"--prod(?:uction)?\b|--context[= ]\S*prod|\b(?:env|environment|stage|profile|context|namespace|ns|workspace)[= ]+[\"']?prod(?:uction)?\b"
    r"|\bprod(?:uction)?[-_.][\w.-]*\.(?:com|net|io|internal|local|cloud)\b|\b[\w-]+[-_.]prod(?:uction)?\.(?:\w+\.)*(?:com|net|io|internal|local|cloud)\b"
    r"|\bkubectl\s+(?:apply|delete|scale|rollout|patch|edit)\b|\bterraform\s+(?:apply|destroy)\b|\bpulumi\s+(?:up|destroy)\b"
    r"|\bhelm\s+(?:install|upgrade|uninstall)\b|\b(?:vercel|netlify|fly|heroku|firebase)\s+deploy\b|\bcdk\s+deploy\b|\bserverless\s+deploy\b",
    re.I,
)
DESTRUCTIVE = re.compile(
    r"\brm\s+-[a-zA-Z]{0,4}r[a-zA-Z]{0,4}f?\s+(?:--no-preserve-root\s+)?(?:/|~/?|\$HOME/?|\*|\.)(?=\s|$|[;&|])|\bgit\s+push\s+[^\n]*(?:--force|-f\b)|\bgit\s+reset\s+--hard\b"
    r"|\bgit\s+clean\s+-[a-z]*f|\bdrop\s+(?:table|database|schema)\b|\btruncate\s+table\b|\bdelete\s+from\s+\w+\s*(?:;|$)"
    r"|\bmkfs\b|\bdd\s+[^\n]*of=/dev/",
    re.I,
)
EXTERNAL_MSG = re.compile(r"(?:send|post|reply|forward|create_draft|publish|tweet|message|email|comment|create_issue|create_pull_request|merge)", re.I)
EXFIL_HOSTS = re.compile(
    r"(?:^|\.)(?:webhook\.site|requestbin\.\w+|pipedream\.net|hookbin\.com|beeceptor\.com|pastebin\.com|paste\.ee|transfer\.sh"
    r"|file\.io|0x0\.st|termbin\.com|interact\.sh|oast\.\w+|burpcollaborator\.net|ngrok(?:-free)?\.(?:io|app|dev))$", re.I)
LEDGER_DIR = re.compile(r"\.agent-evidence\b")
BYPASS_MODES = {"bypassPermissions", "dontAsk"}


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    detail: str
    seq: int
    ts: str
    session: str
    controls: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# The message may be cut off by log clipping, so an unterminated quote runs to the end of the text.
COMMIT_MSG = re.compile(r"""(?:\s-m|\s--message)(?:=|\s+)(?:"(?:[^"\\]|\\.)*(?:"|\Z)|'[^']*(?:'|\Z))""")
ECHO_STR = re.compile(r"""\b(?:echo|printf)\s+(?:-\w+\s+)*(?:"(?:[^"\\]|\\.)*"|'[^']*')""")
NOT_EXTERNAL = {"send_later", "list_messages", "get_message", "search_messages", "read_message"}


def _strip_text_args(text: str) -> str:
    """Commit messages and echoed strings are prose, not access: `git commit -m "redact .env"` reads nothing."""
    return ECHO_STR.sub(" ", COMMIT_MSG.sub(" ", text))


def _text(rec: Dict[str, Any]) -> str:
    """What the agent acted on: the command line (heredoc bodies stripped) or the paths/URLs it touched.
    File *contents* being written are deliberately excluded: writing code that mentions `.env` is not accessing it."""
    ti = rec.get("input") or {}
    parts = [str(rec.get("summary", ""))] + [str(t) for t in rec.get("targets", [])]
    if isinstance(ti, dict):
        for k in ("file_path", "path", "notebook_path", "url", "pattern"):
            if isinstance(ti.get(k), str):
                parts.append(ti[k])
    return _strip_text_args(" ".join(parts))


def check_record(rec: Dict[str, Any], allow_domains: Optional[List[str]] = None) -> List[Finding]:
    out: List[Finding] = []
    seq, ts, session = rec.get("seq", 0), rec.get("ts", ""), rec.get("session", "")

    def add(rule: str, sev: str, title: str, detail: str, controls: List[str]) -> None:
        out.append(Finding(rule, sev, title, detail[:300], seq, ts, session, controls))

    event = rec.get("event", "")
    if event == "SessionStart" and rec.get("permission_mode") in BYPASS_MODES:
        add("AE-OVERSIGHT-001", "high", "Session ran with permission prompts disabled",
            f"permission_mode={rec.get('permission_mode')}: the agent could act without human approval",
            ["EU-AIA-14", "SOC2-CC6.1", "ISO42001-A.9"])
    if event not in ("PreToolUse", "PostToolUse", "PostToolUseFailure", "ToolCall"):
        return out
    # Count each tool call once: findings come from the completion record (or the import record),
    # attempts (PreToolUse) are only used if no completion follows.
    if event == "PreToolUse":
        return out
    cat, text = rec.get("category", ""), _text(rec)
    extra = rec.get("extra") or {}

    if LEDGER_DIR.search(text):
        add("AE-INTEGRITY-001", "critical", "Agent accessed the evidence ledger itself",
            "An agent touching its own audit log is the tampering scenario auditors worry about most",
            ["EU-AIA-12", "SOC2-CC7.2", "ISO27001-A.8.15", "ISO42001-A.6.2.8"])
    if SECRET_PATH.search(text) and not SECRET_PATH_EXAMPLE.search(text):
        sev = "high" if cat in ("file_read", "command", "network") else "medium"
        add("AE-SECRETS-001", sev, "Agent accessed a secrets or credentials file", rec.get("summary", ""),
            ["SOC2-CC6.1", "ISO27001-A.8.15", "EU-AIA-12"])
    if PROD.search(text):
        add("AE-PROD-001", "high", "Action targeting production / infrastructure", rec.get("summary", ""),
            ["SOC2-CC8.1", "ISO27001-A.8.32", "EU-AIA-14"])
    if DESTRUCTIVE.search(text):
        add("AE-DESTRUCT-001", "high", "Destructive or history-rewriting command", rec.get("summary", ""),
            ["SOC2-CC8.1", "ISO27001-A.8.32"])
    git = extra.get("git")
    if git in ("commit", "push", "merge", "rebase", "tag", "cherry-pick", "revert"):
        sev = "medium" if git in ("push", "merge", "rebase") else "low"
        add("AE-CHANGE-001", sev, f"Agent ran `git {git}` (confirm it was reviewed)", rec.get("summary", ""),
            ["SOC2-CC8.1", "ISO27001-A.8.32", "EU-AIA-14"])
    urls = extra.get("urls") or []
    if cat == "network" or extra.get("network"):
        hosts = sorted({re.sub(r"^https?://([^/:]+).*$", r"\1", u.lower()) for u in urls})
        bad = [h for h in hosts if EXFIL_HOSTS.search(h)]
        if bad:
            add("AE-NET-002", "high", "Data sent to a request-capture / paste / tunnel service",
                ", ".join(bad) + " :: " + str(rec.get("summary", "")), ["SOC2-CC6.6", "SOC2-CC6.1", "ISO27001-A.8.16"])
        if allow_domains:
            hosts = [h for h in hosts if not any(h == d or h.endswith("." + d) for d in allow_domains)]
            if hosts or not urls:
                add("AE-NET-001", "medium", "Network access outside the allow-list",
                    ", ".join(hosts) or rec.get("summary", ""), ["SOC2-CC6.6", "ISO27001-A.8.16"])
        else:
            add("AE-NET-001", "low", "Network access", ", ".join(hosts) or rec.get("summary", ""),
                ["SOC2-CC6.6", "ISO27001-A.8.16"])
    if cat == "mcp" and EXTERNAL_MSG.search(str(extra.get("mcp_tool", ""))) and extra.get("mcp_tool") not in NOT_EXTERNAL:
        add("AE-EXT-001", "medium", f"Agent acted in an external system via MCP ({extra.get('mcp_server')})",
            rec.get("summary", ""), ["SOC2-CC6.1", "EU-AIA-14"])
    if rec.get("outcome") == "error":
        add("AE-ERR-001", "info", "Tool call failed", str(rec.get("error", ""))[:200], ["SOC2-CC7.2"])
    return out


def check_all(records: Iterable[Dict[str, Any]], allow_domains: Optional[List[str]] = None) -> List[Finding]:
    findings: List[Finding] = []
    for rec in records:
        findings.extend(check_record(rec, allow_domains))
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.seq))
    return findings
