"""Turn a raw tool call into an auditable action: what kind of thing happened, to what, and why it matters."""

from __future__ import annotations

import re
import shlex
from typing import Any, Dict, List, Tuple

READ_TOOLS = {"Read", "Glob", "Grep", "LS", "NotebookRead"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
NET_TOOLS = {"WebFetch", "WebSearch"}
DELEGATE_TOOLS = {"Agent", "Task"}

NET_CMD = re.compile(r"(?:^|[\s;&|(`$])(curl|wget|http|httpie|nc|ncat|scp|rsync|ssh|sftp|ftp|telnet)\s", re.I)
URL = re.compile(r"\bhttps?://[^\s'\"<>`)]+", re.I)
WRITE_REDIRECT = re.compile(r"(?<![<>&\d])>{1,2}\s*([^\s;&|]+)")
GIT = re.compile(r"\bgit\s+(?:-C\s+\S+\s+)?(commit|push|merge|rebase|reset|tag|cherry-pick|revert)\b")


HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1[^\n]*\n(.*?)(?:\n[ \t]*\2[ \t]*(?=\n|$)|\Z)", re.S)


def strip_heredocs(cmd: str) -> str:
    """Replace heredoc bodies (scripts/data piped into a command) with a placeholder. What the agent *runs*
    is the command line; the body is content, and scanning it as commands produces false findings."""
    def repl(m: re.Match) -> str:
        n = m.group(3).count("\n") + 1
        return f"<<{m.group(1)}{m.group(2)}{m.group(1)} [{n}-line heredoc]"
    return HEREDOC.sub(repl, cmd)


def _cmd_paths(cmd: str) -> List[str]:
    try:
        toks = shlex.split(cmd, posix=True)
    except ValueError:
        toks = cmd.split()
    return [t for t in toks if ("/" in t or t.startswith(".")) and not t.startswith("-") and len(t) < 300 and "://" not in t]


def classify(tool: str, tool_input: Dict[str, Any]) -> Tuple[str, List[str], Dict[str, Any]]:
    """Return (category, targets, extra). Categories: file_read, file_write, command, network, delegation,
    mcp, other. `extra` holds derived facts (urls, git operation, written paths) used by policies and reports."""
    ti = tool_input if isinstance(tool_input, dict) else {}
    extra: Dict[str, Any] = {}
    if tool in READ_TOOLS:
        target = ti.get("file_path") or ti.get("path") or ti.get("notebook_path") or ti.get("pattern") or ""
        return "file_read", [str(target)] if target else [], extra
    if tool in WRITE_TOOLS:
        target = ti.get("file_path") or ti.get("notebook_path") or ""
        return "file_write", [str(target)] if target else [], extra
    if tool in NET_TOOLS:
        target = ti.get("url") or ti.get("query") or ""
        extra["urls"] = [ti["url"]] if ti.get("url") else []
        return "network", [str(target)] if target else [], extra
    if tool in DELEGATE_TOOLS:
        return "delegation", [str(ti.get("description") or ti.get("subagent_type") or "")], extra
    if tool.startswith("mcp__"):
        parts = tool.split("__")
        extra["mcp_server"] = parts[1] if len(parts) > 1 else ""
        extra["mcp_tool"] = parts[-1]
        return "mcp", [tool], extra
    if tool in ("Bash", "PowerShell", "Shell"):
        cmd = strip_heredocs(str(ti.get("command", "")))
        urls = URL.findall(cmd)
        if urls:
            extra["urls"] = urls[:10]
        if NET_CMD.search(cmd) or urls:
            extra["network"] = True
        writes = [w for w in WRITE_REDIRECT.findall(cmd) if w not in ("/dev/null", "&1", "&2")]
        if writes:
            extra["writes"] = writes[:10]
        g = GIT.search(cmd)
        if g:
            extra["git"] = g.group(1)
        return "command", _cmd_paths(cmd)[:20], extra
    return "other", [], extra


def summarize(tool: str, tool_input: Dict[str, Any]) -> str:
    """One human-readable line for reports."""
    ti = tool_input if isinstance(tool_input, dict) else {}
    if tool in ("Bash", "PowerShell", "Shell"):
        return f"$ {strip_heredocs(str(ti.get('command', '')))}".strip()
    for key in ("file_path", "notebook_path", "url", "query", "pattern", "path", "description", "prompt"):
        if ti.get(key):
            return f"{tool} {ti[key]}"
    return tool
