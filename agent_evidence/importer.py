"""Best-effort import of past Claude Code sessions from ~/.claude/projects/*/*.jsonl.

Claude Code documents these transcripts as an internal format that changes between versions, and the
agent itself can edit them. Imported records are therefore marked `source: "transcript-import"` and
reported as lower-assurance evidence than live hook records. Use hooks for anything an auditor relies on.
"""

from __future__ import annotations

import glob
import json
import os
from typing import Any, Dict, Iterator, List, Optional

from .classify import classify, summarize
from .redact import fingerprint, redact, scrub


def transcript_files(root: Optional[str] = None) -> List[str]:
    base = root or os.path.join(os.environ.get("CLAUDE_CONFIG_DIR", os.path.expanduser("~/.claude")), "projects")
    return sorted(glob.glob(os.path.join(base, "*", "*.jsonl")), key=os.path.getmtime)


def parse_transcript(path: str) -> Iterator[Dict[str, Any]]:
    """Yield ledger-shaped records (without seq/hash) for each tool call found in a transcript."""
    pending: Dict[str, Dict[str, Any]] = {}
    session, cwd = "", ""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if not isinstance(d, dict):
                continue
            session = d.get("sessionId", session) or session
            cwd = d.get("cwd", cwd) or cwd
            msg = d.get("message")
            content = msg.get("content") if isinstance(msg, dict) else None
            if not isinstance(content, list):
                continue
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "tool_use":
                    tool = str(block.get("name", ""))
                    ti = block.get("input") if isinstance(block.get("input"), dict) else {}
                    category, targets, extra = classify(tool, ti)
                    pending[str(block.get("id", ""))] = {
                        "v": 1,
                        "ts": d.get("timestamp", ""),
                        "source": "transcript-import",
                        "agent": "claude-code",
                        "event": "ToolCall",
                        "session": session,
                        "cwd": cwd,
                        "tool": tool,
                        "tool_use_id": str(block.get("id", "")),
                        "category": category,
                        "targets": [scrub(t)[:300] for t in targets],
                        "summary": scrub(summarize(tool, ti))[:400],
                        "input": redact(ti),
                        "extra": redact(extra),
                        "outcome": "unknown",
                        "transcript": os.path.basename(path),
                        "git": {"branch": d.get("gitBranch", "")} if d.get("gitBranch") else {},
                    }
                elif block.get("type") == "tool_result":
                    rec = pending.pop(str(block.get("tool_use_id", "")), None)
                    if rec is None:
                        continue
                    is_err = block.get("is_error") in (True, "true", "True")
                    rec["outcome"] = "error" if is_err else "ok"
                    rec["response"] = {"sha256": fingerprint(json.dumps(block.get("content"), default=str, sort_keys=True))}
                    if is_err:
                        rec["error"] = scrub(str(block.get("content", "")))[:300]
                    yield rec
    for rec in pending.values():  # calls with no result (interrupted, or session cut off)
        yield rec
